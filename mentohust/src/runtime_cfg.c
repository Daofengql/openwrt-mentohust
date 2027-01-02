#define _GNU_SOURCE
#include "runtime_cfg.h"
#include "mylog.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

MhRuntimeConfig g_rt;
static int g_last_daily_reauth_yday = -1;

unsigned long long rt_mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000ULL + (unsigned long long)(ts.tv_nsec / 1000000ULL);
}

int rt_clock_valid(void)
{
	time_t now = time(NULL);
	struct tm tmv;
	if (localtime_r(&now, &tmv) == NULL)
		return 0;
	return (tmv.tm_year + 1900) >= 2025;
}

void rt_copy_str(char *dst, size_t dst_sz, const char *src)
{
	size_t n;
	if (!dst || dst_sz == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	n = strlen(src);
	if (n >= dst_sz)
		n = dst_sz - 1;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

void rt_trim(char *s)
{
	char *p = s;
	size_t len;
	if (!s)
		return;
	while (*p && isspace((unsigned char)*p))
		p++;
	if (p != s)
		memmove(s, p, strlen(p) + 1);
	len = strlen(s);
	while (len > 0 && isspace((unsigned char)s[len - 1])) {
		s[len - 1] = '\0';
		len--;
	}
}

int rt_validate_nic(const char *name)
{
	size_t i, len;
	if (!name || !name[0])
		return 0;
	len = strlen(name);
	if (len >= 16)
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];
		if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == ':'))
			return 0;
	}
	return 1;
}

int rt_validate_mac(const char *mac)
{
	int i;
	if (!mac || strlen(mac) != 17)
		return 0;
	for (i = 0; i < 17; i++) {
		if (i % 3 == 2) {
			if (mac[i] != ':')
				return 0;
		} else if (!isxdigit((unsigned char)mac[i])) {
			return 0;
		}
	}
	return 1;
}

const char *rt_probe_mode_name(int mode)
{
	switch (mode) {
	case PROBE_MODE_HTTP204: return "http204";
	case PROBE_MODE_TCP:     return "tcp";
	case PROBE_MODE_ICMP:    return "icmp";
	case PROBE_MODE_OFF:     return "off";
	default:                 return "auto";
	}
}

static int parse_probe_mode(const char *val)
{
	if (strcasecmp(val, "http204") == 0) return PROBE_MODE_HTTP204;
	if (strcasecmp(val, "tcp") == 0) return PROBE_MODE_TCP;
	if (strcasecmp(val, "icmp") == 0) return PROBE_MODE_ICMP;
	if (strcasecmp(val, "off") == 0 || strcasecmp(val, "none") == 0) return PROBE_MODE_OFF;
	return PROBE_MODE_AUTO;
}

static int parse_kick_policy(const char *val)
{
	if (strcasecmp(val, "cooldown") == 0) return KICK_POLICY_COOLDOWN;
	if (strcasecmp(val, "reconnect") == 0) return KICK_POLICY_RECONNECT;
	return KICK_POLICY_SWITCH;
}

static unsigned clamp_u(int v, unsigned lo, unsigned hi)
{
	if (v < (int)lo) return lo;
	if (v > (int)hi) return hi;
	return (unsigned)v;
}

void rt_init_defaults(void)
{
	memset(&g_rt, 0, sizeof(g_rt));
	g_rt.probe_mode = PROBE_MODE_AUTO;
	snprintf(g_rt.probe_targets_raw, sizeof(g_rt.probe_targets_raw),
		"http://connect.rom.miui.com/generate_204,"
		"http://connectivitycheck.platform.hicloud.com/generate_204,"
		"223.6.6.6:443,1.12.12.12:443,120.53.53.53:443");
	g_rt.probe_interval = 60;
	g_rt.probe_fail_threshold = 2;
	g_rt.probe_bind_nic = 1;
	g_rt.bypass_when_online = 1;
	g_rt.backoff_enable = 1;
	g_rt.backoff_max = 300;
	g_rt.kick_policy = KICK_POLICY_SWITCH;
	g_rt.kick_cooldown = 300;
	g_rt.account_fail_threshold = 3;
	g_rt.account_cooldown = 600;
	g_rt.soft_reset_enable = 0;
	g_rt.soft_reset_threshold = 4;
	g_rt.soft_reset_interval = 600;
	g_rt.qos_failover_enable = 0;
	g_rt.qos_rtt_threshold_ms = 300;
	g_rt.qos_loss_threshold_pct = 40;
	g_rt.qos_trigger_count = 3;
	g_rt.link_warn_enable = 1;
	snprintf(g_rt.hook_script, sizeof(g_rt.hook_script), "/usr/lib/mentohust/hook.sh");
	snprintf(g_rt.net_helper, sizeof(g_rt.net_helper), "/usr/lib/mentohust/net_helper.sh");
	snprintf(g_rt.state_file, sizeof(g_rt.state_file), "/var/run/mentohust.state");
	snprintf(g_rt.metrics_file, sizeof(g_rt.metrics_file), "/tmp/mentohust_metrics.jsonl");
	snprintf(g_rt.switch_cmd_file, sizeof(g_rt.switch_cmd_file), "/var/run/mentohust.switch");
	g_rt.active_index = -1;
}

int rt_load_config(const char *path)
{
	FILE *fp;
	char line[768];
	MhAccount *cur_acc = NULL;

	if (!path || !path[0])
		return -1;
	fp = fopen(path, "r");
	if (!fp) {
		mh_log(MH_LOG_ERR, "无法打开运行配置文件: %s (%s)", path, strerror(errno));
		return -1;
	}

	g_rt.loaded_from_file = 1;
	g_rt.account_count = 0;

	while (fgets(line, sizeof(line), fp) != NULL) {
		char *eq, *k, *v;
		rt_trim(line);
		if (line[0] == '\0' || line[0] == '#' || line[0] == ';')
			continue;

		if (strcmp(line, "[account]") == 0) {
			if (g_rt.account_count < MAX_ACCOUNTS) {
				cur_acc = &g_rt.accounts[g_rt.account_count++];
				memset(cur_acc, 0, sizeof(*cur_acc));
				snprintf(cur_acc->id, sizeof(cur_acc->id), "acc%d", g_rt.account_count - 1);
				cur_acc->enabled = 1;
			} else {
				cur_acc = NULL;
			}
			continue;
		}
		if (line[0] == '[') {
			cur_acc = NULL;
			continue;
		}

		eq = strchr(line, '=');
		if (!eq)
			continue;
		*eq = '\0';
		k = line;
		v = eq + 1;
		rt_trim(k);
		rt_trim(v);

		if (cur_acc) {
			if (strcmp(k, "id") == 0)
				rt_copy_str(cur_acc->id, sizeof(cur_acc->id), v);
			else if (strcmp(k, "label") == 0)
				rt_copy_str(cur_acc->label, sizeof(cur_acc->label), v);
			else if (strcmp(k, "username") == 0)
				rt_copy_str(cur_acc->username, sizeof(cur_acc->username), v);
			else if (strcmp(k, "password") == 0)
				rt_copy_str(cur_acc->password, sizeof(cur_acc->password), v);
			else if (strcmp(k, "mac") == 0 && rt_validate_mac(v))
				rt_copy_str(cur_acc->mac, sizeof(cur_acc->mac), v);
			else if (strcmp(k, "schedule") == 0)
				rt_copy_str(cur_acc->schedule, sizeof(cur_acc->schedule), v);
			else if (strcmp(k, "mtu") == 0) {
				int mv = atoi(v);
				cur_acc->mtu = (mv >= 1280 && mv <= 1500) ? mv : 0;
			}
			else if (strcmp(k, "enabled") == 0)
				cur_acc->enabled = (atoi(v) != 0);
			continue;
		}

		if (strcmp(k, "probe_mode") == 0) {
			g_rt.probe_mode = parse_probe_mode(v);
			g_rt.probe_mode_explicit = 1;
		} else if (strcmp(k, "probe_targets") == 0 && v[0] != '\0') {
			rt_copy_str(g_rt.probe_targets_raw, sizeof(g_rt.probe_targets_raw), v);
		} else if (strcmp(k, "probe_interval") == 0) {
			g_rt.probe_interval = clamp_u(atoi(v), 15, 600);
		} else if (strcmp(k, "probe_fail_threshold") == 0) {
			g_rt.probe_fail_threshold = clamp_u(atoi(v), 1, 10);
		} else if (strcmp(k, "probe_bind_nic") == 0) {
			g_rt.probe_bind_nic = (atoi(v) != 0);
		} else if (strcmp(k, "bypass_when_online") == 0) {
			g_rt.bypass_when_online = (atoi(v) != 0);
		} else if (strcmp(k, "backoff_enable") == 0) {
			g_rt.backoff_enable = (atoi(v) != 0);
		} else if (strcmp(k, "backoff_max") == 0) {
			g_rt.backoff_max = clamp_u(atoi(v), 30, 3600);
		} else if (strcmp(k, "sleep_window") == 0) {
			rt_copy_str(g_rt.sleep_window, sizeof(g_rt.sleep_window), v);
		} else if (strcmp(k, "daily_reauth") == 0) {
			rt_copy_str(g_rt.daily_reauth, sizeof(g_rt.daily_reauth), v);
		} else if (strcmp(k, "kick_policy") == 0) {
			g_rt.kick_policy = parse_kick_policy(v);
		} else if (strcmp(k, "kick_cooldown") == 0) {
			g_rt.kick_cooldown = clamp_u(atoi(v), 30, 7200);
		} else if (strcmp(k, "account_fail_threshold") == 0) {
			g_rt.account_fail_threshold = clamp_u(atoi(v), 1, 20);
		} else if (strcmp(k, "account_cooldown") == 0) {
			g_rt.account_cooldown = clamp_u(atoi(v), 30, 86400);
		} else if (strcmp(k, "soft_reset_enable") == 0) {
			g_rt.soft_reset_enable = (atoi(v) != 0);
		} else if (strcmp(k, "soft_reset_threshold") == 0) {
			g_rt.soft_reset_threshold = clamp_u(atoi(v), 2, 20);
		} else if (strcmp(k, "soft_reset_interval") == 0) {
			g_rt.soft_reset_interval = clamp_u(atoi(v), 120, 86400);
		} else if (strcmp(k, "qos_failover_enable") == 0) {
			g_rt.qos_failover_enable = (atoi(v) != 0);
		} else if (strcmp(k, "qos_rtt_threshold_ms") == 0) {
			g_rt.qos_rtt_threshold_ms = clamp_u(atoi(v), 50, 5000);
		} else if (strcmp(k, "qos_loss_threshold_pct") == 0) {
			g_rt.qos_loss_threshold_pct = clamp_u(atoi(v), 10, 100);
		} else if (strcmp(k, "qos_trigger_count") == 0) {
			g_rt.qos_trigger_count = clamp_u(atoi(v), 2, 10);
		} else if (strcmp(k, "link_warn_enable") == 0) {
			g_rt.link_warn_enable = (atoi(v) != 0);
		} else if (strcmp(k, "hook_script") == 0) {
			rt_copy_str(g_rt.hook_script, sizeof(g_rt.hook_script), v);
		} else if (strcmp(k, "net_helper") == 0) {
			rt_copy_str(g_rt.net_helper, sizeof(g_rt.net_helper), v);
		} else if (strcmp(k, "state_file") == 0) {
			rt_copy_str(g_rt.state_file, sizeof(g_rt.state_file), v);
		} else if (strcmp(k, "metrics_file") == 0) {
			rt_copy_str(g_rt.metrics_file, sizeof(g_rt.metrics_file), v);
		} else if (strcmp(k, "switch_cmd_file") == 0) {
			rt_copy_str(g_rt.switch_cmd_file, sizeof(g_rt.switch_cmd_file), v);
		} else if (strcmp(k, "original_mac") == 0 && rt_validate_mac(v)) {
			rt_copy_str(g_rt.original_mac, sizeof(g_rt.original_mac), v);
		}
	}
	fclose(fp);
	return 0;
}

int rt_in_time_window(const char *win)
{
	int sh, sm, eh, em;
	int cur_min, start_min, end_min;
	time_t now;
	struct tm tmv;

	if (!win || !win[0] || !rt_clock_valid())
		return 0;
	if (sscanf(win, "%d:%d-%d:%d", &sh, &sm, &eh, &em) != 4)
		return 0;
	if (sh < 0 || sh > 23 || sm < 0 || sm > 59 || eh < 0 || eh > 23 || em < 0 || em > 59)
		return 0;

	now = time(NULL);
	if (localtime_r(&now, &tmv) == NULL)
		return 0;
	cur_min = tmv.tm_hour * 60 + tmv.tm_min;
	start_min = sh * 60 + sm;
	end_min = eh * 60 + em;

	if (start_min == end_min)
		return 0;
	if (start_min < end_min)
		return (cur_min >= start_min && cur_min < end_min);
	return (cur_min >= start_min || cur_min < end_min);
}

int rt_in_sleep_window(void)
{
	return g_rt.sleep_window[0] ? rt_in_time_window(g_rt.sleep_window) : 0;
}

int rt_check_daily_reauth(void)
{
	int th, tm_m;
	time_t now;
	struct tm tmv;

	if (!g_rt.daily_reauth[0] || !rt_clock_valid())
		return 0;
	if (sscanf(g_rt.daily_reauth, "%d:%d", &th, &tm_m) != 2)
		return 0;
	if (th < 0 || th > 23 || tm_m < 0 || tm_m > 59)
		return 0;

	now = time(NULL);
	if (localtime_r(&now, &tmv) == NULL)
		return 0;
	if (tmv.tm_hour == th && tmv.tm_min == tm_m && g_last_daily_reauth_yday != tmv.tm_yday) {
		g_last_daily_reauth_yday = tmv.tm_yday;
		return 1;
	}
	return 0;
}
