#define _GNU_SOURCE
#include "telemetry.h"
#include "runtime_cfg.h"
#include "probe.h"
#include "qos_monitor.h"
#include "link_health.h"
#include "myfunc.h"
#include "mystate.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char userName[];
extern char nic[];
extern u_int32_t ip;
extern u_char localMAC[], destMAC[];

static void json_write_escaped(FILE *fp, const char *s)
{
	fputc('"', fp);
	if (s) {
		for (; *s; s++) {
			unsigned char c = (unsigned char)*s;
			if (c == '"' || c == '\\') {
				fputc('\\', fp);
				fputc((int)c, fp);
			} else if (c == '\n') {
				fputs("\\n", fp);
			} else if (c == '\r') {
				fputs("\\r", fp);
			} else if (c == '\t') {
				fputs("\\t", fp);
			} else if (c < 0x20) {
				fprintf(fp, "\\u%04x", c);
			} else {
				fputc((int)c, fp);
			}
		}
	}
	fputc('"', fp);
}

static const char *state_key_name(int s)
{
	switch (s) {
	case ID_DISCONNECT: return "stopped";
	case ID_START:      return "starting";
	case ID_IDENTITY:   return "identity";
	case ID_CHALLENGE:  return "challenge";
	case ID_ECHO:       return "online";
	case ID_DHCP:       return "dhcp";
	case ID_WAITECHO:   return "online";
	case ID_BYPASS:     return "bypass";
	case ID_SLEEP:      return "sleep";
	default:            return "unknown";
	}
}

static const char *state_zh_text(int s)
{
	switch (s) {
	case ID_DISCONNECT: return "已断开";
	case ID_START:      return "寻找认证服务器";
	case ID_IDENTITY:   return "验证用户名";
	case ID_CHALLENGE:  return "验证密码";
	case ID_ECHO:       return "已在线";
	case ID_DHCP:       return "获取 IP 地址";
	case ID_WAITECHO:   return "已在线 (赛尔)";
	case ID_BYPASS:     return "免认证直通 (无需 802.1X)";
	case ID_SLEEP:      return "定时休眠中";
	default:            return "未知状态";
	}
}

static const char *acc_status_name(int st)
{
	switch (st) {
	case ACC_ST_ACTIVE:    return "active";
	case ACC_ST_COOLDOWN:  return "cooldown";
	case ACC_ST_DISABLED:  return "disabled";
	case ACC_ST_OFF_SCHED: return "outside_schedule";
	default:               return "idle";
	}
}

void telemetry_write_state(int cur_state, const TelemetryContext *ctx)
{
	char tmp_path[280], ip_str[20], lmac[24], smac[24];
	FILE *fp;
	time_t now = time(NULL);
	unsigned long long mono = rt_mono_ms();
	long uptime = 0;
	ProbeSnapshot ps;
	QosSnapshot qs;
	LinkHealth lh;
	int i;
	MhAccount *act = (g_rt.active_index >= 0 && g_rt.active_index < g_rt.account_count)
		? &g_rt.accounts[g_rt.active_index] : NULL;

	if (!g_rt.state_file[0])
		return;
	if (ctx && ctx->online_since > 0 && now >= ctx->online_since)
		uptime = (long)(now - ctx->online_since);

	probe_get_snapshot(&ps);
	qos_get_snapshot(&qs);
	link_health_get_snapshot(&lh);
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", g_rt.state_file);
	fp = fopen(tmp_path, "w");
	if (!fp)
		return;

	snprintf(ip_str, sizeof(ip_str), "%s", formatIP(ip));
	snprintf(lmac, sizeof(lmac), "%s", formatHex(localMAC, 6));
	snprintf(smac, sizeof(smac), "%s", formatHex(destMAC, 6));

	fprintf(fp, "{\n");
	fprintf(fp, "  \"version\": \"%s\",\n", MH_VERSION_STR);
	fprintf(fp, "  \"pid\": %d,\n", (int)getpid());
	fprintf(fp, "  \"state\": \"%s\",\n", state_key_name(cur_state));
	fprintf(fp, "  \"state_code\": %d,\n", cur_state);
	fprintf(fp, "  \"state_text\": "); json_write_escaped(fp, state_zh_text(cur_state)); fprintf(fp, ",\n");
	fprintf(fp, "  \"nic\": "); json_write_escaped(fp, nic); fprintf(fp, ",\n");
	fprintf(fp, "  \"ip\": "); json_write_escaped(fp, ip_str); fprintf(fp, ",\n");
	fprintf(fp, "  \"local_mac\": "); json_write_escaped(fp, lmac); fprintf(fp, ",\n");
	fprintf(fp, "  \"server_mac\": "); json_write_escaped(fp, smac); fprintf(fp, ",\n");
	fprintf(fp, "  \"online_since\": %lld,\n", (long long)(ctx ? ctx->online_since : 0));
	fprintf(fp, "  \"uptime_sec\": %ld,\n", uptime);
	fprintf(fp, "  \"reauth_count\": %u,\n", ctx ? ctx->reauth_count : 0U);
	fprintf(fp, "  \"switch_count\": %u,\n", ctx ? ctx->switch_count : 0U);
	fprintf(fp, "  \"soft_reset_count\": %u,\n", ctx ? ctx->soft_reset_count : 0U);
	fprintf(fp, "  \"backoff_sec\": %u,\n", ctx ? ctx->backoff_sec : 0U);
	fprintf(fp, "  \"probe_mode\": \"%s\",\n", rt_probe_mode_name(g_rt.probe_mode));
	fprintf(fp, "  \"last_probe_status\": \"%s\",\n",
		ps.last_result == PROBE_RES_OK ? "ok" :
		(ps.last_result == PROBE_RES_PORTAL ? "portal" : "fail"));
	fprintf(fp, "  \"last_probe_ms\": %d,\n", ps.last_rtt_ms);
	fprintf(fp, "  \"last_probe_target\": "); json_write_escaped(fp, ps.last_target); fprintf(fp, ",\n");
	fprintf(fp, "  \"portal_url\": "); json_write_escaped(fp, ps.portal_url); fprintf(fp, ",\n");
	fprintf(fp, "  \"last_probe_time\": %lld,\n", (long long)ps.last_time);
	fprintf(fp, "  \"qos\": {\"samples\":%d,\"avg_rtt_ms\":%d,\"loss_pct\":%d,\"consec_bad\":%d},\n",
		qs.samples, qs.avg_rtt_ms, qs.loss_pct, qs.consec_bad);
	fprintf(fp, "  \"link\": {\"carrier\":%s,\"speed_mbps\":%d,\"duplex\":",
		lh.carrier ? "true" : "false", lh.speed_mbps);
	json_write_escaped(fp, lh.duplex);
	fprintf(fp, ",\"rx_errors\":%llu,\"tx_errors\":%llu,\"has_warning\":%s,\"warning\":",
		lh.rx_errors, lh.tx_errors, lh.has_warning ? "true" : "false");
	json_write_escaped(fp, lh.warning);
	fprintf(fp, "},\n");
	fprintf(fp, "  \"last_server_msg\": "); json_write_escaped(fp, ctx ? ctx->last_server_msg : ""); fprintf(fp, ",\n");
	fprintf(fp, "  \"last_billing_msg\": "); json_write_escaped(fp, ctx ? ctx->last_billing_msg : ""); fprintf(fp, ",\n");
	fprintf(fp, "  \"last_error_class\": "); json_write_escaped(fp, (ctx && ctx->last_error_class) ? ctx->last_error_class : "none"); fprintf(fp, ",\n");
	fprintf(fp, "  \"active_account_index\": %d,\n", g_rt.active_index);
	fprintf(fp, "  \"active_account_id\": "); json_write_escaped(fp, act ? act->id : ""); fprintf(fp, ",\n");
	fprintf(fp, "  \"active_account_label\": "); json_write_escaped(fp, act ? act->label : ""); fprintf(fp, ",\n");
	fprintf(fp, "  \"active_username\": "); json_write_escaped(fp, act ? act->username : userName); fprintf(fp, ",\n");
	fprintf(fp, "  \"accounts\": [\n");
	for (i = 0; i < g_rt.account_count; i++) {
		MhAccount *a = &g_rt.accounts[i];
		long cd_rem = 0;
		if (a->status == ACC_ST_COOLDOWN && a->cooldown_until_ms > mono)
			cd_rem = (long)((a->cooldown_until_ms - mono) / 1000ULL);
		fprintf(fp, "    {\"index\":%d,\"id\":", i);
		json_write_escaped(fp, a->id);
		fprintf(fp, ",\"label\":"); json_write_escaped(fp, a->label);
		fprintf(fp, ",\"username\":"); json_write_escaped(fp, a->username);
		fprintf(fp, ",\"mac\":"); json_write_escaped(fp, a->mac);
		fprintf(fp, ",\"schedule\":"); json_write_escaped(fp, a->schedule);
		fprintf(fp, ",\"mtu\":%d", a->mtu);
		fprintf(fp, ",\"enabled\":%s,\"status\":\"%s\",\"fail_count\":%d,\"cooldown_remaining\":%ld,\"last_error\":",
			a->enabled ? "true" : "false", acc_status_name(a->status), a->fail_count, cd_rem);
		json_write_escaped(fp, a->last_error);
		fprintf(fp, "}%s\n", (i + 1 < g_rt.account_count) ? "," : "");
	}
	fprintf(fp, "  ],\n");
	fprintf(fp, "  \"updated_at\": %lld\n", (long long)now);
	fprintf(fp, "}\n");
	fclose(fp);
	rename(tmp_path, g_rt.state_file);
}

void telemetry_append_metric(const char *event, const char *detail, int latency_ms)
{
	static int append_cnt = 0;
	FILE *fp;
	time_t now = time(NULL);
	MhAccount *act = (g_rt.active_index >= 0 && g_rt.active_index < g_rt.account_count)
		? &g_rt.accounts[g_rt.active_index] : NULL;

	if (!g_rt.metrics_file[0])
		return;
	fp = fopen(g_rt.metrics_file, "a");
	if (!fp)
		return;
	fprintf(fp, "{\"ts\":%lld,\"event\":", (long long)now);
	json_write_escaped(fp, event ? event : "");
	fprintf(fp, ",\"account\":");
	json_write_escaped(fp, act ? act->label : "");
	fprintf(fp, ",\"ms\":%d,\"detail\":", latency_ms);
	json_write_escaped(fp, detail ? detail : "");
	fprintf(fp, "}\n");
	fclose(fp);

	if (++append_cnt >= 60) {
		char *lines[300];
		int total = 0, i, start;
		char buf[512];
		append_cnt = 0;
		fp = fopen(g_rt.metrics_file, "r");
		if (fp) {
			while (total < 300 && fgets(buf, sizeof(buf), fp)) {
				lines[total] = strdup(buf);
				if (lines[total])
					total++;
			}
			fclose(fp);
			if (total > 220) {
				char tmp[280];
				snprintf(tmp, sizeof(tmp), "%s.tmp", g_rt.metrics_file);
				fp = fopen(tmp, "w");
				if (fp) {
					start = total - 180;
					for (i = start; i < total; i++)
						fputs(lines[i], fp);
					fclose(fp);
					rename(tmp, g_rt.metrics_file);
				}
			}
			for (i = 0; i < total; i++)
				free(lines[i]);
		}
	}
}

void telemetry_fire_hook(const char *event, const char *reason, const TelemetryContext *ctx)
{
	pid_t pid;
	char ip_str[20], ms_str[16], mtu_str[16];
	ProbeSnapshot ps;
	MhAccount *act;

	if (!g_rt.hook_script[0] || access(g_rt.hook_script, X_OK) != 0)
		return;

	probe_get_snapshot(&ps);
	snprintf(ip_str, sizeof(ip_str), "%s", formatIP(ip));
	snprintf(ms_str, sizeof(ms_str), "%d", ps.last_rtt_ms);
	act = (g_rt.active_index >= 0 && g_rt.active_index < g_rt.account_count)
		? &g_rt.accounts[g_rt.active_index] : NULL;
	snprintf(mtu_str, sizeof(mtu_str), "%d", act ? act->mtu : 0);

	/* Double-fork for non-blocking zombie-free hook execution */
	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		pid_t gpid = fork();
		if (gpid == 0) {
			int devnull = open("/dev/null", O_RDWR);
			if (devnull >= 0) {
				dup2(devnull, STDIN_FILENO);
				dup2(devnull, STDOUT_FILENO);
				dup2(devnull, STDERR_FILENO);
				if (devnull > 2)
					close(devnull);
			}
			setenv("MH_EVENT", event ? event : "", 1);
			setenv("MH_NIC", nic, 1);
			setenv("MH_IP", ip_str, 1);
			setenv("MH_PREV_IP", (ctx && ctx->prev_ip) ? ctx->prev_ip : "", 1);
			setenv("MH_IP_CHANGED", (ctx && ctx->ip_changed) ? "1" : "0", 1);
			setenv("MH_ACCOUNT_ID", act ? act->id : "", 1);
			setenv("MH_ACCOUNT_LABEL", act ? act->label : "", 1);
			setenv("MH_ACCOUNT_USER", act ? act->username : userName, 1);
			setenv("MH_ACCOUNT_MTU", mtu_str, 1);
			setenv("MH_REASON", reason ? reason : "", 1);
			setenv("MH_SERVER_MSG", (ctx && ctx->last_server_msg) ? ctx->last_server_msg : "", 1);
			setenv("MH_ERROR_CLASS", (ctx && ctx->last_error_class) ? ctx->last_error_class : "none", 1);
			setenv("MH_PROBE_TARGET", ps.last_target, 1);
			setenv("MH_PORTAL_URL", ps.portal_url, 1);
			setenv("MH_PROBE_MS", ms_str, 1);
			{
				char *argv[] = {g_rt.hook_script, (char *)(event ? event : ""), NULL};
				execv(g_rt.hook_script, argv);
			}
			_exit(127);
		}
		_exit(0);
	}
	while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}
