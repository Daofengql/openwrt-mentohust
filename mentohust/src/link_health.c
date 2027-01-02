#define _GNU_SOURCE
#include "link_health.h"
#include "runtime_cfg.h"
#include "mylog.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static LinkHealth g_lh;
static int g_inited = 0;
static unsigned long long g_prev_err_total = 0;
static unsigned long long g_last_warn_ms = 0;

static int read_sys_str(const char *ifname, const char *rel, char *buf, size_t sz)
{
	char path[128];
	FILE *fp;
	if (!rt_validate_nic(ifname))
		return -1;
	snprintf(path, sizeof(path), "/sys/class/net/%s/%s", ifname, rel);
	fp = fopen(path, "r");
	if (!fp)
		return -1;
	if (fgets(buf, (int)sz, fp) == NULL) {
		fclose(fp);
		return -1;
	}
	fclose(fp);
	rt_trim(buf);
	return 0;
}

static unsigned long long read_sys_ull(const char *ifname, const char *rel)
{
	char buf[32];
	if (read_sys_str(ifname, rel, buf, sizeof(buf)) != 0)
		return 0;
	return strtoull(buf, NULL, 10);
}

void link_health_get_snapshot(LinkHealth *out)
{
	if (out)
		*out = g_lh;
}

int link_health_poll(const char *ifname, LinkHealth *out)
{
	char buf[32];
	unsigned long long err_total, err_delta = 0;
	unsigned long long now = rt_mono_ms();
	int warn = 0;
	char msg[160] = "";

	if (!rt_validate_nic(ifname))
		return 0;

	if (!g_inited) {
		memset(&g_lh, 0, sizeof(g_lh));
		rt_copy_str(g_lh.duplex, sizeof(g_lh.duplex), "unknown");
		g_lh.speed_mbps = -1;
	}

	g_lh.carrier = (read_sys_str(ifname, "carrier", buf, sizeof(buf)) == 0 && atoi(buf) == 1) ? 1 : 0;
	if (read_sys_str(ifname, "speed", buf, sizeof(buf)) == 0) {
		int sp = atoi(buf);
		g_lh.speed_mbps = (sp > 0) ? sp : -1;
		if (sp > g_lh.peak_speed_mbps)
			g_lh.peak_speed_mbps = sp;
	}
	if (read_sys_str(ifname, "duplex", buf, sizeof(buf)) == 0 && buf[0])
		rt_copy_str(g_lh.duplex, sizeof(g_lh.duplex), buf);

	g_lh.rx_errors = read_sys_ull(ifname, "statistics/rx_errors");
	g_lh.tx_errors = read_sys_ull(ifname, "statistics/tx_errors");
	g_lh.rx_dropped = read_sys_ull(ifname, "statistics/rx_dropped");
	err_total = g_lh.rx_errors + g_lh.tx_errors;

	if (g_inited && err_total >= g_prev_err_total)
		err_delta = err_total - g_prev_err_total;
	g_prev_err_total = err_total;
	g_inited = 1;

	if (g_lh.carrier) {
		if (strcasecmp(g_lh.duplex, "half") == 0) {
			warn = 1;
			snprintf(msg, sizeof(msg), "网口 %s 协商为半双工 (%dMb/s)，疑似网线或墙口接触不良",
				ifname, g_lh.speed_mbps > 0 ? g_lh.speed_mbps : 0);
		} else if (g_lh.peak_speed_mbps >= 1000 && g_lh.speed_mbps > 0 && g_lh.speed_mbps < 1000) {
			warn = 1;
			snprintf(msg, sizeof(msg), "网口 %s 速率由 %dMb/s 跌落至 %dMb/s，建议检查网线/水晶头",
				ifname, g_lh.peak_speed_mbps, g_lh.speed_mbps);
		} else if (err_delta >= 20) {
			warn = 1;
			snprintf(msg, sizeof(msg), "网口 %s 硬件误码突增 (+%llu, 累计 RX=%llu TX=%llu)",
				ifname, err_delta, g_lh.rx_errors, g_lh.tx_errors);
		}
	}

	g_lh.has_warning = warn;
	rt_copy_str(g_lh.warning, sizeof(g_lh.warning), msg);
	if (out)
		*out = g_lh;

	if (warn && g_rt.link_warn_enable) {
		if (g_last_warn_ms == 0 || (now - g_last_warn_ms) >= 1800000ULL) {
			g_last_warn_ms = now;
			mh_log(MH_LOG_WARN, "物理链路告警: %s", g_lh.warning);
			return 1;
		}
	}
	return 0;
}
