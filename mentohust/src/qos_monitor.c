#define _GNU_SOURCE
#include "qos_monitor.h"
#include "runtime_cfg.h"

#include <string.h>

#define QOS_WIN_SIZE 10

typedef struct {
	int ok;
	int rtt_ms;
} QosSample;

static QosSample g_win[QOS_WIN_SIZE];
static int g_head = 0;
static int g_count = 0;
static int g_consec_bad = 0;

void qos_reset(void)
{
	memset(g_win, 0, sizeof(g_win));
	g_head = 0;
	g_count = 0;
	g_consec_bad = 0;
}

void qos_record_sample(int ok, int rtt_ms)
{
	QosSnapshot snap;
	int bad_now = 0;

	g_win[g_head].ok = ok ? 1 : 0;
	g_win[g_head].rtt_ms = (ok && rtt_ms >= 0) ? rtt_ms : -1;
	g_head = (g_head + 1) % QOS_WIN_SIZE;
	if (g_count < QOS_WIN_SIZE)
		g_count++;

	qos_get_snapshot(&snap);

	if (!ok) {
		bad_now = 1;
	} else if (g_rt.qos_rtt_threshold_ms > 0 && rtt_ms >= (int)g_rt.qos_rtt_threshold_ms) {
		bad_now = 1;
	} else if (snap.samples >= 3 && g_rt.qos_loss_threshold_pct > 0 &&
	           snap.loss_pct >= (int)g_rt.qos_loss_threshold_pct) {
		bad_now = 1;
	}

	if (bad_now)
		g_consec_bad++;
	else
		g_consec_bad = 0;
}

int qos_is_degraded(void)
{
	if (!g_rt.qos_failover_enable)
		return 0;
	return (g_consec_bad >= (int)g_rt.qos_trigger_count);
}

void qos_get_snapshot(QosSnapshot *out)
{
	int i, ok_cnt = 0, fail_cnt = 0;
	long long rtt_sum = 0;
	if (!out)
		return;
	for (i = 0; i < g_count; i++) {
		if (g_win[i].ok) {
			if (g_win[i].rtt_ms >= 0) {
				rtt_sum += g_win[i].rtt_ms;
				ok_cnt++;
			}
		} else {
			fail_cnt++;
		}
	}
	out->samples = g_count;
	out->avg_rtt_ms = (ok_cnt > 0) ? (int)(rtt_sum / ok_cnt) : -1;
	out->loss_pct = (g_count > 0) ? (fail_cnt * 100) / g_count : 0;
	out->consec_bad = g_consec_bad;
}
