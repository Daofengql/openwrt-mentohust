#ifndef HUSTMOON_QOS_MONITOR_H
#define HUSTMOON_QOS_MONITOR_H

typedef struct {
	int samples;
	int avg_rtt_ms;
	int loss_pct;
	int consec_bad;
} QosSnapshot;

void qos_reset(void);
void qos_record_sample(int ok, int rtt_ms);
int qos_is_degraded(void);
void qos_get_snapshot(QosSnapshot *out);

#endif
