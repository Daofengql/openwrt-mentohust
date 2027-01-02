#ifndef HUSTMOON_TELEMETRY_H
#define HUSTMOON_TELEMETRY_H

#include <time.h>

typedef struct {
	time_t online_since;
	unsigned reauth_count;
	unsigned switch_count;
	unsigned soft_reset_count;
	unsigned backoff_sec;
	const char *prev_ip;
	int ip_changed;
	const char *last_server_msg;
	const char *last_billing_msg;
	const char *last_error_class;
} TelemetryContext;

void telemetry_write_state(int cur_state, const TelemetryContext *ctx);
void telemetry_append_metric(const char *event, const char *detail, int latency_ms);
void telemetry_fire_hook(const char *event, const char *reason, const TelemetryContext *ctx);

#endif
