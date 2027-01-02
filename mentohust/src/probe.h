#ifndef HUSTMOON_PROBE_H
#define HUSTMOON_PROBE_H

#include <time.h>

#define PROBE_RES_OK      0
#define PROBE_RES_FAIL   -1
#define PROBE_RES_PORTAL -2

typedef struct {
	int last_result;
	int last_rtt_ms;
	char last_target[160];
	char portal_url[256];
	time_t last_time;
} ProbeSnapshot;

int probe_check_online(void);
void probe_get_snapshot(ProbeSnapshot *out);

#endif
