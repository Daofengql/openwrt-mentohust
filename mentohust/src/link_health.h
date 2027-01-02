#ifndef HUSTMOON_LINK_HEALTH_H
#define HUSTMOON_LINK_HEALTH_H

typedef struct {
	int carrier;
	int speed_mbps;
	int peak_speed_mbps;
	char duplex[16];
	unsigned long long rx_errors;
	unsigned long long tx_errors;
	unsigned long long rx_dropped;
	int has_warning;
	char warning[160];
} LinkHealth;

/* Poll sysfs counters for nic; returns 1 if a new rate-limited warning should fire. */
int link_health_poll(const char *ifname, LinkHealth *out);
void link_health_get_snapshot(LinkHealth *out);

#endif
