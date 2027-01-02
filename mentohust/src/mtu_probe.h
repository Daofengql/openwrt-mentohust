#ifndef HUSTMOON_MTU_PROBE_H
#define HUSTMOON_MTU_PROBE_H

/* Run standalone Path MTU discovery (IP_PMTUDISC_DO + RFC 1191 + binary search)
 * and print JSON result to stdout. Returns 0 on success, 1 on failure. */
int mtu_probe_cli(const char *ifname, const char *host_opt);

#endif
