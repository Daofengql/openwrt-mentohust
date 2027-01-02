#ifndef HUSTMOON_NET_OPS_H
#define HUSTMOON_NET_OPS_H

int net_exec_sync(char *const argv[]);
int net_apply_mac(const char *target_mac);
int net_renew_dhcp(const char *ifname);
void net_set_static_arp(const char *gw_ip, const char *gw_mac, const char *ifname);
int net_soft_reset_nic(const char *ifname);

#endif
