#define _GNU_SOURCE
#include "net_ops.h"
#include "runtime_cfg.h"
#include "myconfig.h"
#include "myfunc.h"
#include "mylog.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

extern char nic[];
extern u_char localMAC[];
extern unsigned dhcpMode;

int net_exec_sync(char *const argv[])
{
	pid_t pid = fork();
	int status = 0;
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			dup2(devnull, STDIN_FILENO);
			dup2(devnull, STDOUT_FILENO);
			dup2(devnull, STDERR_FILENO);
			if (devnull > 2)
				close(devnull);
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int net_renew_dhcp(const char *ifname)
{
	if (!rt_validate_nic(ifname))
		return -1;
	if (access(g_rt.net_helper, X_OK) == 0) {
		char *argv[] = {g_rt.net_helper, "renew", (char *)ifname, NULL};
		return net_exec_sync(argv);
	}
	{
		char *argv[] = {"ubus", "call", "network.interface.wan", "renew", NULL};
		return net_exec_sync(argv);
	}
}

int net_apply_mac(const char *target_mac)
{
	char cur_mac[MAC_STR_LEN];
	char *argv_down[] = {"ip", "link", "set", "dev", nic, "down", NULL};
	char *argv_addr[] = {"ip", "link", "set", "dev", nic, "address", (char *)target_mac, NULL};
	char *argv_up[]   = {"ip", "link", "set", "dev", nic, "up", NULL};

	if (!rt_validate_nic(nic) || !rt_validate_mac(target_mac))
		return -1;

	snprintf(cur_mac, sizeof(cur_mac), "%s", formatHex(localMAC, 6));
	if (strcasecmp(cur_mac, target_mac) == 0)
		return 0;

	mh_log(MH_LOG_INFO, "切换网卡 %s MAC: %s -> %s", nic, cur_mac, target_mac);
	net_exec_sync(argv_down);
	if (net_exec_sync(argv_addr) != 0) {
		mh_log(MH_LOG_ERR, "设置网卡 %s MAC 为 %s 失败", nic, target_mac);
		net_exec_sync(argv_up);
		return -1;
	}
	net_exec_sync(argv_up);
	sleep(1);

	if (reopenPcap() == -1) {
		mh_log(MH_LOG_ERR, "切换 MAC 后重新打开 pcap 失败");
		return -1;
	}
	if (dhcpMode != 0)
		net_renew_dhcp(nic);
	return 0;
}

void net_set_static_arp(const char *gw_ip, const char *gw_mac, const char *ifname)
{
	if (!gw_ip || !gw_mac || !rt_validate_nic(ifname))
		return;
	{
		char *argv_ip[] = {
			"ip", "neigh", "replace", (char *)gw_ip,
			"lladdr", (char *)gw_mac, "dev", (char *)ifname,
			"nud", "permanent", NULL
		};
		if (net_exec_sync(argv_ip) == 0)
			return;
	}
	{
		char *argv_arp[] = {"arp", "-s", (char *)gw_ip, (char *)gw_mac, NULL};
		net_exec_sync(argv_arp);
	}
}

int net_soft_reset_nic(const char *ifname)
{
	char *argv_down[] = {"ip", "link", "set", "dev", (char *)ifname, "down", NULL};
	char *argv_up[]   = {"ip", "link", "set", "dev", (char *)ifname, "up", NULL};

	if (!rt_validate_nic(ifname))
		return -1;

	net_exec_sync(argv_down);
	sleep(2);
	net_exec_sync(argv_up);
	sleep(2);
	net_renew_dhcp(ifname);

	if (reopenPcap() == -1) {
		mh_log(MH_LOG_ERR, "网卡软重置后重新打开 pcap 失败");
		return -1;
	}
	return 0;
}
