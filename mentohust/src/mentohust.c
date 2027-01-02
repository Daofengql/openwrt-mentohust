/* -*- Mode: C; tab-width: 4; -*- */
/*
* Copyright (C) 2009, HustMoon Studio
*
* 文件名称：mentohust.c
* 摘	要：MentoHUST主函数
* 作	者：HustMoon@BYHH
* 邮	箱：www.ehust@gmail.com
*/

#define _GNU_SOURCE
#include "strnormalize.h"

#include "myconfig.h"
#include "runtime_cfg.h"
#include "account_pool.h"
#include "probe.h"
#include "mtu_probe.h"
#include "policy.h"
#include "net_ops.h"
#include "mystate.h"
#include "myfunc.h"
#include "mylog.h"
#include "dlfunc.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <stdlib.h>
#include <netinet/in.h>
#include <unistd.h>

extern pcap_t *hPcap;
extern volatile int state;
extern u_char *fillBuf;
extern const u_char *capBuf;
extern unsigned startMode, dhcpMode, maxFail;
extern u_char destMAC[];
extern char nic[];
extern u_int32_t ip;
extern int lockfd;
#ifndef NO_NOTIFY
extern int showNotify;
#endif
#ifndef NO_ARP
extern u_int32_t rip, gateway;
extern u_char gateMAC[];
#endif

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_reauth_req = 0;
static volatile sig_atomic_t g_switch_req = 0;

static void exit_handle(void);	/* 退出回调 */
static void sig_handle(int sig);	/* 信号回调 */
static void pcap_handle(u_char *user, const struct pcap_pkthdr *h, const u_char *buf);	/* pcap回调 */
static void showRuijieMsg(const u_char *buf, unsigned bufLen);	/* 显示锐捷服务器提示信息 */
static void showCernetMsg(const u_char *buf);	/* 显示赛尔服务器提示信息 */

int main(int argc, char **argv)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	int pcap_fd, i;
	struct sigaction sa;

	/* Standalone Path MTU discovery CLI mode: mentohust --probe-mtu [-n nic] [-o host] */
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--probe-mtu") == 0) {
			const char *p_nic = NULL, *p_host = NULL;
			int j;
			for (j = 1; j < argc; j++) {
				if (strncmp(argv[j], "-n", 2) == 0 && argv[j][2])
					p_nic = argv[j] + 2;
				else if (strcmp(argv[j], "-n") == 0 && j + 1 < argc)
					p_nic = argv[++j];
				else if (strncmp(argv[j], "-o", 2) == 0 && argv[j][2])
					p_host = argv[j] + 2;
				else if (strcmp(argv[j], "-o") == 0 && j + 1 < argc)
					p_host = argv[++j];
			}
			return mtu_probe_cli(p_nic, p_host);
		}
	}

	mh_log_init();
	atexit(exit_handle);
	initConfig(argc, argv);

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sig_handle;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGQUIT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGUSR2, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	mh_log(MH_LOG_INFO, "MentoHUST (Custom v%s) 启动完成，开始认证流程", MH_VERSION_STR);

	/* Apply active account's custom MAC only if not already in a no-auth online network */
	if (g_rt.active_index >= 0 && g_rt.accounts[g_rt.active_index].mac[0] != '\0') {
		int already_online = (g_rt.bypass_when_online && ip != 0 && probe_check_online() == PROBE_RES_OK);
		if (!already_online)
			acc_apply(g_rt.active_index, 1, NULL);
	}

	if (rt_in_sleep_window())
		switchState(ID_SLEEP);
	else if (dhcpMode == 3)	  /* 认证前DHCP */
		switchState(ID_DHCP);
	else
		switchState(ID_START);	/* 开始认证 */

	pcap_fd = pcap_get_selectable_fd(hPcap);
	if (pcap_fd >= 0 && pcap_setnonblock(hPcap, 1, errbuf) == 0) {
		while (g_running) {
			struct pollfd pfd;
			int wait_ms;
			int rc;

			if (g_switch_req) {
				g_switch_req = 0;
				if (state == ID_ECHO || state == ID_WAITECHO)
					switchState(ID_DISCONNECT);
				if (policy_handle_manual_switch() == 0) {
					mystate_reset_for_reauth();
					switchState(ID_START);
				}
			}
			if (g_reauth_req) {
				g_reauth_req = 0;
				mh_log(MH_LOG_INFO, "收到热重连/接口变更信号 (SIGUSR1)，刷新网卡并重新认证");
				reopenPcap();
				policy_reset_backoff();
				mystate_reset_for_reauth();
				if (rt_in_sleep_window())
					switchState(ID_SLEEP);
				else if (dhcpMode == 3 && ip == 0)
					switchState(ID_DHCP);
				else
					switchState(ID_START);
			}

			pcap_fd = hPcap ? pcap_get_selectable_fd(hPcap) : -1;
			if (pcap_fd < 0) {
				sleep(1);
				if (reopenPcap() == -1)
					continue;
				pcap_fd = pcap_get_selectable_fd(hPcap);
				if (pcap_fd < 0)
					continue;
			}

			wait_ms = mystate_next_timeout_ms();
			if (wait_ms > 1000)
				wait_ms = 1000;
			pfd.fd = pcap_fd;
			pfd.events = POLLIN;
			pfd.revents = 0;

			rc = poll(&pfd, 1, wait_ms);
			if (rc < 0) {
				if (errno == EINTR)
					continue;
				mh_log(MH_LOG_ERR, "poll 监听网卡失败: %s", strerror(errno));
				break;
			}
			if (!g_running)
				break;
			if (rc > 0 && (pfd.revents & POLLIN)) {
				int disp = pcap_dispatch(hPcap, -1, pcap_handle, NULL);
				if (disp == -1) {
					mh_log(MH_LOG_ERR, "捕获数据包失败: %s，尝试重新打开网卡", pcap_geterr(hPcap));
					if (reopenPcap() == -1)
						break;
				}
			}
			if (mystate_on_timer() == -1) {
				mh_log(MH_LOG_WARN, "发送数据包失败，尝试重新打开网卡");
				if (reopenPcap() == -1)
					break;
				restart();
			}
		}
		if (!g_running)
			exit(EXIT_SUCCESS);
	} else {
		if (-1 == pcap_loop(hPcap, -1, pcap_handle, NULL)) {
			mh_log(MH_LOG_ERR, "捕获数据包失败，请检查网络连接");
		}
	}
	exit(EXIT_FAILURE);
}

static void exit_handle(void)
{
	if (state != ID_DISCONNECT && state != ID_BYPASS && state != ID_SLEEP)
		switchState(ID_DISCONNECT);
	policy_publish_state(ID_DISCONNECT);
	if (hPcap != NULL)
		pcap_close(hPcap);
	if (fillBuf != NULL)
		free(fillBuf);
	if (lockfd > -1)
		close(lockfd);
#ifndef NO_NOTIFY
	free_libnotify();
#endif
#ifndef NO_DYLOAD
	free_libpcap();
#endif
	mh_log(MH_LOG_INFO, "认证已退出");
	mh_log_close();
}

static void sig_handle(int sig)
{
	if (sig == SIGUSR1)
		g_reauth_req = 1;
	else if (sig == SIGUSR2)
		g_switch_req = 1;
	else
		g_running = 0;
}

static void pcap_handle(u_char *user, const struct pcap_pkthdr *h, const u_char *buf)
{
	(void)user;
#ifndef NO_ARP
	if (buf[0x0c]==0x88 && buf[0x0d]==0x8e) {
#endif
		if (state == ID_SLEEP)
			return;
		if (memcmp(destMAC, buf+6, 6)!=0 && startMode>2)	/* 服务器MAC地址不符 */
			return;
		capBuf = buf;
		mystate_on_eapol_rx();
		if (buf[0x0F]==0x00 && buf[0x12]==0x01 && buf[0x16]==0x01) {	/* 验证用户名 */
			if (startMode < 3) {
				memcpy(destMAC, buf+6, 6);
				mh_log(MH_LOG_INFO, "发现认证服务器 MAC: %s", formatHex(destMAC, 6));
				startMode += 3;	/* 标记为已获取 */
			}
			if (startMode==3 && memcmp(buf+0x17, "User name", 9)==0)	/* 塞尔 */
				startMode = 5;
			switchState(ID_IDENTITY);
		}
		else if (buf[0x0F]==0x00 && buf[0x12]==0x01 && buf[0x16]==0x04)	/* 验证密码 */
			switchState(ID_CHALLENGE);
		else if (buf[0x0F]==0x00 && buf[0x12]==0x03) {	/* 认证成功 */
			mh_log(MH_LOG_INFO, "认证成功!");
			if (!(startMode%3 == 2)) {
				getEchoKey(buf);
				showRuijieMsg(buf, h->caplen);
			}
			if (dhcpMode==1 || dhcpMode==2)	/* 二次认证第一次或者认证后 */
				switchState(ID_DHCP);
			else if (startMode%3 == 2)
				switchState(ID_WAITECHO);
			else
				switchState(ID_ECHO);
		}
		else if (buf[0x0F]==0x00 && buf[0x12]==0x01 && buf[0x16]==0x02)	/* 显示赛尔提示信息 */
			showCernetMsg(buf);
		else if (buf[0x0F] == 0x05)	/* (赛尔)响应在线 */
			switchState(ID_ECHO);
		else if (buf[0x0F]==0x00 && buf[0x12]==0x04) {  /* 认证失败或被踢下线 */
			if (state==ID_WAITECHO || state==ID_ECHO) {
				int delay;
				mh_log(MH_LOG_WARN, "认证掉线 (收到服务器下线包)");
				if (startMode%3 != 2)
					showRuijieMsg(buf, h->caplen);
				delay = policy_on_kicked();
				if (delay > 0)
					restart_after((unsigned)delay);
				else
					switchState(ID_START);
			}
			else if (buf[0x1b]!=0 || startMode%3==2) {
				int delay;
				mh_log(MH_LOG_ERR, "认证失败!");
				if (startMode%3 != 2)
					showRuijieMsg(buf, h->caplen);
				delay = policy_on_auth_fail();
				if (delay < 0) {
					mh_log(MH_LOG_ERR, "达到最大允许失败次数 (%u)，退出认证", maxFail);
					g_running = 0;
					return;
				}
				restart_after((unsigned)delay);
			}
			else
				switchState(ID_START);
		}
#ifndef NO_ARP
	} else if (gateMAC[0]!=0xFE && buf[0x0c]==0x08 && buf[0x0d]==0x06) {
		if (*(u_int32_t *)(buf+0x1c) == gateway) {
			if (gateMAC[0] == 0xFF) {
				char gwIp[20], gwMac[24];
				memcpy(gateMAC, buf+0x16, 6);
				snprintf(gwIp, sizeof(gwIp), "%s", formatIP(gateway));
				snprintf(gwMac, sizeof(gwMac), "%s", formatHex(gateMAC, 6));
				mh_log(MH_LOG_INFO, "网关MAC: %s", gwMac);
				net_set_static_arp(gwIp, gwMac, nic);
			} else if (buf[0x15]==0x02 && *(u_int32_t *)(buf+0x26)==rip
				&& memcmp(gateMAC, buf+0x16, 6)!=0) {
				mh_log(MH_LOG_WARN, "检测到 ARP 欺骗源: %s", formatHex(buf+0x16, 6));
			}
		}
	}
#endif
}

#ifndef MAC_OS
static char *gbk2utf(char *gbksrc, size_t gbklen)	/* GBK转UTF－8 */
#else
static char *gbk2utf(const char *gbksrc, size_t gbklen)	/* GBK转UTF－8 */
#endif
{

	static int norm_inited = 0;
	if (!norm_inited) {
		str_normalize_init();
		norm_inited = 1;
	}

	unsigned int utf8len = (unsigned int)(gbklen * 3 + 1);
	char *utf8dst = (char *)malloc(utf8len);

	memset(utf8dst,0,utf8len);
	
	char *temp=(char *)malloc(gbklen+5);
	memset(temp, 0, gbklen+5);
	memcpy(temp,gbksrc,gbklen);
	gbksrc = temp;
	gbklen = strlen(gbksrc);

	gbk_to_utf8(gbksrc, (unsigned int)gbklen, &utf8dst, &utf8len);

	free(temp);

	return utf8dst;
}

static void showRuijieMsg(const u_char *buf, unsigned bufLen)
{
	char *serverMsg;
	int length = buf[0x1b];
	if (length > 0)
	{
		for (serverMsg=(char *)(buf+0x1c); *serverMsg=='\r'||*serverMsg=='\n'; serverMsg++,length--);	/* 跳过开头的换行符 */
		if (strlen(serverMsg) < length)
			length = strlen(serverMsg);
		if (length>0 && (serverMsg=gbk2utf(serverMsg, length))!=NULL)
		{
			mh_log(MH_LOG_INFO, "系统提示: %s", serverMsg);
			policy_record_server_msg(serverMsg, 0);
#ifndef NO_NOTIFY
			if (showNotify)
				show_notify("MentoHUST - 系统提示", serverMsg);
#endif
			free(serverMsg);
		}
	}
	if ((length=0x1c+buf[0x1b]+0x69+39) < bufLen)
	{
		serverMsg=(char *)(buf+length);
		if (buf[length-1]-2 > bufLen-length)
			length = bufLen - length;
		else
			length = buf[length-1]-2;
		for (; *serverMsg=='\r'||*serverMsg=='\n'; serverMsg++,length--);
		if (length>0 && (serverMsg=gbk2utf(serverMsg, length))!=NULL)
		{
			mh_log(MH_LOG_INFO, "计费提示: %s", serverMsg);
			policy_record_server_msg(serverMsg, 1);
#ifndef NO_NOTIFY
			if (showNotify)
				show_notify("MentoHUST - 计费提示", serverMsg);
#endif
			free(serverMsg);
		}
	}
	fflush(stdout);
}

static void showCernetMsg(const u_char *buf)
{
	char *serverMsg = (char *)(buf+0x17);
	int length = ntohs(*(u_int16_t *)(buf+0x14)) - 5;
	if (strlen(serverMsg) < length)
		length = strlen(serverMsg);
	if (length>0 && (serverMsg=gbk2utf(serverMsg, length))!=NULL)
	{
		mh_log(MH_LOG_INFO, "系统提示: %s", serverMsg);
		policy_record_server_msg(serverMsg, 0);
#ifndef NO_NOTIFY
			if (showNotify)
				show_notify("MentoHUST - 系统提示", serverMsg);
#endif
		free(serverMsg);
	}
	fflush(stdout);
}
