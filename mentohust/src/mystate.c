/* -*- Mode: C; tab-width: 4; -*- */
/*
* Copyright (C) 2009, HustMoon Studio
*
* 文件名称：mystate.c
* 摘	要：改变认证状态
* 作	者：HustMoon@BYHH
* 邮	箱：www.ehust@gmail.com
*/
#define _GNU_SOURCE
#include "mystate.h"
#include "runtime_cfg.h"
#include "account_pool.h"
#include "probe.h"
#include "qos_monitor.h"
#include "link_health.h"
#include "policy.h"
#include "net_ops.h"
#include "telemetry.h"
#include "myfunc.h"
#include "mylog.h"
#include "dlfunc.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>

#define MAX_SEND_COUNT		3	/* 最大超时次数 */

volatile int state = ID_DISCONNECT;	/* 认证状态 */
const u_char *capBuf = NULL;	/* 抓到的包 */
static u_char sendPacket[0x3E8];	/* 用来发送的包 */
static int sendCount = 0;	/* 同一阶段发包计数 */
static int probeFailCount = 0;	/* 外网连通性探测连续失败计数 */
static int startTimeoutRounds = 0;	/* 连续未收到802.1X响应的认证轮次 */
static int sawEapolThisRound = 0;	/* 本轮是否收到过合法EAPOL响应 */
static unsigned long long lastProbeMs = 0;	/* 上次连通性探测时间(ms) */
static unsigned long long lastStateWriteMs = 0;	/* 上次状态刷新时间(ms) */
static unsigned long long timerDeadlineMs = 0;	/* 下次定时触发时间(ms) */
static unsigned long long timerPeriodMs = 0;	/* 定时器周期(ms) */

extern const u_char STANDARD_ADDR[];
extern char userName[];
extern char nic[];
extern u_int32_t ip;
extern unsigned startMode;
extern unsigned dhcpMode;
extern u_char localMAC[], destMAC[];
extern unsigned timeout;
extern unsigned echoInterval;
extern unsigned restartWait;
extern char dhcpScript[];
extern pcap_t *hPcap;
extern u_char *fillBuf;
extern unsigned fillSize;
extern u_int32_t pingHost;
#ifndef NO_ARP
extern u_int32_t rip, gateway;
extern u_char gateMAC[];
static void sendArpPacket();	/* ARP监视 */
#endif

static void setTimer(unsigned interval);	/* 设置定时器 */
static int renewIP();	/* 更新IP */
static void fillEtherAddr(u_int32_t protocol);  /* 填充MAC地址和协议 */
static int sendStartPacket();	 /* 发送Start包 */
static int sendIdentityPacket();	/* 发送Identity包 */
static int sendChallengePacket();   /* 发送Md5 Challenge包 */
static int sendEchoPacket();	/* 发送心跳包 */
static int sendLogoffPacket();  /* 发送退出包 */
static int waitEchoPacket();	/* 等候响应包 */
static int handleBypassTick();	/* 免认证直通待机检查 */
static int handleSleepTick();	/* 定时休眠检查 */

static unsigned long long now_ms(void)
{
	return rt_mono_ms();
}

void mystate_reset_for_reauth(void)
{
	startTimeoutRounds = 0;
	sawEapolThisRound = 0;
	probeFailCount = 0;
}

void mystate_on_eapol_rx(void)
{
	sawEapolThisRound = 1;
	startTimeoutRounds = 0;
}

static void setTimer(unsigned interval) /* 设置定时器 */
{
	if (interval == 0) {
		timerPeriodMs = 0;
		timerDeadlineMs = 0;
	} else {
		timerPeriodMs = (unsigned long long)interval * 1000ULL;
		timerDeadlineMs = now_ms() + timerPeriodMs;
	}
}

int mystate_next_timeout_ms(void)
{
	unsigned long long now;
	if (timerDeadlineMs == 0)
		return 1000;
	now = now_ms();
	if (now >= timerDeadlineMs)
		return 0;
	return (int)(timerDeadlineMs - now);
}

int mystate_on_timer(void)
{
	unsigned long long now;
	if (timerDeadlineMs == 0)
		return 0;
	now = now_ms();
	if (now < timerDeadlineMs)
		return 0;
	if (timerPeriodMs > 0)
		timerDeadlineMs = now + timerPeriodMs;
	else
		timerDeadlineMs = 0;
	return switchState(state);
}

int switchState(int type)
{
	if (state == type) /* 跟上次是同一状态？ */
		sendCount++;
	else
	{
		state = type;
		sendCount = 0;
		if (type != ID_ECHO && type != ID_BYPASS)
			probeFailCount = 0;
		policy_publish_state(type);
	}
	if (type == ID_START && sendCount == 1 && !sawEapolThisRound && g_rt.bypass_when_online && ip != 0)
	{
		if (probe_check_online() == PROBE_RES_OK) {
			mh_log(MH_LOG_INFO, "未发现 802.1X 服务器且外网已连通，进入免认证直通待机模式");
			return switchState(ID_BYPASS);
		}
	}
	if (sendCount>=MAX_SEND_COUNT && type!=ID_ECHO && type!=ID_BYPASS && type!=ID_SLEEP)  /* 超时太多次？ */
	{
		switch (type)
		{
		case ID_START:
			if (!sawEapolThisRound) {
				startTimeoutRounds++;
				if (g_rt.bypass_when_online && ip != 0 && probe_check_online() == PROBE_RES_OK) {
					mh_log(MH_LOG_INFO, "未发现 802.1X 服务器且外网已连通，进入免认证直通待机模式");
					return switchState(ID_BYPASS);
				}
				if (policy_should_soft_reset(startTimeoutRounds)) {
					int r = policy_try_soft_reset();
					startTimeoutRounds = 0;
					if (r == 1)
						return switchState(ID_BYPASS);
					return restart_after(3);
				}
			}
			mh_log(MH_LOG_WARN, "寻找认证服务器超时，准备退避重试");
			break;
		case ID_IDENTITY:
			mh_log(MH_LOG_WARN, "发送用户名超时，准备重试");
			break;
		case ID_CHALLENGE:
			mh_log(MH_LOG_WARN, "发送密码超时，准备重试");
			break;
		case ID_WAITECHO:
			mh_log(MH_LOG_WARN, "等候赛尔响应包超时，转为自行响应");
			return switchState(ID_ECHO);
		}
		return restart();
	}
	switch (type)
	{
	case ID_DHCP:
		return renewIP();
	case ID_START:
		return sendStartPacket();
	case ID_IDENTITY:
		return sendIdentityPacket();
	case ID_CHALLENGE:
		return sendChallengePacket();
	case ID_WAITECHO:	/* 塞尔的就不ping了，不好计时 */
		return waitEchoPacket();
	case ID_BYPASS:
		return handleBypassTick();
	case ID_SLEEP:
		return handleSleepTick();
	case ID_ECHO:
		if (rt_in_sleep_window()) {
			mh_log(MH_LOG_INFO, "已进入定时休眠窗口 (%s)，优雅下线并休眠", g_rt.sleep_window);
			sendLogoffPacket();
			return switchState(ID_SLEEP);
		}
		if (sendCount > 0 && rt_check_daily_reauth()) {
			mh_log(MH_LOG_INFO, "触发每日定时刷新认证 (%s)", g_rt.daily_reauth);
			return switchState(ID_START);
		}
		if (sendCount > 0 && acc_needs_schedule_rotation()) {
			sendLogoffPacket();
			if (policy_check_schedule_rotation())
				return switchState(ID_START);
		}
		if (sendCount > 0 && (now_ms() - lastProbeMs) >= (unsigned long long)g_rt.probe_interval * 1000ULL) {
			int pres;
			ProbeSnapshot ps;
			LinkHealth lh;
			lastProbeMs = now_ms();
			if (link_health_poll(nic, &lh))
				policy_on_link_warning(lh.warning);
			pres = probe_check_online();
			probe_get_snapshot(&ps);
			qos_record_sample(pres == PROBE_RES_OK, ps.last_rtt_ms);
			if (pres != PROBE_RES_OK) {
				probeFailCount++;
				mh_log(MH_LOG_WARN, "外网连通性探测失败 (%d/%u, %s)",
					probeFailCount, g_rt.probe_fail_threshold, ps.last_target);
				telemetry_append_metric("probe_fail", ps.last_target, ps.last_rtt_ms);
				policy_publish_state(ID_ECHO);
				if (pres == PROBE_RES_PORTAL || (unsigned)probeFailCount >= g_rt.probe_fail_threshold) {
					mh_log(MH_LOG_ERR, "外网探测异常 (%s)，判定为静默掉线，主动重启认证",
						pres == PROBE_RES_PORTAL ? "Captive Portal 劫持" : "连续探测失败");
					probeFailCount = 0;
					policy_on_offline(pres == PROBE_RES_PORTAL ? "captive_portal" : "probe_timeout");
					return switchState(ID_START);
				}
			} else {
				if (probeFailCount > 0)
					mh_log(MH_LOG_INFO, "外网连通性探测已恢复 (%s, %dms)", ps.last_target, ps.last_rtt_ms);
				probeFailCount = 0;
				telemetry_append_metric("probe_ok", ps.last_target, ps.last_rtt_ms);
				if (qos_is_degraded() && acc_pick_next(g_rt.active_index) >= 0) {
					sendLogoffPacket();
					if (policy_on_qos_degraded())
						return switchState(ID_START);
				}
				policy_publish_state(ID_ECHO);
			}
		} else if ((now_ms() - lastStateWriteMs) >= 15000ULL) {
			lastStateWriteMs = now_ms();
			policy_publish_state(ID_ECHO);
		}
#ifndef NO_ARP
		if (gateMAC[0] != 0xFE)
			sendArpPacket();
#endif
		return sendEchoPacket();
	case ID_DISCONNECT:
		return sendLogoffPacket();
	}
	return 0;
}

int restart_after(unsigned wait_sec)
{
	if (startMode >= 3)	/* 标记服务器地址为未获取 */
		startMode -= 3;
	state = ID_START;
	sendCount = -1;
	sawEapolThisRound = 0;
	if (wait_sec == 0)
		wait_sec = 1;
	mh_log(MH_LOG_INFO, "%u 秒后重新发起认证", wait_sec);
	setTimer(wait_sec);
	policy_publish_state(ID_START);
	return 0;
}

int restart()
{
	return restart_after(policy_next_backoff_wait(restartWait));
}

static int renewIP()
{
	setTimer(0);	/* 取消定时器 */
	if (strcmp(dhcpScript, "udhcpc") == 0 || strncmp(dhcpScript, "udhcpc ", 7) == 0 || strcmp(dhcpScript, "dhclient") == 0) {
		if (fillHeader() != -1 && ip != 0) {
			mh_log(MH_LOG_INFO, "网卡 %s 已有IP %s (由 netifd 管理)，跳过外部 DHCP", nic, formatIP(ip));
		} else {
			int i;
			mh_log(MH_LOG_INFO, "网卡 %s 暂无IP，调用动态 ubus renew 并等待...", nic);
			net_renew_dhcp(nic);
			for (i = 0; i < 10; i++) {
				sleep(1);
				if (fillHeader() != -1 && ip != 0) {
					mh_log(MH_LOG_INFO, "网卡 %s 已获取IP %s", nic, formatIP(ip));
					break;
				}
			}
			if (ip == 0)
				mh_log(MH_LOG_WARN, "等待网卡 %s 获取IP超时，继续尝试认证流程", nic);
		}
	} else {
		mh_log(MH_LOG_INFO, "执行自定义 DHCP 脚本 (%s)...", dhcpScript);
		if (system(dhcpScript) != 0)
			mh_log(MH_LOG_WARN, "DHCP 脚本执行返回非零状态，继续使用当前网卡配置");
		else
			mh_log(MH_LOG_INFO, "DHCP 获取IP操作结束");
		if (fillHeader() == -1)
			exit(EXIT_FAILURE);
	}
	dhcpMode += 3; /* 标记为已获取，123变为456，5不需再认证*/
	if (dhcpMode == 5)
		return switchState(ID_ECHO);
	return switchState(ID_START);
}

static void fillEtherAddr(u_int32_t protocol)
{
	memset(sendPacket, 0, 0x3E8);
	memcpy(sendPacket, destMAC, 6);
	memcpy(sendPacket+0x06, localMAC, 6);
	*(u_int32_t *)(sendPacket+0x0C) = htonl(protocol);
}

static int sendStartPacket()
{
	if (sendCount == 0 && rt_in_sleep_window()) {
		mh_log(MH_LOG_INFO, "当前处于定时休眠窗口 (%s)，暂停认证", g_rt.sleep_window);
		return switchState(ID_SLEEP);
	}
	if (startMode%3 == 2)	/* 赛尔 */
	{
		if (sendCount == 0)
		{
			sawEapolThisRound = 0;
			mh_log(MH_LOG_INFO, "寻找认证服务器...");
			memcpy(sendPacket, STANDARD_ADDR, 6);
			memcpy(sendPacket+0x06, localMAC, 6);
			*(u_int32_t *)(sendPacket+0x0C) = htonl(0x888E0101);
			*(u_int16_t *)(sendPacket+0x10) = 0;
			memset(sendPacket+0x12, 0xa5, 42);
			setTimer(timeout);
		}
		return pcap_sendpacket(hPcap, sendPacket, 60);
	}
	if (sendCount == 0)
	{
		sawEapolThisRound = 0;
		if (fillHeader() == -1 || (ip == 0 && dhcpMode != 2)) {
			mh_log(MH_LOG_WARN, "网卡 %s 尚未获取到有效IP，等待重试", nic);
			return restart();
		}
		mh_log(MH_LOG_INFO, "寻找认证服务器...");
		fillStartPacket();
		fillEtherAddr(0x888E0101);
		memcpy(sendPacket+0x12, fillBuf, fillSize);
		setTimer(timeout);
	}
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int sendIdentityPacket()
{
	int nameLen = strlen(userName);
	if (startMode%3 == 2)	/* 赛尔 */
	{
		if (sendCount == 0)
		{
			mh_log(MH_LOG_INFO, "发送用户名...");
			*(u_int16_t *)(sendPacket+0x0E) = htons(0x0100);
			*(u_int16_t *)(sendPacket+0x10) = *(u_int16_t *)(sendPacket+0x14) = htons(nameLen+30);
			sendPacket[0x12] = 0x02;
			sendPacket[0x16] = 0x01;
			sendPacket[0x17] = 0x01;
			fillCernetAddr(sendPacket);
			memcpy(sendPacket+0x28, "03.02.05", 8);
			memcpy(sendPacket+0x30, userName, nameLen);
			setTimer(timeout);
		}
		sendPacket[0x13] = capBuf[0x13];
		return pcap_sendpacket(hPcap, sendPacket, nameLen+48);
	}
	if (sendCount == 0)
	{
		mh_log(MH_LOG_INFO, "发送用户名...");
		fillEtherAddr(0x888E0100);
		nameLen = strlen(userName);
		*(u_int16_t *)(sendPacket+0x14) = *(u_int16_t *)(sendPacket+0x10) = htons(nameLen+5);
		sendPacket[0x12] = 0x02;
		sendPacket[0x13] = capBuf[0x13];
		sendPacket[0x16] = 0x01;
		memcpy(sendPacket+0x17, userName, nameLen);
		memcpy(sendPacket+0x17+nameLen, fillBuf, fillSize);
		setTimer(timeout);
	}
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int sendChallengePacket()
{
	int nameLen = strlen(userName);
	if (startMode%3 == 2)	/* 赛尔 */
	{
		if (sendCount == 0)
		{
			mh_log(MH_LOG_INFO, "发送密码...");
			*(u_int16_t *)(sendPacket+0x0E) = htons(0x0100);
			*(u_int16_t *)(sendPacket+0x10) = *(u_int16_t *)(sendPacket+0x14) = htons(nameLen+22);
			sendPacket[0x12] = 0x02;
			sendPacket[0x13] = capBuf[0x13];
			sendPacket[0x16] = 0x04;
			sendPacket[0x17] = 16;
			memcpy(sendPacket+0x18, checkPass(capBuf[0x13], capBuf+0x18, capBuf[0x17]), 16);
			memcpy(sendPacket+0x28, userName, nameLen);
			setTimer(timeout);
		}
		return pcap_sendpacket(hPcap, sendPacket, nameLen+40);
	}
	if (sendCount == 0)
	{
		mh_log(MH_LOG_INFO, "发送密码...");
		fillMd5Packet(capBuf+0x18);
		fillEtherAddr(0x888E0100);
		*(u_int16_t *)(sendPacket+0x14) = *(u_int16_t *)(sendPacket+0x10) = htons(nameLen+22);
		sendPacket[0x12] = 0x02;
		sendPacket[0x13] = capBuf[0x13];
		sendPacket[0x16] = 0x04;
		sendPacket[0x17] = 16;
		memcpy(sendPacket+0x18, checkPass(capBuf[0x13], capBuf+0x18, capBuf[0x17]), 16);
		memcpy(sendPacket+0x28, userName, nameLen);
		memcpy(sendPacket+0x28+nameLen, fillBuf, fillSize);
		setTimer(timeout);
	}
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int sendEchoPacket()
{
	if (startMode%3 == 2)	/* 赛尔 */
	{
		*(u_int16_t *)(sendPacket+0x0E) = htons(0x0106);
		*(u_int16_t *)(sendPacket+0x10) = 0;
		memset(sendPacket+0x12, 0xa5, 42);
		switchState(ID_WAITECHO);	/* 继续等待 */
		return pcap_sendpacket(hPcap, sendPacket, 60);
	}
	if (sendCount == 0)
	{
		u_char echo[] =
		{
			0x00,0x1E,0xFF,0xFF,0x37,0x77,0x7F,0x9F,0xFF,0xFF,0xD9,0x13,0xFF,0xFF,0x37,0x77,
			0x7F,0x9F,0xFF,0xFF,0xF7,0x2B,0xFF,0xFF,0x37,0x77,0x7F,0x3F,0xFF
		};
		mh_log(MH_LOG_INFO, "进入在线保活阶段 (心跳间隔 %us)...", echoInterval);
		lastProbeMs = now_ms();
		lastStateWriteMs = now_ms();
		startTimeoutRounds = 0;
		policy_on_auth_success();
		fillEtherAddr(0x888E01BF);
		memcpy(sendPacket+0x10, echo, sizeof(echo));
		setTimer(echoInterval);
	}
	fillEchoPacket(sendPacket);
	return pcap_sendpacket(hPcap, sendPacket, 0x2D);
}

static int handleBypassTick()
{
	if (sendCount == 0) {
		startTimeoutRounds = 0;
		probeFailCount = 0;
		lastProbeMs = now_ms();
		policy_on_bypass_enter();
		setTimer(g_rt.probe_interval);
		return 0;
	}
	{
		int pres = probe_check_online();
		lastProbeMs = now_ms();
		if (pres == PROBE_RES_OK) {
			probeFailCount = 0;
			policy_publish_state(ID_BYPASS);
			return 0;
		}
		probeFailCount++;
		if (pres == PROBE_RES_PORTAL || (unsigned)probeFailCount >= g_rt.probe_fail_threshold) {
			mh_log(MH_LOG_INFO, "免认证待机探测中断，退出直通待机并启动 802.1X 认证");
			probeFailCount = 0;
			return switchState(ID_START);
		}
		policy_publish_state(ID_BYPASS);
		return 0;
	}
}

static int handleSleepTick()
{
	if (sendCount == 0) {
		policy_on_sleep_enter();
		setTimer(30);
		return 0;
	}
	if (!rt_in_sleep_window()) {
		mh_log(MH_LOG_INFO, "定时休眠窗口结束，自动唤醒发起认证");
		policy_on_wake();
		if (dhcpMode == 3)
			return switchState(ID_DHCP);
		return switchState(ID_START);
	}
	policy_publish_state(ID_SLEEP);
	return 0;
}

static int sendLogoffPacket()
{
	setTimer(0);	/* 取消定时器 */
	if (startMode%3 == 2)	/* 赛尔 */
	{
		*(u_int16_t *)(sendPacket+0x0E) = htons(0x0102);
		*(u_int16_t *)(sendPacket+0x10) = 0;
		memset(sendPacket+0x12, 0xa5, 42);
		return pcap_sendpacket(hPcap, sendPacket, 60);
	}
	fillStartPacket();	/* 锐捷的退出包与Start包类似，不过其实不这样也是没问题的 */
	fillEtherAddr(0x888E0102);
	memcpy(sendPacket+0x12, fillBuf, fillSize);
	return pcap_sendpacket(hPcap, sendPacket, 0x3E8);
}

static int waitEchoPacket()
{
	if (sendCount == 0)
		setTimer(echoInterval);
	return 0;
}

#ifndef NO_ARP
static void sendArpPacket()
{
	u_char arpPacket[0x3C] = {
		0xff,0xff,0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x06,0x00,0x01,
		0x08,0x00,0x06,0x04,0x00};

	if (gateMAC[0] != 0xFF) {
		memcpy(arpPacket, gateMAC, 6);
		memcpy(arpPacket+0x06, localMAC, 6);
		arpPacket[0x15]=0x02;
		memcpy(arpPacket+0x16, localMAC, 6);
		memcpy(arpPacket+0x1c, &rip, 4);
		memcpy(arpPacket+0x20, gateMAC, 6);
		memcpy(arpPacket+0x26, &gateway, 4);
		pcap_sendpacket(hPcap, arpPacket, 0x3C);
	}
	memset(arpPacket, 0xFF, 6);
	memcpy(arpPacket+0x06, localMAC, 6);
	arpPacket[0x15]=0x01;
	memcpy(arpPacket+0x16, localMAC, 6);
	memcpy(arpPacket+0x1c, &rip, 4);
	memset(arpPacket+0x20, 0, 6);
	memcpy(arpPacket+0x26, &gateway, 4);
	pcap_sendpacket(hPcap, arpPacket, 0x2A);
}
#endif
