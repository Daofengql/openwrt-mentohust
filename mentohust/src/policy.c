#define _GNU_SOURCE
#include "policy.h"
#include "runtime_cfg.h"
#include "account_pool.h"
#include "probe.h"
#include "qos_monitor.h"
#include "link_health.h"
#include "net_ops.h"
#include "telemetry.h"
#include "mystate.h"
#include "myfunc.h"
#include "mylog.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

extern char nic[];
extern u_int32_t ip;
extern unsigned restartWait, maxFail;

static time_t g_online_since = 0;
static unsigned g_reauth_count = 0;
static unsigned g_switch_count = 0;
static unsigned g_soft_reset_count = 0;
static unsigned g_consec_backoff = 0;
static unsigned g_cur_backoff_sec = 0;
static unsigned long long g_last_soft_reset_ms = 0;
static unsigned long long g_last_auth_ok_ms = 0;
static unsigned g_rapid_kick_count = 0;

static char g_last_server_msg[ERR_MSG_LEN] = "";
static char g_last_billing_msg[ERR_MSG_LEN] = "";
static int g_last_error_class = ERR_CLS_NONE;
static u_int32_t g_last_online_ip = 0;
static char g_prev_ip_str[20] = "";
static int g_ip_changed = 0;

static void build_tctx(TelemetryContext *c)
{
	c->online_since = g_online_since;
	c->reauth_count = g_reauth_count;
	c->switch_count = g_switch_count;
	c->soft_reset_count = g_soft_reset_count;
	c->backoff_sec = g_cur_backoff_sec;
	c->prev_ip = g_prev_ip_str;
	c->ip_changed = g_ip_changed;
	c->last_server_msg = g_last_server_msg;
	c->last_billing_msg = g_last_billing_msg;
	c->last_error_class = policy_error_class_name(g_last_error_class);
}

void policy_publish_state(int cur_state)
{
	TelemetryContext c;
	build_tctx(&c);
	telemetry_write_state(cur_state, &c);
}

static void fire_hook(const char *ev, const char *reason)
{
	TelemetryContext c;
	build_tctx(&c);
	telemetry_fire_hook(ev, reason, &c);
}

int policy_classify_msg(const char *m)
{
	if (!m || !m[0])
		return ERR_CLS_NONE;
	if (strstr(m, "已在别处") || strstr(m, "重复登录") || strstr(m, "同时在线") ||
	    strstr(m, "在线数") || strstr(m, "被迫下线") || strstr(m, "被踢") ||
	    strstr(m, "异地") || strcasestr(m, "already online") || strcasestr(m, "max online"))
		return ERR_CLS_KICKED;
	if (strstr(m, "欠费") || strstr(m, "余额不足") || strstr(m, "停机") ||
	    strstr(m, "费用") || strstr(m, "流量用完") || strstr(m, "无可用套餐") ||
	    strcasestr(m, "arrears") || strcasestr(m, "insufficient"))
		return ERR_CLS_BALANCE;
	if (strstr(m, "密码错") || strstr(m, "密码不正确") || strstr(m, "用户不存在") ||
	    strstr(m, "账号不存在") || strstr(m, "无效用户") || strstr(m, "认证失败") ||
	    strcasestr(m, "wrong password") || strcasestr(m, "invalid user"))
		return ERR_CLS_AUTH_CRED;
	if (strcasestr(m, "mac") || strstr(m, "物理地址") || strstr(m, "绑定错误") || strstr(m, "未绑定"))
		return ERR_CLS_MAC_BIND;
	if (strstr(m, "时间段") || strstr(m, "时段") || strstr(m, "禁止上网") ||
	    strstr(m, "非上网") || strstr(m, "断网"))
		return ERR_CLS_OFF_HOURS;
	if (strstr(m, "锁定") || strstr(m, "冻结") || strstr(m, "黑名单") || strstr(m, "禁用"))
		return ERR_CLS_LOCKED;
	return ERR_CLS_OTHER;
}

const char *policy_error_class_name(int cls)
{
	switch (cls) {
	case ERR_CLS_KICKED:    return "kicked";
	case ERR_CLS_AUTH_CRED: return "auth_cred";
	case ERR_CLS_BALANCE:   return "balance";
	case ERR_CLS_MAC_BIND:  return "mac_bind";
	case ERR_CLS_OFF_HOURS: return "off_hours";
	case ERR_CLS_LOCKED:    return "locked";
	case ERR_CLS_OTHER:     return "other";
	default:                return "none";
	}
}

void policy_record_server_msg(const char *msg, int is_billing)
{
	char clean[ERR_MSG_LEN];
	size_t i, j = 0;
	if (!msg)
		return;
	for (i = 0; msg[i] && j < sizeof(clean) - 1; i++) {
		unsigned char c = (unsigned char)msg[i];
		if (c == '\r' || c == '\n' || c == '\t')
			clean[j++] = ' ';
		else if (c >= 0x20)
			clean[j++] = (char)c;
	}
	clean[j] = '\0';
	rt_trim(clean);
	if (!clean[0])
		return;

	if (is_billing) {
		snprintf(g_last_billing_msg, sizeof(g_last_billing_msg), "%s", clean);
	} else {
		snprintf(g_last_server_msg, sizeof(g_last_server_msg), "%s", clean);
		g_last_error_class = policy_classify_msg(clean);
	}
}

void policy_reset_backoff(void)
{
	g_consec_backoff = 0;
	g_cur_backoff_sec = 0;
}

unsigned policy_next_backoff_wait(unsigned base_wait)
{
	unsigned wait_sec = base_wait > 0 ? base_wait : 15;
	if (!g_rt.backoff_enable) {
		g_cur_backoff_sec = wait_sec;
		return wait_sec;
	}
	if (g_consec_backoff > 0) {
		unsigned shift = g_consec_backoff > 5 ? 5 : g_consec_backoff;
		unsigned mult = 1U << shift;
		wait_sec = (wait_sec > g_rt.backoff_max / mult) ? g_rt.backoff_max : wait_sec * mult;
	}
	if (wait_sec > g_rt.backoff_max)
		wait_sec = g_rt.backoff_max;
	g_consec_backoff++;
	g_cur_backoff_sec = wait_sec;
	return wait_sec;
}

void policy_on_auth_success(void)
{
	unsigned long long now = rt_mono_ms();
	ProbeSnapshot ps;

	if (g_last_online_ip != 0 && ip != 0 && g_last_online_ip != ip) {
		rt_copy_str(g_prev_ip_str, sizeof(g_prev_ip_str), formatIP(g_last_online_ip));
		g_ip_changed = 1;
	} else {
		g_prev_ip_str[0] = '\0';
		g_ip_changed = 0;
	}
	if (ip != 0)
		g_last_online_ip = ip;

	g_online_since = time(NULL);
	if (g_last_auth_ok_ms != 0 && (now - g_last_auth_ok_ms) > 120000ULL)
		g_rapid_kick_count = 0;
	g_last_auth_ok_ms = now;
	g_last_error_class = ERR_CLS_NONE;
	policy_reset_backoff();
	qos_reset();
	link_health_poll(nic, NULL);

	if (g_rt.active_index >= 0 && g_rt.active_index < g_rt.account_count) {
		MhAccount *a = &g_rt.accounts[g_rt.active_index];
		a->status = ACC_ST_ACTIVE;
		a->fail_count = 0;
		a->success_count++;
		a->last_error[0] = '\0';
	}
	probe_get_snapshot(&ps);
	policy_publish_state(ID_ECHO);
	telemetry_append_metric("auth_ok", g_last_server_msg, ps.last_rtt_ms);
	fire_hook("auth_success", g_last_server_msg[0] ? g_last_server_msg : "authenticated");
}

void policy_on_bypass_enter(void)
{
	ProbeSnapshot ps;
	g_online_since = time(NULL);
	g_last_error_class = ERR_CLS_NONE;
	policy_reset_backoff();
	qos_reset();
	link_health_poll(nic, NULL);
	probe_get_snapshot(&ps);
	policy_publish_state(ID_BYPASS);
	telemetry_append_metric("bypass", ps.last_target, ps.last_rtt_ms);
	fire_hook("bypass", "network online without 802.1X");
}

void policy_on_sleep_enter(void)
{
	g_online_since = 0;
	policy_publish_state(ID_SLEEP);
	telemetry_append_metric("sleep", g_rt.sleep_window, -1);
	fire_hook("sleep", g_rt.sleep_window);
}

void policy_on_wake(void)
{
	policy_reset_backoff();
	acc_clear_cooldowns();
	telemetry_append_metric("wake", g_rt.sleep_window, -1);
	fire_hook("wake", "sleep window ended");
}

void policy_on_offline(const char *reason)
{
	ProbeSnapshot ps;
	g_online_since = 0;
	g_reauth_count++;
	probe_get_snapshot(&ps);
	telemetry_append_metric("offline", reason ? reason : "unknown", ps.last_rtt_ms);
	fire_hook("offline", reason ? reason : "offline");
	policy_publish_state(ID_START);
}

int policy_on_kicked(void)
{
	unsigned long long now = rt_mono_ms();
	MhAccount *cur = (g_rt.active_index >= 0) ? &g_rt.accounts[g_rt.active_index] : NULL;

	g_online_since = 0;
	g_reauth_count++;
	g_rapid_kick_count = (g_last_auth_ok_ms != 0 && (now - g_last_auth_ok_ms) < 90000ULL)
		? g_rapid_kick_count + 1 : 1;

	if (g_last_error_class == ERR_CLS_NONE)
		g_last_error_class = ERR_CLS_KICKED;

	telemetry_append_metric("kicked", g_last_server_msg[0] ? g_last_server_msg : "server_logoff", -1);
	fire_hook("kicked", g_last_server_msg[0] ? g_last_server_msg : "kicked by server");

	if (g_rt.kick_policy == KICK_POLICY_SWITCH && g_rt.account_count > 1 && cur) {
		int next_idx;
		cur->status = ACC_ST_COOLDOWN;
		cur->cooldown_until_ms = now + (unsigned long long)g_rt.kick_cooldown * 1000ULL;
		snprintf(cur->last_error, sizeof(cur->last_error), "%s",
			g_last_server_msg[0] ? g_last_server_msg : "被顶号/踢下线");
		next_idx = acc_pick_next(g_rt.active_index);
		if (next_idx >= 0) {
			mh_log(MH_LOG_WARN, "账号 [%s] 疑似被顶号，冷却 %us 并切换至 [%s]",
				cur->label, g_rt.kick_cooldown, g_rt.accounts[next_idx].label);
			acc_apply(next_idx, 1, &g_switch_count);
			fire_hook("account_switch", g_rt.accounts[next_idx].label);
			policy_publish_state(ID_START);
			return 0;
		}
		mh_log(MH_LOG_WARN, "账号 [%s] 被顶号且无其他可用备用账号，退让等待 %us 后重连",
			cur->label, g_rt.kick_cooldown);
		policy_publish_state(ID_START);
		return (int)g_rt.kick_cooldown;
	}

	if (g_rt.kick_policy == KICK_POLICY_COOLDOWN || g_rapid_kick_count >= 3) {
		if (cur) {
			snprintf(cur->last_error, sizeof(cur->last_error), "%s",
				g_last_server_msg[0] ? g_last_server_msg : "高频被踢，冷却退让中");
		}
		mh_log(MH_LOG_WARN, "触发防互踢退让策略 (连续踢线 %u 次)，暂停 %us 后再尝试",
			g_rapid_kick_count, g_rt.kick_cooldown);
		policy_publish_state(ID_START);
		return (int)g_rt.kick_cooldown;
	}

	policy_publish_state(ID_START);
	return 0;
}

int policy_on_auth_fail(void)
{
	unsigned long long now = rt_mono_ms();
	MhAccount *cur = (g_rt.active_index >= 0) ? &g_rt.accounts[g_rt.active_index] : NULL;
	int cls = g_last_error_class;
	int is_fatal = (cls == ERR_CLS_AUTH_CRED || cls == ERR_CLS_BALANCE ||
	                cls == ERR_CLS_MAC_BIND || cls == ERR_CLS_LOCKED);

	g_online_since = 0;
	telemetry_append_metric("auth_fail", g_last_server_msg[0] ? g_last_server_msg : policy_error_class_name(cls), -1);
	fire_hook("auth_fail", g_last_server_msg[0] ? g_last_server_msg : policy_error_class_name(cls));

	if (cur) {
		cur->fail_count++;
		snprintf(cur->last_error, sizeof(cur->last_error), "%s",
			g_last_server_msg[0] ? g_last_server_msg : policy_error_class_name(cls));

		if (cls == ERR_CLS_KICKED && g_rt.kick_policy == KICK_POLICY_SWITCH && g_rt.account_count > 1) {
			int next_idx;
			cur->status = ACC_ST_COOLDOWN;
			cur->cooldown_until_ms = now + (unsigned long long)g_rt.kick_cooldown * 1000ULL;
			next_idx = acc_pick_next(g_rt.active_index);
			if (next_idx >= 0) {
				mh_log(MH_LOG_WARN, "账号 [%s] 冲突 (%s)，切换至 [%s]",
					cur->label, cur->last_error, g_rt.accounts[next_idx].label);
				acc_apply(next_idx, 1, &g_switch_count);
				fire_hook("account_switch", g_rt.accounts[next_idx].label);
				policy_publish_state(ID_START);
				return 2;
			}
			policy_publish_state(ID_START);
			return (int)g_rt.kick_cooldown;
		}

		if (is_fatal) {
			mh_log(MH_LOG_ERR, "账号 [%s] 出现账号类错误 (%s): %s",
				cur->label, policy_error_class_name(cls), cur->last_error);
			if (g_rt.account_count > 1) {
				int next_idx;
				cur->status = ACC_ST_DISABLED;
				next_idx = acc_pick_next(g_rt.active_index);
				if (next_idx >= 0) {
					mh_log(MH_LOG_WARN, "已暂停异常账号 [%s]，自动故障转移至 [%s]",
						cur->label, g_rt.accounts[next_idx].label);
					acc_apply(next_idx, 1, &g_switch_count);
					fire_hook("account_switch", g_rt.accounts[next_idx].label);
					policy_publish_state(ID_START);
					return 2;
				}
				cur->status = ACC_ST_COOLDOWN;
				cur->cooldown_until_ms = now + (unsigned long long)g_rt.account_cooldown * 1000ULL;
			}
			policy_publish_state(ID_START);
			if (maxFail && (unsigned)cur->fail_count >= maxFail)
				return -1;
			return (int)g_rt.backoff_max;
		}

		if (cls != ERR_CLS_OFF_HOURS && g_rt.account_count > 1 &&
		    (unsigned)cur->fail_count >= g_rt.account_fail_threshold) {
			int next_idx;
			cur->status = ACC_ST_COOLDOWN;
			cur->cooldown_until_ms = now + (unsigned long long)g_rt.account_cooldown * 1000ULL;
			next_idx = acc_pick_next(g_rt.active_index);
			if (next_idx >= 0) {
				mh_log(MH_LOG_WARN, "账号 [%s] 连续失败 %d 次，冷却 %us 并切换至 [%s]",
					cur->label, cur->fail_count, g_rt.account_cooldown, g_rt.accounts[next_idx].label);
				acc_apply(next_idx, 1, &g_switch_count);
				fire_hook("account_switch", g_rt.accounts[next_idx].label);
				policy_publish_state(ID_START);
				return 2;
			}
		}

		if (maxFail && (unsigned)cur->fail_count >= maxFail && g_rt.account_count <= 1) {
			policy_publish_state(ID_DISCONNECT);
			return -1;
		}
	}

	policy_publish_state(ID_START);
	return (int)policy_next_backoff_wait(restartWait);
}

int policy_on_qos_degraded(void)
{
	unsigned long long now = rt_mono_ms();
	MhAccount *cur = (g_rt.active_index >= 0) ? &g_rt.accounts[g_rt.active_index] : NULL;
	QosSnapshot qs;
	int next_idx;
	char reason[128];

	if (g_rt.account_count <= 1 || !cur)
		return 0;
	qos_get_snapshot(&qs);
	snprintf(reason, sizeof(reason), "出口质量劣化 (均值 %dms, 丢包 %d%%)",
		qs.avg_rtt_ms, qs.loss_pct);

	cur->status = ACC_ST_COOLDOWN;
	cur->cooldown_until_ms = now + (unsigned long long)g_rt.account_cooldown * 1000ULL;
	rt_copy_str(cur->last_error, sizeof(cur->last_error), reason);

	next_idx = acc_pick_next(g_rt.active_index);
	if (next_idx < 0) {
		cur->status = ACC_ST_ACTIVE;
		cur->cooldown_until_ms = 0;
		return 0;
	}
	mh_log(MH_LOG_WARN, "账号 [%s] %s，冷却 %us 并自动切换至 [%s]",
		cur->label, reason, g_rt.account_cooldown, g_rt.accounts[next_idx].label);
	qos_reset();
	acc_apply(next_idx, 1, &g_switch_count);
	fire_hook("account_switch", reason);
	policy_publish_state(ID_START);
	return 1;
}

void policy_on_link_warning(const char *warning)
{
	telemetry_append_metric("link_warn", warning ? warning : "", -1);
	fire_hook("link_warn", warning ? warning : "physical link degraded");
}

int policy_check_schedule_rotation(void)
{
	if (acc_check_schedule_rotation(&g_switch_count)) {
		MhAccount *act = &g_rt.accounts[g_rt.active_index];
		fire_hook("account_switch", act->label);
		policy_publish_state(ID_START);
		return 1;
	}
	return 0;
}

int policy_handle_manual_switch(void)
{
	if (acc_handle_manual_switch(&g_switch_count) == 0) {
		MhAccount *act = &g_rt.accounts[g_rt.active_index];
		policy_reset_backoff();
		fire_hook("account_switch", act->label);
		policy_publish_state(ID_START);
		return 0;
	}
	return -1;
}

int policy_should_soft_reset(int timeout_rounds)
{
	unsigned long long now;
	if (!g_rt.soft_reset_enable || timeout_rounds < (int)g_rt.soft_reset_threshold)
		return 0;
	now = rt_mono_ms();
	if (g_last_soft_reset_ms != 0 &&
	    (now - g_last_soft_reset_ms) < (unsigned long long)g_rt.soft_reset_interval * 1000ULL)
		return 0;
	return 1;
}

/* Returns: 0 = soft reset succeeded, 1 = bypassed (already online), -1 = error */
int policy_try_soft_reset(void)
{
	if (g_rt.bypass_when_online && ip != 0 && probe_check_online() == PROBE_RES_OK) {
		mh_log(MH_LOG_INFO, "软重置前探测发现外网已通，取消重置并转入免认证待机");
		return 1;
	}
	g_last_soft_reset_ms = rt_mono_ms();
	g_soft_reset_count++;
	mh_log(MH_LOG_WARN, "连续认证无响应，执行网卡 %s 软重置（虚拟拔插网线，第 %u 次）",
		nic, g_soft_reset_count);
	telemetry_append_metric("soft_reset", nic, -1);
	fire_hook("soft_reset", nic);
	return net_soft_reset_nic(nic);
}
