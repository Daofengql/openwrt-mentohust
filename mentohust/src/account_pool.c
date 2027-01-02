#define _GNU_SOURCE
#include "account_pool.h"
#include "runtime_cfg.h"
#include "net_ops.h"
#include "telemetry.h"
#include "mylog.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char userName[];
extern char password[];

static int account_eligible(MhAccount *a, unsigned long long now)
{
	if (!a->enabled || a->status == ACC_ST_DISABLED)
		return 0;
	if (a->status == ACC_ST_COOLDOWN) {
		if (now < a->cooldown_until_ms)
			return 0;
		a->status = ACC_ST_IDLE;
		a->fail_count = 0;
	}
	if (a->schedule[0] != '\0' && rt_clock_valid()) {
		if (!rt_in_time_window(a->schedule)) {
			if (a->status != ACC_ST_ACTIVE)
				a->status = ACC_ST_OFF_SCHED;
			return 0;
		} else if (a->status == ACC_ST_OFF_SCHED) {
			a->status = ACC_ST_IDLE;
		}
	}
	return 1;
}

int acc_pick_next(int exclude_idx)
{
	int i, n = g_rt.account_count;
	unsigned long long now = rt_mono_ms();
	int start;

	if (n <= 0)
		return -1;
	start = (exclude_idx >= 0) ? (exclude_idx + 1) % n : 0;

	for (i = 0; i < n; i++) {
		int idx = (start + i) % n;
		if (idx == exclude_idx)
			continue;
		if (account_eligible(&g_rt.accounts[idx], now))
			return idx;
	}
	return -1;
}

void acc_ensure_pool(void)
{
	int i, valid_cnt = 0;
	for (i = 0; i < g_rt.account_count; i++) {
		if (g_rt.accounts[i].enabled &&
		    g_rt.accounts[i].username[0] != '\0' &&
		    g_rt.accounts[i].password[0] != '\0') {
			if (g_rt.accounts[i].label[0] == '\0')
				snprintf(g_rt.accounts[i].label, sizeof(g_rt.accounts[i].label),
					"%s", g_rt.accounts[i].username);
			valid_cnt++;
		} else {
			g_rt.accounts[i].enabled = 0;
			g_rt.accounts[i].status = ACC_ST_DISABLED;
		}
	}
	if (valid_cnt == 0 && userName[0] != '\0' && password[0] != '\0') {
		MhAccount *a = &g_rt.accounts[0];
		memset(a, 0, sizeof(*a));
		snprintf(a->id, sizeof(a->id), "default");
		snprintf(a->label, sizeof(a->label), "默认账号");
		snprintf(a->username, sizeof(a->username), "%s", userName);
		snprintf(a->password, sizeof(a->password), "%s", password);
		a->enabled = 1;
		a->status = ACC_ST_IDLE;
		g_rt.account_count = 1;
	}
	if (g_rt.active_index < 0 && g_rt.account_count > 0) {
		int idx = acc_pick_next(-1);
		if (idx < 0) {
			for (i = 0; i < g_rt.account_count; i++) {
				if (g_rt.accounts[i].enabled) {
					idx = i;
					break;
				}
			}
		}
		if (idx >= 0) {
			g_rt.active_index = idx;
			g_rt.accounts[idx].status = ACC_ST_ACTIVE;
			snprintf(userName, ACCOUNT_STR_LEN, "%s", g_rt.accounts[idx].username);
			snprintf(password, ACCOUNT_STR_LEN, "%s", g_rt.accounts[idx].password);
		}
	}
}

int acc_apply(int idx, int allow_mac_change, unsigned *switch_counter)
{
	int prev;
	MhAccount *acc;

	if (idx < 0 || idx >= g_rt.account_count)
		return -1;
	acc = &g_rt.accounts[idx];
	if (!acc->enabled || !acc->username[0] || !acc->password[0])
		return -1;

	prev = g_rt.active_index;
	if (prev >= 0 && prev < g_rt.account_count && prev != idx) {
		if (g_rt.accounts[prev].status == ACC_ST_ACTIVE)
			g_rt.accounts[prev].status = ACC_ST_IDLE;
		if (switch_counter)
			(*switch_counter)++;
	}

	g_rt.active_index = idx;
	acc->status = ACC_ST_ACTIVE;
	snprintf(userName, ACCOUNT_STR_LEN, "%s", acc->username);
	snprintf(password, ACCOUNT_STR_LEN, "%s", acc->password);

	if (prev >= 0 && prev != idx) {
		mh_log(MH_LOG_INFO, "已切换认证账号: [%s] (%s)", acc->label, acc->username);
		telemetry_append_metric("account_switch", acc->label, -1);
	}

	if (allow_mac_change) {
		if (acc->mac[0] != '\0')
			net_apply_mac(acc->mac);
		else if (g_rt.original_mac[0] != '\0')
			net_apply_mac(g_rt.original_mac);
	}
	return 0;
}

int acc_needs_schedule_rotation(void)
{
	MhAccount *cur;
	if (g_rt.account_count <= 1 || g_rt.active_index < 0 || !rt_clock_valid())
		return 0;
	cur = &g_rt.accounts[g_rt.active_index];
	if (cur->schedule[0] != '\0' && !rt_in_time_window(cur->schedule))
		return (acc_pick_next(g_rt.active_index) >= 0);
	return 0;
}

int acc_check_schedule_rotation(unsigned *switch_counter)
{
	MhAccount *cur;
	int next_idx;
	if (g_rt.account_count <= 1 || g_rt.active_index < 0 || !rt_clock_valid())
		return 0;
	cur = &g_rt.accounts[g_rt.active_index];
	if (cur->schedule[0] != '\0' && !rt_in_time_window(cur->schedule)) {
		next_idx = acc_pick_next(g_rt.active_index);
		if (next_idx >= 0) {
			mh_log(MH_LOG_INFO, "账号 [%s] 已离开设定时段 (%s)，切换到 [%s]",
				cur->label, cur->schedule, g_rt.accounts[next_idx].label);
			cur->status = ACC_ST_OFF_SCHED;
			acc_apply(next_idx, 1, switch_counter);
			return 1;
		}
	}
	return 0;
}

int acc_handle_manual_switch(unsigned *switch_counter)
{
	FILE *fp;
	char buf[64];
	int i, target = -1;

	fp = fopen(g_rt.switch_cmd_file, "r");
	if (!fp)
		return -1;
	if (fgets(buf, sizeof(buf), fp) == NULL) {
		fclose(fp);
		return -1;
	}
	fclose(fp);
	unlink(g_rt.switch_cmd_file);
	rt_trim(buf);
	if (!buf[0])
		return -1;

	for (i = 0; i < g_rt.account_count; i++) {
		if (strcmp(g_rt.accounts[i].id, buf) == 0) {
			target = i;
			break;
		}
	}
	if (target < 0 && isdigit((unsigned char)buf[0])) {
		int n = atoi(buf);
		if (n >= 0 && n < g_rt.account_count)
			target = n;
	}
	if (target < 0) {
		mh_log(MH_LOG_WARN, "手动切换账号失败: 未找到目标 '%s'", buf);
		return -1;
	}
	if (!g_rt.accounts[target].enabled) {
		mh_log(MH_LOG_WARN, "手动切换账号失败: 目标账号 [%s] 未启用", g_rt.accounts[target].label);
		return -1;
	}

	g_rt.accounts[target].status = ACC_ST_IDLE;
	g_rt.accounts[target].fail_count = 0;
	g_rt.accounts[target].cooldown_until_ms = 0;
	g_rt.accounts[target].last_error[0] = '\0';
	return acc_apply(target, 1, switch_counter);
}

void acc_clear_cooldowns(void)
{
	int i;
	for (i = 0; i < g_rt.account_count; i++) {
		if (g_rt.accounts[i].status == ACC_ST_COOLDOWN) {
			g_rt.accounts[i].status = ACC_ST_IDLE;
			g_rt.accounts[i].fail_count = 0;
			g_rt.accounts[i].cooldown_until_ms = 0;
		}
	}
}
