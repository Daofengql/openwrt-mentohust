#!/bin/sh
# Asynchronous event hook dispatcher invoked by mentohust daemon

. /lib/functions.sh

EVENT="${1:-$MH_EVENT}"
LIBDIR="/usr/lib/mentohust"

config_load mentohust

# 1. Secondary Web Portal auth, HTTP clock sync, Path MTU, IPv6 renew & proxy self-heal
if [ "$EVENT" = "auth_success" ]; then
	"$LIBDIR/portal_auth.sh" run >/dev/null 2>&1 || true
fi
config_get ts_en config http_timesync_enable "1"
if [ "$ts_en" = "1" ] && { [ "$EVENT" = "auth_success" ] || [ "$EVENT" = "bypass" ]; }; then
	"$LIBDIR/net_helper.sh" http_timesync >/dev/null 2>&1 || true
fi
if [ "$EVENT" = "auth_success" ] || [ "$EVENT" = "bypass" ]; then
	"$LIBDIR/mtu_apply.sh" auto "$EVENT" >/dev/null 2>&1 || true
fi
config_get v6_en config ipv6_renew_enable "1"
if [ "$v6_en" = "1" ] && { [ "$EVENT" = "auth_success" ] || [ "$EVENT" = "account_switch" ]; }; then
	"$LIBDIR/ipv6_helper.sh" renew "$MH_NIC" >/dev/null 2>&1 || true
fi
if [ "$EVENT" = "auth_success" ] || [ "$EVENT" = "account_switch" ]; then
	"$LIBDIR/proxy_sync.sh" run >/dev/null 2>&1 || true
fi

# 2. Filtered notification push
config_get notify_en config notify_enable "0"
config_get notify_events config notify_events "offline account_switch auth_fail kicked soft_reset"
if [ "$notify_en" = "1" ]; then
	ev_key="$EVENT"
	[ "$ev_key" = "wake" ] && ev_key="sleep"
	case " $notify_events " in
		*" $ev_key "*)
			local_title="MentoHUST [$EVENT]"
			case "$EVENT" in
				auth_success)   local_title="MentoHUST 认证上线" ;;
				offline)        local_title="MentoHUST 掉线重连" ;;
				account_switch) local_title="MentoHUST 账号已切换" ;;
				kicked)         local_title="MentoHUST 账号被顶号/踢下线" ;;
				auth_fail)      local_title="MentoHUST 认证失败" ;;
				soft_reset)     local_title="MentoHUST 已执行网口软重置" ;;
				bypass)         local_title="MentoHUST 进入免认证直通" ;;
				sleep)          local_title="MentoHUST 进入定时休眠" ;;
				wake)           local_title="MentoHUST 定时唤醒重连" ;;
				link_warn)      local_title="MentoHUST 物理链路异常告警" ;;
			esac
			local_body="账号: ${MH_ACCOUNT_LABEL:-未知} | 接口: ${MH_NIC:-?} (${MH_IP:-0.0.0.0}) | 详情: ${MH_REASON:-无}"
			[ -n "$MH_SERVER_MSG" ] && local_body="$local_body | 提示: $MH_SERVER_MSG"
			"$LIBDIR/notify.sh" send "$local_title" "$local_body" >/dev/null 2>&1 || true
			;;
	esac
fi

# 3. User custom hook scripts (ePortal secondary auth, DDNS, OpenClash reload, etc.)
run_user_cmd() {
	local cmd="$1"
	[ -n "$cmd" ] || return 0
	logger -t mentohust "执行自定义钩子 ($EVENT): $cmd"
	/bin/sh -c "$cmd" >/dev/null 2>&1 || logger -t mentohust -p daemon.warn "自定义钩子 ($EVENT) 返回非零状态"
}

case "$EVENT" in
	auth_success)
		config_get cmd config hook_auth_success ""
		run_user_cmd "$cmd"
		;;
	offline|kicked)
		config_get cmd config hook_offline ""
		run_user_cmd "$cmd"
		;;
	account_switch)
		config_get cmd config hook_account_switch ""
		run_user_cmd "$cmd"
		;;
esac

exit 0
