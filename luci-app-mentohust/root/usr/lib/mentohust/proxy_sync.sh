#!/bin/sh
# Post-auth / IP-change self-healing for conntrack, dnsmasq, and proxy services (OpenClash/sing-box)

. /lib/functions.sh

config_load mentohust
config_get ONLY_CHANGED config sync_only_on_ip_change "1"
config_get FLUSH_CT config sync_flush_conntrack "0"
config_get RELOAD_DNS config sync_reload_dnsmasq "0"
config_get SERVICES config sync_restart_services ""

[ "$FLUSH_CT" = "1" ] || [ "$RELOAD_DNS" = "1" ] || [ -n "$SERVICES" ] || exit 0

if [ "$ONLY_CHANGED" = "1" ] && [ "$MH_IP_CHANGED" != "1" ] && [ "$1" != "force" ]; then
	exit 0
fi

if [ "$FLUSH_CT" = "1" ]; then
	if command -v conntrack >/dev/null 2>&1; then
		if [ -n "$MH_PREV_IP" ] && [ "$MH_PREV_IP" != "0.0.0.0" ]; then
			# Safely drop only dead NAT flows bound to the previous WAN IP (preserves LAN SSH)
			conntrack -D --reply-dst "$MH_PREV_IP" >/dev/null 2>&1 || true
			conntrack -D -s "$MH_PREV_IP" >/dev/null 2>&1 || true
			logger -t mentohust "已清理旧 WAN IP ($MH_PREV_IP) 的残留 conntrack 连接"
		else
			# Drop stale TCP TIME_WAIT/CLOSE_WAIT/SYN_SENT flows without disrupting active LAN SSH
			conntrack -D -p tcp --state SYN_SENT >/dev/null 2>&1 || true
			conntrack -D -p tcp --state CLOSE_WAIT >/dev/null 2>&1 || true
			logger -t mentohust "已清理异常半开 conntrack 连接"
		fi
	fi
fi

if [ "$RELOAD_DNS" = "1" ]; then
	if [ -x /etc/init.d/dnsmasq ]; then
		/etc/init.d/dnsmasq reload >/dev/null 2>&1 || killall -HUP dnsmasq 2>/dev/null || true
		logger -t mentohust "已刷新 dnsmasq 缓存"
	fi
fi

if [ -n "$SERVICES" ]; then
	for svc in $SERVICES; do
		case "$svc" in
			''|*[!a-zA-Z0-9_-]*) continue ;;
		esac
		if [ -x "/etc/init.d/$svc" ]; then
			if "/etc/init.d/$svc" running >/dev/null 2>&1 || pgrep -f "$svc" >/dev/null 2>&1; then
				logger -t mentohust "IP/认证状态变更，联动重载服务: $svc"
				"/etc/init.d/$svc" reload >/dev/null 2>&1 || "/etc/init.d/$svc" restart >/dev/null 2>&1 || true
			fi
		fi
	done
fi

exit 0
