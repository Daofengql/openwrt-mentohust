#!/bin/sh
# Dual-stack IPv6 campus helper: dynamic wan6 renew & fake-IPv6 diagnostics

. /usr/lib/mentohust/common.sh

find_ipv6_ifaces() {
	local target_dev="$1"
	local dump names name proto d1 d2 found=""
	dump="$(ubus call network.interface dump 2>/dev/null)" || return 1
	names="$(printf '%s' "$dump" | jsonfilter -e '@.interface[*].interface' 2>/dev/null)"
	for name in $names; do
		proto="$(printf '%s' "$dump" | jsonfilter -e "@.interface[@.interface='$name'].proto" 2>/dev/null)"
		d1="$(printf '%s' "$dump" | jsonfilter -e "@.interface[@.interface='$name'].l3_device" 2>/dev/null)"
		d2="$(printf '%s' "$dump" | jsonfilter -e "@.interface[@.interface='$name'].device" 2>/dev/null)"
		if [ "$proto" = "dhcpv6" ] || [ "$name" = "wan6" ]; then
			if [ -z "$target_dev" ] || [ "$d1" = "$target_dev" ] || [ "$d2" = "$target_dev" ] || [ "$name" = "wan6" ]; then
				found="$found $name"
			fi
		fi
	done
	printf '%s\n' "${found# }"
}

do_renew() {
	local dev="$1"
	local ifaces iface renewed=0
	ifaces="$(find_ipv6_ifaces "$dev")"
	for iface in $ifaces; do
		if ubus call "network.interface.$iface" renew >/dev/null 2>&1; then
			renewed=1
		elif command -v ifup >/dev/null 2>&1; then
			ifup "$iface" >/dev/null 2>&1 && renewed=1
		fi
	done
	[ "$renewed" -eq 1 ] && logger -t mentohust "已触发 IPv6 接口刷新 ($ifaces)"
	return 0
}

do_diag() {
	local dev="$1"
	local v6_addr v6_gw v6_reach="未配置" status="none"
	mh_valid_nic "$dev" || dev="eth0"

	v6_addr="$(ip -6 addr show dev "$dev" scope global 2>/dev/null | awk '/inet6 /{print $2; exit}')"
	v6_gw="$(ip -6 route show default dev "$dev" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')"
	[ -n "$v6_gw" ] || v6_gw="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')"

	if [ -n "$v6_addr" ]; then
		local ok=0
		if command -v curl >/dev/null 2>&1; then
			local c1 c2
			c1="$(curl -6 -s -o /dev/null --interface "$dev" --connect-timeout 2 --max-time 3 -w "%{http_code}" -k "https://[2400:3200::1]/" 2>/dev/null)"
			c2="$(curl -6 -s -o /dev/null --interface "$dev" --connect-timeout 2 --max-time 3 -w "%{http_code}" -k "https://[2402:4e00::]/" 2>/dev/null)"
			if { [ -n "$c1" ] && [ "$c1" != "000" ]; } || { [ -n "$c2" ] && [ "$c2" != "000" ]; }; then
				ok=1
			fi
		fi
		if [ "$ok" -eq 0 ] && command -v ping6 >/dev/null 2>&1; then
			ping6 -c 2 -W 2 -I "$dev" 2400:3200::1 >/dev/null 2>&1 && ok=1
		elif [ "$ok" -eq 0 ] && ping -6 -c 2 -W 2 -I "$dev" 2400:3200::1 >/dev/null 2>&1; then
			ok=1
		fi

		if [ "$ok" -eq 1 ]; then
			v6_reach="正常 (公网可达)"
			status="ok"
		else
			v6_reach="疑似假 IPv6 (有地址但公网不可达，可能拖慢网页首开)"
			status="fake"
		fi
	fi

	printf '{"status":"%s","addr":"%s","gateway":"%s","reach":"%s"}\n' \
		"$status" "$(mh_json_escape "${v6_addr:-无}")" \
		"$(mh_json_escape "${v6_gw:-无}")" "$(mh_json_escape "$v6_reach")"
}

case "$1" in
	renew) do_renew "$2" ;;
	diag) do_diag "$2" ;;
	*) exit 1 ;;
esac
