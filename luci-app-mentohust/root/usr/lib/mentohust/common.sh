#!/bin/sh
# Shared helpers for openwrt-mentohust scripts

mh_valid_nic() {
	case "$1" in
		""|*[!a-zA-Z0-9_.:-]*) return 1 ;;
		*) return 0 ;;
	esac
}

mh_detect_wan_dev() {
	local dev
	dev="$(ubus call network.interface.wan status 2>/dev/null | jsonfilter -e '@.l3_device' -e '@.device' 2>/dev/null | head -n 1)"
	if [ -z "$dev" ]; then
		dev="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
	fi
	[ -n "$dev" ] && printf '%s\n' "$dev"
}

mh_find_logical_ifaces() {
	local target_dev="$1"
	local dump names name d1 d2 found=""
	mh_valid_nic "$target_dev" || return 1

	dump="$(ubus call network.interface dump 2>/dev/null)" || return 1
	names="$(printf '%s' "$dump" | jsonfilter -e '@.interface[*].interface' 2>/dev/null)"
	for name in $names; do
		d1="$(printf '%s' "$dump" | jsonfilter -e "@.interface[@.interface='$name'].l3_device" 2>/dev/null)"
		d2="$(printf '%s' "$dump" | jsonfilter -e "@.interface[@.interface='$name'].device" 2>/dev/null)"
		if [ "$d1" = "$target_dev" ] || [ "$d2" = "$target_dev" ]; then
			found="$found $name"
		fi
	done
	printf '%s\n' "${found# }"
}

mh_json_escape() {
	printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/\\t/g' | tr '\n\r' '  '
}

mh_mask_user() {
	local u="$1"
	local len="${#u}"
	if [ "$len" -le 4 ]; then
		printf '****'
	elif [ "$len" -le 6 ]; then
		printf '%s****%s' "$(printf '%s' "$u" | cut -c1-2)" "$(printf '%s' "$u" | cut -c"$len")"
	else
		local head tail
		head="$(printf '%s' "$u" | cut -c1-3)"
		tail="$(printf '%s' "$u" | cut -c$((len-2))-"$len")"
		printf '%s****%s' "$head" "$tail"
	fi
}

case "$1" in
	detect_wan_dev) mh_detect_wan_dev ;;
	find_ifaces) mh_find_logical_ifaces "$2" ;;
esac
