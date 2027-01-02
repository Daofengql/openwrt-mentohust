#!/bin/sh
# Network helpers: dynamic ubus DHCP renew & HTTP Date fallback clock sync

. /usr/lib/mentohust/common.sh

do_renew() {
	local dev="$1"
	local ifaces iface renewed=0

	mh_valid_nic "$dev" || return 1
	ifaces="$(mh_find_logical_ifaces "$dev")"
	for iface in $ifaces; do
		ubus call "network.interface.$iface" renew >/dev/null 2>&1 && renewed=1
	done
	if [ "$renewed" -eq 0 ]; then
		ubus call network.interface.wan renew >/dev/null 2>&1 || return 1
	fi
	return 0
}

fetch_http_date() {
	local url="$1" hdr=""
	if command -v curl >/dev/null 2>&1; then
		hdr="$(curl -sI --max-time 4 "$url" 2>/dev/null | grep -i '^Date:' | head -n 1)"
	elif command -v uclient-fetch >/dev/null 2>&1; then
		hdr="$(uclient-fetch -q --timeout=4 -S -O /dev/null "$url" 2>&1 | grep -i '^Date:' | head -n 1)"
	elif command -v wget >/dev/null 2>&1; then
		hdr="$(wget -q -S -T 4 -O /dev/null "$url" 2>&1 | grep -i '^ *Date:' | head -n 1)"
	fi
	printf '%s\n' "$hdr" | sed 's/^[[:space:]]*[Dd][Aa][Tt][Ee]:[[:space:]]*//; s/\r$//'
}

do_http_timesync() {
	local force="${1:-0}"
	local cur_year url dt parsed_year clean_dt

	cur_year="$(date +%Y 2>/dev/null || echo 1970)"
	if [ "$force" != "force" ] && [ "$cur_year" -ge 2025 ] 2>/dev/null; then
		return 0
	fi

	for url in \
		"http://connect.rom.miui.com/generate_204" \
		"http://connectivitycheck.platform.hicloud.com/generate_204" \
		"http://www.baidu.com/"; do
		dt="$(fetch_http_date "$url")"
		[ -n "$dt" ] || continue
		clean_dt="$(printf '%s' "$dt" | sed 's/ GMT$//')"
		parsed_year="$(printf '%s' "$clean_dt" | awk '{print $4}')"
		case "$parsed_year" in
			20[2-9][0-9])
				if date -u -D "%a, %d %b %Y %H:%M:%S" -s "$clean_dt" >/dev/null 2>&1; then
					logger -t mentohust "HTTP 辅助校时成功 ($url): $dt"
					return 0
				fi
				;;
		esac
	done
	logger -t mentohust -p daemon.warn "HTTP 辅助校时未能获取到有效时间头"
	return 1
}

case "$1" in
	renew) do_renew "$2" ;;
	http_timesync) do_http_timesync "$2" ;;
	*) exit 1 ;;
esac
