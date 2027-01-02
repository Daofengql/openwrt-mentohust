#!/bin/sh
# Path MTU discovery, per-account MTU override, and fw4 TCP MSS clamping

. /lib/functions.sh
. /usr/lib/mentohust/common.sh

PROG="/usr/sbin/mentohust"
ORIG_MTU_FILE="/var/run/mentohust.orig_mtu"
MTU_STATE_FILE="/var/run/mentohust.mtu"
MSS_NFT_DIR="/usr/share/nftables.d/chain-post/mangle_forward"
MSS_NFT_FILE="$MSS_NFT_DIR/99-mentohust-mss.nft"

valid_mtu() {
	case "$1" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$1" -ge 1280 ] && [ "$1" -le 1500 ]
}

get_nic_mtu() {
	[ -r "/sys/class/net/$1/mtu" ] && cat "/sys/class/net/$1/mtu" 2>/dev/null || echo 1500
}

apply_mss_clamp() {
	local enable="$1"
	local nic="$2"
	local mtu="$3"
	local changed=0

	if command -v fw4 >/dev/null 2>&1; then
		if [ "$enable" = "1" ] && mh_valid_nic "$nic" && valid_mtu "$mtu" && [ "$mtu" -lt 1500 ]; then
			local content
			content="# Managed by luci-app-mentohust
oifname \"$nic\" tcp flags syn / syn,rst tcp option maxseg size set rt mtu"
			mkdir -p "$MSS_NFT_DIR"
			if [ ! -f "$MSS_NFT_FILE" ] || [ "$(cat "$MSS_NFT_FILE" 2>/dev/null)" != "$content" ]; then
				printf '%s\n' "$content" > "$MSS_NFT_FILE"
				changed=1
			fi
		else
			if [ -f "$MSS_NFT_FILE" ]; then
				rm -f "$MSS_NFT_FILE"
				changed=1
			fi
		fi
		[ "$changed" -eq 1 ] && { fw4 reload >/dev/null 2>&1 || /etc/init.d/firewall reload >/dev/null 2>&1 || true; }
		return 0
	fi

	if command -v iptables >/dev/null 2>&1 && mh_valid_nic "$nic"; then
		iptables -t mangle -D FORWARD -o "$nic" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
		if [ "$enable" = "1" ] && valid_mtu "$mtu" && [ "$mtu" -lt 1500 ]; then
			iptables -t mangle -A FORWARD -o "$nic" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
		fi
	fi
}

write_mtu_state() {
	local ok="$1" nic="$2" mtu="$3" probed="$4" source="$5" target="$6" ms="$7" err="$8"
	local tmp="${MTU_STATE_FILE}.tmp"
	printf '{"ok":%s,"nic":"%s","applied_mtu":%s,"probed_mtu":%s,"source":"%s","target":"%s","ms":%s,"error":"%s","updated_at":%s}\n' \
		"$ok" "$(mh_json_escape "$nic")" "${mtu:-1500}" "${probed:-0}" \
		"$(mh_json_escape "$source")" "$(mh_json_escape "$target")" "${ms:-0}" \
		"$(mh_json_escape "$err")" "$(date +%s 2>/dev/null || echo 0)" > "$tmp"
	mv "$tmp" "$MTU_STATE_FILE"
}

run_probe_and_apply() {
	local nic="$1" host="$2" mss_en="$3" orig_mtu="$4" source="$5"
	local prev_mtu json ok_val p_mtu p_target p_ms p_err

	prev_mtu="$(get_nic_mtu "$nic")"
	# Temporarily raise NIC MTU to orig_mtu (usually 1500) so discovery is not capped
	if valid_mtu "$orig_mtu" && [ "$prev_mtu" -lt "$orig_mtu" ]; then
		ip link set dev "$nic" mtu "$orig_mtu" 2>/dev/null || true
	fi

	if [ -n "$host" ] && [ "$host" != "0.0.0.0" ]; then
		json="$("$PROG" --probe-mtu -n "$nic" -o "$host" 2>/dev/null)"
	else
		json="$("$PROG" --probe-mtu -n "$nic" 2>/dev/null)"
	fi

	ok_val="$(printf '%s' "$json" | jsonfilter -e '@.ok' 2>/dev/null)"
	p_mtu="$(printf '%s' "$json" | jsonfilter -e '@.mtu' 2>/dev/null)"
	p_target="$(printf '%s' "$json" | jsonfilter -e '@.target' 2>/dev/null)"
	p_ms="$(printf '%s' "$json" | jsonfilter -e '@.ms' 2>/dev/null)"
	p_err="$(printf '%s' "$json" | jsonfilter -e '@.error' 2>/dev/null)"

	if [ "$ok_val" = "true" ] && valid_mtu "$p_mtu"; then
		ip link set dev "$nic" mtu "$p_mtu" 2>/dev/null || true
		apply_mss_clamp "$mss_en" "$nic" "$p_mtu"
		write_mtu_state "true" "$nic" "$p_mtu" "$p_mtu" "$source" "$p_target" "$p_ms" ""
		logger -t mentohust "路径 MTU 探测完成: $nic -> $p_mtu (目标 $p_target, 耗时 ${p_ms}ms)"
		cat "$MTU_STATE_FILE"
		return 0
	fi

	# Probe failed (e.g. ICMP blocked): restore previous MTU safely
	ip link set dev "$nic" mtu "$prev_mtu" 2>/dev/null || true
	write_mtu_state "false" "$nic" "$prev_mtu" "0" "$source" "$p_target" "${p_ms:-0}" "${p_err:-probe_failed}"
	logger -t mentohust -p daemon.warn "路径 MTU 探测失败 (${p_err:-unknown})，保持当前 MTU=$prev_mtu"
	cat "$MTU_STATE_FILE"
	return 1
}

config_load mentohust
config_get NIC config interface ""
config_get MTU_AUTO config mtu_auto_enable "1"
config_get MTU_HOST config mtu_probe_host "223.6.6.6"
config_get MTU_MSS config mtu_mss_clamp "1"

[ -n "$NIC" ] || NIC="$(mh_detect_wan_dev)"
[ -n "$NIC" ] || NIC="eth0"
mh_valid_nic "$NIC" || exit 1

ORIG_MTU="1500"
[ -r "$ORIG_MTU_FILE" ] && { _om="$(head -n 1 "$ORIG_MTU_FILE")"; valid_mtu "$_om" && ORIG_MTU="$_om"; }

case "$1" in
	auto)
		EVENT="${2:-$MH_EVENT}"
		if [ "$EVENT" = "bypass" ]; then
			if [ "$MTU_AUTO" = "1" ]; then
				run_probe_and_apply "$NIC" "$MTU_HOST" "$MTU_MSS" "$ORIG_MTU" "bypass_probe" >/dev/null
			else
				ip link set dev "$NIC" mtu "$ORIG_MTU" 2>/dev/null || true
				apply_mss_clamp "0" "$NIC" "$ORIG_MTU"
				write_mtu_state "true" "$NIC" "$ORIG_MTU" "0" "bypass_restore" "" "0" ""
			fi
			exit 0
		fi

		if valid_mtu "$MH_ACCOUNT_MTU"; then
			ip link set dev "$NIC" mtu "$MH_ACCOUNT_MTU" 2>/dev/null || true
			apply_mss_clamp "$MTU_MSS" "$NIC" "$MH_ACCOUNT_MTU"
			write_mtu_state "true" "$NIC" "$MH_ACCOUNT_MTU" "0" "account_override" "" "0" ""
			logger -t mentohust "已应用账号指定 MTU: $NIC -> $MH_ACCOUNT_MTU (账号: ${MH_ACCOUNT_LABEL:-?})"
		elif [ "$MTU_AUTO" = "1" ]; then
			run_probe_and_apply "$NIC" "$MTU_HOST" "$MTU_MSS" "$ORIG_MTU" "auto_probe" >/dev/null
		else
			ip link set dev "$NIC" mtu "$ORIG_MTU" 2>/dev/null || true
			apply_mss_clamp "0" "$NIC" "$ORIG_MTU"
			write_mtu_state "true" "$NIC" "$ORIG_MTU" "0" "default" "" "0" ""
		fi
		;;
	probe_now)
		run_probe_and_apply "$NIC" "$MTU_HOST" "$MTU_MSS" "$ORIG_MTU" "manual_probe"
		;;
	cleanup)
		apply_mss_clamp "0" "$NIC" "$ORIG_MTU"
		[ -r "$ORIG_MTU_FILE" ] && ip link set dev "$NIC" mtu "$ORIG_MTU" 2>/dev/null || true
		rm -f "$MTU_STATE_FILE"
		;;
	*)
		exit 1
		;;
esac
