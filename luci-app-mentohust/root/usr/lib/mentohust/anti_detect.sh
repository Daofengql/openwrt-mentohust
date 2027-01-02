#!/bin/sh
# Optional campus anti-detection & network hygiene helpers (OpenWrt 24.10 fw4 / nftables)

. /lib/functions.sh
. /usr/lib/mentohust/common.sh

NFT_DIR="/usr/share/nftables.d/chain-post/mangle_postrouting"
NFT_FILE="$NFT_DIR/99-mentohust-ttl.nft"
NTP_NFT_DIR="/usr/share/nftables.d/chain-pre/dstnat"
NTP_NFT_FILE="$NTP_NFT_DIR/99-mentohust-ntp.nft"
IPT_MARKER="mentohust-ttl"
NTP_MARKER="mentohust-ntp"

apply_ttl_rule() {
	local enable="$1"
	local nic="$2"
	local changed=0

	if command -v fw4 >/dev/null 2>&1; then
		if [ "$enable" = "1" ] && mh_valid_nic "$nic"; then
			local content
			content="# Managed by luci-app-mentohust
oifname \"$nic\" ip ttl set 64
oifname \"$nic\" ip6 hoplimit set 64"
			mkdir -p "$NFT_DIR"
			if [ ! -f "$NFT_FILE" ] || [ "$(cat "$NFT_FILE" 2>/dev/null)" != "$content" ]; then
				printf '%s\n' "$content" > "$NFT_FILE"
				changed=1
			fi
		else
			if [ -f "$NFT_FILE" ]; then
				rm -f "$NFT_FILE"
				changed=1
			fi
		fi
		if [ "$changed" -eq 1 ]; then
			fw4 reload >/dev/null 2>&1 || /etc/init.d/firewall reload >/dev/null 2>&1 || true
			logger -t mentohust "已更新 fw4 TTL/Hop-Limit 规则 (enable=$enable, nic=$nic)"
		fi
		return 0
	fi

	# Fallback for legacy OpenWrt using iptables/ip6tables
	if command -v iptables >/dev/null 2>&1 && mh_valid_nic "$nic"; then
		iptables -t mangle -D POSTROUTING -o "$nic" -j TTL --ttl-set 64 -m comment --comment "$IPT_MARKER" 2>/dev/null || true
		if [ "$enable" = "1" ]; then
			iptables -t mangle -A POSTROUTING -o "$nic" -j TTL --ttl-set 64 -m comment --comment "$IPT_MARKER" 2>/dev/null || true
		fi
	fi
	if command -v ip6tables >/dev/null 2>&1 && mh_valid_nic "$nic"; then
		ip6tables -t mangle -D POSTROUTING -o "$nic" -j HL --hl-set 64 -m comment --comment "$IPT_MARKER" 2>/dev/null || true
		if [ "$enable" = "1" ]; then
			ip6tables -t mangle -A POSTROUTING -o "$nic" -j HL --hl-set 64 -m comment --comment "$IPT_MARKER" 2>/dev/null || true
		fi
	fi
}

apply_dhcp_spoof() {
	local enable="$1"
	local nic="$2"
	local hostname="$3"
	local vendorid="$4"
	local ifaces iface changed=0 cur_h cur_v

	[ "$enable" = "1" ] || return 0
	mh_valid_nic "$nic" || return 0
	[ -n "$hostname" ] || hostname="DESKTOP-WIN11PC"
	[ -n "$vendorid" ] || vendorid="MSFT 5.0"

	ifaces="$(mh_find_logical_ifaces "$nic")"
	[ -n "$ifaces" ] || ifaces="wan"

	for iface in $ifaces; do
		local proto
		proto="$(uci -q get "network.$iface.proto")"
		[ "$proto" = "dhcp" ] || continue
		cur_h="$(uci -q get "network.$iface.hostname")"
		cur_v="$(uci -q get "network.$iface.vendorid")"
		if [ "$cur_h" != "$hostname" ]; then
			uci set "network.$iface.hostname=$hostname"
			changed=1
		fi
		if [ "$cur_v" != "$vendorid" ]; then
			uci set "network.$iface.vendorid=$vendorid"
			changed=1
		fi
	done

	if [ "$changed" -eq 1 ]; then
		uci commit network
		for iface in $ifaces; do
			ubus call "network.interface.$iface" renew >/dev/null 2>&1 || true
		done
		logger -t mentohust "已应用 WAN DHCP 伪装 (hostname=$hostname, vendorid=$vendorid)"
	fi
}

apply_ntp_intercept() {
	local enable="$1"
	local nic="$2"
	local changed=0

	if [ "$enable" = "1" ]; then
		local cur_srv
		cur_srv="$(uci -q get system.ntp.enable_server)"
		if [ "$cur_srv" != "1" ]; then
			uci set system.ntp.enable_server='1'
			uci commit system
			/etc/init.d/sysntpd restart >/dev/null 2>&1 || true
		fi
	fi

	if command -v fw4 >/dev/null 2>&1; then
		if [ "$enable" = "1" ] && mh_valid_nic "$nic"; then
			local content
			content="# Managed by luci-app-mentohust (LAN NTP redirect)
iifname != \"$nic\" iifname != \"lo\" udp dport 123 redirect to :123"
			mkdir -p "$NTP_NFT_DIR"
			if [ ! -f "$NTP_NFT_FILE" ] || [ "$(cat "$NTP_NFT_FILE" 2>/dev/null)" != "$content" ]; then
				printf '%s\n' "$content" > "$NTP_NFT_FILE"
				changed=1
			fi
		else
			if [ -f "$NTP_NFT_FILE" ]; then
				rm -f "$NTP_NFT_FILE"
				changed=1
			fi
		fi
		if [ "$changed" -eq 1 ]; then
			fw4 reload >/dev/null 2>&1 || /etc/init.d/firewall reload >/dev/null 2>&1 || true
			logger -t mentohust "已更新 fw4 LAN NTP 透明重定向规则 (enable=$enable)"
		fi
		return 0
	fi

	if command -v iptables >/dev/null 2>&1 && mh_valid_nic "$nic"; then
		iptables -t nat -D PREROUTING ! -i "$nic" -p udp --dport 123 -j REDIRECT --to-ports 123 -m comment --comment "$NTP_MARKER" 2>/dev/null || true
		if [ "$enable" = "1" ]; then
			iptables -t nat -A PREROUTING ! -i "$nic" -p udp --dport 123 -j REDIRECT --to-ports 123 -m comment --comment "$NTP_MARKER" 2>/dev/null || true
		fi
	fi
}

do_apply() {
	config_load mentohust
	local en nic ttl_en ntp_en spoof_en spoof_host spoof_vid
	config_get en config enable "0"
	config_get nic config interface ""
	config_get ttl_en config anti_detect_ttl "0"
	config_get ntp_en config ntp_intercept_enable "0"
	config_get spoof_en config dhcp_spoof_enable "0"
	config_get spoof_host config dhcp_spoof_hostname "DESKTOP-WIN11PC"
	config_get spoof_vid config dhcp_spoof_vendorid "MSFT 5.0"

	[ -n "$nic" ] || nic="$(mh_detect_wan_dev)"
	if [ "$en" != "1" ]; then
		apply_ttl_rule "0" "$nic"
		apply_ntp_intercept "0" "$nic"
		return 0
	fi
	apply_ttl_rule "$ttl_en" "$nic"
	apply_ntp_intercept "$ntp_en" "$nic"
	apply_dhcp_spoof "$spoof_en" "$nic" "$spoof_host" "$spoof_vid"
}

case "$1" in
	apply) do_apply ;;
	*) exit 1 ;;
esac
