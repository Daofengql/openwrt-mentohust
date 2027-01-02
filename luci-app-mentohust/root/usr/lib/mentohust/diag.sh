#!/bin/sh
# Campus network one-click diagnostics & sanitized 24h quality report

. /lib/functions.sh
. /usr/lib/mentohust/common.sh

STATE_FILE="/var/run/mentohust.state"
METRICS_FILE="/tmp/mentohust_metrics.jsonl"

config_load mentohust
config_get NIC config interface ""
[ -n "$NIC" ] || NIC="$(mh_detect_wan_dev)"
[ -n "$NIC" ] || NIC="eth0"

read_sys() {
	[ -r "$1" ] && cat "$1" 2>/dev/null || printf '%s' "$2"
}

CARRIER="$(read_sys "/sys/class/net/$NIC/carrier" "0")"
SPEED="$(read_sys "/sys/class/net/$NIC/speed" "unknown")"
DUPLEX="$(read_sys "/sys/class/net/$NIC/duplex" "unknown")"
CUR_MTU="$(read_sys "/sys/class/net/$NIC/mtu" "1500")"
RX_ERR="$(read_sys "/sys/class/net/$NIC/statistics/rx_errors" "0")"
TX_ERR="$(read_sys "/sys/class/net/$NIC/statistics/tx_errors" "0")"
RX_DROP="$(read_sys "/sys/class/net/$NIC/statistics/rx_dropped" "0")"
IPV4="$(ip -4 addr show dev "$NIC" 2>/dev/null | awk '/inet /{print $2; exit}')"
GW="$(ip -4 route show default dev "$NIC" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')"
[ -n "$GW" ] || GW="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')"

# Gateway ping (4 packets)
GW_LOSS="100%"
GW_AVG="N/A"
if [ -n "$GW" ]; then
	PING_OUT="$(ping -c 4 -W 1 -I "$NIC" "$GW" 2>/dev/null || ping -c 4 -W 1 "$GW" 2>/dev/null)"
	GW_LOSS="$(printf '%s\n' "$PING_OUT" | awk '/packet loss/{for(i=1;i<=NF;i++) if($i ~ /%/) {print $i; exit}}')"
	GW_AVG="$(printf '%s\n' "$PING_OUT" | awk -F'/' '/round-trip|rtt/{print $5 " ms"; exit}')"
	[ -n "$GW_LOSS" ] || GW_LOSS="100%"
	[ -n "$GW_AVG" ] || GW_AVG="N/A"
fi

# Direct connectivity probes (bypassing proxy when curl supports --interface)
probe_tcp443() {
	local target="$1"
	local t0 t1 code
	if command -v curl >/dev/null 2>&1; then
		local out
		out="$(curl -s -o /dev/null --interface "$NIC" --connect-timeout 2 --max-time 3 -w "%{http_code} %{time_connect}" "https://$target/" -k 2>/dev/null)"
		code="$(printf '%s' "$out" | awk '{print $1}')"
		t1="$(printf '%s' "$out" | awk '{printf "%d", $2 * 1000}')"
		if [ -n "$code" ] && [ "$code" != "000" ]; then
			printf 'OK (%sms)' "$t1"
			return 0
		fi
		printf 'FAIL'
		return 1
	elif command -v nc >/dev/null 2>&1; then
		if nc -z -w 2 "$target" 443 >/dev/null 2>&1; then
			printf 'OK'
			return 0
		fi
	fi
	printf 'FAIL'
	return 1
}

probe_http204() {
	local url="$1" code=""
	if command -v curl >/dev/null 2>&1; then
		code="$(curl -s -o /dev/null --interface "$NIC" --connect-timeout 2 --max-time 3 -w "%{http_code}" "$url" 2>/dev/null)"
		if [ "$code" = "204" ]; then
			printf 'OK (204)'
		elif [ "$code" = "000" ] || [ -z "$code" ]; then
			printf 'FAIL'
		else
			printf 'HIJACKED (HTTP %s)' "$code"
		fi
	elif command -v uclient-fetch >/dev/null 2>&1; then
		if uclient-fetch -q --timeout=3 -O /dev/null "$url" >/dev/null 2>&1; then
			printf 'OK'
		else
			printf 'FAIL'
		fi
	else
		printf 'N/A'
	fi
}

P_204_MIUI="$(probe_http204 "http://connect.rom.miui.com/generate_204")"
P_204_HW="$(probe_http204 "http://connectivitycheck.platform.hicloud.com/generate_204")"
P_ALI_6="$(probe_tcp443 "223.6.6.6")"
P_ALI_5="$(probe_tcp443 "223.5.5.5")"
P_DNSPOD="$(probe_tcp443 "1.12.12.12")"
P_TX="$(probe_tcp443 "120.53.53.53")"
P_BAIDU="$(probe_tcp443 "180.76.76.76")"
P_360="$(probe_tcp443 "101.226.4.6")"
P_114="$(probe_tcp443 "114.114.114.114")"
P_CERNET="$(probe_tcp443 "202.112.14.151")"

# Dual-stack IPv6 diagnostics
V6_JSON="$(/usr/lib/mentohust/ipv6_helper.sh diag "$NIC" 2>/dev/null || printf '{"status":"none","addr":"无","gateway":"无","reach":"未配置"}')"
V6_STATUS="$(printf '%s' "$V6_JSON" | jsonfilter -e '@.status' 2>/dev/null || echo none)"
V6_ADDR="$(printf '%s' "$V6_JSON" | jsonfilter -e '@.addr' 2>/dev/null || echo 无)"
V6_GW="$(printf '%s' "$V6_JSON" | jsonfilter -e '@.gateway' 2>/dev/null || echo 无)"
V6_REACH="$(printf '%s' "$V6_JSON" | jsonfilter -e '@.reach' 2>/dev/null || echo 未配置)"

# Physical link health summary
LINK_WARN=""
if [ "$CARRIER" = "1" ]; then
	if [ "$DUPLEX" = "half" ]; then
		LINK_WARN="检测到半双工协商 (${SPEED}Mb/s)，疑似网线或墙口氧化接触不良"
	elif [ "${RX_ERR:-0}" -gt 0 ] || [ "${TX_ERR:-0}" -gt 0 ]; then
		LINK_WARN="网卡存在硬件误码 (RX_ERR=$RX_ERR, TX_ERR=$TX_ERR)"
	fi
fi

# Path MTU discovery (read-only live check without mutating NIC MTU unless already at orig)
PATH_MTU="N/A"
if [ -x /usr/sbin/mentohust ] && command -v jsonfilter >/dev/null 2>&1; then
	config_get MTU_HOST config mtu_probe_host "223.6.6.6"
	_mtu_json="$(/usr/sbin/mentohust --probe-mtu -n "$NIC" -o "$MTU_HOST" 2>/dev/null)"
	_mtu_ok="$(printf '%s' "$_mtu_json" | jsonfilter -e '@.ok' 2>/dev/null)"
	_mtu_val="$(printf '%s' "$_mtu_json" | jsonfilter -e '@.mtu' 2>/dev/null)"
	_mtu_tgt="$(printf '%s' "$_mtu_json" | jsonfilter -e '@.target' 2>/dev/null)"
	if [ "$_mtu_ok" = "true" ] && [ -n "$_mtu_val" ]; then
		PATH_MTU="${_mtu_val} (via ${_mtu_tgt})"
	else
		PATH_MTU="探测失败 (ICMP 可能被禁)"
	fi
fi

NOW_STR="$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null)"
CUR_YEAR="$(date +%Y 2>/dev/null || echo 1970)"
CLOCK_OK="正常"
[ "$CUR_YEAR" -lt 2025 ] 2>/dev/null && CLOCK_OK="异常 (年份 $CUR_YEAR，疑似 NTP UDP 123 被封)"

# Parse current state (sanitized)
MH_STATE="stopped"
MH_UPTIME="0"
MH_REAUTH="0"
MH_SWITCH="0"
MH_RESET="0"
MH_MSG=""
MH_USER_MASKED=""
if [ -r "$STATE_FILE" ] && command -v jsonfilter >/dev/null 2>&1; then
	MH_STATE="$(jsonfilter -i "$STATE_FILE" -e '@.state_text' 2>/dev/null || echo unknown)"
	MH_UPTIME="$(jsonfilter -i "$STATE_FILE" -e '@.uptime_sec' 2>/dev/null || echo 0)"
	MH_REAUTH="$(jsonfilter -i "$STATE_FILE" -e '@.reauth_count' 2>/dev/null || echo 0)"
	MH_SWITCH="$(jsonfilter -i "$STATE_FILE" -e '@.switch_count' 2>/dev/null || echo 0)"
	MH_RESET="$(jsonfilter -i "$STATE_FILE" -e '@.soft_reset_count' 2>/dev/null || echo 0)"
	MH_MSG="$(jsonfilter -i "$STATE_FILE" -e '@.last_server_msg' 2>/dev/null || echo '')"
	_raw_u="$(jsonfilter -i "$STATE_FILE" -e '@.active_username' 2>/dev/null || echo '')"
	[ -n "$_raw_u" ] && MH_USER_MASKED="$(mh_mask_user "$_raw_u")"
fi

# Summarize last 24h metrics from RAM ring log
M_OFFLINE=0 M_KICKED=0 M_FAIL=0 M_POK=0 M_PFAIL=0 M_AVG_MS="N/A" M_MAX_MS="N/A"
if [ -r "$METRICS_FILE" ]; then
	NOW_EPOCH="$(date +%s 2>/dev/null || echo 0)"
	CUTOFF=$((NOW_EPOCH - 86400))
	eval "$(awk -v cut="$CUTOFF" '
	BEGIN { off=0; kick=0; fail=0; pok=0; pfail=0; sum=0; cnt=0; maxms=0 }
	{
		ts=0; ms=-1; ev=""
		if (match($0, /"ts":[0-9]+/)) ts=substr($0, RSTART+5, RLENGTH-5)+0
		if (cut > 0 && ts > 0 && ts < cut) next
		if (match($0, /"event":"[^"]+"/)) ev=substr($0, RSTART+9, RLENGTH-10)
		if (match($0, /"ms":-?[0-9]+/)) ms=substr($0, RSTART+5, RLENGTH-5)+0
		if (ev=="offline") off++
		else if (ev=="kicked") kick++
		else if (ev=="auth_fail") fail++
		else if (ev=="probe_ok") { pok++; if (ms>=0) { sum+=ms; cnt++; if (ms>maxms) maxms=ms } }
		else if (ev=="probe_fail") pfail++
	}
	END {
		printf "M_OFFLINE=%d M_KICKED=%d M_FAIL=%d M_POK=%d M_PFAIL=%d ", off, kick, fail, pok, pfail
		if (cnt > 0) printf "M_AVG_MS=\"%d ms\" M_MAX_MS=\"%d ms\"\n", int(sum/cnt), maxms
		else printf "M_AVG_MS=\"N/A\" M_MAX_MS=\"N/A\"\n"
	}' "$METRICS_FILE")"
fi

if [ "$1" = "json" ]; then
	printf '{\n'
	printf '  "time": "%s",\n' "$(mh_json_escape "$NOW_STR")"
	printf '  "clock_status": "%s",\n' "$(mh_json_escape "$CLOCK_OK")"
	printf '  "nic": "%s",\n' "$(mh_json_escape "$NIC")"
	printf '  "carrier": %s,\n' "$([ "$CARRIER" = "1" ] && echo true || echo false)"
	printf '  "speed": "%s",\n' "$(mh_json_escape "${SPEED}Mb/s ($DUPLEX)")"
	printf '  "link_warning": "%s",\n' "$(mh_json_escape "$LINK_WARN")"
	printf '  "current_mtu": %s,\n' "${CUR_MTU:-1500}"
	printf '  "path_mtu": "%s",\n' "$(mh_json_escape "$PATH_MTU")"
	printf '  "rx_errors": %s,\n' "${RX_ERR:-0}"
	printf '  "tx_errors": %s,\n' "${TX_ERR:-0}"
	printf '  "rx_dropped": %s,\n' "${RX_DROP:-0}"
	printf '  "ipv4": "%s",\n' "$(mh_json_escape "${IPV4:-无}")"
	printf '  "gateway": "%s",\n' "$(mh_json_escape "${GW:-无}")"
	printf '  "gw_loss": "%s",\n' "$(mh_json_escape "$GW_LOSS")"
	printf '  "gw_avg": "%s",\n' "$(mh_json_escape "$GW_AVG")"
	printf '  "ipv6": %s,\n' "$V6_JSON"
	printf '  "probes": {\n'
	printf '    "miui_204": "%s",\n' "$(mh_json_escape "$P_204_MIUI")"
	printf '    "hicloud_204": "%s",\n' "$(mh_json_escape "$P_204_HW")"
	printf '    "ali_223_6_6_6_443": "%s",\n' "$(mh_json_escape "$P_ALI_6")"
	printf '    "ali_223_5_5_5_443": "%s",\n' "$(mh_json_escape "$P_ALI_5")"
	printf '    "dnspod_1_12_12_12_443": "%s",\n' "$(mh_json_escape "$P_DNSPOD")"
	printf '    "tencent_120_53_53_53_443": "%s",\n' "$(mh_json_escape "$P_TX")"
	printf '    "baidu_180_76_76_76_443": "%s",\n' "$(mh_json_escape "$P_BAIDU")"
	printf '    "q360_101_226_4_6_443": "%s",\n' "$(mh_json_escape "$P_360")"
	printf '    "dns114_114_114_114_114_443": "%s",\n' "$(mh_json_escape "$P_114")"
	printf '    "cernet_202_112_14_151_443": "%s"\n' "$(mh_json_escape "$P_CERNET")"
	printf '  },\n'
	printf '  "summary_24h": {\n'
	printf '    "offline": %d,\n' "$M_OFFLINE"
	printf '    "kicked": %d,\n' "$M_KICKED"
	printf '    "auth_fail": %d,\n' "$M_FAIL"
	printf '    "probe_ok": %d,\n' "$M_POK"
	printf '    "probe_fail": %d,\n' "$M_PFAIL"
	printf '    "probe_avg_ms": "%s",\n' "$(mh_json_escape "$M_AVG_MS")"
	printf '    "probe_max_ms": "%s"\n' "$(mh_json_escape "$M_MAX_MS")"
	printf '  }\n'
	printf '}\n'
	exit 0
fi

# Sanitized plain-text report (safe to share for troubleshooting / support)
cat <<EOF
=== 校园网诊断与 24 小时质量报告（已脱敏） ===
生成时间: $NOW_STR
系统时钟: $CLOCK_OK

[1. 物理链路与双栈 IP]
- 出口网卡: $NIC (Carrier=$CARRIER, 速率=${SPEED}Mb/s, 双工=$DUPLEX)
- 链路告警: ${LINK_WARN:-无异常}
- 网卡 MTU: 当前=${CUR_MTU}, 实测路径 MTU=${PATH_MTU}
- 网卡误码: RX_ERR=$RX_ERR, TX_ERR=$TX_ERR, RX_DROP=$RX_DROP
- 当前 IPv4: ${IPV4:-未获取} | 默认网关: ${GW:-未获取} (4 包丢包=$GW_LOSS, 平均=$GW_AVG)
- 当前 IPv6: ${V6_ADDR} | 网关: ${V6_GW} | 连通性: ${V6_REACH}

[2. 认证状态]
- 状态: $MH_STATE (账号: ${MH_USER_MASKED:-无})
- 当前在线时长: ${MH_UPTIME}s | 累计重连: $MH_REAUTH | 切号: $MH_SWITCH | 软重置: $MH_RESET
- 最近服务器提示: ${MH_MSG:-无}

[3. 出口直连与国内 DoH/公共节点封锁矩阵（绕过代理）]
- 小米 204 (Captive Portal):  $P_204_MIUI
- 华为 204 (Captive Portal):  $P_204_HW
- 阿里 DoH 223.6.6.6:443:     $P_ALI_6
- 阿里 DoH 223.5.5.5:443:     $P_ALI_5
- 腾讯 DoH 1.12.12.12:443:    $P_DNSPOD
- 腾讯 DoH 120.53.53.53:443:  $P_TX
- 百度 DNS 180.76.76.76:443:  $P_BAIDU
- 360  DoH 101.226.4.6:443:   $P_360
- 114  DNS 114.114.114.114:   $P_114
- 教育网   202.112.14.151:    $P_CERNET

[4. 近 24 小时质量统计（内存记录）]
- 静默掉线次数: $M_OFFLINE | 被顶号/踢下线: $M_KICKED | 认证失败: $M_FAIL
- 外网探测: 成功 $M_POK 次 / 失败 $M_PFAIL 次 | 平均延迟: $M_AVG_MS | 峰值延迟: $M_MAX_MS
EOF
