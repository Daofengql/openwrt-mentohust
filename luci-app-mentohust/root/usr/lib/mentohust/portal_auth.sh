#!/bin/sh
# Built-in lightweight Web Portal (ePortal / Dr.COM / SRUN) secondary authentication helper

. /lib/functions.sh
. /usr/lib/mentohust/common.sh

RUNTIME_CONF="/var/run/mentohust.runtime.conf"
PROBE_URL="http://connect.rom.miui.com/generate_204"

urlencode() {
	printf '%s' "$1" | awk '
	BEGIN { for (i = 0; i < 256; i++) ord[sprintf("%c", i)] = i }
	{
		n = length($0)
		for (i = 1; i <= n; i++) {
			c = substr($0, i, 1)
			if (c ~ /[A-Za-z0-9._~-]/) printf "%s", c
			else printf "%%%02X", ord[c]
		}
	}'
}

get_active_pass() {
	local target_id="$1"
	[ -r "$RUNTIME_CONF" ] || return 0
	awk -v tid="$target_id" '
		/^\[account\]/ { in_acc=1; id=""; pass=""; next }
		/^\[/ { in_acc=0; next }
		in_acc && /^id=/ { id=substr($0, 4) }
		in_acc && /^password=/ { pass=substr($0, 10); if (tid == "" || id == tid) { print pass; exit } }
	' "$RUNTIME_CONF"
}

check_portal_redirect() {
	local nic="$1"
	local out code loc=""
	if command -v curl >/dev/null 2>&1; then
		out="$(curl -s -D - -o /dev/null --interface "$nic" --connect-timeout 3 --max-time 5 "$PROBE_URL" 2>/dev/null)"
		code="$(printf '%s\n' "$out" | head -n 1 | awk '{print $2}')"
		loc="$(printf '%s\n' "$out" | grep -i '^Location:' | head -n 1 | sed 's/^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*//; s/\r$//')"
		printf '%s|%s\n' "${code:-000}" "$loc"
	else
		printf '000|\n'
	fi
}

subst_tpl() {
	local s="$1"
	# Replace {USER}, {PASS}, {IP}, {MAC}, {QUERY} safely via awk
	awk -v u="$P_USER_ENC" -v p="$P_PASS_ENC" -v ip="$P_IP" -v mac="$P_MAC" -v q="$P_QUERY" '
	{
		gsub(/\{USER\}/, u)
		gsub(/\{PASS\}/, p)
		gsub(/\{IP\}/, ip)
		gsub(/\{MAC\}/, mac)
		gsub(/\{QUERY\}/, q)
		print
	}' <<EOF
$s
EOF
}

do_portal() {
	local mode="${1:-run}"
	config_load mentohust
	local en method url body ctype nic
	config_get en config portal_enable "0"
	config_get method config portal_method "POST"
	config_get url config portal_url ""
	config_get body config portal_body ""
	config_get ctype config portal_content_type "application/x-www-form-urlencoded"
	config_get nic config interface ""

	if [ "$mode" != "test" ] && [ "$en" != "1" ]; then
		return 0
	fi
	[ -n "$url" ] || { printf '{"ok":false,"error":"未配置二次认证 URL"}\n'; return 1; }
	[ -n "$nic" ] || nic="$(mh_detect_wan_dev)"
	[ -n "$nic" ] || nic="eth0"

	local chk code loc query=""
	chk="$(check_portal_redirect "$nic")"
	code="${chk%%|*}"
	loc="${chk#*|}"
	if [ "$mode" != "test" ] && [ "$code" = "204" ]; then
		return 0
	fi
	[ -z "$loc" ] && loc="$MH_PORTAL_URL"
	case "$loc" in
		*\?*) query="${loc#*\?}" ;;
	esac

	local raw_user raw_pass raw_ip raw_mac
	raw_user="${MH_ACCOUNT_USER:-$(uci -q get mentohust.config.username)}"
	raw_pass="$(get_active_pass "$MH_ACCOUNT_ID")"
	[ -n "$raw_pass" ] || raw_pass="$(uci -q get mentohust.config.password)"
	raw_ip="${MH_IP:-$(ip -4 addr show dev "$nic" 2>/dev/null | awk '/inet /{split($2,a,"/"); print a[1]; exit}')}"
	raw_mac="$(cat "/sys/class/net/$nic/address" 2>/dev/null || echo "")"

	P_USER_ENC="$(urlencode "$raw_user")"
	P_PASS_ENC="$(urlencode "$raw_pass")"
	P_IP="$raw_ip"
	P_MAC="$raw_mac"
	P_QUERY="$(urlencode "$query")"

	local req_url req_body http_code="000"
	req_url="$(subst_tpl "$url")"
	req_body="$(subst_tpl "$body")"

	if command -v curl >/dev/null 2>&1; then
		if [ "$method" = "GET" ]; then
			http_code="$(curl -s -o /dev/null --interface "$nic" --connect-timeout 4 --max-time 8 -w "%{http_code}" "$req_url" 2>/dev/null)"
		else
			http_code="$(curl -s -o /dev/null --interface "$nic" --connect-timeout 4 --max-time 8 -w "%{http_code}" -X POST -H "Content-Type: $ctype" -d "$req_body" "$req_url" 2>/dev/null)"
		fi
	elif command -v uclient-fetch >/dev/null 2>&1; then
		if [ "$method" = "GET" ]; then
			uclient-fetch -q --timeout=6 -O /dev/null "$req_url" >/dev/null 2>&1 && http_code="200"
		else
			local tmp="/tmp/mh_portal_$$.dat"
			printf '%s' "$req_body" > "$tmp"
			uclient-fetch -q --timeout=6 --post-file="$tmp" -O /dev/null "$req_url" >/dev/null 2>&1 && http_code="200"
			rm -f "$tmp"
		fi
	fi

	sleep 1
	local after_chk after_code
	after_chk="$(check_portal_redirect "$nic")"
	after_code="${after_chk%%|*}"

	logger -t mentohust "Web 二次认证请求完成 (HTTP $http_code, 认证后 204 检测=$after_code)"
	printf '{"ok":%s,"http_code":"%s","after_204":"%s","portal_url":"%s"}\n' \
		"$([ "$after_code" = "204" ] && echo true || echo false)" \
		"$(mh_json_escape "$http_code")" "$(mh_json_escape "$after_code")" \
		"$(mh_json_escape "$loc")"
	[ "$after_code" = "204" ]
}

case "$1" in
	run) do_portal "run" >/dev/null ;;
	test) do_portal "test" ;;
	*) exit 1 ;;
esac
