#!/bin/sh
# Multi-provider lightweight notification sender for MentoHUST events

. /lib/functions.sh
. /usr/lib/mentohust/common.sh

http_post_json() {
	local url="$1"
	local payload="$2"
	local auth_header="$3"

	if command -v curl >/dev/null 2>&1; then
		if [ -n "$auth_header" ]; then
			curl -fsS --max-time 6 -X POST -H "Content-Type: application/json" -H "$auth_header" -d "$payload" "$url" >/dev/null 2>&1
		else
			curl -fsS --max-time 6 -X POST -H "Content-Type: application/json" -d "$payload" "$url" >/dev/null 2>&1
		fi
		return $?
	elif command -v uclient-fetch >/dev/null 2>&1; then
		local tmp="/tmp/mh_notify_$$.json"
		printf '%s' "$payload" > "$tmp"
		uclient-fetch -q --timeout=6 --post-file="$tmp" -O /dev/null "$url" >/dev/null 2>&1
		local rc=$?
		rm -f "$tmp"
		return $rc
	fi
	return 1
}

send_notify() {
	local title="$1"
	local body="$2"
	local force="${3:-0}"

	config_load mentohust
	local en provider url token
	config_get en config notify_enable "0"
	config_get provider config notify_provider "bark"
	config_get url config notify_url ""
	config_get token config notify_token ""

	if [ "$force" != "force" ] && [ "$en" != "1" ]; then
		return 0
	fi
	[ -n "$url" ] || return 1

	local t_esc b_esc payload
	t_esc="$(mh_json_escape "$title")"
	b_esc="$(mh_json_escape "$body")"

	case "$provider" in
		bark)
			# Accept full Bark URL (https://api.day.app/KEY or custom server)
			local bark_base="${url%/}"
			payload="{\"title\":\"$t_esc\",\"body\":\"$b_esc\",\"group\":\"MentoHUST\"}"
			http_post_json "$bark_base" "$payload" ""
			;;
		feishu)
			payload="{\"msg_type\":\"text\",\"content\":{\"text\":\"$t_esc\\n$b_esc\"}}"
			http_post_json "$url" "$payload" ""
			;;
		dingtalk)
			payload="{\"msgtype\":\"text\",\"text\":{\"content\":\"$t_esc\\n$b_esc\"}}"
			http_post_json "$url" "$payload" ""
			;;
		serverchan)
			# url can be full https://sctapi.ftqq.com/SENDKEY.send or bare SENDKEY
			local sc_url="$url"
			case "$sc_url" in
				http://*|https://*) ;;
				*) sc_url="https://sctapi.ftqq.com/${sc_url}.send" ;;
			esac
			payload="{\"title\":\"$t_esc\",\"desp\":\"$b_esc\"}"
			http_post_json "$sc_url" "$payload" ""
			;;
		telegram)
			# url = bot token or full sendMessage URL, token = chat_id
			local tg_url="$url"
			case "$tg_url" in
				http://*|https://*) ;;
				*) tg_url="https://api.telegram.org/bot${tg_url}/sendMessage" ;;
			esac
			local chat_esc
			chat_esc="$(mh_json_escape "$token")"
			payload="{\"chat_id\":\"$chat_esc\",\"text\":\"$t_esc\\n$b_esc\"}"
			http_post_json "$tg_url" "$payload" ""
			;;
		webhook|*)
			local auth=""
			[ -n "$token" ] && auth="Authorization: Bearer $token"
			payload="{\"source\":\"openwrt-mentohust\",\"title\":\"$t_esc\",\"message\":\"$b_esc\",\"event\":\"$(mh_json_escape "$MH_EVENT")\",\"account\":\"$(mh_json_escape "$MH_ACCOUNT_LABEL")\",\"ip\":\"$(mh_json_escape "$MH_IP")\"}"
			http_post_json "$url" "$payload" "$auth"
			;;
	esac
}

case "$1" in
	test)
		MH_EVENT="test"
		MH_ACCOUNT_LABEL="测试"
		MH_IP="$(ip -4 addr show 2>/dev/null | awk '/inet / && !/127\.0\.0\.1/{print $2; exit}')"
		send_notify "MentoHUST 通知测试" "这是一条来自 OpenWrt MentoHUST 的测试通知 ($(date '+%Y-%m-%d %H:%M:%S'))" "force"
		;;
	send)
		send_notify "$2" "$3" "0"
		;;
	*)
		exit 1
		;;
esac
