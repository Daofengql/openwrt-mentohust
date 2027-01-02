#!/bin/sh
# Safe UCI configuration export & validated import for /etc/config/mentohust

CFG="/etc/config/mentohust"
BAK="/tmp/mentohust.config.bak"

do_export() {
	local sanitize="${1:-0}"
	printf '# OpenWrt MentoHUST Backup v0.5.0 (%s)\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
	if [ "$sanitize" = "1" ]; then
		sed -E "s/^([[:space:]]*option[[:space:]]+(password|notify_token|notify_url)[[:space:]]+)'[^']*'/\\1'***REDACTED***'/" "$CFG"
	else
		cat "$CFG"
	fi
}

do_import() {
	local infile="$1"
	local tmp="/tmp/mentohust_import_$$.cfg"
	[ -r "$infile" ] || { printf '{"ok":false,"error":"导入文件不可读"}\n'; return 1; }

	# Strip CR and strictly validate every non-empty, non-comment line as pure UCI
	tr -d '\r' < "$infile" > "$tmp"
	if [ ! -s "$tmp" ] || [ "$(wc -c < "$tmp")" -gt 65536 ]; then
		rm -f "$tmp"
		printf '{"ok":false,"error":"配置文件大小无效"}\n'
		return 1
	fi

	local bad_line
	bad_line="$(awk '
		/^[[:space:]]*$/ || /^[[:space:]]*#/ { next }
		/^[[:space:]]*config[[:space:]]+(mentohust|account)([[:space:]]+'\''[a-zA-Z0-9_]+'\'')?[[:space:]]*$/ { has_sec=1; next }
		/^[[:space:]]*(option|list)[[:space:]]+[a-zA-Z0-9_]+[[:space:]]+'\''[^'\'']*'\''[[:space:]]*$/ { next }
		{ print NR ": " $0; exit 1 }
		END { if (!has_sec) { print "missing config mentohust/account section"; exit 1 } }
	' "$tmp")"
	if [ $? -ne 0 ]; then
		rm -f "$tmp"
		printf '{"ok":false,"error":"配置格式校验未通过，已拒绝导入"}\n'
		return 1
	fi

	[ -f "$CFG" ] && cp "$CFG" "$BAK"
	chmod 600 "$tmp"
	mv "$tmp" "$CFG"
	uci show mentohust >/dev/null 2>&1 || {
		[ -f "$BAK" ] && cp "$BAK" "$CFG"
		printf '{"ok":false,"error":"UCI 解析失败，已回滚原配置"}\n'
		return 1
	}
	/etc/init.d/mentohust reload >/dev/null 2>&1 &
	logger -t mentohust "已导入并应用 MentoHUST 配置文件"
	printf '{"ok":true}\n'
	return 0
}

case "$1" in
	export) do_export "$2" ;;
	import) do_import "$2" ;;
	*) exit 1 ;;
esac
