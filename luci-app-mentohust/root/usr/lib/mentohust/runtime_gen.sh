#!/bin/sh
# Generate /var/run/mentohust.runtime.conf (mode 0600) from UCI mentohust config

. /lib/functions.sh

OUT="${1:-/var/run/mentohust.runtime.conf}"
TMP="${OUT}.tmp"
ORIG_MAC_FILE="/var/run/mentohust.orig_mac"
ACC_TMP="/var/run/mentohust.acc.tmp"

umask 077
: > "$TMP"
: > "$ACC_TMP"

config_load mentohust

wopt() {
	local key="$1" uci_opt="$2" def="$3" val
	config_get val config "$uci_opt" "$def"
	printf '%s=%s\n' "$key" "$val" >> "$TMP"
}

wopt "probe_mode" "probe_mode" "auto"
wopt "probe_targets" "probe_targets" "http://connect.rom.miui.com/generate_204,http://connectivitycheck.platform.hicloud.com/generate_204,223.6.6.6:443,1.12.12.12:443,120.53.53.53:443"
wopt "probe_interval" "probe_interval" "60"
wopt "probe_fail_threshold" "probe_fail_threshold" "2"
wopt "probe_bind_nic" "probe_bind_nic" "1"
wopt "bypass_when_online" "bypass_when_online" "1"
wopt "backoff_enable" "backoff_enable" "1"
wopt "backoff_max" "backoff_max" "300"
wopt "sleep_window" "sleep_window" ""
wopt "daily_reauth" "daily_reauth" ""
wopt "kick_policy" "kick_policy" "switch"
wopt "kick_cooldown" "kick_cooldown" "300"
wopt "account_fail_threshold" "account_fail_threshold" "3"
wopt "account_cooldown" "account_cooldown" "600"
wopt "soft_reset_enable" "soft_reset_enable" "0"
wopt "soft_reset_threshold" "soft_reset_threshold" "4"
wopt "soft_reset_interval" "soft_reset_interval" "600"
wopt "qos_failover_enable" "qos_failover_enable" "0"
wopt "qos_rtt_threshold_ms" "qos_rtt_threshold_ms" "300"
wopt "qos_loss_threshold_pct" "qos_loss_threshold_pct" "40"
wopt "qos_trigger_count" "qos_trigger_count" "3"
wopt "link_warn_enable" "link_warn_enable" "1"

printf 'hook_script=/usr/lib/mentohust/hook.sh\n' >> "$TMP"
printf 'net_helper=/usr/lib/mentohust/net_helper.sh\n' >> "$TMP"
printf 'state_file=/var/run/mentohust.state\n' >> "$TMP"
printf 'metrics_file=/tmp/mentohust_metrics.jsonl\n' >> "$TMP"
printf 'switch_cmd_file=/var/run/mentohust.switch\n' >> "$TMP"
if [ -r "$ORIG_MAC_FILE" ]; then
	printf 'original_mac=%s\n' "$(head -n 1 "$ORIG_MAC_FILE")" >> "$TMP"
fi

ACC_COUNT=0
collect_account() {
	local sec="$1"
	local en prio label user pass mac sched mtu
	config_get en "$sec" enable "1"
	config_get prio "$sec" priority "50"
	config_get label "$sec" label ""
	config_get user "$sec" username ""
	config_get pass "$sec" password ""
	config_get mac "$sec" mac ""
	config_get sched "$sec" schedule ""
	config_get mtu "$sec" mtu ""

	[ -n "$user" ] && [ -n "$pass" ] || return 0
	case "$prio" in
		''|*[!0-9]*) prio=50 ;;
	esac
	case "$mtu" in
		''|*[!0-9]*) mtu="" ;;
	esac
	[ -n "$label" ] || label="$user"
	printf '%06d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$prio" "$sec" "$en" "$label" "$user" "$pass" "$mac" "$sched" "$mtu" >> "$ACC_TMP"
	[ "$en" = "1" ] && ACC_COUNT=$((ACC_COUNT + 1))
}

config_foreach collect_account account

if [ -s "$ACC_TMP" ]; then
	sort "$ACC_TMP" | while IFS="$(printf '\t')" read -r _prio sec en label user pass mac sched mtu; do
		{
			printf '\n[account]\n'
			printf 'id=%s\n' "$sec"
			printf 'label=%s\n' "$label"
			printf 'username=%s\n' "$user"
			printf 'password=%s\n' "$pass"
			printf 'mac=%s\n' "$mac"
			printf 'schedule=%s\n' "$sched"
			printf 'mtu=%s\n' "$mtu"
			printf 'enabled=%s\n' "$en"
		} >> "$TMP"
	done
fi

# Backward-compatible fallback: use legacy username/password in config section
config_get LEG_USER config username ""
config_get LEG_PASS config password ""
if [ -n "$LEG_USER" ] && [ -n "$LEG_PASS" ] && [ "$ACC_COUNT" -eq 0 ]; then
	{
		printf '\n[account]\n'
		printf 'id=legacy\n'
		printf 'label=主账号\n'
		printf 'username=%s\n' "$LEG_USER"
		printf 'password=%s\n' "$LEG_PASS"
		printf 'mac=\n'
		printf 'schedule=\n'
		printf 'enabled=1\n'
	} >> "$TMP"
	ACC_COUNT=1
fi

rm -f "$ACC_TMP"

if [ "$ACC_COUNT" -eq 0 ]; then
	rm -f "$TMP"
	exit 1
fi

chmod 600 "$TMP"
mv "$TMP" "$OUT"
exit 0
