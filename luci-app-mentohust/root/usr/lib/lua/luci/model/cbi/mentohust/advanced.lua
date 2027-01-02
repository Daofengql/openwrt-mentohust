local m, s, o

m = Map("mentohust", translate("Anti-Detect & Hooks"),
	translate("Optional OpenWrt 24.10 fw4 network hygiene helpers, HTTP clock sync, push notifications, and custom lifecycle hooks."))

s = m:section(NamedSection, "config", "mentohust")
s.addremove = false
s:tab("hygiene", translate("Anti-Detect, MTU & Clock"))
s:tab("notify", translate("Push Notifications"))
s:tab("hooks", translate("Custom Event Hooks"))
s:tab("backup", translate("Config Backup / Restore"))

-- Tab 1: Anti-Detect, MTU & Clock
o = s:taboption("hygiene", Flag, "anti_detect_ttl", translate("Fix Outgoing TTL=64 & IPv6 Hop-Limit=64"))
o.description = translate("Writes a native OpenWrt fw4/nftables mangle rule (with iptables fallback) for the WAN interface.")
o.default = "0"
o.rmempty = false

o = s:taboption("hygiene", Flag, "ntp_intercept_enable", translate("Transparently Redirect LAN NTP (UDP 123) to Router"))
o.description = translate("Redirects all LAN UDP 123 NTP traffic to router sysntpd via fw4 dstnat (enables LAN time sync when campus blocks UDP 123 and eliminates clock-skew multi-device fingerprints).")
o.default = "0"
o.rmempty = false

o = s:taboption("hygiene", Flag, "dhcp_spoof_enable", translate("Spoof WAN DHCP Hostname & VendorID"))
o.description = translate("Replaces default 'OpenWrt' DHCP hostname on WAN with a standard desktop identity.")
o.default = "0"
o.rmempty = false

o = s:taboption("hygiene", Value, "dhcp_spoof_hostname", translate("DHCP Hostname"))
o.default = "DESKTOP-WIN11PC"
o:depends("dhcp_spoof_enable", "1")

o = s:taboption("hygiene", DummyValue, "_rand_host", translate("Randomize Hostname"))
o.template = "mentohust/hostname_rand"
o:depends("dhcp_spoof_enable", "1")

o = s:taboption("hygiene", Value, "dhcp_spoof_vendorid", translate("DHCP VendorID (Option 60)"))
o.default = "MSFT 5.0"
o:depends("dhcp_spoof_enable", "1")

o = s:taboption("hygiene", Flag, "http_timesync_enable", translate("HTTP Fallback Clock Sync"))
o.description = translate("Syncs router clock from HTTP Date headers after auth/bypass if system year is invalid (fixes blocked UDP 123 NTP).")
o.default = "1"
o.rmempty = false

o = s:taboption("hygiene", DummyValue, "_timesync_btn", translate("Sync Clock Now"))
o.template = "mentohust/timesync_btn"

o = s:taboption("hygiene", Flag, "mtu_auto_enable", translate("Auto Path MTU Discovery (Per-Account)"))
o.description = translate("Automatically probes real Path MTU (DF-bit ICMP + RFC 1191 + binary search) after auth/switch to prevent 2.2s SSL stalls and high packet loss caused by per-account/MAC MTU mismatch (e.g. 1492/1480). Restores 1500 in no-auth home networks.")
o.default = "1"
o.rmempty = false

o = s:taboption("hygiene", Value, "mtu_probe_host", translate("MTU Probe Target"))
o.description = translate("Primary host for DF-bit Path MTU probing (falls back to 223.6.6.6 / 1.12.12.12 / 120.53.53.53).")
o.default = "223.6.6.6"
o.rmempty = true

o = s:taboption("hygiene", Flag, "mtu_mss_clamp", translate("Auto fw4 TCP MSS Clamping"))
o.description = translate("Automatically adds a dynamic fw4/nftables MSS clamping rule when applied WAN MTU is below 1500.")
o.default = "1"
o.rmempty = false

o = s:taboption("hygiene", DummyValue, "_mtu_probe_btn", translate("Probe & Apply MTU Now"))
o.template = "mentohust/mtu_probe_btn"

-- Tab 2: Push Notifications
o = s:taboption("notify", Flag, "notify_enable", translate("Enable Push Notifications"))
o.default = "0"
o.rmempty = false

o = s:taboption("notify", ListValue, "notify_provider", translate("Notification Provider"))
o.default = "bark"
o:value("bark", "Bark")
o:value("feishu", translate("Feishu / Lark Webhook"))
o:value("dingtalk", translate("DingTalk Webhook"))
o:value("serverchan", translate("ServerChan"))
o:value("telegram", "Telegram Bot")
o:value("webhook", translate("Custom JSON Webhook"))

o = s:taboption("notify", Value, "notify_url", translate("Push URL / Key"))
o.description = translate("Bark URL (https://api.day.app/KEY), Feishu/DingTalk webhook URL, ServerChan SendKey, or Telegram Bot Token.")
o.rmempty = true

o = s:taboption("notify", Value, "notify_token", translate("Extra Token / Chat ID"))
o.description = translate("Telegram Chat ID, or optional Bearer token for Custom Webhook.")
o.password = true
o.rmempty = true

o = s:taboption("notify", MultiValue, "notify_events", translate("Trigger Events"))
o.delimiter = " "
o.widget = "checkbox"
o:value("auth_success", translate("Auth Success"))
o:value("offline", translate("Offline / Reauth"))
o:value("account_switch", translate("Account Switch"))
o:value("kicked", translate("Kicked / Multi-Login"))
o:value("auth_fail", translate("Auth Failure"))
o:value("soft_reset", translate("WAN Soft-Reset"))
o:value("bypass", translate("Entered No-Auth Bypass"))
o:value("sleep", translate("Curfew Sleep / Wake"))
o:value("link_warn", translate("Physical Link Anomaly"))

o = s:taboption("notify", DummyValue, "_notify_test", translate("Test Notification"))
o.template = "mentohust/notify_test"

-- Tab 3: Custom Event Hooks
o = s:taboption("hooks", Value, "hook_auth_success", translate("On Auth Success Command"))
o.description = translate("Executed asynchronously after 802.1X succeeds (e.g. ePortal secondary login or DDNS refresh). Receives MH_NIC, MH_IP, MH_ACCOUNT_LABEL.")
o.placeholder = "/root/eportal_login.sh"
o.rmempty = true

o = s:taboption("hooks", Value, "hook_offline", translate("On Offline / Kicked Command"))
o.placeholder = ""
o.rmempty = true

o = s:taboption("hooks", Value, "hook_account_switch", translate("On Account Switch Command"))
o.placeholder = ""
o.rmempty = true

-- Tab 4: Backup & Restore
o = s:taboption("backup", DummyValue, "_backup_restore", translate("Backup & Restore"))
o.template = "mentohust/backup_restore"

return m
