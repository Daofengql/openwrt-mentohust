local sys = require "luci.sys"
local fs = require "nixio.fs"
local m, s, o

local function nic_label(dev)
	local carrier = (fs.readfile("/sys/class/net/" .. dev .. "/carrier") or ""):gsub("%s+", "")
	local speed = (fs.readfile("/sys/class/net/" .. dev .. "/speed") or ""):gsub("%s+", "")
	local ip4 = (sys.exec("ip -4 addr show dev " .. dev .. " 2>/dev/null | awk '/inet /{split($2,a,\"/\"); print a[1]; exit}'") or ""):gsub("%s+", "")
	local info = {}
	if carrier == "1" then
		if tonumber(speed) and tonumber(speed) > 0 then
			info[#info + 1] = speed .. "Mb/s"
		else
			info[#info + 1] = "UP"
		end
	else
		info[#info + 1] = "未插线"
	end
	if ip4 ~= "" then
		info[#info + 1] = ip4
	end
	return dev .. " (" .. table.concat(info, ", ") .. ")"
end

m = Map("mentohust", translate("Basic & Resilience"),
	translate("Core 802.1X authentication parameters, travel no-auth bypass, drop detection, and curfew scheduling."))

s = m:section(NamedSection, "config", "mentohust")
s.addremove = false
s:tab("basic", translate("Basic 802.1X"))
s:tab("resilience", translate("Drop Detection & Travel Bypass"))
s:tab("schedule", translate("Schedule & Link Recovery"))

-- Tab 1: Basic 802.1X
o = s:taboption("basic", Flag, "enable", translate("Enable"))
o.rmempty = false

o = s:taboption("basic", Value, "interface", translate("Network interface"))
for _, dev in ipairs(sys.net.devices()) do
	if dev ~= "lo" and dev:match("^[a-zA-Z0-9_.:-]+$") then
		o:value(dev, nic_label(dev))
	end
end
o.rmempty = false

o = s:taboption("basic", Value, "username", translate("Fallback Username"))
o.description = translate("Used only when no enabled account exists in Account Pool.")
o.rmempty = true

o = s:taboption("basic", Value, "password", translate("Fallback Password"))
o.password = true
o.rmempty = true

o = s:taboption("basic", ListValue, "multicast_address", translate("Multicast Address"))
o.default = "1"
o:value("0", translate("Standard"))
o:value("1", translate("Ruijie"))
o:value("2", translate("Searle"))

o = s:taboption("basic", ListValue, "dhcp_mode", translate("DHCP Mode"))
o.default = "3"
o:value("0", translate("None"))
o:value("1", translate("Two-factor authentication"))
o:value("2", translate("After authentication"))
o:value("3", translate("Before authentication"))

o = s:taboption("basic", Value, "dhcp_script", translate("DHCP Script"))
o.description = translate("Default udhcpc (auto-reuses OpenWrt netifd).")
o.default = "udhcpc"
o.rmempty = true

o = s:taboption("basic", Value, "version", translate("Client Version Number"))
o.description = translate("Default 0.00, indicating compatibility with xrgsu.")
o.default = "5.00"
o.rmempty = false

o = s:taboption("basic", Value, "datafile", translate("Custom Data File (data.mpf)"))
o.placeholder = "/etc/mentohust/data.mpf"
o.rmempty = true

o = s:taboption("basic", DummyValue, "_mpf_upload", translate("Upload data.mpf"))
o.template = "mentohust/mpf_upload"

o = s:taboption("basic", Value, "ipaddr", translate("IP address"))
o.description = translate("Leave blank or set 0.0.0.0 to use local IP (DHCP)")
o.default = "0.0.0.0"
o.rmempty = true

o = s:taboption("basic", Value, "mask", translate("Subnet Mask"))
o.default = "255.255.255.0"
o.rmempty = false

o = s:taboption("basic", Value, "gateway", translate("Gateway"))
o.default = "0.0.0.0"
o.rmempty = false

o = s:taboption("basic", Value, "dns", translate("DNS"))
o.default = "0.0.0.0"
o.rmempty = true

o = s:taboption("basic", Value, "timeout", translate("Authentication Timeout (Seconds)"))
o.datatype = "range(1,99)"
o.default = "8"

o = s:taboption("basic", Value, "interval", translate("Response Interval (Seconds)"))
o.datatype = "range(5,999)"
o.default = "30"

o = s:taboption("basic", Value, "wait", translate("Await Failure(Seconds)"))
o.datatype = "range(1,99)"
o.default = "15"

o = s:taboption("basic", Value, "fail_number", translate("Allow Failure Count"))
o.description = translate("Default 0, indicating no limit.")
o.datatype = "uinteger"
o.default = "0"

-- Tab 2: Drop Detection & Travel Bypass
o = s:taboption("resilience", Flag, "bypass_when_online", translate("Auto-Bypass in No-Auth Networks"))
o.description = translate("When used at home/hotel/hotspot where WAN is already online without 802.1X, enter silent standby (no EAPOL spam, no MAC changes, no link reset).")
o.default = "1"
o.rmempty = false

o = s:taboption("resilience", ListValue, "probe_mode", translate("Drop Detection Mode"))
o.default = "auto"
o:value("auto", translate("Auto (HTTP 204 Captive Portal + TCP 443 fallback)"))
o:value("http204", translate("HTTP 204 Captive Portal Only"))
o:value("tcp", translate("TCP Port Connect Only"))
o:value("icmp", translate("ICMP Ping Only"))
o:value("off", translate("Disabled"))

o = s:taboption("resilience", Flag, "probe_bind_nic", translate("Bind Probe to WAN Interface"))
o.description = translate("Uses SO_BINDTODEVICE to bypass local transparent proxies (OpenClash/Mihomo) for accurate campus probing.")
o.default = "1"
o.rmempty = false

o = s:taboption("resilience", Value, "probe_targets", translate("Probe Targets"))
o.description = translate("Comma-separated HTTP 204 URLs and ip:port endpoints.")
o.default = "http://connect.rom.miui.com/generate_204,http://connectivitycheck.platform.hicloud.com/generate_204,223.6.6.6:443,1.12.12.12:443,120.53.53.53:443"

o = s:taboption("resilience", Value, "ping", translate("ICMP Ping Host"))
o.description = translate("Used when Drop Detection Mode is ICMP (0.0.0.0 defaults to 223.6.6.6).")
o.default = "0.0.0.0"

o = s:taboption("resilience", Value, "probe_interval", translate("Probe Interval (Seconds)"))
o.datatype = "range(15,600)"
o.default = "60"

o = s:taboption("resilience", Value, "probe_fail_threshold", translate("Probe Failure Threshold"))
o.datatype = "range(1,10)"
o.default = "2"

-- Tab 3: Schedule & Link Recovery
o = s:taboption("schedule", Flag, "backoff_enable", translate("Exponential Backoff Retry"))
o.description = translate("Gradually increases retry interval during outages to protect syslog and prevent account lockout.")
o.default = "1"
o.rmempty = false

o = s:taboption("schedule", Value, "backoff_max", translate("Max Backoff Interval (Seconds)"))
o.datatype = "range(30,3600)"
o.default = "300"

o = s:taboption("schedule", Value, "sleep_window", translate("Curfew Sleep Window"))
o.description = translate("Pause authentication during campus curfew (e.g. 23:30-06:00) and auto-wake at end time. Leave blank to disable.")
o.placeholder = "23:30-06:00"
o.rmempty = true

o = s:taboption("schedule", Value, "daily_reauth", translate("Daily Scheduled Re-Auth"))
o.description = translate("Optional daily refresh time (HH:MM, e.g. 06:01). Leave blank to disable.")
o.placeholder = "06:01"
o.rmempty = true

o = s:taboption("schedule", Flag, "link_warn_enable", translate("Physical Link Anomaly Alerts"))
o.description = translate("Warns on dashboard & notifications when WAN negotiates Half-Duplex, drops from 1000Mb/s, or spikes RX/TX errors.")
o.default = "1"
o.rmempty = false

o = s:taboption("schedule", Flag, "soft_reset_enable", translate("Auto WAN Soft-Reset (Virtual Replug)"))
o.description = translate("Executes ip link down/up when 802.1X switch port hangs with zero responses. Automatically skipped if network is online.")
o.default = "0"
o.rmempty = false

o = s:taboption("schedule", Value, "soft_reset_threshold", translate("Soft-Reset Timeout Rounds"))
o.datatype = "range(2,20)"
o.default = "4"

o = s:taboption("schedule", Value, "soft_reset_interval", translate("Soft-Reset Min Interval (Seconds)"))
o.datatype = "range(120,86400)"
o.default = "600"

return m
