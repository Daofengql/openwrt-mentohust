local m, s, o

m = Map("mentohust", translate("Account Pool"),
	translate("Configure unlimited campus accounts with priority failover, per-account MAC binding, and optional time schedules."))

-- Account Pool Table (Unlimited N Accounts)
s = m:section(TypedSection, "account", translate("Accounts"))
s.template = "cbi/tblsection"
s.addremove = true
s.anonymous = true
s.sortable = true

o = s:option(Flag, "enable", translate("Enable"))
o.default = "1"
o.rmempty = false

o = s:option(Value, "priority", translate("Priority"))
o.datatype = "uinteger"
o.default = "10"
o.size = 4

o = s:option(Value, "label", translate("Label"))
o.placeholder = "主号 / 室友A"

o = s:option(Value, "username", translate("Username"))
o.datatype = "string"

o = s:option(Value, "password", translate("Password"))
o.datatype = "string"
o.password = true

o = s:option(Value, "mac", translate("Bound MAC"))
o.datatype = "macaddr"
o.placeholder = "AA:BB:CC:DD:EE:FF"
o.rmempty = true

o = s:option(Value, "mtu", translate("Account MTU"))
o.datatype = "range(1280,1500)"
o.placeholder = "自动/1492"
o.size = 5
o.rmempty = true

o = s:option(Value, "schedule", translate("Active Window"))
o.placeholder = "08:00-23:00"
o.rmempty = true

-- Failover & Anti-Kick Policy
local p = m:section(NamedSection, "config", "mentohust", translate("Failover & Anti-Kick Policy"))
p.addremove = false

o = p:option(ListValue, "kick_policy", translate("On Kicked / Multi-Login Conflict"))
o.default = "switch"
o:value("switch", translate("Switch to next idle account (Recommended)"))
o:value("cooldown", translate("Cooldown before reconnecting (Avoid tug-of-war)"))
o:value("reconnect", translate("Reconnect immediately"))

o = p:option(Value, "kick_cooldown", translate("Kick Cooldown (Seconds)"))
o.datatype = "range(30,7200)"
o.default = "300"

o = p:option(Value, "account_fail_threshold", translate("Failover Failure Threshold"))
o.description = translate("Consecutive failures before rotating to next account in pool.")
o.datatype = "range(1,20)"
o.default = "3"

o = p:option(Value, "account_cooldown", translate("Failed Account Cooldown (Seconds)"))
o.description = translate("Cooldown before retrying a soft-failed account.")
o.datatype = "range(30,86400)"
o.default = "600"

-- QoS Degradation Auto-Failover
local q = m:section(NamedSection, "config", "mentohust", translate("QoS Degradation Auto-Failover"))
q.addremove = false

o = q:option(Flag, "qos_failover_enable", translate("Switch Account on High Latency / Packet Loss"))
o.description = translate("Automatically rotates to another idle account when the current account's outlet degrades severely during peak hours.")
o.default = "0"
o.rmempty = false

o = q:option(Value, "qos_rtt_threshold_ms", translate("High Latency Threshold (ms)"))
o.datatype = "range(50,5000)"
o.default = "300"

o = q:option(Value, "qos_loss_threshold_pct", translate("Probe Loss Threshold (%)"))
o.datatype = "range(10,100)"
o.default = "40"

o = q:option(Value, "qos_trigger_count", translate("Consecutive Degraded Samples to Trigger"))
o.datatype = "range(2,10)"
o.default = "3"

return m
