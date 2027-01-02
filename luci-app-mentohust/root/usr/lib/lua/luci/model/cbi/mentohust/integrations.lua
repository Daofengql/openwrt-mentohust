local m, s, o

m = Map("mentohust", translate("Portal & Sync"),
	translate("Secondary Web Portal authentication template, dual-stack IPv6 refresh, and transparent proxy / conntrack self-healing on IP change."))

s = m:section(NamedSection, "config", "mentohust")
s.addremove = false
s:tab("portal", translate("Web Portal Secondary Auth"))
s:tab("sync", translate("IPv6 & Proxy Sync"))

-- Tab 1: Web Portal Secondary Auth (ePortal / Dr.COM / SRUN)
o = s:taboption("portal", Flag, "portal_enable", translate("Enable Secondary Web Portal Login"))
o.description = translate("After 802.1X succeeds, if HTTP 204 is still redirected by a campus Web Portal, automatically submit the template below.")
o.default = "0"
o.rmempty = false

o = s:taboption("portal", ListValue, "portal_method", translate("HTTP Method"))
o.default = "POST"
o:value("POST", "POST")
o:value("GET", "GET")

o = s:taboption("portal", Value, "portal_url", translate("Portal Login URL"))
o.description = translate("Supports variables: {USER}, {PASS}, {IP}, {MAC}, {QUERY} (auto-extracted from 302 redirect URL).")
o.placeholder = "http://10.0.0.1/eportal/InterFace.do?method=login"
o.rmempty = true

o = s:taboption("portal", Value, "portal_content_type", translate("Content-Type"))
o.default = "application/x-www-form-urlencoded"
o:depends("portal_method", "POST")

o = s:taboption("portal", Value, "portal_body", translate("POST Body Template"))
o.description = translate("Example: userId={USER}&password={PASS}&queryString={QUERY}")
o.placeholder = "userId={USER}&password={PASS}&queryString={QUERY}"
o:depends("portal_method", "POST")
o.rmempty = true

o = s:taboption("portal", DummyValue, "_portal_test", translate("Test Portal Login"))
o.template = "mentohust/portal_test"

-- Tab 2: Dual-Stack IPv6 & Transparent Proxy Sync
o = s:taboption("sync", Flag, "ipv6_renew_enable", translate("Auto-Renew IPv6 (wan6) After Auth / Switch"))
o.description = translate("Refreshes DHCPv6/PD leases via ubus after 802.1X auth or MAC/account switch to prevent IPv6 stalls.")
o.default = "1"
o.rmempty = false

o = s:taboption("sync", Flag, "sync_only_on_ip_change", translate("Run Proxy/Conntrack Sync Only When WAN IP Changes"))
o.description = translate("Avoids unnecessary reloads when re-authentication keeps the exact same WAN IP.")
o.default = "1"
o.rmempty = false

o = s:taboption("sync", Flag, "sync_flush_conntrack", translate("Flush Stale NAT Conntrack Flows"))
o.description = translate("Drops expired connections bound to the previous WAN IP (preserves LAN SSH) to prevent ERR_CONNECTION_CLOSED.")
o.default = "0"
o.rmempty = false

o = s:taboption("sync", Flag, "sync_reload_dnsmasq", translate("Reload dnsmasq Cache"))
o.default = "0"
o.rmempty = false

o = s:taboption("sync", Value, "sync_restart_services", translate("Services to Reload on Change"))
o.description = translate("Space-separated init.d service names (e.g. openclash passwall sing-box). Only reloads already-running services.")
o.placeholder = "openclash"
o.rmempty = true

return m
