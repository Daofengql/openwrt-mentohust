module("luci.controller.mentohust", package.seeall)

function index()
	if not nixio.fs.access("/etc/config/mentohust") then
		return
	end

	local page = entry({"admin", "services", "mentohust"}, cbi("mentohust"), _("MentoHUST"))
	page.dependent = true
	page.acl_depends = { "luci-app-mentohust" }

	entry({"admin", "services", "mentohust", "status"}, call("act_status")).leaf = true
	entry({"admin", "services", "mentohust", "log"}, call("act_log")).leaf = true
	entry({"admin", "services", "mentohust", "reconnect"}, post("act_reconnect")).leaf = true
end

function act_status()
	local e = {}
	e.running = luci.sys.call("pgrep -x mentohust >/dev/null") == 0
	luci.http.prepare_content("application/json")
	luci.http.write_json(e)
end

function act_log()
	local e = {}
	e.log = luci.sys.exec("logread -e mentohust | tail -n 80") or ""
	luci.http.prepare_content("application/json")
	luci.http.write_json(e)
end

function act_reconnect()
	luci.sys.call("/etc/init.d/mentohust restart >/dev/null 2>&1 &")
	luci.http.prepare_content("application/json")
	luci.http.write_json({ ok = true })
end
