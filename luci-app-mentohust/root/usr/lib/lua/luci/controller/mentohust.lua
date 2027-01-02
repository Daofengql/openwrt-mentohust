module("luci.controller.mentohust", package.seeall)

local fs = require "nixio.fs"
local http = require "luci.http"
local sys = require "luci.sys"
local jsonc = require "luci.jsonc"
local uci = require "luci.model.uci".cursor()

function index()
	if not fs.access("/etc/config/mentohust") then
		return
	end

	local root = entry({"admin", "services", "mentohust"}, firstchild(), _("MentoHUST"), 60)
	root.dependent = true
	root.acl_depends = { "luci-app-mentohust" }

	entry({"admin", "services", "mentohust", "dashboard"}, template("mentohust/dashboard"), _("Status & Logs"), 10).leaf = true
	entry({"admin", "services", "mentohust", "accounts"}, cbi("mentohust/accounts"), _("Account Pool"), 20).leaf = true
	entry({"admin", "services", "mentohust", "general"}, cbi("mentohust/general"), _("Basic & Resilience"), 30).leaf = true
	entry({"admin", "services", "mentohust", "integrations"}, cbi("mentohust/integrations"), _("Portal & Sync"), 35).leaf = true
	entry({"admin", "services", "mentohust", "advanced"}, cbi("mentohust/advanced"), _("Anti-Detect & Hooks"), 40).leaf = true
	entry({"admin", "services", "mentohust", "diagnostics"}, template("mentohust/diagnostics"), _("Diagnostics"), 50).leaf = true

	-- JSON & File API endpoints
	entry({"admin", "services", "mentohust", "api_status"}, call("act_status")).leaf = true
	entry({"admin", "services", "mentohust", "api_log"}, call("act_log")).leaf = true
	entry({"admin", "services", "mentohust", "api_reconnect"}, post("act_reconnect")).leaf = true
	entry({"admin", "services", "mentohust", "api_switch"}, post("act_switch")).leaf = true
	entry({"admin", "services", "mentohust", "api_diagnose"}, call("act_diagnose")).leaf = true
	entry({"admin", "services", "mentohust", "api_report"}, call("act_report")).leaf = true
	entry({"admin", "services", "mentohust", "api_download_report"}, call("act_download_report")).leaf = true
	entry({"admin", "services", "mentohust", "api_test_notify"}, post("act_test_notify")).leaf = true
	entry({"admin", "services", "mentohust", "api_timesync"}, post("act_timesync")).leaf = true
	entry({"admin", "services", "mentohust", "api_probe_mtu"}, post("act_probe_mtu")).leaf = true
	entry({"admin", "services", "mentohust", "api_test_portal"}, post("act_test_portal")).leaf = true
	entry({"admin", "services", "mentohust", "api_export_cfg"}, call("act_export_cfg")).leaf = true
	entry({"admin", "services", "mentohust", "api_import_cfg"}, post("act_import_cfg")).leaf = true
	entry({"admin", "services", "mentohust", "api_upload_mpf"}, post("act_upload_mpf")).leaf = true
end

function act_status()
	local running = (sys.call("pgrep -x mentohust >/dev/null") == 0)
	local raw = fs.readfile("/var/run/mentohust.state")
	local data = raw and jsonc.parse(raw) or {}
	local mtu_raw = fs.readfile("/var/run/mentohust.mtu")
	data.mtu_info = mtu_raw and jsonc.parse(mtu_raw) or nil
	local nic = data.nic or uci:get("mentohust", "config", "interface") or "eth0"
	local live_mtu = fs.readfile("/sys/class/net/" .. nic .. "/mtu")
	if live_mtu then
		data.current_mtu = tonumber(live_mtu:gsub("%s+", "")) or 1500
	end
	data.running = running
	if not running then
		data.state = "stopped"
		data.state_text = "未运行"
		data.uptime_sec = 0
	end
	http.prepare_content("application/json")
	http.write_json(data)
end

function act_log()
	local level = http.formvalue("level") or "all"
	local cmd = "logread -e mentohust | tail -n 120"
	if level == "warn" then
		cmd = "logread -e mentohust | grep -E 'warn|err|失败|掉线|劫持|顶号|重置|异常' | tail -n 120"
	end
	http.prepare_content("application/json")
	http.write_json({ log = sys.exec(cmd) or "" })
end

function act_reconnect()
	local hard = http.formvalue("hard")
	if hard == "1" then
		sys.call("/etc/init.d/mentohust restart >/dev/null 2>&1 &")
	else
		sys.call("/etc/init.d/mentohust reauth >/dev/null 2>&1 &")
	end
	http.prepare_content("application/json")
	http.write_json({ ok = true })
end

function act_switch()
	local target = http.formvalue("target") or ""
	if not target:match("^[a-zA-Z0-9_%-]+$") then
		http.prepare_content("application/json")
		http.write_json({ ok = false, error = "invalid target" })
		return
	end
	fs.writefile("/var/run/mentohust.switch", target .. "\n")
	local rc = sys.call("killall -USR2 mentohust >/dev/null 2>&1")
	http.prepare_content("application/json")
	http.write_json({ ok = (rc == 0) })
end

function act_diagnose()
	local out = sys.exec("/usr/lib/mentohust/diag.sh json 2>/dev/null") or "{}"
	http.prepare_content("application/json")
	http.write(out)
end

function act_report()
	local out = sys.exec("/usr/lib/mentohust/diag.sh report 2>/dev/null") or ""
	http.prepare_content("application/json")
	http.write_json({ report = out })
end

function act_test_notify()
	local rc = sys.call("/usr/lib/mentohust/notify.sh test >/dev/null 2>&1")
	http.prepare_content("application/json")
	http.write_json({ ok = (rc == 0) })
end

function act_timesync()
	local rc = sys.call("/usr/lib/mentohust/net_helper.sh http_timesync force >/dev/null 2>&1")
	local now_str = sys.exec("date '+%Y-%m-%d %H:%M:%S %Z'") or ""
	http.prepare_content("application/json")
	http.write_json({ ok = (rc == 0), time = now_str:gsub("%s+$", "") })
end

function act_probe_mtu()
	local out = sys.exec("/usr/lib/mentohust/mtu_apply.sh probe_now 2>/dev/null") or '{"ok":false}'
	http.prepare_content("application/json")
	http.write(out)
end

function act_test_portal()
	local out = sys.exec("/usr/lib/mentohust/portal_auth.sh test 2>/dev/null") or '{"ok":false}'
	http.prepare_content("application/json")
	http.write(out)
end

function act_download_report()
	local out = sys.exec("/usr/lib/mentohust/diag.sh report 2>/dev/null") or ""
	local d = os.date("%Y%m%d-%H%M")
	http.header("Content-Disposition", 'attachment; filename="mentohust-report-' .. d .. '.txt"')
	http.prepare_content("text/plain; charset=utf-8")
	http.write(out)
end

function act_export_cfg()
	local san = (http.formvalue("sanitize") == "1") and "1" or "0"
	local out = sys.exec("/usr/lib/mentohust/config_backup.sh export " .. san .. " 2>/dev/null") or ""
	local tag = (san == "1") and "sanitized" or "full"
	local d = os.date("%Y%m%d")
	http.header("Content-Disposition", 'attachment; filename="mentohust-' .. tag .. '-' .. d .. '.conf"')
	http.prepare_content("text/plain; charset=utf-8")
	http.write(out)
end

function act_import_cfg()
	local tmp = "/tmp/mentohust_upload_cfg.conf"
	local fp, total, too_big = nil, 0, false
	http.setfilehandler(function(meta, chunk, eof)
		if not meta or meta.name ~= "cfgfile" then return end
		if not fp then fp = io.open(tmp, "wb") end
		if fp and chunk then
			total = total + #chunk
			if total > 65536 then too_big = true else fp:write(chunk) end
		end
		if eof and fp then fp:close(); fp = nil end
	end)
	local _ = http.formvalue("cfgfile")
	if fp then fp:close(); fp = nil end
	http.prepare_content("application/json")
	if too_big or total < 10 then
		fs.unlink(tmp)
		http.write_json({ ok = false, error = "配置文件大小无效" })
		return
	end
	local out = sys.exec("/usr/lib/mentohust/config_backup.sh import " .. tmp .. " 2>/dev/null") or '{"ok":false}'
	fs.unlink(tmp)
	http.write(out)
end

function act_upload_mpf()
	local dir = "/etc/mentohust"
	local tmp = "/tmp/mentohust_upload.mpf"
	local dst = dir .. "/data.mpf"
	local fp, total = nil, 0
	local max_size = 65536
	local too_big = false

	http.setfilehandler(function(meta, chunk, eof)
		if not meta or meta.name ~= "mpffile" then
			return
		end
		if not fp then
			fp = io.open(tmp, "wb")
		end
		if fp and chunk then
			total = total + #chunk
			if total > max_size then
				too_big = true
			else
				fp:write(chunk)
			end
		end
		if eof and fp then
			fp:close()
			fp = nil
		end
	end)

	local _ = http.formvalue("mpffile")
	if fp then
		fp:close()
		fp = nil
	end

	http.prepare_content("application/json")
	if too_big or total < 16 then
		fs.unlink(tmp)
		http.write_json({ ok = false, error = "文件大小无效（需 16B - 64KB）" })
		return
	end
	local head = fs.readfile(tmp, 4)
	if head ~= "HUST" then
		fs.unlink(tmp)
		http.write_json({ ok = false, error = "无效的 data.mpf 文件（缺少 HUST 文件头）" })
		return
	end

	fs.mkdirr(dir)
	fs.rename(tmp, dst)
	uci:set("mentohust", "config", "datafile", dst)
	uci:commit("mentohust")
	http.write_json({ ok = true, path = dst, size = total })
end
