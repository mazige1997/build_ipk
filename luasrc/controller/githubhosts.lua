module("luci.controller.githubhosts", package.seeall)

local sys  = require "luci.sys"
local http = require "luci.http"

function index()
	local page = entry({"admin", "services", "githubhosts"}, firstchild(), _("GitHub Hosts 优选"), 60)
	page.dependent = false

	entry({"admin", "services", "githubhosts", "config"}, cbi("githubhosts/config"), _("配置"), 1)
	entry({"admin", "services", "githubhosts", "status"}, template("githubhosts/status"), _("运行状态"), 2)
	entry({"admin", "services", "githubhosts", "log"}, template("githubhosts/log"), _("日志"), 3)

	local p = entry({"admin", "services", "githubhosts", "probe"}, call("action_probe"))
	p.leaf = true
	p = entry({"admin", "services", "githubhosts", "clearlog"}, call("action_clearlog"))
	p.leaf = true
end

-- 守护进程运行时写触发文件（最多 5 秒响应）；未运行时直接后台执行，避免按钮无效
local PROBE_CMD = "[ -f /var/run/githubhosts.pid ] && kill -0 \"$(cat /var/run/githubhosts.pid 2>/dev/null)\" 2>/dev/null && touch /tmp/githubhosts.trigger || (/usr/sbin/githubhosts probe force >/dev/null 2>&1 &)"

function action_probe()
	sys.call(PROBE_CMD)
	http.prepare_content("application/json")
	http.write('{"ok":true}')
end

function action_clearlog()
	sys.call("/usr/sbin/githubhosts clearlog >/dev/null 2>&1")
	http.prepare_content("application/json")
	http.write('{"ok":true}')
end
