local sys = require "luci.sys"

m = Map("githubhosts", translate("GitHub Hosts 优选"),
	translate("在本地网络实测 GitHub 相关域名的访问延迟，选出最快 IP 写入 /etc/hosts。" ..
	"支持定时更新；GitHub 不可达时自动重新优选。修改配置后服务会自动重启。"))

-- ---------------------------------------------------------------- 基本设置
s = m:section(TypedSection, "general", translate("基本设置"))
s.addremove = false
s.anonymous = true

en = s:option(Flag, "enabled", translate("启用"))
en.rmempty = false
en.default = "0"
en.description = translate("启用后由 procd 守护进程执行巡检与定时测速")

mode = s:option(ListValue, "mode", translate("工作模式"))
mode:value("both", translate("定时 + 故障自愈（推荐）"))
mode:value("schedule", translate("仅定时测速"))
mode:value("health", translate("仅故障自愈"))
mode.default = "both"
mode.description = translate("故障自愈：巡检已写入的 IP，发现失效才重新全量测速")

interval = s:option(Value, "interval", translate("全量测速间隔（分钟）"))
interval.datatype = "uinteger"
interval.default = "120"
interval.description = translate("设为 0 则不定时全量测速，仅在故障自愈或手动触发时执行")

check = s:option(Value, "check_interval", translate("健康巡检间隔（分钟）"))
check.datatype = "uinteger"
check.default = "5"
check.description = translate("巡检只测已写入的 IP，全部正常时不改动 hosts")

delay = s:option(Value, "start_delay", translate("启动后首次测速延迟（秒）"))
delay.datatype = "uinteger"
delay.default = "10"

reload = s:option(Flag, "reload_dnsmasq", translate("更新后重载 dnsmasq"))
reload.rmempty = false
reload.default = "1"
reload.description = translate("让局域网客户端也使用新的 hosts 记录；重载不改变 dnsmasq 配置")

logpath = s:option(Value, "log_path", translate("日志文件路径"))
logpath.default = "/tmp/githubhosts.log"
logpath.rmempty = false
logpath.description = translate("默认保存在 /tmp；按天归档为 日志文件.YYYYMMDD")

logdays = s:option(Value, "log_days", translate("日志保留天数"))
logdays.datatype = "range(1,30)"
logdays.default = "3"
logdays.description = translate("过期归档和过期日志行会自动删除；也可在「日志」页手动清空")

-- ---------------------------------------------------------------- 测速参数
p = m:section(TypedSection, "probe", translate("测速参数"))
p.addremove = false
p.anonymous = true

timeout = p:option(Value, "timeout", translate("连接超时（秒）"))
timeout.datatype = "uinteger"
timeout.default = "2"

maxtime = p:option(Value, "max_time", translate("单次请求最长耗时（秒）"))
maxtime.datatype = "uinteger"
maxtime.default = "4"

samples = p:option(Value, "samples", translate("每个 IP 采样次数"))
samples.datatype = "range(1,5)"
samples.default = "2"
samples.description = translate("多次取平均值，减少抖动误判")

maxcand = p:option(Value, "max_candidates", translate("每组最多测试 IP 数"))
maxcand.datatype = "range(1,32)"
maxcand.default = "8"
maxcand.description = translate("IP 越多越慢；候选来自内置池、GitHub meta、DoH 与 UDP DNS")

meta = p:option(Flag, "meta", translate("从 GitHub 官方 meta 更新候选池"))
meta.rmempty = false
meta.default = "1"
meta.description = translate("通过种子 IP 直连 api.github.com/meta，按天缓存，跟随 GitHub 官方网段变化")

meta_int = p:option(Value, "meta_interval", translate("候选池更新间隔（小时）"))
meta_int.datatype = "uinteger"
meta_int.default = "24"
meta_int:depends("meta", "1")

meta_to = p:option(Value, "meta_timeout", translate("候选池下载超时（秒）"))
meta_to.datatype = "range(1,60)"
meta_to.default = "10"
meta_to:depends("meta", "1")
meta_to.description = translate("meta 接口返回约 250KB，需单独放宽下载时间；建连仍用上面的连接超时快速跳过不通 IP")

doh = p:option(Flag, "doh", translate("使用 DoH / UDP DNS 补充候选"))
doh.rmempty = false
doh.default = "1"
doh.description = translate("阿里 / DNSPod DoH 以 IP 直连 + SNI 查询，绕过本地 DNS 污染")

verify = p:option(Flag, "verify", translate("HTTP 响应终审"))
verify.rmempty = false
verify.default = "1"
verify.description = translate("剔除 TLS 证书有效但返回 Fastly error 之类的假活 IP")

curl_src = p:option(Value, "custom_url", translate("自定义候选源 URL"))
curl_src.description = translate("可选。返回文本中会被提取 IPv4 地址（如自建的 hosts 订阅源）")

-- ---------------------------------------------------------------- hosts 写入
h = m:section(TypedSection, "hosts", translate("Hosts 写入"))
h.addremove = false
h.anonymous = true

path = h:option(Value, "path", translate("hosts 文件路径"))
path.default = "/etc/hosts"
path.rmempty = false

backup = h:option(Flag, "backup", translate("写入前备份原始 hosts"))
backup.rmempty = false
backup.default = "1"
backup.description = translate("备份为 /etc/hosts.gh-bak，仅在首次写入时创建")

entries = h:option(ListValue, "entries", translate("每个域名写入条数"))
entries:value("1", "1（仅最优）")
entries:value("2", "2（最优 + 备选，推荐）")
entries:value("3", "3")
entries.default = "2"
entries.description = translate("备选优先选不同 /24 的 IP；客户端会在主 IP 失效时自动尝试备选")

domains = h:option(TextValue, "domains", translate("需要加速的域名"))
domains.rows = 6
domains.description = translate("空格分隔。含 githubusercontent/githubassets/user-images 的域名走 Fastly 候选池，其余走 GitHub 候选池")

-- ---------------------------------------------------------------- 手动操作
-- 必须用 TypedSection：SimpleSection 继承 Node.parse，提交时 section 为 nil，
-- 按钮的 cbid() 拼接 nil 会报错（cbi.lua:1364）。section 唯一命名修复后
-- general 段可正常枚举，按钮绑定已有 section 即可正常保存。
act = m:section(TypedSection, "general", translate("手动操作"))
act.addremove = false
act.anonymous = true

probe_btn = act:option(Button, "_probe", translate("立即测速"))
probe_btn.inputtitle = translate("立即测速并应用")
probe_btn.inputstyle = "apply"
probe_btn.write = function()
	sys.call("[ -f /var/run/githubhosts.pid ] && kill -0 \"$(cat /var/run/githubhosts.pid 2>/dev/null)\" 2>/dev/null && touch /tmp/githubhosts.trigger || (/usr/sbin/githubhosts probe force >/dev/null 2>&1 &)")
end

restore_btn = act:option(Button, "_restore", translate("清理"))
restore_btn.inputtitle = translate("移除本插件写入的 hosts 记录")
restore_btn.write = function()
	sys.call("/usr/sbin/githubhosts restore >/dev/null 2>&1 &")
end

m.on_after_commit = function()
	sys.call("/etc/init.d/githubhosts restart >/dev/null 2>&1 &")
end

return m
