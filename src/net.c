#include "githubhosts.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <poll.h>
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>

static const char *GITHUB_SEED[] = {
	"140.82.112.3", "140.82.112.4", "140.82.113.3",
	"140.82.114.3", "20.205.243.166", "20.27.177.113"
};
/* api.github.com 的 IP 与 github.com 不同段。meta 端点必须用 api 段的 IP
   做 --resolve：若误用 github.com 的 IP，GitHub 前端会返回 301 到
   https://github.com/meta（HTML），永远解析不出 CIDR。实测 2026-12 有效。 */
static const char *API_GITHUB_SEED[] = {
	"20.205.243.168", "20.27.177.116", "140.82.112.5",
	"140.82.112.6", "140.82.113.5", "140.82.114.5"
};
static const char *FASTLY_SEED[] = {
	"185.199.108.133", "185.199.109.133", "185.199.110.133",
	"185.199.111.133", "185.199.108.153", "185.199.111.153"
};

int cand_add(cand_list_t *list, const char *ip, int cap)
{
	int i;
	if (!valid_ipv4(ip)) return 0;
	if (cap < 1 || cap > MAX_CAND) cap = MAX_CAND;
	for (i = 0; i < list->n; i++)
		if (strcmp(list->item[i].ip, ip) == 0) return 0;
	if (list->n >= cap) return 0;
	memset(&list->item[list->n], 0, sizeof(cand_t));
	strncpy(list->item[list->n].ip, ip, sizeof(list->item[0].ip) - 1);
	list->item[list->n].score = 9999.0;
	list->n++;
	return 1;
}

static int cmp_cand(const void *a, const void *b)
{
	const cand_t *x = (const cand_t *)a;
	const cand_t *y = (const cand_t *)b;
	if (x->score < y->score) return -1;
	if (x->score > y->score) return 1;
	return 0;
}

void cand_sort(cand_list_t *list)
{
	qsort(list->item, (size_t)list->n, sizeof(cand_t), cmp_cand);
}

void cand_reset_scores(cand_list_t *list)
{
	int i;
	for (i = 0; i < list->n; i++) {
		list->item[i].score = 9999.0;
		list->item[i].samples = 0;
		list->item[i].verified = 0;
	}
}

/* 从任意文本里提取 IPv4（用于 DoH JSON / 订阅源） */
static void extract_ips(const char *text, cand_list_t *list, int cap)
{
	const char *p = text;
	while (*p) {
		char tmp[64];
		size_t n = 0;
		while (*p && (isdigit((unsigned char)*p) || *p == '.')) {
			if (n < sizeof(tmp) - 1) tmp[n++] = *p;
			p++;
		}
		if (n) {
			tmp[n] = '\0';
			if (valid_ipv4(tmp)) cand_add(list, tmp, cap);
		}
		if (*p) p++;
	}
}

/* CIDR 采样：把网段均匀分布取若干地址 */
static void cidr_sample(const char *cidr, int want, cand_list_t *list, int cap)
{
	struct in_addr addr;
	char net[32];
	char *slash;
	int prefix;
	uint32_t base, mask, size, i, step;

	strncpy(net, cidr, sizeof(net) - 1);
	net[sizeof(net) - 1] = '\0';
	slash = strchr(net, '/');
	if (!slash) return;
	*slash++ = '\0';
	prefix = atoi(slash);
	if (prefix < 8 || prefix > 32) return;
	if (inet_pton(AF_INET, net, &addr) != 1) return;
	base = ntohl(addr.s_addr);
	mask = (prefix == 0) ? 0 : (0xFFFFFFFFU << (32 - prefix));
	base &= mask;
	size = (prefix == 0) ? 0xFFFFFFFFU : (uint32_t)(1ULL << (32 - prefix));
	if (size == 1) {
		struct in_addr a;
		char ip[32];
		a.s_addr = htonl(base);
		if (inet_ntop(AF_INET, &a, ip, sizeof(ip)) != NULL)
			cand_add(list, ip, cap);
		return;
	}
	if (size <= 2) return;
	step = size / (uint32_t)(want + 1);
	if (step < 1) step = 1;
	for (i = 1; i <= (uint32_t)want; i++) {
		uint64_t v = (uint64_t)base + (uint64_t)i * (uint64_t)step;
		struct in_addr a;
		char ip[32];
		if (v > 0xFFFFFFFFULL) break;
		a.s_addr = htonl((uint32_t)v);
		if (inet_ntop(AF_INET, &a, ip, sizeof(ip)) == NULL) continue;
		cand_add(list, ip, cap);
	}
}

static void parse_cidrs(const char *json, cand_list_t *list, int want, int cap)
{
	const char *p = json;
	while ((p = strchr(p, '"')) != NULL) {
		char tmp[64];
		char *q;
		size_t n = 0;
		p++;
		q = (char *)p;
		while (*q && *q != '"') {
			if (n < sizeof(tmp) - 1) tmp[n++] = *q;
			q++;
		}
		tmp[n] = '\0';
		if (strchr(tmp, '/')) cidr_sample(tmp, want, list, cap);
		p = q;
		if (!*p) break;
	}
}

/* connect_ms 控制建连（固定 2 秒，快速跳过不通的种子 IP），max_ms 控制整个传输。
   不用 --compressed：部分 OpenWrt 精简版 curl 未编译 zlib，该选项会令 curl
   立即报 "option --compressed: not supported" 退出，导致 meta 拉取瞬间失败。
   meta 响应约 272KB，慢链路下 --max-time 到期时 curl 会被终止；但 CIDR 全在
   响应前 6KB，run_capture 已读入缓冲区的内容完全够用。因此这里不按 curl 的
   退出码判成败，只看是否读到了内容，由调用方解析 CIDR 决定最终成败。 */
static int curl_fetch(const char *url, const char *resolve, char *out, size_t outsz,
                      int connect_ms, int max_ms)
{
	char cto[16], mto[16];
	char *argv[16];
	int n = 0;
	/* curl 的 --connect-timeout / --max-time 单位是秒 */
	snprintf(cto, sizeof(cto), "%d", (connect_ms + 999) / 1000);
	snprintf(mto, sizeof(mto), "%d", (max_ms + 999) / 1000);
	argv[n++] = (char *)"curl";
	argv[n++] = (char *)"-fsSL";
	argv[n++] = (char *)"--connect-timeout";
	argv[n++] = cto;
	argv[n++] = (char *)"--max-time";
	argv[n++] = mto;
	if (resolve) {
		argv[n++] = (char *)"--resolve";
		argv[n++] = (char *)resolve;
	}
	argv[n++] = (char *)url;
	argv[n] = NULL;
	run_capture(argv, out, outsz, max_ms + 500);
	/* 有内容就算拿到响应（哪怕 curl 因 --max-time 被 kill），成败交给 CIDR 解析 */
	return (out && out[0]) ? 0 : -1;
}

static void update_meta_pool(int connect_ms, int max_ms, int interval_hours, int cap)
{
	struct stat st;
	char json[32768] = {0};
	char path[256] = {0};
	int i, need = 1;

	if (stat(META_PATH, &st) == 0)
		need = (wall_sec() - st.st_mtime) > (time_t)(interval_hours * 3600);

	if (need) {
		for (i = 0; i < (int)(sizeof(API_GITHUB_SEED)/sizeof(API_GITHUB_SEED[0])); i++) {
			snprintf(path, sizeof(path), "api.github.com:443:%s", API_GITHUB_SEED[i]);
			/* curl_fetch 只按“是否读到内容”判定，不看 curl 退出码。
			   慢链路下即使 curl 被 --max-time 中断，前 6KB 的 CIDR 已在缓冲区。
			   这里用“能否解析出 CIDR”作为真正的成功标准：解析成功即停，
			   解析不出（如被重定向到 HTML）则清空换下一个种子 IP。 */
			curl_fetch("https://api.github.com/meta", path, json, sizeof(json),
			           connect_ms, max_ms);
			if (*json) {
				cand_list_t probe;
				memset(&probe, 0, sizeof(probe));
				parse_cidrs(json, &probe, 4, cap);
				if (probe.n > 0) break;   /* 拿到有效 CIDR，成功 */
			}
			json[0] = '\0';
		}
	}

	if (*json) {
		cand_list_t tmp;
		char buf[2048] = {0};
		size_t used = 0;
		memset(&tmp, 0, sizeof(tmp));
		parse_cidrs(json, &tmp, 4, cap);
		if (tmp.n > 0) {
			for (i = 0; i < tmp.n; i++) {
				int k = snprintf(buf + used, sizeof(buf) - used, "%s\n", tmp.item[i].ip);
				if (k <= 0 || (size_t)k >= sizeof(buf) - used) break;
				used += (size_t)k;
			}
			/* 原子写：避免并发 probe 读到半截缓存 */
			if (write_file_atomic(META_PATH, buf, 0644) == 0)
				log_msg("GitHub meta 候选池已更新: %d 个 IP", tmp.n);
		} else if (need) {
			log_msg("GitHub meta 返回内容无 CIDR（可能被重定向），沿用内置候选池");
		}
	} else if (need) {
		log_msg("GitHub meta 拉取失败，沿用内置候选池");
	}

}

/* 把缓存文件里的 IP 合并进候选列表 */
static void load_meta_cache(cand_list_t *list, int cap)
{
	FILE *fp = fopen(META_PATH, "r");
	char line[MAX_LINE];
	if (!fp) return;
	while (fgets(line, sizeof(line), fp)) {
		char ip[32];
		char *s = trim(line);
		if (!*s) continue;
		strncpy(ip, s, sizeof(ip) - 1);
		ip[sizeof(ip)-1] = '\0';
		cand_add(list, ip, cap);
	}
	fclose(fp);
}

static void doh_query(const char *domain, const char *endpoint_ip, const char *sni,
                      cand_list_t *list, int cap, int timeout_ms)
{
	char url[512], res[256], out[16384] = {0};
	snprintf(res, sizeof(res), "%s:443:%s", sni, endpoint_ip);
	snprintf(url, sizeof(url), "https://%s/resolve?name=%s&type=A", sni, domain);
	if (curl_fetch(url, res, out, sizeof(out), timeout_ms, timeout_ms) == 0)
		extract_ips(out, list, cap);
}

static void udp_query(const char *domain, const char *server, cand_list_t *list,
                      int cap, int timeout_ms)
{
	char *argv[8];
	char out[8192] = {0};
	argv[0] = (char *)"nslookup"; argv[1] = (char *)domain;
	argv[2] = (char *)server; argv[3] = NULL;
	if (run_capture(argv, out, sizeof(out), timeout_ms + 500) == 0) {
		char *save = NULL;
		char *line;
		int in_answer = 0;
		/* 只读 Name: 之后的应答地址，避免把 DNS 服务器自身地址当成 GitHub IP */
		for (line = strtok_r(out, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
			char *s = trim(line);
			char *colon, *p;
			char ip[32];
			size_t n = 0;
			if (strncmp(s, "Name:", 5) == 0) { in_answer = 1; continue; }
			if (!in_answer || strncmp(s, "Address", 7) != 0) continue;
			colon = strchr(s, ':');
			if (!colon) continue;
			p = colon + 1;
			while (*p && isspace((unsigned char)*p)) p++;
			while (*p && n < sizeof(ip) - 1 && (isdigit((unsigned char)*p) || *p == '.'))
				ip[n++] = *p++;
			ip[n] = '\0';
			if (valid_ipv4(ip)) cand_add(list, ip, cap);
		}
	}
}

#define MAX_DNS_JOBS 6

typedef struct {
	int type;              /* 0=DoH, 1=UDP */
	int target;            /* 0=github, 1=fastly */
	char domain[96];
	char endpoint[64];     /* DoH: 端点 IP；UDP: DNS 服务器 */
	char sni[96];
	char tmpfile[256];
} dns_job_t;

/* 子进程执行单个 DNS 查询，把结果 IP 写入独立临时文件 */
static void dns_job_run(const dns_job_t *job, int cap, int timeout_ms)
{
	cand_list_t tmp;
	FILE *fp;
	int i;

	memset(&tmp, 0, sizeof(tmp));
	if (job->type == 0)
		doh_query(job->domain, job->endpoint, job->sni, &tmp, cap, timeout_ms);
	else
		udp_query(job->domain, job->endpoint, &tmp, cap, timeout_ms);

	fp = fopen(job->tmpfile, "w");
	if (!fp) return;
	for (i = 0; i < tmp.n; i++) fprintf(fp, "%s\n", tmp.item[i].ip);
	fclose(fp);
}

/* 并行发起全部 DNS 查询，父进程统一回收并合并结果 */
static void collect_dns_parallel(const config_t *cfg, cand_list_t *gh,
                                 cand_list_t *fastly, int cap, int timeout_ms)
{
	static const struct {
		int type, target;
		const char *domain, *endpoint, *sni;
	} specs[MAX_DNS_JOBS] = {
		{0, 0, "github.com",              "223.5.5.5",     "dns.alidns.com"},
		{0, 0, "github.com",              "120.53.53.53",  "doh.pub"},
		{0, 1, "raw.githubusercontent.com", "223.5.5.5",   "dns.alidns.com"},
		{0, 1, "raw.githubusercontent.com", "1.12.12.12",  "doh.pub"},
		{1, 0, "github.com",              "223.5.5.5",     ""},
		{1, 1, "raw.githubusercontent.com", "119.29.29.29", ""}
	};
	dns_job_t jobs[MAX_DNS_JOBS];
	pid_t pids[MAX_DNS_JOBS];
	int i;

	(void)cfg;
	memset(jobs, 0, sizeof(jobs));
	memset(pids, 0, sizeof(pids));

	for (i = 0; i < MAX_DNS_JOBS; i++) {
		strncpy(jobs[i].domain, specs[i].domain, sizeof(jobs[i].domain) - 1);
		strncpy(jobs[i].endpoint, specs[i].endpoint, sizeof(jobs[i].endpoint) - 1);
		strncpy(jobs[i].sni, specs[i].sni, sizeof(jobs[i].sni) - 1);
		jobs[i].type = specs[i].type;
		jobs[i].target = specs[i].target;
		snprintf(jobs[i].tmpfile, sizeof(jobs[i].tmpfile),
		         "/tmp/gh.dns.%d.%d", (int)getpid(), i);
		unlink(jobs[i].tmpfile); /* 清理历史残留，避免读到陈旧结果 */
	}

	for (i = 0; i < MAX_DNS_JOBS; i++) {
		pid_t pid = fork();
		if (pid == 0) {
			dns_job_run(&jobs[i], cap, timeout_ms);
			_exit(0);
		}
		pids[i] = pid; /* -1 表示 fork 失败，下面跳过等待 */
	}

	for (i = 0; i < MAX_DNS_JOBS; i++) {
		cand_list_t *dst = jobs[i].target ? fastly : gh;
		FILE *fp;
		if (pids[i] > 0) {
			int st;
			while (waitpid(pids[i], &st, 0) < 0 && errno == EINTR) { }
		}
		fp = fopen(jobs[i].tmpfile, "r");
		if (fp) {
			char line[MAX_LINE];
			while (fgets(line, sizeof(line), fp)) {
				char ip[32];
				char *s = trim(line);
				if (!*s) continue;
				strncpy(ip, s, sizeof(ip) - 1);
				ip[sizeof(ip) - 1] = '\0';
				cand_add(dst, ip, cap);
			}
			fclose(fp);
		}
		unlink(jobs[i].tmpfile);
	}
}

void collect_candidates(const config_t *cfg, cand_list_t *gh, cand_list_t *fastly)
{
	int cap = config_get_int(cfg, "probe", "max_candidates", 8);
	int timeout = config_get_int(cfg, "probe", "timeout", 2);
	int meta_interval = config_get_int(cfg, "probe", "meta_interval", 24);
	int meta_timeout = config_get_int(cfg, "probe", "meta_timeout", 10);
	int meta = config_get_bool(cfg, "probe", "meta", 1);
	int doh = config_get_bool(cfg, "probe", "doh", 1);
	const char *custom = config_get(cfg, "probe", "custom_url", "");
	size_t i;

	if (cap < 1) cap = 1;
	if (cap > MAX_CAND) cap = MAX_CAND;
	if (timeout < 1) timeout = 1;
	if (timeout > 30) timeout = 30;
	timeout *= 1000;
	if (timeout < 200) timeout = 200;
	if (meta_interval < 1) meta_interval = 1;
	if (meta_interval > 720) meta_interval = 720;
	if (meta_timeout < 1) meta_timeout = 1;
	if (meta_timeout > 60) meta_timeout = 60;   /* 秒，独立控制 meta 下载总时长 */

	for (i = 0; i < sizeof(GITHUB_SEED)/sizeof(GITHUB_SEED[0]); i++)
		cand_add(gh, GITHUB_SEED[i], cap);
	for (i = 0; i < sizeof(FASTLY_SEED)/sizeof(FASTLY_SEED[0]); i++)
		cand_add(fastly, FASTLY_SEED[i], cap);

	if (meta) {
		/* 建连固定 2 秒：种子 IP 若不通应快速跳过，不该等测速超时（可达 15 秒）。
		   下载总时长用独立的 meta_timeout 配置项。 */
		update_meta_pool(2000, meta_timeout * 1000, meta_interval, cap);
		load_meta_cache(gh, cap);
	}

	if (doh)
		collect_dns_parallel(cfg, gh, fastly, cap, timeout);

	if (custom && *custom) {
		char out[32768] = {0};
		if (curl_fetch(custom, NULL, out, sizeof(out), timeout, timeout * 3) == 0) {
			extract_ips(out, gh, cap);
			extract_ips(out, fastly, cap);
		}
	}
	log_msg("候选收集完成: github=%d fastly=%d", gh->n, fastly->n);
}

/* 非阻塞并发 TCP 建连测速；无线程、无 fork，fd 数 = 候选数 */
int tcp_probe_many(const char *domain, cand_list_t *list, int samples, int timeout_ms)
{
	struct pollfd fds[MAX_CAND];
	int map[MAX_CAND];
	uint64_t starts[MAX_CAND];
	int i, s, ready = 0;

	(void)domain; /* 测的是 IP:443，域名用于 curl 终审 */

	if (samples < 1) samples = 1;
	if (timeout_ms < 50) timeout_ms = 50;
	cand_reset_scores(list);

	for (s = 0; s < samples; s++) {
		int n = 0;
		uint64_t batch_start = mono_ms();
		for (i = 0; i < list->n; i++) {
			struct in_addr addr;
			struct sockaddr_in sa;
			int fd, fl, err;
			socklen_t len;
			if (inet_pton(AF_INET, list->item[i].ip, &addr) != 1) continue;
			fd = socket(AF_INET, SOCK_STREAM, 0);
			if (fd < 0) continue;
			fl = fcntl(fd, F_GETFL, 0);
			fcntl(fd, F_SETFL, fl | O_NONBLOCK);
			memset(&sa, 0, sizeof(sa));
			sa.sin_family = AF_INET;
			sa.sin_port = htons(443);
			sa.sin_addr = addr;
			starts[n] = mono_ms();
			if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
				list->item[i].score += (double)(mono_ms() - starts[n]);
				list->item[i].samples++;
				close(fd);
				continue;
			}
			if (errno != EINPROGRESS && errno != EALREADY) { close(fd); continue; }
			len = sizeof(err);
			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err != 0) {
				close(fd);
				continue;
			}
			fds[n].fd = fd;
			fds[n].events = POLLOUT;
			fds[n].revents = 0;
			map[n] = i;
			n++;
		}

		if (n > 0) {
			int remain = timeout_ms - (int)(mono_ms() - batch_start);
			int pr;
			if (remain < 10) remain = 10;
			pr = poll(fds, (nfds_t)n, remain);
			if (pr > 0) {
				for (i = 0; i < n; i++) {
					int err = 0;
					socklen_t len = sizeof(err);
					if (!fds[i].revents) continue;
					if (getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) {
						int idx = map[i];
						list->item[idx].score += (double)(mono_ms() - starts[i]);
						list->item[idx].samples++;
					}
				}
			}
			for (i = 0; i < n; i++) close(fds[i].fd);
		}
	}

	for (i = 0; i < list->n; i++) {
		if (list->item[i].samples > 0)
			list->item[i].score = list->item[i].score / (double)list->item[i].samples / 1000.0;
		else
			list->item[i].score = 9999.0;
		if (list->item[i].score < 0.001) list->item[i].score = 0.001;
	}
	cand_sort(list);
	for (i = 0; i < list->n && list->item[i].samples > 0; i++) ready++;
	log_msg("TCP443 测速: 域名=%s 可用=%d/%d 最优=%s (%.0fms)",
	        domain, ready, list->n, ready ? list->item[0].ip : "-",
	        ready ? list->item[0].score * 1000 : 0.0);
	return ready;
}

static int contains_ci(const char *hay, const char *needle)
{
	size_t i, j, hl = strlen(hay), nl = strlen(needle);
	if (!nl) return 0;
	for (i = 0; i + nl <= hl; i++) {
		for (j = 0; j < nl; j++)
			if (tolower((unsigned char)hay[i+j]) != tolower((unsigned char)needle[j])) break;
		if (j == nl) return 1;
	}
	return 0;
}

/* 可选终审：curl --resolve 做 TLS/SNI/证书校验 + HTTP 状态码 + 响应体特征 */
int curl_verify(const char *domain, const char *ip, int timeout_ms, const char *tmpdir)
{
	static unsigned long seq = 0;
	char body[256], resolve[512], url[512], code[64] = {0};
	char to[16];
	char *argv[20];
	int n = 0, ok = 0;
	FILE *fp;
	char content[4096] = {0};
	size_t got;
	static const char *bad[] = {
		"fastly error", "unknown domain", "domain not found",
		"no such host", "bad gateway", "access denied", "error code:"
	};
	size_t i;

	snprintf(body, sizeof(body), "%s/gh_verify_%d_%lu", tmpdir, (int)getpid(), ++seq);
	snprintf(resolve, sizeof(resolve), "%s:443:%s", domain, ip);
	snprintf(url, sizeof(url), "https://%s/", domain);
	snprintf(to, sizeof(to), "%d", (timeout_ms + 999) / 1000);

	argv[n++] = (char *)"curl";
	argv[n++] = (char *)"-sS";
	argv[n++] = (char *)"-o"; argv[n++] = body;
	argv[n++] = (char *)"-w"; argv[n++] = (char *)"%{http_code}";
	argv[n++] = (char *)"--connect-timeout"; argv[n++] = to;
	argv[n++] = (char *)"--max-time"; argv[n++] = to;
	argv[n++] = (char *)"--resolve"; argv[n++] = resolve;
	argv[n++] = url;
	argv[n] = NULL;

	if (run_capture(argv, code, sizeof(code), timeout_ms + 1000) != 0) goto out;
	if (strcmp(code, "200") && strcmp(code, "201") && strcmp(code, "204") &&
	    strcmp(code, "301") && strcmp(code, "302") && strcmp(code, "304") &&
	    strcmp(code, "403") && strcmp(code, "404")) goto out;

	fp = fopen(body, "r");
	if (fp) {
		got = fread(content, 1, sizeof(content) - 1, fp);
		content[got] = '\0';
		fclose(fp);
	}
	for (i = 0; i < sizeof(bad)/sizeof(bad[0]); i++)
		if (contains_ci(content, bad[i])) goto out;
	ok = 1;

out:
	unlink(body);
	return ok;
}
