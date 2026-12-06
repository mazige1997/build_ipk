#include "githubhosts.h"
#include <ctype.h>
#include <signal.h>
#include <errno.h>
#include <sys/wait.h>

static int is_fastly_domain(const char *d)
{
	return strstr(d, "githubusercontent.com") || strstr(d, "githubassets.com") ||
	       strstr(d, "user-images");
}

/* 按 score 排序后的候选里挑主备：第二条优先不同 /24 */
static int select_ips(const cand_list_t *list, int verify, int count,
                      char out[MAX_ENTRIES][32])
{
	int i, n = 0;
	if (count < 1) count = 1;
	if (count > MAX_ENTRIES) count = MAX_ENTRIES;

	for (i = 0; i < list->n && n < count; i++) {
		if (list->item[i].samples <= 0) continue;
		if (verify && !list->item[i].verified) continue;
		if (n == 0) {
			strncpy(out[n++], list->item[i].ip, 31);
			continue;
		}
		if (!same_l24(list->item[i].ip, out[0])) {
			strncpy(out[n++], list->item[i].ip, 31);
			continue;
		}
	}
	if (n < count) {
		for (i = 0; i < list->n && n < count; i++) {
			int j, seen = 0;
			if (list->item[i].samples <= 0) continue;
			if (verify && !list->item[i].verified) continue;
			for (j = 0; j < n; j++)
				if (strcmp(out[j], list->item[i].ip) == 0) { seen = 1; break; }
			if (!seen) strncpy(out[n++], list->item[i].ip, 31);
		}
	}
	return n;
}

void hosts_generate_block(const config_t *cfg, const cand_list_t *gh,
                          const cand_list_t *fa, char *out, size_t outsz)
{
	int verify = config_get_bool(cfg, "probe", "verify", 1);
	int entries = config_get_int(cfg, "hosts", "entries", 2);
	char gip[MAX_ENTRIES][32], fip[MAX_ENTRIES][32];
	int ng, nf, i;
	char domains[1024], ts[32], *save = NULL, *d;
	const char *configured;

	memset(gip, 0, sizeof(gip));
	memset(fip, 0, sizeof(fip));
	ng = select_ips(gh, verify, entries, gip);
	nf = select_ips(fa, verify, entries, fip);

	timestamp_str(ts, sizeof(ts));
	snprintf(out, outsz,
	         "%s\n# updated: %s\n# github:  %s\n# fastly:  %s\n",
	         BEGIN_MARK, ts, ng ? gip[0] : "-", nf ? fip[0] : "-");

	configured = config_get(cfg, "hosts", "domains",
	                        "github.com api.github.com codeload.github.com ssh.github.com gist.github.com "
	                        "raw.githubusercontent.com gist.githubusercontent.com avatars.githubusercontent.com "
	                        "objects.githubusercontent.com github.githubassets.com user-images.githubusercontent.com");
	strncpy(domains, configured, sizeof(domains) - 1);
	domains[sizeof(domains)-1] = '\0';

	{
		size_t cur = strlen(out);
		int first = 1;
		for (d = strtok_r(domains, " \t\r\n", &save); d; d = strtok_r(NULL, " \t\r\n", &save)) {
			int is_fastly = is_fastly_domain(d);
			char group_line[256];
			int nn = is_fastly ? nf : ng;
			char (*ips)[32] = is_fastly ? fip : gip;
			if (nn <= 0) continue;
			if (first) {
				snprintf(group_line, sizeof(group_line), "# group=%s domain=%s\n",
				         is_fastly ? "fastly" : "github",
				         is_fastly ? "raw.githubusercontent.com" : "github.com");
				if (cur + strlen(group_line) < outsz) {
					strcat(out, group_line);
					cur += strlen(group_line);
				}
				first = 0;
			}
			for (i = 0; i < nn; i++) {
				char line[160];
				snprintf(line, sizeof(line), "%s %s\n", ips[i], d);
				if (cur + strlen(line) < outsz) {
					strcat(out, line);
					cur += strlen(line);
				}
			}
		}
	}
	if (strlen(out) + strlen(END_MARK) + 2 < outsz) {
		strcat(out, END_MARK);
		strcat(out, "\n");
	}
}

/* 比较当前 hosts 标记块与新生成的块，判断 IP 与域名映射是否完全一致。
   忽略块内的注释行（含时间戳、分组说明），只比对 "ip domain" 映射对。
   返回 1 = 完全一致，0 = 有差异或无旧块。 */
static int block_ips_unchanged(const char *hosts, const char *block)
{
	pair_t oldp[MAX_CAND], newp[MAX_CAND];
	int no, nn, i, j;

	/* 从当前 hosts 文本解析已有映射（复用 hosts_parse_pairs 的逻辑） */
	{
		char buf[MAX_HOSTS_BUF];
		char *save = NULL, *line;
		int inb = 0;
		no = 0;
		if (strlen(hosts) >= sizeof(buf)) return 0;
		strcpy(buf, hosts);
		for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
			char *s = trim(line);
			char *sp;
			if (strncmp(s, BEGIN_MARK, strlen(BEGIN_MARK)) == 0) { inb = 1; continue; }
			if (strncmp(s, END_MARK, strlen(END_MARK)) == 0) { inb = 0; continue; }
			if (!inb || *s == '#') continue;
			sp = strchr(s, ' ');
			if (!sp) continue;
			*sp = '\0';
			if (!valid_ipv4(s)) continue;
			{
				char *d = trim(sp + 1);
				int dup = 0;
				for (j = 0; j < no; j++)
					if (strcmp(oldp[j].ip, s) == 0 && strcmp(oldp[j].domain, d) == 0) { dup = 1; break; }
				if (!dup && no < MAX_CAND) {
					strncpy(oldp[no].ip, s, sizeof(oldp[0].ip) - 1);
					strncpy(oldp[no].domain, d, sizeof(oldp[0].domain) - 1);
					oldp[no].ip[sizeof(oldp[0].ip)-1] = '\0';
					oldp[no].domain[sizeof(oldp[0].domain)-1] = '\0';
					no++;
				}
			}
		}
	}

	/* 从新块文本解析映射 */
	{
		char buf[MAX_BLOCK_BUF];
		char *save = NULL, *line;
		nn = 0;
		if (strlen(block) >= sizeof(buf)) return 0;
		strcpy(buf, block);
		for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
			char *s = trim(line);
			char *sp;
			if (*s == '#') continue;
			sp = strchr(s, ' ');
			if (!sp) continue;
			*sp = '\0';
			if (!valid_ipv4(s)) continue;
			{
				char *d = trim(sp + 1);
				int dup = 0;
				for (j = 0; j < nn; j++)
					if (strcmp(newp[j].ip, s) == 0 && strcmp(newp[j].domain, d) == 0) { dup = 1; break; }
				if (!dup && nn < MAX_CAND) {
					strncpy(newp[nn].ip, s, sizeof(newp[0].ip) - 1);
					strncpy(newp[nn].domain, d, sizeof(newp[0].domain) - 1);
					newp[nn].ip[sizeof(newp[0].ip)-1] = '\0';
					newp[nn].domain[sizeof(newp[0].domain)-1] = '\0';
					nn++;
				}
			}
		}
	}

	if (no <= 0 || no != nn) return 0;
	/* 逐对匹配（集合相等，与顺序无关） */
	for (i = 0; i < nn; i++) {
		int found = 0;
		for (j = 0; j < no; j++) {
			if (strcmp(newp[i].ip, oldp[j].ip) == 0 &&
			    strcmp(newp[i].domain, oldp[j].domain) == 0) { found = 1; break; }
		}
		if (!found) return 0;
	}
	return 1;
}

/* 删除标记块，保留其它所有行 */
static int strip_block(const char *src, char *dst, size_t dstsz)
{
	const char *p = src;
	size_t dlen = 0;
	int skip = 0, opened = 0, closed = 0;
	while (*p) {
		const char *e = strchr(p, '\n');
		size_t len = e ? (size_t)(e - p) : strlen(p);
		char line[MAX_LINE];
		if (len >= sizeof(line)) len = sizeof(line) - 1;
		memcpy(line, p, len);
		line[len] = '\0';
		if (strncmp(line, BEGIN_MARK, strlen(BEGIN_MARK)) == 0) {
			skip = 1; opened++;
		} else if (strncmp(line, END_MARK, strlen(END_MARK)) == 0) {
			skip = 0; closed++;
		} else if (!skip && dlen + len + 2 < dstsz) {
			memcpy(dst + dlen, line, len);
			dlen += len;
			dst[dlen++] = '\n';
		}
		if (!e) break;
		p = e + 1;
	}
	/* 标记块被人为破坏（缺 END）时拒绝写入，避免连带删除用户后续条目 */
	if (opened != closed) return -1;
	dst[dlen] = '\0';
	return (int)dlen;
}

static void reload_dnsmasq(const config_t *cfg)
{
	pid_t pid;
	char *argv[4];
	int st;

	if (!config_get_bool(cfg, "general", "reload_dnsmasq", 1)) return;
	pid = fork();
	if (pid < 0) return;
	if (pid == 0) {
		int dn = open("/dev/null", O_WRONLY);
		argv[0] = (char *)"/etc/init.d/dnsmasq";
		argv[1] = (char *)"reload";
		argv[2] = NULL;
		if (dn >= 0) { dup2(dn, STDOUT_FILENO); dup2(dn, STDERR_FILENO); close(dn); }
		execvp(argv[0], argv);
		_exit(127);
	}
	/* 同步回收，避免守护进程长期运行积累僵尸进程 */
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
}

int hosts_apply(const config_t *cfg, const char *block)
{
	char *hosts, *stripped, *final;
	const char *path = config_get(cfg, "hosts", "path", HOSTS_DEFAULT);
	const char *p;
	size_t need;
	int has_ip = 0;
	int rc = 1;

	/* 全灭护栏 */
	p = block;
	while ((p = strstr(p, "\n")) != NULL) {
		char line[MAX_LINE];
		const char *e;
		p++;
		e = strchr(p, '\n');
		{
			size_t len = e ? (size_t)(e - p) : strlen(p);
			if (len >= sizeof(line)) len = sizeof(line) - 1;
			memcpy(line, p, len);
			line[len] = '\0';
		}
		if (isdigit((unsigned char)line[0]) && strchr(line, ' ')) { has_ip = 1; break; }
		if (!e) break;
	}

	if (!acquire_lock()) { log_msg("跳过写入：另一个实例正在操作 hosts"); return 1; }
	if (!has_ip) {
		log_msg("全灭护栏：本轮无有效 IP，保留原 hosts");
		release_lock();
		return 1;
	}

	hosts = (char *)malloc(MAX_HOSTS_BUF);
	stripped = (char *)malloc(MAX_HOSTS_BUF);
	if (!hosts || !stripped) {
		log_msg("hosts 写入失败：内存不足");
		free(hosts); free(stripped);
		release_lock();
		return 1;
	}
	hosts[0] = '\0';
	stripped[0] = '\0';
	if (file_exists(path) && read_file(path, hosts, MAX_HOSTS_BUF) < 0) {
		log_msg("hosts 写入中止：原文件 %s 读取失败", path);
		free(hosts); free(stripped);
		release_lock();
		return 1;
	}

	/* 优化：实测 IP 与现有记录完全一致时跳过写入，避免无谓的文件重写、
	   时间戳变动和 dnsmasq 重载。只更新"最近检查"日志，不写 LAST_PATH。 */
	if (block_ips_unchanged(hosts, block)) {
		log_msg("hosts IP 未变化，跳过写入（%d 条映射一致）",
		        hosts_count_entries(cfg));
		free(hosts); free(stripped);
		release_lock();
		return 0;
	}

	if (config_get_bool(cfg, "hosts", "backup", 1) && file_exists(path)) {
		char bak[256];
		snprintf(bak, sizeof(bak), "%s.gh-bak", path);
		if (!file_exists(bak)) copy_file(path, bak);
	}

	if (strip_block(hosts, stripped, MAX_HOSTS_BUF) < 0) {
		log_msg("hosts 写入中止：标记块不完整，拒绝覆写 %s", path);
		free(hosts); free(stripped);
		release_lock();
		return 1;
	}
	need = strlen(stripped) + strlen(block) + 1;
	final = (char *)malloc(need);
	if (!final) {
		log_msg("hosts 写入失败：内存不足");
		free(hosts); free(stripped);
		release_lock();
		return 1;
	}
	snprintf(final, need, "%s%s", stripped, block);
	if (write_file_atomic(path, final, 0644) != 0) {
		log_msg("hosts 写入失败：%s", path);
	} else {
		char ts[32];
		timestamp_str(ts, sizeof(ts));
		write_file_atomic(LAST_PATH, ts, 0644);
		reload_dnsmasq(cfg);
		log_msg("hosts 已更新");
		rc = 0;
	}
	free(final);
	free(hosts);
	free(stripped);
	release_lock();
	return rc;
}

int hosts_restore(const config_t *cfg)
{
	const char *path = config_get(cfg, "hosts", "path", HOSTS_DEFAULT);
	char *hosts, *stripped;
	int rc = 0;

	if (!acquire_lock()) { log_msg("跳过还原：另一个实例正在操作 hosts"); return 1; }
	hosts = (char *)malloc(MAX_HOSTS_BUF);
	stripped = (char *)malloc(MAX_HOSTS_BUF);
	if (!hosts || !stripped) {
		log_msg("hosts 还原失败：内存不足");
		free(hosts); free(stripped);
		release_lock();
		return 1;
	}
	hosts[0] = '\0';
	stripped[0] = '\0';
	if (read_file(path, hosts, MAX_HOSTS_BUF) < 0) {
		free(hosts); free(stripped);
		release_lock();
		return 0;
	}
	if (strip_block(hosts, stripped, MAX_HOSTS_BUF) < 0) {
		log_msg("hosts 还原中止：标记块不完整");
		free(hosts); free(stripped);
		release_lock();
		return 1;
	}
	if (write_file_atomic(path, stripped, 0644) != 0) {
		log_msg("hosts 还原失败：%s", path);
		rc = 1;
	} else {
		unlink(LAST_PATH);
		reload_dnsmasq(cfg);
		log_msg("已移除本插件写入的 hosts 记录");
	}
	free(hosts);
	free(stripped);
	release_lock();
	return rc;
}

int hosts_parse_pairs(const config_t *cfg, pair_t *pairs, int maxpairs)
{
	const char *path = config_get(cfg, "hosts", "path", HOSTS_DEFAULT);
	char hosts[MAX_HOSTS_BUF] = {0};
	char *save = NULL, *line;
	int n = 0, inb = 0;

	if (read_file(path, hosts, sizeof(hosts)) < 0) return 0;
	for (line = strtok_r(hosts, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *s = trim(line);
		if (strncmp(s, BEGIN_MARK, strlen(BEGIN_MARK)) == 0) { inb = 1; continue; }
		if (strncmp(s, END_MARK, strlen(END_MARK)) == 0) { inb = 0; continue; }
		if (!inb) continue;
		if (strncmp(s, "#", 1) == 0) continue; /* 注释行（含 group 标记） */
		{
			char *sp = strchr(s, ' ');
			if (!sp) continue;
			*sp = '\0';
			if (!valid_ipv4(s)) continue;
			{
				char *d = trim(sp + 1);
				int i, dup = 0;
				for (i = 0; i < n; i++)
					if (strcmp(pairs[i].ip, s) == 0 && strcmp(pairs[i].domain, d) == 0) { dup = 1; break; }
				if (!dup && n < maxpairs) {
					strncpy(pairs[n].ip, s, sizeof(pairs[0].ip) - 1);
					strncpy(pairs[n].domain, d, sizeof(pairs[0].domain) - 1);
					n++;
				}
			}
		}
	}
	return n;
}

int hosts_count_entries(const config_t *cfg)
{
	const char *path = config_get(cfg, "hosts", "path", HOSTS_DEFAULT);
	char hosts[MAX_HOSTS_BUF] = {0};
	char *save = NULL, *line;
	int n = 0, inb = 0;
	if (read_file(path, hosts, sizeof(hosts)) < 0) return 0;
	for (line = strtok_r(hosts, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *s = trim(line);
		char *sp;
		if (strncmp(s, BEGIN_MARK, strlen(BEGIN_MARK)) == 0) { inb = 1; continue; }
		if (strncmp(s, END_MARK, strlen(END_MARK)) == 0) { inb = 0; continue; }
		if (!inb || *s == '#') continue;
		sp = strchr(s, ' ');
		if (!sp) continue;
		*sp = '\0';
		if (valid_ipv4(s)) n++;
	}
	return n;
}
