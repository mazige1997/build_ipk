#include "githubhosts.h"
#include <stdlib.h>
#include <signal.h>
#include <errno.h>
#include <sys/wait.h>

static void load_cfg(config_t *cfg)
{
	if (config_load(cfg, CFG_PATH) != 0)
		log_msg("警告：无法读取配置文件 %s，使用默认值", CFG_PATH);
	log_configure(config_get(cfg, "general", "log_path", LOG_PATH),
	              config_get_int(cfg, "general", "log_days", LOG_RETENTION_DAYS));
}

static int local_net_ok(void)
{
	return net_connect_ok("223.5.5.5", 443, 2000) ||
	       net_connect_ok("1.12.12.12", 443, 2000);
}

#define VERIFY_PARALLEL 4

/* 有界并发终审：最多 4 个 curl 同时跑，最坏耗时从 N*超时降到 ceil(N/4)*超时 */
/* 等待任意一个终审子进程，并把退出码写回它对应的候选槽位。
   必须按实际返回的 pid 找槽位，不能假定完成顺序等于启动顺序。 */
static void verify_reap_one(pid_t *pids, int *idx, int *running, cand_list_t *list)
{
	int st, k, found = -1;
	pid_t done = waitpid(-1, &st, 0);
	if (done < 0) {
		if (errno == EINTR) return;
		/* ECHILD 等异常：清空槽位，避免后续写 pids[VERIFY_PARALLEL] 越界 */
		*running = 0;
		return;
	}
	for (k = 0; k < *running; k++) {
		if (pids[k] == done) { found = k; break; }
	}
	if (found < 0) return; /* 不属于本批次的子进程，继续等 */
	if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
		list->item[idx[found]].verified = 1;
	pids[found] = pids[*running - 1];
	idx[found] = idx[*running - 1];
	(*running)--;
}

static void verify_batch(const char *domain, cand_list_t *list,
                         int from, int to, int timeout)
{
	pid_t pids[VERIFY_PARALLEL];
	int idx[VERIFY_PARALLEL];
	int running = 0, i;

	for (i = from; i < to && i < list->n; i++) {
		if (list->item[i].samples <= 0) continue;
		while (running >= VERIFY_PARALLEL)
			verify_reap_one(pids, idx, &running, list);
		{
			pid_t pid = fork();
			if (pid == 0) {
				int ok = curl_verify(domain, list->item[i].ip, timeout, "/tmp");
				_exit(ok ? 0 : 1);
			}
			if (pid > 0) {
				pids[running] = pid;
				idx[running] = i;
				running++;
			} else {
				log_msg("终审 fork 失败，跳过 %s", list->item[i].ip);
			}
		}
	}
	while (running > 0)
		verify_reap_one(pids, idx, &running, list);
}

static void verify_top(const config_t *cfg, const char *domain, cand_list_t *list)
{
	int verify = config_get_bool(cfg, "probe", "verify", 1);
	int timeout = config_get_int(cfg, "probe", "max_time", 4);
	int limit = 4, i, any = 0;

	if (!verify) {
		for (i = 0; i < list->n; i++)
			if (list->item[i].samples > 0) list->item[i].verified = 1;
		return;
	}
	if (timeout < 1) timeout = 1;
	if (timeout > 30) timeout = 30;
	timeout *= 1000;
	if (timeout < 500) timeout = 500;
	verify_batch(domain, list, 0, limit, timeout);
	/* 若 top N 全灭，再补测后面几个，避免假活导致整组为空 */
	for (i = 0; i < list->n; i++) if (list->item[i].verified) { any = 1; break; }
	if (!any && list->n > limit)
		verify_batch(domain, list, limit, limit * 2, timeout);
}

int cmd_probe(int force)
{
	config_t cfg;
	cand_list_t gh, fastly;
	int timeout, samples, rc = 1;
	char block[MAX_BLOCK_BUF];

	load_cfg(&cfg);
	if (!force && !local_net_ok()) { log_msg("跳过测速：本地网络不通"); return 1; }

	timeout = config_get_int(&cfg, "probe", "timeout", 2);
	if (timeout < 1) timeout = 1;
	if (timeout > 30) timeout = 30;      /* 防止超大值乘以 1000 后溢出 */
	timeout *= 1000;
	if (timeout < 200) timeout = 200;
	samples = config_get_int(&cfg, "probe", "samples", 2);
	if (samples < 1) samples = 1;
	if (samples > 5) samples = 5;

	log_msg("开始全量测速（采样=%d 超时=%dms）", samples, timeout);
	memset(&gh, 0, sizeof(gh));
	memset(&fastly, 0, sizeof(fastly));
	collect_candidates(&cfg, &gh, &fastly);

	tcp_probe_many("github.com", &gh, samples, timeout);
	tcp_probe_many("raw.githubusercontent.com", &fastly, samples, timeout);
	verify_top(&cfg, "github.com", &gh);
	verify_top(&cfg, "raw.githubusercontent.com", &fastly);

	hosts_generate_block(&cfg, &gh, &fastly, block, sizeof(block));
	rc = hosts_apply(&cfg, block);
	return rc;
}

int cmd_health(void)
{
	config_t cfg;
	pair_t pairs[MAX_CAND];
	cand_list_t ips;
	int n, i, bad = 0;
	int timeout = 1500;

	load_cfg(&cfg);
	if (!local_net_ok()) { log_msg("跳过巡检：本地网络不通"); return 1; }
	n = hosts_parse_pairs(&cfg, pairs, MAX_CAND);
	if (n <= 0) {
		log_msg("巡检：未找到已写入条目，触发全量测速");
		return cmd_probe(1);
	}
	memset(&ips, 0, sizeof(ips));
	for (i = 0; i < n; i++) cand_add(&ips, pairs[i].ip, MAX_CAND);
	if (ips.n == 0) {
		log_msg("巡检：未解析到有效 IP，触发全量测速");
		return cmd_probe(1);
	}
	/* 并发探测所有已写入 IP：最坏耗时由 N*1.5s 降为 1.5s */
	tcp_probe_many("health-check", &ips, 1, timeout);
	for (i = 0; i < ips.n; i++)
		if (ips.item[i].samples <= 0) bad++;

	if (bad == 0) { log_msg("巡检：已写入 IP 全部正常，不改动 hosts"); return 0; }
	log_msg("巡检：%d 条失效，触发全量测速重排", bad);
	return cmd_probe(1);
}

int cmd_restore(void)
{
	config_t cfg;
	load_cfg(&cfg);
	return hosts_restore(&cfg);
}

int cmd_clearlog(void)
{
	config_t cfg;
	load_cfg(&cfg);
	clear_logs();
	printf("ok\n");
	return 0;
}

int cmd_status(void)
{
	config_t cfg;
	char last[64] = {0};
	load_cfg(&cfg);
	read_file(LAST_PATH, last, sizeof(last));
	printf("enabled=%d\n", config_get_bool(&cfg, "general", "enabled", 0));
	printf("running=%d\n", daemon_running());
	printf("last=%s\n", last[0] ? last : "-");
	printf("entries=%d\n", hosts_count_entries(&cfg));
	printf("log=%s\n", config_get(&cfg, "general", "log_path", LOG_PATH));
	printf("log_days=%d\n", config_get_int(&cfg, "general", "log_days", LOG_RETENTION_DAYS));
	return 0;
}

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

/* sigaction 语义明确且不会重置 handler；SIGPIPE 忽略，避免子进程退出写管道时误杀自身 */
static void install_handlers(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = SIG_IGN;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGPIPE, &sa, NULL);
}

/* 可被 SIGTERM/SIGINT 打断的睡眠，守护进程退出延迟从最多 5 秒降到即时 */
static void sleep_interruptible(int secs)
{
	struct timespec req, rem;
	if (secs <= 0) return;
	req.tv_sec = secs;
	req.tv_nsec = 0;
	while ((req.tv_sec > 0 || req.tv_nsec > 0) && !g_stop) {
		if (nanosleep(&req, &rem) == 0) break;
		if (errno != EINTR) break;
		req = rem;
	}
}

void cmd_daemon(void)
{
	config_t cfg;
	int interval, check, start_delay;
	const char *mode;
	int h = 0, p = 0, ht, pt;
	char pidbuf[32];
	int pidfd;

	load_cfg(&cfg);
	if (!config_get_bool(&cfg, "general", "enabled", 0)) return;

	/* 单例锁：防止 procd 误重启或手工启动造成多实例并发写 hosts */
	if (!acquire_daemon_singleton()) {
		log_msg("守护进程已在运行，本次启动退出");
		return;
	}

	pidfd = open(PID_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (pidfd >= 0) {
		size_t plen;
		ssize_t n;
		snprintf(pidbuf, sizeof(pidbuf), "%d\n", (int)getpid());
		plen = strlen(pidbuf);
		n = write(pidfd, pidbuf, plen);
		close(pidfd);
		if (n != (ssize_t)plen) unlink(PID_PATH);
	}
	install_handlers();

	start_delay = config_get_int(&cfg, "general", "start_delay", 10);
	if (start_delay > 0) sleep_interruptible(start_delay);
	mode = config_get(&cfg, "general", "mode", "both");
	if (strcmp(mode, "health") != 0) cmd_probe(0);
	else cmd_health();

	interval = config_get_int(&cfg, "general", "interval", 120);
	check = config_get_int(&cfg, "general", "check_interval", 5);
	if (interval < 0) interval = 0;
	if (interval > 10080) interval = 10080;   /* 最多 7 天 */
	if (check < 1) check = 5;
	if (check > 1440) check = 1440;           /* 最多 1 天 */
	ht = check * 12;                 /* 5 秒 tick */
	pt = interval > 0 ? interval * 12 : 0;

	while (!g_stop) {
		if (file_exists(TRIGGER_PATH)) {
			unlink(TRIGGER_PATH);
			p = 0;
			cmd_probe(1);
		}
		h++; p++;
		if (strcmp(mode, "schedule") != 0 && h >= ht) { h = 0; cmd_health(); }
		if (strcmp(mode, "health") != 0 && pt > 0 && p >= pt) { p = 0; cmd_probe(0); }
		sleep_interruptible(5);
	}
	unlink(PID_PATH);
	log_msg("守护进程退出");
}

int main(int argc, char **argv)
{
	setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
	if (argc < 2) {
		printf("Usage: %s {probe [force]|health|daemon|restore|clearlog|status}\n", argv[0]);
		return 1;
	}
	if (strcmp(argv[1], "probe") == 0)
		return cmd_probe(argc > 2 && strcmp(argv[2], "force") == 0);
	if (strcmp(argv[1], "health") == 0) return cmd_health();
	if (strcmp(argv[1], "daemon") == 0) { cmd_daemon(); return 0; }
	if (strcmp(argv[1], "restore") == 0) return cmd_restore();
	if (strcmp(argv[1], "clearlog") == 0) return cmd_clearlog();
	if (strcmp(argv[1], "status") == 0) return cmd_status();
	printf("Usage: %s {probe [force]|health|daemon|restore|clearlog|status}\n", argv[0]);
	return 1;
}
