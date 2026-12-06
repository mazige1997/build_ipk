#ifndef GH_H
#define GH_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#define PKG_NAME        "githubhosts"
#define LOG_PATH        "/tmp/githubhosts.log"
#define LOG_RETENTION_DAYS 3
#define LOCK_PATH       "/tmp/githubhosts.lock"
#define DAEMON_LOCK_PATH "/tmp/githubhosts.daemon.lock"
#define LOG_LOCK_PATH   "/tmp/githubhosts.log.lock"
#define TRIGGER_PATH    "/tmp/githubhosts.trigger"
#define LAST_PATH       "/var/run/githubhosts.last"
#define META_PATH       "/var/run/githubhosts.meta.ips"
#define PID_PATH        "/var/run/githubhosts.pid"
#define HOSTS_DEFAULT   "/etc/hosts"
#define CFG_PATH        "/etc/config/githubhosts"
#define BEGIN_MARK      "# >>> github-hosts >>> (luci-app-github-hosts)"
#define END_MARK        "# <<< github-hosts <<<"

#define MAX_CAND        64
#define MAX_DOMAINS     32
#define MAX_CFG_ITEMS   160
#define MAX_CFG_SECS    16
#define MAX_HOSTS_BUF   65536
#define MAX_BLOCK_BUF   16384
#define MAX_LINE        512
#define MAX_ENTRIES     4

/* ---------------- 配置 ---------------- */
typedef struct {
	char key[48];
	char val[512];
} cfg_item_t;

typedef struct {
	char type[32];
	char id[32];
	cfg_item_t items[MAX_CFG_ITEMS];
	int n;
} cfg_section_t;

typedef struct {
	cfg_section_t sec[MAX_CFG_SECS];
	int n;
} config_t;

int  config_load(config_t *cfg, const char *path);
const char *config_get(const config_t *cfg, const char *type, const char *key, const char *def);
int  config_get_int(const config_t *cfg, const char *type, const char *key, int def);
int  config_get_bool(const config_t *cfg, const char *type, const char *key, int def);

/* ---------------- 候选 ---------------- */
typedef struct {
	char ip[32];
	double score;      /* 平均连接耗时（秒），越小越好 */
	int samples;       /* 成功采样次数 */
	int verified;      /* curl 终审通过 */
} cand_t;

typedef struct {
	cand_t item[MAX_CAND];
	int n;
} cand_list_t;

int  cand_add(cand_list_t *list, const char *ip, int cap);
void cand_sort(cand_list_t *list);
void cand_reset_scores(cand_list_t *list);

/* ---------------- 工具 ---------------- */
uint64_t mono_ms(void);
time_t   wall_sec(void);
void     log_msg(const char *fmt, ...);
void     log_configure(const char *path, int days);
void     clear_logs(void);
int      file_exists(const char *path);
int      read_file(const char *path, char *buf, size_t bufsz);
int      write_file(const char *path, const char *buf, mode_t mode);
int      write_file_atomic(const char *path, const char *buf, mode_t mode);
int      copy_file(const char *src, const char *dst);
int      run_capture(char *const argv[], char *out, size_t outsz, int timeout_ms);
int      net_connect_ok(const char *host, int port, int timeout_ms);
char    *trim(char *s);
int      valid_ipv4(const char *s);
int      same_l24(const char *a, const char *b);
int      acquire_lock(void);
void     release_lock(void);
int      acquire_daemon_singleton(void);  /* 守护进程单例锁，成功返回 1，进程退出自动释放 */
int      daemon_running(void);
void     timestamp_str(char *buf, size_t sz);

/* ---------------- 网络 ---------------- */
void collect_candidates(const config_t *cfg, cand_list_t *gh, cand_list_t *fastly);
int  tcp_probe_many(const char *domain, cand_list_t *list, int samples, int timeout_ms);
int  curl_verify(const char *domain, const char *ip, int timeout_ms, const char *tmpdir);

/* ---------------- hosts ---------------- */
typedef struct {
	char ip[32];
	char domain[96];
} pair_t;

int  hosts_apply(const config_t *cfg, const char *block);
int  hosts_restore(const config_t *cfg);
int  hosts_parse_pairs(const config_t *cfg, pair_t *pairs, int maxpairs);
int  hosts_count_entries(const config_t *cfg);
void hosts_generate_block(const config_t *cfg, const cand_list_t *gh,
                          const cand_list_t *fa, char *out, size_t outsz);

/* ---------------- 命令 ---------------- */
int cmd_probe(int force);
int cmd_health(void);
int cmd_restore(void);
int cmd_clearlog(void);
int cmd_status(void);
void cmd_daemon(void);

#endif /* GH_H */
