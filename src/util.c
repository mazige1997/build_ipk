#include "githubhosts.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <poll.h>
#include <errno.h>
#include <signal.h>
#include <ctype.h>
#include <dirent.h>

#define LOG_MAX 262144u

static int g_lock_fd = -1;
static int g_daemon_lock_fd = -1;
static char g_log_path[256] = LOG_PATH;
static int g_log_days = LOG_RETENTION_DAYS;
static time_t g_log_last_check = 0;

uint64_t mono_ms(void)
{
#ifdef CLOCK_MONOTONIC
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
#endif
	{
		struct timeval tv;
		gettimeofday(&tv, NULL);
		return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)tv.tv_usec / 1000ULL;
	}
}

time_t wall_sec(void)
{
	return time(NULL);
}

void timestamp_str(char *buf, size_t sz)
{
	time_t t = wall_sec();
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(buf, sz, "%Y-%m-%d %H:%M:%S", &tm);
}

void log_configure(const char *path, int days)
{
	if (path && *path) {
		strncpy(g_log_path, path, sizeof(g_log_path) - 1);
		g_log_path[sizeof(g_log_path) - 1] = '\0';
	}
	if (days < 1) days = 1;
	if (days > 30) days = 30;
	g_log_days = days;
}

static const char *log_basename(void)
{
	const char *p = strrchr(g_log_path, '/');
	return p ? p + 1 : g_log_path;
}

static void log_dir(char *buf, size_t sz)
{
	const char *slash = strrchr(g_log_path, '/');
	size_t n;
	if (!slash) { snprintf(buf, sz, "."); return; }
	n = (size_t)(slash - g_log_path);
	if (n >= sz) n = sz - 1;
	memcpy(buf, g_log_path, n);
	buf[n] = '\0';
}

static void log_cutoff_date(char *buf, size_t sz)
{
	time_t t = wall_sec() - (time_t)(g_log_days * 86400);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(buf, sz, "%Y-%m-%d", &tm);
}

/* 清理归档日志 githubhosts.log.YYYYMMDD；all=1 时全部删除 */
static void purge_rotated_logs(int all)
{
	const char *base = log_basename();
	char prefix[256], dir[256], full[512];
	size_t plen;
	time_t cutoff = wall_sec() - (time_t)(g_log_days * 86400);
	DIR *d;
	struct dirent *e;

	snprintf(prefix, sizeof(prefix), "%s.", base);
	plen = strlen(prefix);
	log_dir(dir, sizeof(dir));
	d = opendir(dir);
	if (!d) return;
	while ((e = readdir(d)) != NULL) {
		int y = 0, m = 0, day = 0;
		time_t stamp;
		struct tm tm;
		if (strncmp(e->d_name, prefix, plen) != 0) continue;
		if (strlen(e->d_name + plen) != 8) continue;
		if (sscanf(e->d_name + plen, "%4d%2d%2d", &y, &m, &day) != 3) continue;
		memset(&tm, 0, sizeof(tm));
		tm.tm_year = y - 1900;
		tm.tm_mon = m - 1;
		tm.tm_mday = day;
		tm.tm_isdst = -1;
		stamp = mktime(&tm);
		if (!all && stamp >= cutoff) continue;
		snprintf(full, sizeof(full), "%s/%s", dir, e->d_name);
		unlink(full);
	}
	closedir(d);
}

/* 跨天时把前一天的内容改名归档，新日志从空文件开始 */
static void rotate_log_by_date(void)
{
	struct stat st;
	time_t now = wall_sec(), mt;
	struct tm tm;
	char today[16], filedate[16], dst[512];

	if (stat(g_log_path, &st) != 0) return;
	localtime_r(&now, &tm);
	strftime(today, sizeof(today), "%Y%m%d", &tm);
	mt = st.st_mtime;
	localtime_r(&mt, &tm);
	strftime(filedate, sizeof(filedate), "%Y%m%d", &tm);
	if (strcmp(today, filedate) == 0) return;
	snprintf(dst, sizeof(dst), "%s.%s", g_log_path, filedate);
	rename(g_log_path, dst);
}

/* 单个日志文件内也按日期剔除过期行，避免长期运行的文件跨越多天 */
static void prune_log_by_date(void)
{
	FILE *in = fopen(g_log_path, "r"), *out;
	char cutoff[16], tmp[512], line[1024];
	int dropped = 0;

	if (!in) return;
	log_cutoff_date(cutoff, sizeof(cutoff));
	snprintf(tmp, sizeof(tmp), "%s.prune.%d", g_log_path, (int)getpid());
	out = fopen(tmp, "w");
	if (!out) { fclose(in); return; }
	while (fgets(line, sizeof(line), in)) {
		char date[16] = {0};
		if (line[0] == '[' && strlen(line) >= 11) {
			memcpy(date, line + 1, 10);
			date[10] = '\0';
		}
		if (date[0] && strcmp(date, cutoff) < 0) { dropped = 1; continue; }
		fputs(line, out);
	}
	fclose(in);
	fclose(out);
	if (dropped) rename(tmp, g_log_path);
	else unlink(tmp);
}

/* 超大日志只保留最后 200 行，防止 tmpfs 被占满 */
static void trim_large_log(void)
{
	struct stat st;
	FILE *in, *out;
	char *buf;
	size_t n, keep = 0, lines = 0, i;

	if (stat(g_log_path, &st) != 0) return;
	if ((uint64_t)st.st_size <= LOG_MAX) return;
	buf = (char *)malloc(LOG_MAX + 1024);
	if (!buf) return;
	in = fopen(g_log_path, "r");
	if (!in) { free(buf); return; }
	/* 从文件末尾往前读，保留的是最新 200 行而不是开头 200 行 */
	if (fseek(in, -(long)(LOG_MAX + 1023), SEEK_END) != 0)
		fseek(in, 0, SEEK_SET);
	n = fread(buf, 1, LOG_MAX + 1023, in);
	fclose(in);
	buf[n] = '\0';
	for (i = n; i > 0; i--) {
		if (buf[i - 1] == '\n') {
			lines++;
			if (lines >= 200) { keep = i; break; }
		}
	}
	out = fopen(g_log_path, "w");
	if (out) {
		fwrite(buf + keep, 1, n - keep, out);
		fclose(out);
	}
	free(buf);
}

static void maintain_log(void)
{
	time_t now = wall_sec();
	if (now - g_log_last_check >= 60) {
		rotate_log_by_date();
		purge_rotated_logs(0);
		prune_log_by_date();
		g_log_last_check = now;
	}
	trim_large_log();
}

/* 日志锁：跨进程保护轮转/裁剪与写入，避免行交错和 rename 竞争 */
static int log_lock_acquire(void)
{
	int fd = open(LOG_LOCK_PATH, O_WRONLY | O_CREAT, 0600);
	if (fd < 0) return -1;
	if (flock(fd, LOCK_EX) != 0) { close(fd); return -1; }
	return fd;
}

static void log_lock_release(int fd)
{
	if (fd >= 0) { flock(fd, LOCK_UN); close(fd); }
}

void log_msg(const char *fmt, ...)
{
	char ts[32];
	char line[2048];
	int n, fd, lfd;
	va_list ap;

	lfd = log_lock_acquire();
	if (lfd < 0) return;

	maintain_log();

	timestamp_str(ts, sizeof(ts));
	n = snprintf(line, sizeof(line), "[%s] ", ts);
	if (n > 0 && n < (int)sizeof(line)) {
		va_start(ap, fmt);
		n += vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
		va_end(ap);
	}
	if (n < 0) n = 0;
	if (n >= (int)sizeof(line)) n = (int)sizeof(line) - 1;
	if (n < (int)sizeof(line) - 1) line[n++] = '\n';

	/* O_APPEND 下单次 write，配合锁保证行原子 */
	fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd >= 0) {
		size_t off = 0;
		while (off < (size_t)n) {
			ssize_t w = write(fd, line + off, (size_t)n - off);
			if (w < 0) { if (errno == EINTR) continue; break; }
			if (w == 0) break;
			off += (size_t)w;
		}
		close(fd);
	}
	log_lock_release(lfd);
}

void clear_logs(void)
{
	int lfd = log_lock_acquire();
	if (lfd < 0) return;
	purge_rotated_logs(1);
	unlink(g_log_path);
	log_lock_release(lfd);
}

int file_exists(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0;
}

int read_file(const char *path, char *buf, size_t bufsz)
{
	FILE *fp = fopen(path, "r");
	size_t n;
	if (!fp) return -1;
	n = fread(buf, 1, bufsz - 1, fp);
	fclose(fp);
	buf[n] = '\0';
	return (int)n;
}

/* 处理短写与 EINTR，保证整块内容落盘 */
int write_file(const char *path, const char *buf, mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	size_t len = strlen(buf), off = 0;
	if (fd < 0) return -1;
	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			close(fd);
			return -1;
		}
		if (n == 0) { close(fd); return -1; }
		off += (size_t)n;
	}
	close(fd);
	chmod(path, mode);
	return 0;
}

/* 同目录临时文件 + fsync + rename：写入中途断电也不会留下截断的 /etc/hosts */
int write_file_atomic(const char *path, const char *buf, mode_t mode)
{
	char tmp[512];
	int fd, dfd;
	size_t len = strlen(buf), off = 0;
	const char *slash = strrchr(path, '/');
	char dir[512];

	snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd < 0) return -1;
	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			close(fd); unlink(tmp); return -1;
		}
		if (n == 0) { close(fd); unlink(tmp); return -1; }
		off += (size_t)n;
	}
	if (fsync(fd) != 0 || close(fd) != 0) { unlink(tmp); return -1; }
	if (chmod(tmp, mode) != 0) { unlink(tmp); return -1; }
	if (rename(tmp, path) != 0) { unlink(tmp); return -1; }

	if (slash) {
		size_t n = (size_t)(slash - path);
		if (n >= sizeof(dir)) n = sizeof(dir) - 1;
		memcpy(dir, path, n);
		dir[n] = '\0';
		dfd = open(dir, O_RDONLY | O_DIRECTORY);
		if (dfd >= 0) { fsync(dfd); close(dfd); }
	}
	return 0;
}

int copy_file(const char *src, const char *dst)
{
	char buf[8192];
	char tmp[512];
	FILE *in = fopen(src, "r");
	int fd;
	size_t n;
	int ok = 1;

	if (!in) return -1;
	snprintf(tmp, sizeof(tmp), "%s.tmp.%d", dst, (int)getpid());
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) { fclose(in); return -1; }
	while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
		size_t off = 0;
		while (off < n) {
			ssize_t w = write(fd, buf + off, n - off);
			if (w < 0) {
				if (errno == EINTR) continue;
				ok = 0; break;
			}
			if (w == 0) { ok = 0; break; }
			off += (size_t)w;
		}
		if (!ok) break;
	}
	if (ferror(in)) ok = 0;
	fclose(in);
	if (fsync(fd) != 0) ok = 0;
	if (close(fd) != 0) ok = 0;
	if (!ok || rename(tmp, dst) != 0) { unlink(tmp); return -1; }
	return 0;
}

/* fork + execvp 捕获 stdout，带超时；不经过 shell */
int run_capture(char *const argv[], char *out, size_t outsz, int timeout_ms)
{
	int pipefd[2];
	pid_t pid;
	struct pollfd pfd;
	uint64_t start = mono_ms();
	int total = 0, status = -1, closed = 0;

	if (out && outsz) out[0] = '\0';
	if (pipe(pipefd) != 0) return -1;
	pid = fork();
	if (pid < 0) { close(pipefd[0]); close(pipefd[1]); return -1; }
	if (pid == 0) {
		dup2(pipefd[1], STDOUT_FILENO);
		close(pipefd[0]);
		close(pipefd[1]);
		{
			int devnull = open("/dev/null", O_WRONLY);
			if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	close(pipefd[1]);

	fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
	pfd.fd = pipefd[0];
	pfd.events = POLLIN;
	for (;;) {
		int remain = timeout_ms - (int)(mono_ms() - start);
		char buf[1024];
		ssize_t r;
		int pr;
		if (remain <= 0) { kill(pid, SIGKILL); break; }
		pr = poll(&pfd, 1, remain);
		if (pr < 0) { if (errno == EINTR) continue; kill(pid, SIGKILL); break; }
		if (pr == 0) { kill(pid, SIGKILL); break; }
		r = read(pipefd[0], buf, sizeof(buf));
		if (r > 0) {
			if (out && total < (int)outsz - 1) {
				size_t room = outsz - (size_t)total - 1;
				size_t c = (size_t)r < room ? (size_t)r : room;
				memcpy(out + total, buf, c);
				total += (int)c;
				out[total] = '\0';
			}
		} else if (r == 0) { closed = 1; break; }
		else if (errno != EAGAIN && errno != EINTR) break;
	}
	close(pipefd[0]);
	if (waitpid(pid, &status, 0) < 0) status = -1;
	if (closed && WIFEXITED(status)) return WEXITSTATUS(status);
	return status;
}

/* 纯 C 的连通性判断，不依赖 ping */
int net_connect_ok(const char *host, int port, int timeout_ms)
{
	struct in_addr addr;
	struct sockaddr_in sa;
	int fd, err, rc = 0;
	socklen_t len;
	struct timespec start, now;
	uint64_t t0, t1;

	if (inet_pton(AF_INET, host, &addr) != 1) return 0;
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return 0;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	sa.sin_addr = addr;
	{
		int fl = fcntl(fd, F_GETFL, 0);
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	}
	clock_gettime(CLOCK_MONOTONIC, &start);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) { close(fd); return 1; }
	if (errno != EINPROGRESS && errno != EALREADY) { close(fd); return 0; }
	{
		struct pollfd pfd;
		pfd.fd = fd; pfd.events = POLLOUT; pfd.revents = 0;
		for (;;) {
			int remain = timeout_ms - (int)(mono_ms() - ((uint64_t)start.tv_sec*1000+start.tv_nsec/1000000));
			int pr;
			if (remain <= 0) break;
			pr = poll(&pfd, 1, remain);
			if (pr < 0 && errno == EINTR) continue;
			if (pr > 0) rc = 1; /* 只有 POLLOUT 就绪才算连通；超时不能靠 SO_ERROR=0 误判 */
			break;
		}
	}
	if (rc) {
		clock_gettime(CLOCK_MONOTONIC, &now);
		t0 = (uint64_t)start.tv_sec*1000+start.tv_nsec/1000000;
		t1 = (uint64_t)now.tv_sec*1000+now.tv_nsec/1000000;
		len = sizeof(err);
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0 || (int)(t1 - t0) > timeout_ms)
			rc = 0;
	}
	close(fd);
	return rc;
}

char *trim(char *s)
{
	char *p;
	while (*s && isspace((unsigned char)*s)) s++;
	p = s + strlen(s);
	while (p > s && isspace((unsigned char)p[-1])) *--p = '\0';
	return s;
}

int valid_ipv4(const char *s)
{
	struct in_addr a;
	return inet_pton(AF_INET, s, &a) == 1;
}

int same_l24(const char *a, const char *b)
{
	struct in_addr x, y;
	unsigned char *pa, *pb;
	if (inet_pton(AF_INET, a, &x) != 1 || inet_pton(AF_INET, b, &y) != 1) return 0;
	pa = (unsigned char *)&x.s_addr;
	pb = (unsigned char *)&y.s_addr;
	return pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2];
}

int acquire_lock(void)
{
	int fd = open(LOCK_PATH, O_WRONLY | O_CREAT, 0600);
	char buf[32];
	size_t n;
	if (fd < 0) return 0;
	/* flock 由内核在进程退出时自动释放，避免 PID 复用导致误删他人的锁 */
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); return 0; }
	g_lock_fd = fd;
	snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
	n = strlen(buf);
	if (ftruncate(fd, 0) == 0) {
		ssize_t w = write(fd, buf, n);
		(void)w;
	}
	return 1;
}

void release_lock(void)
{
	if (g_lock_fd >= 0) { close(g_lock_fd); g_lock_fd = -1; }
}

int acquire_daemon_singleton(void)
{
	int fd = open(DAEMON_LOCK_PATH, O_WRONLY | O_CREAT, 0600);
	if (fd < 0) return 0;
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); return 0; }
	/* 故意不关闭：fd 随进程存活持有锁，退出时内核自动释放 */
	g_daemon_lock_fd = fd;
	return 1;
}

int daemon_running(void)
{
	char buf[32] = {0};
	char cmdline[512];
	char path[64];
	pid_t pid;
	int n, i;

	if (read_file(PID_PATH, buf, sizeof(buf)) <= 0) return 0;
	pid = (pid_t)atoi(buf);
	if (pid <= 0 || kill(pid, 0) != 0) return 0;

	/* 校验 cmdline，避免 PID 被复用后误判为守护进程仍在运行 */
	snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
	n = read_file(path, cmdline, sizeof(cmdline));
	if (n > 0) {
		for (i = 0; i < n; i++) if (cmdline[i] == '\0') cmdline[i] = ' ';
		cmdline[n] = '\0';
		if (!strstr(cmdline, "githubhosts")) return 0;
	}
	return 1;
}
