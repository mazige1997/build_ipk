#include "githubhosts.h"
#include <ctype.h>
#include <errno.h>

/* 轻量 UCI 解析器：只读 /etc/config/githubhosts，不依赖 libuci。
   支持: config <type> '<id>' / option <key> '<val>' / list <key> '<val>'
        单引号、双引号或无引号；# 开头整行注释。 */

static char *next_token(char **p)
{
	char *s = *p;
	char *start;
	char quote = 0;

	while (*s && isspace((unsigned char)*s)) s++;
	if (!*s) { *p = s; return NULL; }
	if (*s == '\'' || *s == '"') {
		quote = *s++;
		start = s;
		while (*s && *s != quote) s++;
		if (*s) *s++ = '\0';
	} else {
		start = s;
		while (*s && !isspace((unsigned char)*s)) s++;
		if (*s) *s++ = '\0';
	}
	*p = s;
	return start;
}

int config_load(config_t *cfg, const char *path)
{
	FILE *fp;
	char line[MAX_LINE];
	cfg_section_t *cur = NULL;

	memset(cfg, 0, sizeof(*cfg));
	fp = fopen(path, "r");
	if (!fp) return -1;

	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char *kw, *a, *b;
		while (*p && isspace((unsigned char)*p)) p++;
		if (!*p || *p == '#') continue;

		kw = next_token(&p);
		if (!kw) continue;

		if (strcmp(kw, "config") == 0) {
			a = next_token(&p);
			if (!a) continue;
			if (cfg->n >= MAX_CFG_SECS) break;
			cur = &cfg->sec[cfg->n++];
			memset(cur, 0, sizeof(*cur));
			strncpy(cur->type, a, sizeof(cur->type) - 1);
			b = next_token(&p);
			if (b) strncpy(cur->id, b, sizeof(cur->id) - 1);
		} else if ((strcmp(kw, "option") == 0 || strcmp(kw, "list") == 0) && cur) {
			a = next_token(&p);
			b = next_token(&p);
			if (!a || !b || cur->n >= MAX_CFG_ITEMS) continue;
			strncpy(cur->items[cur->n].key, a, sizeof(cur->items[0].key) - 1);
			strncpy(cur->items[cur->n].val, b, sizeof(cur->items[0].val) - 1);
			cur->n++;
		}
	}
	fclose(fp);
	return 0;
}

const char *config_get(const config_t *cfg, const char *type, const char *key, const char *def)
{
	int i, j;
	for (i = 0; i < cfg->n; i++) {
		if (strcmp(cfg->sec[i].type, type) != 0) continue;
		for (j = 0; j < cfg->sec[i].n; j++) {
			if (strcmp(cfg->sec[i].items[j].key, key) == 0)
				return cfg->sec[i].items[j].val;
		}
	}
	return def;
}

int config_get_int(const config_t *cfg, const char *type, const char *key, int def)
{
	const char *v = config_get(cfg, type, key, NULL);
	char *end;
	long n;
	if (!v || !*v) return def;
	errno = 0;
	n = strtol(v, &end, 10);
	if (errno == ERANGE || end == v || n < -1000000 || n > 1000000) return def;
	return (int)n;
}

int config_get_bool(const config_t *cfg, const char *type, const char *key, int def)
{
	const char *v = config_get(cfg, type, key, NULL);
	if (!v || !*v) return def;
	return (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 ||
	        strcmp(v, "yes") == 0 || strcmp(v, "on") == 0) ? 1 : 0;
}
