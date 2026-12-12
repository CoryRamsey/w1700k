/* SPDX-License-Identifier: MIT */
/*
 * Unified W1700K SDR live state & atomic radio-ownership lease manager.
 *
 * Shared by:
 *   - w1700k-hubd (WebUI /api/sdr endpoints + --sdrctl SSH/CLI multicall)
 *   - w1700k-ddcd (Tier 1: libiio)
 *   - w1700k-soapyremoted (Tier 2: soapyremote)
 *   - w1700k-sdrd (Tier 3: wideband)
 *
 * Single-header C11 library: include anywhere for types/declarations, and define
 * SDR_STATE_IMPLEMENTATION in one translation unit per binary.
 *
 * All state lives in tmpfs (/run/w1700k/) — zero boot NAND writes.
 */
#ifndef W1700K_COMMON_SDR_STATE_H
#define W1700K_COMMON_SDR_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define SDR_STATE_SCHEMA 1
#define SDR_STATE_DEFAULT_DIR "/run/w1700k"
#define SDR_STATE_DEFAULT_FILE "/run/w1700k/sdr-state.json"
#define SDR_LOCK_DEFAULT_FILE "/run/w1700k/sdr.lock"
#define SDR_STARTING_GRACE_MS 15000ull
#define SDR_LOCK_DEFAULT_TIMEOUT_MS 2000u

struct sdr_state_paths {
	char state_path[512];
	char lock_path[512];
	int explicit_path;	/* 1 if caller/env explicitly configured paths; 0 if default */
};

struct sdr_ddc_info {
	int engaged;
	int auto_engaged;
	int bypassed;
	uint64_t rf_lo_hz;
	int64_t offset_hz;
	uint64_t center_hz;
	uint64_t out_rate_hz;
	unsigned decim;
	int rf_lo_pinned;
};

struct sdr_endpoint_info {
	char protocol[32];	/* "iiod", "soapyremote", "wideband-udp", "" */
	int port;
	char transport[32];	/* "tcp", "udp", "kernel_export", "userspace_ddc_udp", ... */
	char packing[16];	/* "auto", "raw", "full", "half", "split", ... */
	char dst_ip[48];
	char iface[32];
	int link_mbps;
	int mtu;
};

struct sdr_live_state {
	int schema;
	char boot_id[64];
	char state[24];		/* "idle", "starting", "ready", "streaming", "busy_other", "error" */
	int active;
	char tier[24];		/* "libiio", "soapyremote", "wideband", "" */
	char daemon[32];	/* "w1700k-ddcd", "w1700k-soapyremoted", "w1700k-sdrd", ... */
	char owner[16];		/* "ssh", "webui", "host", "other", "none" */
	char owner_detail[64];
	int64_t owner_pid;
	int64_t daemon_pid;
	char non_sdr_service[32];
	int band;
	uint64_t rf_lo_hz;
	uint64_t rf_rate_hz;
	int filter_mhz;
	char gain_mode[16];	/* "agc", "manual" */
	int lna;
	int lpf;
	struct sdr_ddc_info ddc;
	struct sdr_endpoint_info endpoint;
	int legacy_endpoints;
	int clients;
	uint64_t throughput_bps;
	uint64_t bytes_tx;
	uint64_t drops;
	char error[192];
	uint64_t started_at_ms;
	uint64_t updated_at_ms;
};

void sdr_state_paths_resolve(struct sdr_state_paths *out,
			     const char *explicit_state, const char *explicit_lock);
void sdr_state_init_idle(struct sdr_live_state *st);
uint64_t sdr_state_now_ms(void);
void sdr_state_read_boot_id(char *out, size_t cap);

/* Process inspection (cmdline argv[0] basename; avoids 15-char Linux /proc/<pid>/comm truncation). */
int sdr_proc_pid_matches(pid_t pid, const char *daemon_name);
pid_t sdr_proc_find_daemon(const char *daemon_name);
int sdr_detect_non_sdr_owner(const char *radio_state_file, char *svc_out, size_t svc_cap,
			     char *daemon_out, size_t daemon_cap, pid_t *pid_out);
const char *sdr_tier_daemon_name(const char *tier);

/* Atomic flock lock/unlock (bounded retry loop; no BusyBox flock -w dependency).
 * Returns lock fd >= 0 on success, -2 on soft-skip (unwritable default /run/w1700k), -1 on error. */
int sdr_lock_acquire(const struct sdr_state_paths *paths, unsigned timeout_ms);
void sdr_lock_release(int lock_fd);

/* Lock-free atomic JSON read/parse/format/write. */
int sdr_state_parse_json(const char *json, struct sdr_live_state *st);
size_t sdr_state_format_json(const struct sdr_live_state *st, char *buf, size_t cap);
int sdr_state_read_raw(const char *state_path, struct sdr_live_state *st);
int sdr_state_write_atomic(const struct sdr_state_paths *paths, const struct sdr_live_state *st);

/* Reconcile stale leases (dead daemon_pid, boot_id mismatch, expired starting grace).
 * Returns 1 if state was stale and reset to idle, 0 otherwise. */
int sdr_state_reconcile(struct sdr_live_state *st);

/* Lock-free snapshot read + stale-lease reconciliation + optional non-SDR conflict overlay. */
void sdr_state_read_snapshot(const struct sdr_state_paths *paths, const char *radio_state_file,
			     struct sdr_live_state *st);

/* Daemon helpers (take flock, preserve owner/owner_detail on matching tier, never clobber takeovers). */
int sdr_state_daemon_publish(const struct sdr_state_paths *paths, const struct sdr_live_state *update);
int sdr_state_daemon_release(const struct sdr_state_paths *paths, const char *tier);

#endif /* W1700K_COMMON_SDR_STATE_H */

#ifdef SDR_STATE_IMPLEMENTATION
#ifndef W1700K_COMMON_SDR_STATE_IMPL
#define W1700K_COMMON_SDR_STATE_IMPL

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int sdr_state_soft_warned;

uint64_t sdr_state_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

void sdr_state_read_boot_id(char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "rb");

	if (!f)
		return;
	size_t n = fread(out, 1u, cap - 1u, f);

	fclose(f);
	out[n] = '\0';
	while (n > 0 && isspace((unsigned char)out[n - 1u]))
		out[--n] = '\0';
}

static void sdr_mkdir_parents(const char *path)
{
	if (!path || !path[0])
		return;
	const char *slash = strrchr(path, '/');

	if (!slash || slash == path)
		return;
	size_t len = (size_t)(slash - path);

	if (len >= PATH_MAX)
		return;
	char dir[PATH_MAX];

	memcpy(dir, path, len);
	dir[len] = '\0';
	if (mkdir(dir, 0755) == 0 || errno == EEXIST)
		return;
	for (char *p = dir + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(dir, 0755);
			*p = '/';
		}
	}
	(void)mkdir(dir, 0755);
}

void sdr_state_paths_resolve(struct sdr_state_paths *out,
			     const char *explicit_state, const char *explicit_lock)
{
	memset(out, 0, sizeof(*out));
	const char *env_state = getenv("W1700K_SDR_STATE");
	const char *env_lock = getenv("W1700K_SDR_LOCK");
	const char *env_dir = getenv("W1700K_SDR_STATE_DIR");

	if (explicit_state && explicit_state[0]) {
		snprintf(out->state_path, sizeof(out->state_path), "%s", explicit_state);
		out->explicit_path = 1;
	} else if (env_state && env_state[0]) {
		snprintf(out->state_path, sizeof(out->state_path), "%s", env_state);
		out->explicit_path = 1;
	} else if (env_dir && env_dir[0]) {
		snprintf(out->state_path, sizeof(out->state_path), "%s/sdr-state.json", env_dir);
		out->explicit_path = 1;
	} else {
		snprintf(out->state_path, sizeof(out->state_path), "%s", SDR_STATE_DEFAULT_FILE);
	}

	if (explicit_lock && explicit_lock[0]) {
		snprintf(out->lock_path, sizeof(out->lock_path), "%s", explicit_lock);
		out->explicit_path = 1;
	} else if (env_lock && env_lock[0]) {
		snprintf(out->lock_path, sizeof(out->lock_path), "%s", env_lock);
		out->explicit_path = 1;
	} else if (env_dir && env_dir[0]) {
		snprintf(out->lock_path, sizeof(out->lock_path), "%s/sdr.lock", env_dir);
		out->explicit_path = 1;
	} else if (out->explicit_path) {
		/* Place lock beside explicit state file if lock not separately specified. */
		const char *sl = strrchr(out->state_path, '/');

		if (sl && sl != out->state_path && (size_t)(sl - out->state_path) + 16u < sizeof(out->lock_path)) {
			size_t dlen = (size_t)(sl - out->state_path);

			memcpy(out->lock_path, out->state_path, dlen);
			snprintf(out->lock_path + dlen, sizeof(out->lock_path) - dlen, "/sdr.lock");
		} else {
			snprintf(out->lock_path, sizeof(out->lock_path), "%.500s.lock", out->state_path);
		}
	} else {
		snprintf(out->lock_path, sizeof(out->lock_path), "%s", SDR_LOCK_DEFAULT_FILE);
	}
}

void sdr_state_init_idle(struct sdr_live_state *st)
{
	memset(st, 0, sizeof(*st));
	st->schema = SDR_STATE_SCHEMA;
	sdr_state_read_boot_id(st->boot_id, sizeof(st->boot_id));
	snprintf(st->state, sizeof(st->state), "idle");
	snprintf(st->owner, sizeof(st->owner), "none");
	snprintf(st->gain_mode, sizeof(st->gain_mode), "agc");
	st->lna = -1;
	st->lpf = 0;
	st->ddc.decim = 1u;
}

const char *sdr_tier_daemon_name(const char *tier)
{
	if (!tier)
		return "";
	if (strcmp(tier, "libiio") == 0)
		return "w1700k-ddcd";
	if (strcmp(tier, "soapyremote") == 0)
		return "w1700k-soapyremoted";
	if (strcmp(tier, "wideband") == 0)
		return "w1700k-sdrd";
	return "";
}

int sdr_proc_pid_matches(pid_t pid, const char *daemon_name)
{
	if (pid <= 1 || !daemon_name || !daemon_name[0])
		return 0;
	if (kill(pid, 0) < 0 && errno == ESRCH)
		return 0;

	char path[64];
	char buf[256];

	snprintf(path, sizeof(path), "/proc/%ld/cmdline", (long)pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1u);

		close(fd);
		if (n > 0) {
			buf[n] = '\0';
			const char *arg0 = buf;
			const char *base = strrchr(arg0, '/');

			base = base ? base + 1 : arg0;
			if (strcmp(base, daemon_name) == 0)
				return 1;
			/* Also check argv[1] basename in case launched via ld.so/interpreter in tests */
			size_t a0_len = strlen(arg0);

			if ((ssize_t)(a0_len + 1u) < n) {
				const char *arg1 = buf + a0_len + 1u;
				const char *b1 = strrchr(arg1, '/');

				b1 = b1 ? b1 + 1 : arg1;
				if (strcmp(b1, daemon_name) == 0)
					return 1;
			}
			return 0;
		}
	}

	/* Fallback to /proc/<pid>/comm (Linux truncates comm to 15 chars) */
	snprintf(path, sizeof(path), "/proc/%ld/comm", (long)pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, buf, sizeof(buf) - 1u);

	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = '\0';
	size_t dlen = strlen(daemon_name);

	if (dlen > 15u)
		dlen = 15u;
	return strlen(buf) == dlen && strncmp(buf, daemon_name, dlen) == 0;
}

pid_t sdr_proc_find_daemon(const char *daemon_name)
{
	if (!daemon_name || !daemon_name[0])
		return -1;
	DIR *d = opendir("/proc");

	if (!d)
		return -1;
	struct dirent *de;
	pid_t found = -1;

	while ((de = readdir(d)) != NULL) {
		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		char *end = NULL;
		long p = strtol(de->d_name, &end, 10);

		if (!end || *end != '\0' || p <= 1 || p > INT_MAX)
			continue;
		if (sdr_proc_pid_matches((pid_t)p, daemon_name)) {
			found = (pid_t)p;
			break;
		}
	}
	closedir(d);
	return found;
}

/* ---- minimal JSON helpers (string/depth aware, zero external deps) --------------------------- */

static const char *sdr_jfind(const char *obj, const char *key)
{
	if (!obj || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = obj;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	int depth = 0;

	while (*p) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *e = s;

			while (*e && *e != '"') {
				if (*e == '\\' && e[1])
					e += 2;
				else
					e++;
			}
			if (*e != '"')
				return NULL;
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' &&
			    (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				a++;
				while (*a && isspace((unsigned char)*a))
					a++;
				return a;
			}
			p = e + 1;
			continue;
		}
		if (*p == '{' || *p == '[')
			depth++;
		else if (*p == '}' || *p == ']') {
			if (--depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int sdr_jstr(const char *obj, const char *key, char *out, size_t cap)
{
	const char *p = sdr_jfind(obj, key);

	if (!p || cap == 0)
		return 0;
	if (strncmp(p, "null", 4) == 0) {
		out[0] = '\0';
		return 1;
	}
	if (*p != '"')
		return 0;
	p++;
	size_t w = 0;

	while (*p && *p != '"') {
		char ch = *p++;

		if (ch == '\\' && *p) {
			char esc = *p++;

			if (esc == 'n')
				ch = '\n';
			else if (esc == 'r')
				ch = '\r';
			else if (esc == 't')
				ch = '\t';
			else
				ch = esc;
		}
		if (w + 1u < cap)
			out[w++] = ch;
	}
	out[w] = '\0';
	return *p == '"';
}

static int sdr_ji64(const char *obj, const char *key, int64_t *out)
{
	const char *p = sdr_jfind(obj, key);

	if (!p || (*p != '-' && !isdigit((unsigned char)*p)))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}' && *end != ']')
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int sdr_ju64(const char *obj, const char *key, uint64_t *out)
{
	const char *p = sdr_jfind(obj, key);

	if (!p || !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}' && *end != ']')
		return 0;
	*out = (uint64_t)v;
	return 1;
}

static int sdr_jbool(const char *obj, const char *key, int *out)
{
	const char *p = sdr_jfind(obj, key);

	if (!p)
		return 0;
	if (strncmp(p, "true", 4) == 0 &&
	    (!p[4] || isspace((unsigned char)p[4]) || p[4] == ',' || p[4] == '}')) {
		*out = 1;
		return 1;
	}
	if (strncmp(p, "false", 5) == 0 &&
	    (!p[5] || isspace((unsigned char)p[5]) || p[5] == ',' || p[5] == '}')) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int sdr_jsubobj(const char *obj, const char *key, char *out, size_t cap)
{
	const char *p = sdr_jfind(obj, key);

	if (!p || *p != '{' || cap < 3u)
		return 0;
	const char *start = p;
	int depth = 0;

	while (*p) {
		if (*p == '"') {
			p++;
			while (*p && *p != '"')
				p += (*p == '\\' && p[1]) ? 2 : 1;
			if (*p != '"')
				return 0;
			p++;
			continue;
		}
		if (*p == '{')
			depth++;
		else if (*p == '}') {
			depth--;
			if (depth == 0) {
				size_t len = (size_t)(p - start + 1);

				if (len >= cap)
					return 0;
				memcpy(out, start, len);
				out[len] = '\0';
				return 1;
			}
		}
		p++;
	}
	return 0;
}

/* ---- overflow-safe JSON string builder ------------------------------------------------------- */

struct sdr_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void sdr_sb_init(struct sdr_sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sdr_sb_puts(struct sdr_sb *sb, const char *s)
{
	if (!s || sb->cap == 0)
		return;
	while (*s) {
		if (sb->len + 1u >= sb->cap) {
			sb->truncated = 1;
			break;
		}
		sb->buf[sb->len++] = *s++;
	}
	sb->buf[sb->len] = '\0';
}

static void sdr_sb_printf(struct sdr_sb *sb, const char *fmt, ...)
{
	va_list ap;

	if (sb->cap == 0 || sb->len + 1u >= sb->cap) {
		sb->truncated = 1;
		return;
	}
	va_start(ap, fmt);
	int r = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
	va_end(ap);
	if (r < 0) {
		sb->truncated = 1;
		return;
	}
	if ((size_t)r >= sb->cap - sb->len) {
		sb->len = sb->cap - 1u;
		sb->buf[sb->len] = '\0';
		sb->truncated = 1;
	} else {
		sb->len += (size_t)r;
	}
}

static void sdr_sb_jstr(struct sdr_sb *sb, const char *s)
{
	sdr_sb_puts(sb, "\"");
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			sdr_sb_printf(sb, "\\%c", (char)*p);
		else if (*p == '\n')
			sdr_sb_puts(sb, "\\n");
		else if (*p == '\r')
			sdr_sb_puts(sb, "\\r");
		else if (*p == '\t')
			sdr_sb_puts(sb, "\\t");
		else if (*p < 0x20u || *p == 0x7fu)
			sdr_sb_printf(sb, "\\u%04x", (unsigned)*p);
		else if (sb->len + 1u < sb->cap) {
			sb->buf[sb->len++] = (char)*p;
			sb->buf[sb->len] = '\0';
		} else {
			sb->truncated = 1;
		}
	}
	sdr_sb_puts(sb, "\"");
}

static void sdr_sb_jstr_or_null(struct sdr_sb *sb, const char *s)
{
	if (!s || !s[0])
		sdr_sb_puts(sb, "null");
	else
		sdr_sb_jstr(sb, s);
}

/* ---- non-SDR radio owner detection ----------------------------------------------------------- */

int sdr_detect_non_sdr_owner(const char *radio_state_file, char *svc_out, size_t svc_cap,
			     char *daemon_out, size_t daemon_cap, pid_t *pid_out)
{
	static const struct {
		const char *svc;
		const char *daemon;
	} non_sdr[] = {
		{ "sniffer", "w1700k-sniffd" },
		{ "elrs", "w1700k-elrsd" },
		{ "esb", "w1700k-esbd" },
		{ "droneid", "w1700k-droneidd" },
		{ "spectrum", "w1700k-specd" },
		{ "radar", "w1700k-radard" },
		{ "fpv", "w1700k-fpvd" },
		{ "auracast", "w1700k-auracastd" },
		{ "ism", "w1700k-ismd" },
		{ "tx", "w1700k-txd" },
	};

	if (svc_out && svc_cap > 0)
		svc_out[0] = '\0';
	if (daemon_out && daemon_cap > 0)
		daemon_out[0] = '\0';
	if (pid_out)
		*pid_out = 0;

	/* 1) Check live running processes in /proc. */
	for (size_t i = 0; i < sizeof(non_sdr) / sizeof(non_sdr[0]); i++) {
		pid_t p = sdr_proc_find_daemon(non_sdr[i].daemon);

		if (p > 1) {
			if (svc_out && svc_cap > 0)
				snprintf(svc_out, svc_cap, "%s", non_sdr[i].svc);
			if (daemon_out && daemon_cap > 0)
				snprintf(daemon_out, daemon_cap, "%s", non_sdr[i].daemon);
			if (pid_out)
				*pid_out = p;
			return 1;
		}
	}

	/* 2) Check /tmp/w1700k-state.json (honoring boot_id & pid liveness when pid present). */
	if (radio_state_file && radio_state_file[0]) {
		FILE *f = fopen(radio_state_file, "rb");

		if (f) {
			char buf[4096];
			size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);

			fclose(f);
			buf[n] = '\0';

			char fboot[64] = "";

			if (sdr_jstr(buf, "boot_id", fboot, sizeof(fboot)) && fboot[0]) {
				char cur_boot[64];

				sdr_state_read_boot_id(cur_boot, sizeof(cur_boot));
				if (cur_boot[0] && strcmp(cur_boot, fboot) != 0)
					return 0;
			}
			int64_t fpid = 0;

			if (sdr_ji64(buf, "pid", &fpid)) {
				if (fpid <= 1 || fpid > INT_MAX)
					return 0;
				if (kill((pid_t)fpid, 0) < 0 && errno == ESRCH)
					return 0;
			}
			char sess[32] = "";

			if (sdr_jstr(buf, "session", sess, sizeof(sess)) && sess[0]) {
				for (size_t i = 0; i < sizeof(non_sdr) / sizeof(non_sdr[0]); i++) {
					if (strcmp(sess, non_sdr[i].svc) == 0) {
						if (svc_out && svc_cap > 0)
							snprintf(svc_out, svc_cap, "%s", non_sdr[i].svc);
						if (daemon_out && daemon_cap > 0)
							snprintf(daemon_out, daemon_cap, "%s", non_sdr[i].daemon);
						if (pid_out)
							*pid_out = (pid_t)fpid;
						return 1;
					}
				}
			}
		}
	}
	return 0;
}

/* ---- flock acquisition & atomic writes ------------------------------------------------------- */

int sdr_lock_acquire(const struct sdr_state_paths *paths, unsigned timeout_ms)
{
	if (!paths || !paths->lock_path[0])
		return -1;
	sdr_mkdir_parents(paths->lock_path);
	int fd = open(paths->lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);

	if (fd < 0) {
		if (!paths->explicit_path && (errno == EACCES || errno == EROFS || errno == ENOENT)) {
			if (!sdr_state_soft_warned) {
				sdr_state_soft_warned = 1;
				fprintf(stderr, "sdr-state: %s unwritable (%s); skipping default shared lease\n",
					paths->lock_path, strerror(errno));
			}
			return -2;
		}
		return -1;
	}
	uint64_t deadline = sdr_state_now_ms() + (timeout_ms ? timeout_ms : SDR_LOCK_DEFAULT_TIMEOUT_MS);

	for (;;) {
		if (flock(fd, LOCK_EX | LOCK_NB) == 0)
			return fd;
		if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) {
			close(fd);
			return -1;
		}
		if (sdr_state_now_ms() >= deadline) {
			close(fd);
			errno = ETIMEDOUT;
			return -1;
		}
		usleep(10000);
	}
}

void sdr_lock_release(int lock_fd)
{
	if (lock_fd >= 0) {
		(void)flock(lock_fd, LOCK_UN);
		close(lock_fd);
	}
}

int sdr_state_parse_json(const char *json, struct sdr_live_state *st)
{
	if (!json || !st)
		return -1;
	sdr_state_init_idle(st);
	const char *p = json;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return -1;

	int64_t iv = 0;
	uint64_t uv = 0;

	if (sdr_ji64(json, "schema", &iv))
		st->schema = (int)iv;
	(void)sdr_jstr(json, "boot_id", st->boot_id, sizeof(st->boot_id));
	(void)sdr_jstr(json, "state", st->state, sizeof(st->state));
	(void)sdr_jbool(json, "active", &st->active);
	(void)sdr_jstr(json, "tier", st->tier, sizeof(st->tier));
	(void)sdr_jstr(json, "daemon", st->daemon, sizeof(st->daemon));
	(void)sdr_jstr(json, "owner", st->owner, sizeof(st->owner));
	(void)sdr_jstr(json, "owner_detail", st->owner_detail, sizeof(st->owner_detail));
	if (sdr_ji64(json, "owner_pid", &iv))
		st->owner_pid = iv;
	if (sdr_ji64(json, "daemon_pid", &iv))
		st->daemon_pid = iv;
	(void)sdr_jstr(json, "non_sdr_service", st->non_sdr_service, sizeof(st->non_sdr_service));
	if (sdr_ji64(json, "band", &iv))
		st->band = (int)iv;
	if (sdr_ju64(json, "rf_lo_hz", &uv))
		st->rf_lo_hz = uv;
	if (sdr_ju64(json, "rf_rate_hz", &uv))
		st->rf_rate_hz = uv;
	if (sdr_ji64(json, "filter_mhz", &iv))
		st->filter_mhz = (int)iv;
	(void)sdr_jstr(json, "gain_mode", st->gain_mode, sizeof(st->gain_mode));
	if (sdr_ji64(json, "lna", &iv))
		st->lna = (int)iv;
	if (sdr_ji64(json, "lpf", &iv))
		st->lpf = (int)iv;
	(void)sdr_jbool(json, "legacy_endpoints", &st->legacy_endpoints);
	if (sdr_ji64(json, "clients", &iv))
		st->clients = (int)iv;
	if (sdr_ju64(json, "throughput_bps", &uv))
		st->throughput_bps = uv;
	if (sdr_ju64(json, "bytes_tx", &uv))
		st->bytes_tx = uv;
	if (sdr_ju64(json, "drops", &uv))
		st->drops = uv;
	(void)sdr_jstr(json, "error", st->error, sizeof(st->error));
	if (sdr_ju64(json, "started_at_ms", &uv))
		st->started_at_ms = uv;
	if (sdr_ju64(json, "updated_at_ms", &uv))
		st->updated_at_ms = uv;

	char sub[1024];

	if (sdr_jsubobj(json, "ddc", sub, sizeof(sub))) {
		(void)sdr_jbool(sub, "engaged", &st->ddc.engaged);
		(void)sdr_jbool(sub, "auto", &st->ddc.auto_engaged);
		(void)sdr_jbool(sub, "bypassed", &st->ddc.bypassed);
		if (sdr_ju64(sub, "rf_lo_hz", &uv))
			st->ddc.rf_lo_hz = uv;
		if (sdr_ji64(sub, "offset_hz", &iv))
			st->ddc.offset_hz = iv;
		if (sdr_ju64(sub, "center_hz", &uv))
			st->ddc.center_hz = uv;
		if (sdr_ju64(sub, "out_rate_hz", &uv))
			st->ddc.out_rate_hz = uv;
		if (sdr_ju64(sub, "decim", &uv) && uv >= 1u && uv <= 256u)
			st->ddc.decim = (unsigned)uv;
		(void)sdr_jbool(sub, "rf_lo_pinned", &st->ddc.rf_lo_pinned);
	}
	if (sdr_jsubobj(json, "endpoint", sub, sizeof(sub))) {
		(void)sdr_jstr(sub, "protocol", st->endpoint.protocol, sizeof(st->endpoint.protocol));
		if (sdr_ji64(sub, "port", &iv))
			st->endpoint.port = (int)iv;
		(void)sdr_jstr(sub, "transport", st->endpoint.transport, sizeof(st->endpoint.transport));
		(void)sdr_jstr(sub, "packing", st->endpoint.packing, sizeof(st->endpoint.packing));
		(void)sdr_jstr(sub, "dst_ip", st->endpoint.dst_ip, sizeof(st->endpoint.dst_ip));
		(void)sdr_jstr(sub, "iface", st->endpoint.iface, sizeof(st->endpoint.iface));
		if (sdr_ji64(sub, "link_mbps", &iv))
			st->endpoint.link_mbps = (int)iv;
		if (sdr_ji64(sub, "mtu", &iv))
			st->endpoint.mtu = (int)iv;
	}
	return 0;
}

size_t sdr_state_format_json(const struct sdr_live_state *st, char *buf, size_t cap)
{
	struct sdr_sb sb;

	sdr_sb_init(&sb, buf, cap);
	sdr_sb_printf(&sb, "{\"schema\":%d,\"boot_id\":", st->schema ? st->schema : SDR_STATE_SCHEMA);
	sdr_sb_jstr(&sb, st->boot_id);
	sdr_sb_puts(&sb, ",\"state\":");
	sdr_sb_jstr(&sb, st->state[0] ? st->state : "idle");
	sdr_sb_printf(&sb, ",\"active\":%s,\"tier\":", st->active ? "true" : "false");
	sdr_sb_jstr_or_null(&sb, st->tier);
	sdr_sb_puts(&sb, ",\"daemon\":");
	sdr_sb_jstr_or_null(&sb, st->daemon);
	sdr_sb_puts(&sb, ",\"owner\":");
	sdr_sb_jstr(&sb, st->owner[0] ? st->owner : "none");
	sdr_sb_puts(&sb, ",\"owner_detail\":");
	sdr_sb_jstr(&sb, st->owner_detail);
	sdr_sb_printf(&sb, ",\"owner_pid\":%" PRId64 ",\"daemon_pid\":%" PRId64 ",\"non_sdr_service\":",
		      st->owner_pid, st->daemon_pid);
	sdr_sb_jstr_or_null(&sb, st->non_sdr_service);
	sdr_sb_printf(&sb, ",\"band\":%d,\"rf_lo_hz\":%" PRIu64 ",\"rf_rate_hz\":%" PRIu64
			   ",\"filter_mhz\":%d,\"gain_mode\":",
		      st->band, st->rf_lo_hz, st->rf_rate_hz, st->filter_mhz);
	sdr_sb_jstr(&sb, st->gain_mode[0] ? st->gain_mode : "agc");
	sdr_sb_printf(&sb, ",\"lna\":%d,\"lpf\":%d", st->lna, st->lpf);

	unsigned dec = st->ddc.decim ? st->ddc.decim : 1u;

	sdr_sb_printf(&sb, ",\"ddc\":{\"engaged\":%s,\"auto\":%s,\"bypassed\":%s,"
			   "\"rf_lo_hz\":%" PRIu64 ",\"offset_hz\":%" PRId64 ","
			   "\"center_hz\":%" PRIu64 ",\"out_rate_hz\":%" PRIu64 ","
			   "\"decim\":%u,\"rf_lo_pinned\":%s}",
		      st->ddc.engaged ? "true" : "false",
		      st->ddc.auto_engaged ? "true" : "false",
		      st->ddc.bypassed ? "true" : "false",
		      st->ddc.rf_lo_hz ? st->ddc.rf_lo_hz : st->rf_lo_hz,
		      st->ddc.offset_hz,
		      st->ddc.center_hz ? st->ddc.center_hz : st->rf_lo_hz,
		      st->ddc.out_rate_hz ? st->ddc.out_rate_hz : st->rf_rate_hz,
		      dec,
		      st->ddc.rf_lo_pinned ? "true" : "false");

	sdr_sb_puts(&sb, ",\"endpoint\":{\"protocol\":");
	sdr_sb_jstr_or_null(&sb, st->endpoint.protocol);
	sdr_sb_printf(&sb, ",\"port\":%d,\"transport\":", st->endpoint.port);
	sdr_sb_jstr_or_null(&sb, st->endpoint.transport);
	sdr_sb_puts(&sb, ",\"packing\":");
	sdr_sb_jstr_or_null(&sb, st->endpoint.packing);
	sdr_sb_puts(&sb, ",\"dst_ip\":");
	sdr_sb_jstr(&sb, st->endpoint.dst_ip);
	sdr_sb_puts(&sb, ",\"iface\":");
	sdr_sb_jstr(&sb, st->endpoint.iface);
	sdr_sb_printf(&sb, ",\"link_mbps\":%d,\"mtu\":%d}",
		      st->endpoint.link_mbps, st->endpoint.mtu);

	sdr_sb_printf(&sb, ",\"legacy_endpoints\":%s,\"clients\":%d,"
			   "\"throughput_bps\":%" PRIu64 ",\"bytes_tx\":%" PRIu64 ","
			   "\"drops\":%" PRIu64 ",\"error\":",
		      st->legacy_endpoints ? "true" : "false",
		      st->clients, st->throughput_bps, st->bytes_tx, st->drops);
	sdr_sb_jstr(&sb, st->error);
	sdr_sb_printf(&sb, ",\"started_at_ms\":%" PRIu64 ",\"updated_at_ms\":%" PRIu64 "}\n",
		      st->started_at_ms, st->updated_at_ms);

	return sb.truncated ? 0u : sb.len;
}

int sdr_state_read_raw(const char *state_path, struct sdr_live_state *st)
{
	sdr_state_init_idle(st);
	if (!state_path || !state_path[0])
		return -1;
	int fd = open(state_path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	char buf[8192];
	size_t used = 0;

	while (used + 1u < sizeof(buf)) {
		ssize_t r = read(fd, buf + used, sizeof(buf) - 1u - used);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (r == 0)
			break;
		used += (size_t)r;
	}
	close(fd);
	buf[used] = '\0';
	return sdr_state_parse_json(buf, st);
}

int sdr_state_write_atomic(const struct sdr_state_paths *paths, const struct sdr_live_state *st)
{
	if (!paths || !paths->state_path[0] || !st)
		return -1;
	sdr_mkdir_parents(paths->state_path);
	char json[8192];
	size_t len = sdr_state_format_json(st, json, sizeof(json));

	if (len == 0)
		return -1;
	char tmp[PATH_MAX];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%llu",
			  paths->state_path, (long)getpid(),
			  (unsigned long long)(sdr_state_now_ms() & 0xffffull));

	if (tn <= 0 || (size_t)tn >= sizeof(tmp))
		return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0) {
		if (!paths->explicit_path && (errno == EACCES || errno == EROFS || errno == ENOENT))
			return -2;
		return -1;
	}
	size_t off = 0;

	while (off < len) {
		ssize_t w = write(fd, json + off, len - off);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			unlink(tmp);
			return -1;
		}
		off += (size_t)w;
	}
	if (close(fd) != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, paths->state_path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

int sdr_state_reconcile(struct sdr_live_state *st)
{
	if (!st)
		return 0;
	if (!st->active && strcmp(st->state, "idle") == 0)
		return 0;

	char cur_boot[64];

	sdr_state_read_boot_id(cur_boot, sizeof(cur_boot));
	if (cur_boot[0] && st->boot_id[0] && strcmp(cur_boot, st->boot_id) != 0) {
		sdr_state_init_idle(st);
		return 1;
	}

	const char *expected_daemon = st->daemon[0] ? st->daemon : sdr_tier_daemon_name(st->tier);
	uint64_t now = sdr_state_now_ms();

	if (st->daemon_pid > 1) {
		int alive = 0;

		if (expected_daemon[0]) {
			alive = sdr_proc_pid_matches((pid_t)st->daemon_pid, expected_daemon);
			if (!alive && strcmp(st->tier, "wideband") == 0)
				alive = sdr_proc_pid_matches((pid_t)st->daemon_pid, "mt7996-stream");
		} else {
			alive = (kill((pid_t)st->daemon_pid, 0) == 0 || errno != ESRCH);
		}
		if (!alive && expected_daemon[0]) {
			/* Handle inittab respawn: check if the daemon restarted under a new PID. */
			pid_t p = sdr_proc_find_daemon(expected_daemon);

			if (p > 1) {
				st->daemon_pid = (int64_t)p;
				alive = 1;
			}
		}
		if (!alive) {
			sdr_state_init_idle(st);
			return 1;
		}
		return 0;
	}

	/* daemon_pid == 0: either in starting grace window (inittab respawn) or host stream. */
	if (strcmp(st->state, "starting") == 0) {
		if (expected_daemon[0]) {
			pid_t p = sdr_proc_find_daemon(expected_daemon);

			if (p > 1) {
				st->daemon_pid = (int64_t)p;
				return 0;
			}
		}
		uint64_t ref = st->updated_at_ms ? st->updated_at_ms : st->started_at_ms;

		if (ref > 0 && now >= ref && (now - ref) <= SDR_STARTING_GRACE_MS)
			return 0;
		sdr_state_init_idle(st);
		return 1;
	}

	if (expected_daemon[0]) {
		pid_t p = sdr_proc_find_daemon(expected_daemon);

		if (p > 1) {
			st->daemon_pid = (int64_t)p;
			return 0;
		}
		if (strcmp(st->tier, "wideband") == 0 && sdr_proc_find_daemon("mt7996-stream") > 1)
			return 0;
		sdr_state_init_idle(st);
		return 1;
	}
	return 0;
}

void sdr_state_read_snapshot(const struct sdr_state_paths *paths, const char *radio_state_file,
			     struct sdr_live_state *st)
{
	sdr_state_init_idle(st);
	if (paths && paths->state_path[0]) {
		if (sdr_state_read_raw(paths->state_path, st) == 0)
			(void)sdr_state_reconcile(st);
	}
	if (!st->active) {
		char nsvc[32] = "", ndaemon[32] = "";
		pid_t npid = 0;

		if (sdr_detect_non_sdr_owner(radio_state_file, nsvc, sizeof(nsvc),
					     ndaemon, sizeof(ndaemon), &npid)) {
			snprintf(st->state, sizeof(st->state), "busy_other");
			snprintf(st->owner, sizeof(st->owner), "other");
			snprintf(st->owner_detail, sizeof(st->owner_detail), "%s", nsvc);
			snprintf(st->non_sdr_service, sizeof(st->non_sdr_service), "%s", nsvc);
			snprintf(st->daemon, sizeof(st->daemon), "%s", ndaemon);
			st->daemon_pid = (int64_t)npid;
		}
	}
}

int sdr_state_daemon_publish(const struct sdr_state_paths *paths, const struct sdr_live_state *update)
{
	if (!paths || !update)
		return -1;
	int lfd = sdr_lock_acquire(paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

	if (lfd == -2)
		return 0;	/* default /run/w1700k unwritable on unprivileged host test */
	if (lfd < 0)
		return -1;

	struct sdr_live_state cur;

	sdr_state_init_idle(&cur);
	if (sdr_state_read_raw(paths->state_path, &cur) == 0)
		(void)sdr_state_reconcile(&cur);

	pid_t me = getpid();
	int same_tier = (cur.active && cur.tier[0] && strcmp(cur.tier, update->tier) == 0);
	int same_pid = (cur.daemon_pid == (int64_t)me);

	/* Never clobber an active lease held by a DIFFERENT live or starting tier. */
	if (cur.active && !same_tier && !same_pid) {
		sdr_lock_release(lfd);
		return 0;
	}

	struct sdr_live_state next = *update;

	next.schema = SDR_STATE_SCHEMA;
	sdr_state_read_boot_id(next.boot_id, sizeof(next.boot_id));
	next.daemon_pid = (int64_t)me;
	next.updated_at_ms = sdr_state_now_ms();
	if (same_tier || same_pid) {
		/* Preserve existing owner (e.g. "webui" or "ssh") set by controller/hubd. */
		if (cur.owner[0] && strcmp(cur.owner, "none") != 0)
			snprintf(next.owner, sizeof(next.owner), "%s", cur.owner);
		if (cur.owner_detail[0])
			snprintf(next.owner_detail, sizeof(next.owner_detail), "%s", cur.owner_detail);
		if (cur.owner_pid > 0)
			next.owner_pid = cur.owner_pid;
		if (cur.started_at_ms > 0)
			next.started_at_ms = cur.started_at_ms;
		else
			next.started_at_ms = next.updated_at_ms;
	} else {
		if (!next.owner[0] || strcmp(next.owner, "none") == 0)
			snprintf(next.owner, sizeof(next.owner), "ssh");
		if (!next.owner_detail[0])
			snprintf(next.owner_detail, sizeof(next.owner_detail), "direct");
		if (next.owner_pid <= 0)
			next.owner_pid = (int64_t)me;
		next.started_at_ms = next.updated_at_ms;
	}

	int rc = sdr_state_write_atomic(paths, &next);

	sdr_lock_release(lfd);
	return (rc == -2) ? 0 : rc;
}

int sdr_state_daemon_release(const struct sdr_state_paths *paths, const char *tier)
{
	if (!paths)
		return -1;
	int lfd = sdr_lock_acquire(paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

	if (lfd == -2)
		return 0;
	if (lfd < 0)
		return -1;

	struct sdr_live_state cur;

	if (sdr_state_read_raw(paths->state_path, &cur) == 0) {
		pid_t me = getpid();

		/* Only clear to idle if THIS process still owns the lease (never clobber takeovers). */
		if (cur.daemon_pid == (int64_t)me &&
		    (!tier || !tier[0] || strcmp(cur.tier, tier) == 0)) {
			struct sdr_live_state idle;

			sdr_state_init_idle(&idle);
			idle.updated_at_ms = sdr_state_now_ms();
			(void)sdr_state_write_atomic(paths, &idle);
		}
	}
	sdr_lock_release(lfd);
	return 0;
}

#endif /* W1700K_COMMON_SDR_STATE_IMPL */
#endif /* SDR_STATE_IMPLEMENTATION */
