// SPDX-License-Identifier: MIT
/*
 * w1700k-hubd [--listen ADDRESS] [--port N] [--state FILE] [--status FILE] [--port-file FILE]
 *             [--sniffer-script PATH] [--sniffer-run DIR] [--sniffer-port N]
 *             [--elrs-script PATH]    [--elrs-run DIR]    [--elrs-port N]
 *             [--esb-script PATH]     [--esb-run DIR]     [--esb-pcap-port N] [--esb-http-port N]
 *             [--droneid-script PATH] [--droneid-run DIR] [--droneid-port N]
 *             [--sdr-script PATH]     [--sdr-run DIR]     [--sdr-port N]
 *
 * Lightweight single-thread poll() HTTP/1.1 control hub for the W1700K SDR unit.
 * Never opens /dev/w1700k-sdr: stays running permanently so the operator can launch/stop
 * any of the four on-unit sniffers (802.11 Wi-Fi, ExpressLRS, nRF24/ESB, DJI DroneID)
 * or the Wideband SDR UDP IQ stream (w1700k-sdr / mt7996-stream), inspect live status,
 * and jump straight into each daemon's Web SPA.
 *
 * Control scripts execute asynchronously inside the poll() loop (with process-group
 * isolation and bounded timeouts) so GET / and GET /api/services stay responsive and
 * SIGTERM shuts down cleanly at all times.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "captures.h"
#include "ctld.h"
#include "hub_proxy.h"
#include "net_info.h"
#include "patrol.h"
#include "sdrctl.h"

extern const unsigned char hub_web_index_html[];
extern const size_t hub_web_index_html_len;

#define HTTP_CLIENTS_MAX 32
#define TICK_MS 50
#define REBIND_MS 1000
#define REQ_TIMEOUT_MS 5000
#define RESP_TIMEOUT_MS 15000
#define REQ_BUF_MAX 4096
#define REQ_TDOA_MAX 131072u
#define SVC_JSON_MAX 131072
#define RESP_BUF_MAX 524288
#define SCRIPT_TIMEOUT_MS 35000
#define CPU_SAMPLE_MS 5000
#define CPU_INIT_MS 1000
#define MAX_CPUS 16
#define NUM_SERVICES 18

enum svc_idx {
	SVC_SNIFFER = 0,
	SVC_SIGWATCH = 1,
	SVC_GPSVIEW = 2,
	SVC_SPECTRUM = 3,
	SVC_RADAR = 4,
	SVC_ELRS = 5,
	SVC_ESB = 6,
	SVC_ESB_VIDEO = 7,
	SVC_DRONEID = 8,
	SVC_DDC = 9,
	SVC_FPV = 10,
	SVC_WFB = 11,
	SVC_AURACAST = 12,
	SVC_TAP = 13,
	SVC_ISM = 14,
	SVC_SDR = 15,
	SVC_TX = 16,
	SVC_SOAPYREMOTE = 17
};

struct service_cfg {
	const char *id;
	const char *name;
	const char *daemon;
	const char *description;
	const char *script;
	const char *run_dir;
	int spa_port;		/* 0 if daemon has no on-unit web SPA */
	int pcap_port;		/* PCAP-over-IP port (or UDP IQ port for SDR) */
};

struct hub_cfg {
	const char *listen;
	int port;
	const char *state_file;
	const char *net_dir;
	const char *net_state_file;
	const char *mesh_state_file;
	const char *mesh_host;
	int mesh_port;
	const char *status_file;
	const char *port_file;
	const char *identify_file;
	const char *serial_file;
	const char *reboot_cmd;
	const char *gps_script;
	const char *efr32_script;
	const char *wireguard_script;
	const char *captures_dir;
	uint64_t captures_limit_bytes;
	const char *missions_file;
	const char *ctl_token_file;
	int ctl_port;
	const char *ctl_port_file;
	const char *ctl_device;
	const char *reset_bin;
	int ctl_dry_run;
	const char *sdr_state_file;
	const char *sdr_lock_file;
	const char *soapy_ctl_sock;
	struct service_cfg svcs[NUM_SERVICES];
};

enum client_mode {
	CLI_REQ = 0,
	CLI_WAIT_ACTION,
	CLI_RESP,
	CLI_PROXY_CONNECT,
	CLI_PROXY_STREAM,
	CLI_FILE_STREAM
};

struct http_client {
	int fd;
	enum client_mode mode;
	char req[REQ_BUF_MAX];
	char *req_dyn;
	size_t req_dyn_cap;
	size_t req_len;
	size_t body_len;
	uint64_t mode_start_ms;
	uint8_t *resp_heap;
	const uint8_t *resp_ptr;
	size_t resp_len, resp_sent;
	/* Non-blocking reverse proxy / streaming file download state */
	int up_fd;
	int file_fd;
	uint64_t file_rem;
	uint8_t *up_tx;
	size_t up_tx_len, up_tx_sent;
	uint8_t *dn_buf;
	size_t dn_len, dn_sent;
	int up_eof;
	int up_is_ws;
	uint8_t ws_up_buf[1024];
	size_t ws_up_len, ws_up_sent;
	uint64_t last_io_ms;
};

/* Non-blocking child-script job driven by the main poll() loop. */
struct action_job {
	int active;
	int client_idx;
	int is_all;
	int is_gps;
	int is_efr32;		/* 1 when running w1700k-efr32 on|off [--keep] */
	int is_patrol;		/* 1 when driven asynchronously by Patrol Mode */
	int is_sdr_api;		/* 1 when driven by /api/sdr/{start,tune,stop} */
	int clear_sdr_lease;	/* 1 to clear unified SDR lease in job_finish() after stop/non-SDR start */
	char sdr_tier[24];
	int need_radio_reset;	/* 1 to run mt7996-download <dev> --reset when radio is idle after stop */
	int in_radio_reset;	/* 1 while running final mt7996-download --reset step */
	int svc_idx;		/* single service index, or current index in all-stop */
	const char *cmd;	/* "start", "stop", "on", or "off" */
	const char *arg2;	/* optional second arg (e.g. "--keep" for w1700k-gps) */
	pid_t pid;
	int pipe_fd;
	uint64_t step_deadline_ms;
	int any_fail;
	char step_out[1024];
	size_t step_used;
	char agg_out[1024];
	size_t agg_used;
};

struct gps_hw_state {
	int available;
	int valid;
	uint64_t last_sample_ms;
	char gps[16];
	char start[16];
	char port[16];
};

struct cpu_ticks {
	uint64_t total;
	uint64_t idle;
};

struct cpu_meter {
	int have_prev;
	int ready;
	int ncpus;
	uint64_t last_sample_ms;
	struct cpu_ticks prev_all;
	struct cpu_ticks prev_core[MAX_CPUS];
	double total_pct;
	double core_pct[MAX_CPUS];
	double load1;
	int have_load;
};

struct hub_server {
	struct hub_cfg cfg;
	struct sockaddr_in addr;
	int listener;
	int bound_port;
	struct http_client clients[HTTP_CLIENTS_MAX];
	struct action_job job;
	struct cpu_meter cpu;
	struct net_inventory net_inv;
	struct gps_hw_state gps_hw;
	struct gps_hw_state efr32_hw;
	struct hub_capture_mgr captures;
	struct ctld_server ctld;
	struct patrol_mgr patrol;
	struct patrol_step_plan patrol_plan;
	int patrol_primary_ok;
	char patrol_primary_err[128];
	char patrol_pending_stop[16];
	char unit_serial[32];
	uint64_t reboot_started_ms;
	uint64_t requests;
	char *radio_buf;
	char *svc_buf;
	char *resp_buf;
	char *mesh_buf;
	char *aux_buf;
};

struct sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
	(void)sig;
	stopping = 1;
}

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000ull + (uint64_t)t.tv_nsec / 1000000ull;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-hubd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

/* ---- overflow-safe string builder ------------------------------------------------------------ */

static void sb_init(struct sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct sb *sb, const char *s)
{
	if (!s || sb->cap == 0)
		return;
	while (*s) {
		if (sb->len + 1 >= sb->cap) {
			sb->truncated = 1;
			break;
		}
		sb->buf[sb->len++] = *s++;
	}
	sb->buf[sb->len] = '\0';
}

static void sb_printf(struct sb *sb, const char *fmt, ...)
{
	va_list ap;

	if (sb->cap == 0 || sb->len + 1 >= sb->cap) {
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
		sb->len = sb->cap - 1;
		sb->buf[sb->len] = '\0';
		sb->truncated = 1;
	} else {
		sb->len += (size_t)r;
	}
}

static void sb_put_json_str(struct sb *sb, const char *s)
{
	sb_puts(sb, "\"");
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			sb_printf(sb, "\\%c", (char)*p);
		else if (*p == '\n')
			sb_puts(sb, "\\n");
		else if (*p == '\r')
			sb_puts(sb, "\\r");
		else if (*p == '\t')
			sb_puts(sb, "\\t");
		else if (*p < 0x20 || *p == 0x7f)
			sb_printf(sb, "\\u%04x", (unsigned)*p);
		else if (sb->len + 1 < sb->cap) {
			sb->buf[sb->len++] = (char)*p;
			sb->buf[sb->len] = '\0';
		} else {
			sb->truncated = 1;
		}
	}
	sb_puts(sb, "\"");
}

/* ---- top-level JSON extractor (string/depth aware) ------------------------------------------- */

static const char *json_find_val(const char *body, const char *key)
{
	if (!body || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = body;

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
			const char *after = e + 1;

			while (*after && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && *after == ':' && (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				after++;
				while (*after && isspace((unsigned char)*after))
					after++;
				return after;
			}
			p = e + 1;
			continue;
		}
		if (*p == '{' || *p == '[')
			depth++;
		else if (*p == '}' || *p == ']') {
			depth--;
			if (depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int json_get_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = json_find_val(body, key);

	if (!p || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return 0;	/* disallow escapes in strict enum/identifier fields */
		out[i++] = *p++;
	}
	out[i] = '\0';
	return *p == '"';
}

static int json_get_i64(const char *body, const char *key, int64_t *out)
{
	const char *p = json_find_val(body, key);

	if (!p)
		return 0;
	if (*p == 'n')
		return 0;	/* null */
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int json_get_bool(const char *body, const char *key, int *out)
{
	const char *p = json_find_val(body, key);

	if (!p)
		return 0;
	if (!strncmp(p, "true", 4) && (!p[4] || isspace((unsigned char)p[4]) || p[4] == ',' || p[4] == '}')) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5) && (!p[5] || isspace((unsigned char)p[5]) || p[5] == ',' || p[5] == '}')) {
		*out = 0;
		return 1;
	}
	return 0;
}

/* ---- Runtime unit serial & LED identify helpers ---------------------------------------------- */

#define HUB_IDENTIFY_DEFAULT_FILE "/run/w1700k-led/identify"
#define HUB_REBOOT_DEFAULT_CMD "/sbin/reboot"
#define HUB_REBOOT_DELAY_MS 250u
#define HUB_REBOOT_COOLDOWN_MS 10000u
#define HUB_SERIAL_DEFAULT_FILE   "/proc/device-tree/chosen/w1700k,serial"
#define HUB_IDENTIFY_DEFAULT_S    60
#define HUB_IDENTIFY_MAX_S        300

static void sanitize_serial_str(const char *in, size_t in_len, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (!in || in_len == 0)
		return;
	size_t i = 0;

	while (i < in_len && isspace((unsigned char)in[i]))
		i++;
	size_t w = 0;

	while (i < in_len && w + 1 < cap) {
		unsigned char c = (unsigned char)in[i++];

		if (c == '\0' || c == '\r' || c == '\n' || c == 0xffu)
			break;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == ':')
			out[w++] = (char)c;
	}
	out[w] = '\0';
}

/* Fallback for physical W1700K units: scan /proc/mtd for "calibration", open /dev/mtdXro
 * strictly O_RDONLY (zero NAND writes), read up to 2048 B (0x800), and parse serial_number=. */
static void read_mtd_calibration_serial(char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	const char *env_proc = getenv("W1700K_PROC_MTD");
	const char *env_dir = getenv("W1700K_MTD_DIR");
	const char *proc_mtd = (env_proc && env_proc[0]) ? env_proc : "/proc/mtd";
	const char *mtd_dir = (env_dir && env_dir[0]) ? env_dir : "/dev";
	FILE *f = fopen(proc_mtd, "r");

	if (!f)
		return;
	char line[256];
	char mtd_name[16] = "";

	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "mtd", 3) != 0 || !isdigit((unsigned char)line[3]))
			continue;
		const char *p = line + 3;

		while (isdigit((unsigned char)*p))
			p++;
		if (*p != ':' || (size_t)(p - line) >= sizeof(mtd_name))
			continue;
		const char *q = strchr(p, '"');

		if (!q)
			continue;
		size_t qlen = strlen(q);

		while (qlen > 0 && (q[qlen - 1] == '\n' || q[qlen - 1] == '\r' || q[qlen - 1] == ' '))
			qlen--;
		if (qlen == 13 && memcmp(q, "\"calibration\"", 13) == 0) {
			size_t nlen = (size_t)(p - line);

			memcpy(mtd_name, line, nlen);
			mtd_name[nlen] = '\0';
			break;
		}
	}
	fclose(f);
	if (!mtd_name[0])
		return;

	char dev_path[512];
	int dn = snprintf(dev_path, sizeof(dev_path), "%s/%sro", mtd_dir, mtd_name);

	if (dn <= 0 || (size_t)dn >= sizeof(dev_path))
		return;
	int fd = open(dev_path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return;
	uint8_t buf[2049];
	size_t total = 0;

	while (total < 2048u) {
		ssize_t r = read(fd, buf + total, 2048u - total);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			break;
		total += (size_t)r;
	}
	close(fd);
	buf[total] = '\0';

	size_t i = 0;

	while (i < total) {
		while (i < total && (buf[i] == '\r' || buf[i] == '\n' || buf[i] == '\0' ||
				     buf[i] == ' ' || buf[i] == '\t' || buf[i] == 0xffu))
			i++;
		size_t ls = i;

		while (i < total && buf[i] != '\r' && buf[i] != '\n' &&
		       buf[i] != '\0' && buf[i] != 0xffu)
			i++;
		size_t llen = i - ls;

		if (llen > 14u && memcmp(buf + ls, "serial_number=", 14u) == 0) {
			sanitize_serial_str((const char *)(buf + ls + 14u), llen - 14u, out, cap);
			if (out[0])
				return;
		}
	}
}

static void read_unit_serial(const char *path, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (path && path[0]) {
		FILE *f = fopen(path, "rb");

		if (f) {
			char raw[64];
			size_t n = fread(raw, 1, sizeof(raw) - 1, f);

			fclose(f);
			raw[n] = '\0';
			sanitize_serial_str(raw, n, out, cap);
			if (out[0])
				return;
		}
	}
	read_mtd_calibration_serial(out, cap);
}

static int identify_parse_until_ms(const char *text, uint64_t *until_ms_out)
{
	if (!text || !until_ms_out)
		return -1;
	const char *p = text;

	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p < '0' || *p > '9')
		return -1;
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(p, &end, 10);

	if (end == p || errno == ERANGE || v == 0)
		return -1;
	while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
		end++;
	if (*end != '\0')
		return -1;
	*until_ms_out = (uint64_t)v;
	return 0;
}

static void identify_read_state(const char *path, int *active_out, int *remaining_s_out)
{
	if (active_out)
		*active_out = 0;
	if (remaining_s_out)
		*remaining_s_out = 0;
	if (!path || !path[0])
		return;
	FILE *f = fopen(path, "rb");

	if (!f)
		return;
	char buf[64];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	uint64_t until_ms = 0;

	if (identify_parse_until_ms(buf, &until_ms) != 0)
		return;
	uint64_t cur = now_ms();

	if (until_ms > cur) {
		uint64_t rem_ms = until_ms - cur;

		if (active_out)
			*active_out = 1;
		if (remaining_s_out)
			*remaining_s_out = (int)((rem_ms + 999ull) / 1000ull);
	}
}

static void ensure_parent_dir(const char *path)
{
	if (!path || !path[0])
		return;
	const char *slash = strrchr(path, '/');

	if (!slash || slash == path)
		return;
	size_t dlen = (size_t)(slash - path);

	if (dlen >= PATH_MAX)
		return;
	char dir[PATH_MAX];

	memcpy(dir, path, dlen);
	dir[dlen] = '\0';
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

static int identify_write_atomic(const char *path, uint64_t until_ms)
{
	if (!path || !path[0])
		return -1;
	ensure_parent_dir(path);
	char tmp[PATH_MAX];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());

	if (tn < 0 || (size_t)tn >= sizeof(tmp))
		return -1;
	char payload[32];
	int pn = snprintf(payload, sizeof(payload), "%llu\n", (unsigned long long)until_ms);

	if (pn <= 0 || (size_t)pn >= sizeof(payload))
		return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -1;
	size_t off = 0;

	while (off < (size_t)pn) {
		ssize_t w = write(fd, payload + off, (size_t)pn - off);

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
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static const char *skip_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	return p;
}

static const char *skip_json_string(const char *p)
{
	if (*p != '"')
		return NULL;
	p++;
	while (*p && *p != '"') {
		unsigned char c = (unsigned char)*p;

		if (c < 0x20u)
			return NULL;
		if (c == '\\') {
			p++;
			if (!*p)
				return NULL;
		}
		p++;
	}
	return (*p == '"') ? p + 1 : NULL;
}

static const char *skip_json_value(const char *p, int depth)
{
	if (depth > 8)
		return NULL;
	p = skip_ws(p);
	if (*p == '"')
		return skip_json_string(p);
	if (*p == '{') {
		p = skip_ws(p + 1);
		if (*p == '}')
			return p + 1;
		for (;;) {
			p = skip_json_string(p);
			if (!p)
				return NULL;
			p = skip_ws(p);
			if (*p != ':')
				return NULL;
			p = skip_json_value(p + 1, depth + 1);
			if (!p)
				return NULL;
			p = skip_ws(p);
			if (*p == '}')
				return p + 1;
			if (*p != ',')
				return NULL;
			p = skip_ws(p + 1);
		}
	}
	if (*p == '[') {
		p = skip_ws(p + 1);
		if (*p == ']')
			return p + 1;
		for (;;) {
			p = skip_json_value(p, depth + 1);
			if (!p)
				return NULL;
			p = skip_ws(p);
			if (*p == ']')
				return p + 1;
			if (*p != ',')
				return NULL;
			p = skip_ws(p + 1);
		}
	}
	if (!strncmp(p, "true", 4))
		return p + 4;
	if (!strncmp(p, "false", 5))
		return p + 5;
	if (!strncmp(p, "null", 4))
		return p + 4;
	if (*p == '-' || isdigit((unsigned char)*p)) {
		if (*p == '-')
			p++;
		if (!isdigit((unsigned char)*p))
			return NULL;
		while (isdigit((unsigned char)*p))
			p++;
		if (*p == '.') {
			p++;
			if (!isdigit((unsigned char)*p))
				return NULL;
			while (isdigit((unsigned char)*p))
				p++;
		}
		if (*p == 'e' || *p == 'E') {
			p++;
			if (*p == '+' || *p == '-')
				p++;
			if (!isdigit((unsigned char)*p))
				return NULL;
			while (isdigit((unsigned char)*p))
				p++;
		}
		return p;
	}
	return NULL;
}

static int parse_identify_body(const char *body, size_t body_len,
			       int *stop_out, int *duration_s_out,
			       char *err, size_t err_cap)
{
	*stop_out = 0;
	*duration_s_out = HUB_IDENTIFY_DEFAULT_S;
	err[0] = '\0';

	if (!body || body_len == 0)
		return 0;
	if (memchr(body, '\0', body_len) != NULL) {
		snprintf(err, err_cap, "invalid JSON payload");
		return -1;
	}
	const char *p = skip_ws(body);

	if (*p == '\0')
		return 0;
	if (*p != '{') {
		snprintf(err, err_cap, "expected JSON object");
		return -1;
	}
	p = skip_ws(p + 1);
	if (*p == '}') {
		p = skip_ws(p + 1);
		if (*p != '\0') {
			snprintf(err, err_cap, "trailing data after JSON object");
			return -1;
		}
		return 0;
	}

	for (;;) {
		if (*p != '"') {
			snprintf(err, err_cap, "expected JSON key string");
			return -1;
		}
		const char *ks = p + 1;
		const char *ke = skip_json_string(p);

		if (!ke) {
			snprintf(err, err_cap, "unterminated JSON key string");
			return -1;
		}
		size_t klen = (size_t)((ke - 1) - ks);

		p = skip_ws(ke);
		if (*p != ':') {
			snprintf(err, err_cap, "expected ':' after key");
			return -1;
		}
		p = skip_ws(p + 1);

		if (klen == 4 && memcmp(ks, "stop", 4) == 0) {
			if (!strncmp(p, "true", 4) &&
			    (p[4] == '\0' || p[4] == ',' || p[4] == '}' || isspace((unsigned char)p[4]))) {
				*stop_out = 1;
				p += 4;
			} else if (!strncmp(p, "false", 5) &&
				   (p[5] == '\0' || p[5] == ',' || p[5] == '}' || isspace((unsigned char)p[5]))) {
				*stop_out = 0;
				p += 5;
			} else {
				snprintf(err, err_cap, "stop must be a boolean");
				return -1;
			}
		} else if (klen == 10 && memcmp(ks, "duration_s", 10) == 0) {
			const char *ns = p;

			if (*p == '-')
				p++;
			if (!isdigit((unsigned char)*p)) {
				snprintf(err, err_cap, "duration_s must be an integer in 1..300");
				return -1;
			}
			while (isdigit((unsigned char)*p))
				p++;
			if (*p != '\0' && *p != ',' && *p != '}' && !isspace((unsigned char)*p)) {
				snprintf(err, err_cap, "duration_s must be an integer in 1..300");
				return -1;
			}
			char *end = NULL;

			errno = 0;
			long long val = strtoll(ns, &end, 10);

			if (end != p || errno == ERANGE || val < 1 || val > HUB_IDENTIFY_MAX_S) {
				snprintf(err, err_cap, "duration_s must be between 1 and 300");
				return -1;
			}
			*duration_s_out = (int)val;
		} else {
			p = skip_json_value(p, 0);
			if (!p) {
				snprintf(err, err_cap, "invalid JSON value");
				return -1;
			}
		}

		p = skip_ws(p);
		if (*p == '}') {
			p = skip_ws(p + 1);
			if (*p != '\0') {
				snprintf(err, err_cap, "trailing data after JSON object");
				return -1;
			}
			return 0;
		}
		if (*p != ',') {
			snprintf(err, err_cap, "expected ',' or '}' in JSON object");
			return -1;
		}
		p = skip_ws(p + 1);
	}
}

static int parse_reboot_body(const char *body, size_t body_len,
			     char *err, size_t err_cap)
{
	err[0] = '\0';
	if (!body || body_len == 0 || memchr(body, '\0', body_len) != NULL) {
		snprintf(err, err_cap, "confirm must be true");
		return -1;
	}
	const char *p = skip_ws(body);

	if (*p != '{') {
		snprintf(err, err_cap, "expected JSON object");
		return -1;
	}
	p = skip_ws(p + 1);
	if (*p == '}') {
		snprintf(err, err_cap, "confirm must be true");
		return -1;
	}
	int confirmed = 0;

	for (;;) {
		if (*p != '"') {
			snprintf(err, err_cap, "expected JSON key string");
			return -1;
		}
		const char *ks = p + 1;
		const char *ke = skip_json_string(p);

		if (!ke) {
			snprintf(err, err_cap, "unterminated JSON key string");
			return -1;
		}
		size_t klen = (size_t)((ke - 1) - ks);

		p = skip_ws(ke);
		if (*p != ':') {
			snprintf(err, err_cap, "expected ':' after key");
			return -1;
		}
		p = skip_ws(p + 1);

		if (klen == 7 && memcmp(ks, "confirm", 7) == 0) {
			if (!strncmp(p, "true", 4) &&
			    (p[4] == '\0' || p[4] == ',' || p[4] == '}' || isspace((unsigned char)p[4]))) {
				confirmed = 1;
				p += 4;
			} else if (!strncmp(p, "false", 5) &&
				   (p[5] == '\0' || p[5] == ',' || p[5] == '}' || isspace((unsigned char)p[5]))) {
				snprintf(err, err_cap, "confirm must be true");
				return -1;
			} else {
				snprintf(err, err_cap, "confirm must be a boolean");
				return -1;
			}
		} else {
			p = skip_json_value(p, 0);
			if (!p) {
				snprintf(err, err_cap, "invalid JSON value");
				return -1;
			}
		}

		p = skip_ws(p);
		if (*p == '}') {
			p = skip_ws(p + 1);
			if (*p != '\0') {
				snprintf(err, err_cap, "trailing data after JSON object");
				return -1;
			}
			if (!confirmed) {
				snprintf(err, err_cap, "confirm must be true");
				return -1;
			}
			return 0;
		}
		if (*p != ',') {
			snprintf(err, err_cap, "expected ',' or '}' in JSON object");
			return -1;
		}
		p = skip_ws(p + 1);
	}
}

static int spawn_detached_reboot(const char *cmd)
{
	if (!cmd || cmd[0] != '/' || access(cmd, X_OK) != 0)
		return -1;
	pid_t p1 = fork();

	if (p1 < 0)
		return -1;
	if (p1 == 0) {
		(void)setsid();
		pid_t p2 = fork();

		if (p2 < 0)
			_exit(127);
		if (p2 > 0)
			_exit(0);

		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			(void)dup2(dn, STDIN_FILENO);
			(void)dup2(dn, STDOUT_FILENO);
			(void)dup2(dn, STDERR_FILENO);
			if (dn > STDERR_FILENO)
				close(dn);
		}
		long maxfd = sysconf(_SC_OPEN_MAX);

		if (maxfd < 64 || maxfd > 4096)
			maxfd = 1024;
		for (int fd = 3; fd < (int)maxfd; fd++)
			close(fd);

		struct timespec ts = {
			.tv_sec = (time_t)(HUB_REBOOT_DELAY_MS / 1000u),
			.tv_nsec = (long)((HUB_REBOOT_DELAY_MS % 1000u) * 1000000u),
		};

		while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
			;
		execl(cmd, cmd, (char *)NULL);
		_exit(127);
	}

	int st = 0;

	while (waitpid(p1, &st, 0) < 0 && errno == EINTR)
		;
	return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

/* Query `w1700k-gps status` or `w1700k-efr32 status` (cached 5s, forced after control actions). */
static void hw_switch_poll(const char *script, const char *key_prefix, struct gps_hw_state *g, int force)
{
	uint64_t now = now_ms();
	size_t klen = strlen(key_prefix);

	if (!script || access(script, X_OK) != 0) {
		g->available = 0;
		g->valid = 0;
		return;
	}
	if (!force && g->valid && now - g->last_sample_ms < 5000u)
		return;

	g->last_sample_ms = now;
	g->available = 1;

	int pfd[2];

	if (pipe2(pfd, O_CLOEXEC) != 0)
		return;
	pid_t pid = fork();

	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return;
	}
	if (pid == 0) {
		int dn = open("/dev/null", O_RDONLY);

		if (dn >= 0) {
			if (dn != STDIN_FILENO) {
				dup2(dn, STDIN_FILENO);
				close(dn);
			}
		}
		dup2(pfd[1], STDOUT_FILENO);
		dup2(pfd[1], STDERR_FILENO);
		close(pfd[0]);
		close(pfd[1]);
		char *argv[3] = { (char *)script, "status", NULL };

		execv(script, argv);
		_exit(127);
	}
	close(pfd[1]);
	{
		int fl = fcntl(pfd[0], F_GETFL, 0);

		if (fl >= 0)
			fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
	}
	char buf[256];
	size_t used = 0;
	uint64_t deadline = now_ms() + 1500u;
	int timed_out = 0;

	while (used + 1 < sizeof(buf)) {
		uint64_t cur = now_ms();

		if (cur >= deadline) {
			timed_out = 1;
			break;
		}
		struct pollfd rp = { .fd = pfd[0], .events = POLLIN };
		int pr = poll(&rp, 1, (int)(deadline - cur));

		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0) {
			timed_out = 1;
			break;
		}
		ssize_t n = read(pfd[0], buf + used, sizeof(buf) - 1 - used);

		if (n > 0) {
			used += (size_t)n;
		} else if (n == 0) {
			break;
		} else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			break;
		}
	}
	buf[used] = '\0';
	close(pfd[0]);

	int st = 0;
	int reaped = 0;

	if (!timed_out) {
		uint64_t wait_end = now_ms() + 150u;

		for (;;) {
			pid_t wr = waitpid(pid, &st, WNOHANG);

			if (wr == pid) {
				reaped = 1;
				break;
			}
			if (wr < 0 && errno != EINTR) {
				reaped = 1;
				break;
			}
			if (now_ms() >= wait_end) {
				timed_out = 1;
				break;
			}
			usleep(5000);
		}
	}
	if (!reaped) {
		(void)kill(pid, SIGTERM);
		uint64_t kill_end = now_ms() + 100u;

		while (now_ms() < kill_end) {
			if (waitpid(pid, &st, WNOHANG) == pid) {
				reaped = 1;
				break;
			}
			usleep(5000);
		}
		if (!reaped) {
			(void)kill(pid, SIGKILL);
			while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
				;
		}
	}
	if (timed_out || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		g->available = 0;
		g->valid = 0;
		return;
	}
	snprintf(g->gps, sizeof(g->gps), "off");
	snprintf(g->start, sizeof(g->start), "off");
	snprintf(g->port, sizeof(g->port), "off");
	char *save = NULL;

	for (char *tok = strtok_r(buf, " \t\r\n", &save); tok; tok = strtok_r(NULL, " \t\r\n", &save)) {
		if (!strncmp(tok, key_prefix, klen))
			snprintf(g->gps, sizeof(g->gps), "%s", tok + klen);
		else if (!strncmp(tok, "start=", 6))
			snprintf(g->start, sizeof(g->start), "%s", tok + 6);
		else if (!strncmp(tok, "port=", 5))
			snprintf(g->port, sizeof(g->port), "%s", tok + 5);
	}
	g->valid = 1;
}

static void gps_hw_poll(struct hub_server *h, int force)
{
	hw_switch_poll(h->cfg.gps_script, "gps=", &h->gps_hw, force);
}

static void efr32_hw_poll(struct hub_server *h, int force)
{
	hw_switch_poll(h->cfg.efr32_script, "efr32=", &h->efr32_hw, force);
}

/* ---- /proc scanner (skipping zombies), JSON reader, atomic file writer ----------------------- */

static int pid_is_zombie(long pid)
{
	char path[64], buf[512];
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
	f = fopen(path, "r");
	if (!f)
		return 1;
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	const char *rp = strrchr(buf, ')');

	if (!rp || rp[1] != ' ' || !rp[2])
		return 1;
	return rp[2] == 'Z' || rp[2] == 'X' || rp[2] == 'x';
}

/* Scan /proc once and populate `out_running[0..count-1]` for each daemon basename in `names`. */
static void scan_running_procs(const char *const *names, int count, int *out_running)
{
	for (int i = 0; i < count; i++)
		out_running[i] = 0;
	DIR *dir = opendir("/proc");

	if (!dir)
		return;
	pid_t self = getpid();
	struct dirent *de;
	int remaining = count;

	while (remaining > 0 && (de = readdir(dir)) != NULL) {
		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		char *end = NULL;
		long pid = strtol(de->d_name, &end, 10);

		if (!end || *end != '\0' || pid <= 0 || (pid_t)pid == self)
			continue;
		char path[PATH_MAX], comm[64] = "", cmd[256] = "";
		const char *cmd_base = NULL;
		size_t comm_len = 0;
		FILE *f;

		snprintf(path, sizeof(path), "/proc/%ld/comm", pid);
		f = fopen(path, "r");
		if (f) {
			if (fgets(comm, sizeof(comm), f)) {
				comm_len = strlen(comm);
				while (comm_len > 0 && (comm[comm_len - 1] == '\n' || comm[comm_len - 1] == '\r'))
					comm[--comm_len] = '\0';
			}
			fclose(f);
		}
		int need_cmdline = 0;

		for (int i = 0; i < count; i++) {
			if (out_running[i])
				continue;
			if (comm_len > 0 && strcmp(comm, names[i]) == 0)
				continue;
			if (comm_len == 0 || comm_len >= 15 || strncmp(comm, "qemu-", 5) == 0)
				need_cmdline = 1;
		}
		if (need_cmdline) {
			snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
			f = fopen(path, "rb");
			if (f) {
				size_t n = fread(cmd, 1, sizeof(cmd) - 1, f);

				fclose(f);
				if (n > 0) {
					cmd[n] = '\0';
					const char *sl = strrchr(cmd, '/');

					cmd_base = sl ? sl + 1 : cmd;
				}
			}
		}
		int zchecked = 0, dead = 0;

		for (int i = 0; i < count; i++) {
			if (out_running[i])
				continue;
			if ((comm_len > 0 && strcmp(comm, names[i]) == 0) ||
			    (cmd_base && strcmp(cmd_base, names[i]) == 0)) {
				if (!zchecked) {
					dead = pid_is_zombie(pid);
					zchecked = 1;
				}
				if (!dead) {
					out_running[i] = 1;
					remaining--;
				}
			}
		}
	}
	closedir(dir);
}

/* Minimal structural JSON balance/string verifier so untrusted or truncated files can never
 * break /api/services JSON framing. Returns 1 if `buf[0..n-1]` is a balanced JSON object. */
static int json_object_balanced(const char *buf, size_t n)
{
	if (n < 2 || buf[0] != '{' || buf[n - 1] != '}')
		return 0;
	int depth = 0, in_str = 0, esc = 0;

	for (size_t i = 0; i < n; i++) {
		unsigned char ch = (unsigned char)buf[i];

		if (ch == 0)
			return 0;
		if (in_str) {
			if (esc)
				esc = 0;
			else if (ch == '\\')
				esc = 1;
			else if (ch == '"')
				in_str = 0;
			else if (ch < 0x20)
				return 0;
			continue;
		}
		if (ch == '"') {
			in_str = 1;
		} else if (ch == '{' || ch == '[') {
			depth++;
		} else if (ch == '}' || ch == ']') {
			depth--;
			if (depth < 0)
				return 0;
			if (depth == 0 && i + 1 != n)
				return 0;
		}
	}
	return depth == 0 && !in_str;
}

/* Read a complete JSON object file into `buf` (trimmed). Rejects truncated or malformed files. */
static int read_json_object_file(const char *path, char *buf, size_t cap)
{
	if (!path || cap < 4)
		return 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0;
	size_t n = fread(buf, 1, cap - 1, f);
	int extra = fgetc(f);
	int io_err = ferror(f);

	fclose(f);
	if (io_err || extra != EOF)
		return 0;	/* truncated or read error */
	if (memchr(buf, '\0', n) != NULL)
		return 0;	/* embedded NUL */
	buf[n] = '\0';
	while (n > 0 && isspace((unsigned char)buf[n - 1]))
		buf[--n] = '\0';
	size_t lead = 0;

	while (lead < n && isspace((unsigned char)buf[lead]))
		lead++;
	if (lead > 0) {
		n -= lead;
		memmove(buf, buf + lead, n + 1);
	}
	return json_object_balanced(buf, n);
}

static int file_exists(const char *dir, const char *name)
{
	char path[PATH_MAX];
	struct stat st;

	if (!dir || !name)
		return 0;
	if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
		return 0;
	return stat(path, &st) == 0;
}

static int write_file_atomic(const char *path, const char *text)
{
	char tmp[PATH_MAX];
	FILE *f;
	int n;

	if (!path)
		return -1;
	n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if (n < 0 || (size_t)n >= sizeof(tmp))
		return -1;
	f = fopen(tmp, "w");
	if (!f)
		return -1;
	int err = (fputs(text, f) == EOF) || ferror(f);
	int cerr = fclose(f);

	if (err || cerr != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static void write_hub_status(struct hub_server *h)
{
	if (!h->cfg.status_file)
		return;
	char sbuf[192];

	if (h->listener >= 0) {
		snprintf(sbuf, sizeof(sbuf), "{\"state\":\"listening\",\"listen\":\"%s:%d\"}\n",
			 h->cfg.listen, h->bound_port);
	} else {
		snprintf(sbuf, sizeof(sbuf), "{\"state\":\"binding\",\"listen\":\"%s:%d\"}\n",
			 h->cfg.listen, h->cfg.port);
	}
	write_file_atomic(h->cfg.status_file, sbuf);
}

/* ---- HTTP response helpers ------------------------------------------------------------------- */

static void close_client(struct hub_server *h, int idx)
{
	struct http_client *c = &h->clients[idx];

	if (h->job.active && h->job.client_idx == idx)
		h->job.client_idx = -1;
	free(c->req_dyn);
	c->req_dyn = NULL;
	c->req_dyn_cap = 0;
	free(c->resp_heap);
	c->resp_heap = NULL;
	free(c->up_tx);
	c->up_tx = NULL;
	free(c->dn_buf);
	c->dn_buf = NULL;
	if (c->up_fd >= 0) {
		close(c->up_fd);
		c->up_fd = -1;
	}
	if (c->file_fd >= 0) {
		close(c->file_fd);
		c->file_fd = -1;
	}
	c->file_rem = 0;
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
}

static void set_redirect(struct http_client *c, const char *location)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 302 Found\r\n"
			    "Location: %s\r\n"
			    "Content-Length: 0\r\n"
			    "Cache-Control: no-cache\r\n"
			    "Connection: close\r\n\r\n",
			    location);

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
		c->resp_ptr = NULL;
		c->resp_len = 0;
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}
	uint8_t *buf = malloc((size_t)hlen);

	if (buf)
		memcpy(buf, hdr, (size_t)hlen);
	free(c->resp_heap);
	c->resp_heap = buf;
	c->resp_ptr = buf;
	c->resp_len = buf ? (size_t)hlen : 0;
	c->resp_sent = 0;
	c->mode = CLI_RESP;
	c->mode_start_ms = now_ms();
}

static void set_response(struct http_client *c, int status, const char *status_text,
			 const char *ctype, const uint8_t *body, size_t body_len)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-cache\r\n"
			    "Access-Control-Allow-Origin: *\r\n"
			    "Connection: close\r\n\r\n",
			    status, status_text, ctype, body_len);

	if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) {
		c->resp_ptr = NULL;
		c->resp_len = 0;
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}
	uint8_t *buf = malloc((size_t)hlen + body_len);

	if (!buf) {
		c->resp_ptr = NULL;
		c->resp_len = 0;
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (body_len > 0)
		memcpy(buf + hlen, body, body_len);
	free(c->resp_heap);
	c->resp_heap = buf;
	c->resp_ptr = buf;
	c->resp_len = (size_t)hlen + body_len;
	c->resp_sent = 0;
	c->mode = CLI_RESP;
	c->mode_start_ms = now_ms();
}

/* ---- Async fork/execv control script state machine ------------------------------------------- */

static void job_append_agg(struct action_job *j, const char *svc_id, const char *msg)
{
	struct sb sb;

	sb.buf = j->agg_out;
	sb.cap = sizeof(j->agg_out);
	sb.len = j->agg_used;
	sb.truncated = 0;
	if (sb.len > 0)
		sb_puts(&sb, "; ");
	sb_printf(&sb, "%s: %s", svc_id, (msg && msg[0]) ? msg : "failed");
	j->agg_used = sb.len;
}

static void hub_patrol_on_job_done(struct hub_server *h, int rc, const char *err_text);
static int svc_is_radio_owner(int idx);

static int any_radio_proc_running(const struct hub_server *h)
{
	const char *pnames[NUM_SERVICES + 2];
	int prun[NUM_SERVICES + 2];
	int n = 0;

	for (int i = 0; i < NUM_SERVICES; i++) {
		if (svc_is_radio_owner(i))
			pnames[n++] = h->cfg.svcs[i].daemon;
	}
	pnames[n++] = "mt7996-stream";
	pnames[n++] = "mt7996-download";
	scan_running_procs(pnames, n, prun);
	for (int i = 0; i < n; i++) {
		if (prun[i])
			return 1;
	}
	return 0;
}

static int job_try_spawn_radio_reset(struct hub_server *h)
{
	struct action_job *j = &h->job;

	/* For single-service stops, skip radio reset if the stop script failed.
	 * For Stop All (j->is_all), still attempt recovery reset when a sub-script
	 * failed/timed out, provided no radio-owning process is still alive below. */
	if (!j->need_radio_reset || j->in_radio_reset || (!j->is_all && j->any_fail != 0))
		return 0;
	const char *rbin = h->cfg.reset_bin;
	const char *dev = h->cfg.ctl_device;

	if (!rbin || !rbin[0] || access(rbin, X_OK) != 0 || !dev || !dev[0])
		return 0;
	struct stat st;

	if (!h->cfg.ctl_dry_run && (stat(dev, &st) != 0 || !S_ISCHR(st.st_mode)))
		return 0;
	if (any_radio_proc_running(h))
		return 0;

	int pfd[2];

	if (pipe2(pfd, O_CLOEXEC) != 0)
		return 0;
	pid_t pid = fork();

	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return 0;
	}
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGHUP, SIG_DFL);
		int devnull = open("/dev/null", O_RDONLY);

		if (devnull >= 0) {
			if (devnull != STDIN_FILENO) {
				dup2(devnull, STDIN_FILENO);
				close(devnull);
			}
		}
		if (pfd[1] != STDOUT_FILENO)
			dup2(pfd[1], STDOUT_FILENO);
		if (pfd[1] != STDERR_FILENO)
			dup2(pfd[1], STDERR_FILENO);
		if (pfd[0] > 2)
			close(pfd[0]);
		if (pfd[1] > 2)
			close(pfd[1]);
		char *argv[4] = { (char *)rbin, (char *)dev, (char *)"--reset", NULL };

		execv(rbin, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	close(pfd[1]);
	int fl = fcntl(pfd[0], F_GETFL, 0);

	if (fl >= 0)
		fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
	j->in_radio_reset = 1;
	j->step_out[0] = '\0';
	j->step_used = 0;
	j->pid = pid;
	j->pipe_fd = pfd[0];
	j->step_deadline_ms = now_ms() + 10000u;
	return 1;
}

static int job_spawn_step(struct hub_server *h);
static int find_svc_idx(const struct hub_server *h, const char *id);

static void hub_fill_sdr_tier_paths(const struct hub_server *h, struct sdr_tier_paths *tp)
{
	memset(tp, 0, sizeof(*tp));
	tp->ddc_script = h->cfg.svcs[SVC_DDC].script;
	tp->ddc_run = h->cfg.svcs[SVC_DDC].run_dir;
	tp->ddc_http_port = h->cfg.svcs[SVC_DDC].spa_port;
	tp->soapy_script = h->cfg.svcs[SVC_SOAPYREMOTE].script;
	tp->soapy_run = h->cfg.svcs[SVC_SOAPYREMOTE].run_dir;
	tp->soapy_port = h->cfg.svcs[SVC_SOAPYREMOTE].pcap_port ? h->cfg.svcs[SVC_SOAPYREMOTE].pcap_port : 55132;
	tp->soapy_ctl_sock = h->cfg.soapy_ctl_sock;
	tp->sdr_script = h->cfg.svcs[SVC_SDR].script;
	tp->sdr_run = h->cfg.svcs[SVC_SDR].run_dir;
	tp->sdr_port = h->cfg.svcs[SVC_SDR].pcap_port ? h->cfg.svcs[SVC_SDR].pcap_port : 7700;
	tp->radio_state_file = h->cfg.state_file;
	sdr_state_paths_resolve(&tp->state_paths, h->cfg.sdr_state_file, h->cfg.sdr_lock_file);
}

static size_t hub_build_sdr_status_json(const struct hub_server *h, char *buf, size_t cap)
{
	struct sdr_tier_paths tp;
	struct sdr_live_state st;

	hub_fill_sdr_tier_paths(h, &tp);
	sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &st);
	sdr_overlay_daemon_status(&tp, &st);

	char raw[4096];
	size_t rlen = sdr_state_format_json(&st, raw, sizeof(raw));

	if (rlen == 0)
		return 0;
	/* Strip trailing "}\n" so we can append installed tiers availability cleanly. */
	while (rlen > 0 && (raw[rlen - 1] == '\n' || raw[rlen - 1] == '\r' || raw[rlen - 1] == ' '))
		rlen--;
	if (rlen == 0 || raw[rlen - 1] != '}')
		return 0;
	raw[rlen - 1] = '\0';

	int has_libiio = (tp.ddc_script && access(tp.ddc_script, X_OK) == 0);
	int has_soapy = (tp.soapy_script && access(tp.soapy_script, X_OK) == 0);
	int has_wide = (tp.sdr_script && access(tp.sdr_script, X_OK) == 0);

	int n = snprintf(buf, cap,
			 "%s,\"tiers\":{\"libiio\":%s,\"soapyremote\":%s,\"wideband\":%s}}\n",
			 raw,
			 has_libiio ? "true" : "false",
			 has_soapy ? "true" : "false",
			 has_wide ? "true" : "false");
	return (n > 0 && (size_t)n < cap) ? (size_t)n : 0u;
}

static void job_finish(struct hub_server *h)
{
	struct action_job *j = &h->job;
	int cidx = j->client_idx;
	int was_patrol = j->is_patrol;
	int was_sdr_api = j->is_sdr_api;
	int rc = j->any_fail;

	j->active = 0;
	if (j->clear_sdr_lease) {
		struct sdr_tier_paths tp;

		hub_fill_sdr_tier_paths(h, &tp);
		(void)sdr_lease_clear_if_match(&tp.state_paths,
					       j->sdr_tier[0] ? j->sdr_tier : NULL, NULL, 0);
	} else if (was_sdr_api && rc != 0 && j->cmd && strcmp(j->cmd, "start") == 0) {
		struct sdr_tier_paths tp;

		hub_fill_sdr_tier_paths(h, &tp);
		(void)sdr_lease_clear_if_match(&tp.state_paths, j->sdr_tier, "webui", 1);
	}
	if (was_patrol) {
		hub_patrol_on_job_done(h, rc, j->step_out);
		if (!h->job.active && h->patrol.state == PATROL_IDLE && h->patrol_pending_stop[0]) {
			int sidx = find_svc_idx(h, h->patrol_pending_stop);

			h->patrol_pending_stop[0] = '\0';
			if (sidx >= 0) {
				memset(&h->job, 0, sizeof(h->job));
				h->job.active = 1;
				h->job.client_idx = -1;
				h->job.is_patrol = 1;
				h->job.svc_idx = sidx;
				h->job.cmd = "stop";
				h->job.pid = -1;
				h->job.pipe_fd = -1;
				job_spawn_step(h);
			}
		}
		return;
	}
	if (cidx < 0 || cidx >= HTTP_CLIENTS_MAX || h->clients[cidx].fd < 0)
		return;

	char *resp = h->aux_buf;
	struct sb sb;
	const char *svc_name = j->is_gps ? "gps" : (j->is_efr32 ? "efr32" : (j->is_all ? "all" : h->cfg.svcs[j->svc_idx].id));
	const char *out_text = j->is_all ? j->agg_out : j->step_out;

	if (j->is_gps)
		gps_hw_poll(h, 1);
	else if (j->is_efr32)
		efr32_hw_poll(h, 1);

	sb_init(&sb, resp, 8192);
	if (was_sdr_api) {
		char sdr_json[4608];
		size_t slen = hub_build_sdr_status_json(h, sdr_json, sizeof(sdr_json));

		while (slen > 0 && (sdr_json[slen - 1] == '\n' || sdr_json[slen - 1] == '\r'))
			sdr_json[--slen] = '\0';
		sb_printf(&sb, "{\"ok\":%s,\"tier\":", rc == 0 ? "true" : "false");
		sb_put_json_str(&sb, j->sdr_tier);
		sb_puts(&sb, ",\"action\":");
		sb_put_json_str(&sb, j->cmd);
		sb_printf(&sb, ",\"exit_code\":%d,\"output\":", rc);
		sb_put_json_str(&sb, out_text);
		sb_printf(&sb, ",\"sdr\":%s}\n", slen > 0 ? sdr_json : "null");
	} else {
		sb_printf(&sb, "{\"ok\":%s,\"service\":", rc == 0 ? "true" : "false");
		sb_put_json_str(&sb, svc_name);
		sb_puts(&sb, ",\"action\":");
		sb_put_json_str(&sb, j->cmd);
		sb_printf(&sb, ",\"exit_code\":%d,\"output\":", rc);
		sb_put_json_str(&sb, out_text);
		sb_puts(&sb, "}\n");
	}
	if (sb.truncated) {
		sb_init(&sb, resp, 8192);
		sb_printf(&sb, "{\"ok\":%s,\"service\":\"%s\",\"action\":\"%s\",\"exit_code\":%d,\"output\":\"(output truncated)\"}\n",
			  rc == 0 ? "true" : "false", svc_name, j->cmd, rc);
	}
	set_response(&h->clients[cidx], rc == 0 ? 200 : 500,
		     rc == 0 ? "OK" : "Internal Server Error",
		     "application/json", (const uint8_t *)sb.buf, sb.len);
}

static int job_spawn_step(struct hub_server *h)
{
	struct action_job *j = &h->job;

	j->step_out[0] = '\0';
	j->step_used = 0;
	j->pid = -1;
	j->pipe_fd = -1;

	while (j->is_all && j->svc_idx < NUM_SERVICES &&
	       access(h->cfg.svcs[j->svc_idx].script, X_OK) != 0)
		j->svc_idx++;
	if (j->is_all && j->svc_idx >= NUM_SERVICES) {
		if (job_try_spawn_radio_reset(h))
			return 1;
		job_finish(h);
		return 0;
	}

	const char *script = j->is_gps ? h->cfg.gps_script : (j->is_efr32 ? h->cfg.efr32_script : h->cfg.svcs[j->svc_idx].script);

	if (!script || access(script, X_OK) != 0) {
		snprintf(j->step_out, sizeof(j->step_out), "%s: %s", script ? script : "(null)", strerror(errno));
		j->any_fail = -1;
		if (j->is_all) {
			job_append_agg(j, h->cfg.svcs[j->svc_idx].id, j->step_out);
			j->svc_idx++;
			return job_spawn_step(h);
		}
		job_finish(h);
		return 0;
	}

	int pfd[2];

	if (pipe2(pfd, O_CLOEXEC) != 0) {
		snprintf(j->step_out, sizeof(j->step_out), "pipe: %s", strerror(errno));
		j->any_fail = -1;
		job_finish(h);
		return 0;
	}

	pid_t pid = fork();

	if (pid < 0) {
		int e = errno;

		close(pfd[0]);
		close(pfd[1]);
		snprintf(j->step_out, sizeof(j->step_out), "fork: %s", strerror(e));
		j->any_fail = -1;
		job_finish(h);
		return 0;
	}
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGHUP, SIG_DFL);
		int devnull = open("/dev/null", O_RDONLY);

		if (devnull >= 0) {
			if (devnull != STDIN_FILENO) {
				dup2(devnull, STDIN_FILENO);
				close(devnull);
			}
		}
		if (pfd[1] != STDOUT_FILENO)
			dup2(pfd[1], STDOUT_FILENO);
		if (pfd[1] != STDERR_FILENO)
			dup2(pfd[1], STDERR_FILENO);
		if (pfd[0] > 2)
			close(pfd[0]);
		if (pfd[1] > 2)
			close(pfd[1]);
		char *argv[4] = { (char *)script, (char *)j->cmd, (char *)j->arg2, NULL };

		execv(script, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	close(pfd[1]);
	int fl = fcntl(pfd[0], F_GETFL, 0);

	if (fl >= 0)
		fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
	j->pid = pid;
	j->pipe_fd = pfd[0];
	j->step_deadline_ms = now_ms() + SCRIPT_TIMEOUT_MS;
	return 1;
}

static void job_drain_pipe(struct action_job *j)
{
	if (j->pipe_fd < 0)
		return;
	for (;;) {
		char tmp[256];
		ssize_t n = read(j->pipe_fd, tmp, sizeof(tmp));

		if (n > 0) {
			size_t room = sizeof(j->step_out) - 1 - j->step_used;
			size_t take = (size_t)n < room ? (size_t)n : room;

			if (take > 0) {
				memcpy(j->step_out + j->step_used, tmp, take);
				j->step_used += take;
				j->step_out[j->step_used] = '\0';
			}
		} else if (n == 0) {
			close(j->pipe_fd);
			j->pipe_fd = -1;
			break;
		} else {
			if (errno == EINTR)
				continue;
			break;	/* EAGAIN */
		}
	}
}

static void job_abort(struct hub_server *h)
{
	struct action_job *j = &h->job;

	if (!j->active)
		return;
	if (j->pid > 0) {
		kill(-j->pid, SIGKILL);
		int st = 0;

		while (waitpid(j->pid, &st, 0) < 0 && errno == EINTR)
			;
		j->pid = -1;
	}
	if (j->pipe_fd >= 0) {
		close(j->pipe_fd);
		j->pipe_fd = -1;
	}
	j->active = 0;
}

static void job_step(struct hub_server *h, uint64_t now)
{
	struct action_job *j = &h->job;

	if (!j->active || j->pid <= 0)
		return;
	job_drain_pipe(j);

	int status = 0;
	pid_t w = waitpid(j->pid, &status, WNOHANG);
	int rc = 0;
	int done = 0;

	if (w == j->pid) {
		job_drain_pipe(j);
		if (j->pipe_fd >= 0) {
			close(j->pipe_fd);
			j->pipe_fd = -1;
		}
		j->pid = -1;
		rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
		done = 1;
	} else if (now >= j->step_deadline_ms) {
		kill(-j->pid, SIGKILL);
		while (waitpid(j->pid, &status, 0) < 0 && errno == EINTR)
			;
		if (j->pipe_fd >= 0) {
			close(j->pipe_fd);
			j->pipe_fd = -1;
		}
		j->pid = -1;
		snprintf(j->step_out, sizeof(j->step_out), "timed out after %d ms", SCRIPT_TIMEOUT_MS);
		j->step_used = strlen(j->step_out);
		rc = -1;
		done = 1;
	}
	if (!done)
		return;

	while (j->step_used > 0 && (j->step_out[j->step_used - 1] == '\n' || j->step_out[j->step_used - 1] == '\r'))
		j->step_out[--j->step_used] = '\0';

	if (j->in_radio_reset) {
		/* Best-effort post-stop MT7996 reset (reclaims pinned DMA rings & L1 GPS desense).
		 * Never turns a successful service stop into an HTTP 500 error. */
		if (rc == 0 && h->cfg.state_file && !any_radio_proc_running(h))
			unlink(h->cfg.state_file);
		j->in_radio_reset = 0;
		j->need_radio_reset = 0;
		job_finish(h);
		return;
	}

	if (j->is_all) {
		if (rc != 0) {
			j->any_fail = rc;
			job_append_agg(j, h->cfg.svcs[j->svc_idx].id, j->step_out);
		}
		j->svc_idx++;
		job_spawn_step(h);
	} else {
		j->any_fail = rc;
		if (rc == 0 && job_try_spawn_radio_reset(h))
			return;
		job_finish(h);
	}
}

/* ---- 5-second /proc/stat & /proc/loadavg CPU meter ------------------------------------------- */

static int parse_cpu_line(const char *p, struct cpu_ticks *out)
{
	unsigned long long v[10] = { 0 };
	int n = sscanf(p, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
		       &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]);

	if (n < 4)
		return 0;
	uint64_t total = 0;

	for (int i = 0; i < n; i++)
		total += (uint64_t)v[i];
	/* idle (v[3]) + iowait (v[4] if present) */
	uint64_t idle = (uint64_t)v[3] + (n >= 5 ? (uint64_t)v[4] : 0ull);

	out->total = total;
	out->idle = idle;
	return 1;
}

static double calc_cpu_pct(struct cpu_ticks prev, struct cpu_ticks cur)
{
	if (cur.total <= prev.total)
		return 0.0;
	uint64_t dt = cur.total - prev.total;
	uint64_t di = cur.idle >= prev.idle ? (cur.idle - prev.idle) : 0ull;

	if (di > dt)
		di = dt;
	double pct = 100.0 * (double)(dt - di) / (double)dt;

	if (pct < 0.0)
		pct = 0.0;
	if (pct > 100.0)
		pct = 100.0;
	return pct;
}

static void cpu_meter_sample(struct cpu_meter *m, uint64_t now)
{
	FILE *f = fopen("/proc/stat", "r");

	if (!f)
		return;
	struct cpu_ticks cur_all = { 0, 0 };
	struct cpu_ticks cur_core[MAX_CPUS];
	int have_all = 0, ncpus = 0;
	char line[256];

	memset(cur_core, 0, sizeof(cur_core));
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "cpu ", 4) == 0) {
			have_all = parse_cpu_line(line + 4, &cur_all);
		} else if (strncmp(line, "cpu", 3) == 0 && isdigit((unsigned char)line[3])) {
			char *end = NULL;
			long idx = strtol(line + 3, &end, 10);

			if (end && *end == ' ' && idx >= 0 && idx < MAX_CPUS &&
			    parse_cpu_line(end + 1, &cur_core[idx])) {
				if ((int)idx + 1 > ncpus)
					ncpus = (int)idx + 1;
			}
		} else if (have_all) {
			break;
		}
	}
	fclose(f);
	if (!have_all)
		return;

	FILE *lf = fopen("/proc/loadavg", "r");

	if (lf) {
		double l1 = 0.0;

		if (fscanf(lf, "%lf", &l1) == 1) {
			m->load1 = l1;
			m->have_load = 1;
		}
		fclose(lf);
	}

	if (m->have_prev) {
		m->total_pct = calc_cpu_pct(m->prev_all, cur_all);
		int lim = ncpus < m->ncpus ? ncpus : m->ncpus;

		for (int i = 0; i < lim; i++)
			m->core_pct[i] = calc_cpu_pct(m->prev_core[i], cur_core[i]);
		m->ready = 1;
	}
	m->prev_all = cur_all;
	for (int i = 0; i < ncpus; i++)
		m->prev_core[i] = cur_core[i];
	m->ncpus = ncpus;
	m->have_prev = 1;
	m->last_sample_ms = now;
}

static void cpu_meter_tick(struct cpu_meter *m, uint64_t now)
{
	uint64_t interval = m->ready ? CPU_SAMPLE_MS : CPU_INIT_MS;

	if (!m->have_prev || (now >= m->last_sample_ms && now - m->last_sample_ms >= interval))
		cpu_meter_sample(m, now);
}

/* ---- JSON status assembly -------------------------------------------------------------------- */

static int build_services_json(struct hub_server *h, char *buf, size_t cap)
{
	struct sb sb;
	char *radio_json = h->radio_buf;
	char *svc_json = h->svc_buf;

	if (!radio_json || !svc_json)
		return 0;
	int have_radio = read_json_object_file(h->cfg.state_file, radio_json, 16384);
	const char *pnames[NUM_SERVICES + 1];
	int prun[NUM_SERVICES + 1];

	for (int i = 0; i < NUM_SERVICES; i++)
		pnames[i] = h->cfg.svcs[i].daemon;
	pnames[NUM_SERVICES] = "mt7996-stream";
	scan_running_procs(pnames, NUM_SERVICES + 1, prun);

	int stream_proc = prun[NUM_SERVICES];
	int sdrd_proc = prun[SVC_SDR];
	int host_stream = stream_proc && !sdrd_proc;
	const char *active_id = NULL;

	sb_init(&sb, buf, cap);
	sb_printf(&sb, "{\"listen\":\"%s:%d\",\"busy\":%s,\"host_stream\":%s,\"radio\":%s,\"services\":[",
		  h->cfg.listen, h->bound_port, h->job.active ? "true" : "false",
		  host_stream ? "true" : "false", have_radio ? radio_json : "null");

	int emitted = 0;

	for (int i = 0; i < NUM_SERVICES; i++) {
		const struct service_cfg *sc = &h->cfg.svcs[i];
		/* Optional --with-tx, wfb, auracast, tap, ism, and soapyremote services are omitted when their wrapper is absent. */
		if ((i == SVC_TX || i == SVC_WFB || i == SVC_AURACAST || i == SVC_TAP || i == SVC_ISM ||
		     i == SVC_SOAPYREMOTE) &&
		    (!sc->script || access(sc->script, X_OK) != 0))
			continue;
		char status_path[PATH_MAX];
		int running = (i == SVC_SDR) ? (sdrd_proc || stream_proc) : prun[i];
		int held = file_exists(sc->run_dir, "hold");
		int wanted = file_exists(sc->run_dir, "wanted");
		int has_status = 0;
		char state[32] = "stopped";

		if (running && sc->run_dir && sc->run_dir[0] &&
		    snprintf(status_path, sizeof(status_path), "%s/status.json", sc->run_dir) < (int)sizeof(status_path) &&
		    read_json_object_file(status_path, svc_json, SVC_JSON_MAX))
			has_status = 1;

		if (running) {
			if (!has_status || !json_get_str(svc_json, "state", state, sizeof(state)))
				snprintf(state, sizeof(state), i == SVC_SDR ? "streaming" : "running");
			if (!active_id && svc_is_radio_owner(i))
				active_id = sc->id;
		} else if (held) {
			snprintf(state, sizeof(state), "stopped");
		} else if (wanted) {
			snprintf(state, sizeof(state), "starting");
			if (!active_id && svc_is_radio_owner(i))
				active_id = sc->id;
		} else {
			snprintf(state, sizeof(state), "stopped");
		}

		if (emitted++ > 0)
			sb_puts(&sb, ",");
		sb_puts(&sb, "{\"id\":");
		sb_put_json_str(&sb, sc->id);
		sb_puts(&sb, ",\"name\":");
		sb_put_json_str(&sb, sc->name);
		sb_puts(&sb, ",\"daemon\":");
		sb_put_json_str(&sb, sc->daemon);
		sb_puts(&sb, ",\"description\":");
		sb_put_json_str(&sb, sc->description);
		sb_puts(&sb, ",\"state\":");
		sb_put_json_str(&sb, state);
		sb_printf(&sb, ",\"running\":%s,\"held\":%s,\"wanted\":%s,"
			  "\"spa_port\":%d,\"pcap_port\":%d,\"status\":%s",
			  running ? "true" : "false", held ? "true" : "false",
			  wanted ? "true" : "false", sc->spa_port, sc->pcap_port,
			  has_status ? svc_json : "null");
		if (i == SVC_TX) {
			char ov_mode[16] = "loopback";
			int ov_band = 0;
			char ov_path[PATH_MAX];
			FILE *ovf = NULL;

			if (sc->run_dir && sc->run_dir[0] &&
			    snprintf(ov_path, sizeof(ov_path), "%s/override.conf", sc->run_dir) < (int)sizeof(ov_path))
				ovf = fopen(ov_path, "r");

			if (ovf) {
				char line[128];

				while (fgets(line, sizeof(line), ovf)) {
					if (strncmp(line, "TX_MODE=", 8) == 0) {
						char *v = line + 8;
						size_t n = strcspn(v, "\r\n \t");

						if (n == 8 && strncmp(v, "loopback", 8) == 0)
							snprintf(ov_mode, sizeof(ov_mode), "loopback");
						else if (n == 7 && strncmp(v, "digital", 7) == 0)
							snprintf(ov_mode, sizeof(ov_mode), "digital");
						else if (n == 7 && strncmp(v, "antenna", 7) == 0)
							snprintf(ov_mode, sizeof(ov_mode), "antenna");
					} else if (strncmp(line, "TX_BAND=", 8) == 0) {
						int b = atoi(line + 8);

						if (b >= 0 && b <= 2)
							ov_band = b;
					}
				}
				fclose(ovf);
			}
			sb_puts(&sb, ",\"tx_cfg\":{\"mode\":");
			sb_put_json_str(&sb, ov_mode);
			sb_printf(&sb, ",\"band\":%d}", ov_band);
		}
		sb_puts(&sb, "}");
	}

	sb_puts(&sb, "],\"active\":");
	if (active_id)
		sb_put_json_str(&sb, active_id);
	else
		sb_puts(&sb, "null");
	int have_net = read_json_object_file(h->cfg.net_state_file, h->aux_buf, 8192);

	net_info_collect(h->cfg.net_dir, &h->net_inv);
	if (have_net)
		net_info_overlay_netd(&h->net_inv, h->aux_buf);
	sb_puts(&sb, ",\"system\":{");
	int sys_first = 1;

	if (h->cpu.ready) {
		sb_printf(&sb, "\"cpu_pct\":%.1f,\"ncpus\":%d,\"cores\":[",
			  h->cpu.total_pct, h->cpu.ncpus);
		for (int i = 0; i < h->cpu.ncpus; i++) {
			if (i > 0)
				sb_puts(&sb, ",");
			sb_printf(&sb, "%.1f", h->cpu.core_pct[i]);
		}
		sb_puts(&sb, "]");
		if (h->cpu.have_load)
			sb_printf(&sb, ",\"load1\":%.2f", h->cpu.load1);
		sb_printf(&sb, ",\"sample_s\":%d", CPU_SAMPLE_MS / 1000);
		sys_first = 0;
	}
	if (!sys_first)
		sb_puts(&sb, ",");
	if (h->net_inv.eth1_mbps >= 0)
		sb_printf(&sb, "\"eth1_mbps\":%d", h->net_inv.eth1_mbps);
	else
		sb_puts(&sb, "\"eth1_mbps\":null");
	if (h->net_inv.eth1_mtu > 0)
		sb_printf(&sb, ",\"eth1_mtu\":%d", h->net_inv.eth1_mtu);
	else
		sb_puts(&sb, ",\"eth1_mtu\":null");
	sb_puts(&sb, ",\"interfaces\":[");
	for (int i = 0; i < h->net_inv.count; i++) {
		const struct net_iface_info *ni = &h->net_inv.ifaces[i];

		if (i > 0)
			sb_puts(&sb, ",");
		sb_puts(&sb, "{\"name\":");
		sb_put_json_str(&sb, ni->name);
		sb_puts(&sb, ",\"state\":");
		sb_put_json_str(&sb, ni->state);
		sb_printf(&sb, ",\"carrier\":%d", ni->carrier);
		if (ni->speed_mbps >= 0)
			sb_printf(&sb, ",\"speed_mbps\":%d", ni->speed_mbps);
		else
			sb_puts(&sb, ",\"speed_mbps\":null");
		if (ni->duplex[0]) {
			sb_puts(&sb, ",\"duplex\":");
			sb_put_json_str(&sb, ni->duplex);
		} else {
			sb_puts(&sb, ",\"duplex\":null");
		}
		sb_printf(&sb, ",\"mtu\":%d", ni->mtu);
		if (ni->ipv4[0]) {
			sb_puts(&sb, ",\"ipv4\":");
			sb_put_json_str(&sb, ni->ipv4);
		} else {
			sb_puts(&sb, ",\"ipv4\":null");
		}
		if (ni->role[0]) {
			sb_puts(&sb, ",\"role\":");
			sb_put_json_str(&sb, ni->role);
		} else {
			sb_puts(&sb, ",\"role\":null");
		}
		if (ni->config_mode[0]) {
			sb_puts(&sb, ",\"config_mode\":");
			sb_put_json_str(&sb, ni->config_mode);
		} else {
			sb_puts(&sb, ",\"config_mode\":null");
		}
		sb_printf(&sb, ",\"internal\":%s}", ni->internal ? "true" : "false");
	}
	int id_active = 0, id_rem_s = 0;

	identify_read_state(h->cfg.identify_file, &id_active, &id_rem_s);
	sb_puts(&sb, "],\"serial\":");
	sb_put_json_str(&sb, h->unit_serial);
	sb_printf(&sb, ",\"identify_remaining_s\":%d}", id_active ? id_rem_s : 0);
	gps_hw_poll(h, 0);
	if (h->gps_hw.available && h->gps_hw.valid) {
		sb_puts(&sb, ",\"gps_hw\":{\"available\":true,\"gps\":");
		sb_put_json_str(&sb, h->gps_hw.gps);
		sb_puts(&sb, ",\"start\":");
		sb_put_json_str(&sb, h->gps_hw.start);
		sb_puts(&sb, ",\"port\":");
		sb_put_json_str(&sb, h->gps_hw.port);
		sb_puts(&sb, "}");
	} else {
		sb_puts(&sb, ",\"gps_hw\":{\"available\":false}");
	}
	efr32_hw_poll(h, 0);
	if (h->efr32_hw.available && h->efr32_hw.valid) {
		sb_puts(&sb, ",\"efr32_hw\":{\"available\":true,\"efr32\":");
		sb_put_json_str(&sb, h->efr32_hw.gps);
		sb_puts(&sb, ",\"start\":");
		sb_put_json_str(&sb, h->efr32_hw.start);
		sb_puts(&sb, ",\"port\":");
		sb_put_json_str(&sb, h->efr32_hw.port);
		sb_puts(&sb, "}");
	} else {
		sb_puts(&sb, ",\"efr32_hw\":{\"available\":false}");
	}
	int have_mesh = read_json_object_file(h->cfg.mesh_state_file, h->mesh_buf, 32768);
	char sdr_json[4608];
	size_t sdr_len = hub_build_sdr_status_json(h, sdr_json, sizeof(sdr_json));

	while (sdr_len > 0 && (sdr_json[sdr_len - 1] == '\n' || sdr_json[sdr_len - 1] == '\r'))
		sdr_json[--sdr_len] = '\0';

	sb_printf(&sb, ",\"network\":%s,\"mesh\":%s,\"sdr\":%s,\"ctld\":{\"enabled\":%s,\"port\":%d},\"requests\":%llu}\n",
		  have_net ? h->aux_buf : "null",
		  have_mesh ? h->mesh_buf : "null",
		  sdr_len > 0 ? sdr_json : "null",
		  h->ctld.enabled ? "true" : "false",
		  h->ctld.enabled ? h->ctld.bound_port : 0,
		  (unsigned long long)h->requests);

	if (sb.truncated)
		return 0;
	return (int)sb.len;
}

/* ---- Optional validated SDR launch override writer ------------------------------------------- */

static int valid_sdr_iface(const char *s)
{
	if (!s || !*s)
		return 1; /* empty clears override */
	size_t n = strlen(s);

	if (n > 15 || !isalnum((unsigned char)s[0]) || strcmp(s, "lo") == 0 || strstr(s, "..") != NULL)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!isalnum(c) && c != '_' && c != '-' && c != '.')
			return 0;
	}
	return 1;
}

static int write_sdr_override(const char *run_dir, const char *body, char *err, size_t err_cap)
{
	int64_t band = -1, rate = -1, lo_hz = -1, piece = -1, link_mbps = -1;
	char packing[16] = "", dst_ip[32] = "", iface[32] = "";
	int have_band = json_get_i64(body, "band", &band);
	int have_rate = json_get_i64(body, "rate", &rate);
	int have_lo = json_get_i64(body, "lo_hz", &lo_hz);
	int have_piece = json_get_i64(body, "piece", &piece);
	int have_pack = json_get_str(body, "packing", packing, sizeof(packing));
	int have_dst = json_get_str(body, "dst_ip", dst_ip, sizeof(dst_ip));
	const char *lm_val = json_find_val(body, "link_mbps");
	int have_link_mbps = 0;

	if (lm_val && *lm_val != 'n') {
		if (!json_get_i64(body, "link_mbps", &link_mbps)) {
			snprintf(err, err_cap, "link_mbps must be integer 0 or 10..100000");
			return -1;
		}
		have_link_mbps = 1;
	}
	const char *if_val = json_find_val(body, "iface");
	int have_iface = 0;

	if (if_val && *if_val != 'n') {
		if (!json_get_str(body, "iface", iface, sizeof(iface))) {
			snprintf(err, err_cap, "iface must be a valid interface name string");
			return -1;
		}
		have_iface = 1;
	}
	char path[PATH_MAX];

	if (snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path))
		return -1;
	if (!have_band && !have_rate && !have_lo && !have_piece && !have_pack && !have_dst &&
	    !have_link_mbps && !have_iface) {
		unlink(path);
		return 0;
	}
	if (have_band && (band < 0 || band > 2)) {
		snprintf(err, err_cap, "band must be 0, 1, or 2");
		return -1;
	}
	if (have_rate && rate != 40 && rate != 80 && rate != 160 && rate != 320) {
		snprintf(err, err_cap, "rate must be 40, 80, 160, or 320");
		return -1;
	}
	if (have_lo) {
		if (lo_hz < 2070000000ll || lo_hz > 8000000000ll ||
		    (lo_hz > 2750000000ll && lo_hz < 4640000000ll)) {
			snprintf(err, err_cap, "lo_hz out of range (2070-2750 or 4640-8000 MHz)");
			return -1;
		}
		if (have_band && band == 0 && lo_hz > 2750000000ll) {
			snprintf(err, err_cap, "band 0 lo_hz must be in 2070-2750 MHz");
			return -1;
		}
		if (have_band && band > 0 && lo_hz < 4640000000ll) {
			snprintf(err, err_cap, "band %lld lo_hz must be in 4640-8000 MHz", (long long)band);
			return -1;
		}
	}
	if (have_piece && piece != 0 && (piece < 256 || piece > 8192)) {
		snprintf(err, err_cap, "piece must be 0 or 256..8192");
		return -1;
	}
	if (have_link_mbps && link_mbps != 0 && (link_mbps < 10 || link_mbps > 100000)) {
		snprintf(err, err_cap, "link_mbps must be 0 or 10..100000");
		return -1;
	}
	if (have_iface && !valid_sdr_iface(iface)) {
		snprintf(err, err_cap, "iface contains invalid characters");
		return -1;
	}
	if (have_pack && strcmp(packing, "auto") && strcmp(packing, "raw") && strcmp(packing, "half") &&
	    strcmp(packing, "full") && strcmp(packing, "split") && strcmp(packing, "16") &&
	    strcmp(packing, "14") && strcmp(packing, "8") && strcmp(packing, "7")) {
		snprintf(err, err_cap, "invalid packing");
		return -1;
	}
	if (have_pack && have_rate) {
		int is_red = !strcmp(packing, "16") || !strcmp(packing, "14") ||
			     !strcmp(packing, "8") || !strcmp(packing, "7");
		if ((!strcmp(packing, "full") || is_red) && rate > 160) {
			snprintf(err, err_cap, "packing %s supports up to 160 Msps", packing);
			return -1;
		}
		if (!strcmp(packing, "split") && rate <= 160) {
			snprintf(err, err_cap, "packing split requires 320 Msps");
			return -1;
		}
	}
	if (have_pack && !strcmp(packing, "split") && have_piece && piece > 0) {
		snprintf(err, err_cap, "packing split requires whole slices (piece=0)");
		return -1;
	}
	if (have_dst) {
		struct in_addr a;

		if (inet_pton(AF_INET, dst_ip, &a) != 1) {
			snprintf(err, err_cap, "dst_ip must be a valid IPv4 address");
			return -1;
		}
	}

	mkdir(run_dir, 0755);
	char buf[768];
	struct sb sb;
	sb_init(&sb, buf, sizeof(buf));
	sb_puts(&sb, "# Generated by w1700k-hubd from validated API options\n");
	if (have_band)
		sb_printf(&sb, "SDR_BAND=%lld\n", (long long)band);
	if (have_rate)
		sb_printf(&sb, "SDR_RATE=%lld\n", (long long)rate);
	if (have_lo)
		sb_printf(&sb, "SDR_LO=%lld\n", (long long)lo_hz);
	else if (have_band)
		sb_puts(&sb, "SDR_LO=\n");
	if (have_pack)
		sb_printf(&sb, "SDR_PACKING=%s\n", packing);
	if (have_dst)
		sb_printf(&sb, "SDR_DST_IP=%s\n", dst_ip);
	if (have_piece) {
		if (piece == 0)
			sb_puts(&sb, "SDR_PIECE=\n");
		else
			sb_printf(&sb, "SDR_PIECE=%lld\n", (long long)piece);
	}
	if (have_link_mbps) {
		if (link_mbps == 0)
			sb_puts(&sb, "SDR_LINK_MBPS=\n");
		else
			sb_printf(&sb, "SDR_LINK_MBPS=%lld\n", (long long)link_mbps);
	}
	if (have_iface) {
		if (!iface[0])
			sb_puts(&sb, "SDR_IFACE=\n");
		else
			sb_printf(&sb, "SDR_IFACE=%s\n", iface);
	}
	if (write_file_atomic(path, sb.buf) != 0) {
		snprintf(err, err_cap, "cannot write override.conf");
		return -1;
	}
	return 0;
}

/* Validate and write TX runtime override.conf (in /run/w1700k-tx/ tmpfs — zero reboot,
 * automatically reverts to safe loopback default on reboot). */
static int write_tx_override(const char *run_dir, const char *body, char *err, size_t err_cap,
			     char *out_mode, size_t mode_cap, int *out_have_mode,
			     int *out_band, int *out_have_band)
{
	char mode[32] = "";
	int64_t band = 0;
	int have_mode = json_get_str(body, "mode", mode, sizeof(mode));
	int have_band = json_get_i64(body, "band", &band);
	char path[PATH_MAX];

	*out_have_mode = have_mode;
	*out_have_band = have_band;
	if (snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path))
		return -1;
	if (!have_mode && !have_band)
		return 0;

	if (have_mode && strcmp(mode, "loopback") != 0 && strcmp(mode, "digital") != 0 &&
	    strcmp(mode, "antenna") != 0) {
		snprintf(err, err_cap, "mode must be loopback, digital, or antenna");
		return -1;
	}
	if (have_band && (band < 0 || band > 2)) {
		snprintf(err, err_cap, "band must be 0, 1, or 2");
		return -1;
	}

	/* Preserve any existing unspecified field in override.conf */
	const char *cur_mode = "loopback";
	int cur_band = 0;
	FILE *rf = fopen(path, "r");

	if (rf) {
		char line[128];

		while (fgets(line, sizeof(line), rf)) {
			if (strncmp(line, "TX_MODE=", 8) == 0) {
				char *v = line + 8;
				size_t n = strcspn(v, "\r\n \t");

				if (n == 8 && strncmp(v, "loopback", 8) == 0)
					cur_mode = "loopback";
				else if (n == 7 && strncmp(v, "digital", 7) == 0)
					cur_mode = "digital";
				else if (n == 7 && strncmp(v, "antenna", 7) == 0)
					cur_mode = "antenna";
			} else if (strncmp(line, "TX_BAND=", 8) == 0) {
				int b = atoi(line + 8);

				if (b >= 0 && b <= 2)
					cur_band = b;
			}
		}
		fclose(rf);
	}
	if (have_mode) {
		if (strcmp(mode, "digital") == 0)
			cur_mode = "digital";
		else if (strcmp(mode, "antenna") == 0)
			cur_mode = "antenna";
		else
			cur_mode = "loopback";
	}
	if (have_band)
		cur_band = (int)band;

	mkdir(run_dir, 0755);
	char buf[256];
	struct sb sb;

	sb_init(&sb, buf, sizeof(buf));
	sb_puts(&sb, "# Generated by w1700k-hubd from validated TX options (tmpfs, no reboot)\n");
	sb_printf(&sb, "TX_MODE=%s\nTX_BAND=%d\n", cur_mode, cur_band);
	if (write_file_atomic(path, sb.buf) != 0) {
		snprintf(err, err_cap, "cannot write override.conf");
		return -1;
	}
	if (out_mode && mode_cap > 0)
		snprintf(out_mode, mode_cap, "%s", cur_mode);
	if (out_band)
		*out_band = cur_band;
	return 0;
}

/* Push live JSON {"cmd":"config",...} to a running w1700k-txd on 127.0.0.1:<ctl_port>.
 * Returns 0 on {"ok":true}, -1 if unreachable or rejected. */
static int tx_ctl_send_live(int ctl_port, const char *mode, int band, char *resp, size_t rcap)
{
	if (ctl_port <= 0 || ctl_port > 65535)
		return -1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)ctl_port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int r = connect(fd, (const struct sockaddr *)&sa, sizeof(sa));

	if (r < 0 && errno == EINPROGRESS) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };

		r = poll(&pfd, 1, 1000);
		if (r > 0) {
			int so_err = 0;
			socklen_t slen = sizeof(so_err);

			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0)
				r = -1;
			else
				r = 0;
		} else {
			r = -1;
		}
	}
	if (r != 0) {
		close(fd);
		return -1;
	}

	char msg[160];
	int mlen = snprintf(msg, sizeof(msg), "{\"cmd\":\"config\",\"mode\":\"%s\",\"band\":%d}\n", mode, band);

	if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) {
		close(fd);
		return -1;
	}
	size_t sent = 0;

	while (sent < (size_t)mlen) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };

		if (poll(&pfd, 1, 1000) <= 0) {
			close(fd);
			return -1;
		}
		ssize_t n = send(fd, msg + sent, (size_t)mlen - sent, MSG_NOSIGNAL);

		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		sent += (size_t)n;
	}

	size_t got = 0;

	if (resp && rcap > 0)
		resp[0] = '\0';
	while (got + 1 < rcap) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };

		if (poll(&pfd, 1, 1500) <= 0)
			break;
		ssize_t n = recv(fd, resp + got, rcap - 1 - got, 0);

		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			break;
		}
		got += (size_t)n;
		resp[got] = '\0';
		if (strchr(resp, '\n'))
			break;
	}
	close(fd);
	return (resp && strstr(resp, "\"ok\":true")) ? 0 : -1;
}

/* ---- HTTP/1.1 server ------------------------------------------------------------------------- */

static void listen_on(struct hub_server *h)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1;

	if (fd < 0)
		return;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (const struct sockaddr *)&h->addr, sizeof(h->addr)) || listen(fd, 16)) {
		close(fd);
		return;
	}
	struct sockaddr_in bound;
	socklen_t blen = sizeof(bound);

	if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0)
		h->bound_port = (int)ntohs(bound.sin_port);
	h->listener = fd;
	write_hub_status(h);
	if (h->cfg.port_file) {
		char pbuf[32];

		snprintf(pbuf, sizeof(pbuf), "%d\n", h->bound_port);
		write_file_atomic(h->cfg.port_file, pbuf);
	}
}

/* Parse Content-Length strictly: reject duplicates and Transfer-Encoding: chunked. */
static int parse_headers(const char *req, const char *hdr_end, size_t *out_len)
{
	*out_len = 0;
	int seen_cl = 0;
	const char *line = strstr(req, "\r\n");

	while (line && line < hdr_end) {
		line += 2;
		if (line >= hdr_end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		size_t llen = (size_t)(eol - line);

		if (llen >= 18 && strncasecmp(line, "Transfer-Encoding:", 18) == 0)
			return -2;	/* chunked / transfer-encoding not supported */
		if (llen >= 15 && strncasecmp(line, "Content-Length:", 15) == 0) {
			if (seen_cl)
				return -1;	/* duplicate Content-Length */
			const char *v = line + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= eol || !isdigit((unsigned char)*v))
				return -1;
			size_t val = 0;

			while (v < eol && isdigit((unsigned char)*v)) {
				if (val <= REQ_TDOA_MAX)
					val = val * 10u + (size_t)(*v - '0');
				v++;
			}
			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v != eol)
				return -1;
			*out_len = val;
			seen_cl = 1;
		}
		line = eol;
	}
	return 0;
}

static int find_svc_idx(const struct hub_server *h, const char *id)
{
	if (!h || !id || !id[0])
		return -1;
	for (int i = 0; i < NUM_SERVICES; i++) {
		if (strcmp(id, h->cfg.svcs[i].id) == 0)
			return i;
	}
	return -1;
}

static int svc_is_radio_owner(int idx)
{
	if (idx < 0 || idx >= NUM_SERVICES)
		return 0;
	return idx != SVC_SIGWATCH && idx != SVC_GPSVIEW && idx != SVC_ESB_VIDEO && idx != SVC_WFB && idx != SVC_TAP;
}

static void hub_patrol_manual_override(struct hub_server *h, const char *svc, const char *action)
{
	if (!h || h->patrol.state == PATROL_IDLE)
		return;
	char detail[96];

	snprintf(detail, sizeof(detail), "manual action: %s %s",
		 svc ? svc : "?", action ? action : "?");
	patrol_stop(&h->patrol, now_ms(), PATROL_REASON_MANUAL_STOP, detail);
	memset(&h->patrol_plan, 0, sizeof(h->patrol_plan));
}

static void handle_action(struct hub_server *h, int cidx, const char *body)
{
	struct http_client *c = &h->clients[cidx];
	char svc[32] = "", action[32] = "";

	if (h->job.active) {
		/* If a patrol transition is currently in flight and the operator targets a radio service,
		 * immediately cancel Patrol Mode so the operator's retry never fights Patrol. */
		if (h->job.is_patrol && json_get_str(body, "service", svc, sizeof(svc)) &&
		    json_get_str(body, "action", action, sizeof(action))) {
			int ridx = find_svc_idx(h, svc);

			if (strcmp(svc, "all") == 0 || svc_is_radio_owner(ridx))
				hub_patrol_manual_override(h, svc, action);
		}
		const char *err = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (!json_get_str(body, "service", svc, sizeof(svc)) ||
	    !json_get_str(body, "action", action, sizeof(action))) {
		const char *err = "{\"ok\":false,\"error\":\"expected JSON with service and action\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (strcmp(svc, "gps") == 0) {
		int is_on = (strcmp(action, "on") == 0);
		int is_off = (strcmp(action, "off") == 0);
		int keep = 0;

		if (!is_on && !is_off) {
			const char *err = "{\"ok\":false,\"error\":\"action must be on or off for service=gps\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		json_get_bool(body, "keep", &keep);
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_gps = 1;
		h->job.cmd = is_on ? "on" : "off";
		h->job.arg2 = keep ? "--keep" : NULL;
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return;
	}
	if (strcmp(svc, "efr32") == 0) {
		int is_on = (strcmp(action, "on") == 0);
		int is_off = (strcmp(action, "off") == 0);
		int keep = 0;

		if (!is_on && !is_off) {
			const char *err = "{\"ok\":false,\"error\":\"action must be on or off for service=efr32\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		json_get_bool(body, "keep", &keep);
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_efr32 = 1;
		h->job.cmd = is_on ? "on" : "off";
		h->job.arg2 = keep ? "--keep" : NULL;
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return;
	}

	int is_start = (strcmp(action, "start") == 0);
	int is_stop = (strcmp(action, "stop") == 0);
	int is_config = (strcmp(action, "config") == 0);

	if (!is_start && !is_stop && !(is_config && strcmp(svc, "tx") == 0)) {
		const char *err = "{\"ok\":false,\"error\":\"action must be start or stop\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	if (strcmp(svc, "all") == 0) {
		if (!is_stop) {
			const char *err = "{\"ok\":false,\"error\":\"only action=stop is valid for service=all\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		int force_all = 0, takeover_all = 0;

		json_get_bool(body, "force", &force_all);
		json_get_bool(body, "takeover", &takeover_all);
		{
			struct sdr_tier_paths tp;
			struct sdr_conflict_info cinfo;

			hub_fill_sdr_tier_paths(h, &tp);
			if (sdr_lease_check_conflict(&tp.state_paths, NULL, "webui",
						     force_all || takeover_all, &cinfo) == -EADDRINUSE) {
				char resp[512];
				struct sb sb;

				sb_init(&sb, resp, sizeof(resp));
				sb_puts(&sb, "{\"ok\":false,\"conflict\":true,\"owner\":");
				sb_put_json_str(&sb, cinfo.owner);
				sb_puts(&sb, ",\"tier\":");
				sb_put_json_str(&sb, cinfo.tier);
				sb_puts(&sb, ",\"daemon\":");
				sb_put_json_str(&sb, cinfo.daemon);
				sb_puts(&sb, ",\"error\":");
				sb_put_json_str(&sb, cinfo.error);
				sb_puts(&sb, "}\n");
				set_response(c, 409, "Conflict", "application/json", (const uint8_t *)sb.buf, sb.len);
				return;
			}
		}
		hub_patrol_manual_override(h, "all", "stop");
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_all = 1;
		h->job.clear_sdr_lease = 1;
		h->job.need_radio_reset = 1;
		h->job.svc_idx = 0;
		h->job.cmd = "stop";
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return;
	}

	int idx = -1;

	for (int i = 0; i < NUM_SERVICES; i++) {
		if (strcmp(svc, h->cfg.svcs[i].id) == 0) {
			idx = i;
			break;
		}
	}
	if (idx < 0) {
		const char *err = "{\"ok\":false,\"error\":\"unknown service (expected sniffer, sigwatch, gpsview, spectrum, radar, elrs, esb, esb-video, droneid, ddc, soapyremote, fpv, wfb, auracast, tap, ism, sdr, tx, or all)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (idx == SVC_SOAPYREMOTE && (!h->cfg.svcs[SVC_SOAPYREMOTE].script || access(h->cfg.svcs[SVC_SOAPYREMOTE].script, X_OK) != 0)) {
		const char *err = "{\"ok\":false,\"error\":\"soapyremote service is not installed (select package soapyremote)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (idx == SVC_TX && (!h->cfg.svcs[SVC_TX].script || access(h->cfg.svcs[SVC_TX].script, X_OK) != 0)) {
		const char *err = "{\"ok\":false,\"error\":\"tx service is not installed (build with --with-tx)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (idx == SVC_WFB && (!h->cfg.svcs[SVC_WFB].script || access(h->cfg.svcs[SVC_WFB].script, X_OK) != 0)) {
		const char *err = "{\"ok\":false,\"error\":\"wfb service is not installed (select profile fpv/full or package wfb)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (idx == SVC_AURACAST && (!h->cfg.svcs[SVC_AURACAST].script || access(h->cfg.svcs[SVC_AURACAST].script, X_OK) != 0)) {
		const char *err = "{\"ok\":false,\"error\":\"auracast service is not installed (select profile audio/full or package auracast)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (idx == SVC_TAP && (!h->cfg.svcs[SVC_TAP].script || access(h->cfg.svcs[SVC_TAP].script, X_OK) != 0)) {
		const char *err = "{\"ok\":false,\"error\":\"tap service is not installed (select profile netops/full or package tap)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (idx == SVC_ISM && (!h->cfg.svcs[SVC_ISM].script || access(h->cfg.svcs[SVC_ISM].script, X_OK) != 0)) {
		const char *err = "{\"ok\":false,\"error\":\"ism service is not installed (select profile ism-esb/full or package ism)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	if (idx == SVC_SDR && is_start) {
		char oerr[128] = "";

		if (write_sdr_override(h->cfg.svcs[SVC_SDR].run_dir, body, oerr, sizeof(oerr)) != 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, oerr[0] ? oerr : "invalid SDR options");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
	}

	if (idx == SVC_TX && (is_start || is_config)) {
		char oerr[128] = "", tx_mode[32] = "loopback";
		int tx_band = 0, have_mode = 0, have_band = 0;

		if (write_tx_override(h->cfg.svcs[SVC_TX].run_dir, body, oerr, sizeof(oerr),
				      tx_mode, sizeof(tx_mode), &have_mode, &tx_band, &have_band) != 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, oerr[0] ? oerr : "invalid TX options");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
		if (is_config) {
			if (!have_mode && !have_band) {
				const char *err = "{\"ok\":false,\"error\":\"tx config requires mode and/or band\"}\n";

				set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
				return;
			}
			char ctl_resp[256] = "";
			int live = (tx_ctl_send_live(h->cfg.svcs[SVC_TX].spa_port, tx_mode, tx_band,
						     ctl_resp, sizeof(ctl_resp)) == 0);
			char resp[320];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":true,\"service\":\"tx\",\"action\":\"config\",\"live\":");
			sb_puts(&sb, live ? "true" : "false");
			sb_puts(&sb, ",\"mode\":");
			sb_put_json_str(&sb, tx_mode);
			sb_printf(&sb, ",\"band\":%d}\n", tx_band);
			set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
	}

	int defer_clear_sdr = 0;
	char defer_clear_tier[24] = "";

	if (svc_is_radio_owner(idx)) {
		int force_act = 0, takeover_act = 0;

		json_get_bool(body, "force", &force_act);
		json_get_bool(body, "takeover", &takeover_act);
		struct sdr_tier_paths tp;
		struct sdr_conflict_info cinfo;

		hub_fill_sdr_tier_paths(h, &tp);
		if (sdr_lease_check_conflict(&tp.state_paths, NULL, "webui",
					     force_act || takeover_act, &cinfo) == -EADDRINUSE) {
			char resp[512];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"conflict\":true,\"owner\":");
			sb_put_json_str(&sb, cinfo.owner);
			sb_puts(&sb, ",\"tier\":");
			sb_put_json_str(&sb, cinfo.tier);
			sb_puts(&sb, ",\"daemon\":");
			sb_put_json_str(&sb, cinfo.daemon);
			sb_puts(&sb, ",\"error\":");
			sb_put_json_str(&sb, cinfo.error);
			sb_puts(&sb, "}\n");
			set_response(c, 409, "Conflict", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
		if (idx == SVC_DDC || idx == SVC_SOAPYREMOTE || idx == SVC_SDR) {
			const char *tier_id = (idx == SVC_DDC) ? "libiio"
					    : (idx == SVC_SOAPYREMOTE) ? "soapyremote" : "wideband";

			if (is_start) {
				struct sdr_live_state planned;

				sdr_state_init_idle(&planned);
				(void)sdr_lease_commit_starting(&tp.state_paths, tier_id, "webui", "webui", &planned);
			} else if (is_stop) {
				defer_clear_sdr = 1;
				snprintf(defer_clear_tier, sizeof(defer_clear_tier), "%.23s", tier_id);
			}
		} else if (is_start) {
			defer_clear_sdr = 1;
		}
		hub_patrol_manual_override(h, svc, action);
	}

	int want_reset = 0;

	if (is_stop && svc_is_radio_owner(idx)) {
		const char *chk[2] = { h->cfg.svcs[idx].daemon, "mt7996-stream" };
		int crun[2] = { 0, 0 };
		int nchk = (idx == SVC_SDR) ? 2 : 1;

		scan_running_procs(chk, nchk, crun);
		if (crun[0] || (nchk == 2 && crun[1]))
			want_reset = 1;
	}

	memset(&h->job, 0, sizeof(h->job));
	h->job.clear_sdr_lease = defer_clear_sdr;
	if (defer_clear_tier[0])
		snprintf(h->job.sdr_tier, sizeof(h->job.sdr_tier), "%.23s", defer_clear_tier);
	h->job.active = 1;
	h->job.client_idx = cidx;
	h->job.is_all = 0;
	h->job.need_radio_reset = want_reset;
	h->job.svc_idx = idx;
	h->job.cmd = is_start ? "start" : "stop";
	h->job.pid = -1;
	h->job.pipe_fd = -1;
	c->mode = CLI_WAIT_ACTION;
	c->mode_start_ms = now_ms();
	job_spawn_step(h);
}

/* ---- Non-blocking single-origin reverse proxy (/svc/<id>/, /peer/<id>/, /api/mesh/) ---------- */

static int start_proxy(struct hub_server *h, struct http_client *c,
		       const char *method, const struct hub_proxy_target *tgt,
		       const char *hdr_end)
{
	if (strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0 &&
	    strcmp(method, "DELETE") != 0 && strcmp(method, "HEAD") != 0 &&
	    strcmp(method, "OPTIONS") != 0) {
		const char *err = "{\"error\":\"method not allowed\"}\n";

		set_response(c, 405, "Method Not Allowed", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 0;
	}
	const char *rbuf = c->req_dyn ? c->req_dyn : c->req;
	size_t orig_hdr_len = (size_t)(hdr_end - rbuf);
	const char *body = hdr_end + 4;
	size_t tx_len = 0;
	uint8_t *tx = hub_proxy_build_request(method, tgt, rbuf, orig_hdr_len,
					      body, c->body_len, &tx_len);

	if (!tx) {
		const char *err = "{\"error\":\"invalid proxy request headers\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 0;
	}
	uint8_t *dn = malloc(HUB_PROXY_BUF_SIZE);

	if (!dn) {
		free(tx);
		const char *err = "{\"error\":\"out of memory\"}\n";

		set_response(c, 503, "Service Unavailable", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 0;
	}

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		free(tx);
		free(dn);
		const char *err = "{\"error\":\"upstream socket failed\"}\n";

		set_response(c, 502, "Bad Gateway", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 0;
	}
	int one = 1;

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(tgt->dst_port);
	sa.sin_addr.s_addr = tgt->dst_ip_be;

	int r = connect(fd, (const struct sockaddr *)&sa, sizeof(sa));

	if (r != 0 && errno != EINPROGRESS) {
		close(fd);
		free(tx);
		free(dn);
		const char *err = "{\"error\":\"upstream unreachable\"}\n";

		set_response(c, 502, "Bad Gateway", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 0;
	}
	(void)h;
	c->up_fd = fd;
	c->up_tx = tx;
	c->up_tx_len = tx_len;
	c->up_tx_sent = 0;
	c->dn_buf = dn;
	c->dn_len = 0;
	c->dn_sent = 0;
	c->up_eof = 0;
	c->up_is_ws = (strcmp(method, "GET") == 0) && hub_proxy_is_ws_upgrade(rbuf, orig_hdr_len);
	c->ws_up_len = 0;
	c->ws_up_sent = 0;
	c->mode = (r == 0) ? CLI_PROXY_STREAM : CLI_PROXY_CONNECT;
	c->mode_start_ms = now_ms();
	c->last_io_ms = c->mode_start_ms;
	return 1;
}

static int try_handle_proxy(struct hub_server *h, int cidx, const char *method,
			    const char *raw_target, const char *hdr_end)
{
	struct http_client *c = &h->clients[cidx];

	if (strncmp(raw_target, "/svc/", 5) != 0 &&
	    strncmp(raw_target, "/peer/", 6) != 0 &&
	    strncmp(raw_target, "/node/", 6) != 0 &&
	    strncmp(raw_target, "/api/mesh/", 10) != 0)
		return 0;

	if (!hub_proxy_path_safe(raw_target)) {
		const char *err = "{\"error\":\"invalid proxy path\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}

	const char *q = strchr(raw_target, '?');
	char path_only[512];
	size_t plen = q ? (size_t)(q - raw_target) : strlen(raw_target);

	if (plen >= sizeof(path_only)) {
		const char *err = "{\"error\":\"proxy path too long\"}\n";

		set_response(c, 414, "URI Too Long", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}
	memcpy(path_only, raw_target, plen);
	path_only[plen] = '\0';
	const char *query = q ? q : "";

	/* 1) Local mesh API proxy: /api/mesh/<subpath> -> 127.0.0.1:<mesh_port>/api/<subpath> */
	if (strncmp(path_only, "/api/mesh/", 10) == 0) {
		const char *sub = path_only + 10;

		if (!hub_proxy_mesh_subpath_valid(sub) || h->cfg.mesh_port <= 0) {
			const char *err = "{\"error\":\"unknown mesh endpoint\"}\n";

			set_response(c, 404, "Not Found", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		struct hub_proxy_target tgt;
		struct in_addr ma;

		memset(&tgt, 0, sizeof(tgt));
		if (inet_pton(AF_INET, h->cfg.mesh_host, &ma) != 1)
			ma.s_addr = htonl(INADDR_LOOPBACK);
		tgt.dst_ip_be = ma.s_addr;
		snprintf(tgt.dst_ip_str, sizeof(tgt.dst_ip_str), "%s", h->cfg.mesh_host);
		tgt.dst_port = (uint16_t)h->cfg.mesh_port;
		if (snprintf(tgt.upstream_path, sizeof(tgt.upstream_path), "/api/%s%s", sub, query) >=
		    (int)sizeof(tgt.upstream_path)) {
			const char *err = "{\"error\":\"proxy path too long\"}\n";

			set_response(c, 414, "URI Too Long", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		snprintf(tgt.prefix, sizeof(tgt.prefix), "/api/mesh");
		start_proxy(h, c, method, &tgt, hdr_end);
		return 1;
	}

	/* 2) Local SPA reverse proxy: /svc/<id>/... -> 127.0.0.1:<spa_port>/... */
	if (strncmp(path_only, "/svc/", 5) == 0) {
		const char *p = path_only + 5;
		const char *slash = strchr(p, '/');
		char svc_id[32];
		size_t idlen = slash ? (size_t)(slash - p) : strlen(p);

		if (idlen == 0 || idlen >= sizeof(svc_id)) {
			const char *err = "{\"error\":\"unknown service\"}\n";

			set_response(c, 404, "Not Found", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		memcpy(svc_id, p, idlen);
		svc_id[idlen] = '\0';

		int spa_port = 0;

		for (int i = 0; i < NUM_SERVICES; i++) {
			if (i == SVC_TX)
				continue; /* tx uses raw JSON TCP, not HTTP */
			if (strcmp(svc_id, h->cfg.svcs[i].id) == 0 && h->cfg.svcs[i].spa_port > 0) {
				spa_port = h->cfg.svcs[i].spa_port;
				break;
			}
		}
		if (spa_port <= 0) {
			const char *err = "{\"error\":\"service has no HTTP SPA\"}\n";

			set_response(c, 404, "Not Found", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		if (!slash) {
			/* Redirect validated /svc/<id> -> /svc/<id>/ (preserving X-Forwarded-Prefix for /peer/<node_id>/svc/<id>) */
			char loc[128];
			const char *rbuf = c->req_dyn ? c->req_dyn : c->req;
			char xfp[48] = "";
			const char *xf = strcasestr(rbuf, "\r\nX-Forwarded-Prefix:");

			if (xf && xf < hdr_end) {
				const char *v = xf + 21;

				while (v < hdr_end && (*v == ' ' || *v == '\t'))
					v++;
				const char *eol = strstr(v, "\r\n");

				if (eol && eol <= hdr_end) {
					size_t vlen = (size_t)(eol - v);

					while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t' || v[vlen - 1] == '/'))
						vlen--;
					if (vlen > 0 && vlen < sizeof(xfp) &&
					    (strncmp(v, "/peer/", 6) == 0 || strncmp(v, "/node/", 6) == 0)) {
						memcpy(xfp, v, vlen);
						xfp[vlen] = '\0';
						if (!hub_proxy_path_safe(xfp))
							xfp[0] = '\0';
					}
				}
			}
			snprintf(loc, sizeof(loc), "%s/svc/%.24s/", xfp, svc_id);
			set_redirect(c, loc);
			return 1;
		}
		struct hub_proxy_target tgt;

		memset(&tgt, 0, sizeof(tgt));
		tgt.dst_ip_be = htonl(INADDR_LOOPBACK);
		snprintf(tgt.dst_ip_str, sizeof(tgt.dst_ip_str), "127.0.0.1");
		tgt.dst_port = (uint16_t)spa_port;
		if (snprintf(tgt.upstream_path, sizeof(tgt.upstream_path), "%s%s", slash, query) >=
		    (int)sizeof(tgt.upstream_path)) {
			const char *err = "{\"error\":\"proxy path too long\"}\n";

			set_response(c, 414, "URI Too Long", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		snprintf(tgt.prefix, sizeof(tgt.prefix), "/svc/%s", svc_id);
		start_proxy(h, c, method, &tgt, hdr_end);
		return 1;
	}

	/* 3) SSRF-safe Fleet Peer proxy: /peer/<node_id>/... or /node/<node_id>/... */
	const char *base_pfx = (strncmp(path_only, "/peer/", 6) == 0) ? "/peer" : "/node";
	const char *p = path_only + 6;
	const char *slash = strchr(p, '/');

	if (!slash) {
		if (!hub_proxy_node_id_valid(p)) {
			const char *err = "{\"error\":\"invalid node_id\"}\n";

			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		char loc[64];

		snprintf(loc, sizeof(loc), "%.8s/%.16s/", base_pfx, p);
		set_redirect(c, loc);
		return 1;
	}
	char node_id[16];
	size_t idlen = (size_t)(slash - p);

	if (idlen == 0 || idlen >= sizeof(node_id)) {
		const char *err = "{\"error\":\"invalid node_id\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}
	memcpy(node_id, p, idlen);
	node_id[idlen] = '\0';
	if (!hub_proxy_node_id_valid(node_id)) {
		const char *err = "{\"error\":\"invalid node_id\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}

	/* Anti-recursion: block nested /peer/ or /node/ proxying */
	if (strncmp(slash, "/peer/", 6) == 0 || strcmp(slash, "/peer") == 0 ||
	    strncmp(slash, "/node/", 6) == 0 || strcmp(slash, "/node") == 0) {
		const char *err = "{\"error\":\"nested peer proxying is forbidden\"}\n";

		set_response(c, 403, "Forbidden", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}

	/* Strictly resolve node_id against paired+online peers in w1700k-meshd state.json */
	struct hub_peer_entry peer;
	int allow_lb = (h->cfg.listen && strncmp(h->cfg.listen, "127.", 4) == 0);

	if (!read_json_object_file(h->cfg.mesh_state_file, h->mesh_buf, 32768) ||
	    hub_mesh_lookup_peer_ex(h->mesh_buf, node_id, &peer, allow_lb) != 0) {
		const char *err = "{\"error\":\"peer not paired or not online\"}\n";

		set_response(c, 403, "Forbidden", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}

	struct hub_proxy_target tgt;

	memset(&tgt, 0, sizeof(tgt));
	tgt.dst_ip_be = peer.ip_be;
	snprintf(tgt.dst_ip_str, sizeof(tgt.dst_ip_str), "%s", peer.ip_str);
	tgt.dst_port = peer.http_port;
	if (snprintf(tgt.upstream_path, sizeof(tgt.upstream_path), "%s%s", slash, query) >=
	    (int)sizeof(tgt.upstream_path)) {
		const char *err = "{\"error\":\"proxy path too long\"}\n";

		set_response(c, 414, "URI Too Long", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}
	snprintf(tgt.prefix, sizeof(tgt.prefix), "%s/%s", base_pfx, node_id);
	start_proxy(h, c, method, &tgt, hdr_end);
	return 1;
}

/* ---- On-unit /work/captures/ RAM burst recorder HTTP handlers -------------------------------- */

static const char *http_status_reason(int code)
{
	switch (code) {
	case 200: return "OK";
	case 400: return "Bad Request";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 409: return "Conflict";
	case 502: return "Bad Gateway";
	case 507: return "Insufficient Storage";
	default:  return "Internal Server Error";
	}
}

static void handle_captures_start(struct hub_server *h, struct http_client *c, const char *body)
{
	if (json_find_val(body, "host") || json_find_val(body, "url") || json_find_val(body, "port")) {
		const char *err = "{\"ok\":false,\"error\":\"custom host/url/port is forbidden (strict local source allowlist)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	char source[32] = "";
	char label[64] = "";
	int64_t duration_v = -1;
	int64_t max_mb_v = -1;
	int want_sigmf = 1;

	if (!json_get_str(body, "source", source, sizeof(source))) {
		const char *err = "{\"ok\":false,\"error\":\"expected JSON with source (sniffer, esb, or gps_rtcm)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (json_find_val(body, "duration_s")) {
		if (!json_get_i64(body, "duration_s", &duration_v) ||
		    duration_v < 1 || duration_v > HUB_CAP_MAX_DURATION_S) {
			const char *err = "{\"ok\":false,\"error\":\"duration_s must be an integer (1..300)\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
	}
	if (json_find_val(body, "max_mb")) {
		if (!json_get_i64(body, "max_mb", &max_mb_v) ||
		    max_mb_v < 1 || max_mb_v > HUB_CAP_MAX_PER_CAPTURE_MB) {
			const char *err = "{\"ok\":false,\"error\":\"max_mb must be an integer (1..256)\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
	}
	if (json_find_val(body, "label") && !json_get_str(body, "label", label, sizeof(label))) {
		const char *err = "{\"ok\":false,\"error\":\"label must be a string matching [A-Za-z0-9_-]{1,32}\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (json_find_val(body, "sigmf_meta") && !json_get_bool(body, "sigmf_meta", &want_sigmf)) {
		const char *err = "{\"ok\":false,\"error\":\"sigmf_meta must be a boolean\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	char cerr[160] = "";
	int code = hub_cap_start(&h->captures, source, (int)duration_v, (int)max_mb_v,
				 label, want_sigmf, now_ms(), cerr, sizeof(cerr));
	char resp[512];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	if (code == 200) {
		sb_puts(&sb, "{\"ok\":true,\"active\":true,\"source\":");
		sb_put_json_str(&sb, h->captures.source);
		sb_puts(&sb, ",\"filename\":");
		sb_put_json_str(&sb, h->captures.filename);
		sb_printf(&sb, ",\"duration_s\":%d,\"max_bytes\":%llu}\n",
			  h->captures.duration_s, (unsigned long long)h->captures.max_bytes);
	} else {
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, cerr[0] ? cerr : "capture start failed");
		sb_puts(&sb, "}\n");
	}
	set_response(c, code, http_status_reason(code), "application/json",
		     (const uint8_t *)sb.buf, sb.len);
}

static void handle_captures_stop(struct hub_server *h, struct http_client *c)
{
	int stopped = hub_cap_stop(&h->captures, "stopped", now_ms());
	char resp[512];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	sb_printf(&sb, "{\"ok\":true,\"stopped\":%s,\"filename\":", stopped ? "true" : "false");
	sb_put_json_str(&sb, h->captures.last_filename);
	sb_printf(&sb, ",\"bytes\":%llu,\"sigmf_meta\":",
		  (unsigned long long)h->captures.last_bytes);
	sb_put_json_str(&sb, h->captures.last_meta);
	sb_puts(&sb, "}\n");
	set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
}

static void handle_captures_download(struct hub_server *h, struct http_client *c,
				     const char *filename, int is_head)
{
	uint64_t fsize = 0;
	int fd = hub_cap_open_download(&h->captures, filename, &fsize);

	if (fd < 0) {
		int code = -fd;
		const char *msg = (code == 400) ? "{\"error\":\"invalid capture filename\"}\n"
				: (code == 403) ? "{\"error\":\"forbidden capture file\"}\n"
						: "{\"error\":\"capture file not found\"}\n";

		set_response(c, code, http_status_reason(code), "application/json",
			     (const uint8_t *)msg, strlen(msg));
		return;
	}

	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 200 OK\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %llu\r\n"
			    "Content-Disposition: attachment; filename=\"%s\"\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Cache-Control: no-cache\r\n"
			    "Access-Control-Allow-Origin: *\r\n"
			    "Connection: close\r\n\r\n",
			    hub_cap_content_type(filename),
			    (unsigned long long)fsize,
			    filename);

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
		close(fd);
		const char *err = "{\"error\":\"header overflow\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json",
			     (const uint8_t *)err, strlen(err));
		return;
	}
	uint8_t *hbuf = malloc((size_t)hlen);
	uint8_t *dbuf = is_head ? NULL : malloc(HUB_PROXY_BUF_SIZE);

	if (!hbuf || (!is_head && !dbuf)) {
		free(hbuf);
		free(dbuf);
		close(fd);
		const char *err = "{\"error\":\"out of memory\"}\n";

		set_response(c, 503, "Service Unavailable", "application/json",
			     (const uint8_t *)err, strlen(err));
		return;
	}
	memcpy(hbuf, hdr, (size_t)hlen);
	free(c->resp_heap);
	free(c->dn_buf);
	c->resp_heap = hbuf;
	c->resp_ptr = hbuf;
	c->resp_len = (size_t)hlen;
	c->resp_sent = 0;
	if (is_head) {
		close(fd);
		c->file_fd = -1;
		c->file_rem = 0;
		c->dn_buf = NULL;
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}
	c->dn_buf = dbuf;
	c->dn_len = 0;
	c->dn_sent = 0;
	c->file_fd = fd;
	c->file_rem = fsize;
	c->mode = CLI_FILE_STREAM;
	c->mode_start_ms = now_ms();
	c->last_io_ms = c->mode_start_ms;
}

static void handle_captures_delete(struct hub_server *h, struct http_client *c, const char *filename)
{
	char cerr[160] = "";
	int code = hub_cap_delete_file(&h->captures, filename, cerr, sizeof(cerr));
	char resp[320];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	if (code == 200) {
		sb_puts(&sb, "{\"ok\":true,\"deleted\":");
		sb_put_json_str(&sb, filename);
		sb_puts(&sb, "}\n");
	} else {
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, cerr[0] ? cerr : "delete failed");
		sb_puts(&sb, "}\n");
	}
	set_response(c, code, http_status_reason(code), "application/json",
		     (const uint8_t *)sb.buf, sb.len);
}

static int try_handle_captures(struct hub_server *h, struct http_client *c,
			       const char *method, const char *path, const char *body)
{
	if (strcmp(path, "/api/captures") == 0) {
		if (strcmp(method, "GET") != 0) {
			const char *err = "{\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		size_t blen = h->resp_buf ? hub_cap_build_list_json(&h->captures, now_ms(),
								    h->resp_buf, RESP_BUF_MAX) : 0;

		if (blen > 0) {
			set_response(c, 200, "OK", "application/json",
				     (const uint8_t *)h->resp_buf, blen);
		} else {
			const char *err = "{\"error\":\"captures payload overflow\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)err, strlen(err));
		}
		return 1;
	}
	if (strcmp(path, "/api/captures/start") == 0) {
		if (strcmp(method, "POST") != 0) {
			const char *err = "{\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		handle_captures_start(h, c, body);
		return 1;
	}
	if (strcmp(path, "/api/captures/stop") == 0) {
		if (strcmp(method, "POST") != 0) {
			const char *err = "{\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		handle_captures_stop(h, c);
		return 1;
	}
	if (strncmp(path, "/api/captures/", 14) == 0) {
		const char *filename = path + 14;

		if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
			handle_captures_download(h, c, filename, strcmp(method, "HEAD") == 0);
			return 1;
		}
		if (strcmp(method, "DELETE") == 0) {
			handle_captures_delete(h, c, filename);
			return 1;
		}
		const char *err = "{\"error\":\"method not allowed\"}\n";

		set_response(c, 405, "Method Not Allowed", "application/json",
			     (const uint8_t *)err, strlen(err));
		return 1;
	}
	return 0;
}

/* ---- Single-Radio Patrol Mode scheduler wiring & REST API (T1-08) ---------------------------- */

static int hub_patrol_is_installed(const char *svc_id, void *ctx)
{
	const struct hub_server *h = (const struct hub_server *)ctx;
	int idx = find_svc_idx(h, svc_id);

	if (idx < 0 || !h->cfg.svcs[idx].script)
		return 0;
	return access(h->cfg.svcs[idx].script, X_OK) == 0 ? 1 : 0;
}

static void hub_patrol_queue_plan(struct hub_server *h, const struct patrol_step_plan *plan)
{
	if (!plan || plan->count <= 0) {
		memset(&h->patrol_plan, 0, sizeof(h->patrol_plan));
		return;
	}
	h->patrol_plan = *plan;
	h->patrol_plan.cur = 0;
	h->patrol_primary_ok = 1;
	h->patrol_primary_err[0] = '\0';
}

static void hub_patrol_spawn_next(struct hub_server *h)
{
	while (!h->job.active && h->patrol_plan.cur < h->patrol_plan.count) {
		const struct patrol_plan_step *step = &h->patrol_plan.steps[h->patrol_plan.cur];
		int idx = find_svc_idx(h, step->service);

		if (idx < 0) {
			if (step->is_primary) {
				h->patrol_primary_ok = 0;
				snprintf(h->patrol_primary_err, sizeof(h->patrol_primary_err),
					 "unknown service %s", step->service);
			}
			h->patrol_plan.cur++;
			continue;
		}
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = -1;
		h->job.is_patrol = 1;
		h->job.svc_idx = idx;
		h->job.cmd = (strcmp(step->cmd, "stop") == 0) ? "stop" : "start";
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		job_spawn_step(h);
		return;
	}
	if (!h->job.active && h->patrol_plan.count > 0 && h->patrol_plan.cur >= h->patrol_plan.count) {
		struct patrol_step_plan retry;

		memset(&h->patrol_plan, 0, sizeof(h->patrol_plan));
		if (patrol_on_transition_done(&h->patrol, now_ms(), h->patrol_primary_ok,
					      h->patrol_primary_err, &retry))
			hub_patrol_queue_plan(h, &retry);
	}
}

static void hub_patrol_on_job_done(struct hub_server *h, int rc, const char *err_text)
{
	if (h->patrol.state != PATROL_TRANSITIONING || h->patrol_plan.count <= 0 ||
	    h->patrol_plan.cur >= h->patrol_plan.count) {
		memset(&h->patrol_plan, 0, sizeof(h->patrol_plan));
		return;
	}
	const struct patrol_plan_step *step = &h->patrol_plan.steps[h->patrol_plan.cur];

	if (rc != 0) {
		if (step->is_primary) {
			h->patrol_primary_ok = 0;
			snprintf(h->patrol_primary_err, sizeof(h->patrol_primary_err), "%.127s",
				 (err_text && err_text[0]) ? err_text : "start failed");
		} else {
			char msg[96];

			snprintf(msg, sizeof(msg), "%s %s failed (rc=%d)", step->service, step->cmd, rc);
			patrol_record_event(&h->patrol, now_ms(), h->patrol.slot_idx,
					    step->service, PATROL_REASON_ERROR, msg);
		}
	}
	h->patrol_plan.cur++;
	if (h->patrol_plan.cur >= h->patrol_plan.count) {
		struct patrol_step_plan retry;

		memset(&h->patrol_plan, 0, sizeof(h->patrol_plan));
		if (patrol_on_transition_done(&h->patrol, now_ms(), h->patrol_primary_ok,
					      h->patrol_primary_err, &retry))
			hub_patrol_queue_plan(h, &retry);
	}
}

static void hub_patrol_step(struct hub_server *h, uint64_t now)
{
	if (h->patrol_plan.count > 0) {
		if (!h->job.active)
			hub_patrol_spawn_next(h);
		return;
	}
	if (h->patrol.state != PATROL_ACTIVE || h->job.active)
		return;
	if (!patrol_needs_status_poll(&h->patrol, now))
		return;

	const struct patrol_slot *slot = &h->patrol.active_mission.slots[h->patrol.slot_idx];
	int pidx = find_svc_idx(h, slot->service);
	const char *primary_json = NULL;
	const char *comp_json = NULL;

	if (pidx >= 0 && h->svc_buf) {
		char path[PATH_MAX];

		if (snprintf(path, sizeof(path), "%s/status.json", h->cfg.svcs[pidx].run_dir) < (int)sizeof(path) &&
		    read_json_object_file(path, h->svc_buf, SVC_JSON_MAX))
			primary_json = h->svc_buf;
	}
	/* Companion status lookup for sticky dwell: sigwatch for sniffer, esb-video for esb. */
	int cidx = -1;

	if (strcmp(slot->service, "sniffer") == 0)
		cidx = SVC_SIGWATCH;
	else if (strcmp(slot->service, "esb") == 0)
		cidx = SVC_ESB_VIDEO;
	if (cidx >= 0 && h->aux_buf) {
		char cpath[PATH_MAX];

		if (snprintf(cpath, sizeof(cpath), "%s/status.json", h->cfg.svcs[cidx].run_dir) < (int)sizeof(cpath) &&
		    read_json_object_file(cpath, h->aux_buf, 8192))
			comp_json = h->aux_buf;
	}

	struct patrol_step_plan next_plan;

	if (patrol_tick(&h->patrol, now, primary_json, comp_json, &next_plan)) {
		hub_patrol_queue_plan(h, &next_plan);
		hub_patrol_spawn_next(h);
	}
}

static void handle_patrol_start(struct hub_server *h, struct http_client *c, const char *body)
{
	if (h->job.active) {
		const char *err = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	char mission_id[40] = "";
	char perr[160] = "";
	struct patrol_step_plan plan;
	int rc = -1;

	if (json_find_val(body, "slots")) {
		struct patrol_mission custom;

		if (patrol_parse_custom_json(body, &custom, perr, sizeof(perr)) == 0)
			rc = patrol_start_custom(&h->patrol, &custom, now_ms(), &plan, perr, sizeof(perr));
	} else if (json_get_str(body, "mission", mission_id, sizeof(mission_id))) {
		rc = patrol_start_mission(&h->patrol, mission_id, now_ms(), &plan, perr, sizeof(perr));
	} else {
		snprintf(perr, sizeof(perr), "expected JSON with mission id or custom slots array");
	}

	char resp[512];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	if (rc == 0) {
		hub_patrol_queue_plan(h, &plan);
		hub_patrol_spawn_next(h);
		const char *cur_svc = (h->patrol.slot_idx >= 0 &&
				       h->patrol.slot_idx < h->patrol.active_mission.slot_count)
				      ? h->patrol.active_mission.slots[h->patrol.slot_idx].service : "";
		sb_puts(&sb, "{\"ok\":true,\"active\":true,\"mission_id\":");
		sb_put_json_str(&sb, h->patrol.active_mission.id);
		sb_puts(&sb, ",\"mission_name\":");
		sb_put_json_str(&sb, h->patrol.active_mission.name);
		sb_printf(&sb, ",\"slot_index\":%d,\"current_service\":", h->patrol.slot_idx);
		sb_put_json_str(&sb, cur_svc);
		sb_puts(&sb, "}\n");
		set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
	} else {
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, perr[0] ? perr : "patrol start failed");
		sb_puts(&sb, "}\n");
		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
	}
}

static void handle_patrol_stop(struct hub_server *h, struct http_client *c, const char *body)
{
	int stop_current = 0;

	if (body && body[0])
		json_get_bool(body, "stop_current", &stop_current);

	char prev_svc[16] = "";

	if (h->job.active && h->job.is_patrol && h->job.svc_idx >= 0 &&
	    h->job.svc_idx < NUM_SERVICES && strcmp(h->job.cmd, "start") == 0) {
		snprintf(prev_svc, sizeof(prev_svc), "%s", h->cfg.svcs[h->job.svc_idx].id);
	} else if (h->patrol.active_radio_svc[0]) {
		snprintf(prev_svc, sizeof(prev_svc), "%s", h->patrol.active_radio_svc);
	} else if (h->patrol.slot_idx >= 0 && h->patrol.slot_idx < h->patrol.active_mission.slot_count) {
		snprintf(prev_svc, sizeof(prev_svc), "%s", h->patrol.active_mission.slots[h->patrol.slot_idx].service);
	}

	int stopped = patrol_stop(&h->patrol, now_ms(), PATROL_REASON_MANUAL_STOP, "operator stopped patrol");

	memset(&h->patrol_plan, 0, sizeof(h->patrol_plan));

	if (stopped && stop_current && prev_svc[0]) {
		if (!h->job.active) {
			int idx = find_svc_idx(h, prev_svc);

			if (idx >= 0) {
				memset(&h->job, 0, sizeof(h->job));
				h->job.active = 1;
				h->job.client_idx = -1;
				h->job.is_patrol = 1;
				h->job.svc_idx = idx;
				h->job.cmd = "stop";
				h->job.pid = -1;
				h->job.pipe_fd = -1;
				job_spawn_step(h);
			}
		} else if (h->job.is_patrol) {
			/* Transition start is still in flight; queue stop immediately after it finishes. */
			snprintf(h->patrol_pending_stop, sizeof(h->patrol_pending_stop), "%s", prev_svc);
		}
	}

	char resp[192];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	sb_printf(&sb, "{\"ok\":true,\"stopped\":%s,\"active\":false}\n", stopped ? "true" : "false");
	set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
}

static void handle_patrol_next(struct hub_server *h, struct http_client *c)
{
	if (h->job.active || h->patrol.state != PATROL_ACTIVE) {
		const char *err = h->job.active
				  ? "{\"ok\":false,\"error\":\"control action or transition already in progress\"}\n"
				  : "{\"ok\":false,\"error\":\"patrol is not active\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	char perr[160] = "";
	struct patrol_step_plan plan;

	if (patrol_next(&h->patrol, now_ms(), &plan, perr, sizeof(perr)) != 0) {
		char resp[256];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, perr[0] ? perr : "cannot advance patrol slot");
		sb_puts(&sb, "}\n");
		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)sb.buf, sb.len);
		return;
	}
	hub_patrol_queue_plan(h, &plan);
	hub_patrol_spawn_next(h);

	const char *cur_svc = (h->patrol.slot_idx >= 0 &&
			       h->patrol.slot_idx < h->patrol.active_mission.slot_count)
			      ? h->patrol.active_mission.slots[h->patrol.slot_idx].service : "";
	char resp[256];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	sb_printf(&sb, "{\"ok\":true,\"slot_index\":%d,\"cycle\":%u,\"current_service\":",
		  h->patrol.slot_idx, h->patrol.cycle);
	sb_put_json_str(&sb, cur_svc);
	sb_puts(&sb, "}\n");
	set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
}

static int try_handle_patrol(struct hub_server *h, struct http_client *c,
			     const char *method, const char *path, const char *body)
{
	if (strcmp(path, "/api/patrol") == 0) {
		if (strcmp(method, "GET") != 0) {
			const char *err = "{\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		size_t blen = h->resp_buf ? patrol_build_json(&h->patrol, now_ms(),
							      h->resp_buf, RESP_BUF_MAX) : 0;

		if (blen > 0) {
			set_response(c, 200, "OK", "application/json",
				     (const uint8_t *)h->resp_buf, blen);
		} else {
			const char *err = "{\"error\":\"patrol payload overflow\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)err, strlen(err));
		}
		return 1;
	}
	if (strcmp(path, "/api/patrol/start") == 0) {
		if (strcmp(method, "POST") != 0) {
			const char *err = "{\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		handle_patrol_start(h, c, body);
		return 1;
	}
	if (strcmp(path, "/api/patrol/stop") == 0) {
		if (strcmp(method, "POST") != 0) {
			const char *err = "{\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		handle_patrol_stop(h, c, body);
		return 1;
	}
	if (strcmp(path, "/api/patrol/next") == 0) {
		if (strcmp(method, "POST") != 0) {
			const char *err = "{\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json",
				     (const uint8_t *)err, strlen(err));
			return 1;
		}
		handle_patrol_next(h, c);
		return 1;
	}
	return 0;
}

static int try_handle_identify(struct hub_server *h, struct http_client *c,
			       const char *method, const char *path, const char *body)
{
	if (strcmp(path, "/api/identify") != 0)
		return 0;

	if (strcmp(method, "GET") == 0) {
		int active = 0, rem_s = 0;
		char resp[96];

		identify_read_state(h->cfg.identify_file, &active, &rem_s);
		int n = snprintf(resp, sizeof(resp),
				 "{\"active\":%s,\"remaining_s\":%d}\n",
				 active ? "true" : "false", active ? rem_s : 0);

		set_response(c, 200, "OK", "application/json",
			     (const uint8_t *)resp, (size_t)(n > 0 ? n : 0));
		return 1;
	}

	if (strcmp(method, "POST") == 0) {
		int stop = 0, duration_s = HUB_IDENTIFY_DEFAULT_S;
		char err[128] = "";

		if (parse_identify_body(body, c->body_len, &stop, &duration_s,
					err, sizeof(err)) != 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, err[0] ? err : "invalid request");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)resp, sb.len);
			return 1;
		}
		if (stop) {
			if (unlink(h->cfg.identify_file) != 0 && errno != ENOENT) {
				const char *e = "{\"ok\":false,\"error\":\"failed to clear identify state\"}\n";

				set_response(c, 500, "Internal Server Error", "application/json",
					     (const uint8_t *)e, strlen(e));
				return 1;
			}
			const char *ok = "{\"ok\":true,\"active\":false,\"remaining_s\":0,\"duration_s\":0}\n";

			set_response(c, 200, "OK", "application/json",
				     (const uint8_t *)ok, strlen(ok));
			return 1;
		}
		uint64_t until_ms = now_ms() + (uint64_t)duration_s * 1000ull;

		if (identify_write_atomic(h->cfg.identify_file, until_ms) != 0) {
			const char *e = "{\"ok\":false,\"error\":\"failed to write identify state\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)e, strlen(e));
			return 1;
		}
		char resp[128];
		int n = snprintf(resp, sizeof(resp),
				 "{\"ok\":true,\"active\":true,\"remaining_s\":%d,\"duration_s\":%d}\n",
				 duration_s, duration_s);

		set_response(c, 200, "OK", "application/json",
			     (const uint8_t *)resp, (size_t)(n > 0 ? n : 0));
		return 1;
	}

	const char *ma = "{\"error\":\"method not allowed\"}\n";

	set_response(c, 405, "Method Not Allowed", "application/json",
		     (const uint8_t *)ma, strlen(ma));
	return 1;
}

static int try_handle_reboot(struct hub_server *h, struct http_client *c,
			     const char *method, const char *path, const char *body)
{
	if (strcmp(path, "/api/reboot") != 0)
		return 0;

	if (strcmp(method, "POST") != 0) {
		const char *ma = "{\"error\":\"method not allowed\"}\n";

		set_response(c, 405, "Method Not Allowed", "application/json",
			     (const uint8_t *)ma, strlen(ma));
		return 1;
	}

	char err[128] = "";

	if (parse_reboot_body(body, c->body_len, err, sizeof(err)) != 0) {
		char resp[256];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, err[0] ? err : "invalid request");
		sb_puts(&sb, "}\n");
		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)resp, sb.len);
		return 1;
	}

	const char *cmd = h->cfg.reboot_cmd;

	if (!cmd || cmd[0] != '/' || access(cmd, X_OK) != 0) {
		const char *e = "{\"ok\":false,\"error\":\"reboot command unavailable\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json",
			     (const uint8_t *)e, strlen(e));
		return 1;
	}

	uint64_t now = now_ms();

	if (h->reboot_started_ms > 0 && now < h->reboot_started_ms + HUB_REBOOT_COOLDOWN_MS) {
		const char *ok = "{\"ok\":true,\"rebooting\":true,\"already_pending\":true}\n";

		set_response(c, 200, "OK", "application/json",
			     (const uint8_t *)ok, strlen(ok));
		return 1;
	}

	if (spawn_detached_reboot(cmd) != 0) {
		const char *e = "{\"ok\":false,\"error\":\"failed to start reboot\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json",
			     (const uint8_t *)e, strlen(e));
		return 1;
	}

	h->reboot_started_ms = now ? now : 1u;
	say("reboot requested via /api/reboot (%s)", cmd);
	const char *ok = "{\"ok\":true,\"rebooting\":true}\n";

	set_response(c, 200, "OK", "application/json",
		     (const uint8_t *)ok, strlen(ok));
	return 1;
}

static int run_wg_helper(const char *script, const char *verb,
			 const char *stdin_data, size_t stdin_len,
			 char *out, size_t out_cap)
{
	if (!script || !verb || !out || out_cap < 2)
		return -1;
	out[0] = '\0';

	int in_pipe[2] = { -1, -1 };
	int out_pipe[2] = { -1, -1 };

	if (pipe(out_pipe) != 0)
		return -1;
	if (stdin_data && pipe(in_pipe) != 0) {
		close(out_pipe[0]);
		close(out_pipe[1]);
		return -1;
	}

	pid_t pid = fork();

	if (pid < 0) {
		close(out_pipe[0]);
		close(out_pipe[1]);
		if (in_pipe[0] >= 0) {
			close(in_pipe[0]);
			close(in_pipe[1]);
		}
		return -1;
	}
	if (pid == 0) {
		(void)setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		if (in_pipe[0] >= 0) {
			(void)dup2(in_pipe[0], STDIN_FILENO);
			close(in_pipe[0]);
			close(in_pipe[1]);
		} else {
			int dn = open("/dev/null", O_RDONLY);

			if (dn >= 0) {
				(void)dup2(dn, STDIN_FILENO);
				close(dn);
			}
		}
		(void)dup2(out_pipe[1], STDOUT_FILENO);
		close(out_pipe[0]);
		close(out_pipe[1]);
		int dn2 = open("/dev/null", O_WRONLY);

		if (dn2 >= 0) {
			(void)dup2(dn2, STDERR_FILENO);
			close(dn2);
		}
		long maxfd = sysconf(_SC_OPEN_MAX);

		if (maxfd < 64 || maxfd > 4096)
			maxfd = 1024;
		for (int fd = 3; fd < (int)maxfd; fd++)
			close(fd);
		execl(script, script, verb, (char *)NULL);
		_exit(127);
	}

	close(out_pipe[1]);
	if (in_pipe[0] >= 0) {
		close(in_pipe[0]);
		size_t off = 0;

		while (off < stdin_len) {
			ssize_t w = write(in_pipe[1], stdin_data + off, stdin_len - off);

			if (w > 0)
				off += (size_t)w;
			else if (w < 0 && errno == EINTR)
				continue;
			else
				break;
		}
		close(in_pipe[1]);
	}

	int fl = fcntl(out_pipe[0], F_GETFL, 0);

	if (fl >= 0)
		(void)fcntl(out_pipe[0], F_SETFL, fl | O_NONBLOCK);

	size_t used = 0;
	uint64_t deadline = now_ms() + 10000u;
	int st = 0;
	int reaped = 0;

	for (;;) {
		uint64_t t = now_ms();

		if (t >= deadline) {
			(void)kill(-pid, SIGTERM);
			break;
		}
		struct pollfd pfd = { .fd = out_pipe[0], .events = POLLIN };
		int wait_ms = (int)(deadline - t);

		if (wait_ms > 100)
			wait_ms = 100;
		int prc = poll(&pfd, 1, wait_ms);

		if (prc > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
			ssize_t r = read(out_pipe[0], out + used, out_cap - 1 - used);

			if (r > 0) {
				used += (size_t)r;
				if (used + 1 >= out_cap)
					break;
			} else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
				break;
			}
		}
		if (waitpid(pid, &st, WNOHANG) == pid) {
			reaped = 1;
			for (;;) {
				ssize_t r = read(out_pipe[0], out + used, out_cap - 1 - used);

				if (r > 0)
					used += (size_t)r;
				else
					break;
			}
			break;
		}
	}
	out[used] = '\0';
	close(out_pipe[0]);
	if (!reaped) {
		uint64_t grace_end = now_ms() + 250u;

		while (now_ms() < grace_end) {
			if (waitpid(pid, &st, WNOHANG) == pid) {
				reaped = 1;
				break;
			}
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };

			(void)nanosleep(&ts, NULL);
		}
	}
	if (!reaped) {
		(void)kill(-pid, SIGKILL);
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int parse_wg_action_verb(const char *body, size_t body_len, char *verb_out, size_t cap)
{
	if (!body || body_len == 0 || memchr(body, '\0', body_len) != NULL)
		return -1;
	const char *p = skip_ws(body);

	if (*p != '{')
		return -1;
	p = skip_ws(p + 1);
	char act[32] = "";

	while (*p && *p != '}') {
		if (*p != '"')
			return -1;
		const char *ks = p + 1;
		const char *ke = skip_json_string(p);

		if (!ke)
			return -1;
		size_t klen = (size_t)((ke - 1) - ks);

		p = skip_ws(ke);
		if (*p != ':')
			return -1;
		p = skip_ws(p + 1);
		if (klen == 6 && memcmp(ks, "action", 6) == 0) {
			if (*p != '"')
				return -1;
			const char *vs = p + 1;
			const char *ve = skip_json_string(p);

			if (!ve)
				return -1;
			size_t vlen = (size_t)((ve - 1) - vs);

			if (vlen == 0 || vlen >= sizeof(act))
				return -1;
			memcpy(act, vs, vlen);
			act[vlen] = '\0';
			p = ve;
		} else {
			p = skip_json_value(p, 0);
			if (!p)
				return -1;
		}
		p = skip_ws(p);
		if (*p == ',') {
			p = skip_ws(p + 1);
			continue;
		}
		if (*p != '}')
			return -1;
	}
	if (*p != '}')
		return -1;
	p = skip_ws(p + 1);
	if (*p != '\0')
		return -1;
	if (!strcmp(act, "start"))
		snprintf(verb_out, cap, "start");
	else if (!strcmp(act, "stop"))
		snprintf(verb_out, cap, "stop");
	else if (!strcmp(act, "load"))
		snprintf(verb_out, cap, "load-durable");
	else
		return -1;
	return 0;
}

static int try_handle_wireguard(struct hub_server *h, struct http_client *c,
				const char *method, const char *path, const char *body)
{
	int is_root = (strcmp(path, "/api/wireguard") == 0);
	int is_action = (strcmp(path, "/api/wireguard/action") == 0);
	int is_genkey = (strcmp(path, "/api/wireguard/genkey") == 0);
	int is_genpsk = (strcmp(path, "/api/wireguard/genpsk") == 0);

	if (!is_root && !is_action && !is_genkey && !is_genpsk)
		return 0;

	const char *script = h->cfg.wireguard_script;
	int installed = (script && script[0] == '/' && access(script, X_OK) == 0);

	if (!installed) {
		if (is_root && strcmp(method, "GET") == 0) {
			const char *ni = "{\"ok\":true,\"installed\":false}\n";

			set_response(c, 200, "OK", "application/json", (const uint8_t *)ni, strlen(ni));
			return 1;
		}
		const char *nf = "{\"ok\":false,\"installed\":false,\"error\":\"wireguard package is not installed\"}\n";

		set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
		return 1;
	}

	char *out = malloc(4096);

	if (!out) {
		const char *oom = "{\"ok\":false,\"error\":\"oom\"}\n";

		set_response(c, 503, "Service Unavailable", "application/json",
			     (const uint8_t *)oom, strlen(oom));
		return 1;
	}
	int rc = -1;

	if (is_root && strcmp(method, "GET") == 0) {
		rc = run_wg_helper(script, "status", NULL, 0, out, 4096);
		if (rc == 0 && out[0] == '{')
			set_response(c, 200, "OK", "application/json", (const uint8_t *)out, strlen(out));
		else {
			const char *e = (out[0] == '{') ? out : "{\"ok\":false,\"error\":\"wireguard status failed\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)e, strlen(e));
		}
		free(out);
		return 1;
	}
	if (is_root && strcmp(method, "POST") == 0) {
		rc = run_wg_helper(script, "save", body, c->body_len, out, 4096);
		if (rc == 0 && out[0] == '{')
			set_response(c, 200, "OK", "application/json", (const uint8_t *)out, strlen(out));
		else {
			const char *e = (out[0] == '{') ? out : "{\"ok\":false,\"error\":\"wireguard save failed\"}\n";

			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)e, strlen(e));
		}
		free(out);
		return 1;
	}
	if (is_genkey && strcmp(method, "POST") == 0) {
		rc = run_wg_helper(script, "genkey", NULL, 0, out, 4096);
		if (rc == 0 && out[0] == '{')
			set_response(c, 200, "OK", "application/json", (const uint8_t *)out, strlen(out));
		else {
			const char *e = (out[0] == '{') ? out : "{\"ok\":false,\"error\":\"key generation failed\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)e, strlen(e));
		}
		free(out);
		return 1;
	}
	if (is_genpsk && strcmp(method, "POST") == 0) {
		rc = run_wg_helper(script, "genpsk", NULL, 0, out, 4096);
		if (rc == 0 && out[0] == '{')
			set_response(c, 200, "OK", "application/json", (const uint8_t *)out, strlen(out));
		else {
			const char *e = (out[0] == '{') ? out : "{\"ok\":false,\"error\":\"psk generation failed\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)e, strlen(e));
		}
		free(out);
		return 1;
	}
	if (is_action && strcmp(method, "POST") == 0) {
		char verb[24] = "";

		if (parse_wg_action_verb(body, c->body_len, verb, sizeof(verb)) != 0) {
			const char *e = "{\"ok\":false,\"error\":\"action must be start, stop, or load\"}\n";

			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)e, strlen(e));
			free(out);
			return 1;
		}
		rc = run_wg_helper(script, verb, NULL, 0, out, 4096);
		if (rc == 0 && out[0] == '{')
			set_response(c, 200, "OK", "application/json", (const uint8_t *)out, strlen(out));
		else {
			const char *e = (out[0] == '{') ? out : "{\"ok\":false,\"error\":\"wireguard action failed\"}\n";

			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)e, strlen(e));
		}
		free(out);
		return 1;
	}

	free(out);
	const char *ma = "{\"error\":\"method not allowed\"}\n";

	set_response(c, 405, "Method Not Allowed", "application/json",
		     (const uint8_t *)ma, strlen(ma));
	return 1;
}

/* ---- Unified SDR API (/api/sdr/status, /api/sdr/start, /api/sdr/tune, /api/sdr/stop) --------- */

static int json_get_dbl_val(const char *body, const char *key, double *out)
{
	const char *p = json_find_val(body, key);

	if (!p || (*p != '-' && !isdigit((unsigned char)*p)))
		return 0;
	char *end = NULL;

	errno = 0;
	double v = strtod(p, &end);

	if (end == p || errno == ERANGE || !isfinite(v))
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = v;
	return 1;
}

static void send_sdr_conflict_409(struct http_client *c, const struct sdr_conflict_info *ci)
{
	char resp[640];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	sb_puts(&sb, "{\"ok\":false,\"conflict\":true,\"owner\":");
	sb_put_json_str(&sb, ci->owner);
	sb_puts(&sb, ",\"tier\":");
	if (ci->tier[0])
		sb_put_json_str(&sb, ci->tier);
	else
		sb_puts(&sb, "null");
	sb_puts(&sb, ",\"daemon\":");
	if (ci->daemon[0])
		sb_put_json_str(&sb, ci->daemon);
	else
		sb_puts(&sb, "null");
	sb_puts(&sb, ",\"non_sdr_service\":");
	if (ci->non_sdr_service[0])
		sb_put_json_str(&sb, ci->non_sdr_service);
	else
		sb_puts(&sb, "null");
	sb_puts(&sb, ",\"error\":");
	sb_put_json_str(&sb, ci->error);
	sb_puts(&sb, "}\n");
	set_response(c, 409, "Conflict", "application/json", (const uint8_t *)sb.buf, sb.len);
}

static void parse_sdr_tune_req_json(const char *body, struct sdr_tune_req *req)
{
	memset(req, 0, sizeof(*req));
	int64_t iv = 0;
	double dv = 0.0;
	int bv = 0;

	if (json_get_i64(body, "band", &iv)) {
		req->have_band = 1;
		req->band = (int)iv;
	}
	if (json_get_dbl_val(body, "center_hz", &dv) || json_get_dbl_val(body, "freq_hz", &dv)) {
		req->have_center = 1;
		req->center_hz = dv;
	}
	if (json_get_dbl_val(body, "rf_lo_hz", &dv) || json_get_dbl_val(body, "lo_hz", &dv)) {
		req->have_rf_lo = 1;
		req->rf_lo_hz = dv;
	}
	if (json_get_dbl_val(body, "ddc_offset_hz", &dv) || json_get_dbl_val(body, "offset_hz", &dv)) {
		req->have_offset = 1;
		req->offset_hz = dv;
	}
	if (json_get_dbl_val(body, "rate_hz", &dv) || json_get_dbl_val(body, "out_rate_hz", &dv)) {
		req->have_rate = 1;
		req->rate_hz = dv;
	} else if (json_get_dbl_val(body, "rate", &dv)) {
		req->have_rate = 1;
		req->rate_hz = (dv > 0.0 && dv <= 320.0) ? (dv * 1e6) : dv;
	}
	if (json_get_i64(body, "filter_mhz", &iv)) {
		req->have_filter = 1;
		req->filter_mhz = (int)iv;
	}
	if (json_get_bool(body, "rf_lo_pinned", &bv)) {
		req->have_pin = 1;
		req->rf_lo_pinned = bv;
	}
	if (json_get_str(body, "packing", req->packing, sizeof(req->packing)))
		req->have_packing = 1;
	if (json_get_str(body, "dst_ip", req->dst_ip, sizeof(req->dst_ip)))
		req->have_dst_ip = 1;
	if (json_get_str(body, "iface", req->iface, sizeof(req->iface)))
		req->have_iface = 1;
	if (json_get_i64(body, "link_mbps", &iv)) {
		req->have_link_mbps = 1;
		req->link_mbps = (int)iv;
	}
	if (json_get_i64(body, "piece", &iv)) {
		req->have_piece = 1;
		req->piece = (int)iv;
	}
	if (json_get_bool(body, "legacy", &bv)) {
		req->have_legacy = 1;
		req->legacy = bv;
	}
}

static int try_handle_sdr(struct hub_server *h, int cidx, const char *method,
			  const char *path, const char *body)
{
	struct http_client *c = &h->clients[cidx];

	if (strcmp(path, "/api/sdr/status") == 0) {
		if (strcmp(method, "GET") != 0) {
			const char *e = "{\"ok\":false,\"error\":\"method not allowed\"}\n";

			set_response(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)e, strlen(e));
			return 1;
		}
		char jbuf[4608];
		size_t n = hub_build_sdr_status_json(h, jbuf, sizeof(jbuf));

		if (n == 0) {
			const char *e = "{\"ok\":false,\"error\":\"status overflow\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json", (const uint8_t *)e, strlen(e));
		} else {
			set_response(c, 200, "OK", "application/json", (const uint8_t *)jbuf, n);
		}
		return 1;
	}

	int is_start = (strcmp(path, "/api/sdr/start") == 0);
	int is_tune = (strcmp(path, "/api/sdr/tune") == 0);
	int is_stop = (strcmp(path, "/api/sdr/stop") == 0);

	if (!is_start && !is_tune && !is_stop)
		return 0;

	if (strcmp(method, "POST") != 0) {
		const char *e = "{\"ok\":false,\"error\":\"method not allowed\"}\n";

		set_response(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)e, strlen(e));
		return 1;
	}

	int force = 0, takeover = 0;

	json_get_bool(body, "force", &force);
	json_get_bool(body, "takeover", &takeover);
	int allow_force = force || takeover;

	struct sdr_tier_paths tp;

	hub_fill_sdr_tier_paths(h, &tp);

	if (is_tune) {
		struct sdr_conflict_info cinfo;

		if (sdr_lease_check_conflict(&tp.state_paths, tp.radio_state_file, "webui",
					     allow_force, &cinfo) != 0) {
			send_sdr_conflict_409(c, &cinfo);
			return 1;
		}
		struct sdr_live_state cur;

		sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &cur);
		if (!cur.active) {
			const char *e = "{\"ok\":false,\"error\":\"no active SDR tier to tune\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)e, strlen(e));
			return 1;
		}
		struct sdr_tune_req req;

		parse_sdr_tune_req_json(body, &req);
		char rbuf[1600] = "", err[192] = "";
		int rc = -1;

		if (strcmp(cur.tier, "libiio") == 0) {
			rc = sdr_live_tune_libiio(&tp, &req, rbuf, sizeof(rbuf), err, sizeof(err));
		} else if (strcmp(cur.tier, "soapyremote") == 0) {
			rc = sdr_live_tune_soapyremote(&tp, &req, rbuf, sizeof(rbuf), err, sizeof(err));
		} else if (strcmp(cur.tier, "wideband") == 0) {
			if (h->job.active) {
				const char *e = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

				set_response(c, 409, "Conflict", "application/json", (const uint8_t *)e, strlen(e));
				return 1;
			}
			struct sdr_live_state planned;

			if (!req.have_band) {
				req.have_band = 1;
				req.band = cur.band;
			}
			if (!req.have_rate) {
				req.have_rate = 1;
				req.rate_hz = (double)cur.rf_rate_hz;
			}
			if (!req.have_rf_lo && !req.have_center && cur.rf_lo_hz > 0) {
				req.have_rf_lo = 1;
				req.rf_lo_hz = (double)cur.rf_lo_hz;
			}
			if (!req.have_packing && cur.endpoint.packing[0]) {
				req.have_packing = 1;
				snprintf(req.packing, sizeof(req.packing), "%.15s", cur.endpoint.packing);
			}
			if (!req.have_dst_ip && cur.endpoint.dst_ip[0]) {
				req.have_dst_ip = 1;
				snprintf(req.dst_ip, sizeof(req.dst_ip), "%.47s", cur.endpoint.dst_ip);
			}
			if (!req.have_iface && cur.endpoint.iface[0]) {
				req.have_iface = 1;
				snprintf(req.iface, sizeof(req.iface), "%.31s", cur.endpoint.iface);
			}
			if (!req.have_link_mbps && cur.endpoint.link_mbps > 0) {
				req.have_link_mbps = 1;
				req.link_mbps = cur.endpoint.link_mbps;
			}
			if (sdr_plan_start_state("wideband", &req, &tp, &planned, err, sizeof(err)) != 0 ||
			    sdr_write_wideband_override(tp.sdr_run, &planned, err, sizeof(err)) != 0) {
				char resp[320];
				struct sb sb;

				sb_init(&sb, resp, sizeof(resp));
				sb_puts(&sb, "{\"ok\":false,\"error\":");
				sb_put_json_str(&sb, err);
				sb_puts(&sb, "}\n");
				set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
				return 1;
			}
			(void)sdr_lease_commit_starting(&tp.state_paths, "wideband", "webui", "webui", &planned);
			memset(&h->job, 0, sizeof(h->job));
			h->job.active = 1;
			h->job.client_idx = cidx;
			h->job.is_sdr_api = 1;
			snprintf(h->job.sdr_tier, sizeof(h->job.sdr_tier), "wideband");
			h->job.svc_idx = SVC_SDR;
			h->job.cmd = "start";
			h->job.pid = -1;
			h->job.pipe_fd = -1;
			c->mode = CLI_WAIT_ACTION;
			c->mode_start_ms = now_ms();
			job_spawn_step(h);
			return 1;
		}
		if (rc != 0) {
			char resp[320];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, err[0] ? err : "live tune failed");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return 1;
		}
		if (allow_force && strcmp(cur.owner, "webui") != 0) {
			int lfd = sdr_lock_acquire(&tp.state_paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

			if (lfd >= 0) {
				struct sdr_live_state upd;

				if (sdr_state_read_raw(tp.state_paths.state_path, &upd) == 0 && upd.active) {
					snprintf(upd.owner, sizeof(upd.owner), "webui");
					snprintf(upd.owner_detail, sizeof(upd.owner_detail), "webui");
					upd.updated_at_ms = sdr_state_now_ms();
					(void)sdr_state_write_atomic(&tp.state_paths, &upd);
				}
				sdr_lock_release(lfd);
			}
		}
		char sdr_json[4608], resp[5120];
		size_t slen = hub_build_sdr_status_json(h, sdr_json, sizeof(sdr_json));

		while (slen > 0 && (sdr_json[slen - 1] == '\n' || sdr_json[slen - 1] == '\r'))
			sdr_json[--slen] = '\0';
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_printf(&sb, "{\"ok\":true,\"tier\":");
		sb_put_json_str(&sb, cur.tier);
		sb_printf(&sb, ",\"sdr\":%s}\n", slen > 0 ? sdr_json : "null");
		set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
		return 1;
	}

	if (h->job.active) {
		const char *e = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)e, strlen(e));
		return 1;
	}

	if (is_stop) {
		struct sdr_conflict_info cinfo;

		if (sdr_lease_check_conflict(&tp.state_paths, NULL, "webui", allow_force, &cinfo) == -EADDRINUSE) {
			send_sdr_conflict_409(c, &cinfo);
			return 1;
		}
		struct sdr_live_state cur;

		sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &cur);
		int sidx = -1;

		if (strcmp(cur.tier, "libiio") == 0)
			sidx = SVC_DDC;
		else if (strcmp(cur.tier, "soapyremote") == 0)
			sidx = SVC_SOAPYREMOTE;
		else if (strcmp(cur.tier, "wideband") == 0)
			sidx = SVC_SDR;
		else if (sdr_proc_find_daemon("w1700k-ddcd") > 1)
			sidx = SVC_DDC;
		else if (sdr_proc_find_daemon("w1700k-soapyremoted") > 1)
			sidx = SVC_SOAPYREMOTE;
		else if (sdr_proc_find_daemon("w1700k-sdrd") > 1 || sdr_proc_find_daemon("mt7996-stream") > 1)
			sidx = SVC_SDR;

		if (sidx < 0 || !h->cfg.svcs[sidx].script || access(h->cfg.svcs[sidx].script, X_OK) != 0) {
			(void)sdr_lease_clear_if_match(&tp.state_paths,
						       cur.tier[0] ? cur.tier : NULL, NULL, 0);
			char sdr_json[4608], resp[5120];
			size_t slen = hub_build_sdr_status_json(h, sdr_json, sizeof(sdr_json));

			while (slen > 0 && (sdr_json[slen - 1] == '\n' || sdr_json[slen - 1] == '\r'))
				sdr_json[--slen] = '\0';
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_printf(&sb, "{\"ok\":true,\"action\":\"stop\",\"sdr\":%s}\n",
				  slen > 0 ? sdr_json : "null");
			set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
			return 1;
		}
		hub_patrol_manual_override(h, h->cfg.svcs[sidx].id, "stop");
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_sdr_api = 1;
		h->job.clear_sdr_lease = 1;
		snprintf(h->job.sdr_tier, sizeof(h->job.sdr_tier), "%.23s", cur.tier);
		h->job.need_radio_reset = 1;
		h->job.svc_idx = sidx;
		h->job.cmd = "stop";
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return 1;
	}

	/* POST /api/sdr/start */
	char tier[24] = "";

	if (!json_get_str(body, "tier", tier, sizeof(tier)) || !sdr_valid_tier(tier)) {
		const char *e = "{\"ok\":false,\"error\":\"tier must be libiio, soapyremote, or wideband\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)e, strlen(e));
		return 1;
	}

	int sidx = (strcmp(tier, "libiio") == 0) ? SVC_DDC
		 : (strcmp(tier, "soapyremote") == 0) ? SVC_SOAPYREMOTE : SVC_SDR;

	if (!h->cfg.svcs[sidx].script || access(h->cfg.svcs[sidx].script, X_OK) != 0) {
		char resp[256];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_printf(&sb, "{\"ok\":false,\"error\":\"tier '%s' is not installed on this unit\"}\n", tier);
		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
		return 1;
	}

	struct sdr_tune_req req;
	struct sdr_live_state planned;
	char err[192] = "";

	parse_sdr_tune_req_json(body, &req);
	if (sdr_plan_start_state(tier, &req, &tp, &planned, err, sizeof(err)) != 0) {
		char resp[320];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, err);
		sb_puts(&sb, "}\n");
		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
		return 1;
	}

	struct sdr_conflict_info cinfo;
	int arc = sdr_lease_acquire_starting(&tp.state_paths, tp.radio_state_file,
					     tier, "webui", "webui", allow_force, &planned, &cinfo);

	if (arc == -EADDRINUSE || arc == -EBUSY) {
		send_sdr_conflict_409(c, &cinfo);
		return 1;
	}
	if (arc != 0) {
		const char *e = "{\"ok\":false,\"error\":\"failed to acquire shared SDR lease\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json", (const uint8_t *)e, strlen(e));
		return 1;
	}

	int ov_rc = 0;

	if (sidx == SVC_DDC)
		ov_rc = sdr_write_ddc_override(h->cfg.svcs[SVC_DDC].run_dir, &planned, err, sizeof(err));
	else if (sidx == SVC_SOAPYREMOTE)
		ov_rc = sdr_write_soapy_override(h->cfg.svcs[SVC_SOAPYREMOTE].run_dir, &planned, err, sizeof(err));
	else
		ov_rc = sdr_write_wideband_override(h->cfg.svcs[SVC_SDR].run_dir, &planned, err, sizeof(err));
	if (ov_rc != 0) {
		(void)sdr_lease_clear_if_match(&tp.state_paths, tier, "webui", 1);
		char resp[320];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, err);
		sb_puts(&sb, "}\n");
		set_response(c, 500, "Internal Server Error", "application/json", (const uint8_t *)sb.buf, sb.len);
		return 1;
	}

	hub_patrol_manual_override(h, h->cfg.svcs[sidx].id, "start");

	memset(&h->job, 0, sizeof(h->job));
	h->job.active = 1;
	h->job.client_idx = cidx;
	h->job.is_sdr_api = 1;
	snprintf(h->job.sdr_tier, sizeof(h->job.sdr_tier), "%.23s", tier);
	h->job.svc_idx = sidx;
	h->job.cmd = "start";
	h->job.pid = -1;
	h->job.pipe_fd = -1;
	c->mode = CLI_WAIT_ACTION;
	c->mode_start_ms = now_ms();
	job_spawn_step(h);
	return 1;
}

static void handle_request(struct hub_server *h, int cidx)
{
	struct http_client *c = &h->clients[cidx];
	const char *rbuf = c->req_dyn ? c->req_dyn : c->req;
	char method[16] = "", raw_target[512] = "", path[512] = "";
	const char *hdr_end = strstr(rbuf, "\r\n\r\n");

	if (!hdr_end)
		return;
	if (sscanf(rbuf, "%15s %511s", method, raw_target) != 2) {
		set_response(c, 400, "Bad Request", "text/plain", (const uint8_t *)"bad request\n", 12);
		return;
	}
	snprintf(path, sizeof(path), "%s", raw_target);
	char *q = strchr(path, '?');

	if (q)
		*q = '\0';
	h->requests++;

	if (!strcmp(method, "OPTIONS")) {
		const char *resp =
			"HTTP/1.1 204 No Content\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n"
			"Access-Control-Allow-Headers: Content-Type\r\n"
			"Connection: close\r\n\r\n";
		size_t rlen = strlen(resp);
		uint8_t *buf = malloc(rlen);

		free(c->resp_heap);
		c->resp_heap = buf;
		c->resp_ptr = buf;
		c->resp_len = buf ? rlen : 0;
		c->resp_sent = 0;
		if (buf)
			memcpy(buf, resp, rlen);
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}

	if (try_handle_proxy(h, cidx, method, raw_target, hdr_end))
		return;

	if (!strcmp(method, "GET") && !strcmp(path, "/cluster")) {
		struct hub_leader_info li;
		int allow_lb = (h->cfg.listen && strncmp(h->cfg.listen, "127.", 4) == 0);

		if (read_json_object_file(h->cfg.mesh_state_file, h->mesh_buf, 32768) &&
		    hub_mesh_parse_leader_ex(h->mesh_buf, &li, allow_lb) == 0 && li.valid && !li.is_leader) {
			char loc[64];

			if (li.http_port == 80)
				snprintf(loc, sizeof(loc), "http://%s/", li.ip_str);
			else
				snprintf(loc, sizeof(loc), "http://%s:%u/", li.ip_str, (unsigned)li.http_port);
			set_redirect(c, loc);
		} else {
			set_redirect(c, "/");
		}
		return;
	}

	if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
		set_response(c, 200, "OK", "text/html; charset=utf-8", hub_web_index_html, hub_web_index_html_len);
		return;
	}

	if (!strcmp(method, "GET") && (!strcmp(path, "/api/services") || !strcmp(path, "/api/status"))) {
		char *body = h->resp_buf;
		int blen = 0;

		if (body)
			blen = build_services_json(h, body, RESP_BUF_MAX);
		if (body && blen > 0) {
			set_response(c, 200, "OK", "application/json", (const uint8_t *)body, (size_t)blen);
		} else {
			const char *err = "{\"error\":\"status payload overflow\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)err, strlen(err));
		}
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/api/action")) {
		handle_action(h, cidx, hdr_end + 4);
		return;
	}

	if (try_handle_sdr(h, cidx, method, path, hdr_end + 4))
		return;

	if (try_handle_captures(h, c, method, path, hdr_end + 4))
		return;

	if (try_handle_patrol(h, c, method, path, hdr_end + 4))
		return;

	if (try_handle_identify(h, c, method, path, hdr_end + 4))
		return;

	if (try_handle_reboot(h, c, method, path, hdr_end + 4))
		return;

	if (try_handle_wireguard(h, c, method, path, hdr_end + 4))
		return;

	const char *nf = "{\"error\":\"not found\"}\n";

	set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
}

static void proxy_fail_502(struct http_client *c, const char *msg)
{
	if (c->up_fd >= 0) {
		close(c->up_fd);
		c->up_fd = -1;
	}
	free(c->up_tx);
	c->up_tx = NULL;
	free(c->dn_buf);
	c->dn_buf = NULL;
	set_response(c, 502, "Bad Gateway", "application/json",
		     (const uint8_t *)msg, strlen(msg));
}

static short step_client(struct hub_server *h, int cidx, uint64_t now, short *up_ev)
{
	struct http_client *c = &h->clients[cidx];

	if (up_ev)
		*up_ev = 0;

	if (c->mode == CLI_REQ) {
		if (now >= c->mode_start_ms && now - c->mode_start_ms >= REQ_TIMEOUT_MS) {
			close_client(h, cidx);
			return 0;
		}
		char *dst = c->req_dyn ? c->req_dyn : c->req;
		size_t dcap = c->req_dyn ? c->req_dyn_cap : sizeof(c->req);
		ssize_t n = recv(c->fd, dst + c->req_len, dcap - 1 - c->req_len, 0);

		if (n > 0) {
			c->req_len += (size_t)n;
			dst[c->req_len] = '\0';
			const char *hdr_end = strstr(dst, "\r\n\r\n");

			if (hdr_end) {
				size_t content_len = 0;
				size_t hdr_len = (size_t)((hdr_end + 4) - dst);
				size_t have_body = c->req_len - hdr_len;
				int hrc = parse_headers(dst, hdr_end, &content_len);
				int is_large = (strncmp(dst, "POST /api/mesh/tdoa ", 20) == 0 ||
						strncmp(dst, "POST /api/mesh/tdoa?", 20) == 0 ||
						strncmp(dst, "POST /api/mesh/ingest/", 22) == 0 ||
						strncmp(dst, "POST /peer/", 11) == 0 ||
						strncmp(dst, "PUT /peer/", 10) == 0 ||
						strncmp(dst, "POST /node/", 11) == 0 ||
						strncmp(dst, "PUT /node/", 10) == 0 ||
						strncmp(dst, "POST /svc/", 10) == 0 ||
						strncmp(dst, "PUT /svc/", 9) == 0);
				size_t max_total = is_large ? REQ_TDOA_MAX : sizeof(c->req);

				if (hrc == -2) {
					set_response(c, 501, "Not Implemented", "text/plain",
						     (const uint8_t *)"transfer-encoding not supported\n", 32);
				} else if (hrc < 0) {
					set_response(c, 400, "Bad Request", "text/plain",
						     (const uint8_t *)"bad content-length\n", 19);
				} else if (hdr_len >= max_total || content_len > max_total - 1 - hdr_len) {
					set_response(c, 413, "Payload Too Large", "text/plain",
						     (const uint8_t *)"too large\n", 10);
				} else {
					if (!c->req_dyn && hdr_len + content_len >= sizeof(c->req)) {
						size_t need = hdr_len + content_len + 1;
						char *nb = malloc(need);

						if (!nb) {
							set_response(c, 503, "Service Unavailable", "text/plain",
								     (const uint8_t *)"oom\n", 4);
							return POLLOUT;
						}
						memcpy(nb, c->req, c->req_len + 1);
						c->req_dyn = nb;
						c->req_dyn_cap = need;
						dst = nb;
					}
					if (have_body >= content_len) {
						/* NUL-terminate strictly at Content-Length boundary (no pipelined bleed). */
						dst[hdr_len + content_len] = '\0';
						c->body_len = content_len;
						handle_request(h, cidx);
					}
				}
			} else if (c->req_len >= sizeof(c->req) - 1) {
				set_response(c, 413, "Payload Too Large", "text/plain",
					     (const uint8_t *)"too large\n", 10);
			}
		} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			close_client(h, cidx);
			return 0;
		}
	}

	if (c->mode == CLI_WAIT_ACTION)
		return 0;	/* waiting for async job_step(); don't poll POLLIN/POLLOUT */

	if (c->mode == CLI_PROXY_CONNECT) {
		if (now >= c->mode_start_ms && now - c->mode_start_ms >= HUB_PROXY_CONNECT_MS) {
			proxy_fail_502(c, "{\"error\":\"upstream connect timeout\"}\n");
		} else {
			struct pollfd p = { .fd = c->up_fd, .events = POLLOUT };
			int pr = poll(&p, 1, 0);

			if (pr > 0) {
				int so_err = 0;
				socklen_t slen = sizeof(so_err);

				if (getsockopt(c->up_fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
					proxy_fail_502(c, "{\"error\":\"upstream connect failed\"}\n");
				} else {
					c->mode = CLI_PROXY_STREAM;
					c->last_io_ms = now;
				}
			} else {
				if (up_ev)
					*up_ev = POLLOUT;
				return 0; /* Do not poll POLLIN on client while connect is pending */
			}
		}
	}

	if (c->mode == CLI_PROXY_STREAM) {
		if (now >= c->last_io_ms && now - c->last_io_ms >= HUB_PROXY_IDLE_MS) {
			close_client(h, cidx);
			return 0;
		}
		if (!c->up_is_ws) {
			/* Drain and discard any unexpected/pipelined client bytes without busy-spinning,
			 * closing immediately if the downstream client closed the socket (e.g. SSE tab closed). */
			for (int d_iter = 0; d_iter < 8; d_iter++) {
				char drain[256];
				ssize_t dn = recv(c->fd, drain, sizeof(drain), 0);

				if (dn > 0)
					continue;
				if (dn == 0) {
					close_client(h, cidx);
					return 0;
				}
				if (errno == EAGAIN || errno == EWOULDBLOCK)
					break;
				if (errno == EINTR)
					continue;
				close_client(h, cidx);
				return 0;
			}
		}

		/* 1. Push pending request bytes to upstream */
		while (c->up_tx_sent < c->up_tx_len) {
			ssize_t n = send(c->up_fd, c->up_tx + c->up_tx_sent,
					 c->up_tx_len - c->up_tx_sent, MSG_NOSIGNAL);

			if (n > 0) {
				c->up_tx_sent += (size_t)n;
				c->last_io_ms = now;
			} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				break;
			} else {
				if (c->dn_len == 0) {
					proxy_fail_502(c, "{\"error\":\"upstream write failed\"}\n");
					goto check_resp;
				}
				close_client(h, cidx);
				return 0;
			}
		}

		/* 1b. Bidirectional WebSocket client -> upstream forwarding once upgrade request is sent */
		if (c->up_is_ws && c->up_tx_sent >= c->up_tx_len) {
			for (int w_iter = 0; w_iter < 4; w_iter++) {
				if (c->ws_up_sent == c->ws_up_len) {
					c->ws_up_sent = 0;
					c->ws_up_len = 0;
					ssize_t n = recv(c->fd, c->ws_up_buf, sizeof(c->ws_up_buf), 0);

					if (n > 0) {
						c->ws_up_len = (size_t)n;
						c->last_io_ms = now;
					} else if (n == 0) {
						close_client(h, cidx);
						return 0;
					} else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
						close_client(h, cidx);
						return 0;
					}
				}
				if (c->ws_up_sent < c->ws_up_len) {
					ssize_t n = send(c->up_fd, c->ws_up_buf + c->ws_up_sent,
							 c->ws_up_len - c->ws_up_sent, MSG_NOSIGNAL);

					if (n > 0) {
						c->ws_up_sent += (size_t)n;
						c->last_io_ms = now;
					} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
						break;
					} else {
						close_client(h, cidx);
						return 0;
					}
				} else {
					break;
				}
			}
		}

		/* 2. Pump upstream -> downstream chunks (streaming SSE, WebSocket + regular HTTP) */
		for (int iter = 0; iter < 8; iter++) {
			if (c->dn_sent == c->dn_len && !c->up_eof) {
				c->dn_sent = 0;
				c->dn_len = 0;
				ssize_t n = recv(c->up_fd, c->dn_buf, HUB_PROXY_BUF_SIZE, 0);

				if (n > 0) {
					c->dn_len = (size_t)n;
					c->last_io_ms = now;
				} else if (n == 0) {
					c->up_eof = 1;
				} else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
					c->up_eof = 1;
				}
			}
			if (c->dn_sent < c->dn_len) {
				ssize_t n = send(c->fd, c->dn_buf + c->dn_sent,
						 c->dn_len - c->dn_sent, MSG_NOSIGNAL);

				if (n > 0) {
					c->dn_sent += (size_t)n;
					c->last_io_ms = now;
				} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
					break;
				} else {
					close_client(h, cidx);
					return 0;
				}
			} else {
				break;
			}
		}

		if (c->up_eof && c->dn_sent == c->dn_len) {
			close_client(h, cidx);
			return 0;
		}
		short cev = (!c->up_is_ws || (c->up_tx_sent >= c->up_tx_len && c->ws_up_sent == c->ws_up_len)) ? POLLIN : 0;
		short uev = 0;

		if (c->dn_sent < c->dn_len)
			cev |= POLLOUT;
		if (c->up_tx_sent < c->up_tx_len || (c->up_is_ws && c->ws_up_sent < c->ws_up_len))
			uev |= POLLOUT;
		if (c->dn_sent == c->dn_len && !c->up_eof)
			uev |= POLLIN;
		if (up_ev)
			*up_ev = uev;
		return cev;
	}

	if (c->mode == CLI_FILE_STREAM) {
		if (now >= c->last_io_ms && now - c->last_io_ms >= 30000u) {
			close_client(h, cidx);
			return 0;
		}
		/* 1. Flush HTTP headers first */
		while (c->resp_sent < c->resp_len) {
			ssize_t n = send(c->fd, c->resp_ptr + c->resp_sent,
					 c->resp_len - c->resp_sent, MSG_NOSIGNAL);

			if (n > 0) {
				c->resp_sent += (size_t)n;
				c->last_io_ms = now;
			} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				return POLLOUT;
			} else {
				close_client(h, cidx);
				return 0;
			}
		}
		/* 2. Stream bounded file chunks non-blockingly */
		for (int iter = 0; iter < 8; iter++) {
			if (c->dn_sent == c->dn_len && c->file_rem > 0) {
				size_t want = c->file_rem < HUB_PROXY_BUF_SIZE
					      ? (size_t)c->file_rem : HUB_PROXY_BUF_SIZE;
				ssize_t r = read(c->file_fd, c->dn_buf, want);

				if (r > 0) {
					c->dn_len = (size_t)r;
					c->dn_sent = 0;
					c->file_rem -= (uint64_t)r;
				} else if (r < 0 && errno == EINTR) {
					continue;
				} else {
					c->file_rem = 0;
					break;
				}
			}
			if (c->dn_sent < c->dn_len) {
				ssize_t n = send(c->fd, c->dn_buf + c->dn_sent,
						 c->dn_len - c->dn_sent, MSG_NOSIGNAL);

				if (n > 0) {
					c->dn_sent += (size_t)n;
					c->last_io_ms = now;
				} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
					return POLLOUT;
				} else {
					close_client(h, cidx);
					return 0;
				}
			} else {
				break;
			}
		}
		if (c->file_rem == 0 && c->dn_sent == c->dn_len) {
			close_client(h, cidx);
			return 0;
		}
		return POLLOUT;
	}

check_resp:
	if (c->mode == CLI_RESP) {
		if (now >= c->mode_start_ms && now - c->mode_start_ms >= RESP_TIMEOUT_MS) {
			close_client(h, cidx);
			return 0;
		}
		while (c->resp_sent < c->resp_len) {
			ssize_t n = send(c->fd, c->resp_ptr + c->resp_sent, c->resp_len - c->resp_sent, MSG_NOSIGNAL);

			if (n <= 0) {
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
					return POLLOUT;
				close_client(h, cidx);
				return 0;
			}
			c->resp_sent += (size_t)n;
		}
		close_client(h, cidx);
		return 0;
	}
	return POLLIN;
}

static void accept_clients(struct hub_server *h)
{
	for (;;) {
		int fd = accept4(h->listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		int one = 1;
		struct http_client *c = NULL;

		if (fd < 0)
			return;
		for (int i = 0; i < HTTP_CLIENTS_MAX && !c; i++)
			if (h->clients[i].fd < 0)
				c = &h->clients[i];
		if (!c) {
			close(fd);
			continue;
		}
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		memset(c, 0, sizeof(*c));
		c->fd = fd;
		c->up_fd = -1;
		c->file_fd = -1;
		c->mode = CLI_REQ;
		c->mode_start_ms = now_ms();
	}
}

/* ---- CLI parsing & main ---------------------------------------------------------------------- */

static int parse_port(const char *opt, const char *v, int *out)
{
	char *end = NULL;
	long x;

	errno = 0;
	x = strtol(v, &end, 10);
	if (end == v || *end != '\0' || errno == ERANGE || x < 0 || x > 65535) {
		say("%s: expected port in [0, 65535]", opt);
		return -1;
	}
	*out = (int)x;
	return 0;
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-hubd [--listen ADDRESS] [--port N] [--state FILE] [--net-dir DIR] [--net-state FILE]\n"
		"       [--mesh-state FILE] [--mesh-host ADDRESS] [--mesh-port N] [--status FILE] [--port-file FILE]\n"
		"       [--identify-file FILE] [--serial-file FILE] [--reboot-cmd PATH]\n"
		"       [--sniffer-script PATH] [--sniffer-run DIR] [--sniffer-port N]\n"
		"       [--sigwatch-script PATH] [--sigwatch-run DIR] [--sigwatch-port N]\n"
		"       [--gps-script PATH] [--efr32-script PATH] [--wireguard-script PATH] [--gpsview-script PATH] [--gpsview-run DIR] [--gpsview-port N] [--gpsview-raw-port N]\n"
		"       [--elrs-script PATH] [--elrs-run DIR] [--elrs-port N]\n"
		"       [--esb-script PATH] [--esb-run DIR] [--esb-pcap-port N] [--esb-http-port N]\n"
		"       [--esb-video-script PATH] [--esb-video-run DIR] [--esb-video-port N]\n"
		"       [--droneid-script PATH] [--droneid-run DIR] [--droneid-port N]\n"
		"       [--spectrum-script PATH] [--spectrum-run DIR] [--spectrum-port N]\n"
		"       [--radar-script PATH] [--radar-run DIR] [--radar-port N]\n"
		"       [--ddc-script PATH] [--ddc-run DIR] [--ddc-port N] [--ddc-rtltcp-port N]\n"
		"       [--fpv-script PATH] [--fpv-run DIR] [--fpv-port N]\n"
		"       [--wfb-script PATH] [--wfb-run DIR] [--wfb-port N]\n"
		"       [--auracast-script PATH] [--auracast-run DIR] [--auracast-port N]\n"
		"       [--tap-script PATH] [--tap-run DIR] [--tap-port N]\n"
		"       [--ism-script PATH] [--ism-run DIR] [--ism-port N] [--ism-pcap-port N]\n"
		"       [--sdr-script PATH] [--sdr-run DIR] [--sdr-port N]\n"
		"       [--tx-script PATH] [--tx-run DIR] [--tx-iq-port N] [--tx-ctl-port N]\n"
		"       [--captures-dir DIR] [--captures-cap-mb N] [--captures-cap-bytes N]\n"
		"       [--missions FILE] [--ctl-token FILE] [--ctl-port N] [--ctl-port-file FILE]\n"
		"       [--ctl-device PATH] [--reset-bin PATH] [--ctl-dry-run]\n");
	return 2;
}

static int parse_args(int argc, char **argv, struct hub_cfg *c)
{
	for (int i = 1; i < argc; i += 2) {
		const char *a = argv[i];

		if (!strcmp(a, "--ctl-dry-run")) {
			c->ctl_dry_run = 1;
			i--;
			continue;
		}
		const char *v = i + 1 < argc ? argv[i + 1] : NULL;

		if (!v)
			return -1;
		if (!strcmp(a, "--listen")) {
			struct in_addr addr;

			if (inet_pton(AF_INET, v, &addr) != 1) {
				say("--listen: invalid IPv4 address '%s'", v);
				return -1;
			}
			c->listen = v;
		} else if (!strcmp(a, "--port")) {
			if (parse_port(a, v, &c->port))
				return -1;
		} else if (!strcmp(a, "--state")) {
			c->state_file = v;
		} else if (!strcmp(a, "--net-dir")) {
			c->net_dir = v;
		} else if (!strcmp(a, "--net-state")) {
			c->net_state_file = v;
		} else if (!strcmp(a, "--mesh-state")) {
			c->mesh_state_file = v;
		} else if (!strcmp(a, "--mesh-host")) {
			struct in_addr maddr;

			if (inet_pton(AF_INET, v, &maddr) != 1) {
				say("--mesh-host: invalid IPv4 address '%s'", v);
				return -1;
			}
			c->mesh_host = v;
		} else if (!strcmp(a, "--mesh-port")) {
			if (parse_port(a, v, &c->mesh_port))
				return -1;
		} else if (!strcmp(a, "--status")) {
			c->status_file = v;
		} else if (!strcmp(a, "--port-file")) {
			c->port_file = v;
		} else if (!strcmp(a, "--identify-file")) {
			c->identify_file = v;
		} else if (!strcmp(a, "--serial-file")) {
			c->serial_file = v;
		} else if (!strcmp(a, "--reboot-cmd")) {
			c->reboot_cmd = v;
		} else if (!strcmp(a, "--gps-script")) {
			c->gps_script = v;
		} else if (!strcmp(a, "--efr32-script")) {
			c->efr32_script = v;
		} else if (!strcmp(a, "--wireguard-script")) {
			c->wireguard_script = v;
		} else if (!strcmp(a, "--sniffer-script")) {
			c->svcs[SVC_SNIFFER].script = v;
		} else if (!strcmp(a, "--sniffer-run")) {
			c->svcs[SVC_SNIFFER].run_dir = v;
		} else if (!strcmp(a, "--sniffer-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SNIFFER].pcap_port))
				return -1;
		} else if (!strcmp(a, "--sigwatch-script")) {
			c->svcs[SVC_SIGWATCH].script = v;
		} else if (!strcmp(a, "--sigwatch-run")) {
			c->svcs[SVC_SIGWATCH].run_dir = v;
		} else if (!strcmp(a, "--sigwatch-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SIGWATCH].spa_port))
				return -1;
		} else if (!strcmp(a, "--gpsview-script")) {
			c->svcs[SVC_GPSVIEW].script = v;
		} else if (!strcmp(a, "--gpsview-run")) {
			c->svcs[SVC_GPSVIEW].run_dir = v;
		} else if (!strcmp(a, "--gpsview-port")) {
			if (parse_port(a, v, &c->svcs[SVC_GPSVIEW].spa_port))
				return -1;
		} else if (!strcmp(a, "--gpsview-raw-port")) {
			if (parse_port(a, v, &c->svcs[SVC_GPSVIEW].pcap_port))
				return -1;
		} else if (!strcmp(a, "--elrs-script")) {
			c->svcs[SVC_ELRS].script = v;
		} else if (!strcmp(a, "--elrs-run")) {
			c->svcs[SVC_ELRS].run_dir = v;
		} else if (!strcmp(a, "--elrs-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ELRS].spa_port))
				return -1;
		} else if (!strcmp(a, "--esb-script")) {
			c->svcs[SVC_ESB].script = v;
		} else if (!strcmp(a, "--esb-run")) {
			c->svcs[SVC_ESB].run_dir = v;
		} else if (!strcmp(a, "--esb-pcap-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ESB].pcap_port))
				return -1;
		} else if (!strcmp(a, "--esb-http-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ESB].spa_port))
				return -1;
		} else if (!strcmp(a, "--esb-video-script")) {
			c->svcs[SVC_ESB_VIDEO].script = v;
		} else if (!strcmp(a, "--esb-video-run")) {
			c->svcs[SVC_ESB_VIDEO].run_dir = v;
		} else if (!strcmp(a, "--esb-video-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ESB_VIDEO].spa_port))
				return -1;
		} else if (!strcmp(a, "--droneid-script")) {
			c->svcs[SVC_DRONEID].script = v;
		} else if (!strcmp(a, "--droneid-run")) {
			c->svcs[SVC_DRONEID].run_dir = v;
		} else if (!strcmp(a, "--droneid-port")) {
			if (parse_port(a, v, &c->svcs[SVC_DRONEID].spa_port))
				return -1;
		} else if (!strcmp(a, "--spectrum-script")) {
			c->svcs[SVC_SPECTRUM].script = v;
		} else if (!strcmp(a, "--spectrum-run")) {
			c->svcs[SVC_SPECTRUM].run_dir = v;
		} else if (!strcmp(a, "--spectrum-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SPECTRUM].spa_port))
				return -1;
		} else if (!strcmp(a, "--radar-script")) {
			c->svcs[SVC_RADAR].script = v;
		} else if (!strcmp(a, "--radar-run")) {
			c->svcs[SVC_RADAR].run_dir = v;
		} else if (!strcmp(a, "--radar-port")) {
			if (parse_port(a, v, &c->svcs[SVC_RADAR].spa_port))
				return -1;
		} else if (!strcmp(a, "--ddc-script")) {
			c->svcs[SVC_DDC].script = v;
		} else if (!strcmp(a, "--ddc-run")) {
			c->svcs[SVC_DDC].run_dir = v;
		} else if (!strcmp(a, "--ddc-port")) {
			if (parse_port(a, v, &c->svcs[SVC_DDC].spa_port))
				return -1;
		} else if (!strcmp(a, "--ddc-rtltcp-port")) {
			if (parse_port(a, v, &c->svcs[SVC_DDC].pcap_port))
				return -1;
		} else if (!strcmp(a, "--fpv-script")) {
			c->svcs[SVC_FPV].script = v;
		} else if (!strcmp(a, "--fpv-run")) {
			c->svcs[SVC_FPV].run_dir = v;
		} else if (!strcmp(a, "--fpv-port")) {
			if (parse_port(a, v, &c->svcs[SVC_FPV].spa_port))
				return -1;
		} else if (!strcmp(a, "--wfb-script")) {
			c->svcs[SVC_WFB].script = v;
		} else if (!strcmp(a, "--wfb-run")) {
			c->svcs[SVC_WFB].run_dir = v;
		} else if (!strcmp(a, "--wfb-port")) {
			if (parse_port(a, v, &c->svcs[SVC_WFB].spa_port))
				return -1;
		} else if (!strcmp(a, "--auracast-script")) {
			c->svcs[SVC_AURACAST].script = v;
		} else if (!strcmp(a, "--auracast-run")) {
			c->svcs[SVC_AURACAST].run_dir = v;
		} else if (!strcmp(a, "--auracast-port")) {
			if (parse_port(a, v, &c->svcs[SVC_AURACAST].spa_port))
				return -1;
		} else if (!strcmp(a, "--tap-script")) {
			c->svcs[SVC_TAP].script = v;
		} else if (!strcmp(a, "--tap-run")) {
			c->svcs[SVC_TAP].run_dir = v;
		} else if (!strcmp(a, "--tap-port")) {
			if (parse_port(a, v, &c->svcs[SVC_TAP].spa_port))
				return -1;
		} else if (!strcmp(a, "--ism-script")) {
			c->svcs[SVC_ISM].script = v;
		} else if (!strcmp(a, "--ism-run")) {
			c->svcs[SVC_ISM].run_dir = v;
		} else if (!strcmp(a, "--ism-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ISM].spa_port))
				return -1;
		} else if (!strcmp(a, "--ism-pcap-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ISM].pcap_port))
				return -1;
		} else if (!strcmp(a, "--sdr-script")) {
			c->svcs[SVC_SDR].script = v;
		} else if (!strcmp(a, "--sdr-run")) {
			c->svcs[SVC_SDR].run_dir = v;
		} else if (!strcmp(a, "--sdr-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SDR].pcap_port))
				return -1;
		} else if (!strcmp(a, "--soapyremote-script")) {
			c->svcs[SVC_SOAPYREMOTE].script = v;
		} else if (!strcmp(a, "--soapyremote-run")) {
			c->svcs[SVC_SOAPYREMOTE].run_dir = v;
		} else if (!strcmp(a, "--soapyremote-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SOAPYREMOTE].pcap_port))
				return -1;
		} else if (!strcmp(a, "--soapyremote-ctl-sock")) {
			c->soapy_ctl_sock = v;
		} else if (!strcmp(a, "--sdr-state")) {
			c->sdr_state_file = v;
		} else if (!strcmp(a, "--sdr-lock")) {
			c->sdr_lock_file = v;
		} else if (!strcmp(a, "--tx-script")) {
			c->svcs[SVC_TX].script = v;
		} else if (!strcmp(a, "--tx-run")) {
			c->svcs[SVC_TX].run_dir = v;
		} else if (!strcmp(a, "--tx-iq-port")) {
			if (parse_port(a, v, &c->svcs[SVC_TX].pcap_port))
				return -1;
		} else if (!strcmp(a, "--tx-ctl-port")) {
			if (parse_port(a, v, &c->svcs[SVC_TX].spa_port))
				return -1;
		} else if (!strcmp(a, "--captures-dir")) {
			c->captures_dir = v;
		} else if (!strcmp(a, "--captures-cap-mb")) {
			char *end = NULL;
			long mb = strtol(v, &end, 10);

			if (end == v || *end != '\0' || mb < 1 || mb > 512) {
				say("--captures-cap-mb: expected integer in [1, 512]");
				return -1;
			}
			c->captures_limit_bytes = (uint64_t)mb * 1024ull * 1024ull;
		} else if (!strcmp(a, "--captures-cap-bytes")) {
			char *end = NULL;
			unsigned long long nb = strtoull(v, &end, 10);

			if (end == v || *end != '\0' || nb < HUB_CAP_MIN_LIMIT_BYTES ||
			    nb > HUB_CAP_HARD_MAX_BYTES) {
				say("--captures-cap-bytes: expected integer in [%llu, %llu]",
				    (unsigned long long)HUB_CAP_MIN_LIMIT_BYTES,
				    (unsigned long long)HUB_CAP_HARD_MAX_BYTES);
				return -1;
			}
			c->captures_limit_bytes = (uint64_t)nb;
		} else if (!strcmp(a, "--missions")) {
			c->missions_file = v;
		} else if (!strcmp(a, "--ctl-token")) {
			c->ctl_token_file = v;
		} else if (!strcmp(a, "--ctl-port")) {
			if (parse_port(a, v, &c->ctl_port))
				return -1;
		} else if (!strcmp(a, "--ctl-port-file")) {
			c->ctl_port_file = v;
		} else if (!strcmp(a, "--ctl-device")) {
			c->ctl_device = v;
		} else if (!strcmp(a, "--reset-bin")) {
			c->reset_bin = v;
		} else {
			say("unknown option: %s", a);
			return -1;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	/* Multicall entry for on-unit SSH/CLI w1700k-sdrctl (zero extra binary bloat in SquashFS). */
	if (argc >= 1 && argv[0]) {
		const char *base = strrchr(argv[0], '/');

		base = base ? base + 1 : argv[0];
		if (strcmp(base, "w1700k-sdrctl") == 0)
			return sdrctl_main(argc, argv);
	}
	if (argc >= 2 && strcmp(argv[1], "--sdrctl") == 0)
		return sdrctl_main(argc - 1, argv + 1);

	struct hub_server *h = calloc(1, sizeof(*h));

	if (!h)
		return 1;
	h->listener = -1;
	h->job.pid = -1;
	h->job.pipe_fd = -1;
	h->job.client_idx = -1;
	const char *env_identify = getenv("W1700K_LED_IDENTIFY_FILE");
	const char *env_serial = getenv("W1700K_SERIAL_FILE");
	const char *env_reboot = getenv("W1700K_REBOOT_CMD");
	const char *env_wg = getenv("W1700K_WIREGUARD_SCRIPT");

	h->cfg = (struct hub_cfg){
		.listen = "0.0.0.0",
		.port = 80,
		.state_file = "/tmp/w1700k-state.json",
		.net_dir = "/sys/class/net",
		.net_state_file = "/run/w1700k-net/state.json",
		.mesh_state_file = "/run/w1700k-mesh/state.json",
		.mesh_host = "127.0.0.1",
		.mesh_port = 57024,
		.identify_file = (env_identify && env_identify[0]) ? env_identify : HUB_IDENTIFY_DEFAULT_FILE,
		.serial_file = (env_serial && env_serial[0]) ? env_serial : HUB_SERIAL_DEFAULT_FILE,
		.reboot_cmd = (env_reboot && env_reboot[0]) ? env_reboot : HUB_REBOOT_DEFAULT_CMD,
		.gps_script = "/usr/sbin/w1700k-gps",
		.efr32_script = "/usr/sbin/w1700k-efr32",
		.wireguard_script = (env_wg && env_wg[0]) ? env_wg : "/usr/sbin/w1700k-wireguard",
		.captures_dir = HUB_CAP_DEFAULT_DIR,
		.captures_limit_bytes = HUB_CAP_HARD_MAX_BYTES,
		.missions_file = PATROL_DEFAULT_MISSIONS_FILE,
		.ctl_token_file = NULL,
		.ctl_port = CTLD_DEFAULT_PORT,
		.ctl_port_file = NULL,
		.ctl_device = "/dev/w1700k-sdr",
		.reset_bin = "/usr/sbin/mt7996-download",
		.ctl_dry_run = 0,
		.svcs = {
			[SVC_SNIFFER] = {
				.id = "sniffer",
				.name = "Tri-Band 802.11 Wi-Fi Sniffer",
				.daemon = "w1700k-sniffd",
				.description = "Simultaneous tri-band capture: 2.4 GHz wideband IQ (ch 1-13, 802.11b/g/n 20 MHz 1SS, no hopping) + 5 GHz (UNII-1/2A/2C/3) & 6 GHz (15 PSC) HW MAC mgmt sweep (802.11a/n/ac/ax/be) over GPS-tagged PCAPng-over-IP",
				.script = "/usr/sbin/w1700k-sniffer",
				.run_dir = "/run/w1700k-sniffer",
				.spa_port = 0,
				.pcap_port = 57012,
			},
			[SVC_SIGWATCH] = {
				.id = "sigwatch",
				.name = "Counter-Surveillance (SigWatch)",
				.daemon = "w1700k-sigwatchd",
				.description = "Unified tri-band Wi-Fi + passive EFR32MG21 BLE detector (Flock/ALPR, Axon/LE, Ray-Ban Meta, AirTag/DULT, ASTM F3411 Drone Remote ID, skimmers, RF attacks) with decaying threat score & Live Scope SPA (companion to w1700k-sniffd)",
				.script = "/usr/sbin/w1700k-sigwatch",
				.run_dir = "/run/w1700k-sigwatch",
				.spa_port = 57018,
				.pcap_port = 0,
			},
			[SVC_GPSVIEW] = {
				.id = "gpsview",
				.name = "GNSS / GPS Viewer (WAAS & RTK)",
				.daemon = "w1700k-gpsd",
				.description = "Live AG3352 GNSS telemetry SPA (polar skyplot, C/N0, DOP/GST 1σ, weighted static survey, NMEA console). Defaults to WAAS/SBAS ON; live RTK RTCM3 MSM4/MSM7/Base stream on :57020 while running (auto-resets on stop) + clean NMEA mirror on 127.0.0.1:57021",
				.script = "/usr/sbin/w1700k-gpsview",
				.run_dir = "/run/w1700k-gpsview",
				.spa_port = 57019,
				.pcap_port = 57020,
			},
			[SVC_SPECTRUM] = {
				.id = "spectrum",
				.name = "Spectrum Analyzer (2.4 / 5 / 6 GHz)",
				.daemon = "w1700k-specd",
				.description = "Low-CPU multi-band ICAP0 snapshot spectrum analyzer & scrolling waterfall SPA (selectable 2.4 / 5 / 6 GHz bands, Wi-Fi channel guides, peak hold, occupancy %; ~0% CPU with no viewers)",
				.script = "/usr/sbin/w1700k-spectrum",
				.run_dir = "/run/w1700k-spectrum",
				.spa_port = 57022,
				.pcap_port = 0,
			},
			[SVC_RADAR] = {
				.id = "radar",
				.name = "Wi-Fi Micro-Doppler Radar",
				.daemon = "w1700k-radard",
				.description = "Passive 2.4 / 5 / 6 GHz dual-RX OFDM CSI micro-Doppler, motion & respiration sensing SPA (direct irregular-time DFT, beacon/data isolation, signed radial velocity)",
				.script = "/usr/sbin/w1700k-radar",
				.run_dir = "/run/w1700k-radar",
				.spa_port = 57023,
				.pcap_port = 0,
			},
			[SVC_ELRS] = {
				.id = "elrs",
				.name = "ExpressLRS 2.4 GHz",
				.daemon = "w1700k-elrsd",
				.description = "Passive LoRa & FLRC FHSS tracker, CRSF/MAVLink telemetry",
				.script = "/usr/sbin/w1700k-elrs",
				.run_dir = "/run/w1700k-elrs",
				.spa_port = 57013,
				.pcap_port = 0,
			},
			[SVC_ESB] = {
				.id = "esb",
				.name = "nRF24 / ESB / XN297",
				.daemon = "w1700k-esbd",
				.description = "126-channel 2.4 GHz GFSK Enhanced ShockBurst & XN297 sniffer",
				.script = "/usr/sbin/w1700k-esb",
				.run_dir = "/run/w1700k-esb",
				.spa_port = 57015,
				.pcap_port = 57014,
			},
			[SVC_ESB_VIDEO] = {
				.id = "esb-video",
				.name = "ESB Video Monitor",
				.daemon = "w1700k-esb-videod",
				.description = "Live 2.4 GHz nRF24/ESB 4:2:0 JPEG video decoder & FHSS monitor (optional companion to w1700k-esbd)",
				.script = "/usr/sbin/w1700k-esb-video",
				.run_dir = "/run/w1700k-esb-video",
				.spa_port = 57017,
				.pcap_port = 0,
			},
			[SVC_DRONEID] = {
				.id = "droneid",
				.name = "DJI OcuSync DroneID",
				.daemon = "w1700k-droneidd",
				.description = "Passive OcuSync OFDM/Turbo RemoteID telemetry & RF classifier",
				.script = "/usr/sbin/w1700k-droneid",
				.run_dir = "/run/w1700k-droneid",
				.spa_port = 57016,
				.pcap_port = 0,
			},
			[SVC_DDC] = {
				.id = "ddc",
				.name = "1 GbE Narrowband DDC Exporter",
				.daemon = "w1700k-ddcd",
				.description = "4-VFO wideband-to-narrowband digital downconverter exporting 1.25–20 Msps CS16/CF32/CU8 over TCP/UDP plus rtl_tcp (:1234) over plain 1 GbE",
				.script = "/usr/sbin/w1700k-ddc",
				.run_dir = "/run/w1700k-ddc",
				.spa_port = 57025,
				.pcap_port = 1234,
			},
			[SVC_FPV] = {
				.id = "fpv",
				.name = "Analog 5.8 / 2.4 GHz FPV Video",
				.daemon = "w1700k-fpvd",
				.description = "Live 5.8 GHz (48 ch: Raceband/FatShark/Boscam/Lowband) & 2.4 GHz analog NTSC/PAL FM video receiver with dual-RX diversity, auto-scanner & MJPEG SPA",
				.script = "/usr/sbin/w1700k-fpv",
				.run_dir = "/run/w1700k-fpv",
				.spa_port = 57030,
				.pcap_port = 0,
			},
			[SVC_WFB] = {
				.id = "wfb",
				.name = "OpenIPC / WFB-ng 5.8 GHz HD FPV",
				.daemon = "w1700k-wfbd",
				.description = "Zero-contention companion to w1700k-sniffd (:57012) with GF(2^8) RS FEC recovery, optional ChaCha20-Poly1305 AEAD & browser WebCodecs H.264/H.265 GPU live player",
				.script = "/usr/sbin/w1700k-wfb",
				.run_dir = "/run/w1700k-wfb",
				.spa_port = 57031,
				.pcap_port = 0,
			},
			[SVC_AURACAST] = {
				.id = "auracast",
				.name = "BLE Audio / Auracast BIS + LC3",
				.daemon = "w1700k-auracastd",
				.description = "Live 2.4 GHz BLE 5.x Extended Advertising, BIGInfo/BASE, AES-128-CCM & pure-C LC3 broadcast audio receiver with muted-by-default WebAudio SPA",
				.script = "/usr/sbin/w1700k-auracast",
				.run_dir = "/run/w1700k-auracast",
				.spa_port = 57032,
				.pcap_port = 0,
			},
			[SVC_TAP] = {
				.id = "tap",
				.name = "Inline 1G/10G L2 Network Tap",
				.daemon = "w1700k-tapd",
				.description = "Strictly passive AF_PACKET L2/L3/L4/TLS tap (zero TX, zero radio conflict) with /work/captures/tap PCAPng RAM ring & LLDP/CDP/VLAN/ARP/DHCP/DNS/JA4 SPA",
				.script = "/usr/sbin/w1700k-tap",
				.run_dir = "/run/w1700k-tap",
				.spa_port = 57033,
				.pcap_port = 0,
			},
			[SVC_ISM] = {
				.id = "ism",
				.name = "2.4 GHz Multi-Protocol ISM Sniffer",
				.daemon = "w1700k-ismd",
				.description = "Wideband 160 Msps 40-ch BLE 1M/2M (Adv + Data) & 16-ch IEEE 802.15.4 Zigbee/Thread/Matter sniffer with Dual-LinkType PCAPng (:57035) and passive security audit SPA (:57034)",
				.script = "/usr/sbin/w1700k-ism",
				.run_dir = "/run/w1700k-ism",
				.spa_port = 57034,
				.pcap_port = 57035,
			},
			[SVC_SDR] = {
				.id = "sdr",
				.name = "Wideband SDR IQ Stream",
				.daemon = "w1700k-sdrd",
				.description = "Raw 2.4 / 5 / 6 GHz wideband UDP IQ export (40–320 Msps) for w1700k-stream, w1700k-spectrum, sdr-recv & SoapySDR",
				.script = "/usr/sbin/w1700k-sdr",
				.run_dir = "/run/w1700k-sdr",
				.spa_port = 0,
				.pcap_port = 7700,
			},
			[SVC_TX] = {
				.id = "tx",
				.name = "Full-Duplex 3-Band TX SDR",
				.daemon = "w1700k-txd",
				.description = "Arbitrary-IQ 2.4 / 5 / 6 GHz TX server (TCP/UDP :7701 IQ, TCP :7702 JSON) for GNU Radio & SoapySDR; defaults strictly to on-die loopback (ePA OFF)",
				.script = "/usr/sbin/w1700k-tx",
				.run_dir = "/run/w1700k-tx",
				.spa_port = 7702,
				.pcap_port = 7701,
			},
			[SVC_SOAPYREMOTE] = {
				.id = "soapyremote",
				.name = "SoapyRemote SDR (Tier 2)",
				.daemon = "w1700k-soapyremoted",
				.description = "General-purpose SoapyRemote v0x000400 RPC & UDP CS12/CS16 streaming (:55132) with kernel offload (40-320 Msps) and auto-DDC narrowband zoom (<=20 Msps)",
				.script = "/usr/sbin/w1700k-soapyremote",
				.run_dir = "/run/w1700k-soapyremote",
				.spa_port = 0,
				.pcap_port = 55132,
			},
		},
	};

	if (parse_args(argc, argv, &h->cfg)) {
		free(h);
		return usage();
	}
	/* Read and cache runtime hardware serial once at startup (DT / override -> RO calibration MTD). */
	read_unit_serial(h->cfg.serial_file, h->unit_serial, sizeof(h->unit_serial));

	h->addr.sin_family = AF_INET;
	h->addr.sin_port = htons((uint16_t)h->cfg.port);
	if (inet_pton(AF_INET, h->cfg.listen, &h->addr.sin_addr) != 1) {
		free(h);
		return usage();
	}
	h->bound_port = h->cfg.port;
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
		h->clients[i].fd = -1;
		h->clients[i].up_fd = -1;
		h->clients[i].file_fd = -1;
	}
	{
		struct hub_cap_ports cports = {
			.sniffer_port = h->cfg.svcs[SVC_SNIFFER].pcap_port,
			.esb_port = h->cfg.svcs[SVC_ESB].pcap_port,
			.gps_rtcm_port = h->cfg.svcs[SVC_GPSVIEW].pcap_port,
			.gps_http_port = h->cfg.svcs[SVC_GPSVIEW].spa_port,
		};

		hub_cap_init(&h->captures, h->cfg.captures_dir, h->cfg.captures_limit_bytes, &cports);
	}
	patrol_init(&h->patrol, hub_patrol_is_installed, h);
	if (h->cfg.missions_file && h->cfg.missions_file[0])
		(void)patrol_load_missions_file(&h->patrol, h->cfg.missions_file);
	h->radio_buf = malloc(16384);
	h->svc_buf = malloc(SVC_JSON_MAX);
	h->resp_buf = malloc(RESP_BUF_MAX);
	h->mesh_buf = malloc(32768);
	h->aux_buf = malloc(8192);
	if (!h->radio_buf || !h->svc_buf || !h->resp_buf || !h->mesh_buf || !h->aux_buf) {
		free(h->radio_buf);
		free(h->svc_buf);
		free(h->resp_buf);
		free(h->mesh_buf);
		free(h->aux_buf);
		free(h);
		return 1;
	}

	struct sigaction sa = { .sa_handler = on_signal };

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	listen_on(h);
	if (h->listener < 0)
		write_hub_status(h);

	uint64_t last_bind_ms = now_ms();

	{
		struct ctld_cfg ccfg = {
			.listen = h->cfg.listen,
			.port = h->cfg.ctl_port,
			.token_path = h->cfg.ctl_token_file,
			.port_file = h->cfg.ctl_port_file,
			.state_file = h->cfg.state_file,
			.device_path = h->cfg.ctl_device,
			.dry_run = h->cfg.ctl_dry_run,
		};

		(void)ctld_init(&h->ctld, &ccfg, last_bind_ms);
	}

	cpu_meter_sample(&h->cpu, last_bind_ms);

	while (!stopping) {
		struct pollfd fds[HTTP_CLIENTS_MAX * 2 + CTLD_MAX_CLIENTS + 6];
		int n = 0;
		uint64_t now = now_ms();
		short cap_ev = 0, cap_gps_ev = 0;

		cpu_meter_tick(&h->cpu, now);

		if (h->listener < 0 && now - last_bind_ms >= REBIND_MS) {
			listen_on(h);
			last_bind_ms = now;
		}
		if (h->job.active)
			job_step(h, now);
		hub_patrol_step(h, now);
		hub_cap_step(&h->captures, now, &cap_ev, &cap_gps_ev);
		ctld_step(&h->ctld, now);
		if (h->listener >= 0)
			fds[n++] = (struct pollfd){ .fd = h->listener, .events = POLLIN };
		if (h->job.active && h->job.pipe_fd >= 0)
			fds[n++] = (struct pollfd){ .fd = h->job.pipe_fd, .events = POLLIN };
		if (h->captures.stream_fd >= 0 && cap_ev)
			fds[n++] = (struct pollfd){ .fd = h->captures.stream_fd, .events = cap_ev };
		if (h->captures.gps_fd >= 0 && cap_gps_ev)
			fds[n++] = (struct pollfd){ .fd = h->captures.gps_fd, .events = cap_gps_ev };
		n += ctld_fill_pollfds(&h->ctld, fds + n,
				       (int)(sizeof(fds) / sizeof(fds[0])) - n, now);
		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			struct http_client *c = &h->clients[i];

			if (c->fd < 0)
				continue;
			short up_ev = 0;
			short ev = step_client(h, i, now, &up_ev);

			if (c->fd >= 0 && ev)
				fds[n++] = (struct pollfd){ .fd = c->fd, .events = ev };
			if (c->fd >= 0 && c->up_fd >= 0 && up_ev)
				fds[n++] = (struct pollfd){ .fd = c->up_fd, .events = up_ev };
		}
		poll(fds, (nfds_t)n, TICK_MS);
		if (h->listener >= 0)
			accept_clients(h);
		ctld_step(&h->ctld, now_ms());
	}

	job_abort(h);
	ctld_cleanup(&h->ctld);
	hub_cap_cleanup(&h->captures);
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++)
		if (h->clients[i].fd >= 0)
			close_client(h, i);
	if (h->listener >= 0)
		close(h->listener);
	if (h->cfg.status_file)
		unlink(h->cfg.status_file);
	if (h->cfg.port_file)
		unlink(h->cfg.port_file);
	free(h->radio_buf);
	free(h->svc_buf);
	free(h->resp_buf);
	free(h->mesh_buf);
	free(h->aux_buf);
	free(h);
	return 0;
}
