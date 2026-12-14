/* SPDX-License-Identifier: MIT
 * w1700k-gpsd: Full GNSS / GPS Viewer, WAAS/SBAS & RTCM3/RTK control daemon.
 *
 *   - Opens /dev/ttyS2 (921600 8N1) with flock(), defaults volatilely to WAAS ON
 *     ($PAIR410,1 + $PAIR400,2) and RTCM3 OFF.
 *   - Allows live switching (zero reboot) between WAAS, Standard L1, RTK MSM4,
 *     RTK MSM7, and RTK Base (MSM7 + 1005) + 1/2/5/10 Hz fix rate while running.
 *   - On exit, automatically disables RTCM3 raw output and restores WAAS ON so
 *     RTK binary output is strictly active only while this service runs.
 *   - Serves rich SPA + JSON + SSE on HTTP :57019, raw NMEA+RTCM3 TCP on :57020
 *     (for RTKLIB tcpcli://), and clean NMEA-only TCP on 127.0.0.1:57021 so
 *     on-unit sniffers can share GPS simultaneously.
 */
#define _GNU_SOURCE
#include "gpsd.h"
#include "rtk_solver.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include) && __has_include(<linux/serial.h>)
#include <linux/serial.h>
#define HAVE_SERIAL_TYPE 1
#endif

#define MAX_HTTP_CLIENTS     16
#define MAX_RAW_CLIENTS      16
#define MAX_NMEA_CLIENTS     24
#define RAW_CLIENT_OBUF      32768u
#define NMEA_CLIENT_OBUF     16384u
#define CLIENT_STALL_MS      5000u
#define NMEA_CACHE_MAX_AGE_MS 3000u
#define NMEA_CACHE_MAX_GSA   6
#define NMEA_CACHE_LINE_MAX  256
#define PAIR_Q_MAX           32
#define JSON_CAP             65536
#define REQ_MAX              4096

#define AGNSS_MAX_PEERS            16
#define AGNSS_HTTP_BUF_MAX         32768u
#define AGNSS_CONNECT_TIMEOUT_MS   2000u
#define AGNSS_IO_TIMEOUT_MS        3000u
#define AGNSS_FRESH_MAX_MS         5000u
#define AGNSS_UART_INIT_DELAY_MS   2000u
#define AGNSS_INJECT_COOLDOWN_MS   60000u
#define AGNSS_NO_PEER_RETRY_MS     15000u
#define AGNSS_PAIR010_DEBOUNCE_MS  3000u
#define AGNSS_MAX_AUTO_EPISODE     5
#define AGNSS_UTC_MIN_SEC          1704067200LL  /* 2024-01-01T00:00:00Z */
#define AGNSS_UTC_MAX_SEC          4102444800LL  /* 2100-01-01T00:00:00Z */

#define RAW_TAG_BASE         MAX_HTTP_CLIENTS
#define NMEA_TAG_BASE        (RAW_TAG_BASE + MAX_RAW_CLIENTS)

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* ---- Safe string builder ---- */
struct sb {
	char *buf;
	size_t cap;
	size_t len;
};

static void sb_init(struct sb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct sb *s, const char *str)
{
	if (!str || s->len + 1 >= s->cap)
		return;
	size_t n = strlen(str);
	size_t avail = s->cap - 1 - s->len;

	if (n > avail)
		n = avail;
	memcpy(s->buf + s->len, str, n);
	s->len += n;
	s->buf[s->len] = '\0';
}

static void sb_printf(struct sb *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_printf(struct sb *s, const char *fmt, ...)
{
	if (s->len + 1 >= s->cap)
		return;
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);
	va_end(ap);
	if (n <= 0)
		return;
	if ((size_t)n >= s->cap - s->len)
		s->len = s->cap - 1;
	else
		s->len += (size_t)n;
}

static void sb_json_str(struct sb *s, const char *str)
{
	sb_puts(s, "\"");
	if (str) {
		for (const unsigned char *p = (const unsigned char *)str; *p; p++) {
			if (*p == '"' || *p == '\\') {
				char esc[3] = { '\\', (char)*p, '\0' };
				sb_puts(s, esc);
			} else if (*p == '\n') {
				sb_puts(s, "\\n");
			} else if (*p == '\r') {
				sb_puts(s, "\\r");
			} else if (*p == '\t') {
				sb_puts(s, "\\t");
			} else if (*p >= 0x20 && *p < 0x7f) {
				char ch[2] = { (char)*p, '\0' };
				sb_puts(s, ch);
			}
		}
	}
	sb_puts(s, "\"");
}

static int json_get_str(const char *json, const char *key, char *out, size_t cap)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p)
		return 0;
	p = strchr(p + strlen(pat), ':');
	if (!p)
		return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '"')
		return 0;
	p++;
	size_t n = 0;

	while (*p && *p != '"' && n + 1 < cap) {
		if (*p == '\\' && p[1])
			p++;
		out[n++] = *p++;
	}
	out[n] = '\0';
	return *p == '"';
}

static int json_get_int(const char *json, const char *key, int *out)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p)
		return 0;
	p = strchr(p + strlen(pat), ':');
	if (!p)
		return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;
	long v = strtol(p, &end, 10);

	if (!end || end == p)
		return 0;
	*out = (int)v;
	return 1;
}

static int json_get_bool(const char *json, const char *key, int *out)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p)
		return 0;
	p = strchr(p + strlen(pat), ':');
	if (!p)
		return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (!strncmp(p, "true", 4)) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5)) {
		*out = 0;
		return 1;
	}
	if (*p == '0' || *p == '1') {
		*out = (*p == '1');
		return 1;
	}
	return 0;
}

static int json_get_double(const char *json, const char *key, double *out)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p)
		return 0;
	p = strchr(p + strlen(pat), ':');
	if (!p)
		return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '-' && *p != '+' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;
	double v = strtod(p, &end);

	if (!end || end == p || !isfinite(v))
		return 0;
	*out = v;
	return 1;
}

static int json_get_int64(const char *json, const char *key, int64_t *out)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p || !out)
		return 0;
	p = strchr(p + strlen(pat), ':');
	if (!p)
		return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (!end || end == p || errno == ERANGE)
		return 0;
	*out = (int64_t)v;
	return 1;
}

/* Returns 0 if key absent, 1 if valid int array parsed, -1 if malformed. */
static int json_get_int_array(const char *json, const char *key, int *out, int max_n, int *out_n)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p)
		return 0;
	p = strchr(p + strlen(pat), ':');
	if (!p)
		return -1;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '[')
		return -1;
	p++;
	int n = 0;

	for (;;) {
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
			p++;
		if (*p == ']') {
			*out_n = n;
			return 1;
		}
		if (*p != '-' && !isdigit((unsigned char)*p))
			return -1;
		char *end = NULL;
		long v = strtol(p, &end, 10);

		if (!end || end == p)
			return -1;
		if (n >= max_n)
			return -1;
		out[n++] = (int)v;
		p = end;
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
			p++;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == ']') {
			*out_n = n;
			return 1;
		}
		return -1;
	}
}

static void write_file_atomic(const char *path, const char *content)
{
	if (!path || !*path)
		return;
	char tmp[512];

	if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
		return;
	FILE *f = fopen(tmp, "wb");

	if (!f)
		return;
	size_t len = strlen(content);
	int ok = (fwrite(content, 1, len, f) == len);

	if (fclose(f) != 0 || !ok) {
		unlink(tmp);
		return;
	}
	rename(tmp, path);
}

/* ---- PAIR Command Queue ---- */
struct pair_cmd {
	int cmd_id;
	char body[96];
	int is_auto;
	int tries;
	uint64_t first_tx_ms;
	uint64_t last_tx_ms;
};

struct agnss_peer {
	char node_id[32];
	char ip[64];
	int port;
};

enum agnss_http_phase {
	AGNSS_HTTP_IDLE = 0,
	AGNSS_HTTP_CONNECTING = 1,
	AGNSS_HTTP_SENDING = 2,
	AGNSS_HTTP_RECVING = 3,
};

struct http_client {
	int fd;
	int is_sse;
	int is_rtcm_dl;
	uint64_t dl_end_ms;
	char req[REQ_MAX];
	size_t req_len;
	char *resp;
	size_t resp_len;
	size_t resp_sent;
	int owns_resp;
	uint64_t last_ms;
	uint64_t stall_since_ms;
};

struct stream_client {
	int fd;
	int is_unix;
	int allow_tx;		/* 1 only for root-only local --raw-unix bidirectional link */
	uint8_t *obuf;
	size_t ocap;
	size_t olen;
	uint64_t stall_since_ms;
};

struct nmea_cache_line {
	char buf[NMEA_CACHE_LINE_MAX];
	size_t len;
	uint64_t ts_ms;
};

struct gpsd_app {
	char listen_ip[64];
	int http_port;
	int raw_port;
	int nmea_port;
	char nmea_unix_path[104];
	char raw_unix_path[104];
	char dev_path[256];
	long baud;
	char status_path[256];
	char port_file[256];

	int uart_fd;
	int uart_writable;
	char port_state[32];
	char port_error[512];
	uint64_t last_open_try_ms;
	uint64_t uart_rx_bytes;
	uint64_t uart_tx_bytes;
	uint64_t uart_last_rx_ms;
	uint64_t uart_last_kick_ms;
	int uart_esc_pending;
	uint8_t uart_tx_buf[4096];
	size_t uart_tx_len;

	int http_listen_fd;
	int raw_listen_fd;
	int nmea_listen_fd;
	int raw_unix_listen_fd;
	int nmea_unix_listen_fd;
	int bound_http_port;

	struct http_client http[MAX_HTTP_CLIENTS];
	struct stream_client raw_clients[MAX_RAW_CLIENTS];
	struct stream_client nmea_clients[MAX_NMEA_CLIENTS];
	uint64_t dropped_slow_clients;

	/* Latest clean NMEA epoch cache for instant fix replay on consumer connect */
	struct nmea_cache_line cache_gga;
	struct nmea_cache_line cache_rmc;
	struct nmea_cache_line cache_gst;
	struct nmea_cache_line cache_gsa[NMEA_CACHE_MAX_GSA];
	int cache_gsa_count;
	char cache_epoch_tod[16];

	struct pair_cmd pq[PAIR_Q_MAX];
	int pq_head;
	int pq_count;
	uint64_t pq_hold_until_ms;
	uint64_t last_orphan_jam_ms;

	struct gnss_state st;
	int set_clock;
	int clock_doubted;
	int64_t clock_doubted_off_ms;
	uint64_t clock_sets;
	int clock_err;
	char *json_buf;
	uint64_t last_status_ms;
	uint64_t last_sse_ms;

	/* On-device Mesh RTK Solver & non-blocking Base RTCM3 TCP client */
	struct rtk_solver rtk;
	char mesh_state_path[256];
	int rtk_explicit;           /* 1 if controlled via CLI --rtk-base or manual POST */
	int rtk_enabled;            /* 1 if solver currently active */
	int rtk_auto_disabled;      /* 1 if user explicitly disabled auto-solving */
	int rtk_allow_loopback;     /* 1 if bound to loopback or CLI passed loopback base */
	char rtk_manual_ip[64];
	int rtk_manual_port;
	char rtk_disc_node[32];
	char rtk_disc_ip[64];
	int rtk_disc_port;
	int rtk_disc_valid;
	char rtk_target_node[32];
	char rtk_target_ip[64];
	int rtk_target_port;
	int rtk_base_fd;
	int rtk_link_state;         /* 0=IDLE, 1=CONNECTING, 2=CONNECTED */
	uint64_t rtk_conn_start_ms;
	uint64_t rtk_last_rx_ms;
	uint64_t rtk_next_try_ms;
	uint32_t rtk_backoff_ms;
	uint64_t rtk_last_poll_mesh_ms;
	int rtk_auto_switched_mode; /* 1 if we auto-switched WAAS/standard -> rtk_msm7 */
	int rtk_mode_pinned;        /* 1 if operator manually pinned waas/standard via /api/control */
	enum gps_op_mode rtk_saved_mode;
	char rtk_last_err[96];
	uint64_t rtk_scope_last_epochs;
	uint64_t rtk_scope_last_solved_ms;

	/* Automatic Mesh A-GNSS Time & Position Aiding ($PAIR590 + $PAIR600) */
	int agnss_enabled;
	int agnss_allow_loopback;
	char agnss_cli_ip[64];
	int agnss_cli_port;
	char agnss_state[16];
	char agnss_source_node[32];
	char agnss_source_ip[64];
	char agnss_last_error[96];
	uint64_t agnss_injected_count;
	int agnss_auto_count;
	int agnss_prev_have_fix;
	int agnss_time_ack;
	int agnss_loc_ack;
	int agnss_loc_supported;
	uint64_t agnss_uart_open_ms;
	uint64_t agnss_last_inject_ms;
	uint64_t agnss_last_sweep_ms;
	uint64_t agnss_next_try_ms;
	int agnss_pair010_pending;
	int64_t agnss_inject_utc_ms;
	uint64_t agnss_inject_mono_ms;

	/* Non-blocking A-GNSS HTTP peer fetch client */
	int agnss_fd;
	enum agnss_http_phase agnss_http_phase;
	int agnss_fallback_status;
	int agnss_manual_req;
	char agnss_req[256];
	size_t agnss_req_len;
	size_t agnss_req_sent;
	char *agnss_resp;
	size_t agnss_resp_len;
	int agnss_resp_truncated;
	uint64_t agnss_phase_start_ms;
	uint64_t agnss_req_sent_ms;
	struct agnss_peer agnss_candidates[AGNSS_MAX_PEERS];
	int agnss_cand_count;
	int agnss_cand_idx;
	int agnss_peer_cursor;
};

static int agnss_utc_sec_valid(int64_t sec)
{
	return sec >= AGNSS_UTC_MIN_SEC && sec < AGNSS_UTC_MAX_SEC;
}

static int agnss_utc_ms_valid(int64_t utc_ms)
{
	return utc_ms >= AGNSS_UTC_MIN_SEC * 1000LL && utc_ms < AGNSS_UTC_MAX_SEC * 1000LL;
}

static int agnss_format_utc_iso(int64_t utc_ms, char *date_out, size_t dcap,
				char *time_out, size_t tcap)
{
	if (!agnss_utc_ms_valid(utc_ms))
		return 0;
	int64_t sec64 = utc_ms / 1000LL;
	int64_t ms64 = utc_ms % 1000LL;

	if (ms64 < 0) {
		ms64 += 1000LL;
		sec64--;
	}
	if (!agnss_utc_sec_valid(sec64))
		return 0;
	time_t t = (time_t)sec64;
	struct tm tm;

	if (!gmtime_r(&t, &tm))
		return 0;
	int yy = tm.tm_year + 1900;
	int mo = tm.tm_mon + 1;
	int dd = tm.tm_mday;
	int hh = tm.tm_hour;
	int mi = tm.tm_min;
	int ss = tm.tm_sec;

	if (yy < 2024 || yy > 2099 || mo < 1 || mo > 12 || dd < 1 || dd > 31 ||
	    hh < 0 || hh > 23 || mi < 0 || mi > 59 || ss < 0 || ss > 60)
		return 0;
	if (date_out && dcap > 0) {
		int n = snprintf(date_out, dcap, "%04u-%02u-%02u",
				 (unsigned)yy, (unsigned)mo, (unsigned)dd);
		if (n <= 0 || (size_t)n >= dcap)
			return 0;
	}
	if (time_out && tcap > 0) {
		int n = snprintf(time_out, tcap, "%02u:%02u:%02u.%03u",
				 (unsigned)hh, (unsigned)mi, (unsigned)ss, (unsigned)ms64);
		if (n <= 0 || (size_t)n >= tcap)
			return 0;
	}
	return 1;
}

static int agnss_format_pair590(int64_t utc_ms, char *out, size_t cap)
{
	if (!out || cap < 32 || !agnss_utc_ms_valid(utc_ms))
		return 0;
	int64_t sec64 = (utc_ms + 500LL) / 1000LL;

	if (!agnss_utc_sec_valid(sec64))
		return 0;
	time_t t = (time_t)sec64;
	struct tm tm;

	if (!gmtime_r(&t, &tm))
		return 0;
	int yy = tm.tm_year + 1900;
	int mo = tm.tm_mon + 1;
	int dd = tm.tm_mday;
	int hh = tm.tm_hour;
	int mi = tm.tm_min;
	int ss = tm.tm_sec;

	if (yy < 2024 || yy > 2099 || mo < 1 || mo > 12 || dd < 1 || dd > 31 ||
	    hh < 0 || hh > 23 || mi < 0 || mi > 59 || ss < 0 || ss > 59)
		return 0;
	int n = snprintf(out, cap, "PAIR590,%04u,%02u,%02u,%02u,%02u,%02u",
			 (unsigned)yy, (unsigned)mo, (unsigned)dd,
			 (unsigned)hh, (unsigned)mi, (unsigned)ss);

	return (n > 0 && (size_t)n < cap) ? 1 : 0;
}

static int agnss_parse_iso_utc(const char *date_s, const char *time_s, int64_t *utc_ms_out)
{
	if (!date_s || !time_s || !utc_ms_out)
		return 0;
	if (strlen(date_s) != 10 || date_s[4] != '-' || date_s[7] != '-')
		return 0;
	for (int i = 0; i < 10; i++) {
		if (i == 4 || i == 7)
			continue;
		if (!isdigit((unsigned char)date_s[i]))
			return 0;
	}
	size_t tlen = strlen(time_s);

	if (tlen < 8 || time_s[2] != ':' || time_s[5] != ':')
		return 0;
	for (int i = 0; i < 8; i++) {
		if (i == 2 || i == 5)
			continue;
		if (!isdigit((unsigned char)time_s[i]))
			return 0;
	}
	int ms = 0;

	if (tlen > 8) {
		if (time_s[8] != '.' || tlen == 9)
			return 0;
		for (size_t i = 9; i < tlen; i++) {
			if (!isdigit((unsigned char)time_s[i]))
				return 0;
		}
		double frac = strtod(time_s + 8, NULL);

		if (!isfinite(frac) || frac < 0.0 || frac >= 1.0)
			return 0;
		ms = (int)llround(frac * 1000.0);
		if (ms > 999)
			ms = 999;
	}
	int yy = (date_s[0] - '0') * 1000 + (date_s[1] - '0') * 100 +
		 (date_s[2] - '0') * 10 + (date_s[3] - '0');
	int mo = (date_s[5] - '0') * 10 + (date_s[6] - '0');
	int dd = (date_s[8] - '0') * 10 + (date_s[9] - '0');
	int hh = (time_s[0] - '0') * 10 + (time_s[1] - '0');
	int mi = (time_s[3] - '0') * 10 + (time_s[4] - '0');
	int ss = (time_s[6] - '0') * 10 + (time_s[7] - '0');

	if (yy < 2024 || yy > 2099 || mo < 1 || mo > 12 || dd < 1 || dd > 31 ||
	    hh < 0 || hh > 23 || mi < 0 || mi > 59 || ss < 0 || ss > 59)
		return 0;
	struct tm tm;

	memset(&tm, 0, sizeof(tm));
	tm.tm_year = yy - 1900;
	tm.tm_mon = mo - 1;
	tm.tm_mday = dd;
	tm.tm_hour = hh;
	tm.tm_min = mi;
	tm.tm_sec = ss;
	time_t sec = timegm(&tm);

	if (!agnss_utc_sec_valid((int64_t)sec))
		return 0;
	struct tm chk;

	if (!gmtime_r(&sec, &chk) ||
	    chk.tm_year != tm.tm_year || chk.tm_mon != tm.tm_mon || chk.tm_mday != tm.tm_mday)
		return 0;
	*utc_ms_out = (int64_t)sec * 1000LL + ms;
	return 1;
}

static size_t format_pair_pkt(const char *body, char *out, size_t cap)
{
	uint8_t x = 0;

	for (const char *p = body; *p; p++)
		x ^= (uint8_t)*p;
	int n = snprintf(out, cap, "\r\n$%s*%02X\r\n", body, x);

	return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

static void pair_queue_push_ex(struct gpsd_app *app, int cmd_id, const char *body, int is_auto)
{
	if (app->pq_count >= PAIR_Q_MAX)
		return;
	int idx = (app->pq_head + app->pq_count) % PAIR_Q_MAX;

	app->pq[idx].cmd_id = cmd_id;
	snprintf(app->pq[idx].body, sizeof(app->pq[idx].body), "%s", body);
	app->pq[idx].is_auto = is_auto ? 1 : 0;
	app->pq[idx].tries = 0;
	app->pq[idx].first_tx_ms = 0;
	app->pq[idx].last_tx_ms = 0;
	app->pq_count++;
}

static void pair_queue_push(struct gpsd_app *app, int cmd_id, const char *body)
{
	pair_queue_push_ex(app, cmd_id, body, 0);
}

static void pair_queue_pop(struct gpsd_app *app)
{
	if (app->pq_count <= 0)
		return;
	app->pq_head = (app->pq_head + 1) % PAIR_Q_MAX;
	app->pq_count--;
}

static int pair_queue_has_cmd(const struct gpsd_app *app, int cmd_id)
{
	for (int i = 0; i < app->pq_count; i++) {
		int idx = (app->pq_head + i) % PAIR_Q_MAX;

		if (app->pq[idx].cmd_id == cmd_id)
			return 1;
	}
	return 0;
}

static void pair_queue_tick(struct gpsd_app *app, uint64_t now);
static void schedule_next_jam_band(struct gpsd_app *app, uint64_t now);
static void pair_queue_exit_jam_scan(struct gpsd_app *app, uint64_t now);

static void pair_queue_on_ack(void *ctx, int cmd_id, int result)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;
	uint64_t now = now_ms();

	if (cmd_id == 4 && (result == 0 || result == 1)) {
		app->st.jam_in_scan_mode = 0;
		app->st.jam_want_scan = 0;
		app->st.jam_scanning = 0;
		app->st.jam_got_hdr = 0;
	}
	if (result == 1 && cmd_id != 4)
		return; /* 1 = command processing; wait for final 0/err (except PAIR004 hot start) */
	if (cmd_id == 590) {
		app->agnss_time_ack = result;
		if (result == 0) {
			snprintf(app->agnss_state, sizeof(app->agnss_state), "acked");
			app->agnss_last_error[0] = '\0';
		} else {
			snprintf(app->agnss_last_error, sizeof(app->agnss_last_error),
				 "PAIR590 err %d", result);
		}
		app->st.dirty = 1;
	} else if (cmd_id == 600) {
		app->agnss_loc_ack = result;
		if (result == 2 || result == 3)
			app->agnss_loc_supported = 0;
		if (result != 0 && app->agnss_time_ack != 0)
			snprintf(app->agnss_last_error, sizeof(app->agnss_last_error),
				 "PAIR600 err %d", result);
		app->st.dirty = 1;
	}
	if (cmd_id == 392 && result != 0) {
		app->st.jam_scanning = 0;
		app->st.jam_want_scan = 0;
		app->st.jam_got_hdr = 0;
		app->st.jam_err = 1;
		app->st.dirty = 1;
		if (app->pq_count > 0 && app->pq[app->pq_head].cmd_id == 392)
			pair_queue_pop(app);
		if (app->st.jam_continuous)
			schedule_next_jam_band(app, now);
		else if (app->st.jam_in_scan_mode)
			pair_queue_exit_jam_scan(app, now);
		return;
	}
	if (app->pq_count > 0 && app->pq[app->pq_head].cmd_id == cmd_id) {
		pair_queue_pop(app);
		if (cmd_id == 4) {
			/* Allow ~900 ms for AG3352 hot-start before re-applying mode & AGC */
			app->pq_hold_until_ms = now + 900;
			return;
		}
		/* Immediately dispatch next command while the AG3352 UART is awake! */
		if (app->pq_count > 0)
			pair_queue_tick(app, now);
	} else if (cmd_id == 4 && result == 0 && app->pq_hold_until_ms > 0) {
		/* Follow-up PAIR001,004,0 after PAIR001,004,1: ensure full 900 ms quiet window */
		if (app->pq_hold_until_ms < now + 900)
			app->pq_hold_until_ms = now + 900;
	}
}

static void pair_queue_append_mode(struct gpsd_app *app, enum gps_op_mode mode, int rate_ms)
{
	switch (mode) {
	case GPS_MODE_STANDARD:
		pair_queue_push(app, 862, "PAIR862,0,0,1135");
		pair_queue_push(app, 430, "PAIR430,0");
		pair_queue_push(app, 432, "PAIR432,-1");
		pair_queue_push(app, 434, "PAIR434,0");
		pair_queue_push(app, 436, "PAIR436,0");
		pair_queue_push(app, 410, "PAIR410,0");
		pair_queue_push(app, 400, "PAIR400,0");
		break;
	case GPS_MODE_RTK_MSM4:
		pair_queue_push(app, 410, "PAIR410,1");
		pair_queue_push(app, 400, "PAIR400,2");
		pair_queue_push(app, 430, "PAIR430,1");
		pair_queue_push(app, 432, "PAIR432,0");
		pair_queue_push(app, 434, "PAIR434,0");
		pair_queue_push(app, 436, "PAIR436,1");
		pair_queue_push(app, 862, "PAIR862,0,0,1151");
		break;
	case GPS_MODE_RTK_MSM7:
		pair_queue_push(app, 410, "PAIR410,1");
		pair_queue_push(app, 400, "PAIR400,2");
		pair_queue_push(app, 430, "PAIR430,1");
		pair_queue_push(app, 432, "PAIR432,1");
		pair_queue_push(app, 434, "PAIR434,0");
		pair_queue_push(app, 436, "PAIR436,1");
		pair_queue_push(app, 862, "PAIR862,0,0,1151");
		break;
	case GPS_MODE_RTK_BASE:
		pair_queue_push(app, 410, "PAIR410,1");
		pair_queue_push(app, 400, "PAIR400,2");
		pair_queue_push(app, 430, "PAIR430,1");
		pair_queue_push(app, 432, "PAIR432,1");
		pair_queue_push(app, 434, "PAIR434,1");
		pair_queue_push(app, 436, "PAIR436,1");
		pair_queue_push(app, 862, "PAIR862,0,0,1151");
		break;
	case GPS_MODE_WAAS:
	default:
		pair_queue_push(app, 862, "PAIR862,0,0,1135");
		pair_queue_push(app, 430, "PAIR430,0");
		pair_queue_push(app, 432, "PAIR432,-1");
		pair_queue_push(app, 434, "PAIR434,0");
		pair_queue_push(app, 436, "PAIR436,0");
		pair_queue_push(app, 410, "PAIR410,1");
		pair_queue_push(app, 400, "PAIR400,2");
		break;
	}
	char rcmd[32];

	snprintf(rcmd, sizeof(rcmd), "PAIR050,%d", rate_ms);
	pair_queue_push(app, 50, rcmd);
	/* Read back hardware confirmation */
	pair_queue_push(app, 411, "PAIR411");
	pair_queue_push(app, 401, "PAIR401");
	pair_queue_push(app, 433, "PAIR433");
	pair_queue_push(app, 435, "PAIR435");
	pair_queue_push(app, 437, "PAIR437");
	pair_queue_push(app, 51, "PAIR051");
	pair_queue_push(app, 75, "PAIR075");
	pair_queue_push(app, 357, "PAIR357,1");
}

static void pair_queue_apply_mode(struct gpsd_app *app, enum gps_op_mode mode, int rate_ms)
{
	uint64_t now = now_ms();
	int had_pair004 = pair_queue_has_cmd(app, 4);
	int need_exit_scan = app->st.jam_scanning || app->st.jam_continuous ||
			     app->st.jam_in_scan_mode || app->st.jam_want_scan;
	uint64_t keep_hold = (app->pq_hold_until_ms > now) ? app->pq_hold_until_ms : 0;

	if (need_exit_scan) {
		app->st.jam_continuous = 0;
		app->st.jam_next_ms = 0;
		app->st.jam_scanning = 0;
		app->st.jam_want_scan = 0;
		app->st.jam_got_hdr = 0;
		app->st.jam_in_scan_mode = 1;
	}
	app->st.mode = mode;
	app->st.rate_ms = rate_ms;
	/* Clear pending queue so operator switches take immediate effect, while
	 * preserving any queued $PAIR004 scan-exit and active hot-start settle hold. */
	if ((pair_queue_has_cmd(app, 590) || pair_queue_has_cmd(app, 600)) &&
	    strcmp(app->agnss_state, "injected") == 0 && app->agnss_time_ack < 0)
		snprintf(app->agnss_state, sizeof(app->agnss_state),
			 app->agnss_enabled ? "idle" : "disabled");
	app->pq_head = 0;
	app->pq_count = 0;
	app->pq_hold_until_ms = keep_hold;
	if (need_exit_scan || had_pair004)
		pair_queue_push(app, 4, "PAIR004");
	pair_queue_append_mode(app, mode, rate_ms);
}

/* Exit $PAIR392 scan cleanly via hot-start ($PAIR004) and restore active mode + 1 Hz AGC.
 * Keeps jam_in_scan_mode = 1 until $PAIR004 is actually ACKed by AG3352Q. */
static void pair_queue_exit_jam_scan(struct gpsd_app *app, uint64_t now)
{
	uint64_t keep_hold = (app->pq_hold_until_ms > now) ? app->pq_hold_until_ms : 0;

	app->st.jam_scanning = 0;
	app->st.jam_want_scan = 0;
	app->st.jam_got_hdr = 0;
	app->st.jam_in_scan_mode = 1;
	app->pq_head = 0;
	app->pq_count = 0;
	app->pq_hold_until_ms = keep_hold;
	pair_queue_push(app, 4, "PAIR004");
	pair_queue_append_mode(app, app->st.mode, app->st.rate_ms);
	pair_queue_tick(app, now);
}

static void on_unexpected_jam(void *ctx)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;
	uint64_t now = now_ms();

	if (app->st.jam_want_scan || app->st.jam_in_scan_mode ||
	    pair_queue_has_cmd(app, 4) || app->pq_hold_until_ms > now)
		return;
	if (app->last_orphan_jam_ms != 0 && now < app->last_orphan_jam_ms + 10000ULL)
		return;
	app->last_orphan_jam_ms = now;
	pair_queue_exit_jam_scan(app, now);
}

static void start_jam_scan_band(struct gpsd_app *app, int band, uint64_t now)
{
	uint64_t keep_hold = (app->pq_hold_until_ms > now) ? app->pq_hold_until_ms : 0;

	if (band < 0 || band >= GPSD_WF_BANDS)
		band = 0;
	memset(app->st.jam_bins, 0, sizeof(app->st.jam_bins));
	app->st.jam_bin_count = 0;
	app->st.jam_band = band;
	app->st.jam_start_hz = 0;
	app->st.jam_step_hz = 0;
	app->st.jam_bw_hz = 0;
	app->st.jam_sweeps_done = 0;
	app->st.jam_sweeps_total = 10;
	app->st.jam_floor = 0;
	app->st.jam_peak = 0;
	app->st.jam_peak_mhz = 0.0;
	app->st.jam_peak_db = 0.0;
	app->st.jam_scanning = 1;
	app->st.jam_want_scan = 1;
	app->st.jam_got_hdr = 0;
	app->st.jam_in_scan_mode = 1;
	app->st.jam_err = 0;
	app->st.jam_recorded = 0;
	app->st.jam_seq_stride = (band == 1) ? 5 : 10;
	app->st.jam_req_ms = now;
	app->st.jam_next_ms = 0;
	char jcmd[32];

	app->pq_head = 0;
	app->pq_count = 0;
	app->pq_hold_until_ms = keep_hold;
	snprintf(jcmd, sizeof(jcmd), "PAIR392,%d,1,0,2", band);
	pair_queue_push(app, 392, jcmd);
	pair_queue_tick(app, now);
}

static void schedule_next_jam_band(struct gpsd_app *app, uint64_t now)
{
	if (!app->st.jam_continuous || app->st.jam_band_count <= 0)
		return;
	uint64_t dwell = app->st.jam_dwell_ms >= 100 ? (uint64_t)app->st.jam_dwell_ms : 100ull;

	app->st.jam_band_cursor = (app->st.jam_band_cursor + 1) % app->st.jam_band_count;
	app->st.jam_next_ms = now + dwell;
}

static void jam_rotation_tick(struct gpsd_app *app, uint64_t now)
{
	if (!app->st.jam_continuous || app->st.jam_scanning)
		return;
	if (app->uart_fd < 0 || !app->uart_writable || app->pq_count > 0 || app->pq_hold_until_ms > now)
		return;
	if (app->st.jam_band_count <= 0)
		return;
	if (app->st.jam_next_ms == 0 || now >= app->st.jam_next_ms) {
		int idx = app->st.jam_band_cursor % app->st.jam_band_count;
		int band = app->st.jam_bands[idx];

		start_jam_scan_band(app, band, now);
	}
}

static void on_jam_done(void *ctx)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;
	uint64_t now = now_ms();

	if (app->st.jam_continuous) {
		/* Switch directly to the next $PAIR392 band after dwell without $PAIR004
		 * so AG3352Q stays in scan mode cleanly across GPS L1 / GLO G1 / BDS B1I. */
		schedule_next_jam_band(app, now);
	} else if (!app->st.jam_err) {
		pair_queue_exit_jam_scan(app, now);
	}
}

static void pair_queue_query_info(struct gpsd_app *app)
{
	pair_queue_push(app, 21, "PAIR021");
	pair_queue_push(app, 67, "PAIR067");
	pair_queue_push(app, 865, "PAIR865,0,0");
	pair_queue_push(app, 411, "PAIR411");
	pair_queue_push(app, 401, "PAIR401");
	pair_queue_push(app, 433, "PAIR433");
	pair_queue_push(app, 435, "PAIR435");
	pair_queue_push(app, 437, "PAIR437");
	pair_queue_push(app, 51, "PAIR051");
	pair_queue_push(app, 75, "PAIR075");
	pair_queue_push(app, 357, "PAIR357,1");
}

static int pair_prepare_cmd_tx(struct gpsd_app *app, struct pair_cmd *c, uint64_t now)
{
	if (c->cmd_id == 590 || c->cmd_id == 600) {
		if (c->is_auto && app->st.have_fix) {
			if (c->cmd_id == 590 && strcmp(app->agnss_state, "injected") == 0 &&
			    app->agnss_time_ack < 0)
				snprintf(app->agnss_state, sizeof(app->agnss_state), "idle");
			return 0;
		}
		if (c->cmd_id == 590 && app->agnss_inject_utc_ms > 0) {
			if (now < app->agnss_inject_mono_ms || now - app->agnss_inject_mono_ms > 15000ULL) {
				snprintf(app->agnss_last_error, sizeof(app->agnss_last_error),
					 "PAIR590 stale");
				return 0;
			}
			int64_t adj_ms = app->agnss_inject_utc_ms +
					 (int64_t)(now - app->agnss_inject_mono_ms);

			if (!agnss_format_pair590(adj_ms, c->body, sizeof(c->body)))
				return 0;
		}
	}
	return 1;
}

static void pair_queue_tick(struct gpsd_app *app, uint64_t now)
{
	if (app->uart_fd < 0 || !app->uart_writable || app->pq_count <= 0 || app->uart_tx_len > 0)
		return;
	if (app->pq_hold_until_ms && now < app->pq_hold_until_ms)
		return;
	app->pq_hold_until_ms = 0;
	while (app->pq_count > 0) {
		struct pair_cmd *c = &app->pq[app->pq_head];

		if (c->cmd_id == 392 && app->st.jam_got_hdr) {
			/* $PAIRJAM,1 already arrived even if $PAIR001,392,0 ACK was dropped */
			pair_queue_pop(app);
			continue;
		}
		int max_tries = 25;
		uint64_t max_ms = 5000ULL;

		if (c->cmd_id == 392 || c->cmd_id == 4) {
			max_tries = 50;
			max_ms = 9500ULL;
		} else if (c->cmd_id == 600) {
			max_tries = 14;
			max_ms = 2200ULL;
		} else if (c->cmd_id == 590) {
			max_tries = 18;
			max_ms = 3000ULL;
		}

		if (c->tries >= max_tries || (c->first_tx_ms > 0 && now >= c->first_tx_ms + max_ms)) {
			/* Give up on this command and advance; fail-fast if $PAIR392 never got an ACK */
			int exhausted_id = c->cmd_id;

			pair_queue_pop(app);
			if (exhausted_id == 392 && app->st.jam_scanning && !app->st.jam_got_hdr) {
				app->st.jam_scanning = 0;
				app->st.jam_want_scan = 0;
				app->st.jam_got_hdr = 0;
				app->st.jam_err = 1;
				app->st.dirty = 1;
				if (app->st.jam_continuous)
					schedule_next_jam_band(app, now);
				else if (app->st.jam_in_scan_mode)
					pair_queue_exit_jam_scan(app, now);
				return;
			}
			if (exhausted_id == 590) {
				app->agnss_time_ack = -2;
				snprintf(app->agnss_last_error, sizeof(app->agnss_last_error),
					 "PAIR590 timeout");
				app->st.dirty = 1;
				continue;
			}
			if (exhausted_id == 600) {
				app->agnss_loc_ack = -2;
				app->agnss_loc_supported = 0;
				if (app->agnss_time_ack != 0)
					snprintf(app->agnss_last_error, sizeof(app->agnss_last_error),
						 "PAIR600 timeout");
				app->st.dirty = 1;
				continue;
			}
			return;
		}
		if (!pair_prepare_cmd_tx(app, c, now)) {
			pair_queue_pop(app);
			continue;
		}
		if (c->tries > 0 && now < c->last_tx_ms + 180)
			return;
		char pkt[128];
		size_t n = format_pair_pkt(c->body, pkt, sizeof(pkt));

		if (n > 0) {
			ssize_t w = write(app->uart_fd, pkt, n);

			if (w > 0)
				app->uart_tx_bytes += (uint64_t)w;
		}
		if (c->first_tx_ms == 0)
			c->first_tx_ms = now;
		c->tries++;
		c->last_tx_ms = now;
		return;
	}
}

/* AG3352Q sleeps UART0 RX between 1 Hz bursts and opens a narrow RX window right when
 * it transmits its 1 Hz NMEA/$PAIRJAM burst. Kick the head queued $PAIR command directly
 * inside that wake window (without burning retry budget) so commands land on epoch 1. */
static void pair_queue_kick_on_rx(struct gpsd_app *app, uint64_t now)
{
	if (app->uart_fd < 0 || !app->uart_writable || app->pq_count <= 0 || app->uart_tx_len > 0)
		return;
	if (app->pq_hold_until_ms && now < app->pq_hold_until_ms)
		return;
	app->pq_hold_until_ms = 0;
	while (app->pq_count > 0) {
		struct pair_cmd *c = &app->pq[app->pq_head];

		if (c->tries > 0 && c->last_tx_ms >= now)
			return; /* Already transmitted on this wake burst (e.g., via gnss_feed callback) */
		if (!pair_prepare_cmd_tx(app, c, now)) {
			pair_queue_pop(app);
			continue;
		}
		char pkt[128];
		size_t n = format_pair_pkt(c->body, pkt, sizeof(pkt));

		if (n > 0) {
			ssize_t w = write(app->uart_fd, pkt, n);

			if (w > 0)
				app->uart_tx_bytes += (uint64_t)w;
		}
		if (c->first_tx_ms == 0)
			c->first_tx_ms = now;
		if (c->tries == 0)
			c->tries = 1;
		c->last_tx_ms = now;
		app->uart_last_kick_ms = now;
		return;
	}
}

/* Restore WAAS ON and RTCM3 OFF on clean shutdown so RTK raw stream stops with the service. */
static void pair_restore_safe_on_exit(struct gpsd_app *app)
{
	if (app->uart_fd < 0 || !app->uart_writable)
		return;
	if (app->st.jam_scanning || app->st.jam_in_scan_mode) {
		char pkt[32];
		size_t n = format_pair_pkt("PAIR004", pkt, sizeof(pkt));
		if (n > 0) {
			for (int r = 0; r < 2; r++) {
				ssize_t ignored = write(app->uart_fd, pkt, n);
				(void)ignored;
				usleep(50000);
			}
			usleep(500000);
		}
	}
	static const char *const cleanup[] = {
		"PAIR357,0", "PAIR074,1",
		"PAIR862,0,0,1135", "PAIR430,0", "PAIR432,-1", "PAIR434,0", "PAIR436,0",
		"PAIR410,1", "PAIR400,2", "PAIR050,1000",
	};
	for (int rep = 0; rep < 3; rep++) {
		for (size_t i = 0; i < sizeof(cleanup) / sizeof(cleanup[0]); i++) {
			char pkt[96];
			size_t n = format_pair_pkt(cleanup[i], pkt, sizeof(pkt));

			if (n > 0) {
				ssize_t ignored = write(app->uart_fd, pkt, n);
				(void)ignored;
			}
			usleep(35000);
		}
	}
}

/* ---- TCP broadcast helpers ---- */
static int tcp_listen(const char *ip, int port, int *bound_port)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int one = 1;

	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (!ip || !*ip || !strcmp(ip, "0.0.0.0"))
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	else if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
		close(fd);
		return -1;
	}
	if (bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 8) < 0) {
		close(fd);
		return -1;
	}
	if (bound_port) {
		struct sockaddr_in b;
		socklen_t bl = sizeof(b);

		if (getsockname(fd, (struct sockaddr *)&b, &bl) == 0)
			*bound_port = (int)ntohs(b.sin_port);
	}
	return fd;
}

static int unix_listen(const char *path, mode_t mode)
{
	if (!path || !path[0])
		return -1;
	struct sockaddr_un su;

	if (strlen(path) >= sizeof(su.sun_path))
		return -1;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	unlink(path);
	memset(&su, 0, sizeof(su));
	su.sun_family = AF_UNIX;
	memcpy(su.sun_path, path, strlen(path) + 1);
	mode_t prev_mask = umask((mode_t)(~mode & 0777));
	int rc = bind(fd, (const struct sockaddr *)&su, sizeof(su));
	int saved_errno = errno;

	umask(prev_mask);
	if (rc < 0) {
		close(fd);
		errno = saved_errno;
		return -1;
	}
	if (chmod(path, mode) < 0 || listen(fd, 16) < 0) {
		saved_errno = errno;
		close(fd);
		unlink(path);
		errno = saved_errno;
		return -1;
	}
	return fd;
}

static void close_stream_client(struct stream_client *c)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	free(c->obuf);
	c->obuf = NULL;
	c->ocap = 0;
	c->olen = 0;
	c->is_unix = 0;
	c->allow_tx = 0;
	c->stall_since_ms = 0;
}

static void stream_client_flush(struct gpsd_app *app, struct stream_client *c, uint64_t now)
{
	while (c->fd >= 0 && c->olen > 0) {
		ssize_t n = send(c->fd, c->obuf, c->olen, MSG_NOSIGNAL | MSG_DONTWAIT);

		if (n > 0) {
			if ((size_t)n >= c->olen) {
				c->olen = 0;
				c->stall_since_ms = 0;
			} else {
				memmove(c->obuf, c->obuf + n, c->olen - (size_t)n);
				c->olen -= (size_t)n;
			}
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (!c->stall_since_ms)
				c->stall_since_ms = now;
			else if (now - c->stall_since_ms > CLIENT_STALL_MS) {
				app->dropped_slow_clients++;
				close_stream_client(c);
			}
			return;
		}
		close_stream_client(c);
		return;
	}
}

static void stream_client_enqueue(struct gpsd_app *app, struct stream_client *c,
				  const void *buf, size_t len, uint64_t now)
{
	if (c->fd < 0 || len == 0)
		return;
	const uint8_t *p = (const uint8_t *)buf;

	if (c->olen == 0) {
		ssize_t n;

		do {
			n = send(c->fd, p, len, MSG_NOSIGNAL | MSG_DONTWAIT);
		} while (n < 0 && errno == EINTR);

		if (n == (ssize_t)len) {
			c->stall_since_ms = 0;
			return;
		}
		if (n > 0) {
			p += n;
			len -= (size_t)n;
			if (!c->stall_since_ms)
				c->stall_since_ms = now;
		} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (!c->stall_since_ms)
				c->stall_since_ms = now;
		} else {
			close_stream_client(c);
			return;
		}
	}

	if (!c->obuf || len > c->ocap - c->olen ||
	    (c->stall_since_ms && now >= c->stall_since_ms &&
	     now - c->stall_since_ms > CLIENT_STALL_MS)) {
		app->dropped_slow_clients++;
		close_stream_client(c);
		return;
	}
	memcpy(c->obuf + c->olen, p, len);
	c->olen += len;
}

static void broadcast_streams(struct gpsd_app *app, struct stream_client *arr, int max_n,
			      const void *buf, size_t len, uint64_t now)
{
	for (int i = 0; i < max_n; i++) {
		if (arr[i].fd >= 0)
			stream_client_enqueue(app, &arr[i], buf, len, now);
	}
}

static int nmea_extract_tod(const char *line, char *out, size_t cap)
{
	const char *c1 = strchr(line, ',');

	if (!c1)
		return 0;
	c1++;
	const char *c2 = strchr(c1, ',');
	size_t n = c2 ? (size_t)(c2 - c1) : 0;

	if (n < 6 || n >= cap)
		return 0;
	memcpy(out, c1, n);
	out[n] = '\0';
	return 1;
}

static void nmea_cache_clear(struct gpsd_app *app)
{
	app->cache_gga.len = 0;
	app->cache_gga.ts_ms = 0;
	app->cache_rmc.len = 0;
	app->cache_rmc.ts_ms = 0;
	app->cache_gst.len = 0;
	app->cache_gst.ts_ms = 0;
	app->cache_gsa_count = 0;
	app->cache_epoch_tod[0] = '\0';
}

static void nmea_cache_record(struct gpsd_app *app, const char *buf, size_t len, uint64_t now)
{
	/* Cache only standard clean fix sentences ($GxGGA/RMC/GSA/GST, never $P* proprietary). */
	if (len < 10 || len >= NMEA_CACHE_LINE_MAX || buf[0] != '$' || buf[1] == 'P' || buf[6] != ',')
		return;
	const char *kind = buf + 3;

	if (memcmp(kind, "GGA", 3) == 0 || memcmp(kind, "RMC", 3) == 0) {
		char tod[16];

		if (!nmea_extract_tod(buf, tod, sizeof(tod))) {
			nmea_cache_clear(app);
			return;
		}
		if (strcmp(tod, app->cache_epoch_tod) != 0) {
			nmea_cache_clear(app);
			snprintf(app->cache_epoch_tod, sizeof(app->cache_epoch_tod), "%s", tod);
		}
		struct nmea_cache_line *dst = (memcmp(kind, "GGA", 3) == 0)
						      ? &app->cache_gga
						      : &app->cache_rmc;
		memcpy(dst->buf, buf, len);
		dst->buf[len] = '\0';
		dst->len = len;
		dst->ts_ms = now;
	} else if (memcmp(kind, "GST", 3) == 0) {
		char tod[16];

		if (nmea_extract_tod(buf, tod, sizeof(tod)) &&
		    app->cache_epoch_tod[0] && strcmp(tod, app->cache_epoch_tod) == 0) {
			memcpy(app->cache_gst.buf, buf, len);
			app->cache_gst.buf[len] = '\0';
			app->cache_gst.len = len;
			app->cache_gst.ts_ms = now;
		}
	} else if (memcmp(kind, "GSA", 3) == 0) {
		if (app->cache_epoch_tod[0] && app->cache_gsa_count < NMEA_CACHE_MAX_GSA) {
			struct nmea_cache_line *dst = &app->cache_gsa[app->cache_gsa_count++];

			memcpy(dst->buf, buf, len);
			dst->buf[len] = '\0';
			dst->len = len;
			dst->ts_ms = now;
		}
	}
}

static void nmea_cache_replay_to(struct gpsd_app *app, struct stream_client *c, uint64_t now)
{
	if (c->fd < 0)
		return;
	char burst[(3 + NMEA_CACHE_MAX_GSA) * NMEA_CACHE_LINE_MAX];
	size_t used = 0;
	const struct nmea_cache_line *items[3 + NMEA_CACHE_MAX_GSA];
	int nitems = 0;

	items[nitems++] = &app->cache_gga;
	for (int i = 0; i < app->cache_gsa_count && i < NMEA_CACHE_MAX_GSA; i++)
		items[nitems++] = &app->cache_gsa[i];
	items[nitems++] = &app->cache_rmc;
	items[nitems++] = &app->cache_gst;

	for (int i = 0; i < nitems; i++) {
		const struct nmea_cache_line *it = items[i];

		if (it->len > 0 && now >= it->ts_ms && now - it->ts_ms <= NMEA_CACHE_MAX_AGE_MS &&
		    used + it->len <= sizeof(burst)) {
			memcpy(burst + used, it->buf, it->len);
			used += it->len;
		}
	}
	if (used > 0)
		stream_client_enqueue(app, c, burst, used, now);
}

static void accept_stream_client(struct gpsd_app *app, int lfd, struct stream_client *arr, int max_n,
				 size_t obuf_cap, int is_unix, int allow_tx, int replay_nmea, uint64_t now)
{
	int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

	if (cfd < 0)
		return;
	if (!is_unix) {
		int one = 1;

		setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	}
	int sndbuf = (int)obuf_cap;

	setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

	struct stream_client *slot = NULL;

	for (int i = 0; i < max_n; i++) {
		if (arr[i].fd < 0) {
			slot = &arr[i];
			break;
		}
	}
	if (!slot) {
		close(cfd);
		return;
	}
	uint8_t *obuf = malloc(obuf_cap);

	if (!obuf) {
		close(cfd);
		return;
	}
	slot->fd = cfd;
	slot->is_unix = is_unix;
	slot->allow_tx = allow_tx;
	slot->obuf = obuf;
	slot->ocap = obuf_cap;
	slot->olen = 0;
	slot->stall_since_ms = 0;
	if (replay_nmea)
		nmea_cache_replay_to(app, slot, now);
}

static void on_clean_nmea(void *ctx, const char *line, size_t len)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;
	char buf[300];

	if (len + 3 > sizeof(buf))
		return;
	memcpy(buf, line, len);
	buf[len] = '\r';
	buf[len + 1] = '\n';
	uint64_t now = now_ms();

	nmea_cache_record(app, buf, len + 2, now);
	broadcast_streams(app, app->nmea_clients, MAX_NMEA_CLIENTS, buf, len + 2, now);
}

static void on_utc_fix(void *ctx, int64_t utc_epoch_ms, int64_t off_ms)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;

	if (!app || !app->set_clock || utc_epoch_ms <= 0)
		return;
	if (!gnss_clock_should_set(&app->clock_doubted, &app->clock_doubted_off_ms, off_ms))
		return;
	struct timespec ts = {
		.tv_sec = (time_t)(utc_epoch_ms / 1000ll),
		.tv_nsec = (long)((utc_epoch_ms % 1000ll) * 1000000ll),
	};
	int rc = clock_settime(CLOCK_REALTIME, &ts);

	app->clock_err = (rc != 0) ? errno : 0;
	if (rc == 0) {
		app->clock_sets++;
		app->st.clock_off_ms = 0;
		fprintf(stderr, "w1700k-gpsd: set system clock from GNSS UTC (%s %s, off=%+lld ms)\n",
			app->st.utc_date, app->st.utc_time, (long long)off_ms);
	}
}

static void close_http_client(struct http_client *c);

static void rtk_sync_scope(struct gpsd_app *app, uint64_t now)
{
	if (!app->rtk_enabled || !app->rtk.sol.valid || app->rtk.sol.solved_ms == 0)
		return;
	const struct rtk_solution *sol = &app->rtk.sol;

	if (sol->epochs_solved != app->rtk_scope_last_epochs) {
		gnss_record_rtk_sol_epoch(&app->st, now, 0, sol->fix_quality,
					  sol->common_sats, sol->pos_std_m,
					  sol->lat, sol->lon, sol->alt_msl);
		app->rtk_scope_last_epochs = sol->epochs_solved;
		app->rtk_scope_last_solved_ms = sol->solved_ms;
		app->st.dirty = 1;
	} else if (sol->solved_ms != app->rtk_scope_last_solved_ms) {
		gnss_record_rtk_sol_epoch(&app->st, now, 1, sol->fix_quality,
					  sol->common_sats, sol->pos_std_m,
					  sol->lat, sol->lon, sol->alt_msl);
		app->rtk_scope_last_solved_ms = sol->solved_ms;
		app->st.dirty = 1;
	}
}

static void on_rtcm_frame(void *ctx, const uint8_t *frame, size_t len)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;
	uint64_t now = now_ms();

	if (app->rtk_enabled) {
		if (app->st.have_geoid) {
			app->rtk.have_geoid_sep = 1;
			app->rtk.geoid_sep_m = app->st.geoid_sep;
		}
		if (rtk_solver_feed_rover_frame(&app->rtk, frame, len, now))
			app->st.dirty = 1;
		rtk_sync_scope(app, now);
	}

	for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
		struct http_client *c = &app->http[i];

		if (c->fd < 0 || !c->is_rtcm_dl || c->resp_sent < c->resp_len)
			continue;
		ssize_t w = send(c->fd, frame, len, MSG_NOSIGNAL | MSG_DONTWAIT);

		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (!c->stall_since_ms)
				c->stall_since_ms = now;
			else if (now - c->stall_since_ms > 15000u)
				close_http_client(c);
		} else if ((w < 0 && errno != EINTR) || (w >= 0 && (size_t)w != len)) {
			close_http_client(c);
		} else if (w > 0) {
			c->stall_since_ms = 0;
		}
	}
}

static void sb_wf_sweep_json(struct sb *sb, int band, const struct wf_sweep *sw)
{
	sb_printf(sb,
		  "{\"seq\":%llu,\"band\":%d,\"ts_ms\":%llu,\"start_hz\":%llu,"
		  "\"step_hz\":%u,\"bw_hz\":%u,\"floor\":%u,\"peak\":%u,"
		  "\"peak_mhz\":%.4f,\"peak_db\":%.2f,\"agc_valid\":%s,\"agc_avg\":%d,\"bins_db\":[",
		  (unsigned long long)sw->seq, band, (unsigned long long)sw->ts_ms,
		  (unsigned long long)sw->start_hz, (unsigned)sw->step_hz, (unsigned)sw->bw_hz,
		  (unsigned)sw->floor, (unsigned)sw->peak,
		  (double)sw->peak_mhz, (double)sw->peak_db,
		  sw->agc_valid ? "true" : "false", sw->agc_avg);
	for (int i = 0; i < GPSD_JAM_BINS; i++) {
		if (i > 0)
			sb_puts(sb, ",");
		sb_printf(sb, "%.1f", (double)wf_q_to_db(sw->bins_q[i]));
	}
	sb_puts(sb, "]}");
}

static const char *rtk_link_state_name(int st)
{
	switch (st) {
	case 1:  return "CONNECTING";
	case 2:  return "CONNECTED";
	default: return "IDLE";
	}
}

static int is_loopback_ipv4_str(const char *ip)
{
	struct in_addr a;

	if (!ip || inet_pton(AF_INET, ip, &a) != 1)
		return 0;
	uint32_t h = ntohl(a.s_addr);

	return (h & 0xff000000u) == 0x7f000000u;
}

/* Strictly validate an IPv4[:port] endpoint.
 * Rejects 0.0.0.0/8, multicast 224.0.0.0/4, broadcast/reserved 240.0.0.0/4,
 * and loopback 127.0.0.0/8 unless allow_loopback != 0. */
static int parse_ipv4_endpoint(const char *spec, int default_port, int allow_loopback,
			       char *ip_out, size_t ip_cap, int *port_out)
{
	if (!spec || !spec[0] || !ip_out || ip_cap < 16 || !port_out)
		return -1;
	char tmp[96];

	if (strlen(spec) >= sizeof(tmp))
		return -1;
	snprintf(tmp, sizeof(tmp), "%s", spec);

	int port = default_port;
	char *colon = strchr(tmp, ':');

	if (colon) {
		*colon = '\0';
		const char *ps = colon + 1;

		if (!ps[0] || !isdigit((unsigned char)ps[0]))
			return -1;
		char *end = NULL;
		long pv = strtol(ps, &end, 10);

		if (!end || *end != '\0' || pv < 1 || pv > 65535)
			return -1;
		port = (int)pv;
	}
	struct in_addr addr;

	if (inet_pton(AF_INET, tmp, &addr) != 1)
		return -1;
	uint32_t h = ntohl(addr.s_addr);

	if ((h & 0xff000000u) == 0u)
		return -1;
	if ((h & 0xe0000000u) == 0xe0000000u)
		return -1;
	if (!allow_loopback && (h & 0xff000000u) == 0x7f000000u)
		return -1;

	snprintf(ip_out, ip_cap, "%u.%u.%u.%u",
		 (unsigned)((h >> 24) & 0xffu), (unsigned)((h >> 16) & 0xffu),
		 (unsigned)((h >> 8) & 0xffu), (unsigned)(h & 0xffu));
	*port_out = port;
	return 0;
}

static int parse_rtk_base_endpoint(const char *spec, int allow_loopback,
				   char *ip_out, size_t ip_cap, int *port_out)
{
	return parse_ipv4_endpoint(spec, 57020, allow_loopback, ip_out, ip_cap, port_out);
}

/* Depth-aware top-level key lookup inside a JSON object starting at '{'. */
static const char *json_obj_find(const char *obj, const char *key)
{
	if (!obj || !key)
		return NULL;
	const char *p = obj;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	size_t klen = strlen(key);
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
			if (depth == 1 && *a == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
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
			depth--;
			if (depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int json_obj_str(const char *obj, const char *key, char *out, size_t cap)
{
	const char *p = json_obj_find(obj, key);

	if (!p || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t n = 0;

	while (*p && *p != '"' && n + 1 < cap) {
		if (*p == '\\' && p[1])
			p++;
		out[n++] = *p++;
	}
	out[n] = '\0';
	return *p == '"';
}

static int json_obj_bool(const char *obj, const char *key, int *out)
{
	const char *p = json_obj_find(obj, key);

	if (!p || !out)
		return 0;
	if (!strncmp(p, "true", 4)) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5)) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int json_obj_int(const char *obj, const char *key, int *out)
{
	const char *p = json_obj_find(obj, key);

	if (!p || !out || (*p != '-' && !isdigit((unsigned char)*p)))
		return 0;
	char *end = NULL;
	long v = strtol(p, &end, 10);

	if (!end || end == p)
		return 0;
	*out = (int)v;
	return 1;
}

static int json_obj_is_complete(const char *obj)
{
	if (!obj)
		return 0;
	const char *p = obj;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
	int depth = 0, in_str = 0;

	while (*p) {
		if (in_str) {
			if (*p == '\\' && p[1]) {
				p += 2;
				continue;
			}
			if (*p == '"')
				in_str = 0;
		} else {
			if (*p == '"') {
				in_str = 1;
			} else if (*p == '{') {
				depth++;
			} else if (*p == '}') {
				depth--;
				if (depth == 0)
					return 1;
			}
		}
		p++;
	}
	return 0;
}

static int json_obj_int64(const char *obj, const char *key, int64_t *out)
{
	const char *p = json_obj_find(obj, key);

	if (!p || !out || (*p != '-' && !isdigit((unsigned char)*p)))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (!end || end == p || errno == ERANGE)
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int json_obj_double(const char *obj, const char *key, double *out)
{
	const char *p = json_obj_find(obj, key);

	if (!p || !out || (*p != '-' && *p != '+' && !isdigit((unsigned char)*p)))
		return 0;
	char *end = NULL;
	double v = strtod(p, &end);

	if (!end || end == p || !isfinite(v))
		return 0;
	*out = v;
	return 1;
}

/* Parse mesh state JSON to auto-discover an active paired peer RTK base (not self!). */
static int mesh_discover_rtk_base(struct gpsd_app *app, char *node_out, size_t node_cap,
				  char *ip_out, size_t ip_cap, int *port_out)
{
	node_out[0] = '\0';
	ip_out[0] = '\0';
	*port_out = 57020;

	const char *paths[2] = { NULL, NULL };
	int npaths = 0;

	if (app->mesh_state_path[0]) {
		paths[npaths++] = app->mesh_state_path;
	} else {
		paths[npaths++] = "/run/w1700k-mesh/state.json";
		paths[npaths++] = "/tmp/w1700k-mesh-state.json";
	}

	FILE *f = NULL;

	for (int i = 0; i < npaths && !f; i++)
		f = fopen(paths[i], "r");
	if (!f)
		return 0;

	char *buf = malloc(32768);

	if (!buf) {
		fclose(f);
		return 0;
	}
	size_t n = fread(buf, 1, 32767, f);

	fclose(f);
	buf[n] = '\0';
	if (n < 2) {
		free(buf);
		return 0;
	}

	char self_id[32] = "";
	char self_ip[64] = "";
	const char *self_obj = json_obj_find(buf, "self");

	if (self_obj && *self_obj == '{') {
		(void)json_obj_str(self_obj, "node_id", self_id, sizeof(self_id));
		(void)json_obj_str(self_obj, "ip", self_ip, sizeof(self_ip));
	}

	int found = 0;
	const char *rtk_obj = json_obj_find(buf, "rtk");

	if (rtk_obj && *rtk_obj == '{') {
		int enabled = 0;

		if (json_obj_bool(rtk_obj, "enabled", &enabled) && enabled) {
			char bid[32] = "";
			char bip[64] = "";
			int bport = 57020;

			if (!json_obj_str(rtk_obj, "base_node_id", bid, sizeof(bid)) || !bid[0])
				(void)json_obj_str(rtk_obj, "auto_base_node_id", bid, sizeof(bid));
			(void)json_obj_str(rtk_obj, "base_ip", bip, sizeof(bip));
			(void)json_obj_int(rtk_obj, "rtcm3_port", &bport);
			if (bport < 1 || bport > 65535)
				bport = 57020;

			int is_self = (self_id[0] && bid[0] && strcmp(bid, self_id) == 0) ||
				      (self_ip[0] && bip[0] && strcmp(bip, self_ip) == 0);
			char ep[80];
			char clean_ip[64];
			int clean_port = 57020;

			if (!is_self && bip[0]) {
				snprintf(ep, sizeof(ep), "%s:%d", bip, bport);
				if (parse_rtk_base_endpoint(ep, app->rtk_allow_loopback,
							    clean_ip, sizeof(clean_ip), &clean_port) == 0) {
					snprintf(node_out, node_cap, "%s", bid[0] ? bid : "mesh-base");
					snprintf(ip_out, ip_cap, "%s", clean_ip);
					*port_out = clean_port;
					found = 1;
				}
			}
		}
		free(buf);
		return found;
	}

	/* Fallback: scan peers[] for an online paired peer advertising rtk_base_active */
	const char *peers_arr = json_obj_find(buf, "peers");

	if (peers_arr && *peers_arr == '[') {
		const char *p = peers_arr + 1;
		char best_id[32] = "";
		char best_ip[64] = "";

		while (*p) {
			while (*p && *p != '{' && *p != ']')
				p++;
			if (*p != '{')
				break;
			const char *obj_start = p;
			int depth = 0, in_str = 0;

			while (*p) {
				if (in_str && *p == '\\' && p[1]) {
					p += 2;
					continue;
				}
				if (*p == '"')
					in_str = !in_str;
				else if (!in_str) {
					if (*p == '{')
						depth++;
					else if (*p == '}') {
						depth--;
						if (depth == 0) {
							p++;
							break;
						}
					}
				}
				p++;
			}
			int paired = 0, online = 0, rtk_act = 0;
			char pid[32] = "", pip[64] = "";

			if (json_obj_bool(obj_start, "paired", &paired) && paired &&
			    json_obj_bool(obj_start, "online", &online) && online &&
			    json_obj_bool(obj_start, "rtk_base_active", &rtk_act) && rtk_act &&
			    json_obj_str(obj_start, "ip", pip, sizeof(pip)) && pip[0]) {
				(void)json_obj_str(obj_start, "node_id", pid, sizeof(pid));
				int is_self = (self_id[0] && pid[0] && strcmp(pid, self_id) == 0) ||
					      (self_ip[0] && strcmp(pip, self_ip) == 0);
				char clean_ip[64];
				int clean_port = 57020;

				if (!is_self &&
				    parse_rtk_base_endpoint(pip, app->rtk_allow_loopback,
							    clean_ip, sizeof(clean_ip), &clean_port) == 0) {
					if (!best_ip[0] || (pid[0] && strcmp(pid, best_id) < 0)) {
						snprintf(best_id, sizeof(best_id), "%s", pid[0] ? pid : "mesh-base");
						snprintf(best_ip, sizeof(best_ip), "%s", clean_ip);
					}
				}
			}
		}
		if (best_ip[0]) {
			snprintf(node_out, node_cap, "%s", best_id);
			snprintf(ip_out, ip_cap, "%s", best_ip);
			*port_out = 57020;
			found = 1;
		}
	}

	/* Minimal flat JSON fallback: {"rtk_enabled":true,"base_ip":"...","rtcm3_port":57020} */
	if (!found) {
		int rtk_en = 0;
		char bip[64] = "", bid[32] = "";
		int bport = 57020;

		if (json_obj_bool(buf, "rtk_enabled", &rtk_en) && rtk_en &&
		    json_obj_str(buf, "base_ip", bip, sizeof(bip)) && bip[0]) {
			(void)json_obj_str(buf, "base_node_id", bid, sizeof(bid));
			(void)json_obj_int(buf, "rtcm3_port", &bport);
			if (bport < 1 || bport > 65535)
				bport = 57020;
			char ep[80], clean_ip[64];
			int clean_port = 57020;
			int is_self = (self_id[0] && bid[0] && strcmp(bid, self_id) == 0) ||
				      (self_ip[0] && strcmp(bip, self_ip) == 0);

			snprintf(ep, sizeof(ep), "%s:%d", bip, bport);
			if (!is_self &&
			    parse_rtk_base_endpoint(ep, app->rtk_allow_loopback,
						    clean_ip, sizeof(clean_ip), &clean_port) == 0) {
				snprintf(node_out, node_cap, "%s", bid[0] ? bid : "mesh-base");
				snprintf(ip_out, ip_cap, "%s", clean_ip);
				*port_out = clean_port;
				found = 1;
			}
		}
	}

	free(buf);
	return found;
}

static void rtk_base_close(struct gpsd_app *app, const char *reason, uint64_t now)
{
	if (app->rtk_base_fd >= 0) {
		close(app->rtk_base_fd);
		app->rtk_base_fd = -1;
	}
	app->rtk_link_state = 0;
	if (reason && reason[0]) {
		snprintf(app->rtk_last_err, sizeof(app->rtk_last_err), "%s", reason);
		if (app->rtk_backoff_ms < 500u)
			app->rtk_backoff_ms = 500u;
		app->rtk_next_try_ms = now + app->rtk_backoff_ms;
		app->rtk_backoff_ms = app->rtk_backoff_ms < 15000u ? (app->rtk_backoff_ms * 2u) : 15000u;
	} else {
		app->rtk_last_err[0] = '\0';
		app->rtk_backoff_ms = 500u;
		app->rtk_next_try_ms = 0;
	}
}

static void rtk_base_try_connect(struct gpsd_app *app, uint64_t now)
{
	if (app->rtk_base_fd >= 0 || !app->rtk_target_ip[0] || app->rtk_target_port <= 0)
		return;
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)app->rtk_target_port);
	if (inet_pton(AF_INET, app->rtk_target_ip, &sa.sin_addr) != 1) {
		rtk_base_close(app, "invalid base IPv4", now);
		return;
	}
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		rtk_base_close(app, strerror(errno), now);
		return;
	}
	int one = 1;

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));

	if (rc == 0) {
		app->rtk_base_fd = fd;
		app->rtk_link_state = 2;
		app->rtk_last_rx_ms = now;
		app->rtk_backoff_ms = 500u;
		app->rtk_last_err[0] = '\0';
	} else if (errno == EINPROGRESS) {
		app->rtk_base_fd = fd;
		app->rtk_link_state = 1;
		app->rtk_conn_start_ms = now;
	} else {
		int e = errno;

		close(fd);
		rtk_base_close(app, strerror(e), now);
	}
}

static void rtk_sync_and_tick(struct gpsd_app *app, uint64_t now)
{
	int want_active = 0;
	char want_node[32] = "";
	char want_ip[64] = "";
	int want_port = 57020;

	if (app->st.mode == GPS_MODE_RTK_BASE) {
		/* A configured RTK Base never runs the rover solver against itself/peers. */
		want_active = 0;
	} else if (app->rtk_explicit) {
		if (app->rtk_manual_ip[0]) {
			want_active = 1;
			snprintf(want_node, sizeof(want_node), "manual");
			snprintf(want_ip, sizeof(want_ip), "%s", app->rtk_manual_ip);
			want_port = app->rtk_manual_port > 0 ? app->rtk_manual_port : 57020;
		}
	} else if (!app->rtk_auto_disabled) {
		if (app->rtk_last_poll_mesh_ms == 0 || now >= app->rtk_last_poll_mesh_ms + 1000u) {
			app->rtk_last_poll_mesh_ms = now;
			app->rtk_disc_valid = mesh_discover_rtk_base(
				app, app->rtk_disc_node, sizeof(app->rtk_disc_node),
				app->rtk_disc_ip, sizeof(app->rtk_disc_ip), &app->rtk_disc_port);
		}
		if (app->rtk_disc_valid && app->rtk_disc_ip[0]) {
			want_active = 1;
			snprintf(want_node, sizeof(want_node), "%s", app->rtk_disc_node);
			snprintf(want_ip, sizeof(want_ip), "%s", app->rtk_disc_ip);
			want_port = app->rtk_disc_port > 0 ? app->rtk_disc_port : 57020;
		}
	}

	int target_changed = (want_active != app->rtk_enabled) ||
			     (want_active && (strcmp(want_ip, app->rtk_target_ip) != 0 ||
					      want_port != app->rtk_target_port));

	if (target_changed) {
		rtk_base_close(app, NULL, now);
		rtk_solver_reset_base(&app->rtk);
		app->st.rtk_sol_head = 0;
		app->st.rtk_sol_count = 0;
		app->rtk_scope_last_epochs = 0;
		app->rtk_scope_last_solved_ms = 0;
		app->rtk_mode_pinned = 0;
		app->rtk_enabled = want_active;
		snprintf(app->rtk_target_node, sizeof(app->rtk_target_node), "%s", want_node);
		snprintf(app->rtk_target_ip, sizeof(app->rtk_target_ip), "%s", want_ip);
		app->rtk_target_port = want_active ? want_port : 0;
		app->st.dirty = 1;
	} else if (want_active && strcmp(want_node, app->rtk_target_node) != 0) {
		snprintf(app->rtk_target_node, sizeof(app->rtk_target_node), "%s", want_node);
	}

	/* Auto-switch AG3352Q to rtk_msm7 when solving as a rover (and restore cleanly when done).
	 * Respect manual operator mode pinning and never interrupt an active $PAIR392 jam scan! */
	int jam_busy = app->st.jam_scanning || app->st.jam_continuous ||
		       app->st.jam_in_scan_mode || app->st.jam_want_scan;

	if (!jam_busy) {
		if (want_active && !app->rtk_mode_pinned) {
			if (app->st.mode == GPS_MODE_WAAS || app->st.mode == GPS_MODE_STANDARD) {
				app->rtk_saved_mode = app->st.mode;
				app->rtk_auto_switched_mode = 1;
				if (app->uart_fd >= 0) {
					pair_queue_apply_mode(app, GPS_MODE_RTK_MSM7, app->st.rate_ms);
					if (!app->st.fw_version[0]) {
						pair_queue_push(app, 21, "PAIR021");
						pair_queue_push(app, 67, "PAIR067");
						pair_queue_push(app, 865, "PAIR865,0,0");
					}
				} else {
					app->st.mode = GPS_MODE_RTK_MSM7;
				}
			}
		} else if (!want_active && app->rtk_auto_switched_mode) {
			if (app->st.mode == GPS_MODE_RTK_MSM7) {
				if (app->uart_fd >= 0)
					pair_queue_apply_mode(app, app->rtk_saved_mode, app->st.rate_ms);
				else
					app->st.mode = app->rtk_saved_mode;
			}
			app->rtk_auto_switched_mode = 0;
		}
	}

	if (want_active) {
		if (app->rtk_base_fd < 0) {
			if (now >= app->rtk_next_try_ms)
				rtk_base_try_connect(app, now);
		} else if (app->rtk_link_state == 1 && now >= app->rtk_conn_start_ms + 5000u) {
			rtk_base_close(app, "connect timeout", now);
		} else if (app->rtk_link_state == 2 && now >= app->rtk_last_rx_ms + 15000u) {
			rtk_base_close(app, "base stream stall", now);
			rtk_solver_reset_base(&app->rtk);
		}
	}

	rtk_solver_tick(&app->rtk, app->rtk_link_state == 2, want_active, now);
	rtk_sync_scope(app, now);
}

/* ---- Automatic Mesh A-GNSS Time & Position Aiding ($PAIR590 + $PAIR600) ---- */
static void agnss_http_close(struct gpsd_app *app)
{
	if (app->agnss_fd >= 0) {
		close(app->agnss_fd);
		app->agnss_fd = -1;
	}
	free(app->agnss_resp);
	app->agnss_resp = NULL;
	app->agnss_resp_len = 0;
	app->agnss_resp_truncated = 0;
	app->agnss_http_phase = AGNSS_HTTP_IDLE;
	app->agnss_req_len = 0;
	app->agnss_req_sent = 0;
	app->agnss_phase_start_ms = 0;
	app->agnss_req_sent_ms = 0;
}

static void agnss_add_candidate(struct gpsd_app *app, const char *node_id,
				const char *ip, int port)
{
	if (!ip || !ip[0] || port < 1 || port > 65535 || app->agnss_cand_count >= AGNSS_MAX_PEERS)
		return;
	for (int i = 0; i < app->agnss_cand_count; i++) {
		if (app->agnss_candidates[i].port == port &&
		    strcmp(app->agnss_candidates[i].ip, ip) == 0)
			return;
	}
	struct agnss_peer *dst = &app->agnss_candidates[app->agnss_cand_count++];

	snprintf(dst->node_id, sizeof(dst->node_id), "%.31s",
		 (node_id && node_id[0]) ? node_id : "mesh-peer");
	snprintf(dst->ip, sizeof(dst->ip), "%.63s", ip);
	dst->port = port;
}

static void agnss_build_candidates(struct gpsd_app *app, const char *manual_ip, int manual_port)
{
	app->agnss_cand_count = 0;
	app->agnss_cand_idx = 0;

	if (manual_ip && manual_ip[0] && manual_port > 0) {
		agnss_add_candidate(app, "manual", manual_ip, manual_port);
		return;
	}
	if (app->agnss_cli_ip[0] && app->agnss_cli_port > 0) {
		agnss_add_candidate(app, "cli-peer", app->agnss_cli_ip, app->agnss_cli_port);
		if (!app->mesh_state_path[0])
			return;
	}

	int allow_lb = app->agnss_allow_loopback || app->rtk_allow_loopback;

	/* Source A: active RTK Base fast path (prioritize its HTTP :57019) */
	if (app->rtk_enabled && app->rtk_target_ip[0]) {
		char clean_ip[64];
		int clean_port = 57019;

		if (parse_ipv4_endpoint(app->rtk_target_ip, 57019, allow_lb,
					clean_ip, sizeof(clean_ip), &clean_port) == 0) {
			agnss_add_candidate(app,
					    app->rtk_target_node[0] ? app->rtk_target_node : "rtk-base",
					    clean_ip, 57019);
		}
	}

	/* Source B: mesh state peers[] (and rtk.base_ip if advertised) */
	const char *paths[2] = { NULL, NULL };
	int npaths = 0;

	if (app->mesh_state_path[0]) {
		paths[npaths++] = app->mesh_state_path;
	} else {
		paths[npaths++] = "/run/w1700k-mesh/state.json";
		paths[npaths++] = "/tmp/w1700k-mesh-state.json";
	}
	FILE *f = NULL;

	for (int i = 0; i < npaths && !f; i++)
		f = fopen(paths[i], "r");
	if (!f)
		return;

	char *buf = malloc(32768);

	if (!buf) {
		fclose(f);
		return;
	}
	size_t n = fread(buf, 1, 32767, f);

	fclose(f);
	buf[n] = '\0';
	if (n < 2) {
		free(buf);
		return;
	}

	char self_id[32] = "";
	char self_ip[64] = "";
	int self_http_port = app->bound_http_port > 0 ? app->bound_http_port : app->http_port;
	const char *self_obj = json_obj_find(buf, "self");

	if (self_obj && *self_obj == '{') {
		(void)json_obj_str(self_obj, "node_id", self_id, sizeof(self_id));
		(void)json_obj_str(self_obj, "ip", self_ip, sizeof(self_ip));
	}

	const char *rtk_obj = json_obj_find(buf, "rtk");

	if (rtk_obj && *rtk_obj == '{') {
		int rtk_en = 0;

		if (json_obj_bool(rtk_obj, "enabled", &rtk_en) && rtk_en) {
			char bid[32] = "";
			char bip[64] = "";
			int bport = 57019;

			if (!json_obj_str(rtk_obj, "base_node_id", bid, sizeof(bid)) || !bid[0])
				(void)json_obj_str(rtk_obj, "auto_base_node_id", bid, sizeof(bid));
			(void)json_obj_str(rtk_obj, "base_ip", bip, sizeof(bip));
			(void)json_obj_int(rtk_obj, "gps_port", &bport);
			if (bport < 1 || bport > 65535)
				bport = 57019;
			if (bip[0]) {
				char clean_ip[64];
				int clean_port = bport;

				if (parse_ipv4_endpoint(bip, bport, allow_lb,
							clean_ip, sizeof(clean_ip), &clean_port) == 0) {
					int is_self = (self_id[0] && bid[0] && strcmp(bid, self_id) == 0) ||
						      (self_ip[0] && strcmp(clean_ip, self_ip) == 0 &&
						       clean_port == self_http_port);
					if (!is_self)
						agnss_add_candidate(app, bid[0] ? bid : "mesh-base",
								    clean_ip, clean_port);
				}
			}
		}
	}

	const char *peers_arr = json_obj_find(buf, "peers");

	if (peers_arr && *peers_arr == '[') {
		struct agnss_peer prio[AGNSS_MAX_PEERS];
		struct agnss_peer rest[AGNSS_MAX_PEERS];
		int n_prio = 0, n_rest = 0;
		const char *p = peers_arr + 1;

		while (*p) {
			while (*p && *p != '{' && *p != ']')
				p++;
			if (*p != '{')
				break;
			const char *obj_start = p;
			int depth = 0, in_str = 0;

			while (*p) {
				if (in_str && *p == '\\' && p[1]) {
					p += 2;
					continue;
				}
				if (*p == '"')
					in_str = !in_str;
				else if (!in_str) {
					if (*p == '{')
						depth++;
					else if (*p == '}') {
						depth--;
						if (depth == 0) {
							p++;
							break;
						}
					}
				}
				p++;
			}
			int paired = 0, online = 0, rtk_act = 0;
			char pid[32] = "", pip[64] = "";
			int gport = 57019;

			if (!json_obj_bool(obj_start, "online", &online) || !online)
				continue;
			if (!json_obj_bool(obj_start, "paired", &paired) || !paired)
				continue;
			if (!json_obj_str(obj_start, "ip", pip, sizeof(pip)) || !pip[0])
				continue;
			(void)json_obj_str(obj_start, "node_id", pid, sizeof(pid));
			(void)json_obj_bool(obj_start, "rtk_base_active", &rtk_act);
			if (json_obj_int(obj_start, "gps_port", &gport)) {
				if (gport < 1 || gport > 65535)
					gport = 57019;
			}
			char clean_ip[64];
			int clean_port = gport;

			if (parse_ipv4_endpoint(pip, gport, allow_lb,
						clean_ip, sizeof(clean_ip), &clean_port) != 0)
				continue;
			int is_self = (self_id[0] && pid[0] && strcmp(pid, self_id) == 0) ||
				      (self_ip[0] && strcmp(clean_ip, self_ip) == 0 &&
				       clean_port == self_http_port);
			if (is_self)
				continue;
			double plat = 0.0, plon = 0.0;
			int has_gps = json_obj_double(obj_start, "lat", &plat) &&
				      json_obj_double(obj_start, "lon", &plon);
			struct agnss_peer *dst = NULL;

			if ((rtk_act || has_gps) && n_prio < AGNSS_MAX_PEERS)
				dst = &prio[n_prio++];
			else if (n_rest < AGNSS_MAX_PEERS)
				dst = &rest[n_rest++];
			if (dst) {
				snprintf(dst->node_id, sizeof(dst->node_id), "%.31s",
					 pid[0] ? pid : "mesh-peer");
				snprintf(dst->ip, sizeof(dst->ip), "%.63s", clean_ip);
				dst->port = clean_port;
			}
		}
		if (n_prio > 0) {
			int off = app->agnss_peer_cursor % n_prio;

			for (int i = 0; i < n_prio; i++) {
				struct agnss_peer *it = &prio[(off + i) % n_prio];

				agnss_add_candidate(app, it->node_id, it->ip, it->port);
			}
		}
		if (n_rest > 0) {
			int off = app->agnss_peer_cursor % n_rest;

			for (int i = 0; i < n_rest; i++) {
				struct agnss_peer *it = &rest[(off + i) % n_rest];

				agnss_add_candidate(app, it->node_id, it->ip, it->port);
			}
		}
		if (n_prio > 0 || n_rest > 0)
			app->agnss_peer_cursor++;
	}
	free(buf);
}

static int agnss_inject(struct gpsd_app *app, uint64_t now, int is_auto,
			const char *src_node, const char *src_ip,
			int64_t utc_ms, uint64_t fetch_mono_ms,
			int have_pos, double lat, double lon, double alt)
{
	if (app->uart_fd < 0 || !app->uart_writable)
		return 0;
	if (is_auto && app->st.have_fix)
		return 0;
	if (!agnss_utc_ms_valid(utc_ms))
		return 0;
	int need_slots = (have_pos && app->agnss_loc_supported) ? 2 : 1;

	if (app->pq_count + need_slots > PAIR_Q_MAX) {
		snprintf(app->agnss_last_error, sizeof(app->agnss_last_error), "PAIR queue full");
		return 0;
	}

	int64_t adj_ms = utc_ms;

	if (fetch_mono_ms > 0 && now >= fetch_mono_ms && now - fetch_mono_ms < 15000ULL)
		adj_ms += (int64_t)(now - fetch_mono_ms);
	char body590[96];

	if (!agnss_format_pair590(adj_ms, body590, sizeof(body590)))
		return 0;

	app->agnss_inject_utc_ms = utc_ms;
	app->agnss_inject_mono_ms = (fetch_mono_ms > 0 && fetch_mono_ms <= now) ? fetch_mono_ms : now;
	app->agnss_time_ack = -1;
	snprintf(app->agnss_source_node, sizeof(app->agnss_source_node), "%.31s",
		 (src_node && src_node[0]) ? src_node : "peer");
	snprintf(app->agnss_source_ip, sizeof(app->agnss_source_ip), "%.63s",
		 (src_ip && src_ip[0]) ? src_ip : "");
	app->agnss_last_error[0] = '\0';

	pair_queue_push_ex(app, 590, body590, is_auto);
	if (have_pos && app->agnss_loc_supported &&
	    isfinite(lat) && isfinite(lon) && isfinite(alt) &&
	    lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0 &&
	    alt >= -1000.0 && alt <= 20000.0) {
		char body600[96];
		int n6 = snprintf(body600, sizeof(body600),
				  "PAIR600,%.6f,%.6f,%.1f,50.0,50.0,0.0,100.0",
				  lat, lon, alt);

		if (n6 > 0 && (size_t)n6 < sizeof(body600)) {
			app->agnss_loc_ack = -1;
			pair_queue_push_ex(app, 600, body600, is_auto);
		}
	}

	app->agnss_injected_count++;
	if (is_auto)
		app->agnss_auto_count++;
	app->agnss_last_inject_ms = now;
	app->agnss_next_try_ms = now + AGNSS_INJECT_COOLDOWN_MS;
	snprintf(app->agnss_state, sizeof(app->agnss_state), "injected");
	app->st.dirty = 1;
	pair_queue_tick(app, now);
	return 1;
}

static void agnss_finish_sweep_failed(struct gpsd_app *app, uint64_t now, const char *reason)
{
	agnss_http_close(app);
	app->agnss_manual_req = 0;
	app->agnss_last_sweep_ms = now;
	app->agnss_next_try_ms = now + AGNSS_NO_PEER_RETRY_MS;
	snprintf(app->agnss_state, sizeof(app->agnss_state), "no_peer");
	snprintf(app->agnss_last_error, sizeof(app->agnss_last_error), "%.95s",
		 (reason && reason[0]) ? reason : "no fixed peer");
	app->st.dirty = 1;
}

static int agnss_connect_candidate(struct gpsd_app *app, uint64_t now, int fallback_status,
				   char *err_out, size_t err_cap)
{
	if (app->agnss_cand_idx < 0 || app->agnss_cand_idx >= app->agnss_cand_count) {
		snprintf(err_out, err_cap, "no mesh peers");
		return 0;
	}
	const struct agnss_peer *peer = &app->agnss_candidates[app->agnss_cand_idx];
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)peer->port);
	if (inet_pton(AF_INET, peer->ip, &sa.sin_addr) != 1) {
		snprintf(err_out, err_cap, "invalid peer IP");
		return 0;
	}

	char *rbuf = malloc(AGNSS_HTTP_BUF_MAX + 1);

	if (!rbuf) {
		snprintf(err_out, err_cap, "oom");
		return 0;
	}
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		snprintf(err_out, err_cap, "%.90s", strerror(errno));
		free(rbuf);
		return 0;
	}
	int one = 1;

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

	const char *path = fallback_status ? "/api/status" : "/api/aiding";
	int rlen = snprintf(app->agnss_req, sizeof(app->agnss_req),
			    "GET %s HTTP/1.0\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
			    path, peer->ip, peer->port);
	if (rlen <= 0 || (size_t)rlen >= sizeof(app->agnss_req)) {
		snprintf(err_out, err_cap, "request format error");
		close(fd);
		free(rbuf);
		return 0;
	}

	int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));

	if (rc == 0) {
		app->agnss_fd = fd;
		app->agnss_resp = rbuf;
		app->agnss_resp_len = 0;
		app->agnss_resp_truncated = 0;
		app->agnss_fallback_status = fallback_status;
		app->agnss_req_len = (size_t)rlen;
		app->agnss_req_sent = 0;
		app->agnss_http_phase = AGNSS_HTTP_SENDING;
		app->agnss_phase_start_ms = now;
		app->agnss_req_sent_ms = 0;
		return 1;
	}
	if (errno == EINPROGRESS) {
		app->agnss_fd = fd;
		app->agnss_resp = rbuf;
		app->agnss_resp_len = 0;
		app->agnss_resp_truncated = 0;
		app->agnss_fallback_status = fallback_status;
		app->agnss_req_len = (size_t)rlen;
		app->agnss_req_sent = 0;
		app->agnss_http_phase = AGNSS_HTTP_CONNECTING;
		app->agnss_phase_start_ms = now;
		app->agnss_req_sent_ms = 0;
		return 1;
	}
	snprintf(err_out, err_cap, "%.90s", strerror(errno));
	close(fd);
	free(rbuf);
	return 0;
}

static void agnss_try_candidates(struct gpsd_app *app, uint64_t now, int fallback_status,
				 const char *prev_err)
{
	char last_err[96];

	snprintf(last_err, sizeof(last_err), "%.95s", (prev_err && prev_err[0]) ? prev_err : "no fixed peer");
	while (app->agnss_cand_idx < app->agnss_cand_count) {
		if (agnss_connect_candidate(app, now, fallback_status, last_err, sizeof(last_err))) {
			snprintf(app->agnss_state, sizeof(app->agnss_state), "fetching");
			app->st.dirty = 1;
			return;
		}
		fallback_status = 0;
		app->agnss_cand_idx++;
	}
	agnss_finish_sweep_failed(app, now, last_err);
}

static void agnss_start_sweep(struct gpsd_app *app, uint64_t now, int is_manual,
			      const char *manual_ip, int manual_port)
{
	agnss_http_close(app);
	app->agnss_manual_req = is_manual ? 1 : 0;
	app->agnss_last_error[0] = '\0';
	agnss_build_candidates(app, manual_ip, manual_port);
	if (app->agnss_cand_count <= 0) {
		agnss_finish_sweep_failed(app, now, "no mesh peers");
		return;
	}
	agnss_try_candidates(app, now, 0, "no mesh peers");
}

#define AGNSS_PARSE_FAIL       0
#define AGNSS_PARSE_OK         1
#define AGNSS_PARSE_TRY_STATUS 2

static int agnss_parse_http_response(const struct gpsd_app *app,
				     int64_t *utc_ms_out, int *have_pos_out,
				     double *lat_out, double *lon_out, double *alt_out,
				     char *err_out, size_t err_cap)
{
	const char *resp = app->agnss_resp;

	if (!resp || app->agnss_resp_len < 12) {
		snprintf(err_out, err_cap, "empty peer response");
		return AGNSS_PARSE_FAIL;
	}
	if (strncmp(resp, "HTTP/1.", 7) != 0) {
		snprintf(err_out, err_cap, "bad HTTP status line");
		return AGNSS_PARSE_FAIL;
	}
	const char *sp = strchr(resp, ' ');

	if (!sp) {
		snprintf(err_out, err_cap, "malformed HTTP status");
		return AGNSS_PARSE_FAIL;
	}
	while (*sp == ' ')
		sp++;
	int code = atoi(sp);

	if (code == 404 && !app->agnss_fallback_status)
		return AGNSS_PARSE_TRY_STATUS;
	if (code != 200) {
		snprintf(err_out, err_cap, "HTTP %d", code);
		return AGNSS_PARSE_FAIL;
	}

	const char *body = strstr(resp, "\r\n\r\n");

	if (body) {
		body += 4;
	} else {
		body = strstr(resp, "\n\n");
		if (!body) {
			snprintf(err_out, err_cap, "missing HTTP body");
			return AGNSS_PARSE_FAIL;
		}
		body += 2;
	}
	while (*body && isspace((unsigned char)*body))
		body++;
	if (*body != '{') {
		snprintf(err_out, err_cap, "non-JSON peer body");
		return AGNSS_PARSE_FAIL;
	}

	int valid = 0;
	int64_t utc_ms = 0;
	double lat = 0.0, lon = 0.0, alt = 0.0;
	int have_pos = 0;

	if (!app->agnss_fallback_status) {
		/* /api/aiding (~180 B): reject truncated or incomplete JSON */
		if (app->agnss_resp_truncated || !json_obj_is_complete(body)) {
			snprintf(err_out, err_cap, "truncated /api/aiding");
			return AGNSS_PARSE_FAIL;
		}
		if (!json_obj_bool(body, "valid", &valid) || !valid) {
			snprintf(err_out, err_cap, "peer has no fix");
			return AGNSS_PARSE_FAIL;
		}
		if (!json_obj_int64(body, "utc_epoch_ms", &utc_ms) || !agnss_utc_ms_valid(utc_ms)) {
			char ds[16] = "", ts[24] = "";

			if (!json_obj_str(body, "utc_date", ds, sizeof(ds)) ||
			    !json_obj_str(body, "utc_time", ts, sizeof(ts)) ||
			    !agnss_parse_iso_utc(ds, ts, &utc_ms)) {
				snprintf(err_out, err_cap, "invalid peer UTC");
				return AGNSS_PARSE_FAIL;
			}
		}
		if (!json_obj_double(body, "lat", &lat) || !json_obj_double(body, "lon", &lon) ||
		    lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) {
			snprintf(err_out, err_cap, "invalid peer coords");
			return AGNSS_PARSE_FAIL;
		}
		if (!json_obj_double(body, "alt_ellip", &alt) && !json_obj_double(body, "alt_msl", &alt))
			alt = 0.0;
		if (alt < -1000.0 || alt > 20000.0) {
			snprintf(err_out, err_cap, "invalid peer altitude");
			return AGNSS_PARSE_FAIL;
		}
		have_pos = 1;
	} else {
		/* Fallback /api/status: may exceed 32 KiB, so verify "fix":{...} itself is complete */
		const char *fix_obj = json_obj_find(body, "fix");

		if (!fix_obj || *fix_obj != '{' || !json_obj_is_complete(fix_obj)) {
			snprintf(err_out, err_cap, "incomplete /api/status fix");
			return AGNSS_PARSE_FAIL;
		}
		if (!json_obj_bool(fix_obj, "valid", &valid) || !valid) {
			snprintf(err_out, err_cap, "peer has no fix");
			return AGNSS_PARSE_FAIL;
		}
		int64_t age_ms = -1;

		if (!json_obj_int64(fix_obj, "age_ms", &age_ms) ||
		    age_ms < 0 || age_ms >= (int64_t)AGNSS_FRESH_MAX_MS) {
			snprintf(err_out, err_cap, "peer fix stale");
			return AGNSS_PARSE_FAIL;
		}
		char ds[16] = "", ts[24] = "";

		if (!json_obj_str(fix_obj, "utc_date", ds, sizeof(ds)) ||
		    !json_obj_str(fix_obj, "utc_time", ts, sizeof(ts)) ||
		    !agnss_parse_iso_utc(ds, ts, &utc_ms)) {
			snprintf(err_out, err_cap, "invalid peer status UTC");
			return AGNSS_PARSE_FAIL;
		}
		utc_ms += age_ms;
		if (!agnss_utc_ms_valid(utc_ms)) {
			snprintf(err_out, err_cap, "peer UTC out of range");
			return AGNSS_PARSE_FAIL;
		}
		if (!json_obj_double(fix_obj, "lat", &lat) || !json_obj_double(fix_obj, "lon", &lon) ||
		    lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) {
			snprintf(err_out, err_cap, "invalid peer coords");
			return AGNSS_PARSE_FAIL;
		}
		if (!json_obj_double(fix_obj, "alt_ellip", &alt) &&
		    !json_obj_double(fix_obj, "alt_msl", &alt))
			alt = 0.0;
		if (alt < -1000.0 || alt > 20000.0) {
			snprintf(err_out, err_cap, "invalid peer altitude");
			return AGNSS_PARSE_FAIL;
		}
		have_pos = 1;
	}

	*utc_ms_out = utc_ms;
	*have_pos_out = have_pos;
	*lat_out = lat;
	*lon_out = lon;
	*alt_out = alt;
	return AGNSS_PARSE_OK;
}

static void agnss_finalize_http_resp(struct gpsd_app *app, uint64_t now)
{
	if (!app->agnss_resp) {
		agnss_http_close(app);
		app->agnss_cand_idx++;
		agnss_try_candidates(app, now, 0, "empty response");
		return;
	}
	app->agnss_resp[app->agnss_resp_len] = '\0';

	int64_t utc_ms = 0;
	int have_pos = 0;
	double lat = 0.0, lon = 0.0, alt = 0.0;
	char err[96] = "";
	int pr = agnss_parse_http_response(app, &utc_ms, &have_pos, &lat, &lon, &alt,
					   err, sizeof(err));
	int is_manual = app->agnss_manual_req;
	uint64_t sent_ms = app->agnss_req_sent_ms;
	struct agnss_peer peer;

	memset(&peer, 0, sizeof(peer));
	if (app->agnss_cand_idx >= 0 && app->agnss_cand_idx < app->agnss_cand_count)
		peer = app->agnss_candidates[app->agnss_cand_idx];

	agnss_http_close(app);

	if (pr == AGNSS_PARSE_TRY_STATUS) {
		agnss_try_candidates(app, now, 1, "aiding 404");
		return;
	}
	if (pr == AGNSS_PARSE_OK) {
		app->agnss_manual_req = 0;
		app->agnss_last_sweep_ms = now;
		if (!is_manual && app->st.have_fix) {
			snprintf(app->agnss_state, sizeof(app->agnss_state), "idle");
			app->st.dirty = 1;
			return;
		}
		uint64_t fetch_mono_ms = now;

		if (sent_ms > 0 && sent_ms <= now)
			fetch_mono_ms = sent_ms + (now - sent_ms) / 2;
		if (!agnss_inject(app, now, !is_manual, peer.node_id, peer.ip,
				  utc_ms, fetch_mono_ms, have_pos, lat, lon, alt))
			agnss_finish_sweep_failed(app, now, app->agnss_last_error[0]
							    ? app->agnss_last_error : "inject failed");
		return;
	}
	app->agnss_cand_idx++;
	agnss_try_candidates(app, now, 0, err);
}

static void agnss_handle_http_event(struct gpsd_app *app, short revents, uint64_t now)
{
	if (app->agnss_fd < 0 || app->agnss_http_phase == AGNSS_HTTP_IDLE)
		return;

	if (app->agnss_http_phase == AGNSS_HTTP_CONNECTING) {
		int err = 0;
		socklen_t elen = sizeof(err);

		if (getsockopt(app->agnss_fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
			char msg[96];

			snprintf(msg, sizeof(msg), "%.90s", err ? strerror(err) : "connect failed");
			agnss_http_close(app);
			app->agnss_cand_idx++;
			agnss_try_candidates(app, now, 0, msg);
			return;
		}
		app->agnss_http_phase = AGNSS_HTTP_SENDING;
	}

	if (app->agnss_http_phase == AGNSS_HTTP_SENDING) {
		if ((revents & POLLERR) && !(revents & POLLOUT)) {
			agnss_http_close(app);
			app->agnss_cand_idx++;
			agnss_try_candidates(app, now, 0, "send error");
			return;
		}
		while (app->agnss_req_sent < app->agnss_req_len) {
			ssize_t n = send(app->agnss_fd,
					 app->agnss_req + app->agnss_req_sent,
					 app->agnss_req_len - app->agnss_req_sent,
					 MSG_NOSIGNAL | MSG_DONTWAIT);
			if (n > 0) {
				app->agnss_req_sent += (size_t)n;
				continue;
			}
			if (n < 0 && errno == EINTR)
				continue;
			if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				return;
			char msg[96];

			snprintf(msg, sizeof(msg), "%.90s", n < 0 ? strerror(errno) : "send closed");
			agnss_http_close(app);
			app->agnss_cand_idx++;
			agnss_try_candidates(app, now, 0, msg);
			return;
		}
		app->agnss_req_sent_ms = now;
		app->agnss_http_phase = AGNSS_HTTP_RECVING;
		return;
	}

	if (app->agnss_http_phase == AGNSS_HTTP_RECVING) {
		for (;;) {
			if (app->agnss_resp_len >= AGNSS_HTTP_BUF_MAX) {
				app->agnss_resp_truncated = 1;
				agnss_finalize_http_resp(app, now);
				return;
			}
			ssize_t n = recv(app->agnss_fd,
					 app->agnss_resp + app->agnss_resp_len,
					 AGNSS_HTTP_BUF_MAX - app->agnss_resp_len,
					 MSG_DONTWAIT);
			if (n > 0) {
				app->agnss_resp_len += (size_t)n;
				continue;
			}
			if (n == 0) {
				agnss_finalize_http_resp(app, now);
				return;
			}
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				if (revents & POLLHUP) {
					agnss_finalize_http_resp(app, now);
				} else if (revents & POLLERR) {
					agnss_http_close(app);
					app->agnss_cand_idx++;
					agnss_try_candidates(app, now, 0, "recv error");
				}
				return;
			}
			char msg[96];

			snprintf(msg, sizeof(msg), "%.90s", strerror(errno));
			agnss_http_close(app);
			app->agnss_cand_idx++;
			agnss_try_candidates(app, now, 0, msg);
			return;
		}
	}
}

static void on_pair010(void *ctx, int type, int sys, int wn, int tow)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;

	(void)type;
	(void)sys;
	(void)wn;
	(void)tow;
	if (!app || !app->agnss_enabled || app->st.have_fix)
		return;
	app->agnss_pair010_pending = 1;
}

static void agnss_tick(struct gpsd_app *app, uint64_t now)
{
	/* Detect fix loss (1 -> 0) to reset per-episode auto-injection cap */
	if (app->agnss_prev_have_fix && !app->st.have_fix) {
		app->agnss_auto_count = 0;
		app->agnss_next_try_ms = now + AGNSS_UART_INIT_DELAY_MS;
	}
	app->agnss_prev_have_fix = app->st.have_fix ? 1 : 0;

	/* Abort in-flight auto HTTP fetch immediately if receiver acquired a fix */
	if (app->agnss_http_phase != AGNSS_HTTP_IDLE) {
		if (!app->agnss_manual_req && app->st.have_fix) {
			agnss_http_close(app);
			snprintf(app->agnss_state, sizeof(app->agnss_state), "idle");
			app->st.dirty = 1;
			return;
		}
		uint64_t lim = (app->agnss_http_phase == AGNSS_HTTP_CONNECTING)
			       ? AGNSS_CONNECT_TIMEOUT_MS : AGNSS_IO_TIMEOUT_MS;

		if (app->agnss_phase_start_ms > 0 && now >= app->agnss_phase_start_ms + lim) {
			const char *reason = (app->agnss_http_phase == AGNSS_HTTP_CONNECTING)
					     ? "connect timeout" : "HTTP timeout";

			agnss_http_close(app);
			app->agnss_cand_idx++;
			agnss_try_candidates(app, now, 0, reason);
		}
		return;
	}

	if (!app->agnss_enabled || app->st.have_fix) {
		app->agnss_pair010_pending = 0;
		return;
	}
	if (app->uart_fd < 0 || !app->uart_writable)
		return;
	int jam_busy = app->st.jam_scanning || app->st.jam_continuous ||
		       app->st.jam_in_scan_mode || app->st.jam_want_scan;

	if (jam_busy || app->pq_count > 0 || app->pq_hold_until_ms > now)
		return;
	if (app->agnss_auto_count >= AGNSS_MAX_AUTO_EPISODE) {
		app->agnss_pair010_pending = 0;
		return;
	}

	int trigger_pair010 = 0;

	if (app->agnss_pair010_pending) {
		int inject_ok = (app->agnss_last_inject_ms == 0 ||
				 now >= app->agnss_last_inject_ms + AGNSS_INJECT_COOLDOWN_MS);
		int sweep_ok = (app->agnss_last_sweep_ms == 0 ||
				now >= app->agnss_last_sweep_ms + AGNSS_PAIR010_DEBOUNCE_MS);

		if (inject_ok && sweep_ok) {
			trigger_pair010 = 1;
			app->agnss_pair010_pending = 0;
		} else if (!inject_ok) {
			app->agnss_pair010_pending = 0;
		}
	}

	if (!trigger_pair010) {
		if (app->agnss_uart_open_ms == 0 ||
		    now < app->agnss_uart_open_ms + AGNSS_UART_INIT_DELAY_MS)
			return;
		if (app->agnss_next_try_ms > 0 && now < app->agnss_next_try_ms)
			return;
		if (app->agnss_last_inject_ms > 0 &&
		    now < app->agnss_last_inject_ms + AGNSS_INJECT_COOLDOWN_MS)
			return;
	}
	agnss_start_sweep(app, now, 0, NULL, 0);
}

static void sb_append_aiding_json(struct sb *sb, const struct gpsd_app *app, uint64_t now)
{
	long long age_ms = (app->agnss_last_inject_ms > 0 && now >= app->agnss_last_inject_ms)
			   ? (long long)(now - app->agnss_last_inject_ms) : -1ll;

	sb_printf(sb, "{\"enabled\":%s,\"state\":", app->agnss_enabled ? "true" : "false");
	sb_json_str(sb, app->agnss_state);
	sb_puts(sb, ",\"source_node\":");
	sb_json_str(sb, app->agnss_source_node);
	sb_puts(sb, ",\"source_ip\":");
	sb_json_str(sb, app->agnss_source_ip);
	sb_printf(sb, ",\"injected_count\":%llu,\"time_ack\":%d,\"loc_ack\":%d,"
		  "\"pair010_count\":%llu,\"last_inject_age_ms\":%lld,\"last_error\":",
		  (unsigned long long)app->agnss_injected_count,
		  app->agnss_time_ack, app->agnss_loc_ack,
		  (unsigned long long)app->st.pair010_count,
		  age_ms);
	sb_json_str(sb, app->agnss_last_error);
	sb_puts(sb, "}");
}

static double rtk_fin(double x)
{
	return isfinite(x) ? x : 0.0;
}

static void sb_append_rtk_solver_json(struct sb *sb, const struct gpsd_app *app, int compact)
{
	const struct rtk_solution *sol = &app->rtk.sol;
	const char *src = !app->rtk_enabled ? "off" : (app->rtk_explicit ? "manual" : "mesh");
	char ep[80] = "";

	if (app->rtk_target_ip[0] && app->rtk_target_port > 0)
		snprintf(ep, sizeof(ep), "%s:%d", app->rtk_target_ip, app->rtk_target_port);

	sb_printf(sb, "{\"enabled\":%s,\"auto_mode\":%s,\"source\":\"%s\",\"link_state\":\"%s\",\"status\":\"%s\","
		  "\"valid\":%s,\"fix_quality\":%d,\"base_node_id\":",
		  app->rtk_enabled ? "true" : "false",
		  (!app->rtk_explicit && !app->rtk_auto_disabled) ? "true" : "false",
		  src, rtk_link_state_name(app->rtk_link_state), rtk_status_name(sol->status),
		  sol->valid ? "true" : "false", sol->fix_quality);
	sb_json_str(sb, app->rtk_target_node);
	sb_puts(sb, ",\"base_ip\":");
	sb_json_str(sb, app->rtk_target_ip);
	sb_printf(sb, ",\"base_port\":%d,\"base_endpoint\":", app->rtk_target_port);
	sb_json_str(sb, ep);
	sb_printf(sb, ",\"common_sats\":%d,\"phase_sats\":%d,\"eph_count\":%d,"
		  "\"lat\":%.7f,\"lon\":%.7f,\"alt_ellip\":%.3f,\"alt_msl\":%.3f,"
		  "\"de_m\":%.4f,\"dn_m\":%.4f,\"du_m\":%.4f,\"baseline_m\":%.4f,"
		  "\"ratio\":%.2f,\"rms_code_m\":%.4f,\"rms_phase_m\":%.4f,\"pos_std_m\":%.4f",
		  sol->common_sats, sol->phase_sats, rtk_solver_eph_count(&app->rtk),
		  rtk_fin(sol->lat), rtk_fin(sol->lon), rtk_fin(sol->alt_ellip), rtk_fin(sol->alt_msl),
		  rtk_fin(sol->de_m), rtk_fin(sol->dn_m), rtk_fin(sol->du_m), rtk_fin(sol->baseline_m),
		  rtk_fin(sol->ratio), rtk_fin(sol->rms_code_m), rtk_fin(sol->rms_phase_m), rtk_fin(sol->pos_std_m));
	if (!compact) {
		sb_printf(sb, ",\"common_gps\":%d,\"common_gal\":%d,\"common_bds\":%d,"
			  "\"pivot_prn\":%d,\"tow_s\":%.3f,\"age_s\":%.3f,"
			  "\"base_frames\":%llu,\"base_bad_crc\":%llu,"
			  "\"base_have_arp\":%s,\"base_lat\":%.7f,\"base_lon\":%.7f,\"base_alt_ellip\":%.3f,"
			  "\"epochs_solved\":%llu,\"epochs_fixed\":%llu,\"epochs_float\":%llu,"
			  "\"epochs_dgps\":%llu,\"cycle_slips\":%llu,\"auto_switched_msm7\":%s,\"last_error\":",
			  sol->common_gps, sol->common_gal, sol->common_bds,
			  sol->pivot_prn, rtk_fin(sol->tow_s), rtk_fin(sol->age_s),
			  (unsigned long long)app->rtk.base_frames,
			  (unsigned long long)app->rtk.base_framer.bad_crc,
			  sol->have_base_arp ? "true" : "false",
			  rtk_fin(sol->base_lat), rtk_fin(sol->base_lon), rtk_fin(sol->base_alt_ellip),
			  (unsigned long long)sol->epochs_solved,
			  (unsigned long long)sol->epochs_fixed,
			  (unsigned long long)sol->epochs_float,
			  (unsigned long long)sol->epochs_dgps,
			  (unsigned long long)sol->cycle_slips,
			  app->rtk_auto_switched_mode ? "true" : "false");
		sb_json_str(sb, app->rtk_last_err);
	}
	sb_puts(sb, "}");
}

static size_t build_waterfall_json(const struct gpsd_app *app, int band_filter, int limit,
				   char *buf, size_t cap)
{
	const struct gnss_state *st = &app->st;
	struct sb sb;

	sb_init(&sb, buf, cap);
	sb_printf(&sb,
		  "{\"seq\":%llu,\"continuous\":%s,\"scanning\":%s,\"active_band\":%d,"
		  "\"dwell_ms\":%u,\"bins_per_sweep\":%d,\"bands_cfg\":[",
		  (unsigned long long)st->wf_seq,
		  st->jam_continuous ? "true" : "false",
		  st->jam_scanning ? "true" : "false",
		  st->jam_band, (unsigned)st->jam_dwell_ms, GPSD_JAM_BINS);
	for (int i = 0; i < st->jam_band_count && i < GPSD_WF_BANDS; i++) {
		if (i > 0)
			sb_puts(&sb, ",");
		sb_printf(&sb, "%d", st->jam_bands[i]);
	}
	sb_puts(&sb, "],\"bands\":{");
	int first_b = 1;

	for (int b = 0; b < GPSD_WF_BANDS; b++) {
		if (band_filter >= 0 && band_filter != b)
			continue;
		const struct wf_band_ring *ring = &st->wf[b];
		int cnt = ring->count;

		if (cnt > limit)
			cnt = limit;
		if (!first_b)
			sb_puts(&sb, ",");
		first_b = 0;
		sb_printf(&sb, "\"%d\":{\"band\":%d,\"name\":", b, b);
		sb_json_str(&sb, jam_band_name(b));
		sb_printf(&sb, ",\"center_mhz\":%.3f,\"count\":%d,\"last_peak_db\":%.2f,\"last_peak_mhz\":%.4f,\"sweeps\":[",
			  jam_band_center_mhz(b), cnt,
			  (double)ring->last_peak_db, (double)ring->last_peak_mhz);
		int start = (ring->head - cnt + GPSD_WF_DEPTH) % GPSD_WF_DEPTH;

		/* Always keep room for sweep JSON + closing brackets so output is never truncated */
		for (int i = 0; i < cnt; i++) {
			int idx = (start + i) % GPSD_WF_DEPTH;
			size_t mark = sb.len;

			if (sb.len + 2048 >= sb.cap)
				break;
			if (i > 0)
				sb_puts(&sb, ",");
			sb_wf_sweep_json(&sb, b, &ring->rows[idx]);
			if (sb.len + 64 >= sb.cap) {
				sb.len = mark;
				sb.buf[sb.len] = '\0';
				break;
			}
		}
		sb_puts(&sb, "]}");
	}
	sb_puts(&sb, "}}\n");
	return sb.len;
}

static void on_wf_sweep(void *ctx, int band, const struct wf_sweep *sw)
{
	struct gpsd_app *app = (struct gpsd_app *)ctx;

	if (!app || !sw)
		return;
	int any_sse = 0;

	for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
		if (app->http[i].fd >= 0 && app->http[i].is_sse &&
		    app->http[i].resp_sent >= app->http[i].resp_len) {
			any_sse = 1;
			break;
		}
	}
	if (!any_sse)
		return;
	char *frame = malloc(4096);

	if (!frame)
		return;
	struct sb sb;

	sb_init(&sb, frame, 4096);
	sb_puts(&sb, "event: waterfall\ndata: ");
	sb_wf_sweep_json(&sb, band, sw);
	sb_puts(&sb, "\n\n");
	for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
		struct http_client *c = &app->http[i];

		if (c->fd < 0 || !c->is_sse || c->resp_sent < c->resp_len)
			continue;
		ssize_t w = send(c->fd, sb.buf, sb.len, MSG_NOSIGNAL | MSG_DONTWAIT);

		if ((w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
		    (w >= 0 && (size_t)w != sb.len))
			close_http_client(c);
	}
	free(frame);
}

static int count_stream_clients(const struct stream_client *arr, int max_n, int filter_unix)
{
	int n = 0;

	for (int i = 0; i < max_n; i++) {
		if (arr[i].fd < 0)
			continue;
		if (filter_unix >= 0 && arr[i].is_unix != filter_unix)
			continue;
		n++;
	}
	return n;
}

static void uart_tx_flush(struct gpsd_app *app)
{
	while (app->uart_fd >= 0 && app->uart_writable && app->uart_tx_len > 0) {
		ssize_t w = write(app->uart_fd, app->uart_tx_buf, app->uart_tx_len);

		if (w > 0) {
			app->uart_tx_bytes += (uint64_t)w;
			if ((size_t)w >= app->uart_tx_len) {
				app->uart_tx_len = 0;
			} else {
				memmove(app->uart_tx_buf, app->uart_tx_buf + w,
					app->uart_tx_len - (size_t)w);
				app->uart_tx_len -= (size_t)w;
			}
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		break;
	}
}

static void uart_tx_enqueue(struct gpsd_app *app, const uint8_t *data, size_t len)
{
	if (app->uart_fd < 0 || !app->uart_writable || len == 0)
		return;
	if (app->uart_tx_len == 0) {
		ssize_t w;

		do {
			w = write(app->uart_fd, data, len);
		} while (w < 0 && errno == EINTR);
		if (w > 0) {
			app->uart_tx_bytes += (uint64_t)w;
			data += w;
			len -= (size_t)w;
			if (len == 0)
				return;
		} else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
			return;
		}
	}
	size_t avail = sizeof(app->uart_tx_buf) - app->uart_tx_len;

	if (len > avail)
		len = avail;
	if (len > 0) {
		memcpy(app->uart_tx_buf + app->uart_tx_len, data, len);
		app->uart_tx_len += len;
	}
}

static int count_sse_clients(const struct gpsd_app *app)
{
	int n = 0;

	for (int i = 0; i < MAX_HTTP_CLIENTS; i++)
		if (app->http[i].fd >= 0 && app->http[i].is_sse)
			n++;
	return n;
}

/* ---- UART open ---- */
static void try_open_uart(struct gpsd_app *app, uint64_t now)
{
	if (app->uart_fd >= 0)
		return;
	if (app->last_open_try_ms && now < app->last_open_try_ms + 2000)
		return;
	app->last_open_try_ms = now;

	speed_t sp = B0;

	if (app->baud == 115200)
		sp = B115200;
	else if (app->baud == 230400)
		sp = B230400;
#ifdef B460800
	else if (app->baud == 460800)
		sp = B460800;
#endif
#ifdef B921600
	else if (app->baud == 921600)
		sp = B921600;
#endif
	if (sp == B0) {
		snprintf(app->port_state, sizeof(app->port_state), "error");
		snprintf(app->port_error, sizeof(app->port_error), "unsupported baud %ld", app->baud);
		return;
	}
	int writable = 0;
	int fd = open(app->dev_path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);

	if (fd >= 0) {
		writable = 1;
	} else {
		fd = open(app->dev_path, O_RDONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0) {
			snprintf(app->port_state, sizeof(app->port_state), "off");
			snprintf(app->port_error, sizeof(app->port_error),
				 "cannot open %s (%s) — enable GPS via Hub / w1700k-gps on --keep and reboot",
				 app->dev_path, strerror(errno));
			return;
		}
	}
	struct stat st;

	if (fstat(fd, &st) != 0 || (!S_ISCHR(st.st_mode) && !S_ISFIFO(st.st_mode))) {
		close(fd);
		snprintf(app->port_state, sizeof(app->port_state), "error");
		snprintf(app->port_error, sizeof(app->port_error), "%s is not a serial device or FIFO", app->dev_path);
		return;
	}
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
		int e = errno;

		close(fd);
		snprintf(app->port_state, sizeof(app->port_state), e == EWOULDBLOCK ? "busy" : "error");
		if (e == EWOULDBLOCK)
			snprintf(app->port_error, sizeof(app->port_error),
				 "%s is locked by another process (stop direct UART reader so w1700k-gpsd can share GPS across all services)",
				 app->dev_path);
		else
			snprintf(app->port_error, sizeof(app->port_error), "flock %s: %s", app->dev_path, strerror(e));
		return;
	}
	if (isatty(fd)) {
#ifdef HAVE_SERIAL_TYPE
		struct serial_struct serial;

		if (!ioctl(fd, TIOCGSERIAL, &serial) && serial.type == PORT_UNKNOWN) {
			close(fd);
			snprintf(app->port_state, sizeof(app->port_state), "off");
			snprintf(app->port_error, sizeof(app->port_error),
				 "%s is disabled in device tree — enable GPS (w1700k-gps on --keep) and reboot",
				 app->dev_path);
			return;
		}
#endif
		struct termios tio;

		if (tcgetattr(fd, &tio) == 0) {
			cfmakeraw(&tio);
			tio.c_cflag &= ~(tcflag_t)(CSTOPB | CRTSCTS | PARENB);
			tio.c_cflag |= CLOCAL | CREAD;
			tio.c_cc[VMIN] = 1;
			tio.c_cc[VTIME] = 0;
			cfsetispeed(&tio, sp);
			cfsetospeed(&tio, sp);
			tcsetattr(fd, TCSANOW, &tio);
			tcflush(fd, TCIFLUSH);
		}
	}
	app->uart_fd = fd;
	app->uart_writable = writable;
	app->uart_esc_pending = 0;
	app->agnss_uart_open_ms = now;
	snprintf(app->port_state, sizeof(app->port_state), "connected");
	app->port_error[0] = '\0';

	/* Query receiver info & apply default WAAS (or configured mode) */
	pair_queue_apply_mode(app, app->st.mode, app->st.rate_ms);
	pair_queue_push(app, 21, "PAIR021");
	pair_queue_push(app, 67, "PAIR067");
	pair_queue_push(app, 865, "PAIR865,0,0");
}

/* Airoha AG3352Q UART0 runs MediaTek software flow-control byte escaping:
 *   0x11 (XON)  -> 0x77 0xEE (~0x11)
 *   0x13 (XOFF) -> 0x77 0xEC (~0x13)
 *   0x77 (ESC)  -> 0x77 0x88 (~0x77)
 * Notably, RTCM3 1005 (Base Station ARP) always has payload length 19 (0x13),
 * so every 1005 header arrives as D3 00 77 EC unless unescaped before raw TCP
 * broadcast (:57020) and local NMEA/RTCM3 parsing. Any 0x77 followed by a byte
 * outside {0x88, 0xEC, 0xEE} is emitted verbatim (0x77 + byte) so unescaped
 * streams remain intact. */
static size_t uart_unescape_swfc(uint8_t *dst, size_t dst_cap,
				 const uint8_t *src, size_t src_len,
				 int *esc_pending)
{
	size_t out = 0;

	for (size_t i = 0; i < src_len; i++) {
		uint8_t b = src[i];

		if (*esc_pending) {
			*esc_pending = 0;
			if (b == 0x88u || b == 0xecu || b == 0xeeu) {
				if (out < dst_cap)
					dst[out++] = (uint8_t)(~b);
			} else if (b == 0x77u) {
				if (out < dst_cap)
					dst[out++] = 0x77u;
				*esc_pending = 1;
			} else {
				if (out < dst_cap)
					dst[out++] = 0x77u;
				if (out < dst_cap)
					dst[out++] = b;
			}
		} else if (b == 0x77u) {
			*esc_pending = 1;
		} else {
			if (out < dst_cap)
				dst[out++] = b;
		}
	}
	return out;
}

static void uart_flush_pending_esc(struct gpsd_app *app, uint64_t now)
{
	if (!app->uart_esc_pending)
		return;
	uint8_t lit = 0x77u;

	app->uart_esc_pending = 0;
	broadcast_streams(app, app->raw_clients, MAX_RAW_CLIENTS, &lit, 1, now);
	gnss_feed(&app->st, &lit, 1, now);
}

/* ---- JSON Assembly ---- */
static const char *rf_status_name(const struct gnss_state *st, uint64_t now)
{
	if (st->jam_scanning)
		return "scanning";
	if (st->jam_bin_count > 0 && st->jam_peak_db >= 18.0)
		return "jamming";
	if (st->jam_bin_count > 0 && st->jam_peak_db >= 14.0)
		return "elevated";
	if (st->agc_valid && now <= st->agc_last_ms + 5000) {
		if (st->agc_lock == 0 || (st->agc_lna == 0 && st->agc_pga == 0))
			return "elevated";
		return "clean";
	}
	if (st->jam_bin_count > 0)
		return "clean";
	return "unknown";
}
static const char *fix_quality_name(int q, int dims)
{
	switch (q) {
	case 1: return dims >= 3 ? "GPS 3D" : "GPS 2D";
	case 2: return "WAAS / SBAS";
	case 4: return "RTK Fix";
	case 5: return "RTK Float";
	default: return "No Fix";
	}
}

static size_t build_full_json(struct gpsd_app *app, char *buf, size_t cap, uint64_t now)
{
	struct gnss_state *st = &app->st;
	struct sb sb;

	gnss_prune_sats(st, now);

	int sats_in_view = 0, sats_tracked = 0, sats_used = 0, max_snr = 0;
	int c_view[6] = { 0 }, c_used[6] = { 0 }; /* GP, GL, GA, GB, GQ, other */

	for (int i = 0; i < GPSD_MAX_SATS; i++) {
		if (!st->sats[i].active)
			continue;
		sats_in_view++;
		if (st->sats[i].snr > 0) {
			sats_tracked++;
			if (st->sats[i].snr > max_snr)
				max_snr = st->sats[i].snr;
		}
		if (st->sats[i].used)
			sats_used++;
		int ci = !strcmp(st->sats[i].talker, "GP") ? 0 :
			 !strcmp(st->sats[i].talker, "GL") ? 1 :
			 !strcmp(st->sats[i].talker, "GA") ? 2 :
			 (!strcmp(st->sats[i].talker, "GB") || !strcmp(st->sats[i].talker, "BD")) ? 3 :
			 !strcmp(st->sats[i].talker, "GQ") ? 4 : 5;
		c_view[ci]++;
		if (st->sats[i].used)
			c_used[ci]++;
	}
	int used_disp = st->sats_used_gga > sats_used ? st->sats_used_gga : sats_used;

	sb_init(&sb, buf, cap);
	sb_puts(&sb, "{\"state\":");
	sb_json_str(&sb, app->uart_fd >= 0 ? (st->have_fix ? "fix" : "searching") : app->port_state);
	sb_puts(&sb, ",\"port\":{\"device\":");
	sb_json_str(&sb, app->dev_path);
	sb_printf(&sb, ",\"baud\":%ld,\"state\":", app->baud);
	sb_json_str(&sb, app->port_state);
	sb_puts(&sb, ",\"error\":");
	sb_json_str(&sb, app->port_error);
	sb_printf(&sb, ",\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"raw_port\":%d,\"nmea_port\":%d,"
		  "\"shared\":true,\"raw_clients\":%d,\"nmea_clients\":%d,"
		  "\"nmea_tcp_clients\":%d,\"nmea_unix_clients\":%d,"
		  "\"dropped_slow_clients\":%llu,\"sse_clients\":%d,\"nmea_unix\":",
		  (unsigned long long)app->uart_rx_bytes, (unsigned long long)app->uart_tx_bytes,
		  app->raw_port, app->nmea_port,
		  count_stream_clients(app->raw_clients, MAX_RAW_CLIENTS, -1),
		  count_stream_clients(app->nmea_clients, MAX_NMEA_CLIENTS, -1),
		  count_stream_clients(app->nmea_clients, MAX_NMEA_CLIENTS, 0),
		  count_stream_clients(app->nmea_clients, MAX_NMEA_CLIENTS, 1),
		  (unsigned long long)app->dropped_slow_clients,
		  count_sse_clients(app));
	sb_json_str(&sb, app->nmea_unix_path);
	sb_puts(&sb, ",\"raw_unix\":");
	sb_json_str(&sb, app->raw_unix_path);
	sb_puts(&sb, "}");

	/* Fix & position */
	sb_printf(&sb, ",\"fix\":{\"valid\":%s,\"quality\":%d,\"quality_label\":",
		  st->have_fix ? "true" : "false", st->fix_quality);
	sb_json_str(&sb, fix_quality_name(st->fix_quality, st->fix_dims));
	sb_printf(&sb, ",\"dims\":%d,\"differential\":%s,\"lat\":%.7f,\"lon\":%.7f,"
		  "\"alt_msl\":%.3f,\"geoid_sep\":%.3f,\"alt_ellip\":%.3f,"
		  "\"have_alt\":%s,\"have_geoid\":%s,\"utc_time\":",
		  st->fix_dims,
		  (st->fix_quality == 2 || st->fix_quality == 4 || st->fix_quality == 5) ? "true" : "false",
		  st->lat, st->lon, st->alt_msl, st->geoid_sep, st->alt_msl + st->geoid_sep,
		  st->have_alt ? "true" : "false", st->have_geoid ? "true" : "false");
	sb_json_str(&sb, st->utc_time);
	sb_puts(&sb, ",\"utc_date\":");
	sb_json_str(&sb, st->utc_date);
	sb_printf(&sb, ",\"have_clock_off\":%s,\"clock_off_ms\":%lld,\"set_clock\":%s,"
		  "\"clock_sets\":%llu,\"clock_err\":%d,\"age_ms\":%lld}",
		  st->have_clock_off ? "true" : "false", (long long)st->clock_off_ms,
		  app->set_clock ? "true" : "false", (unsigned long long)app->clock_sets,
		  app->clock_err, st->last_fix_ms ? (long long)(now - st->last_fix_ms) : -1ll);

	/* Precision & kinematics */
	sb_printf(&sb, ",\"dop\":{\"pdop\":%.2f,\"hdop\":%.2f,\"vdop\":%.2f}", st->pdop, st->hdop, st->vdop);
	sb_printf(&sb, ",\"gst\":{\"valid\":%s,\"rms\":%.3f,\"maj\":%.3f,\"min\":%.3f,\"orient\":%.1f,"
		  "\"lat_sd\":%.3f,\"lon_sd\":%.3f,\"alt_sd\":%.3f}",
		  st->have_gst ? "true" : "false", st->gst_rms, st->gst_maj, st->gst_min, st->gst_orient,
		  st->gst_lat_sd, st->gst_lon_sd, st->gst_alt_sd);
	sb_printf(&sb, ",\"epe\":{\"valid\":%s,\"h\":%.2f,\"v\":%.2f}",
		  st->have_epe ? "true" : "false", st->epe_h, st->epe_v);
	sb_printf(&sb, ",\"kin\":{\"speed_ms\":%.3f,\"speed_kmh\":%.2f,\"speed_kn\":%.2f,"
		  "\"course_true\":%.1f,\"course_mag\":%.1f,\"have_course\":%s}",
		  st->speed_ms, st->speed_kmh, st->speed_knots, st->course_true, st->course_mag,
		  st->have_course ? "true" : "false");

	/* Hardware & mode */
	sb_puts(&sb, ",\"control\":{\"mode\":");
	sb_json_str(&sb, gps_mode_name(st->mode));
	sb_printf(&sb, ",\"rate_ms\":%d,\"pending_cmds\":%d,\"fw_version\":", st->rate_ms, app->pq_count);
	sb_json_str(&sb, st->fw_version);
	sb_puts(&sb, ",\"fw_band\":");
	sb_json_str(&sb, st->fw_band);
	sb_puts(&sb, ",\"fw_nav\":");
	sb_json_str(&sb, st->fw_nav);
	sb_printf(&sb, ",\"hw_rate_ms\":%d,\"hw_sbas\":%d,\"hw_dgps\":%d,\"hw_rtcm_mode\":%d,"
		  "\"hw_rtcm_1005\":%d,\"hw_rtcm_ephem\":%d,\"hw_baud\":%d,\"hw_aic\":%d,"
		  "\"constellations\":[%d,%d,%d,%d,%d,%d]}",
		  st->hw_rate_ms, st->hw_sbas, st->hw_dgps, st->hw_rtcm_mode,
		  st->hw_rtcm_1005, st->hw_rtcm_ephem, st->hw_baud, st->hw_aic,
		  st->constellations[0], st->constellations[1], st->constellations[2],
		  st->constellations[3], st->constellations[4], st->constellations[5]);

	/* RF Interference / AGC & Jamming Spectrum */
	int agc_avg = (st->agc_adc[0] + st->agc_adc[1] + st->agc_adc[2] + st->agc_adc[3]) / 4;
	sb_puts(&sb, ",\"rf\":{\"status\":");
	sb_json_str(&sb, rf_status_name(st, now));
	sb_printf(&sb, ",\"aic\":%d,\"agc\":{\"valid\":%s,\"tick\":%u,"
		  "\"adc\":[%d,%d,%d,%d],\"avg\":%d,\"lna\":%d,\"pga\":%d,\"lock\":%d,"
		  "\"age_ms\":%lld,\"hist\":[",
		  st->hw_aic,
		  st->agc_valid ? "true" : "false",
		  (unsigned)st->agc_tick,
		  st->agc_adc[0], st->agc_adc[1], st->agc_adc[2], st->agc_adc[3],
		  agc_avg, st->agc_lna, st->agc_pga, st->agc_lock,
		  st->agc_last_ms ? (long long)(now - st->agc_last_ms) : -1ll);
	int astart = (st->agc_hist_head - st->agc_hist_count + GPSD_AGC_HIST) % GPSD_AGC_HIST;
	for (int i = 0; i < st->agc_hist_count; i++) {
		int idx = (astart + i) % GPSD_AGC_HIST;
		if (i > 0) sb_puts(&sb, ",");
		sb_printf(&sb, "%u", (unsigned)st->agc_hist[idx]);
	}
	sb_printf(&sb, "]},\"jam\":{\"scanning\":%s,\"err\":%s,\"band\":%d,"
		  "\"start_hz\":%llu,\"step_hz\":%u,\"bw_hz\":%u,"
		  "\"sweeps_done\":%d,\"sweeps_total\":%d,"
		  "\"floor\":%u,\"peak\":%u,\"peak_mhz\":%.4f,\"peak_db\":%.2f,"
		  "\"age_ms\":%lld,\"bins\":[",
		  st->jam_scanning ? "true" : "false",
		  st->jam_err ? "true" : "false",
		  st->jam_band,
		  (unsigned long long)st->jam_start_hz,
		  (unsigned)st->jam_step_hz,
		  (unsigned)st->jam_bw_hz,
		  st->jam_sweeps_done, st->jam_sweeps_total,
		  (unsigned)st->jam_floor, (unsigned)st->jam_peak,
		  st->jam_peak_mhz, st->jam_peak_db,
		  st->jam_last_ms ? (long long)(now - st->jam_last_ms) : -1ll);
	if (st->jam_bin_count > 0) {
		for (int i = 0; i < GPSD_JAM_BINS; i++) {
			if (i > 0) sb_puts(&sb, ",");
			sb_printf(&sb, "%u", (unsigned)st->jam_bins[i]);
		}
	}
	sb_printf(&sb, "],\"continuous\":%s,\"dwell_ms\":%u,\"wf_seq\":%llu,\"bands\":[",
		  st->jam_continuous ? "true" : "false",
		  (unsigned)st->jam_dwell_ms, (unsigned long long)st->wf_seq);
	for (int i = 0; i < st->jam_band_count && i < GPSD_WF_BANDS; i++) {
		if (i > 0) sb_puts(&sb, ",");
		sb_printf(&sb, "%d", st->jam_bands[i]);
	}
	sb_printf(&sb, "],\"wf_counts\":[%d,%d,%d],\"band_peaks_db\":[%.2f,%.2f,%.2f],"
		  "\"band_peaks_mhz\":[%.4f,%.4f,%.4f],\"band_ages_ms\":[%lld,%lld,%lld]}}",
		  st->wf[0].count, st->wf[1].count, st->wf[2].count,
		  (double)st->wf[0].last_peak_db, (double)st->wf[1].last_peak_db, (double)st->wf[2].last_peak_db,
		  (double)st->wf[0].last_peak_mhz, (double)st->wf[1].last_peak_mhz, (double)st->wf[2].last_peak_mhz,
		  st->wf[0].last_ms ? (long long)(now - st->wf[0].last_ms) : -1ll,
		  st->wf[1].last_ms ? (long long)(now - st->wf[1].last_ms) : -1ll,
		  st->wf[2].last_ms ? (long long)(now - st->wf[2].last_ms) : -1ll);

	/* Static survey */
	double cos_lat = cos(st->survey_lat * (3.14159265358979323846 / 180.0));
	double span_n = (st->survey_lat_max - st->survey_lat_min) * 111319.5;
	double span_e = (st->survey_lon_max - st->survey_lon_min) * 111319.5 * cos_lat;

	sb_printf(&sb, ",\"survey\":{\"count\":%llu,\"lat\":%.7f,\"lon\":%.7f,\"alt\":%.3f,"
		  "\"span_n_m\":%.3f,\"span_e_m\":%.3f,\"pts\":[",
		  (unsigned long long)st->survey_count, st->survey_lat, st->survey_lon, st->survey_alt,
		  span_n, span_e);
	int sstart = (st->survey_pt_head - st->survey_pt_count + GPSD_SURVEY_PTS) % GPSD_SURVEY_PTS;

	for (int i = 0; i < st->survey_pt_count; i++) {
		int idx = (sstart + i) % GPSD_SURVEY_PTS;

		if (i > 0) sb_puts(&sb, ",");
		sb_printf(&sb, "[%.3f,%.3f]", st->survey_pts[idx].de_m, st->survey_pts[idx].dn_m);
	}
	sb_puts(&sb, "]}");

	/* High-resolution RTK Baseline & Drift Scope (240 epochs)
	 * Plots on-device Mesh RTK solutions when RTK solving is active and has epochs,
	 * otherwise falls back to standalone NMEA GGA history. */
	struct rtk_stats rs;
	int use_rtk_scope = (app->rtk_enabled && st->rtk_sol_count > 0);
	const struct rtk_epoch *scope_hist = use_rtk_scope ? st->rtk_sol_hist : st->rtk_hist;
	int scope_head = use_rtk_scope ? st->rtk_sol_head : st->rtk_head;
	int scope_count = use_rtk_scope ? st->rtk_sol_count : st->rtk_count;

	gnss_compute_rtk_stats_buf(scope_hist, scope_head, scope_count,
				   st->rtk_ref_custom, st->rtk_ref_lat, st->rtk_ref_lon, st->rtk_ref_alt,
				   !use_rtk_scope && st->survey_count > 0,
				   st->survey_lat, st->survey_lon, st->survey_alt, &rs);
	sb_printf(&sb,
		  ",\"rtk_scope\":{\"source\":\"%s\",\"epochs\":%d,\"valid\":%d,"
		  "\"ref\":{\"lat\":%.7f,\"lon\":%.7f,\"alt\":%.3f,\"custom\":%s},"
		  "\"rms\":{\"n_m\":%.4f,\"e_m\":%.4f,\"u_m\":%.4f,\"h2d_m\":%.4f,\"d3_m\":%.4f},"
		  "\"cep50_m\":%.4f,\"cep95_m\":%.4f,\"max_2d_m\":%.4f,"
		  "\"span\":{\"n_m\":%.4f,\"e_m\":%.4f,\"u_m\":%.4f},"
		  "\"last\":{\"dn_m\":%.4f,\"de_m\":%.4f,\"du_m\":%.4f},"
		  "\"fix_counts\":[%d,%d,%d,%d,%d],\"transitions\":%d,\"pts\":[",
		  use_rtk_scope ? "rtk" : "nmea",
		  rs.total_epochs, rs.valid_epochs,
		  rs.ref_lat, rs.ref_lon, rs.ref_alt, rs.ref_custom ? "true" : "false",
		  rs.rms_n_m, rs.rms_e_m, rs.rms_u_m, rs.rms_2d_m, rs.rms_3d_m,
		  rs.cep50_m, rs.cep95_m, rs.max_2d_m,
		  rs.span_n_m, rs.span_e_m, rs.span_u_m,
		  rs.last_dn_m, rs.last_de_m, rs.last_du_m,
		  rs.fix_counts[0], rs.fix_counts[1], rs.fix_counts[2], rs.fix_counts[3], rs.fix_counts[4],
		  rs.transitions);
	if (scope_count > 0) {
		int rstart_rtk = (scope_head - scope_count + GPSD_RTK_HIST) % GPSD_RTK_HIST;
		double rcos = cos(rs.ref_lat * (3.14159265358979323846 / 180.0));
		uint64_t t0 = scope_hist[rstart_rtk].ts_ms;

		for (int i = 0; i < scope_count; i++) {
			const struct rtk_epoch *e = &scope_hist[(rstart_rtk + i) % GPSD_RTK_HIST];
			double dt_s = (e->ts_ms >= t0) ? (double)(e->ts_ms - t0) / 1000.0 : 0.0;
			double dn = e->have_pos ? (e->lat - rs.ref_lat) * 111319.5 : 0.0;
			double de = e->have_pos ? (e->lon - rs.ref_lon) * 111319.5 * rcos : 0.0;
			double du = (e->have_pos && e->have_alt) ? (e->alt_msl - rs.ref_alt) : 0.0;

			if (i > 0) sb_puts(&sb, ",");
			sb_printf(&sb, "[%.1f,%.4f,%.4f,%.4f,%u,%.2f]",
				  dt_s, dn, de, du, (unsigned)e->fix_quality, (double)e->hdop);
		}
	}
	sb_puts(&sb, "]}");

	/* RTCM3 telemetry */
	sb_printf(&sb, ",\"rtcm\":{\"frames\":%llu,\"bytes\":%llu,\"bad_crc\":%llu,\"types\":[",
		  (unsigned long long)st->rtcm_frames, (unsigned long long)st->rtcm_bytes,
		  (unsigned long long)st->rtcm_bad_crc);
	int r_em = 0;

	for (int i = 0; i < GPSD_MAX_RTCM_TYPES; i++) {
		if (!st->rtcm_types[i].used)
			continue;
		if (r_em++ > 0) sb_puts(&sb, ",");
		sb_printf(&sb, "{\"type\":%u,\"name\":", st->rtcm_types[i].msg_type);
		sb_json_str(&sb, rtcm_msg_name(st->rtcm_types[i].msg_type));
		sb_printf(&sb, ",\"count\":%llu,\"last_len\":%u}",
			  (unsigned long long)st->rtcm_types[i].count, st->rtcm_types[i].last_len);
	}
	sb_puts(&sb, "]}");

	/* On-Device Mesh RTK Solver telemetry */
	sb_puts(&sb, ",\"rtk_solver\":");
	sb_append_rtk_solver_json(&sb, app, 0);

	/* Automatic Mesh A-GNSS aiding telemetry */
	sb_puts(&sb, ",\"aiding\":");
	sb_append_aiding_json(&sb, app, now);

	/* Satellite summary + full list */
	sb_printf(&sb, ",\"sats_summary\":{\"used\":%d,\"tracked\":%d,\"in_view\":%d,\"max_snr\":%d,"
		  "\"by_const\":{\"GP\":[%d,%d],\"GL\":[%d,%d],\"GA\":[%d,%d],\"GB\":[%d,%d],\"GQ\":[%d,%d]}}",
		  used_disp, sats_tracked, sats_in_view, max_snr,
		  c_used[0], c_view[0], c_used[1], c_view[1], c_used[2], c_view[2],
		  c_used[3], c_view[3], c_used[4], c_view[4]);

	sb_puts(&sb, ",\"sats\":[");
	int s_em = 0;

	for (int i = 0; i < GPSD_MAX_SATS; i++) {
		if (!st->sats[i].active)
			continue;
		if (s_em++ > 0) sb_puts(&sb, ",");
		sb_puts(&sb, "{\"c\":");
		sb_json_str(&sb, st->sats[i].talker);
		sb_printf(&sb, ",\"prn\":%d,\"sig\":", st->sats[i].prn);
		sb_json_str(&sb, nmea_sig_name(st->sats[i].talker, st->sats[i].sig_id));
		sb_printf(&sb, ",\"el\":%d,\"az\":%d,\"snr\":%d,\"used\":%s}",
			  st->sats[i].elev, st->sats[i].azim, st->sats[i].snr,
			  st->sats[i].used ? "true" : "false");
	}
	sb_puts(&sb, "]");

	/* NMEA counts & raw tail */
	sb_printf(&sb, ",\"nmea\":{\"total\":%llu,\"bad\":%llu,"
		  "\"counts\":{\"GGA\":%llu,\"RMC\":%llu,\"GSA\":%llu,\"GSV\":%llu,"
		  "\"GST\":%llu,\"VTG\":%llu,\"ZDA\":%llu,\"GLL\":%llu,\"EPE\":%llu,\"PAIR\":%llu},\"tail\":[",
		  (unsigned long long)st->nmea_sentences, (unsigned long long)st->nmea_bad_csum,
		  (unsigned long long)st->cnt_gga, (unsigned long long)st->cnt_rmc,
		  (unsigned long long)st->cnt_gsa, (unsigned long long)st->cnt_gsv,
		  (unsigned long long)st->cnt_gst, (unsigned long long)st->cnt_vtg,
		  (unsigned long long)st->cnt_zda, (unsigned long long)st->cnt_gll,
		  (unsigned long long)st->cnt_epe, (unsigned long long)st->cnt_pair);
	int rstart = (st->raw_tail_head - st->raw_tail_count + GPSD_RAW_TAIL) % GPSD_RAW_TAIL;

	for (int i = 0; i < st->raw_tail_count; i++) {
		int idx = (rstart + i) % GPSD_RAW_TAIL;

		if (i > 0) sb_puts(&sb, ",");
		sb_json_str(&sb, st->raw_tail[idx]);
	}
	sb_puts(&sb, "]}}\n");
	return sb.len;
}

static void write_hub_status_file(struct gpsd_app *app, uint64_t now)
{
	if (!app->status_path[0])
		return;
	struct gnss_state *st = &app->st;
	int sats_view = 0, max_snr = 0;

	gnss_prune_sats(st, now);
	for (int i = 0; i < GPSD_MAX_SATS; i++) {
		if (!st->sats[i].active) continue;
		sats_view++;
		if (st->sats[i].snr > max_snr) max_snr = st->sats[i].snr;
	}
	char buf[3072];
	struct sb sb;

	sb_init(&sb, buf, sizeof(buf));
	sb_puts(&sb, "{\"state\":");
	sb_json_str(&sb, app->uart_fd >= 0 ? (st->have_fix ? "fix" : "searching") : app->port_state);
	sb_puts(&sb, ",\"mode\":");
	sb_json_str(&sb, gps_mode_name(st->mode));
	sb_printf(&sb, ",\"have_fix\":%s,\"lat\":%.7f,\"lon\":%.7f,\"alt_msl\":%.3f,"
		  "\"fix_quality\":%d,\"fix_dims\":%d,\"differential\":%s,"
		  "\"sats_used\":%d,\"sats_in_view\":%d,\"max_snr\":%d,\"hdop\":%.2f,"
		  "\"hw_sbas\":%d,\"hw_rtcm_mode\":%d,\"hw_rtcm_1005\":%d,\"hw_rtcm_ephem\":%d,"
		  "\"hw_aic\":%d,\"control\":{\"mode\":",
		  st->have_fix ? "true" : "false", st->lat, st->lon, st->alt_msl,
		  st->fix_quality, st->fix_dims,
		  (st->fix_quality == 2 || st->fix_quality == 4 || st->fix_quality == 5) ? "true" : "false",
		  st->sats_used_gga, sats_view, max_snr, st->hdop,
		  st->hw_sbas, st->hw_rtcm_mode, st->hw_rtcm_1005, st->hw_rtcm_ephem,
		  st->hw_aic);
	sb_json_str(&sb, gps_mode_name(st->mode));
	sb_printf(&sb, ",\"hw_rtcm_mode\":%d,\"hw_rtcm_1005\":%d,\"hw_rtcm_ephem\":%d},\"rf_status\":",
		  st->hw_rtcm_mode, st->hw_rtcm_1005, st->hw_rtcm_ephem);
	sb_json_str(&sb, rf_status_name(st, now));
	sb_printf(&sb, ",\"rtcm_frames\":%llu,\"shared\":true,"
		  "\"raw_clients\":%d,\"nmea_clients\":%d,\"nmea_tcp_clients\":%d,\"nmea_unix_clients\":%d,"
		  "\"dropped_slow_clients\":%llu,\"sentences\":%llu,\"rtk_solver\":",
		  (unsigned long long)st->rtcm_frames,
		  count_stream_clients(app->raw_clients, MAX_RAW_CLIENTS, -1),
		  count_stream_clients(app->nmea_clients, MAX_NMEA_CLIENTS, -1),
		  count_stream_clients(app->nmea_clients, MAX_NMEA_CLIENTS, 0),
		  count_stream_clients(app->nmea_clients, MAX_NMEA_CLIENTS, 1),
		  (unsigned long long)app->dropped_slow_clients,
		  (unsigned long long)st->nmea_sentences);
	sb_append_rtk_solver_json(&sb, app, 1);
	sb_puts(&sb, ",\"error\":");
	sb_json_str(&sb, app->port_error);
	sb_puts(&sb, "}\n");
	write_file_atomic(app->status_path, sb.buf);
}

/* ---- HTTP / SSE ---- */
static void close_http_client(struct http_client *c)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	if (c->owns_resp && c->resp)
		free(c->resp);
	c->resp = NULL;
	c->resp_len = c->resp_sent = 0;
	c->owns_resp = 0;
	c->is_sse = 0;
	c->is_rtcm_dl = 0;
	c->dl_end_ms = 0;
	c->req_len = 0;
}

static void set_http_resp(struct http_client *c, int code, const char *status,
			  const char *ctype, const void *body, size_t blen)
{
	char hdr[384];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "Access-Control-Allow-Origin: *\r\n"
			    "Connection: close\r\n\r\n",
			    code, status, ctype, blen);
	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
		close_http_client(c);
		return;
	}
	char *buf = malloc((size_t)hlen + blen);

	if (!buf) {
		close_http_client(c);
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (blen > 0 && body)
		memcpy(buf + hlen, body, blen);
	c->resp = buf;
	c->resp_len = (size_t)hlen + blen;
	c->resp_sent = 0;
	c->owns_resp = 1;
}

static void handle_http_request(struct gpsd_app *app, struct http_client *c, uint64_t now)
{
	char method[16] = "", path[128] = "";

	if (sscanf(c->req, "%15s %127s", method, path) != 2) {
		set_http_resp(c, 400, "Bad Request", "text/plain", "bad request\n", 12);
		return;
	}
	char *q = strchr(path, '?');
	const char *qs = "";

	if (q) {
		*q = '\0';
		qs = q + 1;
	}

	if (!strcmp(method, "OPTIONS")) {
		const char *r =
			"HTTP/1.1 204 No Content\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
			"Access-Control-Allow-Headers: Content-Type\r\n"
			"Connection: close\r\n\r\n";
		char *copy = strdup(r);

		if (copy) {
			c->resp = copy;
			c->resp_len = strlen(copy);
			c->resp_sent = 0;
			c->owns_resp = 1;
		} else {
			close_http_client(c);
		}
		return;
	}
	if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
		set_http_resp(c, 200, "OK", "text/html; charset=utf-8",
			      gps_web_index_html, gps_web_index_html_len);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/status")) {
		size_t n = build_full_json(app, app->json_buf, JSON_CAP, now);

		set_http_resp(c, 200, "OK", "application/json", app->json_buf, n);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/aiding")) {
		const struct gnss_state *st = &app->st;
		char dstr[16] = "", tstr[24] = "";
		int64_t live_utc_ms = 0;
		int valid = 0;

		if (st->have_fix && st->utc_epoch_ms > 0 && st->last_utc_ms > 0 && st->last_fix_ms > 0 &&
		    now >= st->last_utc_ms && (now - st->last_utc_ms) < AGNSS_FRESH_MAX_MS &&
		    now >= st->last_fix_ms && (now - st->last_fix_ms) < AGNSS_FRESH_MAX_MS &&
		    isfinite(st->lat) && isfinite(st->lon) &&
		    st->lat >= -90.0 && st->lat <= 90.0 && st->lon >= -180.0 && st->lon <= 180.0) {
			live_utc_ms = st->utc_epoch_ms + (int64_t)(now - st->last_utc_ms);
			if (agnss_format_utc_iso(live_utc_ms, dstr, sizeof(dstr), tstr, sizeof(tstr)))
				valid = 1;
		}
		if (valid) {
			double alt_msl = (st->have_alt && isfinite(st->alt_msl)) ? st->alt_msl : 0.0;
			double alt_ellip = (st->have_alt && isfinite(st->alt_msl))
					   ? (st->alt_msl + ((st->have_geoid && isfinite(st->geoid_sep))
							     ? st->geoid_sep : 0.0))
					   : 0.0;
			double hdop = isfinite(st->hdop) ? st->hdop : 0.0;
			char out[384];
			int n = snprintf(out, sizeof(out),
					 "{\"valid\":true,\"utc_epoch_ms\":%lld,\"utc_date\":\"%s\","
					 "\"utc_time\":\"%s\",\"lat\":%.7f,\"lon\":%.7f,"
					 "\"alt_ellip\":%.3f,\"alt_msl\":%.3f,"
					 "\"hdop\":%.2f,\"sats_used\":%d}\n",
					 (long long)live_utc_ms, dstr, tstr,
					 st->lat, st->lon, alt_ellip, alt_msl,
					 hdop, st->sats_used_gga);

			if (n > 0 && (size_t)n < sizeof(out)) {
				set_http_resp(c, 200, "OK", "application/json", out, (size_t)n);
				return;
			}
		}
		const char *inv = "{\"valid\":false}\n";

		set_http_resp(c, 200, "OK", "application/json", inv, strlen(inv));
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/waterfall")) {
		int band_filter = -1;
		int limit = GPSD_WF_DEPTH;
		const char *bp = strstr(qs, "band=");

		if (bp) {
			const char *bv = bp + 5;

			if (!strncmp(bv, "all", 3) && (bv[3] == '\0' || bv[3] == '&')) {
				band_filter = -1;
			} else if ((bv[0] >= '0' && bv[0] <= '2') && (bv[1] == '\0' || bv[1] == '&')) {
				band_filter = bv[0] - '0';
			} else {
				const char *err = "{\"ok\":false,\"error\":\"band must be all, 0, 1, or 2\"}\n";

				set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
				return;
			}
		}
		const char *lp = strstr(qs, "limit=");

		if (lp) {
			long l = strtol(lp + 6, NULL, 10);

			if (l < 1)
				l = 1;
			if (l > GPSD_WF_DEPTH)
				l = GPSD_WF_DEPTH;
			limit = (int)l;
		}
		size_t wf_cap = 524288;
		char *wf_buf = malloc(wf_cap);

		if (!wf_buf) {
			set_http_resp(c, 500, "Internal Server Error", "application/json", "{\"ok\":false,\"error\":\"oom\"}\n", 27);
			return;
		}
		size_t n = build_waterfall_json(app, band_filter, limit, wf_buf, wf_cap);

		set_http_resp(c, 200, "OK", "application/json", wf_buf, n);
		free(wf_buf);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/rtcm/download")) {
		long secs = 0;
		const char *sp = strstr(qs, "seconds=");

		if (sp) {
			char *end = NULL;

			errno = 0;
			secs = strtol(sp + 8, &end, 10);
			if (end == sp + 8 || (*end != '\0' && *end != '&') ||
			    errno == ERANGE || secs < 0 || secs > 86400) {
				const char *err = "{\"ok\":false,\"error\":\"seconds must be an integer in 0..86400\"}\n";

				set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
				return;
			}
		}
		const char *hdr =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: application/octet-stream\r\n"
			"Content-Disposition: attachment; filename=\"w1700k-gnss.rtcm3\"\r\n"
			"Cache-Control: no-store\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Connection: close\r\n\r\n";
		char *copy = strdup(hdr);

		if (!copy) {
			close_http_client(c);
			return;
		}
		c->resp = copy;
		c->resp_len = strlen(copy);
		c->resp_sent = 0;
		c->owns_resp = 1;
		c->is_rtcm_dl = 1;
		c->dl_end_ms = secs > 0 ? (now + (uint64_t)secs * 1000ull) : 0;
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/events")) {
		const char *hdr =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: text/event-stream\r\n"
			"Cache-Control: no-cache\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Connection: keep-alive\r\n\r\n";
		size_t n = build_full_json(app, app->json_buf, JSON_CAP, now);
		size_t hlen = strlen(hdr);
		char *buf = malloc(hlen + 6 + n + 2);

		if (!buf) {
			close_http_client(c);
			return;
		}
		memcpy(buf, hdr, hlen);
		memcpy(buf + hlen, "data: ", 6);
		memcpy(buf + hlen + 6, app->json_buf, n);
		buf[hlen + 6 + n] = '\n';
		c->resp = buf;
		c->resp_len = hlen + 6 + n + 1;
		c->resp_sent = 0;
		c->owns_resp = 1;
		c->is_sse = 1;
		return;
	}
	if (!strcmp(method, "POST") && !strcmp(path, "/api/control")) {
		const char *body = strstr(c->req, "\r\n\r\n");

		body = body ? body + 4 : "";
		char mode_s[32] = "", action[32] = "";
		int rate_ms = app->st.rate_ms;
		int changed = 0;
		enum gps_op_mode next_mode = app->st.mode;

		if (json_get_str(body, "action", action, sizeof(action))) {
			if (!strcmp(action, "reset_survey") || !strcmp(action, "rtk_reset")) {
				gnss_reset_survey(&app->st);
				app->rtk_scope_last_epochs = 0;
				app->rtk_scope_last_solved_ms = 0;
				char out[96];

				snprintf(out, sizeof(out), "{\"ok\":true,\"action\":\"%s\"}\n", action);
				set_http_resp(c, 200, "OK", "application/json", out, strlen(out));
				return;
			}
			if (!strcmp(action, "rtk_set_ref")) {
				double rlat = 0.0, rlon = 0.0, ralt = 0.0;
				int has_lat = json_get_double(body, "lat", &rlat);
				int has_lon = json_get_double(body, "lon", &rlon);
				int has_alt = json_get_double(body, "alt", &ralt);

				if (has_lat || has_lon) {
					if (!has_lat || !has_lon || rlat < -90.0 || rlat > 90.0 || rlon < -180.0 || rlon > 180.0) {
						const char *err = "{\"ok\":false,\"error\":\"lat (-90..90) and lon (-180..180) required\"}\n";

						set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
						return;
					}
					if (!has_alt)
						ralt = app->st.have_alt ? app->st.alt_msl : 0.0;
					gnss_set_rtk_ref(&app->st, rlat, rlon, ralt);
				} else if (app->rtk_enabled && app->rtk.sol.valid) {
					gnss_set_rtk_ref(&app->st, app->rtk.sol.lat, app->rtk.sol.lon,
							 app->rtk.sol.alt_msl);
				} else if (app->st.have_fix) {
					gnss_set_rtk_ref(&app->st, app->st.lat, app->st.lon,
							 app->st.have_alt ? app->st.alt_msl : 0.0);
				} else if (app->st.survey_count > 0) {
					gnss_set_rtk_ref(&app->st, app->st.survey_lat, app->st.survey_lon,
							 app->st.survey_alt);
				} else {
					const char *err = "{\"ok\":false,\"error\":\"no valid fix or coordinates for reference\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				char out[192];

				snprintf(out, sizeof(out),
					 "{\"ok\":true,\"action\":\"rtk_set_ref\",\"lat\":%.7f,\"lon\":%.7f,\"alt\":%.3f}\n",
					 app->st.rtk_ref_lat, app->st.rtk_ref_lon, app->st.rtk_ref_alt);
				set_http_resp(c, 200, "OK", "application/json", out, strlen(out));
				return;
			}
			if (!strcmp(action, "jam_waterfall_clear") || !strcmp(action, "clear_waterfall")) {
				gnss_clear_waterfall(&app->st);
				const char *ok = "{\"ok\":true,\"action\":\"jam_waterfall_clear\"}\n";

				set_http_resp(c, 200, "OK", "application/json", ok, strlen(ok));
				return;
			}
			if (!strcmp(action, "refresh_info")) {
				pair_queue_query_info(app);
				const char *ok = "{\"ok\":true,\"action\":\"refresh_info\"}\n";

				set_http_resp(c, 200, "OK", "application/json", ok, strlen(ok));
				return;
			}
			if (!strcmp(action, "agnss_aid")) {
				if (app->uart_fd < 0 || !app->uart_writable) {
					const char *err = "{\"ok\":false,\"error\":\"UART not connected\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				int jam_busy = app->st.jam_scanning || app->st.jam_continuous ||
					       app->st.jam_in_scan_mode || app->st.jam_want_scan;

				if (jam_busy) {
					const char *err = "{\"ok\":false,\"error\":\"jam scan active\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				int key_utc = (json_obj_find(body, "utc_epoch_ms") != NULL);
				int key_lat = (json_obj_find(body, "lat") != NULL);
				int key_lon = (json_obj_find(body, "lon") != NULL);
				int key_alt = (json_obj_find(body, "alt") != NULL);
				int key_peer = (json_obj_find(body, "peer") != NULL);

				if (key_utc || key_lat || key_lon || key_alt) {
					int64_t utc_ms = 0;
					double lat = 0.0, lon = 0.0, alt = 0.0;
					int has_utc = json_get_int64(body, "utc_epoch_ms", &utc_ms);
					int has_lat = json_get_double(body, "lat", &lat);
					int has_lon = json_get_double(body, "lon", &lon);
					int has_alt = json_get_double(body, "alt", &alt);

					if (!has_utc || !agnss_utc_ms_valid(utc_ms)) {
						const char *err = "{\"ok\":false,\"error\":\"valid utc_epoch_ms (2024..2099) required\"}\n";

						set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
						return;
					}
					if ((key_lat || key_lon) &&
					    (!has_lat || !has_lon ||
					     lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0)) {
						const char *err = "{\"ok\":false,\"error\":\"valid lat (-90..90) and lon (-180..180) required\"}\n";

						set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
						return;
					}
					if (key_alt && (!has_alt || alt < -1000.0 || alt > 20000.0)) {
						const char *err = "{\"ok\":false,\"error\":\"alt must be in -1000..20000\"}\n";

						set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
						return;
					}
					agnss_http_close(app);
					app->agnss_manual_req = 0;
					app->agnss_auto_count = 0;
					if (!agnss_inject(app, now, 0, "manual", "manual",
							  utc_ms, now, (has_lat && has_lon), lat, lon, alt)) {
						const char *err = "{\"ok\":false,\"error\":\"failed to enqueue aiding commands\"}\n";

						set_http_resp(c, 500, "Internal Server Error", "application/json",
							      err, strlen(err));
						return;
					}
				} else if (key_peer) {
					char peer_s[96] = "", clean_ip[64] = "";
					int clean_port = 57019;

					if (!json_get_str(body, "peer", peer_s, sizeof(peer_s)) ||
					    parse_ipv4_endpoint(peer_s, 57019, app->agnss_allow_loopback,
								clean_ip, sizeof(clean_ip), &clean_port) != 0) {
						const char *err = "{\"ok\":false,\"error\":\"invalid aiding peer IPv4[:port]\"}\n";

						set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
						return;
					}
					app->agnss_auto_count = 0;
					agnss_start_sweep(app, now, 1, clean_ip, clean_port);
				} else {
					app->agnss_auto_count = 0;
					agnss_start_sweep(app, now, 1, NULL, 0);
				}
				char out[512];
				struct sb osb;

				sb_init(&osb, out, sizeof(out));
				sb_puts(&osb, "{\"ok\":true,\"action\":\"agnss_aid\",\"aiding\":");
				sb_append_aiding_json(&osb, app, now);
				sb_puts(&osb, "}\n");
				set_http_resp(c, 200, "OK", "application/json", osb.buf, osb.len);
				return;
			}
			if (!strcmp(action, "rtk_solve")) {
				int en = -1;
				int has_en = json_get_bool(body, "enabled", &en);
				int want_auto = 0;
				int has_auto = json_get_bool(body, "auto", &want_auto);
				char base_s[96] = "";
				int has_base = json_get_str(body, "base", base_s, sizeof(base_s));

				if (!has_en && !has_auto && !has_base) {
					const char *err = "{\"ok\":false,\"error\":\"expected enabled, base, or auto\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				if (has_en && !en) {
					app->rtk_explicit = 0;
					app->rtk_auto_disabled = 1;
					app->rtk_manual_ip[0] = '\0';
					app->rtk_manual_port = 0;
					rtk_sync_and_tick(app, now);
					write_hub_status_file(app, now);
					char out[768];
					struct sb osb;

					sb_init(&osb, out, sizeof(out));
					sb_puts(&osb, "{\"ok\":true,\"action\":\"rtk_solve\",\"rtk_solver\":");
					sb_append_rtk_solver_json(&osb, app, 1);
					sb_puts(&osb, "}\n");
					set_http_resp(c, 200, "OK", "application/json", osb.buf, osb.len);
					return;
				}
				if (app->st.mode == GPS_MODE_RTK_BASE) {
					const char *err = "{\"ok\":false,\"error\":\"cannot run rover RTK solver while mode is rtk_base\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				if (has_auto && want_auto) {
					app->rtk_explicit = 0;
					app->rtk_auto_disabled = 0;
					app->rtk_mode_pinned = 0;
					app->rtk_manual_ip[0] = '\0';
					app->rtk_manual_port = 0;
					app->rtk_last_poll_mesh_ms = 0;
					rtk_sync_and_tick(app, now);
				} else if (has_base && base_s[0]) {
					char clean_ip[64];
					int clean_port = 57020;

					if (parse_rtk_base_endpoint(base_s, app->rtk_allow_loopback,
								    clean_ip, sizeof(clean_ip), &clean_port) != 0) {
						const char *err = "{\"ok\":false,\"error\":\"invalid RTK base IPv4[:port] (loopback/multicast/broadcast rejected)\"}\n";

						set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
						return;
					}
					app->rtk_explicit = 1;
					app->rtk_auto_disabled = 0;
					app->rtk_mode_pinned = 0;
					snprintf(app->rtk_manual_ip, sizeof(app->rtk_manual_ip), "%s", clean_ip);
					app->rtk_manual_port = clean_port;
					rtk_sync_and_tick(app, now);
				} else {
					/* {"action":"rtk_solve","enabled":true} -> enable auto mesh discovery */
					app->rtk_explicit = 0;
					app->rtk_auto_disabled = 0;
					app->rtk_mode_pinned = 0;
					app->rtk_last_poll_mesh_ms = 0;
					rtk_sync_and_tick(app, now);
				}
				write_hub_status_file(app, now);
				char out[768];
				struct sb osb;

				sb_init(&osb, out, sizeof(out));
				sb_puts(&osb, "{\"ok\":true,\"action\":\"rtk_solve\",\"rtk_solver\":");
				sb_append_rtk_solver_json(&osb, app, 1);
				sb_puts(&osb, "}\n");
				set_http_resp(c, 200, "OK", "application/json", osb.buf, osb.len);
				return;
			}
			if (!strcmp(action, "jam_scan")) {
	int had_band = (strstr(body, "\"band\"") != NULL);
				int band = 0;

				if (had_band && !json_get_int(body, "band", &band)) {
					const char *err = "{\"ok\":false,\"error\":\"band must be integer 0 (GPS L1), 1 (GLO G1), or 2 (BDS B1I)\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				if (band < 0 || band > 2) {
					const char *err = "{\"ok\":false,\"error\":\"band must be 0 (GPS L1), 1 (GLO G1), or 2 (BDS B1I)\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				app->st.jam_continuous = 0;
				app->st.jam_next_ms = 0;
				start_jam_scan_band(app, band, now);
				char out[128];

				snprintf(out, sizeof(out), "{\"ok\":true,\"action\":\"jam_scan\",\"band\":%d}\n", band);
				set_http_resp(c, 200, "OK", "application/json", out, strlen(out));
				return;
			}
			const char *err = "{\"ok\":false,\"error\":\"unknown action\"}\n";

			set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
			return;
		}
		int jam_cont = -1;
		int has_jcont = json_get_bool(body, "jam_continuous", &jam_cont);
		int raw_bands[GPSD_WF_BANDS];
		int n_raw_bands = 0;
		int has_jbands = json_get_int_array(body, "jam_bands", raw_bands, GPSD_WF_BANDS, &n_raw_bands);
		int dwell_in = 0;
		int has_dwell = json_get_int(body, "jam_dwell_ms", &dwell_in);

		if (has_jbands < 0) {
			const char *err = "{\"ok\":false,\"error\":\"jam_bands must be an array of 1..3 band IDs (0, 1, 2)\"}\n";

			set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
			return;
		}
		if (has_jcont || has_jbands > 0 || has_dwell) {
			int next_bands[GPSD_WF_BANDS];
			int next_nb = app->st.jam_band_count;

			memcpy(next_bands, app->st.jam_bands, sizeof(next_bands));
			if (has_jbands > 0) {
				if (n_raw_bands < 1 || n_raw_bands > GPSD_WF_BANDS) {
					const char *err = "{\"ok\":false,\"error\":\"jam_bands must have 1..3 elements\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				int dedup_n = 0;

				for (int i = 0; i < n_raw_bands; i++) {
					int b = raw_bands[i];

					if (b < 0 || b >= GPSD_WF_BANDS) {
						const char *err = "{\"ok\":false,\"error\":\"jam_bands values must be 0, 1, or 2\"}\n";

						set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
						return;
					}
					int dup = 0;

					for (int j = 0; j < dedup_n; j++)
						if (next_bands[j] == b) dup = 1;
					if (!dup)
						next_bands[dedup_n++] = b;
				}
				next_nb = dedup_n;
			}
			uint32_t next_dwell = app->st.jam_dwell_ms;

			if (has_dwell) {
				if (dwell_in < 100 || dwell_in > 60000) {
					const char *err = "{\"ok\":false,\"error\":\"jam_dwell_ms must be 100..60000\"}\n";

					set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
					return;
				}
				next_dwell = (uint32_t)dwell_in;
			}
			memcpy(app->st.jam_bands, next_bands, sizeof(app->st.jam_bands));
			app->st.jam_band_count = next_nb;
			app->st.jam_dwell_ms = next_dwell;
			if (has_jcont) {
				int prev = app->st.jam_continuous;

				app->st.jam_continuous = jam_cont ? 1 : 0;
				if (app->st.jam_continuous && !prev) {
					app->st.jam_band_cursor = 0;
					app->st.jam_next_ms = 0;
					jam_rotation_tick(app, now);
				} else if (!app->st.jam_continuous) {
					app->st.jam_next_ms = 0;
					app->st.jam_scanning = 0;
					app->st.jam_want_scan = 0;
					app->st.jam_got_hdr = 0;
					if (app->st.jam_in_scan_mode)
						pair_queue_exit_jam_scan(app, now);
				}
			}
			app->st.dirty = 1;
			char out[256];
			struct sb osb;

			sb_init(&osb, out, sizeof(out));
			sb_printf(&osb, "{\"ok\":true,\"jam_continuous\":%s,\"jam_dwell_ms\":%u,\"jam_bands\":[",
				  app->st.jam_continuous ? "true" : "false", (unsigned)app->st.jam_dwell_ms);
			for (int i = 0; i < app->st.jam_band_count; i++) {
				if (i > 0) sb_puts(&osb, ",");
				sb_printf(&osb, "%d", app->st.jam_bands[i]);
			}
			sb_puts(&osb, "]}\n");
			set_http_resp(c, 200, "OK", "application/json", osb.buf, osb.len);
			return;
		}
		int aic_in = -1;

		if (json_get_int(body, "aic", &aic_in)) {
			if (aic_in != 0 && aic_in != 1) {
				const char *err = "{\"ok\":false,\"error\":\"aic must be 0 or 1\"}\n";

				set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
				return;
			}
			char acmd[24];

			snprintf(acmd, sizeof(acmd), "PAIR074,%d", aic_in);
			pair_queue_push(app, 74, acmd);
			pair_queue_push(app, 75, "PAIR075");
			char out[96];

			snprintf(out, sizeof(out), "{\"ok\":true,\"aic\":%d}\n", aic_in);
			set_http_resp(c, 200, "OK", "application/json", out, strlen(out));
			return;
		}
		if (json_get_str(body, "mode", mode_s, sizeof(mode_s))) {
			if (gps_mode_parse(mode_s, &next_mode) != 0) {
				const char *err = "{\"ok\":false,\"error\":\"mode must be waas, standard, rtk_msm4, rtk_msm7, or rtk_base\"}\n";

				set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
				return;
			}
			changed = 1;
		}
		int r_in = 0;

		if (json_get_int(body, "rate_ms", &r_in)) {
			if (r_in != 100 && r_in != 200 && r_in != 500 && r_in != 1000) {
				const char *err = "{\"ok\":false,\"error\":\"rate_ms must be 100, 200, 500, or 1000\"}\n";

				set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
				return;
			}
			rate_ms = r_in;
			changed = 1;
		}
		if (!changed) {
			const char *err = "{\"ok\":false,\"error\":\"expected mode, rate_ms, or action\"}\n";

			set_http_resp(c, 400, "Bad Request", "application/json", err, strlen(err));
			return;
		}
		/* Manual mode switch clears auto-switched flag; only pin waas/standard
		 * against auto-override when the operator explicitly switches away while
		 * rover RTK solving is already active (not when stepping down from
		 * rtk_base -> waas during a mesh role swap). */
		app->rtk_auto_switched_mode = 0;
		app->rtk_mode_pinned = (app->rtk_enabled &&
					(next_mode == GPS_MODE_WAAS || next_mode == GPS_MODE_STANDARD)) ? 1 : 0;
		pair_queue_apply_mode(app, next_mode, rate_ms);
		if (next_mode == GPS_MODE_RTK_BASE)
			rtk_sync_and_tick(app, now);
		write_hub_status_file(app, now);
		char out[192];

		snprintf(out, sizeof(out), "{\"ok\":true,\"mode\":\"%s\",\"rate_ms\":%d}\n",
			 gps_mode_name(app->st.mode), app->st.rate_ms);
		set_http_resp(c, 200, "OK", "application/json", out, strlen(out));
		return;
	}
	set_http_resp(c, 404, "Not Found", "text/plain", "not found\n", 10);
}

static void push_sse_all(struct gpsd_app *app, uint64_t now)
{
	if (count_sse_clients(app) <= 0)
		return;
	size_t n = build_full_json(app, app->json_buf, JSON_CAP, now);
	size_t flen = 6 + n + 1;
	char *frame = malloc(flen);

	if (!frame)
		return;
	memcpy(frame, "data: ", 6);
	memcpy(frame + 6, app->json_buf, n);
	frame[6 + n] = '\n';
	for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
		struct http_client *c = &app->http[i];

		if (c->fd < 0 || !c->is_sse || c->resp_sent < c->resp_len)
			continue;
		ssize_t w = send(c->fd, frame, flen, MSG_NOSIGNAL | MSG_DONTWAIT);

		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (!c->stall_since_ms)
				c->stall_since_ms = now;
			else if (now - c->stall_since_ms > 15000u)
				close_http_client(c);
		} else if ((w < 0 && errno != EINTR) || (w >= 0 && (size_t)w != flen)) {
			close_http_client(c);
		} else if (w > 0) {
			c->stall_since_ms = 0;
		}
	}
	free(frame);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: w1700k-gpsd [--listen IP] [--port 57019] [--raw-port 57020] [--nmea-port 57021]\n"
		"                   [--nmea-unix PATH] [--raw-unix PATH]\n"
		"                   [--device /dev/ttyS2] [--baud 921600]\n"
		"                   [--mode waas|standard|rtk_msm4|rtk_msm7|rtk_base] [--rate-ms 1000]\n"
		"                   [--mesh-state PATH] [--rtk-base HOST[:PORT]] [--set-clock]\n"
		"                   [--aiding-peer HOST[:PORT]] [--no-mesh-aiding]\n"
		"                   [--status PATH] [--port-file PATH]\n");
}

static void handle_stream_client_event(struct gpsd_app *app, struct stream_client *c,
				       short revents, uint64_t now)
{
	if (c->fd < 0)
		return;
	if ((revents & POLLERR) || ((revents & POLLHUP) && !(revents & POLLIN))) {
		close_stream_client(c);
		return;
	}
	if (revents & POLLIN) {
		uint8_t ibuf[2048];
		ssize_t n = recv(c->fd, ibuf, sizeof(ibuf), 0);

		if (n > 0) {
			if (c->allow_tx)
				uart_tx_enqueue(app, ibuf, (size_t)n);
		} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			close_stream_client(c);
			return;
		}
	}
	if (c->fd >= 0 && (revents & POLLOUT) && c->olen > 0)
		stream_client_flush(app, c, now);
}

int main(int argc, char **argv)
{
	struct gpsd_app *app = calloc(1, sizeof(*app));

	if (!app)
		return 1;
	snprintf(app->listen_ip, sizeof(app->listen_ip), "127.0.0.1");
	app->http_port = 57019;
	app->raw_port = 57020;
	app->nmea_port = 57021;
	snprintf(app->dev_path, sizeof(app->dev_path), "/dev/ttyS2");
	app->baud = 921600;
	app->uart_fd = -1;
	app->rtk_base_fd = -1;
	app->rtk_backoff_ms = 500u;
	app->agnss_enabled = 1;
	app->agnss_fd = -1;
	app->agnss_time_ack = -1;
	app->agnss_loc_ack = -1;
	app->agnss_loc_supported = 1;
	snprintf(app->agnss_state, sizeof(app->agnss_state), "idle");
	app->http_listen_fd = app->raw_listen_fd = app->nmea_listen_fd = -1;
	app->raw_unix_listen_fd = app->nmea_unix_listen_fd = -1;
	snprintf(app->port_state, sizeof(app->port_state), "starting");
	for (int i = 0; i < MAX_HTTP_CLIENTS; i++)
		app->http[i].fd = -1;
	for (int i = 0; i < MAX_RAW_CLIENTS; i++)
		app->raw_clients[i].fd = -1;
	for (int i = 0; i < MAX_NMEA_CLIENTS; i++)
		app->nmea_clients[i].fd = -1;

	gnss_init(&app->st);
	rtk_solver_init(&app->rtk);
	app->st.on_nmea = on_clean_nmea;
	app->st.on_ack = pair_queue_on_ack;
	app->st.on_rtcm = on_rtcm_frame;
	app->st.on_jam_done = on_jam_done;
	app->st.on_wf_sweep = on_wf_sweep;
	app->st.on_unexpected_jam = on_unexpected_jam;
	app->st.on_utc_fix = on_utc_fix;
	app->st.on_pair010 = on_pair010;
	app->st.cb_ctx = app;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--listen") && i + 1 < argc) {
			snprintf(app->listen_ip, sizeof(app->listen_ip), "%s", argv[++i]);
		} else if (!strcmp(argv[i], "--port") && i + 1 < argc) {
			app->http_port = atoi(argv[++i]);
		} else if (!strcmp(argv[i], "--raw-port") && i + 1 < argc) {
			app->raw_port = atoi(argv[++i]);
		} else if (!strcmp(argv[i], "--nmea-port") && i + 1 < argc) {
			app->nmea_port = atoi(argv[++i]);
		} else if (!strcmp(argv[i], "--nmea-unix") && i + 1 < argc) {
			const char *p = argv[++i];

			if (!p[0] || strlen(p) >= sizeof(app->nmea_unix_path)) {
				fprintf(stderr, "w1700k-gpsd: invalid --nmea-unix path\n");
				free(app);
				return 2;
			}
			snprintf(app->nmea_unix_path, sizeof(app->nmea_unix_path), "%s", p);
		} else if (!strcmp(argv[i], "--raw-unix") && i + 1 < argc) {
			const char *p = argv[++i];

			if (!p[0] || strlen(p) >= sizeof(app->raw_unix_path)) {
				fprintf(stderr, "w1700k-gpsd: invalid --raw-unix path\n");
				free(app);
				return 2;
			}
			snprintf(app->raw_unix_path, sizeof(app->raw_unix_path), "%s", p);
		} else if (!strcmp(argv[i], "--device") && i + 1 < argc) {
			snprintf(app->dev_path, sizeof(app->dev_path), "%s", argv[++i]);
		} else if (!strcmp(argv[i], "--baud") && i + 1 < argc) {
			app->baud = strtol(argv[++i], NULL, 10);
		} else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
			if (gps_mode_parse(argv[++i], &app->st.mode) != 0) {
				usage();
				free(app);
				return 2;
			}
		} else if (!strcmp(argv[i], "--rate-ms") && i + 1 < argc) {
			int r = atoi(argv[++i]);

			if (r != 100 && r != 200 && r != 500 && r != 1000) {
				usage();
				free(app);
				return 2;
			}
			app->st.rate_ms = r;
		} else if (!strcmp(argv[i], "--status") && i + 1 < argc) {
			snprintf(app->status_path, sizeof(app->status_path), "%s", argv[++i]);
		} else if (!strcmp(argv[i], "--port-file") && i + 1 < argc) {
			snprintf(app->port_file, sizeof(app->port_file), "%s", argv[++i]);
		} else if (!strcmp(argv[i], "--mesh-state") && i + 1 < argc) {
			snprintf(app->mesh_state_path, sizeof(app->mesh_state_path), "%s", argv[++i]);
		} else if (!strcmp(argv[i], "--set-clock")) {
			app->set_clock = 1;
		} else if (!strcmp(argv[i], "--rtk-base") && i + 1 < argc) {
			const char *spec = argv[++i];

			/* Explicit CLI --rtk-base allows loopback for local test harnesses */
			if (parse_rtk_base_endpoint(spec, 1, app->rtk_manual_ip,
						    sizeof(app->rtk_manual_ip), &app->rtk_manual_port) != 0) {
				fprintf(stderr, "w1700k-gpsd: invalid --rtk-base '%s'\n", spec);
				free(app);
				return 2;
			}
			app->rtk_explicit = 1;
			if (is_loopback_ipv4_str(app->rtk_manual_ip))
				app->rtk_allow_loopback = 1;
		} else if (!strcmp(argv[i], "--aiding-peer") && i + 1 < argc) {
			const char *spec = argv[++i];

			if (parse_ipv4_endpoint(spec, 57019, 1, app->agnss_cli_ip,
						sizeof(app->agnss_cli_ip), &app->agnss_cli_port) != 0) {
				fprintf(stderr, "w1700k-gpsd: invalid --aiding-peer '%s'\n", spec);
				free(app);
				return 2;
			}
			if (is_loopback_ipv4_str(app->agnss_cli_ip))
				app->agnss_allow_loopback = 1;
		} else if (!strcmp(argv[i], "--no-mesh-aiding")) {
			app->agnss_enabled = 0;
			snprintf(app->agnss_state, sizeof(app->agnss_state), "disabled");
		} else {
			usage();
			free(app);
			return 2;
		}
	}

	if (app->http_port < 0 || app->http_port > 65535 || app->raw_port < 0 || app->raw_port > 65535 ||
	    app->nmea_port < 0 || app->nmea_port > 65535) {
		usage();
		free(app);
		return 2;
	}

	app->json_buf = malloc(JSON_CAP);
	if (!app->json_buf) {
		free(app);
		return 1;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	signal(SIGPIPE, SIG_IGN);

	app->http_listen_fd = tcp_listen(app->listen_ip, app->http_port, &app->bound_http_port);
	if (app->http_listen_fd < 0 && errno != EADDRNOTAVAIL) {
		fprintf(stderr, "w1700k-gpsd: cannot bind HTTP %s:%d: %s\n",
			app->listen_ip, app->http_port, strerror(errno));
		free(app->json_buf);
		free(app);
		return 1;
	}
	uint64_t last_bind_ms = now_ms();
	if (app->raw_port > 0)
		app->raw_listen_fd = tcp_listen(app->listen_ip, app->raw_port, NULL);
	if (app->nmea_port > 0)
		app->nmea_listen_fd = tcp_listen("127.0.0.1", app->nmea_port, NULL);
	if (app->raw_unix_path[0])
		app->raw_unix_listen_fd = unix_listen(app->raw_unix_path, 0600);
	if (app->nmea_unix_path[0])
		app->nmea_unix_listen_fd = unix_listen(app->nmea_unix_path, 0660);

	if (app->http_listen_fd >= 0 && app->port_file[0]) {
		char pbuf[32];

		snprintf(pbuf, sizeof(pbuf), "%d\n", app->bound_http_port);
		write_file_atomic(app->port_file, pbuf);
	}

	if (is_loopback_ipv4_str(app->listen_ip)) {
		app->rtk_allow_loopback = 1;
		app->agnss_allow_loopback = 1;
	}

	/* Sync RTK target before opening UART so startup PAIR021/067/865 queries are never wiped. */
	rtk_sync_and_tick(app, now_ms());
	try_open_uart(app, now_ms());
	write_hub_status_file(app, now_ms());

	while (!g_stop) {
		uint64_t now = now_ms();

		if (now - last_bind_ms >= 1000u) {
			last_bind_ms = now;
			if (app->http_listen_fd < 0) {
				app->http_listen_fd = tcp_listen(app->listen_ip, app->http_port, &app->bound_http_port);
				if (app->http_listen_fd >= 0 && app->port_file[0]) {
					char pbuf[32];
					snprintf(pbuf, sizeof(pbuf), "%d\n", app->bound_http_port);
					write_file_atomic(app->port_file, pbuf);
				}
			}
			if (app->raw_port > 0 && app->raw_listen_fd < 0)
				app->raw_listen_fd = tcp_listen(app->listen_ip, app->raw_port, NULL);
			if (app->nmea_port > 0 && app->nmea_listen_fd < 0)
				app->nmea_listen_fd = tcp_listen("127.0.0.1", app->nmea_port, NULL);
			if (app->raw_unix_path[0] && app->raw_unix_listen_fd < 0)
				app->raw_unix_listen_fd = unix_listen(app->raw_unix_path, 0600);
			if (app->nmea_unix_path[0] && app->nmea_unix_listen_fd < 0)
				app->nmea_unix_listen_fd = unix_listen(app->nmea_unix_path, 0660);
		}
		for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
			if (app->http[i].fd >= 0 && !app->http[i].is_sse && !app->http[i].is_rtcm_dl &&
			    now - app->http[i].last_ms > 5000u)
				close_http_client(&app->http[i]);
		}
		for (int i = 0; i < MAX_RAW_CLIENTS; i++) {
			struct stream_client *sc = &app->raw_clients[i];

			if (sc->fd >= 0 && sc->olen > 0 && sc->stall_since_ms &&
			    now >= sc->stall_since_ms && now - sc->stall_since_ms > CLIENT_STALL_MS) {
				app->dropped_slow_clients++;
				close_stream_client(sc);
			}
		}
		for (int i = 0; i < MAX_NMEA_CLIENTS; i++) {
			struct stream_client *sc = &app->nmea_clients[i];

			if (sc->fd >= 0 && sc->olen > 0 && sc->stall_since_ms &&
			    now >= sc->stall_since_ms && now - sc->stall_since_ms > CLIENT_STALL_MS) {
				app->dropped_slow_clients++;
				close_stream_client(sc);
			}
		}
		try_open_uart(app, now);
		if (app->uart_esc_pending && app->uart_last_rx_ms > 0 && now >= app->uart_last_rx_ms + 40u)
			uart_flush_pending_esc(app, now);
		pair_queue_tick(app, now);
		rtk_sync_and_tick(app, now);
		agnss_tick(app, now);

		struct pollfd pfds[8 + MAX_HTTP_CLIENTS + MAX_RAW_CLIENTS + MAX_NMEA_CLIENTS];
		int pmap[8 + MAX_HTTP_CLIENTS + MAX_RAW_CLIENTS + MAX_NMEA_CLIENTS];
		int nfds = 0;

		if (app->uart_fd >= 0) {
			short uev = POLLIN | ((app->uart_writable && app->uart_tx_len > 0) ? POLLOUT : 0);

			pfds[nfds] = (struct pollfd){ .fd = app->uart_fd, .events = uev };
			pmap[nfds++] = -1;
		}
		if (app->http_listen_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = app->http_listen_fd, .events = POLLIN };
			pmap[nfds++] = -2;
		}
		if (app->raw_listen_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = app->raw_listen_fd, .events = POLLIN };
			pmap[nfds++] = -3;
		}
		if (app->nmea_listen_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = app->nmea_listen_fd, .events = POLLIN };
			pmap[nfds++] = -4;
		}
		if (app->rtk_base_fd >= 0) {
			short rev = (app->rtk_link_state == 1) ? (POLLOUT | POLLERR | POLLHUP)
							       : (POLLIN | POLLERR | POLLHUP);
			pfds[nfds] = (struct pollfd){ .fd = app->rtk_base_fd, .events = rev };
			pmap[nfds++] = -5;
		}
		if (app->raw_unix_listen_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = app->raw_unix_listen_fd, .events = POLLIN };
			pmap[nfds++] = -6;
		}
		if (app->nmea_unix_listen_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = app->nmea_unix_listen_fd, .events = POLLIN };
			pmap[nfds++] = -7;
		}
		if (app->agnss_fd >= 0 && app->agnss_http_phase != AGNSS_HTTP_IDLE) {
			short aev = (app->agnss_http_phase == AGNSS_HTTP_RECVING)
				    ? (POLLIN | POLLERR | POLLHUP)
				    : (POLLOUT | POLLERR | POLLHUP);
			pfds[nfds] = (struct pollfd){ .fd = app->agnss_fd, .events = aev };
			pmap[nfds++] = -8;
		}
		for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
			if (app->http[i].fd < 0)
				continue;
			short ev = 0;

			if (app->http[i].resp_sent < app->http[i].resp_len)
				ev |= POLLOUT;
			else if (!app->http[i].is_sse)
				ev |= POLLIN;
			else
				ev |= POLLIN; /* detect SSE client disconnect */
			pfds[nfds] = (struct pollfd){ .fd = app->http[i].fd, .events = ev };
			pmap[nfds++] = i;
		}
		for (int i = 0; i < MAX_RAW_CLIENTS; i++) {
			if (app->raw_clients[i].fd < 0)
				continue;
			short ev = POLLIN | (app->raw_clients[i].olen > 0 ? POLLOUT : 0);

			pfds[nfds] = (struct pollfd){ .fd = app->raw_clients[i].fd, .events = ev };
			pmap[nfds++] = RAW_TAG_BASE + i;
		}
		for (int i = 0; i < MAX_NMEA_CLIENTS; i++) {
			if (app->nmea_clients[i].fd < 0)
				continue;
			short ev = POLLIN | (app->nmea_clients[i].olen > 0 ? POLLOUT : 0);

			pfds[nfds] = (struct pollfd){ .fd = app->nmea_clients[i].fd, .events = ev };
			pmap[nfds++] = NMEA_TAG_BASE + i;
		}

		int pr = poll(pfds, (nfds_t)nfds, app->uart_esc_pending ? 40 : 120);

		if (pr < 0 && errno == EINTR)
			continue;
		now = now_ms();
		if (pr > 0) {
			for (int k = 0; k < nfds; k++) {
				if (!pfds[k].revents)
					continue;
				int tag = pmap[k];

				if (tag == -1) {
					if ((pfds[k].revents & POLLOUT) && app->uart_tx_len > 0)
						uart_tx_flush(app);
					if (pfds[k].revents & (POLLIN | POLLERR | POLLHUP)) {
						uint8_t buf[2048];
						uint8_t clean[2049];
						ssize_t n = read(app->uart_fd, buf, sizeof(buf));

						if (n > 0) {
							int fresh_burst = (app->uart_last_rx_ms == 0 ||
									   now >= app->uart_last_rx_ms + 80);
							size_t cn = uart_unescape_swfc(clean, sizeof(clean),
										       buf, (size_t)n,
										       &app->uart_esc_pending);

							app->uart_rx_bytes += (uint64_t)n;
							app->uart_last_rx_ms = now;
							if (cn > 0) {
								broadcast_streams(app, app->raw_clients,
										  MAX_RAW_CLIENTS, clean, cn, now);
								gnss_feed(&app->st, clean, cn, now);
							}
							if (fresh_burst &&
							    (app->uart_last_kick_ms == 0 || now >= app->uart_last_kick_ms + 60))
								pair_queue_kick_on_rx(app, now);
						} else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
							uart_flush_pending_esc(app, now);
							nmea_cache_clear(app);
							close(app->uart_fd);
							app->uart_fd = -1;
							app->uart_tx_len = 0;
							app->uart_esc_pending = 0;
							app->uart_last_rx_ms = 0;
							app->uart_last_kick_ms = 0;
							app->agnss_uart_open_ms = 0;
							snprintf(app->port_state, sizeof(app->port_state), "disconnected");
						}
					}
				} else if (tag == -2) {
					int cfd = accept4(app->http_listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

					if (cfd >= 0) {
						int placed = 0;

						for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
							if (app->http[i].fd < 0) {
								app->http[i].fd = cfd;
								app->http[i].last_ms = now;
								placed = 1;
								break;
							}
						}
						if (!placed)
							close(cfd);
					}
				} else if (tag == -3) {
					accept_stream_client(app, app->raw_listen_fd, app->raw_clients,
							     MAX_RAW_CLIENTS, RAW_CLIENT_OBUF, 0, 0, 0, now);
				} else if (tag == -4) {
					accept_stream_client(app, app->nmea_listen_fd, app->nmea_clients,
							     MAX_NMEA_CLIENTS, NMEA_CLIENT_OBUF, 0, 0, 1, now);
				} else if (tag == -6) {
					accept_stream_client(app, app->raw_unix_listen_fd, app->raw_clients,
							     MAX_RAW_CLIENTS, RAW_CLIENT_OBUF, 1, 1, 0, now);
				} else if (tag == -7) {
					accept_stream_client(app, app->nmea_unix_listen_fd, app->nmea_clients,
							     MAX_NMEA_CLIENTS, NMEA_CLIENT_OBUF, 1, 0, 1, now);
				} else if (tag == -8) {
					agnss_handle_http_event(app, pfds[k].revents, now);
				} else if (tag == -5) {
					if (app->rtk_link_state == 1) {
						int err = 0;
						socklen_t elen = sizeof(err);

						if (getsockopt(app->rtk_base_fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
							app->rtk_link_state = 2;
							app->rtk_last_rx_ms = now;
							app->rtk_backoff_ms = 500u;
							app->rtk_last_err[0] = '\0';
							app->st.dirty = 1;
						} else {
							rtk_base_close(app, err ? strerror(err) : "connect failed", now);
						}
					} else if (app->rtk_link_state == 2) {
						uint8_t rbuf[4096];
						ssize_t n = recv(app->rtk_base_fd, rbuf, sizeof(rbuf), 0);

						if (n > 0) {
							app->rtk_last_rx_ms = now;
							if (app->st.have_geoid) {
								app->rtk.have_geoid_sep = 1;
								app->rtk.geoid_sep_m = app->st.geoid_sep;
							}
							if (rtk_solver_feed_base_bytes(&app->rtk, rbuf, (size_t)n, now) > 0)
								app->st.dirty = 1;
							rtk_sync_scope(app, now);
						} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
							rtk_base_close(app, n == 0 ? "base closed stream" : strerror(errno), now);
							rtk_solver_reset_base(&app->rtk);
						}
					}
				} else if (tag >= NMEA_TAG_BASE) {
					handle_stream_client_event(app, &app->nmea_clients[tag - NMEA_TAG_BASE],
								   pfds[k].revents, now);
				} else if (tag >= RAW_TAG_BASE) {
					handle_stream_client_event(app, &app->raw_clients[tag - RAW_TAG_BASE],
								   pfds[k].revents, now);
				} else if (tag >= 0) {
					struct http_client *c = &app->http[tag];

					if ((pfds[k].revents & POLLERR) ||
					    ((pfds[k].revents & POLLHUP) && !(pfds[k].revents & POLLIN))) {
						close_http_client(c);
						continue;
					}
					if ((pfds[k].revents & POLLIN) && (c->is_sse || c->is_rtcm_dl)) {
						char tmp[64];
						ssize_t n = recv(c->fd, tmp, sizeof(tmp), 0);

						if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
							close_http_client(c);
							continue;
						}
					} else if ((pfds[k].revents & POLLIN) && c->resp_len == 0) {
						ssize_t n = recv(c->fd, c->req + c->req_len,
								 sizeof(c->req) - 1 - c->req_len, 0);
						if (n <= 0) {
							if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
								close_http_client(c);
							continue;
						}
						c->req_len += (size_t)n;
						c->req[c->req_len] = '\0';
						c->last_ms = now;
						const char *hdr_end = strstr(c->req, "\r\n\r\n");

						if (hdr_end) {
							size_t hdr_len = (size_t)(hdr_end + 4 - c->req);
							size_t cl = 0;
							int bad_cl = 0;
							const char *clp = strcasestr(c->req, "\r\nContent-Length:");

							if (clp && clp < hdr_end) {
								const char *v = clp + 17;

								while (*v == ' ' || *v == '\t')
									v++;
								if (!isdigit((unsigned char)*v)) {
									bad_cl = 1;
								} else {
									char *end = NULL;

									errno = 0;
									unsigned long ul = strtoul(v, &end, 10);
									if (end == v || errno == ERANGE)
										bad_cl = 1;
									else
										cl = (size_t)ul;
								}
							}
							size_t have_body = c->req_len - hdr_len;

							if (bad_cl) {
								set_http_resp(c, 400, "Bad Request", "application/json",
									      "{\"ok\":false,\"error\":\"invalid Content-Length\"}\n", 47);
							} else if (cl > sizeof(c->req) - 1 - hdr_len) {
								set_http_resp(c, 413, "Payload Too Large", "application/json",
									      "{\"ok\":false,\"error\":\"request too large\"}\n", 42);
							} else if (have_body >= cl) {
								c->req[hdr_len + cl] = '\0';
								handle_http_request(app, c, now);
							}
						} else if (c->req_len + 1 >= sizeof(c->req)) {
							set_http_resp(c, 413, "Payload Too Large", "application/json",
								      "{\"ok\":false,\"error\":\"headers too large\"}\n", 42);
						}
					}
					if ((pfds[k].revents & POLLOUT) && c->resp_sent < c->resp_len) {
						ssize_t n = send(c->fd, c->resp + c->resp_sent,
								 c->resp_len - c->resp_sent, MSG_NOSIGNAL);
						if (n < 0) {
							if (errno != EAGAIN && errno != EINTR)
								close_http_client(c);
						} else {
							c->resp_sent += (size_t)n;
							if (c->resp_sent >= c->resp_len) {
								if (c->is_sse || c->is_rtcm_dl) {
									if (c->owns_resp)
										free(c->resp);
									c->resp = NULL;
									c->resp_len = c->resp_sent = 0;
									c->owns_resp = 0;
								} else {
									close_http_client(c);
								}
							}
						}
					}
				}
			}
		}

		for (int i = 0; i < MAX_HTTP_CLIENTS; i++) {
			struct http_client *c = &app->http[i];

			if (c->fd >= 0 && c->is_rtcm_dl && c->dl_end_ms > 0 && now >= c->dl_end_ms)
				close_http_client(c);
		}

		if (app->st.jam_scanning && app->st.jam_req_ms > 0 && now > app->st.jam_req_ms + 25000) {
			int had_sweeps = app->st.jam_sweeps_done > 0;
			app->st.jam_scanning = 0;
			app->st.jam_want_scan = 0;
			app->st.jam_got_hdr = 0;
			app->st.jam_err = !had_sweeps;
			if (had_sweeps)
				gnss_record_waterfall(&app->st, now);
			if (app->st.jam_continuous) {
				schedule_next_jam_band(app, now);
			} else if (had_sweeps || app->st.jam_in_scan_mode) {
				pair_queue_exit_jam_scan(app, now);
			}
		}
		jam_rotation_tick(app, now);
		if (now >= app->last_sse_ms + 500) {
			app->last_sse_ms = now;
			push_sse_all(app, now);
		}
		if (now >= app->last_status_ms + 1000) {
			app->last_status_ms = now;
			write_hub_status_file(app, now);
		}
	}

	/* Cleanly turn off RTCM3 raw output and restore WAAS ON on exit! */
	pair_restore_safe_on_exit(app);
	agnss_http_close(app);

	if (app->uart_fd >= 0) close(app->uart_fd);
	if (app->rtk_base_fd >= 0) close(app->rtk_base_fd);
	if (app->http_listen_fd >= 0) close(app->http_listen_fd);
	if (app->raw_listen_fd >= 0) close(app->raw_listen_fd);
	if (app->nmea_listen_fd >= 0) close(app->nmea_listen_fd);
	if (app->raw_unix_listen_fd >= 0) {
		close(app->raw_unix_listen_fd);
		if (app->raw_unix_path[0])
			unlink(app->raw_unix_path);
	}
	if (app->nmea_unix_listen_fd >= 0) {
		close(app->nmea_unix_listen_fd);
		if (app->nmea_unix_path[0])
			unlink(app->nmea_unix_path);
	}
	for (int i = 0; i < MAX_HTTP_CLIENTS; i++) close_http_client(&app->http[i]);
	for (int i = 0; i < MAX_RAW_CLIENTS; i++) close_stream_client(&app->raw_clients[i]);
	for (int i = 0; i < MAX_NMEA_CLIENTS; i++) close_stream_client(&app->nmea_clients[i]);
	free(app->json_buf);
	free(app);
	return 0;
}
