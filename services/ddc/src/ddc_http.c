// SPDX-License-Identifier: MIT
/*
 * Lightweight poll() HTTP/1.1 status/control API & zero-CDN SPA server for w1700k-ddcd (T1-07).
 *   GET  /            -> Embedded VFO & rtl_tcp SPA (relative ./api/... paths)
 *   GET  /api/status  -> Live JSON status of radio, 4 VFO channels, and rtl_tcp server
 *   POST /api/vfo     -> Reconfigure VFO 0..3 (enabled, offset_hz, decim, format, optional unicast UDP)
 *   POST /api/radio   -> Request LO frequency retune within active band limits
 */
#define _GNU_SOURCE
#include "ddc.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

extern const unsigned char ddc_web_index_html[];
extern const size_t ddc_web_index_html_len;

#define HTTP_MAX_CLIENTS 16
#define HTTP_REQ_CAP 4096
#define HTTP_IDLE_TIMEOUT_MS 10000ull

static uint64_t http_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

struct ddc_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void dsb_init(struct ddc_sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void dsb_puts(struct ddc_sb *sb, const char *s)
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

static void dsb_printf(struct ddc_sb *sb, const char *fmt, ...)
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

static void dsb_json_str(struct ddc_sb *sb, const char *s)
{
	dsb_puts(sb, "\"");
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			dsb_printf(sb, "\\%c", (char)*p);
		else if (*p == '\n')
			dsb_puts(sb, "\\n");
		else if (*p == '\r')
			dsb_puts(sb, "\\r");
		else if (*p < 0x20 || *p == 0x7f)
			dsb_printf(sb, "\\u%04x", (unsigned)*p);
		else if (sb->len + 1 < sb->cap) {
			sb->buf[sb->len++] = (char)*p;
			sb->buf[sb->len] = '\0';
		} else {
			sb->truncated = 1;
		}
	}
	dsb_puts(sb, "\"");
}

/* ---- Validators ------------------------------------------------------------------------------ */

int ddc_valid_lo_for_band(int band, double lo_hz)
{
	if (!isfinite(lo_hz))
		return 0;
	if (band == 0)
		return lo_hz >= 2070e6 && lo_hz <= 2750e6;
	if (band == 1 || band == 2)
		return lo_hz >= 4640e6 && lo_hz <= 8000e6;
	return 0;
}

int ddc_valid_unicast_ipv4(const char *ip, struct in_addr *out)
{
	struct in_addr a;

	if (!ip || !ip[0] || inet_pton(AF_INET, ip, &a) != 1)
		return 0;
	uint32_t h = ntohl(a.s_addr);

	if ((h & 0xff000000u) == 0u)
		return 0;	/* 0.0.0.0/8 */
	if ((h & 0xe0000000u) == 0xe0000000u)
		return 0;	/* multicast & reserved/broadcast */
	if (out)
		*out = a;
	return 1;
}

/* ---- Minimal top-level JSON extractors ------------------------------------------------------- */

/* Strict balanced top-level JSON object validator (rejects truncated/malformed/trailing garbage). */
static int j_valid_obj(const char *body)
{
	if (!body)
		return 0;
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
	int depth = 0;

	while (*p) {
		if (*p == '"') {
			p++;
			while (*p && *p != '"') {
				if ((unsigned char)*p < 0x20u)
					return 0;
				if (*p == '\\') {
					p++;
					if (!*p)
						return 0;
				}
				p++;
			}
			if (*p != '"')
				return 0;
			p++;
			continue;
		}
		if (*p == '{' || *p == '[') {
			depth++;
		} else if (*p == '}' || *p == ']') {
			depth--;
			if (depth < 0)
				return 0;
			if (depth == 0) {
				p++;
				while (*p && isspace((unsigned char)*p))
					p++;
				return *p == '\0';
			}
		}
		p++;
	}
	return 0;
}

static const char *j_val(const char *body, const char *key)
{
	if (!body || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = body;
	int depth = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	while (*p) {
		if (*p == '"') {
			const char *s = p + 1, *e = s;

			while (*e && *e != '"')
				e += (*e == '\\' && e[1]) ? 2 : 1;
			if (*e != '"')
				return NULL;
			const char *after = e + 1;

			while (*after && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && *after == ':' &&
			    (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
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
			if (--depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int j_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = j_val(body, key);

	if (!p || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return 0;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return *p == '"';
}

static int j_i64(const char *body, const char *key, int64_t *out)
{
	const char *p = j_val(body, key);

	if (!p || (*p != '-' && !isdigit((unsigned char)*p)))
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

static int j_dbl(const char *body, const char *key, double *out)
{
	const char *p = j_val(body, key);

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

static int j_bool(const char *body, const char *key, int *out)
{
	const char *p = j_val(body, key);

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

/* ---- Status JSON builder --------------------------------------------------------------------- */

size_t ddc_build_status_json(struct ddc_app *app, char *buf, size_t cap)
{
	struct ddc_sb sb;

	dsb_init(&sb, buf, cap);
	pthread_mutex_lock(&app->cfg_lock);

	const char *mode_s = app->src_mode == DDC_SRC_FILE ? "file"
			   : app->src_mode == DDC_SRC_SYNTH ? "synth" : "radio";
	int iiod_cli = atomic_load_explicit(&app->iiod.clients_connected, memory_order_relaxed);
	int total_clients = ((app->rtltcp.client.fd >= 0) ? 1 : 0) + (iiod_cli > 0 ? iiod_cli : 0);
	int active_vfos = 0;

	for (int i = 0; i < DDC_MAX_VFOS; i++) {
		if (app->vfos[i].enabled)
			active_vfos++;
		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++)
			if (app->vfos[i].clients[c].fd >= 0)
				total_clients++;
	}

	dsb_puts(&sb, "{\"state\":");
	dsb_json_str(&sb, app->state_str[0] ? app->state_str : "starting");
	dsb_puts(&sb, ",\"mode\":");
	dsb_json_str(&sb, mode_s);
	double lo_out = isfinite(app->lo_hz) ? app->lo_hz : 0.0;
	double fs_out = isfinite(app->fs_in) ? app->fs_in : 0.0;

	dsb_printf(&sb, ",\"band\":%d,\"lo_hz\":%.0f,\"rate_msps\":%.3f,\"fs_in\":%.0f,"
			"\"http_port\":%d,\"active_vfos\":%d,\"clients\":%d,"
			"\"legacy_endpoints\":%s,\"rf_lo_pinned\":%s,\"ddc_offset_hz\":%.1f,"
			"\"throughput_bps\":%" PRIu64 ","
			"\"slices_in\":%" PRIu64 ",\"slices_gap\":%" PRIu64,
		   app->band, lo_out, fs_out / 1e6, fs_out,
		   app->http_bound_port ? app->http_bound_port : app->http_port,
		   active_vfos, total_clients,
		   app->legacy_endpoints ? "true" : "false",
		   app->rf_lo_pinned ? "true" : "false",
		   isfinite(app->ddc_offset_hz) ? app->ddc_offset_hz : 0.0,
		   app->throughput_bps, app->slices_in, app->slices_gap);
	if (app->error_str[0]) {
		dsb_puts(&sb, ",\"error\":");
		dsb_json_str(&sb, app->error_str);
	}
	dsb_printf(&sb, ",\"rtltcp\":{\"enabled\":%s,\"port\":%d,\"connected\":%s,\"center_hz\":%" PRIu64
			",\"sample_rate_hz\":%u,\"decim\":%u,\"gain_mode\":%d,"
			"\"gain_tenth_db\":%d,\"ppm\":%d,\"cmds_rx\":%" PRIu64
			",\"bytes_tx\":%" PRIu64 ",\"drops\":%" PRIu64 "}",
		   app->rtltcp.listen_fd >= 0 ? "true" : "false",
		   app->rtltcp.port, app->rtltcp.client.fd >= 0 ? "true" : "false",
		   app->rtltcp.center_hz, app->rtltcp.sample_rate_hz,
		   app->rtltcp.dsp.decim ? app->rtltcp.dsp.decim : 32u,
		   app->rtltcp.gain_mode, app->rtltcp.gain_tenth_db, app->rtltcp.ppm,
		   app->rtltcp.cmds_rx, app->rtltcp.bytes_tx, app->rtltcp.drops);

	const char *iio_gm = app->iiod.gain_mode == IIOD_GAIN_MANUAL ? "manual"
			   : app->iiod.gain_mode == IIOD_GAIN_FAST_ATTACK ? "fast_attack"
			   : "slow_attack";
	int iio_streaming = atomic_load_explicit(&app->iiod.streaming, memory_order_relaxed);
	uint64_t iio_cmds = atomic_load_explicit(&app->iiod.cmds_rx, memory_order_relaxed);
	uint64_t iio_tx = atomic_load_explicit(&app->iiod.bytes_tx, memory_order_relaxed);
	uint64_t iio_drops = atomic_load_explicit(&app->iiod.drops, memory_order_relaxed);

	dsb_printf(&sb, ",\"iiod\":{\"port\":%d,\"clients\":%d,\"streaming\":%s,\"center_hz\":%" PRIu64
			",\"sample_rate_hz\":%u,\"decim\":%u,\"rf_bandwidth_hz\":%u,"
			"\"gain_control_mode\":\"%s\",\"hardwaregain_db\":%.1f,"
			"\"cmds_rx\":%" PRIu64 ",\"bytes_tx\":%" PRIu64 ",\"drops\":%" PRIu64 "}",
		   app->iiod.port, iiod_cli > 0 ? iiod_cli : 0,
		   iio_streaming ? "true" : "false",
		   app->iiod.center_hz, app->iiod.sample_rate_hz,
		   app->iiod.decim ? app->iiod.decim : 32u,
		   app->iiod.rf_bandwidth_hz, iio_gm,
		   isfinite(app->iiod.gain_db) ? app->iiod.gain_db : 0.0,
		   iio_cmds, iio_tx, iio_drops);

	dsb_puts(&sb, ",\"vfos\":[");
	for (int i = 0; i < DDC_MAX_VFOS; i++) {
		const struct ddc_vfo_chan *v = &app->vfos[i];
		int ncli = 0;

		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++)
			if (v->clients[c].fd >= 0)
				ncli++;
		if (i > 0)
			dsb_puts(&sb, ",");
		double v_off = isfinite(v->offset_hz) ? v->offset_hz : 0.0;
		double v_ctr = isfinite(lo_out + v_off) ? (lo_out + v_off) : 0.0;
		double v_rate = (v->decim && isfinite(fs_out)) ? (fs_out / (double)v->decim) : fs_out;

		dsb_printf(&sb, "{\"id\":%d,\"enabled\":%s,\"offset_hz\":%.1f,\"center_hz\":%.1f,"
				"\"decim\":%u,\"out_rate_hz\":%.1f,\"format\":",
			   v->id, v->enabled ? "true" : "false", v_off,
			   v_ctr, v->decim, v_rate);
		dsb_json_str(&sb, ddc_fmt_name(v->fmt));
		dsb_printf(&sb, ",\"tcp_port\":%d,\"clients\":%d,\"udp_enabled\":%s,\"udp_host\":",
			   v->tcp_port, ncli, v->udp_enabled ? "true" : "false");
		dsb_json_str(&sb, v->udp_host);
		dsb_printf(&sb, ",\"udp_port\":%d,\"bytes_tx\":%" PRIu64 ",\"samples_tx\":%" PRIu64
				",\"drops\":%" PRIu64 "}",
			   v->udp_port, v->bytes_tx, v->samples_tx, v->drops);
	}
	dsb_puts(&sb, "]}\n");
	pthread_mutex_unlock(&app->cfg_lock);
	return sb.truncated ? 0 : sb.len;
}

/* ---- HTTP client handling -------------------------------------------------------------------- */

struct http_conn {
	int fd;
	char req[HTTP_REQ_CAP];
	size_t req_len;
	uint8_t *resp;
	size_t resp_len;
	size_t resp_sent;
	int sending;
	uint64_t last_io_ms;
};

static void send_http(struct http_conn *c, int code, const char *reason,
		      const char *ctype, const void *body, size_t blen)
{
	char hdr[384];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-cache\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Connection: close\r\n\r\n",
			    code, reason, ctype, blen);

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
		c->sending = 1;
		return;
	}
	uint8_t *buf = malloc((size_t)hlen + blen);

	if (!buf) {
		c->sending = 1;
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (blen > 0 && body)
		memcpy(buf + hlen, body, blen);
	free(c->resp);
	c->resp = buf;
	c->resp_len = (size_t)hlen + blen;
	c->resp_sent = 0;
	c->sending = 1;
}

static void handle_vfo_post(struct ddc_app *app, struct http_conn *c, const char *body)
{
	if (!app->legacy_endpoints) {
		const char *e = "{\"ok\":false,\"error\":\"legacy VFO endpoints disabled (opt in with --legacy or DDC_LEGACY_ENDPOINTS=1)\"}\n";

		send_http(c, 403, "Forbidden", "application/json", e, strlen(e));
		return;
	}
	if (!j_valid_obj(body)) {
		const char *e = "{\"ok\":false,\"error\":\"invalid json\"}\n";

		send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
		return;
	}
	int64_t vid = -1;

	if (!j_i64(body, "vfo", &vid) || vid < 0 || vid >= DDC_MAX_VFOS) {
		const char *e = "{\"ok\":false,\"error\":\"vfo must be 0..3\"}\n";

		send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
		return;
	}

	int have_en = 0, en = 0;
	int have_off = 0;
	double off = 0.0;
	int have_dec = 0;
	int64_t dec = 0;
	int have_fmt = 0;
	char fmt_s[16] = "";
	enum ddc_fmt fmt = DDC_FMT_CS16;
	int have_udp_en = 0, udp_en = 0;
	int have_udp_host = 0;
	char udp_host[32] = "";
	int have_udp_port = 0;
	int64_t udp_port = 0;

	if (j_val(body, "enabled")) {
		if (!j_bool(body, "enabled", &en)) {
			const char *e = "{\"ok\":false,\"error\":\"enabled must be boolean\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_en = 1;
	}
	if (j_val(body, "offset_hz")) {
		if (!j_dbl(body, "offset_hz", &off) || fabs(off) > app->fs_in * 0.45) {
			const char *e = "{\"ok\":false,\"error\":\"offset_hz out of Nyquist range\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_off = 1;
	}
	if (j_val(body, "decim")) {
		if (!j_i64(body, "decim", &dec) || dec < 1 || dec > 128 || !ddc_decim_valid((unsigned)dec)) {
			const char *e = "{\"ok\":false,\"error\":\"decim must be power of two in 1..128\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_dec = 1;
	}
	if (j_val(body, "format")) {
		if (!j_str(body, "format", fmt_s, sizeof(fmt_s)) || ddc_fmt_parse(fmt_s, &fmt) != 0) {
			const char *e = "{\"ok\":false,\"error\":\"format must be cs16, cf32, or cu8\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_fmt = 1;
	}
	if (j_val(body, "udp_enabled")) {
		if (!j_bool(body, "udp_enabled", &udp_en)) {
			const char *e = "{\"ok\":false,\"error\":\"udp_enabled must be boolean\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_udp_en = 1;
	}
	struct in_addr ua;

	memset(&ua, 0, sizeof(ua));
	if (j_val(body, "udp_host")) {
		if (!j_str(body, "udp_host", udp_host, sizeof(udp_host))) {
			const char *e = "{\"ok\":false,\"error\":\"invalid udp_host\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		if (udp_host[0] && !ddc_valid_unicast_ipv4(udp_host, &ua)) {
			const char *e = "{\"ok\":false,\"error\":\"udp_host must be a valid unicast IPv4 address\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_udp_host = 1;
	}
	if (j_val(body, "udp_port")) {
		if (!j_i64(body, "udp_port", &udp_port) || udp_port < 1024 || udp_port > 65535) {
			const char *e = "{\"ok\":false,\"error\":\"udp_port must be 1024..65535\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_udp_port = 1;
	}

	pthread_mutex_lock(&app->cfg_lock);
	struct ddc_vfo_chan *v = &app->vfos[vid];

	if (have_en)
		v->enabled = en;
	if (have_off)
		v->offset_hz = off;
	if (have_dec)
		v->decim = (unsigned)dec;
	if (have_fmt) {
		if (fmt != v->fmt) {
			for (int k = 0; k < DDC_MAX_CLIENTS_PER_VFO; k++)
				v->clients[k].rem_len = 0;
		}
		v->fmt = fmt;
	}
	if (have_off || have_dec || have_fmt)
		ddc_dsp_init(&v->dsp, app->fs_in, v->offset_hz, v->decim, v->fmt);
	if (have_udp_host) {
		snprintf(v->udp_host, sizeof(v->udp_host), "%s", udp_host);
		v->udp_addr.sin_family = AF_INET;
		v->udp_addr.sin_addr = ua;
		if (!udp_host[0])
			v->udp_enabled = 0;
	}
	if (have_udp_port) {
		v->udp_port = (int)udp_port;
		v->udp_addr.sin_port = htons((uint16_t)udp_port);
	}
	if (have_udp_en)
		v->udp_enabled = (udp_en && v->udp_host[0] && v->udp_port >= 1024) ? 1 : 0;

	int r_id = v->id;
	int r_en = v->enabled;
	double r_off = v->offset_hz;
	unsigned r_dec = v->decim;
	enum ddc_fmt r_fmt = v->fmt;
	pthread_mutex_unlock(&app->cfg_lock);

	char ok_buf[256];
	int n = snprintf(ok_buf, sizeof(ok_buf),
			 "{\"ok\":true,\"vfo\":%d,\"enabled\":%s,\"offset_hz\":%.1f,"
			 "\"decim\":%u,\"format\":\"%s\"}\n",
			 r_id, r_en ? "true" : "false", r_off,
			 r_dec, ddc_fmt_name(r_fmt));

	send_http(c, 200, "OK", "application/json", ok_buf, n > 0 ? (size_t)n : 0);
}

static void handle_ddc_post(struct ddc_app *app, struct http_conn *c, const char *body)
{
	if (!j_valid_obj(body)) {
		const char *e = "{\"ok\":false,\"error\":\"invalid json\"}\n";

		send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
		return;
	}
	int have_rf_lo = 0, have_center = 0, have_off = 0, have_rate = 0, have_decim = 0, have_pin = 0;
	double rf_lo_hz = 0.0, center_hz = 0.0, offset_hz = 0.0, rate_hz = 0.0;
	int64_t decim_i64 = 0;
	int pin_val = 0;

	if (j_val(body, "rf_lo_hz")) {
		if (!j_dbl(body, "rf_lo_hz", &rf_lo_hz) || !ddc_valid_lo_for_band(app->band, rf_lo_hz)) {
			const char *e = "{\"ok\":false,\"error\":\"rf_lo_hz out of range for active band\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_rf_lo = 1;
	}
	if (j_val(body, "center_hz")) {
		if (!j_dbl(body, "center_hz", &center_hz) || !ddc_valid_lo_for_band(app->band, center_hz)) {
			const char *e = "{\"ok\":false,\"error\":\"center_hz out of range for active band\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_center = 1;
	}
	if (j_val(body, "offset_hz")) {
		if (!j_dbl(body, "offset_hz", &offset_hz) || fabs(offset_hz) > app->fs_in * 0.45) {
			const char *e = "{\"ok\":false,\"error\":\"offset_hz out of Nyquist range\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_off = 1;
	}
	if (j_val(body, "rate_hz") || j_val(body, "out_rate_hz")) {
		const char *k = j_val(body, "rate_hz") ? "rate_hz" : "out_rate_hz";

		if (!j_dbl(body, k, &rate_hz) || rate_hz <= 0.0 || rate_hz > app->fs_in) {
			const char *e = "{\"ok\":false,\"error\":\"rate_hz out of range\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_rate = 1;
	}
	if (j_val(body, "decim")) {
		if (!j_i64(body, "decim", &decim_i64) || decim_i64 < 1 || decim_i64 > 128 ||
		    !ddc_decim_valid((unsigned)decim_i64)) {
			const char *e = "{\"ok\":false,\"error\":\"decim must be power of two in 1..128\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_decim = 1;
	}
	if (j_val(body, "rf_lo_pinned")) {
		if (!j_bool(body, "rf_lo_pinned", &pin_val)) {
			const char *e = "{\"ok\":false,\"error\":\"rf_lo_pinned must be boolean\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		}
		have_pin = 1;
	}

	pthread_mutex_lock(&app->cfg_lock);
	double cur_lo = app->radio_tune_pending ? app->radio_tune_lo_hz : app->lo_hz;
	double new_lo = have_rf_lo ? rf_lo_hz : cur_lo;
	int pinned = have_pin ? pin_val : app->rf_lo_pinned;
	double new_off = app->ddc_offset_hz;
	double max_off = app->fs_in * 0.45;
	int want_lo_tune = have_rf_lo && fabs(new_lo - cur_lo) > 1.0;

	if (have_off) {
		new_off = offset_hz;
		if (have_rf_lo)
			pinned = 1;
	} else if (have_center) {
		double diff = center_hz - new_lo;

		if (fabs(diff) <= max_off) {
			new_off = diff;
		} else if (pinned || have_rf_lo) {
			pthread_mutex_unlock(&app->cfg_lock);
			const char *e = "{\"ok\":false,\"error\":\"center_hz outside pinned RF LO span\"}\n";

			send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
			return;
		} else {
			new_lo = center_hz;
			new_off = 0.0;
			want_lo_tune = 1;
		}
	}

	if (fabs(new_off) > max_off) {
		pthread_mutex_unlock(&app->cfg_lock);
		const char *e = "{\"ok\":false,\"error\":\"ddc offset exceeds Nyquist margin\"}\n";

		send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
		return;
	}

	unsigned new_decim = app->iiod.decim ? app->iiod.decim : 32u;

	if (have_decim)
		new_decim = (unsigned)decim_i64;
	else if (have_rate)
		new_decim = rtltcp_pick_decim(app->fs_in, (uint32_t)llround(rate_hz));

	app->rf_lo_pinned = pinned;
	app->ddc_offset_hz = new_off;
	if (want_lo_tune) {
		if (app->src_mode == DDC_SRC_RADIO) {
			app->radio_tune_lo_hz = new_lo;
			app->radio_tune_pending = 1;
		} else {
			app->lo_hz = new_lo;
		}
	}
	app->iiod.decim = new_decim;
	app->iiod.sample_rate_hz = (uint32_t)llround(app->fs_in / (double)new_decim);
	app->iiod.rf_bandwidth_hz = app->iiod.sample_rate_hz;
	app->iiod.center_hz = (uint64_t)llround(new_lo + new_off);
	ddc_dsp_init(&app->iiod.dsp, app->fs_in, new_off, new_decim, DDC_FMT_CS16);
	atomic_store_explicit(&app->state_dirty, 1, memory_order_release);

	uint64_t resp_ctr = app->iiod.center_hz;
	uint32_t resp_rate = app->iiod.sample_rate_hz;
	pthread_mutex_unlock(&app->cfg_lock);

	char ok_buf[320];
	int n = snprintf(ok_buf, sizeof(ok_buf),
			 "{\"ok\":true,\"rf_lo_hz\":%.0f,\"offset_hz\":%.1f,"
			 "\"center_hz\":%" PRIu64 ",\"out_rate_hz\":%u,\"decim\":%u,"
			 "\"rf_lo_pinned\":%s}\n",
			 new_lo, new_off, resp_ctr, resp_rate, new_decim,
			 pinned ? "true" : "false");

	send_http(c, 200, "OK", "application/json", ok_buf, n > 0 ? (size_t)n : 0);
}

static void handle_radio_post(struct ddc_app *app, struct http_conn *c, const char *body)
{
	if (!j_valid_obj(body)) {
		const char *e = "{\"ok\":false,\"error\":\"invalid json\"}\n";

		send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
		return;
	}
	double lo_hz = 0.0;

	if (!j_dbl(body, "lo_hz", &lo_hz) || !ddc_valid_lo_for_band(app->band, lo_hz)) {
		const char *e = "{\"ok\":false,\"error\":\"lo_hz out of range for active band\"}\n";

		send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
		return;
	}
	pthread_mutex_lock(&app->cfg_lock);
	if (app->src_mode == DDC_SRC_RADIO) {
		app->radio_tune_lo_hz = lo_hz;
		app->radio_tune_pending = 1;
	} else {
		app->lo_hz = lo_hz;
	}
	pthread_mutex_unlock(&app->cfg_lock);
	char ok_buf[128];
	int n = snprintf(ok_buf, sizeof(ok_buf), "{\"ok\":true,\"lo_hz\":%.0f}\n", lo_hz);

	send_http(c, 200, "OK", "application/json", ok_buf, n > 0 ? (size_t)n : 0);
}

static void dispatch_http(struct ddc_app *app, struct http_conn *c, const char *hdr_end)
{
	char method[16] = "", target[256] = "";

	if (sscanf(c->req, "%15s %255s", method, target) != 2) {
		const char *e = "{\"error\":\"bad request\"}\n";

		send_http(c, 400, "Bad Request", "application/json", e, strlen(e));
		return;
	}
	char *q = strchr(target, '?');

	if (q)
		*q = '\0';

	if (strcmp(method, "GET") == 0 && (strcmp(target, "/") == 0 || strcmp(target, "/index.html") == 0)) {
		send_http(c, 200, "OK", "text/html; charset=utf-8",
			  ddc_web_index_html, ddc_web_index_html_len);
		return;
	}
	if (strcmp(method, "GET") == 0 && strcmp(target, "/api/status") == 0) {
		char *jbuf = malloc(16384);

		if (!jbuf) {
			const char *e = "{\"error\":\"oom\"}\n";

			send_http(c, 500, "Internal Server Error", "application/json", e, strlen(e));
			return;
		}
		size_t n = ddc_build_status_json(app, jbuf, 16384);

		if (n == 0) {
			const char *e = "{\"error\":\"status overflow\"}\n";

			send_http(c, 500, "Internal Server Error", "application/json", e, strlen(e));
		} else {
			send_http(c, 200, "OK", "application/json", jbuf, n);
		}
		free(jbuf);
		return;
	}
	if (strcmp(method, "POST") == 0 && strcmp(target, "/api/vfo") == 0) {
		handle_vfo_post(app, c, hdr_end + 4);
		return;
	}
	if (strcmp(method, "POST") == 0 && strcmp(target, "/api/ddc") == 0) {
		handle_ddc_post(app, c, hdr_end + 4);
		return;
	}
	if (strcmp(method, "POST") == 0 && strcmp(target, "/api/radio") == 0) {
		handle_radio_post(app, c, hdr_end + 4);
		return;
	}
	if (strcmp(method, "OPTIONS") == 0 ||
	    (strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0)) {
		const char *me = "{\"error\":\"method not allowed\"}\n";

		send_http(c, 405, "Method Not Allowed", "application/json", me, strlen(me));
		return;
	}
	const char *nf = "{\"error\":\"not found\"}\n";

	send_http(c, 404, "Not Found", "application/json", nf, strlen(nf));
}

static ssize_t parse_cl(const char *req, const char *hdr_end)
{
	const char *p = strstr(req, "\r\n");
	int seen_cl = 0;
	ssize_t cl_val = 0;

	while (p && p < hdr_end) {
		p += 2;
		if (p >= hdr_end)
			break;
		const char *eol = strstr(p, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		size_t llen = (size_t)(eol - p);

		if (llen >= 18 && strncasecmp(p, "Transfer-Encoding:", 18) == 0)
			return -3;
		if (llen >= 15 && strncasecmp(p, "Content-Length:", 15) == 0) {
			if (seen_cl)
				return -1;
			const char *v = p + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= eol || !isdigit((unsigned char)*v))
				return -1;
			unsigned long val = 0;

			while (v < eol && isdigit((unsigned char)*v)) {
				if (val > (unsigned long)HTTP_REQ_CAP)
					return -2;
				val = val * 10ul + (unsigned long)(*v - '0');
				v++;
			}
			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v != eol)
				return -1;
			if (val >= (unsigned long)HTTP_REQ_CAP)
				return -2;
			seen_cl = 1;
			cl_val = (ssize_t)val;
		}
		p = eol;
	}
	return cl_val;
}

void *ddc_http_thread(void *arg)
{
	struct ddc_app *app = (struct ddc_app *)arg;
	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (lfd < 0)
		return NULL;
	int one = 1;

	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)app->http_port);
	if (inet_pton(AF_INET, app->listen_addr, &sa.sin_addr) != 1)
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 16) != 0) {
		close(lfd);
		return NULL;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0) {
		pthread_mutex_lock(&app->cfg_lock);
		app->http_bound_port = (int)ntohs(sa.sin_port);
		pthread_mutex_unlock(&app->cfg_lock);
		if (app->port_file[0]) {
			FILE *pf = fopen(app->port_file, "w");

			if (pf) {
				fprintf(pf, "%d\n", (int)ntohs(sa.sin_port));
				fclose(pf);
			}
		}
	}

	struct http_conn *conns = calloc(HTTP_MAX_CLIENTS, sizeof(*conns));

	if (!conns) {
		close(lfd);
		return NULL;
	}
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++)
		conns[i].fd = -1;

	while (!atomic_load(&app->stopping)) {
		struct pollfd fds[HTTP_MAX_CLIENTS + 1];
		int map[HTTP_MAX_CLIENTS + 1];
		int nfds = 0;

		fds[nfds] = (struct pollfd){ .fd = lfd, .events = POLLIN };
		map[nfds++] = -1;
		for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
			if (conns[i].fd < 0)
				continue;
			fds[nfds] = (struct pollfd){
				.fd = conns[i].fd,
				.events = conns[i].sending ? POLLOUT : POLLIN,
			};
			map[nfds++] = i;
		}
		int pr = poll(fds, (nfds_t)nfds, 50);
		uint64_t now = http_now_ms();

		if (pr > 0) {
			if (fds[0].revents & POLLIN) {
				for (;;) {
					int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

					if (cfd < 0)
						break;
					int slot = -1;

					for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
						if (conns[i].fd < 0) {
							slot = i;
							break;
						}
					}
					if (slot < 0) {
						close(cfd);
						continue;
					}
					setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
					memset(&conns[slot], 0, sizeof(conns[slot]));
					conns[slot].fd = cfd;
					conns[slot].last_io_ms = now;
				}
			}

			for (int k = 1; k < nfds; k++) {
				int idx = map[k];
				struct http_conn *c = &conns[idx];

				if (c->fd < 0)
					continue;
				if (!c->sending && (fds[k].revents & (POLLIN | POLLHUP | POLLERR))) {
					ssize_t n = recv(c->fd, c->req + c->req_len,
							 sizeof(c->req) - 1 - c->req_len, 0);

					if (n > 0) {
						c->last_io_ms = now;
						c->req_len += (size_t)n;
						c->req[c->req_len] = '\0';
						const char *hend = strstr(c->req, "\r\n\r\n");

						if (hend) {
							ssize_t cl = parse_cl(c->req, hend);
							size_t hlen = (size_t)((hend + 4) - c->req);

							if (cl == -3) {
								const char *e = "{\"error\":\"transfer-encoding not supported\"}\n";

								send_http(c, 501, "Not Implemented",
									  "application/json", e, strlen(e));
							} else if (cl == -1) {
								const char *e = "{\"error\":\"bad content-length\"}\n";

								send_http(c, 400, "Bad Request",
									  "application/json", e, strlen(e));
							} else if (cl == -2 || hlen + (size_t)cl >= sizeof(c->req)) {
								const char *e = "{\"error\":\"request too large\"}\n";

								send_http(c, 413, "Payload Too Large",
									  "application/json", e, strlen(e));
							} else if (c->req_len >= hlen + (size_t)cl) {
								if (memchr(c->req, '\0', hlen + (size_t)cl) != NULL) {
									const char *e = "{\"error\":\"nul byte in request\"}\n";

									send_http(c, 400, "Bad Request",
										  "application/json", e, strlen(e));
								} else {
									c->req[hlen + (size_t)cl] = '\0';
									dispatch_http(app, c, hend);
								}
							}
						} else if (c->req_len >= sizeof(c->req) - 1) {
							const char *e = "{\"error\":\"request too large\"}\n";

							send_http(c, 413, "Payload Too Large",
								  "application/json", e, strlen(e));
						}
					} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
						close(c->fd);
						free(c->resp);
						c->resp = NULL;
						c->fd = -1;
					}
				}
				if (c->fd >= 0 && c->sending) {
					while (c->resp_sent < c->resp_len) {
						ssize_t n = send(c->fd, c->resp + c->resp_sent,
								 c->resp_len - c->resp_sent, MSG_NOSIGNAL);

						if (n > 0) {
							c->last_io_ms = now;
							c->resp_sent += (size_t)n;
						} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
							break;
						} else {
							c->resp_sent = c->resp_len;
							break;
						}
					}
					if (c->resp_sent >= c->resp_len) {
						close(c->fd);
						free(c->resp);
						c->resp = NULL;
						c->fd = -1;
					}
				}
			}
		}

		for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
			if (conns[i].fd >= 0 && now - conns[i].last_io_ms >= HTTP_IDLE_TIMEOUT_MS) {
				close(conns[i].fd);
				free(conns[i].resp);
				conns[i].resp = NULL;
				conns[i].fd = -1;
			}
		}
	}

	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		if (conns[i].fd >= 0)
			close(conns[i].fd);
		free(conns[i].resp);
	}
	free(conns);
	close(lfd);
	return NULL;
}
