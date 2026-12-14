// SPDX-License-Identifier: MIT
/*
 * Single-threaded non-blocking poll() HTTP/1.1 + SSE + MJPEG server for w1700k-esb-videod.
 *
 * Full parity with the Go server:
 *   GET  /                    (embedded zero-CDN SPA or -web-dir disk assets)
 *   GET  /api/health
 *   GET  /api/snapshot[?all=true]
 *   GET  /api/devices[?all=true]
 *   GET  /api/packets[?device_id=...&limit=100&all=true]
 *   GET  /api/stream[?all=true]         (SSE: snapshot + packets)
 *   GET  /api/video/mjpg?device_id=...  (MJPEG multipart/x-mixed-replace)
 *   GET  /api/video/frame.jpg?device_id=...
 *   POST /api/reset
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esbv.h"

extern const unsigned char esbv_web_index_html[];
extern const size_t esbv_web_index_html_len;

#define HTTP_MAX_CLIENTS        32
#define HTTP_REQ_MAX            4096
#define HTTP_SSE_BUF_CAP        (256 * 1024)
#define HTTP_AUDIO_BUF_CAP      32768
#define HTTP_PING_MS            15000
#define HTTP_IDLE_TIMEOUT_MS    10000
#define HTTP_STALL_TIMEOUT_MS   15000
#define PKT_FLUSH_INTERVAL_MS   120
#define SNAP_PUSH_INTERVAL_MS   500
#define MAX_PKT_BATCH_PER_TICK  40
#define GLOBAL_RECENT_LIMIT     250

enum client_kind {
	CLI_HTTP = 0,
	CLI_SSE = 1,
	CLI_MJPEG = 2,
	CLI_AUDIO = 3,
};

struct pkt_ring {
	struct esbv_packet buf[GLOBAL_RECENT_LIMIT];
	int head;
	int count;
};

static void pkt_ring_push(struct pkt_ring *r, const struct esbv_packet *p)
{
	r->buf[r->head] = *p;
	r->head = (r->head + 1) % GLOBAL_RECENT_LIMIT;
	if (r->count < GLOBAL_RECENT_LIMIT)
		r->count++;
}

static void pkt_ring_reset(struct pkt_ring *r)
{
	r->head = 0;
	r->count = 0;
}

struct http_client {
	int fd;
	enum client_kind kind;
	int include_all;

	char req[HTTP_REQ_MAX];
	size_t req_len;

	/* HTTP one-shot / MJPEG frame output buffer */
	uint8_t *out_buf;
	size_t out_len;
	size_t out_sent;

	/* SSE streaming ring/linear buffer */
	char *sse_buf;
	size_t sse_len;
	uint64_t last_tx_ms;
	uint64_t last_activity_ms;

	/* MJPEG state */
	char mjpg_dev_id[24];
	int mjpg_has_custom;
	struct esbv_video_params mjpg_params;
	uint64_t mjpg_last_seq;
};

struct esbv_server {
	struct esbv_tracker *tracker;
	struct esbv_source *source;
	struct esbv_video_mgr *video_mgr;
	char web_dir[256];
	int64_t started_at_ms;

	int listen_fd;
	int bound_port;
	int wake_pipe[2];

	pthread_mutex_t mu;
	struct pkt_ring recent_vid;
	struct pkt_ring recent_all;
	struct esbv_packet pending_vid[MAX_PKT_BATCH_PER_TICK];
	int pending_vid_count;
	struct esbv_packet pending_all[MAX_PKT_BATCH_PER_TICK];
	int pending_all_count;
	int sse_client_count;

	/* Poll-thread-only scratch buffers (keeps stack frames < 8 KiB on musl) */
	struct esbv_packet scratch_recent[GLOBAL_RECENT_LIMIT];
	struct esbv_packet scratch_vid_batch[MAX_PKT_BATCH_PER_TICK];
	struct esbv_packet scratch_all_batch[MAX_PKT_BATCH_PER_TICK];

	/* Non-blocking per-client PCM audio rings (protected by audio_mu; always whole int16_t samples) */
	pthread_mutex_t audio_mu;
	int audio_active[HTTP_MAX_CLIENTS];
	char audio_dev_id[HTTP_MAX_CLIENTS][24];
	uint8_t *audio_buf[HTTP_MAX_CLIENTS];
	size_t audio_len[HTTP_MAX_CLIENTS];

	struct http_client cli[HTTP_MAX_CLIENTS];
	uint64_t last_pkt_flush_ms;
	uint64_t last_snap_push_ms;
};

static void set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void on_video_frame_notify(void *ctx, const char *device_id, uint64_t seq)
{
	(void)device_id;
	(void)seq;
	struct esbv_server *s = ctx;

	esbv_server_wake(s);
}

static void on_video_audio_pcm(void *ctx, const char *device_id,
			       const int16_t *pcm, size_t n_samples)
{
	struct esbv_server *s = ctx;

	if (!s || !device_id || !pcm || n_samples == 0)
		return;
	const uint8_t *src = (const uint8_t *)pcm;
	size_t bytes = n_samples * sizeof(int16_t);

	if (bytes > HTTP_AUDIO_BUF_CAP) {
		size_t skip = (bytes - HTTP_AUDIO_BUF_CAP) & ~(size_t)1u;

		src += skip;
		bytes -= skip;
	}
	int woke = 0;

	pthread_mutex_lock(&s->audio_mu);
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		if (!s->audio_active[i] || !s->audio_buf[i])
			continue;
		if (strcmp(s->audio_dev_id[i], device_id) != 0)
			continue;
		size_t cur = s->audio_len[i];

		if (cur + bytes > HTTP_AUDIO_BUF_CAP) {
			/* audio_buf always holds whole int16_t samples: drop oldest even byte count */
			size_t need_drop = (cur + bytes) - HTTP_AUDIO_BUF_CAP;

			if (need_drop & 1u)
				need_drop++;
			if (need_drop > cur)
				need_drop = cur & ~(size_t)1u;
			if (need_drop > 0) {
				memmove(s->audio_buf[i], s->audio_buf[i] + need_drop, cur - need_drop);
				cur -= need_drop;
			}
			if (cur + bytes > HTTP_AUDIO_BUF_CAP) {
				size_t room = (HTTP_AUDIO_BUF_CAP - cur) & ~(size_t)1u;
				size_t sskip = bytes - room;

				if (room > 0) {
					memcpy(s->audio_buf[i] + cur, src + sskip, room);
					cur += room;
				}
				s->audio_len[i] = cur;
				woke = 1;
				continue;
			}
		}
		memcpy(s->audio_buf[i] + cur, src, bytes);
		s->audio_len[i] = cur + bytes;
		woke = 1;
	}
	pthread_mutex_unlock(&s->audio_mu);

	if (woke)
		esbv_server_wake(s);
}

void esbv_server_wake(struct esbv_server *s)
{
	if (!s || s->wake_pipe[1] < 0)
		return;
	char b = 1;

	(void)!write(s->wake_pipe[1], &b, 1);
}

static int parse_listen_addr(const char *addr, char *ip_out, size_t ip_cap, int *port_out)
{
	if (!addr || !addr[0]) {
		snprintf(ip_out, ip_cap, "0.0.0.0");
		*port_out = 8080;
		return 0;
	}
	const char *colon = strrchr(addr, ':');

	if (!colon)
		return -1;
	size_t hlen = (size_t)(colon - addr);

	if (hlen == 0) {
		snprintf(ip_out, ip_cap, "0.0.0.0");
	} else {
		if (hlen >= ip_cap)
			hlen = ip_cap - 1;
		memcpy(ip_out, addr, hlen);
		ip_out[hlen] = '\0';
		if (strcmp(ip_out, "localhost") == 0)
			snprintf(ip_out, ip_cap, "127.0.0.1");
	}
	char *end = NULL;
	long port = strtol(colon + 1, &end, 10);

	if (!end || *end != '\0' || port < 0 || port > 65535)
		return -1;
	*port_out = (int)port;
	return 0;
}

static void close_client(struct esbv_server *s, int idx)
{
	struct http_client *c = &s->cli[idx];

	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	if (c->kind == CLI_SSE) {
		pthread_mutex_lock(&s->mu);
		if (s->sse_client_count > 0)
			s->sse_client_count--;
		pthread_mutex_unlock(&s->mu);
	} else if (c->kind == CLI_MJPEG && c->mjpg_dev_id[0]) {
		esbv_video_mgr_sub_del(s->video_mgr, c->mjpg_dev_id);
	} else if (c->kind == CLI_AUDIO) {
		char adev[24] = "";

		pthread_mutex_lock(&s->audio_mu);
		if (s->audio_active[idx]) {
			snprintf(adev, sizeof(adev), "%s", s->audio_dev_id[idx]);
			s->audio_active[idx] = 0;
			s->audio_dev_id[idx][0] = '\0';
			free(s->audio_buf[idx]);
			s->audio_buf[idx] = NULL;
			s->audio_len[idx] = 0;
		}
		pthread_mutex_unlock(&s->audio_mu);
		if (adev[0])
			esbv_video_mgr_audio_sub_del(s->video_mgr, adev);
	}
	free(c->out_buf);
	free(c->sse_buf);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

struct esbv_server *esbv_server_new(struct esbv_tracker *tracker,
				    struct esbv_source *source,
				    const char *listen_addr,
				    const char *web_dir)
{
	struct esbv_server *s = calloc(1, sizeof(*s));

	if (!s)
		return NULL;
	s->tracker = tracker;
	s->source = source;
	s->started_at_ms = esbv_now_utc_ms();
	s->listen_fd = -1;
	s->wake_pipe[0] = s->wake_pipe[1] = -1;
	if (web_dir && web_dir[0])
		snprintf(s->web_dir, sizeof(s->web_dir), "%s", web_dir);
	pthread_mutex_init(&s->mu, NULL);
	pthread_mutex_init(&s->audio_mu, NULL);
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++)
		s->cli[i].fd = -1;

	s->video_mgr = esbv_video_mgr_new(esbv_video_default_params(),
					  on_video_frame_notify, s);
	if (!s->video_mgr)
		goto fail;
	esbv_video_mgr_set_audio_cb(s->video_mgr, on_video_audio_pcm, s);

	if (pipe(s->wake_pipe) == 0) {
		set_nonblock(s->wake_pipe[0]);
		set_nonblock(s->wake_pipe[1]);
	}

	char ip[64] = "0.0.0.0";
	int port = 8080;

	if (parse_listen_addr(listen_addr, ip, sizeof(ip), &port) != 0)
		goto fail;

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		goto fail;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	set_nonblock(fd);

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (!ip[0] || strcmp(ip, "0.0.0.0") == 0) {
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	} else if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
		close(fd);
		goto fail;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 16) < 0) {
		close(fd);
		goto fail;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0)
		s->bound_port = ntohs(sa.sin_port);
	else
		s->bound_port = port;
	s->listen_fd = fd;
	uint64_t now = esbv_mono_ms();

	s->last_pkt_flush_ms = now;
	s->last_snap_push_ms = now;
	return s;

fail:
	esbv_server_free(s);
	return NULL;
}

void esbv_server_free(struct esbv_server *s)
{
	if (!s)
		return;
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++)
		close_client(s, i);
	if (s->listen_fd >= 0)
		close(s->listen_fd);
	if (s->wake_pipe[0] >= 0)
		close(s->wake_pipe[0]);
	if (s->wake_pipe[1] >= 0)
		close(s->wake_pipe[1]);
	esbv_video_mgr_free(s->video_mgr);
	pthread_mutex_destroy(&s->audio_mu);
	pthread_mutex_destroy(&s->mu);
	free(s);
}

int esbv_server_bound_port(const struct esbv_server *s)
{
	return s ? s->bound_port : 0;
}

void esbv_server_handle_packet(struct esbv_server *s, struct esbv_packet *pkt)
{
	if (!s || !pkt)
		return;
	int is_video = esbv_tracker_ingest(s->tracker, pkt);

	if (is_video)
		esbv_video_mgr_ingest(s->video_mgr, pkt);

	pthread_mutex_lock(&s->mu);
	int has_sse = (s->sse_client_count > 0);

	pkt_ring_push(&s->recent_all, pkt);
	if (has_sse && s->pending_all_count < MAX_PKT_BATCH_PER_TICK)
		s->pending_all[s->pending_all_count++] = *pkt;
	if (is_video) {
		pkt_ring_push(&s->recent_vid, pkt);
		if (has_sse && s->pending_vid_count < MAX_PKT_BATCH_PER_TICK)
			s->pending_vid[s->pending_vid_count++] = *pkt;
	}
	pthread_mutex_unlock(&s->mu);
}

void esbv_server_unit_status(struct esbv_server *s, struct esbv_unit_status *out)
{
	memset(out, 0, sizeof(*out));
	if (!s)
		return;
	struct esbv_source_status src;

	esbv_source_status(s->source, &src);
	struct esbv_stats_snapshot stats;

	esbv_tracker_stats_only(s->tracker, &stats);

	int vcnt = 0;
	struct esbv_video_stats *vstats = esbv_video_mgr_stats(s->video_mgr, &vcnt);
	uint64_t total_frames = 0;
	double total_fps = 0.0;

	for (int i = 0; i < vcnt; i++) {
		total_frames += vstats[i].frames_decoded;
		total_fps += vstats[i].fps;
	}
	free(vstats);

	if (src.connected) {
		snprintf(out->state, sizeof(out->state), "running");
	} else {
		snprintf(out->state, sizeof(out->state), "waiting");
		snprintf(out->error, sizeof(out->error), "%s", src.last_error);
	}
	snprintf(out->source, sizeof(out->source), "%s", src.address);
	snprintf(out->source_mode, sizeof(out->source_mode), "%s", src.mode);
	out->source_connected = src.connected;
	out->video_tx_devices = stats.video_tx_devices;
	out->matched_packets = stats.matched_packets;
	out->filtered_packets = stats.filtered_packets;
	out->frames_decoded = total_frames;
	out->fps = (double)((int)(total_fps * 10.0)) / 10.0;
}

void esbv_unit_status_to_json(struct esbv_sbuf *b, const struct esbv_unit_status *us)
{
	esbv_sbuf_puts(b, "{\"state\":");
	esbv_sbuf_json_str(b, us->state);
	esbv_sbuf_puts(b, ",\"source\":");
	esbv_sbuf_json_str(b, us->source);
	esbv_sbuf_puts(b, ",\"source_mode\":");
	esbv_sbuf_json_str(b, us->source_mode);
	esbv_sbuf_printf(b, ",\"source_connected\":%s", us->source_connected ? "true" : "false");
	if (us->error[0]) {
		esbv_sbuf_puts(b, ",\"error\":");
		esbv_sbuf_json_str(b, us->error);
	}
	esbv_sbuf_printf(b,
			 ",\"video_tx_devices\":%d,\"matched_packets\":%llu,"
			 "\"filtered_packets\":%llu,\"frames_decoded\":%llu,\"fps\":%.1f}",
			 us->video_tx_devices,
			 (unsigned long long)us->matched_packets,
			 (unsigned long long)us->filtered_packets,
			 (unsigned long long)us->frames_decoded, us->fps);
}

/* ---- Snapshot & Packet JSON builders ---- */

static void build_snapshot_json(struct esbv_server *s, int include_all, struct esbv_sbuf *b)
{
	struct esbv_source_status src;

	esbv_source_status(s->source, &src);
	struct esbv_stats_snapshot stats;
	int dev_cnt = 0;
	struct esbv_device_summary *devs = esbv_tracker_snapshot(s->tracker, include_all,
								 &stats, &dev_cnt);
	int vcnt = 0;
	struct esbv_video_stats *vstats = esbv_video_mgr_stats(s->video_mgr, &vcnt);

	int64_t now_ms = esbv_now_utc_ms();
	int64_t uptime_s = (now_ms - s->started_at_ms) / 1000;

	if (uptime_s < 0)
		uptime_s = 0;
	char iso[32];

	esbv_format_iso8601_ms(now_ms, iso, sizeof(iso));

	esbv_sbuf_printf(b, "{\"server_time\":\"%s\",\"uptime_sec\":%lld,\"source\":",
			 iso, (long long)uptime_s);
	esbv_source_status_to_json(b, &src);
	esbv_sbuf_puts(b, ",\"stats\":");
	esbv_stats_to_json(b, &stats);
	esbv_sbuf_puts(b, ",\"devices\":[");
	for (int i = 0; i < dev_cnt; i++) {
		if (i)
			esbv_sbuf_putc(b, ',');
		esbv_device_summary_to_json(b, &devs[i]);
	}
	esbv_sbuf_puts(b, "],\"video\":{");
	for (int i = 0; i < vcnt; i++) {
		if (i)
			esbv_sbuf_putc(b, ',');
		esbv_sbuf_json_str(b, vstats[i].device_id);
		esbv_sbuf_putc(b, ':');
		esbv_video_stats_to_json(b, &vstats[i]);
	}
	esbv_sbuf_puts(b, "}}");

	free(devs);
	free(vstats);
}

static void packets_array_to_json(const struct esbv_packet *pkts, int count, struct esbv_sbuf *b)
{
	esbv_sbuf_putc(b, '[');
	for (int i = 0; i < count; i++) {
		if (i)
			esbv_sbuf_putc(b, ',');
		esbv_packet_to_json(b, &pkts[i]);
	}
	esbv_sbuf_putc(b, ']');
}

/* ---- Query string helpers ---- */

static int hex_val(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static void url_decode(const char *src, size_t slen, char *dst, size_t dcap)
{
	size_t o = 0;

	for (size_t i = 0; i < slen && o + 1 < dcap; i++) {
		if (src[i] == '%' && i + 2 < slen) {
			int hi = hex_val(src[i + 1]);
			int lo = hex_val(src[i + 2]);

			if (hi >= 0 && lo >= 0) {
				dst[o++] = (char)((hi << 4) | lo);
				i += 2;
				continue;
			}
		} else if (src[i] == '+') {
			dst[o++] = ' ';
			continue;
		}
		dst[o++] = src[i];
	}
	dst[o] = '\0';
}

static int query_get(const char *query, const char *key, char *out, size_t cap)
{
	if (!query || !key || !out || cap == 0)
		return 0;
	size_t klen = strlen(key);
	const char *p = query;

	while (*p) {
		const char *amp = strchr(p, '&');
		size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
		const char *eq = memchr(p, '=', seg_len);

		if (eq && (size_t)(eq - p) == klen && memcmp(p, key, klen) == 0) {
			url_decode(eq + 1, seg_len - klen - 1, out, cap);
			return 1;
		}
		if (!amp)
			break;
		p = amp + 1;
	}
	out[0] = '\0';
	return 0;
}

static int query_bool(const char *query, const char *key)
{
	char val[16];

	if (!query_get(query, key, val, sizeof(val)))
		return 0;
	return !strcasecmp(val, "1") || !strcasecmp(val, "true") || !strcasecmp(val, "yes");
}

static int parse_video_params_query(const char *query, struct esbv_video_params *out)
{
	char ws[16], hs[16], dris[16], qs[16];
	int has_w = query_get(query, "w", ws, sizeof(ws)) && ws[0];
	int has_h = query_get(query, "h", hs, sizeof(hs)) && hs[0];
	int has_dri = query_get(query, "dri", dris, sizeof(dris)) && dris[0];
	int has_q = query_get(query, "q", qs, sizeof(qs)) && qs[0];

	if (!has_w && !has_h && !has_dri && !has_q)
		return 0;

	struct esbv_video_params p = esbv_video_default_params();

	if (has_w) {
		int v = atoi(ws);

		if (v > 0)
			p.width = v;
	}
	if (has_h) {
		int v = atoi(hs);

		if (v > 0)
			p.height = v;
	}
	if (has_dri) {
		int v = atoi(dris);

		if (v > 0)
			p.dri = v;
	} else if (has_w) {
		p.dri = p.width / 16;
	}
	if (has_q) {
		int v = atoi(qs);

		if (v > 0)
			p.quality = v;
	}
	*out = esbv_video_params_normalize(p);
	return 1;
}

/* ---- HTTP response & SSE helpers ---- */

static int queue_resp(struct http_client *c, int code, const char *status,
		      const char *ctype, const void *body, size_t body_len)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "Access-Control-Allow-Origin: *\r\n"
			    "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
			    "Access-Control-Allow-Headers: Content-Type\r\n"
			    "Connection: close\r\n\r\n",
			    code, status, ctype, body_len);
	if (hlen < 0 || (size_t)hlen >= sizeof(hdr))
		return 0;
	if (body_len > SIZE_MAX - (size_t)hlen)
		return 0;
	uint8_t *buf = malloc((size_t)hlen + body_len);

	if (!buf)
		return 0;
	memcpy(buf, hdr, (size_t)hlen);
	if (body_len && body)
		memcpy(buf + hlen, body, body_len);
	free(c->out_buf);
	c->out_buf = buf;
	c->out_len = (size_t)hlen + body_len;
	c->out_sent = 0;
	return 1;
}

static void reply_or_close(struct esbv_server *s, int idx, int code, const char *status,
			   const char *ctype, const void *body, size_t body_len)
{
	if (!queue_resp(&s->cli[idx], code, status, ctype, body, body_len))
		close_client(s, idx);
}

static void reply_sbuf_or_close(struct esbv_server *s, int idx, const struct esbv_sbuf *b)
{
	if (!b || b->oom || !b->data) {
		reply_or_close(s, idx, 500, "Internal Server Error",
			       "application/json; charset=utf-8",
			       "{\"error\":\"out of memory\"}\n", 26);
		return;
	}
	reply_or_close(s, idx, 200, "OK", "application/json; charset=utf-8", b->data, b->len);
}

static void sse_append(struct http_client *c, const char *data, size_t len, uint64_t now)
{
	if (!c->sse_buf || !len || len > HTTP_SSE_BUF_CAP)
		return;
	if (c->sse_len + len > HTTP_SSE_BUF_CAP)
		return;
	if (c->sse_len == 0)
		c->last_activity_ms = now;
	memcpy(c->sse_buf + c->sse_len, data, len);
	c->sse_len += len;
	c->last_tx_ms = now;
}

static void sse_send_event(struct http_client *c, const char *ev_name,
			   const char *json, size_t json_len, uint64_t now)
{
	char prefix[64];
	int plen = snprintf(prefix, sizeof(prefix), "event: %s\ndata: ", ev_name);

	if (plen <= 0)
		return;
	size_t total = (size_t)plen + json_len + 2;

	if (!c->sse_buf || total > HTTP_SSE_BUF_CAP || c->sse_len + total > HTTP_SSE_BUF_CAP)
		return;
	if (c->sse_len == 0)
		c->last_activity_ms = now;
	memcpy(c->sse_buf + c->sse_len, prefix, (size_t)plen);
	c->sse_len += (size_t)plen;
	memcpy(c->sse_buf + c->sse_len, json, json_len);
	c->sse_len += json_len;
	c->sse_buf[c->sse_len++] = '\n';
	c->sse_buf[c->sse_len++] = '\n';
	c->last_tx_ms = now;
}

static int queue_mjpg_frame(struct http_client *c, const uint8_t *jpg, size_t jpg_len,
			    const char *extra_prefix)
{
	size_t pfx_len = extra_prefix ? strlen(extra_prefix) : 0;
	char part[128];
	int part_len = snprintf(part, sizeof(part),
				"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %zu\r\n\r\n",
				jpg_len);
	if (part_len < 0 || (size_t)part_len >= sizeof(part))
		return 0;
	size_t total = pfx_len + (size_t)part_len + jpg_len + 2;
	uint8_t *buf = malloc(total);

	if (!buf)
		return 0;
	size_t pos = 0;

	if (pfx_len) {
		memcpy(buf + pos, extra_prefix, pfx_len);
		pos += pfx_len;
	}
	memcpy(buf + pos, part, (size_t)part_len);
	pos += (size_t)part_len;
	memcpy(buf + pos, jpg, jpg_len);
	pos += jpg_len;
	buf[pos++] = '\r';
	buf[pos++] = '\n';

	free(c->out_buf);
	c->out_buf = buf;
	c->out_len = pos;
	c->out_sent = 0;
	return 1;
}

static void broadcast_snapshots(struct esbv_server *s, uint64_t now)
{
	int need_vid = 0, need_all = 0;

	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		if (s->cli[i].fd >= 0 && s->cli[i].kind == CLI_SSE) {
			if (s->cli[i].include_all)
				need_all = 1;
			else
				need_vid = 1;
		}
	}
	if (!need_vid && !need_all)
		return;

	struct esbv_sbuf vid_b = { 0 }, all_b = { 0 };

	if (need_vid) {
		esbv_sbuf_init(&vid_b, 4096);
		build_snapshot_json(s, 0, &vid_b);
	}
	if (need_all) {
		esbv_sbuf_init(&all_b, 4096);
		build_snapshot_json(s, 1, &all_b);
	}
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		struct http_client *c = &s->cli[i];

		if (c->fd < 0 || c->kind != CLI_SSE)
			continue;
		const struct esbv_sbuf *src = c->include_all ? &all_b : &vid_b;

		if (src->data && src->len > 0 && !src->oom)
			sse_send_event(c, "snapshot", src->data, src->len, now);
	}
	esbv_sbuf_free(&vid_b);
	esbv_sbuf_free(&all_b);
}

static void flush_packets_sse(struct esbv_server *s, uint64_t now)
{
	int vid_n = 0, all_n = 0;

	pthread_mutex_lock(&s->mu);
	if (s->sse_client_count == 0) {
		s->pending_vid_count = 0;
		s->pending_all_count = 0;
		pthread_mutex_unlock(&s->mu);
		return;
	}
	vid_n = s->pending_vid_count;
	all_n = s->pending_all_count;
	if (vid_n > 0)
		memcpy(s->scratch_vid_batch, s->pending_vid,
		       (size_t)vid_n * sizeof(s->scratch_vid_batch[0]));
	if (all_n > 0)
		memcpy(s->scratch_all_batch, s->pending_all,
		       (size_t)all_n * sizeof(s->scratch_all_batch[0]));
	s->pending_vid_count = 0;
	s->pending_all_count = 0;
	pthread_mutex_unlock(&s->mu);

	int need_vid = 0, need_all = 0;

	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		if (s->cli[i].fd >= 0 && s->cli[i].kind == CLI_SSE) {
			if (s->cli[i].include_all)
				need_all = 1;
			else
				need_vid = 1;
		}
	}
	if ((!need_vid || vid_n == 0) && (!need_all || all_n == 0))
		return;

	struct esbv_sbuf vid_b = { 0 }, all_b = { 0 };

	if (need_vid && vid_n > 0) {
		esbv_sbuf_init(&vid_b, 4096);
		packets_array_to_json(s->scratch_vid_batch, vid_n, &vid_b);
	}
	if (need_all && all_n > 0) {
		esbv_sbuf_init(&all_b, 4096);
		packets_array_to_json(s->scratch_all_batch, all_n, &all_b);
	}
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		struct http_client *c = &s->cli[i];

		if (c->fd < 0 || c->kind != CLI_SSE)
			continue;
		const struct esbv_sbuf *src = c->include_all ? &all_b : &vid_b;

		if (src->data && src->len > 0 && !src->oom)
			sse_send_event(c, "packets", src->data, src->len, now);
	}
	esbv_sbuf_free(&vid_b);
	esbv_sbuf_free(&all_b);
}

static const char *content_type_for_path(const char *path)
{
	const char *dot = strrchr(path, '.');

	if (!dot)
		return "application/octet-stream";
	if (!strcmp(dot, ".html") || !strcmp(dot, ".htm"))
		return "text/html; charset=utf-8";
	if (!strcmp(dot, ".js"))
		return "application/javascript; charset=utf-8";
	if (!strcmp(dot, ".css"))
		return "text/css; charset=utf-8";
	if (!strcmp(dot, ".json"))
		return "application/json; charset=utf-8";
	if (!strcmp(dot, ".svg"))
		return "image/svg+xml";
	if (!strcmp(dot, ".png"))
		return "image/png";
	if (!strcmp(dot, ".ico"))
		return "image/x-icon";
	return "application/octet-stream";
}

static int path_within_dir(const char *base_real, const char *candidate)
{
	char target_real[PATH_MAX];

	if (!realpath(candidate, target_real))
		return 0;
	size_t blen = strlen(base_real);

	if (strncmp(target_real, base_real, blen) != 0)
		return 0;
	return target_real[blen] == '/' || target_real[blen] == '\0';
}

static int serve_disk_file(struct http_client *c, const char *web_dir, const char *req_path)
{
	const char *rel = req_path;

	while (*rel == '/')
		rel++;
	if (!*rel)
		rel = "index.html";
	if (strstr(rel, "..") || strchr(rel, '\\'))
		return 0;

	char base_real[PATH_MAX];

	if (!realpath(web_dir, base_real))
		return 0;

	char full[PATH_MAX];
	int n = snprintf(full, sizeof(full), "%s/%s", base_real, rel);

	if (n <= 0 || (size_t)n >= sizeof(full))
		return 0;
	struct stat st;

	if (!path_within_dir(base_real, full) || stat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
		n = snprintf(full, sizeof(full), "%s/index.html", base_real);
		if (n <= 0 || (size_t)n >= sizeof(full) ||
		    !path_within_dir(base_real, full) ||
		    stat(full, &st) != 0 || !S_ISREG(st.st_mode))
			return 0;
		rel = "index.html";
	}
	if (st.st_size < 0 || st.st_size > (off_t)(4 * 1024 * 1024))
		return 0;
	FILE *fp = fopen(full, "rb");

	if (!fp)
		return 0;
	size_t sz = (size_t)st.st_size;
	uint8_t *buf = malloc(sz ? sz : 1);

	if (!buf) {
		fclose(fp);
		return 0;
	}
	size_t rd = sz ? fread(buf, 1, sz, fp) : 0;

	fclose(fp);
	int ok = queue_resp(c, 200, "OK", content_type_for_path(rel), buf, rd);

	free(buf);
	return ok;
}

static void handle_request(struct esbv_server *s, int idx)
{
	struct http_client *c = &s->cli[idx];
	char method[16] = "", path[256] = "";

	if (sscanf(c->req, "%15s %255s", method, path) != 2) {
		reply_or_close(s, idx, 400, "Bad Request", "text/plain", "bad request\n", 12);
		return;
	}
	char *qmark = strchr(path, '?');
	const char *query = "";

	if (qmark) {
		*qmark = '\0';
		query = qmark + 1;
	}

	if (strcmp(method, "OPTIONS") == 0) {
		reply_or_close(s, idx, 204, "No Content", "text/plain", "", 0);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/health") == 0) {
		struct esbv_source_status st;

		esbv_source_status(s->source, &st);
		struct esbv_sbuf b;

		esbv_sbuf_init(&b, 256);
		esbv_sbuf_puts(&b, "{\"ok\":true,\"source\":");
		esbv_source_status_to_json(&b, &st);
		esbv_sbuf_puts(&b, "}\n");
		reply_sbuf_or_close(s, idx, &b);
		esbv_sbuf_free(&b);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/snapshot") == 0) {
		int include_all = query_bool(query, "all");
		struct esbv_sbuf b;

		esbv_sbuf_init(&b, 4096);
		build_snapshot_json(s, include_all, &b);
		esbv_sbuf_putc(&b, '\n');
		reply_sbuf_or_close(s, idx, &b);
		esbv_sbuf_free(&b);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/devices") == 0) {
		int include_all = query_bool(query, "all");
		int cnt = 0;
		struct esbv_device_summary *devs = esbv_tracker_snapshot(s->tracker, include_all,
									 NULL, &cnt);
		struct esbv_sbuf b;

		esbv_sbuf_init(&b, 2048);
		esbv_sbuf_putc(&b, '[');
		for (int i = 0; i < cnt; i++) {
			if (i)
				esbv_sbuf_putc(&b, ',');
			esbv_device_summary_to_json(&b, &devs[i]);
		}
		esbv_sbuf_puts(&b, "]\n");
		free(devs);
		reply_sbuf_or_close(s, idx, &b);
		esbv_sbuf_free(&b);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/packets") == 0) {
		char dev_id[64] = "";
		char lim_s[16] = "";
		int has_dev = query_get(query, "device_id", dev_id, sizeof(dev_id)) && dev_id[0];
		int include_all = query_bool(query, "all");
		int limit = 100;

		if (query_get(query, "limit", lim_s, sizeof(lim_s)) && lim_s[0]) {
			int v = atoi(lim_s);

			if (v > 0 && v <= 500)
				limit = v;
		}

		struct esbv_sbuf b;

		esbv_sbuf_init(&b, 4096);
		if (has_dev) {
			int cnt = 0;
			struct esbv_packet *pkts = esbv_tracker_device_packets(s->tracker, dev_id,
									       limit, &cnt);
			packets_array_to_json(pkts, cnt, &b);
			free(pkts);
		} else {
			int n = 0;

			pthread_mutex_lock(&s->mu);
			const struct pkt_ring *r = include_all ? &s->recent_all : &s->recent_vid;

			n = r->count < limit ? r->count : limit;
			for (int i = 0; i < n; i++) {
				int ridx = (r->head - 1 - i + GLOBAL_RECENT_LIMIT) %
					   GLOBAL_RECENT_LIMIT;
				s->scratch_recent[i] = r->buf[ridx];
			}
			pthread_mutex_unlock(&s->mu);
			packets_array_to_json(s->scratch_recent, n, &b);
		}
		esbv_sbuf_putc(&b, '\n');
		reply_sbuf_or_close(s, idx, &b);
		esbv_sbuf_free(&b);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/stream") == 0) {
		static const char sse_hdr[] =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: text/event-stream\r\n"
			"Cache-Control: no-cache\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Connection: keep-alive\r\n"
			"X-Accel-Buffering: no\r\n\r\n";
		char *buf = malloc(HTTP_SSE_BUF_CAP);

		if (!buf) {
			close_client(s, idx);
			return;
		}
		int include_all = query_bool(query, "all");
		uint64_t now = esbv_mono_ms();

		c->sse_buf = buf;
		c->sse_len = 0;
		c->kind = CLI_SSE;
		c->include_all = include_all;
		c->last_tx_ms = now;
		c->last_activity_ms = now;
		pthread_mutex_lock(&s->mu);
		s->sse_client_count++;
		pthread_mutex_unlock(&s->mu);

		sse_append(c, sse_hdr, sizeof(sse_hdr) - 1, now);

		/* Immediate initial snapshot */
		struct esbv_sbuf snap;

		esbv_sbuf_init(&snap, 4096);
		build_snapshot_json(s, include_all, &snap);
		if (snap.data && snap.len > 0 && !snap.oom)
			sse_send_event(c, "snapshot", snap.data, snap.len, now);
		esbv_sbuf_free(&snap);

		/* Immediate chronological backlog */
		int bcnt = 0;

		pthread_mutex_lock(&s->mu);
		const struct pkt_ring *r = include_all ? &s->recent_all : &s->recent_vid;

		bcnt = r->count;
		int start = (r->head - r->count + GLOBAL_RECENT_LIMIT) % GLOBAL_RECENT_LIMIT;

		for (int i = 0; i < bcnt; i++)
			s->scratch_recent[i] = r->buf[(start + i) % GLOBAL_RECENT_LIMIT];
		pthread_mutex_unlock(&s->mu);

		if (bcnt > 0) {
			struct esbv_sbuf pb;

			esbv_sbuf_init(&pb, 8192);
			packets_array_to_json(s->scratch_recent, bcnt, &pb);
			if (pb.data && pb.len > 0 && !pb.oom)
				sse_send_event(c, "packets", pb.data, pb.len, now);
			esbv_sbuf_free(&pb);
		}
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/video/frame.jpg") == 0) {
		char dev_id[64] = "";

		if (!query_get(query, "device_id", dev_id, sizeof(dev_id)) || !dev_id[0]) {
			reply_or_close(s, idx, 400, "Bad Request", "text/plain",
				       "missing device_id\n", 18);
			return;
		}
		if (!esbv_video_mgr_has_stream(s->video_mgr, dev_id)) {
			reply_or_close(s, idx, 404, "Not Found", "text/plain",
				       "no video stream for device\n", 27);
			return;
		}
		struct esbv_video_params vp;
		int has_custom = parse_video_params_query(query, &vp);
		uint8_t *jpg = NULL;
		size_t jpg_len = 0;

		if (!esbv_video_mgr_latest_frame(s->video_mgr, dev_id, 0,
						 has_custom ? &vp : NULL,
						 &jpg, &jpg_len, NULL) || !jpg || jpg_len == 0) {
			free(jpg);
			reply_or_close(s, idx, 404, "Not Found", "text/plain",
				       "no decoded frame available yet\n", 31);
			return;
		}
		reply_or_close(s, idx, 200, "OK", "image/jpeg", jpg, jpg_len);
		free(jpg);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/video/mjpg") == 0) {
		char dev_id[64] = "";

		if (!query_get(query, "device_id", dev_id, sizeof(dev_id)) || !dev_id[0]) {
			reply_or_close(s, idx, 400, "Bad Request", "text/plain",
				       "missing device_id\n", 18);
			return;
		}
		if (!esbv_video_mgr_has_stream(s->video_mgr, dev_id)) {
			reply_or_close(s, idx, 404, "Not Found", "text/plain",
				       "no video stream for device\n", 27);
			return;
		}
		static const char mjpg_hdr[] =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
			"Cache-Control: no-cache, no-store, must-revalidate\r\n"
			"Pragma: no-cache\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Connection: keep-alive\r\n"
			"X-Accel-Buffering: no\r\n\r\n";

		snprintf(c->mjpg_dev_id, sizeof(c->mjpg_dev_id), "%.23s", dev_id);
		c->mjpg_has_custom = parse_video_params_query(query, &c->mjpg_params);
		c->kind = CLI_MJPEG;
		c->mjpg_last_seq = 0;
		c->last_activity_ms = esbv_mono_ms();

		esbv_video_mgr_sub_add(s->video_mgr, c->mjpg_dev_id);

		uint8_t *jpg = NULL;
		size_t jpg_len = 0;
		uint64_t seq = 0;

		if (esbv_video_mgr_latest_frame(s->video_mgr, c->mjpg_dev_id, 1,
						c->mjpg_has_custom ? &c->mjpg_params : NULL,
						&jpg, &jpg_len, &seq) && jpg && jpg_len > 0) {
			int ok = queue_mjpg_frame(c, jpg, jpg_len, mjpg_hdr);

			free(jpg);
			if (!ok) {
				close_client(s, idx);
				return;
			}
			c->mjpg_last_seq = seq;
		} else {
			free(jpg);
			size_t hlen = sizeof(mjpg_hdr) - 1;
			uint8_t *buf = malloc(hlen);

			if (!buf) {
				close_client(s, idx);
				return;
			}
			memcpy(buf, mjpg_hdr, hlen);
			free(c->out_buf);
			c->out_buf = buf;
			c->out_len = hlen;
			c->out_sent = 0;
		}
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/audio/pcm") == 0) {
		char dev_id[64] = "";

		if (!query_get(query, "device_id", dev_id, sizeof(dev_id)) || !dev_id[0]) {
			reply_or_close(s, idx, 400, "Bad Request", "text/plain",
				       "missing device_id\n", 18);
			return;
		}
		if (!esbv_video_mgr_has_stream(s->video_mgr, dev_id)) {
			reply_or_close(s, idx, 404, "Not Found", "text/plain",
				       "no video stream for device\n", 27);
			return;
		}
		static const char pcm_hdr[] =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: audio/L16; rate=8000; channels=1\r\n"
			"Cache-Control: no-cache, no-store\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Connection: close\r\n"
			"X-Accel-Buffering: no\r\n\r\n";
		uint8_t *abuf = malloc(HTTP_AUDIO_BUF_CAP);
		size_t hlen = sizeof(pcm_hdr) - 1;
		uint8_t *hbuf = malloc(hlen);

		if (!abuf || !hbuf) {
			free(abuf);
			free(hbuf);
			close_client(s, idx);
			return;
		}
		memcpy(hbuf, pcm_hdr, hlen);
		free(c->out_buf);
		c->out_buf = hbuf;
		c->out_len = hlen;
		c->out_sent = 0;
		c->kind = CLI_AUDIO;
		c->last_activity_ms = esbv_mono_ms();

		pthread_mutex_lock(&s->audio_mu);
		snprintf(s->audio_dev_id[idx], sizeof(s->audio_dev_id[idx]), "%.23s", dev_id);
		s->audio_buf[idx] = abuf;
		s->audio_len[idx] = 0;
		s->audio_active[idx] = 1;
		pthread_mutex_unlock(&s->audio_mu);

		if (!esbv_video_mgr_audio_sub_add(s->video_mgr, s->audio_dev_id[idx])) {
			/* Stream disappeared concurrently; clean up without leaking intent */
			pthread_mutex_lock(&s->audio_mu);
			s->audio_active[idx] = 0;
			s->audio_dev_id[idx][0] = '\0';
			free(s->audio_buf[idx]);
			s->audio_buf[idx] = NULL;
			s->audio_len[idx] = 0;
			pthread_mutex_unlock(&s->audio_mu);
			c->kind = CLI_HTTP;
			reply_or_close(s, idx, 404, "Not Found", "text/plain",
				       "no video stream for device\n", 27);
		}
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/reset") == 0) {
		esbv_tracker_reset(s->tracker);
		esbv_video_mgr_reset(s->video_mgr);
		pthread_mutex_lock(&s->mu);
		pkt_ring_reset(&s->recent_vid);
		pkt_ring_reset(&s->recent_all);
		s->pending_vid_count = 0;
		s->pending_all_count = 0;
		pthread_mutex_unlock(&s->mu);
		for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
			if (s->cli[i].fd >= 0 && s->cli[i].kind == CLI_MJPEG)
				s->cli[i].mjpg_last_seq = 0;
		}
		broadcast_snapshots(s, esbv_mono_ms());
		reply_or_close(s, idx, 200, "OK", "application/json; charset=utf-8",
			       "{\"reset\":true}\n", 15);
		return;
	}

	if (strcmp(method, "GET") == 0 && strncmp(path, "/api/", 5) != 0) {
		if (s->web_dir[0] && serve_disk_file(c, s->web_dir, path))
			return;
		reply_or_close(s, idx, 200, "OK", "text/html; charset=utf-8",
			       esbv_web_index_html, esbv_web_index_html_len);
		return;
	}

	reply_or_close(s, idx, 404, "Not Found", "application/json; charset=utf-8",
		       "{\"error\":\"not found\"}\n", 22);
}

/* Parse Content-Length anchored to header line boundaries. Returns 0 if absent/valid, -1 if malformed/duplicate. */
static int parse_content_length(const char *req, const char *hdr_end, size_t *out)
{
	*out = 0;
	int seen = 0;
	const char *line = strstr(req, "\r\n");

	while (line && line < hdr_end) {
		line += 2;
		if (line >= hdr_end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		if ((size_t)(eol - line) >= 15 && strncasecmp(line, "Content-Length:", 15) == 0) {
			if (seen)
				return -1;
			const char *v = line + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= eol || !isdigit((unsigned char)*v))
				return -1;
			size_t val = 0;

			while (v < eol && isdigit((unsigned char)*v)) {
				if (val <= HTTP_REQ_MAX)
					val = val * 10u + (size_t)(*v - '0');
				v++;
			}
			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v != eol)
				return -1;
			*out = val;
			seen = 1;
		}
		line = eol;
	}
	return 0;
}

static void pump_mjpeg_clients(struct esbv_server *s, uint64_t now)
{
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		struct http_client *c = &s->cli[i];

		if (c->fd < 0 || c->kind != CLI_MJPEG)
			continue;
		if (c->out_sent < c->out_len)
			continue;
		uint64_t cur_seq = esbv_video_mgr_latest_seq(s->video_mgr, c->mjpg_dev_id);

		if (cur_seq == 0 || cur_seq <= c->mjpg_last_seq)
			continue;
		uint8_t *jpg = NULL;
		size_t jpg_len = 0;
		uint64_t seq = 0;

		if (esbv_video_mgr_latest_frame(s->video_mgr, c->mjpg_dev_id, 0,
						c->mjpg_has_custom ? &c->mjpg_params : NULL,
						&jpg, &jpg_len, &seq) && jpg && jpg_len > 0) {
			if (queue_mjpg_frame(c, jpg, jpg_len, NULL)) {
				c->mjpg_last_seq = seq;
				c->last_activity_ms = now;
			}
		}
		free(jpg);
	}
}

int esbv_server_poll(struct esbv_server *s, int timeout_ms)
{
	if (!s || s->listen_fd < 0)
		return -1;

	uint64_t now = esbv_mono_ms();

	if (now - s->last_pkt_flush_ms >= PKT_FLUSH_INTERVAL_MS) {
		flush_packets_sse(s, now);
		s->last_pkt_flush_ms = now;
	}
	if (now - s->last_snap_push_ms >= SNAP_PUSH_INTERVAL_MS) {
		broadcast_snapshots(s, now);
		s->last_snap_push_ms = now;
	}
	pump_mjpeg_clients(s, now);

	struct pollfd pfds[HTTP_MAX_CLIENTS + 2];
	int map_idx[HTTP_MAX_CLIENTS + 2];
	int nfds = 0;

	pfds[nfds].fd = s->listen_fd;
	pfds[nfds].events = POLLIN;
	map_idx[nfds++] = -1;
	if (s->wake_pipe[0] >= 0) {
		pfds[nfds].fd = s->wake_pipe[0];
		pfds[nfds].events = POLLIN;
		map_idx[nfds++] = -2;
	}

	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		struct http_client *c = &s->cli[i];

		if (c->fd < 0)
			continue;
		/* Reap idle HTTP requests (10s header/write timeout) and stalled MJPEG/SSE writers (15s) */
		if (c->kind == CLI_HTTP && now - c->last_activity_ms >= HTTP_IDLE_TIMEOUT_MS) {
			close_client(s, i);
			continue;
		}
		if (c->kind == CLI_MJPEG && now - c->last_activity_ms >= HTTP_STALL_TIMEOUT_MS &&
		    (c->out_sent < c->out_len ||
		     !esbv_video_mgr_has_stream(s->video_mgr, c->mjpg_dev_id))) {
			close_client(s, i);
			continue;
		}
		if (c->kind == CLI_AUDIO) {
			size_t alen = 0;

			pthread_mutex_lock(&s->audio_mu);
			alen = s->audio_len[i];
			pthread_mutex_unlock(&s->audio_mu);
			if ((c->out_sent < c->out_len || alen > 0) &&
			    now - c->last_activity_ms >= HTTP_STALL_TIMEOUT_MS) {
				close_client(s, i);
				continue;
			}
		}
		if (c->kind == CLI_SSE && c->sse_len > 0 &&
		    now - c->last_activity_ms >= HTTP_STALL_TIMEOUT_MS) {
			close_client(s, i);
			continue;
		}
		if (c->kind == CLI_SSE && c->sse_len == 0 && now - c->last_tx_ms >= HTTP_PING_MS)
			sse_append(c, ": ping\n\n", 8, now);
		short ev = POLLIN;

		if (c->kind == CLI_AUDIO) {
			size_t alen = 0;

			pthread_mutex_lock(&s->audio_mu);
			alen = s->audio_len[i];
			pthread_mutex_unlock(&s->audio_mu);
			if (c->out_sent < c->out_len || alen > 0)
				ev |= POLLOUT;
		} else if ((c->kind != CLI_SSE && c->out_sent < c->out_len) ||
			   (c->kind == CLI_SSE && c->sse_len > 0)) {
			ev |= POLLOUT;
		}
		pfds[nfds].fd = c->fd;
		pfds[nfds].events = ev;
		map_idx[nfds++] = i;
	}

	int rc = poll(pfds, (nfds_t)nfds, timeout_ms);

	if (rc <= 0)
		return rc;

	uint64_t ev_now = esbv_mono_ms();

	for (int k = 0; k < nfds; k++) {
		if (!pfds[k].revents)
			continue;
		int idx = map_idx[k];

		if (idx == -2) {
			char drain[64];

			while (read(s->wake_pipe[0], drain, sizeof(drain)) > 0)
				;
			continue;
		}
		if (idx == -1) {
			for (;;) {
				int cfd = accept4(s->listen_fd, NULL, NULL,
						  SOCK_NONBLOCK | SOCK_CLOEXEC);
				if (cfd < 0)
					break;
				int slot = -1;

				for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
					if (s->cli[i].fd < 0) {
						slot = i;
						break;
					}
				}
				if (slot < 0) {
					close(cfd);
					continue;
				}
				int one = 1;

				setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
				memset(&s->cli[slot], 0, sizeof(s->cli[slot]));
				s->cli[slot].fd = cfd;
				s->cli[slot].last_activity_ms = ev_now;
			}
			continue;
		}

		struct http_client *c = &s->cli[idx];

		if (c->fd < 0)
			continue;
		if (pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) {
			close_client(s, idx);
			continue;
		}
		if (pfds[k].revents & POLLIN) {
			if (c->kind != CLI_HTTP) {
				char sink[64];
				ssize_t n = recv(c->fd, sink, sizeof(sink), 0);

				if (n == 0 ||
				    (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
					close_client(s, idx);
					continue;
				}
			} else if (c->out_len == 0) {
				ssize_t n = recv(c->fd, c->req + c->req_len,
						 sizeof(c->req) - 1 - c->req_len, 0);
				if (n <= 0) {
					if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
						close_client(s, idx);
					continue;
				}
				c->last_activity_ms = ev_now;
				c->req_len += (size_t)n;
				c->req[c->req_len] = '\0';
				const char *hdr_end = strstr(c->req, "\r\n\r\n");

				if (hdr_end) {
					size_t clen = 0;
					size_t hlen = (size_t)((hdr_end + 4) - c->req);

					if (parse_content_length(c->req, hdr_end, &clen) < 0) {
						reply_or_close(s, idx, 400, "Bad Request",
							       "text/plain", "bad content-length\n", 19);
					} else if (clen > sizeof(c->req) - 1 - hlen) {
						reply_or_close(s, idx, 413, "Payload Too Large",
							       "text/plain", "too large\n", 10);
					} else if (c->req_len >= hlen + clen) {
						c->req[hlen + clen] = '\0';
						handle_request(s, idx);
						if (c->fd < 0)
							continue;
					}
				} else if (c->req_len >= sizeof(c->req) - 1) {
					reply_or_close(s, idx, 413, "Payload Too Large",
						       "text/plain", "too large\n", 10);
				}
			}
		}

		if (c->fd >= 0 && ((pfds[k].revents & POLLOUT) || c->out_len > 0 || c->sse_len > 0)) {
			if (c->kind == CLI_AUDIO) {
				/* Pop next even-aligned PCM chunk into poll-thread-owned c->out_buf
				 * whenever c->out_buf is empty, keeping audio_buf strictly sample-aligned
				 * even across odd-byte partial send() + concurrent ring overflow. */
				if (c->out_sent >= c->out_len) {
					size_t take = 0;
					uint8_t *nbuf = NULL;

					pthread_mutex_lock(&s->audio_mu);
					if (s->audio_active[idx] && s->audio_buf[idx] &&
					    s->audio_len[idx] >= 2) {
						take = s->audio_len[idx] & ~(size_t)1u;
						if (take > 4096)
							take = 4096;
						nbuf = malloc(take);
						if (nbuf) {
							memcpy(nbuf, s->audio_buf[idx], take);
							if (take < s->audio_len[idx])
								memmove(s->audio_buf[idx],
									s->audio_buf[idx] + take,
									s->audio_len[idx] - take);
							s->audio_len[idx] -= take;
						}
					}
					pthread_mutex_unlock(&s->audio_mu);
					if (nbuf) {
						free(c->out_buf);
						c->out_buf = nbuf;
						c->out_len = take;
						c->out_sent = 0;
					}
				}
				if (c->out_sent < c->out_len) {
					ssize_t n = send(c->fd, c->out_buf + c->out_sent,
							 c->out_len - c->out_sent, MSG_NOSIGNAL);
					if (n > 0) {
						c->last_activity_ms = ev_now;
						c->out_sent += (size_t)n;
						if (c->out_sent >= c->out_len) {
							free(c->out_buf);
							c->out_buf = NULL;
							c->out_len = 0;
							c->out_sent = 0;
						}
					} else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
						close_client(s, idx);
					}
				}
			} else if (c->kind == CLI_SSE && c->sse_len > 0) {
				ssize_t n = send(c->fd, c->sse_buf, c->sse_len, MSG_NOSIGNAL);

				if (n > 0) {
					c->last_activity_ms = ev_now;
					if ((size_t)n < c->sse_len)
						memmove(c->sse_buf, c->sse_buf + n,
							c->sse_len - (size_t)n);
					c->sse_len -= (size_t)n;
				} else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
					close_client(s, idx);
				}
			} else if (c->kind != CLI_SSE && c->out_sent < c->out_len) {
				ssize_t n = send(c->fd, c->out_buf + c->out_sent,
						 c->out_len - c->out_sent, MSG_NOSIGNAL);
				if (n > 0) {
					c->last_activity_ms = ev_now;
					c->out_sent += (size_t)n;
					if (c->out_sent >= c->out_len) {
						if (c->kind == CLI_HTTP) {
							close_client(s, idx);
						} else {
							free(c->out_buf);
							c->out_buf = NULL;
							c->out_len = 0;
							c->out_sent = 0;
						}
					}
				} else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
					close_client(s, idx);
				}
			}
		}
	}
	return rc;
}
