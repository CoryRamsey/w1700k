// SPDX-License-Identifier: MIT
/*
 * w1700k-ddcd: On-unit 1 GbE wideband-to-narrowband Digital Downconverter (DDC) VFO
 * and rtl_tcp-compatible IQ server (T1-07).
 *
 * Modes:
 *   1. Live radio:  --device /dev/w1700k-sdr (40/80/160 Msps via MT7996 DMA ring)
 *   2. File replay: --input-file PATH (interleaved int16 I/Q file, loops cleanly)
 *   3. Synthetic:   --synth-tone-hz HZ (deterministic CW tone generator for tests)
 */
#define _GNU_SOURCE
#include "ddc.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#define SDR_STATE_IMPLEMENTATION
#include "sdr_state.h"
#include "w1700k_sdr.h"
#include "wm/wm.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static struct ddc_app *g_app;

static void on_sig(int sig)
{
	(void)sig;
	if (g_app)
		atomic_store(&g_app->stopping, 1);
}

static void on_usr1(int sig)
{
	(void)sig;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-ddcd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void write_file_atomic(const char *path, const char *text)
{
	char tmp[PATH_MAX];

	if (!path || !path[0])
		return;
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (n <= 0 || (size_t)n >= sizeof(tmp))
		return;
	FILE *f = fopen(tmp, "w");

	if (!f)
		return;
	int err = (fputs(text, f) == EOF) || ferror(f);

	if (fclose(f) != 0 || err) {
		unlink(tmp);
		return;
	}
	(void)rename(tmp, path);
}

static void publish_unified_sdr_state(struct ddc_app *app)
{
	struct sdr_state_paths paths;
	struct sdr_live_state st;

	sdr_state_paths_resolve(&paths, app->sdr_state_file, app->sdr_lock_file);
	sdr_state_init_idle(&st);

	pthread_mutex_lock(&app->cfg_lock);
	uint64_t now = now_ms();
	uint64_t iio_tx = atomic_load_explicit(&app->iiod.bytes_tx, memory_order_relaxed);
	uint64_t iio_drops = atomic_load_explicit(&app->iiod.drops, memory_order_relaxed);
	int iio_cli = atomic_load_explicit(&app->iiod.clients_connected, memory_order_relaxed);
	int iio_stream = atomic_load_explicit(&app->iiod.streaming, memory_order_relaxed);
	uint64_t total_tx = iio_tx + app->rtltcp.bytes_tx;
	uint64_t total_drops = iio_drops + app->rtltcp.drops;
	int total_cli = (iio_cli > 0 ? iio_cli : 0) + ((app->rtltcp.client.fd >= 0) ? 1 : 0);

	for (int i = 0; i < DDC_MAX_VFOS; i++) {
		total_tx += app->vfos[i].bytes_tx;
		total_drops += app->vfos[i].drops;
		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++)
			if (app->vfos[i].clients[c].fd >= 0)
				total_cli++;
	}
	if (app->prev_stat_ms > 0 && now > app->prev_stat_ms && total_tx >= app->prev_bytes_tx) {
		uint64_t dt_ms = now - app->prev_stat_ms;
		uint64_t db = total_tx - app->prev_bytes_tx;

		app->throughput_bps = (db * 8000ull) / dt_ms;
	}
	app->prev_bytes_tx = total_tx;
	app->prev_stat_ms = now;

	snprintf(st.state, sizeof(st.state), "%.23s",
		 app->error_str[0] ? "error" : (iio_stream ? "streaming" : (app->state_str[0] ? app->state_str : "ready")));
	st.active = (strcmp(st.state, "error") != 0);
	snprintf(st.tier, sizeof(st.tier), "libiio");
	snprintf(st.daemon, sizeof(st.daemon), "w1700k-ddcd");
	st.band = app->band;
	st.rf_lo_hz = (uint64_t)llround(app->lo_hz);
	st.rf_rate_hz = (uint64_t)llround(app->fs_in);
	st.filter_mhz = app->filter_mhz;
	snprintf(st.gain_mode, sizeof(st.gain_mode), "%s", (app->lna < 0) ? "agc" : "manual");
	st.lna = app->lna;
	st.lpf = app->lpf;
	unsigned dec = app->iiod.decim ? app->iiod.decim : 1u;

	st.ddc.engaged = 1;
	st.ddc.auto_engaged = (app->iiod.sample_rate_hz <= 20000000u) ? 1 : 0;
	st.ddc.bypassed = 0;
	st.ddc.rf_lo_hz = st.rf_lo_hz;
	st.ddc.offset_hz = (int64_t)llround(app->ddc_offset_hz);
	st.ddc.center_hz = app->iiod.center_hz ? app->iiod.center_hz : (uint64_t)((int64_t)st.rf_lo_hz + st.ddc.offset_hz);
	st.ddc.out_rate_hz = app->iiod.sample_rate_hz ? (uint64_t)app->iiod.sample_rate_hz : (st.rf_rate_hz / dec);
	st.ddc.decim = dec;
	st.ddc.rf_lo_pinned = app->rf_lo_pinned;

	snprintf(st.endpoint.protocol, sizeof(st.endpoint.protocol), "iiod");
	st.endpoint.port = app->iiod.port ? app->iiod.port : app->iiod_port;
	snprintf(st.endpoint.transport, sizeof(st.endpoint.transport), "tcp");
	st.legacy_endpoints = app->legacy_endpoints;
	st.clients = total_cli;
	st.throughput_bps = app->throughput_bps;
	st.bytes_tx = total_tx;
	st.drops = total_drops;
	snprintf(st.error, sizeof(st.error), "%s", app->error_str);
	pthread_mutex_unlock(&app->cfg_lock);

	(void)sdr_state_daemon_publish(&paths, &st);
}

static void write_status_file(struct ddc_app *app)
{
	publish_unified_sdr_state(app);
	if (!app->status_file[0])
		return;
	char *buf = malloc(16384);

	if (!buf)
		return;
	if (ddc_build_status_json(app, buf, 16384) > 0)
		write_file_atomic(app->status_file, buf);
	free(buf);
}

static void set_app_error(struct ddc_app *app, const char *fmt, ...)
{
	va_list ap;

	pthread_mutex_lock(&app->cfg_lock);
	va_start(ap, fmt);
	vsnprintf(app->error_str, sizeof(app->error_str), fmt, ap);
	va_end(ap);
	snprintf(app->state_str, sizeof(app->state_str), "error");
	pthread_mutex_unlock(&app->cfg_lock);
	write_status_file(app);
}

static void read_boot_id(char *out, size_t cap)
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

static int json_top_str(const char *buf, const char *key, char *out, size_t cap)
{
	if (!buf || !key || !out || cap == 0)
		return 0;
	size_t klen = strlen(key);
	const char *p = buf;
	int depth = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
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
				return 0;
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
				a++;
				while (*a && isspace((unsigned char)*a))
					a++;
				if (*a != '"')
					return 0;
				a++;
				size_t i = 0;

				while (*a && *a != '"') {
					if (*a == '\\' && a[1])
						a++;
					if (i + 1u < cap)
						out[i++] = *a;
					a++;
				}
				if (*a != '"')
					return 0;
				out[i] = '\0';
				return 1;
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
	return 0;
}

static int json_top_i64(const char *buf, const char *key, long long *out)
{
	if (!buf || !key || !out)
		return 0;
	size_t klen = strlen(key);
	const char *p = buf;
	int depth = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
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
				return 0;
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
				a++;
				while (*a && isspace((unsigned char)*a))
					a++;
				if (*a != '-' && !isdigit((unsigned char)*a))
					return 0;
				char *end = NULL;

				errno = 0;
				long long v = strtoll(a, &end, 10);

				if (end == a || errno == ERANGE)
					return 0;
				if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
					return 0;
				*out = v;
				return 1;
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
	return 0;
}

static int state_owned_by_other(const char *state_file, const char *self_session,
				char *owner_out, size_t owner_cap)
{
	static const char *const busy_sessions[] = {
		"sniffer", "elrs", "esb", "droneid", "spectrum", "radar",
		"sdr", "tx", "ddc", "soapyremote", "fpv", "auracast", "ism", "load"
	};

	if (owner_out && owner_cap > 0)
		owner_out[0] = '\0';
	if (!state_file || !state_file[0])
		return 0;
	FILE *f = fopen(state_file, "rb");

	if (!f)
		return 0;
	char buf[2048];
	size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);

	fclose(f);
	buf[n] = '\0';

	char fboot[64] = "";

	if (json_top_str(buf, "boot_id", fboot, sizeof(fboot)) && fboot[0]) {
		char cur_boot[64];

		read_boot_id(cur_boot, sizeof(cur_boot));
		if (cur_boot[0] && strcmp(cur_boot, fboot) != 0)
			return 0;
	}

	long long fpid = 0;
	int have_pid = json_top_i64(buf, "pid", &fpid);

	if (have_pid) {
		if (fpid <= 1 || fpid > INT_MAX)
			return 0;
		if ((pid_t)fpid == getpid())
			return 0;
		if (kill((pid_t)fpid, 0) < 0 && errno == ESRCH)
			return 0;
	}

	char sess[64] = "";

	if (json_top_str(buf, "session", sess, sizeof(sess)) && sess[0]) {
		if (strcmp(sess, self_session) == 0) {
			if (have_pid) {
				if (owner_out && owner_cap > 0)
					snprintf(owner_out, owner_cap, "%s (pid %lld)", sess, fpid);
				return 1;
			}
			return 0;
		}
		for (size_t i = 0; i < sizeof(busy_sessions) / sizeof(busy_sessions[0]); i++) {
			if (strcmp(sess, busy_sessions[i]) == 0) {
				if (owner_out && owner_cap > 0)
					snprintf(owner_out, owner_cap, "%s", sess);
				return 1;
			}
		}
		if (owner_out && owner_cap > 0)
			snprintf(owner_out, owner_cap, "%s", sess);
		return 1;
	}

	char busy[96] = "";

	if (json_top_str(buf, "busy", busy, sizeof(busy)) && busy[0]) {
		if (owner_out && owner_cap > 0)
			snprintf(owner_out, owner_cap, "%s", busy);
		return 1;
	}
	return 0;
}

static void write_radio_state(struct ddc_app *app)
{
	if (!app->state_file[0] || app->src_mode != DDC_SRC_RADIO)
		return;
	pthread_mutex_lock(&app->cfg_lock);
	int band = app->band;
	double lo_hz = app->lo_hz;
	double fs_in = app->fs_in;
	pthread_mutex_unlock(&app->cfg_lock);

	char boot_id[64];
	char buf[384];

	read_boot_id(boot_id, sizeof(boot_id));
	if (boot_id[0]) {
		snprintf(buf, sizeof(buf),
			 "{\"session\":\"ddc\",\"busy\":\"w1700k-ddcd (1 GbE DDC)\","
			 "\"pid\":%ld,\"boot_id\":\"%s\","
			 "\"loaded\":true,\"band\":%d,\"lo_hz\":%.0f,\"sample_rate\":%.0f}\n",
			 (long)getpid(), boot_id, band, lo_hz, fs_in);
	} else {
		snprintf(buf, sizeof(buf),
			 "{\"session\":\"ddc\",\"busy\":\"w1700k-ddcd (1 GbE DDC)\","
			 "\"pid\":%ld,"
			 "\"loaded\":true,\"band\":%d,\"lo_hz\":%.0f,\"sample_rate\":%.0f}\n",
			 (long)getpid(), band, lo_hz, fs_in);
	}
	write_file_atomic(app->state_file, buf);
}

/* ---- TCP/UDP VFO & rtl_tcp socket helpers ---------------------------------------------------- */

static int open_tcp_listener(const char *addr_str, int port, int *bound_port_out)
{
	if (port < 0 || port > 65535)
		return -1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, addr_str, &sa.sin_addr) != 1)
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 8) != 0) {
		close(fd);
		return -1;
	}
	socklen_t slen = sizeof(sa);

	if (bound_port_out && getsockname(fd, (struct sockaddr *)&sa, &slen) == 0)
		*bound_port_out = (int)ntohs(sa.sin_port);
	return fd;
}

static void accept_and_service_clients(struct ddc_app *app)
{
	int one = 1;

	pthread_mutex_lock(&app->cfg_lock);
	/* Accept VFO TCP clients and reap disconnected clients even when VFO is disabled */
	for (int i = 0; i < DDC_MAX_VFOS; i++) {
		struct ddc_vfo_chan *v = &app->vfos[i];

		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++) {
			if (v->clients[c].fd < 0)
				continue;
			char probe[16];
			ssize_t rn = recv(v->clients[c].fd, probe, sizeof(probe), MSG_DONTWAIT);

			if ((!v->enabled && rn == 0) ||
			    (rn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
				ddc_tcp_client_close(&v->clients[c]);
		}
		if (v->listen_fd < 0)
			continue;
		for (;;) {
			int cfd = accept4(v->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

			if (cfd < 0)
				break;
			int slot = -1;

			for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++) {
				if (v->clients[c].fd < 0) {
					slot = c;
					break;
				}
			}
			if (slot < 0) {
				close(cfd);
				continue;
			}
			setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			int sndbuf = 262144;

			setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
			ddc_tcp_client_reset(&v->clients[slot], cfd);
			v->enabled = 1;
		}
	}

	/* Accept rtl_tcp client & parse 5-byte commands */
	struct rtltcp_state *rt = &app->rtltcp;

	if (rt->listen_fd >= 0) {
		for (;;) {
			int cfd = accept4(rt->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

			if (cfd < 0)
				break;
			if (rt->client.fd >= 0) {
				/* Replace stale client or reject if active: replace cleanly like rtl_tcp */
				ddc_tcp_client_close(&rt->client);
			}
			setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			int sndbuf = 262144;

			setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
			ddc_tcp_client_reset(&rt->client, cfd);
			rt->rx_used = 0;
			/* Queue 12-byte RTL0 header in alignment buffer so it is guaranteed
			 * to finish cleanly before any CU8 IQ sample is transmitted. */
			rtltcp_build_header(rt->client.rem, RTLTCP_TUNER_R820T, RTLTCP_GAIN_COUNT);
			rt->client.rem_len = RTLTCP_HDR_BYTES;
			(void)ddc_tcp_send_aligned(&rt->client, NULL, 0, RTLTCP_HDR_BYTES,
						   &rt->bytes_tx, &rt->drops);
		}
	}

	if (rt->client.fd >= 0) {
		for (int iter = 0; iter < 16 && rt->client.fd >= 0; iter++) {
			ssize_t n = recv(rt->client.fd, rt->rx_buf + rt->rx_used,
					 RTLTCP_CMD_BYTES - rt->rx_used, 0);

			if (n > 0) {
				rt->rx_used += (size_t)n;
				if (rt->rx_used == RTLTCP_CMD_BYTES) {
					struct rtltcp_cmd cmd;
					int want_retune = 0;
					double new_lo = 0.0;

					double eff_lo = app->radio_tune_pending ? app->radio_tune_lo_hz : app->lo_hz;

					rtltcp_decode_cmd(rt->rx_buf, &cmd);
					rt->rx_used = 0;
					rtltcp_apply_cmd(rt, &cmd, app->band, eff_lo, app->fs_in,
							 &want_retune, &new_lo);
					if (want_retune && app->src_mode == DDC_SRC_RADIO) {
						app->radio_tune_lo_hz = new_lo;
						app->radio_tune_pending = 1;
					} else if (want_retune) {
						app->lo_hz = new_lo;
					}
				}
			} else if (n == 0) {
				ddc_tcp_client_close(&rt->client);
				break;
			} else {
				if (errno == EAGAIN || errno == EWOULDBLOCK)
					break;
				if (errno == EINTR)
					continue;
				ddc_tcp_client_close(&rt->client);
				break;
			}
		}
	}
	pthread_mutex_unlock(&app->cfg_lock);
}

static void process_iq_block(struct ddc_app *app, const int16_t *in_iq, size_t n_in, uint8_t *out_buf, size_t out_cap)
{
	pthread_mutex_lock(&app->cfg_lock);
	app->slices_in++;

	for (int i = 0; i < DDC_MAX_VFOS; i++) {
		struct ddc_vfo_chan *v = &app->vfos[i];

		if (!v->enabled)
			continue;
		int any_cli = v->udp_enabled ? 1 : 0;

		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO && !any_cli; c++)
			if (v->clients[c].fd >= 0)
				any_cli = 1;
		if (!any_cli)
			continue;

		size_t n_samp = 0;
		size_t n_bytes = ddc_dsp_process_ci16(&v->dsp, in_iq, n_in, out_buf, out_cap, &n_samp);

		if (n_bytes == 0)
			continue;
		size_t unit = ddc_fmt_sample_bytes(v->fmt);

		v->samples_tx += (uint64_t)n_samp;
		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++) {
			if (v->clients[c].fd >= 0)
				(void)ddc_tcp_send_aligned(&v->clients[c], out_buf, n_bytes, unit,
							   &v->bytes_tx, &v->drops);
		}
		if (v->udp_enabled && v->udp_fd >= 0 && v->udp_port >= 1024) {
			/* Chunk UDP payloads to safe 1400-byte MTU frames */
			size_t off = 0;

			while (off < n_bytes) {
				size_t chunk = (n_bytes - off > 1400u) ? 1400u : (n_bytes - off);
				ssize_t s = sendto(v->udp_fd, out_buf + off, chunk, MSG_NOSIGNAL,
						   (const struct sockaddr *)&v->udp_addr, sizeof(v->udp_addr));

				if (s > 0)
					v->bytes_tx += (uint64_t)s;
				else
					v->drops++;
				off += chunk;
			}
		}
	}

	if (app->rtltcp.client.fd >= 0) {
		size_t n_samp = 0;
		size_t n_bytes = ddc_dsp_process_ci16(&app->rtltcp.dsp, in_iq, n_in, out_buf, out_cap, &n_samp);

		if (n_bytes > 0)
			(void)ddc_tcp_send_aligned(&app->rtltcp.client, out_buf, n_bytes,
						   ddc_fmt_sample_bytes(DDC_FMT_CU8),
						   &app->rtltcp.bytes_tx, &app->rtltcp.drops);
	}

	if (atomic_load_explicit(&app->iiod.streaming, memory_order_acquire)) {
		size_t n_samp = 0;
		size_t n_bytes = ddc_dsp_process_ci16(&app->iiod.dsp, in_iq, n_in, out_buf, out_cap, &n_samp);

		if (n_bytes > 0)
			iiod_push_cs16(&app->iiod, out_buf, n_bytes);
	}
	pthread_mutex_unlock(&app->cfg_lock);
}

/* ---- Live /dev/w1700k-sdr radio capture path ------------------------------------------------- */

struct ddc_device {
	int fd;
	void *map;
	size_t map_len;
	const uint64_t *completed;
	const uint32_t *ctrl;
	const uint8_t *slices;
	uint32_t n_slices;
	uint32_t slots;
	int cpu;
	pthread_t pump;
	struct w1700k_sdr_stream_rx rx;
	atomic_int done;
	int rc, err;
};

static int dev_ctl(void *ctx, const uint32_t *addr, const uint32_t *val, int n,
		   uint32_t read_addr, uint32_t *read_val, int n_read)
{
	struct ddc_device *d = (struct ddc_device *)ctx;
	struct w1700k_sdr_ctl c;

	memset(&c, 0, sizeof(c));
	if (n < 0 || (unsigned)n > W1700K_SDR_CTL_MAX ||
	    n_read < 0 || (unsigned)n_read > W1700K_SDR_CTL_MAX)
		return -EINVAL;
	for (int i = 0; i < n; i++) {
		c.address[i] = addr[i];
		c.value[i] = val[i];
	}
	c.count = (uint32_t)n;
	c.read_address = read_addr;
	c.read_count = (uint32_t)n_read;
	c.timeout_ms = 2000u;
	if (ioctl(d->fd, W1700K_SDR_CTL, &c) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	for (int i = 0; i < n_read; i++)
		read_val[i] = c.read[i];
	return c.result ? c.result : 0;
}

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	usleep((useconds_t)ms * 1000u);
}

static void *pump_main(void *arg)
{
	struct ddc_device *d = (struct ddc_device *)arg;
	sigset_t set;

	sigfillset(&set);
	sigdelset(&set, SIGUSR1);
	pthread_sigmask(SIG_SETMASK, &set, NULL);
	if (d->cpu >= 0) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		CPU_SET(d->cpu, &cpus);
		sched_setaffinity(0, sizeof(cpus), &cpus);
	}
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -20);
	d->rc = ioctl(d->fd, W1700K_SDR_STREAM_RX, &d->rx);
	d->err = errno;
	atomic_store(&d->done, 1);
	return NULL;
}

static int run_load_cmd(const char *cmd)
{
	if (!cmd || !*cmd)
		return 0;
	char copy[256];
	char *argv[16];
	int argc = 0;

	snprintf(copy, sizeof(copy), "%s", cmd);
	char *p = copy;

	while (*p && argc < 15) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p)
			break;
		argv[argc++] = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (*p)
			*p++ = '\0';
	}
	argv[argc] = NULL;
	if (argc == 0)
		return 0;

	pid_t pid = fork();

	if (pid < 0) {
		say("fork failed for load command (%s)", cmd);
		return -1;
	}
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	int st = 0;

	while (waitpid(pid, &st, 0) < 0) {
		if (errno != EINTR) {
			say("waitpid failed for load command (%s)", cmd);
			return -1;
		}
	}
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		say("load command failed (%s)", cmd);
		return -1;
	}
	return 0;
}

static int read_eeprom_strict(const char *path, uint8_t *buf)
{
	if (!path || !*path)
		return -1;
	FILE *ef = fopen(path, "rb");

	if (!ef)
		return -1;
	size_t got = fread(buf, 1, RADIO_EEPROM_BYTES, ef);

	fclose(ef);
	return (got == RADIO_EEPROM_BYTES) ? 0 : -1;
}

static int run_radio_mode(struct ddc_app *app, int16_t *iq_buf, uint8_t *out_buf, size_t out_cap)
{
	struct ddc_device dev;
	int state_owned = 0;
	char owner[96] = "";

	memset(&dev, 0, sizeof(dev));
	if (state_owned_by_other(app->state_file, "ddc", owner, sizeof(owner))) {
		set_app_error(app, "radio busy (held by %.80s)", owner[0] ? owner : "another session");
		return 1;
	}

	dev.fd = open(app->dev_path, O_RDWR | O_CLOEXEC);
	dev.cpu = app->pump_cpu;
	if (dev.fd < 0) {
		set_app_error(app, "open %.80s: %.48s", app->dev_path, strerror(errno));
		return 1;
	}
	struct w1700k_sdr_info info;

	memset(&info, 0, sizeof(info));
	if (ioctl(dev.fd, W1700K_SDR_GET_INFO, &info) < 0 || info.abi_version != W1700K_SDR_ABI_VERSION) {
		set_app_error(app, "driver ABI mismatch");
		close(dev.fd);
		return 1;
	}
	if (ioctl(dev.fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0) {
		set_app_error(app, "acquire host: %.96s", strerror(errno));
		close(dev.fd);
		return 1;
	}

	struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = &dev };
	struct radio_err rerr;
	uint32_t st_words[WM_STATUS_WORDS] = { 0 };
	int wm_running = 0;
	int already_up = 0;

	memset(&rerr, 0, sizeof(rerr));
	if (radio_status(&io, st_words, &rerr) == 0 &&
	    st_words[WM_MAGIC_AT / 4] == WM_MAGIC &&
	    st_words[WM_STATE_AT / 4] == WM_STATE_RUNNING) {
		wm_running = 1;
		already_up = ((st_words[WM_RADIO_STATE / 4] & RADIO_STATE_UP) != 0u);
	}
	if (!wm_running && app->load_cmd[0]) {
		close(dev.fd);
		dev.fd = -1;
		if (run_load_cmd(app->load_cmd) < 0) {
			set_app_error(app, "firmware load failed (%.96s)", app->load_cmd);
			return 1;
		}
		dev.fd = open(app->dev_path, O_RDWR | O_CLOEXEC);
		if (dev.fd < 0 || ioctl(dev.fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0) {
			set_app_error(app, "reopen after load: %.96s", strerror(errno));
			if (dev.fd >= 0)
				close(dev.fd);
			return 1;
		}
		if (radio_status(&io, st_words, &rerr) == 0 &&
		    st_words[WM_MAGIC_AT / 4] == WM_MAGIC &&
		    st_words[WM_STATE_AT / 4] == WM_STATE_RUNNING) {
			wm_running = 1;
			already_up = ((st_words[WM_RADIO_STATE / 4] & RADIO_STATE_UP) != 0u);
		}
	}
	if (!wm_running) {
		set_app_error(app, "W1700K WM firmware is not running");
		close(dev.fd);
		return 1;
	}

	uint32_t bw = (app->fs_in >= 150e6) ? 2u : (app->fs_in >= 70e6 ? 1u : 0u);

	if (!already_up) {
		uint8_t *eeprom = calloc(1, RADIO_EEPROM_BYTES);

		if (!eeprom) {
			close(dev.fd);
			return 1;
		}
		if (read_eeprom_strict(app->eeprom_path, eeprom) < 0) {
			set_app_error(app, "eeprom missing or short: %.96s",
				      app->eeprom_path[0] ? app->eeprom_path : "(unset)");
			free(eeprom);
			close(dev.fd);
			return 1;
		}
		uint64_t b0_lo = (app->band == 0) ? (uint64_t)llround(app->lo_hz) : 2442000000ull;
		struct radio_plan plan = {
			.lo_hz = b0_lo,
			.bw = bw,
			.filter_mhz = (uint32_t)app->filter_mhz,
			.lna = app->lna,
			.lpf = app->lpf,
		};
		if (radio_bring_up(&io, &plan, eeprom, &rerr) != 0) {
			set_app_error(app, "%.159s", rerr.text[0] ? rerr.text : "radio_bring_up failed");
			free(eeprom);
			close(dev.fd);
			return 1;
		}
		free(eeprom);
	}
	if (already_up || app->band > 0) {
		uint64_t lo = (uint64_t)llround(app->lo_hz);

		if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, (uint32_t)app->band, (uint32_t)app->filter_mhz, 0, NULL, &rerr) < 0 ||
		    radio_cmd(&io, "setup", RADIO_OP_SETUP, (uint32_t)app->band, (uint32_t)lo, (uint32_t)(lo >> 32), bw, 60000, &rerr) ||
		    radio_cmd(&io, "capture", RADIO_OP_CAPTURE, (uint32_t)app->band, bw, 0, 0, 60000, &rerr) ||
		    radio_cmd(&io, "select", RADIO_OP_SELECT, (uint32_t)app->band, 0, 0, 0, 60000, &rerr)) {
			set_app_error(app, "%.159s", rerr.text[0] ? rerr.text : "band select failed");
			close(dev.fd);
			return 1;
		}
		if (app->band == 0) {
			(void)radio_gain(&io, app->lna, app->lpf, &rerr);
		} else {
			uint32_t a1 = (app->lna < 0) ? MT7996_PROBE_CTL_RF_GAIN_AGC : (uint32_t)app->lna;
			uint32_t a2 = (app->lna < 0) ? 0u : (uint32_t)app->lpf;

			(void)radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, (uint32_t)app->band, a1, a2, NULL, &rerr);
		}
	}

	struct w1700k_sdr_stream_rx g;

	memset(&g, 0, sizeof(g));
	if (ioctl(dev.fd, W1700K_SDR_STREAM_RX, &g) < 0 ||
	    g.slices == 0 || g.slice_bytes != DDC_SLICE_BYTES) {
		set_app_error(app, "stream geometry failed");
		close(dev.fd);
		return 1;
	}
	dev.map_len = (size_t)g.header_bytes + (size_t)g.slices * g.slice_bytes;
	dev.map = mmap(NULL, dev.map_len, PROT_READ, MAP_SHARED, dev.fd, 0);
	if (dev.map == MAP_FAILED) {
		set_app_error(app, "mmap stream ring failed");
		close(dev.fd);
		return 1;
	}
	const struct w1700k_sdr_stream_ring *ring = (const struct w1700k_sdr_stream_ring *)dev.map;

	dev.completed = (const uint64_t *)&ring->completed;
	dev.ctrl = ring->ctrl;
	dev.slices = (const uint8_t *)dev.map + g.header_bytes;
	dev.n_slices = g.slices;
	dev.slots = g.slots;

	const uint32_t sargs[4] = { RADIO_PACKING_RAW };
	uint32_t req = 0, word = 0, ack_res = 0;

	if (radio_post(&io, RADIO_OP_STREAM, sargs, &req, &rerr) != 0) {
		set_app_error(app, "RADIO_OP_STREAM failed");
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}
	dev.rx = (struct w1700k_sdr_stream_rx){
		.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX, .idle_ms = 300,
		.go_address = MT7996_PROBE_WM_GO, .go_value = MT7996_PROBE_GO_MAGIC,
		.stop_address = MT7996_PROBE_WM_GO, .stop_value = MT7996_PROBE_STOP_MAGIC,
	};
	atomic_store(&dev.done, 0);
	if (pthread_create(&dev.pump, NULL, pump_main, &dev) != 0) {
		set_app_error(app, "pump thread creation failed");
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}
	int started = 0;

	for (int w = 0; w < 80 && !atomic_load(&app->stopping) && !atomic_load(&dev.done); w++) {
		usleep(50000);
		if (!dev_ctl(&dev, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && word == 0) {
			started = 1;
			break;
		}
	}
	if (!started || atomic_load(&dev.done)) {
		while (!atomic_load(&dev.done)) {
			pthread_kill(dev.pump, SIGUSR1);
			usleep(10000);
		}
		pthread_join(dev.pump, NULL);
		for (int waited = 0; waited < 2000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
			usleep(100000);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		set_app_error(app, "stream start timed out (WM_GO did not clear)");
		return 1;
	}

	pthread_mutex_lock(&app->cfg_lock);
	snprintf(app->state_str, sizeof(app->state_str), "streaming");
	pthread_mutex_unlock(&app->cfg_lock);
	write_radio_state(app);
	state_owned = 1;
	write_status_file(app);

	uint64_t seq = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);
	uint64_t last_st = now_ms();

	while (!atomic_load(&app->stopping) && !atomic_load(&dev.done)) {
		accept_and_service_clients(app);

		/* Handle pending live LO retune & gain requests */
		int do_tune = 0;
		double tune_lo = 0.0;
		int do_gain = 0;
		int req_lna = -1, req_lpf = 0;

		pthread_mutex_lock(&app->cfg_lock);
		if (app->radio_tune_pending) {
			do_tune = 1;
			tune_lo = app->radio_tune_lo_hz;
			app->radio_tune_pending = 0;
		}
		if (app->radio_gain_pending) {
			do_gain = 1;
			req_lna = app->radio_req_lna;
			req_lpf = app->radio_req_lpf;
			app->radio_gain_pending = 0;
		}
		pthread_mutex_unlock(&app->cfg_lock);
		if (do_tune) {
			uint64_t hz = (uint64_t)llround(tune_lo);

			if (radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, (uint32_t)app->band,
				     (uint32_t)hz, (uint32_t)(hz >> 32), NULL, &rerr) == 0) {
				pthread_mutex_lock(&app->cfg_lock);
				app->lo_hz = (double)hz;
				double rtl_off = (double)app->rtltcp.center_hz - app->lo_hz;
				double max_off = app->fs_in * 0.45;

				if (fabs(rtl_off) > max_off) {
					app->rtltcp.center_hz = hz;
					rtl_off = 0.0;
				}
				ddc_dsp_init(&app->rtltcp.dsp, app->fs_in, rtl_off,
					     app->rtltcp.dsp.decim ? app->rtltcp.dsp.decim : 32u,
					     DDC_FMT_CU8);
				double iio_off = (double)app->iiod.center_hz - app->lo_hz;

				if (fabs(iio_off) > max_off) {
					app->iiod.center_hz = hz;
					iio_off = 0.0;
				}
				ddc_dsp_init(&app->iiod.dsp, app->fs_in, iio_off,
					     app->iiod.decim ? app->iiod.decim : 32u,
					     DDC_FMT_CS16);
				app->ddc_offset_hz = iio_off;
				pthread_mutex_unlock(&app->cfg_lock);
				write_radio_state(app);
				write_status_file(app);
			}
		}
		if (do_gain) {
			if (radio_gain(&io, req_lna, req_lpf, &rerr) == 0) {
				pthread_mutex_lock(&app->cfg_lock);
				app->lna = req_lna;
				app->lpf = req_lpf;
				pthread_mutex_unlock(&app->cfg_lock);
			}
		}

		uint64_t comp = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);

		if (comp <= seq) {
			uint64_t now = now_ms();

			if (now - last_st >= 1000u) {
				write_status_file(app);
				last_st = now;
			}
			usleep(500);
			continue;
		}
		uint64_t lag = comp - seq;
		uint64_t lim = (dev.n_slices > dev.slots + 16u) ? (uint64_t)(dev.n_slices - dev.slots - 16u) : 64u;

		if (lag > 64u && lag > lim) {
			uint64_t skip = lag - 64u;

			seq += skip;
			pthread_mutex_lock(&app->cfg_lock);
			app->slices_gap += skip;
			pthread_mutex_unlock(&app->cfg_lock);
		}
		for (int batch = 0; batch < 16 && seq < comp; batch++, seq++) {
			uint32_t idx = (uint32_t)(seq % dev.n_slices);
			uint32_t len = (dev.ctrl[idx] >> 16) & 0x3fffu;

			if (len != DDC_SLICE_BYTES)
				continue;
			const uint32_t *words = (const uint32_t *)(dev.slices + (size_t)idx * DDC_SLICE_BYTES);

			ddc_unpack_raw14(words, DDC_SLICE_SAMPLES, iq_buf);
			process_iq_block(app, iq_buf, DDC_SLICE_SAMPLES, out_buf, out_cap);
		}
		uint64_t now = now_ms();

		if (atomic_exchange_explicit(&app->state_dirty, 0, memory_order_acq_rel) ||
		    now - last_st >= 1000u) {
			write_status_file(app);
			last_st = now;
		}
	}

	while (!atomic_load(&dev.done)) {
		pthread_kill(dev.pump, SIGUSR1);
		usleep(10000);
	}
	pthread_join(dev.pump, NULL);
	for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
		usleep(100000);
	munmap(dev.map, dev.map_len);
	close(dev.fd);
	if (state_owned && app->state_file[0])
		unlink(app->state_file);
	return 0;
}

/* ---- Offline --input-file & deterministic --synth-tone-hz modes ------------------------------ */

static int run_offline_mode(struct ddc_app *app, int16_t *iq_buf, uint8_t *out_buf, size_t out_cap)
{
	FILE *fp = NULL;

	if (app->src_mode == DDC_SRC_FILE) {
		fp = fopen(app->input_file, "rb");
		if (!fp) {
			set_app_error(app, "open %.96s: %.48s",
				      app->input_file, strerror(errno));
			return 1;
		}
	}

	pthread_mutex_lock(&app->cfg_lock);
	snprintf(app->state_str, sizeof(app->state_str), "streaming");
	pthread_mutex_unlock(&app->cfg_lock);
	write_status_file(app);

	const double two_pi = 6.28318530717958647692;
	double synth_phase = 0.0;
	double synth_omega = two_pi * (app->synth_tone_hz / app->fs_in);
	uint64_t last_st = now_ms();

	while (!atomic_load(&app->stopping)) {
		accept_and_service_clients(app);

		if (app->src_mode == DDC_SRC_FILE) {
			size_t got = fread(iq_buf, 4u, DDC_SLICE_SAMPLES, fp);

			if (got < DDC_SLICE_SAMPLES) {
				rewind(fp);
				if (got == 0) {
					usleep(1000);
					continue;
				}
			}
			process_iq_block(app, iq_buf, got, out_buf, out_cap);
		} else {
			double amp = (double)(app->synth_amp > 0 ? app->synth_amp : 4096);

			for (size_t k = 0; k < DDC_SLICE_SAMPLES; k++) {
				iq_buf[2 * k] = (int16_t)llround(amp * cos(synth_phase));
				iq_buf[2 * k + 1] = (int16_t)llround(amp * sin(synth_phase));
				synth_phase += synth_omega;
			}
			synth_phase = remainder(synth_phase, two_pi);
			process_iq_block(app, iq_buf, DDC_SLICE_SAMPLES, out_buf, out_cap);
		}

		uint64_t now = now_ms();

		if (atomic_exchange_explicit(&app->state_dirty, 0, memory_order_acq_rel) ||
		    now - last_st >= 1000u) {
			write_status_file(app);
			last_st = now;
		}
		usleep(2000);
	}
	if (fp)
		fclose(fp);
	return 0;
}

/* ---- CLI parsing & main ---------------------------------------------------------------------- */

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-ddcd [options]\n"
		"  --device PATH         radio char device (default /dev/w1700k-sdr)\n"
		"  --input-file PATH     offline ci16 IQ file source (for host/unit tests)\n"
		"  --synth-tone-hz HZ    synthetic CW tone source in Hz (for host/unit tests)\n"
		"  --listen IP           bind address (default 0.0.0.0)\n"
		"  --http-port N         HTTP API/SPA port (default 57025)\n"
		"  --vfo-base-port N     first TCP port for VFO 0..3 (default 57026)\n"
		"  --rtltcp-port N       rtl_tcp port (default 1234; 0 disables)\n"
		"  --iiod-port N         libiio iiod TCP port (default 30431; 0 disables)\n"
		"  --band 0|1|2          RF band (default 0 = 2.4 GHz)\n"
		"  --lo HZ               center LO frequency in Hz (default 2442e6)\n"
		"  --rate MSPS           input capture rate: 40, 80, or 160 (default 80)\n"
		"  --filter MHZ          analog filter width in MHz (default 80)\n"
		"  --decim D             default VFO0 decimation 1..128 power of 2 (default 16)\n"
		"  --offset-hz HZ        default DDC/VFO0 offset in Hz (default 0)\n"
		"  --out-rate HZ         initial IIOD narrowband output rate in Hz (default 2.5e6)\n"
		"  --rf-lo-pinned        pin wideband RF LO (tune via DDC offset only)\n"
		"  --legacy              enable legacy rtl_tcp + raw VFO TCP endpoints\n"
		"  --no-legacy           disable legacy rtl_tcp + raw VFO TCP endpoints (default)\n"
		"  --format FMT          default VFO0 format: cs16|cf32|cu8 (default cs16)\n"
		"  --pump-cpu N          CPU core for DMA pump thread (default 1)\n"
		"  --load CMD            firmware load command run before radio bring-up\n"
		"  --eeprom PATH         calibration EEPROM file\n"
		"  --status PATH         status JSON file\n"
		"  --state PATH          shared radio state JSON file\n"
		"  --sdr-state PATH      unified SDR state JSON file (default /run/w1700k/sdr-state.json)\n"
		"  --sdr-lock PATH       unified SDR flock file (default /run/w1700k/sdr.lock)\n"
		"  --port-file PATH      write bound HTTP port to PATH\n");
	return 2;
}

int main(int argc, char **argv)
{
	struct ddc_app *app = calloc(1, sizeof(*app));

	if (!app)
		return 1;
	g_app = app;
	pthread_mutex_init(&app->cfg_lock, NULL);

	app->src_mode = DDC_SRC_RADIO;
	snprintf(app->dev_path, sizeof(app->dev_path), "/dev/w1700k-sdr");
	snprintf(app->listen_addr, sizeof(app->listen_addr), "0.0.0.0");
	app->http_port = DDC_DEFAULT_HTTP_PORT;
	app->vfo_base_port = DDC_DEFAULT_VFO_BASE_PORT;
	app->rtltcp_port = DDC_DEFAULT_RTLTCP_PORT;
	app->iiod_port = DDC_DEFAULT_IIOD_PORT;
	app->band = 0;
	app->lo_hz = 2442e6;
	app->fs_in = 80e6;
	app->filter_mhz = 80;
	app->lna = -1;
	app->lpf = 0;
	app->pump_cpu = 1;
	app->synth_amp = 4096;
	snprintf(app->state_str, sizeof(app->state_str), "starting");

	unsigned def_decim = 16u;
	double def_offset = 0.0;
	enum ddc_fmt def_fmt = DDC_FMT_CS16;
	int explicit_legacy = 0;
	int explicit_no_legacy = 0;
	int explicit_legacy_port = 0;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			free(app);
			return usage();
		}
		if (strcmp(a, "--legacy") == 0) {
			explicit_legacy = 1;
			explicit_no_legacy = 0;
			continue;
		}
		if (strcmp(a, "--no-legacy") == 0) {
			explicit_no_legacy = 1;
			explicit_legacy = 0;
			continue;
		}
		if (strcmp(a, "--rf-lo-pinned") == 0) {
			app->rf_lo_pinned = 1;
			continue;
		}
		if (i + 1 >= argc) {
			say("%s needs a value", a);
			free(app);
			return usage();
		}
		const char *v = argv[++i];

		if (strcmp(a, "--device") == 0) {
			snprintf(app->dev_path, sizeof(app->dev_path), "%s", v);
		} else if (strcmp(a, "--input-file") == 0) {
			snprintf(app->input_file, sizeof(app->input_file), "%s", v);
			app->src_mode = DDC_SRC_FILE;
		} else if (strcmp(a, "--synth-tone-hz") == 0) {
			app->synth_tone_hz = strtod(v, NULL);
			app->src_mode = DDC_SRC_SYNTH;
		} else if (strcmp(a, "--listen") == 0) {
			snprintf(app->listen_addr, sizeof(app->listen_addr), "%s", v);
		} else if (strcmp(a, "--http-port") == 0) {
			app->http_port = atoi(v);
		} else if (strcmp(a, "--vfo-base-port") == 0) {
			app->vfo_base_port = atoi(v);
			explicit_legacy_port = 1;
		} else if (strcmp(a, "--rtltcp-port") == 0) {
			app->rtltcp_port = atoi(v);
			explicit_legacy_port = 1;
		} else if (strcmp(a, "--iiod-port") == 0) {
			app->iiod_port = atoi(v);
		} else if (strcmp(a, "--band") == 0) {
			app->band = atoi(v);
		} else if (strcmp(a, "--lo") == 0) {
			app->lo_hz = strtod(v, NULL);
		} else if (strcmp(a, "--rate") == 0) {
			int r = atoi(v);

			if (r != 40 && r != 80 && r != 160) {
				say("--rate must be 40, 80, or 160");
				free(app);
				return 2;
			}
			app->fs_in = (double)r * 1e6;
		} else if (strcmp(a, "--filter") == 0) {
			app->filter_mhz = atoi(v);
		} else if (strcmp(a, "--decim") == 0) {
			unsigned d = (unsigned)strtoul(v, NULL, 10);

			if (!ddc_decim_valid(d)) {
				say("--decim must be power of two in 1..128");
				free(app);
				return 2;
			}
			def_decim = d;
		} else if (strcmp(a, "--offset-hz") == 0) {
			def_offset = strtod(v, NULL);
		} else if (strcmp(a, "--out-rate") == 0 || strcmp(a, "--iiod-rate") == 0) {
			double r = strtod(v, NULL);

			if (!isfinite(r) || r <= 0.0 || r > 160e6) {
				say("--out-rate out of range");
				free(app);
				return 2;
			}
			app->iiod_init_rate_hz = (uint32_t)llround(r);
		} else if (strcmp(a, "--format") == 0) {
			if (ddc_fmt_parse(v, &def_fmt) != 0) {
				say("--format must be cs16, cf32, or cu8");
				free(app);
				return 2;
			}
		} else if (strcmp(a, "--pump-cpu") == 0) {
			app->pump_cpu = atoi(v);
		} else if (strcmp(a, "--eeprom") == 0) {
			snprintf(app->eeprom_path, sizeof(app->eeprom_path), "%s", v);
		} else if (strcmp(a, "--status") == 0) {
			snprintf(app->status_file, sizeof(app->status_file), "%s", v);
		} else if (strcmp(a, "--state") == 0) {
			snprintf(app->state_file, sizeof(app->state_file), "%s", v);
		} else if (strcmp(a, "--sdr-state") == 0) {
			snprintf(app->sdr_state_file, sizeof(app->sdr_state_file), "%s", v);
		} else if (strcmp(a, "--sdr-lock") == 0) {
			snprintf(app->sdr_lock_file, sizeof(app->sdr_lock_file), "%s", v);
		} else if (strcmp(a, "--port-file") == 0) {
			snprintf(app->port_file, sizeof(app->port_file), "%s", v);
		} else if (strcmp(a, "--load") == 0) {
			snprintf(app->load_cmd, sizeof(app->load_cmd), "%s", v);
		} else {
			say("unknown option: %s", a);
			free(app);
			return usage();
		}
	}
	if (explicit_legacy)
		app->legacy_endpoints = 1;
	else if (explicit_no_legacy)
		app->legacy_endpoints = 0;
	else if (app->src_mode != DDC_SRC_RADIO && explicit_legacy_port)
		app->legacy_endpoints = 1;
	else
		app->legacy_endpoints = 0;
	app->ddc_offset_hz = def_offset;

	if (app->band < 0 || app->band > 2 || !ddc_valid_lo_for_band(app->band, app->lo_hz)) {
		say("invalid --band %d or --lo %.0f", app->band, app->lo_hz);
		free(app);
		return 2;
	}
	if (!isfinite(def_offset) || fabs(def_offset) > app->fs_in * 0.45) {
		say("--offset-hz %.1f out of Nyquist range", def_offset);
		free(app);
		return 2;
	}
	if (app->http_port < 0 || app->http_port > 65535 ||
	    app->vfo_base_port < 0 || app->vfo_base_port > 65531 ||
	    app->rtltcp_port < 0 || app->rtltcp_port > 65535 ||
	    app->iiod_port < 0 || app->iiod_port > 65535) {
		say("port out of range");
		free(app);
		return 2;
	}

	struct sigaction sa_stop = { .sa_handler = on_sig };
	struct sigaction sa_usr1 = { .sa_handler = on_usr1 };

	sigaction(SIGINT, &sa_stop, NULL);
	sigaction(SIGTERM, &sa_stop, NULL);
	sigaction(SIGHUP, &sa_stop, NULL);
	sigaction(SIGUSR1, &sa_usr1, NULL);
	signal(SIGPIPE, SIG_IGN);

	/* Initialize 4 VFO channels & legacy TCP/UDP sockets (opt-in via --legacy) */
	for (int i = 0; i < DDC_MAX_VFOS; i++) {
		struct ddc_vfo_chan *v = &app->vfos[i];

		v->id = i;
		v->enabled = (app->legacy_endpoints && i == 0) ? 1 : 0;
		v->offset_hz = (i == 0) ? def_offset : 0.0;
		v->decim = def_decim;
		v->fmt = def_fmt;
		v->listen_fd = -1;
		v->udp_fd = -1;
		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++)
			ddc_tcp_client_reset(&v->clients[c], -1);
		ddc_dsp_init(&v->dsp, app->fs_in, v->offset_hz, v->decim, v->fmt);
		if (app->legacy_endpoints) {
			v->udp_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
			int req_p = (app->vfo_base_port > 0) ? (app->vfo_base_port + i) : 0;
			int bound_p = 0;

			v->listen_fd = open_tcp_listener(app->listen_addr, req_p, &bound_p);
			v->tcp_port = bound_p;
		}
	}

	/* Initialize rtl_tcp listener (legacy opt-in via --legacy) */
	app->rtltcp.listen_fd = -1;
	ddc_tcp_client_reset(&app->rtltcp.client, -1);
	app->rtltcp.center_hz = (uint64_t)llround(app->lo_hz);
	unsigned rtl_dec = rtltcp_pick_decim(app->fs_in, 2500000u);

	app->rtltcp.sample_rate_hz = (uint32_t)llround(app->fs_in / (double)rtl_dec);
	ddc_dsp_init(&app->rtltcp.dsp, app->fs_in, 0.0, rtl_dec, DDC_FMT_CU8);
	if (app->legacy_endpoints && (app->rtltcp_port > 0 || app->src_mode != DDC_SRC_RADIO)) {
		int bp = 0;

		app->rtltcp.listen_fd = open_tcp_listener(app->listen_addr, app->rtltcp_port, &bp);
		app->rtltcp.port = bp;
	}

	/* Initialize IIOD (libiio v0.25 network backend) listener */
	if (iiod_init(app) == 0 && (app->iiod_port > 0 || app->src_mode != DDC_SRC_RADIO)) {
		int bp = 0;
		int lfd = open_tcp_listener(app->listen_addr, app->iiod_port, &bp);

		if (lfd >= 0)
			(void)iiod_start(app, lfd, bp);
	}

	pthread_t http_thr;
	int http_ok = (pthread_create(&http_thr, NULL, ddc_http_thread, app) == 0);

	int16_t *iq_buf = malloc(DDC_SLICE_SAMPLES * 2u * sizeof(int16_t));
	size_t out_cap = DDC_SLICE_SAMPLES * 8u;
	uint8_t *out_buf = malloc(out_cap);
	int rc = 1;

	if (iq_buf && out_buf) {
		if (app->src_mode == DDC_SRC_RADIO)
			rc = run_radio_mode(app, iq_buf, out_buf, out_cap);
		else
			rc = run_offline_mode(app, iq_buf, out_buf, out_cap);
	}

	atomic_store(&app->stopping, 1);
	{
		struct sdr_state_paths sp;

		sdr_state_paths_resolve(&sp, app->sdr_state_file, app->sdr_lock_file);
		(void)sdr_state_daemon_release(&sp, "libiio");
	}
	iiod_stop(app);
	if (http_ok)
		pthread_join(http_thr, NULL);

	iiod_destroy(app);
	for (int i = 0; i < DDC_MAX_VFOS; i++) {
		if (app->vfos[i].listen_fd >= 0)
			close(app->vfos[i].listen_fd);
		if (app->vfos[i].udp_fd >= 0)
			close(app->vfos[i].udp_fd);
		for (int c = 0; c < DDC_MAX_CLIENTS_PER_VFO; c++)
			ddc_tcp_client_close(&app->vfos[i].clients[c]);
	}
	if (app->rtltcp.listen_fd >= 0)
		close(app->rtltcp.listen_fd);
	ddc_tcp_client_close(&app->rtltcp.client);
	if (app->status_file[0])
		unlink(app->status_file);
	if (app->port_file[0])
		unlink(app->port_file);
	free(iq_buf);
	free(out_buf);
	pthread_mutex_destroy(&app->cfg_lock);
	free(app);
	return rc;
}
