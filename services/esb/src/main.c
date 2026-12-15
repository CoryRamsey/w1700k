// SPDX-License-Identifier: MIT
/*
 * w1700k-esbd [--device DEV] [--listen ADDRESS] [--port N] [--http-port N]
 *             [--rate 40|80|160] [--lo HZ] [--filter MHZ] [--channels LIST]
 *             [--rates 2M,1M,250K|all] [--gain auto|agc|LNA,LPF] [--workers N]
 *             [--payloads] [--xn297] [--xn297-crc-init HEX] [--xn297-xorout HEX]
 *             [--legacy] [--crc8] [--no-preamble-check] [--noise-dbm DBM|none]
 *             [--cal DB] [--open-db DB] [--max-burst-us US] [--drop-ms MS]
 *             [--pump-cpu N] [--gps PORT] [--gps-baud N] [--set-clock]
 *             [--load COMMAND] [--eeprom FILE] [--status FILE] [--state FILE]
 * w1700k-esbd --replay FILE [--ci16|--cf32] [--write FILE] [--write-json FILE]
 *             [--serve-clients N] [--gps FILE] [--gain-steps S:DB[,S:DB]...]
 * w1700k-esbd --gps-only --gps PORT [--gps-baud N] [--set-clock]
 *
 * Standalone wideband 2.4 GHz nRF24 / Enhanced ShockBurst / Si24R1 / XN297 sniffer.
 * Captures 126 channels (2400..2525 MHz) at 160 Msps (LO = 2462.5 MHz), serves
 * PCAP-over-IP (DLT_USER0 = 147) on TCP port 57014 and HTTP/1.1 + SSE JSON + SPA
 * on TCP port 57015.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "esb.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "server.h"
#include "w1700k_sdr.h"

#define PCAP_RING_BYTES (4u << 20)
#define HTTP_RING_BYTES (4u << 20)
#define GAIN_AUTO 0
#define GAIN_AGC 1
#define GAIN_FIXED 2
#define CLIP 7800
#define GAIN_POLL_US 100000		/* 10 Hz auto-gain control loop (100 ms tick) */
#define STATUS_TICKS 10			/* write status.json at ~1 Hz (every 10 ticks) */
#define CLIP_LOOKS_STEP 100		/* >= ~4% sustained clipping in 100 ms before stepping down */
#define CLIP_LOOKS_UP 3			/* < ~0.1% clipping in 100 ms required to step back up */
#define HOT_LOOKS_UP 40			/* < ~1.5% looks >= 3800 in 100 ms to step back up */
#define QUIET_TICKS 30			/* 3.0 s of quiet 100 ms ticks before stepping gain up */
#define GPS_AGAIN_S 2
#define GPS_SILENT_NS 5000000000ull
#define GPS_FRESH_NS 250000000ull

/* LPF-first measured gain ladder (include/hw/mt7996/phy.h:136-138):
 * Preserves LNA=4 noise figure through -8 dB before stepping LNA down, with finer 1.6-6.8 dB steps. */
static const int ladder[][2] = {
	{ 4, 9 }, { 4, 7 }, { 4, 5 }, { 3, 7 }, { 3, 5 },
	{ 2, 7 }, { 2, 5 }, { 1, 5 }, { 0, 5 }, { 0, 0 },
};
#define RUNGS ((int)(sizeof(ladder) / sizeof(ladder[0])))
static const float ladder_less_db[] = {
	0.0f, 4.0f, 8.0f, 9.6f, 13.6f, 15.4f, 19.4f, 25.5f, 32.3f, ESB_GAIN_UNKNOWN,
};
_Static_assert(sizeof(ladder) / sizeof(ladder[0]) == sizeof(ladder_less_db) / sizeof(ladder_less_db[0]),
	       "ladder and ladder_less_db length mismatch");

enum replay_fmt {
	FMT_RAW14 = 0,
	FMT_CI16 = 1,
	FMT_CF32 = 2
};

struct options {
	const char *device, *replay, *write_path, *write_json_path, *listen, *pcap_unix, *load, *eeprom;
	const char *status, *state, *gps, *gain_steps;
	int pcap_port, http_port;
	enum replay_fmt fmt;
	int gain_mode, lna, lpf, pump_cpu, filter_mhz, serve_clients, drop_given;
	int dual_rx_set, follow_set;
	int set_clock, gps_only;
	long gps_baud;
	struct esb_pipe_cfg pipe;
};

struct locator {
	const struct options *o;
	pthread_t thread;
	atomic_int started;
	atomic_int quit;
	int fresh;
	uint64_t read_ns;
	struct gps_clock clock;
	pthread_mutex_t lock;
	struct esb_pipe *p;
	int open, err, ended;
	struct gps_stats stats;
	int have_fix, clock_err;
	struct gps_fix fix;
	uint64_t fix_ns, heard_ns;
	uint64_t clock_sets;
};

struct sink {
	struct server *pcap_srv;
	struct esb_http *http;
	FILE *file;
	const char *file_path;
	int file_err;
	pthread_mutex_t lock;
	_Atomic uint64_t pcap_records, events;
};

struct device {
	int fd;
	void *map;
	size_t map_len;
	struct esb_ring_view view;
	pthread_t pump;
	struct w1700k_sdr_stream_rx rx;
	int rc, err, cpu;
	atomic_int done;
};

struct app_ctx {
	struct options *o;
	struct sink *sink;
	struct device *dev;
	pthread_mutex_t lock;
	struct esb_pipe *pipe;
	char state[32];
	char error[256];
	int rung;
	int pending_gain_change;
	int req_gain_mode, req_lna, req_lpf;
	int pending_filter;
	int req_filter_mhz;
	int focus_active;
	char focus_addr[12];
	uint64_t focus_extra_lo, focus_extra_hi;
	int focus_saved_filter_mhz;
	int pending_status_flush;
	struct aoa_cal aoa_cal;
};

static volatile sig_atomic_t stopping;
static struct locator locator = { .lock = PTHREAD_MUTEX_INITIALIZER };

static void on_signal(int sig)
{
	if (sig != SIGUSR1)
		stopping = 1;
}

static uint64_t wall_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_REALTIME, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static uint64_t mono_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-esbd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static void file_failed_locked(struct sink *k, int err)
{
	if (!k->file)
		return;
	k->file_err = err ? err : EIO;
	say("%s: %s; output file closed", k->file_path ? k->file_path : "write", strerror(k->file_err));
	fclose(k->file);
	k->file = NULL;
}

static int file_close(struct sink *k)
{
	int err = 0;

	pthread_mutex_lock(&k->lock);
	if (k->file) {
		if (fflush(k->file) == EOF || ferror(k->file))
			err = errno ? errno : EIO;
		if (fclose(k->file) != 0 && !err)
			err = errno ? errno : EIO;
		k->file = NULL;
		if (err && !k->file_err) {
			k->file_err = err;
			say("%s: %s", k->file_path ? k->file_path : "write", strerror(err));
		}
	}
	err = k->file_err;
	pthread_mutex_unlock(&k->lock);
	return err ? -1 : 0;
}

static void emit_pcap(void *ctx, const uint8_t *rec, size_t len)
{
	struct sink *k = ctx;

	if (!len)
		return;
	atomic_fetch_add(&k->pcap_records, 1);
	if (k->pcap_srv)
		server_emit(k->pcap_srv, rec, len);
	pthread_mutex_lock(&k->lock);
	if (k->file) {
		if (fwrite(rec, 1, len, k->file) != len)
			file_failed_locked(k, errno);
	}
	pthread_mutex_unlock(&k->lock);
}

static void emit_event(void *ctx, const char *json, size_t len)
{
	struct sink *k = ctx;

	if (!len)
		return;
	atomic_fetch_add(&k->events, 1);
	if (k->http)
		esb_http_emit(k->http, json, len);
}

static void set_error(struct app_ctx *app, const char *fmt, ...)
{
	va_list ap;

	pthread_mutex_lock(&app->lock);
	va_start(ap, fmt);
	vsnprintf(app->error, sizeof(app->error), fmt, ap);
	va_end(ap);
	pthread_mutex_unlock(&app->lock);
}

/* ---- CLI parsing ------------------------------------------------------------------------------ */

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-esbd [--device DEV] [--listen ADDRESS] [--port N] [--http-port N]\n"
		"       [--rate 40|80|160] [--lo HZ] [--filter MHZ] [--channels LIST] [--rates 2M,1M,250K|all]\n"
		"       [--gain auto|agc|LNA,LPF] [--workers N] [--dual-rx|--single-rx] [--follow|--no-follow]\n"
		"       [--payloads|--no-payloads] [--xn297] [--xn297-crc-init HEX] [--xn297-xorout HEX]\n"
		"       [--legacy] [--crc8] [--rc-gfsk|--no-rc-gfsk] [--no-preamble-check]\n"
		"       [--noise-dbm DBM|none] [--cal DB] [--open-db DB] [--max-burst-us US] [--drop-ms MS]\n"
		"       [--pump-cpu N] [--gps PORT] [--gps-baud N] [--set-clock]\n"
		"       [--load COMMAND] [--eeprom FILE] [--status FILE] [--state FILE] [--aoa-cal FILE]\n"
		"       w1700k-esbd --replay FILE [--ci16|--cf32] [--write FILE] [--write-json FILE]\n"
		"       [--serve-clients N] [--gps FILE] [--gain-steps S:DB[,S:DB]...]\n"
		"       w1700k-esbd --gps-only --gps PORT [--gps-baud N] [--set-clock]\n");
	return 2;
}

static int parse_double(const char *opt, const char *v, double lo, double hi, double *out)
{
	char *end;
	double x;

	errno = 0;
	x = strtod(v, &end);
	if (end == v || *end != '\0' || errno == ERANGE || !isfinite(x) || x < lo || x > hi) {
		say("%s: expected a number in [%.6g, %.6g]", opt, lo, hi);
		return -1;
	}
	*out = x;
	return 0;
}

static int parse_long(const char *opt, const char *v, long lo, long hi, long *out)
{
	char *end;
	long x;

	errno = 0;
	x = strtol(v, &end, 10);
	if (end == v || *end != '\0' || errno == ERANGE || x < lo || x > hi) {
		say("%s: expected an integer in [%ld, %ld]", opt, lo, hi);
		return -1;
	}
	*out = x;
	return 0;
}

static int parse_hex16(const char *opt, const char *v, uint16_t *out)
{
	char *end;
	unsigned long x;

	errno = 0;
	x = strtoul(v, &end, 16);
	if (end == v || *end != '\0' || errno == ERANGE || x > 0xfffful) {
		say("%s: expected a 16-bit hex value (0x0000..0xffff)", opt);
		return -1;
	}
	*out = (uint16_t)x;
	return 0;
}

static int parse_gain_pair(const char *v, int *lna, int *lpf)
{
	int a = -1, b = -1, used = 0;

	if (sscanf(v, "%d,%d%n", &a, &b, &used) != 2 || v[used] != '\0')
		return -1;
	if (a < 0 || a > 4 || b < 0 || b > 9)
		return -1;
	*lna = a;
	*lpf = b;
	return 0;
}

static int valid_filter_mhz(long f)
{
	return f == 20 || f == 40 || f == 80 || f == 160 || f == 320;
}

static int parse_focus_addr(const char *s, char norm[12])
{
	if (!s || !*s) {
		norm[0] = '\0';
		return 0;
	}
	size_t len = strlen(s);

	if (len < 2 || len > ESB_ADDR_MAX * 2 || (len & 1u) != 0)
		return -1;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!isxdigit(c))
			return -1;
		norm[i] = (char)tolower(c);
	}
	norm[len] = '\0';
	return 0;
}

static int parse_focus_channels(const char *spec, uint64_t *lo_out, uint64_t *hi_out)
{
	uint64_t lo = 0, hi = 0;

	if (!spec || !*spec) {
		*lo_out = 0;
		*hi_out = 0;
		return 0;
	}
	const char *p = spec;

	while (*p) {
		if (!isdigit((unsigned char)*p))
			return -1;
		char *end = NULL;
		long a = strtol(p, &end, 10), b = a;

		if (end == p || a < 0 || a >= ESB_NCHAN)
			return -1;
		p = end;
		if (*p == '-') {
			p++;
			if (!isdigit((unsigned char)*p))
				return -1;
			b = strtol(p, &end, 10);
			if (end == p || b < a || b >= ESB_NCHAN)
				return -1;
			p = end;
		}
		for (long c = a; c <= b; c++) {
			if (c < 64)
				lo |= 1ull << (unsigned int)c;
			else
				hi |= 1ull << (unsigned int)(c - 64);
		}
		if (*p == ',') {
			if (!p[1])
				return -1;
			p++;
		} else if (*p) {
			return -1;
		}
	}
	*lo_out = lo;
	*hi_out = hi;
	return 0;
}

/* Pick narrowest supported analog RF filter (20/40/80/160/320 MHz) covering all locked target
 * channels around `lo_hz`, never widening beyond `base_filter_mhz`. */
static int focus_narrow_filter_mhz(double lo_hz, uint64_t ch_lo, uint64_t ch_hi, int base_filter_mhz)
{
	if ((ch_lo | ch_hi) == 0)
		return base_filter_mhz;
	double lo_mhz = lo_hz * 1e-6;
	double max_off = 0.0;

	for (int c = 0; c < ESB_NCHAN; c++) {
		int set = (c < 64) ? (int)((ch_lo >> c) & 1ull) : (int)((ch_hi >> (c - 64)) & 1ull);

		if (!set)
			continue;
		double off = fabs((2400.0 + (double)c) - lo_mhz);

		if (off > max_off)
			max_off = off;
	}
	int need = 320;

	if (max_off <= 6.0)
		need = 20;
	else if (max_off <= 14.0)
		need = 40;
	else if (max_off <= 36.0)
		need = 80;
	else if (max_off <= 60.0)
		need = 160;
	return need < base_filter_mhz ? need : base_filter_mhz;
}

static void append_focus_json(struct esb_sb *sb, const struct esb_focus_info *fi, int filter_mhz)
{
	esb_sb_printf(sb, "{\"active\":%s,\"addr\":", fi->active ? "true" : "false");
	esb_sb_put_json_str(sb, fi->addr);
	esb_sb_puts(sb, ",\"channels\":[");
	int first = 1;

	if (fi->active) {
		for (int c = 0; c < ESB_NCHAN; c++) {
			int set = (c < 64) ? (int)((fi->ch_lo >> c) & 1ull)
					   : (int)((fi->ch_hi >> (c - 64)) & 1ull);

			if (!set)
				continue;
			if (!first)
				esb_sb_puts(sb, ",");
			esb_sb_printf(sb, "%d", c);
			first = 0;
		}
	}
	esb_sb_printf(sb, "],\"filter_mhz\":%d}", filter_mhz);
}

static int parse_channels(const char *spec, uint8_t mask[16])
{
	memset(mask, 0, 16);
	if (!strcmp(spec, "all"))
		return 0;
	const char *p = spec;

	while (*p) {
		char *end;
		long a = strtol(p, &end, 10), b = a;

		if (end == p || a < 0 || a >= ESB_NCHAN)
			return -1;
		p = end;
		if (*p == '-') {
			p++;
			b = strtol(p, &end, 10);
			if (end == p || b < a || b >= ESB_NCHAN)
				return -1;
			p = end;
		}
		for (long c = a; c <= b; c++)
			mask[c >> 3] |= (uint8_t)(1u << (c & 7));
		if (*p == ',') {
			if (!p[1])
				return -1;
			p++;
		} else if (*p) {
			return -1;
		}
	}
	return 0;
}

static int parse_rates(const char *spec, unsigned int *mask_out)
{
	unsigned int m = 0;

	if (!strcasecmp(spec, "all")) {
		*mask_out = ESB_RATE_MASK_ALL;
		return 0;
	}
	const char *p = spec;

	while (*p) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		if (len == 0)
			return -1;
		if ((len == 2 && !strncasecmp(p, "2M", 2)) || (len == 4 && !strncasecmp(p, "2000", 4)))
			m |= ESB_RATE_MASK_2M;
		else if ((len == 2 && !strncasecmp(p, "1M", 2)) || (len == 4 && !strncasecmp(p, "1000", 4)))
			m |= ESB_RATE_MASK_1M;
		else if ((len == 4 && !strncasecmp(p, "250K", 4)) || (len == 3 && !strncasecmp(p, "250", 3)))
			m |= ESB_RATE_MASK_250K;
		else
			return -1;
		if (!comma)
			break;
		if (!comma[1])
			return -1;
		p = comma + 1;
	}
	if (!m)
		return -1;
	*mask_out = m;
	return 0;
}

static int parse(int argc, char **argv, struct options *o)
{
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		long lv;
		double dv;
		uint16_t hv;

		if (!strcmp(a, "--ci16")) {
			o->fmt = FMT_CI16;
		} else if (!strcmp(a, "--cf32")) {
			o->fmt = FMT_CF32;
		} else if (!strcmp(a, "--dual-rx")) {
			o->pipe.dual_rx = 1;
			o->dual_rx_set = 1;
		} else if (!strcmp(a, "--single-rx")) {
			o->pipe.dual_rx = 0;
			o->dual_rx_set = 1;
		} else if (!strcmp(a, "--follow")) {
			o->pipe.follow = 1;
			o->follow_set = 1;
		} else if (!strcmp(a, "--no-follow")) {
			o->pipe.follow = 0;
			o->follow_set = 1;
		} else if (!strcmp(a, "--payloads")) {
			o->pipe.include_payload = 1;
		} else if (!strcmp(a, "--no-payloads")) {
			o->pipe.include_payload = 0;
		} else if (!strcmp(a, "--xn297")) {
			o->pipe.scan.try_xn297 = 1;
		} else if (!strcmp(a, "--legacy")) {
			o->pipe.scan.try_legacy = 1;
		} else if (!strcmp(a, "--crc8")) {
			o->pipe.scan.crc8 = 1;
		} else if (!strcmp(a, "--rc-gfsk")) {
			o->pipe.try_rc_gfsk = 1;
		} else if (!strcmp(a, "--no-rc-gfsk")) {
			o->pipe.try_rc_gfsk = 0;
		} else if (!strcmp(a, "--rc-dsss")) {
			o->pipe.try_rc_dsss = 1;
		} else if (!strcmp(a, "--no-rc-dsss")) {
			o->pipe.try_rc_dsss = 0;
		} else if (!strcmp(a, "--no-preamble-check")) {
			o->pipe.scan.require_preamble = 0;
		} else if (!strcmp(a, "--verbose")) {
			o->pipe.verbose = 1;
		} else if (!strcmp(a, "--set-clock")) {
			o->set_clock = 1;
		} else if (!strcmp(a, "--gps-only")) {
			o->gps_only = 1;
		} else if (!v) {
			return -1;
		} else if (!strcmp(a, "--device")) {
			o->device = v, i++;
		} else if (!strcmp(a, "--replay")) {
			o->replay = v, i++;
		} else if (!strcmp(a, "--write")) {
			o->write_path = v, i++;
		} else if (!strcmp(a, "--write-json")) {
			o->write_json_path = v, i++;
		} else if (!strcmp(a, "--events-sock")) {
			o->pipe.events_sock_path = v, i++;
		} else if (!strcmp(a, "--listen")) {
			struct in_addr addr;

			if (inet_pton(AF_INET, v, &addr) != 1) {
				say("--listen: invalid IPv4 address '%s'", v);
				return -1;
			}
			o->listen = v, i++;
		} else if (!strcmp(a, "--port") || !strcmp(a, "--pcap-port")) {
			if (parse_long(a, v, 0, 65535, &lv))
				return -1;
			o->pcap_port = (int)lv, i++;
		} else if (!strcmp(a, "--pcap-unix")) {
			if (!v[0] || strlen(v) >= 108) {
				say("--pcap-unix: invalid socket path");
				return -1;
			}
			o->pcap_unix = v, i++;
		} else if (!strcmp(a, "--http-port")) {
			if (parse_long(a, v, 0, 65535, &lv))
				return -1;
			o->http_port = (int)lv, i++;
		} else if (!strcmp(a, "--serve-clients")) {
			if (parse_long(a, v, 0, 32, &lv))
				return -1;
			o->serve_clients = (int)lv, i++;
		} else if (!strcmp(a, "--channels")) {
			if (parse_channels(v, o->pipe.chan_mask)) {
				say("--channels: invalid channel list (expected 0..125, ranges or 'all')");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--rates")) {
			if (parse_rates(v, &o->pipe.rate_mask)) {
				say("--rates: expected comma-separated subset of 2M,1M,250K or all");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--xn297-crc-init")) {
			if (parse_hex16(a, v, &hv))
				return -1;
			o->pipe.scan.xn297_crc_init = hv;
			o->pipe.scan.try_xn297 = 1;
			i++;
		} else if (!strcmp(a, "--xn297-xorout")) {
			if (parse_hex16(a, v, &hv))
				return -1;
			o->pipe.scan.xn297_crc_xorout = hv;
			o->pipe.scan.try_xn297 = 1;
			i++;
		} else if (!strcmp(a, "--gain-steps")) {
			o->gain_steps = v, i++;
		} else if (!strcmp(a, "--gps")) {
			o->gps = v, i++;
		} else if (!strcmp(a, "--gps-baud")) {
			if (parse_long(a, v, 115200, 921600, &lv))
				return -1;
			o->gps_baud = lv, i++;
		} else if (!strcmp(a, "--rate")) {
			if (parse_double(a, v, 40.0, 160.0, &dv))
				return -1;
			o->pipe.fs = dv * 1e6, i++;
		} else if (!strcmp(a, "--lo")) {
			if (parse_double(a, v, 2.08e9, 2.74e9, &dv))
				return -1;
			o->pipe.lo_hz = dv, i++;
		} else if (!strcmp(a, "--filter")) {
			if (parse_long(a, v, 20, 320, &lv) || !valid_filter_mhz(lv)) {
				say("--filter: 20, 40, 80, 160 or 320 (MHz)");
				return -1;
			}
			o->filter_mhz = (int)lv, i++;
		} else if (!strcmp(a, "--gain")) {
			if (!strcmp(v, "auto"))
				o->gain_mode = GAIN_AUTO;
			else if (!strcmp(v, "agc"))
				o->gain_mode = GAIN_AGC;
			else if (parse_gain_pair(v, &o->lna, &o->lpf) == 0)
				o->gain_mode = GAIN_FIXED;
			else {
				say("--gain: auto, agc, or LNA,LPF (0..4,0..9)");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--workers")) {
			if (parse_long(a, v, 1, 8, &lv))
				return -1;
			o->pipe.workers = (int)lv, i++;
		} else if (!strcmp(a, "--cal")) {
			if (parse_double(a, v, -300.0, 300.0, &dv))
				return -1;
			o->pipe.have_cal = 1, o->pipe.cal_db = (float)dv, i++;
		} else if (!strcmp(a, "--noise-dbm")) {
			if (!strcmp(v, "none")) {
				o->pipe.have_noise = 0;
			} else {
				if (parse_double(a, v, -120.0, -60.0, &dv))
					return -1;
				o->pipe.have_noise = 1;
				o->pipe.noise_dbm = (float)dv;
			}
			i++;
		} else if (!strcmp(a, "--open-db")) {
			if (parse_double(a, v, 1.0, 40.0, &dv))
				return -1;
			o->pipe.open_db = (float)dv, i++;
		} else if (!strcmp(a, "--max-burst-us")) {
			if (parse_double(a, v, 50.0, 5000.0, &dv))
				return -1;
			o->pipe.max_burst_us = dv, i++;
		} else if (!strcmp(a, "--drop-ms")) {
			if (parse_double(a, v, 0.0, 1e6, &dv))
				return -1;
			o->pipe.drop_s = dv / 1e3, o->drop_given = 1, i++;
		} else if (!strcmp(a, "--pump-cpu")) {
			if (parse_long(a, v, 0, CPU_SETSIZE - 1, &lv))
				return -1;
			o->pump_cpu = (int)lv, i++;
		} else if (!strcmp(a, "--load")) {
			o->load = v, i++;
		} else if (!strcmp(a, "--eeprom")) {
			o->eeprom = v, i++;
		} else if (!strcmp(a, "--status")) {
			o->status = v, i++;
		} else if (!strcmp(a, "--state")) {
			o->state = v, i++;
		} else if (!strcmp(a, "--aoa-cal")) {
			if (!v[0] || strlen(v) >= 256) {
				say("--aoa-cal: invalid calibration file path");
				return -1;
			}
			o->pipe.aoa_cal_path = v, i++;
		} else {
			say("unknown option: %s", a);
			return -1;
		}
	}
	if (o->pipe.fs != 40e6 && o->pipe.fs != 80e6 && o->pipe.fs != 160e6) {
		say("--rate: 40, 80 or 160 (Msps)");
		return -1;
	}
	if (o->pipe.lo_hz < 2.08e9 || o->pipe.lo_hz > 2.74e9 || fabs(remainder(o->pipe.lo_hz, 100e3)) > 1.0) {
		say("--lo: 2080 to 2740 MHz, a multiple of 100 kHz");
		return -1;
	}
	if (o->gps_baud != 115200 && o->gps_baud != 230400 && o->gps_baud != 460800 && o->gps_baud != 921600) {
		say("--gps-baud: 115200, 230400, 460800 or 921600");
		return -1;
	}
	if (!o->replay && o->gain_steps) {
		say("--gain-steps is only valid with --replay");
		return -1;
	}
	if (!o->replay && o->pipe.have_cal && o->gain_mode == GAIN_AGC) {
		say("--cal cannot be combined with --gain agc on a live radio");
		return -1;
	}
	if (o->pcap_port > 0 && o->http_port > 0 && o->pcap_port == o->http_port) {
		say("--port and --http-port must differ");
		return -1;
	}
	if (!o->filter_mhz)
		o->filter_mhz = (int)(o->pipe.fs / 1e6);
	if (!o->dual_rx_set)
		o->pipe.dual_rx = o->replay ? 0 : 1;
	if (!o->follow_set)
		o->pipe.follow = o->replay ? 0 : 1;
	return 0;
}

/* ---- GPS locator thread (reuses sniffer/src/gps.c) -------------------------------------------- */

static void on_fix(void *ctx, const struct gps_fix *fix)
{
	struct locator *l = ctx;
	int set = 0;

	pthread_mutex_lock(&l->lock);
	l->fix = *fix;
	l->have_fix = 1;
	l->fix_ns = l->read_ns;
	pthread_mutex_unlock(&l->lock);
	if (!l->fresh)
		return;
	if (l->o->set_clock && fix->utc_ns) {
		const uint64_t now = fix->utc_ns + (mono_ns() - l->read_ns);
		const int64_t off = (int64_t)(now - wall_ns());

		if (gps_clock_off(&l->clock, off)) {
			const struct timespec t = { .tv_sec = (time_t)(now / 1000000000ull),
						    .tv_nsec = (long)(now % 1000000000ull) };
			const int err = clock_settime(CLOCK_REALTIME, &t) ? errno : 0;

			pthread_mutex_lock(&l->lock);
			l->clock_err = err;
			l->clock_sets += !err;
			pthread_mutex_unlock(&l->lock);
		}
	}
	pthread_mutex_lock(&l->lock);
	if (l->p)
		set = esb_pipe_fix(l->p, esb_pipe_newest(l->p), fix);
	pthread_mutex_unlock(&l->lock);
	if (set)
		say("the stream's clock was set by the GPS receiver");
}

static void *locator_main(void *arg)
{
	struct locator *l = arg;
	struct gps *g = gps_new(on_fix, l);
	sigset_t set;
	char buf[4096];

	sigfillset(&set);
	pthread_sigmask(SIG_SETMASK, &set, NULL);
	while (g && !atomic_load(&l->quit)) {
		int fd = gps_open(l->o->gps, l->o->gps_baud), err = fd < 0 ? errno : 0;
		struct pollfd p = { .fd = fd, .events = POLLIN };

		pthread_mutex_lock(&l->lock);
		l->open = fd >= 0;
		l->err = err;
		l->ended = 0;
		pthread_mutex_unlock(&l->lock);
		for (uint64_t empty = 0; fd >= 0 && !atomic_load(&l->quit);) {
			struct gps_stats st;
			ssize_t n;

			if (!poll(&p, 1, 0)) {
				empty = mono_ns();
				if (poll(&p, 1, 200) <= 0)
					continue;
			}
			n = read(fd, buf, sizeof(buf));
			if (n < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			if (n <= 0)
				break;
			l->read_ns = mono_ns();
			l->fresh = empty && l->read_ns - empty <= GPS_FRESH_NS;
			empty = n < (ssize_t)sizeof(buf) ? l->read_ns : 0;
			gps_feed(g, buf, (size_t)n);
			gps_stats(g, &st);
			pthread_mutex_lock(&l->lock);
			if (st.sentences != l->stats.sentences)
				l->heard_ns = l->read_ns;
			l->stats = st;
			pthread_mutex_unlock(&l->lock);
		}
		if (fd >= 0) {
			close(fd);
			pthread_mutex_lock(&l->lock);
			l->open = 0;
			l->ended = 1;
			pthread_mutex_unlock(&l->lock);
		}
		for (int i = 0; i < GPS_AGAIN_S * 10 && !atomic_load(&l->quit); i++)
			usleep(100000);
	}
	gps_free(g);
	return NULL;
}

static void locator_stream(struct esb_pipe *p)
{
	pthread_mutex_lock(&locator.lock);
	locator.p = p;
	pthread_mutex_unlock(&locator.lock);
}

static int locator_report(char *text, size_t size)
{
	struct locator *l = &locator;
	const char *state;
	char error[96] = "";
	struct esb_sb sb;

	esb_sb_init(&sb, text, size);
	pthread_mutex_lock(&l->lock);
	const uint64_t now = mono_ns();
	const uint64_t heard_age = (l->heard_ns && now >= l->heard_ns) ? (now - l->heard_ns) : 0;
	const uint64_t fix_age = (l->have_fix && now >= l->fix_ns) ? (now - l->fix_ns) : 0;

	if (!atomic_load(&l->started)) {
		state = "off";
	} else if (!l->open) {
		state = l->err == EBUSY ? "busy" : "absent";
		snprintf(error, sizeof(error), "%s", l->err ? strerror(l->err) : (l->ended ? "port closed" : ""));
	} else if (!l->heard_ns || heard_age > GPS_SILENT_NS) {
		state = "silent";
	} else if (l->have_fix && fix_age <= (uint64_t)(ESB_FIX_KEEPS_S * 1e9)) {
		state = "fix";
	} else {
		state = "searching";
	}
	esb_sb_printf(&sb, "{\"receiver\":\"%s\",\"why\":", state);
	esb_sb_put_json_str(&sb, error);
	esb_sb_printf(&sb,
		      ",\"dimensions\":%d,\"satellites\":%d,"
		      "\"fix_age_s\":%.1f,\"sentences\":%llu,\"fixes\":%llu}",
		      !strcmp(state, "fix") ? l->fix.dims : 0,
		      !strcmp(state, "fix") ? l->fix.satellites : 0,
		      l->have_fix ? (double)fix_age / 1e9 : -1.0,
		      (unsigned long long)l->stats.sentences, (unsigned long long)l->stats.fixes);
	pthread_mutex_unlock(&l->lock);
	return (int)sb.len;
}

/* ---- status / devices JSON & HTTP /api/control ------------------------------------------------ */

static int build_devices_json(struct app_ctx *app, char *buf, size_t cap)
{
	char *arr = malloc(65536);
	struct esb_pipe_stats st = { 0 };
	struct esb_sb sb;

	if (!arr)
		return 0;
	strcpy(arr, "[]");
	pthread_mutex_lock(&app->lock);
	if (app->pipe) {
		esb_pipe_devices_json(app->pipe, arr, 65536);
		esb_pipe_stats(app->pipe, &st);
	}
	pthread_mutex_unlock(&app->lock);

	esb_sb_init(&sb, buf, cap);
	esb_sb_printf(&sb, "{\"confirmed\":%d,\"total\":%d,\"devices\":%s}\n",
		      st.devices_confirmed, st.devices_total, arr);
	free(arr);
	return (int)sb.len;
}

static int build_rc_json(struct app_ctx *app, char *buf, size_t cap)
{
	char *arr = malloc(32768);
	struct esb_pipe_stats st = { 0 };
	struct esb_sb sb;

	if (!arr)
		return 0;
	strcpy(arr, "[]");
	pthread_mutex_lock(&app->lock);
	if (app->pipe) {
		esb_pipe_rc_json(app->pipe, arr, 32768);
		esb_pipe_stats(app->pipe, &st);
	}
	pthread_mutex_unlock(&app->lock);

	esb_sb_init(&sb, buf, cap);
	esb_sb_printf(&sb, "{\"count\":%d,\"controllers\":%s}\n", st.rc_devices, arr);
	free(arr);
	return (int)sb.len;
}

static int build_status_json(struct app_ctx *app, char *buf, size_t cap)
{
	struct esb_pipe_stats st = { 0 };
	struct esb_http_stats hs = { 0 };
	struct server_stats ps = { 0 };
	char *devs = malloc(65536);
	char *rc_arr = malloc(32768);
	char gps_buf[384] = "{}";
	char aoa_buf[512] = "{}";
	int rung, gain_mode, lna, lpf, filter_mhz, file_err = 0;
	int inc_pay, try_xn, try_leg, crc8, try_rc, try_dsss;
	struct aoa_cal aoa_cal;
	struct aoa_estimate aoa_est;
	struct esb_focus_info focus_info;
	int focus_flt = 0;
	int have_aoa_est = 0;
	char state[32], error[256], pcap_listen[64], http_listen[64];
	struct esb_sb sb;

	memset(&aoa_est, 0, sizeof(aoa_est));
	memset(&focus_info, 0, sizeof(focus_info));
	if (!devs || !rc_arr) {
		free(devs);
		free(rc_arr);
		return 0;
	}
	strcpy(devs, "[]");
	strcpy(rc_arr, "[]");
	pthread_mutex_lock(&app->lock);
	struct esb_pipe *p = app->pipe;
	rung = app->rung;
	gain_mode = app->o->gain_mode;
	lna = app->o->lna;
	lpf = app->o->lpf;
	filter_mhz = app->o->filter_mhz;
	int focus_base_flt = app->focus_saved_filter_mhz > 0 ? app->focus_saved_filter_mhz : filter_mhz;
	inc_pay = app->o->pipe.include_payload;
	try_xn = app->o->pipe.scan.try_xn297;
	try_leg = app->o->pipe.scan.try_legacy;
	crc8 = app->o->pipe.scan.crc8;
	try_rc = app->o->pipe.try_rc_gfsk;
	try_dsss = app->o->pipe.try_rc_dsss;
	aoa_cal = app->aoa_cal;
	focus_info.active = app->focus_active;
	snprintf(focus_info.addr, sizeof(focus_info.addr), "%s", app->focus_addr);
	focus_info.ch_lo = app->focus_extra_lo;
	focus_info.ch_hi = app->focus_extra_hi;
	snprintf(state, sizeof(state), "%s", app->state);
	snprintf(error, sizeof(error), "%s", app->error);
	if (p) {
		esb_pipe_devices_json(p, devs, 65536);
		esb_pipe_rc_json(p, rc_arr, 32768);
		esb_pipe_stats(p, &st);
		esb_pipe_get_target_focus(p, &focus_info);
		if (esb_pipe_get_aoa_last(p, &aoa_est) == 0 && aoa_est.valid)
			have_aoa_est = 1;
	}
	focus_flt = focus_info.active
			    ? focus_narrow_filter_mhz(app->o->pipe.lo_hz, focus_info.ch_lo, focus_info.ch_hi,
						      focus_base_flt)
			    : filter_mhz;
	pthread_mutex_unlock(&app->lock);

	{
		struct esb_sb asb;
		const struct aoa_band_cal *bc = &aoa_cal.band[AOA_BAND_2G4];

		esb_sb_init(&asb, aoa_buf, sizeof(aoa_buf));
		esb_sb_printf(&asb,
			      "{\"enabled\":%s,\"band\":%d,\"d_mm\":%.2f,\"phi0_rad\":%.6f,"
			      "\"phi0_deg\":%.1f,\"calibrated\":%s,\"mirror_ambiguous\":true,"
			      "\"has_estimate\":%s",
			      app->o->pipe.dual_rx ? "true" : "false", AOA_BAND_2G4,
			      bc->d_mm, bc->phi0_rad, bc->phi0_rad * (180.0 / M_PI),
			      bc->calibrated ? "true" : "false",
			      have_aoa_est ? "true" : "false");
		if (have_aoa_est) {
			esb_sb_printf(&asb,
				      ",\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,"
				      "\"phase_deg\":%.1f,\"raw_phase_deg\":%.1f,\"coherence\":%.3f",
				      (double)aoa_est.bearing_deg, (double)aoa_est.mirror_deg,
				      (double)aoa_est.cal_phase_deg, (double)aoa_est.raw_phase_deg,
				      (double)aoa_est.coherence);
		}
		esb_sb_puts(&asb, "}");
	}

	pthread_mutex_lock(&app->sink->lock);
	file_err = app->sink->file_err;
	pthread_mutex_unlock(&app->sink->lock);

	if (app->sink->http)
		esb_http_stats(app->sink->http, &hs);
	if (app->sink->pcap_srv)
		server_stats(app->sink->pcap_srv, &ps);
	locator_report(gps_buf, sizeof(gps_buf));

	int eff_lna = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? ladder[rung][0] : lna;
	int eff_lpf = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? ladder[rung][1] : lpf;
	int pcap_port = app->sink->pcap_srv ? server_port(app->sink->pcap_srv) : app->o->pcap_port;

	if (pcap_port <= 0)
		pcap_port = app->o->pcap_port;
	snprintf(pcap_listen, sizeof(pcap_listen), "%s:%d", app->o->listen, pcap_port);
	snprintf(http_listen, sizeof(http_listen), "%s:%d", app->o->listen,
		 app->sink->http ? esb_http_port(app->sink->http) : app->o->http_port);

	esb_sb_init(&sb, buf, cap);
	esb_sb_puts(&sb, "{\"state\":");
	esb_sb_put_json_str(&sb, state);
	esb_sb_puts(&sb, ",\"error\":");
	esb_sb_put_json_str(&sb, error);
	if (file_err) {
		esb_sb_puts(&sb, ",\"write_error\":");
		esb_sb_put_json_str(&sb, strerror(file_err));
	}
	esb_sb_puts(&sb, ",\"pcap_listen\":");
	esb_sb_put_json_str(&sb, pcap_listen);
	esb_sb_puts(&sb, ",\"http_listen\":");
	esb_sb_put_json_str(&sb, http_listen);
	esb_sb_printf(&sb,
		      ",\"pcap_listening\":%s,\"pcap_clients\":%d,\"pcap_bytes\":%llu,"
		      "\"http_listening\":%s,\"sse_clients\":%d,\"http_requests\":%llu,\"http_bytes\":%llu,"
		      "\"rate_msps\":%d,\"dual_rx\":%s,\"follow\":%s,\"tracking\":%s,\"tracked_channels\":%d,\"lo_hz\":%.0f,\"filter_mhz\":%d,"
		      "\"gain\":\"%s\",\"lna\":%d,\"lpf\":%d,\"noise_dbm\":%.1f,"
		      "\"payloads\":%s,\"xn297\":%s,\"legacy\":%s,\"crc8\":%s,\"rc_gfsk\":%s,\"rc_dsss\":%s,"
		      "\"slices\":%llu,\"slices_lost\":%llu,\"bursts\":%llu,\"bursts_dropped\":%llu,"
		      "\"bursts_lapped\":%llu,\"images\":%llu,\"packets\":%llu,\"packets_confirmed\":%llu,\"duplicates\":%llu,\"rc_gfsk_packets\":%llu,\"rc_dsss_packets\":%llu,"
		      "\"devices_total\":%d,\"devices_confirmed\":%d,\"converted\":%llu,\"queued\":%d,"
		      "\"ddc_fast\":%llu,\"ddc_mrc\":%llu,\"ddc_batched\":%llu,\"ddc_ortho\":%llu,\"chase_repaired\":%llu,"
		      "\"top_burst_ch\":[",
		      ps.listening ? "true" : "false", ps.connected, (unsigned long long)ps.sent,
		      hs.listening ? "true" : "false", hs.sse_clients,
		      (unsigned long long)hs.requests, (unsigned long long)hs.bytes_sent,
		      (int)(app->o->pipe.fs / 1e6), app->o->pipe.dual_rx ? "true" : "false",
		      app->o->pipe.follow ? "true" : "false", st.tracking ? "true" : "false", st.tracked_channels,
		      app->o->pipe.lo_hz, filter_mhz,
		      gain_mode == GAIN_AGC ? "agc" : gain_mode == GAIN_AUTO ? "auto" : "fixed",
		      eff_lna, eff_lpf, (double)app->o->pipe.noise_dbm,
		      inc_pay ? "true" : "false", try_xn ? "true" : "false",
		      try_leg ? "true" : "false", crc8 ? "true" : "false",
		      try_rc ? "true" : "false", try_dsss ? "true" : "false",
		      (unsigned long long)st.slices, (unsigned long long)st.slices_lost,
		      (unsigned long long)st.bursts, (unsigned long long)st.bursts_dropped,
		      (unsigned long long)st.bursts_lapped, (unsigned long long)st.images, (unsigned long long)st.packets,
		      (unsigned long long)st.packets_confirmed, (unsigned long long)st.duplicates,
		      (unsigned long long)st.rc_gfsk_packets, (unsigned long long)st.rc_dsss_packets,
		      st.devices_total, st.devices_confirmed, (unsigned long long)st.converted,
		      st.queued,
		      (unsigned long long)st.ddc_fast, (unsigned long long)st.ddc_mrc, (unsigned long long)st.ddc_batched,
		      (unsigned long long)st.ddc_ortho, (unsigned long long)st.chase_repaired);
	{
		int used[ESB_NCHAN] = { 0 };

		for (int k = 0; k < 24; k++) {
			int best = -1;

			for (int c = 0; c < ESB_NCHAN; c++) {
				if (!used[c] && st.ch_bursts[c] > 0 &&
				    (best < 0 || st.ch_bursts[c] > st.ch_bursts[best]))
					best = c;
			}
			if (best < 0)
				break;
			used[best] = 1;
			if (k > 0)
				esb_sb_puts(&sb, ",");
			esb_sb_printf(&sb, "[%d,%llu,%llu,%llu]", best,
				      (unsigned long long)st.ch_bursts[best],
				      (unsigned long long)st.ch_dropped[best],
				      (unsigned long long)st.ch_packets[best]);
		}
	}
	esb_sb_puts(&sb, "],\"focus\":");
	append_focus_json(&sb, &focus_info, focus_flt);
	esb_sb_printf(&sb,
		      ",\"hid_audit\":{\"hid_devices\":%d,\"unencrypted_devices\":%d,\"mousejack_exposed\":%d},"
		      "\"rc_devices\":%d,\"rc\":%s,"
		      "\"aoa\":%s,\"gps\":%s,\"devices\":%s}\n",
		      st.hid_devices, st.hid_unencrypted, st.mousejack_exposed,
		      st.rc_devices, rc_arr, aoa_buf, gps_buf, devs);
	free(rc_arr);
	free(devs);
	return (int)sb.len;
}

static int on_http_status(void *ctx, char *buf, size_t cap)
{
	return build_status_json((struct app_ctx *)ctx, buf, cap);
}

static int on_http_devices(void *ctx, char *buf, size_t cap)
{
	return build_devices_json((struct app_ctx *)ctx, buf, cap);
}

static int on_http_rc(void *ctx, char *buf, size_t cap)
{
	return build_rc_json((struct app_ctx *)ctx, buf, cap);
}

static const char *json_skip_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	return p;
}

static int json_parse_string(const char **pp, char *out, size_t cap)
{
	const char *p = *pp;

	if (*p != '"')
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"') {
		if (*p == '\\') {
			p++;
			if (!*p)
				return 0;
			char ch;

			switch (*p) {
			case '"': ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/': ch = '/'; break;
			case 'b': ch = '\b'; break;
			case 'f': ch = '\f'; break;
			case 'n': ch = '\n'; break;
			case 'r': ch = '\r'; break;
			case 't': ch = '\t'; break;
			default: return 0;
			}
			if (i + 1 >= cap)
				return 0;
			out[i++] = ch;
			p++;
			continue;
		}
		if ((unsigned char)*p < 0x20 || i + 1 >= cap)
			return 0;
		out[i++] = *p++;
	}
	if (*p != '"')
		return 0;
	out[i] = '\0';
	*pp = p + 1;
	return 1;
}

static int json_parse_bool(const char **pp, int *out)
{
	const char *p = *pp;

	if (!strncmp(p, "true", 4) && !isalnum((unsigned char)p[4]) && p[4] != '_') {
		*out = 1;
		*pp = p + 4;
		return 1;
	}
	if (!strncmp(p, "false", 5) && !isalnum((unsigned char)p[5]) && p[5] != '_') {
		*out = 0;
		*pp = p + 5;
		return 1;
	}
	return 0;
}

static int json_parse_int(const char **pp, long *out)
{
	const char *p = *pp;

	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	errno = 0;
	char *end = NULL;
	long v = strtol(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end == '.' || *end == 'e' || *end == 'E' || isalnum((unsigned char)*end) || *end == '_')
		return 0;
	*out = v;
	*pp = end;
	return 1;
}

static int json_parse_double(const char **pp, double *out)
{
	const char *p = *pp;

	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	errno = 0;
	char *end = NULL;
	double v = strtod(p, &end);

	if (end == p || errno == ERANGE || !isfinite(v))
		return 0;
	if (isalnum((unsigned char)*end) || *end == '_' || *end == '.')
		return 0;
	*out = v;
	*pp = end;
	return 1;
}

static int json_parse_flag(const char **pp, int *out)
{
	int bv = 0;
	long iv = 0;

	if (json_parse_bool(pp, &bv)) {
		*out = bv ? 1 : 0;
		return 1;
	}
	if (json_parse_int(pp, &iv) && (iv == 0 || iv == 1)) {
		*out = (int)iv;
		return 1;
	}
	return 0;
}

static int on_http_aoa(void *ctx, const char *method, const char *body, char *resp, size_t resp_cap)
{
	struct app_ctx *app = ctx;
	struct esb_sb sb;

	esb_sb_init(&sb, resp, resp_cap);
	if (!strcmp(method, "GET")) {
		struct aoa_cal cal;
		struct aoa_estimate est;
		int have_est = 0;

		memset(&est, 0, sizeof(est));
		pthread_mutex_lock(&app->lock);
		cal = app->aoa_cal;
		if (app->pipe && esb_pipe_get_aoa_last(app->pipe, &est) == 0 && est.valid)
			have_est = 1;
		pthread_mutex_unlock(&app->lock);

		const struct aoa_band_cal *bc = &cal.band[AOA_BAND_2G4];

		esb_sb_printf(&sb,
			      "{\"ok\":true,\"aoa\":{\"enabled\":%s,\"band\":%d,\"d_mm\":%.2f,"
			      "\"phi0_rad\":%.6f,\"phi0_deg\":%.1f,\"calibrated\":%s,"
			      "\"mirror_ambiguous\":true,\"has_estimate\":%s",
			      app->o->pipe.dual_rx ? "true" : "false", AOA_BAND_2G4,
			      bc->d_mm, bc->phi0_rad, bc->phi0_rad * (180.0 / M_PI),
			      bc->calibrated ? "true" : "false",
			      have_est ? "true" : "false");
		if (have_est) {
			esb_sb_printf(&sb,
				      ",\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,"
				      "\"phase_deg\":%.1f,\"raw_phase_deg\":%.1f,\"coherence\":%.3f",
				      (double)est.bearing_deg, (double)est.mirror_deg,
				      (double)est.cal_phase_deg, (double)est.raw_phase_deg,
				      (double)est.coherence);
		}
		esb_sb_puts(&sb, "}}\n");
		return 200;
	}

	double dv = 0.0;
	int bv = 0;
	int do_reset = 0, reset_sp = 0, do_cal = 0, has_d = 0, has_ph = 0, any_key = 0;
	double new_d_mm = 0.0, cal_phi_rad = 0.0;
	char target_addr[32] = "";

	const char *bp = json_skip_ws(body ? body : "");

	if (*bp == '\0') {
		do_cal = 1;
	} else {
		if (*bp != '{') {
			esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"invalid JSON object\"}\n");
			return 400;
		}
		bp = json_skip_ws(bp + 1);
		if (*bp != '}') {
			for (;;) {
				char key[32];

				if (!json_parse_string(&bp, key, sizeof(key))) {
					esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"invalid JSON key\"}\n");
					return 400;
				}
				bp = json_skip_ws(bp);
				if (*bp != ':') {
					esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"expected ':'\"}\n");
					return 400;
				}
				bp = json_skip_ws(bp + 1);
				if (!strcmp(key, "reset")) {
					if (!json_parse_flag(&bp, &bv)) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"reset must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (bv)
						do_reset = 1;
				} else if (!strcmp(key, "reset_spacing")) {
					if (!json_parse_flag(&bp, &bv)) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"reset_spacing must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (bv)
						reset_sp = 1;
				} else if (!strcmp(key, "d_mm")) {
					if (!json_parse_double(&bp, &dv)) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"d_mm must be a finite number\"}\n");
						return 400;
					}
					any_key = 1;
					has_d = 1;
					new_d_mm = dv;
				} else if (!strcmp(key, "phase_rad")) {
					if (!json_parse_double(&bp, &dv)) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"phase_rad must be a finite number\"}\n");
						return 400;
					}
					any_key = 1;
					has_ph = 1;
					cal_phi_rad = dv;
				} else if (!strcmp(key, "phase_deg")) {
					if (!json_parse_double(&bp, &dv)) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"phase_deg must be a finite number\"}\n");
						return 400;
					}
					any_key = 1;
					has_ph = 1;
					cal_phi_rad = dv * (M_PI / 180.0);
				} else if (!strcmp(key, "addr")) {
					if (!json_parse_string(&bp, target_addr, sizeof(target_addr))) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"addr must be a string\"}\n");
						return 400;
					}
					any_key = 1;
				} else if (!strcmp(key, "calibrate")) {
					if (!json_parse_flag(&bp, &bv)) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"calibrate must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (bv)
						do_cal = 1;
				} else if (!strcmp(key, "boresight")) {
					if (!json_parse_flag(&bp, &bv)) {
						esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"boresight must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (bv)
						do_cal = 1;
				} else {
					esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"unknown aoa key\"}\n");
					return 400;
				}
				bp = json_skip_ws(bp);
				if (*bp == ',') {
					bp = json_skip_ws(bp + 1);
					continue;
				}
				if (*bp == '}')
					break;
				esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"malformed JSON object\"}\n");
				return 400;
			}
		}
		bp = json_skip_ws(bp + 1);
		if (*bp != '\0') {
			esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"trailing data after JSON object\"}\n");
			return 400;
		}
		if (target_addr[0] && !has_ph)
			do_cal = 1;
		if (!any_key)
			do_cal = 1;
	}

	pthread_mutex_lock(&app->lock);
	struct aoa_cal cal = app->aoa_cal;
	struct esb_pipe *p = app->pipe;

	if (do_reset)
		aoa_cal_reset_band(&cal, AOA_BAND_2G4, reset_sp);
	if (has_d) {
		if (aoa_cal_set_spacing(&cal, AOA_BAND_2G4, new_d_mm) != 0) {
			pthread_mutex_unlock(&app->lock);
			esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"d_mm must be between 1 and 2000\"}\n");
			return 400;
		}
	}
	if (has_ph) {
		if (aoa_calibrate_boresight(&cal, AOA_BAND_2G4, cal_phi_rad) != 0) {
			pthread_mutex_unlock(&app->lock);
			esb_sb_puts(&sb, "{\"ok\":false,\"error\":\"invalid calibration phase\"}\n");
			return 400;
		}
	} else if (do_cal) {
		float raw_phi = 0.0f, coh = 0.0f;
		double fhz = 0.0;

		if (!p || esb_pipe_get_aoa_target_phase(p, target_addr[0] ? target_addr : NULL,
							&raw_phi, &coh, &fhz) != 0) {
			pthread_mutex_unlock(&app->lock);
			esb_sb_puts(&sb,
				    "{\"ok\":false,\"error\":\"no coherent dual-RX signal available to calibrate\"}\n");
			return 400;
		}
		aoa_calibrate_boresight(&cal, AOA_BAND_2G4, (double)raw_phi);
	}
	app->aoa_cal = cal;
	if (p)
		esb_pipe_set_aoa_cal(p, &cal);
	const char *save_path = (app->o->pipe.aoa_cal_path && *app->o->pipe.aoa_cal_path)
					? app->o->pipe.aoa_cal_path
					: AOA_RUN_CAL_PATH;
	int saved = (aoa_cal_save_atomic(&cal, save_path) == 0);
	struct aoa_estimate est;
	int have_est = 0;

	memset(&est, 0, sizeof(est));
	if (p && esb_pipe_get_aoa_last(p, &est) == 0 && est.valid)
		have_est = 1;
	pthread_mutex_unlock(&app->lock);

	const struct aoa_band_cal *bc = &cal.band[AOA_BAND_2G4];

	esb_sb_printf(&sb,
		      "{\"ok\":true,\"saved\":%s,\"aoa\":{\"enabled\":%s,\"band\":%d,\"d_mm\":%.2f,"
		      "\"phi0_rad\":%.6f,\"phi0_deg\":%.1f,\"calibrated\":%s,"
		      "\"mirror_ambiguous\":true,\"has_estimate\":%s",
		      saved ? "true" : "false",
		      app->o->pipe.dual_rx ? "true" : "false", AOA_BAND_2G4,
		      bc->d_mm, bc->phi0_rad, bc->phi0_rad * (180.0 / M_PI),
		      bc->calibrated ? "true" : "false",
		      have_est ? "true" : "false");
	if (have_est) {
		esb_sb_printf(&sb,
			      ",\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,"
			      "\"phase_deg\":%.1f,\"raw_phase_deg\":%.1f,\"coherence\":%.3f",
			      (double)est.bearing_deg, (double)est.mirror_deg,
			      (double)est.cal_phase_deg, (double)est.raw_phase_deg,
			      (double)est.coherence);
	}
	esb_sb_puts(&sb, "}}\n");
	return 200;
}

static int on_http_control(void *ctx, const char *method, const char *body, char *resp, size_t resp_cap)
{
	struct app_ctx *app = ctx;
	struct esb_sb sb;

	esb_sb_init(&sb, resp, resp_cap);
	if (!strcmp(method, "GET")) {
		struct esb_focus_info fi;

		memset(&fi, 0, sizeof(fi));
		pthread_mutex_lock(&app->lock);
		int gm = app->o->gain_mode;
		int f = app->o->filter_mhz;
		int base_flt = app->focus_saved_filter_mhz > 0 ? app->focus_saved_filter_mhz : f;
		int inc_pay = app->o->pipe.include_payload;
		int xn = app->o->pipe.scan.try_xn297;
		int leg = app->o->pipe.scan.try_legacy;
		int crc8 = app->o->pipe.scan.crc8;
		int rc_g = app->o->pipe.try_rc_gfsk;
		int rc_d = app->o->pipe.try_rc_dsss;
		fi.active = app->focus_active;
		snprintf(fi.addr, sizeof(fi.addr), "%s", app->focus_addr);
		fi.ch_lo = app->focus_extra_lo;
		fi.ch_hi = app->focus_extra_hi;
		if (app->pipe)
			esb_pipe_get_target_focus(app->pipe, &fi);
		int focus_flt = fi.active
					? focus_narrow_filter_mhz(app->o->pipe.lo_hz, fi.ch_lo, fi.ch_hi, base_flt)
					: f;
		pthread_mutex_unlock(&app->lock);
		esb_sb_printf(&sb,
			      "{\"ok\":true,\"gain\":\"%s\",\"filter_mhz\":%d,\"payloads\":%s,\"xn297\":%s,"
			      "\"legacy\":%s,\"crc8\":%s,\"rc_gfsk\":%s,\"rc_dsss\":%s,\"focus_addr\":",
			      gm == GAIN_AGC ? "agc" : gm == GAIN_AUTO ? "auto" : "fixed", f,
			      inc_pay ? "true" : "false", xn ? "true" : "false",
			      leg ? "true" : "false", crc8 ? "true" : "false",
			      rc_g ? "true" : "false", rc_d ? "true" : "false");
		esb_sb_put_json_str(&sb, fi.addr);
		esb_sb_puts(&sb, ",\"focus\":");
		append_focus_json(&sb, &fi, focus_flt);
		esb_sb_puts(&sb, "}\n");
		return 200;
	}

	int f_pay = -1, f_xn = -1, f_leg = -1, f_crc8 = -1, f_rc = -1, f_dsss = -1;
	int have_gain = 0, new_gm = GAIN_AUTO, new_lna = 0, new_lpf = 0;
	int have_filter = 0, new_filter = 0;
	int have_focus_addr = 0, have_focus_ch = 0;
	char new_focus_addr[12] = "";
	uint64_t new_focus_lo = 0, new_focus_hi = 0;
	int clear_devices = 0;

	const char *p = json_skip_ws(body ? body : "");

	if (*p != '{') {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid JSON object\"}\n");
		return 400;
	}
	p = json_skip_ws(p + 1);
	if (*p != '}') {
		for (;;) {
			char key[32];
			int bv = 0;

			if (!json_parse_string(&p, key, sizeof(key))) {
				snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid JSON key\"}\n");
				return 400;
			}
			p = json_skip_ws(p);
			if (*p != ':') {
				snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"expected ':'\"}\n");
				return 400;
			}
			p = json_skip_ws(p + 1);

			if (!strcmp(key, "payloads")) {
				if (!json_parse_bool(&p, &bv)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"payloads must be boolean\"}\n");
					return 400;
				}
				f_pay = bv;
			} else if (!strcmp(key, "xn297")) {
				if (!json_parse_bool(&p, &bv)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"xn297 must be boolean\"}\n");
					return 400;
				}
				f_xn = bv;
			} else if (!strcmp(key, "legacy")) {
				if (!json_parse_bool(&p, &bv)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"legacy must be boolean\"}\n");
					return 400;
				}
				f_leg = bv;
			} else if (!strcmp(key, "crc8")) {
				if (!json_parse_bool(&p, &bv)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"crc8 must be boolean\"}\n");
					return 400;
				}
				f_crc8 = bv;
			} else if (!strcmp(key, "rc_gfsk")) {
				if (!json_parse_bool(&p, &bv)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"rc_gfsk must be boolean\"}\n");
					return 400;
				}
				f_rc = bv;
			} else if (!strcmp(key, "rc_dsss")) {
				if (!json_parse_bool(&p, &bv)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"rc_dsss must be boolean\"}\n");
					return 400;
				}
				f_dsss = bv;
			} else if (!strcmp(key, "gain")) {
				char val[32];

				if (!json_parse_string(&p, val, sizeof(val))) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"gain must be auto, agc, or LNA,LPF\"}\n");
					return 400;
				}
				if (!strcmp(val, "auto")) {
					new_gm = GAIN_AUTO;
				} else if (!strcmp(val, "agc")) {
					new_gm = GAIN_AGC;
				} else if (parse_gain_pair(val, &new_lna, &new_lpf) == 0) {
					new_gm = GAIN_FIXED;
				} else {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"gain must be auto, agc, or LNA,LPF\"}\n");
					return 400;
				}
				have_gain = 1;
			} else if (!strcmp(key, "filter_mhz")) {
				long num = 0;

				if (!json_parse_int(&p, &num) || !valid_filter_mhz(num)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"filter_mhz must be 20, 40, 80, 160 or 320\"}\n");
					return 400;
				}
				have_filter = 1;
				new_filter = (int)num;
			} else if (!strcmp(key, "focus_addr")) {
				char val[32];

				if (!json_parse_string(&p, val, sizeof(val)) || parse_focus_addr(val, new_focus_addr) != 0) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"focus_addr must be empty or 2..10 even hex chars\"}\n");
					return 400;
				}
				have_focus_addr = 1;
			} else if (!strcmp(key, "focus_channels")) {
				char val[256];

				if (!json_parse_string(&p, val, sizeof(val)) ||
				    parse_focus_channels(val, &new_focus_lo, &new_focus_hi) != 0) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"focus_channels must be empty or comma/range list in 0..125\"}\n");
					return 400;
				}
				have_focus_ch = 1;
			} else if (!strcmp(key, "clear_devices")) {
				if (!json_parse_bool(&p, &clear_devices)) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"clear_devices must be boolean\"}\n");
					return 400;
				}
			} else {
				snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"unknown control key\"}\n");
				return 400;
			}

			p = json_skip_ws(p);
			if (*p == ',') {
				p = json_skip_ws(p + 1);
				continue;
			}
			if (*p == '}')
				break;
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"malformed JSON object\"}\n");
			return 400;
		}
	}
	p = json_skip_ws(p + 1);
	if (*p != '\0') {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"trailing data after JSON object\"}\n");
		return 400;
	}

	struct esb_focus_info fi;

	memset(&fi, 0, sizeof(fi));
	pthread_mutex_lock(&app->lock);
	if (f_pay >= 0)
		app->o->pipe.include_payload = f_pay;
	if (f_xn >= 0)
		app->o->pipe.scan.try_xn297 = f_xn;
	if (f_leg >= 0)
		app->o->pipe.scan.try_legacy = f_leg;
	if (f_crc8 >= 0)
		app->o->pipe.scan.crc8 = f_crc8;
	if (f_rc >= 0)
		app->o->pipe.try_rc_gfsk = f_rc;
	if (f_dsss >= 0)
		app->o->pipe.try_rc_dsss = f_dsss;
	if (app->pipe && (f_pay >= 0 || f_xn >= 0 || f_leg >= 0 || f_crc8 >= 0))
		esb_pipe_set_flags(app->pipe, f_pay, f_xn, f_leg, f_crc8);
	if (app->pipe && f_rc >= 0)
		esb_pipe_set_rc_gfsk(app->pipe, f_rc);
	if (app->pipe && f_dsss >= 0)
		esb_pipe_set_rc_dsss(app->pipe, f_dsss);

	if (have_gain) {
		app->o->gain_mode = new_gm;
		if (new_gm == GAIN_FIXED) {
			app->o->lna = new_lna;
			app->o->lpf = new_lpf;
			app->req_lna = new_lna;
			app->req_lpf = new_lpf;
		}
		app->req_gain_mode = new_gm;
		app->pending_gain_change = 1;
	}
	if (have_filter) {
		app->o->filter_mhz = new_filter;
		app->req_filter_mhz = new_filter;
		app->pending_filter = 1;
		if (app->focus_active)
			app->focus_saved_filter_mhz = new_filter;
	}
	if (have_focus_addr || have_focus_ch) {
		int was_active = app->focus_active;

		if (have_focus_addr) {
			snprintf(app->focus_addr, sizeof(app->focus_addr), "%s", new_focus_addr);
			if (new_focus_addr[0] == '\0' && !have_focus_ch) {
				app->focus_extra_lo = 0;
				app->focus_extra_hi = 0;
			}
		}
		if (have_focus_ch) {
			app->focus_extra_lo = new_focus_lo;
			app->focus_extra_hi = new_focus_hi;
		}
		int now_active = (app->focus_addr[0] != '\0' ||
				  (app->focus_extra_lo | app->focus_extra_hi) != 0);

		if (!was_active && now_active)
			app->focus_saved_filter_mhz = app->o->filter_mhz;
		app->focus_active = now_active;
		if (app->pipe)
			esb_pipe_set_target_focus(app->pipe, app->focus_addr,
						  app->focus_extra_lo, app->focus_extra_hi);
		if (was_active && !now_active) {
			if (app->focus_saved_filter_mhz > 0 && !have_filter) {
				app->o->filter_mhz = app->focus_saved_filter_mhz;
				app->req_filter_mhz = app->focus_saved_filter_mhz;
				app->pending_filter = 1;
			}
			app->focus_saved_filter_mhz = 0;
		}
		app->pending_status_flush = 1;
	}
	if (clear_devices && app->pipe)
		esb_pipe_clear_devices(app->pipe);
	fi.active = app->focus_active;
	snprintf(fi.addr, sizeof(fi.addr), "%s", app->focus_addr);
	fi.ch_lo = app->focus_extra_lo;
	fi.ch_hi = app->focus_extra_hi;
	if (app->pipe)
		esb_pipe_get_target_focus(app->pipe, &fi);
	int base_flt = app->focus_saved_filter_mhz > 0 ? app->focus_saved_filter_mhz : app->o->filter_mhz;
	int focus_flt = fi.active
				? focus_narrow_filter_mhz(app->o->pipe.lo_hz, fi.ch_lo, fi.ch_hi, base_flt)
				: app->o->filter_mhz;
	if (fi.active && (have_focus_addr || have_focus_ch) && !have_filter && focus_flt != app->o->filter_mhz) {
		app->o->filter_mhz = focus_flt;
		app->req_filter_mhz = focus_flt;
		app->pending_filter = 1;
	}
	int gm = app->o->gain_mode;
	int f = app->o->filter_mhz;
	int inc_pay = app->o->pipe.include_payload;
	int xn = app->o->pipe.scan.try_xn297;
	int leg = app->o->pipe.scan.try_legacy;
	int crc8 = app->o->pipe.scan.crc8;
	int rc_g = app->o->pipe.try_rc_gfsk;
	int rc_d = app->o->pipe.try_rc_dsss;
	pthread_mutex_unlock(&app->lock);

	esb_sb_printf(&sb,
		      "{\"ok\":true,\"gain\":\"%s\",\"filter_mhz\":%d,\"payloads\":%s,\"xn297\":%s,"
		      "\"legacy\":%s,\"crc8\":%s,\"rc_gfsk\":%s,\"rc_dsss\":%s,\"focus_addr\":",
		      gm == GAIN_AGC ? "agc" : gm == GAIN_AUTO ? "auto" : "fixed", f,
		      inc_pay ? "true" : "false", xn ? "true" : "false",
		      leg ? "true" : "false", crc8 ? "true" : "false",
		      rc_g ? "true" : "false", rc_d ? "true" : "false");
	esb_sb_put_json_str(&sb, fi.addr);
	esb_sb_puts(&sb, ",\"focus\":");
	append_focus_json(&sb, &fi, focus_flt);
	esb_sb_puts(&sb, "}\n");
	return 200;
}

/* ---- replay mode (raw 14-bit, --ci16, --cf32) ------------------------------------------------- */

static int gain_steps(const char *text, double fs, int64_t *at, float *less_db)
{
	double before = -1;
	int n = 0;

	while (*text) {
		char *end;
		const double s = strtod(text, &end);

		if (end == text || *end != ':' || !(s >= 0 && s > before && s < 1e6) || n == ESB_GAINS)
			return -1;
		text = end + 1;
		if (!strncmp(text, "unknown", 7)) {
			less_db[n] = ESB_GAIN_UNKNOWN;
			end = (char *)text + 7;
		} else {
			less_db[n] = strtof(text, &end);
			if (end == text || !(less_db[n] >= 0 && less_db[n] <= 100))
				return -1;
		}
		if (*end && (*end != ',' || !end[1]))
			return -1;
		at[n++] = (int64_t)llround(s * fs);
		before = s;
		text = *end ? end + 1 : end;
	}
	return n ? n : -1;
}

struct fixes {
	struct gps_fix *v;
	size_t n, cap;
};

static void keep_fix(void *ctx, const struct gps_fix *fix)
{
	struct fixes *k = ctx;

	if (!fix->utc_ns)
		return;
	if (k->n == k->cap) {
		size_t cap = k->cap ? 2 * k->cap : 64;
		struct gps_fix *v = realloc(k->v, cap * sizeof(*v));

		if (!v)
			return;
		k->v = v;
		k->cap = cap;
	}
	k->v[k->n++] = *fix;
}

static int read_fixes(const char *path, struct fixes *out)
{
	struct gps *g = gps_new(keep_fix, out);
	FILE *f = fopen(path, "rb");
	char buf[4096];
	size_t n;

	if (!g || !f) {
		if (f)
			fclose(f);
		gps_free(g);
		return -1;
	}
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		gps_feed(g, buf, n);
	gps_feed(g, "\n", 1);
	fclose(f);
	gps_free(g);
	return out->n ? 0 : -1;
}

static uint32_t pack14(int vi, int vq)
{
	if (vi > 8191)
		vi = 8191;
	else if (vi < -8192)
		vi = -8192;
	if (vq > 8191)
		vq = 8191;
	else if (vq < -8192)
		vq = -8192;
	return (((uint32_t)vi & 0x3fffu) << 16) | ((uint32_t)vq & 0x3fffu);
}

static int write_text_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");

	if (!f) {
		say("%s: %s", path, strerror(errno));
		return -1;
	}
	int err = 0;

	if (fputs(text, f) == EOF || fflush(f) == EOF || ferror(f))
		err = errno ? errno : EIO;
	if (fclose(f) != 0 && !err)
		err = errno ? errno : EIO;
	if (err) {
		say("%s: %s", path, strerror(err));
		return -1;
	}
	return 0;
}

static int replay(struct app_ctx *app)
{
	const struct options *o = app->o;
	const uint32_t slots = 1536;
	struct esb_pipe_cfg cfg = o->pipe;
	struct esb_pipe_stats st;
	struct esb_ring_view view = { 0 };
	struct stat sb;
	struct esb_pipe *p = NULL;
	struct fixes fixes = { 0 };
	int64_t step_at[ESB_GAINS];
	float step_less_db[ESB_GAINS];
	int n_steps = 0, rc = 1;
	uint64_t n, completed, epoch = 0;
	struct timespec began, ended, cpu_began, cpu_ended;
	uint32_t *ctrl = NULL;
	uint32_t *cf32_packed = NULL;
	void *mapped = MAP_FAILED;
	size_t map_len = 0;
	size_t bytes_per_sample = (o->fmt == FMT_CF32) ? 8u : 4u;
	int fd = open(o->replay, O_RDONLY | O_CLOEXEC);

	if (fd < 0 || fstat(fd, &sb)) {
		say("%s: %s", o->replay, strerror(errno));
		if (fd >= 0)
			close(fd);
		return 1;
	}
	n = (uint64_t)sb.st_size / ((uint64_t)ESB_SLICE_SAMPLES * bytes_per_sample);
	if (!n) {
		say("%s: not a recording of whole slices", o->replay);
		close(fd);
		return 1;
	}
	map_len = (size_t)(n * (uint64_t)ESB_SLICE_SAMPLES * bytes_per_sample);
	mapped = mmap(NULL, map_len, PROT_READ | (o->fmt == FMT_CI16 ? PROT_WRITE : 0), MAP_PRIVATE, fd, 0);
	close(fd);
	ctrl = malloc((size_t)(n + slots + 65) * sizeof(*ctrl));
	if (mapped == MAP_FAILED || !ctrl) {
		say("%s: cannot map recording or allocate ring control", o->replay);
		goto out;
	}

	const uint8_t *slices_ptr = (const uint8_t *)mapped;

	if (o->fmt == FMT_CI16) {
		uint32_t *words = mapped;

		for (uint64_t i = 0; i < n * ESB_SLICE_SAMPLES; i++) {
			int vi = (int16_t)(words[i] & 0xffffu);
			int vq = (int16_t)(words[i] >> 16);

			words[i] = pack14(vi, vq);
		}
	} else if (o->fmt == FMT_CF32) {
		cf32_packed = malloc((size_t)n * ESB_SLICE_BYTES);
		if (!cf32_packed) {
			say("%s: out of memory converting cf32", o->replay);
			goto out;
		}
		const float *fl = (const float *)mapped;
		uint64_t ns = n * ESB_SLICE_SAMPLES;

		for (uint64_t i = 0; i < ns; i++) {
			float fi = fl[2 * i] * 8191.0f;
			float fq = fl[2 * i + 1] * 8191.0f;
			int vi = isfinite(fi) ? (fi > 8191.0f ? 8191 : fi < -8192.0f ? -8192 : (int)lroundf(fi)) : 0;
			int vq = isfinite(fq) ? (fq > 8191.0f ? 8191 : fq < -8192.0f ? -8192 : (int)lroundf(fq)) : 0;

			cf32_packed[i] = pack14(vi, vq);
		}
		slices_ptr = (const uint8_t *)cf32_packed;
	}

	for (uint64_t i = 0; i < n + slots + 65; i++)
		ctrl[i] = (uint32_t)ESB_SLICE_BYTES << 16;
	completed = n;
	view.completed = &completed;
	view.ctrl = ctrl;
	view.slices = slices_ptr;
	view.n_slices = (uint32_t)(n + slots + 65);
	view.slots = slots;
	view.final = 1;
	view.dual_rx = cfg.dual_rx ? 1 : 0;
	if (!o->drop_given)
		cfg.drop_s = 1e9;

	clock_gettime(CLOCK_MONOTONIC, &began);
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_began);
	if (o->gps && read_fixes(o->gps, &fixes)) {
		say("%s: could not read GPS fixes", o->gps);
		goto out;
	}
	if (o->gain_steps && (n_steps = gain_steps(o->gain_steps, cfg.fs, step_at, step_less_db)) < 0) {
		say("--gain-steps: invalid format");
		goto out;
	}
	p = esb_pipe_new(&cfg, &view, emit_pcap, emit_event, app->sink);
	if (!p) {
		say("cannot create pipeline");
		goto out;
	}
	pthread_mutex_lock(&app->lock);
	esb_pipe_set_aoa_cal(p, &app->aoa_cal);
	if (app->focus_active)
		esb_pipe_set_target_focus(p, app->focus_addr, app->focus_extra_lo, app->focus_extra_hi);
	app->pipe = p;
	snprintf(app->state, sizeof(app->state), "replaying");
	pthread_mutex_unlock(&app->lock);

	if (fixes.n)
		epoch = fixes.v[0].utc_ns;
	for (size_t i = 0; i < fixes.n; i++)
		esb_pipe_fix(p, (int64_t)llround(((double)fixes.v[i].utc_ns - (double)epoch) / 1e9 * cfg.fs), &fixes.v[i]);
	free(fixes.v);
	fixes.v = NULL;
	for (int i = 0; i < n_steps; i++)
		esb_pipe_gain(p, step_at[i], step_less_db[i]);

	if (esb_pipe_start(p, 0, epoch)) {
		say("cannot start pipeline");
		goto out;
	}
	esb_pipe_drain(p, n);
	esb_pipe_stats(p, &st);
	clock_gettime(CLOCK_MONOTONIC, &ended);
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_ended);

	if (o->write_json_path) {
		char *jbuf = malloc(131072);

		if (!jbuf || build_devices_json(app, jbuf, 131072) <= 0 || write_text_file(o->write_json_path, jbuf)) {
			free(jbuf);
			goto out;
		}
		free(jbuf);
	}
	if (o->status) {
		char *sbuf = malloc(131072);

		if (sbuf && build_status_json(app, sbuf, 131072) > 0)
			(void)write_text_file(o->status, sbuf);
		free(sbuf);
	}

	printf("{\"slices\":%llu,\"bursts\":%llu,\"bursts_dropped\":%llu,\"images\":%llu,"
	       "\"packets\":%llu,\"packets_confirmed\":%llu,\"duplicates\":%llu,"
	       "\"devices_total\":%d,\"devices_confirmed\":%d,\"pcap_records\":%llu,"
	       "\"events\":%llu,\"converted\":%llu,\"located\":%llu,"
	       "\"ddc_fast\":%llu,\"ddc_mrc\":%llu,\"ddc_ortho\":%llu,\"chase_repaired\":%llu,"
	       "\"seconds\":%.6f,\"elapsed_s\":%.6f,\"cpu_s\":%.6f}\n",
	       (unsigned long long)st.slices, (unsigned long long)st.bursts,
	       (unsigned long long)st.bursts_dropped, (unsigned long long)st.images,
	       (unsigned long long)st.packets, (unsigned long long)st.packets_confirmed,
	       (unsigned long long)st.duplicates, st.devices_total, st.devices_confirmed,
	       (unsigned long long)atomic_load(&app->sink->pcap_records),
	       (unsigned long long)atomic_load(&app->sink->events),
	       (unsigned long long)st.converted, (unsigned long long)st.located,
	       (unsigned long long)st.ddc_fast, (unsigned long long)st.ddc_mrc,
	       (unsigned long long)st.ddc_ortho, (unsigned long long)st.chase_repaired,
	       (double)n * (double)esb_ring_slice_samples(&view) / cfg.fs,
	       (double)(ended.tv_sec - began.tv_sec) + (double)(ended.tv_nsec - began.tv_nsec) / 1e9,
	       (double)(cpu_ended.tv_sec - cpu_began.tv_sec) + (double)(cpu_ended.tv_nsec - cpu_began.tv_nsec) / 1e9);

	rc = 0;
out:
	pthread_mutex_lock(&app->lock);
	app->pipe = NULL;
	snprintf(app->state, sizeof(app->state), "done");
	pthread_mutex_unlock(&app->lock);
	esb_pipe_free(p);
	free(fixes.v);
	free(ctrl);
	free(cf32_packed);
	if (mapped != MAP_FAILED)
		munmap(mapped, map_len);
	return rc;
}

/* ---- live unit radio session (reuses sniffer/src/radio.c) ------------------------------------- */

static int dev_ctl(void *ctx, const uint32_t *addr, const uint32_t *val, int n, uint32_t read_addr,
		   uint32_t *read, int n_read)
{
	struct device *d = ctx;
	struct w1700k_sdr_ctl c = { .count = (uint32_t)n, .read_count = (uint32_t)n_read,
				    .read_address = read_addr, .timeout_ms = 2000 };

	for (int i = 0; i < n; i++) {
		c.address[i] = addr[i];
		c.value[i] = val[i];
	}
	if (ioctl(d->fd, W1700K_SDR_CTL, &c) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	for (int i = 0; i < n_read; i++)
		read[i] = c.read[i];
	return 0;
}

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	usleep((useconds_t)ms * 1000);
}

static int dev_open(struct device *d, const char *path)
{
	struct w1700k_sdr_info info = { 0 };

	d->fd = open(path, O_RDWR | O_CLOEXEC);
	if (d->fd < 0 || ioctl(d->fd, W1700K_SDR_GET_INFO, &info) < 0) {
		say("%s: %s", path, strerror(errno));
		if (d->fd >= 0) {
			close(d->fd);
			d->fd = -1;
		}
		return -1;
	}
	if (info.abi_version != W1700K_SDR_ABI_VERSION ||
	    (info.capabilities & (W1700K_SDR_CAP_STREAM_RX | W1700K_SDR_CAP_CTL)) !=
	    (W1700K_SDR_CAP_STREAM_RX | W1700K_SDR_CAP_CTL)) {
		say("%s: driver ABI %u, this program's %u", path, info.abi_version, W1700K_SDR_ABI_VERSION);
		close(d->fd);
		d->fd = -1;
		return -1;
	}
	return 0;
}

static int dev_map(struct device *d)
{
	struct w1700k_sdr_stream_rx g = { 0 };
	const struct w1700k_sdr_stream_ring *ring;

	if (d->map) {
		munmap(d->map, d->map_len);
		d->map = NULL;
	}
	if (ioctl(d->fd, W1700K_SDR_STREAM_RX, &g) < 0 || g.slice_bytes != ESB_SLICE_BYTES) {
		say("stream ring geometry: %s", strerror(errno));
		return -1;
	}
	d->map_len = (size_t)g.header_bytes + (size_t)g.slices * g.slice_bytes;
	d->map = mmap(NULL, d->map_len, PROT_READ, MAP_SHARED, d->fd, 0);
	if (d->map == MAP_FAILED) {
		d->map = NULL;
		say("mapping stream ring: %s", strerror(errno));
		return -1;
	}
	ring = d->map;
	d->view = (struct esb_ring_view){
		.completed = (const uint64_t *)&ring->completed,
		.ctrl = ring->ctrl,
		.slices = (const uint8_t *)d->map + g.header_bytes,
		.n_slices = g.slices,
		.slots = g.slots,
	};
	return 0;
}

static void dev_unmap(struct device *d)
{
	if (d->map)
		munmap(d->map, d->map_len);
	d->map = NULL;
}

static void *pump_main(void *arg)
{
	struct device *d = arg;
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

static void stream_stop(struct device *d, const struct radio_io *io, uint32_t req)
{
	struct radio_err err;
	uint32_t res;

	while (!atomic_load(&d->done)) {
		pthread_kill(d->pump, SIGUSR1);
		usleep(10000);
	}
	pthread_join(d->pump, NULL);
	for (int waited = 0; waited < 6000 && radio_acked(io, req, &res, &err) == 0; waited += 100)
		usleep(100000);
}

static int stream_start(struct device *d, const struct radio_io *io, uint32_t *req, struct radio_err *err)
{
	const uint32_t args[4] = {
		RADIO_PACKING_RAW,
		d->view.dual_rx ? RADIO_STREAM_PATHS_TWO : RADIO_STREAM_PATHS_ONE,
		0, 0,
	};
	uint32_t res = 0, word = 0;

	if (radio_post(io, RADIO_OP_STREAM, args, req, err))
		return -1;
	usleep(50000);
	int ack = radio_acked(io, *req, &res, err);

	if (ack != 0) {
		if (ack > 0)
			snprintf(err->text, sizeof(err->text), "WM refused stream (result %#x)", res);
		return -1;
	}
	d->rx = (struct w1700k_sdr_stream_rx){
		.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX, .idle_ms = 300,
		.go_address = MT7996_PROBE_WM_GO, .go_value = MT7996_PROBE_GO_MAGIC,
		.stop_address = MT7996_PROBE_WM_GO, .stop_value = MT7996_PROBE_STOP_MAGIC,
	};
	atomic_store(&d->done, 0);
	if (pthread_create(&d->pump, NULL, pump_main, d)) {
		const uint32_t stop_addr = MT7996_PROBE_WM_GO, stop_val = MT7996_PROBE_STOP_MAGIC;

		io->ctl(io->ctx, &stop_addr, &stop_val, 1, 0, NULL, 0);
		snprintf(err->text, sizeof(err->text), "no thread for pump");
		return -1;
	}
	for (int waited = 0; waited < 10000 && !stopping; waited += 100) {
		usleep(100000);
		if (atomic_load(&d->done))
			break;
		if (!io->ctl(io->ctx, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && !word)
			return 0;
	}
	stream_stop(d, io, *req);
	snprintf(err->text, sizeof(err->text), stopping ? "stopped while starting stream" : "producer did not take go word");
	return -1;
}

static void write_file(const char *path, const char *text)
{
	char tmp[PATH_MAX];
	FILE *f;
	int n;

	if (!path)
		return;
	n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if (n < 0 || (size_t)n >= sizeof(tmp))
		return;
	f = fopen(tmp, "w");
	if (!f)
		return;
	int werr = (fputs(text, f) == EOF) || ferror(f);
	int cerr = fclose(f);

	if (werr || cerr != 0) {
		unlink(tmp);
		return;
	}
	rename(tmp, path);
}

static void write_status(struct app_ctx *app)
{
	if (!app->o->status)
		return;
	char *buf = malloc(131072);

	if (!buf)
		return;
	build_status_json(app, buf, 131072);
	write_file(app->o->status, buf);
	free(buf);
}

static int state_owned_by_other(const char *path, const char *self_session, char *owner, size_t owner_cap)
{
	if (owner && owner_cap > 0)
		owner[0] = '\0';
	if (!path || !*path)
		return 0;
	FILE *f = fopen(path, "r");

	if (!f)
		return 0;
	char buf[4096];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	if (n == 0)
		return 0;

	char sess[32] = "", fboot[64] = "";
	long pid = 0;
	int have_sess = 0, have_boot = 0, have_pid = 0;
	const char *p = json_skip_ws(buf);

	if (*p != '{')
		return 0;
	p++;
	int depth = 1;
	int expect_key = 1;

	while (*p && depth > 0) {
		p = json_skip_ws(p);
		if (*p == '{' || *p == '[') {
			depth++;
			p++;
			continue;
		}
		if (*p == '}' || *p == ']') {
			depth--;
			p++;
			continue;
		}
		if (depth == 1 && *p == ',') {
			expect_key = 1;
			p++;
			continue;
		}
		if (depth == 1 && *p == ':') {
			expect_key = 0;
			p++;
			continue;
		}
		if (*p == '"') {
			char key[32];
			const char *ks = p;

			if (depth == 1 && expect_key && json_parse_string(&p, key, sizeof(key))) {
				const char *q = json_skip_ws(p);

				expect_key = 0;
				if (*q == ':') {
					q = json_skip_ws(q + 1);
					if (!strcmp(key, "session") && json_parse_string(&q, sess, sizeof(sess))) {
						have_sess = 1;
						p = q;
						continue;
					}
					if (!strcmp(key, "boot_id") && json_parse_string(&q, fboot, sizeof(fboot))) {
						have_boot = 1;
						p = q;
						continue;
					}
					if (!strcmp(key, "pid") && json_parse_int(&q, &pid)) {
						have_pid = 1;
						p = q;
						continue;
					}
				}
			} else {
				p = ks + 1;
				while (*p && *p != '"') {
					if (*p == '\\' && p[1])
						p += 2;
					else
						p++;
				}
				if (*p == '"')
					p++;
			}
			continue;
		}
		p++;
	}
	if (!have_sess || !sess[0])
		return 0;
	if (!strcmp(sess, self_session) && (!have_pid || pid <= 0))
		return 0;
	if (have_boot && fboot[0]) {
		char cur_boot[64] = "";
		FILE *bf = fopen("/proc/sys/kernel/random/boot_id", "r");

		if (bf) {
			if (fscanf(bf, "%63s", cur_boot) != 1)
				cur_boot[0] = '\0';
			fclose(bf);
		}
		if (cur_boot[0] && strcmp(cur_boot, fboot) != 0)
			return 0;
	}
	if (have_pid && pid > 0) {
		if (pid == (long)getpid())
			return 0;
		if (kill((pid_t)pid, 0) < 0 && errno == ESRCH)
			return 0;
	}
	static const char *const busy_sessions[] = {
		"sniffer", "elrs", "esb", "droneid", "spectrum",
		"radar", "tx", "ddc", "fpv", "auracast", "ism", "sdr",
	};

	for (size_t i = 0; i < sizeof(busy_sessions) / sizeof(busy_sessions[0]); i++) {
		if (!strcmp(sess, busy_sessions[i])) {
			if (owner && owner_cap > 0)
				snprintf(owner, owner_cap, "%s", sess);
			return 1;
		}
	}
	return 0;
}

static void publish_state(struct app_ctx *app, int up)
{
	const struct options *o = app->o;
	char text[1536], boot[64] = "";
	struct timespec t;
	FILE *f;

	if (!o->state)
		return;
	if (!up) {
		unlink(o->state);
		return;
	}
	pthread_mutex_lock(&app->lock);
	double lo_hz = o->pipe.lo_hz;
	double fs = o->pipe.fs;
	int gain_mode = o->gain_mode;
	int filter_mhz = o->filter_mhz;
	pthread_mutex_unlock(&app->lock);
	f = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (f) {
		if (fscanf(f, "%63s", boot) != 1)
			boot[0] = 0;
		fclose(f);
	}
	clock_gettime(CLOCK_BOOTTIME, &t);
	snprintf(text, sizeof(text),
		 "{\"boot_id\": \"%s\", \"loaded\": true, \"band\": 0, \"lo_lock\": {}, \"bands\": {"
		 "\"0\": {\"lo_hz\": %.0f, \"sample_rate\": %.0f, \"capture_rate\": %.0f}, "
		 "\"1\": {\"lo_hz\": 5250000000, \"sample_rate\": 320000000, \"capture_rate\": 320000000}, "
		 "\"2\": {\"lo_hz\": 6105000000, \"sample_rate\": 320000000, \"capture_rate\": 320000000}}, "
		 "\"bands_ready\": [0, 1, 2], \"packing\": null, \"link_mbps\": null, \"packing_manual\": null, "
		 "\"filter_follows_rate\": true, \"rf\": {"
		 "\"0\": {\"lo_hz\": %.0f, \"agc\": %s, \"lna\": null, \"lpf\": null, \"filter_mhz\": %d}, "
		 "\"1\": {\"lo_hz\": 5250000000, \"agc\": true, \"lna\": null, \"lpf\": null, \"filter_mhz\": 320}, "
		 "\"2\": {\"lo_hz\": 6105000000, \"agc\": true, \"lna\": null, \"lpf\": null, \"filter_mhz\": 320}}, "
		 "\"synth_locked\": [true, true, true], \"session\": \"esb\", \"pid\": %ld, "
		 "\"busy\": \"sniffing nRF24/ESB on the unit (w1700k-esb stop frees the radio)\", "
		 "\"busy_since\": %.2f}",
		 boot, lo_hz, fs, fs, lo_hz,
		 gain_mode == GAIN_AGC ? "true" : "false", filter_mhz,
		 (long)getpid(), (double)t.tv_sec + (double)t.tv_nsec / 1e9);
	write_file(o->state, text);
}

static int read_eeprom(const char *path, uint8_t *image)
{
	uint8_t *file = malloc(16384);

	if (!file)
		return -1;
	FILE *f = fopen(path, "rb");
	size_t n = f ? fread(file, 1, 16384, f) : 0;

	if (f)
		fclose(f);
	if ((n != 16384 && n != RADIO_EEPROM_BYTES) || file[0] != 0x90 || file[1] != 0x79) {
		free(file);
		return -1;
	}
	for (size_t i = RADIO_EEPROM_BYTES; i < n; i++) {
		if (file[i] != 0x00 && file[i] != 0xff) {
			free(file);
			return -1;
		}
	}
	memcpy(image, file, RADIO_EEPROM_BYTES);
	free(file);
	return 0;
}

static float fixed_gain_less_db(int lna, int lpf)
{
	/* Measured MT7996 RXGAIN steps from phy.h:136-138:
	 * LNA 4->3 -5.6 dB, 3->2 -5.8 dB, 2->1 -6.1 dB, 1->0 -6.8 dB;
	 * LPF 9->1 ~2 dB/step; LPF 0 does not follow the 2 dB slope. */
	static const float lna_less_db[5] = { 24.3f, 17.5f, 11.4f, 5.6f, 0.0f };

	for (int i = 0; i < RUNGS; i++)
		if (ladder[i][0] == lna && ladder[i][1] == lpf)
			return ladder_less_db[i];
	if (lna < 0 || lna > 4 || lpf < 1 || lpf > 9)
		return ESB_GAIN_UNKNOWN;
	return lna_less_db[lna] + 2.0f * (float)(9 - lpf);
}

static int session(struct app_ctx *app)
{
	struct options *o = app->o;
	struct device *d = app->dev;
	const struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = d };
	struct radio_err err = { "" };
	struct esb_pipe *p = NULL;
	uint8_t *eeprom = malloc(RADIO_EEPROM_BYTES);
	uint32_t req = 0;
	int rung = 0, quiet = 0, streaming = 0, again = 1, state_owned = 0;
	char foreign_owner[32] = "";

	if (state_owned_by_other(o->state, "esb", foreign_owner, sizeof(foreign_owner))) {
		free(eeprom);
		set_error(app, "radio busy: owned by %s", foreign_owner);
		return 1;
	}
	if (!eeprom) {
		set_error(app, "out of memory for EEPROM buffer");
		return 1;
	}

	pthread_mutex_lock(&app->lock);
	struct radio_plan plan = {
		.lo_hz = (uint64_t)o->pipe.lo_hz,
		.bw = o->pipe.fs == 160e6 ? 2 : o->pipe.fs == 80e6 ? 1 : 0,
		.filter_mhz = (uint32_t)o->filter_mhz,
		.lna = o->gain_mode == GAIN_AGC ? -1 : o->gain_mode == GAIN_AUTO ? ladder[0][0] : o->lna,
		.lpf = o->gain_mode == GAIN_AUTO ? ladder[0][1] : o->lpf,
	};
	int init_gm = o->gain_mode, init_lna = o->lna, init_lpf = o->lpf;
	int active_gm = init_gm, active_lna = init_lna, active_lpf = init_lpf;
	int active_filter_mhz = o->filter_mhz;
	struct esb_pipe_cfg cfg = o->pipe;

	snprintf(app->state, sizeof(app->state), "loading");
	app->error[0] = '\0';
	app->rung = rung;
	pthread_mutex_unlock(&app->lock);
	write_status(app);

	dev_unmap(d);
	if (system(o->load)) {
		free(eeprom);
		set_error(app, "firmware load failed (%s)", o->load);
		return 1;
	}
	if (read_eeprom(o->eeprom, eeprom)) {
		free(eeprom);
		set_error(app, "%s is not a valid calibration EEPROM", o->eeprom);
		return 1;
	}
	if (ioctl(d->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0 && errno != EBUSY) {
		free(eeprom);
		set_error(app, "host ownership: %s", strerror(errno));
		return 1;
	}
	if (radio_bring_up(&io, &plan, eeprom, &err) || dev_map(d)) {
		free(eeprom);
		set_error(app, "%s", err.text[0] ? err.text : "cannot map ring");
		return 1;
	}
	free(eeprom);
	d->view.dual_rx = cfg.dual_rx ? 1 : 0;

	if (d->view.n_slices > d->view.slots + 64) {
		double keeps = 0.8 * (double)(d->view.n_slices - d->view.slots - 64) *
			       (double)esb_ring_slice_samples(&d->view) / cfg.fs;

		if (!o->drop_given || cfg.drop_s > keeps)
			cfg.drop_s = keeps;
	}

	p = esb_pipe_new(&cfg, &d->view, emit_pcap, emit_event, app->sink);
	if (!p) {
		set_error(app, "no memory for pipeline");
		dev_unmap(d);
		return 1;
	}
	if (init_gm == GAIN_AGC)
		esb_pipe_gain(p, 0, ESB_GAIN_UNKNOWN);
	else if (init_gm == GAIN_FIXED)
		esb_pipe_gain(p, 0, fixed_gain_less_db(init_lna, init_lpf));
	pthread_mutex_lock(&app->lock);
	esb_pipe_set_aoa_cal(p, &app->aoa_cal);
	if (app->focus_active)
		esb_pipe_set_target_focus(p, app->focus_addr, app->focus_extra_lo, app->focus_extra_hi);
	app->pipe = p;
	pthread_mutex_unlock(&app->lock);

	while (!stopping) {
		uint64_t from = esb_ring_completed(&d->view);

		if (stream_start(d, &io, &req, &err)) {
			set_error(app, "%s", err.text);
			break;
		}
		streaming = 1;
		{
			const uint64_t come = esb_ring_completed(&d->view) - from;
			const double since = (double)come * (double)esb_ring_slice_samples(&d->view) / cfg.fs;

			if (esb_pipe_start(p, from, wall_ns() - (since < 15.0 ? (uint64_t)llround(since * 1e9) : 0))) {
				set_error(app, "cannot start pipeline threads");
				break;
			}
		}
		locator_stream(p);
		publish_state(app, 1);
		state_owned = 1;
		pthread_mutex_lock(&app->lock);
		snprintf(app->state, sizeof(app->state), "sniffing");
		app->error[0] = '\0';
		pthread_mutex_unlock(&app->lock);
		esb_pipe_set_emit_events(p, esb_http_has_clients(app->sink->http));
		write_status(app);

		int status_tick = 0;

		while (!stopping && !atomic_load(&d->done)) {
			usleep(GAIN_POLL_US);
			if (stopping || atomic_load(&d->done))
				break;
			esb_pipe_set_emit_events(p, esb_http_has_clients(app->sink->http));
			int peak = esb_pipe_take_peak(p);
			int clips = esb_pipe_take_clips(p);
			int hots = esb_pipe_take_hots(p);
			int gain_stepped = 0;

			pthread_mutex_lock(&app->lock);
			int do_gain = app->pending_gain_change;
			int cur_gm = app->o->gain_mode;
			int gm = app->req_gain_mode, rlna = app->req_lna, rlpf = app->req_lpf;
			int do_filter = app->pending_filter, rf_mhz = app->req_filter_mhz;
			int do_status = app->pending_status_flush;
			int focus_on = app->focus_active;
			int focus_base_flt = app->focus_saved_filter_mhz > 0 ? app->focus_saved_filter_mhz : active_filter_mhz;
			app->pending_gain_change = 0;
			app->pending_filter = 0;
			app->pending_status_flush = 0;
			pthread_mutex_unlock(&app->lock);

			/* Dynamic RF analog filter narrowing while target focus is active: automatically
			 * tracks the locked channel span (narrowing to 20/40/80/160 MHz, never wider than
			 * the saved pre-focus filter, and widening back if a new hop channel is discovered). */
			if (focus_on && !do_filter) {
				struct esb_focus_info fi;

				esb_pipe_get_target_focus(p, &fi);
				int want_flt = focus_narrow_filter_mhz(cfg.lo_hz, fi.ch_lo, fi.ch_hi, focus_base_flt);

				if (want_flt != active_filter_mhz) {
					do_filter = 1;
					rf_mhz = want_flt;
					pthread_mutex_lock(&app->lock);
					if (!app->pending_filter)
						app->o->filter_mhz = want_flt;
					pthread_mutex_unlock(&app->lock);
				}
			}

			if (do_filter) {
				if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, 0, (uint32_t)rf_mhz, 0, NULL, &err) < 0) {
					say("filter %d MHz failed: %s", rf_mhz, err.text);
					pthread_mutex_lock(&app->lock);
					if (!app->pending_filter)
						app->o->filter_mhz = active_filter_mhz;
					pthread_mutex_unlock(&app->lock);
				} else {
					active_filter_mhz = rf_mhz;
				}
			}
			if (do_gain) {
				int gain_ok = 0;

				if (gm == GAIN_AGC) {
					if (!radio_gain(&io, -1, 0, &err)) {
						esb_pipe_gain(p, esb_pipe_newest(p), ESB_GAIN_UNKNOWN);
						gain_ok = 1;
					} else {
						say("gain agc failed: %s", err.text);
					}
				} else if (gm == GAIN_FIXED) {
					if (!radio_gain(&io, rlna, rlpf, &err)) {
						esb_pipe_gain(p, esb_pipe_newest(p), fixed_gain_less_db(rlna, rlpf));
						gain_ok = 1;
					} else {
						say("gain %d,%d failed: %s", rlna, rlpf, err.text);
					}
				} else {
					if (!radio_gain(&io, ladder[0][0], ladder[0][1], &err)) {
						rung = 0;
						quiet = 0;
						esb_pipe_gain(p, esb_pipe_newest(p), ladder_less_db[0]);
						gain_ok = 1;
					} else {
						say("gain auto failed: %s", err.text);
					}
				}
				if (gain_ok) {
					active_gm = gm;
					if (gm == GAIN_FIXED) {
						active_lna = rlna;
						active_lpf = rlpf;
					}
				} else {
					pthread_mutex_lock(&app->lock);
					if (!app->pending_gain_change) {
						app->o->gain_mode = active_gm;
						app->o->lna = active_lna;
						app->o->lpf = active_lpf;
					}
					pthread_mutex_unlock(&app->lock);
				}
			} else if (cur_gm == GAIN_AUTO) {
				int to = rung;

				quiet = (clips < CLIP_LOOKS_UP && hots < HOT_LOOKS_UP) ? quiet + 1 : 0;
				if (peak >= CLIP && clips >= CLIP_LOOKS_STEP && rung + 1 < RUNGS)
					to = rung + 1;
				else if (quiet >= QUIET_TICKS && rung > 0)
					to = rung - 1;
				if (to != rung) {
					esb_pipe_gain(p, esb_pipe_newest(p), ladder_less_db[to]);
					if (!radio_gain(&io, ladder[to][0], ladder[to][1], &err)) {
						rung = to;
						quiet = 0;
						gain_stepped = 1;
					} else {
						esb_pipe_gain(p, esb_pipe_newest(p), ladder_less_db[rung]);
					}
				}
			}
			pthread_mutex_lock(&app->lock);
			app->rung = rung;
			pthread_mutex_unlock(&app->lock);
			if (++status_tick >= STATUS_TICKS || do_filter || do_gain || gain_stepped || do_status) {
				status_tick = 0;
				write_status(app);
			}
			if (do_filter || do_gain)
				publish_state(app, 1);
		}
		locator_stream(NULL);
		esb_pipe_stop(p);
		stream_stop(d, &io, req);
		streaming = 0;
		if (stopping) {
			again = 0;
			break;
		}
		say("stream ended (pump %d); restarting", d->rc);
		if (radio_wait_running(&io, 1000, &err)) {
			set_error(app, "%s", err.text);
			break;
		}
	}

	if (stopping)
		again = 0;
	if (streaming) {
		locator_stream(NULL);
		esb_pipe_stop(p);
		stream_stop(d, &io, req);
	}
	pthread_mutex_lock(&app->lock);
	app->pipe = NULL;
	pthread_mutex_unlock(&app->lock);
	esb_pipe_free(p);
	if (state_owned)
		publish_state(app, 0);
	dev_unmap(d);
	return again;
}

static int start_servers(struct options *o, struct sink *sink, struct app_ctx *app)
{
	uint8_t preamble[ESB_CAP_PREAMBLE_LEN];

	esb_cap_preamble(preamble);
	if (o->pcap_port >= 0) {
		sink->pcap_srv = server_new(o->listen, o->pcap_port, preamble, sizeof(preamble), PCAP_RING_BYTES);
		if (!sink->pcap_srv || (o->pcap_unix && server_add_unix(sink->pcap_srv, o->pcap_unix)) ||
		    server_start(sink->pcap_srv)) {
			say("cannot serve PCAP on %s:%d", o->listen, o->pcap_port);
			return -1;
		}
	}
	sink->http = esb_http_new(o->listen, o->http_port, HTTP_RING_BYTES,
				  on_http_status, on_http_devices, on_http_control, app);
	if (sink->http) {
		esb_http_set_aoa_cb(sink->http, on_http_aoa);
		esb_http_set_rc_cb(sink->http, on_http_rc);
	}
	if (!sink->http || esb_http_start(sink->http)) {
		say("cannot serve HTTP on %s:%d", o->listen, o->http_port);
		return -1;
	}
	return 0;
}

static void stop_servers(struct sink *sink, int flush_ms)
{
	/* Stop HTTP before PCAP so HTTP status callbacks never dereference a freed pcap_srv. */
	if (sink->http) {
		esb_http_stop(sink->http, flush_ms);
		sink->http = NULL;
	}
	if (sink->pcap_srv) {
		server_stop(sink->pcap_srv, flush_ms);
		sink->pcap_srv = NULL;
	}
}

int main(int argc, char **argv)
{
	struct options o = {
		.device = "/dev/w1700k-sdr",
		.listen = "10.77.0.1",
		.pcap_port = ESB_DEFAULT_PCAP_PORT,
		.http_port = ESB_DEFAULT_HTTP_PORT,
		.load = "/usr/sbin/w1700k-sniffer load",
		.eeprom = "/run/w1700k-sniffer/eeprom.bin",
		.pump_cpu = -1,
		.gps_baud = 921600,
		.pipe = {
			.fs = ESB_DEFAULT_FS,
			.lo_hz = ESB_DEFAULT_LO_HZ,
			.workers = 2,
			.pump_cpu = -1,
			.dual_rx = 1,
			.follow = 1,
			.rate_mask = ESB_RATE_MASK_ALL,
			.include_payload = 1,
			.try_rc_gfsk = 1,
			.try_rc_dsss = 1,
			.events_sock_path = "/tmp/w1700k-events.sock",
			.have_noise = 1,
			.noise_dbm = -95.0f,
			.open_db = 10.0f,
			.strong_db = 14.0f,
			.max_burst_us = 3200.0,
			.drop_s = 1e9,
		},
	};
	esb_scan_cfg_default(&o.pipe.scan);
	esb_track_cfg_default(&o.pipe.track);

	struct sigaction sa = { .sa_handler = on_signal };
	struct sink sink = { 0 };
	struct device dev = { .fd = -1, .cpu = -1 };
	struct app_ctx app = { .o = &o, .sink = &sink, .dev = &dev, .state = "starting" };
	int wait_s = 5, rc = 0;

	if (parse(argc, argv, &o))
		return usage();
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGUSR1, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	pthread_mutex_init(&sink.lock, NULL);
	pthread_mutex_init(&app.lock, NULL);
	aoa_cal_load(&app.aoa_cal,
		     (o.pipe.aoa_cal_path && *o.pipe.aoa_cal_path) ? o.pipe.aoa_cal_path : AOA_RUN_CAL_PATH,
		     AOA_ETC_CAL_PATH);
	locator.o = &o;

	if (o.gps_only) {
		char text[512];

		if (!o.gps || o.replay)
			return usage();
		if (pthread_create(&locator.thread, NULL, locator_main, &locator))
			return 1;
		atomic_store(&locator.started, 1);
		while (!stopping) {
			sleep(1);
			locator_report(text, sizeof(text));
			puts(text);
			fflush(stdout);
			write_status(&app);
		}
		atomic_store(&locator.quit, 1);
		pthread_join(locator.thread, NULL);
		return 0;
	}

	if (o.write_path) {
		uint8_t preamble[ESB_CAP_PREAMBLE_LEN];

		esb_cap_preamble(preamble);
		sink.file_path = o.write_path;
		sink.file = fopen(o.write_path, "wbe");
		if (!sink.file) {
			say("%s: %s", o.write_path, strerror(errno));
			return 1;
		}
		if (fwrite(preamble, 1, sizeof(preamble), sink.file) != sizeof(preamble) ||
		    fflush(sink.file) == EOF) {
			say("%s: %s", o.write_path, strerror(errno));
			fclose(sink.file);
			return 1;
		}
	}

	if (o.replay) {
		if (o.serve_clients > 0) {
			struct esb_http_stats hs = { 0 };
			struct server_stats ps = { 0 };

			if (start_servers(&o, &sink, &app)) {
				stop_servers(&sink, 0);
				file_close(&sink);
				return 1;
			}
			for (int w = 0; w < 30000 && !stopping; w += 20) {
				if (sink.http)
					esb_http_stats(sink.http, &hs);
				if (sink.pcap_srv)
					server_stats(sink.pcap_srv, &ps);
				if (hs.sse_clients + ps.connected >= o.serve_clients)
					break;
				usleep(20000);
			}
		}
		rc = replay(&app);
		stop_servers(&sink, 2000);
		if (file_close(&sink))
			rc = 1;
		return rc;
	}

	if (start_servers(&o, &sink, &app)) {
		stop_servers(&sink, 0);
		file_close(&sink);
		return 1;
	}
	char foreign_owner[32] = "";

	if (state_owned_by_other(o.state, "esb", foreign_owner, sizeof(foreign_owner))) {
		say("radio busy: owned by %s", foreign_owner);
		pthread_mutex_lock(&app.lock);
		snprintf(app.state, sizeof(app.state), "error");
		snprintf(app.error, sizeof(app.error), "radio busy: owned by %s", foreign_owner);
		pthread_mutex_unlock(&app.lock);
		write_status(&app);
		stop_servers(&sink, 0);
		file_close(&sink);
		return 1;
	}
	dev.cpu = o.pump_cpu;
	o.pipe.pump_cpu = o.pump_cpu;
	if (dev_open(&dev, o.device)) {
		stop_servers(&sink, 0);
		file_close(&sink);
		return 1;
	}
	if (o.gps && !pthread_create(&locator.thread, NULL, locator_main, &locator))
		atomic_store(&locator.started, 1);

	while (!stopping && session(&app)) {
		char err_copy[256];

		pthread_mutex_lock(&app.lock);
		snprintf(err_copy, sizeof(err_copy), "%s", app.error);
		snprintf(app.state, sizeof(app.state), "waiting");
		pthread_mutex_unlock(&app.lock);
		say("%s; retry in %d s", err_copy, wait_s);
		write_status(&app);
		for (int i = 0; i < wait_s && !stopping; i++)
			sleep(1);
		wait_s = wait_s < 60 ? 2 * wait_s : 60;
	}
	if (atomic_load(&locator.started)) {
		atomic_store(&locator.quit, 1);
		pthread_join(locator.thread, NULL);
	}
	pthread_mutex_lock(&app.lock);
	snprintf(app.state, sizeof(app.state), "stopped");
	pthread_mutex_unlock(&app.lock);
	write_status(&app);
	stop_servers(&sink, 500);
	file_close(&sink);
	close(dev.fd);
	return 0;
}
