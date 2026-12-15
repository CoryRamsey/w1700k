// SPDX-License-Identifier: MIT
/*
 * w1700k-elrsd [--device DEV] [--listen ADDRESS] [--port N] [--rate 40|80|160] [--lo HZ]
 *              [--filter MHZ] [--gain auto|agc|LNA,LPF] [--mode all|tlm] [--workers N]
 *              [--noise-dbm DBM|none] [--cal DB] [--open-db DB] [--shed-ms MS] [--drop-ms MS]
 *              [--li-table FILE] [--pump-cpu N] [--gps PORT] [--gps-baud N] [--set-clock]
 *              [--load COMMAND] [--eeprom FILE] [--status FILE] [--state FILE]
 * w1700k-elrsd --replay FILE [--ci16] [--write FILE] [--serve-clients N] [--gps FILE]
 *              [--gain-steps S:DB[,S:DB]...] [--rate ...] [--lo ...] [--mode all|tlm]
 * w1700k-elrsd --gps-only --gps PORT [--gps-baud N] [--set-clock]
 *
 * Standalone ExpressLRS 2.4 GHz wideband passive sniffer.
 * Captures the full ISM 2.4 GHz ELRS band at 160 Msps (LO = 2437.9 MHz), locks links without
 * a binding phrase (CRC14 affine recovery + 32k FHSS seed search for LoRa; 32-bit sync word
 * for FLRC), reassembles CRSF/MAVLink telemetry, and serves live SSE JSON + embedded SPA on
 * TCP port 57013.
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

#include "elrs.h"
#include "meshtastic.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "w1700k_sdr.h"

#define HTTP_RING_BYTES (4u << 20)
#define GAIN_AUTO 0
#define GAIN_AGC 1
#define GAIN_FIXED 2
#define CLIP 7800
#define GAIN_POLL_US 100000		/* 10 Hz auto-gain control loop (100 ms tick) */
#define STATUS_TICKS 10			/* write status.json at ~1 Hz (every 10 ticks) */
#define CLIP_STREAK_STEP 3		/* 300 ms of sustained >=15% clipping before stepping down */
#define QUIET_TICKS 30			/* 3.0 s of low-clip ticks (leaky decay) before stepping up */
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
	0.0f, 4.0f, 8.0f, 9.6f, 13.6f, 15.4f, 19.4f, 25.5f, 32.3f, ELRS_GAIN_UNKNOWN,
};
_Static_assert(sizeof(ladder) / sizeof(ladder[0]) == sizeof(ladder_less_db) / sizeof(ladder_less_db[0]),
	       "ladder and ladder_less_db length mismatch");

struct options {
	const char *device, *replay, *write_path, *listen, *load, *eeprom, *status, *state, *gps, *gain_steps;
	const char *li_table_path;
	int port, ci16, gain_mode, lna, lpf, pump_cpu, filter_mhz, serve_clients, shed_given, drop_given;
	int dual_rx_set;
	int set_clock, gps_only;
	long gps_baud;
	struct elrs_pipe_cfg pipe;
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
	struct elrs_pipe *p;
	int open, err, ended;
	struct gps_stats stats;
	int have_fix, clock_err;
	struct gps_fix fix;
	uint64_t fix_ns, heard_ns;
	uint64_t clock_sets;
};

struct sink {
	struct elrs_http *http;
	FILE *file;
	const char *file_path;
	int file_err;
	pthread_mutex_t lock;
	_Atomic uint64_t events;
};

struct device {
	int fd;
	void *map;
	size_t map_len;
	struct elrs_ring_view view;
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
	struct elrs_pipe *pipe;
	const struct radio_io *io;
	char state[32];
	char error[256];
	int rung;
	int pending_gain_change;
	int req_gain_mode, req_lna, req_lpf;
	int pending_filter;
	int req_filter_mhz;
	int has_pending_psk;
	char pending_psk_b64[68];	/* runtime-only, zeroed on clear/exit, never echoed/logged */
	char *last_mesh_json;		/* final replay snapshot for GET /api/meshtastic */
	char *last_rc_links_json;	/* final replay snapshot for GET /api/links */
};

static const char *proto_mode_str(int pm)
{
	return pm == ELRS_PROTO_MESHTASTIC ? "meshtastic"
	     : pm == ELRS_PROTO_BOTH       ? "both"
					   : "elrs";
}

static void zero_buf(void *p, size_t n)
{
	volatile uint8_t *v = (volatile uint8_t *)p;

	while (n--)
		*v++ = 0;
}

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
	fputs("w1700k-elrsd: ", stderr);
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

static void emit_event(void *ctx, const char *json, size_t len)
{
	struct sink *k = ctx;

	if (!len)
		return;
	atomic_fetch_add(&k->events, 1);
	if (k->http && elrs_http_has_clients(k->http))
		elrs_http_emit(k->http, json, len);
	pthread_mutex_lock(&k->lock);
	if (k->file) {
		if (fwrite(json, 1, len, k->file) != len || fputc('\n', k->file) == EOF)
			file_failed_locked(k, errno);
	}
	pthread_mutex_unlock(&k->lock);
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
		"usage: w1700k-elrsd [--device DEV] [--listen ADDRESS] [--port N] [--rate 40|80|160] [--lo HZ]\n"
		"       [--filter MHZ] [--gain auto|agc|LNA,LPF] [--mode all|tlm|elrs|meshtastic|both]\n"
		"       [--mesh-preset AUTO|LONG_FAST|SHORT_FAST|SHORT_TURBO|LONG_MODERATE|MEDIUM_FAST] [--workers N]\n"
		"       [--dual-rx|--single-rx] [--noise-dbm DBM|none] [--cal DB] [--open-db DB] [--shed-ms MS] [--drop-ms MS]\n"
		"       [--li-table FILE] [--pump-cpu N] [--gps PORT] [--gps-baud 115200|230400|460800|921600]\n"
		"       [--set-clock] [--load COMMAND] [--eeprom FILE] [--status FILE] [--state FILE]\n"
		"       w1700k-elrsd --replay FILE [--dual-rx|--single-rx] [--ci16] [--write FILE] [--serve-clients N] [--gps FILE]\n"
		"       [--gain-steps S:DB[,S:DB]...] [--rate ...] [--lo ...] [--mode all|tlm] [--li-table FILE]\n"
		"       w1700k-elrsd --gps-only --gps PORT [--gps-baud N] [--set-clock]\n");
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

static int parse(int argc, char **argv, struct options *o)
{
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		long lv;
		double dv;

		if (!strcmp(a, "--ci16")) {
			o->ci16 = 1;
		} else if (!strcmp(a, "--dual-rx")) {
			o->pipe.dual_rx = 1;
			o->dual_rx_set = 1;
		} else if (!strcmp(a, "--single-rx")) {
			o->pipe.dual_rx = 0;
			o->dual_rx_set = 1;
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
		} else if (!strcmp(a, "--listen")) {
			struct in_addr addr;

			if (inet_pton(AF_INET, v, &addr) != 1) {
				say("--listen: invalid IPv4 address '%s'", v);
				return -1;
			}
			o->listen = v, i++;
		} else if (!strcmp(a, "--port")) {
			if (parse_long(a, v, 0, 65535, &lv))
				return -1;
			o->port = (int)lv, i++;
		} else if (!strcmp(a, "--serve-clients")) {
			if (parse_long(a, v, 0, 32, &lv))
				return -1;
			o->serve_clients = (int)lv, i++;
		} else if (!strcmp(a, "--gain-steps")) {
			o->gain_steps = v, i++;
		} else if (!strcmp(a, "--gps")) {
			o->gps = v, i++;
		} else if (!strcmp(a, "--gps-baud")) {
			if (parse_long(a, v, 115200, 921600, &lv))
				return -1;
			o->gps_baud = lv, i++;
		} else if (!strcmp(a, "--mode")) {
			if (!strcmp(v, "all")) {
				o->pipe.mode = ELRS_MODE_ALL;
				o->pipe.proto_mode = ELRS_PROTO_ELRS;
			} else if (!strcmp(v, "tlm")) {
				o->pipe.mode = ELRS_MODE_TLM;
				o->pipe.proto_mode = ELRS_PROTO_ELRS;
			} else if (!strcmp(v, "elrs")) {
				o->pipe.proto_mode = ELRS_PROTO_ELRS;
			} else if (!strcmp(v, "meshtastic")) {
				o->pipe.proto_mode = ELRS_PROTO_MESHTASTIC;
			} else if (!strcmp(v, "both")) {
				o->pipe.proto_mode = ELRS_PROTO_BOTH;
			} else {
				say("--mode: all, tlm, elrs, meshtastic, or both");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--mesh-preset")) {
			enum mesh_preset_id mp;

			if (mesh_preset_from_name(v, &mp) != 0) {
				say("--mesh-preset: AUTO, LONG_FAST, SHORT_FAST, SHORT_TURBO, LONG_MODERATE, or MEDIUM_FAST");
				return -1;
			}
			o->pipe.mesh_preset = (int)mp;
			i++;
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
		} else if (!strcmp(a, "--shed-ms")) {
			if (parse_double(a, v, 0.0, 1e6, &dv))
				return -1;
			o->pipe.shed_s = dv / 1e3, o->shed_given = 1, i++;
		} else if (!strcmp(a, "--drop-ms")) {
			if (parse_double(a, v, 0.0, 1e6, &dv))
				return -1;
			o->pipe.drop_s = dv / 1e3, o->drop_given = 1, i++;
		} else if (!strcmp(a, "--li-table")) {
			o->li_table_path = v, i++;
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
		} else {
			say("unknown option: %s", a);
			return -1;
		}
	}
	if (o->pipe.fs != 40e6 && o->pipe.fs != 80e6 && o->pipe.fs != 160e6) {
		say("--rate: 40, 80 or 160 (Msps)");
		return -1;
	}
	/* NCO_MAX = 1600 supports an exact 100 kHz LO grid at 160 Msps (including 2437.9 MHz). */
	if (o->pipe.lo_hz < 2.08e9 || o->pipe.lo_hz > 2.74e9 || fabs(remainder(o->pipe.lo_hz, 100e3)) > 1.0) {
		say("--lo: 2080 to 2740 MHz, a multiple of 100 kHz");
		return -1;
	}
	if (o->gps_baud != 115200 && o->gps_baud != 230400 && o->gps_baud != 460800 && o->gps_baud != 921600) {
		say("--gps-baud: 115200, 230400, 460800 or 921600");
		return -1;
	}
	if (o->replay && !o->dual_rx_set)
		o->pipe.dual_rx = 0;
	if (o->replay && o->pipe.dual_rx && o->ci16) {
		say("--dual-rx replay requires raw 14-bit beat format (cannot combine with --ci16)");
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
	if (o->li_table_path) {
		char err[256] = "";

		if (elrs_li_table_load(&o->pipe.li, o->li_table_path, err, sizeof(err))) {
			say("--li-table: %s", err);
			return -1;
		}
	}
	if (!o->filter_mhz)
		o->filter_mhz = (int)(o->pipe.fs / 1e6);
	o->pipe.filter_mhz = o->filter_mhz;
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
		set = elrs_pipe_fix(l->p, elrs_pipe_newest(l->p), fix);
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

static void locator_stream(struct elrs_pipe *p)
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
	struct elrs_sb sb;

	elrs_sb_init(&sb, text, size);
	pthread_mutex_lock(&l->lock);
	const uint64_t now = mono_ns();
	uint64_t heard_age = (l->heard_ns && now >= l->heard_ns) ? (now - l->heard_ns) : 0ull;
	uint64_t fix_age = (l->have_fix && now >= l->fix_ns) ? (now - l->fix_ns) : 0ull;

	int live = 0;

	if (!atomic_load(&l->started)) {
		state = "off";
	} else if (!l->open) {
		state = l->err == EBUSY ? "busy" : "absent";
		snprintf(error, sizeof(error), "%s", l->err ? strerror(l->err) : (l->ended ? "port closed" : ""));
	} else if (!l->heard_ns || heard_age > GPS_SILENT_NS) {
		state = "silent";
	} else if (l->have_fix && fix_age <= (uint64_t)(ELRS_FIX_KEEPS_S * 1e9)) {
		state = "fix";
		live = 1;
	} else {
		state = "searching";
		live = 1;
	}
	elrs_sb_printf(&sb, "{\"receiver\":\"%s\",\"why\":", state);
	elrs_sb_put_json_str(&sb, error);
	elrs_sb_printf(&sb,
		       ",\"dimensions\":%d,\"satellites\":%d,"
		       "\"sats_in_view\":%d,\"sats_with_snr\":%d,\"max_snr_db\":%d,"
		       "\"fix_age_s\":%.1f,\"sentences\":%llu,\"fixes\":%llu}",
		       !strcmp(state, "fix") ? l->fix.dims : 0,
		       !strcmp(state, "fix") ? l->fix.satellites : 0,
		       live ? l->stats.sats_in_view : 0,
		       live ? l->stats.sats_with_snr : 0,
		       live ? l->stats.max_snr_db : 0,
		       l->have_fix ? (double)fix_age / 1e9 : -1.0,
		       (unsigned long long)l->stats.sentences, (unsigned long long)l->stats.fixes);
	pthread_mutex_unlock(&l->lock);
	return (int)sb.len;
}

/* ---- status JSON and HTTP /api/control -------------------------------------------------------- */

static int build_status_json(struct app_ctx *app, char *buf, size_t cap)
{
	struct elrs_pipe_stats st = { 0 };
	struct elrs_http_stats hs = { 0 };
	char *links = malloc(32768);
	char gps_buf[384] = "{}";
	int rung, gain_mode, lna, lpf, filter_mhz, file_err = 0;
	char state[32], error[256], listen_buf[64];
	struct elrs_sb sb;

	if (!links)
		return 0;
	strcpy(links, "[]");
	pthread_mutex_lock(&app->lock);
	struct elrs_pipe *p = app->pipe;
	rung = app->rung;
	gain_mode = app->o->gain_mode;
	lna = app->o->lna;
	lpf = app->o->lpf;
	filter_mhz = app->o->filter_mhz;
	snprintf(state, sizeof(state), "%s", app->state);
	snprintf(error, sizeof(error), "%s", app->error);
	if (p) {
		elrs_pipe_stats(p, &st);
		elrs_pipe_links_json(p, links, 32768);
	}
	pthread_mutex_unlock(&app->lock);

	pthread_mutex_lock(&app->sink->lock);
	file_err = app->sink->file_err;
	pthread_mutex_unlock(&app->sink->lock);

	if (app->sink->http)
		elrs_http_stats(app->sink->http, &hs);
	locator_report(gps_buf, sizeof(gps_buf));

	int eff_lna = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? ladder[rung][0] : lna;
	int eff_lpf = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? ladder[rung][1] : lpf;
	const char *mode_s = (p ? st.mode : app->o->pipe.mode) == ELRS_MODE_TLM ? "tlm" : "all";
	int pm = p ? st.proto_mode : app->o->pipe.proto_mode;
	int mp = p ? st.mesh_preset : app->o->pipe.mesh_preset;

	snprintf(listen_buf, sizeof(listen_buf), "%s:%d", app->o->listen,
		 app->sink->http ? elrs_http_port(app->sink->http) : app->o->port);

	elrs_sb_init(&sb, buf, cap);
	elrs_sb_puts(&sb, "{\"state\":");
	elrs_sb_put_json_str(&sb, state);
	elrs_sb_puts(&sb, ",\"error\":");
	elrs_sb_put_json_str(&sb, error);
	if (file_err) {
		elrs_sb_puts(&sb, ",\"write_error\":");
		elrs_sb_put_json_str(&sb, strerror(file_err));
	}
	elrs_sb_puts(&sb, ",\"listen\":");
	elrs_sb_put_json_str(&sb, listen_buf);
	elrs_sb_printf(&sb,
		       ",\"listening\":%s,"
		       "\"sse_clients\":%d,\"http_requests\":%llu,\"bytes_sent\":%llu,"
		       "\"mode\":\"%s\",\"proto_mode\":\"%s\",\"mesh_preset\":\"%s\","
		       "\"rate_msps\":%d,\"lo_hz\":%.0f,\"filter_mhz\":%d,\"dual_rx\":%s,"
		       "\"gain\":\"%s\",\"lna\":%d,\"lpf\":%d,\"noise_dbm\":%.1f,"
		       "\"slices\":%llu,\"slices_lost\":%llu,\"bursts\":%llu,\"bursts_shed\":%llu,"
		       "\"bursts_dropped\":%llu,\"bursts_lapped\":%llu,\"images\":%llu,\"lora_pkts\":%llu,\"flrc_pkts\":%llu,"
		       "\"tlm_windows\":%llu,\"sync_scans\":%llu,\"ddc_fast\":%llu,\"ddc_mrc\":%llu,"
		       "\"packets\":%llu,\"links_locked\":%llu,\"active_links\":%d,\"rc_classified_links\":%d,"
		       "\"tlm_frames\":%llu,\"crsf_frames\":%llu,\"mavlink_frames\":%llu,"
		       "\"mesh_packets\":%llu,\"mesh_nodes\":%d,\"mesh_messages\":%d,"
		       "\"events\":%llu,\"converted\":%llu,\"queued\":%d,\"hi_queued\":%d,\"lo_queued\":%d,"
		       "\"gps\":%s,\"links\":%s}\n",
		       hs.listening ? "true" : "false", hs.sse_clients,
		       (unsigned long long)hs.requests, (unsigned long long)hs.bytes_sent,
		       mode_s, proto_mode_str(pm), mesh_preset_name((enum mesh_preset_id)mp),
		       (int)(app->o->pipe.fs / 1e6), app->o->pipe.lo_hz, filter_mhz,
		       (p ? st.dual_rx : app->o->pipe.dual_rx) ? "true" : "false",
		       gain_mode == GAIN_AGC ? "agc" : gain_mode == GAIN_AUTO ? "auto" : "fixed",
		       eff_lna, eff_lpf, (double)app->o->pipe.noise_dbm,
		       (unsigned long long)st.slices, (unsigned long long)st.slices_lost,
		       (unsigned long long)st.bursts, (unsigned long long)st.bursts_shed,
		       (unsigned long long)st.bursts_dropped, (unsigned long long)st.bursts_lapped,
		       (unsigned long long)st.images,
		       (unsigned long long)st.lora_pkts, (unsigned long long)st.flrc_pkts,
		       (unsigned long long)st.tlm_windows, (unsigned long long)st.sync_scans,
		       (unsigned long long)st.ddc_fast, (unsigned long long)st.ddc_mrc,
		       (unsigned long long)st.packets,
		       (unsigned long long)st.links_locked, st.active_links, st.rc_classified_links,
		       (unsigned long long)st.tlm_frames, (unsigned long long)st.crsf_frames,
		       (unsigned long long)st.mavlink_frames,
		       (unsigned long long)st.mesh_packets, st.mesh_nodes, st.mesh_msgs,
		       (unsigned long long)atomic_load(&app->sink->events),
		       (unsigned long long)st.converted, st.queued, st.hi_queued, st.lo_queued,
		       gps_buf, links);
	free(links);
	return (int)sb.len;
}

static int on_http_status(void *ctx, char *buf, size_t cap)
{
	return build_status_json((struct app_ctx *)ctx, buf, cap);
}

/* Strict top-level JSON object parser helpers for /api/control and /api/meshtastic/psk. */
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

static int on_http_control(void *ctx, const char *method, const char *body, char *resp, size_t resp_cap)
{
	struct app_ctx *app = ctx;

	if (!strcmp(method, "GET")) {
		pthread_mutex_lock(&app->lock);
		int mode = app->o->pipe.mode;
		int pm = app->o->pipe.proto_mode;
		int mp = app->o->pipe.mesh_preset;
		int gm = app->o->gain_mode;
		int f = app->o->filter_mhz;
		double lo = app->o->pipe.lo_hz;
		pthread_mutex_unlock(&app->lock);
		snprintf(resp, resp_cap,
			 "{\"ok\":true,\"mode\":\"%s\",\"proto_mode\":\"%s\",\"mesh_preset\":\"%s\","
			 "\"gain\":\"%s\",\"lo_hz\":%.0f,\"filter_mhz\":%d}\n",
			 mode == ELRS_MODE_TLM ? "tlm" : "all", proto_mode_str(pm),
			 mesh_preset_name((enum mesh_preset_id)mp),
			 gm == GAIN_AGC ? "agc" : gm == GAIN_AUTO ? "auto" : "fixed", lo, f);
		return 200;
	}

	int mode_is_proto = 0;
	int have_mode = 0, new_mode = 0, set_elrs_mode = 0, new_pm = 0;
	int have_mp = 0;
	enum mesh_preset_id new_mp = MESH_PRESET_AUTO;
	int have_gain = 0, new_gm = GAIN_AUTO, new_lna = 0, new_lpf = 0;
	int have_filter = 0, new_filter = 0;
	int have_prio_uid = 0;
	unsigned int prio_uid45 = 0;
	long prio_val = 1;
	int clear_links = 0, clear_mesh = 0;

	const char *p = json_skip_ws(body ? body : "");

	if (*p != '{') {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid JSON object\"}\n");
		return 400;
	}
	p = json_skip_ws(p + 1);
	if (*p != '}') {
		for (;;) {
			char key[32];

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

			if (!strcmp(key, "mode")) {
				char val[32];

				if (!json_parse_string(&p, val, sizeof(val))) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"mode must be a string\"}\n");
					return 400;
				}
				have_mode = 1;
				set_elrs_mode = 0;
				mode_is_proto = 0;
				if (!strcmp(val, "all")) {
					set_elrs_mode = 1;
					new_mode = ELRS_MODE_ALL;
					new_pm = ELRS_PROTO_ELRS;
				} else if (!strcmp(val, "tlm")) {
					set_elrs_mode = 1;
					new_mode = ELRS_MODE_TLM;
					new_pm = ELRS_PROTO_ELRS;
				} else if (!strcmp(val, "elrs")) {
					new_pm = ELRS_PROTO_ELRS;
					mode_is_proto = 1;
				} else if (!strcmp(val, "meshtastic")) {
					new_pm = ELRS_PROTO_MESHTASTIC;
					mode_is_proto = 1;
				} else if (!strcmp(val, "both")) {
					new_pm = ELRS_PROTO_BOTH;
					mode_is_proto = 1;
				} else {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"mode must be all, tlm, elrs, meshtastic, or both\"}\n");
					return 400;
				}
			} else if (!strcmp(key, "mesh_preset")) {
				char val[32];

				if (!json_parse_string(&p, val, sizeof(val)) ||
				    mesh_preset_from_name(val, &new_mp) != 0) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"invalid mesh_preset\"}\n");
					return 400;
				}
				have_mp = 1;
			} else if (!strcmp(key, "gain")) {
				char val[32];

				if (!json_parse_string(&p, val, sizeof(val))) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"gain must be auto, agc, or LNA,LPF\"}\n");
					return 400;
				}
				if (!strcmp(val, "auto")) {
					new_gm = GAIN_AUTO;
				} else if (!strcmp(val, "agc")) {
					new_gm = GAIN_AGC;
				} else if (parse_gain_pair(val, &new_lna, &new_lpf) == 0) {
					new_gm = GAIN_FIXED;
				} else {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"gain must be auto, agc, or LNA,LPF\"}\n");
					return 400;
				}
				have_gain = 1;
			} else if (!strcmp(key, "filter_mhz")) {
				long num = 0;

				if (!json_parse_int(&p, &num) || !valid_filter_mhz(num)) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"filter_mhz must be 20, 40, 80, 160 or 320\"}\n");
					return 400;
				}
				have_filter = 1;
				new_filter = (int)num;
			} else if (!strcmp(key, "priority_uid")) {
				char val[32];
				unsigned int uid45 = 0;
				int used = 0;

				if (!json_parse_string(&p, val, sizeof(val)) ||
				    sscanf(val, "%x%n", &uid45, &used) != 1 || val[used] != '\0') {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"priority_uid must be a hex string\"}\n");
					return 400;
				}
				have_prio_uid = 1;
				prio_uid45 = uid45;
			} else if (!strcmp(key, "priority")) {
				if (!json_parse_int(&p, &prio_val) || prio_val < -100 || prio_val > 100) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"priority must be an integer\"}\n");
					return 400;
				}
			} else if (!strcmp(key, "clear_links")) {
				if (!json_parse_bool(&p, &clear_links)) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"clear_links must be boolean\"}\n");
					return 400;
				}
			} else if (!strcmp(key, "clear_meshtastic")) {
				if (!json_parse_bool(&p, &clear_mesh)) {
					snprintf(resp, resp_cap,
						 "{\"ok\":false,\"error\":\"clear_meshtastic must be boolean\"}\n");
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

	pthread_mutex_lock(&app->lock);
	if (have_mode) {
		if (set_elrs_mode) {
			app->o->pipe.mode = new_mode;
			if (app->pipe)
				elrs_pipe_set_mode(app->pipe, new_mode);
		}
		app->o->pipe.proto_mode = new_pm;
		if (app->pipe)
			elrs_pipe_set_proto_mode(app->pipe, new_pm);
	}
	if (have_mp) {
		app->o->pipe.mesh_preset = (int)new_mp;
		if (app->pipe)
			elrs_pipe_set_mesh_preset(app->pipe, (int)new_mp);
	}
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
	}
	if (have_prio_uid && app->pipe)
		elrs_pipe_set_priority(app->pipe, prio_uid45, (int)prio_val);
	if (clear_links) {
		if (app->pipe)
			elrs_pipe_clear_links(app->pipe);
		free(app->last_rc_links_json);
		app->last_rc_links_json = NULL;
	}
	if (clear_mesh) {
		if (app->pipe)
			elrs_pipe_clear_mesh(app->pipe);
		free(app->last_mesh_json);
		app->last_mesh_json = NULL;
	}
	int mode = app->o->pipe.mode;
	int pm = app->o->pipe.proto_mode;
	int mp = app->o->pipe.mesh_preset;
	int gm = app->o->gain_mode;
	int f = app->o->filter_mhz;
	pthread_mutex_unlock(&app->lock);

	snprintf(resp, resp_cap,
		 "{\"ok\":true,\"mode\":\"%s\",\"proto_mode\":\"%s\",\"mesh_preset\":\"%s\","
		 "\"gain\":\"%s\",\"filter_mhz\":%d}\n",
		 mode_is_proto ? proto_mode_str(pm) : (mode == ELRS_MODE_TLM ? "tlm" : "all"),
		 proto_mode_str(pm), mesh_preset_name((enum mesh_preset_id)mp),
		 gm == GAIN_AGC ? "agc" : gm == GAIN_AUTO ? "auto" : "fixed", f);
	return 200;
}

static int on_http_route(void *ctx, const char *method, const char *path,
			 const char *body, char *resp, size_t resp_cap)
{
	struct app_ctx *app = ctx;

	if (!strcmp(method, "GET") && !strcmp(path, "/api/links")) {
		int n = 0;

		pthread_mutex_lock(&app->lock);
		if (app->pipe) {
			n = (int)elrs_pipe_rc_links_json(app->pipe, resp, resp_cap);
		} else if (app->last_rc_links_json) {
			n = snprintf(resp, resp_cap, "%s", app->last_rc_links_json);
		} else {
			n = (int)elrs_pipe_rc_links_json(NULL, resp, resp_cap);
		}
		pthread_mutex_unlock(&app->lock);
		if (n < 0 || (size_t)n >= resp_cap) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"response truncated\"}\n");
			return 500;
		}
		return 200;
	}

	if (!strcmp(method, "GET") && !strcmp(path, "/api/meshtastic")) {
		int n = 0;

		pthread_mutex_lock(&app->lock);
		if (app->pipe) {
			n = (int)elrs_pipe_mesh_json(app->pipe, resp, resp_cap);
		} else if (app->last_mesh_json) {
			n = snprintf(resp, resp_cap, "%s", app->last_mesh_json);
		} else {
			enum mesh_preset_id cur_mp = (enum mesh_preset_id)app->o->pipe.mesh_preset;

			if (cur_mp == MESH_PRESET_AUTO) {
				n = snprintf(resp, resp_cap,
					     "{\"mode\":\"%s\",\"preset\":\"AUTO\",\"sf\":0,\"bw_khz\":0.00,"
					     "\"cr\":\"auto\",\"psk_custom\":%s,"
					     "\"stats\":{\"bursts_scanned\":0,\"phy_pkts\":0,\"crc_fail\":0,"
					     "\"decrypt_fail\":0,\"packets\":0,\"text_msgs\":0,"
					     "\"positions\":0,\"nodeinfos\":0,\"telemetries\":0},"
					     "\"nodes\":[],\"messages\":[],\"truncated\":false}\n",
					     proto_mode_str(app->o->pipe.proto_mode),
					     app->has_pending_psk ? "true" : "false");
			} else {
				const struct mesh_preset_spec *sp = mesh_preset_get(cur_mp);

				n = snprintf(resp, resp_cap,
					     "{\"mode\":\"%s\",\"preset\":\"%s\",\"sf\":%d,\"bw_khz\":%.2f,"
					     "\"cr\":\"4/%d\",\"psk_custom\":%s,"
					     "\"stats\":{\"bursts_scanned\":0,\"phy_pkts\":0,\"crc_fail\":0,"
					     "\"decrypt_fail\":0,\"packets\":0,\"text_msgs\":0,"
					     "\"positions\":0,\"nodeinfos\":0,\"telemetries\":0},"
					     "\"nodes\":[],\"messages\":[],\"truncated\":false}\n",
					     proto_mode_str(app->o->pipe.proto_mode), sp->name, sp->sf,
					     sp->bw_hz / 1e3, 4 + sp->cr,
					     app->has_pending_psk ? "true" : "false");
			}
		}
		pthread_mutex_unlock(&app->lock);
		if (n < 0 || (size_t)n >= resp_cap) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"response truncated\"}\n");
			return 500;
		}
		return 200;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/api/meshtastic/psk")) {
		int have_clear = 0, do_clear = 0;
		int have_psk = 0;
		char psk_b64[68];
		int key_bits = 128;

		memset(psk_b64, 0, sizeof(psk_b64));
		const char *p = json_skip_ws(body ? body : "");

		if (*p != '{') {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid JSON object\"}\n");
			return 400;
		}
		p = json_skip_ws(p + 1);
		if (*p != '}') {
			for (;;) {
				char key[32];

				if (!json_parse_string(&p, key, sizeof(key))) {
					zero_buf(psk_b64, sizeof(psk_b64));
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid JSON key\"}\n");
					return 400;
				}
				p = json_skip_ws(p);
				if (*p != ':') {
					zero_buf(psk_b64, sizeof(psk_b64));
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"expected ':'\"}\n");
					return 400;
				}
				p = json_skip_ws(p + 1);
				if (!strcmp(key, "clear")) {
					if (!json_parse_bool(&p, &do_clear)) {
						zero_buf(psk_b64, sizeof(psk_b64));
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"clear must be boolean\"}\n");
						return 400;
					}
					have_clear = 1;
				} else if (!strcmp(key, "psk")) {
					if (!json_parse_string(&p, psk_b64, sizeof(psk_b64))) {
						zero_buf(psk_b64, sizeof(psk_b64));
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"psk must be a string\"}\n");
						return 400;
					}
					have_psk = 1;
				} else {
					zero_buf(psk_b64, sizeof(psk_b64));
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"unknown psk key\"}\n");
					return 400;
				}
				p = json_skip_ws(p);
				if (*p == ',') {
					p = json_skip_ws(p + 1);
					continue;
				}
				if (*p == '}')
					break;
				zero_buf(psk_b64, sizeof(psk_b64));
				snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"malformed JSON object\"}\n");
				return 400;
			}
		}
		p = json_skip_ws(p + 1);
		if (*p != '\0') {
			zero_buf(psk_b64, sizeof(psk_b64));
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"trailing data after JSON object\"}\n");
			return 400;
		}
		if (have_clear && do_clear) {
			zero_buf(psk_b64, sizeof(psk_b64));
			pthread_mutex_lock(&app->lock);
			zero_buf(app->pending_psk_b64, sizeof(app->pending_psk_b64));
			app->has_pending_psk = 0;
			if (app->pipe)
				elrs_pipe_clear_mesh_psk(app->pipe);
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":true,\"psk_custom\":false,\"key_bits\":128}\n");
			return 200;
		}
		if (!have_psk) {
			zero_buf(psk_b64, sizeof(psk_b64));
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"missing psk string\"}\n");
			return 400;
		}
		if (psk_b64[0] == '\0') {
			pthread_mutex_lock(&app->lock);
			zero_buf(app->pending_psk_b64, sizeof(app->pending_psk_b64));
			app->has_pending_psk = 0;
			if (app->pipe)
				elrs_pipe_clear_mesh_psk(app->pipe);
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":true,\"psk_custom\":false,\"key_bits\":128}\n");
			return 200;
		}

		/* Validate base64 and key expansion before accepting. */
		uint8_t raw[32], exp_key[32];
		size_t raw_len = 0;
		int klen = 0;

		if (mesh_base64_decode(psk_b64, raw, sizeof(raw), &raw_len) != 0 ||
		    mesh_expand_psk(raw, raw_len, exp_key, &klen) != 0) {
			zero_buf(raw, sizeof(raw));
			zero_buf(exp_key, sizeof(exp_key));
			zero_buf(psk_b64, sizeof(psk_b64));
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid base64 PSK\"}\n");
			return 400;
		}
		zero_buf(raw, sizeof(raw));
		zero_buf(exp_key, sizeof(exp_key));
		key_bits = klen * 8;

		pthread_mutex_lock(&app->lock);
		if (app->pipe) {
			if (elrs_pipe_set_mesh_psk(app->pipe, psk_b64, &key_bits) != 0) {
				pthread_mutex_unlock(&app->lock);
				zero_buf(psk_b64, sizeof(psk_b64));
				snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid PSK\"}\n");
				return 400;
			}
		}
		zero_buf(app->pending_psk_b64, sizeof(app->pending_psk_b64));
		snprintf(app->pending_psk_b64, sizeof(app->pending_psk_b64), "%s", psk_b64);
		app->has_pending_psk = 1;
		pthread_mutex_unlock(&app->lock);
		zero_buf(psk_b64, sizeof(psk_b64));
		snprintf(resp, resp_cap, "{\"ok\":true,\"psk_custom\":true,\"key_bits\":%d}\n", key_bits);
		return 200;
	}

	snprintf(resp, resp_cap, "{\"error\":\"not found\"}\n");
	return 404;
}

/* ---- replay mode ------------------------------------------------------------------------------ */

static int gain_steps(const char *text, double fs, int64_t *at, float *less_db)
{
	double before = -1;
	int n = 0;

	while (*text) {
		char *end;
		const double s = strtod(text, &end);

		if (end == text || *end != ':' || !(s >= 0 && s > before && s < 1e6) || n == ELRS_GAINS)
			return -1;
		text = end + 1;
		if (!strncmp(text, "unknown", 7)) {
			less_db[n] = ELRS_GAIN_UNKNOWN;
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

static int replay(struct app_ctx *app)
{
	const struct options *o = app->o;
	const uint32_t slots = 1536;
	static struct elrs_pipe_cfg cfg;
	struct elrs_pipe_stats st;
	struct elrs_ring_view view = { 0 };
	struct stat sb;
	struct elrs_pipe *p = NULL;
	struct fixes fixes = { 0 };
	int64_t step_at[ELRS_GAINS];
	float step_less_db[ELRS_GAINS];
	int n_steps = 0, rc = 1;
	uint64_t n, completed, epoch = 0;
	struct timespec began, ended, cpu_began, cpu_ended;
	uint32_t *ctrl = NULL;
	void *mapped = MAP_FAILED;
	size_t map_len = 0;
	int fd;

	cfg = o->pipe;
	fd = open(o->replay, O_RDONLY | O_CLOEXEC);

	if (fd < 0 || fstat(fd, &sb)) {
		say("%s: %s", o->replay, strerror(errno));
		if (fd >= 0)
			close(fd);
		return 1;
	}
	n = (uint64_t)sb.st_size / (ELRS_SLICE_SAMPLES * 4u);
	map_len = (size_t)n * ELRS_SLICE_BYTES;
	if (!n) {
		say("%s: not a recording of whole slices", o->replay);
		close(fd);
		return 1;
	}
	mapped = mmap(NULL, map_len, PROT_READ | (o->ci16 ? PROT_WRITE : 0), MAP_PRIVATE, fd, 0);
	close(fd);
	ctrl = malloc((size_t)(n + slots + 65) * sizeof(*ctrl));
	if (mapped == MAP_FAILED || !ctrl) {
		say("%s: cannot map recording or allocate ring control", o->replay);
		goto out;
	}
	if (o->ci16) {
		uint32_t *words = mapped;

		for (uint64_t i = 0; i < n * ELRS_SLICE_SAMPLES; i++) {
			int vi = (int16_t)(words[i] & 0xffffu), vq = (int16_t)(words[i] >> 16);

			vi = vi > 8191 ? 8191 : vi < -8192 ? -8192 : vi;
			vq = vq > 8191 ? 8191 : vq < -8192 ? -8192 : vq;
			words[i] = ((uint32_t)vi & 0x3fffu) << 16 | ((uint32_t)vq & 0x3fffu);
		}
	}
	for (uint64_t i = 0; i < n + slots + 65; i++)
		ctrl[i] = (uint32_t)ELRS_SLICE_BYTES << 16;
	completed = n;
	view.completed = &completed;
	view.ctrl = ctrl;
	view.slices = (const uint8_t *)mapped;
	view.n_slices = (uint32_t)(n + slots + 65);
	view.slots = slots;
	view.final = 1;
	view.dual_rx = cfg.dual_rx ? 1 : 0;
	if (!o->shed_given)
		cfg.shed_s = 1e9;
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
	p = elrs_pipe_new(&cfg, &view, emit_event, app->sink);
	if (!p) {
		say("cannot create pipeline");
		goto out;
	}
	pthread_mutex_lock(&app->lock);
	if (app->has_pending_psk)
		elrs_pipe_set_mesh_psk(p, app->pending_psk_b64, NULL);
	app->pipe = p;
	snprintf(app->state, sizeof(app->state), "replaying");
	pthread_mutex_unlock(&app->lock);

	if (fixes.n)
		epoch = fixes.v[0].utc_ns;
	for (size_t i = 0; i < fixes.n; i++)
		elrs_pipe_fix(p, (int64_t)llround(((double)fixes.v[i].utc_ns - (double)epoch) / 1e9 * cfg.fs), &fixes.v[i]);
	free(fixes.v);
	fixes.v = NULL;
	for (int i = 0; i < n_steps; i++)
		elrs_pipe_gain(p, step_at[i], step_less_db[i]);

	if (elrs_pipe_start(p, 0, epoch)) {
		say("cannot start pipeline");
		goto out;
	}
	elrs_pipe_drain(p, n);
	elrs_pipe_stats(p, &st);
	clock_gettime(CLOCK_MONOTONIC, &ended);
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_ended);

	printf("{\"slices\":%llu,\"bursts\":%llu,\"bursts_shed\":%llu,\"bursts_dropped\":%llu,"
	       "\"bursts_lapped\":%llu,\"images\":%llu,\"dual_rx\":%s,\"ddc_fast\":%llu,\"ddc_mrc\":%llu,"
	       "\"lora_pkts\":%llu,\"flrc_pkts\":%llu,\"tlm_windows\":%llu,\"sync_scans\":%llu,\"packets\":%llu,"
	       "\"links_locked\":%llu,\"active_links\":%d,\"rc_classified_links\":%d,\"tlm_frames\":%llu,\"crsf_frames\":%llu,"
	       "\"mavlink_frames\":%llu,\"mesh_packets\":%llu,\"mesh_text_msgs\":%llu,"
	       "\"mesh_positions\":%llu,\"mesh_nodeinfos\":%llu,\"mesh_telemetries\":%llu,"
	       "\"events\":%llu,\"converted\":%llu,\"located\":%llu,"
	       "\"seconds\":%.6f,\"elapsed_s\":%.6f,\"cpu_s\":%.6f}\n",
	       (unsigned long long)st.slices, (unsigned long long)st.bursts,
	       (unsigned long long)st.bursts_shed, (unsigned long long)st.bursts_dropped,
	       (unsigned long long)st.bursts_lapped, (unsigned long long)st.images,
	       st.dual_rx ? "true" : "false",
	       (unsigned long long)st.ddc_fast, (unsigned long long)st.ddc_mrc,
	       (unsigned long long)st.lora_pkts,
	       (unsigned long long)st.flrc_pkts, (unsigned long long)st.tlm_windows,
	       (unsigned long long)st.sync_scans,
	       (unsigned long long)st.packets, (unsigned long long)st.links_locked,
	       st.active_links, st.rc_classified_links,
	       (unsigned long long)st.tlm_frames, (unsigned long long)st.crsf_frames,
	       (unsigned long long)st.mavlink_frames, (unsigned long long)st.mesh_packets,
	       (unsigned long long)st.mesh_text_msgs, (unsigned long long)st.mesh_positions,
	       (unsigned long long)st.mesh_nodeinfos, (unsigned long long)st.mesh_telemetries,
	       (unsigned long long)atomic_load(&app->sink->events),
	       (unsigned long long)st.converted, (unsigned long long)st.located,
	       (double)n * (double)elrs_ring_slice_samples(&view) / cfg.fs,
	       (double)(ended.tv_sec - began.tv_sec) + (double)(ended.tv_nsec - began.tv_nsec) / 1e9,
	       (double)(cpu_ended.tv_sec - cpu_began.tv_sec) + (double)(cpu_ended.tv_nsec - cpu_began.tv_nsec) / 1e9);

	rc = 0;
out:
	pthread_mutex_lock(&app->lock);
	if (p) {
		char *snap = malloc(65536);

		if (snap) {
			elrs_pipe_mesh_json(p, snap, 65536);
			free(app->last_mesh_json);
			app->last_mesh_json = snap;
		}
		char *rc_snap = malloc(65536);

		if (rc_snap) {
			elrs_pipe_rc_links_json(p, rc_snap, 65536);
			free(app->last_rc_links_json);
			app->last_rc_links_json = rc_snap;
		}
	}
	app->pipe = NULL;
	snprintf(app->state, sizeof(app->state), "done");
	pthread_mutex_unlock(&app->lock);
	elrs_pipe_free(p);
	free(fixes.v);
	free(ctrl);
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
	if (ioctl(d->fd, W1700K_SDR_STREAM_RX, &g) < 0 || g.slice_bytes != ELRS_SLICE_BYTES) {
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
	d->view = (struct elrs_ring_view){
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
	if (fputs(text, f) == EOF || ferror(f) || fclose(f) != 0) {
		unlink(tmp);
		return;
	}
	rename(tmp, path);
}

static void write_status(struct app_ctx *app)
{
	if (!app->o->status)
		return;
	char *buf = malloc(65536);

	if (!buf)
		return;
	build_status_json(app, buf, 65536);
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
		 "\"synth_locked\": [true, true, true], \"session\": \"elrs\", \"pid\": %ld, "
		 "\"busy\": \"sniffing ELRS on the unit (w1700k-elrs stop frees the radio)\", "
		 "\"busy_since\": %.2f}",
		 boot, lo_hz, fs, fs, lo_hz,
		 gain_mode == GAIN_AGC ? "true" : "false", filter_mhz,
		 (long)getpid(), (double)t.tv_sec + (double)t.tv_nsec / 1e9);
	write_file(o->state, text);
}

static int read_eeprom(const char *path, uint8_t *image)
{
	uint8_t *file = malloc(16384);
	FILE *f = file ? fopen(path, "rb") : NULL;
	size_t n = f ? fread(file, 1, 16384, f) : 0;

	if (f)
		fclose(f);
	if (!file || (n != 16384 && n != RADIO_EEPROM_BYTES) || file[0] != 0x90 || file[1] != 0x79) {
		free(file);
		return -1;
	}
	for (size_t i = RADIO_EEPROM_BYTES; i < n; i++)
		if (file[i] != 0x00 && file[i] != 0xff) {
			free(file);
			return -1;
		}
	memcpy(image, file, RADIO_EEPROM_BYTES);
	free(file);
	return 0;
}

static int session(struct app_ctx *app)
{
	struct options *o = app->o;
	struct device *d = app->dev;
	const struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = d };
	struct radio_plan plan = {
		.lo_hz = (uint64_t)o->pipe.lo_hz,
		.bw = o->pipe.fs == 160e6 ? 2 : o->pipe.fs == 80e6 ? 1 : 0,
		.filter_mhz = (uint32_t)o->filter_mhz,
	};
	struct radio_err err = { "" };
	static struct elrs_pipe_cfg cfg;
	struct elrs_pipe *p = NULL;
	static uint8_t eeprom[RADIO_EEPROM_BYTES];
	uint32_t req = 0;
	int rung = 0, quiet = 0, streaming = 0, again = 1, state_owned = 0;
	char foreign_owner[32] = "";

	if (state_owned_by_other(o->state, "elrs", foreign_owner, sizeof(foreign_owner))) {
		set_error(app, "radio busy: owned by %s", foreign_owner);
		return 1;
	}

	pthread_mutex_lock(&app->lock);
	cfg = o->pipe;
	int active_gm = o->gain_mode, active_lna = o->lna, active_lpf = o->lpf;
	int active_filter_mhz = o->filter_mhz;

	plan.lna = o->gain_mode == GAIN_AGC ? -1 : o->gain_mode == GAIN_AUTO ? ladder[0][0] : o->lna;
	plan.lpf = o->gain_mode == GAIN_AUTO ? ladder[0][1] : o->lpf;
	snprintf(app->state, sizeof(app->state), "loading");
	app->error[0] = '\0';
	app->rung = rung;
	pthread_mutex_unlock(&app->lock);
	write_status(app);

	dev_unmap(d);
	if (system(o->load)) {
		set_error(app, "firmware load failed (%s)", o->load);
		return 1;
	}
	if (read_eeprom(o->eeprom, eeprom)) {
		set_error(app, "%s is not a valid calibration EEPROM", o->eeprom);
		return 1;
	}
	if (ioctl(d->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0 && errno != EBUSY) {
		set_error(app, "host ownership: %s", strerror(errno));
		return 1;
	}
	if (radio_bring_up(&io, &plan, eeprom, &err) || dev_map(d)) {
		set_error(app, "%s", err.text[0] ? err.text : "cannot map ring");
		return 1;
	}
	d->view.dual_rx = cfg.dual_rx ? 1 : 0;

	if (d->view.n_slices > d->view.slots + 64) {
		double keeps = 0.8 * (double)(d->view.n_slices - d->view.slots - 64) *
			       (double)elrs_ring_slice_samples(&d->view) / cfg.fs;

		if (!o->drop_given || cfg.drop_s > keeps)
			cfg.drop_s = keeps;
	}
	if (cfg.shed_s > cfg.drop_s / 2.0)
		cfg.shed_s = cfg.drop_s / 2.0;

	p = elrs_pipe_new(&cfg, &d->view, emit_event, app->sink);
	if (!p) {
		set_error(app, "no memory for pipeline");
		dev_unmap(d);
		return 1;
	}
	pthread_mutex_lock(&app->lock);
	if (app->has_pending_psk)
		elrs_pipe_set_mesh_psk(p, app->pending_psk_b64, NULL);
	app->pipe = p;
	app->io = &io;
	pthread_mutex_unlock(&app->lock);

	while (!stopping) {
		uint64_t from = elrs_ring_completed(&d->view);

		if (stream_start(d, &io, &req, &err)) {
			set_error(app, "%s", err.text);
			break;
		}
		streaming = 1;
		{
			const int slice_samples = elrs_ring_slice_samples(&d->view);
			const uint64_t come = elrs_ring_completed(&d->view) - from;
			const double since = (double)come * (double)slice_samples / cfg.fs;

			if (elrs_pipe_start(p, from, wall_ns() - (since < 15.0 ? (uint64_t)llround(since * 1e9) : 0))) {
				set_error(app, "cannot start pipeline threads");
				break;
			}
			{
				float init_less = ladder_less_db[rung];

				pthread_mutex_lock(&app->lock);
				if (app->o->gain_mode == GAIN_AGC) {
					init_less = ELRS_GAIN_UNKNOWN;
				} else if (app->o->gain_mode == GAIN_FIXED) {
					init_less = ELRS_GAIN_UNKNOWN;
					for (int ri = 0; ri < RUNGS; ri++)
						if (ladder[ri][0] == app->o->lna && ladder[ri][1] == app->o->lpf)
							init_less = ladder_less_db[ri];
				}
				pthread_mutex_unlock(&app->lock);
				elrs_pipe_gain(p, (int64_t)from * slice_samples, init_less);
			}
		}
		locator_stream(p);
		publish_state(app, 1);
		state_owned = 1;
		pthread_mutex_lock(&app->lock);
		snprintf(app->state, sizeof(app->state), "sniffing");
		app->error[0] = '\0';
		pthread_mutex_unlock(&app->lock);

		int status_tick = 0;
		int clip_streak = 0;

		while (!stopping && !atomic_load(&d->done)) {
			usleep(GAIN_POLL_US);
			int peak = elrs_pipe_take_peak(p);
			int clips = elrs_pipe_take_clips(p);
			(void)elrs_pipe_take_hot(p);
			int rung_changed = 0;

			/* Apply any pending control requests from /api/control. */
			pthread_mutex_lock(&app->lock);
			int do_gain = app->pending_gain_change;
			int cur_gm = app->o->gain_mode;
			int gm = app->req_gain_mode, rlna = app->req_lna, rlpf = app->req_lpf;
			int do_filter = app->pending_filter, rf_mhz = app->req_filter_mhz;
			app->pending_gain_change = 0;
			app->pending_filter = 0;
			pthread_mutex_unlock(&app->lock);

			if (do_filter) {
				if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, 0, (uint32_t)rf_mhz, 0, NULL, &err) < 0) {
					say("filter %d MHz failed: %s", rf_mhz, err.text);
					pthread_mutex_lock(&app->lock);
					if (!app->pending_filter)
						app->o->filter_mhz = active_filter_mhz;
					pthread_mutex_unlock(&app->lock);
				} else {
					active_filter_mhz = rf_mhz;
					pthread_mutex_lock(&app->lock);
					app->o->pipe.filter_mhz = rf_mhz;
					pthread_mutex_unlock(&app->lock);
					elrs_pipe_set_filter(p, rf_mhz);
				}
			}
			if (do_gain) {
				int gain_ok = 0;

				if (gm == GAIN_AGC) {
					if (!radio_gain(&io, -1, 0, &err)) {
						elrs_pipe_gain(p, elrs_pipe_newest(p), ELRS_GAIN_UNKNOWN);
						gain_ok = 1;
					} else {
						say("gain agc failed: %s", err.text);
					}
				} else if (gm == GAIN_FIXED) {
					float less = ELRS_GAIN_UNKNOWN;

					for (int ri = 0; ri < RUNGS; ri++)
						if (ladder[ri][0] == rlna && ladder[ri][1] == rlpf)
							less = ladder_less_db[ri];
					if (!radio_gain(&io, rlna, rlpf, &err)) {
						elrs_pipe_gain(p, elrs_pipe_newest(p), less);
						gain_ok = 1;
					} else {
						say("gain %d,%d failed: %s", rlna, rlpf, err.text);
					}
				} else {
					if (!radio_gain(&io, ladder[0][0], ladder[0][1], &err)) {
						rung = 0;
						quiet = 0;
						clip_streak = 0;
						elrs_pipe_gain(p, elrs_pipe_newest(p), ladder_less_db[0]);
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
				/* Wideband 160 MHz Wi-Fi immunity:
				 * - Ambient Wi-Fi A-MPDUs clip intermittently (1..6% of looks) for 2..8 ms.
				 * - A genuine saturating nearby TX clips continuously (>=15% of looks).
				 * Require >=15% clip duty (~296 looks/100ms at 160 Msps) for 3 consecutive ticks
				 * (300 ms) before stepping down; decouple step-up from HOT_LEVEL and use leaky
				 * decay on quiet ticks so transient Wi-Fi packets never trap gain at -19 dB. */
				int look_hz = elrs_pipe_look_rate_hz(p);
				int clip_step = look_hz / 66;
				int clip_up = look_hz / 1000;

				if (clip_step < 16)
					clip_step = 16;
				if (clip_up < 2)
					clip_up = 2;
				if (peak >= CLIP && clips >= clip_step)
					clip_streak++;
				else
					clip_streak = 0;
				if (clips <= clip_up)
					quiet++;
				else
					quiet = quiet > 2 ? quiet - 2 : 0;
				if (clip_streak >= CLIP_STREAK_STEP && rung + 1 < RUNGS)
					to = rung + 1;
				else if (quiet >= QUIET_TICKS && rung > 0)
					to = rung - 1;
				if (to != rung) {
					elrs_pipe_gain(p, elrs_pipe_newest(p), ladder_less_db[to]);
					if (!radio_gain(&io, ladder[to][0], ladder[to][1], &err)) {
						rung = to;
						quiet = 0;
						clip_streak = 0;
						rung_changed = 1;
					} else {
						elrs_pipe_gain(p, elrs_pipe_newest(p), ladder_less_db[rung]);
					}
				}
			}
			pthread_mutex_lock(&app->lock);
			app->rung = rung;
			pthread_mutex_unlock(&app->lock);
			if (++status_tick >= STATUS_TICKS || do_filter || do_gain || rung_changed) {
				status_tick = 0;
				write_status(app);
			}
			if (do_filter || do_gain)
				publish_state(app, 1);
		}
		locator_stream(NULL);
		elrs_pipe_stop(p);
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
		elrs_pipe_stop(p);
		stream_stop(d, &io, req);
	}
	pthread_mutex_lock(&app->lock);
	app->pipe = NULL;
	app->io = NULL;
	pthread_mutex_unlock(&app->lock);
	elrs_pipe_free(p);
	if (state_owned)
		publish_state(app, 0);
	dev_unmap(d);
	return again;
}

int main(int argc, char **argv)
{
	static struct options o = {
		.device = "/dev/w1700k-sdr",
		.listen = "10.77.0.1",
		.port = ELRS_DEFAULT_PORT,
		.load = "/usr/sbin/w1700k-sniffer load",
		.eeprom = "/run/w1700k-sniffer/eeprom.bin",
		.pump_cpu = -1,
		.gps_baud = 921600,
		.pipe = {
			.fs = ELRS_DEFAULT_FS,
			.lo_hz = ELRS_DEFAULT_LO_HZ,
			.workers = 3,
			.pump_cpu = -1,
			.dual_rx = 1,
			.mode = ELRS_MODE_TLM,
			.mesh_preset = MESH_PRESET_AUTO,
			.have_noise = 1,
			.noise_dbm = -95.0f,
			.open_db = 5.5f,
			.strong_db = 10.0f,
			.shed_s = 0.4,
			.drop_s = 1e9,
		},
	};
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
		sink.file_path = o.write_path;
		sink.file = fopen(o.write_path, "wbe");
		if (!sink.file) {
			say("%s: %s", o.write_path, strerror(errno));
			return 1;
		}
	}

	if (o.replay) {
		if (o.serve_clients > 0) {
			struct elrs_http_stats hs = { 0 };

			sink.http = elrs_http_new(o.listen, o.port, HTTP_RING_BYTES,
						  on_http_status, on_http_control, &app);
			elrs_http_set_route_cb(sink.http, on_http_route);
			if (!sink.http || elrs_http_start(sink.http)) {
				say("cannot serve HTTP on %s:%d", o.listen, o.port);
				elrs_http_stop(sink.http, 0);
				file_close(&sink);
				return 1;
			}
			for (int w = 0; w < 30000 && !stopping && hs.sse_clients < o.serve_clients; w += 20) {
				usleep(20000);
				elrs_http_stats(sink.http, &hs);
			}
		}
		rc = replay(&app);
		if (sink.http)
			elrs_http_stop(sink.http, 2000);
		zero_buf(app.pending_psk_b64, sizeof(app.pending_psk_b64));
		free(app.last_mesh_json);
		free(app.last_rc_links_json);
		if (file_close(&sink))
			rc = 1;
		return rc;
	}

	sink.http = elrs_http_new(o.listen, o.port, HTTP_RING_BYTES, on_http_status, on_http_control, &app);
	elrs_http_set_route_cb(sink.http, on_http_route);
	if (!sink.http || elrs_http_start(sink.http)) {
		say("cannot serve HTTP on %s:%d", o.listen, o.port);
		elrs_http_stop(sink.http, 0);
		file_close(&sink);
		return 1;
	}
	char foreign_owner[32] = "";

	if (state_owned_by_other(o.state, "elrs", foreign_owner, sizeof(foreign_owner))) {
		say("radio busy: owned by %s", foreign_owner);
		pthread_mutex_lock(&app.lock);
		snprintf(app.state, sizeof(app.state), "error");
		snprintf(app.error, sizeof(app.error), "radio busy: owned by %s", foreign_owner);
		pthread_mutex_unlock(&app.lock);
		write_status(&app);
		elrs_http_stop(sink.http, 0);
		file_close(&sink);
		return 1;
	}
	dev.cpu = o.pump_cpu;
	o.pipe.pump_cpu = o.pump_cpu;
	if (dev_open(&dev, o.device)) {
		elrs_http_stop(sink.http, 0);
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
	elrs_http_stop(sink.http, 500);
	zero_buf(app.pending_psk_b64, sizeof(app.pending_psk_b64));
	free(app.last_mesh_json);
	free(app.last_rc_links_json);
	file_close(&sink);
	close(dev.fd);
	return 0;
}
