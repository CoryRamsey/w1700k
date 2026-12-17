// SPDX-License-Identifier: MIT
/*
 * w1700k-fpvd: Analog 5.8 GHz & 2.4 GHz FPV / Wireless Camera Live Video Decoder (T2-01).
 *
 * Modes:
 *   1. Live radio:  --device /dev/w1700k-sdr (40 Msps MT7996 Band 1 5.8 GHz / Band 0 2.4 GHz,
 *                   single-RX or dual-RX coherent diversity, 48+16 ch auto-scanner)
 *   2. File replay: --input-file PATH (interleaved int16 I/Q @ 20 or 40 Msps, loops cleanly)
 *   3. Demo mode:   --demo (runs real synthetic NTSC/PAL FM modulator through the full FM
 *                   discriminator -> H/V sync PLL -> luma/chroma -> Baseline JPEG pipeline)
 */
#define _GNU_SOURCE
#include "fpv.h"
#include "fpv_mosaic.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "w1700k_sdr.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static struct fpv_app *g_app;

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
	fputs("w1700k-fpvd: ", stderr);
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

static void write_status_file(struct fpv_app *app)
{
	if (!app->status_file[0])
		return;
	char *buf = malloc(8192);

	if (!buf)
		return;
	if (fpv_build_status_json(app, buf, 8192) > 0)
		write_file_atomic(app->status_file, buf);
	free(buf);
}

static void set_app_error(struct fpv_app *app, const char *fmt, ...)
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
		"sdr", "tx", "ddc", "fpv", "auracast", "ism", "load"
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
					snprintf(owner_out, owner_cap, "%s", sess);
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

	char busy[64] = "";

	if (json_top_str(buf, "busy", busy, sizeof(busy)) && busy[0]) {
		if (owner_out && owner_cap > 0)
			snprintf(owner_out, owner_cap, "%s", busy);
		return 1;
	}
	return 0;
}

static int parse_int_strict(const char *s, int *out)
{
	if (!s || !*s)
		return -1;
	if (*s != '-' && !isdigit((unsigned char)*s))
		return -1;
	char *end = NULL;

	errno = 0;
	long v = strtol(s, &end, 10);

	if (end == s || *end != '\0' || errno == ERANGE || v < INT_MIN || v > INT_MAX)
		return -1;
	*out = (int)v;
	return 0;
}

static void write_radio_state(struct fpv_app *app)
{
	if (!app->state_file[0] || app->src_mode != FPV_SRC_RADIO)
		return;
	char buf[384];
	char boot_id[64];

	read_boot_id(boot_id, sizeof(boot_id));

	pthread_mutex_lock(&app->cfg_lock);
	int mosaic = app->mosaic_enabled;
	int band = mosaic ? app->mosaic_plan.band : app->band;
	uint64_t lo_hz = mosaic ? (uint64_t)llround(app->mosaic_plan.lo_mhz * 1.0e6)
				: ((uint64_t)app->freq_mhz * 1000000ull);
	unsigned sr = mosaic ? 160000000u : 40000000u;
	pthread_mutex_unlock(&app->cfg_lock);

	snprintf(buf, sizeof(buf),
		 "{\"session\":\"fpv\",\"busy\":\"w1700k-fpvd (Analog FPV%s)\","
		 "\"pid\":%ld,\"boot_id\":\"%s\","
		 "\"loaded\":true,\"band\":%d,\"lo_hz\":%llu,\"sample_rate\":%u}\n",
		 mosaic ? " 4-Ch Mosaic" : "",
		 (long)getpid(), boot_id,
		 band, (unsigned long long)lo_hz, sr);
	write_file_atomic(app->state_file, buf);
}

static void publish_mosaic_frame(struct fpv_app *app, struct fpv_mosaic *m,
				 unsigned updated_mask, uint8_t *jtmp,
				 uint64_t *fps_t0, uint64_t *fps_cnt)
{
	pthread_mutex_lock(&app->cfg_lock);
	int quality = app->jpeg_quality;
	int color = app->color_mode;
	int audio_slot = app->mosaic_audio_slot;
	pthread_mutex_unlock(&app->cfg_lock);

	if (audio_slot < 0 || audio_slot >= FPV_MOSAIC_SLOTS)
		audio_slot = 0;

	/* Encode individual updated 320x240 slot tiles for /api/slot/<0..3>/frame.jpg */
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		if (!(updated_mask & (1u << (unsigned)s)))
			continue;
		const struct fpv_frame *sfr = &m->slots[s].frame;
		size_t slen = fpv_jpeg_encode(sfr->y, sfr->u, sfr->v,
					      FPV_FRAME_W, FPV_FRAME_H,
					      color, quality, jtmp, 131072);

		if (slen > 0) {
			pthread_mutex_lock(&app->frame_lock);
			if (app->slot_jpeg[s] && slen <= 131072) {
				memcpy(app->slot_jpeg[s], jtmp, slen);
				app->slot_jpeg_len[s] = slen;
			}
			pthread_mutex_unlock(&app->frame_lock);
		}
	}

	/* Composite 640x480 2x2 quad frame and encode Baseline JPEG */
	fpv_mosaic_compose(m, audio_slot);
	size_t jlen = fpv_jpeg_encode(m->comp_y, m->comp_u, m->comp_v,
				      FPV_MOSAIC_W, FPV_MOSAIC_H,
				      color, quality, jtmp, FPV_MAX_JPEG_BYTES);
	if (jlen > 0) {
		pthread_mutex_lock(&app->frame_lock);
		if (app->jpeg_buf && jlen <= FPV_MAX_JPEG_BYTES) {
			memcpy(app->jpeg_buf, jtmp, jlen);
			app->jpeg_len = jlen;
			app->jpeg_seq++;
			app->jpeg_w = FPV_MOSAIC_W;
			app->jpeg_h = FPV_MOSAIC_H;
		}
		pthread_mutex_unlock(&app->frame_lock);
	}

	uint64_t now = now_ms();

	(*fps_cnt)++;
	float fps_est = -1.0f;

	if (*fps_t0 == 0) {
		*fps_t0 = now;
	} else if (now - *fps_t0 >= 1000u) {
		fps_est = (float)(*fps_cnt) * 1000.0f / (float)(now - *fps_t0);
		*fps_t0 = now;
		*fps_cnt = 0;
	}

	struct fpv_mosaic_slot_stat stats[FPV_MOSAIC_SLOTS];

	fpv_mosaic_get_stats(m, stats);

	pthread_mutex_lock(&app->cfg_lock);
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++)
		app->mosaic_slots[s] = stats[s];
	app->hsync_locked = stats[audio_slot].hsync_locked;
	app->vsync_locked = stats[audio_slot].vsync_locked;
	app->detected_std = stats[audio_slot].std;
	app->hsync_score = stats[audio_slot].hsync_score;
	app->rssi_dbm = stats[audio_slot].rssi_dbm;
	app->rssi_ch0_dbm = stats[audio_slot].rssi_dbm;
	app->rssi_ch1_dbm = -110.0f;
	app->frames_decoded++;
	if (fps_est >= 0.0f)
		app->fps = fps_est;
	pthread_mutex_unlock(&app->cfg_lock);
}

static void publish_frame(struct fpv_app *app, struct fpv_demod *d, struct fpv_frame *fr,
			  uint8_t *jtmp, uint64_t *fps_t0, uint64_t *fps_cnt)
{
	pthread_mutex_lock(&app->cfg_lock);
	int quality = app->jpeg_quality;
	int color = app->color_mode;
	int cur_band = app->band;
	int cur_freq = app->freq_mhz;
	pthread_mutex_unlock(&app->cfg_lock);

	size_t jlen = fpv_jpeg_encode(fr->y, fr->u, fr->v, fr->width, fr->height,
				      color, quality, jtmp, FPV_MAX_JPEG_BYTES);
	if (jlen > 0) {
		pthread_mutex_lock(&app->frame_lock);
		if (app->jpeg_buf && jlen <= FPV_MAX_JPEG_BYTES) {
			memcpy(app->jpeg_buf, jtmp, jlen);
			app->jpeg_len = jlen;
			app->jpeg_seq++;
			app->jpeg_w = fr->width;
			app->jpeg_h = fr->height;
		}
		pthread_mutex_unlock(&app->frame_lock);
	}

	uint64_t now = now_ms();

	(*fps_cnt)++;
	float fps_est = -1.0f;

	if (*fps_t0 == 0) {
		*fps_t0 = now;
	} else if (now - *fps_t0 >= 1000u) {
		fps_est = (float)(*fps_cnt) * 1000.0f / (float)(now - *fps_t0);
		*fps_t0 = now;
		*fps_cnt = 0;
	}

	struct fpv_hsync_result hr;

	memset(&hr, 0, sizeof(hr));
	if (d->scan_ring && (d->scan_ring_filled || d->scan_ring_pos >= 4096)) {
		int n = d->scan_ring_filled ? d->scan_ring_cap : d->scan_ring_pos;

		fpv_detect_hsync(d->scan_ring, n, &hr);
		d->last_hsync_score = hr.best_score;
	}

	float r0 = (d->pwr_ema[0] > 1e-10f) ? (-10.0f + 10.0f * log10f(d->pwr_ema[0])) : -110.0f;
	float r1 = (d->pwr_ema[1] > 1e-10f) ? (-10.0f + 10.0f * log10f(d->pwr_ema[1])) : -110.0f;
	float rbest = (r1 > r0) ? r1 : r0;

	pthread_mutex_lock(&app->cfg_lock);
	app->hsync_locked = d->hsync_locked;
	app->vsync_locked = d->vsync_locked;
	app->detected_std = (hr.detected_std != FPV_STD_AUTO) ? hr.detected_std : d->detected_std;
	app->hsync_score = hr.best_score;
	app->rssi_ch0_dbm = r0;
	app->rssi_ch1_dbm = r1;
	app->rssi_dbm = rbest;
	app->active_rx_ch = d->active_ch;
	app->afc_khz = d->afc_khz;
	app->frames_decoded = d->frames_decoded;
	if (fps_est >= 0.0f)
		app->fps = fps_est;
	int ch_idx = fpv_channel_find_by_freq(cur_band, cur_freq);

	if (ch_idx >= 0 && ch_idx < FPV_MAX_CHANNELS) {
		app->scan_table[ch_idx].rssi_dbm = rbest;
		app->scan_table[ch_idx].hsync_score = hr.best_score;
		app->scan_table[ch_idx].video_detected = hr.video_detected;
		app->scan_table[ch_idx].detected_std = hr.detected_std;
		app->scan_table[ch_idx].updated_ms = now;
	}
	pthread_mutex_unlock(&app->cfg_lock);
}

/* ---- MT7996 Hardware Driver Bridge ----------------------------------------------------------- */

struct fpv_device {
	int fd;
	void *map;
	size_t map_len;
	const uint64_t *completed;
	const uint32_t *ctrl;
	const uint8_t *slices;
	uint32_t n_slices;
	uint32_t slots;
	pthread_t pump;
	struct w1700k_sdr_stream_rx rx;
	int rc, err, cpu;
	atomic_int done;
};

static int dev_ctl(void *ctx, const uint32_t *waddr, const uint32_t *wval, int n_write,
		   uint32_t read_addr, uint32_t *read_val, int n_read)
{
	struct fpv_device *d = (struct fpv_device *)ctx;
	struct w1700k_sdr_ctl c;

	memset(&c, 0, sizeof(c));
	if (n_write < 0 || (unsigned)n_write > W1700K_SDR_CTL_MAX ||
	    n_read < 0 || (unsigned)n_read > W1700K_SDR_CTL_MAX)
		return -EINVAL;
	for (int i = 0; i < n_write; i++) {
		c.address[i] = waddr[i];
		c.value[i] = wval[i];
	}
	c.count = (uint32_t)n_write;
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
	struct fpv_device *d = (struct fpv_device *)arg;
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

static void stop_pump(struct fpv_device *d)
{
	while (!atomic_load(&d->done)) {
		pthread_kill(d->pump, SIGUSR1);
		usleep(10000);
	}
	pthread_join(d->pump, NULL);
}

/* Safe fork+execvp loader (direct argv execution, no shell). */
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

	if (pid < 0)
		return -1;
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	int st = 0;

	while (waitpid(pid, &st, 0) < 0) {
		if (errno != EINTR)
			return -1;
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

/* ---- Mode 1: Demo Mode (Genuine Synthetic FM NTSC/PAL Mod -> Demod -> JPEG) ------------------ */

static int run_demo_mode(struct fpv_app *app, struct fpv_demod *d,
			 struct fpv_frame *fr, uint8_t *jtmp)
{
	int16_t *iq = malloc(16384 * 2 * sizeof(int16_t));
	struct fpv_mosaic *mosaic = calloc(1, sizeof(*mosaic));

	if (!iq || !mosaic) {
		free(iq);
		free(mosaic);
		return 1;
	}

	struct fpv_synth_state synth;
	struct fpv_synth_state msynth[FPV_MOSAIC_SLOTS];

	pthread_mutex_lock(&app->cfg_lock);
	snprintf(app->state_str, sizeof(app->state_str), "demo");
	int init_std = (app->req_std == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	int init_color = app->color_mode;
	char ch_lbl[16];
	struct fpv_mosaic_plan cur_plan = app->mosaic_plan;

	snprintf(ch_lbl, sizeof(ch_lbl), "%s", app->channel_id);
	int init_freq = app->freq_mhz;
	/* Pre-populate synthetic scan table: active FPV VTXs on R4 (5769 NTSC), F2 (5760 PAL), 2G3 (2450 NTSC) */
	for (int i = 0; i < fpv_channel_count(); i++) {
		const struct fpv_channel *ch = fpv_channel_at(i);

		app->scan_table[i].rssi_dbm = -94.0f + (float)((i * 7) % 9);
		app->scan_table[i].hsync_score = 0.04f;
		app->scan_table[i].video_detected = 0;
		app->scan_table[i].detected_std = FPV_STD_AUTO;
		if (strcmp(ch->id, "R4") == 0) {
			app->scan_table[i].rssi_dbm = -46.5f;
			app->scan_table[i].hsync_score = 0.91f;
			app->scan_table[i].video_detected = 1;
			app->scan_table[i].detected_std = FPV_STD_NTSC;
		} else if (strcmp(ch->id, "F2") == 0) {
			app->scan_table[i].rssi_dbm = -58.0f;
			app->scan_table[i].hsync_score = 0.84f;
			app->scan_table[i].video_detected = 1;
			app->scan_table[i].detected_std = FPV_STD_PAL;
		} else if (strcmp(ch->id, "2G3") == 0) {
			app->scan_table[i].rssi_dbm = -53.2f;
			app->scan_table[i].hsync_score = 0.87f;
			app->scan_table[i].video_detected = 1;
			app->scan_table[i].detected_std = FPV_STD_NTSC;
		}
	}
	pthread_mutex_unlock(&app->cfg_lock);
	write_status_file(app);

	if (fpv_mosaic_init(mosaic, &cur_plan, init_std, init_color, 0) != 0) {
		free(iq);
		free(mosaic);
		return 1;
	}
	fpv_synth_init(&synth, init_std, init_color, ch_lbl, init_freq);
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		int s_std = (init_std == FPV_STD_PAL) ? FPV_STD_PAL :
			    ((s & 1) ? FPV_STD_PAL : FPV_STD_NTSC);

		fpv_synth_init(&msynth[s], s_std, init_color, cur_plan.ch_ids[s], cur_plan.freq_mhz[s]);
		msynth[s].pattern_id = s;
		msynth[s].frame_idx = s * 17;
	}

	uint64_t fps_t0 = 0, fps_cnt = 0;
	uint64_t last_st = now_ms();
	uint64_t last_scan_step = last_st;

	while (!atomic_load(&app->stopping)) {
		pthread_mutex_lock(&app->cfg_lock);
		int req_std = app->req_std;
		int color = app->color_mode;
		int div = app->diversity;
		int scan = app->scan_active;
		int tune = app->tune_pending;
		int mosaic_on = app->mosaic_enabled;
		int mosaic_pend = app->mosaic_pending;

		if (mosaic_pend)
			cur_plan = app->mosaic_plan;
		app->tune_pending = 0;
		app->band_pending = 0;
		app->mosaic_pending = 0;
		snprintf(ch_lbl, sizeof(ch_lbl), "%s", app->channel_id);
		int freq_mhz = app->freq_mhz;
		pthread_mutex_unlock(&app->cfg_lock);

		if (mosaic_on) {
			if (mosaic_pend) {
				fpv_mosaic_reconfigure(mosaic, &cur_plan, req_std, color);
				for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
					int s_std = (req_std == FPV_STD_AUTO) ?
						    ((s & 1) ? FPV_STD_PAL : FPV_STD_NTSC) : req_std;

					fpv_synth_init(&msynth[s], s_std, color,
						       cur_plan.ch_ids[s], cur_plan.freq_mhz[s]);
					msynth[s].pattern_id = s;
					msynth[s].frame_idx = s * 17;
				}
			}
			for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
				int s_std = (req_std == FPV_STD_AUTO) ?
					    ((s & 1) ? FPV_STD_PAL : FPV_STD_NTSC) : req_std;

				if (msynth[s].std != s_std || msynth[s].color != color) {
					fpv_synth_init(&msynth[s], s_std, color,
						       cur_plan.ch_ids[s], cur_plan.freq_mhz[s]);
					msynth[s].pattern_id = s;
				}
				mosaic->slots[s].demod.req_std = req_std;
				mosaic->slots[s].demod.color_mode = color;
				fpv_synth_generate_iq20(&msynth[s], iq, 16384);
				fpv_demod_feed_iq20(&mosaic->slots[s].demod, iq, NULL, 16384, 0);
				/* Distinct per-slot synthetic carrier power for realistic RSSI bars */
				mosaic->slots[s].pwr_ema = 0.25f / (float)(1u << (unsigned)s);
			}
			unsigned umask = fpv_mosaic_collect_frames(mosaic, now_ms());

			if (umask) {
				publish_mosaic_frame(app, mosaic, umask, jtmp, &fps_t0, &fps_cnt);
				usleep(45000);
			}
		} else {
			if (mosaic_pend)
				fpv_demod_reset(d);
			int target_std = (req_std == FPV_STD_PAL) ? FPV_STD_PAL :
					 ((req_std == FPV_STD_NTSC) ? FPV_STD_NTSC :
					  (strcmp(ch_lbl, "F2") == 0 ? FPV_STD_PAL : FPV_STD_NTSC));

			if (tune || synth.std != target_std || synth.color != color ||
			    strcmp(synth.ch_label, ch_lbl) != 0) {
				d->req_std = req_std;
				d->color_mode = color;
				fpv_synth_init(&synth, target_std, color, ch_lbl, freq_mhz);
			}
			d->req_std = req_std;
			d->color_mode = color;

			/* Generate 16384 complex IQ samples @ 20 Msps and feed through the real FM+CVBS demod */
			fpv_synth_generate_iq20(&synth, iq, 16384);
			fpv_demod_feed_iq20(d, iq, div ? iq : NULL, 16384, div);

			if (fpv_demod_take_frame(d, fr)) {
				publish_frame(app, d, fr, jtmp, &fps_t0, &fps_cnt);
				/* Pace demo output to ~20 fps so CPU stays tiny on hosts/CI */
				usleep(45000);
			}
		}

		uint64_t now = now_ms();

		if (!mosaic_on && scan && now - last_scan_step >= 120u) {
			pthread_mutex_lock(&app->cfg_lock);
			app->scan_cursor = (app->scan_cursor + 1) % fpv_channel_count();
			const struct fpv_channel *sc = fpv_channel_at(app->scan_cursor);

			if (sc) {
				app->band = sc->band;
				app->freq_mhz = sc->freq_mhz;
				snprintf(app->channel_id, sizeof(app->channel_id), "%s", sc->id);
			}
			pthread_mutex_unlock(&app->cfg_lock);
			last_scan_step = now;
		}
		if (now - last_st >= 1000u) {
			write_status_file(app);
			last_st = now;
		}
	}
	fpv_mosaic_destroy(mosaic);
	free(mosaic);
	free(iq);
	return 0;
}

/* ---- Mode 2: Offline ci16 File Replay Mode --------------------------------------------------- */

static int run_file_mode(struct fpv_app *app, struct fpv_demod *d,
			 struct fpv_frame *fr, uint8_t *jtmp, int file_rate_msps)
{
	FILE *f = fopen(app->input_file, "rb");

	if (!f) {
		set_app_error(app, "cannot open %.120s", app->input_file);
		return 1;
	}
	int16_t *iq = malloc(16384 * 2 * sizeof(int16_t));
	struct fpv_mosaic *mosaic = NULL;

	if (!iq) {
		fclose(f);
		return 1;
	}
	if (file_rate_msps >= 150) {
		mosaic = calloc(1, sizeof(*mosaic));
		if (!mosaic || fpv_mosaic_init(mosaic, &app->mosaic_plan, app->req_std, app->color_mode, 1) != 0) {
			free(mosaic);
			free(iq);
			fclose(f);
			return 1;
		}
		pthread_mutex_lock(&app->cfg_lock);
		app->mosaic_enabled = 1;
		pthread_mutex_unlock(&app->cfg_lock);
	}
	pthread_mutex_lock(&app->cfg_lock);
	snprintf(app->state_str, sizeof(app->state_str), "streaming");
	pthread_mutex_unlock(&app->cfg_lock);
	write_status_file(app);

	uint64_t fps_t0 = 0, fps_cnt = 0;
	uint64_t last_st = now_ms();

	while (!atomic_load(&app->stopping)) {
		size_t got = fread(iq, sizeof(int16_t) * 2, 16384, f);

		if (got == 0) {
			rewind(f);
			continue;
		}
		pthread_mutex_lock(&app->cfg_lock);
		int req_std = app->req_std;
		int color = app->color_mode;
		int div = app->diversity;
		int m_pend = app->mosaic_pending;
		struct fpv_mosaic_plan mplan = app->mosaic_plan;

		app->mosaic_pending = 0;
		pthread_mutex_unlock(&app->cfg_lock);

		if (mosaic && file_rate_msps >= 150) {
			if (m_pend)
				fpv_mosaic_reconfigure(mosaic, &mplan, req_std, color);
			fpv_mosaic_feed_iq160(mosaic, iq, (int)got, req_std, color);
			unsigned umask = fpv_mosaic_collect_frames(mosaic, now_ms());

			if (umask) {
				publish_mosaic_frame(app, mosaic, umask, jtmp, &fps_t0, &fps_cnt);
				usleep(10000);
			}
		} else {
			d->req_std = req_std;
			d->color_mode = color;
			if (file_rate_msps >= 35)
				fpv_demod_feed_iq40(d, iq, NULL, (int)got, div);
			else
				fpv_demod_feed_iq20(d, iq, NULL, (int)got, div);

			if (fpv_demod_take_frame(d, fr)) {
				publish_frame(app, d, fr, jtmp, &fps_t0, &fps_cnt);
				usleep(20000);
			}
		}
		uint64_t now = now_ms();

		if (now - last_st >= 1000u) {
			write_status_file(app);
			last_st = now;
		}
	}
	if (mosaic) {
		fpv_mosaic_destroy(mosaic);
		free(mosaic);
	}
	free(iq);
	fclose(f);
	return 0;
}

/* ---- Mode 3: Live MT7996 Hardware Radio Mode ------------------------------------------------- */

/*
 * Receiver gain for FM video. The chip's own AGC is built for Wi-Fi bursts: on a strong
 * continuous carrier it hops between gain states every few ms, and every hop is an
 * amplitude and phase step that breaks sync. So the gain is forced, on the ladder the
 * sniffers use (0, 5.6, 11.4, 17.5, 24.3, 32.3, ~40 dB down), and moved only when the
 * level has been far out of range for a while: the 21 dB window is wider than any step.
 */
static const uint8_t k_gain_ladder[][2] = {
	{ 4, 9 }, { 3, 9 }, { 2, 9 }, { 1, 9 }, { 0, 9 }, { 0, 5 }, { 0, 0 },
};
#define FPV_GAIN_STEPS      ((int)(sizeof(k_gain_ladder) / sizeof(k_gain_ladder[0])))
#define FPV_GAIN_RMS_HIGH   2600.0  /* -10 dBFS: step down */
#define FPV_GAIN_RMS_LOW    230.0   /* -31 dBFS: step up */
#define FPV_GAIN_PERIOD_MS  150u

static int s_gain_idx;

static int fpv_set_gain(const struct radio_io *io, struct fpv_app *app, uint32_t band,
			struct radio_err *rerr)
{
	if (!app->gain_auto)
		return radio_rf(io, MT7996_PROBE_CTL_RF_GAIN, band, (uint32_t)app->lna,
				(uint32_t)app->lpf, NULL, rerr);
	return radio_rf(io, MT7996_PROBE_CTL_RF_GAIN, band, k_gain_ladder[s_gain_idx][0],
			k_gain_ladder[s_gain_idx][1], NULL, rerr);
}

static int run_radio_mode(struct fpv_app *app, struct fpv_demod *d,
			  struct fpv_frame *fr, uint8_t *jtmp)
{
	struct fpv_device dev;
	int state_owned = 0;
	char owner[64] = "";

	memset(&dev, 0, sizeof(dev));
	if (state_owned_by_other(app->state_file, "fpv", owner, sizeof(owner))) {
		set_app_error(app, "radio busy (owned by %.48s)", owner[0] ? owner : "other");
		return 1;
	}
	if (run_load_cmd(app->load_cmd) < 0) {
		set_app_error(app, "firmware load failed");
		return 1;
	}

	uint8_t *eeprom = calloc(1, RADIO_EEPROM_BYTES);

	if (!eeprom)
		return 1;
	if (read_eeprom_strict(app->eeprom_path, eeprom) < 0) {
		set_app_error(app, "eeprom missing or short");
		free(eeprom);
		return 1;
	}

	dev.fd = open(app->dev_path, O_RDWR | O_CLOEXEC);
	dev.cpu = app->pump_cpu;
	if (dev.fd < 0) {
		set_app_error(app, "open %.80s: %.48s", app->dev_path, strerror(errno));
		free(eeprom);
		return 1;
	}

	struct w1700k_sdr_info info;

	memset(&info, 0, sizeof(info));
	if (ioctl(dev.fd, W1700K_SDR_GET_INFO, &info) < 0 || info.abi_version != W1700K_SDR_ABI_VERSION) {
		set_app_error(app, "driver ABI mismatch");
		free(eeprom);
		close(dev.fd);
		return 1;
	}
	if (ioctl(dev.fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0) {
		set_app_error(app, "acquire host failed (%.48s)", strerror(errno));
		free(eeprom);
		close(dev.fd);
		return 1;
	}

	struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = &dev };
	struct radio_err rerr;

	memset(&rerr, 0, sizeof(rerr));
	/* Initial bring-up at 40 Msps (BW20 class = 0); session loop switches to 160 Msps for mosaic */
	uint32_t bw = 0;
	uint64_t b0_lo = (app->band == 0) ? ((uint64_t)app->freq_mhz * 1000000ull) : 2450000000ull;
	struct radio_plan plan = {
		.lo_hz = b0_lo,
		.bw = bw,
		.filter_mhz = 20,
		.lna = app->gain_auto ? -1 : app->lna,
		.lpf = app->gain_auto ? -1 : app->lpf,
	};
	if (radio_bring_up(&io, &plan, eeprom, &rerr) != 0) {
		set_app_error(app, "%.159s", rerr.text[0] ? rerr.text : "radio_bring_up failed");
		free(eeprom);
		close(dev.fd);
		return 1;
	}
	free(eeprom);

	/* Also set up Band 1 (5.8 GHz) with post-setup gain/AGC & Band 1 lock check */
	uint64_t b1_lo = (app->band == 1) ? ((uint64_t)app->freq_mhz * 1000000ull) : 5769000000ull;
	uint32_t lock_outs[MT7996_PROBE_CTL_RF_OUT_MAX];

	memset(lock_outs, 0, sizeof(lock_outs));
	if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, 1u, 20u, 0, NULL, &rerr) < 0 ||
	    radio_cmd(&io, "setup-b1", RADIO_OP_SETUP, 1u, (uint32_t)b1_lo, (uint32_t)(b1_lo >> 32), bw, 60000, &rerr) ||
	    radio_cmd(&io, "capture-b1", RADIO_OP_CAPTURE, 1u, bw, 0, 0, 60000, &rerr) ||
	    fpv_set_gain(&io, app, 1u, &rerr) < 0 ||
	    radio_rf(&io, MT7996_PROBE_CTL_RF_LOCKS, 1u, 0, 0, lock_outs, &rerr) < 0 ||
	    (lock_outs[1] & 3u) != 0 ||
	    radio_cmd(&io, "select", RADIO_OP_SELECT, (uint32_t)app->band, 0, 0, 0, 60000, &rerr)) {
		set_app_error(app, "%.159s", rerr.text[0] ? rerr.text : "band1 setup/lock failed");
		close(dev.fd);
		return 1;
	}

	struct w1700k_sdr_stream_rx g;

	memset(&g, 0, sizeof(g));
	if (ioctl(dev.fd, W1700K_SDR_STREAM_RX, &g) < 0 ||
	    g.slices == 0 || g.slice_bytes != FPV_SLICE_BYTES) {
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

	int16_t *ch0 = malloc(FPV_SLICE_SAMPLES * 2 * sizeof(int16_t));
	int16_t *ch1 = malloc(FPV_SLICE_SAMPLES * 2 * sizeof(int16_t));
	struct fpv_mosaic *mosaic = calloc(1, sizeof(*mosaic));

	if (!ch0 || !ch1 || !mosaic ||
	    fpv_mosaic_init(mosaic, &app->mosaic_plan, app->req_std, app->color_mode, 1) != 0) {
		free(ch0);
		free(ch1);
		free(mosaic);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}

	int session_err = 0;
	int band_sbw[2] = { 0, 0 };

	while (!atomic_load(&app->stopping)) {
		pthread_mutex_lock(&app->cfg_lock);
		int cur_mosaic = app->mosaic_enabled;
		struct fpv_mosaic_plan cur_plan = app->mosaic_plan;
		int cur_band = cur_mosaic ? cur_plan.band : app->band;
		uint64_t cur_lo = cur_mosaic ? (uint64_t)llround(cur_plan.lo_mhz * 1.0e6)
					     : ((uint64_t)app->freq_mhz * 1000000ull);
		int cur_div = (!cur_mosaic && app->diversity) ? 1 : 0;
		int cur_req_std = app->req_std;
		int cur_color = app->color_mode;

		app->mosaic_pending = 0;
		app->tune_pending = 0;
		app->band_pending = 0;
		pthread_mutex_unlock(&app->cfg_lock);

		uint32_t sbw = cur_mosaic ? 2u : 0u;
		uint32_t sfilt = cur_mosaic ? 160u : 20u;

		memset(lock_outs, 0, sizeof(lock_outs));
		if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, (uint32_t)cur_band, sfilt, 0, NULL, &rerr) < 0 ||
		    radio_cmd(&io, "setup-mode", RADIO_OP_SETUP, (uint32_t)cur_band,
			      (uint32_t)cur_lo, (uint32_t)(cur_lo >> 32), sbw, 60000, &rerr) ||
		    radio_cmd(&io, "capture-mode", RADIO_OP_CAPTURE, (uint32_t)cur_band, sbw, 0, 0, 60000, &rerr) ||
		    fpv_set_gain(&io, app, (uint32_t)cur_band, &rerr) < 0 ||
		    radio_rf(&io, MT7996_PROBE_CTL_RF_LOCKS, (uint32_t)cur_band, 0, 0, lock_outs, &rerr) < 0 ||
		    (lock_outs[cur_band] & 3u) != 0 ||
		    radio_cmd(&io, "select-mode", RADIO_OP_SELECT, (uint32_t)cur_band, 0, 0, 0, 60000, &rerr)) {
			set_app_error(app, "%.159s", rerr.text[0] ? rerr.text : "mode setup/lock failed");
			session_err = 1;
			break;
		}
		if (cur_band >= 0 && cur_band < 2)
			band_sbw[cur_band] = (int)sbw;

		if (cur_mosaic)
			fpv_mosaic_reconfigure(mosaic, &cur_plan, cur_req_std, cur_color);
		else
			fpv_demod_reset(d);

		const uint32_t sargs[4] = {
			RADIO_PACKING_RAW,
			cur_div ? RADIO_STREAM_PATHS_TWO : RADIO_STREAM_PATHS_ONE,
			0, 0,
		};
		uint32_t req = 0, word = 0, ack_res = 0;

		if (radio_post(&io, RADIO_OP_STREAM, sargs, &req, &rerr) != 0) {
			set_app_error(app, "RADIO_OP_STREAM failed");
			session_err = 1;
			break;
		}
		usleep(50000);
		if (radio_acked(&io, req, &ack_res, &rerr) != 0) {
			set_app_error(app, "%.159s", rerr.text[0] ? rerr.text : "RADIO_OP_STREAM refused by WM");
			session_err = 1;
			break;
		}
		dev.rx = (struct w1700k_sdr_stream_rx){
			.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX, .idle_ms = 300,
			.go_address = MT7996_PROBE_WM_GO, .go_value = MT7996_PROBE_GO_MAGIC,
			.stop_address = MT7996_PROBE_WM_GO, .stop_value = MT7996_PROBE_STOP_MAGIC,
		};
		atomic_store(&dev.done, 0);
		if (pthread_create(&dev.pump, NULL, pump_main, &dev) != 0) {
			set_app_error(app, "pump thread creation failed");
			session_err = 1;
			break;
		}
		int stream_started = 0;

		for (int w = 0; w < 80 && !atomic_load(&app->stopping) && !atomic_load(&dev.done); w++) {
			usleep(50000);
			if (!dev_ctl(&dev, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && word == 0) {
				stream_started = 1;
				break;
			}
		}
		if (!stream_started || atomic_load(&dev.done)) {
			set_app_error(app, "stream start timed out or pump exited");
			stop_pump(&dev);
			for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
				usleep(100000);
			session_err = 1;
			break;
		}

		pthread_mutex_lock(&app->cfg_lock);
		snprintf(app->state_str, sizeof(app->state_str), "streaming");
		pthread_mutex_unlock(&app->cfg_lock);
		write_radio_state(app);
		state_owned = 1;
		write_status_file(app);

		uint64_t seq = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);
		uint64_t fps_t0 = 0, fps_cnt = 0;
		uint64_t last_st = now_ms(), last_pub = 0;
		uint64_t gain_t0 = now_ms();
		double gain_peak = 0.0;
		uint64_t last_scan_ms = last_st;
		int restart_stream = 0;

		while (!atomic_load(&app->stopping) && !atomic_load(&dev.done)) {
			int do_tune = 0, do_band = 0, target_band = cur_band, target_freq = 5769, scan_on = 0;
			int do_mosaic_reconf = 0, req_std = FPV_STD_AUTO, color_mode = 1;

			pthread_mutex_lock(&app->cfg_lock);
			req_std = app->req_std;
			color_mode = app->color_mode;
			d->req_std = req_std;
			d->color_mode = color_mode;
			scan_on = app->scan_active;
			if (!cur_mosaic && (app->diversity ? 1 : 0) != cur_div)
				restart_stream = 1;
			if (app->mosaic_pending) {
				if (app->mosaic_enabled != cur_mosaic ||
				    (cur_mosaic && app->mosaic_plan.band != cur_band)) {
					restart_stream = 1;
				} else if (cur_mosaic) {
					cur_plan = app->mosaic_plan;
					app->mosaic_pending = 0;
					do_mosaic_reconf = 1;
				} else {
					app->mosaic_pending = 0;
				}
			}
			if (!cur_mosaic && !restart_stream && app->tune_pending) {
				do_tune = 1;
				do_band = app->band_pending || (app->band != cur_band);
				target_band = app->band;
				target_freq = app->freq_mhz;
				app->tune_pending = 0;
				app->band_pending = 0;
			}
			pthread_mutex_unlock(&app->cfg_lock);

			if (restart_stream)
				break;

			uint64_t now = now_ms();

			if (do_mosaic_reconf) {
				uint64_t hz = (uint64_t)llround(cur_plan.lo_mhz * 1.0e6);

				(void)radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, (uint32_t)cur_band,
					       (uint32_t)hz, (uint32_t)(hz >> 32), NULL, &rerr);
				fpv_mosaic_reconfigure(mosaic, &cur_plan, req_std, color_mode);
				write_radio_state(app);
			}

			if (!cur_mosaic && scan_on && !do_tune && now - last_scan_ms >= 90u) {
				pthread_mutex_lock(&app->cfg_lock);
				app->scan_cursor = (app->scan_cursor + 1) % fpv_channel_count();
				const struct fpv_channel *sc = fpv_channel_at(app->scan_cursor);

				if (sc) {
					do_band = (sc->band != cur_band);
					app->band = sc->band;
					app->freq_mhz = sc->freq_mhz;
					snprintf(app->channel_id, sizeof(app->channel_id), "%s", sc->id);
					target_band = sc->band;
					target_freq = sc->freq_mhz;
					do_tune = 1;
				}
				pthread_mutex_unlock(&app->cfg_lock);
				last_scan_ms = now;
			}

			if (!cur_mosaic && do_tune) {
				if ((do_band || target_band != cur_band) &&
				    target_band >= 0 && target_band < 2 && band_sbw[target_band] != 0) {
					/* Target band was last configured for 160 Msps mosaic; re-setup at 40 Msps. */
					restart_stream = 1;
					break;
				}
				uint64_t hz = (uint64_t)target_freq * 1000000ull;

				if (do_band || target_band != cur_band) {
					(void)radio_rf(&io, MT7996_PROBE_CTL_RF_BAND, (uint32_t)target_band, 0, 0, NULL, &rerr);
					cur_band = target_band;
				}
				(void)radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, (uint32_t)target_band,
					       (uint32_t)hz, (uint32_t)(hz >> 32), NULL, &rerr);
				fpv_demod_reset(d);
				write_radio_state(app);
			}

			uint64_t comp = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);

			if (comp <= seq) {
				if (now - last_st >= 1000u) {
					write_status_file(app);
					last_st = now;
				}
				usleep(500);
				continue;
			}
			uint64_t lag = comp - seq;
			uint64_t lim = (dev.n_slices > dev.slots + 16u) ? (uint64_t)(dev.n_slices - dev.slots - 16u) : 64u;

			/* Live single-channel view: never trail the air by more than 1/4 s (40 Msps) */
			if (!cur_mosaic && lim > 4882u)
				lim = 4882u;
			if (lag > 64u && lag > lim) {
				uint64_t skip = lag - 64u;

				seq += skip;
				if (cur_mosaic) {
					for (int si = 0; si < FPV_MOSAIC_SLOTS; si++)
						fpv_demod_discontinuity(&mosaic->slots[si].demod);
				} else {
					fpv_demod_discontinuity(d);
				}
				pthread_mutex_lock(&app->cfg_lock);
				app->slices_lost += skip;
				pthread_mutex_unlock(&app->cfg_lock);
			}

			uint32_t idx = (uint32_t)(seq % dev.n_slices);
			uint32_t sbytes = (dev.ctrl[idx] >> 16) & 0x3fffu;
			int n_pairs = 0;

			seq++;
			if (sbytes != FPV_SLICE_BYTES)
				continue;
			fpv_unpack_mt7996_slice(dev.slices + (size_t)idx * FPV_SLICE_BYTES,
						ch0, cur_div ? ch1 : NULL, cur_div, &n_pairs);
			if (n_pairs <= 0)
				continue;

			pthread_mutex_lock(&app->cfg_lock);
			app->slices_total++;
			int use_div = (cur_div && app->diversity) ? 1 : 0;
			pthread_mutex_unlock(&app->cfg_lock);

			/* Software gain ladder: peak-hold the slice RMS, decide every 150 ms */
			if ((seq & 15u) == 0u) {
				int64_t acc = 0, si = 0, sq = 0;
				double cnt = (double)(n_pairs / 4);

				for (int k = 0; k < 2 * n_pairs; k += 8) {
					acc += (int32_t)ch0[k] * ch0[k] + (int32_t)ch0[k + 1] * ch0[k + 1];
					si += ch0[k];
					sq += ch0[k + 1];
				}
				/* Less the receiver's DC offset, which is not signal */
				double var = (double)acc / cnt -
					((double)si * (double)si + (double)sq * (double)sq) / (cnt * cnt);
				double rms = var > 0.0 ? sqrt(var) : 0.0;

				if (rms > gain_peak)
					gain_peak = rms;
			}
			if (app->gain_auto && now - gain_t0 >= FPV_GAIN_PERIOD_MS) {
				int step = 0;

				if (gain_peak > FPV_GAIN_RMS_HIGH && s_gain_idx < FPV_GAIN_STEPS - 1)
					step = 1;
				else if (gain_peak > 0.0 && gain_peak < FPV_GAIN_RMS_LOW && s_gain_idx > 0)
					step = -1;
				if (step) {
					s_gain_idx += step;
					(void)fpv_set_gain(&io, app, (uint32_t)cur_band, &rerr);
					fprintf(stderr, "w1700k-fpvd: level %.0f, gain ladder -> %d (LNA %d, LPF %d)\n",
						gain_peak, s_gain_idx, k_gain_ladder[s_gain_idx][0],
						k_gain_ladder[s_gain_idx][1]);
				}
				gain_peak = 0.0;
				gain_t0 = now;
			}

			if (cur_mosaic) {
				fpv_mosaic_feed_iq160(mosaic, ch0, n_pairs, req_std, color_mode);
				unsigned umask = fpv_mosaic_collect_frames(mosaic, now);

				if (umask)
					publish_mosaic_frame(app, mosaic, umask, jtmp, &fps_t0, &fps_cnt);
			} else {
				fpv_demod_feed_iq40(d, ch0, use_div ? ch1 : NULL, n_pairs, use_div);
				/* Fields arrive at 50/60 Hz; encode at most ~30 a second */
				if (fpv_demod_take_frame(d, fr) && now_ms() - last_pub >= 28u) {
					last_pub = now_ms();
					publish_frame(app, d, fr, jtmp, &fps_t0, &fps_cnt);
				}
			}

			if (now - last_st >= 1000u) {
				write_status_file(app);
				last_st = now;
			}
		}

		stop_pump(&dev);
		for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
			usleep(100000);
		if (!restart_stream)
			break;
	}

	fpv_mosaic_destroy(mosaic);
	free(mosaic);
	free(ch0);
	free(ch1);
	munmap(dev.map, dev.map_len);
	close(dev.fd);
	if (state_owned && app->state_file[0])
		unlink(app->state_file);
	return session_err;
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-fpvd [options]\n"
		"  --device PATH         radio char device (default /dev/w1700k-sdr)\n"
		"  --input-file PATH     offline ci16 IQ replay file\n"
		"  --input-rate MSPS     input-file sample rate: 20, 40, or 160 (default 20)\n"
		"  --demo                synthetic NTSC/PAL FM modulator demo mode\n"
		"  --mosaic              start in 4-channel 160 Msps Raceband mosaic mode (R1-R4)\n"
		"  --listen IP           HTTP bind address (default 0.0.0.0)\n"
		"  --port N              HTTP SPA/API port (default 57030)\n"
		"  --channel ID          initial FPV channel (e.g. R4, F2, 2G3; default R4)\n"
		"  --band 0|1            RF band (0=2.4 GHz, 1=5.8 GHz; default 1)\n"
		"  --freq MHZ            initial center frequency in MHz\n"
		"  --standard STD        auto|ntsc|pal (default auto)\n"
		"  --color | --mono      color (default) or monochrome sharp-OSD mode\n"
		"  --dual-rx|--single-rx enable (default) or disable dual-RX diversity\n"
		"  --quality N           JPEG quality 30..95 (default 78)\n"
		"  --pump-cpu N          CPU core for DMA pump thread (default 1)\n"
		"  --load CMD            firmware load command run before radio bring-up\n"
		"  --eeprom PATH         calibration EEPROM file\n"
		"  --status PATH         status JSON file\n"
		"  --state PATH          shared radio state JSON file\n"
		"  --port-file PATH      write bound HTTP port to PATH\n");
	return 2;
}

int main(int argc, char **argv)
{
	struct fpv_app *app = calloc(1, sizeof(*app));
	struct fpv_demod *demod = calloc(1, sizeof(*demod));
	struct fpv_frame *frame = calloc(1, sizeof(*frame));
	uint8_t *jtmp = malloc(FPV_MAX_JPEG_BYTES);

	if (!app || !demod || !frame || !jtmp) {
		free(app);
		free(demod);
		free(frame);
		free(jtmp);
		return 1;
	}
	app->jpeg_buf = malloc(FPV_MAX_JPEG_BYTES);
	int slot_ok = 1;

	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		app->slot_jpeg[s] = malloc(131072);
		if (!app->slot_jpeg[s])
			slot_ok = 0;
	}
	if (!app->jpeg_buf || !slot_ok) {
		for (int s = 0; s < FPV_MOSAIC_SLOTS; s++)
			free(app->slot_jpeg[s]);
		free(app->jpeg_buf);
		free(app);
		free(demod);
		free(frame);
		free(jtmp);
		return 1;
	}

	pthread_mutex_init(&app->cfg_lock, NULL);
	pthread_mutex_init(&app->frame_lock, NULL);
	app->src_mode = FPV_SRC_RADIO;
	snprintf(app->dev_path, sizeof(app->dev_path), "/dev/w1700k-sdr");
	snprintf(app->listen_addr, sizeof(app->listen_addr), "0.0.0.0");
	app->http_port = FPV_DEFAULT_PORT;
	app->pump_cpu = 1;
	app->band = 1;
	app->freq_mhz = 5769;
	snprintf(app->channel_id, sizeof(app->channel_id), "R4");
	app->req_std = FPV_STD_AUTO;
	app->detected_std = FPV_STD_NTSC;
	app->color_mode = 1;
	app->diversity = 1;
	app->jpeg_quality = 78;
	app->gain_auto = 1;
	app->lna = -1;
	app->lpf = -1;
	app->mosaic_enabled = 0;
	app->mosaic_audio_slot = 0;
	(void)fpv_mosaic_make_plan("R1-R4", NULL, &app->mosaic_plan, NULL, 0);
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		memcpy(app->mosaic_slots[s].channel, app->mosaic_plan.ch_ids[s],
		       sizeof(app->mosaic_slots[s].channel));
		app->mosaic_slots[s].channel[sizeof(app->mosaic_slots[s].channel) - 1] = '\0';
		app->mosaic_slots[s].freq_mhz = app->mosaic_plan.freq_mhz[s];
		app->mosaic_slots[s].offset_mhz = app->mosaic_plan.offset_mhz[s];
		app->mosaic_slots[s].rssi_dbm = -110.0f;
	}
	snprintf(app->state_str, sizeof(app->state_str), "starting");
	for (int i = 0; i < FPV_MAX_CHANNELS; i++)
		app->scan_table[i].rssi_dbm = -110.0f;

	int file_rate = 20;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

		if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
			for (int s = 0; s < FPV_MOSAIC_SLOTS; s++)
				free(app->slot_jpeg[s]);
			free(app->jpeg_buf);
			free(app);
			free(demod);
			free(frame);
			free(jtmp);
			return usage();
		} else if (strcmp(a, "--demo") == 0) {
			app->src_mode = FPV_SRC_DEMO;
		} else if (strcmp(a, "--mosaic") == 0) {
			app->mosaic_enabled = 1;
		} else if (strcmp(a, "--color") == 0) {
			app->color_mode = 1;
		} else if (strcmp(a, "--mono") == 0) {
			app->color_mode = 0;
		} else if (strcmp(a, "--dual-rx") == 0) {
			app->diversity = 1;
		} else if (strcmp(a, "--single-rx") == 0) {
			app->diversity = 0;
		} else if (!v) {
			say("missing value for %s", a);
			goto fail_usage;
		} else if (strcmp(a, "--device") == 0) {
			snprintf(app->dev_path, sizeof(app->dev_path), "%s", v);
			i++;
		} else if (strcmp(a, "--input-file") == 0) {
			snprintf(app->input_file, sizeof(app->input_file), "%s", v);
			app->src_mode = FPV_SRC_FILE;
			i++;
		} else if (strcmp(a, "--input-rate") == 0) {
			if (parse_int_strict(v, &file_rate) != 0 ||
			    (file_rate != 20 && file_rate != 40 && file_rate != 160)) {
				say("invalid --input-rate '%s' (expected 20, 40, or 160)", v);
				goto fail_usage;
			}
			i++;
		} else if (strcmp(a, "--listen") == 0) {
			snprintf(app->listen_addr, sizeof(app->listen_addr), "%s", v);
			i++;
		} else if (strcmp(a, "--port") == 0) {
			if (parse_int_strict(v, &app->http_port) != 0) {
				say("invalid --port '%s'", v);
				goto fail_usage;
			}
			i++;
		} else if (strcmp(a, "--channel") == 0) {
			const struct fpv_channel *ch = fpv_channel_find(v);

			if (!ch) {
				say("unknown channel '%s'", v);
				goto fail_usage;
			}
			app->band = ch->band;
			app->freq_mhz = ch->freq_mhz;
			snprintf(app->channel_id, sizeof(app->channel_id), "%s", ch->id);
			i++;
		} else if (strcmp(a, "--band") == 0) {
			if (parse_int_strict(v, &app->band) != 0 || (app->band != 0 && app->band != 1)) {
				say("invalid --band '%s'", v);
				goto fail_usage;
			}
			if (app->band == 0 && !fpv_freq_valid(0, app->freq_mhz)) {
				app->freq_mhz = 2450;
				snprintf(app->channel_id, sizeof(app->channel_id), "2G3");
			}
			i++;
		} else if (strcmp(a, "--freq") == 0) {
			if (parse_int_strict(v, &app->freq_mhz) != 0) {
				say("invalid --freq '%s'", v);
				goto fail_usage;
			}
			int ci = fpv_channel_find_by_freq(app->band, app->freq_mhz);

			if (ci >= 0)
				snprintf(app->channel_id, sizeof(app->channel_id), "%s", fpv_channel_at(ci)->id);
			else
				snprintf(app->channel_id, sizeof(app->channel_id), "%dM", app->freq_mhz);
			i++;
		} else if (strcmp(a, "--standard") == 0) {
			if (fpv_parse_std(v, &app->req_std) != 0) {
				say("invalid --standard '%s'", v);
				goto fail_usage;
			}
			i++;
		} else if (strcmp(a, "--quality") == 0) {
			if (parse_int_strict(v, &app->jpeg_quality) != 0) {
				say("invalid --quality '%s'", v);
				goto fail_usage;
			}
			i++;
		} else if (strcmp(a, "--pump-cpu") == 0) {
			if (parse_int_strict(v, &app->pump_cpu) != 0 ||
			    app->pump_cpu < -1 || app->pump_cpu > 255) {
				say("invalid --pump-cpu '%s'", v);
				goto fail_usage;
			}
			i++;
		} else if (strcmp(a, "--load") == 0) {
			snprintf(app->load_cmd, sizeof(app->load_cmd), "%s", v);
			i++;
		} else if (strcmp(a, "--eeprom") == 0) {
			snprintf(app->eeprom_path, sizeof(app->eeprom_path), "%s", v);
			i++;
		} else if (strcmp(a, "--status") == 0) {
			snprintf(app->status_file, sizeof(app->status_file), "%s", v);
			i++;
		} else if (strcmp(a, "--state") == 0) {
			snprintf(app->state_file, sizeof(app->state_file), "%s", v);
			i++;
		} else if (strcmp(a, "--port-file") == 0) {
			snprintf(app->port_file, sizeof(app->port_file), "%s", v);
			i++;
		} else {
			say("unknown option: %s", a);
			goto fail_usage;
		}
	}

	if (app->http_port < 0 || app->http_port > 65535 ||
	    app->jpeg_quality < 30 || app->jpeg_quality > 95 ||
	    !fpv_freq_valid(app->band, (double)app->freq_mhz)) {
		say("invalid band/frequency/port/quality parameters");
		goto fail_usage;
	}

	if (fpv_demod_init(demod, app->req_std, app->color_mode) != 0) {
		say("demod init failed");
		goto fail_err;
	}

	g_app = app;
	struct sigaction sa = { .sa_handler = on_sig };
	struct sigaction sa_usr1 = { .sa_handler = on_usr1 };

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGUSR1, &sa_usr1, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (pthread_create(&app->http_thread, NULL, fpv_http_thread_main, app) == 0)
		app->http_started = 1;

	int rc = 0;

	if (app->src_mode == FPV_SRC_DEMO)
		rc = run_demo_mode(app, demod, frame, jtmp);
	else if (app->src_mode == FPV_SRC_FILE)
		rc = run_file_mode(app, demod, frame, jtmp, file_rate);
	else
		rc = run_radio_mode(app, demod, frame, jtmp);

	atomic_store(&app->stopping, 1);
	if (app->http_started)
		pthread_join(app->http_thread, NULL);
	if (app->port_file[0])
		unlink(app->port_file);
	if (app->status_file[0])
		unlink(app->status_file);
	fpv_demod_free(demod);
	pthread_mutex_destroy(&app->cfg_lock);
	pthread_mutex_destroy(&app->frame_lock);
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++)
		free(app->slot_jpeg[s]);
	free(app->jpeg_buf);
	free(app);
	free(demod);
	free(frame);
	free(jtmp);
	return rc;

fail_usage:
	pthread_mutex_destroy(&app->cfg_lock);
	pthread_mutex_destroy(&app->frame_lock);
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++)
		free(app->slot_jpeg[s]);
	free(app->jpeg_buf);
	free(app);
	free(demod);
	free(frame);
	free(jtmp);
	return usage();

fail_err:
	pthread_mutex_destroy(&app->cfg_lock);
	pthread_mutex_destroy(&app->frame_lock);
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++)
		free(app->slot_jpeg[s]);
	free(app->jpeg_buf);
	free(app);
	free(demod);
	free(frame);
	free(jtmp);
	return 1;
}
