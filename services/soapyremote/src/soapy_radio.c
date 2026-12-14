/* SPDX-License-Identifier: MIT */
/*
 * RX-only W1700K radio control & /dev/w1700k-sdr DMA ring manager for w1700k-soapyremote.
 */
#define _GNU_SOURCE
#include "soapy_radio.h"
#include "ddc_decim.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "wm/wm.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <net/if.h>
#include <net/if_arp.h>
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
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const k_antennas[SOAPY_RADIO_BANDS] = { "2.4G", "5G", "6G" };
static const double k_band_min[SOAPY_RADIO_BANDS] = { 2080.7e6, 4646.6e6, 4707.2e6 };
static const double k_band_max[SOAPY_RADIO_BANDS] = { 2748.0e6, 7509.0e6, 7576.2e6 };
static const double k_band_def[SOAPY_RADIO_BANDS] = { 2442.0e6, 5250.0e6, 6105.0e6 };

static void set_err(char *buf, size_t cap, const char *fmt, ...)
{
	va_list ap;

	if (!buf || cap == 0)
		return;
	va_start(ap, fmt);
	vsnprintf(buf, cap, fmt, ap);
	va_end(ap);
}

static uint32_t rate_to_bw_class(double rate_hz)
{
	if (rate_hz >= 240e6)
		return 3U;	/* 320 Msps (BW160) */
	if (rate_hz >= 120e6)
		return 2U;	/* 160 Msps (BW80) */
	if (rate_hz >= 60e6)
		return 1U;	/* 80 Msps (BW40) */
	return 0U;		/* 40 Msps (BW20) */
}

static double snap_bw(double bw_hz)
{
	static const double bws[] = { 20e6, 40e6, 80e6, 160e6, 320e6 };
	double best = bws[0];
	double best_d = fabs(bw_hz - best);

	for (size_t i = 1; i < sizeof(bws) / sizeof(bws[0]); i++) {
		double d = fabs(bw_hz - bws[i]);

		if (d < best_d) {
			best_d = d;
			best = bws[i];
		}
	}
	return best;
}

static int band_for_freq(int cur_band, double hz)
{
	if (cur_band >= 0 && cur_band < SOAPY_RADIO_BANDS &&
	    hz >= k_band_min[cur_band] && hz <= k_band_max[cur_band])
		return cur_band;
	if (hz >= k_band_min[0] && hz <= k_band_max[0])
		return 0;
	if (hz >= 5925e6 && hz <= k_band_max[2])
		return 2;
	if (hz >= k_band_min[1] && hz <= k_band_max[1])
		return 1;
	if (hz >= k_band_min[2] && hz <= k_band_max[2])
		return 2;
	return -1;
}

static int dev_ctl(void *ctx, const uint32_t *addr, const uint32_t *val, int n,
		   uint32_t read_addr, uint32_t *read_val, int n_read)
{
	struct soapy_radio *r = (struct soapy_radio *)ctx;
	struct w1700k_sdr_ctl c;

	if (r->fd < 0)
		return -ENODEV;
	if (n < 0 || (unsigned)n > W1700K_SDR_CTL_MAX ||
	    n_read < 0 || (unsigned)n_read > W1700K_SDR_CTL_MAX)
		return -EINVAL;
	memset(&c, 0, sizeof(c));
	for (int i = 0; i < n; i++) {
		c.address[i] = addr[i];
		c.value[i] = val[i];
	}
	c.count = (uint32_t)n;
	c.read_address = read_addr;
	c.read_count = (uint32_t)n_read;
	c.timeout_ms = 2000U;
	if (ioctl(r->fd, W1700K_SDR_CTL, &c) < 0) {
		int e = errno;

		return e ? -e : -EIO;
	}
	for (int i = 0; i < n_read; i++)
		read_val[i] = c.read[i];
	return c.result ? c.result : 0;
}

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	if (ms > 0)
		usleep((useconds_t)ms * 1000U);
}

static struct radio_io make_radio_io(struct soapy_radio *r)
{
	struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = r };

	return io;
}

static int run_load_cmd(const char *cmd)
{
	char copy[256];
	char *argv[16];
	int argc = 0;

	if (!cmd || !*cmd)
		return 0;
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
	return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static int read_eeprom_any(const char *preferred, uint8_t *buf)
{
	const char *candidates[4] = {
		preferred,
		"/run/w1700k-sniffer/eeprom.bin",
		"/etc/w1700k/eeprom.bin",
		"/tmp/eeprom.bin"
	};

	for (size_t i = 0; i < 4; i++) {
		if (!candidates[i] || !candidates[i][0])
			continue;
		FILE *f = fopen(candidates[i], "rb");

		if (!f)
			continue;
		size_t got = fread(buf, 1U, RADIO_EEPROM_BYTES, f);

		fclose(f);
		if (got == RADIO_EEPROM_BYTES)
			return 0;
	}
	return -1;
}

static void *pump_thread_main(void *arg)
{
	struct soapy_radio *r = (struct soapy_radio *)arg;
	sigset_t set;

	sigfillset(&set);
	sigdelset(&set, SIGUSR1);
	pthread_sigmask(SIG_SETMASK, &set, NULL);
	if (r->pump_cpu >= 0 && r->pump_cpu < CPU_SETSIZE) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		CPU_SET(r->pump_cpu, &cpus);
		sched_setaffinity(0, sizeof(cpus), &cpus);
	}
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -20);
	r->pump_rc = ioctl(r->fd, W1700K_SDR_STREAM_RX, &r->pump_rx);
	r->pump_err = errno;
	atomic_store_explicit(&r->pump_done, 1, memory_order_release);
	return NULL;
}

static int apply_band_config_locked(struct soapy_radio *r, char *errbuf, size_t errcap)
{
	if (r->mock) {
		r->band_ready[r->band] = true;
		r->config_dirty = false;
		r->synth_locked = true;
		return 0;
	}
	if (!r->radio_up || r->fd < 0) {
		set_err(errbuf, errcap, "radio not initialized");
		return -1;
	}
	struct radio_io io = make_radio_io(r);
	struct radio_err rerr;
	uint32_t bw = rate_to_bw_class(r->rate_hz);
	uint32_t filter_mhz = (uint32_t)llround(r->bw_hz / 1e6);
	uint64_t lo = (uint64_t)llround(r->lo_hz);
	uint32_t outs[MT7996_PROBE_CTL_RF_OUT_MAX] = { 0 };

	memset(&rerr, 0, sizeof(rerr));
	if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, (uint32_t)r->band, filter_mhz, 0, NULL, &rerr) < 0 ||
	    radio_cmd(&io, "setup", RADIO_OP_SETUP, (uint32_t)r->band,
		      (uint32_t)lo, (uint32_t)(lo >> 32), bw, 60000, &rerr) != 0 ||
	    radio_cmd(&io, "capture", RADIO_OP_CAPTURE, (uint32_t)r->band, bw, 0, 0, 60000, &rerr) != 0 ||
	    radio_cmd(&io, "select", RADIO_OP_SELECT, (uint32_t)r->band, 0, 0, 0, 60000, &rerr) != 0) {
		set_err(errbuf, errcap, "%s", rerr.text[0] ? rerr.text : "radio band setup failed");
		return -1;
	}
	int gain_lna = r->agc ? -1 : r->lna;
	int gain_lpf = r->agc ? 0 : r->lpf;

	if (r->band == 0) {
		(void)radio_gain(&io, gain_lna, gain_lpf, &rerr);
	} else {
		uint32_t a1 = r->agc ? MT7996_PROBE_CTL_RF_GAIN_AGC : (uint32_t)gain_lna;
		uint32_t a2 = r->agc ? 0U : (uint32_t)gain_lpf;

		(void)radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, (uint32_t)r->band, a1, a2, NULL, &rerr);
	}
	if (radio_rf(&io, MT7996_PROBE_CTL_RF_LOCKS, (uint32_t)r->band, 0, 0, outs, &rerr) >= 0)
		r->synth_locked = ((outs[0] & 3U) == 0U);
	r->band_ready[r->band] = true;
	r->config_dirty = false;
	return 0;
}

static void stop_pump_locked(struct soapy_radio *r)
{
	if (!r->pumping)
		return;
	if (!r->mock) {
		struct radio_io io = make_radio_io(r);
		struct radio_err rerr;
		uint32_t ack_res = 0;

		while (!atomic_load_explicit(&r->pump_done, memory_order_acquire)) {
			pthread_kill(r->pump_thr, SIGUSR1);
			usleep(10000);
		}
		pthread_join(r->pump_thr, NULL);
		for (int waited = 0; waited < 4000; waited += 50) {
			int got = radio_acked(&io, r->stream_req, &ack_res, &rerr);

			if (got != 0)
				break;
			usleep(50000);
		}
	}
	r->pumping = false;
	r->pumping_export = false;
}

static int start_pump_locked(struct soapy_radio *r,
			     const struct w1700k_sdr_stream_export *export_cfg,
			     char *errbuf, size_t errcap)
{
	if (r->pumping)
		return 0;
	if (r->mock) {
		r->pumping = true;
		r->pumping_export = false;
		return 0;
	}
	if (!r->band_ready[r->band] || r->config_dirty) {
		if (apply_band_config_locked(r, errbuf, errcap) != 0)
			return -1;
	}
	struct radio_io io = make_radio_io(r);
	struct radio_err rerr;
	const uint32_t sargs[4] = { RADIO_PACKING_RAW, RADIO_STREAM_PATHS_ONE, 0, 0 };
	uint32_t req = 0, word = 0, ack_res = 0;

	memset(&rerr, 0, sizeof(rerr));
	if (radio_post(&io, RADIO_OP_STREAM, sargs, &req, &rerr) != 0) {
		set_err(errbuf, errcap, "RADIO_OP_STREAM failed: %s", rerr.text);
		return -1;
	}
	r->stream_req = req;
	memset(&r->pump_rx, 0, sizeof(r->pump_rx));
	r->pump_rx.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX;
	r->pump_rx.idle_ms = 500;
	r->pump_rx.go_address = MT7996_PROBE_WM_GO;
	r->pump_rx.go_value = MT7996_PROBE_GO_MAGIC;
	r->pump_rx.stop_address = MT7996_PROBE_WM_GO;
	r->pump_rx.stop_value = MT7996_PROBE_STOP_MAGIC;
	if (export_cfg)
		r->pump_rx.export = *export_cfg;

	r->pump_rc = 0;
	r->pump_err = 0;
	atomic_store_explicit(&r->pump_done, 0, memory_order_release);
	if (pthread_create(&r->pump_thr, NULL, pump_thread_main, r) != 0) {
		uint32_t addr = MT7996_PROBE_WM_GO, val = MT7996_PROBE_STOP_MAGIC;

		(void)dev_ctl(r, &addr, &val, 1, 0, NULL, 0);
		for (int w = 0; w < 2000 && radio_acked(&io, req, &ack_res, &rerr) == 0; w += 50)
			usleep(50000);
		set_err(errbuf, errcap, "pump thread creation failed");
		return -1;
	}

	int started = 0;

	for (int w = 0; w < 80; w++) {
		if (atomic_load_explicit(&r->pump_done, memory_order_acquire))
			break;
		usleep(25000);
		if (dev_ctl(r, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) == 0 && word == 0) {
			started = 1;
			break;
		}
	}
	if (!started || atomic_load_explicit(&r->pump_done, memory_order_acquire)) {
		int err_saved = r->pump_err;

		while (!atomic_load_explicit(&r->pump_done, memory_order_acquire)) {
			pthread_kill(r->pump_thr, SIGUSR1);
			usleep(10000);
		}
		pthread_join(r->pump_thr, NULL);
		{
			uint32_t addr = MT7996_PROBE_WM_GO, val = MT7996_PROBE_STOP_MAGIC;

			(void)dev_ctl(r, &addr, &val, 1, 0, NULL, 0);
		}
		for (int w = 0; w < 2000 && radio_acked(&io, req, &ack_res, &rerr) == 0; w += 50)
			usleep(50000);
		set_err(errbuf, errcap, "stream pump start failed (%s)",
			err_saved ? strerror(err_saved) : "WM_GO timeout");
		return err_saved ? -err_saved : -EIO;
	}
	r->pumping = true;
	r->pumping_export = (export_cfg != NULL);
	return 0;
}

void soapy_radio_init(struct soapy_radio *r, const struct soapy_radio_cfg *cfg)
{
	memset(r, 0, sizeof(*r));
	pthread_mutex_init(&r->lock, NULL);
	r->fd = -1;
	r->mock = cfg->mock;
	snprintf(r->dev_path, sizeof(r->dev_path), "%s",
		 (cfg->dev_path && cfg->dev_path[0]) ? cfg->dev_path : "/dev/w1700k-sdr");
	if (cfg->iface && cfg->iface[0])
		snprintf(r->iface, sizeof(r->iface), "%s", cfg->iface);
	if (cfg->load_cmd && cfg->load_cmd[0])
		snprintf(r->load_cmd, sizeof(r->load_cmd), "%s", cfg->load_cmd);
	if (cfg->eeprom_path && cfg->eeprom_path[0])
		snprintf(r->eeprom_path, sizeof(r->eeprom_path), "%s", cfg->eeprom_path);
	r->pump_cpu = cfg->pump_cpu;
	r->kernel_export_enable = cfg->kernel_export_enable;
	r->kernel_export_raw_cs16 = cfg->kernel_export_raw_cs16;
	r->mock_tone_hz = cfg->mock_tone_hz;

	int b = (cfg->init_band >= 0 && cfg->init_band < SOAPY_RADIO_BANDS) ? cfg->init_band : 0;

	r->band = b;
	r->lo_hz = (cfg->init_rf_lo_hz > 0.0 && isfinite(cfg->init_rf_lo_hz) &&
		    band_for_freq(b, cfg->init_rf_lo_hz) >= 0)
		   ? cfg->init_rf_lo_hz : k_band_def[b];
	if (cfg->init_rf_lo_hz > 0.0 && band_for_freq(b, cfg->init_rf_lo_hz) >= 0)
		r->band = band_for_freq(b, cfg->init_rf_lo_hz);
	r->rate_hz = 40e6;
	r->bw_hz = 40e6;
	r->ddc_engaged = false;
	r->ddc_auto = false;
	r->rf_lo_pinned = cfg->init_rf_lo_pinned;
	r->ddc_offset_hz = 0.0;
	r->ddc_decim = 1u;
	r->out_rate_hz = 40e6;
	atomic_store_explicit(&r->ddc_gen, 1u, memory_order_relaxed);
	if (cfg->init_rate_hz > 0.0 || fabs(cfg->init_ddc_offset_hz) > 1.0) {
		struct ddc_rate_plan plan;
		double req_r = (cfg->init_rate_hz > 0.0) ? cfg->init_rate_hz : 40e6;

		if (ddc_plan_rate(req_r, cfg->init_ddc_offset_hz, 0.0, 0, &plan) == 0) {
			r->rate_hz = plan.rf_rate_hz;
			r->bw_hz = plan.rf_rate_hz;
			r->ddc_engaged = (plan.engaged != 0);
			r->ddc_auto = (plan.auto_engaged != 0);
			r->ddc_offset_hz = plan.offset_hz;
			r->ddc_decim = plan.decim;
			r->out_rate_hz = plan.out_rate_hz;
		}
	}
	r->agc = true;
	r->lna = 2;
	r->lpf = 5;
	r->synth_locked = cfg->mock;
	r->config_dirty = true;
}

void soapy_radio_destroy(struct soapy_radio *r)
{
	soapy_radio_close(r);
	pthread_mutex_destroy(&r->lock);
}

int soapy_radio_open(struct soapy_radio *r, char *errbuf, size_t errcap)
{
	pthread_mutex_lock(&r->lock);
	if (r->open) {
		pthread_mutex_unlock(&r->lock);
		return 0;
	}
	if (r->mock) {
		r->open = true;
		r->radio_up = true;
		r->synth_locked = true;
		r->slice_bytes = SOAPY_RADIO_SLICE_BYTES;
		pthread_mutex_unlock(&r->lock);
		return 0;
	}

	r->fd = open(r->dev_path, O_RDWR | O_CLOEXEC);
	if (r->fd < 0) {
		set_err(errbuf, errcap, "open %s: %s", r->dev_path, strerror(errno));
		pthread_mutex_unlock(&r->lock);
		return -1;
	}
	struct w1700k_sdr_info info;

	memset(&info, 0, sizeof(info));
	if (ioctl(r->fd, W1700K_SDR_GET_INFO, &info) < 0 ||
	    info.abi_version != W1700K_SDR_ABI_VERSION) {
		set_err(errbuf, errcap, "driver ABI mismatch (got %u, expected %u)",
			info.abi_version, W1700K_SDR_ABI_VERSION);
		goto fail;
	}
	if (ioctl(r->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0) {
		set_err(errbuf, errcap, "acquire host failed: %s", strerror(errno));
		goto fail;
	}

	struct radio_io io = make_radio_io(r);
	struct radio_err rerr;
	uint32_t st[WM_STATUS_WORDS] = { 0 };
	bool wm_running = false;
	bool already_up = false;

	memset(&rerr, 0, sizeof(rerr));
	if (radio_status(&io, st, &rerr) == 0 &&
	    st[WM_MAGIC_AT / 4] == WM_MAGIC &&
	    st[WM_STATE_AT / 4] == WM_STATE_RUNNING) {
		wm_running = true;
		already_up = ((st[WM_RADIO_STATE / 4] & RADIO_STATE_UP) != 0U);
	}

	if (!wm_running && r->load_cmd[0]) {
		close(r->fd);
		r->fd = -1;
		if (run_load_cmd(r->load_cmd) != 0) {
			set_err(errbuf, errcap, "firmware load failed");
			pthread_mutex_unlock(&r->lock);
			return -1;
		}
		r->fd = open(r->dev_path, O_RDWR | O_CLOEXEC);
		if (r->fd < 0 || ioctl(r->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0) {
			set_err(errbuf, errcap, "reopen after load failed: %s", strerror(errno));
			goto fail;
		}
		if (radio_status(&io, st, &rerr) == 0 &&
		    st[WM_MAGIC_AT / 4] == WM_MAGIC &&
		    st[WM_STATE_AT / 4] == WM_STATE_RUNNING) {
			wm_running = true;
			already_up = ((st[WM_RADIO_STATE / 4] & RADIO_STATE_UP) != 0U);
		}
	}

	if (!wm_running) {
		set_err(errbuf, errcap, "W1700K WM firmware is not running");
		goto fail;
	}

	if (!already_up) {
		uint8_t *eeprom = calloc(1U, RADIO_EEPROM_BYTES);

		if (!eeprom) {
			set_err(errbuf, errcap, "out of memory");
			goto fail;
		}
		if (read_eeprom_any(r->eeprom_path, eeprom) != 0) {
			free(eeprom);
			set_err(errbuf, errcap, "radio not up and EEPROM unavailable");
			goto fail;
		}
		struct radio_plan plan = {
			.lo_hz = (uint64_t)llround(r->lo_hz),
			.bw = rate_to_bw_class(r->rate_hz),
			.filter_mhz = (uint32_t)llround(r->bw_hz / 1e6),
			.lna = r->agc ? -1 : r->lna,
			.lpf = r->agc ? 0 : r->lpf,
		};
		if (radio_bring_up(&io, &plan, eeprom, &rerr) != 0) {
			free(eeprom);
			set_err(errbuf, errcap, "radio bring-up failed: %s", rerr.text);
			goto fail;
		}
		free(eeprom);
		r->band_ready[0] = true;
		r->config_dirty = false;
	} else {
		/* Radio is already up; mark bands that already have SETUP+CAPTURE done. */
		uint32_t rs = st[WM_RADIO_STATE / 4];

		for (int b = 0; b < SOAPY_RADIO_BANDS; b++) {
			uint32_t need = RADIO_STATE_CHAN(b) | RADIO_STATE_CAPTURE(b);

			r->band_ready[b] = ((rs & need) == need);
		}
		r->config_dirty = true;
	}
	r->radio_up = true;

	/* Query DMA ring geometry and mmap. */
	struct w1700k_sdr_stream_rx geom;

	memset(&geom, 0, sizeof(geom));
	if (ioctl(r->fd, W1700K_SDR_STREAM_RX, &geom) < 0 ||
	    geom.slices == 0 || geom.slice_bytes != SOAPY_RADIO_SLICE_BYTES) {
		set_err(errbuf, errcap, "stream ring geometry unavailable");
		goto fail;
	}
	r->map_len = (size_t)geom.header_bytes + (size_t)geom.slices * geom.slice_bytes;
	r->map = mmap(NULL, r->map_len, PROT_READ, MAP_SHARED, r->fd, 0);
	if (r->map == MAP_FAILED) {
		r->map = NULL;
		set_err(errbuf, errcap, "mmap stream ring failed: %s", strerror(errno));
		goto fail;
	}
	const struct w1700k_sdr_stream_ring *ring = (const struct w1700k_sdr_stream_ring *)r->map;

	r->completed = (const uint64_t *)&ring->completed;
	r->ctrl = ring->ctrl;
	r->slices = (const uint8_t *)r->map + geom.header_bytes;
	r->n_slices = geom.slices;
	r->slots = geom.slots;
	r->slice_bytes = geom.slice_bytes;
	r->open = true;
	pthread_mutex_unlock(&r->lock);
	return 0;

fail:
	if (r->map) {
		munmap(r->map, r->map_len);
		r->map = NULL;
	}
	if (r->fd >= 0) {
		close(r->fd);
		r->fd = -1;
	}
	r->radio_up = false;
	pthread_mutex_unlock(&r->lock);
	return -1;
}

void soapy_radio_close(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	stop_pump_locked(r);
	if (r->map) {
		munmap(r->map, r->map_len);
		r->map = NULL;
		r->map_len = 0;
	}
	if (r->fd >= 0) {
		close(r->fd);
		r->fd = -1;
	}
	r->completed = NULL;
	r->ctrl = NULL;
	r->slices = NULL;
	r->open = false;
	r->radio_up = false;
	pthread_mutex_unlock(&r->lock);
}

void soapy_radio_reset_session_ddc(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	r->ddc_offset_hz = 0.0;
	r->rf_lo_pinned = false;

	struct ddc_rate_plan plan;
	double target_out = (r->out_rate_hz > 0.0 && isfinite(r->out_rate_hz)) ?
			    r->out_rate_hz : r->rate_hz;

	if (ddc_plan_rate(target_out, 0.0, 0.0, 0, &plan) == 0) {
		if (fabs(r->rate_hz - plan.rf_rate_hz) > 1.0) {
			r->rate_hz = plan.rf_rate_hz;
			r->config_dirty = true;
		}
		if (r->bw_hz > plan.rf_rate_hz || r->bw_hz < 20e6)
			r->bw_hz = plan.rf_rate_hz;
		r->ddc_engaged = (plan.engaged != 0);
		r->ddc_auto = (plan.auto_engaged != 0);
		r->ddc_offset_hz = 0.0;
		r->ddc_decim = plan.decim;
		r->out_rate_hz = plan.out_rate_hz;
	}
	atomic_fetch_add_explicit(&r->ddc_gen, 1u, memory_order_release);
	pthread_mutex_unlock(&r->lock);
}

int soapy_radio_set_antenna(struct soapy_radio *r, const char *name, char *errbuf, size_t errcap)
{
	int target = -1;

	if (!name) {
		set_err(errbuf, errcap, "null antenna name");
		return -1;
	}
	for (int b = 0; b < SOAPY_RADIO_BANDS; b++) {
		if (strcmp(name, k_antennas[b]) == 0)
			target = b;
	}
	if (target < 0) {
		set_err(errbuf, errcap, "unknown antenna '%s' (expected 2.4G, 5G, or 6G)", name);
		return -1;
	}
	pthread_mutex_lock(&r->lock);
	if (target != r->band) {
		bool was_pumping = r->pumping;
		struct w1700k_sdr_stream_export saved_exp = r->pump_rx.export;
		bool had_exp = r->pumping_export;

		if (was_pumping)
			stop_pump_locked(r);
		r->band = target;
		if (r->lo_hz < k_band_min[target] || r->lo_hz > k_band_max[target])
			r->lo_hz = k_band_def[target];
		r->config_dirty = true;
		if (was_pumping) {
			if (start_pump_locked(r, had_exp ? &saved_exp : NULL, errbuf, errcap) != 0) {
				pthread_mutex_unlock(&r->lock);
				return -1;
			}
		}
	}
	pthread_mutex_unlock(&r->lock);
	return 0;
}

const char *soapy_radio_get_antenna(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	const char *ant = k_antennas[r->band];

	pthread_mutex_unlock(&r->lock);
	return ant;
}

static int apply_rf_lo_locked(struct soapy_radio *r, double hz, char *errbuf, size_t errcap)
{
	int nb = band_for_freq(r->band, hz);

	if (nb < 0) {
		set_err(errbuf, errcap, "frequency %.3f MHz outside W1700K bands", hz / 1e6);
		return -1;
	}
	bool same_band = (nb == r->band);

	r->lo_hz = hz;
	if (r->mock) {
		r->band = nb;
		r->synth_locked = true;
		return 0;
	}
	if (same_band && r->band_ready[nb] && !r->config_dirty && r->radio_up) {
		struct radio_io io = make_radio_io(r);
		struct radio_err rerr;
		uint64_t f = (uint64_t)llround(hz);

		memset(&rerr, 0, sizeof(rerr));
		if (radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, (uint32_t)nb,
			     (uint32_t)f, (uint32_t)(f >> 32), NULL, &rerr) < 0) {
			set_err(errbuf, errcap, "live retune failed: %s", rerr.text);
			return -1;
		}
		return 0;
	}
	bool was_pumping = r->pumping;
	struct w1700k_sdr_stream_export saved_exp = r->pump_rx.export;
	bool had_exp = r->pumping_export;

	if (was_pumping)
		stop_pump_locked(r);
	r->band = nb;
	r->config_dirty = true;
	int rc = 0;

	if (was_pumping)
		rc = start_pump_locked(r, had_exp ? &saved_exp : NULL, errbuf, errcap);
	else if (r->radio_up)
		rc = apply_band_config_locked(r, errbuf, errcap);
	return rc;
}

static int apply_rf_rate_locked(struct soapy_radio *r, double new_rf_rate, char *errbuf, size_t errcap)
{
	bool changed = (fabs(r->rate_hz - new_rf_rate) > 1.0);

	r->rate_hz = new_rf_rate;
	if (r->bw_hz > new_rf_rate || r->bw_hz < 20e6)
		r->bw_hz = new_rf_rate;
	if (!changed || r->mock)
		return 0;
	bool was_pumping = r->pumping;
	struct w1700k_sdr_stream_export saved_exp = r->pump_rx.export;
	bool had_exp = r->pumping_export;

	if (was_pumping)
		stop_pump_locked(r);
	r->config_dirty = true;
	int rc = 0;

	if (was_pumping)
		rc = start_pump_locked(r, had_exp ? &saved_exp : NULL, errbuf, errcap);
	else if (r->radio_up)
		rc = apply_band_config_locked(r, errbuf, errcap);
	return rc;
}

int soapy_radio_set_freq(struct soapy_radio *r, double hz, char *errbuf, size_t errcap)
{
	if (!isfinite(hz) || hz <= 0.0) {
		set_err(errbuf, errcap, "invalid frequency");
		return -1;
	}
	pthread_mutex_lock(&r->lock);
	if (r->ddc_engaged || r->rf_lo_pinned) {
		double diff = hz - r->lo_hz;
		double max_off = r->rate_hz * DDC_DECIM_NYQUIST_MARGIN;

		if (fabs(diff) <= max_off + 1.0) {
			/* Glitch-free narrowband retune inside captured wideband span! */
			bool next_engaged = r->ddc_engaged || (fabs(diff) > 1.0);

			if (r->pumping && r->pumping_export && next_engaged && !r->ddc_engaged) {
				/* Live transition from kernel export -> userspace mmap pump for DDC. */
				stop_pump_locked(r);
				r->ddc_offset_hz = diff;
				r->ddc_engaged = true;
				atomic_fetch_add_explicit(&r->ddc_gen, 1u, memory_order_release);
				int prc = start_pump_locked(r, NULL, errbuf, errcap);

				pthread_mutex_unlock(&r->lock);
				return prc;
			}
			r->ddc_offset_hz = diff;
			r->ddc_engaged = next_engaged;
			atomic_fetch_add_explicit(&r->ddc_gen, 1u, memory_order_release);
			pthread_mutex_unlock(&r->lock);
			return 0;
		}
		if (r->rf_lo_pinned) {
			pthread_mutex_unlock(&r->lock);
			set_err(errbuf, errcap,
				"center %.3f MHz outside pinned RF LO %.3f MHz (+/- %.1f MHz)",
				hz / 1e6, r->lo_hz / 1e6, max_off / 1e6);
			return -1;
		}
		r->ddc_offset_hz = 0.0;
		atomic_fetch_add_explicit(&r->ddc_gen, 1u, memory_order_release);
	}
	int rc = apply_rf_lo_locked(r, hz, errbuf, errcap);

	pthread_mutex_unlock(&r->lock);
	return rc;
}

double soapy_radio_get_freq(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	double v = r->lo_hz + r->ddc_offset_hz;

	pthread_mutex_unlock(&r->lock);
	return v;
}

int soapy_radio_set_rf_lo(struct soapy_radio *r, double hz, char *errbuf, size_t errcap)
{
	if (!isfinite(hz) || hz <= 0.0) {
		set_err(errbuf, errcap, "invalid RF LO frequency");
		return -1;
	}
	pthread_mutex_lock(&r->lock);
	int rc = apply_rf_lo_locked(r, hz, errbuf, errcap);

	if (rc == 0) {
		double max_off = r->rate_hz * DDC_DECIM_NYQUIST_MARGIN;

		if (fabs(r->ddc_offset_hz) > max_off)
			r->ddc_offset_hz = 0.0;
		atomic_fetch_add_explicit(&r->ddc_gen, 1u, memory_order_release);
	}
	pthread_mutex_unlock(&r->lock);
	return rc;
}

double soapy_radio_get_rf_lo(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	double v = r->lo_hz;

	pthread_mutex_unlock(&r->lock);
	return v;
}

int soapy_radio_set_ddc_offset(struct soapy_radio *r, double offset_hz, char *errbuf, size_t errcap)
{
	if (!isfinite(offset_hz)) {
		set_err(errbuf, errcap, "invalid DDC offset");
		return -1;
	}
	pthread_mutex_lock(&r->lock);
	struct ddc_rate_plan plan;
	double target_out = r->ddc_engaged ? r->out_rate_hz : r->rate_hz;
	int force_ddc = (fabs(offset_hz) > 1.0 || r->ddc_engaged) ? 1 : 0;

	if (ddc_plan_rate(target_out, offset_hz, r->rate_hz, force_ddc, &plan) != 0) {
		pthread_mutex_unlock(&r->lock);
		set_err(errbuf, errcap, "DDC offset %.3f MHz exceeds Nyquist margin", offset_hz / 1e6);
		return -1;
	}
	bool transition_from_export = (r->pumping && r->pumping_export && (plan.engaged != 0));

	if (transition_from_export)
		stop_pump_locked(r);
	int rc = apply_rf_rate_locked(r, plan.rf_rate_hz, errbuf, errcap);

	if (rc == 0) {
		r->ddc_engaged = (plan.engaged != 0);
		r->ddc_auto = (plan.auto_engaged != 0);
		r->ddc_offset_hz = plan.offset_hz;
		r->ddc_decim = plan.decim;
		r->out_rate_hz = plan.out_rate_hz;
		atomic_fetch_add_explicit(&r->ddc_gen, 1u, memory_order_release);
		if (transition_from_export)
			rc = start_pump_locked(r, NULL, errbuf, errcap);
	}
	pthread_mutex_unlock(&r->lock);
	return rc;
}

double soapy_radio_get_ddc_offset(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	double v = r->ddc_offset_hz;

	pthread_mutex_unlock(&r->lock);
	return v;
}

void soapy_radio_set_rf_lo_pinned(struct soapy_radio *r, bool pinned)
{
	pthread_mutex_lock(&r->lock);
	r->rf_lo_pinned = pinned;
	pthread_mutex_unlock(&r->lock);
}

bool soapy_radio_get_rf_lo_pinned(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	bool v = r->rf_lo_pinned;

	pthread_mutex_unlock(&r->lock);
	return v;
}

int soapy_radio_set_rate(struct soapy_radio *r, double rate_hz, char *errbuf, size_t errcap)
{
	if (!isfinite(rate_hz) || rate_hz <= 0.0) {
		set_err(errbuf, errcap, "invalid sample rate");
		return -1;
	}
	pthread_mutex_lock(&r->lock);
	struct ddc_rate_plan plan;
	double use_off = (rate_hz <= DDC_DECIM_AUTO_MAX_RATE_HZ + 1.0) ? r->ddc_offset_hz : 0.0;

	if (ddc_plan_rate(rate_hz, use_off, r->rate_hz, 0, &plan) != 0) {
		pthread_mutex_unlock(&r->lock);
		set_err(errbuf, errcap, "rate %.3f Msps incompatible with DDC offset %.3f MHz",
			rate_hz / 1e6, use_off / 1e6);
		return -1;
	}
	bool transition_from_export = (r->pumping && r->pumping_export && (plan.engaged != 0));

	if (transition_from_export)
		stop_pump_locked(r);
	int rc = apply_rf_rate_locked(r, plan.rf_rate_hz, errbuf, errcap);

	if (rc == 0) {
		r->ddc_engaged = (plan.engaged != 0);
		r->ddc_auto = (plan.auto_engaged != 0);
		r->ddc_offset_hz = plan.offset_hz;
		r->ddc_decim = plan.decim;
		r->out_rate_hz = plan.out_rate_hz;
		atomic_fetch_add_explicit(&r->ddc_gen, 1u, memory_order_release);
		if (transition_from_export)
			rc = start_pump_locked(r, NULL, errbuf, errcap);
	}
	pthread_mutex_unlock(&r->lock);
	return rc;
}

double soapy_radio_get_rate(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	double v = r->out_rate_hz;

	pthread_mutex_unlock(&r->lock);
	return v;
}

double soapy_radio_get_rf_rate(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	double v = r->rate_hz;

	pthread_mutex_unlock(&r->lock);
	return v;
}

bool soapy_radio_ddc_engaged(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	bool v = r->ddc_engaged;

	pthread_mutex_unlock(&r->lock);
	return v;
}

void soapy_radio_get_ddc_snapshot(struct soapy_radio *r, struct soapy_ddc_snapshot *out)
{
	pthread_mutex_lock(&r->lock);
	out->band = r->band;
	out->rf_lo_hz = r->lo_hz;
	out->rf_rate_hz = r->rate_hz;
	out->bw_hz = r->bw_hz;
	out->ddc_engaged = r->ddc_engaged;
	out->ddc_auto = r->ddc_auto;
	out->rf_lo_pinned = r->rf_lo_pinned;
	out->ddc_offset_hz = r->ddc_offset_hz;
	out->center_hz = r->lo_hz + r->ddc_offset_hz;
	out->out_rate_hz = r->out_rate_hz;
	out->ddc_decim = r->ddc_decim ? r->ddc_decim : 1u;
	out->agc = r->agc;
	out->lna = r->lna;
	out->lpf = r->lpf;
	out->synth_locked = r->synth_locked;
	pthread_mutex_unlock(&r->lock);
}

int soapy_radio_set_bw(struct soapy_radio *r, double bw_hz, char *errbuf, size_t errcap)
{
	if (!isfinite(bw_hz) || bw_hz <= 0.0) {
		set_err(errbuf, errcap, "invalid bandwidth");
		return -1;
	}
	double snapped = snap_bw(bw_hz);

	pthread_mutex_lock(&r->lock);
	r->bw_hz = snapped;
	if (!r->mock && r->radio_up) {
		struct radio_io io = make_radio_io(r);
		struct radio_err rerr;

		memset(&rerr, 0, sizeof(rerr));
		if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, (uint32_t)r->band,
			     (uint32_t)llround(snapped / 1e6), 0, NULL, &rerr) < 0) {
			set_err(errbuf, errcap, "set filter failed: %s", rerr.text);
			pthread_mutex_unlock(&r->lock);
			return -1;
		}
	}
	pthread_mutex_unlock(&r->lock);
	return 0;
}

double soapy_radio_get_bw(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	double v = r->bw_hz;

	pthread_mutex_unlock(&r->lock);
	return v;
}

static int push_gain_locked(struct soapy_radio *r, char *errbuf, size_t errcap)
{
	if (r->mock || !r->radio_up)
		return 0;
	struct radio_io io = make_radio_io(r);
	struct radio_err rerr;
	int rc;

	memset(&rerr, 0, sizeof(rerr));
	if (r->band == 0) {
		rc = radio_gain(&io, r->agc ? -1 : r->lna, r->agc ? 0 : r->lpf, &rerr);
	} else {
		uint32_t a1 = r->agc ? MT7996_PROBE_CTL_RF_GAIN_AGC : (uint32_t)r->lna;
		uint32_t a2 = r->agc ? 0U : (uint32_t)r->lpf;

		rc = radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, (uint32_t)r->band, a1, a2, NULL, &rerr);
		rc = (rc < 0) ? -1 : 0;
	}
	if (rc != 0) {
		set_err(errbuf, errcap, "set gain failed: %s", rerr.text);
		return -1;
	}
	return 0;
}

int soapy_radio_set_gain_mode(struct soapy_radio *r, bool automatic, char *errbuf, size_t errcap)
{
	pthread_mutex_lock(&r->lock);
	r->agc = automatic;
	int rc = push_gain_locked(r, errbuf, errcap);

	pthread_mutex_unlock(&r->lock);
	return rc;
}

bool soapy_radio_get_gain_mode(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	bool v = r->agc;

	pthread_mutex_unlock(&r->lock);
	return v;
}

int soapy_radio_set_gain(struct soapy_radio *r, double gain_db, char *errbuf, size_t errcap)
{
	if (!isfinite(gain_db)) {
		set_err(errbuf, errcap, "invalid gain");
		return -1;
	}
	if (gain_db < 0.0)
		gain_db = 0.0;
	if (gain_db > 42.0)
		gain_db = 42.0;
	int lna = (int)floor(gain_db / 6.0);

	if (lna > 4)
		lna = 4;
	int lpf = (int)llround((gain_db - (double)lna * 6.0) / 2.0);

	if (lpf < 0)
		lpf = 0;
	if (lpf > 9)
		lpf = 9;
	pthread_mutex_lock(&r->lock);
	r->agc = false;
	r->lna = lna;
	r->lpf = lpf;
	int rc = push_gain_locked(r, errbuf, errcap);

	pthread_mutex_unlock(&r->lock);
	return rc;
}

double soapy_radio_get_gain(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	double v = (double)r->lna * 6.0 + (double)r->lpf * 2.0;

	pthread_mutex_unlock(&r->lock);
	return v;
}

int soapy_radio_set_gain_elem(struct soapy_radio *r, const char *name, double gain_db,
			      char *errbuf, size_t errcap)
{
	if (!name || !isfinite(gain_db)) {
		set_err(errbuf, errcap, "invalid gain element");
		return -1;
	}
	pthread_mutex_lock(&r->lock);
	if (strcmp(name, "LNA") == 0) {
		int v = (int)llround(gain_db / 6.0);

		if (v < 0)
			v = 0;
		if (v > 4)
			v = 4;
		r->agc = false;
		r->lna = v;
	} else if (strcmp(name, "LPF") == 0) {
		int v = (int)llround(gain_db / 2.0);

		if (v < 0)
			v = 0;
		if (v > 9)
			v = 9;
		r->agc = false;
		r->lpf = v;
	} else {
		pthread_mutex_unlock(&r->lock);
		set_err(errbuf, errcap, "unknown gain element '%s'", name);
		return -1;
	}
	int rc = push_gain_locked(r, errbuf, errcap);

	pthread_mutex_unlock(&r->lock);
	return rc;
}

double soapy_radio_get_gain_elem(struct soapy_radio *r, const char *name)
{
	if (!name)
		return 0.0;
	pthread_mutex_lock(&r->lock);
	double v = 0.0;

	if (strcmp(name, "LNA") == 0)
		v = (double)r->lna * 6.0;
	else if (strcmp(name, "LPF") == 0)
		v = (double)r->lpf * 2.0;
	pthread_mutex_unlock(&r->lock);
	return v;
}

/* ---- Kernel export route/ARP resolution & probing -------------------------------------------- */

static int lookup_arp_mac(const char *ip_str, const char *iface, uint8_t mac_out[6])
{
	FILE *f = fopen("/proc/net/arp", "r");

	if (!f)
		return -1;
	char line[256];
	int found = -1;

	/* Skip header line. */
	if (fgets(line, sizeof(line), f)) {
		while (fgets(line, sizeof(line), f)) {
			char ip[64], hwtype[32], flags[32], hwaddr[64], mask[64], dev[64];

			if (sscanf(line, "%63s %31s %31s %63s %63s %63s",
				   ip, hwtype, flags, hwaddr, mask, dev) != 6)
				continue;
			if (strcmp(ip, ip_str) != 0)
				continue;
			if (iface && iface[0] && strcmp(dev, iface) != 0)
				continue;
			unsigned int arp_flags = 0;

			if (sscanf(flags, "%x", &arp_flags) != 1 || (arp_flags & ATF_COM) == 0U)
				continue;
			unsigned int m[6];

			if (sscanf(hwaddr, "%x:%x:%x:%x:%x:%x",
				   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
				int nonzero = 0;

				for (int i = 0; i < 6; i++) {
					mac_out[i] = (uint8_t)m[i];
					nonzero |= mac_out[i];
				}
				if (nonzero && (mac_out[0] & 1U) == 0U) {
					found = 0;
					break;
				}
			}
		}
	}
	fclose(f);
	return found;
}

static int find_iface_for_src_ip(uint32_t src_ip_net, char iface_out[IFNAMSIZ])
{
	FILE *f = fopen("/proc/net/route", "r");

	if (!f)
		return -1;
	char line[256];
	int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (sock < 0) {
		fclose(f);
		return -1;
	}
	int found = -1;

	if (fgets(line, sizeof(line), f)) {
		while (fgets(line, sizeof(line), f)) {
			char dev[IFNAMSIZ];

			if (sscanf(line, "%15s", dev) != 1)
				continue;
			struct ifreq ifr;

			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev);
			if (ioctl(sock, SIOCGIFADDR, &ifr) == 0) {
				struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;

				if (sin->sin_addr.s_addr == src_ip_net) {
					snprintf(iface_out, IFNAMSIZ, "%s", dev);
					found = 0;
					break;
				}
			}
		}
	}
	close(sock);
	fclose(f);
	return found;
}

int soapy_radio_resolve_export(struct soapy_radio *r, const struct sockaddr_in *dst,
			       uint16_t src_port_net, uint32_t mtu, uint16_t flags,
			       struct w1700k_sdr_stream_export *out)
{
	if (!r || !dst || !out || r->mock || !r->kernel_export_enable)
		return -1;
	/* Never try Ethernet kernel export to loopback. */
	if ((ntohl(dst->sin_addr.s_addr) >> 24) == 127U)
		return -1;

	/* Discover kernel-chosen source IP for dst using a connected UDP probe socket. */
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (s < 0)
		return -1;
	struct sockaddr_in sin = *dst;
	struct sockaddr_in local;
	socklen_t llen = sizeof(local);

	if (connect(s, (const struct sockaddr *)&sin, sizeof(sin)) < 0 ||
	    getsockname(s, (struct sockaddr *)&local, &llen) < 0) {
		close(s);
		return -1;
	}
	close(s);

	char iface[IFNAMSIZ] = "";

	if (r->iface[0]) {
		snprintf(iface, sizeof(iface), "%s", r->iface);
	} else if (find_iface_for_src_ip(local.sin_addr.s_addr, iface) != 0) {
		return -1;
	}
	unsigned int ifindex = if_nametoindex(iface);

	if (ifindex == 0)
		return -1;

	char dst_ip_str[INET_ADDRSTRLEN] = "";

	if (!inet_ntop(AF_INET, &dst->sin_addr, dst_ip_str, sizeof(dst_ip_str)))
		return -1;
	uint8_t dst_mac[6];

	if (lookup_arp_mac(dst_ip_str, iface, dst_mac) != 0)
		return -1;

	memset(out, 0, sizeof(*out));
	out->ifindex = (uint32_t)ifindex;
	out->src_ip = local.sin_addr.s_addr;
	out->dst_ip = dst->sin_addr.s_addr;
	out->src_port = src_port_net;
	out->dst_port = dst->sin_port;
	out->src_ports = (uint16_t)(mtu > 65500U ? 65500U : mtu);
	memcpy(out->dst_mac, dst_mac, 6U);
	/* Pin kernel sdr-export kthread to an online CPU OTHER than pump_cpu so it
	 * never collides with pump_thread_main (avoids -ENOBUFS starvation on CPU 1). */
	long ncpus = sysconf(_SC_NPROCESSORS_ONLN);

	if (r->pump_cpu >= 0 && ncpus > 1L) {
		int exp_cpu = (r->pump_cpu + 1) % (int)ncpus;

		if (exp_cpu == 0 && ncpus > 2L)
			exp_cpu = (r->pump_cpu == 1) ? 2 : 1;
		out->cpu = (uint16_t)(exp_cpu + 1);
	} else {
		out->cpu = 0U;
	}
	out->flags = flags;
	out->drain_ms = 200U;
	return 0;
}

bool soapy_radio_probe_export(struct soapy_radio *r, const struct w1700k_sdr_stream_export *cfg)
{
	pthread_mutex_lock(&r->lock);
	if (r->mock || r->fd < 0 || !cfg || r->pumping) {
		pthread_mutex_unlock(&r->lock);
		return false;
	}
	if (r->kernel_export_probed != 0) {
		bool ok = (r->kernel_export_probed > 0);

		pthread_mutex_unlock(&r->lock);
		return ok;
	}
	struct w1700k_sdr_stream_rx probe;

	memset(&probe, 0, sizeof(probe));
	probe.timeout_ms = 1U;
	probe.idle_ms = 1U;
	probe.export = *cfg;
	probe.export.drain_ms = 0U;
	int rc = ioctl(r->fd, W1700K_SDR_STREAM_RX, &probe);
	int err = (rc < 0) ? errno : 0;

	if (rc == 0) {
		r->kernel_export_probed = 1;
	} else if (err == EINVAL) {
		r->kernel_export_probed = -1;
	}
	bool ok = (rc == 0);

	pthread_mutex_unlock(&r->lock);
	return ok;
}

int soapy_radio_start_pump(struct soapy_radio *r, const struct w1700k_sdr_stream_export *export_cfg,
			   char *errbuf, size_t errcap)
{
	pthread_mutex_lock(&r->lock);
	int rc = start_pump_locked(r, export_cfg, errbuf, errcap);

	pthread_mutex_unlock(&r->lock);
	return rc;
}

void soapy_radio_stop_pump(struct soapy_radio *r)
{
	pthread_mutex_lock(&r->lock);
	stop_pump_locked(r);
	pthread_mutex_unlock(&r->lock);
}
