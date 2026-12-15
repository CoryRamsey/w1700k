// SPDX-License-Identifier: MIT
/* ExpressLRS wideband receiver pipeline (elrs.h):
 *   - Detector thread follows the capture ring slice-by-slice and queues bursts.
 *   - Worker pool runs on-demand DDC + LoRa / FLRC demodulation + protocol state machine.
 *   - Decodes all bursts by default, automatically shedding to telemetry-only (+ sync + ~3 RC/s)
 *     when queue lag exceeds `shed_s`, and dropping bursts beyond `drop_s`.
 *   - Schedules targeted follow-up telemetry windows immediately after TX packets at TLM slots.
 *   - Tracks gain steps and computes dBm levels from either --cal or -95 dBm noise-floor ratio.
 *   - Tracks GPS fixes and receiver clock drift via sniffer/src/gps.c.
 */
#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "elrs.h"
#include "meshtastic.h"
#include "rc_classifier.h"

#define QUEUE_CAP 4096
#define HI_QUEUE_CAP 1024
#define SYNC_QUEUE_CAP 4
#define LO_QUEUE_LIVE_CAP 32
#define FLRC_MISS_CAP 16
#define FIXES_CAP 64
#define THREAD_STACK_BYTES (1u << 20)
#define WORK_BUF_SAMPLES 98304		/* ~60.5 ms at 1.625 Msps, ~37.8 ms at 2.6 Msps */
#define MESH_BUF_MAX_SAMPLES 524288	/* up to ~320 ms at 1.625 Msps or ~640 ms at 0.8125 Msps */
#define MESH_MAX_LOOKS 9000		/* ~460 ms max burst for SF11 LONG_MODERATE */
#define MESH_QUIET_LOOKS 24		/* ~1.2 ms quiet gap so off-grid chirps stay intact */
#define MAX_PKTS_PER_BURST 8
#define SYNC_SCAN_WIN_S 0.048		/* 48 ms coherent LoRa scan window (~78k samples @ 1.625 Msps) */
#define SYNC_SCAN_PERIOD_S 0.173	/* coprime 173 ms period (~13.9%/ch duty, zero L500 640 ms aliasing) */
#define WEAK_HOP_CHECK_S 0.002		/* check weak locked/discovering links every ~2 ms */

struct elrs_job {
	struct elrs_burst b;
	float dc_i, dc_q;
	float dc1_i, dc1_q;
	int is_tlm_win;			/* 1: targeted follow-up telemetry or weak-hop window */
	int is_sync_scan;		/* 1: duty-cycled coherent below-noise-floor sync channel scan */
	int is_flrc_retry;		/* 1: one-shot FLRC retry after a new FLRC sync word is discovered */
	int is_gemini_pair;		/* 1: had simultaneous partner on (ch+40)%80 (uplink Gemini TX) */
	int tlm_rate_id;
	int iq_mode;			/* ELRS_IQ_AUTO / NORMAL / INVERTED */
};

#define RECENT_CAP 16

struct elrs_recent_burst {
	int used;
	int in_hi;
	int channel;
	int64_t first, last;
	unsigned int q_slot;
};

struct elrs_worker {
	struct elrs_pipe *p;
	pthread_t thread;
	struct elrs_ddc *ddc;
	struct elrs_lora_rx *lora;
	struct elrs_flrc_rx *flrc;
	struct mesh_rx *mesh;
	cf *buf;
	cf *buf1;			/* path-1 baseband buffer (allocated only when view.dual_rx) */
	cf *mesh_buf;
	int mesh_buf_cap;
	int id;
};

struct elrs_located {
	int64_t at;
	struct gps_fix fix;
};

struct elrs_gain_step {
	int64_t at;
	float less_db;
};

struct elrs_pipe {
	struct elrs_pipe_cfg cfg;
	struct elrs_ring_view view;
	struct elrs_detect *det;
	struct elrs_proto *proto;
	struct mesh_state *mesh;
	struct rc_classifier *rc;
	pthread_t detector;
	struct elrs_worker *workers;
	struct elrs_job queue[QUEUE_CAP];
	unsigned int head, tail;
	struct elrs_job hi_queue[HI_QUEUE_CAP];
	unsigned int hi_head, hi_tail;
	struct elrs_job sync_queue[SYNC_QUEUE_CAP];
	unsigned int sync_head, sync_tail;
	int sync_active;
	_Atomic unsigned int hi_qlen, lo_qlen;
	struct elrs_job flrc_missed[FLRC_MISS_CAP];
	unsigned int flrc_missed_head, flrc_missed_tail;
	uint32_t flrc_sync_gen;
	pthread_mutex_t lock;
	pthread_cond_t ready, idle;
	int busy;
	int running;
	int ever_started;
	int have_utc;
	atomic_int stopping, detecting, mode, proto_mode;
	_Atomic uint64_t from_seq, drain_upto;
	_Atomic uint64_t epoch_ns, next_seq;
	_Atomic uint64_t n_slices_gap, n_bursts, n_bursts_shed, n_bursts_dropped, n_bursts_lapped;
	_Atomic uint64_t n_lora_pkts, n_flrc_pkts, n_tlm_windows, n_sync_scans, n_converted, n_located, n_clock_sets;
	_Atomic uint64_t n_ddc_fast, n_ddc_mrc;
	pthread_mutex_t fix_lock;
	struct elrs_located fixes[FIXES_CAP];
	unsigned int n_fixes;
	struct gps_clock clock;
	pthread_mutex_t gain_lock;
	struct elrs_gain_step gains[ELRS_GAINS];
	unsigned int n_gains, n_gains_met;
	float less_db;
	float top[ELRS_CHANNELS];
	atomic_int gains_ahead;
	/* Detector-thread-only ring of recent bursts for simultaneous Gemini pair deduplication. */
	struct elrs_recent_burst recent[RECENT_CAP];
	unsigned int recent_idx;
	int64_t sync_ch_burst_last[2];	/* last FFT burst end sample on sync ch 40 (v4) / 41 (v3) */
};

static void gains_met(struct elrs_pipe *p, uint64_t seq)
{
	const int64_t at_sample = (int64_t)seq * elrs_ring_slice_samples(&p->view);

	pthread_mutex_lock(&p->gain_lock);
	while (p->n_gains_met < p->n_gains) {
		const struct elrs_gain_step *g = &p->gains[p->n_gains_met % ELRS_GAINS];

		if (g->at > at_sample)
			break;
		if (p->less_db == 0.0f && g->less_db != 0.0f) {
			for (int ch = 0; ch < ELRS_CHANNELS; ch++)
				p->top[ch] = elrs_detect_floor(p->det, ch);
		}
		p->less_db = g->less_db;
		p->n_gains_met++;
		atomic_fetch_sub(&p->gains_ahead, 1);
	}
	pthread_mutex_unlock(&p->gain_lock);
}

static float gain_at(struct elrs_pipe *p, int64_t sample, int channel, float *top)
{
	float less_db;

	pthread_mutex_lock(&p->gain_lock);
	less_db = p->n_gains > ELRS_GAINS ? ELRS_GAIN_UNKNOWN : 0.0f;
	for (unsigned int back = 1; back <= ELRS_GAINS && back <= p->n_gains; back++) {
		const struct elrs_gain_step *g = &p->gains[(p->n_gains - back) % ELRS_GAINS];

		if (g->at <= sample) {
			less_db = g->less_db;
			break;
		}
	}
	*top = (channel >= 0 && channel < ELRS_CHANNELS) ? p->top[channel] : 0.0f;
	pthread_mutex_unlock(&p->gain_lock);
	return less_db;
}

static uint64_t stream_ns(const struct elrs_pipe *p, int64_t sample)
{
	double since = (double)(sample - (int64_t)p->from_seq * elrs_ring_slice_samples(&p->view)) / p->cfg.fs;

	return since > 0.0 ? (uint64_t)llround(since * 1e9) : 0;
}

static int located(struct elrs_pipe *p, int64_t sample, struct gps_fix *out)
{
	const int64_t keeps = (int64_t)(ELRS_FIX_KEEPS_S * p->cfg.fs);
	int found = 0;

	pthread_mutex_lock(&p->fix_lock);
	for (unsigned int back = 1; back <= FIXES_CAP && back <= p->n_fixes; back++) {
		const struct elrs_located *l = &p->fixes[(p->n_fixes - back) % FIXES_CAP];

		if (l->at > sample)
			continue;
		if (sample - l->at <= keeps) {
			*out = l->fix;
			found = 1;
		}
		break;
	}
	pthread_mutex_unlock(&p->fix_lock);
	return found;
}

static void exclude_pump_cpu(int pump_cpu)
{
	if (pump_cpu < 0 || pump_cpu >= CPU_SETSIZE)
		return;
	cpu_set_t cpus;

	CPU_ZERO(&cpus);
	if (sched_getaffinity(0, sizeof(cpus), &cpus) == 0 && CPU_COUNT(&cpus) > 1 && CPU_ISSET(pump_cpu, &cpus)) {
		CPU_CLR(pump_cpu, &cpus);
		sched_setaffinity(0, sizeof(cpus), &cpus);
	}
}

static void enqueue_hi_job(struct elrs_pipe *p, const struct elrs_job *job)
{
	pthread_mutex_lock(&p->lock);
	if (p->hi_tail - p->hi_head >= HI_QUEUE_CAP) {
		p->hi_head++;
		atomic_fetch_add(&p->n_bursts_dropped, 1);
	}
	p->hi_queue[p->hi_tail++ % HI_QUEUE_CAP] = *job;
	atomic_store_explicit(&p->hi_qlen, p->hi_tail - p->hi_head, memory_order_relaxed);
	pthread_cond_signal(&p->ready);
	pthread_mutex_unlock(&p->lock);
}

static void enqueue_sync_job(struct elrs_pipe *p, const struct elrs_job *job)
{
	pthread_mutex_lock(&p->lock);
	if (p->sync_tail - p->sync_head >= SYNC_QUEUE_CAP)
		p->sync_head++;
	p->sync_queue[p->sync_tail++ % SYNC_QUEUE_CAP] = *job;
	pthread_cond_signal(&p->ready);
	pthread_mutex_unlock(&p->lock);
}

static void fill_meta(struct elrs_pipe *p, const struct elrs_burst *b, int64_t pkt_sample, int64_t end_sample,
		      int rate_id, float power, float snr_db, float cfo_hz, struct elrs_rx_meta *m)
{
	const float full = 8192.0f * 8192.0f;
	float top = 0.0f;
	float less_db = gain_at(p, pkt_sample, b->channel, &top);
	float sig_pwr = power > 0.0f ? power : b->power;

	memset(m, 0, sizeof(*m));
	m->sample = pkt_sample;
	m->end_sample = end_sample;
	m->t_ns = atomic_load(&p->epoch_ns) + stream_ns(p, pkt_sample);
	m->channel = b->channel;
	m->rate_id = rate_id;
	m->rssi_dbfs = 10.0f * log10f(sig_pwr / full + 1e-20f);
	m->snr_db = snr_db;
	m->cfo_hz = cfo_hz;

	/* dBm level from calibration or -95 dBm receiver noise floor (same formula as sniffer/src/sniff.c). */
	if (p->cfg.have_cal && less_db >= 0.0f) {
		m->have_dbm = 1;
		m->rssi_dbm = m->rssi_dbfs + p->cfg.cal_db + less_db;
	} else if (p->cfg.have_noise && b->floor > 0.0f) {
		float own = b->floor;

		if (less_db > 0.0f && top > 0.0f)
			own = fminf(own, top * powf(10.0f, -less_db / 10.0f));
		m->have_dbm = 1;
		m->rssi_dbm = p->cfg.noise_dbm + 10.0f * log10f(sig_pwr / (own + 1e-20f) + 1e-20f);
	}
	m->has_fix = located(p, pkt_sample, &m->fix);
	if (m->has_fix)
		atomic_fetch_add(&p->n_located, 1);
}

static void maybe_schedule_tlm(struct elrs_pipe *p, const struct elrs_job *orig, const struct elrs_tlm_req *req)
{
	if (!req->valid || orig->is_tlm_win)
		return;
	struct elrs_job follow = {
		.b = {
			.channel = req->channel,
			.alt = -1,
			.hint = elrs_rates[req->rate_id].modem == ELRS_MODEM_FLRC ? ELRS_HINT_FLRC : ELRS_HINT_LORA,
			.first = req->first_sample,
			.last = req->last_sample,
			.power = orig->b.power,
			.floor = orig->b.floor,
		},
		.dc_i = orig->dc_i,
		.dc_q = orig->dc_q,
		.dc1_i = orig->dc1_i,
		.dc1_q = orig->dc1_q,
		.is_tlm_win = 1,
		.tlm_rate_id = req->rate_id,
		.iq_mode = req->iq_mode,
	};

	atomic_fetch_add(&p->n_tlm_windows, 1);
	enqueue_hi_job(p, &follow);
}

static double mesh_preset_min_dur_s(const struct mesh_preset_spec *sp)
{
	double d = (double)(14 * (1 << sp->sf)) / sp->bw_hz;

	if (d > 0.002)
		d *= 0.8;
	return d;
}

static int mesh_decim2_halfband_inplace(cf *buf, int n)
{
	int out_n = n / 2;

	if (out_n <= 0)
		return 0;
	if (n < 8) {
		for (int i = 0; i < out_n; i++)
			buf[i] = 0.5f * (buf[2 * i] + buf[2 * i + 1]);
		return out_n;
	}
	/* 7-tap half-band FIR: [-1, 0, 9, 16, 9, 0, -1] / 32.
	 * Save buf[0..3] so early in-place writes never clobber unread inputs. */
	cf s0 = buf[0], s1 = buf[1], s2 = buf[2], s3 = buf[3];
	const float c0 = -1.0f / 32.0f;
	const float c1 =  9.0f / 32.0f;
	const float c2 = 16.0f / 32.0f;

	for (int i = 0; i < out_n; i++) {
		int k = 2 * i;
		cf xm3, xm1, x0, xp1, xp3;

		if (i == 0) {
			xm3 = s0; xm1 = s0; x0 = s0; xp1 = s1; xp3 = s3;
		} else if (i == 1) {
			xm3 = s0; xm1 = s1; x0 = s2; xp1 = s3; xp3 = buf[5];
		} else if (i == 2) {
			xm3 = s1; xm1 = s3; x0 = buf[4]; xp1 = buf[5]; xp3 = buf[7];
		} else {
			xm3 = buf[k - 3];
			xm1 = buf[k - 1];
			x0  = buf[k];
			xp1 = (k + 1 < n) ? buf[k + 1] : buf[n - 1];
			xp3 = (k + 3 < n) ? buf[k + 3] : buf[n - 1];
		}
		buf[i] = c0 * (xm3 + xp3) + c1 * (xm1 + xp1) + c2 * x0;
	}
	return out_n;
}

/* Pick dual-RX extraction mode from per-path burst SNR:
 * - >= +18 dB (63.1x floor) mean AND >= +14 dB (25.1x floor) min on the stronger chain:
 *   single-path fast path (avoids 2x DDC/FFT on high-SNR Wi-Fi/BLE clutter while giving
 *   full +3 dB MRC to all moderate/weak LoRa, FLRC, and Meshtastic bursts). */
static inline int burst_rx_mode(const struct elrs_pipe *p, const struct elrs_burst *b)
{
	if (!p->view.dual_rx)
		return ELRS_DDC_PATH0;
	if (b->floor > 0.0f) {
		const float avg_thr = 63.1f * b->floor;
		const float min_thr = 25.1f * b->floor;
		int ok0 = (b->p0 >= avg_thr && b->min_p0 >= min_thr);
		int ok1 = (b->p1 >= avg_thr && b->min_p1 >= min_thr);

		if (ok0 && ok1)
			return b->p0 >= b->p1 ? ELRS_DDC_PATH0 : ELRS_DDC_PATH1;
		if (ok0)
			return ELRS_DDC_PATH0;
		if (ok1)
			return ELRS_DDC_PATH1;
	}
	return ELRS_DDC_MRC;
}

static void work(struct elrs_worker *w, const struct elrs_job *job)
{
	struct elrs_pipe *p = w->p;
	const int slice_samples = elrs_ring_slice_samples(&p->view);
	double behind = (double)((int64_t)elrs_ring_completed(&p->view) * slice_samples - job->b.first) /
			p->cfg.fs;

	if (behind > p->cfg.drop_s) {
		atomic_fetch_add(&p->n_bursts_dropped, 1);
		return;
	}
	int proto_mode = atomic_load(&p->proto_mode);
	int want_elrs = (proto_mode == ELRS_PROTO_ELRS || proto_mode == ELRS_PROTO_BOTH);
	int want_mesh = (proto_mode == ELRS_PROTO_MESHTASTIC || proto_mode == ELRS_PROTO_BOTH);

	if (job->is_sync_scan && !want_elrs)
		return;
	if (job->is_sync_scan) {
		if (!p->view.final && behind > 0.25)
			return;
		atomic_fetch_add(&p->n_sync_scans, 1);
	}
	int user_tlm = (atomic_load(&p->mode) == ELRS_MODE_TLM);
	int auto_shed = (behind > p->cfg.shed_s);
	int locked_has_lora = 0, locked_has_flrc = 0, any_locked = 0, locked_iq_mode = ELRS_IQ_AUTO;
	unsigned int locked_lora_mask = 0;
	int on_locked = want_elrs && (!job->is_tlm_win && !job->is_sync_scan && !job->is_flrc_retry) &&
			elrs_proto_match_locked_ex(p->proto, job->b.channel, job->b.first,
						   &locked_has_lora, &locked_has_flrc,
						   &locked_lora_mask, &locked_iq_mode, &any_locked);
	int is_sync_ch = (job->b.channel == ELRS_SYNC_CH || job->b.channel == ELRS_SYNC_CH_V3);
	double dur_us = (double)(job->b.last - job->b.first) / p->cfg.fs * 1e6;
	int is_mesh_len = want_mesh && (dur_us >= 10000.0);

	/* Discovery-mode live clutter shedding (when any_locked == 0):
	 * Preserve replay determinism (view.final), sync channels 40/41, Meshtastic-length bursts
	 * (>= 10 ms in both mode), sync scans, and targeted weak/TLM windows, while shedding
	 * low-priority short BLE/Wi-Fi clutter under lag (> 50 ms) so external-antenna nodes
	 * never saturate CPU or drop bursts. */
	if (want_elrs && !is_mesh_len && !job->is_tlm_win && !job->is_sync_scan && !job->is_flrc_retry &&
	    !any_locked && !is_sync_ch && !p->view.final && p->cfg.shed_s > 0.0) {
		if ((behind > 0.040 && (job->b.hint == ELRS_HINT_FLRC || dur_us < 1100.0)) ||
		    behind > 0.050 || auto_shed) {
			atomic_fetch_add(&p->n_bursts_shed, 1);
			return;
		}
	}

	/* Under auto-shedding (workers behind due to 2.4 GHz clutter), shed non-locked clutter bursts
	 * FIRST (in both all and tlm modes, including --mode both for short < 10 ms clutter) so
	 * locked links' telemetry/MAVLink streams never lose chunks to Wi-Fi/BLE noise!
	 * In live tlm mode with a locked link, shed non-locked clutter proactively:
	 *   - always keep sync channels 40/41 (instant discovery of any new ELRS link)
	 *   - shed 100% of non-locked non-sync clutter when lag > 50 ms
	 *   - shed 75% (keep 1-in-4 for blind RC-only discovery) when lag > 15 ms, freeing 1+ core. */
	if (want_elrs && !is_mesh_len && !job->is_tlm_win && !job->is_sync_scan && !job->is_flrc_retry &&
	    any_locked && !on_locked && !is_sync_ch) {
		int shed_clutter = 0;

		if (auto_shed)
			shed_clutter = 1;
		else if (user_tlm && !p->view.final && p->cfg.shed_s > 0.0) {
			if (behind > 0.05)
				shed_clutter = 1;
			else if (behind > 0.015 && ((atomic_fetch_add_explicit(&p->n_bursts_shed, 0,
									       memory_order_relaxed) +
						     (uint64_t)job->b.channel + (uint64_t)(job->b.first >> 11)) & 3u) != 0u)
				shed_clutter = 1;
		}
		if (shed_clutter) {
			atomic_fetch_add(&p->n_bursts_shed, 1);
			return;
		}
	}
	if (want_elrs && !is_mesh_len && !job->is_tlm_win && !job->is_sync_scan && !job->is_flrc_retry &&
	    job->is_gemini_pair && p->cfg.shed_s > 0.0 && behind > 1.5 * p->cfg.shed_s && !user_tlm) {
		atomic_fetch_add(&p->n_bursts_shed, 1);
		return;
	}
	if (want_elrs && !is_mesh_len && !job->is_tlm_win && !job->is_sync_scan && !job->is_flrc_retry &&
	    user_tlm && !elrs_proto_should_decode_ex(p->proto, job->b.channel, job->b.first, 1, job->is_gemini_pair)) {
		atomic_fetch_add(&p->n_bursts_shed, 1);
		return;
	}

	int try_flrc = want_elrs && (job->b.hint == ELRS_HINT_FLRC || job->b.hint == ELRS_HINT_BOTH);
	int try_lora = want_elrs && (job->b.hint == ELRS_HINT_LORA || job->b.hint == ELRS_HINT_BOTH);
	unsigned int lora_mask = 0;
	int lora_iq_mode = ELRS_IQ_AUTO;

	if (!want_elrs) {
		try_lora = 0;
		try_flrc = 0;
	} else if (job->is_flrc_retry) {
		try_flrc = 1;
		try_lora = 0;
	} else if (job->is_sync_scan) {
		try_lora = 1;
		try_flrc = 0;
		lora_mask = 0;
		lora_iq_mode = ELRS_IQ_AUTO;
	} else if (job->is_tlm_win) {
		if (elrs_rates[job->tlm_rate_id].modem == ELRS_MODEM_FLRC) {
			try_flrc = 1;
			try_lora = 0;
		} else {
			try_flrc = 0;
			try_lora = 1;
			lora_mask = 1u << job->tlm_rate_id;
			lora_iq_mode = job->iq_mode;
		}
	} else if (on_locked) {
		/* Fast-path for locked links: use the exact known modem, LoRa rate(s), & IQ polarity. */
		try_lora = locked_has_lora;
		try_flrc = locked_has_flrc;
		lora_mask = locked_lora_mask;
		lora_iq_mode = locked_iq_mode;
	} else if (want_mesh && user_tlm &&
		   !elrs_proto_should_decode_ex(p->proto, job->b.channel, job->b.first, 1, job->is_gemini_pair)) {
		try_lora = 0;
		try_flrc = 0;
	} else {
		/* Inverted-IQ CPU guard: always run both polarities on sync ch 40/41 and un-shed LoRa
		 * duration bursts (>= 1100 us) while workers are keeping up (<= 15 ms behind and low
		 * queue depth); avoid doubling CPU on short or lagging non-sync clutter bursts. */
		unsigned int cur_hi = atomic_load_explicit(&p->hi_qlen, memory_order_relaxed);
		unsigned int cur_lo = atomic_load_explicit(&p->lo_qlen, memory_order_relaxed);

		if (is_sync_ch ||
		    (dur_us >= 1100.0 && (p->view.final || (behind <= 0.015 && cur_hi == 0 && cur_lo < 8))))
			lora_iq_mode = ELRS_IQ_AUTO;
		else
			lora_iq_mode = ELRS_IQ_NORMAL;
	}

	int got_any = 0;
	int got_lora_chirp = 0;
	int got_flrc_valid = 0;
	int got_mesh = 0;
	const int dual_rx = p->view.dual_rx ? 1 : 0;
	const int rx_mode = !dual_rx ? ELRS_DDC_PATH0
			  : (job->is_sync_scan || job->is_tlm_win) ? ELRS_DDC_MRC
								    : burst_rx_mode(p, &job->b);
	int ddc_counted = 0;

	if (try_lora) {
		int64_t out_start = 0;
		int n;

		if (dual_rx) {
			if (rx_mode == ELRS_DDC_MRC && w->buf1) {
				atomic_fetch_add(&p->n_ddc_mrc, 1);
				ddc_counted = 1;
				n = elrs_ddc_extract_dual_iq(w->ddc, job->b.channel, job->b.first, job->b.last,
							     job->dc_i, job->dc_q, job->dc1_i, job->dc1_q,
							     ELRS_LORA_FS_HZ, w->buf, w->buf1,
							     WORK_BUF_SAMPLES, &out_start);
			} else {
				atomic_fetch_add(&p->n_ddc_fast, 1);
				ddc_counted = 1;
				n = elrs_ddc_extract_dual(w->ddc, job->b.channel, job->b.first, job->b.last, rx_mode,
							  job->dc_i, job->dc_q, job->dc1_i, job->dc1_q,
							  ELRS_LORA_FS_HZ, w->buf, WORK_BUF_SAMPLES, &out_start);
			}
		} else {
			n = elrs_ddc_extract(w->ddc, job->b.channel, job->b.first, job->b.last,
					     job->dc_i, job->dc_q, ELRS_LORA_FS_HZ, w->buf, WORK_BUF_SAMPLES,
					     &out_start);
		}

		atomic_fetch_add(&p->n_converted, (uint64_t)elrs_ddc_converted(w->ddc));
		if (elrs_ddc_lapped(w->ddc)) {
			atomic_fetch_add(&p->n_bursts_lapped, 1);
			return;
		}
		if (n > 0) {
			struct elrs_lora_pkt pkts[MAX_PKTS_PER_BURST];
			int np = (dual_rx && rx_mode == ELRS_DDC_MRC && w->buf1)
					 ? elrs_lora_demod_dual_ex(w->lora, w->buf, w->buf1, n, lora_mask,
								   lora_iq_mode, pkts, MAX_PKTS_PER_BURST)
					 : elrs_lora_demod_ex(w->lora, w->buf, n, lora_mask, lora_iq_mode,
							      pkts, MAX_PKTS_PER_BURST);

			for (int i = 0; i < np; i++) {
				struct elrs_rx_meta m;
				struct elrs_tlm_req treq = { 0 };
				int64_t s0 = out_start + (int64_t)llround((double)pkts[i].sample_offset *
									  (p->cfg.fs / ELRS_LORA_FS_HZ));
				int64_t s1 = out_start + (int64_t)llround((double)pkts[i].end_offset *
									  (p->cfg.fs / ELRS_LORA_FS_HZ));

				fill_meta(p, &job->b, s0, s1, pkts[i].rate_id, pkts[i].power,
					  pkts[i].snr_db, pkts[i].cfo_hz, &m);
				atomic_fetch_add(&p->n_lora_pkts, 1);
				elrs_proto_feed_lora(p->proto, &pkts[i], &m, &treq);
				/* Only schedule follow-up if the burst didn't already cover the downlink window. */
				if (treq.valid && i + 1 == np && treq.last_sample > job->b.last)
					maybe_schedule_tlm(p, job, &treq);
				/* Do NOT block FLRC fallback on ELRS_HINT_BOTH bursts when LoRa only produced
				 * uncorrectable FEC candidates (which proto.c discards during discovery). */
				if (pkts[i].fec_uncorr == 0 || on_locked)
					got_any = 1;
				got_lora_chirp = 1;
			}
		}
	}

	if (try_flrc && !got_any) {
		int64_t out_start = 0;
		int n;

		if (dual_rx) {
			if (!ddc_counted) {
				if (rx_mode == ELRS_DDC_MRC)
					atomic_fetch_add(&p->n_ddc_mrc, 1);
				else
					atomic_fetch_add(&p->n_ddc_fast, 1);
				ddc_counted = 1;
			}
			n = elrs_ddc_extract_dual(w->ddc, job->b.channel, job->b.first, job->b.last, rx_mode,
						  job->dc_i, job->dc_q, job->dc1_i, job->dc1_q,
						  ELRS_FLRC_FS_HZ, w->buf, WORK_BUF_SAMPLES, &out_start);
		} else {
			n = elrs_ddc_extract(w->ddc, job->b.channel, job->b.first, job->b.last,
					     job->dc_i, job->dc_q, ELRS_FLRC_FS_HZ, w->buf, WORK_BUF_SAMPLES,
					     &out_start);
		}

		atomic_fetch_add(&p->n_converted, (uint64_t)elrs_ddc_converted(w->ddc));
		if (elrs_ddc_lapped(w->ddc)) {
			atomic_fetch_add(&p->n_bursts_lapped, 1);
			return;
		}
		if (n > 0) {
			uint32_t known[64];
			uint32_t sync_gen = 0;
			int in_place_retries = 0;

			for (;;) {
				int n_known = elrs_proto_known_flrc_syncs_gen(p->proto, known, 64, &sync_gen);
				struct elrs_flrc_pkt pkts[MAX_PKTS_PER_BURST];
				int np = elrs_flrc_demod(w->flrc, w->buf, n, known, n_known, pkts, MAX_PKTS_PER_BURST);

				for (int i = 0; i < np; i++) {
					struct elrs_rx_meta m;
					struct elrs_tlm_req treq = { 0 };
					int64_t s0 = out_start + (int64_t)llround((double)pkts[i].sample_offset *
										  (p->cfg.fs / ELRS_FLRC_FS_HZ));
					int64_t s1 = out_start + (int64_t)llround((double)pkts[i].end_offset *
										  (p->cfg.fs / ELRS_FLRC_FS_HZ));

					fill_meta(p, &job->b, s0, s1,
						  pkts[i].is_gfsk ? ELRS_RATE_DK500 : ELRS_RATE_F1000,
						  pkts[i].power, pkts[i].snr_db, pkts[i].cfo_hz, &m);
					atomic_fetch_add(&p->n_flrc_pkts, 1);
					elrs_proto_feed_flrc(p->proto, &pkts[i], &m, &treq);
					if (treq.valid && i + 1 == np && treq.last_sample > job->b.last)
						maybe_schedule_tlm(p, job, &treq);
					got_any = 1;
					if (pkts[i].crc_ok)
						got_flrc_valid = 1;
				}

				if (got_flrc_valid) {
					if (elrs_proto_flrc_sync_gen(p->proto) != sync_gen) {
						int64_t max_win = (int64_t)llround(0.5 * p->cfg.fs);
						int enqueued = 0;

						pthread_mutex_lock(&p->lock);
						uint32_t latest_gen = elrs_proto_flrc_sync_gen(p->proto);

						if (latest_gen != p->flrc_sync_gen) {
							while (p->flrc_missed_head != p->flrc_missed_tail) {
								struct elrs_job rjob =
									p->flrc_missed[p->flrc_missed_head++ % FLRC_MISS_CAP];

								if (llabs(job->b.first - rjob.b.first) > max_win)
									continue;
								rjob.is_flrc_retry = 1;
								rjob.b.hint = ELRS_HINT_FLRC;
								if (p->hi_tail - p->hi_head < HI_QUEUE_CAP - 8u) {
									p->hi_queue[p->hi_tail++ % HI_QUEUE_CAP] = rjob;
									atomic_store_explicit(&p->hi_qlen,
											      p->hi_tail - p->hi_head,
											      memory_order_relaxed);
									enqueued++;
								} else if (p->tail - p->head < QUEUE_CAP) {
									p->queue[p->tail++ % QUEUE_CAP] = rjob;
									atomic_store_explicit(&p->lo_qlen,
											      p->tail - p->head,
											      memory_order_relaxed);
									enqueued++;
								}
							}
							p->flrc_sync_gen = latest_gen;
							if (enqueued > 0)
								pthread_cond_broadcast(&p->ready);
						}
						pthread_mutex_unlock(&p->lock);
					}
					break;
				}

				if (job->is_flrc_retry || job->is_tlm_win || job->is_sync_scan)
					break;

				/* Linearized miss/retry check (zero lock nesting with proto->lock):
				 * If a new FLRC sync word was published while demodulating, retry in-place
				 * on w->buf (zero re-DDC); else park in flrc_missed[] for the discoverer. */
				int retry_inplace = 0;

				pthread_mutex_lock(&p->lock);
				if (elrs_proto_flrc_sync_gen(p->proto) != sync_gen && in_place_retries < 2) {
					retry_inplace = 1;
				} else {
					if (p->flrc_missed_tail - p->flrc_missed_head >= FLRC_MISS_CAP)
						p->flrc_missed_head++;
					p->flrc_missed[p->flrc_missed_tail++ % FLRC_MISS_CAP] = *job;
				}
				pthread_mutex_unlock(&p->lock);
				if (!retry_inplace)
					break;
				in_place_retries++;
			}
		}
	}

	/* Meshtastic 2.4 GHz LoRa demodulation (mode=meshtastic or both, backpressure-gated).
	 * Note: in `both` mode, skip only if this burst matched a locked ELRS link (`on_locked`),
	 * since elrs_lora_demod can emit blind SF7 candidates on Meshtastic packets before ELRS CRC checks. */
	if (want_mesh && !on_locked && !got_flrc_valid && !job->is_tlm_win && !job->is_sync_scan &&
	    !job->is_flrc_retry && p->mesh) {
		double dur_s = (double)(job->b.last - job->b.first) / p->cfg.fs;
		enum mesh_preset_id preset = mesh_state_get_preset(p->mesh);
		unsigned int cur_hi = atomic_load_explicit(&p->hi_qlen, memory_order_relaxed);
		int backpressured = !p->view.final &&
				    (auto_shed || (want_elrs && (behind > 0.05 || cur_hi >= 4)));

		if (preset == MESH_PRESET_AUTO) {
			const double min_st = mesh_preset_min_dur_s(&mesh_presets[MESH_PRESET_SHORT_TURBO]);
			const double min_sf = mesh_preset_min_dur_s(&mesh_presets[MESH_PRESET_SHORT_FAST]);
			const double min_mf = mesh_preset_min_dur_s(&mesh_presets[MESH_PRESET_MEDIUM_FAST]);
			const double min_lf = mesh_preset_min_dur_s(&mesh_presets[MESH_PRESET_LONG_FAST]);
			const double min_lm = mesh_preset_min_dur_s(&mesh_presets[MESH_PRESET_LONG_MODERATE]);
			const double turbo_max_s = mesh_presets[MESH_PRESET_SHORT_TURBO].max_toa_s + 0.04;
			const double mid_max_s = mesh_presets[MESH_PRESET_LONG_FAST].max_toa_s + 0.04;
			/* Shortest valid Meshtastic SHORT_TURBO frame (16B header, SF7/1625k) is ~4.6 ms;
			 * in live --mode both, skip speculative SHORT_TURBO on short < 4 ms Wi-Fi/BLE clutter. */
			const double eff_min_st = (!p->view.final && want_elrs && min_st < 0.004) ? 0.004 : min_st;

			if (dur_s >= eff_min_st && !backpressured) {
				double init_fs, max_span_s;

				if (dur_s <= turbo_max_s) {
					init_fs = 3250000.0;
					max_span_s = turbo_max_s + 0.02;
				} else if (dur_s <= mid_max_s) {
					init_fs = 1625000.0;
					max_span_s = mid_max_s + 0.02;
				} else {
					init_fs = 812500.0;
					max_span_s = mesh_presets[MESH_PRESET_LONG_MODERATE].max_toa_s + 0.05;
				}

				if (!w->mesh)
					w->mesh = mesh_rx_new();
				int need = (int)llround((dur_s + 0.01) * init_fs) + 4096;

				if (need > MESH_BUF_MAX_SAMPLES)
					need = MESH_BUF_MAX_SAMPLES;
				if (need > w->mesh_buf_cap) {
					cf *nb = realloc(w->mesh_buf, (size_t)need * sizeof(cf));

					if (nb) {
						w->mesh_buf = nb;
						w->mesh_buf_cap = need;
					}
				}
				if (w->mesh && w->mesh_buf && w->mesh_buf_cap >= 4096) {
					int64_t out_start = 0;
					double freq_hz = elrs_channel_hz(job->b.channel);
					int n = dual_rx
						? elrs_ddc_extract_mesh_dual(w->ddc, job->b.channel, job->b.first,
									     job->b.last, rx_mode,
									     job->dc_i, job->dc_q,
									     job->dc1_i, job->dc1_q,
									     init_fs, max_span_s,
									     w->mesh_buf, w->mesh_buf_cap,
									     &out_start, &freq_hz)
						: elrs_ddc_extract_mesh(w->ddc, job->b.channel, job->b.first,
									job->b.last, job->dc_i, job->dc_q,
									init_fs, max_span_s, w->mesh_buf,
									w->mesh_buf_cap, &out_start, &freq_hz);

					atomic_fetch_add(&p->n_converted, (uint64_t)elrs_ddc_converted(w->ddc));
					if (elrs_ddc_lapped(w->ddc)) {
						atomic_fetch_add(&p->n_bursts_lapped, 1);
						return;
					}
					if (n > 0) {
						struct mesh_phy_pkt mpkts[4];
						double cur_fs = init_fs;
						int cur_n = n;
						int np = 0;
						enum mesh_preset_id matched_preset = MESH_PRESET_LONG_FAST;

						mesh_state_note_scan(p->mesh);
						if (cur_fs > 2.5e6) {
							np = mesh_rx_demod(w->mesh, MESH_PRESET_SHORT_TURBO,
									   w->mesh_buf, cur_n, mpkts, 4);
							if (np > 0) {
								matched_preset = MESH_PRESET_SHORT_TURBO;
							} else if (dur_s >= min_sf) {
								cur_n = mesh_decim2_halfband_inplace(w->mesh_buf, cur_n);
								cur_fs = 1625000.0;
							}
						}
						if (np == 0 && cur_fs > 1.2e6 && cur_fs < 2.5e6) {
							static const enum mesh_preset_id mid_order[3] = {
								MESH_PRESET_SHORT_FAST,
								MESH_PRESET_MEDIUM_FAST,
								MESH_PRESET_LONG_FAST,
							};
							const double mid_mins[3] = { min_sf, min_mf, min_lf };

							for (int pi = 0; pi < 3 && np == 0; pi++) {
								if (dur_s < mid_mins[pi])
									continue;
								np = mesh_rx_demod(w->mesh, mid_order[pi],
										   w->mesh_buf, cur_n, mpkts, 4);
								if (np > 0)
									matched_preset = mid_order[pi];
							}
							if (np == 0 && dur_s >= min_lm) {
								cur_n = mesh_decim2_halfband_inplace(w->mesh_buf, cur_n);
								cur_fs = 812500.0;
							}
						}
						if (np == 0 && cur_fs < 1.2e6 && dur_s >= min_lm) {
							np = mesh_rx_demod(w->mesh, MESH_PRESET_LONG_MODERATE,
									   w->mesh_buf, cur_n, mpkts, 4);
							if (np > 0)
								matched_preset = MESH_PRESET_LONG_MODERATE;
						}
						/* Fallback for padded long bursts (> 320 ms) that may be LONG_FAST:
						 * grow mesh_buf up to MESH_BUF_MAX_SAMPLES if needed, then re-resample
						 * from elrs_ddc's cached 5 Msps mid-buffer (no wideband rework). */
						if (np == 0 && init_fs < 1.2e6 && dur_s <= 0.42) {
							if (w->mesh_buf_cap < MESH_BUF_MAX_SAMPLES) {
								cf *nb = realloc(w->mesh_buf,
										 (size_t)MESH_BUF_MAX_SAMPLES * sizeof(cf));
								if (nb) {
									w->mesh_buf = nb;
									w->mesh_buf_cap = MESH_BUF_MAX_SAMPLES;
								}
							}
							int n_lf = dual_rx
								? elrs_ddc_extract_mesh_dual(
									w->ddc, job->b.channel, job->b.first,
									job->b.last, rx_mode, job->dc_i, job->dc_q,
									job->dc1_i, job->dc1_q, 1625000.0,
									mesh_presets[MESH_PRESET_LONG_FAST].max_toa_s + 0.05,
									w->mesh_buf, w->mesh_buf_cap,
									&out_start, &freq_hz)
								: elrs_ddc_extract_mesh(
									w->ddc, job->b.channel, job->b.first,
									job->b.last, job->dc_i, job->dc_q, 1625000.0,
									mesh_presets[MESH_PRESET_LONG_FAST].max_toa_s + 0.05,
									w->mesh_buf, w->mesh_buf_cap,
									&out_start, &freq_hz);
							if (!elrs_ddc_lapped(w->ddc) && n_lf > 0) {
								np = mesh_rx_demod(w->mesh, MESH_PRESET_LONG_FAST,
										   w->mesh_buf, n_lf, mpkts, 4);
								if (np > 0)
									matched_preset = MESH_PRESET_LONG_FAST;
							}
						}

						if (np > 0) {
							double matched_fs = mesh_preset_get(matched_preset)->sample_rate_hz;

							for (int i = 0; i < np; i++) {
								struct elrs_rx_meta m;
								int64_t s0 = out_start +
									     (int64_t)llround((double)mpkts[i].sample_offset *
											      (p->cfg.fs / matched_fs));
								int64_t s1 = out_start +
									     (int64_t)llround((double)mpkts[i].end_offset *
											      (p->cfg.fs / matched_fs));

								fill_meta(p, &job->b, s0, s1, 0, mpkts[i].power,
									  mpkts[i].snr_db, mpkts[i].cfo_hz, &m);
								mesh_state_feed(p->mesh, &mpkts[i],
										freq_hz + (double)mpkts[i].cfo_hz,
										m.have_dbm ? m.rssi_dbm : m.rssi_dbfs,
										m.t_ns);
								got_mesh = 1;
							}
						}
					}
				}
			}
		} else {
			const struct mesh_preset_spec *sp = mesh_preset_get(preset);
			double min_dur_s = mesh_preset_min_dur_s(sp);

			if (dur_s >= min_dur_s && !backpressured) {
				if (!w->mesh)
					w->mesh = mesh_rx_new();
				int need = (int)llround((dur_s + 0.01) * sp->sample_rate_hz) + 4096;

				if (need > MESH_BUF_MAX_SAMPLES)
					need = MESH_BUF_MAX_SAMPLES;
				if (need > w->mesh_buf_cap) {
					cf *nb = realloc(w->mesh_buf, (size_t)need * sizeof(cf));

					if (nb) {
						w->mesh_buf = nb;
						w->mesh_buf_cap = need;
					}
				}
				if (w->mesh && w->mesh_buf && w->mesh_buf_cap >= 4096) {
					int64_t out_start = 0;
					double freq_hz = elrs_channel_hz(job->b.channel);
					int n = dual_rx
						? elrs_ddc_extract_mesh_dual(w->ddc, job->b.channel, job->b.first,
									     job->b.last, rx_mode,
									     job->dc_i, job->dc_q,
									     job->dc1_i, job->dc1_q,
									     sp->sample_rate_hz,
									     sp->max_toa_s + 0.05, w->mesh_buf,
									     w->mesh_buf_cap, &out_start, &freq_hz)
						: elrs_ddc_extract_mesh(w->ddc, job->b.channel, job->b.first,
									job->b.last, job->dc_i, job->dc_q,
									sp->sample_rate_hz, sp->max_toa_s + 0.05,
									w->mesh_buf, w->mesh_buf_cap, &out_start,
									&freq_hz);

					atomic_fetch_add(&p->n_converted, (uint64_t)elrs_ddc_converted(w->ddc));
					if (elrs_ddc_lapped(w->ddc)) {
						atomic_fetch_add(&p->n_bursts_lapped, 1);
						return;
					}
					if (n > 0) {
						struct mesh_phy_pkt mpkts[4];

						mesh_state_note_scan(p->mesh);
						int np = mesh_rx_demod(w->mesh, preset, w->mesh_buf, n, mpkts, 4);

						for (int i = 0; i < np; i++) {
							struct elrs_rx_meta m;
							int64_t s0 = out_start +
								     (int64_t)llround((double)mpkts[i].sample_offset *
										      (p->cfg.fs / sp->sample_rate_hz));
							int64_t s1 = out_start +
								     (int64_t)llround((double)mpkts[i].end_offset *
										      (p->cfg.fs / sp->sample_rate_hz));

							fill_meta(p, &job->b, s0, s1, 0, mpkts[i].power,
								  mpkts[i].snr_db, mpkts[i].cfo_hz, &m);
							mesh_state_feed(p->mesh, &mpkts[i],
									freq_hz + (double)mpkts[i].cfo_hz,
									m.have_dbm ? m.rssi_dbm : m.rssi_dbfs,
									m.t_ns);
							got_mesh = 1;
						}
					}
				}
			}
		}
	}

	/* Modern 2.4 GHz SX1280 RC hop-cadence classifier (T2-16):
	 * Feed non-ELRS, non-Meshtastic bursts (Tracer, Ghost, FrSky ACCESS/Twin, FlySky AFHDS 3). */
	if (p->rc && !job->is_tlm_win && !job->is_sync_scan && !job->is_flrc_retry && !on_locked &&
	    !got_flrc_valid && !got_mesh) {
		int now_locked = elrs_proto_match_locked(p->proto, job->b.channel, job->b.first,
							 NULL, NULL, NULL, NULL);

		if (!now_locked) {
			struct elrs_rx_meta m;
			double dur_us = (double)(job->b.last - job->b.first) / p->cfg.fs * 1e6;
			double t_us = (double)job->b.first / p->cfg.fs * 1e6;
			float snr_db = (job->b.floor > 0.0f && job->b.power > 0.0f)
					   ? 10.0f * log10f(job->b.power / job->b.floor)
					   : 0.0f;

			fill_meta(p, &job->b, job->b.first, job->b.last, 0, job->b.power,
				  snr_db, 0.0f, &m);
			struct rc_burst_obs robs = {
				.t_us = t_us,
				.time_ns = m.t_ns,
				.dur_us = dur_us,
				.channel = job->b.channel,
				.bw_khz = job->b.bw_khz > 0.0f ? job->b.bw_khz : 812.5f,
				.rssi_db = m.have_dbm ? m.rssi_dbm : m.rssi_dbfs,
				.snr_db = snr_db,
				.mod = got_lora_chirp ? RC_MOD_LORA
						      : (job->b.bw_khz >= 950.0f ? RC_MOD_FLRC : RC_MOD_UNKNOWN),
			};

			rc_clf_feed_mt(p->rc, &robs);
		}
	}
}

static void *worker_main(void *arg)
{
	struct elrs_worker *w = arg;
	struct elrs_pipe *p = w->p;

	/* Keep workers at default nice 0 and off pump_cpu so they never contend with the nice -20 pump. */
	exclude_pump_cpu(p->cfg.pump_cpu);
	for (;;) {
		struct elrs_job job;

		pthread_mutex_lock(&p->lock);
		while (p->hi_head == p->hi_tail && p->sync_head == p->sync_tail &&
		       p->head == p->tail && !atomic_load(&p->stopping))
			pthread_cond_wait(&p->ready, &p->lock);
		if (p->hi_head != p->hi_tail) {
			job = p->hi_queue[p->hi_head++ % HI_QUEUE_CAP];
			atomic_store_explicit(&p->hi_qlen, p->hi_tail - p->hi_head, memory_order_relaxed);
		} else if (p->sync_head != p->sync_tail) {
			job = p->sync_queue[p->sync_head++ % SYNC_QUEUE_CAP];
			p->sync_active++;
		} else if (p->head != p->tail) {
			job = p->queue[p->head++ % QUEUE_CAP];
			atomic_store_explicit(&p->lo_qlen, p->tail - p->head, memory_order_relaxed);
		} else {
			pthread_mutex_unlock(&p->lock);
			return NULL;
		}
		p->busy++;
		pthread_mutex_unlock(&p->lock);

		work(w, &job);

		pthread_mutex_lock(&p->lock);
		if (job.is_sync_scan && p->sync_active > 0)
			p->sync_active--;
		p->busy--;
		pthread_cond_broadcast(&p->idle);
		pthread_mutex_unlock(&p->lock);
	}
}

static void on_burst(void *ctx, const struct elrs_burst *b)
{
	struct elrs_pipe *p = ctx;
	struct elrs_job job = { .b = *b };
	const int64_t gem_tol = (int64_t)(0.0008 * p->cfg.fs);
	int partner_ch = elrs_gemini_ch(b->channel);

	elrs_detect_dc2(p->det, &job.dc_i, &job.dc_q, &job.dc1_i, &job.dc1_q);
	atomic_fetch_add(&p->n_bursts, 1);

	if (b->channel == ELRS_SYNC_CH && b->last > p->sync_ch_burst_last[0])
		p->sync_ch_burst_last[0] = b->last;
	else if (b->channel == ELRS_SYNC_CH_V3 && b->last > p->sync_ch_burst_last[1])
		p->sync_ch_burst_last[1] = b->last;

	int proto_mode = atomic_load_explicit(&p->proto_mode, memory_order_relaxed);
	int want_elrs = (proto_mode == ELRS_PROTO_ELRS || proto_mode == ELRS_PROTO_BOTH);
	int want_mesh = (proto_mode == ELRS_PROTO_MESHTASTIC || proto_mode == ELRS_PROTO_BOTH);
	int is_sync_ch = want_elrs && (b->channel == ELRS_SYNC_CH || b->channel == ELRS_SYNC_CH_V3);
	int on_locked = want_elrs &&
			elrs_proto_match_locked(p->proto, b->channel, b->first, NULL, NULL, NULL, NULL);

	/* Deduplicate simultaneous Gemini TX pairs (identical bursts on ch and (ch+40)%80) once
	 * the link is locked: keep the stronger copy and tag it as a Gemini uplink pair, cutting
	 * high-rate Gemini UL DDC+demod load in half with zero packet loss. */
	if (on_locked) {
		for (int i = 0; i < RECENT_CAP; i++) {
			struct elrs_recent_burst *r = &p->recent[i];

			if (!r->used || r->channel != partner_ch)
				continue;
			if (llabs(r->first - b->first) > gem_tol || llabs(r->last - b->last) > gem_tol)
				continue;
			pthread_mutex_lock(&p->lock);
			struct elrs_job *q = NULL;

			if (r->in_hi) {
				if ((uint32_t)(r->q_slot - p->hi_head) < (uint32_t)(p->hi_tail - p->hi_head))
					q = &p->hi_queue[r->q_slot % HI_QUEUE_CAP];
			} else {
				if ((uint32_t)(r->q_slot - p->head) < (uint32_t)(p->tail - p->head))
					q = &p->queue[r->q_slot % QUEUE_CAP];
			}
			if (q) {
				q->is_gemini_pair = 1;
				if (b->power > q->b.power) {
					q->b = *b;
					q->dc_i = job.dc_i;
					q->dc_q = job.dc_q;
					q->dc1_i = job.dc1_i;
					q->dc1_q = job.dc1_q;
				}
			}
			pthread_mutex_unlock(&p->lock);
			r->used = 0;
			atomic_fetch_add(&p->n_bursts_shed, 1);
			return;
		}
	}

	/* Priority split: confirmed locked-link bursts (and live sync ch 40/41 bursts) go to
	 * hi_queue so Wi-Fi/BLE clutter in lo_queue can never delay or starve locked links or
	 * discovery. In offline replay (view.final), keep unlocked sync bursts chronological. */
	int to_hi = on_locked || (!p->view.final && is_sync_ch);
	unsigned int slot;

	pthread_mutex_lock(&p->lock);
	if (to_hi) {
		if (p->hi_tail - p->hi_head >= HI_QUEUE_CAP) {
			p->hi_head++;
			atomic_fetch_add(&p->n_bursts_dropped, 1);
		}
		slot = p->hi_tail;
		p->hi_queue[p->hi_tail++ % HI_QUEUE_CAP] = job;
		atomic_store_explicit(&p->hi_qlen, p->hi_tail - p->hi_head, memory_order_relaxed);
	} else {
		unsigned int lo_qlen = p->tail - p->head;
		double dur_s = (double)(b->last - b->first) / p->cfg.fs;
		int is_mesh_len = want_mesh && (dur_s >= 0.010);

		if (!p->view.final && p->cfg.shed_s > 0.0 && !is_mesh_len &&
		    ((lo_qlen >= 16u && b->hint == ELRS_HINT_FLRC) || lo_qlen >= LO_QUEUE_LIVE_CAP)) {
			pthread_mutex_unlock(&p->lock);
			atomic_fetch_add(&p->n_bursts_shed, 1);
			return;
		}
		if (p->tail - p->head >= QUEUE_CAP) {
			p->head++;
			atomic_fetch_add(&p->n_bursts_dropped, 1);
		}
		slot = p->tail;
		p->queue[p->tail++ % QUEUE_CAP] = job;
		atomic_store_explicit(&p->lo_qlen, p->tail - p->head, memory_order_relaxed);
	}
	pthread_cond_signal(&p->ready);
	pthread_mutex_unlock(&p->lock);

	struct elrs_recent_burst *rec = &p->recent[p->recent_idx++ % RECENT_CAP];

	rec->used = 1;
	rec->in_hi = to_hi;
	rec->channel = b->channel;
	rec->first = b->first;
	rec->last = b->last;
	rec->q_slot = slot;
}

static void *detector_main(void *arg)
{
	struct elrs_pipe *p = arg;
	const int slice_samples = elrs_ring_slice_samples(&p->view);
	const uint64_t stride = (uint64_t)elrs_detect_stride(p->det);
	const uint64_t safe_keep = p->view.n_slices > p->view.slots + 64
				       ? (uint64_t)(p->view.n_slices - p->view.slots - 64)
				       : 0;
	const uint64_t sync_win_slices = (uint64_t)llround(SYNC_SCAN_WIN_S * p->cfg.fs / (double)slice_samples);
	const uint64_t sync_step_slices = (uint64_t)llround(SYNC_SCAN_PERIOD_S * p->cfg.fs / (double)slice_samples);
	const uint64_t weak_step_slices = (uint64_t)llround(WEAK_HOP_CHECK_S * p->cfg.fs / (double)slice_samples);
	uint64_t seq = atomic_load(&p->from_seq);
	uint64_t start_seq = seq;

	if (stride > 1 && (seq % stride))
		seq += stride - (seq % stride);

	uint64_t next_sync_seq = seq + sync_win_slices;
	uint64_t next_weak_seq = seq + (weak_step_slices > 0 ? weak_step_slices : 1);
	int sync_toggle = 0;
	int sync_scans_queued = 0;
	int disc_probe_armed = 0;
	struct elrs_disc_probe_req cur_disc_probe = { 0 };

	exclude_pump_cpu(p->cfg.pump_cpu);
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -10);
	while (!atomic_load_explicit(&p->stopping, memory_order_relaxed)) {
		uint64_t done = elrs_ring_completed(&p->view);
		uint64_t upto = atomic_load_explicit(&p->drain_upto, memory_order_relaxed);
		uint64_t limit = (upto && upto < done) ? upto : done;

		if (seq >= limit) {
			if (p->view.final || (upto && seq >= upto))
				break;
			const struct timespec nap = { 0, 200000L };

			nanosleep(&nap, NULL);
			continue;
		}
		while (seq < limit && !atomic_load_explicit(&p->stopping, memory_order_relaxed)) {
			if (safe_keep && done - seq > safe_keep) {
				/* Jump stride-aligned to the fresh head of the ring so workers keep headroom. */
				uint64_t jump = done > 8 ? done - 8 : done;

				if (stride > 1)
					jump -= jump % stride;
				if (jump <= seq)
					jump = seq + stride;
				atomic_fetch_add(&p->n_slices_gap, jump - seq);
				elrs_detect_slice(p->det, seq, NULL);
				elrs_detect_cancel_hop_probe(p->det);
				disc_probe_armed = 0;
				seq = jump;
				next_sync_seq = seq + sync_win_slices;
				next_weak_seq = seq + (weak_step_slices > 0 ? weak_step_slices : 1);
				if (seq >= limit)
					break;
			}
			if (seq + stride < limit) {
				const uint8_t *nxt = p->view.slices +
						     ((seq + stride) % p->view.n_slices) * (uint64_t)ELRS_SLICE_BYTES;

				__builtin_prefetch(nxt, 0, 1);
				__builtin_prefetch(nxt + 64, 0, 1);
			}
			if (atomic_load_explicit(&p->gains_ahead, memory_order_relaxed) > 0)
				gains_met(p, seq);
			const uint32_t *w = elrs_ring_slice(&p->view, seq);

			elrs_detect_slice(p->det, seq, w);
			seq += stride;
			atomic_store_explicit(&p->next_seq, seq < limit ? seq : limit, memory_order_relaxed);

			/* Poll completed live weak-link post-SYNC hop probe and enqueue top-3 channels. */
			if (disc_probe_armed) {
				int top_ch[ELRS_HOP_PROBE_TOP];
				int n_top = 0;
				int64_t pf = 0, pl = 0;

				if (elrs_detect_poll_hop_probe(p->det, top_ch, &n_top, &pf, &pl)) {
					disc_probe_armed = 0;
					int pm = atomic_load_explicit(&p->proto_mode, memory_order_relaxed);
					unsigned int hi_ql = atomic_load_explicit(&p->hi_qlen, memory_order_relaxed);
					unsigned int lo_ql = atomic_load_explicit(&p->lo_qlen, memory_order_relaxed);

					if (pm != ELRS_PROTO_MESHTASTIC && hi_ql < 4u && lo_ql < 16u) {
						int64_t pre_s = (int64_t)llround(1.0e-3 * p->cfg.fs);
						int64_t post_s = (int64_t)llround(1.5e-3 * p->cfg.fs);
						int64_t min_s = (int64_t)start_seq * slice_samples;
						int64_t f_s = pf > min_s + pre_s ? pf - pre_s : min_s;
						int64_t l_s = pl + post_s;
						float dci = 0.0f, dcq = 0.0f, dc1i = 0.0f, dc1q = 0.0f;

						elrs_detect_dc2(p->det, &dci, &dcq, &dc1i, &dc1q);
						for (int ti = 0; ti < n_top; ti++) {
							struct elrs_job pjob = {
								.b = {
									.channel = top_ch[ti],
									.alt = -1,
									.hint = ELRS_HINT_LORA,
									.first = f_s,
									.last = l_s,
									.floor = elrs_detect_floor(p->det, top_ch[ti]),
								},
								.dc_i = dci,
								.dc_q = dcq,
								.dc1_i = dc1i,
								.dc1_q = dc1q,
								.is_tlm_win = 1,
								.tlm_rate_id = cur_disc_probe.rate_id,
								.iq_mode = cur_disc_probe.iq_mode,
							};

							enqueue_hi_job(p, &pjob);
						}
					}
				}
			}

			/* Non-starved coprime coherent LoRa scan on usable sync channels 40 (v4) & 41 (v3)
			 * to catch distant below-noise-floor (-5 to -13 dB SNR) transmitters invisible to FFT.
			 * Served from sync_queue (strictly below hi_queue, above clutter lo_queue), skipped in
			 * Meshtastic-only mode and whenever an FFT burst already covered the 48 ms window. */
			if (sync_win_slices > 0 && seq >= next_sync_seq) {
				if (!p->view.final && p->rc)
					rc_clf_expire(p->rc, (double)seq * (double)slice_samples / p->cfg.fs * 1e6);
				int pm = atomic_load_explicit(&p->proto_mode, memory_order_relaxed);
				int ch0 = (sync_toggle++ & 1) ? ELRS_SYNC_CH_V3 : ELRS_SYNC_CH;
				int ch1 = (ch0 == ELRS_SYNC_CH) ? ELRS_SYNC_CH_V3 : ELRS_SYNC_CH;
				int ch = elrs_detect_channel_usable(p->det, ch0) ? ch0
					 : elrs_detect_channel_usable(p->det, ch1) ? ch1
										   : -1;

				next_sync_seq = seq + sync_step_slices;
				if (ch >= 0 && pm != ELRS_PROTO_MESHTASTIC) {
					uint64_t s0 = seq > sync_win_slices ? seq - sync_win_slices : start_seq;

					if (s0 < start_seq)
						s0 = start_seq;
					int64_t s0_sample = (int64_t)s0 * slice_samples;
					int sc_idx = (ch == ELRS_SYNC_CH) ? 0 : 1;
					int fft_covered = (p->sync_ch_burst_last[sc_idx] >= s0_sample);
					int allow_sync = !fft_covered;

					if (allow_sync && !p->view.final) {
						double det_behind = (done > seq)
									? (double)(done - seq) * (double)slice_samples / p->cfg.fs
									: 0.0;
						int any_locked = 0;

						(void)elrs_proto_match_locked(p->proto, ch, (int64_t)seq * slice_samples,
									      NULL, NULL, NULL, &any_locked);
						pthread_mutex_lock(&p->lock);
						unsigned int hi_qlen = p->hi_tail - p->hi_head;
						unsigned int sync_qlen = p->sync_tail - p->sync_head;
						unsigned int lo_qlen = p->tail - p->head;
						int s_act = p->sync_active;
						pthread_mutex_unlock(&p->lock);
						if (hi_qlen != 0u || sync_qlen != 0u || s_act != 0 ||
						    det_behind >= 0.05 || (any_locked && lo_qlen >= 8u))
							allow_sync = 0;
					}
					if (allow_sync) {
						struct elrs_job sjob = {
							.b = {
								.channel = ch,
								.alt = -1,
								.hint = ELRS_HINT_LORA,
								.first = s0_sample,
								.last = (int64_t)seq * slice_samples,
								.floor = elrs_detect_floor(p->det, ch),
							},
							.is_sync_scan = 1,
							.iq_mode = ELRS_IQ_AUTO,
						};

						elrs_detect_dc2(p->det, &sjob.dc_i, &sjob.dc_q,
								&sjob.dc1_i, &sjob.dc1_q);
						enqueue_sync_job(p, &sjob);
						sync_scans_queued++;
					}
				}
			}

			/* Targeted hop-window tracking for weak locked & post-SYNC discovering LoRa links. */
			if (weak_step_slices > 0 && seq >= next_weak_seq) {
				int64_t now_s = (int64_t)seq * slice_samples;
				int pm = atomic_load_explicit(&p->proto_mode, memory_order_relaxed);

				next_weak_seq = seq + weak_step_slices;
				if (pm != ELRS_PROTO_MESHTASTIC) {
					pthread_mutex_lock(&p->lock);
					unsigned int hi_qlen = p->hi_tail - p->hi_head;
					unsigned int lo_qlen = p->tail - p->head;
					pthread_mutex_unlock(&p->lock);
					if (!disc_probe_armed && !p->view.final && hi_qlen < 4u && lo_qlen < 16u &&
					    elrs_proto_next_disc_probe(p->proto, now_s, 0, 1, &cur_disc_probe)) {
						elrs_detect_arm_hop_probe(p->det, cur_disc_probe.first_sample,
									  cur_disc_probe.last_sample,
									  cur_disc_probe.ch_mask_lo,
									  cur_disc_probe.ch_mask_hi,
									  cur_disc_probe.max_snr_lin);
						disc_probe_armed = 1;
					}
					if (hi_qlen < 16u) {
						struct elrs_tlm_req wreqs[4];
						int nw = elrs_proto_due_weak_hops(
							p->proto, now_s,
							atomic_load(&p->mode) == ELRS_MODE_TLM, wreqs, 4);

						for (int wi = 0; wi < nw; wi++) {
							int ch = wreqs[wi].channel;

							if (!elrs_detect_channel_usable(p->det, ch))
								continue;
							int64_t min_s = (int64_t)start_seq * slice_samples;
							int64_t f_s = wreqs[wi].first_sample > min_s
									  ? wreqs[wi].first_sample
									  : min_s;
							struct elrs_job wjob = {
								.b = {
									.channel = ch,
									.alt = -1,
									.hint = ELRS_HINT_LORA,
									.first = f_s,
									.last = wreqs[wi].last_sample,
									.floor = elrs_detect_floor(p->det, ch),
								},
								.is_tlm_win = 1,
								.tlm_rate_id = wreqs[wi].rate_id,
								.iq_mode = wreqs[wi].iq_mode,
							};

							elrs_detect_dc2(p->det, &wjob.dc_i, &wjob.dc_q,
									&wjob.dc1_i, &wjob.dc1_q);
							enqueue_hi_job(p, &wjob);
						}
					}
				}
			}
		}
	}
	/* Flush any open bursts at end of recording/stream (unless aborting immediately). */
	if (!atomic_load(&p->stopping))
		elrs_detect_slice(p->det, seq, NULL);
	/* In offline replay (view.final), detector_main scans faster than worker lock completion:
	 * 1. If the recording was shorter than sync_win_slices so no periodic sync_scan fired yet,
	 *    enqueue a final coherent scan on usable sync channels (40/41) covering the recording.
	 * 2. Drain initial bursts + sync_scans so any weak SYNC link enters LINK_DISCOVERING.
	 * 3. Run post-SYNC weak-hop acquisition passes so cold-start negative-SNR links lock!
	 * 4. Run weak-hop tracking for any locked weak/fading LoRa links across the recording. */
	if (p->view.final && !atomic_load(&p->stopping) && weak_step_slices > 0) {
		int64_t end_s = (int64_t)seq * slice_samples;
		int64_t step_s = (int64_t)weak_step_slices * slice_samples;
		int64_t min_s = (int64_t)start_seq * slice_samples;
		int64_t pre_s = (int64_t)llround(1.0e-3 * p->cfg.fs);
		int64_t post_s = (int64_t)llround(1.5e-3 * p->cfg.fs);

		if (sync_win_slices > 0 && sync_scans_queued == 0 && seq > start_seq &&
		    atomic_load_explicit(&p->proto_mode, memory_order_relaxed) != ELRS_PROTO_MESHTASTIC) {
			static const int sync_chs[2] = { ELRS_SYNC_CH, ELRS_SYNC_CH_V3 };
			uint64_t s0 = seq > sync_win_slices ? seq - sync_win_slices : start_seq;

			if (s0 < start_seq)
				s0 = start_seq;
			for (int ci = 0; ci < 2; ci++) {
				int ch = sync_chs[ci];

				if (!elrs_detect_channel_usable(p->det, ch))
					continue;
				struct elrs_job sjob = {
					.b = {
						.channel = ch,
						.alt = -1,
						.hint = ELRS_HINT_LORA,
						.first = (int64_t)s0 * slice_samples,
						.last = end_s,
						.floor = elrs_detect_floor(p->det, ch),
					},
					.is_sync_scan = 1,
					.iq_mode = ELRS_IQ_AUTO,
				};

				elrs_detect_dc2(p->det, &sjob.dc_i, &sjob.dc_q, &sjob.dc1_i, &sjob.dc1_q);
				enqueue_sync_job(p, &sjob);
			}
		}

		for (int iter = 0; iter < 12 && !atomic_load(&p->stopping); iter++) {
			pthread_mutex_lock(&p->lock);
			while ((p->head != p->tail || p->hi_head != p->hi_tail ||
				p->sync_head != p->sync_tail || p->busy > 0) &&
			       !atomic_load(&p->stopping))
				pthread_cond_wait(&p->idle, &p->lock);
			pthread_mutex_unlock(&p->lock);

			struct elrs_disc_probe_req dreq = { 0 };

			if (!elrs_proto_next_disc_probe(p->proto, min_s, end_s, 0, &dreq))
				break;
			int top_ch[ELRS_HOP_PROBE_TOP];
			int n_top = elrs_detect_scan_hop_window(p->det, &p->view, dreq.first_sample, dreq.last_sample,
								dreq.ch_mask_lo, dreq.ch_mask_hi, dreq.max_snr_lin,
								top_ch);
			int64_t f_s = dreq.first_sample > min_s + pre_s ? dreq.first_sample - pre_s : min_s;
			int64_t l_s = dreq.last_sample + post_s;
			float dci = 0.0f, dcq = 0.0f, dc1i = 0.0f, dc1q = 0.0f;

			if (l_s > end_s)
				l_s = end_s;
			elrs_detect_dc2(p->det, &dci, &dcq, &dc1i, &dc1q);
			for (int ti = 0; ti < n_top; ti++) {
				struct elrs_job pjob = {
					.b = {
						.channel = top_ch[ti],
						.alt = -1,
						.hint = ELRS_HINT_LORA,
						.first = f_s,
						.last = l_s,
						.floor = elrs_detect_floor(p->det, top_ch[ti]),
					},
					.dc_i = dci,
					.dc_q = dcq,
					.dc1_i = dc1i,
					.dc1_q = dc1q,
					.is_tlm_win = 1,
					.tlm_rate_id = dreq.rate_id,
					.iq_mode = dreq.iq_mode,
				};

				enqueue_hi_job(p, &pjob);
			}
		}

		pthread_mutex_lock(&p->lock);
		while ((p->head != p->tail || p->hi_head != p->hi_tail ||
			p->sync_head != p->sync_tail || p->busy > 0) &&
		       !atomic_load(&p->stopping))
			pthread_cond_wait(&p->idle, &p->lock);
		pthread_mutex_unlock(&p->lock);

		for (int64_t ws = min_s + step_s; ws <= end_s && !atomic_load(&p->stopping); ws += step_s) {
			struct elrs_tlm_req wreqs[4];
			int nw = elrs_proto_due_weak_hops(p->proto, ws, atomic_load(&p->mode) == ELRS_MODE_TLM,
							  wreqs, 4);
			int enqueued_w = 0;

			for (int wi = 0; wi < nw; wi++) {
				int ch = wreqs[wi].channel;

				if (!elrs_detect_channel_usable(p->det, ch))
					continue;
				int64_t f_s = wreqs[wi].first_sample > min_s ? wreqs[wi].first_sample : min_s;
				struct elrs_job wjob = {
					.b = {
						.channel = ch,
						.alt = -1,
						.hint = ELRS_HINT_LORA,
						.first = f_s,
						.last = wreqs[wi].last_sample,
						.floor = elrs_detect_floor(p->det, ch),
					},
					.is_tlm_win = 1,
					.tlm_rate_id = wreqs[wi].rate_id,
					.iq_mode = wreqs[wi].iq_mode,
				};

				elrs_detect_dc2(p->det, &wjob.dc_i, &wjob.dc_q, &wjob.dc1_i, &wjob.dc1_q);
				enqueue_hi_job(p, &wjob);
				enqueued_w++;
			}
			/* Synchronize replay workers after each emitted weak hop so decoded packets
			 * deterministically reset weak_hop_misses before advancing ws. */
			if (enqueued_w > 0) {
				pthread_mutex_lock(&p->lock);
				while ((p->head != p->tail || p->hi_head != p->hi_tail ||
					p->sync_head != p->sync_tail || p->busy > 0) &&
				       !atomic_load(&p->stopping))
					pthread_cond_wait(&p->idle, &p->lock);
				pthread_mutex_unlock(&p->lock);
			}
		}
	}
	atomic_store(&p->detecting, 0);
	pthread_mutex_lock(&p->lock);
	pthread_cond_broadcast(&p->idle);
	pthread_mutex_unlock(&p->lock);
	return NULL;
}

struct elrs_pipe *elrs_pipe_new(const struct elrs_pipe_cfg *cfg, const struct elrs_ring_view *view,
				elrs_event_fn emit, void *ctx)
{
	struct elrs_pipe *p = calloc(1, sizeof(*p));
	struct elrs_detect_cfg dcfg = {
		.fs = cfg->fs, .lo_hz = cfg->lo_hz, .open_db = cfg->open_db, .strong_db = cfg->strong_db,
		.filter_mhz = cfg->filter_mhz, .dual_rx = (view && view->dual_rx) ? 1 : 0,
	};

	if (!p)
		return NULL;
	p->cfg = *cfg;
	p->view = *view;
	atomic_store(&p->mode, cfg->mode);
	atomic_store(&p->proto_mode, cfg->proto_mode);
	pthread_mutex_init(&p->lock, NULL);
	pthread_cond_init(&p->ready, NULL);
	pthread_cond_init(&p->idle, NULL);
	pthread_mutex_init(&p->fix_lock, NULL);
	pthread_mutex_init(&p->gain_lock, NULL);

	p->det = elrs_detect_new(&dcfg, on_burst, p);
	p->proto = elrs_proto_new(cfg->fs, emit, ctx);
	p->mesh = mesh_state_new((enum mesh_preset_id)cfg->mesh_preset, emit, ctx);
	p->rc = rc_clf_new(10000.0);
	p->workers = calloc((size_t)cfg->workers, sizeof(*p->workers));
	if (!p->det || !p->proto || !p->mesh || !p->rc || !p->workers) {
		elrs_pipe_free(p);
		return NULL;
	}
	{
		int div = p->view.dual_rx ? 2 : 1;

		if (cfg->proto_mode == ELRS_PROTO_MESHTASTIC)
			elrs_detect_set_burst_limits(p->det, MESH_MAX_LOOKS / div, MESH_QUIET_LOOKS / div);
		else if (cfg->proto_mode == ELRS_PROTO_BOTH)
			elrs_detect_set_burst_limits(p->det, MESH_MAX_LOOKS / div, 2);
	}
	for (int i = 0; i < cfg->workers; i++) {
		struct elrs_worker *w = &p->workers[i];

		w->p = p;
		w->id = i;
		w->ddc = elrs_ddc_new(&p->view, cfg->fs, cfg->lo_hz);
		w->lora = elrs_lora_new(&cfg->li);
		w->flrc = elrs_flrc_new(&cfg->li);
		w->buf = malloc(WORK_BUF_SAMPLES * sizeof(cf));
		if (p->view.dual_rx)
			w->buf1 = malloc(WORK_BUF_SAMPLES * sizeof(cf));
		if (!w->ddc || !w->lora || !w->flrc || !w->buf || (p->view.dual_rx && !w->buf1)) {
			elrs_pipe_free(p);
			return NULL;
		}
	}
	return p;
}

void elrs_pipe_free(struct elrs_pipe *p)
{
	if (!p)
		return;
	if (p->running)
		elrs_pipe_stop(p);
	if (p->workers) {
		for (int i = 0; i < p->cfg.workers; i++) {
			elrs_ddc_free(p->workers[i].ddc);
			elrs_lora_free(p->workers[i].lora);
			elrs_flrc_free(p->workers[i].flrc);
			mesh_rx_free(p->workers[i].mesh);
			free(p->workers[i].buf);
			free(p->workers[i].buf1);
			free(p->workers[i].mesh_buf);
		}
		free(p->workers);
	}
	rc_clf_free(p->rc);
	mesh_state_free(p->mesh);
	elrs_proto_free(p->proto);
	elrs_detect_free(p->det);
	pthread_mutex_destroy(&p->lock);
	pthread_cond_destroy(&p->ready);
	pthread_cond_destroy(&p->idle);
	pthread_mutex_destroy(&p->fix_lock);
	pthread_mutex_destroy(&p->gain_lock);
	free(p);
}

static void halt_workers(struct elrs_pipe *p, int workers, int join_detector)
{
	atomic_store(&p->stopping, 1);
	if (join_detector)
		pthread_join(p->detector, NULL);
	pthread_mutex_lock(&p->lock);
	p->head = p->tail;
	p->hi_head = p->hi_tail;
	p->sync_head = p->sync_tail;
	atomic_store_explicit(&p->hi_qlen, 0u, memory_order_relaxed);
	atomic_store_explicit(&p->lo_qlen, 0u, memory_order_relaxed);
	pthread_cond_broadcast(&p->ready);
	pthread_mutex_unlock(&p->lock);
	for (int i = 0; i < workers; i++)
		pthread_join(p->workers[i].thread, NULL);
	p->running = 0;
}

int elrs_pipe_start(struct elrs_pipe *p, uint64_t from_seq, uint64_t epoch_ns)
{
	if (!p || p->running)
		return -1;
	pthread_mutex_lock(&p->lock);
	p->head = p->tail = 0;
	p->hi_head = p->hi_tail = 0;
	p->sync_head = p->sync_tail = 0;
	p->sync_active = 0;
	atomic_store_explicit(&p->hi_qlen, 0u, memory_order_relaxed);
	atomic_store_explicit(&p->lo_qlen, 0u, memory_order_relaxed);
	p->flrc_missed_head = p->flrc_missed_tail = 0;
	p->flrc_sync_gen = elrs_proto_flrc_sync_gen(p->proto);
	p->busy = 0;
	pthread_mutex_unlock(&p->lock);
	memset(p->recent, 0, sizeof(p->recent));
	p->recent_idx = 0;
	p->sync_ch_burst_last[0] = -1;
	p->sync_ch_burst_last[1] = -1;
	pthread_mutex_lock(&p->fix_lock);
	memset(&p->clock, 0, sizeof(p->clock));
	p->have_utc = 0;
	pthread_mutex_unlock(&p->fix_lock);
	if (p->ever_started) {
		pthread_mutex_lock(&p->gain_lock);
		p->n_gains = p->n_gains_met = 0;
		p->less_db = 0.0f;
		memset(p->top, 0, sizeof(p->top));
		atomic_store(&p->gains_ahead, 0);
		pthread_mutex_unlock(&p->gain_lock);
		elrs_detect_reset(p->det);
	}
	p->ever_started = 1;
	atomic_store(&p->from_seq, from_seq);
	atomic_store(&p->drain_upto, 0);
	atomic_store(&p->epoch_ns, epoch_ns);
	atomic_store(&p->next_seq, from_seq);
	atomic_store(&p->stopping, 0);
	atomic_store(&p->detecting, 1);
	pthread_attr_t attr;

	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, THREAD_STACK_BYTES);
	for (int i = 0; i < p->cfg.workers; i++) {
		if (pthread_create(&p->workers[i].thread, &attr, worker_main, &p->workers[i])) {
			pthread_attr_destroy(&attr);
			halt_workers(p, i, 0);
			return -1;
		}
	}
	if (pthread_create(&p->detector, &attr, detector_main, p)) {
		pthread_attr_destroy(&attr);
		halt_workers(p, p->cfg.workers, 0);
		return -1;
	}
	pthread_attr_destroy(&attr);
	p->running = 1;
	return 0;
}

void elrs_pipe_stop(struct elrs_pipe *p)
{
	if (!p || !p->running)
		return;
	halt_workers(p, p->cfg.workers, 1);
}

void elrs_pipe_drain(struct elrs_pipe *p, uint64_t upto_seq)
{
	if (!p || !p->running)
		return;
	if (upto_seq > 0)
		atomic_store(&p->drain_upto, upto_seq);
	pthread_join(p->detector, NULL);
	pthread_mutex_lock(&p->lock);
	while (p->head != p->tail || p->hi_head != p->hi_tail || p->sync_head != p->sync_tail || p->busy > 0)
		pthread_cond_wait(&p->idle, &p->lock);
	atomic_store(&p->stopping, 1);
	pthread_cond_broadcast(&p->ready);
	pthread_mutex_unlock(&p->lock);
	for (int i = 0; i < p->cfg.workers; i++)
		pthread_join(p->workers[i].thread, NULL);
	rc_clf_flush(p->rc);
	p->running = 0;
}

void elrs_pipe_stats(struct elrs_pipe *p, struct elrs_pipe_stats *out)
{
	memset(out, 0, sizeof(*out));
	uint64_t next = atomic_load(&p->next_seq);
	uint64_t from = atomic_load(&p->from_seq);

	out->slices = next > from ? next - from : 0;
	out->slices_lost = atomic_load(&p->n_slices_gap);
	out->bursts = atomic_load(&p->n_bursts);
	out->bursts_shed = atomic_load(&p->n_bursts_shed);
	out->bursts_dropped = atomic_load(&p->n_bursts_dropped);
	out->bursts_lapped = atomic_load(&p->n_bursts_lapped);
	out->images = elrs_detect_images(p->det);
	out->lora_pkts = atomic_load(&p->n_lora_pkts);
	out->flrc_pkts = atomic_load(&p->n_flrc_pkts);
	out->tlm_windows = atomic_load(&p->n_tlm_windows);
	out->sync_scans = atomic_load(&p->n_sync_scans);
	out->ddc_fast = atomic_load(&p->n_ddc_fast);
	out->ddc_mrc = atomic_load(&p->n_ddc_mrc);
	out->dual_rx = p->view.dual_rx ? 1 : 0;
	out->converted = atomic_load(&p->n_converted);
	out->located = atomic_load(&p->n_located);
	out->clock_sets = atomic_load(&p->n_clock_sets);
	out->mode = atomic_load(&p->mode);
	out->proto_mode = atomic_load(&p->proto_mode);
	if (p->mesh) {
		struct mesh_stats mst = { 0 };

		mesh_state_stats(p->mesh, &mst, &out->mesh_nodes, &out->mesh_msgs);
		out->mesh_preset = (int)mesh_state_get_preset(p->mesh);
		out->mesh_packets = mst.packets;
		out->mesh_text_msgs = mst.text_msgs;
		out->mesh_positions = mst.positions;
		out->mesh_nodeinfos = mst.nodeinfos;
		out->mesh_telemetries = mst.telemetries;
	}
	elrs_proto_counts(p->proto, &out->packets, &out->links_locked, &out->tlm_frames,
			  &out->crsf_frames, &out->mavlink_frames, &out->active_links);
	out->rc_classified_links = p->rc ? rc_clf_active_count(p->rc) : 0;
	pthread_mutex_lock(&p->lock);
	out->hi_queued = (int)(p->hi_tail - p->hi_head);
	out->lo_queued = (int)((p->tail - p->head) + (p->sync_tail - p->sync_head));
	out->queued = out->hi_queued + out->lo_queued;
	pthread_mutex_unlock(&p->lock);

	const float full = 8192.0f * 8192.0f;
	for (int ch = 0; ch < ELRS_CHANNELS; ch++) {
		float f = elrs_detect_floor(p->det, ch);

		out->floor_dbfs[ch] = f > 0.0f ? 10.0f * log10f(f / full) : -120.0f;
	}
}

int elrs_pipe_take_peak(struct elrs_pipe *p)
{
	return elrs_detect_take_peak(p->det);
}

int elrs_pipe_take_clips(struct elrs_pipe *p)
{
	return elrs_detect_take_clips(p->det);
}

int elrs_pipe_take_hot(struct elrs_pipe *p)
{
	return elrs_detect_take_hot(p->det);
}

int elrs_pipe_look_rate_hz(struct elrs_pipe *p)
{
	return elrs_detect_look_rate_hz(p->det);
}

int elrs_pipe_fix(struct elrs_pipe *p, int64_t at, const struct gps_fix *fix)
{
	int set = 0;

	pthread_mutex_lock(&p->fix_lock);
	p->fixes[p->n_fixes++ % FIXES_CAP] = (struct elrs_located){ .at = at, .fix = *fix };
	if (fix->utc_ns) {
		uint64_t sns = stream_ns(p, at);
		uint64_t cur = atomic_load(&p->epoch_ns) + sns;
		int64_t off = (int64_t)(fix->utc_ns - cur);

		if (fix->utc_ns >= sns) {
			if (!p->have_utc) {
				p->have_utc = 1;
				atomic_store(&p->epoch_ns, fix->utc_ns - sns);
				atomic_fetch_add(&p->n_clock_sets, 1);
				set = 1;
			} else if (gps_clock_off(&p->clock, off)) {
				atomic_store(&p->epoch_ns, fix->utc_ns - sns);
				atomic_fetch_add(&p->n_clock_sets, 1);
				set = 1;
			}
		}
	}
	pthread_mutex_unlock(&p->fix_lock);
	return set;
}

int64_t elrs_pipe_newest(struct elrs_pipe *p)
{
	return (int64_t)elrs_ring_completed(&p->view) * elrs_ring_slice_samples(&p->view);
}

void elrs_pipe_gain(struct elrs_pipe *p, int64_t at, float less_db)
{
	pthread_mutex_lock(&p->gain_lock);
	p->gains[p->n_gains++ % ELRS_GAINS] = (struct elrs_gain_step){ .at = at, .less_db = less_db };
	atomic_fetch_add(&p->gains_ahead, 1);
	pthread_mutex_unlock(&p->gain_lock);
}

uint64_t elrs_pipe_time_ns(struct elrs_pipe *p, int64_t sample)
{
	return atomic_load(&p->epoch_ns) + stream_ns(p, sample);
}

void elrs_pipe_set_mode(struct elrs_pipe *p, int mode)
{
	atomic_store(&p->mode, mode ? ELRS_MODE_TLM : ELRS_MODE_ALL);
}

void elrs_pipe_set_filter(struct elrs_pipe *p, int filter_mhz)
{
	if (p && p->det)
		elrs_detect_set_filter(p->det, filter_mhz);
}

void elrs_pipe_set_proto_mode(struct elrs_pipe *p, int proto_mode)
{
	if (!p)
		return;
	if (proto_mode < ELRS_PROTO_ELRS || proto_mode > ELRS_PROTO_BOTH)
		return;
	atomic_store(&p->proto_mode, proto_mode);
	int div = p->view.dual_rx ? 2 : 1;

	if (proto_mode == ELRS_PROTO_MESHTASTIC)
		elrs_detect_set_burst_limits(p->det, MESH_MAX_LOOKS / div, MESH_QUIET_LOOKS / div);
	else if (proto_mode == ELRS_PROTO_BOTH)
		elrs_detect_set_burst_limits(p->det, MESH_MAX_LOOKS / div, 2);
	else
		elrs_detect_set_burst_limits(p->det, 600 / div, 2);
}

void elrs_pipe_set_mesh_preset(struct elrs_pipe *p, int preset)
{
	if (p && p->mesh)
		mesh_state_set_preset(p->mesh, (enum mesh_preset_id)preset);
}

int elrs_pipe_set_mesh_psk(struct elrs_pipe *p, const char *b64, int *key_bits_out)
{
	if (!p || !p->mesh)
		return -1;
	return mesh_state_set_psk_b64(p->mesh, b64, key_bits_out);
}

void elrs_pipe_clear_mesh_psk(struct elrs_pipe *p)
{
	if (p && p->mesh)
		mesh_state_clear_psk(p->mesh);
}

void elrs_pipe_clear_mesh(struct elrs_pipe *p)
{
	if (p && p->mesh)
		mesh_state_clear(p->mesh);
}

size_t elrs_pipe_mesh_json(struct elrs_pipe *p, char *dst, size_t cap)
{
	if (!p || !p->mesh)
		return 0;
	int pm = atomic_load(&p->proto_mode);
	const char *ms = pm == ELRS_PROTO_MESHTASTIC ? "meshtastic"
		       : pm == ELRS_PROTO_BOTH       ? "both"
						     : "elrs";

	return mesh_state_json(p->mesh, ms, dst, cap);
}

void elrs_pipe_set_priority(struct elrs_pipe *p, uint32_t uid45, int priority)
{
	elrs_proto_set_priority(p->proto, uid45, priority);
}

void elrs_pipe_clear_links(struct elrs_pipe *p)
{
	elrs_proto_clear(p->proto);
	pthread_mutex_lock(&p->lock);
	p->flrc_missed_head = p->flrc_missed_tail = 0;
	p->flrc_sync_gen = elrs_proto_flrc_sync_gen(p->proto);
	pthread_mutex_unlock(&p->lock);
	if (p->rc)
		rc_clf_clear(p->rc);
}

int elrs_pipe_links_json(struct elrs_pipe *p, char *dst, size_t cap)
{
	return elrs_proto_links_json(p->proto, dst, cap);
}

size_t elrs_pipe_rc_links_json(struct elrs_pipe *p, char *dst, size_t cap)
{
	if (!p || !p->rc)
		return rc_clf_json(NULL, dst, cap);
	return rc_clf_json(p->rc, dst, cap);
}
