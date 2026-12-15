// SPDX-License-Identifier: MIT
/* Multi-worker nRF24 / ESB / XN297 sniffer pipeline (esb.h).
 *
 * Detector thread reads raw 14-bit IQ slices from the MT7996 DMA ring, runs the
 * 126-channel FFT burst detector, and enqueues bursts. Worker threads pull bursts,
 * run the cascaded half-band DDC to exact 8.0 Msps, demodulate GFSK at the enabled
 * symbol rates (2 Mbps, 1 Mbps, 250 kbps), scan for ESB/legacy/XN297 packets,
 * deduplicate, fold into the per-device tracker, and emit PCAP + SSE JSON events.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "esb.h"
#include "rc_cc2500_ext.h"
#include "rc_spektrum.h"

#define BURST_QUEUE 512
#define Q_LO_LIVE_MAX 8
#define FOLLOW_PROBE_SLICE_MAX 7
#define SHORT_YIELD_MAX_S 0.00060	/* < 600 us short-burst yield window (covers 478 us 47B BLE ADV_IND) */
#define WORKER_MAX 8
#define THREAD_STACK_BYTES (1u << 20)
#define DDC_PAD_US 4.0
#define WORKER_MAX_OUT 65536	/* > 8.1 ms at 8 Msps */
#define WORKER_MAX_BITS 16384
#define DEDUP_SETS 128
#define DEDUP_WAYS 4
#define DEDUP_SLOTS (DEDUP_SETS * DEDUP_WAYS)
#define DEDUP_WINDOW_NS 100000ull
#define REORDER_MAX 2048
#define FIX_LOG 32
#define FULL_SCALE_PWR (8192.0 * 8192.0)

struct job {
	struct esb_burst b;
	float dc_i, dc_q;
	float dc1_i, dc1_q;
	uint8_t is_lo;			/* 1 = non-productive discovery/clutter burst */
};

struct dedup_entry {
	uint64_t t_ns;
	int channel;
	int rate_bps;
	int addr_len;
	int payload_len;
	uint8_t first_byte;
	enum esb_kind kind;
	uint16_t crc;
	uint8_t addr[ESB_ADDR_MAX];
};

struct reorder_item {
	int64_t sample;
	uint64_t t_ns;
	size_t pcap_len;
	uint8_t pcap_rec[ESB_CAP_RECORD_MAX];
	size_t json_len;
	char *json;			/* heap-allocated ONLY when SSE clients are attached (NULL otherwise) */
};

struct fix_entry {
	int64_t at;
	struct gps_fix fix;
};

struct gain_entry {
	int64_t at;
	float less_db;
};

struct worker {
	struct esb_pipe *p;
	pthread_t thread;
	int created;
	_Atomic int64_t inflight_first;
	struct esb_ddc *ddc;
	cf *iq;
	cf *iq2;
	float *freq;
	float *pwr;
	float *freq_lpf;
	float *pwr_lpf;
	uint8_t *bits;
	float *soft;
	uint8_t *scan_scratch;
	struct rc_gfsk_scratch *rc_sc;
};

struct esb_pipe {
	struct esb_pipe_cfg cfg;
	struct esb_ring_view view;
	esb_pcap_fn on_pcap;
	esb_event_fn on_event;
	void *cb_ctx;

	struct esb_detect *det;
	struct esb_tracker *trk;

	/* Runtime-toggleable flags (updated by /api/control). */
	atomic_int include_payload;
	atomic_int try_xn297;
	atomic_int try_legacy;
	atomic_int try_crc8;
	atomic_int try_rc_gfsk;
	atomic_int try_rc_dsss;
	atomic_int emit_events;

	/* Threads & two-tier priority queue (q_hi = productive ESB channels, q_lo = discovery/other). */
	pthread_mutex_t q_lock;
	pthread_cond_t q_cv;
	struct job q_hi[BURST_QUEUE];
	int q_hi_head, q_hi_tail, q_hi_count;
	int q_hi_ch_cnt[ESB_NCHAN];
	struct job q_lo[BURST_QUEUE];
	int q_lo_head, q_lo_tail, q_lo_count;
	_Atomic int q_depth;
	atomic_int quit;
	int draining, det_created, running;
	uint64_t start_seq;
	_Atomic uint64_t drain_upto;
	pthread_t det_thread;
	struct worker workers[WORKER_MAX];

	/* Deduplication 4-way set-associative cache (512 entries, O(1) under dedup_lock). */
	pthread_mutex_t dedup_lock;
	struct dedup_entry dedup[DEDUP_SETS][DEDUP_WAYS];
	uint8_t dedup_pos[DEDUP_SETS];

	/* Timestamp-ordered output buffer (serializes parallel workers before PCAP/SSE emit). */
	pthread_mutex_t out_lock;
	struct reorder_item *reorder;
	int reorder_n;
	_Atomic int reorder_count;
	uint64_t last_emit_ns;

	/* Clock / GPS / gain logs. */
	pthread_mutex_t meta_lock;
	uint64_t epoch_ns;
	int64_t epoch_sample;
	int clock_set;
	struct gps_clock clock;
	struct fix_entry fixes[FIX_LOG];
	int n_fixes;
	struct gain_entry gains[ESB_GAINS];
	int n_gains;
	int top_floor_ready;
	float top_floor[ESB_NCHAN];	/* per-channel noise floor power at top gain (less_db == 0) */
	struct aoa_cal aoa_cal;		/* dual-RX AoA per-band calibration profile */
	struct aoa_smoother aoa_last_sm;
	double aoa_last_freq_hz;

	/* Bounded-rate non-blocking SigWatch Unix event socket rate-limiter (under meta_lock). */
	struct {
		enum esb_rc_proto proto;
		uint32_t tx_id;
		uint64_t last_ms;
	} sw_rl[16];
	int sw_rl_next;
	uint64_t sw_win_ms;
	int sw_win_cnt;

	/* Counters. */
	_Atomic uint64_t slices, slices_lost;
	_Atomic uint64_t bursts, bursts_dropped, bursts_lapped;
	_Atomic uint64_t ddc_fast, ddc_mrc, ddc_batched, ddc_ortho, chase_repaired;
	_Atomic uint64_t packets, packets_confirmed, duplicates, rc_gfsk_packets, rc_dsss_packets;
	_Atomic uint64_t located, clock_sets;
	_Atomic int64_t newest_sample;
	_Atomic uint64_t ch_bursts[ESB_NCHAN];
	_Atomic uint64_t ch_dropped[ESB_NCHAN];
	_Atomic uint64_t ch_packets[ESB_NCHAN];
	_Atomic uint32_t ch_win_bursts[ESB_NCHAN];
	_Atomic uint32_t ch_win_pkts[ESB_NCHAN];
	_Atomic uint32_t ch_short_bursts[ESB_NCHAN];
	_Atomic uint32_t ch_short_pkts[ESB_NCHAN];
	uint32_t ch_short_seen[ESB_NCHAN];	/* detector-thread only (on_burst) */
	_Atomic int64_t ch_last_pkt[ESB_NCHAN];
	_Atomic int64_t ch_last_2m[ESB_NCHAN];
	_Atomic int64_t ch_last_slow[ESB_NCHAN];

	/* Adaptive hop-follow state (updated in detector_main). */
	atomic_int tracking;
	atomic_int tracked_channels;
	int64_t follow_next_scan;
	int64_t follow_scan_until;
	int64_t follow_last_chase;
	int follow_in_chase;
	uint64_t follow_lo, follow_hi;
	int follow_probe_cursor;
	uint32_t follow_probe_sweep;
	int64_t follow_probe_until;
	uint64_t follow_probe_lo, follow_probe_hi;
	int64_t follow_chased_pkt[ESB_NCHAN];

	/* On-demand weak-signal target focus / lock mode. */
	int target_focus_active;
	char target_focus_addr[12];
	uint8_t target_focus_prefix[ESB_ADDR_MAX];
	int target_focus_prefix_len;
	uint64_t target_extra_lo, target_extra_hi;
	atomic_int target_lock_on;
	_Atomic uint64_t target_ch_lo, target_ch_hi;
	_Atomic uint64_t target_pfx_val;
	atomic_int target_pfx_len;
	_Atomic int64_t target_last_pkt;
	_Atomic int64_t target_scan_until;
	_Atomic int64_t target_last_scan;
	_Atomic float target_snr_lin;
	int64_t target_probe_next;
	int64_t target_probe_until;
	uint64_t target_probe_lo, target_probe_hi;
	int target_boost_on;
};

static inline int is_target_locked_ch(const struct esb_pipe *p, int ch)
{
	if (ch < 0 || ch >= ESB_NCHAN)
		return 0;
	if (!atomic_load_explicit(&p->target_lock_on, memory_order_relaxed))
		return 0;
	uint64_t mask = ch < 64
				? atomic_load_explicit(&p->target_ch_lo, memory_order_relaxed)
				: atomic_load_explicit(&p->target_ch_hi, memory_order_relaxed);
	return (int)((mask >> (ch < 64 ? ch : ch - 64)) & 1ull);
}

static inline uint64_t pack_addr_prefix(const uint8_t *addr, int len)
{
	uint64_t v = 0;

	for (int i = 0; i < len && i < ESB_ADDR_MAX; i++)
		v = (v << 8) | (uint64_t)addr[i];
	return v;
}

static void intersect_cfg_chan_mask(const struct esb_pipe *p, uint64_t *lo, uint64_t *hi)
{
	int any = 0;

	for (int i = 0; i < 16; i++)
		if (p->cfg.chan_mask[i]) {
			any = 1;
			break;
		}
	if (!any)
		return;
	uint64_t mlo = 0, mhi = 0;

	for (int c = 0; c < ESB_NCHAN; c++) {
		if ((p->cfg.chan_mask[c >> 3] >> (c & 7)) & 1u) {
			if (c < 64)
				mlo |= 1ull << c;
			else
				mhi |= 1ull << (c - 64);
		}
	}
	*lo &= mlo;
	*hi &= mhi;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static double pwr_to_dbfs(double pwr)
{
	if (pwr <= 1e-12)
		return -120.0;
	return 10.0 * log10(pwr / FULL_SCALE_PWR);
}

static float gain_at_locked(const struct esb_pipe *p, int64_t sample)
{
	float less = 0.0f;

	for (int i = 0; i < p->n_gains; i++) {
		if (p->gains[i].at <= sample)
			less = p->gains[i].less_db;
	}
	return less;
}

static int fix_at_locked(const struct esb_pipe *p, int64_t sample, struct gps_fix *out)
{
	const int64_t max_age = (int64_t)llround(ESB_FIX_KEEPS_S * p->cfg.fs);
	int best = -1;

	for (int i = 0; i < p->n_fixes; i++) {
		if (p->fixes[i].at <= sample && sample - p->fixes[i].at <= max_age)
			best = i;
	}
	if (best < 0)
		return 0;
	*out = p->fixes[best].fix;
	return 1;
}

uint64_t esb_pipe_time_ns(struct esb_pipe *p, int64_t sample)
{
	pthread_mutex_lock(&p->meta_lock);
	uint64_t epoch = p->epoch_ns;
	int64_t base = p->epoch_sample;
	pthread_mutex_unlock(&p->meta_lock);

	double dt_s = (double)(sample - base) / p->cfg.fs;
	int64_t delta_ns = (int64_t)llround(dt_s * 1e9);

	if (delta_ns < 0 && (uint64_t)(-delta_ns) > epoch)
		return 0ull;
	return epoch + (uint64_t)delta_ns;
}

static int is_duplicate(struct esb_pipe *p, const struct esb_packet *pkt, const struct esb_rx_meta *m)
{
	int dup = 0;
	uint8_t fb = pkt->payload_len > 0 ? pkt->payload[0] : 0;
	unsigned int set = ((unsigned int)pkt->crc ^ ((unsigned int)m->channel << 5) ^ (unsigned int)fb) &
			   (DEDUP_SETS - 1u);

	pthread_mutex_lock(&p->dedup_lock);
	for (int w = 0; w < DEDUP_WAYS; w++) {
		const struct dedup_entry *e = &p->dedup[set][w];

		if (!e->addr_len)
			continue;
		uint64_t dt = m->t_ns >= e->t_ns ? m->t_ns - e->t_ns : e->t_ns - m->t_ns;

		if (dt <= DEDUP_WINDOW_NS && e->channel == m->channel && e->rate_bps == m->rate_bps &&
		    e->kind == pkt->kind && e->addr_len == pkt->addr_len &&
		    e->payload_len == pkt->payload_len && e->first_byte == fb && e->crc == pkt->crc &&
		    memcmp(e->addr, pkt->addr, (size_t)pkt->addr_len) == 0) {
			dup = 1;
			break;
		}
	}
	if (!dup) {
		uint8_t slot = p->dedup_pos[set];
		struct dedup_entry *e = &p->dedup[set][slot];

		p->dedup_pos[set] = (uint8_t)((slot + 1u) & (DEDUP_WAYS - 1u));
		e->t_ns = m->t_ns;
		e->channel = m->channel;
		e->rate_bps = m->rate_bps;
		e->addr_len = pkt->addr_len;
		e->payload_len = pkt->payload_len;
		e->first_byte = fb;
		e->kind = pkt->kind;
		e->crc = pkt->crc;
		memcpy(e->addr, pkt->addr, (size_t)pkt->addr_len);
	}
	pthread_mutex_unlock(&p->dedup_lock);
	return dup;
}

static int64_t reorder_watermark(struct esb_pipe *p)
{
	double max_us = p->cfg.max_burst_us > 0.0 ? p->cfg.max_burst_us : 3800.0;
	int64_t newest = atomic_load_explicit(&p->newest_sample, memory_order_relaxed);
	int64_t open_margin = (int64_t)llround((max_us + 1500.0) * 1e-6 * p->cfg.fs);
	int64_t wm = newest > open_margin ? newest - open_margin : 0;

	/* O(1) queue bound: both queues are enqueued in non-decreasing b.last order,
	 * so any queued burst starts no earlier than head.b.first - open_margin. */
	pthread_mutex_lock(&p->q_lock);
	if (p->q_hi_count > 0) {
		int64_t qf = p->q_hi[p->q_hi_head].b.first;
		int64_t qbound = qf > open_margin ? qf - open_margin : 0;

		if (qbound < wm)
			wm = qbound;
	}
	if (p->q_lo_count > 0) {
		int64_t qf = p->q_lo[p->q_lo_head].b.first;
		int64_t qbound = qf > open_margin ? qf - open_margin : 0;

		if (qbound < wm)
			wm = qbound;
	}
	pthread_mutex_unlock(&p->q_lock);

	for (int i = 0; i < p->cfg.workers; i++) {
		int64_t f = atomic_load_explicit(&p->workers[i].inflight_first, memory_order_acquire);

		if (f < wm)
			wm = f;
	}
	return wm;
}

static inline int reorder_less(const struct reorder_item *a, const struct reorder_item *b)
{
	return a->t_ns < b->t_ns || (a->t_ns == b->t_ns && a->sample < b->sample);
}

static void reorder_push_locked(struct esb_pipe *p, const struct reorder_item *it)
{
	int i = p->reorder_n++;

	while (i > 0) {
		int parent = (i - 1) >> 1;

		if (!reorder_less(it, &p->reorder[parent]))
			break;
		p->reorder[i] = p->reorder[parent];
		i = parent;
	}
	p->reorder[i] = *it;
}

static struct reorder_item reorder_pop_locked(struct esb_pipe *p)
{
	struct reorder_item top = p->reorder[0];
	struct reorder_item last = p->reorder[--p->reorder_n];

	if (p->reorder_n > 0) {
		int i = 0, n = p->reorder_n;

		for (;;) {
			int l = 2 * i + 1, r = l + 1, sm = i;

			if (l < n && reorder_less(&p->reorder[l], &last))
				sm = l;
			if (r < n && reorder_less(&p->reorder[r], sm == i ? &last : &p->reorder[sm]))
				sm = r;
			if (sm == i)
				break;
			p->reorder[i] = p->reorder[sm];
			i = sm;
		}
		p->reorder[i] = last;
	}
	return top;
}

static void emit_reorder_item(struct esb_pipe *p, struct reorder_item *it)
{
	if (p->on_pcap && it->pcap_len > 0)
		p->on_pcap(p->cb_ctx, it->pcap_rec, it->pcap_len);
	if (p->on_event && it->json && it->json_len > 0)
		p->on_event(p->cb_ctx, it->json, it->json_len);
	free(it->json);
	it->json = NULL;
}

static void flush_reorder(struct esb_pipe *p, int force)
{
	int64_t wm = force ? INT64_MAX : reorder_watermark(p);

	pthread_mutex_lock(&p->out_lock);
	int popped = 0;

	while (p->reorder_n > 0 && (force || p->reorder[0].sample <= wm)) {
		struct reorder_item it = reorder_pop_locked(p);

		if (it.t_ns > p->last_emit_ns)
			p->last_emit_ns = it.t_ns;
		emit_reorder_item(p, &it);
		popped = 1;
	}
	if (popped)
		atomic_store_explicit(&p->reorder_count, p->reorder_n, memory_order_relaxed);
	pthread_mutex_unlock(&p->out_lock);
}

static void enqueue_reorder(struct esb_pipe *p, const struct reorder_item *it)
{
	pthread_mutex_lock(&p->out_lock);
	if (p->reorder_n >= REORDER_MAX) {
		struct reorder_item overflow = reorder_pop_locked(p);

		if (overflow.t_ns > p->last_emit_ns)
			p->last_emit_ns = overflow.t_ns;
		emit_reorder_item(p, &overflow);
	}
	reorder_push_locked(p, it);
	atomic_store_explicit(&p->reorder_count, p->reorder_n, memory_order_relaxed);
	pthread_mutex_unlock(&p->out_lock);
}

struct scan_ctx {
	struct esb_pipe *p;
	const struct esb_burst *b;
	const float *pwr;
	int nf;
	int slice_off;
	int64_t out_start;
	int rate_bps;
	int sps;
	double cfo_hz;
	float sig_pwr;
	float rssi_dbfs;
	float noise_dbfs;
	int hits;
	int strong_hits;
};

static void on_packet_found(void *vctx, const struct esb_packet *pkt_in)
{
	struct scan_ctx *sc = vctx;
	struct esb_pipe *p = sc->p;
	struct esb_packet resolved;
	const struct esb_packet *pkt = pkt_in;
	struct esb_rx_meta meta;

	if (pkt_in->kind == ESB_EXT9 && pkt_in->ambig_leg32 && pkt_in->payload_len == ESB_PAYLOAD_MAX &&
	    esb_track_prefers_legacy(p->trk, pkt_in->addr, pkt_in->addr_len, sc->rate_bps)) {
		resolved = *pkt_in;
		resolved.kind = ESB_LEGACY;
		resolved.ambig_leg32 = 0;
		resolved.crc = (uint16_t)(((uint16_t)(pkt_in->payload[31] & 1u) << 15) | (pkt_in->crc >> 1));
		resolved.payload[0] = (uint8_t)(0x80u | (pkt_in->payload[0] >> 1));
		for (int k = 1; k < ESB_PAYLOAD_MAX; k++)
			resolved.payload[k] = (uint8_t)((pkt_in->payload[k - 1] << 7) | (pkt_in->payload[k] >> 1));
		pkt = &resolved;
	}

	memset(&meta, 0, sizeof(meta));
	double sample_off = (double)pkt->bit_offset * (double)sc->sps * (p->cfg.fs / ESB_CHAN_FS_HZ);
	int64_t pkt_sample = sc->out_start + (int64_t)llround(sample_off);

	meta.t_ns = esb_pipe_time_ns(p, pkt_sample);
	meta.channel = sc->b->channel;
	meta.rate_bps = sc->rate_bps;

	/* Measure per-packet local signal power so a weak camera packet sharing a burst with
	 * a strong nearby monitor packet reports its own true RSSI. */
	float pkt_pwr = sc->sig_pwr;

	if (sc->pwr && sc->nf > 0) {
		int p_s0 = sc->slice_off + pkt->bit_offset * sc->sps;
		int p_bits = (pkt->addr_len + pkt->payload_len + pkt->crc_len) * 8;
		int p_s1 = p_s0 + p_bits * sc->sps;

		if (p_s0 < 0)
			p_s0 = 0;
		if (p_s1 > sc->nf)
			p_s1 = sc->nf;
		if (p_s1 > p_s0 + 8) {
			double sum = 0.0;

			for (int k = p_s0; k < p_s1; k++)
				sum += (double)sc->pwr[k];
			pkt_pwr = (float)(sum / (double)(p_s1 - p_s0));
		}
	}
	meta.rssi_dbfs = (float)pwr_to_dbfs((double)pkt_pwr);
	meta.noise_dbfs = sc->noise_dbfs;
	meta.cfo_hz = (float)sc->cfo_hz;

	pthread_mutex_lock(&p->meta_lock);
	float less_db = gain_at_locked(p, pkt_sample);
	int ch = sc->b->channel;
	if (less_db == 0.0f && ch >= 0 && ch < ESB_NCHAN && sc->b->floor > 0.0f)
		p->top_floor[ch] = sc->b->floor;
	float top_floor = (ch >= 0 && ch < ESB_NCHAN) ? p->top_floor[ch] : 0.0f;
	meta.has_fix = fix_at_locked(p, pkt_sample, &meta.fix);
	struct aoa_cal cal_snap = p->aoa_cal;
	pthread_mutex_unlock(&p->meta_lock);

	if (sc->b->has_aoa) {
		struct aoa_xcorr xc;
		struct aoa_estimate est;
		double f_hz = esb_channel_hz(meta.channel);

		aoa_xcorr_reset(&xc);
		aoa_xcorr_add_accum(&xc, sc->b->aoa_r10_re, sc->b->aoa_r10_im,
				    sc->b->aoa_e0, sc->b->aoa_e1, 1);
		if (aoa_estimate_xcorr(&xc, &cal_snap, AOA_BAND_2G4, f_hz, &est) == 0 && est.valid) {
			meta.has_aoa = 1;
			meta.aoa_raw_phase_rad = est.raw_phase_rad;
			meta.aoa_phase_deg = est.cal_phase_deg;
			meta.aoa_bearing_deg = est.bearing_deg;
			meta.aoa_mirror_deg = est.mirror_deg;
			meta.aoa_coherence = est.coherence;
			meta.aoa_mirror_ambiguous = est.mirror_ambiguous;
		}
	}

	if (less_db != ESB_GAIN_UNKNOWN) {
		if (p->cfg.have_cal) {
			meta.have_dbm = 1;
			meta.rssi_dbm = meta.rssi_dbfs + p->cfg.cal_db + less_db;
			meta.noise_dbm = meta.noise_dbfs + p->cfg.cal_db + less_db;
		} else if (p->cfg.have_noise && sc->b->floor > 0.0f) {
			float own = sc->b->floor;

			if (less_db > 0.0f && top_floor > 0.0f)
				own = fminf(own, top_floor * powf(10.0f, -less_db / 10.0f));
			meta.have_dbm = 1;
			meta.rssi_dbm = p->cfg.noise_dbm + 10.0f * log10f(pkt_pwr / (own + 1e-20f) + 1e-20f);
			meta.noise_dbm = p->cfg.noise_dbm + 10.0f * log10f(sc->b->floor / (own + 1e-20f) + 1e-20f);
		}
	}

	if (is_duplicate(p, pkt, &meta)) {
		atomic_fetch_add(&p->duplicates, 1);
		return;
	}

	int conf_state = esb_track_add(p->trk, pkt, &meta);

	if (conf_state < 0)
		return;		/* Preamble-shifted shadow of an active confirmed device on this channel. */
	if (meta.has_aoa && (conf_state > 0 || meta.aoa_coherence >= 0.25f)) {
		pthread_mutex_lock(&p->meta_lock);
		aoa_smoother_update(&p->aoa_last_sm, meta.aoa_raw_phase_rad, meta.aoa_coherence);
		p->aoa_last_freq_hz = esb_channel_hz(meta.channel);
		pthread_mutex_unlock(&p->meta_lock);
	}

	sc->hits++;
	if (pkt->crc_len == 2 && (pkt->kind != ESB_LEGACY || pkt->addr_len == ESB_ADDR_MAX))
		sc->strong_hits++;
	atomic_fetch_add(&p->packets, 1);
	if (sc->b->channel >= 0 && sc->b->channel < ESB_NCHAN)
		atomic_fetch_add_explicit(&p->ch_packets[sc->b->channel], 1, memory_order_relaxed);
	if (meta.has_fix)
		atomic_fetch_add(&p->located, 1);

	if (conf_state > 0) {
		atomic_fetch_add(&p->packets_confirmed, 1);
		/* Only promote a channel to the high-priority queue (and hop-follow set) on
		 * confirmed CRC-16 packets within +-550 kHz CFO so stray BLE/Wi-Fi hits AND
		 * +-1 MHz adjacent-channel CFO shoulders (e.g. ch 94 bleeding into ch 95 at -800 kHz)
		 * never pollute follow_set or steal worker capacity from true channels. */
		if (sc->b->channel >= 0 && sc->b->channel < ESB_NCHAN && pkt->crc_len == 2 &&
		    fabs(sc->cfo_hz) <= 550000.0) {
			int c = sc->b->channel;
			uint32_t prev_wp = atomic_fetch_add_explicit(&p->ch_win_pkts[c], 1, memory_order_relaxed);
			uint32_t cur_wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);

			/* Instant FHSS hop wake-up: if a previously dead/quiet channel decodes a
			 * confirmed CRC-16 packet, reset stale zero-packet history so the channel
			 * promotes immediately into q_hi instead of staying trapped in dead_ch. */
			if ((prev_wp + 1u) * 20u < cur_wb) {
				atomic_store_explicit(&p->ch_win_bursts[c], 1, memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_pkts[c], 2, memory_order_relaxed);
			}
			if ((double)(sc->b->last - sc->b->first) < SHORT_YIELD_MAX_S * p->cfg.fs) {
				uint32_t prev_sp = atomic_fetch_add_explicit(&p->ch_short_pkts[c], 1,
									     memory_order_relaxed);
				uint32_t cur_sb = atomic_load_explicit(&p->ch_short_bursts[c],
								       memory_order_relaxed);

				/* Instant HID/short-TX wake-up if a BLE-throttled channel decodes a short pkt. */
				if (cur_sb >= 32 && (prev_sp + 1u) * 20u < cur_sb) {
					atomic_store_explicit(&p->ch_short_bursts[c], 16, memory_order_relaxed);
					atomic_store_explicit(&p->ch_short_pkts[c], 2, memory_order_relaxed);
				}
			}
			atomic_store_explicit(&p->ch_last_pkt[c], pkt_sample, memory_order_relaxed);
			if (sc->rate_bps >= 1500000)
				atomic_store_explicit(&p->ch_last_2m[c], pkt_sample, memory_order_relaxed);
			else
				atomic_store_explicit(&p->ch_last_slow[c], pkt_sample, memory_order_relaxed);
			if (atomic_load_explicit(&p->target_lock_on, memory_order_relaxed)) {
				int plen = atomic_load_explicit(&p->target_pfx_len, memory_order_relaxed);
				int is_tgt = 0;

				if (plen > 0) {
					if (pkt->addr_len >= plen &&
					    pack_addr_prefix(pkt->addr, plen) ==
						    atomic_load_explicit(&p->target_pfx_val, memory_order_relaxed))
						is_tgt = 1;
				} else if (is_target_locked_ch(p, c)) {
					is_tgt = 1;
				}
				if (is_tgt) {
					atomic_store_explicit(&p->target_last_pkt, pkt_sample, memory_order_relaxed);
					if (sc->b->floor > 0.0f && pkt_pwr > 0.0f) {
						float inst = pkt_pwr / sc->b->floor;
						float prev = atomic_load_explicit(&p->target_snr_lin,
										  memory_order_relaxed);
						float next = prev > 0.0f ? (0.75f * prev + 0.25f * inst) : inst;

						atomic_store_explicit(&p->target_snr_lin, next, memory_order_relaxed);
					}
				}
			}
		}
	}

	int inc_pay = atomic_load(&p->include_payload);
	int want_ev = p->on_event && atomic_load_explicit(&p->emit_events, memory_order_relaxed);

	if (p->on_pcap || want_ev) {
		struct reorder_item it;

		it.sample = pkt_sample;
		it.t_ns = meta.t_ns;
		it.pcap_len = p->on_pcap ? esb_cap_record(it.pcap_rec, pkt, &meta, inc_pay) : 0;
		it.json = NULL;
		it.json_len = 0;
		if (want_ev) {
			char jtmp[1536];
			int jlen = esb_packet_json(pkt, &meta, conf_state > 0, inc_pay, jtmp, sizeof(jtmp));

			if (jlen > 0) {
				it.json = malloc((size_t)jlen + 1u);
				if (it.json) {
					memcpy(it.json, jtmp, (size_t)jlen + 1u);
					it.json_len = (size_t)jlen;
				}
			}
		}
		enqueue_reorder(p, &it);
	}
}

struct rc_gfsk_ctx {
	struct esb_pipe *p;
	const struct esb_burst *b;
	const float *pwr;
	int nf;
	int64_t out_start;
	float sig_pwr;
	float noise_dbfs;
	int hits;
};

static enum esb_kind rc_proto_to_kind(enum esb_rc_proto proto)
{
	switch (proto) {
	case ESB_RC_FLYSKY_AFHDS2A: return ESB_FLYSKY_AFHDS2A;
	case ESB_RC_FRSKY_D8:       return ESB_FRSKY_D8;
	case ESB_RC_FRSKY_D16:      return ESB_FRSKY_D16;
	case ESB_RC_DSM2:           return ESB_DSM2;
	case ESB_RC_DSMX:           return ESB_DSMX;
	case ESB_RC_HOTT:           return ESB_HOTT;
	case ESB_RC_SFHSS:          return ESB_SFHSS;
	case ESB_RC_TFHSS:          return ESB_TFHSS;
	case ESB_RC_JETI_EX:        return ESB_JETI_EX;
	default:                    return ESB_ENHANCED;
	}
}

static uint64_t mono_ms_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* Non-blocking, bounded-rate normalized RC-link-detected event emitter to /tmp/w1700k-events.sock.
 * Strictly invoked ONLY after conf_state >= 1 (>= 2 CRC-verified frames with matching tx_id). */
static void emit_sigwatch_rc_event(struct esb_pipe *p, const struct esb_rc_frame *rcf,
				   const struct esb_rx_meta *meta)
{
	const char *sock_path = p->cfg.events_sock_path;

	if (!sock_path || !*sock_path || !rcf || rcf->proto == ESB_RC_NONE)
		return;

	uint64_t now = mono_ms_now();
	int allow = 0;

	pthread_mutex_lock(&p->meta_lock);
	if (now < p->sw_win_ms || now - p->sw_win_ms >= 1000ull) {
		p->sw_win_ms = now;
		p->sw_win_cnt = 0;
	}
	if (p->sw_win_cnt < 10) {
		int idx = -1;

		for (int i = 0; i < 16; i++) {
			if (p->sw_rl[i].proto == rcf->proto && p->sw_rl[i].tx_id == rcf->tx_id) {
				idx = i;
				break;
			}
		}
		if (idx >= 0) {
			if (now >= p->sw_rl[idx].last_ms && now - p->sw_rl[idx].last_ms >= 1000ull) {
				p->sw_rl[idx].last_ms = now;
				p->sw_win_cnt++;
				allow = 1;
			}
		} else {
			int slot = p->sw_rl_next & 15;

			p->sw_rl_next = (p->sw_rl_next + 1) & 15;
			p->sw_rl[slot].proto = rcf->proto;
			p->sw_rl[slot].tx_id = rcf->tx_id;
			p->sw_rl[slot].last_ms = now;
			p->sw_win_cnt++;
			allow = 1;
		}
	}
	pthread_mutex_unlock(&p->meta_lock);

	if (!allow)
		return;

	char buf[512];
	struct esb_sb sb;

	esb_sb_init(&sb, buf, sizeof(buf));
	esb_sb_puts(&sb, "{\"source\":\"esb\",\"event\":\"rc_link\",\"proto\":");
	esb_sb_put_json_str(&sb, esb_rc_proto_slug(rcf->proto));
	esb_sb_puts(&sb, ",\"protocol\":");
	esb_sb_put_json_str(&sb, esb_rc_proto_name(rcf->proto));
	if (rcf->has_tx_id) {
		int w = rcf->tx_id_bytes >= 2 && rcf->tx_id_bytes <= 4 ? (int)rcf->tx_id_bytes * 2 : 8;

		esb_sb_printf(&sb, ",\"tx_id\":\"0x%0*x\"", w, (unsigned)rcf->tx_id);
	}
	esb_sb_printf(&sb, ",\"channel\":%d,\"freq_mhz\":%d,\"num_channels\":%u,\"confirmed\":true,\"t_ns\":%llu",
		      meta->channel, 2400 + meta->channel, (unsigned)rcf->num_channels,
		      (unsigned long long)meta->t_ns);
	if (meta->have_dbm)
		esb_sb_printf(&sb, ",\"rssi_dbm\":%.1f", isfinite(meta->rssi_dbm) ? (double)meta->rssi_dbm : 0.0);
	else
		esb_sb_printf(&sb, ",\"rssi_dbfs\":%.1f", isfinite(meta->rssi_dbfs) ? (double)meta->rssi_dbfs : 0.0);
	if (rcf->has_lqi)
		esb_sb_printf(&sb, ",\"lq\":%u", (unsigned)rcf->rx_lqi);
	if (meta->has_aoa)
		esb_sb_printf(&sb, ",\"aoa_deg\":%.1f", isfinite(meta->aoa_bearing_deg) ? (double)meta->aoa_bearing_deg : 0.0);
	esb_sb_puts(&sb, "}\n");
	if (sb.truncated)
		return;

	struct sockaddr_un sun;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlen(sock_path) >= sizeof(sun.sun_path))
		return;
	memcpy(sun.sun_path, sock_path, strlen(sock_path) + 1u);

	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return;
	ssize_t wr = sendto(fd, sb.buf, sb.len, MSG_DONTWAIT | MSG_NOSIGNAL,
			    (const struct sockaddr *)&sun, sizeof(sun));
	int err = wr < 0 ? errno : 0;

	close(fd);
	if (wr < 0 && err == EPROTOTYPE) {
		/* Peer is a SOCK_STREAM listener: attempt non-blocking connect+send. */
		fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd >= 0) {
			if (connect(fd, (const struct sockaddr *)&sun, sizeof(sun)) == 0)
				(void)send(fd, sb.buf, sb.len, MSG_DONTWAIT | MSG_NOSIGNAL);
			close(fd);
		}
	}
}

static void on_rc_gfsk_found(void *vctx, const struct rc_gfsk_hit *hit)
{
	struct rc_gfsk_ctx *rcx = vctx;
	struct esb_pipe *p = rcx->p;
	struct esb_packet pkt;
	struct esb_rx_meta meta;
	struct esb_rc_frame rc_snap;

	memset(&pkt, 0, sizeof(pkt));
	pkt.kind = rc_proto_to_kind(hit->proto);
	pkt.addr_len = hit->addr_len <= ESB_ADDR_MAX ? hit->addr_len : ESB_ADDR_MAX;
	if (pkt.addr_len > 0)
		memcpy(pkt.addr, hit->addr, (size_t)pkt.addr_len);
	pkt.payload_len = hit->raw_len <= ESB_PAYLOAD_MAX ? hit->raw_len : ESB_PAYLOAD_MAX;
	if (pkt.payload_len > 0)
		memcpy(pkt.payload, hit->raw, (size_t)pkt.payload_len);
	pkt.crc_len = 2;
	pkt.crc = hit->crc;

	memset(&meta, 0, sizeof(meta));
	double sample_off = (double)hit->sample_offset * (p->cfg.fs / ESB_CHAN_FS_HZ);
	int64_t pkt_sample = rcx->out_start + (int64_t)llround(sample_off);

	meta.t_ns = esb_pipe_time_ns(p, pkt_sample);
	meta.channel = rcx->b->channel;
	meta.rate_bps = hit->rate_bps;

	float pkt_pwr = rcx->sig_pwr;

	if (rcx->pwr && rcx->nf > 0) {
		int p_s0 = hit->sample_offset;
		int dur_s = (hit->rate_bps >= 400000) ? (44 * 8 * 16) : (18 * 8 * 80);
		int p_s1 = p_s0 + dur_s;

		if (p_s0 < 0)
			p_s0 = 0;
		if (p_s1 > rcx->nf)
			p_s1 = rcx->nf;
		if (p_s1 > p_s0 + 16) {
			double sum = 0.0;

			for (int k = p_s0; k < p_s1; k += 4)
				sum += (double)rcx->pwr[k];
			pkt_pwr = (float)(sum / (double)((p_s1 - p_s0 + 3) / 4));
		}
	}
	meta.rssi_dbfs = (float)pwr_to_dbfs((double)pkt_pwr);
	meta.noise_dbfs = rcx->noise_dbfs;
	meta.cfo_hz = (float)hit->cfo_hz;

	pthread_mutex_lock(&p->meta_lock);
	float less_db = gain_at_locked(p, pkt_sample);
	int ch = rcx->b->channel;
	if (less_db == 0.0f && ch >= 0 && ch < ESB_NCHAN && rcx->b->floor > 0.0f)
		p->top_floor[ch] = rcx->b->floor;
	float top_floor = (ch >= 0 && ch < ESB_NCHAN) ? p->top_floor[ch] : 0.0f;
	meta.has_fix = fix_at_locked(p, pkt_sample, &meta.fix);
	struct aoa_cal cal_snap = p->aoa_cal;
	pthread_mutex_unlock(&p->meta_lock);

	if (rcx->b->has_aoa) {
		struct aoa_xcorr xc;
		struct aoa_estimate est;
		double f_hz = esb_channel_hz(meta.channel);

		aoa_xcorr_reset(&xc);
		aoa_xcorr_add_accum(&xc, rcx->b->aoa_r10_re, rcx->b->aoa_r10_im,
				    rcx->b->aoa_e0, rcx->b->aoa_e1, 1);
		if (aoa_estimate_xcorr(&xc, &cal_snap, AOA_BAND_2G4, f_hz, &est) == 0 && est.valid) {
			meta.has_aoa = 1;
			meta.aoa_raw_phase_rad = est.raw_phase_rad;
			meta.aoa_phase_deg = est.cal_phase_deg;
			meta.aoa_bearing_deg = est.bearing_deg;
			meta.aoa_mirror_deg = est.mirror_deg;
			meta.aoa_coherence = est.coherence;
			meta.aoa_mirror_ambiguous = est.mirror_ambiguous;
		}
	}

	if (less_db != ESB_GAIN_UNKNOWN) {
		if (p->cfg.have_cal) {
			meta.have_dbm = 1;
			meta.rssi_dbm = meta.rssi_dbfs + p->cfg.cal_db + less_db;
			meta.noise_dbm = meta.noise_dbfs + p->cfg.cal_db + less_db;
		} else if (p->cfg.have_noise && rcx->b->floor > 0.0f) {
			float own = rcx->b->floor;

			if (less_db > 0.0f && top_floor > 0.0f)
				own = fminf(own, top_floor * powf(10.0f, -less_db / 10.0f));
			meta.have_dbm = 1;
			meta.rssi_dbm = p->cfg.noise_dbm + 10.0f * log10f(pkt_pwr / (own + 1e-20f) + 1e-20f);
			meta.noise_dbm = p->cfg.noise_dbm + 10.0f * log10f(rcx->b->floor / (own + 1e-20f) + 1e-20f);
		}
	}

	if (is_duplicate(p, &pkt, &meta)) {
		atomic_fetch_add(&p->duplicates, 1);
		return;
	}

	rc_snap = hit->rc;
	int conf_state = esb_track_add_rc(p->trk, &pkt, &meta, &hit->rc, &rc_snap);

	if (conf_state < 0)
		return;
	if (meta.has_aoa && (conf_state > 0 || meta.aoa_coherence >= 0.25f)) {
		pthread_mutex_lock(&p->meta_lock);
		aoa_smoother_update(&p->aoa_last_sm, meta.aoa_raw_phase_rad, meta.aoa_coherence);
		p->aoa_last_freq_hz = esb_channel_hz(meta.channel);
		pthread_mutex_unlock(&p->meta_lock);
	}

	rcx->hits++;
	atomic_fetch_add(&p->packets, 1);
	if (hit->proto == ESB_RC_DSM2 || hit->proto == ESB_RC_DSMX)
		atomic_fetch_add(&p->rc_dsss_packets, 1);
	else
		atomic_fetch_add(&p->rc_gfsk_packets, 1);
	if (rcx->b->channel >= 0 && rcx->b->channel < ESB_NCHAN)
		atomic_fetch_add_explicit(&p->ch_packets[rcx->b->channel], 1, memory_order_relaxed);
	if (meta.has_fix)
		atomic_fetch_add(&p->located, 1);

	if (conf_state > 0) {
		atomic_fetch_add(&p->packets_confirmed, 1);
		emit_sigwatch_rc_event(p, &rc_snap, &meta);
		if (rcx->b->channel >= 0 && rcx->b->channel < ESB_NCHAN && fabs(hit->cfo_hz) <= 750000.0) {
			int c = rcx->b->channel;
			uint32_t prev_wp = atomic_fetch_add_explicit(&p->ch_win_pkts[c], 1, memory_order_relaxed);
			uint32_t cur_wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);

			if ((prev_wp + 1u) * 20u < cur_wb) {
				atomic_store_explicit(&p->ch_win_bursts[c], 1, memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_pkts[c], 2, memory_order_relaxed);
			}
			if ((double)(rcx->b->last - rcx->b->first) < SHORT_YIELD_MAX_S * p->cfg.fs) {
				uint32_t prev_sp = atomic_fetch_add_explicit(&p->ch_short_pkts[c], 1,
									     memory_order_relaxed);
				uint32_t cur_sb = atomic_load_explicit(&p->ch_short_bursts[c],
								       memory_order_relaxed);

				if (cur_sb >= 32 && (prev_sp + 1u) * 20u < cur_sb) {
					atomic_store_explicit(&p->ch_short_bursts[c], 16, memory_order_relaxed);
					atomic_store_explicit(&p->ch_short_pkts[c], 2, memory_order_relaxed);
				}
			}
			atomic_store_explicit(&p->ch_last_pkt[c], pkt_sample, memory_order_relaxed);
			atomic_store_explicit(&p->ch_last_slow[c], pkt_sample, memory_order_relaxed);
		}
	}

	int inc_pay = atomic_load(&p->include_payload);
	int want_ev = p->on_event && atomic_load_explicit(&p->emit_events, memory_order_relaxed);

	if (p->on_pcap || want_ev) {
		struct reorder_item it;

		it.sample = pkt_sample;
		it.t_ns = meta.t_ns;
		it.pcap_len = p->on_pcap ? esb_cap_record(it.pcap_rec, &pkt, &meta, inc_pay) : 0;
		it.json = NULL;
		it.json_len = 0;
		if (want_ev) {
			char jtmp[2048];
			int jlen = esb_packet_json_rc(&pkt, &meta, &rc_snap, conf_state > 0, inc_pay,
						      jtmp, sizeof(jtmp));

			if (jlen > 0) {
				it.json = malloc((size_t)jlen + 1u);
				if (it.json) {
					memcpy(it.json, jtmp, (size_t)jlen + 1u);
					it.json_len = (size_t)jlen;
				}
			}
		}
		enqueue_reorder(p, &it);
	}
}

static int demod_and_scan(struct worker *w, const struct job *j, const cf *iq, int nsamp, int64_t out_start, int is_ortho)
{
	struct esb_pipe *p = w->p;
	int total_hits = 0;

	if (nsamp < 64)
		return 0;

	struct esb_scan_cfg scfg = p->cfg.scan;

	scfg.try_xn297 = atomic_load(&p->try_xn297);
	scfg.try_legacy = atomic_load(&p->try_legacy);
	scfg.crc8 = atomic_load(&p->try_crc8);

	/* Rates in descending order (2M -> 1M -> 250k). */
	static const struct {
		unsigned int mask;
		int rate_bps;
		int sps;
		double max_cfo_hz;
	} rates[3] = {
		{ ESB_RATE_MASK_2M,   2000000, 4,  900000.0 },
		{ ESB_RATE_MASK_1M,   1000000, 8,  550000.0 },
		{ ESB_RATE_MASK_250K,  250000, 32, 550000.0 },
	};

	float noise_dbfs = (float)pwr_to_dbfs((double)j->b.floor);
	int nf = esb_demod_prep(iq, nsamp, w->freq, w->pwr, NULL, NULL, NULL, NULL, NULL);

	if (nf < 160)
		return 0;

	struct esb_demod_seg segs[ESB_DEMOD_SEGS_MAX];
	int n_segs = esb_demod_segments(w->freq, w->pwr, nf, j->b.floor, segs, ESB_DEMOD_SEGS_MAX);

	int skip_slow_rates = 0;
	int is_dead_ch = 0;
	uint64_t ch_b_cnt = 0;

	if (p->cfg.drop_s < 1e8 && j->b.channel >= 0 && j->b.channel < ESB_NCHAN) {
		int c = j->b.channel;
		int64_t win = (int64_t)llround((is_ortho ? 300.0 : 30.0) * p->cfg.fs);
		int64_t l2m = atomic_load_explicit(&p->ch_last_2m[c], memory_order_relaxed);
		int64_t lsl = atomic_load_explicit(&p->ch_last_slow[c], memory_order_relaxed);
		int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);
		uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
		uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);
		int64_t win300 = (int64_t)llround(300.0 * p->cfg.fs);
		int prod = is_target_locked_ch(p, c) ||
			   ((lp > 0) && (j->b.last - lp <= win300) &&
			    (j->b.last - lp <= (int64_t)llround(30.0 * p->cfg.fs) || wb < 32 || wp * 40u >= wb));

		ch_b_cnt = atomic_load_explicit(&p->ch_bursts[c], memory_order_relaxed);
		is_dead_ch = (!prod && wb >= 16 && wp * 20u < wb);

		/* On a confirmed 2M-only channel, only probe 1M/250k on 1 in 16 2M-miss bursts
		 * (and never during a speculative ortho retry). On proven dead clutter channels
		 * (e.g. BLE adv ch 80 on unfocused OOB nodes), probe 1M/250k on 1 in 4 bursts
		 * (aligned with dead_mask == 0 mod 4 so loaded discovery probes still run slow rates). */
		if ((l2m > 0 && j->b.last - l2m <= win && (lsl <= 0 || j->b.last - lsl > win) &&
		     (is_ortho || (ch_b_cnt & 15u) != 0)) ||
		    (is_dead_ch && (ch_b_cnt & 3u) != 0))
			skip_slow_rates = 1;
	}

	struct esb_known_addr known_buf[3][ESB_KNOWN_ADDR_MAX];
	int known_cnt[3] = { -1, -1, -1 };

	for (int si = 0; si < n_segs; si++) {
		double mean_w = segs[si].mean_freq;
		float mean_pwr = segs[si].mean_pwr;
		float p_thr = segs[si].p_thr;
		int act_first = segs[si].first;
		int act_last = segs[si].last;
		double cfo_hz = mean_w * (ESB_CHAN_FS_HZ / (2.0 * M_PI));

		if (fabs(cfo_hz) > 900000.0)
			continue;
		/* If a segment is > +-550 kHz off-center and the true neighbor channel (+-1 MHz)
		 * is already actively decoding, skip redundant adjacent-shoulder demodulation. */
		if (p->cfg.drop_s < 1e8 && fabs(cfo_hz) > 550000.0 &&
		    j->b.channel >= 0 && j->b.channel < ESB_NCHAN) {
			int adj = j->b.channel + (cfo_hz > 0.0 ? 1 : -1);

			if (adj >= 0 && adj < ESB_NCHAN) {
				int64_t adj_lp = atomic_load_explicit(&p->ch_last_pkt[adj], memory_order_relaxed);
				int64_t win30 = (int64_t)llround(30.0 * p->cfg.fs);

				if (adj_lp > 0 && j->b.last - adj_lp <= win30)
					continue;
			}
		}
		float sig_pwr = mean_pwr > 0.0f ? mean_pwr : j->b.power;
		float rssi_dbfs = (float)pwr_to_dbfs((double)sig_pwr);
		int narrow_fsk_checked = 0, narrow_fsk_ok = 1;
		int seg_esb_hits = 0;

		for (int r = 0; r < 3; r++) {
			if (!(p->cfg.rate_mask & rates[r].mask))
				continue;
			if (r > 0 && skip_slow_rates)
				break;
			if (fabs(cfo_hz) > rates[r].max_cfo_hz)
				continue;
			if (nf < 40 * rates[r].sps)
				continue;
			/* Shortest 250 kbps packet is 49 bits = 196 us (1568 samples @ 8 Msps). */
			if (rates[r].rate_bps == 250000 && (act_last - act_first) < 1200)
				continue;
			/* Before spending cycles on 1M/250k after a 2M miss, reject clearly wideband OFDM/noise
			 * bursts whose mean |freq - mean_w| exceeds 0.65 rad (~830 kHz vs +-160 kHz 1M/250k FSK). */
			if (r > 0 && !narrow_fsk_checked) {
				float fsum = 0.0f;
				int fn = 0;
				const float mf = (float)mean_w;

				for (int i = act_first; i < act_last; i += 8) {
					if (w->pwr[i] >= p_thr) {
						fsum += fabsf(w->freq[i] - mf);
						fn++;
					}
				}
				narrow_fsk_ok = (fn < 8) || (fsum <= 0.65f * (float)fn);
				narrow_fsk_checked = 1;
			}
			if (r > 0 && !narrow_fsk_ok)
				break;

			const float *use_freq = w->freq;
			const float *use_pwr = w->pwr;
			double use_mean_w = mean_w;
			float use_p_thr = p_thr;

			int do_lpf = 0;

			if (r > 0) {
				if (p->cfg.drop_s >= 1e8) {
					do_lpf = 1;
				} else {
					int qd = atomic_load_explicit(&p->q_depth, memory_order_relaxed);
					int strong_snr = (j->b.floor > 0.0f && sig_pwr >= 40.0f * j->b.floor);

					/* High-SNR (>= +16 dB) 1M/250k bursts demod cleanly without pre-LPF,
					 * and dead clutter channels only run pre-LPF on 1-in-8 idle probes. */
					if (!strong_snr && qd < 4 && (!is_dead_ch || (qd < 2 && (ch_b_cnt & 7u) == 0)))
						do_lpf = 1;
				}
			}
			if (do_lpf) {
				/* Apply CFO-centered 5-tap (1M) / 9-tap (250k) pre-discriminator LPF to suppress
				 * excess 1.32 MHz channel-filter noise on weak links, then re-estimate clean CFO. */
				int pad = 4 * rates[r].sps;
				int slo = act_first > pad ? act_first - pad : 0;
				int shi = act_last + pad < nf ? act_last + pad : nf;

				if (shi - slo < rates[r].sps) {
					slo = 0;
					shi = nf;
				}
				int plo = slo > 1 ? slo - 1 : 0;
				int phi = shi + 1 < nf ? shi + 1 : nf;

				esb_demod_prep_lpf(iq, nsamp, plo, phi, act_first, act_last, mean_w,
						   rates[r].sps == 32 ? 4 : 2, w->freq_lpf, w->pwr_lpf,
						   &use_mean_w, &use_p_thr);
				use_freq = w->freq_lpf;
				use_pwr = w->pwr_lpf;
			}

			int slice_off = 0;
			int nbits = esb_demod_slice_soft(use_freq, use_pwr, nf, act_first, act_last,
							 rates[r].sps, use_mean_w, use_p_thr,
							 w->bits, w->soft, WORKER_MAX_BITS, &slice_off);

			if (nbits < 40)
				continue;

			if (known_cnt[r] < 0)
				known_cnt[r] = esb_track_snapshot_known(p->trk, rates[r].rate_bps,
									known_buf[r], ESB_KNOWN_ADDR_MAX);

			int64_t rate_start = out_start + (int64_t)llround((double)slice_off * (p->cfg.fs / ESB_CHAN_FS_HZ));
			struct scan_ctx sc = {
				.p = p,
				.b = &j->b,
				.pwr = w->pwr,
				.nf = nf,
				.slice_off = slice_off,
				.out_start = rate_start,
				.rate_bps = rates[r].rate_bps,
				.sps = rates[r].sps,
				.cfo_hz = cfo_hz,
				.sig_pwr = sig_pwr,
				.rssi_dbfs = rssi_dbfs,
				.noise_dbfs = noise_dbfs,
				.hits = 0,
			};
			int repaired = 0;

			esb_scan_soft_scratch(w->bits, w->soft, nbits, &scfg,
					      known_buf[r], known_cnt[r], &repaired,
					      w->scan_scratch, ESB_SCAN_SCRATCH_BYTES,
					      on_packet_found, &sc);
			if (repaired > 0)
				atomic_fetch_add_explicit(&p->chase_repaired, (uint64_t)repaired, memory_order_relaxed);
			seg_esb_hits += sc.hits;
			total_hits += sc.hits;
			if (sc.strong_hits > 0)
				break;
		}

		/* Unified Multi-Protocol 2.4 GHz RC Engine (T2-06 + T2-07):
		 * GFSK (AFHDS 2A, FrSky D8/D16, HoTT, Futaba S/T-FHSS, Jeti EX) + DSSS (Spektrum DSM2/DSMX).
		 * Strictly skipped on ESB hits, short bursts (< 600 us), wideband noise, or live queue backlog
		 * so ESB capture keeps zero regressions (slices_lost=0, bursts_lapped=0). */
		int en_gfsk = atomic_load_explicit(&p->try_rc_gfsk, memory_order_relaxed);
		int en_dsss = atomic_load_explicit(&p->try_rc_dsss, memory_order_relaxed);
		int rc_live_ok = (p->cfg.drop_s >= 1e8) ||
				 (!skip_slow_rates &&
				  atomic_load_explicit(&p->q_depth, memory_order_relaxed) < 2 &&
				  (!is_dead_ch || (ch_b_cnt & 3u) == 0));

		if (p->cfg.drop_s < 1e8 && narrow_fsk_checked && !narrow_fsk_ok)
			en_gfsk = 0;

		if (!is_ortho && seg_esb_hits == 0 && w->rc_sc && (en_gfsk || en_dsss) &&
		    (act_last - act_first) >= 4800 && fabs(cfo_hz) <= 850000.0 && rc_live_ok) {
			struct rc_gfsk_ctx rcx = {
				.p = p,
				.b = &j->b,
				.pwr = w->pwr,
				.nf = nf,
				.out_start = out_start,
				.sig_pwr = sig_pwr,
				.noise_dbfs = noise_dbfs,
				.hits = 0,
			};

			rc_multi_scan_iq(iq, nsamp, act_first, act_last, mean_w, p_thr,
					 en_gfsk, en_dsss, w->rc_sc, on_rc_gfsk_found, &rcx);
			total_hits += rcx.hits;
		}
	}
	return total_hits;
}

/* Pick dual-RX extraction mode from per-path burst SNR:
 * - >= +15 dB (31.6x floor) mean SNR AND >= +11 dB (12.6x floor) 2nd-weakest active look:
 *   single-path fast path on the stronger chain (2 Mbps GFSK BER < 1e-5 on a single chain,
 *   including strong target-locked bursts; Pass-2 w_perp ortho still rescues co-channel jamming).
 * - Weak/fading target-locked bursts ALWAYS keep full 2-RX MRC (never downgraded under load).
 * - Non-productive q_lo bursts (live mode) use single-path unless q_hi is idle AND SNR < +11 dB.
 * - Dead clutter channels (live mode) use single-path whenever max chain >= +11 dB or q_depth >= 2. */
static inline int burst_rx_mode(const struct esb_pipe *p, const struct esb_burst *b, int is_lo)
{
	if (!p->view.dual_rx)
		return ESB_DDC_PATH0;
	int tlock = is_target_locked_ch(p, b->channel);

	if (b->floor > 0.0f) {
		const float avg_thr = 31.6f * b->floor;
		const float min_thr = 12.6f * b->floor;
		int ok0 = (b->p0 >= avg_thr && b->min_p0 >= min_thr);
		int ok1 = (b->p1 >= avg_thr && b->min_p1 >= min_thr);

		if (ok0 && ok1)
			return b->p0 >= b->p1 ? ESB_DDC_PATH0 : ESB_DDC_PATH1;
		if (ok0)
			return ESB_DDC_PATH0;
		if (ok1)
			return ESB_DDC_PATH1;
		/* Weak/fading target-locked bursts ALWAYS keep full 2-RX MRC (never downgrade under load). */
		if (tlock)
			return ESB_DDC_MRC;
		if (p->cfg.drop_s < 1e8 && b->channel >= 0 && b->channel < ESB_NCHAN) {
			int qd = atomic_load_explicit(&p->q_depth, memory_order_relaxed);
			int64_t dur = b->last - b->first;

			/* Non-productive q_lo discovery/clutter bursts use fast single-path unless
			 * q_hi is completely idle AND both chains are weak (< +11 dB). */
			if (is_lo && (qd > 0 || b->p0 >= min_thr || b->p1 >= min_thr))
				return b->p0 >= b->p1 ? ESB_DDC_PATH0 : ESB_DDC_PATH1;
			/* Under mild q_hi load (q_depth >= 4), use single-path on short (< 550 us)
			 * non-target-locked bursts (e.g. 47B BLE ADV_IND beacons) to halve DDR4 reads
			 * while keeping full MRC on all >= 550 us weak bursts and idle short bursts. */
			if (qd >= 4 && (double)dur < 0.00055 * p->cfg.fs)
				return b->p0 >= b->p1 ? ESB_DDC_PATH0 : ESB_DDC_PATH1;
			int c = b->channel;
			int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);
			uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
			uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);
			int64_t win300 = (int64_t)llround(300.0 * p->cfg.fs);
			int prod = (lp > 0 && b->last - lp <= win300);

			if (!prod && wb >= 16 && wp * 20u < wb &&
			    (b->p0 >= min_thr || b->p1 >= min_thr || qd >= 2))
				return b->p0 >= b->p1 ? ESB_DDC_PATH0 : ESB_DDC_PATH1;
		}
	}
	return ESB_DDC_MRC;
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

/* Lazy Pass-2 orthogonal-complement spatial nulling (w_perp) when Pass 1 decoded 0 packets
 * on a dual-RX burst: nulls a strong co-channel directional interferer (20-35 dB) with zero cost
 * on clean bursts. */
static void try_ortho_fallback(struct worker *w, const struct job *j, int64_t first, int64_t last,
			       int pass1_hits, int pass1_lapped)
{
	struct esb_pipe *p = w->p;

	if (pass1_hits > 0 || pass1_lapped || !p->view.dual_rx)
		return;
	if (j->b.p0 <= 0.0f || j->b.p1 <= 0.0f)
		return;
	/* In live mode, only run speculative Pass-2 spatial nulling on target-locked or recently
	 * productive ESB channels with sufficient headroom, duration, dual-chain SNR, and coherent
	 * directional interference (r10^2 > 0.25*e0*e1), preventing clutter bursts from doubling CPU.
	 * Replay mode (drop_s >= 1e8) stays unrestricted. */
	if (p->cfg.drop_s < 1e8) {
		int ortho_q_lim = is_target_locked_ch(p, j->b.channel) ? 4 : 1;
		int tlock = (ortho_q_lim == 4);

		if (atomic_load_explicit(&p->q_depth, memory_order_relaxed) >= ortho_q_lim)
			return;
		if (!tlock) {
			if (j->b.channel < 0 || j->b.channel >= ESB_NCHAN)
				return;
			int c = j->b.channel;
			int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);
			int64_t win30 = (int64_t)llround(30.0 * p->cfg.fs);
			uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
			uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);

			if (lp <= 0 || j->b.last - lp > win30)
				return;
			/* Only run speculative Pass-2 ortho on established high-yield channels
			 * (>= 2 pkts/burst) with sustained >= 1.0 ms bursts, skipping mixed BLE
			 * clutter channels (e.g. ch 26) where single-TX beacons have coh ~ 0.95. */
			if (wb < 8 || wp < wb * 2u)
				return;
			if ((double)(j->b.last - j->b.first) < 0.0010 * p->cfg.fs)
				return;
		}
		if (j->b.floor > 0.0f && (j->b.p0 < 4.0f * j->b.floor || j->b.p1 < 4.0f * j->b.floor))
			return;
		if (j->b.has_aoa) {
			double r2 = j->b.aoa_r10_re * j->b.aoa_r10_re + j->b.aoa_r10_im * j->b.aoa_r10_im;
			double e01 = j->b.aoa_e0 * j->b.aoa_e1;

			if (e01 <= 1e-18 || r2 <= 0.25 * e01)
				return;
		}
	}
	int64_t out_start = 0;

	atomic_fetch_add_explicit(&p->ddc_ortho, 1, memory_order_relaxed);
	int nsamp = esb_ddc_extract_dual(w->ddc, j->b.channel, first, last, ESB_DDC_ORTHO,
					 j->dc_i, j->dc_q, j->dc1_i, j->dc1_q,
					 w->iq, WORKER_MAX_OUT, &out_start);
	if (esb_ddc_lapped(w->ddc))
		return;
	(void)demod_and_scan(w, j, w->iq, nsamp, out_start, 1);
}

static inline void record_short_burst_done(struct esb_pipe *p, const struct esb_burst *b, int lapped)
{
	if (lapped || b->channel < 0 || b->channel >= ESB_NCHAN)
		return;
	if ((double)(b->last - b->first) >= SHORT_YIELD_MAX_S * p->cfg.fs)
		return;
	int c = b->channel;
	uint32_t sb = atomic_fetch_add_explicit(&p->ch_short_bursts[c], 1, memory_order_relaxed) + 1;

	if (sb >= 128) {
		uint32_t expected = sb;

		if (atomic_compare_exchange_strong_explicit(&p->ch_short_bursts[c], &expected, sb >> 1,
							    memory_order_relaxed, memory_order_relaxed)) {
			uint32_t sp = atomic_load_explicit(&p->ch_short_pkts[c], memory_order_relaxed);

			atomic_store_explicit(&p->ch_short_pkts[c], sp >> 1, memory_order_relaxed);
		}
	}
}

static void process_job(struct worker *w, const struct job *j)
{
	struct esb_pipe *p = w->p;
	int64_t pad = (int64_t)llround(DDC_PAD_US * 1e-6 * p->cfg.fs);
	int64_t first = j->b.first > pad ? j->b.first - pad : 0;
	int64_t last = j->b.last + pad;
	int64_t out_start = 0;
	int mode = burst_rx_mode(p, &j->b, j->is_lo);

	if (mode == ESB_DDC_MRC)
		atomic_fetch_add_explicit(&p->ddc_mrc, 1, memory_order_relaxed);
	else
		atomic_fetch_add_explicit(&p->ddc_fast, 1, memory_order_relaxed);
	int nsamp = esb_ddc_extract_dual(w->ddc, j->b.channel, first, last,
					 mode,
					 j->dc_i, j->dc_q, j->dc1_i, j->dc1_q,
					 w->iq, WORKER_MAX_OUT, &out_start);
	int lapped = esb_ddc_lapped(w->ddc);

	if (lapped)
		atomic_fetch_add_explicit(&p->bursts_lapped, 1, memory_order_relaxed);
	int hits = demod_and_scan(w, j, w->iq, nsamp, out_start, 0);

	try_ortho_fallback(w, j, first, last, hits, lapped);
	record_short_burst_done(p, &j->b, lapped);
}

static void process_job_pair(struct worker *w, const struct job *j0, const struct job *j1)
{
	struct esb_pipe *p = w->p;
	int64_t pad = (int64_t)llround(DDC_PAD_US * 1e-6 * p->cfg.fs);
	int64_t f0 = j0->b.first > pad ? j0->b.first - pad : 0;
	int64_t l0 = j0->b.last + pad;
	int64_t f1 = j1->b.first > pad ? j1->b.first - pad : 0;
	int64_t l1 = j1->b.last + pad;
	int64_t os0 = 0, os1 = 0;
	int n0 = 0, n1 = 0;
	int m0 = burst_rx_mode(p, &j0->b, j0->is_lo);
	int m1 = burst_rx_mode(p, &j1->b, j1->is_lo);

	atomic_fetch_add_explicit(&p->ddc_batched, 2, memory_order_relaxed);
	atomic_fetch_add_explicit(m0 == ESB_DDC_MRC ? &p->ddc_mrc : &p->ddc_fast, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(m1 == ESB_DDC_MRC ? &p->ddc_mrc : &p->ddc_fast, 1, memory_order_relaxed);
	esb_ddc_extract2_dual(w->ddc,
			      j0->b.channel, f0, l0, m0, w->iq, WORKER_MAX_OUT, &os0, &n0,
			      j1->b.channel, f1, l1, m1, w->iq2, WORKER_MAX_OUT, &os1, &n1,
			      j0->dc_i, j0->dc_q, j0->dc1_i, j0->dc1_q);
	int lapped = esb_ddc_lapped(w->ddc);

	if (lapped)
		atomic_fetch_add_explicit(&p->bursts_lapped, 1, memory_order_relaxed);
	int h0 = demod_and_scan(w, j0, w->iq, n0, os0, 0);
	int h1 = demod_and_scan(w, j1, w->iq2, n1, os1, 0);

	try_ortho_fallback(w, j0, f0, l0, h0, lapped);
	try_ortho_fallback(w, j1, f1, l1, h1, lapped);
	record_short_burst_done(p, &j0->b, lapped);
	record_short_burst_done(p, &j1->b, lapped);
}

static void *worker_main(void *arg)
{
	struct worker *w = arg;
	struct esb_pipe *p = w->p;

	/* Keep workers at default nice 0 and off pump_cpu so they never contend with the nice -20 pump. */
	exclude_pump_cpu(p->cfg.pump_cpu);
	const int64_t lo_max_lag = (int64_t)llround(0.020 * p->cfg.fs);
	const int64_t batch_min_len = (int64_t)llround(0.00025 * p->cfg.fs);
	const int can_batch = (p->cfg.fs >= 75000000.0 && p->cfg.drop_s < 1e8);
	unsigned int rr = 0;

	for (;;) {
		struct job j, j2;
		int has_j2 = 0;

		pthread_mutex_lock(&p->q_lock);
		while (p->q_hi_count == 0 && p->q_lo_count == 0 &&
		       !atomic_load_explicit(&p->quit, memory_order_relaxed) && !p->draining)
			pthread_cond_wait(&p->q_cv, &p->q_lock);
		if (atomic_load_explicit(&p->quit, memory_order_relaxed) ||
		    (p->q_hi_count == 0 && p->q_lo_count == 0)) {
			pthread_mutex_unlock(&p->q_lock);
			break;
		}
		/* In live mode, eagerly purge expired bursts from BOTH queues under q_lock so stale
		 * entries never stall reorder_watermark() or waste worker wakeups. */
		if (p->cfg.drop_s < 1e8) {
			int64_t newest = atomic_load_explicit(&p->newest_sample, memory_order_relaxed);
			int64_t hi_max_lag = (int64_t)llround(p->cfg.drop_s * p->cfg.fs);

			while (p->q_hi_count > 0 && newest - p->q_hi[p->q_hi_head].b.last > hi_max_lag) {
				int dch = p->q_hi[p->q_hi_head].b.channel;

				p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
				p->q_hi_count--;
				if (dch >= 0 && dch < ESB_NCHAN && p->q_hi_ch_cnt[dch] > 0)
					p->q_hi_ch_cnt[dch]--;
				atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
				if (dch >= 0 && dch < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
			}
			while (p->q_lo_count > 0 && newest - p->q_lo[p->q_lo_head].b.last > lo_max_lag) {
				int dch = p->q_lo[p->q_lo_head].b.channel;

				p->q_lo_head = (p->q_lo_head + 1) % BURST_QUEUE;
				p->q_lo_count--;
				atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
				if (dch >= 0 && dch < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
			}
			if (p->q_hi_count == 0 && p->q_lo_count == 0) {
				atomic_store_explicit(&p->q_depth, 0, memory_order_relaxed);
				pthread_mutex_unlock(&p->q_lock);
				continue;
			}
		}
		/* Serve q_lo strictly when q_hi is empty, or at most 1-in-32 when q_hi <= 2,
		 * so discovery bursts never steal worker capacity from active tracked channels. */
		if (p->q_hi_count > 0 &&
		    (p->q_lo_count == 0 || p->q_hi_count > 2 || ((++rr) & 31u) != 0)) {
			j = p->q_hi[p->q_hi_head];
			p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
			p->q_hi_count--;
			if (j.b.channel >= 0 && j.b.channel < ESB_NCHAN && p->q_hi_ch_cnt[j.b.channel] > 0)
				p->q_hi_ch_cnt[j.b.channel]--;

			/* Pair with an overlapping burst on a different channel in q_hi so both
			 * share one 160 Msps ring read + NEON unpack pass (works for Fast+Fast,
			 * Fast+MRC, and MRC+MRC pairs, cutting worker DRAM bandwidth in half). */
			int64_t len0 = j.b.last - j.b.first;

			if (can_batch && len0 >= batch_min_len && p->q_hi_count > 0) {
				int scan_n = p->q_hi_count < 32 ? p->q_hi_count : 32;

				for (int k = 0; k < scan_n; k++) {
					int idx = (p->q_hi_head + k) % BURST_QUEUE;
					const struct job *cand = &p->q_hi[idx];
					int64_t len1 = cand->b.last - cand->b.first;

					if (cand->b.channel == j.b.channel || len1 < batch_min_len)
						continue;
					int64_t ov_f = j.b.first > cand->b.first ? j.b.first : cand->b.first;
					int64_t ov_l = j.b.last < cand->b.last ? j.b.last : cand->b.last;

					/* Only batch when shared overlap saves >= 25% of combined ring reads,
					 * so tiny bursts never pull long fast-path bursts out of L1 streaming. */
					if (ov_l - ov_f >= ((len0 + len1) >> 2)) {
						j2 = *cand;
						/* Shift preceding k entries forward by 1 to close the slot. */
						for (int m = k; m > 0; m--) {
							int dst = (p->q_hi_head + m) % BURST_QUEUE;
							int src = (p->q_hi_head + m - 1) % BURST_QUEUE;

							p->q_hi[dst] = p->q_hi[src];
						}
						p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
						p->q_hi_count--;
						if (j2.b.channel >= 0 && j2.b.channel < ESB_NCHAN &&
						    p->q_hi_ch_cnt[j2.b.channel] > 0)
							p->q_hi_ch_cnt[j2.b.channel]--;
						has_j2 = 1;
						break;
					}
				}
			}
		} else {
			j = p->q_lo[p->q_lo_head];
			p->q_lo_head = (p->q_lo_head + 1) % BURST_QUEUE;
			p->q_lo_count--;
		}
		int64_t inf_first = (has_j2 && j2.b.first < j.b.first) ? j2.b.first : j.b.first;

		atomic_store_explicit(&p->q_depth, p->q_hi_count, memory_order_relaxed);
		atomic_store_explicit(&w->inflight_first, inf_first, memory_order_release);
		pthread_mutex_unlock(&p->q_lock);

		/* Drop bursts older than drop_s (honored in live mode and when --drop-ms is passed). */
		int ok0 = 1, ok1 = has_j2;

		if (p->cfg.drop_s < 1e8) {
			int64_t newest = atomic_load(&p->newest_sample);

			if ((double)(newest - j.b.last) / p->cfg.fs > p->cfg.drop_s) {
				atomic_fetch_add(&p->bursts_dropped, 1);
				if (j.b.channel >= 0 && j.b.channel < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[j.b.channel], 1, memory_order_relaxed);
				ok0 = 0;
			}
			if (ok1 && (double)(newest - j2.b.last) / p->cfg.fs > p->cfg.drop_s) {
				atomic_fetch_add(&p->bursts_dropped, 1);
				if (j2.b.channel >= 0 && j2.b.channel < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[j2.b.channel], 1, memory_order_relaxed);
				ok1 = 0;
			}
		}
		if (ok0 && ok1)
			process_job_pair(w, &j, &j2);
		else if (ok0)
			process_job(w, &j);
		else if (ok1)
			process_job(w, &j2);
		atomic_store_explicit(&w->inflight_first, INT64_MAX, memory_order_release);
		if (atomic_load_explicit(&p->reorder_count, memory_order_relaxed) > 0)
			flush_reorder(p, 0);
	}
	return NULL;
}

static void on_burst(void *ctx, const struct esb_burst *b)
{
	struct esb_pipe *p = ctx;
	float dc_i = 0.0f, dc_q = 0.0f, dc1_i = 0.0f, dc1_q = 0.0f;

	esb_detect_dc2(p->det, &dc_i, &dc_q, &dc1_i, &dc1_q);
	atomic_fetch_add(&p->bursts, 1);
	if (b->channel >= 0 && b->channel < ESB_NCHAN)
		atomic_fetch_add_explicit(&p->ch_bursts[b->channel], 1, memory_order_relaxed);

	int productive = 0, high_yield = 0, med_yield = 0, dead_ch = 0, ch_hot = 0;
	int tlock_locked = 0;
	uint64_t cb = 0;

	if (b->channel >= 0 && b->channel < ESB_NCHAN) {
		int c = b->channel;
		int64_t win = (int64_t)llround(300.0 * p->cfg.fs);
		int64_t hot_win = (int64_t)llround(0.25 * p->cfg.fs);
		int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);
		/* Track demodulated (non-dropped) bursts in ch_win_bursts so dropped probe bursts
		 * never poison the yield ratio and trap newly hopped FHSS channels in dead_ch! */
		uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
		uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);
		int tlock_on = atomic_load_explicit(&p->target_lock_on, memory_order_relaxed);

		tlock_locked = tlock_on &&
			       ((atomic_load_explicit(&p->target_ch_lo, memory_order_relaxed) |
				 atomic_load_explicit(&p->target_ch_hi, memory_order_relaxed)) != 0);
		cb = atomic_load_explicit(&p->ch_bursts[c], memory_order_relaxed);
		if (is_target_locked_ch(p, c)) {
			/* Target-locked channels are always top-priority productive and never dead_ch. */
			productive = 1;
			high_yield = 1;
			med_yield = 1;
			dead_ch = 0;
			ch_hot = 1;
		} else if (tlock_locked) {
			/* While target-locked to specific channels, rolling probe bursts on other
			 * channels stay strictly in q_lo so they never contend with target q_hi. */
			productive = 0;
			dead_ch = (wb >= 16 && wp * 20u < wb);
		} else {
			int64_t recent_win = (int64_t)llround(30.0 * p->cfg.fs);
			int recent_hop = (lp > 0) && (b->last - lp <= recent_win);

			productive = (p->cfg.drop_s < 1e8) && (lp > 0) && (b->last - lp <= win) &&
				     (recent_hop || wb < 32 || wp * 40u >= wb);
			high_yield = (wb < 8 || wp >= wb * 2);
			med_yield = (recent_hop || wb < 8 || wp * 2 >= wb);
			dead_ch = (!productive && wb >= 16 && wp * 20u < wb);
			ch_hot = (lp > 0 && b->last - lp <= hot_win);
		}
	}

	pthread_mutex_lock(&p->q_lock);
	if (productive) {
		int64_t dur = b->last - b->first;
		int is_tiny = (double)dur < 0.00055 * p->cfg.fs;
		int is_short_yield = (double)dur < SHORT_YIELD_MAX_S * p->cfg.fs;
		int is_short = (double)dur < 0.0010 * p->cfg.fs;
		int ch_q = (b->channel >= 0 && b->channel < ESB_NCHAN) ? p->q_hi_ch_cnt[b->channel] : 0;

		/* Per-channel short-burst (< 600 us) yield tracker (live mode, incl. target-locked
		 * channels): channels flooded with zero-packet BLE ADV_IND beacons (478 us) or Wi-Fi
		 * splinters (< 5% short-burst packet yield over >= 32 completed short bursts) throttle
		 * ONLY < 600 us bursts to 1-in-8 even when q_hi < 6, while keeping 100% of >= 600 us
		 * VTX dwells and 100% of productive short-burst HID/mouse/ACK channels untouched. */
		if (p->cfg.drop_s < 1e8 && is_short_yield && b->channel >= 0 && b->channel < ESB_NCHAN) {
			int c = b->channel;
			uint32_t sb = atomic_load_explicit(&p->ch_short_bursts[c], memory_order_relaxed);
			uint32_t sp = atomic_load_explicit(&p->ch_short_pkts[c], memory_order_relaxed);
			uint32_t seen = p->ch_short_seen[c]++;

			if (sb >= 32 && sp * 20u < sb && (seen & 7u) != 0) {
				atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
				atomic_fetch_add_explicit(&p->ch_dropped[c], 1, memory_order_relaxed);
				pthread_mutex_unlock(&p->q_lock);
				return;
			}
		}

		/* Yield-weighted per-channel fairness cap in q_hi: shed short (< 550 us, incl. 47B BLE
		 * ADV_IND beacons = 478 us padded) bursts gently once q_hi >= 6 while keeping 0% shedding
		 * when q_hi < 6 and keeping fair_q shedding at >= 32 (< 1 ms) / >= 64 (>= 1 ms). */
		int tiny_q = high_yield ? 6 : (med_yield ? 3 : 2);
		int fair_q = high_yield ? 24 : (med_yield ? 10 : 3);
		int fair_lim = is_short ? 32 : 64;

		if (p->cfg.drop_s < 1e8 && ch_q >= tiny_q &&
		    ((p->q_hi_count >= 6 && is_tiny && (ch_q >= tiny_q + 3 || (cb & 3u) != 0)) ||
		     (p->q_hi_count >= 32 && high_yield && !ch_hot && is_short && (cb & 3u) != 0) ||
		     (p->q_hi_count >= 32 && !med_yield && is_short && (cb & 3u) != 0))) {
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (b->channel >= 0 && b->channel < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[b->channel], 1, memory_order_relaxed);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		/* Tight per-channel fairness cap under sustained backlog: keeps queue depth shallow
		 * so bursts stay fresh inside the dual-RX ring and one channel cannot starve others,
		 * while protecting sustained >= 1.0 ms dwells up to q_hi >= 64. */
		if (p->cfg.drop_s < 1e8 && p->q_hi_count >= fair_lim && ch_q >= fair_q) {
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&p->ch_dropped[b->channel], 1, memory_order_relaxed);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		if (p->q_hi_count >= BURST_QUEUE) {
			int dch = p->q_hi[p->q_hi_head].b.channel;

			p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
			p->q_hi_count--;
			if (dch >= 0 && dch < ESB_NCHAN && p->q_hi_ch_cnt[dch] > 0)
				p->q_hi_ch_cnt[dch]--;
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (dch >= 0 && dch < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
		}
		p->q_hi[p->q_hi_tail] = (struct job){ .b = *b, .dc_i = dc_i, .dc_q = dc_q, .dc1_i = dc1_i, .dc1_q = dc1_q, .is_lo = 0 };
		p->q_hi_tail = (p->q_hi_tail + 1) % BURST_QUEUE;
		p->q_hi_count++;
		if (b->channel >= 0 && b->channel < ESB_NCHAN) {
			p->q_hi_ch_cnt[b->channel]++;
			uint32_t wb = atomic_fetch_add_explicit(&p->ch_win_bursts[b->channel], 1, memory_order_relaxed) + 1;
			if (wb >= 128) {
				uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[b->channel], memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_bursts[b->channel], wb >> 1, memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_pkts[b->channel], wp >> 1, memory_order_relaxed);
			}
		}
	} else {
		/* Live-mode early throttling of non-ESB channels (no confirmed packet in last 45s):
		 * - Fresh/quiet channels (!dead_ch) promote sustained (>= 1.0 ms) narrowband bursts
		 *   >= +9 dB SNR (8x floor) immediately into q_hi so weaker (-80 dBm) FHSS video hop
		 *   channels lock on their very first burst.
		 * - NEVER drop dead_ch bursts when workers are idle (q_tot < 2); engage dead_ch
		 *   throttling once queue backlog reaches q_tot >= 2 so idle workers probe every
		 *   burst while preventing Wi-Fi/BLE clutter from saturating worker CPU. */
		int long_nb = (double)(b->last - b->first) >= 0.0010 * p->cfg.fs;
		int ch_q = (b->channel >= 0 && b->channel < ESB_NCHAN) ? p->q_hi_ch_cnt[b->channel] : 0;
		int strong_discovery = (long_nb && b->floor > 0.0f &&
					b->power >= 8.0f * b->floor && ch_q < 2);
		int q_tot = p->q_lo_count + p->q_hi_count;
		/* Never drop dead_ch bursts when workers are idle (q_tot < 2) so a newly arriving
		 * device on a quiet node decodes with zero drops; once backlog reaches q_tot >= 2,
		 * throttle dead_ch clutter while keeping strong_discovery at 1-in-2. */
		unsigned int dead_mask = strong_discovery ? 1u
					 : ((long_nb && q_tot < 16) ? 3u : (q_tot < 16 ? 15u : 31u));
		unsigned int mask = dead_ch ? dead_mask : (long_nb ? 3u : 15u);

		if (p->cfg.drop_s < 1e8 &&
		    ((dead_ch && q_tot >= 2 && (cb & dead_mask) != 0) ||
		     (!strong_discovery && q_tot >= 16 && cb >= 8 && (cb & mask) != 0))) {
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (b->channel >= 0 && b->channel < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[b->channel], 1, memory_order_relaxed);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		if (b->channel >= 0 && b->channel < ESB_NCHAN) {
			uint32_t wb = atomic_fetch_add_explicit(&p->ch_win_bursts[b->channel], 1, memory_order_relaxed) + 1;
			if (wb >= 128) {
				uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[b->channel], memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_bursts[b->channel], wb >> 1, memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_pkts[b->channel], wp >> 1, memory_order_relaxed);
			}
		}
		/* Never promote non-productive discovery bursts into q_hi when q_hi already has pending
		 * work (or while target-locked): only when q_hi is completely idle may a single strong
		 * discovery burst enter q_hi, preventing discovery clutter from spiking q_hi or tripping
		 * fair_lim shedding onto active video bursts. */
		if (p->cfg.drop_s < 1e8 && !tlock_locked && (!dead_ch || (cb & dead_mask) == 0) &&
		    p->q_hi_count == 0 && ch_q == 0 &&
		    b->floor > 0.0f && b->power >= (long_nb ? 8.0f : 64.0f) * b->floor) {
			p->q_hi[p->q_hi_tail] = (struct job){ .b = *b, .dc_i = dc_i, .dc_q = dc_q, .dc1_i = dc1_i, .dc1_q = dc1_q, .is_lo = 1 };
			p->q_hi_tail = (p->q_hi_tail + 1) % BURST_QUEUE;
			p->q_hi_count++;
			if (b->channel >= 0 && b->channel < ESB_NCHAN)
				p->q_hi_ch_cnt[b->channel]++;
			atomic_store_explicit(&p->q_depth, p->q_hi_count, memory_order_relaxed);
			pthread_cond_signal(&p->q_cv);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		int lo_cap = (p->cfg.drop_s < 1e8) ? Q_LO_LIVE_MAX : BURST_QUEUE;

		if (p->q_lo_count >= lo_cap) {
			int dch = p->q_lo[p->q_lo_head].b.channel;

			p->q_lo_head = (p->q_lo_head + 1) % BURST_QUEUE;
			p->q_lo_count--;
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (dch >= 0 && dch < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
		}
		p->q_lo[p->q_lo_tail] = (struct job){ .b = *b, .dc_i = dc_i, .dc_q = dc_q, .dc1_i = dc1_i, .dc1_q = dc1_q, .is_lo = 1 };
		p->q_lo_tail = (p->q_lo_tail + 1) % BURST_QUEUE;
		p->q_lo_count++;
	}
	atomic_store_explicit(&p->q_depth, p->q_hi_count, memory_order_relaxed);
	pthread_cond_signal(&p->q_cv);
	pthread_mutex_unlock(&p->q_lock);
}

/* Select the next rolling sub-band discovery slice of up to FOLLOW_PROBE_SLICE_MAX untracked
 * usable channels (covering both lo 0..63 and hi 64..125 masks). Chronic dead_ch Wi-Fi/clutter
 * channels are probed on 1-in-4 full sweeps so they don't bloat every slice while still recovering
 * cleanly if an ESB transmitter later appears on them. */
static void follow_pick_probe_slice(struct esb_pipe *p, int64_t newest, int64_t keep_samp,
				    uint64_t skip_lo, uint64_t skip_hi,
				    uint64_t *probe_lo_out, uint64_t *probe_hi_out)
{
	uint64_t ulo = 0, uhi = 0;

	esb_detect_usable_mask(p->det, &ulo, &uhi);
	uint64_t cand_lo = ulo & ~skip_lo;
	uint64_t cand_hi = uhi & ~skip_hi;
	uint64_t plo = 0, phi = 0;

	if ((cand_lo | cand_hi) == 0) {
		*probe_lo_out = 0;
		*probe_hi_out = 0;
		return;
	}
	int cur = p->follow_probe_cursor;

	if (cur < 0 || cur >= ESB_NCHAN)
		cur = 0;
	int added = 0;

	for (int step = 0; step < ESB_NCHAN && added < FOLLOW_PROBE_SLICE_MAX; step++) {
		int c = cur;

		cur++;
		if (cur >= ESB_NCHAN) {
			cur = 0;
			p->follow_probe_sweep++;
		}
		int is_cand = c < 64 ? (int)((cand_lo >> c) & 1ull)
				     : (int)((cand_hi >> (c - 64)) & 1ull);
		if (!is_cand)
			continue;
		int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);
		uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
		uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);
		int is_dead = (lp <= 0 || newest - lp > keep_samp) && wb >= 16 && wp * 20u < wb;

		if (is_dead && (p->follow_probe_sweep & 3u) != 0)
			continue;
		if (c < 64)
			plo |= 1ull << c;
		else
			phi |= 1ull << (c - 64);
		added++;
	}
	p->follow_probe_cursor = cur;
	*probe_lo_out = plo;
	*probe_hi_out = phi;
}

/* Adaptive Hop-Follow + Rolling Sub-Band Discovery / Instant-Chase state machine:
 * - Tracks every channel with a confirmed CRC-16 packet in the last 5 minutes (learned hop set).
 * - Keeps tracked channels ALWAYS in the detector focus mask (d->focused stays 1) and ORs in a
 *   small rolling slice of <= 7 untracked usable channels for 70 ms every 0.85 s (backpressure-
 *   deferred when q_hi >= 4, dead_ch probed at 1-in-4 sweeps).
 * - Immediately opens an all-channel 250 ms hop-chase window (2.0 s cooldown) if ALL active
 *   tracked channels go silent > 250 ms.
 * - Replay mode (drop_s >= 1e8) stays completely unrestricted. */
static void follow_tick(struct esb_pipe *p, int64_t newest)
{
	/* On-demand target focus / lock mode takes precedence over normal adaptive follow (and works
	 * even when --no-follow is set): locks to target channels with lightweight backpressure-gated
	 * rolling q_lo probes (catches 1-channel FHSS rotations within seconds without disrupting the
	 * target), plus a 300 ms all-channel fallback if the entire target goes silent > 1.5 s. */
	if (atomic_load_explicit(&p->target_lock_on, memory_order_relaxed)) {
		struct esb_focus_info fi;

		esb_pipe_get_target_focus(p, &fi);
		atomic_store_explicit(&p->target_ch_lo, fi.ch_lo, memory_order_relaxed);
		atomic_store_explicit(&p->target_ch_hi, fi.ch_hi, memory_order_relaxed);
		atomic_store_explicit(&p->tracked_channels, fi.n_channels, memory_order_relaxed);
		if (fi.n_channels == 0) {
			esb_detect_set_target_lock(p->det, ESB_TLOCK_OFF);
			esb_detect_set_focus(p->det, 0, 0);
			atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
			return;
		}
		const int64_t silent_samp = (int64_t)llround(1.5 * p->cfg.fs);
		const int64_t disc_dur = (int64_t)llround(0.30 * p->cfg.fs);
		const int64_t disc_cool = (int64_t)llround(1.5 * p->cfg.fs);
		int64_t tlp = atomic_load_explicit(&p->target_last_pkt, memory_order_relaxed);
		int64_t scan_until = atomic_load_explicit(&p->target_scan_until, memory_order_relaxed);
		int64_t last_scan = atomic_load_explicit(&p->target_last_scan, memory_order_relaxed);

		if (p->cfg.drop_s < 1e8 && newest - tlp > silent_samp &&
		    newest >= scan_until && newest - last_scan >= disc_cool) {
			scan_until = newest + disc_dur;
			atomic_store_explicit(&p->target_scan_until, scan_until, memory_order_relaxed);
			atomic_store_explicit(&p->target_last_scan, newest, memory_order_relaxed);
		}
		if (p->cfg.drop_s < 1e8 && newest < scan_until) {
			esb_detect_set_target_lock(p->det, ESB_TLOCK_OFF);
			esb_detect_set_focus(p->det, 0, 0);
			atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
			return;
		}
		int q_hi_qd = atomic_load_explicit(&p->q_depth, memory_order_relaxed);
		float tsnr = atomic_load_explicit(&p->target_snr_lin, memory_order_relaxed);

		if (tsnr <= 0.0f)
			p->target_boost_on = 1;
		else if (tsnr >= 40.0f)		/* >= +16 dB: strong target needs no -1.5 dB boost */
			p->target_boost_on = 0;
		else if (tsnr <= 25.0f)		/* <= +14 dB: weak/fading target enables -1.5 dB boost */
			p->target_boost_on = 1;
		int tl_mode = (p->cfg.drop_s >= 1e8)
				      ? ESB_TLOCK_SAFE
				      : ((p->target_boost_on && q_hi_qd == 0) ? ESB_TLOCK_SAFE : ESB_TLOCK_OFF);

		if (p->cfg.drop_s < 1e8) {
			const int64_t keep_samp = (int64_t)llround(300.0 * p->cfg.fs);
			const int64_t probe_period = (int64_t)llround(0.90 * p->cfg.fs);
			const int64_t probe_dur = (int64_t)llround(0.065 * p->cfg.fs);
			const int64_t probe_defer = (int64_t)llround(0.25 * p->cfg.fs);

			if (p->target_probe_next == 0 || newest > p->target_probe_next + 2 * probe_period)
				p->target_probe_next = newest + probe_period;
			if (newest < p->target_probe_until) {
				if (q_hi_qd >= 4) {
					p->target_probe_until = newest;
					p->target_probe_lo = 0;
					p->target_probe_hi = 0;
				} else {
					esb_detect_set_target_lock(p->det, tl_mode);
					esb_detect_set_focus(p->det, fi.ch_lo | p->target_probe_lo,
							     fi.ch_hi | p->target_probe_hi);
					atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
					return;
				}
			}
			if (newest >= p->target_probe_next) {
				if (q_hi_qd >= 3) {
					p->target_probe_next = newest + probe_defer;
				} else {
					follow_pick_probe_slice(p, newest, keep_samp, fi.ch_lo, fi.ch_hi,
								&p->target_probe_lo, &p->target_probe_hi);
					p->target_probe_next = newest + probe_period;
					if ((p->target_probe_lo | p->target_probe_hi) != 0) {
						p->target_probe_until = newest + probe_dur;
						esb_detect_set_target_lock(p->det, tl_mode);
						esb_detect_set_focus(p->det, fi.ch_lo | p->target_probe_lo,
								     fi.ch_hi | p->target_probe_hi);
						atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
						return;
					}
				}
			}
		}
		esb_detect_set_target_lock(p->det, tl_mode);
		esb_detect_set_focus(p->det, fi.ch_lo, fi.ch_hi);
		atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
		return;
	}
	p->target_probe_next = 0;
	p->target_probe_until = 0;
	if (!p->cfg.follow || p->cfg.drop_s >= 1e8)
		return;
	const int64_t keep_samp = (int64_t)llround(300.0 * p->cfg.fs);
	const int64_t recent_hop_samp = (int64_t)llround(30.0 * p->cfg.fs);
	const int64_t hot_samp = (int64_t)llround(2.0 * p->cfg.fs);
	const int64_t silence_samp = (int64_t)llround(0.25 * p->cfg.fs);
	const int64_t probe_period = (int64_t)llround(0.85 * p->cfg.fs);
	const int64_t probe_dur = (int64_t)llround(0.070 * p->cfg.fs);
	const int64_t probe_defer = (int64_t)llround(0.20 * p->cfg.fs);
	const int64_t chase_dur = (int64_t)llround(0.25 * p->cfg.fs);
	const int64_t chase_cool = (int64_t)llround(2.0 * p->cfg.fs);

	uint64_t lo = 0, hi = 0;
	int n_trk = 0;
	int any_recent_active = 0;
	int64_t newest_active_lp = 0;

	for (int c = 0; c < ESB_NCHAN; c++) {
		int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);

		if (lp <= 0 || newest - lp > keep_samp)
			continue;
		/* Exclude only extreme low-yield (<2.5%) Wi-Fi/BLE clutter channels, while keeping
		 * confirmed recently-active FHSS hop channels protected against clutter bursts. */
		uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
		uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);
		int recent_hop = (newest - lp <= recent_hop_samp);

		if (!recent_hop && wb >= 32 && wp * 40u < wb)
			continue;
		if (c < 64)
			lo |= 1ull << c;
		else
			hi |= 1ull << (c - 64);
		n_trk++;

		int64_t age = newest - lp;

		if ((recent_hop || (wp >= 12 && (wb < 20 || wp * 10u >= wb))) && age <= hot_samp) {
			any_recent_active = 1;
			if (lp > newest_active_lp)
				newest_active_lp = lp;
		}
	}

	/* Only trigger instant hop-chase when ALL tracked active channels go silent > 250 ms
	 * (not when a single channel rotates away on a normal multi-channel FHSS hop cycle). */
	int need_chase = 0;

	if (any_recent_active && newest - newest_active_lp > silence_samp &&
	    p->follow_chased_pkt[0] != newest_active_lp) {
		p->follow_chased_pkt[0] = newest_active_lp;
		need_chase = 1;
	}

	int new_ch = ((lo & ~p->follow_lo) != 0) || ((hi & ~p->follow_hi) != 0);

	p->follow_lo = lo;
	p->follow_hi = hi;
	atomic_store_explicit(&p->tracked_channels, n_trk, memory_order_relaxed);

	if (n_trk == 0) {
		esb_detect_set_focus(p->det, 0, 0);
		atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
		p->follow_in_chase = 0;
		p->follow_probe_until = 0;
		return;
	}
	if (p->follow_next_scan == 0)
		p->follow_next_scan = newest + probe_period;

	if (new_ch && p->follow_in_chase) {
		/* New hop channel just locked — keep discovery open 80 ms for sibling hops, then re-lock. */
		int64_t soon = newest + (int64_t)llround(0.08 * p->cfg.fs);

		if (p->follow_scan_until > soon)
			p->follow_scan_until = soon;
		p->follow_in_chase = 0;
	}
	if (need_chase && newest >= p->follow_scan_until && newest - p->follow_last_chase >= chase_cool) {
		p->follow_scan_until = newest + chase_dur;
		p->follow_last_chase = newest;
		p->follow_in_chase = 1;
		p->follow_probe_until = 0;
	}
	if (newest < p->follow_scan_until) {
		esb_detect_set_focus(p->det, 0, 0);
		atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
		return;
	}
	p->follow_in_chase = 0;

	int q_hi_qd = atomic_load_explicit(&p->q_depth, memory_order_relaxed);

	if (newest < p->follow_probe_until) {
		if (q_hi_qd >= 8) {
			p->follow_probe_until = newest;
			p->follow_probe_lo = 0;
			p->follow_probe_hi = 0;
		} else {
			esb_detect_set_focus(p->det, lo | p->follow_probe_lo, hi | p->follow_probe_hi);
			atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
			return;
		}
	}
	if (newest >= p->follow_next_scan) {
		if (q_hi_qd >= 4) {
			p->follow_next_scan = newest + probe_defer;
		} else {
			follow_pick_probe_slice(p, newest, keep_samp, lo, hi,
						&p->follow_probe_lo, &p->follow_probe_hi);
			p->follow_next_scan = newest + probe_period;
			if ((p->follow_probe_lo | p->follow_probe_hi) != 0) {
				p->follow_probe_until = newest + probe_dur;
				esb_detect_set_focus(p->det, lo | p->follow_probe_lo, hi | p->follow_probe_hi);
				atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
				return;
			}
		}
	}
	esb_detect_set_focus(p->det, lo, hi);
	atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
}

static void *detector_main(void *arg)
{
	struct esb_pipe *p = arg;
	const struct timespec nap = { .tv_nsec = 200000 };
	const uint32_t n_slices = p->view.n_slices;
	const uint64_t slice_samples = (uint64_t)esb_ring_slice_samples(&p->view);
	const int pf_bytes = p->view.dual_rx ? 2048 : 1024;
	const int pace_replay = (p->view.final && p->cfg.drop_s < 1e8 && p->cfg.fs > 0.0);
	struct timespec pace_next = { 0 };
	uint64_t stride = (uint64_t)esb_detect_stride(p->det);
	uint64_t seq = p->start_seq;
	uint64_t last_expire = 0;

	if (stride < 1)
		stride = 1;
	if (stride > 1 && (seq % stride) != 0)
		seq += stride - (seq % stride);

	exclude_pump_cpu(p->cfg.pump_cpu);
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -10);
	if (pace_replay)
		clock_gettime(CLOCK_MONOTONIC, &pace_next);
	for (;;) {
		if (atomic_load_explicit(&p->quit, memory_order_relaxed))
			break;
		uint64_t upto = atomic_load_explicit(&p->drain_upto, memory_order_acquire);

		if (upto && seq >= upto)
			break;

		uint64_t done = esb_ring_completed(&p->view);

		if (upto && done > upto)
			done = upto;
		if (seq >= done) {
			if (p->view.final)
				break;
			nanosleep(&nap, NULL);
			continue;
		}
		uint64_t batch_start = seq;
		uint64_t batch_end = done - seq > 16 * stride ? seq + 16 * stride : done;

		while (seq < batch_end && !atomic_load_explicit(&p->quit, memory_order_relaxed)) {
			if (seq + stride < batch_end && n_slices > 0) {
				const uint8_t *nxt = p->view.slices +
						     ((seq + stride) % n_slices) * (uint64_t)ESB_SLICE_BYTES;

				for (int pf = 0; pf < pf_bytes; pf += 64)
					__builtin_prefetch(nxt + pf, 0, 0);
			}
			const uint32_t *words = esb_ring_slice(&p->view, seq);

			if (!words) {
				uint64_t done_now = esb_ring_completed(&p->view);
				uint64_t keep = p->view.n_slices > p->view.slots + 64
							? (uint64_t)(p->view.n_slices - p->view.slots - 64)
							: 0;
				/* If lapped, jump to the fresh head of the ring (full ring headroom for workers)
				 * rather than the expiring tail; if just a single corrupt slice, skip only it. */
				uint64_t jump = (done_now > seq && done_now - seq > keep)
							? (done_now > 8 ? done_now - 8 : done_now)
							: seq + stride;

				if (stride > 1 && (jump % stride) != 0)
					jump -= jump % stride;
				if (jump <= seq)
					jump = seq + stride;
				atomic_fetch_add_explicit(&p->slices_lost, jump - seq, memory_order_relaxed);
				seq = jump;
				esb_detect_reset(p->det);
				break;
			}
			esb_detect_slice(p->det, seq, words);
			atomic_fetch_add_explicit(&p->slices, stride, memory_order_relaxed);
			int64_t newest = (int64_t)((seq + stride) * slice_samples);

			atomic_store_explicit(&p->newest_sample, newest, memory_order_relaxed);
			if ((seq & 255u) < stride && atomic_load_explicit(&p->reorder_count, memory_order_relaxed) > 0)
				flush_reorder(p, 0);
			if ((!p->top_floor_ready && (seq & 63u) < stride) || (seq & 1023u) < stride) {
				follow_tick(p, newest);
				pthread_mutex_lock(&p->meta_lock);
				if (gain_at_locked(p, newest) == 0.0f) {
					int got_any = 0;

					for (int c = 0; c < ESB_NCHAN; c++) {
						float fl = esb_detect_floor(p->det, c);

						if (fl > 0.0f) {
							p->top_floor[c] = fl;
							got_any = 1;
						}
					}
					if (got_any)
						p->top_floor_ready = 1;
				}
				pthread_mutex_unlock(&p->meta_lock);
			}
			seq += stride;

			if (!p->view.final && (seq & 0x3fffu) < stride) {
				uint64_t t_ns = esb_pipe_time_ns(p, newest);

				if (t_ns < last_expire || t_ns > last_expire + 1000000000ull) {
					esb_track_expire(p->trk, t_ns);
					last_expire = t_ns;
				}
			}
		}
		if (pace_replay && seq > batch_start && seq < done &&
		    !atomic_load_explicit(&p->quit, memory_order_relaxed)) {
			int64_t dt_ns = (int64_t)llround((double)((seq - batch_start) * slice_samples) * 1e9 / p->cfg.fs);
			int64_t ns = (int64_t)pace_next.tv_nsec + dt_ns;

			pace_next.tv_sec += (time_t)(ns / 1000000000LL);
			pace_next.tv_nsec = (long)(ns % 1000000000LL);
			struct timespec now;

			clock_gettime(CLOCK_MONOTONIC, &now);
			int64_t rem = (int64_t)(pace_next.tv_sec - now.tv_sec) * 1000000000LL +
				      (int64_t)(pace_next.tv_nsec - now.tv_nsec);
			if (rem > 0) {
				struct timespec sl = {
					.tv_sec = (time_t)(rem / 1000000000LL),
					.tv_nsec = (long)(rem % 1000000000LL),
				};

				nanosleep(&sl, NULL);
			} else {
				pace_next = now;
			}
		}
	}
	/* Flush any bursts still open at end of replay (unless aborting immediately). */
	if (!atomic_load_explicit(&p->quit, memory_order_relaxed))
		esb_detect_slice(p->det, 0, NULL);
	else
		esb_detect_reset(p->det);
	return NULL;
}

static void halt_workers(struct esb_pipe *p)
{
	pthread_mutex_lock(&p->q_lock);
	atomic_store_explicit(&p->quit, 1, memory_order_release);
	pthread_cond_broadcast(&p->q_cv);
	pthread_mutex_unlock(&p->q_lock);

	if (p->det_created) {
		pthread_join(p->det_thread, NULL);
		p->det_created = 0;
	}
	for (int i = 0; i < p->cfg.workers; i++) {
		if (p->workers[i].created) {
			pthread_join(p->workers[i].thread, NULL);
			p->workers[i].created = 0;
		}
	}
	flush_reorder(p, 1);
	p->running = 0;
}

struct esb_pipe *esb_pipe_new(const struct esb_pipe_cfg *cfg, const struct esb_ring_view *view,
			      esb_pcap_fn on_pcap, esb_event_fn on_event, void *ctx)
{
	struct esb_pipe *p = calloc(1, sizeof(*p));

	if (!p || !cfg || !view) {
		free(p);
		return NULL;
	}
	p->cfg = *cfg;
	if (p->cfg.workers < 1)
		p->cfg.workers = 1;
	if (p->cfg.workers > WORKER_MAX)
		p->cfg.workers = WORKER_MAX;
	if (!p->cfg.rate_mask)
		p->cfg.rate_mask = ESB_RATE_MASK_ALL;
	p->view = *view;
	p->on_pcap = on_pcap;
	p->on_event = on_event;
	p->cb_ctx = ctx;

	atomic_store(&p->include_payload, cfg->include_payload ? 1 : 0);
	atomic_store(&p->try_xn297, cfg->scan.try_xn297 ? 1 : 0);
	atomic_store(&p->try_legacy, cfg->scan.try_legacy ? 1 : 0);
	atomic_store(&p->try_crc8, cfg->scan.crc8 ? 1 : 0);
	atomic_store(&p->try_rc_gfsk, cfg->try_rc_gfsk ? 1 : 0);
	atomic_store(&p->try_rc_dsss, cfg->try_rc_dsss ? 1 : 0);
	atomic_store(&p->emit_events, 1);

	struct esb_detect_cfg dcfg = {
		.fs = cfg->fs,
		.lo_hz = cfg->lo_hz,
		.open_db = cfg->open_db > 0.0f ? cfg->open_db : 10.0f,
		.strong_db = cfg->strong_db > 0.0f ? cfg->strong_db : 14.0f,
		.max_us = cfg->max_burst_us > 0.0 ? cfg->max_burst_us : 3200.0,
		.dual_rx = view->dual_rx ? 1 : 0,
	};

	pthread_mutex_init(&p->q_lock, NULL);
	pthread_cond_init(&p->q_cv, NULL);
	pthread_mutex_init(&p->dedup_lock, NULL);
	pthread_mutex_init(&p->out_lock, NULL);
	pthread_mutex_init(&p->meta_lock, NULL);
	aoa_cal_load(&p->aoa_cal,
		     (cfg->aoa_cal_path && *cfg->aoa_cal_path) ? cfg->aoa_cal_path : AOA_RUN_CAL_PATH,
		     AOA_ETC_CAL_PATH);
	aoa_smoother_init(&p->aoa_last_sm, 0.25f);
	p->aoa_last_freq_hz = cfg->lo_hz > 0.0 ? cfg->lo_hz : AOA_NOMINAL_2G4_HZ;

	p->reorder = calloc(REORDER_MAX, sizeof(*p->reorder));
	memcpy(dcfg.chan_mask, cfg->chan_mask, sizeof(dcfg.chan_mask));
	p->det = esb_detect_new(&dcfg, on_burst, p);
	struct esb_track_cfg tcfg = cfg->track;

	tcfg.keep_payload = cfg->include_payload ? 1 : 0;
	p->trk = esb_track_new(&tcfg);
	if (!p->reorder || !p->det || !p->trk)
		goto fail;

	for (int i = 0; i < p->cfg.workers; i++) {
		struct worker *w = &p->workers[i];

		w->p = p;
		atomic_store_explicit(&w->inflight_first, INT64_MAX, memory_order_relaxed);
		w->ddc = esb_ddc_new(&p->view, p->cfg.fs, p->cfg.lo_hz);
		w->iq = malloc(WORKER_MAX_OUT * sizeof(*w->iq));
		w->iq2 = malloc(WORKER_MAX_OUT * sizeof(*w->iq2));
		w->freq = malloc(WORKER_MAX_OUT * sizeof(*w->freq));
		w->pwr = malloc(WORKER_MAX_OUT * sizeof(*w->pwr));
		w->freq_lpf = malloc(WORKER_MAX_OUT * sizeof(*w->freq_lpf));
		w->pwr_lpf = malloc(WORKER_MAX_OUT * sizeof(*w->pwr_lpf));
		w->bits = malloc(WORKER_MAX_BITS);
		w->soft = malloc(WORKER_MAX_BITS * sizeof(*w->soft));
		w->scan_scratch = malloc(ESB_SCAN_SCRATCH_BYTES);
		w->rc_sc = rc_gfsk_scratch_new();
		if (!w->ddc || !w->iq || !w->iq2 || !w->freq || !w->pwr ||
		    !w->freq_lpf || !w->pwr_lpf || !w->bits || !w->soft ||
		    !w->scan_scratch || !w->rc_sc)
			goto fail;
	}
	return p;

fail:
	esb_pipe_free(p);
	return NULL;
}

void esb_pipe_free(struct esb_pipe *p)
{
	if (!p)
		return;
	if (p->running)
		esb_pipe_stop(p);
	for (int i = 0; i < WORKER_MAX; i++) {
		esb_ddc_free(p->workers[i].ddc);
		free(p->workers[i].iq);
		free(p->workers[i].iq2);
		free(p->workers[i].freq);
		free(p->workers[i].pwr);
		free(p->workers[i].freq_lpf);
		free(p->workers[i].pwr_lpf);
		free(p->workers[i].bits);
		free(p->workers[i].soft);
		free(p->workers[i].scan_scratch);
		rc_gfsk_scratch_free(p->workers[i].rc_sc);
	}
	esb_detect_free(p->det);
	esb_track_free(p->trk);
	if (p->reorder) {
		for (int i = 0; i < p->reorder_n; i++)
			free(p->reorder[i].json);
		free(p->reorder);
	}
	pthread_mutex_destroy(&p->q_lock);
	pthread_cond_destroy(&p->q_cv);
	pthread_mutex_destroy(&p->dedup_lock);
	pthread_mutex_destroy(&p->out_lock);
	pthread_mutex_destroy(&p->meta_lock);
	free(p);
}

int esb_pipe_start(struct esb_pipe *p, uint64_t from_seq, uint64_t epoch_ns)
{
	if (!p || p->running)
		return -1;

	pthread_mutex_lock(&p->q_lock);
	p->q_hi_head = p->q_hi_tail = p->q_hi_count = 0;
	memset(p->q_hi_ch_cnt, 0, sizeof(p->q_hi_ch_cnt));
	p->q_lo_head = p->q_lo_tail = p->q_lo_count = 0;
	atomic_store_explicit(&p->q_depth, 0, memory_order_relaxed);
	atomic_store_explicit(&p->quit, 0, memory_order_release);
	p->draining = 0;
	p->start_seq = from_seq;
	atomic_store_explicit(&p->drain_upto, 0, memory_order_release);
	pthread_mutex_unlock(&p->q_lock);

	pthread_mutex_lock(&p->out_lock);
	for (int i = 0; i < p->reorder_n; i++)
		free(p->reorder[i].json);
	p->reorder_n = 0;
	p->last_emit_ns = 0;
	atomic_store_explicit(&p->reorder_count, 0, memory_order_relaxed);
	pthread_mutex_unlock(&p->out_lock);

	for (int c = 0; c < ESB_NCHAN; c++) {
		atomic_store_explicit(&p->ch_win_bursts[c], 0, memory_order_relaxed);
		atomic_store_explicit(&p->ch_win_pkts[c], 0, memory_order_relaxed);
		atomic_store_explicit(&p->ch_short_bursts[c], 0, memory_order_relaxed);
		atomic_store_explicit(&p->ch_short_pkts[c], 0, memory_order_relaxed);
		p->ch_short_seen[c] = 0;
		atomic_store_explicit(&p->ch_last_pkt[c], INT64_MIN / 2, memory_order_relaxed);
		atomic_store_explicit(&p->ch_last_2m[c], INT64_MIN / 2, memory_order_relaxed);
		atomic_store_explicit(&p->ch_last_slow[c], INT64_MIN / 2, memory_order_relaxed);
		p->follow_chased_pkt[c] = 0;
	}
	atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
	atomic_store_explicit(&p->tracked_channels, 0, memory_order_relaxed);
	p->follow_next_scan = 0;
	p->follow_scan_until = 0;
	p->follow_last_chase = INT64_MIN / 2;
	p->follow_in_chase = 0;
	p->follow_lo = 0;
	p->follow_hi = 0;
	p->follow_probe_cursor = 0;
	p->follow_probe_sweep = 0;
	p->follow_probe_until = 0;
	p->follow_probe_lo = 0;
	p->follow_probe_hi = 0;
	p->target_probe_next = 0;
	p->target_probe_until = 0;
	p->target_probe_lo = 0;
	p->target_probe_hi = 0;
	p->target_boost_on = 1;
	atomic_store_explicit(&p->target_snr_lin, 0.0f, memory_order_relaxed);
	if (atomic_load_explicit(&p->target_lock_on, memory_order_acquire)) {
		struct esb_focus_info fi;

		esb_pipe_get_target_focus(p, &fi);
		atomic_store_explicit(&p->target_ch_lo, fi.ch_lo, memory_order_relaxed);
		atomic_store_explicit(&p->target_ch_hi, fi.ch_hi, memory_order_relaxed);
		atomic_store_explicit(&p->tracked_channels, fi.n_channels, memory_order_relaxed);
		if (fi.n_channels > 0) {
			esb_detect_set_target_lock(p->det, ESB_TLOCK_SAFE);
			esb_detect_set_focus(p->det, fi.ch_lo, fi.ch_hi);
			atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
		} else {
			esb_detect_set_target_lock(p->det, ESB_TLOCK_OFF);
			esb_detect_set_focus(p->det, 0, 0);
		}
	} else {
		esb_detect_set_focus(p->det, 0, 0);
	}
	for (int i = 0; i < p->cfg.workers; i++)
		atomic_store_explicit(&p->workers[i].inflight_first, INT64_MAX, memory_order_relaxed);

	pthread_mutex_lock(&p->meta_lock);
	p->clock_set = 0;
	p->clock = (struct gps_clock){ 0 };
	p->top_floor_ready = 0;
	p->epoch_ns = epoch_ns;
	p->epoch_sample = (int64_t)(from_seq * (uint64_t)esb_ring_slice_samples(&p->view));
	pthread_mutex_unlock(&p->meta_lock);

	esb_detect_reset(p->det);

	pthread_attr_t attr;

	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, THREAD_STACK_BYTES);
	for (int i = 0; i < p->cfg.workers; i++) {
		if (pthread_create(&p->workers[i].thread, &attr, worker_main, &p->workers[i])) {
			pthread_attr_destroy(&attr);
			halt_workers(p);
			return -1;
		}
		p->workers[i].created = 1;
	}
	if (pthread_create(&p->det_thread, &attr, detector_main, p)) {
		pthread_attr_destroy(&attr);
		halt_workers(p);
		return -1;
	}
	pthread_attr_destroy(&attr);
	p->det_created = 1;
	p->running = 1;
	return 0;
}

void esb_pipe_stop(struct esb_pipe *p)
{
	if (!p || !p->running)
		return;
	halt_workers(p);
	pthread_mutex_lock(&p->meta_lock);
	p->n_gains = 0;
	pthread_mutex_unlock(&p->meta_lock);
}

void esb_pipe_drain(struct esb_pipe *p, uint64_t upto_seq)
{
	if (!p || !p->running)
		return;
	atomic_store_explicit(&p->drain_upto, upto_seq, memory_order_release);

	if (p->det_created) {
		pthread_join(p->det_thread, NULL);
		p->det_created = 0;
	}
	pthread_mutex_lock(&p->q_lock);
	p->draining = 1;
	pthread_cond_broadcast(&p->q_cv);
	pthread_mutex_unlock(&p->q_lock);

	for (int i = 0; i < p->cfg.workers; i++) {
		if (p->workers[i].created) {
			pthread_join(p->workers[i].thread, NULL);
			p->workers[i].created = 0;
		}
	}
	flush_reorder(p, 1);
	p->running = 0;
}

void esb_pipe_stats(struct esb_pipe *p, struct esb_pipe_stats *out)
{
	memset(out, 0, sizeof(*out));
	if (!p)
		return;
	out->slices = atomic_load(&p->slices);
	out->slices_lost = atomic_load(&p->slices_lost);
	out->bursts = atomic_load(&p->bursts);
	out->bursts_dropped = atomic_load(&p->bursts_dropped);
	out->bursts_lapped = atomic_load(&p->bursts_lapped);
	out->images = esb_detect_images(p->det);
	out->packets = atomic_load(&p->packets);
	out->packets_confirmed = atomic_load(&p->packets_confirmed);
	out->duplicates = atomic_load(&p->duplicates);
	out->rc_gfsk_packets = atomic_load(&p->rc_gfsk_packets);
	out->rc_dsss_packets = atomic_load(&p->rc_dsss_packets);
	out->located = atomic_load(&p->located);
	out->clock_sets = atomic_load(&p->clock_sets);

	uint64_t conv = 0;

	for (int i = 0; i < p->cfg.workers; i++)
		if (p->workers[i].ddc)
			conv += (uint64_t)esb_ddc_converted(p->workers[i].ddc);
	out->converted = conv;

	pthread_mutex_lock(&p->q_lock);
	out->queued = p->q_hi_count + p->q_lo_count;
	pthread_mutex_unlock(&p->q_lock);
	out->tracking = atomic_load_explicit(&p->tracking, memory_order_relaxed);
	out->tracked_channels = atomic_load_explicit(&p->tracked_channels, memory_order_relaxed);
	out->ddc_fast = atomic_load_explicit(&p->ddc_fast, memory_order_relaxed);
	out->ddc_mrc = atomic_load_explicit(&p->ddc_mrc, memory_order_relaxed);
	out->ddc_batched = atomic_load_explicit(&p->ddc_batched, memory_order_relaxed);
	out->ddc_ortho = atomic_load_explicit(&p->ddc_ortho, memory_order_relaxed);
	out->chase_repaired = atomic_load_explicit(&p->chase_repaired, memory_order_relaxed);

	esb_track_counts(p->trk, &out->devices_total, &out->devices_confirmed);
	esb_track_hid_counts(p->trk, &out->hid_devices, &out->hid_unencrypted, &out->mousejack_exposed);
	esb_track_rc_counts(p->trk, &out->rc_devices);
	for (int c = 0; c < ESB_NCHAN; c++) {
		out->floor_dbfs[c] = (float)pwr_to_dbfs((double)esb_detect_floor(p->det, c));
		out->ch_bursts[c] = atomic_load_explicit(&p->ch_bursts[c], memory_order_relaxed);
		out->ch_dropped[c] = atomic_load_explicit(&p->ch_dropped[c], memory_order_relaxed);
		out->ch_packets[c] = atomic_load_explicit(&p->ch_packets[c], memory_order_relaxed);
	}
}

int esb_pipe_take_peak(struct esb_pipe *p)
{
	return p && p->det ? esb_detect_take_peak(p->det) : 0;
}

int esb_pipe_take_clips(struct esb_pipe *p)
{
	return p && p->det ? esb_detect_take_clips(p->det) : 0;
}

int esb_pipe_take_hots(struct esb_pipe *p)
{
	return p && p->det ? esb_detect_take_hots(p->det) : 0;
}

int esb_pipe_fix(struct esb_pipe *p, int64_t at, const struct gps_fix *fix)
{
	int did_set = 0;

	if (!p || !fix)
		return 0;
	pthread_mutex_lock(&p->meta_lock);
	if (p->n_fixes < FIX_LOG) {
		p->fixes[p->n_fixes++] = (struct fix_entry){ .at = at, .fix = *fix };
	} else {
		memmove(&p->fixes[0], &p->fixes[1], (FIX_LOG - 1) * sizeof(p->fixes[0]));
		p->fixes[FIX_LOG - 1] = (struct fix_entry){ .at = at, .fix = *fix };
	}
	if (fix->utc_ns) {
		if (!p->clock_set) {
			p->epoch_ns = fix->utc_ns;
			p->epoch_sample = at;
			p->clock = (struct gps_clock){ 0 };
			p->clock_set = 1;
			did_set = 1;
			atomic_fetch_add(&p->clock_sets, 1);
		} else {
			double dt_s = (double)(at - p->epoch_sample) / p->cfg.fs;
			int64_t cur_ns = (int64_t)p->epoch_ns + (int64_t)llround(dt_s * 1e9);
			int64_t off_ns = (int64_t)fix->utc_ns - cur_ns;

			if (gps_clock_off(&p->clock, off_ns)) {
				p->epoch_ns = fix->utc_ns;
				p->epoch_sample = at;
				did_set = 1;
				atomic_fetch_add(&p->clock_sets, 1);
			}
		}
	}
	pthread_mutex_unlock(&p->meta_lock);
	return did_set;
}

int64_t esb_pipe_newest(struct esb_pipe *p)
{
	return p ? atomic_load(&p->newest_sample) : 0;
}

void esb_pipe_gain(struct esb_pipe *p, int64_t at, float less_db)
{
	if (!p)
		return;
	pthread_mutex_lock(&p->meta_lock);
	if (less_db > 0.0f && less_db != ESB_GAIN_UNKNOWN && p->det) {
		for (int c = 0; c < ESB_NCHAN; c++) {
			if (p->top_floor[c] <= 0.0f)
				p->top_floor[c] = esb_detect_floor(p->det, c);
		}
	}
	if (p->n_gains < ESB_GAINS) {
		p->gains[p->n_gains++] = (struct gain_entry){ .at = at, .less_db = less_db };
	} else {
		memmove(&p->gains[0], &p->gains[1], (ESB_GAINS - 1) * sizeof(p->gains[0]));
		p->gains[ESB_GAINS - 1] = (struct gain_entry){ .at = at, .less_db = less_db };
	}
	pthread_mutex_unlock(&p->meta_lock);
}

int esb_pipe_devices_json(struct esb_pipe *p, char *dst, size_t cap)
{
	if (!p || !p->trk) {
		struct esb_sb sb;

		esb_sb_init(&sb, dst, cap);
		esb_sb_puts(&sb, "[]");
		return (int)sb.len;
	}
	uint64_t now_ns = p->view.final ? 0 : esb_pipe_time_ns(p, esb_pipe_newest(p));
	struct aoa_cal cal;

	pthread_mutex_lock(&p->meta_lock);
	cal = p->aoa_cal;
	pthread_mutex_unlock(&p->meta_lock);
	return esb_track_json_aoa(p->trk, &cal, dst, cap, now_ns);
}

int esb_pipe_rc_json(struct esb_pipe *p, char *dst, size_t cap)
{
	if (!p || !p->trk) {
		struct esb_sb sb;

		esb_sb_init(&sb, dst, cap);
		esb_sb_puts(&sb, "[]");
		return (int)sb.len;
	}
	uint64_t now_ns = p->view.final ? 0 : esb_pipe_time_ns(p, esb_pipe_newest(p));
	struct aoa_cal cal;

	pthread_mutex_lock(&p->meta_lock);
	cal = p->aoa_cal;
	pthread_mutex_unlock(&p->meta_lock);
	return esb_track_rc_json_aoa(p->trk, &cal, dst, cap, now_ns);
}

void esb_pipe_set_aoa_cal(struct esb_pipe *p, const struct aoa_cal *cal)
{
	if (!p || !cal)
		return;
	pthread_mutex_lock(&p->meta_lock);
	p->aoa_cal = *cal;
	pthread_mutex_unlock(&p->meta_lock);
}

int esb_pipe_get_aoa_target_phase(struct esb_pipe *p, const char *addr_hex,
				  float *raw_phase_rad, float *coherence, double *freq_hz)
{
	if (!p)
		return -1;
	if (addr_hex && *addr_hex) {
		int ch = 0;

		if (esb_track_get_raw_phase(p->trk, addr_hex, raw_phase_rad, coherence, &ch) != 0)
			return -1;
		if (freq_hz)
			*freq_hz = esb_channel_hz(ch);
		return 0;
	}
	pthread_mutex_lock(&p->meta_lock);
	int rc = aoa_smoother_get_phase(&p->aoa_last_sm, raw_phase_rad, coherence);

	if (rc == 0 && freq_hz)
		*freq_hz = p->aoa_last_freq_hz;
	pthread_mutex_unlock(&p->meta_lock);
	return rc;
}

int esb_pipe_get_aoa_last(struct esb_pipe *p, struct aoa_estimate *out)
{
	if (!p || !out)
		return -1;
	pthread_mutex_lock(&p->meta_lock);
	int rc = aoa_smoother_estimate(&p->aoa_last_sm, &p->aoa_cal, AOA_BAND_2G4,
				       p->aoa_last_freq_hz, out);
	pthread_mutex_unlock(&p->meta_lock);
	return rc;
}

void esb_pipe_clear_devices(struct esb_pipe *p)
{
	if (p && p->trk)
		esb_track_clear(p->trk);
}

void esb_pipe_set_flags(struct esb_pipe *p, int include_payload, int try_xn297, int try_legacy, int crc8)
{
	if (!p)
		return;
	if (include_payload >= 0) {
		atomic_store(&p->include_payload, include_payload ? 1 : 0);
		esb_track_set_keep_payload(p->trk, include_payload ? 1 : 0);
	}
	if (try_xn297 >= 0)
		atomic_store(&p->try_xn297, try_xn297 ? 1 : 0);
	if (try_legacy >= 0)
		atomic_store(&p->try_legacy, try_legacy ? 1 : 0);
	if (crc8 >= 0)
		atomic_store(&p->try_crc8, crc8 ? 1 : 0);
}

void esb_pipe_set_rc_gfsk(struct esb_pipe *p, int enable)
{
	if (p)
		atomic_store(&p->try_rc_gfsk, enable ? 1 : 0);
}

void esb_pipe_set_rc_dsss(struct esb_pipe *p, int enable)
{
	if (p)
		atomic_store(&p->try_rc_dsss, enable ? 1 : 0);
}

void esb_pipe_set_target_focus(struct esb_pipe *p, const char *addr_hex,
			       uint64_t extra_lo, uint64_t extra_hi)
{
	if (!p)
		return;
	uint8_t pfx[ESB_ADDR_MAX] = { 0 };
	int plen = 0;
	char norm[12] = "";

	if (addr_hex && *addr_hex) {
		size_t slen = strlen(addr_hex);

		if (slen >= 2 && slen <= ESB_ADDR_MAX * 2 && (slen & 1u) == 0) {
			int ok = 1;

			for (size_t i = 0; i < slen; i += 2) {
				int hi = hex_nibble(addr_hex[i]);
				int lo = hex_nibble(addr_hex[i + 1]);

				if (hi < 0 || lo < 0) {
					ok = 0;
					break;
				}
				pfx[plen++] = (uint8_t)((hi << 4) | lo);
				norm[i] = "0123456789abcdef"[hi];
				norm[i + 1] = "0123456789abcdef"[lo];
			}
			if (ok)
				norm[slen] = '\0';
			else
				plen = 0;
		}
	}

	int active = (plen > 0 || (extra_lo | extra_hi) != 0);

	pthread_mutex_lock(&p->meta_lock);
	p->target_focus_active = active;
	snprintf(p->target_focus_addr, sizeof(p->target_focus_addr), "%s", plen > 0 ? norm : "");
	memcpy(p->target_focus_prefix, pfx, ESB_ADDR_MAX);
	p->target_focus_prefix_len = plen;
	p->target_extra_lo = extra_lo;
	p->target_extra_hi = extra_hi;
	pthread_mutex_unlock(&p->meta_lock);

	atomic_store_explicit(&p->target_pfx_val, pack_addr_prefix(pfx, plen), memory_order_relaxed);
	atomic_store_explicit(&p->target_pfx_len, plen, memory_order_relaxed);
	atomic_store_explicit(&p->target_lock_on, active, memory_order_release);

	if (active) {
		struct esb_focus_info fi;

		esb_pipe_get_target_focus(p, &fi);
		atomic_store_explicit(&p->target_ch_lo, fi.ch_lo, memory_order_relaxed);
		atomic_store_explicit(&p->target_ch_hi, fi.ch_hi, memory_order_relaxed);
		atomic_store_explicit(&p->target_last_pkt, esb_pipe_newest(p), memory_order_relaxed);
		atomic_store_explicit(&p->target_scan_until, 0, memory_order_relaxed);
		atomic_store_explicit(&p->target_last_scan, 0, memory_order_relaxed);
		atomic_store_explicit(&p->target_snr_lin, 0.0f, memory_order_relaxed);
		atomic_store_explicit(&p->tracked_channels, fi.n_channels, memory_order_relaxed);
		if (p->det) {
			if (fi.n_channels > 0) {
				esb_detect_set_target_lock(p->det, ESB_TLOCK_SAFE);
				esb_detect_set_focus(p->det, fi.ch_lo, fi.ch_hi);
				atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
			} else {
				esb_detect_set_target_lock(p->det, ESB_TLOCK_OFF);
				esb_detect_set_focus(p->det, 0, 0);
				atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
			}
		}
	} else {
		atomic_store_explicit(&p->target_ch_lo, 0, memory_order_relaxed);
		atomic_store_explicit(&p->target_ch_hi, 0, memory_order_relaxed);
		atomic_store_explicit(&p->target_snr_lin, 0.0f, memory_order_relaxed);
		if (p->det) {
			esb_detect_set_target_lock(p->det, ESB_TLOCK_OFF);
			if (!p->cfg.follow) {
				esb_detect_set_focus(p->det, 0, 0);
				atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
				atomic_store_explicit(&p->tracked_channels, 0, memory_order_relaxed);
			}
		}
	}
}

void esb_pipe_get_target_focus(struct esb_pipe *p, struct esb_focus_info *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!p)
		return;

	uint8_t pfx[ESB_ADDR_MAX];
	int plen = 0;
	uint64_t elo = 0, ehi = 0;

	pthread_mutex_lock(&p->meta_lock);
	out->active = p->target_focus_active;
	snprintf(out->addr, sizeof(out->addr), "%s", p->target_focus_addr);
	memcpy(pfx, p->target_focus_prefix, ESB_ADDR_MAX);
	plen = p->target_focus_prefix_len;
	elo = p->target_extra_lo;
	ehi = p->target_extra_hi;
	pthread_mutex_unlock(&p->meta_lock);

	if (!out->active)
		return;

	uint64_t tlo = elo, thi = ehi;

	if (plen > 0 && p->trk) {
		uint64_t mlo = 0, mhi = 0;

		esb_track_focus_mask(p->trk, pfx, plen, &mlo, &mhi);
		tlo |= mlo;
		thi |= mhi;
	}
	intersect_cfg_chan_mask(p, &tlo, &thi);
	/* Keep only valid channel bits 0..125 (bits 0..61 in hi). */
	thi &= (1ull << (ESB_NCHAN - 64)) - 1ull;
	out->ch_lo = tlo;
	out->ch_hi = thi;
	out->n_channels = __builtin_popcountll(tlo) + __builtin_popcountll(thi);
}

void esb_pipe_set_emit_events(struct esb_pipe *p, int enable)
{
	if (p)
		atomic_store_explicit(&p->emit_events, enable ? 1 : 0, memory_order_relaxed);
}
