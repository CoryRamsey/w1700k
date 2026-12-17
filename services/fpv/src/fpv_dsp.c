// SPDX-License-Identifier: MIT
/*
 * Analog 5.8 GHz & 2.4 GHz FPV FM video DSP pipeline:
 *   1. MT7996 14-bit raw IQ slice unpack (single-RX and dual-RX coherent diversity)
 *   2. 7-tap half-band /2 decimation (40 -> 20 Msps) + SNR-weighted dual-RX diversity
 *   3. Quadrature FM discriminator (phase-difference atan2f, linear across +/-10 MHz)
 *   4. Baseband LPF (/2 -> 10 Msps CVBS) + rolling AFC + H-sync autocorrelation scanner
 *   5. Flywheel H-sync & V-sync PLL + NTSC/PAL auto-detection + Y8/YUV420 decoder
 *   6. Real synthetic NTSC/PAL FM modulator (--demo & unit tests) with color bars + OSD
 */
#if defined(__GNUC__) && !defined(__clang__)
/* The per-sample loops below must vectorize to keep up with 40 Msps on a Cortex-A53. */
#pragma GCC optimize("O3")
#endif
#include "fpv.h"
#include "hw/mt7996/iq_format.h"

#include <math.h>
#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define FPV_SCAN_RING_CAP  20000  /* 2.0 ms @ 10 Msps (~31 video lines) */
#define FPV_FM_DEV_HZ      4000000.0
#define FPV_DC_ALPHA       (1.0f / 16384.0f) /* IQ DC tracker, ~0.8 ms @ 20 Msps */
#define FPV_FM_RAD_PER_V   ((float)(2.0 * M_PI * FPV_FM_DEV_HZ / FPV_FM_FS_HZ))

static inline float clampf(float x, float lo, float hi)
{
	return x < lo ? lo : (x > hi ? hi : x);
}

static inline uint8_t clamp_u8(float x)
{
	if (x <= 0.0f)
		return 0;
	if (x >= 255.0f)
		return 255;
	return (uint8_t)(x + 0.5f);
}

/*
 * Unpack an 8192-byte MT7996 IQ slice (2048 32-bit sample words) using the
 * hardware bit layout in include/hw/mt7996/iq_format.h:
 *   - Each 32-bit word packs signed 14-bit I in [29:16] and Q in [13:0]
 *     (I + jQ at +f corresponds to RF LO + f with no spectral inversion).
 *   - Single-RX (64->128 packer): 2048 sequential words -> 2048 pairs on ch0.
 *   - Dual-RX (no packer, 512 x 128-bit beats): each 4-word beat holds
 *     [w0, w1 = path 0 t, t+1; w2, w3 = path 1 t, t+1] -> 1024 pairs/channel.
 */
void fpv_unpack_mt7996_slice(const uint8_t *slice, int16_t *out_ch0, int16_t *out_ch1,
			     int dual_rx, int *n_pairs_out)
{
	const uint32_t *w = (const uint32_t *)slice;

	if (!dual_rx) {
		for (int i = 0; i < FPV_SLICE_SAMPLES; i++) {
			uint32_t word = w[i];

			out_ch0[2 * i]     = (int16_t)MT7996_IQ_GET_I(word);
			out_ch0[2 * i + 1] = (int16_t)MT7996_IQ_GET_Q(word);
		}
		if (n_pairs_out)
			*n_pairs_out = FPV_SLICE_SAMPLES;
		return;
	}
	int beats = FPV_SLICE_SAMPLES / 4;

	for (int b = 0; b < beats; b++) {
		uint32_t w0 = w[4 * b + 0];
		uint32_t w1 = w[4 * b + 1];
		int s0 = 2 * b;
		int s1 = s0 + 1;

		out_ch0[2 * s0]     = (int16_t)MT7996_IQ_GET_I(w0);
		out_ch0[2 * s0 + 1] = (int16_t)MT7996_IQ_GET_Q(w0);
		out_ch0[2 * s1]     = (int16_t)MT7996_IQ_GET_I(w1);
		out_ch0[2 * s1 + 1] = (int16_t)MT7996_IQ_GET_Q(w1);
		if (out_ch1) {
			uint32_t w2 = w[4 * b + 2];
			uint32_t w3 = w[4 * b + 3];

			out_ch1[2 * s0]     = (int16_t)MT7996_IQ_GET_I(w2);
			out_ch1[2 * s0 + 1] = (int16_t)MT7996_IQ_GET_Q(w2);
			out_ch1[2 * s1]     = (int16_t)MT7996_IQ_GET_I(w3);
			out_ch1[2 * s1 + 1] = (int16_t)MT7996_IQ_GET_Q(w3);
		}
	}
	if (n_pairs_out)
		*n_pairs_out = beats * 2;
}

int fpv_demod_init(struct fpv_demod *d, int req_std, int color_mode)
{
	if (!d)
		return -1;
	memset(d, 0, sizeof(*d));
	d->req_std = req_std;
	d->color_mode = color_mode;
	d->detected_std = (req_std == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	d->line_period = (d->detected_std == FPV_STD_PAL) ? FPV_PAL_LINE_SAMPLES : FPV_NTSC_LINE_SAMPLES;
	d->sync_min = -0.30f;
	d->white_max = 1.00f;
	d->blank_lvl = 0.0f;
	d->scan_ring_cap = FPV_SCAN_RING_CAP;
	d->scan_ring = calloc((size_t)d->scan_ring_cap, sizeof(float));
	if (!d->scan_ring)
		return -1;
	memset(d->work_y, 16, sizeof(d->work_y));
	memset(d->work_u, 128, sizeof(d->work_u));
	memset(d->work_v, 128, sizeof(d->work_v));
	return 0;
}

void fpv_demod_free(struct fpv_demod *d)
{
	if (!d)
		return;
	free(d->scan_ring);
	d->scan_ring = NULL;
	d->scan_ring_cap = 0;
}

void fpv_demod_reset(struct fpv_demod *d)
{
	if (!d)
		return;
	float *ring = d->scan_ring;
	int cap = d->scan_ring_cap;
	int req = d->req_std;
	int col = d->color_mode;

	memset(d, 0, sizeof(*d));
	d->scan_ring = ring;
	d->scan_ring_cap = cap;
	d->req_std = req;
	d->color_mode = col;
	d->detected_std = (req == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	d->line_period = (d->detected_std == FPV_STD_PAL) ? FPV_PAL_LINE_SAMPLES : FPV_NTSC_LINE_SAMPLES;
	d->sync_min = -0.30f;
	d->white_max = 1.00f;
	d->blank_lvl = 0.0f;
	if (ring && cap > 0)
		memset(ring, 0, (size_t)cap * sizeof(float));
	memset(d->work_y, 16, sizeof(d->work_y));
	memset(d->work_u, 128, sizeof(d->work_u));
	memset(d->work_v, 128, sizeof(d->work_v));
}

/* Normalized lag autocorrelation of negative sync-tip pulses at lag L. */
static float sync_lag_corr(const float *x, int n, int lag, float thr, float duty)
{
	if (lag <= 0 || lag >= n - 64)
		return 0.0f;
	double num = 0.0, e0 = 0.0, e1 = 0.0;
	int lim = n - lag;

	for (int i = 0; i < lim; i += 2) {
		double a = (x[i] < thr ? 1.0 : 0.0) - (double)duty;
		double b = (x[i + lag] < thr ? 1.0 : 0.0) - (double)duty;

		num += a * b;
		e0 += a * a;
		e1 += b * b;
	}
	double den = sqrt(e0 * e1);

	if (den < 1e-6)
		return 0.0f;
	return (float)(num / den);
}

/*
 * H-Sync periodicity detector: extracts negative sync-tip pulses (invariant to scene
 * luminance / vertical bars) and compares normalized autocorrelation at exact
 * NTSC (15.734 kHz -> 636/1271/3178) and PAL (15.625 kHz -> 640/1280/3200) lags
 * against off-period lags (512, 576, 710).
 */
void fpv_detect_hsync(const float *cvbs, int n, struct fpv_hsync_result *out)
{
	memset(out, 0, sizeof(*out));
	if (!cvbs || n < 4096)
		return;

	float vmin = cvbs[0], vmax = cvbs[0];

	for (int i = 1; i < n; i += 2) {
		if (cvbs[i] < vmin) vmin = cvbs[i];
		if (cvbs[i] > vmax) vmax = cvbs[i];
	}
	float span = vmax - vmin;

	if (span < 0.08f)
		return;

	float thr = vmin + 0.16f * span;
	int below = 0, total = 0;

	for (int i = 0; i < n; i += 2) {
		if (cvbs[i] < thr)
			below++;
		total++;
	}
	float duty = (float)below / (float)(total > 0 ? total : 1);

	/* Valid CVBS sync duty cycle is ~5%..25% (7.4% nominal H-sync + V-sync lines) */
	if (duty < 0.015f || duty > 0.45f)
		return;

	float r_ntsc1 = sync_lag_corr(cvbs, n, 636, thr, duty);
	float r_ntsc2 = sync_lag_corr(cvbs, n, 1271, thr, duty);
	float r_ntsc5 = sync_lag_corr(cvbs, n, 3178, thr, duty);

	float r_pal1  = sync_lag_corr(cvbs, n, 640, thr, duty);
	float r_pal2  = sync_lag_corr(cvbs, n, 1280, thr, duty);
	float r_pal5  = sync_lag_corr(cvbs, n, 3200, thr, duty);

	float r_off1 = sync_lag_corr(cvbs, n, 512, thr, duty);
	float r_off2 = sync_lag_corr(cvbs, n, 576, thr, duty);
	float r_off3 = sync_lag_corr(cvbs, n, 710, thr, duty);
	float off_max = r_off1;

	if (r_off2 > off_max) off_max = r_off2;
	if (r_off3 > off_max) off_max = r_off3;
	if (off_max < 0.0f) off_max = 0.0f;

	float s_ntsc = 0.35f * r_ntsc1 + 0.30f * r_ntsc2 + 0.35f * r_ntsc5 - 0.50f * off_max;
	float s_pal  = 0.35f * r_pal1  + 0.30f * r_pal2  + 0.35f * r_pal5  - 0.50f * off_max;

	out->ntsc_score = clampf(s_ntsc, 0.0f, 1.0f);
	out->pal_score  = clampf(s_pal,  0.0f, 1.0f);

	if (out->ntsc_score >= out->pal_score) {
		out->best_score = out->ntsc_score;
		out->detected_std = (out->best_score >= 0.35f) ? FPV_STD_NTSC : FPV_STD_AUTO;
	} else {
		out->best_score = out->pal_score;
		out->detected_std = (out->best_score >= 0.35f) ? FPV_STD_PAL : FPV_STD_AUTO;
	}
	out->video_detected = (out->best_score >= 0.35f) ? 1 : 0;
}

/* Subcarrier reference tables over one line of 10 Msps samples (built once per standard). */
static void sc_tables(struct fpv_demod *d)
{
	if (d->sc_std == d->detected_std + 1)
		return;
	double sc_w = 2.0 * M_PI *
		((d->detected_std == FPV_STD_PAL) ? FPV_PAL_SC_HZ : FPV_NTSC_SC_HZ) / FPV_CVBS_FS_HZ;

	for (int i = 0; i < 704; i++) {
		d->sc_cos[i] = (float)cos(sc_w * (double)i);
		d->sc_sin[i] = (float)sin(sc_w * (double)i);
	}
	d->sc_std = d->detected_std + 1;
}

/* Rasterize one decoded CVBS line into working YUV420 frame buffer. */
static void rasterize_line(struct fpv_demod *d, int active_row)
{
	if (active_row < 0 || active_row >= FPV_FRAME_H)
		return;
	int n = d->line_buf_len;

	if (n < 560)
		return;
	const float *lb = d->line_buf;

	/* Measure back-porch blanking level (55..85 samples = 5.5..8.5 us after H-sync edge) */
	float bp_sum = 0.0f;

	for (int i = 55; i < 85; i++)
		bp_sum += lb[i];
	d->blank_lvl = 0.90f * d->blank_lvl + 0.10f * (bp_sum * (1.0f / 30.0f));

	/* Sync depth gives automatic gain scale: sync is 40 IRE deep and white 100 IRE above blank */
	float sync_depth = d->blank_lvl - d->sync_min;

	if (sync_depth < 0.08f)
		sync_depth = 0.30f;
	float white_span = sync_depth * 2.5f;
	float inv_white = 1.0f / white_span;
	float blank = d->blank_lvl;

	/* Active video spans 10.5 us .. 61.7 us: 320 pixels from sample 105 in steps of 1.6 */
	uint8_t *y_row = d->work_y + active_row * FPV_FRAME_W;
	float ygain = 219.0f * inv_white;

	for (int x = 0; x < FPV_FRAME_W; x++) {
		int idx = 105 + (x * 8) / 5;

		if (idx >= n - 2)
			idx = n - 2;
		/* 3-tap luma average suppresses chroma subcarrier dot-crawl */
		float raw = 0.25f * lb[idx - 1] + 0.50f * lb[idx] + 0.25f * lb[idx + 1];

		y_row[x] = clamp_u8(16.0f + (raw - blank) * ygain);
	}

	if (active_row & 1)
		return;
	uint8_t *u_row = d->work_u + (active_row / 2) * (FPV_FRAME_W / 2);
	uint8_t *v_row = d->work_v + (active_row / 2) * (FPV_FRAME_W / 2);

	/* Colorburst phase reference in the back porch (samples 53..78 @ 10 Msps) */
	int do_color = d->color_mode;
	float ref_cos = 1.0f, ref_sin = 0.0f;

	if (do_color) {
		float bi = 0.0f, bq = 0.0f;

		sc_tables(d);
		for (int i = 53; i < 78; i++) {
			float v = lb[i] - blank;

			bi += v * d->sc_cos[i];
			bq += v * d->sc_sin[i];
		}
		bi *= 2.0f / 25.0f;
		bq *= 2.0f / 25.0f;
		float burst_amp = sqrtf(bi * bi + bq * bq);

		/* Color killer: require meaningful burst amplitude relative to sync depth */
		if (burst_amp > 0.04f * white_span) {
			/* Colorburst lies along -U (180 deg) in NTSC/PAL; invert to align +U */
			ref_cos = -bi / burst_amp;
			ref_sin = -bq / burst_amp;
		} else {
			do_color = 0;
		}
	}
	if (!do_color) {
		memset(u_row, 128, FPV_FRAME_W / 2);
		memset(v_row, 128, FPV_FRAME_W / 2);
		return;
	}

	float cgain = 0.4f * 224.0f * inv_white;

	for (int x = 0; x < FPV_FRAME_W; x += 2) {
		int idx = 105 + (x * 8) / 5;

		if (idx >= n - 3)
			idx = n - 3;
		float raw = 0.25f * lb[idx - 1] + 0.50f * lb[idx] + 0.25f * lb[idx + 1];
		float ci = 0.0f, cq = 0.0f;

		/* 5-sample quadrature chroma demod centered on idx */
		for (int j = idx - 2; j <= idx + 2; j++) {
			float cv = lb[j] - raw;

			ci += cv * d->sc_cos[j];
			cq += cv * d->sc_sin[j];
		}
		/* Rotate by recovered colorburst phase; V leads U by 90 deg (burst = -U):
		 * cv = U*cos(th) - V*sin(th) */
		u_row[x >> 1] = clamp_u8(128.0f + (ci * ref_cos + cq * ref_sin) * cgain);
		v_row[x >> 1] = clamp_u8(128.0f + (ci * ref_sin - cq * ref_cos) * cgain);
	}
}

/*
 * A field boundary. After an input gap the rows on either side of it come from different
 * moments, so nothing is shown until a real V-sync has passed (or, for a signal whose
 * V-sync is never found, a few free-run boundaries).
 */
static inline void field_done(struct fpv_demod *d, int vsync)
{
	if (d->resync) {
		d->resync = vsync ? 0 : d->resync - 1;
		return;
	}
	d->frame_ready = 1;
	d->frames_decoded++;
}

void fpv_demod_discontinuity(struct fpv_demod *d)
{
	if (!d)
		return;
	d->resync = 3;
	d->frame_ready = 0;
	d->vsync_broad_cnt = 0;
}

/*
 * Sync edge or flywheel timeout at CVBS sample s: the flywheel H-sync / V-sync PLL.
 * The caller has already counted s into line_pos, sync_run and the line buffer.
 */
static __attribute__((noinline)) void cvbs_event(struct fpv_demod *d, float s, int is_sync)
{
	if (is_sync) {
		if (!d->below_sync) {
			d->below_sync = 1;
			/* Falling edge into sync: accept if near expected line period (or unlocking) */
			int min_pos = d->hsync_locked ? (int)(d->line_period - 28.0f) : 520;
			int max_pos = d->hsync_locked ? (int)(d->line_period + 28.0f) : 700;

			if (d->line_pos >= min_pos && d->line_pos <= max_pos) {
				/* Finish previous line */
				int first_active = (d->detected_std == FPV_STD_PAL) ? 23 : 20;
				int row = d->cur_line - first_active;

				if (row >= 0 && row < FPV_FRAME_H)
					rasterize_line(d, row);

				/* Update flywheel PLL line period */
				float err = (float)d->line_pos - d->line_period;

				d->line_period = clampf(d->line_period + 0.08f * err, 625.0f, 650.0f);
				d->hsync_good++;
				d->hsync_miss = 0;
				if (d->hsync_good >= 8)
					d->hsync_locked = 1;

				d->cur_line++;
				d->field_lines++;
				d->line_pos = 0;
				d->line_buf_len = 0;
				d->line_buf[d->line_buf_len++] = s;

				/* Emit frame if field completes without explicit V-sync (free-run fallback).
				 * In AUTO mode allow > 313 lines so PAL V-sync (312 lines) is never preempted. */
				int max_field = (d->req_std == FPV_STD_AUTO) ? 335 :
						((d->detected_std == FPV_STD_PAL) ? 313 : 263);

				if (d->cur_line >= max_field) {
					field_done(d, 0);
					d->cur_line = 0;
				}
			}
		}
	} else {
		if (d->below_sync) {
			/* Rising edge out of sync: classify broad V-sync pulse (>= 18 us = 180 samples) */
			if (d->sync_run >= 180) {
				d->vsync_broad_cnt++;
				if (d->vsync_broad_cnt >= 2 && (d->cur_line > 100 || d->resync)) {
					/* Classify standard from field line count when in AUTO */
					if (d->req_std == FPV_STD_AUTO) {
						if (d->field_lines >= 285 && d->field_lines <= 330) {
							d->detected_std = FPV_STD_PAL;
							d->line_period = FPV_PAL_LINE_SAMPLES;
						} else if (d->field_lines >= 240 && d->field_lines <= 284) {
							d->detected_std = FPV_STD_NTSC;
							d->line_period = FPV_NTSC_LINE_SAMPLES;
						}
					} else {
						d->detected_std = d->req_std;
					}
					d->vsync_locked = 1;
					field_done(d, 1);
					d->cur_line = 0;
					d->field_lines = 0;
					d->vsync_broad_cnt = 0;
				}
			} else if (d->sync_run >= 20 && d->sync_run <= 90) {
				d->vsync_broad_cnt = 0;
			}
		}
		d->below_sync = 0;
		d->sync_run = 0;
	}

	/* Flywheel coast if H-sync missed during multipath fade */
	if (d->line_pos >= (int)(d->line_period + 30.0f)) {
		int first_active = (d->detected_std == FPV_STD_PAL) ? 23 : 20;
		int row = d->cur_line - first_active;

		if (row >= 0 && row < FPV_FRAME_H)
			rasterize_line(d, row);
		d->cur_line++;
		d->field_lines++;
		d->line_pos = 0;
		d->line_buf_len = 0;
		d->hsync_miss++;
		if (d->hsync_miss > 40) {
			d->hsync_locked = 0;
			d->hsync_good = 0;
		}
		int max_field = (d->req_std == FPV_STD_AUTO) ? 335 :
				((d->detected_std == FPV_STD_PAL) ? 313 : 263);

		if (d->cur_line >= max_field) {
			field_done(d, 0);
			d->cur_line = 0;
		}
	}
}


/*
 * Feed n 10 Msps CVBS baseband samples. The per-sample work (level trackers, sync slicer,
 * line buffer) runs on locals; the PLL state machine runs only at sync edges and timeouts.
 */
static void cvbs_run(struct fpv_demod *d, const float *x, int n)
{
	float sync_min = d->sync_min, white_max = d->white_max, afc_dc = d->afc_dc;
	int line_pos = d->line_pos, line_buf_len = d->line_buf_len;
	int below_sync = d->below_sync, sync_run = d->sync_run;
	int coast = (int)(d->line_period + 30.0f);
	float *ring = d->scan_ring;
	int ring_pos = d->scan_ring_pos, ring_cap = d->scan_ring_cap;

	for (int i = 0; i < n; i++) {
		float s = x[i];

		/* Record into rolling H-sync autocorrelation ring */
		if (ring && ring_cap > 0) {
			ring[ring_pos++] = s;
			if (ring_pos >= ring_cap) {
				ring_pos = 0;
				d->scan_ring_filled = 1;
			}
		}

		/* Track adaptive sync floor & white ceiling slowly */
		/* Attack is slew-limited: an FM click (a sample or two, volts deep) must not
		 * drag the sync floor away and blind the slicer for the next dozens of lines */
		if (s < sync_min) {
			float t = 0.85f * sync_min + 0.15f * s;

			sync_min = (t < sync_min - 0.01f) ? sync_min - 0.01f : t;
		} else {
			sync_min += 0.00004f * (s - sync_min);
		}
		if (s > white_max) {
			float t = 0.90f * white_max + 0.10f * s;

			white_max = (t > white_max + 0.02f) ? white_max + 0.02f : t;
		} else {
			white_max += 0.00002f * (s - white_max);
		}

		/* Rolling AFC centers sync floor near -0.30 V */
		afc_dc = 0.9999f * afc_dc + 0.0001f * (sync_min + 0.30f);

		float span = white_max - sync_min;

		if (span < 0.25f)
			span = 1.30f;
		int is_sync = (s < sync_min + 0.12f * span);

		if (line_buf_len < 700)
			d->line_buf[line_buf_len++] = s;
		line_pos++;
		sync_run += is_sync;
		if (is_sync != below_sync || line_pos >= coast) {
			d->sync_min = sync_min;
			d->line_pos = line_pos;
			d->line_buf_len = line_buf_len;
			d->sync_run = sync_run;
			cvbs_event(d, s, is_sync);
			line_pos = d->line_pos;
			line_buf_len = d->line_buf_len;
			below_sync = d->below_sync;
			sync_run = d->sync_run;
			coast = (int)(d->line_period + 30.0f);
		}
	}
	d->sync_min = sync_min;
	d->white_max = white_max;
	d->afc_dc = afc_dc;
	d->line_pos = line_pos;
	d->line_buf_len = line_buf_len;
	d->below_sync = below_sync;
	d->sync_run = sync_run;
	d->scan_ring_pos = ring_pos;
}

/* Branch-free atan2f (< 2e-5 rad error) that the compiler can vectorize. */
static inline float atan2_bl(float y, float x)
{
	float ax = fabsf(x), ay = fabsf(y);
	float mx = ax > ay ? ax : ay;
	float mn = ax > ay ? ay : ax;
	float t = mn / (mx + 1e-20f);
	float s = t * t;
	float a = t * (0.9998660f + s * (-0.3302995f + s * (0.1801410f +
		       s * (-0.0851330f + s * 0.0208351f))));

	a = ay > ax ? 1.57079633f - a : a;
	a = x < 0.0f ? 3.14159265f - a : a;
	return y < 0.0f ? -a : a;
}

#define FPV_FM_CHUNK 1024

/*
 * One RX path, one chunk: remove the receiver DC offset (it sits mid-channel when the LO
 * is on the carrier and captures the discriminator once it rivals the signal), measure
 * power, and discriminate into fm[] (volts). Returns the chunk's mean power (full scale 1).
 */
static __attribute__((noinline)) float fm_chunk(struct fpv_demod *d, int ch, const int16_t *iq,
						 int n, float *fm)
{
	float fi[FPV_FM_CHUNK + 1], fq[FPV_FM_CHUNK + 1];
	int32_t si = 0, sq = 0;

	for (int k = 0; k < n; k++) {
		si += iq[2 * k];
		sq += iq[2 * k + 1];
	}
	float a = (float)n * FPV_DC_ALPHA;

	if (a > 1.0f)
		a = 1.0f;
	d->dc_i[ch] += a * ((float)si / (float)n - d->dc_i[ch]);
	d->dc_q[ch] += a * ((float)sq / (float)n - d->dc_q[ch]);
	float dci = d->dc_i[ch], dcq = d->dc_q[ch];

	fi[0] = d->prev_i[ch];
	fq[0] = d->prev_q[ch];
	float p = 0.0f;

	for (int k = 0; k < n; k++) {
		float vi = (float)iq[2 * k] - dci;
		float vq = (float)iq[2 * k + 1] - dcq;

		fi[k + 1] = vi;
		fq[k + 1] = vq;
		p += vi * vi + vq * vq;
	}
	d->prev_i[ch] = fi[n];
	d->prev_q[ch] = fq[n];

	const float inv_rad = 1.0f / FPV_FM_RAD_PER_V;
	int k = 0;

#if defined(__aarch64__) && defined(__ARM_NEON)
	/* The same atan2 as atan2_bl, four samples at a time (reciprocal by Newton steps) */
	for (; k + 4 <= n; k += 4) {
		float32x4_t i1 = vld1q_f32(fi + k + 1), i0 = vld1q_f32(fi + k);
		float32x4_t q1 = vld1q_f32(fq + k + 1), q0 = vld1q_f32(fq + k);
		float32x4_t re = vmlaq_f32(vmulq_f32(i1, i0), q1, q0);
		float32x4_t im = vmlsq_f32(vmulq_f32(q1, i0), i1, q0);
		float32x4_t ax = vabsq_f32(re), ay = vabsq_f32(im);
		float32x4_t mx = vaddq_f32(vmaxq_f32(ax, ay), vdupq_n_f32(1e-20f));
		float32x4_t r = vrecpeq_f32(mx);

		r = vmulq_f32(r, vrecpsq_f32(mx, r));
		r = vmulq_f32(r, vrecpsq_f32(mx, r));
		float32x4_t t = vmulq_f32(vminq_f32(ax, ay), r);
		float32x4_t t2 = vmulq_f32(t, t);
		float32x4_t a4 = vdupq_n_f32(0.0208351f);

		a4 = vmlaq_f32(vdupq_n_f32(-0.0851330f), a4, t2);
		a4 = vmlaq_f32(vdupq_n_f32(0.1801410f), a4, t2);
		a4 = vmlaq_f32(vdupq_n_f32(-0.3302995f), a4, t2);
		a4 = vmlaq_f32(vdupq_n_f32(0.9998660f), a4, t2);
		a4 = vmulq_f32(a4, t);
		a4 = vbslq_f32(vcgtq_f32(ay, ax), vsubq_f32(vdupq_n_f32(1.57079633f), a4), a4);
		a4 = vbslq_f32(vcltzq_f32(re), vsubq_f32(vdupq_n_f32(3.14159265f), a4), a4);
		a4 = vbslq_f32(vcltzq_f32(im), vnegq_f32(a4), a4);
		vst1q_f32(fm + k, vmulq_n_f32(a4, inv_rad));
	}
#endif
	for (; k < n; k++) {
		float re = fi[k + 1] * fi[k] + fq[k + 1] * fq[k];
		float im = fq[k + 1] * fi[k] - fi[k + 1] * fq[k];

		fm[k] = atan2_bl(im, re) * inv_rad;
	}
	return p / ((float)n * 8192.0f * 8192.0f);
}

void fpv_demod_feed_iq20(struct fpv_demod *d, const int16_t *iq0, const int16_t *iq1,
			 int n_pairs, int diversity)
{
	if (!d || !iq0 || n_pairs <= 0)
		return;
	float fm[FPV_FM_CHUNK], fm1[FPV_FM_CHUNK];
	int use1 = (diversity && iq1) ? 1 : 0;

	for (int off = 0; off < n_pairs; off += FPV_FM_CHUNK) {
		int n = n_pairs - off;

		if (n > FPV_FM_CHUNK)
			n = FPV_FM_CHUNK;

		/* Block power estimation for dual-RX diversity selection/MRC */
		float p0 = fm_chunk(d, 0, iq0 + 2 * off, n, fm);
		float blend = 0.15f * (float)n * (1.0f / FPV_FM_CHUNK);

		d->pwr_ema[0] += blend * (p0 - d->pwr_ema[0]);
		if (use1) {
			float p1 = fm_chunk(d, 1, iq1 + 2 * off, n, fm1);

			d->pwr_ema[1] += blend * (p1 - d->pwr_ema[1]);
		} else {
			d->pwr_ema[1] = 0.0f;
		}
		if (use1 && (d->pwr_ema[0] + d->pwr_ema[1]) > 1e-9f) {
			float w0 = d->pwr_ema[0] / (d->pwr_ema[0] + d->pwr_ema[1]);
			float w1 = 1.0f - w0;

			d->active_ch = (d->pwr_ema[1] > d->pwr_ema[0]) ? 1 : 0;
			for (int k = 0; k < n; k++)
				fm[k] = w0 * fm[k] + w1 * fm1[k];
		} else {
			d->active_ch = 0;
		}

		/* /2 baseband box LPF (20 Msps -> 10 Msps CVBS) */
		float cvbs[FPV_FM_CHUNK / 2 + 1];
		int k = 0, nc = 0;

		if (d->bb_decim_phase) {
			d->bb_decim_phase = 0;
			cvbs[nc++] = 0.5f * (d->bb_prev + fm[0]);
			k = 1;
		}
		for (; k + 1 < n; k += 2)
			cvbs[nc++] = 0.5f * (fm[k] + fm[k + 1]);
		cvbs_run(d, cvbs, nc);
		if (k < n) {
			d->bb_prev = fm[k];
			d->bb_decim_phase = 1;
		}
	}
	d->afc_khz = (float)(d->afc_dc * (FPV_FM_DEV_HZ / 1000.0));
}

/*
 * 7-tap half-band /2 decimator: [-1, 0, 9, 16, 9, 0, -1] / 32 (40 -> 20 Msps), at most
 * FPV_FM_CHUNK pairs a call. hist_i/hist_q[0..5] hold the last six input pairs, oldest first.
 */
static int hb_decim2(float hist_i[8], float hist_q[8], int *phase,
		     const int16_t *in, int n_pairs, int16_t *out)
{
	int16_t ext[2 * (6 + FPV_FM_CHUNK)];
	int out_n = 0;

	for (int k = 0; k < 6; k++) {
		ext[2 * k] = (int16_t)hist_i[k];
		ext[2 * k + 1] = (int16_t)hist_q[k];
	}
	memcpy(ext + 12, in, (size_t)n_pairs * 2 * sizeof(int16_t));

	/* Input n is ext pair n + 6; an output falls on every second input */
	for (int n = *phase ? 0 : 1; n < n_pairs; n += 2) {
		const int16_t *e = ext + 2 * n;
		int oi = (-e[12] + 9 * e[8] + 16 * e[6] + 9 * e[4] - e[0]) / 32;
		int oq = (-e[13] + 9 * e[9] + 16 * e[7] + 9 * e[5] - e[1]) / 32;

		out[2 * out_n] = (int16_t)(oi < -32767 ? -32767 : (oi > 32767 ? 32767 : oi));
		out[2 * out_n + 1] = (int16_t)(oq < -32767 ? -32767 : (oq > 32767 ? 32767 : oq));
		out_n++;
	}
	*phase ^= n_pairs & 1;
	for (int k = 0; k < 6; k++) {
		hist_i[k] = (float)ext[2 * (n_pairs + k)];
		hist_q[k] = (float)ext[2 * (n_pairs + k) + 1];
	}
	return out_n;
}

void fpv_demod_feed_iq40(struct fpv_demod *d, const int16_t *iq0, const int16_t *iq1,
			 int n_pairs, int diversity)
{
	if (!d || !iq0 || n_pairs <= 0)
		return;
	int16_t dec0[1024];
	int16_t dec1[1024];
	int off = 0;

	while (off < n_pairs) {
		int chunk = n_pairs - off;

		if (chunk > 1024)
			chunk = 1024;
		int n20 = hb_decim2(d->hb_i[0], d->hb_q[0], &d->hb_phase[0],
				    iq0 + 2 * off, chunk, dec0);
		int n20_1 = 0;

		if (diversity && iq1)
			n20_1 = hb_decim2(d->hb_i[1], d->hb_q[1], &d->hb_phase[1],
					  iq1 + 2 * off, chunk, dec1);
		fpv_demod_feed_iq20(d, dec0, (diversity && iq1 && n20_1 == n20) ? dec1 : NULL,
				    n20, diversity);
		off += chunk;
	}
}

int fpv_demod_take_frame(struct fpv_demod *d, struct fpv_frame *out)
{
	if (!d || !out || !d->frame_ready)
		return 0;
	memcpy(out->y, d->work_y, sizeof(out->y));
	memcpy(out->u, d->work_u, sizeof(out->u));
	memcpy(out->v, d->work_v, sizeof(out->v));
	out->width = FPV_FRAME_W;
	out->height = FPV_FRAME_H;
	out->color = d->color_mode;
	out->std = d->detected_std;
	out->seq = d->frames_decoded;
	d->frame_ready = 0;
	return 1;
}

/* ---- Real Synthetic NTSC/PAL FM Baseband Modulator (--demo & C unit tests) ------------------- */

/* Tiny 5x7 uppercase/digit bitmap font for crisp simulated Betaflight OSD overlay. */
static uint8_t osd_glyph_row(char ch, int row)
{
	if (row < 0 || row >= 7)
		return 0;
	switch (ch) {
	case '0': { static const uint8_t g[7] = { 0x0e,0x11,0x13,0x15,0x19,0x11,0x0e }; return g[row]; }
	case '1': { static const uint8_t g[7] = { 0x04,0x0c,0x04,0x04,0x04,0x04,0x0e }; return g[row]; }
	case '2': { static const uint8_t g[7] = { 0x0e,0x11,0x01,0x06,0x08,0x10,0x1f }; return g[row]; }
	case '3': { static const uint8_t g[7] = { 0x0e,0x11,0x01,0x06,0x01,0x11,0x0e }; return g[row]; }
	case '4': { static const uint8_t g[7] = { 0x02,0x06,0x0a,0x12,0x1f,0x02,0x02 }; return g[row]; }
	case '5': { static const uint8_t g[7] = { 0x1f,0x10,0x1e,0x01,0x01,0x11,0x0e }; return g[row]; }
	case '6': { static const uint8_t g[7] = { 0x06,0x08,0x10,0x1e,0x11,0x11,0x0e }; return g[row]; }
	case '7': { static const uint8_t g[7] = { 0x1f,0x01,0x02,0x04,0x08,0x08,0x08 }; return g[row]; }
	case '8': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x0e,0x11,0x11,0x0e }; return g[row]; }
	case '9': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x0f,0x01,0x02,0x0c }; return g[row]; }
	case 'A': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x1f,0x11,0x11,0x11 }; return g[row]; }
	case 'B': { static const uint8_t g[7] = { 0x1e,0x11,0x11,0x1e,0x11,0x11,0x1e }; return g[row]; }
	case 'C': { static const uint8_t g[7] = { 0x0e,0x11,0x10,0x10,0x10,0x11,0x0e }; return g[row]; }
	case 'E': { static const uint8_t g[7] = { 0x1f,0x10,0x10,0x1e,0x10,0x10,0x1f }; return g[row]; }
	case 'F': { static const uint8_t g[7] = { 0x1f,0x10,0x10,0x1e,0x10,0x10,0x10 }; return g[row]; }
	case 'G': { static const uint8_t g[7] = { 0x0e,0x11,0x10,0x17,0x11,0x11,0x0f }; return g[row]; }
	case 'I': { static const uint8_t g[7] = { 0x0e,0x04,0x04,0x04,0x04,0x04,0x0e }; return g[row]; }
	case 'K': { static const uint8_t g[7] = { 0x11,0x12,0x14,0x18,0x14,0x12,0x11 }; return g[row]; }
	case 'L': { static const uint8_t g[7] = { 0x10,0x10,0x10,0x10,0x10,0x10,0x1f }; return g[row]; }
	case 'M': { static const uint8_t g[7] = { 0x11,0x1b,0x15,0x15,0x11,0x11,0x11 }; return g[row]; }
	case 'N': { static const uint8_t g[7] = { 0x11,0x19,0x15,0x13,0x11,0x11,0x11 }; return g[row]; }
	case 'O': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x11,0x11,0x11,0x0e }; return g[row]; }
	case 'P': { static const uint8_t g[7] = { 0x1e,0x11,0x11,0x1e,0x10,0x10,0x10 }; return g[row]; }
	case 'R': { static const uint8_t g[7] = { 0x1e,0x11,0x11,0x1e,0x14,0x12,0x11 }; return g[row]; }
	case 'S': { static const uint8_t g[7] = { 0x0f,0x10,0x10,0x0e,0x01,0x01,0x1e }; return g[row]; }
	case 'T': { static const uint8_t g[7] = { 0x1f,0x04,0x04,0x04,0x04,0x04,0x04 }; return g[row]; }
	case 'V': { static const uint8_t g[7] = { 0x11,0x11,0x11,0x11,0x11,0x0a,0x04 }; return g[row]; }
	case 'W': { static const uint8_t g[7] = { 0x11,0x11,0x11,0x15,0x15,0x1b,0x11 }; return g[row]; }
	case '.': { static const uint8_t g[7] = { 0x00,0x00,0x00,0x00,0x00,0x0c,0x0c }; return g[row]; }
	case '-': { static const uint8_t g[7] = { 0x00,0x00,0x00,0x1f,0x00,0x00,0x00 }; return g[row]; }
	default: return 0;
	}
}

static int osd_pixel(const char *text, int x, int y, int origin_x, int origin_y, int scale)
{
	int dy = y - origin_y;

	if (dy < -1 || dy >= 7 * scale + 1)
		return 0;
	int dx = x - origin_x;

	if (dx < -1)
		return 0;
	int ch_w = 6 * scale;
	int len = (int)strlen(text);

	if (dx >= len * ch_w + 1)
		return 0;
	if (dy < 0 || dy >= 7 * scale || dx < 0 || dx >= len * ch_w)
		return -1; /* black outline */
	int ci = dx / ch_w;
	int cx = (dx % ch_w) / scale;
	int cy = dy / scale;

	if (cx < 5 && (osd_glyph_row(text[ci], cy) & (1u << (4 - cx))))
		return 1; /* bright white OSD */
	return -1; /* dark OSD shadow box */
}

void fpv_synth_init(struct fpv_synth_state *s, int std, int color, const char *ch_label, int freq_mhz)
{
	memset(s, 0, sizeof(*s));
	s->std = (std == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	s->color = color ? 1 : 0;
	s->freq_mhz = freq_mhz > 0 ? freq_mhz : 5769;
	if (ch_label && ch_label[0]) {
		size_t n = strlen(ch_label);

		if (n >= sizeof(s->ch_label))
			n = sizeof(s->ch_label) - 1;
		memcpy(s->ch_label, ch_label, n);
		s->ch_label[n] = '\0';
	} else {
		memcpy(s->ch_label, "R4", 3);
	}
}

/*
 * Generate genuine FM-modulated complex int16 IQ @ 20.0 Msps of a synthetic
 * NTSC (63.556 us, 262 lines) or PAL (64.0 us, 312 lines) composite CVBS signal
 * with SMPTE color bars + Betaflight-style OSD overlay + moving target reticle.
 */
void fpv_synth_generate_iq20(struct fpv_synth_state *s, int16_t *iq_out, int n_pairs)
{
	/* SMPTE 8 vertical bars: (Y, U, V) normalized to CVBS [0..1] and chroma [-0.4..+0.4] */
	static const float bar_y[8] = { 0.90f, 0.80f, 0.65f, 0.55f, 0.42f, 0.32f, 0.18f, 0.08f };
	static const float bar_u[8] = { 0.00f,-0.32f, 0.14f,-0.18f, 0.18f,-0.14f, 0.32f, 0.00f };
	static const float bar_v[8] = { 0.00f, 0.08f,-0.32f,-0.24f, 0.24f, 0.32f,-0.08f, 0.00f };

	const int total_lines = (s->std == FPV_STD_PAL) ? 312 : 262;
	const int line_s20 = (s->std == FPV_STD_PAL) ? 1280 : 1271; /* samples @ 20 Msps */
	const int first_active = (s->std == FPV_STD_PAL) ? 23 : 20;
	const double sc_w = 2.0 * M_PI *
		((s->std == FPV_STD_PAL) ? FPV_PAL_SC_HZ : FPV_NTSC_SC_HZ) / FPV_FM_FS_HZ;

	for (int i = 0; i < n_pairs; i++) {
		int l = s->line_idx;
		int p = s->sample_in_line; /* 0..line_s20-1 @ 20 Msps (1 us = 20 samples) */
		float cvbs = 0.0f;

		if (l < 3) {
			/* Broad vertical sync lines (27 us low pulses per half-line) */
			int hp = p % (line_s20 / 2);

			cvbs = (hp < 540) ? -0.30f : 0.0f;
		} else if (p < 94) {
			/* Standard 4.7 us H-sync tip (-0.30 V) */
			cvbs = -0.30f;
		} else if (p >= 106 && p < 156) {
			/* Back porch + 2.5 us colorburst along -U */
			if (s->color)
				cvbs = -0.15f * (float)cos(sc_w * (double)p);
			else
				cvbs = 0.0f;
		} else if (p >= 210 && p < 1234 && l >= first_active && l < first_active + FPV_FRAME_H) {
			/* Active video pixel (x in 0..319, y in 0..239) */
			int y = l - first_active;
			int x = ((p - 210) * FPV_FRAME_W) / 1024;
			int bar = (x * 8) / FPV_FRAME_W;

			if (bar > 7) bar = 7;
			float lum = bar_y[bar];
			float u = bar_u[bar];
			float v = bar_v[bar];

			if (s->pattern_id == 1) {
				/* Ascending luminance bars (dark left -> bright right) */
				int rb = 7 - bar;

				lum = bar_y[rb];
				u = -bar_u[rb];
				v = bar_v[rb];
			} else if (s->pattern_id == 2) {
				/* Bright center vertical band with dark flanks */
				int in_mid = (x >= 80 && x < 240);

				lum = in_mid ? 0.88f : 0.14f;
				u = in_mid ? -0.22f : 0.18f;
				v = in_mid ? 0.22f : -0.14f;
			} else if (s->pattern_id == 3) {
				/* Horizontal top-dark / bottom-bright split */
				int bot = (y >= 120);

				lum = bot ? 0.86f : 0.16f;
				u = bot ? 0.20f : -0.20f;
				v = bot ? -0.18f : 0.24f;
			}

			/* Horizontal dark telemetry band at top and bottom + animated reticle */
			if (y >= 12 && y <= 34) {
				lum = 0.10f;
				u = 0.0f;
				v = 0.0f;
			}
			int osd_top = osd_pixel("W1700K FPV", x, y, 16, 16, 2);
			int osd_ch  = osd_pixel(s->ch_label, x, y, 196, 16, 2);
			int osd_std = osd_pixel(s->std == FPV_STD_PAL ? "PAL" : "NTSC", x, y, 256, 16, 2);
			int osd_bat = osd_pixel("15.8V", x, y, 16, 212, 2);
			int osd_sig = osd_pixel("RSSI 98", x, y, 210, 212, 2);
			int hit = osd_top ? osd_top : (osd_ch ? osd_ch : (osd_std ? osd_std : (osd_bat ? osd_bat : osd_sig)));

			if (hit > 0) {
				lum = 0.98f;
				u = 0.0f;
				v = 0.0f;
			} else if (hit < 0) {
				lum = 0.06f;
				u = 0.0f;
				v = 0.0f;
			}

			/* Animated artificial-horizon crosshair + moving bar */
			int cx = 160 + (int)(24.0 * sin((double)s->frame_idx * 0.12));
			int cy = 120 + (int)(10.0 * cos((double)s->frame_idx * 0.09));

			if ((y == cy && x >= cx - 22 && x <= cx + 22 && (x < cx - 5 || x > cx + 5)) ||
			    (x == cx && y >= cy - 10 && y <= cy + 10 && (y < cy - 3 || y > cy + 3))) {
				lum = 0.98f;
				u = 0.0f;
				v = 0.0f;
			}

			if (s->color) {
				double ang = sc_w * (double)p;

				cvbs = lum + u * (float)cos(ang) - v * (float)sin(ang);
			} else {
				cvbs = lum;
			}
			/* 100 IRE white over a 40 IRE (0.30 V) sync is 0.75 V */
			cvbs *= 0.75f;
		} else {
			cvbs = 0.0f;
		}

		/* FM modulate CVBS onto complex carrier (peak deviation = +/-4 MHz) */
		s->fm_phase += (double)cvbs * (double)FPV_FM_RAD_PER_V;
		if (s->fm_phase > M_PI)
			s->fm_phase -= 2.0 * M_PI;
		else if (s->fm_phase < -M_PI)
			s->fm_phase += 2.0 * M_PI;

		iq_out[2 * i]     = (int16_t)(4800.0 * cos(s->fm_phase));
		iq_out[2 * i + 1] = (int16_t)(4800.0 * sin(s->fm_phase));

		s->sample_in_line++;
		if (s->sample_in_line >= line_s20) {
			s->sample_in_line = 0;
			s->line_idx++;
			if (s->line_idx >= total_lines) {
				s->line_idx = 0;
				s->frame_idx++;
			}
		}
	}
}
