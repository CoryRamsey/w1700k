// SPDX-License-Identifier: MIT
/* Wideband sparse burst detector across all 80 ExpressLRS 2.4 GHz channels (elrs.h).
 *
 * At 160 Msps (LO = 2437.9 MHz), a 512-point Hann-windowed FFT yields 312.5 kHz bins:
 * each 1 MHz ELRS channel spans 3 bins (937.5 kHz), cleanly separated from adjacent channels
 * (3.2 bins apart). One look is taken every 4 slices (51.2 us = 8192 samples; 1 sample in 16
 * inspected), catching every burst >= 389 us (FLRC gets ~7 looks, L500 ~29 looks).
 *
 * Uses an in-place split-rail radix-4/2 DIT FFT with ARM64 NEON vector butterflies, 128-bit
 * vld2q_s16 integer unpack/DC/peak/clip tracking, cached inverse-quarter thresholds, 16-bin
 * whole-band floor-lift compensation, compact active/open channel lists, and branchless NEON
 * lower-quartile noise tracking.
 */
#include <math.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include "elrs.h"

#define N_MAX 512
#define HALF_BINS 1			/* 3 bins per channel: centre - 1 .. centre + 1 (937.5 kHz) */
#define QUARTER 0.2877f
#define QUARTER_DUAL 0.5517f		/* 25th percentile of max(0.5*(p0+p1), 0.75*max(p0,p1)) */
#define DUAL_NOISE_MEAN 1.166f		/* E[max(0.5*(p0+p1), 0.75*max(p0,p1))] for unit-mean Exp(1) */
#define ETA 0.015f
#define ETA_DUAL 0.025f			/* updated every 2nd dual-RX look (204.8 us @ 160M) */
#define LOOK_S 51.2e-6			/* 4 slices single-RX @ 160M -> 51.2 us/look (19.5k/s) */
#define LOOK_S_DUAL 102.4e-6		/* 16 slices dual-RX @ 160M -> 102.4 us/look (9.77k/s) */
#define QUIET_LOOKS 2			/* 102 us (single) / 205 us (dual) quiet closes burst */
#define KEEP_DB 3.0f
#define KEEP_MIN 1.4f
#define IMAGE_OVER 12.0f
#define IMAGE_COHERENCE2 0.30f
#define MAX_LOOKS 600			/* ~30.7 ms max burst (longest L50 TOA is 10.8 ms) */
#define PRIME_LOOKS 32			/* ~1.6 ms (single) / ~3.3 ms (dual) priming */
#define CLIP_LEVEL 7800.0f
#define HOT_LEVEL 3800.0f
#define PUBLISH_MASK 15u		/* publish atomic channel floors every ~0.82 ms */
#define PUBLISH_MASK_DUAL 7u

static inline int32_t unpack_iq14_i(uint32_t w)
{
	int32_t v = (int32_t)((w >> 16) & 0x3fffu);

	return (v & 0x2000) ? (v - 0x4000) : v;
}

static inline int32_t unpack_iq14_q(uint32_t w)
{
	int32_t v = (int32_t)(w & 0x3fffu);

	return (v & 0x2000) ? (v - 0x4000) : v;
}

struct elrs_open {
	int open, n_active, strong;
	uint64_t first, last;
	double power, sum_p0, sum_p1;
	float min_p0, min_p1, min2_p0, min2_p1;
	double bw_khz_sum;
	double own, mirror;
	double dot_re, dot_im;
	double own1, mirror1;
	double dot1_re, dot1_im;
};

struct elrs_detect {
	struct elrs_detect_cfg cfg;
	elrs_burst_fn fn;
	void *ctx;
	int dual_rx;
	int slice_samples;		/* time samples per slice per path (1024 dual-RX, 2048 single-RX) */
	int n, log2n;			/* FFT size (512 at 160 Msps, 256 at 80, 128 at 40) */
	int slice_stride;		/* slices between looks (4 single-RX / 16 dual-RX at 160 Msps) */
	int look_samples;		/* capture samples per look */
	int default_max_looks;		/* ~30.7 ms in looks (600 single-RX, 300 dual-RX) */
	int min_active;			/* minimum active looks to emit burst (4 single-RX, 3 dual-RX) */
	uint16_t bitrev[N_MAX];
	float tw_re[N_MAX], tw_im[N_MAX];
	int centre[ELRS_CHANNELS];
	_Atomic int usable[ELRS_CHANNELS];
	int usable_ch[ELRS_CHANNELS];
	int n_usable;
	_Atomic int req_filter_mhz;
	int applied_filter_mhz;
	int open_ch[ELRS_CHANNELS];
	int open_pos[ELRS_CHANNELS];
	int n_open;
	float window[N_MAX], scale, keep, quarter_fac;
	float dual_inv_q_fac, dual_mean_inv_q_fac, noise_e0, noise_e1;
	float quarter[N_MAX], inv_quarter[N_MAX];
	float ch_qsum[ELRS_CHANNELS], ch_open_thr[ELRS_CHANNELS];
	float ch_keep_thr[ELRS_CHANNELS], ch_inv_floor[ELRS_CHANNELS];
	_Atomic float ch_floor[ELRS_CHANNELS];
	float (*prime)[N_MAX];
	float dc_i, dc_q;
	float dc1_i, dc1_q;
	_Atomic int peak;
	_Atomic int clip_looks;
	_Atomic int hot_looks;
	_Atomic int max_looks;
	_Atomic int quiet_looks;
	_Atomic uint64_t images;
	int primed;
	int has_last_look;
	uint64_t look_idx;
	uint64_t look_count;
	struct elrs_open at[ELRS_CHANNELS];
	/* Detector-thread-only weak-signal post-SYNC hop window accumulator (0 idle CPU cost). */
	int probe_state;		/* 0 = idle, 1 = armed, 2 = ready */
	int64_t probe_first, probe_last;
	uint64_t probe_mask_lo;
	uint32_t probe_mask_hi;
	float probe_max_lin;
	float probe_acc[ELRS_CHANNELS];
	double probe_xr[ELRS_CHANNELS], probe_xi[ELRS_CHANNELS];
	double probe_e0[ELRS_CHANNELS], probe_e1[ELRS_CHANNELS];
	int probe_cnt[ELRS_CHANNELS];
	int probe_top[ELRS_HOP_PROBE_TOP];
	int probe_n;
};

static inline void open_add(struct elrs_detect *d, int ch)
{
	if (d->open_pos[ch] < 0) {
		d->open_pos[ch] = d->n_open;
		d->open_ch[d->n_open++] = ch;
	}
}

static inline void open_remove(struct elrs_detect *d, int ch)
{
	int pos = d->open_pos[ch];

	if (pos >= 0) {
		int last_ch = d->open_ch[--d->n_open];

		d->open_ch[pos] = last_ch;
		d->open_pos[last_ch] = pos;
		d->open_pos[ch] = -1;
	}
}

/* Fast in-place split-rail radix-4/2 DIT FFT for N in {64, 128, 256, 512}. */
static void fast_fft(const struct elrs_detect *d, float *restrict re, float *restrict im)
{
	const int n = d->n;

#if defined(__ARM_NEON)
	/* Fused radix-4 pass (stages len=2 and len=4 with zero twiddle multiplies). */
	for (int i = 0; i < n; i += 16) {
		float32x4x4_t xr = vld4q_f32(re + i);
		float32x4x4_t xi = vld4q_f32(im + i);
		float32x4_t t0r = vaddq_f32(xr.val[0], xr.val[1]), t0i = vaddq_f32(xi.val[0], xi.val[1]);
		float32x4_t t1r = vsubq_f32(xr.val[0], xr.val[1]), t1i = vsubq_f32(xi.val[0], xi.val[1]);
		float32x4_t t2r = vaddq_f32(xr.val[2], xr.val[3]), t2i = vaddq_f32(xi.val[2], xi.val[3]);
		float32x4_t t3r = vsubq_f32(xr.val[2], xr.val[3]), t3i = vsubq_f32(xi.val[2], xi.val[3]);
		float32x4x4_t or_ = { .val = { vaddq_f32(t0r, t2r), vaddq_f32(t1r, t3i),
					       vsubq_f32(t0r, t2r), vsubq_f32(t1r, t3i) } };
		float32x4x4_t oi = { .val = { vaddq_f32(t0i, t2i), vsubq_f32(t1i, t3r),
					      vsubq_f32(t0i, t2i), vaddq_f32(t1i, t3r) } };

		vst4q_f32(re + i, or_);
		vst4q_f32(im + i, oi);
	}
	/* Stage len=8 (half=4): twiddles hoisted once. */
	{
		const float32x4_t wr = vld1q_f32(d->tw_re + 4);
		const float32x4_t wi = vld1q_f32(d->tw_im + 4);

		for (int i = 0; i < n; i += 8) {
			float32x4_t ur = vld1q_f32(re + i), ui = vld1q_f32(im + i);
			float32x4_t vr = vld1q_f32(re + i + 4), vi = vld1q_f32(im + i + 4);
			float32x4_t tr = vfmsq_f32(vmulq_f32(vr, wr), vi, wi);
			float32x4_t ti = vfmaq_f32(vmulq_f32(vr, wi), vi, wr);

			vst1q_f32(re + i, vaddq_f32(ur, tr));
			vst1q_f32(im + i, vaddq_f32(ui, ti));
			vst1q_f32(re + i + 4, vsubq_f32(ur, tr));
			vst1q_f32(im + i + 4, vsubq_f32(ui, ti));
		}
	}
	/* Stage len=16 (half=8): twiddles hoisted once. */
	{
		const float32x4_t wr0 = vld1q_f32(d->tw_re + 8), wi0 = vld1q_f32(d->tw_im + 8);
		const float32x4_t wr1 = vld1q_f32(d->tw_re + 12), wi1 = vld1q_f32(d->tw_im + 12);

		for (int i = 0; i < n; i += 16) {
			float32x4_t ur0 = vld1q_f32(re + i), ui0 = vld1q_f32(im + i);
			float32x4_t vr0 = vld1q_f32(re + i + 8), vi0 = vld1q_f32(im + i + 8);
			float32x4_t tr0 = vfmsq_f32(vmulq_f32(vr0, wr0), vi0, wi0);
			float32x4_t ti0 = vfmaq_f32(vmulq_f32(vr0, wi0), vi0, wr0);

			vst1q_f32(re + i, vaddq_f32(ur0, tr0));
			vst1q_f32(im + i, vaddq_f32(ui0, ti0));
			vst1q_f32(re + i + 8, vsubq_f32(ur0, tr0));
			vst1q_f32(im + i + 8, vsubq_f32(ui0, ti0));

			float32x4_t ur1 = vld1q_f32(re + i + 4), ui1 = vld1q_f32(im + i + 4);
			float32x4_t vr1 = vld1q_f32(re + i + 12), vi1 = vld1q_f32(im + i + 12);
			float32x4_t tr1 = vfmsq_f32(vmulq_f32(vr1, wr1), vi1, wi1);
			float32x4_t ti1 = vfmaq_f32(vmulq_f32(vr1, wi1), vi1, wr1);

			vst1q_f32(re + i + 4, vaddq_f32(ur1, tr1));
			vst1q_f32(im + i + 4, vaddq_f32(ui1, ti1));
			vst1q_f32(re + i + 12, vsubq_f32(ur1, tr1));
			vst1q_f32(im + i + 12, vsubq_f32(ui1, ti1));
		}
	}
	/* Fused radix-4 DIT stages for pairs of remaining stages (32+64, 128+256), plus
	 * trailing radix-2 pass for odd power-of-2 N (e.g. N=512 -> len=512). */
	int len = 32;

	for (; len * 2 <= n; len <<= 2) {
		const int q = len >> 1;
		const int len2 = len << 1;
		const float *restrict w1r_tab = d->tw_re + q;
		const float *restrict w1i_tab = d->tw_im + q;
		const float *restrict w2r_tab = d->tw_re + len;
		const float *restrict w2i_tab = d->tw_im + len;

		for (int i = 0; i < n; i += len2) {
			float *restrict r0 = re + i, *restrict i0 = im + i;
			float *restrict r1 = r0 + q, *restrict i1 = i0 + q;
			float *restrict r2 = r0 + 2 * q, *restrict i2 = i0 + 2 * q;
			float *restrict r3 = r0 + 3 * q, *restrict i3 = i0 + 3 * q;

			for (int j = 0; j < q; j += 4) {
				float32x4_t w1r = vld1q_f32(w1r_tab + j), w1i = vld1q_f32(w1i_tab + j);
				float32x4_t w2r = vld1q_f32(w2r_tab + j), w2i = vld1q_f32(w2i_tab + j);
				float32x4_t x0r = vld1q_f32(r0 + j), x0i = vld1q_f32(i0 + j);
				float32x4_t x1r = vld1q_f32(r1 + j), x1i = vld1q_f32(i1 + j);
				float32x4_t x2r = vld1q_f32(r2 + j), x2i = vld1q_f32(i2 + j);
				float32x4_t x3r = vld1q_f32(r3 + j), x3i = vld1q_f32(i3 + j);
				float32x4_t u1r = vfmsq_f32(vmulq_f32(x1r, w1r), x1i, w1i);
				float32x4_t u1i = vfmaq_f32(vmulq_f32(x1r, w1i), x1i, w1r);
				float32x4_t u3r = vfmsq_f32(vmulq_f32(x3r, w1r), x3i, w1i);
				float32x4_t u3i = vfmaq_f32(vmulq_f32(x3r, w1i), x3i, w1r);
				float32x4_t a0r = vaddq_f32(x0r, u1r), a0i = vaddq_f32(x0i, u1i);
				float32x4_t a1r = vsubq_f32(x0r, u1r), a1i = vsubq_f32(x0i, u1i);
				float32x4_t b0r = vaddq_f32(x2r, u3r), b0i = vaddq_f32(x2i, u3i);
				float32x4_t b1r = vsubq_f32(x2r, u3r), b1i = vsubq_f32(x2i, u3i);
				float32x4_t v0r = vfmsq_f32(vmulq_f32(b0r, w2r), b0i, w2i);
				float32x4_t v0i = vfmaq_f32(vmulq_f32(b0r, w2i), b0i, w2r);
				float32x4_t t1r = vfmsq_f32(vmulq_f32(b1r, w2r), b1i, w2i);
				float32x4_t t1i = vfmaq_f32(vmulq_f32(b1r, w2i), b1i, w2r);

				vst1q_f32(r0 + j, vaddq_f32(a0r, v0r));
				vst1q_f32(i0 + j, vaddq_f32(a0i, v0i));
				vst1q_f32(r2 + j, vsubq_f32(a0r, v0r));
				vst1q_f32(i2 + j, vsubq_f32(a0i, v0i));
				vst1q_f32(r1 + j, vaddq_f32(a1r, t1i));
				vst1q_f32(i1 + j, vsubq_f32(a1i, t1r));
				vst1q_f32(r3 + j, vsubq_f32(a1r, t1i));
				vst1q_f32(i3 + j, vaddq_f32(a1i, t1r));
			}
		}
	}
	for (; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = d->tw_re + half;
		const float *restrict wi_tab = d->tw_im + half;

		for (int i = 0; i < n; i += len) {
			float *restrict r0 = re + i, *restrict i0 = im + i;
			float *restrict r1 = r0 + half, *restrict i1 = i0 + half;

			for (int j = 0; j < half; j += 4) {
				float32x4_t wr = vld1q_f32(wr_tab + j), wi = vld1q_f32(wi_tab + j);
				float32x4_t ur = vld1q_f32(r0 + j), ui = vld1q_f32(i0 + j);
				float32x4_t vr = vld1q_f32(r1 + j), vi = vld1q_f32(i1 + j);
				float32x4_t tr = vfmsq_f32(vmulq_f32(vr, wr), vi, wi);
				float32x4_t ti = vfmaq_f32(vmulq_f32(vr, wi), vi, wr);

				vst1q_f32(r0 + j, vaddq_f32(ur, tr));
				vst1q_f32(i0 + j, vaddq_f32(ui, ti));
				vst1q_f32(r1 + j, vsubq_f32(ur, tr));
				vst1q_f32(i1 + j, vsubq_f32(ui, ti));
			}
		}
	}
#else
	for (int i = 0; i < n; i += 4) {
		float x0r = re[i], x0i = im[i];
		float x1r = re[i + 1], x1i = im[i + 1];
		float x2r = re[i + 2], x2i = im[i + 2];
		float x3r = re[i + 3], x3i = im[i + 3];
		float t0r = x0r + x1r, t0i = x0i + x1i;
		float t1r = x0r - x1r, t1i = x0i - x1i;
		float t2r = x2r + x3r, t2i = x2i + x3i;
		float t3r = x2r - x3r, t3i = x2i - x3i;

		re[i] = t0r + t2r;
		im[i] = t0i + t2i;
		re[i + 2] = t0r - t2r;
		im[i + 2] = t0i - t2i;
		re[i + 1] = t1r + t3i;
		im[i + 1] = t1i - t3r;
		re[i + 3] = t1r - t3i;
		im[i + 3] = t1i + t3r;
	}
	for (int len = 8; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = d->tw_re + half;
		const float *restrict wi_tab = d->tw_im + half;

		for (int i = 0; i < n; i += len) {
			float *restrict r0 = re + i, *restrict i0 = im + i;
			float *restrict r1 = r0 + half, *restrict i1 = i0 + half;

			for (int j = 0; j < half; j++) {
				float wr = wr_tab[j], wi = wi_tab[j];
				float vr = r1[j], vi = i1[j];
				float tr = vr * wr - vi * wi;
				float ti = vr * wi + vi * wr;
				float ur = r0[j], ui = i0[j];

				r0[j] = ur + tr;
				i0[j] = ui + ti;
				r1[j] = ur - tr;
				i1[j] = ui - ti;
			}
		}
	}
#endif
}

/* Fused dual-path split-rail FFT for N in {64, 128, 256, 512}: shares every twiddle load across
 * path 0 and path 1, uses fused radix-4 stages (32+64, 128+256) and a trailing radix-2 pass for N=512. */
static void fast_fft_dual(const struct elrs_detect *d,
			  float *restrict re0, float *restrict im0,
			  float *restrict re1, float *restrict im1)
{
#if defined(__ARM_NEON)
	const int n = d->n;

	for (int i = 0; i < n; i += 16) {
		float32x4x4_t ar = vld4q_f32(re0 + i), ai = vld4q_f32(im0 + i);
		float32x4x4_t br = vld4q_f32(re1 + i), bi = vld4q_f32(im1 + i);

		float32x4_t a0r = vaddq_f32(ar.val[0], ar.val[1]), a0i = vaddq_f32(ai.val[0], ai.val[1]);
		float32x4_t a1r = vsubq_f32(ar.val[0], ar.val[1]), a1i = vsubq_f32(ai.val[0], ai.val[1]);
		float32x4_t a2r = vaddq_f32(ar.val[2], ar.val[3]), a2i = vaddq_f32(ai.val[2], ai.val[3]);
		float32x4_t a3r = vsubq_f32(ar.val[2], ar.val[3]), a3i = vsubq_f32(ai.val[2], ai.val[3]);

		float32x4_t b0r = vaddq_f32(br.val[0], br.val[1]), b0i = vaddq_f32(bi.val[0], bi.val[1]);
		float32x4_t b1r = vsubq_f32(br.val[0], br.val[1]), b1i = vsubq_f32(bi.val[0], bi.val[1]);
		float32x4_t b2r = vaddq_f32(br.val[2], br.val[3]), b2i = vaddq_f32(bi.val[2], bi.val[3]);
		float32x4_t b3r = vsubq_f32(br.val[2], br.val[3]), b3i = vsubq_f32(bi.val[2], bi.val[3]);

		float32x4x4_t oar = { .val = { vaddq_f32(a0r, a2r), vaddq_f32(a1r, a3i),
					       vsubq_f32(a0r, a2r), vsubq_f32(a1r, a3i) } };
		float32x4x4_t oai = { .val = { vaddq_f32(a0i, a2i), vsubq_f32(a1i, a3r),
					       vsubq_f32(a0i, a2i), vaddq_f32(a1i, a3r) } };
		float32x4x4_t obr = { .val = { vaddq_f32(b0r, b2r), vaddq_f32(b1r, b3i),
					       vsubq_f32(b0r, b2r), vsubq_f32(b1r, b3i) } };
		float32x4x4_t obi = { .val = { vaddq_f32(b0i, b2i), vsubq_f32(b1i, b3r),
					       vsubq_f32(b0i, b2i), vaddq_f32(b1i, b3r) } };

		vst4q_f32(re0 + i, oar);
		vst4q_f32(im0 + i, oai);
		vst4q_f32(re1 + i, obr);
		vst4q_f32(im1 + i, obi);
	}
	{
		const float32x4_t wr = vld1q_f32(d->tw_re + 4);
		const float32x4_t wi = vld1q_f32(d->tw_im + 4);

		for (int i = 0; i < n; i += 8) {
			float32x4_t u0r = vld1q_f32(re0 + i), u0i = vld1q_f32(im0 + i);
			float32x4_t v0r = vld1q_f32(re0 + i + 4), v0i = vld1q_f32(im0 + i + 4);
			float32x4_t u1r = vld1q_f32(re1 + i), u1i = vld1q_f32(im1 + i);
			float32x4_t v1r = vld1q_f32(re1 + i + 4), v1i = vld1q_f32(im1 + i + 4);
			float32x4_t t0r = vfmsq_f32(vmulq_f32(v0r, wr), v0i, wi);
			float32x4_t t0i = vfmaq_f32(vmulq_f32(v0r, wi), v0i, wr);
			float32x4_t t1r = vfmsq_f32(vmulq_f32(v1r, wr), v1i, wi);
			float32x4_t t1i = vfmaq_f32(vmulq_f32(v1r, wi), v1i, wr);

			vst1q_f32(re0 + i, vaddq_f32(u0r, t0r));
			vst1q_f32(im0 + i, vaddq_f32(u0i, t0i));
			vst1q_f32(re0 + i + 4, vsubq_f32(u0r, t0r));
			vst1q_f32(im0 + i + 4, vsubq_f32(u0i, t0i));
			vst1q_f32(re1 + i, vaddq_f32(u1r, t1r));
			vst1q_f32(im1 + i, vaddq_f32(u1i, t1i));
			vst1q_f32(re1 + i + 4, vsubq_f32(u1r, t1r));
			vst1q_f32(im1 + i + 4, vsubq_f32(u1i, t1i));
		}
	}
	{
		const float32x4_t wr0 = vld1q_f32(d->tw_re + 8), wi0 = vld1q_f32(d->tw_im + 8);
		const float32x4_t wr1 = vld1q_f32(d->tw_re + 12), wi1 = vld1q_f32(d->tw_im + 12);

		for (int i = 0; i < n; i += 16) {
			for (int p = 0; p < 2; p++) {
				float *restrict re = p ? re1 : re0;
				float *restrict im = p ? im1 : im0;
				float32x4_t ur0 = vld1q_f32(re + i), ui0 = vld1q_f32(im + i);
				float32x4_t vr0 = vld1q_f32(re + i + 8), vi0 = vld1q_f32(im + i + 8);
				float32x4_t tr0 = vfmsq_f32(vmulq_f32(vr0, wr0), vi0, wi0);
				float32x4_t ti0 = vfmaq_f32(vmulq_f32(vr0, wi0), vi0, wr0);

				vst1q_f32(re + i, vaddq_f32(ur0, tr0));
				vst1q_f32(im + i, vaddq_f32(ui0, ti0));
				vst1q_f32(re + i + 8, vsubq_f32(ur0, tr0));
				vst1q_f32(im + i + 8, vsubq_f32(ui0, ti0));

				float32x4_t ur1 = vld1q_f32(re + i + 4), ui1 = vld1q_f32(im + i + 4);
				float32x4_t vr1 = vld1q_f32(re + i + 12), vi1 = vld1q_f32(im + i + 12);
				float32x4_t tr1 = vfmsq_f32(vmulq_f32(vr1, wr1), vi1, wi1);
				float32x4_t ti1 = vfmaq_f32(vmulq_f32(vr1, wi1), vi1, wr1);

				vst1q_f32(re + i + 4, vaddq_f32(ur1, tr1));
				vst1q_f32(im + i + 4, vaddq_f32(ui1, ti1));
				vst1q_f32(re + i + 12, vsubq_f32(ur1, tr1));
				vst1q_f32(im + i + 12, vsubq_f32(ui1, ti1));
			}
		}
	}
	int len = 32;

	for (; len * 2 <= n; len <<= 2) {
		const int q = len >> 1;
		const int len2 = len << 1;
		const float *restrict w1r_tab = d->tw_re + q;
		const float *restrict w1i_tab = d->tw_im + q;
		const float *restrict w2r_tab = d->tw_re + len;
		const float *restrict w2i_tab = d->tw_im + len;

		for (int i = 0; i < n; i += len2) {
			float *restrict a0r = re0 + i, *restrict a0i = im0 + i;
			float *restrict a1r = a0r + q, *restrict a1i = a0i + q;
			float *restrict a2r = a0r + 2 * q, *restrict a2i = a0i + 2 * q;
			float *restrict a3r = a0r + 3 * q, *restrict a3i = a0i + 3 * q;
			float *restrict b0r = re1 + i, *restrict b0i = im1 + i;
			float *restrict b1r = b0r + q, *restrict b1i = b0i + q;
			float *restrict b2r = b0r + 2 * q, *restrict b2i = b0i + 2 * q;
			float *restrict b3r = b0r + 3 * q, *restrict b3i = b0i + 3 * q;

			for (int j = 0; j < q; j += 4) {
				float32x4_t w1r = vld1q_f32(w1r_tab + j), w1i = vld1q_f32(w1i_tab + j);
				float32x4_t w2r = vld1q_f32(w2r_tab + j), w2i = vld1q_f32(w2i_tab + j);

				/* Path 0 */
				{
					float32x4_t x0r = vld1q_f32(a0r + j), x0i = vld1q_f32(a0i + j);
					float32x4_t x1r = vld1q_f32(a1r + j), x1i = vld1q_f32(a1i + j);
					float32x4_t x2r = vld1q_f32(a2r + j), x2i = vld1q_f32(a2i + j);
					float32x4_t x3r = vld1q_f32(a3r + j), x3i = vld1q_f32(a3i + j);
					float32x4_t u1r = vfmsq_f32(vmulq_f32(x1r, w1r), x1i, w1i);
					float32x4_t u1i = vfmaq_f32(vmulq_f32(x1r, w1i), x1i, w1r);
					float32x4_t u3r = vfmsq_f32(vmulq_f32(x3r, w1r), x3i, w1i);
					float32x4_t u3i = vfmaq_f32(vmulq_f32(x3r, w1i), x3i, w1r);
					float32x4_t p0r = vaddq_f32(x0r, u1r), p0i = vaddq_f32(x0i, u1i);
					float32x4_t p1r = vsubq_f32(x0r, u1r), p1i = vsubq_f32(x0i, u1i);
					float32x4_t q0r = vaddq_f32(x2r, u3r), q0i = vaddq_f32(x2i, u3i);
					float32x4_t q1r = vsubq_f32(x2r, u3r), q1i = vsubq_f32(x2i, u3i);
					float32x4_t v0r = vfmsq_f32(vmulq_f32(q0r, w2r), q0i, w2i);
					float32x4_t v0i = vfmaq_f32(vmulq_f32(q0r, w2i), q0i, w2r);
					float32x4_t t1r = vfmsq_f32(vmulq_f32(q1r, w2r), q1i, w2i);
					float32x4_t t1i = vfmaq_f32(vmulq_f32(q1r, w2i), q1i, w2r);

					vst1q_f32(a0r + j, vaddq_f32(p0r, v0r));
					vst1q_f32(a0i + j, vaddq_f32(p0i, v0i));
					vst1q_f32(a2r + j, vsubq_f32(p0r, v0r));
					vst1q_f32(a2i + j, vsubq_f32(p0i, v0i));
					vst1q_f32(a1r + j, vaddq_f32(p1r, t1i));
					vst1q_f32(a1i + j, vsubq_f32(p1i, t1r));
					vst1q_f32(a3r + j, vsubq_f32(p1r, t1i));
					vst1q_f32(a3i + j, vaddq_f32(p1i, t1r));
				}
				/* Path 1 (reuses w1r, w1i, w2r, w2i) */
				{
					float32x4_t x0r = vld1q_f32(b0r + j), x0i = vld1q_f32(b0i + j);
					float32x4_t x1r = vld1q_f32(b1r + j), x1i = vld1q_f32(b1i + j);
					float32x4_t x2r = vld1q_f32(b2r + j), x2i = vld1q_f32(b2i + j);
					float32x4_t x3r = vld1q_f32(b3r + j), x3i = vld1q_f32(b3i + j);
					float32x4_t u1r = vfmsq_f32(vmulq_f32(x1r, w1r), x1i, w1i);
					float32x4_t u1i = vfmaq_f32(vmulq_f32(x1r, w1i), x1i, w1r);
					float32x4_t u3r = vfmsq_f32(vmulq_f32(x3r, w1r), x3i, w1i);
					float32x4_t u3i = vfmaq_f32(vmulq_f32(x3r, w1i), x3i, w1r);
					float32x4_t p0r = vaddq_f32(x0r, u1r), p0i = vaddq_f32(x0i, u1i);
					float32x4_t p1r = vsubq_f32(x0r, u1r), p1i = vsubq_f32(x0i, u1i);
					float32x4_t q0r = vaddq_f32(x2r, u3r), q0i = vaddq_f32(x2i, u3i);
					float32x4_t q1r = vsubq_f32(x2r, u3r), q1i = vsubq_f32(x2i, u3i);
					float32x4_t v0r = vfmsq_f32(vmulq_f32(q0r, w2r), q0i, w2i);
					float32x4_t v0i = vfmaq_f32(vmulq_f32(q0r, w2i), q0i, w2r);
					float32x4_t t1r = vfmsq_f32(vmulq_f32(q1r, w2r), q1i, w2i);
					float32x4_t t1i = vfmaq_f32(vmulq_f32(q1r, w2i), q1i, w2r);

					vst1q_f32(b0r + j, vaddq_f32(p0r, v0r));
					vst1q_f32(b0i + j, vaddq_f32(p0i, v0i));
					vst1q_f32(b2r + j, vsubq_f32(p0r, v0r));
					vst1q_f32(b2i + j, vsubq_f32(p0i, v0i));
					vst1q_f32(b1r + j, vaddq_f32(p1r, t1i));
					vst1q_f32(b1i + j, vsubq_f32(p1i, t1r));
					vst1q_f32(b3r + j, vsubq_f32(p1r, t1i));
					vst1q_f32(b3i + j, vaddq_f32(p1i, t1r));
				}
			}
		}
	}
	for (; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = d->tw_re + half;
		const float *restrict wi_tab = d->tw_im + half;

		for (int i = 0; i < n; i += len) {
			float *restrict a0r = re0 + i, *restrict a0i = im0 + i;
			float *restrict a1r = a0r + half, *restrict a1i = a0i + half;
			float *restrict b0r = re1 + i, *restrict b0i = im1 + i;
			float *restrict b1r = b0r + half, *restrict b1i = b0i + half;

			for (int j = 0; j < half; j += 4) {
				float32x4_t wr = vld1q_f32(wr_tab + j), wi = vld1q_f32(wi_tab + j);
				float32x4_t u0r = vld1q_f32(a0r + j), u0i = vld1q_f32(a0i + j);
				float32x4_t v0r = vld1q_f32(a1r + j), v0i = vld1q_f32(a1i + j);
				float32x4_t t0r = vfmsq_f32(vmulq_f32(v0r, wr), v0i, wi);
				float32x4_t t0i = vfmaq_f32(vmulq_f32(v0r, wi), v0i, wr);

				vst1q_f32(a0r + j, vaddq_f32(u0r, t0r));
				vst1q_f32(a0i + j, vaddq_f32(u0i, t0i));
				vst1q_f32(a1r + j, vsubq_f32(u0r, t0r));
				vst1q_f32(a1i + j, vsubq_f32(u0i, t0i));

				float32x4_t u1r = vld1q_f32(b0r + j), u1i = vld1q_f32(b0i + j);
				float32x4_t v1r = vld1q_f32(b1r + j), v1i = vld1q_f32(b1i + j);
				float32x4_t t1r = vfmsq_f32(vmulq_f32(v1r, wr), v1i, wi);
				float32x4_t t1i = vfmaq_f32(vmulq_f32(v1r, wi), v1i, wr);

				vst1q_f32(b0r + j, vaddq_f32(u1r, t1r));
				vst1q_f32(b0i + j, vaddq_f32(u1i, t1i));
				vst1q_f32(b1r + j, vsubq_f32(u1r, t1r));
				vst1q_f32(b1i + j, vsubq_f32(u1i, t1i));
			}
		}
	}
#else
	fast_fft(d, re0, im0);
	fast_fft(d, re1, im1);
#endif
}

/* Exact E[Z]/Q25(Z) for Z = max(0.5*(p0+p1), 0.75*max(p0,p1)) across per-path noise imbalance
 * rho = min(E0,E1)/max(E0,E1) in [0, 1]:
 *   rho = 1.0 (symmetric RX0/RX1):      2.1225  (DUAL_NOISE_MEAN / QUARTER_DUAL)
 *   rho = 0.0 (one dead/dominant path): 3.4760  (1 / ln(4/3))
 * Rational fit (c = 0.045) matches Monte Carlo within <= 0.8% across 0..40 dB imbalance. */
static inline float dual_inv_q(float rho)
{
	if (rho < 0.0f)
		rho = 0.0f;
	else if (rho > 1.0f)
		rho = 1.0f;
	float r2 = rho * rho;
	float w = (r2 * 1.045f) / (r2 + 0.045f);

	return 3.4760f - (3.4760f - 2.1225f) * w;
}

/* Exact E[0.5*(p0+p1)] / Q25(Z) across per-path noise imbalance rho = min(E0,E1)/max(E0,E1):
 *   E[Z] = 0.5*(1+rho) + 0.25/(2*rho+1) + 0.25*rho^2/(rho+2)  (exact closed-form integral)
 *   rho = 1.0: ~1.819 (matches 1/QUARTER_DUAL = 1.813)
 *   rho = 0.0: ~2.317 (matches 2/(3*ln(4/3)) = 2.3174, eliminating dead-RX1 floor/RSSI bias). */
static inline float dual_mean_inv_q(float rho)
{
	if (rho < 0.0f)
		rho = 0.0f;
	else if (rho > 1.0f)
		rho = 1.0f;
	float emean = 0.5f * (1.0f + rho);
	float ez = emean + 0.25f / (2.0f * rho + 1.0f) + (0.25f * rho * rho) / (rho + 2.0f);

	return dual_inv_q(rho) * (emean / ez);
}

static void update_dual_noise_balance(struct elrs_detect *d,
				      const float *re, const float *im,
				      const float *re1, const float *im1,
				      int priming)
{
	const int n = d->n, half = n >> 1, mask = n - 1, step = n >> 4;
	float s0[16], s1[16];

	for (int k = 0; k < 16; k++) {
		int b = (step >> 1) + k * step;
		int bi = (b + half) & mask;
		float v0 = re[bi] * re[bi] + im[bi] * im[bi];
		float v1 = re1[bi] * re1[bi] + im1[bi] * im1[bi];
		int j0 = k, j1 = k;

		for (; j0 > 0 && s0[j0 - 1] > v0; j0--)
			s0[j0] = s0[j0 - 1];
		s0[j0] = v0;
		for (; j1 > 0 && s1[j1 - 1] > v1; j1--)
			s1[j1] = s1[j1 - 1];
		s1[j1] = v1;
	}
	float q0 = s0[4], q1 = s1[4];

	if (d->noise_e0 <= 0.0f && d->noise_e1 <= 0.0f) {
		d->noise_e0 = q0;
		d->noise_e1 = q1;
	} else {
		float alpha = priming ? 0.25f : 0.05f;

		d->noise_e0 += (q0 - d->noise_e0) * alpha;
		d->noise_e1 += (q1 - d->noise_e1) * alpha;
	}
	float mx = fmaxf(d->noise_e0, d->noise_e1);
	float mn = fminf(d->noise_e0, d->noise_e1);
	float rho = mx > 1e-12f ? (mn / mx) : 1.0f;

	d->dual_inv_q_fac = dual_inv_q(rho);
	d->dual_mean_inv_q_fac = dual_mean_inv_q(rho);
}

static void refresh_ch_qsum(struct elrs_detect *d)
{
	const float inv_q = d->dual_rx ? d->dual_inv_q_fac : (1.0f / d->quarter_fac);
	const float open_thr = d->cfg.open_db * inv_q;
	const float keep_thr = d->keep * inv_q;

#if defined(__ARM_NEON)
	for (int b = 0; b < d->n; b += 4) {
		float32x4_t qv = vld1q_f32(d->quarter + b);
		float32x4_t iv = vrecpeq_f32(qv);

		iv = vmulq_f32(iv, vrecpsq_f32(qv, iv));
		vst1q_f32(d->inv_quarter + b, iv);
	}
#else
	for (int b = 0; b < d->n; b++)
		d->inv_quarter[b] = 1.0f / d->quarter[b];
#endif
	for (int ui = 0; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];
		int c = d->centre[ch];
		float qs = d->quarter[c - 1] + d->quarter[c] + d->quarter[c + 1];

		d->ch_qsum[ch] = qs;
		d->ch_open_thr[ch] = qs * open_thr;
		d->ch_keep_thr[ch] = qs * keep_thr;
		d->ch_inv_floor[ch] = 1.0f / (qs * inv_q);
	}
}

static void publish_floors(struct elrs_detect *d)
{
	const float inv_q = d->dual_rx ? d->dual_mean_inv_q_fac : (1.0f / d->quarter_fac);
	const float mul = inv_q * d->scale;

	for (int ui = 0; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];

		atomic_store_explicit(&d->ch_floor[ch], d->ch_qsum[ch] * mul, memory_order_relaxed);
	}
}

static void apply_filter_clamp(struct elrs_detect *d, int filter_mhz)
{
	double max_off = 0.45 * d->cfg.fs;

	if (filter_mhz > 0) {
		double filt_half = 0.55 * (double)filter_mhz * 1e6;

		if (filt_half < max_off)
			max_off = filt_half;
	}
	d->n_usable = 0;
	for (int ch = 0; ch < ELRS_CHANNELS; ch++) {
		double off = elrs_channel_hz(ch) - d->cfg.lo_hz;
		int u = fabs(off) + 0.5e6 <= max_off &&
			d->centre[ch] - HALF_BINS - 1 >= 0 &&
			d->centre[ch] + HALF_BINS + 1 < d->n;

		atomic_store_explicit(&d->usable[ch], u, memory_order_relaxed);
		if (u) {
			d->usable_ch[d->n_usable++] = ch;
		} else {
			if (d->open_pos[ch] >= 0) {
				d->at[ch].open = 0;
				open_remove(d, ch);
			}
			atomic_store_explicit(&d->ch_floor[ch], 0.0f, memory_order_relaxed);
		}
	}
	d->applied_filter_mhz = filter_mhz;
}

struct elrs_detect *elrs_detect_new(const struct elrs_detect_cfg *cfg, elrs_burst_fn fn, void *ctx)
{
	struct elrs_detect *d = calloc(1, sizeof(*d));
	float sum = 0.0f;

	if (!d)
		return NULL;
	d->cfg = *cfg;
	d->cfg.open_db = powf(10.0f, cfg->open_db / 10.0f);
	d->cfg.strong_db = powf(10.0f, cfg->strong_db / 10.0f);
	d->keep = powf(10.0f, (cfg->open_db - KEEP_DB) / 10.0f);
	if (d->keep < KEEP_MIN)
		d->keep = KEEP_MIN;
	if (d->keep > d->cfg.open_db)
		d->keep = d->cfg.open_db;
	d->dual_rx = cfg->dual_rx ? 1 : 0;
	d->slice_samples = d->dual_rx ? (ELRS_SLICE_SAMPLES / 2) : ELRS_SLICE_SAMPLES;
	d->quarter_fac = d->dual_rx ? QUARTER_DUAL : QUARTER;
	d->dual_inv_q_fac = DUAL_NOISE_MEAN / QUARTER_DUAL;
	d->dual_mean_inv_q_fac = 1.0f / QUARTER_DUAL;
	d->default_max_looks = d->dual_rx ? (MAX_LOOKS / 2) : MAX_LOOKS;
	d->min_active = d->dual_rx ? 3 : 4;
	d->fn = fn;
	d->ctx = ctx;
	atomic_store_explicit(&d->max_looks, d->default_max_looks, memory_order_relaxed);
	atomic_store_explicit(&d->quiet_looks, QUIET_LOOKS, memory_order_relaxed);

	/* Target 312.5 kHz bin spacing at any supported rate (512 @ 160, 256 @ 80, 128 @ 40). */
	d->n = (int)lrint(cfg->fs / 312500.0);
	if (d->n < 64 || d->n > N_MAX || (d->n & (d->n - 1))) {
		free(d);
		return NULL;
	}
	for (int v = d->n; v > 1; v >>= 1)
		d->log2n++;
	for (int i = 0; i < d->n; i++) {
		int r = 0;

		for (int b = 0; b < d->log2n; b++)
			r = (r << 1) | ((i >> b) & 1);
		d->bitrev[i] = (uint16_t)r;
	}
	for (int len = 8; len <= d->n; len <<= 1) {
		int half = len >> 1;

		for (int j = 0; j < half; j++) {
			double a = -6.28318530717958647692 * (double)j / (double)len;

			d->tw_re[half + j] = (float)cos(a);
			d->tw_im[half + j] = (float)sin(a);
		}
	}

	d->slice_stride = (int)lrint((cfg->fs * (d->dual_rx ? LOOK_S_DUAL : LOOK_S)) / (double)d->slice_samples);
	if (d->slice_stride < 1)
		d->slice_stride = 1;
	d->look_samples = d->slice_stride * d->slice_samples;

	d->prime = calloc(PRIME_LOOKS, sizeof(*d->prime));
	if (!d->prime) {
		free(d);
		return NULL;
	}
	for (int i = 0; i < d->n; i++) {
		d->window[i] = 0.5f - 0.5f * cosf(6.28318530718f * (float)i / (float)d->n);
		sum += d->window[i] * d->window[i];
	}
	d->scale = 1.0f / (sum * (float)d->n);

	double bin_hz = cfg->fs / (double)d->n;
	for (int ch = 0; ch < ELRS_CHANNELS; ch++) {
		double off = elrs_channel_hz(ch) - cfg->lo_hz;

		d->open_pos[ch] = -1;
		d->centre[ch] = d->n / 2 + (int)lrint(off / bin_hz);
	}
	apply_filter_clamp(d, cfg->filter_mhz);
	atomic_store_explicit(&d->req_filter_mhz, cfg->filter_mhz, memory_order_relaxed);
	return d;
}

void elrs_detect_free(struct elrs_detect *d)
{
	if (!d)
		return;
	free(d->prime);
	free(d);
}

void elrs_detect_reset(struct elrs_detect *d)
{
	if (!d)
		return;
	d->primed = 0;
	d->has_last_look = 0;
	d->look_idx = 0;
	d->look_count = 0;
	d->dc_i = 0.0f;
	d->dc_q = 0.0f;
	d->dc1_i = 0.0f;
	d->dc1_q = 0.0f;
	d->noise_e0 = 0.0f;
	d->noise_e1 = 0.0f;
	d->dual_inv_q_fac = DUAL_NOISE_MEAN / QUARTER_DUAL;
	d->dual_mean_inv_q_fac = 1.0f / QUARTER_DUAL;
	d->n_open = 0;
	d->probe_state = 0;
	memset(d->at, 0, sizeof(d->at));
	for (int ch = 0; ch < ELRS_CHANNELS; ch++) {
		d->open_pos[ch] = -1;
		atomic_store_explicit(&d->ch_floor[ch], 0.0f, memory_order_relaxed);
	}
	atomic_store_explicit(&d->peak, 0, memory_order_relaxed);
	atomic_store_explicit(&d->clip_looks, 0, memory_order_relaxed);
	atomic_store_explicit(&d->hot_looks, 0, memory_order_relaxed);
}

int elrs_detect_stride(const struct elrs_detect *d)
{
	return d ? d->slice_stride : 1;
}

int elrs_detect_look_rate_hz(const struct elrs_detect *d)
{
	if (!d || d->look_samples <= 0)
		return 19531;
	return (int)lrint(d->cfg.fs / (double)d->look_samples);
}

void elrs_detect_dc(const struct elrs_detect *d, float *i, float *q)
{
	*i = d->dc_i;
	*q = d->dc_q;
}

void elrs_detect_dc2(const struct elrs_detect *d, float *i0, float *q0, float *i1, float *q1)
{
	*i0 = d->dc_i;
	*q0 = d->dc_q;
	*i1 = d->dc1_i;
	*q1 = d->dc1_q;
}

int elrs_detect_take_peak(struct elrs_detect *d)
{
	return atomic_exchange_explicit(&d->peak, 0, memory_order_relaxed);
}

int elrs_detect_take_clips(struct elrs_detect *d)
{
	return atomic_exchange_explicit(&d->clip_looks, 0, memory_order_relaxed);
}

int elrs_detect_take_hot(struct elrs_detect *d)
{
	return atomic_exchange_explicit(&d->hot_looks, 0, memory_order_relaxed);
}

static inline int probe_ch_masked(uint64_t lo, uint32_t hi, int ch)
{
	if (ch < 0 || ch >= ELRS_CHANNELS)
		return 0;
	return ch < 64 ? (int)((lo >> (unsigned)ch) & 1ull) : (int)((hi >> (unsigned)(ch - 64)) & 1u);
}

/* Smooth local-neighbor median floor across usable channels in [ch-4 .. ch+4]:
 * cuts EMA lower-quartile per-channel jitter by 3x (~1.1% vs ~3.6%) while tracking
 * real analog RF passband slope across the 160 MHz band. */
static float local_med_inv_floor(const struct elrs_detect *d, int ch)
{
	float v[9];
	int k = 0;
	int lo = ch > 4 ? ch - 4 : 0;
	int hi = ch + 4 < ELRS_CHANNELS ? ch + 4 : ELRS_CHANNELS - 1;

	for (int nc = lo; nc <= hi; nc++) {
		if (d->ch_qsum[nc] <= 0.0f)
			continue;
		float qs = d->ch_qsum[nc];
		int j = k++;

		for (; j > 0 && v[j - 1] > qs; j--)
			v[j] = v[j - 1];
		v[j] = qs;
	}
	const float inv_q = d->dual_rx ? d->dual_mean_inv_q_fac : (1.0f / d->quarter_fac);

	if (k == 0)
		return d->ch_qsum[ch] > 0.0f ? 1.0f / (d->ch_qsum[ch] * inv_q) : 0.0f;
	return 1.0f / (v[k / 2] * inv_q);
}

static int probe_rank_top(const float acc[ELRS_CHANNELS], const int cnt[ELRS_CHANNELS],
			  const double xr[ELRS_CHANNELS], const double xi[ELRS_CHANNELS],
			  const double e0[ELRS_CHANNELS], const double e1[ELRS_CHANNELS],
			  int dual, int top_ch[ELRS_HOP_PROBE_TOP])
{
	float best_sc[ELRS_HOP_PROBE_TOP] = { 0.0f, 0.0f, 0.0f };
	int n_top = 0;

	for (int ch = 0; ch < ELRS_CHANNELS; ch++) {
		if (cnt[ch] < 4)
			continue;
		float sc_p = acc[ch] / (float)cnt[ch];
		float sc;

		if (dual && xr && xi && e0 && e1) {
			float sq6 = sqrtf(6.0f * (float)cnt[ch]);
			float sq3 = sqrtf(3.0f * (float)cnt[ch]);
			float z_p = sc_p * sq6;
			double denom = sqrt(e0[ch] * e1[ch] + 1e-18);
			float xc = denom > 0.0 ? (float)(hypot(xr[ch], xi[ch]) / denom) : 0.0f;
			float z_x = (xc * sq3 - 0.886f) * (1.0f / 0.463f);

			sc = z_p + (z_x > 0.0f ? 0.7f * z_x : 0.0f);
			if (sc <= 0.5f)
				continue;
		} else {
			sc = sc_p;
			if (sc <= 0.02f)
				continue;
		}
		int pos = n_top < ELRS_HOP_PROBE_TOP ? n_top : ELRS_HOP_PROBE_TOP;

		for (int k = 0; k < n_top; k++) {
			if (sc > best_sc[k]) {
				pos = k;
				break;
			}
		}
		if (pos < ELRS_HOP_PROBE_TOP) {
			int end = n_top < ELRS_HOP_PROBE_TOP ? n_top : (ELRS_HOP_PROBE_TOP - 1);

			for (int k = end; k > pos; k--) {
				best_sc[k] = best_sc[k - 1];
				top_ch[k] = top_ch[k - 1];
			}
			best_sc[pos] = sc;
			top_ch[pos] = ch;
			if (n_top < ELRS_HOP_PROBE_TOP)
				n_top++;
		}
	}
	return n_top;
}

void elrs_detect_arm_hop_probe(struct elrs_detect *d, int64_t first_sample, int64_t last_sample,
			       uint64_t ch_mask_lo, uint32_t ch_mask_hi, float max_snr_lin)
{
	if (!d || last_sample <= first_sample)
		return;
	d->probe_first = first_sample;
	d->probe_last = last_sample;
	d->probe_mask_lo = ch_mask_lo;
	d->probe_mask_hi = ch_mask_hi;
	d->probe_max_lin = max_snr_lin > 4.0f ? max_snr_lin : 25.0f;
	memset(d->probe_acc, 0, sizeof(d->probe_acc));
	memset(d->probe_xr, 0, sizeof(d->probe_xr));
	memset(d->probe_xi, 0, sizeof(d->probe_xi));
	memset(d->probe_e0, 0, sizeof(d->probe_e0));
	memset(d->probe_e1, 0, sizeof(d->probe_e1));
	memset(d->probe_cnt, 0, sizeof(d->probe_cnt));
	d->probe_n = 0;
	d->probe_state = 1;
}

int elrs_detect_poll_hop_probe(struct elrs_detect *d, int top_ch[ELRS_HOP_PROBE_TOP], int *out_n,
			       int64_t *out_first, int64_t *out_last)
{
	if (!d || d->probe_state != 2)
		return 0;
	if (top_ch)
		memcpy(top_ch, d->probe_top, sizeof(d->probe_top));
	if (out_n)
		*out_n = d->probe_n;
	if (out_first)
		*out_first = d->probe_first;
	if (out_last)
		*out_last = d->probe_last;
	d->probe_state = 0;
	return 1;
}

void elrs_detect_cancel_hop_probe(struct elrs_detect *d)
{
	if (d)
		d->probe_state = 0;
}

uint64_t elrs_detect_images(const struct elrs_detect *d)
{
	return atomic_load_explicit(&d->images, memory_order_relaxed);
}

void elrs_detect_set_burst_limits(struct elrs_detect *d, int max_looks, int quiet_looks)
{
	if (!d)
		return;
	if (max_looks < d->default_max_looks)
		max_looks = d->default_max_looks;
	if (max_looks > 16000)
		max_looks = 16000;
	if (quiet_looks < QUIET_LOOKS)
		quiet_looks = QUIET_LOOKS;
	if (quiet_looks > 120)
		quiet_looks = 120;
	atomic_store_explicit(&d->max_looks, max_looks, memory_order_relaxed);
	atomic_store_explicit(&d->quiet_looks, quiet_looks, memory_order_relaxed);
}

void elrs_detect_set_filter(struct elrs_detect *d, int filter_mhz)
{
	if (!d)
		return;
	atomic_store_explicit(&d->req_filter_mhz, filter_mhz > 0 ? filter_mhz : 0, memory_order_relaxed);
}

int elrs_detect_channel_usable(const struct elrs_detect *d, int ch)
{
	if (!d || ch < 0 || ch >= ELRS_CHANNELS)
		return 0;
	return atomic_load_explicit(&d->usable[ch], memory_order_relaxed);
}

float elrs_detect_floor(const struct elrs_detect *d, int ch)
{
	if (ch < 0 || ch >= ELRS_CHANNELS || !atomic_load_explicit(&d->usable[ch], memory_order_relaxed))
		return 0.0f;
	return atomic_load_explicit(&d->ch_floor[ch], memory_order_relaxed);
}

static void close_burst(struct elrs_detect *d, int ch)
{
	struct elrs_open *o = &d->at[ch];
	struct elrs_burst b;

	o->open = 0;
	open_remove(d, ch);
	if (o->n_active < d->min_active)
		return;
	if (d->dual_rx) {
		double tot_own = o->own + o->own1;
		double tot_mir = o->mirror + o->mirror1;
		double dom_own = o->mirror >= o->mirror1 ? o->own : o->own1;
		double dom_mir = o->mirror >= o->mirror1 ? o->mirror : o->mirror1;
		double dom_dr = o->mirror >= o->mirror1 ? o->dot_re : o->dot1_re;
		double dom_di = o->mirror >= o->mirror1 ? o->dot_im : o->dot1_im;

		if (tot_mir > IMAGE_OVER * tot_own &&
		    dom_dr * dom_dr + dom_di * dom_di > IMAGE_COHERENCE2 * dom_mir * dom_own) {
			atomic_fetch_add_explicit(&d->images, 1, memory_order_relaxed);
			return;
		}
	} else if (o->mirror > IMAGE_OVER * o->own &&
		   o->dot_re * o->dot_re + o->dot_im * o->dot_im > IMAGE_COHERENCE2 * o->mirror * o->own) {
		atomic_fetch_add_explicit(&d->images, 1, memory_order_relaxed);
		return;
	}
	double denom = (double)(o->n_active > 0 ? o->n_active : 1);

	b.channel = ch;
	b.alt = -1;
	b.first = (int64_t)(o->first > 0 ? o->first - 1 : 0) * d->look_samples;
	b.last = (int64_t)(o->last + 2) * d->look_samples;
	const float inv_q = d->dual_rx ? d->dual_mean_inv_q_fac : (1.0f / d->quarter_fac);

	b.power = (float)(o->power / denom) * d->scale;
	b.floor = d->ch_qsum[ch] * inv_q * d->scale;
	b.p0 = d->dual_rx ? (float)(o->sum_p0 / denom) * d->scale : b.power;
	b.p1 = d->dual_rx ? (float)(o->sum_p1 / denom) * d->scale : 0.0f;
	b.min_p0 = d->dual_rx ? (o->n_active >= 4 ? o->min2_p0 : o->min_p0) * d->scale : b.power;
	b.min_p1 = d->dual_rx ? (o->n_active >= 4 ? o->min2_p1 : o->min_p1) * d->scale : 0.0f;
	b.bw_khz = (float)(o->bw_khz_sum / denom);

	double dur_us = (double)(b.last - b.first) / d->cfg.fs * 1e6;
	if (dur_us <= 750.0)
		b.hint = ELRS_HINT_FLRC;
	else if (dur_us >= 2600.0)
		b.hint = ELRS_HINT_LORA;
	else
		b.hint = ELRS_HINT_BOTH;

	d->fn(d->ctx, &b);
}

static void close_all_open(struct elrs_detect *d)
{
	while (d->n_open > 0)
		close_burst(d, d->open_ch[d->n_open - 1]);
}

static void look(struct elrs_detect *d, uint64_t idx, const uint32_t *words)
{
	float re[N_MAX], im[N_MAX], re1[N_MAX], im1[N_MAX], p[N_MAX];
	float sum_i = 0.0f, sum_q = 0.0f, sum1_i = 0.0f, sum1_q = 0.0f, top = 0.0f;
	const int n = d->n, half = n >> 1, mask = n - 1;
	const float dc_i = d->dc_i, dc_q = d->dc_q;

	if (d->dual_rx) {
		const float dc1_i = d->dc1_i, dc1_q = d->dc1_q;
#if defined(__ARM_NEON)
		const float32x4_t v_dc0i = vdupq_n_f32(dc_i), v_dc0q = vdupq_n_f32(dc_q);
		const float32x4_t v_dc1i = vdupq_n_f32(dc1_i), v_dc1q = vdupq_n_f32(dc1_q);
		int32x4_t v_s0i = vdupq_n_s32(0), v_s0q = vdupq_n_s32(0);
		int32x4_t v_s1i = vdupq_n_s32(0), v_s1q = vdupq_n_s32(0);
		int16x8_t v_top = vdupq_n_s16(0);

		for (int i = 0; i < n; i += 8) {
			float t0r[8], t0i[8], t1r[8], t1i[8];
			const uint64_t *bp = (const uint64_t *)(const void *)(words + 2 * i);
			uint64x2x2_t b0 = vld2q_u64(bp);
			uint64x2x2_t b1 = vld2q_u64(bp + 4);
			int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[0]),
						     vreinterpretq_s16_u64(b1.val[0]));
			int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[1]),
						     vreinterpretq_s16_u64(b1.val[1]));
			int16x8_t q0_16 = vshrq_n_s16(vshlq_n_s16(raw0.val[0], 2), 2);
			int16x8_t i0_16 = vshrq_n_s16(vshlq_n_s16(raw0.val[1], 2), 2);
			int16x8_t q1_16 = vshrq_n_s16(vshlq_n_s16(raw1.val[0], 2), 2);
			int16x8_t i1_16 = vshrq_n_s16(vshlq_n_s16(raw1.val[1], 2), 2);

			v_top = vmaxq_s16(v_top, vmaxq_s16(vabsq_s16(i0_16), vabsq_s16(q0_16)));
			v_top = vmaxq_s16(v_top, vmaxq_s16(vabsq_s16(i1_16), vabsq_s16(q1_16)));
			v_s0i = vpadalq_s16(v_s0i, i0_16);
			v_s0q = vpadalq_s16(v_s0q, q0_16);
			v_s1i = vpadalq_s16(v_s1i, i1_16);
			v_s1q = vpadalq_s16(v_s1q, q1_16);

			float32x4_t w0 = vld1q_f32(d->window + i);
			float32x4_t w1 = vld1q_f32(d->window + i + 4);

			vst1q_f32(t0r, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i0_16))), v_dc0i), w0));
			vst1q_f32(t0i, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q0_16))), v_dc0q), w0));
			vst1q_f32(t0r + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i0_16))), v_dc0i), w1));
			vst1q_f32(t0i + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q0_16))), v_dc0q), w1));

			vst1q_f32(t1r, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i1_16))), v_dc1i), w0));
			vst1q_f32(t1i, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q1_16))), v_dc1q), w0));
			vst1q_f32(t1r + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i1_16))), v_dc1i), w1));
			vst1q_f32(t1i + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q1_16))), v_dc1q), w1));

			for (int k = 0; k < 8; k++) {
				unsigned int dst = d->bitrev[i + k];

				re[dst] = t0r[k];
				im[dst] = t0i[k];
				re1[dst] = t1r[k];
				im1[dst] = t1i[k];
			}
		}
		sum_i = (float)vaddvq_s32(v_s0i);
		sum_q = (float)vaddvq_s32(v_s0q);
		sum1_i = (float)vaddvq_s32(v_s1i);
		sum1_q = (float)vaddvq_s32(v_s1q);
		top = (float)vmaxvq_s16(v_top);
#else
		for (int i = 0; i < n; i += 2) {
			const uint32_t *beat = words + 2 * i;

			for (int k = 0; k < 2; k++) {
				uint32_t w0 = beat[k], w1 = beat[2 + k];
				float v0i = (float)unpack_iq14_i(w0);
				float v0q = (float)unpack_iq14_q(w0);
				float v1i = (float)unpack_iq14_i(w1);
				float v1q = (float)unpack_iq14_q(w1);
				float a0i = fabsf(v0i), a0q = fabsf(v0q);
				float a1i = fabsf(v1i), a1q = fabsf(v1q);

				sum_i += v0i;
				sum_q += v0q;
				sum1_i += v1i;
				sum1_q += v1q;
				if (a0i > top) top = a0i;
				if (a0q > top) top = a0q;
				if (a1i > top) top = a1i;
				if (a1q > top) top = a1q;
				int dst = d->bitrev[i + k];
				float win = d->window[i + k];

				re[dst] = (v0i - dc_i) * win;
				im[dst] = (v0q - dc_q) * win;
				re1[dst] = (v1i - dc1_i) * win;
				im1[dst] = (v1q - dc1_q) * win;
			}
		}
#endif
	} else {
#if defined(__ARM_NEON)
		float wr[N_MAX], wi[N_MAX];
		const float32x4_t v_dci = vdupq_n_f32(dc_i);
		const float32x4_t v_dcq = vdupq_n_f32(dc_q);
		int32x4_t v_si = vdupq_n_s32(0), v_sq = vdupq_n_s32(0);
		int16x8_t v_top = vdupq_n_s16(0);

		for (int i = 0; i < n; i += 8) {
			int16x8x2_t raw = vld2q_s16((const int16_t *)(const void *)(words + i));
			int16x8_t q16 = vshrq_n_s16(vshlq_n_s16(raw.val[0], 2), 2);
			int16x8_t i16 = vshrq_n_s16(vshlq_n_s16(raw.val[1], 2), 2);

			v_si = vpadalq_s16(v_si, i16);
			v_sq = vpadalq_s16(v_sq, q16);
			v_top = vmaxq_s16(v_top, vmaxq_s16(vabsq_s16(i16), vabsq_s16(q16)));

			float32x4_t vi0 = vcvtq_f32_s32(vmovl_s16(vget_low_s16(i16)));
			float32x4_t vi1 = vcvtq_f32_s32(vmovl_s16(vget_high_s16(i16)));
			float32x4_t vq0 = vcvtq_f32_s32(vmovl_s16(vget_low_s16(q16)));
			float32x4_t vq1 = vcvtq_f32_s32(vmovl_s16(vget_high_s16(q16)));
			float32x4_t w0 = vld1q_f32(d->window + i);
			float32x4_t w1 = vld1q_f32(d->window + i + 4);

			vst1q_f32(wr + i, vmulq_f32(vsubq_f32(vi0, v_dci), w0));
			vst1q_f32(wr + i + 4, vmulq_f32(vsubq_f32(vi1, v_dci), w1));
			vst1q_f32(wi + i, vmulq_f32(vsubq_f32(vq0, v_dcq), w0));
			vst1q_f32(wi + i + 4, vmulq_f32(vsubq_f32(vq1, v_dcq), w1));
		}
		sum_i = (float)vaddvq_s32(v_si);
		sum_q = (float)vaddvq_s32(v_sq);
		top = (float)vmaxvq_s16(v_top);
		for (int i = 0; i < n; i++) {
			int dst = d->bitrev[i];

			re[dst] = wr[i];
			im[dst] = wi[i];
		}
#else
		for (int i = 0; i < n; i++) {
			uint32_t w = words[i];
			float vi = (float)unpack_iq14_i(w);
			float vq = (float)unpack_iq14_q(w);
			float ai = fabsf(vi), aq = fabsf(vq);
			int dst = d->bitrev[i];

			sum_i += vi;
			sum_q += vq;
			if (ai > top)
				top = ai;
			if (aq > top)
				top = aq;
			re[dst] = (vi - dc_i) * d->window[i];
			im[dst] = (vq - dc_q) * d->window[i];
		}
#endif
	}
	if ((int)top > atomic_load_explicit(&d->peak, memory_order_relaxed))
		atomic_store_explicit(&d->peak, (int)top, memory_order_relaxed);
	if (top >= CLIP_LEVEL)
		atomic_fetch_add_explicit(&d->clip_looks, 1, memory_order_relaxed);
	if (top >= HOT_LEVEL)
		atomic_fetch_add_explicit(&d->hot_looks, 1, memory_order_relaxed);
	{
		float alpha = d->primed ? (d->primed < PRIME_LOOKS ? 1.0f / 16.0f : 1.0f / 256.0f) : 1.0f;

		d->dc_i += (sum_i / (float)n - d->dc_i) * alpha;
		d->dc_q += (sum_q / (float)n - d->dc_q) * alpha;
		if (d->dual_rx) {
			d->dc1_i += (sum1_i / (float)n - d->dc1_i) * alpha;
			d->dc1_q += (sum1_q / (float)n - d->dc1_q) * alpha;
		}
	}
	if (d->dual_rx) {
		fast_fft_dual(d, re, im, re1, im1);
#if defined(__ARM_NEON)
		const float32x4_t v_half = vdupq_n_f32(0.5f);
		const float32x4_t v_075 = vdupq_n_f32(0.75f);

		for (int b = 0; b < half; b += 4) {
			float32x4_t r0 = vld1q_f32(re + b + half), i0 = vld1q_f32(im + b + half);
			float32x4_t r1 = vld1q_f32(re + b), i1 = vld1q_f32(im + b);
			float32x4_t a0 = vld1q_f32(re1 + b + half), b0 = vld1q_f32(im1 + b + half);
			float32x4_t a1 = vld1q_f32(re1 + b), b1 = vld1q_f32(im1 + b);
			float32x4_t p0_lo = vfmaq_f32(vmulq_f32(r0, r0), i0, i0);
			float32x4_t p1_lo = vfmaq_f32(vmulq_f32(a0, a0), b0, b0);
			float32x4_t p0_hi = vfmaq_f32(vmulq_f32(r1, r1), i1, i1);
			float32x4_t p1_hi = vfmaq_f32(vmulq_f32(a1, a1), b1, b1);

			vst1q_f32(p + b, vmaxq_f32(vmulq_f32(vaddq_f32(p0_lo, p1_lo), v_half),
						   vmulq_f32(vmaxq_f32(p0_lo, p1_lo), v_075)));
			vst1q_f32(p + b + half, vmaxq_f32(vmulq_f32(vaddq_f32(p0_hi, p1_hi), v_half),
							  vmulq_f32(vmaxq_f32(p0_hi, p1_hi), v_075)));
		}
#else
		for (int b = 0; b < half; b++) {
			float r0 = re[b + half], i0 = im[b + half];
			float r1 = re[b], i1 = im[b];
			float a0 = re1[b + half], b0 = im1[b + half];
			float a1 = re1[b], b1 = im1[b];
			float p0_lo = r0 * r0 + i0 * i0, p1_lo = a0 * a0 + b0 * b0;
			float p0_hi = r1 * r1 + i1 * i1, p1_hi = a1 * a1 + b1 * b1;

			p[b] = fmaxf(0.5f * (p0_lo + p1_lo), 0.75f * fmaxf(p0_lo, p1_lo));
			p[b + half] = fmaxf(0.5f * (p0_hi + p1_hi), 0.75f * fmaxf(p0_hi, p1_hi));
		}
#endif
	} else {
		fast_fft(d, re, im);
#if defined(__ARM_NEON)
		for (int b = 0; b < half; b += 4) {
			float32x4_t r0 = vld1q_f32(re + b + half);
			float32x4_t i0 = vld1q_f32(im + b + half);
			float32x4_t r1 = vld1q_f32(re + b);
			float32x4_t i1 = vld1q_f32(im + b);

			vst1q_f32(p + b, vfmaq_f32(vmulq_f32(r0, r0), i0, i0));
			vst1q_f32(p + b + half, vfmaq_f32(vmulq_f32(r1, r1), i1, i1));
		}
#else
		for (int b = 0; b < half; b++) {
			float r0 = re[b + half], i0 = im[b + half];
			float r1 = re[b], i1 = im[b];

			p[b] = r0 * r0 + i0 * i0;
			p[b + half] = r1 * r1 + i1 * i1;
		}
#endif
	}
	if (d->primed < PRIME_LOOKS) {
		if (d->dual_rx)
			update_dual_noise_balance(d, re, im, re1, im1, 1);
		for (int b = 0; b < n; b++)
			d->prime[d->primed][b] = p[b];
		if (++d->primed == PRIME_LOOKS) {
			for (int b = 0; b < n; b++) {
				float v[PRIME_LOOKS];

				for (int i = 0; i < PRIME_LOOKS; i++) {
					int j = i;

					for (; j > 0 && v[j - 1] > d->prime[i][b]; j--)
						v[j] = v[j - 1];
					v[j] = d->prime[i][b];
				}
				d->quarter[b] = v[PRIME_LOOKS / 4] + 1e-3f;
			}
			refresh_ch_qsum(d);
			publish_floors(d);
		}
		return;
	}

	int active_list[ELRS_CHANNELS];
	float active_sig[ELRS_CHANNELS], active_ratio[ELRS_CHANNELS];
	uint8_t active_solid[ELRS_CHANNELS];
	int n_active = 0;

	/* 3-bin Gamma(3,1) channel power trigger avoids edge-bin adjacent-channel BLE/Wi-Fi leakage
	 * while keeping the per-look hot loop minimal (coherent sync_scans + weak-hop probe cover
	 * below-noise-floor LoRa down to -11 dB). */
	for (int ui = 0; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];
		int c = d->centre[ch];
		float s = p[c - 1] + p[c] + p[c + 1];
		int is_solid = s > d->ch_open_thr[ch];

		if (is_solid || (d->at[ch].open && s > d->ch_keep_thr[ch])) {
			active_list[n_active] = ch;
			active_sig[n_active] = s;
			active_ratio[n_active] = s * d->ch_inv_floor[ch];
			active_solid[n_active] = (uint8_t)is_solid;
			n_active++;
		}
	}

	/* Compensate instantaneous broadband floor lift (reciprocal mixing / TX phase noise /
	 * ADC quantization noise raised across the entire band during a strong nearby burst). */
	if (n_active >= 3) {
		float sr[16];
		int step = n >> 4;

		for (int k = 0; k < 16; k++) {
			int b = (step >> 1) + k * step;
			float v = p[b] * d->inv_quarter[b];
			int j = k;

			for (; j > 0 && sr[j - 1] > v; j--)
				sr[j] = sr[j - 1];
			sr[j] = v;
		}
		float lift = sr[4];

		if (lift > 1.5f) {
			float inv_lift = 1.0f / lift;
			int keep_n = 0;

			for (int ai = 0; ai < n_active; ai++) {
				int ch = active_list[ai];
				float adj_r = active_ratio[ai] * inv_lift;
				int is_sol = adj_r > d->cfg.open_db;

				if (is_sol || (d->at[ch].open && adj_r > d->keep)) {
					active_list[keep_n] = ch;
					active_sig[keep_n] = active_sig[ai];
					active_ratio[keep_n] = adj_r;
					active_solid[keep_n] = (uint8_t)is_sol;
					keep_n++;
				}
			}
			n_active = keep_n;
		}
	}

	uint8_t busy[N_MAX];
	int any_busy = 0;

	if (n_active > 0) {
		float sig[ELRS_CHANNELS] = { 0 }, ratio[ELRS_CHANNELS] = { 0 }, orig_ratio[ELRS_CHANNELS] = { 0 };
		uint8_t solid[ELRS_CHANNELS] = { 0 }, taken[ELRS_CHANNELS] = { 0 };

		memset(busy, 0, (size_t)n);
		for (int ai = 0; ai < n_active; ai++) {
			int ch = active_list[ai];

			sig[ch] = active_sig[ai];
			ratio[ch] = active_ratio[ai];
			orig_ratio[ch] = active_ratio[ai];
			solid[ch] = active_solid[ai];
		}

		/* Reject broadband bursts (e.g. 5/10/20/40 MHz Wi-Fi / video OFDM):
		 *   1. Walk left and right across elevated bins (allowing up to 2 dip bins for OFDM DC nulls
		 *      or frequency-selective fading notches); reject contiguous spans >= 16 bins (~5 MHz).
		 *   2. Reject simultaneous multi-channel clusters (>= 4 active channels within ±5 MHz), keeping
		 *      any narrowband ELRS channel that rises > 6 dB above the cluster's median ratio.
		 * Mark rejected broadband bins busy[] so Wi-Fi does not inflate the lower-quartile noise floor. */
		const float keep_inv_q = d->keep * (d->dual_rx ? d->dual_inv_q_fac : (1.0f / d->quarter_fac));

		for (int ai = 0; ai < n_active; ai++) {
			int ch = active_list[ai];

			if (ratio[ch] <= 0.0f)
				continue;
			int c = d->centre[ch];
			float ch_mean = sig[ch] * (1.0f / (float)(2 * HALF_BINS + 1));
			float p_thresh = 0.20f * ch_mean;
			int l = c, r = c, dips = 0;

			for (int step = 1; step <= 32 && c - step >= 1; step++) {
				int b = c - step;
				int elev = p[b] > d->quarter[b] * keep_inv_q && p[b] > p_thresh;

				if (elev) {
					l = b;
					dips = 0;
				} else if (++dips > 2) {
					break;
				}
			}
			dips = 0;
			for (int step = 1; step <= 32 && c + step < n - 1; step++) {
				int b = c + step;
				int elev = p[b] > d->quarter[b] * keep_inv_q && p[b] > p_thresh;

				if (elev) {
					r = b;
					dips = 0;
				} else if (++dips > 2) {
					break;
				}
			}
			if (r - l + 1 >= 16) {
				ratio[ch] = 0.0f;
				solid[ch] = 0;
				for (int b = l; b <= r; b++)
					busy[b] = 1;
				any_busy = 1;
			}
		}

		if (n_active >= 5) {
			uint8_t bb_sup[ELRS_CHANNELS] = { 0 };

			for (int ai = 0; ai < n_active; ai++) {
				int ch = active_list[ai];

				if (ratio[ch] <= 0.0f)
					continue;
				float nbr[16];
				int cnt = 0;
				int lo = ch > 5 ? ch - 5 : 0;
				int hi = ch + 5 < ELRS_CHANNELS ? ch + 5 : ELRS_CHANNELS - 1;

				for (int nc = lo; nc <= hi; nc++) {
					if (orig_ratio[nc] > 0.0f && cnt < 16) {
						float v = orig_ratio[nc];
						int j = cnt++;

						for (; j > 0 && nbr[j - 1] > v; j--)
							nbr[j] = nbr[j - 1];
						nbr[j] = v;
					}
				}
				if (cnt >= 5 && ratio[ch] <= 4.0f * nbr[cnt / 2])
					bb_sup[ch] = 1;
			}
			for (int ai = 0; ai < n_active; ai++) {
				int ch = active_list[ai];

				if (bb_sup[ch]) {
					ratio[ch] = 0.0f;
					solid[ch] = 0;
					for (int b = d->centre[ch] - HALF_BINS; b <= d->centre[ch] + HALF_BINS; b++)
						busy[b] = 1;
					any_busy = 1;
				}
			}
		}

		/* Suppress spectral leakage into immediately adjacent channels (snapshot before zeroing). */
		uint8_t adj_sup[ELRS_CHANNELS] = { 0 };

		for (int ai = 0; ai < n_active; ai++) {
			int ch = active_list[ai];

			if (ratio[ch] <= 0.0f)
				continue;
			if ((ch > 0 && ratio[ch - 1] > 40.0f * ratio[ch]) ||
			    (ch + 1 < ELRS_CHANNELS && ratio[ch + 1] > 40.0f * ratio[ch]))
				adj_sup[ch] = 1;
		}
		for (int ai = 0; ai < n_active; ai++) {
			int ch = active_list[ai];

			if (adj_sup[ch])
				ratio[ch] = 0.0f;
		}

		/* Assign active channels (strongest first). */
		for (;;) {
			int best = -1;
			float best_r = 0.0f;

			for (int ai = 0; ai < n_active; ai++) {
				int ch = active_list[ai];

				if (!taken[ch] && ratio[ch] > best_r) {
					best_r = ratio[ch];
					best = ch;
				}
			}
			if (best < 0)
				break;
			taken[best] = 1;
			struct elrs_open *o = &d->at[best];

			if (!o->open) {
				if (!solid[best])
					continue;
				*o = (struct elrs_open){ .open = 1, .first = idx };
				open_add(d, best);
			}
			o->last = idx;
			if (!solid[best])
				continue;
			o->n_active++;
			o->strong |= ratio[best] > d->cfg.strong_db;
			o->power += sig[best];
			{
				int c = d->centre[best];
				int pk = c;
				float pkp = p[c];

				if (p[c - 1] > pkp) {
					pkp = p[c - 1];
					pk = c - 1;
				}
				if (p[c + 1] > pkp) {
					pkp = p[c + 1];
					pk = c + 1;
				}
				float thr = 0.25f * pkp;
				int lo_lim = pk > 4 ? pk - 4 : 1;
				int hi_lim = pk + 4 < n - 1 ? pk + 4 : n - 2;
				int lb = pk, rb = pk;

				while (lb > lo_lim && p[lb - 1] >= thr)
					lb--;
				while (rb < hi_lim && p[rb + 1] >= thr)
					rb++;
				float dl = 0.0f, dr = 0.0f;

				if (lb > 1 && p[lb] > p[lb - 1] && p[lb] >= thr)
					dl = (p[lb] - thr) / (p[lb] - p[lb - 1]);
				if (rb < n - 2 && p[rb] > p[rb + 1] && p[rb] >= thr)
					dr = (p[rb] - thr) / (p[rb] - p[rb + 1]);
				if (dl < 0.0f)
					dl = 0.0f;
				else if (dl > 1.0f)
					dl = 1.0f;
				if (dr < 0.0f)
					dr = 0.0f;
				else if (dr > 1.0f)
					dr = 1.0f;
				float wbins = (float)(rb - lb) + dl + dr;

				o->bw_khz_sum += (double)wbins * (d->cfg.fs / (double)d->n) * 1e-3;
			}
			float p0_ch = 0.0f, p1_ch = 0.0f;

			for (int b = d->centre[best] - HALF_BINS; b <= d->centre[best] + HALF_BINS; b++) {
				int m = n - b;
				int bi = (b + half) & mask;

				busy[b] = 1;
				any_busy = 1;
				if (d->dual_rx) {
					float p0b = re[bi] * re[bi] + im[bi] * im[bi];
					float p1b = re1[bi] * re1[bi] + im1[bi] * im1[bi];

					p0_ch += p0b;
					p1_ch += p1b;
					if (m > 0 && m < n && m != b) {
						int mi = (m + half) & mask;
						float rb = re[bi], ib = im[bi];
						float rm = re[mi], im_m = im[mi];
						float r1b = re1[bi], i1b = im1[bi];
						float r1m = re1[mi], i1m = im1[mi];

						o->own += (double)p0b;
						o->mirror += (double)(rm * rm + im_m * im_m);
						o->dot_re += (double)(rb * rm - ib * im_m);
						o->dot_im += (double)(rb * im_m + ib * rm);
						o->own1 += (double)p1b;
						o->mirror1 += (double)(r1m * r1m + i1m * i1m);
						o->dot1_re += (double)(r1b * r1m - i1b * i1m);
						o->dot1_im += (double)(r1b * i1m + i1b * r1m);
					}
				} else if (m > 0 && m < n && m != b) {
					int mi = (m + half) & mask;
					float rb = re[bi], ib = im[bi];
					float rm = re[mi], im_m = im[mi];

					o->own += p[b];
					o->mirror += p[m];
					o->dot_re += (double)(rb * rm - ib * im_m);
					o->dot_im += (double)(rb * im_m + ib * rm);
				}
			}
			if (d->dual_rx) {
				o->sum_p0 += (double)p0_ch;
				o->sum_p1 += (double)p1_ch;
				if (o->n_active == 1) {
					o->min_p0 = o->min2_p0 = p0_ch;
					o->min_p1 = o->min2_p1 = p1_ch;
				} else if (o->n_active == 2) {
					if (p0_ch < o->min_p0) {
						o->min2_p0 = o->min_p0;
						o->min_p0 = p0_ch;
					} else {
						o->min2_p0 = p0_ch;
					}
					if (p1_ch < o->min_p1) {
						o->min2_p1 = o->min_p1;
						o->min_p1 = p1_ch;
					} else {
						o->min2_p1 = p1_ch;
					}
				} else {
					if (p0_ch < o->min_p0) {
						o->min2_p0 = o->min_p0;
						o->min_p0 = p0_ch;
					} else if (p0_ch < o->min2_p0) {
						o->min2_p0 = p0_ch;
					}
					if (p1_ch < o->min_p1) {
						o->min2_p1 = o->min_p1;
						o->min_p1 = p1_ch;
					} else if (p1_ch < o->min2_p1) {
						o->min2_p1 = p1_ch;
					}
				}
			}
		}
	}

	uint64_t max_l = (uint64_t)atomic_load_explicit(&d->max_looks, memory_order_relaxed);
	uint64_t quiet_l = (uint64_t)atomic_load_explicit(&d->quiet_looks, memory_order_relaxed);

	for (int oi = d->n_open - 1; oi >= 0; oi--) {
		int ch = d->open_ch[oi];
		struct elrs_open *o = &d->at[ch];

		if (idx - o->last >= quiet_l || idx - o->first >= max_l)
			close_burst(d, ch);
	}

	/* Optional weak-signal post-SYNC hop window accumulator (runs zero work unless armed).
	 * Winsorizes per-look excess to [-1.0, +2.5] and skips busy[]/overly-loud channels so a
	 * single +30 dB BLE/Wi-Fi burst can never steal top-3 probe slots from a weak LoRa hop. */
	if (d->probe_state == 1) {
		int64_t cur_s = (int64_t)idx * d->look_samples;

		if (cur_s >= d->probe_first && cur_s <= d->probe_last) {
			for (int ui = 0; ui < d->n_usable; ui++) {
				int ch = d->usable_ch[ui];

				if (!probe_ch_masked(d->probe_mask_lo, d->probe_mask_hi, ch))
					continue;
				int c = d->centre[ch];

				if (any_busy && (busy[c - 1] || busy[c] || busy[c + 1]))
					continue;
				float inv_f = local_med_inv_floor(d, ch);

				if (d->dual_rx) {
					float p0s = 0.0f, p1s = 0.0f;
					double xr = 0.0, xi = 0.0;

					for (int b = c - 1; b <= c + 1; b++) {
						int bi = (b + half) & mask;
						float r0 = re[bi], i0 = im[bi];
						float r1 = re1[bi], i1 = im1[bi];

						p0s += r0 * r0 + i0 * i0;
						p1s += r1 * r1 + i1 * i1;
						xr += (double)r0 * (double)r1 + (double)i0 * (double)i1;
						xi += (double)i0 * (double)r1 - (double)r0 * (double)i1;
					}
					float r = 0.5f * (p0s + p1s) * inv_f;

					if (r > d->probe_max_lin)
						continue;
					float ex = r - 1.0f;

					if (ex > 2.5f)
						ex = 2.5f;
					else if (ex < -1.0f)
						ex = -1.0f;
					d->probe_acc[ch] += ex;
					d->probe_xr[ch] += xr;
					d->probe_xi[ch] += xi;
					d->probe_e0[ch] += (double)p0s;
					d->probe_e1[ch] += (double)p1s;
					d->probe_cnt[ch]++;
				} else {
					float r = (p[c - 1] + p[c] + p[c + 1]) * inv_f;

					if (r > d->probe_max_lin)
						continue;
					float ex = r - 1.0f;

					if (ex > 2.5f)
						ex = 2.5f;
					else if (ex < -1.0f)
						ex = -1.0f;
					d->probe_acc[ch] += ex;
					d->probe_cnt[ch]++;
				}
			}
		} else if (cur_s > d->probe_last) {
			d->probe_n = probe_rank_top(d->probe_acc, d->probe_cnt, d->probe_xr, d->probe_xi,
						    d->probe_e0, d->probe_e1, d->dual_rx, d->probe_top);
			d->probe_state = 2;
		}
	}

	/* Branchless lower-quartile noise update (decimated 2x in dual-RX to save L1/ALU). */
	uint64_t lc = d->look_count++;

	if (!d->dual_rx || (lc & 1u) == 0) {
		const float eta = d->dual_rx ? ETA_DUAL : ETA;
#if defined(__ARM_NEON)
		const float32x4_t v_min = vdupq_n_f32(1e-6f);
		const float32x4_t v_up = vdupq_n_f32(1.0f + 0.25f * eta);
		const float32x4_t v_dn = vdupq_n_f32(1.0f - 0.75f * eta);

		if (!any_busy) {
			for (int b = 0; b < n; b += 4) {
				float32x4_t qv = vld1q_f32(d->quarter + b);
				float32x4_t pv = vld1q_f32(p + b);
				float32x4_t mult = vbslq_f32(vcgtq_f32(pv, qv), v_up, v_dn);

				vst1q_f32(d->quarter + b, vmaxq_f32(vmulq_f32(qv, mult), v_min));
			}
		} else {
			const float32x4_t v_bup = vdupq_n_f32(1.0f + 0.25f * (eta / 16.0f));
			const float32x4_t v_bdn = vdupq_n_f32(1.0f - 0.75f * (eta / 16.0f));
			const uint8x8_t v_zero8 = vdup_n_u8(0);

			for (int b = 0; b < n; b += 8) {
				uint8x8_t bz = vcgt_u8(vld1_u8(busy + b), v_zero8);
				uint16x8_t bz16 = vreinterpretq_u16_s16(vmovl_s8(vreinterpret_s8_u8(bz)));
				uint32x4_t bmask0 = vreinterpretq_u32_s32(vmovl_s16(vreinterpret_s16_u16(vget_low_u16(bz16))));
				uint32x4_t bmask1 = vreinterpretq_u32_s32(vmovl_s16(vreinterpret_s16_u16(vget_high_u16(bz16))));

				float32x4_t qv0 = vld1q_f32(d->quarter + b);
				float32x4_t pv0 = vld1q_f32(p + b);
				uint32x4_t gt0 = vcgtq_f32(pv0, qv0);
				float32x4_t m0 = vbslq_f32(bmask0, vbslq_f32(gt0, v_bup, v_bdn),
							   vbslq_f32(gt0, v_up, v_dn));
				vst1q_f32(d->quarter + b, vmaxq_f32(vmulq_f32(qv0, m0), v_min));

				float32x4_t qv1 = vld1q_f32(d->quarter + b + 4);
				float32x4_t pv1 = vld1q_f32(p + b + 4);
				uint32x4_t gt1 = vcgtq_f32(pv1, qv1);
				float32x4_t m1 = vbslq_f32(bmask1, vbslq_f32(gt1, v_bup, v_bdn),
							   vbslq_f32(gt1, v_up, v_dn));
				vst1q_f32(d->quarter + b + 4, vmaxq_f32(vmulq_f32(qv1, m1), v_min));
			}
		}
#else
		if (!any_busy) {
			const float up = 1.0f + 0.25f * eta;
			const float dn = 1.0f - 0.75f * eta;

			for (int b = 0; b < n; b++) {
				float q = d->quarter[b] * (p[b] > d->quarter[b] ? up : dn);

				d->quarter[b] = q < 1e-6f ? 1e-6f : q;
			}
		} else {
			for (int b = 0; b < n; b++) {
				float eb = busy[b] ? eta / 16.0f : eta;
				float q = d->quarter[b] * (p[b] > d->quarter[b] ? 1.0f + 0.25f * eb : 1.0f - 0.75f * eb);

				d->quarter[b] = q < 1e-6f ? 1e-6f : q;
			}
		}
#endif
	}
	if ((lc & (d->dual_rx ? PUBLISH_MASK_DUAL : PUBLISH_MASK)) == 0) {
		if (d->dual_rx)
			update_dual_noise_balance(d, re, im, re1, im1, 0);
		refresh_ch_qsum(d);
		publish_floors(d);
	}
}

int elrs_detect_scan_hop_window(struct elrs_detect *d, const struct elrs_ring_view *v,
				int64_t first_sample, int64_t last_sample,
				uint64_t ch_mask_lo, uint32_t ch_mask_hi, float max_snr_lin,
				int top_ch[ELRS_HOP_PROBE_TOP])
{
	if (!d || !v || !top_ch || d->primed < PRIME_LOOKS || last_sample <= 0 || last_sample <= first_sample)
		return 0;
	const int n = d->n, half = n >> 1, mask = n - 1;
	const int slice_samples = elrs_ring_slice_samples(v);
	const int dual = (v->dual_rx && d->dual_rx) ? 1 : 0;
	const float dc_i = d->dc_i, dc_q = d->dc_q;
	const float dc1_i = d->dc1_i, dc1_q = d->dc1_q;
	const float max_r = max_snr_lin > 4.0f ? max_snr_lin : 25.0f;
	float inv_f[ELRS_CHANNELS];
	float acc[ELRS_CHANNELS] = { 0 };
	double acc_xr[ELRS_CHANNELS] = { 0 }, acc_xi[ELRS_CHANNELS] = { 0 };
	double acc_e0[ELRS_CHANNELS] = { 0 }, acc_e1[ELRS_CHANNELS] = { 0 };
	int cnt[ELRS_CHANNELS] = { 0 };
	float re[N_MAX], im[N_MAX], re1[N_MAX], im1[N_MAX], p[N_MAX];
	uint64_t seq0 = first_sample > 0 ? (uint64_t)(first_sample / slice_samples) : 0;
	uint64_t seq1 = (uint64_t)(last_sample / slice_samples);
	uint64_t stride = (uint64_t)(d->slice_stride > 0 ? d->slice_stride : 1);

	/* Retrospective weak-hop scans run off the live detector thread (only after a weak SYNC),
	 * so dual-RX can keep 51.2 us resolution (2x more independent looks for -10..-12 dB hops). */
	if (dual && stride >= 16)
		stride >>= 1;

	for (int ui = 0; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];

		inv_f[ch] = local_med_inv_floor(d, ch);
	}

	for (uint64_t seq = seq0; seq <= seq1; seq += stride) {
		const uint32_t *words = elrs_ring_slice(v, seq);

		if (!words)
			continue;
		if (dual) {
			for (int i = 0; i < n; i += 2) {
				const uint32_t *beat = words + 2 * i;

				for (int k = 0; k < 2; k++) {
					uint32_t w0 = beat[k], w1 = beat[2 + k];
					int dst = d->bitrev[i + k];
					float win = d->window[i + k];

					re[dst] = ((float)unpack_iq14_i(w0) - dc_i) * win;
					im[dst] = ((float)unpack_iq14_q(w0) - dc_q) * win;
					re1[dst] = ((float)unpack_iq14_i(w1) - dc1_i) * win;
					im1[dst] = ((float)unpack_iq14_q(w1) - dc1_q) * win;
				}
			}
			fast_fft_dual(d, re, im, re1, im1);
			for (int ui = 0; ui < d->n_usable; ui++) {
				int ch = d->usable_ch[ui];

				if (!probe_ch_masked(ch_mask_lo, ch_mask_hi, ch))
					continue;
				int c = d->centre[ch];
				float p0s = 0.0f, p1s = 0.0f;
				double xr = 0.0, xi = 0.0;

				for (int b = c - 1; b <= c + 1; b++) {
					int bi = (b + half) & mask;
					float r0 = re[bi], i0 = im[bi];
					float r1 = re1[bi], i1 = im1[bi];

					p0s += r0 * r0 + i0 * i0;
					p1s += r1 * r1 + i1 * i1;
					xr += (double)r0 * (double)r1 + (double)i0 * (double)i1;
					xi += (double)i0 * (double)r1 - (double)r0 * (double)i1;
				}
				float r = 0.5f * (p0s + p1s) * inv_f[ch];

				if (r > max_r)
					continue;
				float ex = r - 1.0f;

				if (ex > 2.5f)
					ex = 2.5f;
				else if (ex < -1.0f)
					ex = -1.0f;
				acc[ch] += ex;
				acc_xr[ch] += xr;
				acc_xi[ch] += xi;
				acc_e0[ch] += (double)p0s;
				acc_e1[ch] += (double)p1s;
				cnt[ch]++;
			}
		} else {
			for (int i = 0; i < n; i++) {
				uint32_t w = words[i];
				int dst = d->bitrev[i];

				re[dst] = ((float)unpack_iq14_i(w) - dc_i) * d->window[i];
				im[dst] = ((float)unpack_iq14_q(w) - dc_q) * d->window[i];
			}
			fast_fft(d, re, im);
			for (int b = 0; b < half; b++) {
				float r0 = re[b + half], i0 = im[b + half];
				float r1 = re[b], i1 = im[b];

				p[b] = r0 * r0 + i0 * i0;
				p[b + half] = r1 * r1 + i1 * i1;
			}
			for (int ui = 0; ui < d->n_usable; ui++) {
				int ch = d->usable_ch[ui];

				if (!probe_ch_masked(ch_mask_lo, ch_mask_hi, ch))
					continue;
				int c = d->centre[ch];
				float r = (p[c - 1] + p[c] + p[c + 1]) * inv_f[ch];

				if (r > max_r)
					continue;
				float ex = r - 1.0f;

				if (ex > 2.5f)
					ex = 2.5f;
				else if (ex < -1.0f)
					ex = -1.0f;
				acc[ch] += ex;
				cnt[ch]++;
			}
		}
	}
	return probe_rank_top(acc, cnt, acc_xr, acc_xi, acc_e0, acc_e1, dual, top_ch);
}

void elrs_detect_slice(struct elrs_detect *d, uint64_t seq, const uint32_t *words)
{
	int rf = atomic_load_explicit(&d->req_filter_mhz, memory_order_relaxed);

	if (rf != d->applied_filter_mhz) {
		apply_filter_clamp(d, rf);
		if (d->primed >= PRIME_LOOKS) {
			refresh_ch_qsum(d);
			publish_floors(d);
		}
	}
	if (!words) {
		close_all_open(d);
		d->has_last_look = 0;
		return;
	}
	if ((seq % (uint64_t)d->slice_stride) == 0) {
		uint64_t idx = seq / (uint64_t)d->slice_stride;

		if (d->has_last_look && idx != d->look_idx + 1)
			close_all_open(d);
		look(d, idx, words);
		d->look_idx = idx;
		d->has_last_look = 1;
	}
}
