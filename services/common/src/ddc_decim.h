/* SPDX-License-Identifier: MIT */
/*
 * Shared W1700K cascading half-band FIR + phase-continuous complex NCO decimator
 * and unified narrowband DDC rate/decimation planner (reuses ddc_taps.h).
 *
 * Block-based linear-history halfband implementation with AArch64 NEON SIMD
 * fast paths (vld2q_u32 raw14 unpack, 8-wide phase-continuous NCO, specialized
 * 4-wide NEON halfband kernels for 7/15/47-tap stages, and NEON CS16/CS12/CF32
 * packers) plus bit-equivalent portable C11 scalar fallback.
 *
 * Single-header C11 library: include anywhere for declarations, and define
 * DDC_DECIM_IMPLEMENTATION in one translation unit per binary.
 */
#ifndef W1700K_COMMON_DDC_DECIM_H
#define W1700K_COMMON_DDC_DECIM_H

#include <math.h>
#include <stddef.h>
#include <stdint.h>

#define DDC_DECIM_MAX_STAGES 7u		/* up to 128x decimation */
#define DDC_DECIM_HB_MAX_SIDE 12u
#define DDC_DECIM_HB_EV_HIST 12u	/* needs n_side - 1 <= 11 */
#define DDC_DECIM_HB_OD_HIST 24u	/* needs 2*n_side - 1 <= 23 */
#define DDC_DECIM_AUTO_MAX_RATE_HZ 20000000.0
#define DDC_DECIM_NYQUIST_MARGIN 0.45
#define DDC_DECIM_FULL_SCALE 8192.0f

struct ddc_decim_hb_stage {
	const float *side;
	unsigned n_side;
	int have_even;
	float hold_i, hold_q;
	float hist_ev_i[DDC_DECIM_HB_EV_HIST];
	float hist_ev_q[DDC_DECIM_HB_EV_HIST];
	float hist_od_i[DDC_DECIM_HB_OD_HIST];
	float hist_od_q[DDC_DECIM_HB_OD_HIST];
};

struct ddc_decim_engine {
	double fs_in;
	double offset_hz;
	unsigned decim;
	unsigned n_stages;
	double omega;
	double phase;
	float osc_i, osc_q;
	float step_i, step_q;
	unsigned renorm_ctr;
	struct ddc_decim_hb_stage stages[DDC_DECIM_MAX_STAGES];
};

struct ddc_rate_plan {
	int engaged;		/* 1 when DDC decimator/shifter is active */
	int auto_engaged;	/* 1 when auto-engaged because req_rate <= 20 Msps */
	double rf_rate_hz;	/* native MT7996 capture rate: 40/80/160/320 Msps */
	unsigned decim;		/* 1 (bypass) or power-of-2 in 2..128 */
	double out_rate_hz;	/* actual achieved output rate = rf_rate_hz / decim */
	double offset_hz;	/* validated DDC NCO offset in Hz */
};

int ddc_decim_factor_valid(unsigned decim);

/*
 * Unified rate/decimation planner shared by Tier 1 (libiio), Tier 2 (soapyremote),
 * Hub WebUI, and w1700k-sdrctl.
 *
 * Rules:
 *  - If req_rate_hz <= 20e6 (or force_ddc != 0 or |offset_hz| > 1.0): engages DDC.
 *    Picks minimum native rf_rate in {40e6, 80e6, 160e6} (preferring preferred_rf_rate_hz
 *    when it is valid and satisfies the Nyquist margin) where
 *      |offset_hz| + 0.5 * out_rate <= 0.45 * rf_rate (fallback |offset_hz| <= 0.45 * rf_rate),
 *    and power-of-2 decim in 1..128 (2..128 when req_rate_hz <= 20e6) closest to rf_rate / req_rate.
 *  - If req_rate_hz > 20e6 and !force_ddc and |offset_hz| <= 1.0: disengages DDC (decim = 1),
 *    snapping rf_rate_hz to nearest native rate in {40e6, 80e6, 160e6, 320e6}.
 * Returns 0 on success, -1 if offset_hz exceeds Nyquist margin even at 160 Msps or inputs invalid.
 */
int ddc_plan_rate(double req_rate_hz, double offset_hz, double preferred_rf_rate_hz,
		  int force_ddc, struct ddc_rate_plan *out);

void ddc_decim_init(struct ddc_decim_engine *d, double fs_in, double offset_hz, unsigned decim);
void ddc_decim_set_offset(struct ddc_decim_engine *d, double offset_hz);
void ddc_decim_reset(struct ddc_decim_engine *d);

/* Process MT7996 raw 14-bit words (I in [29:16], Q in [13:0]) into 14-bit-scale int16 I,Q pairs.
 * Returns number of complex samples written (up to out_max_samples). */
size_t ddc_decim_process_raw14(struct ddc_decim_engine *d, const uint32_t *words, size_t n_in,
			       int16_t *out_iq14, size_t out_max_samples);

/* Pack 14-bit-scale int16 I,Q pairs ([-8192, +8191]) into SoapyRemote CS16 / CS12 / CF32. */
void ddc_decim_pack_cs16(const int16_t *in_iq14, size_t elems, int16_t *out_cs16);
void ddc_decim_pack_cs12(const int16_t *in_iq14, size_t elems, uint8_t *out_cs12);
void ddc_decim_pack_cf32(const int16_t *in_iq14, size_t elems, float *out_cf32);

#endif /* W1700K_COMMON_DDC_DECIM_H */

#ifdef DDC_DECIM_IMPLEMENTATION
#ifndef W1700K_COMMON_DDC_DECIM_IMPL
#define W1700K_COMMON_DDC_DECIM_IMPL

#include "ddc_taps.h"
#include <string.h>

#if defined(__aarch64__) && (defined(__ARM_NEON) || defined(__ARM_NEON__))
#include <arm_neon.h>
#define DDC_DECIM_HAVE_NEON 1
#endif

#define DDC_DECIM_BLK_IN 512u		/* even, multiple of 8, fits L1 cache (~6.5 KiB stack) */
#define DDC_DECIM_BLK_PAIRS (DDC_DECIM_BLK_IN / 2u)
#define DDC_DECIM_OD_PAD 4u		/* SIMD lookahead padding for vextq sliding window */

static const double DDC_DECIM_TWO_PI = 6.28318530717958647692;

int ddc_decim_factor_valid(unsigned decim)
{
	return decim == 1u || decim == 2u || decim == 4u || decim == 8u ||
	       decim == 16u || decim == 32u || decim == 64u || decim == 128u;
}

static unsigned ddc_pick_decim_for_fs(double fs_in, double req_rate, unsigned min_decim)
{
	unsigned best = min_decim;
	double best_err = fabs(log((fs_in / (double)best) / req_rate));

	for (unsigned d = min_decim; d <= 128u; d <<= 1u) {
		double r = fs_in / (double)d;
		double err = fabs(log(r / req_rate));

		if (err < best_err - 1e-12) {
			best_err = err;
			best = d;
		}
	}
	return best;
}

int ddc_plan_rate(double req_rate_hz, double offset_hz, double preferred_rf_rate_hz,
		  int force_ddc, struct ddc_rate_plan *out)
{
	if (!out || !isfinite(req_rate_hz) || req_rate_hz <= 0.0 || !isfinite(offset_hz))
		return -1;
	memset(out, 0, sizeof(*out));

	int auto_eng = (req_rate_hz <= DDC_DECIM_AUTO_MAX_RATE_HZ + 1.0);
	int want_ddc = auto_eng || force_ddc || (fabs(offset_hz) > 1.0);

	if (!want_ddc) {
		static const double native_rates[4] = { 40e6, 80e6, 160e6, 320e6 };
		double best = native_rates[0];
		double best_d = fabs(req_rate_hz - best);

		for (size_t i = 1; i < 4u; i++) {
			double d = fabs(req_rate_hz - native_rates[i]);

			if (d < best_d) {
				best_d = d;
				best = native_rates[i];
			}
		}
		out->engaged = 0;
		out->auto_engaged = 0;
		out->rf_rate_hz = best;
		out->decim = 1u;
		out->out_rate_hz = best;
		out->offset_hz = 0.0;
		return 0;
	}

	/* DDC narrowband path: choose native RF rate in {40, 80, 160} Msps. */
	static const double rf_cands[3] = { 40e6, 80e6, 160e6 };
	unsigned min_decim = auto_eng ? 2u : 1u;
	double clamped_req = req_rate_hz;

	if (clamped_req < 312500.0)
		clamped_req = 312500.0;
	if (auto_eng && clamped_req > DDC_DECIM_AUTO_MAX_RATE_HZ)
		clamped_req = DDC_DECIM_AUTO_MAX_RATE_HZ;

	/* Try preferred_rf_rate_hz first if it is a valid DDC capture rate and fits cleanly. */
	double try_order[4];
	size_t n_try = 0;

	if (preferred_rf_rate_hz == 40e6 || preferred_rf_rate_hz == 80e6 ||
	    preferred_rf_rate_hz == 160e6) {
		try_order[n_try++] = preferred_rf_rate_hz;
	}
	for (size_t i = 0; i < 3u; i++) {
		if (n_try > 0 && rf_cands[i] == try_order[0])
			continue;
		try_order[n_try++] = rf_cands[i];
	}

	/* Pass 1: strict passband-edge fit |offset| + out_rate/2 <= 0.45 * rf_rate (prefer exact ratio). */
	double chosen_rf = 0.0;
	unsigned chosen_dec = 0u;
	double abs_off = fabs(offset_hz);

	for (int pass = 0; pass < 2 && chosen_rf == 0.0; pass++) {
		for (size_t i = 0; i < n_try; i++) {
			double fs = try_order[i];
			unsigned d = ddc_pick_decim_for_fs(fs, clamped_req, min_decim);
			double out_r = fs / (double)d;
			double lim = DDC_DECIM_NYQUIST_MARGIN * fs;

			if (pass == 0) {
				if (abs_off + 0.5 * out_r <= lim + 1.0) {
					chosen_rf = fs;
					chosen_dec = d;
					break;
				}
			} else {
				if (abs_off <= lim + 1.0) {
					chosen_rf = fs;
					chosen_dec = d;
					break;
				}
			}
		}
	}

	if (chosen_rf == 0.0)
		return -1;	/* |offset_hz| exceeds 0.45 * 160 Msps (72 MHz) */

	out->engaged = 1;
	out->auto_engaged = auto_eng;
	out->rf_rate_hz = chosen_rf;
	out->decim = chosen_dec;
	out->out_rate_hz = chosen_rf / (double)chosen_dec;
	out->offset_hz = offset_hz;
	return 0;
}

static void ddc_decim_hb_init(struct ddc_decim_hb_stage *st, const float *taps, unsigned n_side)
{
	memset(st, 0, sizeof(*st));
	st->side = taps;
	st->n_side = n_side;
}

void ddc_decim_init(struct ddc_decim_engine *d, double fs_in, double offset_hz, unsigned decim)
{
	if (!d)
		return;
	memset(d, 0, sizeof(*d));
	d->fs_in = (fs_in > 0.0 && isfinite(fs_in)) ? fs_in : 40e6;
	d->offset_hz = isfinite(offset_hz) ? offset_hz : 0.0;
	d->decim = ddc_decim_factor_valid(decim) ? decim : 1u;

	unsigned n = 0;

	for (unsigned v = d->decim; v > 1u && n < DDC_DECIM_MAX_STAGES; v >>= 1u)
		n++;
	d->n_stages = n;
	for (unsigned k = 0; k < n; k++) {
		if (k + 1u == n)
			ddc_decim_hb_init(&d->stages[k], ddc_hb_sharp, DDC_HB_SHARP_SIDE);
		else if (k + 2u == n)
			ddc_decim_hb_init(&d->stages[k], ddc_hb_wide, DDC_HB_WIDE_SIDE);
		else
			ddc_decim_hb_init(&d->stages[k], ddc_hb_first, DDC_HB_FIRST_SIDE);
	}

	d->omega = -DDC_DECIM_TWO_PI * (d->offset_hz / d->fs_in);
	d->step_i = (float)cos(d->omega);
	d->step_q = (float)sin(d->omega);
	d->phase = 0.0;
	d->osc_i = 1.0f;
	d->osc_q = 0.0f;
	d->renorm_ctr = 0;
}

void ddc_decim_set_offset(struct ddc_decim_engine *d, double offset_hz)
{
	if (!d || !isfinite(offset_hz))
		return;
	/* Phase-continuous glitch-free NCO retune: preserve phase and FIR history. */
	d->offset_hz = offset_hz;
	d->omega = -DDC_DECIM_TWO_PI * (d->offset_hz / d->fs_in);
	d->step_i = (float)cos(d->omega);
	d->step_q = (float)sin(d->omega);
}

void ddc_decim_reset(struct ddc_decim_engine *d)
{
	if (!d)
		return;
	for (unsigned k = 0; k < d->n_stages; k++) {
		const float *taps = d->stages[k].side;
		unsigned n_side = d->stages[k].n_side;

		ddc_decim_hb_init(&d->stages[k], taps, n_side);
	}
	d->phase = 0.0;
	d->osc_i = 1.0f;
	d->osc_q = 0.0f;
	d->renorm_ctr = 0;
}

static inline int16_t ddc_decim_clamp_i14(float v)
{
	if (!isfinite(v))
		return 0;
	long x = lroundf(v);

	if (x > 8191)
		return 8191;
	if (x < -8192)
		return -8192;
	return (int16_t)x;
}

static inline void ddc_decim_nco_step_scalar(struct ddc_decim_engine *d, float *xi, float *xq)
{
	float ri = (*xi) * d->osc_i - (*xq) * d->osc_q;
	float rq = (*xi) * d->osc_q + (*xq) * d->osc_i;

	*xi = ri;
	*xq = rq;
	float ni = d->osc_i * d->step_i - d->osc_q * d->step_q;
	float nq = d->osc_i * d->step_q + d->osc_q * d->step_i;

	d->osc_i = ni;
	d->osc_q = nq;
	d->phase += d->omega;
	if (++d->renorm_ctr >= 256u) {
		d->renorm_ctr = 0u;
		d->phase = remainder(d->phase, DDC_DECIM_TWO_PI);
		d->osc_i = (float)cos(d->phase);
		d->osc_q = (float)sin(d->phase);
	}
}

/* Single-sample halfband push using linear history (exact fallback for out_max_samples tails). */
static inline int ddc_decim_hb_push_scalar(struct ddc_decim_hb_stage *st, float in_i, float in_q,
					   float *out_i, float *out_q)
{
	if (!st->have_even) {
		st->hold_i = in_i;
		st->hold_q = in_q;
		st->have_even = 1;
		return 0;
	}
	st->have_even = 0;
	const unsigned s = st->n_side;
	const unsigned ev_hist = s - 1u;
	const unsigned od_hist = 2u * s - 1u;

	float ev_center_i = (ev_hist > 0u) ? st->hist_ev_i[0] : st->hold_i;
	float ev_center_q = (ev_hist > 0u) ? st->hist_ev_q[0] : st->hold_q;
	float acc_i = 0.5f * ev_center_i;
	float acc_q = 0.5f * ev_center_q;

	/* od_buf[0 .. od_hist-1] = hist_od[0 .. od_hist-1], od_buf[od_hist] = in */
	for (unsigned j = 0; j < s; j++) {
		const float h = st->side[j];
		const unsigned idx_hi = s + j;
		const unsigned idx_lo = s - 1u - j;
		float hi_i = (idx_hi < od_hist) ? st->hist_od_i[idx_hi] : in_i;
		float hi_q = (idx_hi < od_hist) ? st->hist_od_q[idx_hi] : in_q;
		float lo_i = st->hist_od_i[idx_lo];
		float lo_q = st->hist_od_q[idx_lo];

		acc_i += h * (hi_i + lo_i);
		acc_q += h * (hi_q + lo_q);
	}
	if (ev_hist > 0u) {
		if (ev_hist > 1u) {
			memmove(st->hist_ev_i, st->hist_ev_i + 1, (ev_hist - 1u) * sizeof(float));
			memmove(st->hist_ev_q, st->hist_ev_q + 1, (ev_hist - 1u) * sizeof(float));
		}
		st->hist_ev_i[ev_hist - 1u] = st->hold_i;
		st->hist_ev_q[ev_hist - 1u] = st->hold_q;
	}
	if (od_hist > 1u) {
		memmove(st->hist_od_i, st->hist_od_i + 1, (od_hist - 1u) * sizeof(float));
		memmove(st->hist_od_q, st->hist_od_q + 1, (od_hist - 1u) * sizeof(float));
	}
	st->hist_od_i[od_hist - 1u] = in_i;
	st->hist_od_q[od_hist - 1u] = in_q;

	*out_i = acc_i;
	*out_q = acc_q;
	return 1;
}

#if defined(DDC_DECIM_HAVE_NEON)
/* Single-channel sliding-window NEON kernels: 1 vector load per 4 outputs instead of 2*s loads. */
static inline void ddc_hb_s2_neon_ch(const float *ev, const float *od,
				     size_t n_pairs, const float *taps, float *out)
{
	const float32x4_t vhalf = vdupq_n_f32(0.5f);
	const float32x4_t h0 = vdupq_n_f32(taps[0]);
	const float32x4_t h1 = vdupq_n_f32(taps[1]);
	float32x4_t w0 = vld1q_f32(od);

	for (size_t m = 0; m + 4u <= n_pairs; m += 4u) {
		float32x4_t w1 = vld1q_f32(od + m + 4u);
		float32x4_t a = vmulq_f32(vld1q_f32(ev + m), vhalf);
		float32x4_t t1 = vextq_f32(w0, w1, 1);
		float32x4_t t2 = vextq_f32(w0, w1, 2);
		float32x4_t t3 = vextq_f32(w0, w1, 3);

		a = vfmaq_f32(a, vaddq_f32(t2, t1), h0);
		a = vfmaq_f32(a, vaddq_f32(t3, w0), h1);
		vst1q_f32(out + m, a);
		w0 = w1;
	}
}

static inline void ddc_hb_s4_neon_ch(const float *ev, const float *od,
				     size_t n_pairs, const float *taps, float *out)
{
	const float32x4_t vhalf = vdupq_n_f32(0.5f);
	const float32x4_t hv = vld1q_f32(taps);
	float32x4_t w0 = vld1q_f32(od + 0u);
	float32x4_t w1 = vld1q_f32(od + 4u);

	for (size_t m = 0; m + 4u <= n_pairs; m += 4u) {
		float32x4_t w2 = vld1q_f32(od + m + 8u);
		float32x4_t a = vmulq_f32(vld1q_f32(ev + m), vhalf);

		a = vfmaq_laneq_f32(a, vaddq_f32(w1, vextq_f32(w0, w1, 3)), hv, 0);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w1, w2, 1), vextq_f32(w0, w1, 2)), hv, 1);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w1, w2, 2), vextq_f32(w0, w1, 1)), hv, 2);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w1, w2, 3), w0), hv, 3);
		vst1q_f32(out + m, a);
		w0 = w1;
		w1 = w2;
	}
}

static inline void ddc_hb_s12_neon_ch(const float *ev, const float *od,
				      size_t n_pairs, const float *taps, float *out)
{
	const float32x4_t vhalf = vdupq_n_f32(0.5f);
	const float32x4_t hv0 = vld1q_f32(taps + 0u);
	const float32x4_t hv1 = vld1q_f32(taps + 4u);
	const float32x4_t hv2 = vld1q_f32(taps + 8u);
	float32x4_t w0 = vld1q_f32(od + 0u);
	float32x4_t w1 = vld1q_f32(od + 4u);
	float32x4_t w2 = vld1q_f32(od + 8u);
	float32x4_t w3 = vld1q_f32(od + 12u);
	float32x4_t w4 = vld1q_f32(od + 16u);
	float32x4_t w5 = vld1q_f32(od + 20u);

	for (size_t m = 0; m + 4u <= n_pairs; m += 4u) {
		float32x4_t w6 = vld1q_f32(od + m + 24u);
		float32x4_t a = vmulq_f32(vld1q_f32(ev + m), vhalf);

		a = vfmaq_laneq_f32(a, vaddq_f32(w3, vextq_f32(w2, w3, 3)), hv0, 0);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w3, w4, 1), vextq_f32(w2, w3, 2)), hv0, 1);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w3, w4, 2), vextq_f32(w2, w3, 1)), hv0, 2);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w3, w4, 3), w2), hv0, 3);

		a = vfmaq_laneq_f32(a, vaddq_f32(w4, vextq_f32(w1, w2, 3)), hv1, 0);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w4, w5, 1), vextq_f32(w1, w2, 2)), hv1, 1);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w4, w5, 2), vextq_f32(w1, w2, 1)), hv1, 2);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w4, w5, 3), w1), hv1, 3);

		a = vfmaq_laneq_f32(a, vaddq_f32(w5, vextq_f32(w0, w1, 3)), hv2, 0);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w5, w6, 1), vextq_f32(w0, w1, 2)), hv2, 1);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w5, w6, 2), vextq_f32(w0, w1, 1)), hv2, 2);
		a = vfmaq_laneq_f32(a, vaddq_f32(vextq_f32(w5, w6, 3), w0), hv2, 3);

		vst1q_f32(out + m, a);
		w0 = w1;
		w1 = w2;
		w2 = w3;
		w3 = w4;
		w4 = w5;
		w5 = w6;
	}
}
#endif

/*
 * Run a block of `n_pairs` even/odd pairs through a linear-history halfband stage.
 * Caller provides:
 *   ev_{i,q}[0 .. (s-1)-1]              = prior even history
 *   ev_{i,q}[(s-1) .. (s-1)+n_pairs-1]  = new even samples
 *   od_{i,q}[0 .. (2*s-1)-1]            = prior odd history
 *   od_{i,q}[(2*s-1) .. (2*s-1)+n_pairs-1] = new odd samples (+ DDC_DECIM_OD_PAD slack)
 */
static void ddc_decim_hb_run_pairs(struct ddc_decim_hb_stage *st,
				   const float *ev_i, const float *ev_q,
				   const float *od_i, const float *od_q,
				   size_t n_pairs, float *out_i, float *out_q)
{
	const unsigned s = st->n_side;
	const float *taps = st->side;
	size_t m = 0;

#if defined(DDC_DECIM_HAVE_NEON)
	if (n_pairs >= 4u) {
		if (s == 2u) {
			ddc_hb_s2_neon_ch(ev_i, od_i, n_pairs, taps, out_i);
			ddc_hb_s2_neon_ch(ev_q, od_q, n_pairs, taps, out_q);
			m = n_pairs & ~(size_t)3u;
		} else if (s == 4u) {
			ddc_hb_s4_neon_ch(ev_i, od_i, n_pairs, taps, out_i);
			ddc_hb_s4_neon_ch(ev_q, od_q, n_pairs, taps, out_q);
			m = n_pairs & ~(size_t)3u;
		} else if (s == 12u) {
			ddc_hb_s12_neon_ch(ev_i, od_i, n_pairs, taps, out_i);
			ddc_hb_s12_neon_ch(ev_q, od_q, n_pairs, taps, out_q);
			m = n_pairs & ~(size_t)3u;
		} else {
			const float32x4_t vhalf = vdupq_n_f32(0.5f);

			for (; m + 4u <= n_pairs; m += 4u) {
				float32x4_t ai = vmulq_f32(vld1q_f32(ev_i + m), vhalf);
				float32x4_t aq = vmulq_f32(vld1q_f32(ev_q + m), vhalf);

				for (unsigned j = 0; j < s; j++) {
					float32x4_t hj = vdupq_n_f32(taps[j]);

					ai = vfmaq_f32(ai, vaddq_f32(vld1q_f32(od_i + m + s + j),
								     vld1q_f32(od_i + m + (s - 1u - j))), hj);
					aq = vfmaq_f32(aq, vaddq_f32(vld1q_f32(od_q + m + s + j),
								     vld1q_f32(od_q + m + (s - 1u - j))), hj);
				}
				vst1q_f32(out_i + m, ai);
				vst1q_f32(out_q + m, aq);
			}
		}
	}
#endif

	for (; m < n_pairs; m++) {
		float acc_i = 0.5f * ev_i[m];
		float acc_q = 0.5f * ev_q[m];

		for (unsigned j = 0; j < s; j++) {
			const float h = taps[j];

			acc_i += h * (od_i[m + s + j] + od_i[m + (s - 1u - j)]);
			acc_q += h * (od_q[m + s + j] + od_q[m + (s - 1u - j)]);
		}
		out_i[m] = acc_i;
		out_q[m] = acc_q;
	}

	const unsigned ev_hist = s - 1u;
	const unsigned od_hist = 2u * s - 1u;

	if (ev_hist > 0u) {
		memcpy(st->hist_ev_i, ev_i + n_pairs, ev_hist * sizeof(float));
		memcpy(st->hist_ev_q, ev_q + n_pairs, ev_hist * sizeof(float));
	}
	memcpy(st->hist_od_i, od_i + n_pairs, od_hist * sizeof(float));
	memcpy(st->hist_od_q, od_q + n_pairs, od_hist * sizeof(float));
}

/* Process a contiguous float block (<= DDC_DECIM_BLK_IN) through a halfband stage. */
static size_t ddc_decim_hb_stage_block(struct ddc_decim_hb_stage *st,
				       const float *in_i, const float *in_q, size_t n_in,
				       float *out_i, float *out_q)
{
	if (n_in == 0u)
		return 0u;
	const unsigned s = st->n_side;
	const unsigned ev_hist = s - 1u;
	const unsigned od_hist = 2u * s - 1u;
	float ev_i[DDC_DECIM_HB_EV_HIST + DDC_DECIM_BLK_PAIRS];
	float ev_q[DDC_DECIM_HB_EV_HIST + DDC_DECIM_BLK_PAIRS];
	float od_i[DDC_DECIM_HB_OD_HIST + DDC_DECIM_BLK_PAIRS + DDC_DECIM_OD_PAD];
	float od_q[DDC_DECIM_HB_OD_HIST + DDC_DECIM_BLK_PAIRS + DDC_DECIM_OD_PAD];

	if (ev_hist > 0u) {
		memcpy(ev_i, st->hist_ev_i, ev_hist * sizeof(float));
		memcpy(ev_q, st->hist_ev_q, ev_hist * sizeof(float));
	}
	memcpy(od_i, st->hist_od_i, od_hist * sizeof(float));
	memcpy(od_q, st->hist_od_q, od_hist * sizeof(float));

	size_t n_pairs = 0u;
	size_t idx = 0u;

	if (st->have_even) {
		ev_i[ev_hist] = st->hold_i;
		ev_q[ev_hist] = st->hold_q;
		od_i[od_hist] = in_i[0];
		od_q[od_hist] = in_q[0];
		st->have_even = 0;
		n_pairs = 1u;
		idx = 1u;
	}

	size_t rem_pairs = (n_in - idx) / 2u;
	size_t p = 0u;

#if defined(DDC_DECIM_HAVE_NEON)
	for (; p + 4u <= rem_pairs; p += 4u) {
		float32x4x2_t di = vld2q_f32(in_i + idx + 2u * p);
		float32x4x2_t dq = vld2q_f32(in_q + idx + 2u * p);

		vst1q_f32(ev_i + ev_hist + n_pairs + p, di.val[0]);
		vst1q_f32(od_i + od_hist + n_pairs + p, di.val[1]);
		vst1q_f32(ev_q + ev_hist + n_pairs + p, dq.val[0]);
		vst1q_f32(od_q + od_hist + n_pairs + p, dq.val[1]);
	}
#endif
	for (; p < rem_pairs; p++) {
		ev_i[ev_hist + n_pairs + p] = in_i[idx + 2u * p + 0u];
		od_i[od_hist + n_pairs + p] = in_i[idx + 2u * p + 1u];
		ev_q[ev_hist + n_pairs + p] = in_q[idx + 2u * p + 0u];
		od_q[od_hist + n_pairs + p] = in_q[idx + 2u * p + 1u];
	}
	idx += rem_pairs * 2u;
	n_pairs += rem_pairs;

	if (idx < n_in) {
		st->hold_i = in_i[idx];
		st->hold_q = in_q[idx];
		st->have_even = 1;
	}
	if (n_pairs > 0u) {
		memset(od_i + od_hist + n_pairs, 0, DDC_DECIM_OD_PAD * sizeof(float));
		memset(od_q + od_hist + n_pairs, 0, DDC_DECIM_OD_PAD * sizeof(float));
		ddc_decim_hb_run_pairs(st, ev_i, ev_q, od_i, od_q, n_pairs, out_i, out_q);
	}
	return n_pairs;
}

static size_t ddc_decim_predict_out(const struct ddc_decim_engine *d, size_t n_in)
{
	size_t n = n_in;

	for (unsigned k = 0; k < d->n_stages; k++)
		n = (n + (size_t)(d->stages[k].have_even ? 1u : 0u)) >> 1u;
	return n;
}

static void ddc_decim_store_iq14(const float *src_i, const float *src_q,
				 size_t n, int16_t *out_iq14)
{
	size_t k = 0u;

#if defined(DDC_DECIM_HAVE_NEON)
	const int32x4_t vmin = vdupq_n_s32(-8192);
	const int32x4_t vmax = vdupq_n_s32(8191);

	for (; k + 4u <= n; k += 4u) {
		int32x4_t vi = vcvtaq_s32_f32(vld1q_f32(src_i + k));
		int32x4_t vq = vcvtaq_s32_f32(vld1q_f32(src_q + k));

		vi = vminq_s32(vmaxq_s32(vi, vmin), vmax);
		vq = vminq_s32(vmaxq_s32(vq, vmin), vmax);
		int16x4x2_t iq;

		iq.val[0] = vmovn_s32(vi);
		iq.val[1] = vmovn_s32(vq);
		vst2_s16(out_iq14 + 2u * k, iq);
	}
#endif
	for (; k < n; k++) {
		out_iq14[2u * k + 0u] = ddc_decim_clamp_i14(src_i[k]);
		out_iq14[2u * k + 1u] = ddc_decim_clamp_i14(src_q[k]);
	}
}

#if defined(DDC_DECIM_HAVE_NEON)
static inline void ddc_decim_build_nco8(float osc0_i, float osc0_q,
					float s1_i, float s1_q,
					float s2_i, float s2_q,
					float s4_i, float s4_q,
					float32x4_t *v_ev_i, float32x4_t *v_ev_q,
					float32x4_t *v_od_i, float32x4_t *v_od_q)
{
	float o1_i = osc0_i * s1_i - osc0_q * s1_q;
	float o1_q = osc0_i * s1_q + osc0_q * s1_i;
	float o2_i = osc0_i * s2_i - osc0_q * s2_q;
	float o2_q = osc0_i * s2_q + osc0_q * s2_i;
	float o3_i = o1_i * s2_i - o1_q * s2_q;
	float o3_q = o1_i * s2_q + o1_q * s2_i;
	float o4_i = osc0_i * s4_i - osc0_q * s4_q;
	float o4_q = osc0_i * s4_q + osc0_q * s4_i;
	float o5_i = o1_i * s4_i - o1_q * s4_q;
	float o5_q = o1_i * s4_q + o1_q * s4_i;
	float o6_i = o2_i * s4_i - o2_q * s4_q;
	float o6_q = o2_i * s4_q + o2_q * s4_i;
	float o7_i = o3_i * s4_i - o3_q * s4_q;
	float o7_q = o3_i * s4_q + o3_q * s4_i;
	float evi[4] = { osc0_i, o2_i, o4_i, o6_i };
	float evq[4] = { osc0_q, o2_q, o4_q, o6_q };
	float odi[4] = { o1_i, o3_i, o5_i, o7_i };
	float odq[4] = { o1_q, o3_q, o5_q, o7_q };

	*v_ev_i = vld1q_f32(evi);
	*v_ev_q = vld1q_f32(evq);
	*v_od_i = vld1q_f32(odi);
	*v_od_q = vld1q_f32(odq);
}
#endif

/* Unpack `n_pairs` pairs (2*n_pairs words) directly into deinterleaved ev/od float buffers + optional NCO. */
static void ddc_decim_unpack_pairs(struct ddc_decim_engine *d, const uint32_t *words,
				   size_t n_pairs, int do_shift,
				   float *ev_i, float *ev_q, float *od_i, float *od_q)
{
	size_t p = 0u;

#if defined(DDC_DECIM_HAVE_NEON)
	if (!do_shift) {
		for (; p + 4u <= n_pairs; p += 4u) {
			uint32x4x2_t w = vld2q_u32(words + 2u * p);
			int32x4_t we = vreinterpretq_s32_u32(w.val[0]);
			int32x4_t wo = vreinterpretq_s32_u32(w.val[1]);

			vst1q_f32(ev_i + p, vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(we, 2), 18)));
			vst1q_f32(ev_q + p, vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(we, 18), 18)));
			vst1q_f32(od_i + p, vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(wo, 2), 18)));
			vst1q_f32(od_q + p, vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(wo, 18), 18)));
		}
	} else if (n_pairs >= 4u) {
		const float s1_i = d->step_i, s1_q = d->step_q;
		const float s2_i = s1_i * s1_i - s1_q * s1_q;
		const float s2_q = 2.0f * s1_i * s1_q;
		const float s4_i = s2_i * s2_i - s2_q * s2_q;
		const float s4_q = 2.0f * s2_i * s2_q;
		const float s8_i = s4_i * s4_i - s4_q * s4_q;
		const float s8_q = 2.0f * s4_i * s4_q;
		const float32x4_t vs8_i = vdupq_n_f32(s8_i);
		const float32x4_t vs8_q = vdupq_n_f32(s8_q);
		float32x4_t v_ev_i, v_ev_q, v_od_i, v_od_q;

		ddc_decim_build_nco8(d->osc_i, d->osc_q, s1_i, s1_q, s2_i, s2_q, s4_i, s4_q,
				     &v_ev_i, &v_ev_q, &v_od_i, &v_od_q);

		for (; p + 4u <= n_pairs; p += 4u) {
			uint32x4x2_t w = vld2q_u32(words + 2u * p);
			int32x4_t we = vreinterpretq_s32_u32(w.val[0]);
			int32x4_t wo = vreinterpretq_s32_u32(w.val[1]);
			float32x4_t ei = vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(we, 2), 18));
			float32x4_t eq = vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(we, 18), 18));
			float32x4_t oi = vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(wo, 2), 18));
			float32x4_t oq = vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(wo, 18), 18));

			vst1q_f32(ev_i + p, vfmsq_f32(vmulq_f32(ei, v_ev_i), eq, v_ev_q));
			vst1q_f32(ev_q + p, vfmaq_f32(vmulq_f32(ei, v_ev_q), eq, v_ev_i));
			vst1q_f32(od_i + p, vfmsq_f32(vmulq_f32(oi, v_od_i), oq, v_od_q));
			vst1q_f32(od_q + p, vfmaq_f32(vmulq_f32(oi, v_od_q), oq, v_od_i));

			d->phase += 8.0 * d->omega;
			d->renorm_ctr += 8u;
			if (d->renorm_ctr >= 256u) {
				d->renorm_ctr = 0u;
				d->phase = remainder(d->phase, DDC_DECIM_TWO_PI);
				ddc_decim_build_nco8((float)cos(d->phase), (float)sin(d->phase),
						     s1_i, s1_q, s2_i, s2_q, s4_i, s4_q,
						     &v_ev_i, &v_ev_q, &v_od_i, &v_od_q);
			} else {
				float32x4_t nei = vfmsq_f32(vmulq_f32(v_ev_i, vs8_i), v_ev_q, vs8_q);
				float32x4_t neq = vfmaq_f32(vmulq_f32(v_ev_i, vs8_q), v_ev_q, vs8_i);
				float32x4_t noi = vfmsq_f32(vmulq_f32(v_od_i, vs8_i), v_od_q, vs8_q);
				float32x4_t noq = vfmaq_f32(vmulq_f32(v_od_i, vs8_q), v_od_q, vs8_i);

				v_ev_i = nei;
				v_ev_q = neq;
				v_od_i = noi;
				v_od_q = noq;
			}
		}
		d->osc_i = vgetq_lane_f32(v_ev_i, 0);
		d->osc_q = vgetq_lane_f32(v_ev_q, 0);
	}
#endif

	for (; p < n_pairs; p++) {
		uint32_t we = words[2u * p + 0u];
		uint32_t wo = words[2u * p + 1u];
		float ei = (float)((int16_t)((int32_t)(we << 2) >> 18));
		float eq = (float)((int16_t)((int32_t)(we << 18) >> 18));
		float oi = (float)((int16_t)((int32_t)(wo << 2) >> 18));
		float oq = (float)((int16_t)((int32_t)(wo << 18) >> 18));

		if (do_shift) {
			ddc_decim_nco_step_scalar(d, &ei, &eq);
			ddc_decim_nco_step_scalar(d, &oi, &oq);
		}
		ev_i[p] = ei;
		ev_q[p] = eq;
		od_i[p] = oi;
		od_q[p] = oq;
	}
}

static size_t ddc_decim_process_scalar_tail(struct ddc_decim_engine *d, const uint32_t *words,
					    size_t n_in, int do_shift,
					    int16_t *out_iq14, size_t out_max_samples)
{
	size_t written = 0u;

	for (size_t i = 0; i < n_in; i++) {
		uint32_t w = words[i];
		float xi = (float)((int16_t)((int32_t)(w << 2) >> 18));
		float xq = (float)((int16_t)((int32_t)(w << 18) >> 18));

		if (do_shift)
			ddc_decim_nco_step_scalar(d, &xi, &xq);

		int ready = 1;

		for (unsigned k = 0; k < d->n_stages; k++) {
			if (!ddc_decim_hb_push_scalar(&d->stages[k], xi, xq, &xi, &xq)) {
				ready = 0;
				break;
			}
		}
		if (ready) {
			if (written >= out_max_samples)
				break;
			out_iq14[2u * written + 0u] = ddc_decim_clamp_i14(xi);
			out_iq14[2u * written + 1u] = ddc_decim_clamp_i14(xq);
			written++;
		}
	}
	return written;
}

size_t ddc_decim_process_raw14(struct ddc_decim_engine *d, const uint32_t *words, size_t n_in,
			       int16_t *out_iq14, size_t out_max_samples)
{
	if (!d || !words || !out_iq14 || n_in == 0u || out_max_samples == 0u)
		return 0u;

	const int do_shift = (d->offset_hz != 0.0);
	size_t written = 0u;
	size_t pos = 0u;

	/* Special case: decim == 1 (n_stages == 0, NCO frequency shift only). */
	if (d->n_stages == 0u) {
		size_t take = (n_in < out_max_samples) ? n_in : out_max_samples;
		float ev_i[DDC_DECIM_BLK_PAIRS], ev_q[DDC_DECIM_BLK_PAIRS];
		float od_i[DDC_DECIM_BLK_PAIRS], od_q[DDC_DECIM_BLK_PAIRS];
		float tmp_i[DDC_DECIM_BLK_IN], tmp_q[DDC_DECIM_BLK_IN];

		while (pos + 2u <= take) {
			size_t blk = take - pos;

			if (blk > DDC_DECIM_BLK_IN)
				blk = DDC_DECIM_BLK_IN;
			blk &= ~(size_t)1u;
			size_t np = blk / 2u;

			ddc_decim_unpack_pairs(d, words + pos, np, do_shift, ev_i, ev_q, od_i, od_q);
			for (size_t p = 0; p < np; p++) {
				tmp_i[2u * p + 0u] = ev_i[p];
				tmp_q[2u * p + 0u] = ev_q[p];
				tmp_i[2u * p + 1u] = od_i[p];
				tmp_q[2u * p + 1u] = od_q[p];
			}
			ddc_decim_store_iq14(tmp_i, tmp_q, blk, out_iq14 + 2u * written);
			written += blk;
			pos += blk;
		}
		if (pos < take) {
			written += ddc_decim_process_scalar_tail(d, words + pos, take - pos, do_shift,
								 out_iq14 + 2u * written,
								 out_max_samples - written);
		}
		return written;
	}

	/* If stage 0 has a pending held even sample from a prior odd-length call, flush 1 sample first. */
	if (d->stages[0].have_even && pos < n_in && written < out_max_samples) {
		size_t got = ddc_decim_process_scalar_tail(d, words + pos, 1u, do_shift,
							   out_iq14 + 2u * written,
							   out_max_samples - written);
		written += got;
		pos += 1u;
	}

	/* Block-based fast path: stage 0 fused unpack + NCO + linear-history halfband cascade. */
	struct ddc_decim_hb_stage *st0 = &d->stages[0];
	const unsigned s0 = st0->n_side;
	const unsigned ev_hist0 = s0 - 1u;
	const unsigned od_hist0 = 2u * s0 - 1u;
	float ev_i[DDC_DECIM_HB_EV_HIST + DDC_DECIM_BLK_PAIRS];
	float ev_q[DDC_DECIM_HB_EV_HIST + DDC_DECIM_BLK_PAIRS];
	float od_i[DDC_DECIM_HB_OD_HIST + DDC_DECIM_BLK_PAIRS + DDC_DECIM_OD_PAD];
	float od_q[DDC_DECIM_HB_OD_HIST + DDC_DECIM_BLK_PAIRS + DDC_DECIM_OD_PAD];
	float buf_a_i[DDC_DECIM_BLK_PAIRS], buf_a_q[DDC_DECIM_BLK_PAIRS];
	float buf_b_i[DDC_DECIM_BLK_PAIRS], buf_b_q[DDC_DECIM_BLK_PAIRS];

	while (pos + 2u <= n_in && written < out_max_samples) {
		size_t blk = n_in - pos;

		if (blk > DDC_DECIM_BLK_IN)
			blk = DDC_DECIM_BLK_IN;
		blk &= ~(size_t)1u;

		/* Verify exact output count fits out_max_samples before running block. */
		size_t pred = ddc_decim_predict_out(d, blk);

		if (written + pred > out_max_samples)
			break;

		size_t np = blk / 2u;

		if (ev_hist0 > 0u) {
			memcpy(ev_i, st0->hist_ev_i, ev_hist0 * sizeof(float));
			memcpy(ev_q, st0->hist_ev_q, ev_hist0 * sizeof(float));
		}
		memcpy(od_i, st0->hist_od_i, od_hist0 * sizeof(float));
		memcpy(od_q, st0->hist_od_q, od_hist0 * sizeof(float));

		ddc_decim_unpack_pairs(d, words + pos, np, do_shift,
				       ev_i + ev_hist0, ev_q + ev_hist0,
				       od_i + od_hist0, od_q + od_hist0);
		memset(od_i + od_hist0 + np, 0, DDC_DECIM_OD_PAD * sizeof(float));
		memset(od_q + od_hist0 + np, 0, DDC_DECIM_OD_PAD * sizeof(float));
		ddc_decim_hb_run_pairs(st0, ev_i, ev_q, od_i, od_q, np, buf_a_i, buf_a_q);

		float *cur_i = buf_a_i;
		float *cur_q = buf_a_q;
		float *nxt_i = buf_b_i;
		float *nxt_q = buf_b_q;
		size_t cur_n = np;

		for (unsigned k = 1u; k < d->n_stages && cur_n > 0u; k++) {
			cur_n = ddc_decim_hb_stage_block(&d->stages[k], cur_i, cur_q, cur_n,
							 nxt_i, nxt_q);
			float *ti = cur_i;
			float *tq = cur_q;

			cur_i = nxt_i;
			cur_q = nxt_q;
			nxt_i = ti;
			nxt_q = tq;
		}
		if (cur_n > 0u) {
			ddc_decim_store_iq14(cur_i, cur_q, cur_n, out_iq14 + 2u * written);
			written += cur_n;
		}
		pos += blk;
	}

	/* Handle any remaining odd trailing sample or out_max_samples-bounded tail identically. */
	if (pos < n_in && written < out_max_samples) {
		written += ddc_decim_process_scalar_tail(d, words + pos, n_in - pos, do_shift,
							 out_iq14 + 2u * written,
							 out_max_samples - written);
	}
	return written;
}

void ddc_decim_pack_cs16(const int16_t *in_iq14, size_t elems, int16_t *out_cs16)
{
	size_t k = 0u;

#if defined(DDC_DECIM_HAVE_NEON)
	for (; k + 4u <= elems; k += 4u) {
		int16x8_t v = vld1q_s16(in_iq14 + 2u * k);

		vst1q_s16(out_cs16 + 2u * k, vshlq_n_s16(v, 2));
	}
#endif
	for (; k < elems; k++) {
		out_cs16[2u * k + 0u] = (int16_t)((int32_t)in_iq14[2u * k + 0u] * 4);
		out_cs16[2u * k + 1u] = (int16_t)((int32_t)in_iq14[2u * k + 1u] * 4);
	}
}

void ddc_decim_pack_cs12(const int16_t *in_iq14, size_t elems, uint8_t *out_cs12)
{
	size_t k = 0u;

#if defined(DDC_DECIM_HAVE_NEON)
	const uint16x8_t mask_f0 = vdupq_n_u16(0x00f0U);

	for (; k + 8u <= elems; k += 8u) {
		int16x8x2_t iq14 = vld2q_s16(in_iq14 + 2u * k);
		uint16x8_t i16 = vreinterpretq_u16_s16(vshlq_n_s16(iq14.val[0], 2));
		uint16x8_t q16 = vreinterpretq_u16_s16(vshlq_n_s16(iq14.val[1], 2));
		uint8x8x3_t packed;

		packed.val[0] = vshrn_n_u16(i16, 4);
		packed.val[1] = vmovn_u16(vorrq_u16(vandq_u16(q16, mask_f0), vshrq_n_u16(i16, 12)));
		packed.val[2] = vshrn_n_u16(q16, 8);
		vst3_u8(out_cs12 + 3u * k, packed);
	}
#endif
	for (; k < elems; k++) {
		uint16_t i16 = (uint16_t)(int16_t)((int32_t)in_iq14[2u * k + 0u] * 4);
		uint16_t q16 = (uint16_t)(int16_t)((int32_t)in_iq14[2u * k + 1u] * 4);

		out_cs12[3u * k + 0u] = (uint8_t)(i16 >> 4);
		out_cs12[3u * k + 1u] = (uint8_t)((q16 & 0xf0u) | (i16 >> 12));
		out_cs12[3u * k + 2u] = (uint8_t)(q16 >> 8);
	}
}

void ddc_decim_pack_cf32(const int16_t *in_iq14, size_t elems, float *out_cf32)
{
	const float inv = 1.0f / DDC_DECIM_FULL_SCALE;
	size_t k = 0u;

#if defined(DDC_DECIM_HAVE_NEON)
	const float32x4_t vinv = vdupq_n_f32(inv);

	for (; k + 4u <= elems; k += 4u) {
		int16x8_t v = vld1q_s16(in_iq14 + 2u * k);
		float32x4_t lo = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(v))), vinv);
		float32x4_t hi = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(v))), vinv);

		vst1q_f32(out_cf32 + 2u * k + 0u, lo);
		vst1q_f32(out_cf32 + 2u * k + 4u, hi);
	}
#endif
	for (; k < elems; k++) {
		out_cf32[2u * k + 0u] = (float)in_iq14[2u * k + 0u] * inv;
		out_cf32[2u * k + 1u] = (float)in_iq14[2u * k + 1u] * inv;
	}
}

#endif /* W1700K_COMMON_DDC_DECIM_IMPL */
#endif /* DDC_DECIM_IMPLEMENTATION */
