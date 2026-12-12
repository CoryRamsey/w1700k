/* SPDX-License-Identifier: MIT */
/*
 * Shared W1700K cascading half-band FIR + phase-continuous complex NCO decimator
 * and unified narrowband DDC rate/decimation planner (reuses ddc_taps.h).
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
#define DDC_DECIM_HB_RING 32u
#define DDC_DECIM_HB_MASK (DDC_DECIM_HB_RING - 1u)
#define DDC_DECIM_AUTO_MAX_RATE_HZ 20000000.0
#define DDC_DECIM_NYQUIST_MARGIN 0.45
#define DDC_DECIM_FULL_SCALE 8192.0f

struct ddc_decim_hb_stage {
	const float *side;
	unsigned n_side;
	unsigned pos;
	int have_even;
	float hold_i, hold_q;
	float ev_i[DDC_DECIM_HB_RING];
	float ev_q[DDC_DECIM_HB_RING];
	float od_i[DDC_DECIM_HB_RING];
	float od_q[DDC_DECIM_HB_RING];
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

static inline int ddc_decim_hb_push(struct ddc_decim_hb_stage *st, float in_i, float in_q,
				    float *out_i, float *out_q)
{
	if (!st->have_even) {
		st->hold_i = in_i;
		st->hold_q = in_q;
		st->have_even = 1;
		return 0;
	}
	st->have_even = 0;
	st->pos = (st->pos + 1u) & DDC_DECIM_HB_MASK;
	st->ev_i[st->pos] = st->hold_i;
	st->ev_q[st->pos] = st->hold_q;
	st->od_i[st->pos] = in_i;
	st->od_q[st->pos] = in_q;

	const unsigned s = st->n_side;
	const unsigned cidx = (st->pos - (s - 1u)) & DDC_DECIM_HB_MASK;
	float acc_i = 0.5f * st->ev_i[cidx];
	float acc_q = 0.5f * st->ev_q[cidx];

	for (unsigned j = 0; j < s; j++) {
		const float h = st->side[j];
		const unsigned p_hi = (st->pos - (s - 1u - j)) & DDC_DECIM_HB_MASK;
		const unsigned p_lo = (st->pos - (s + j)) & DDC_DECIM_HB_MASK;

		acc_i += h * (st->od_i[p_hi] + st->od_i[p_lo]);
		acc_q += h * (st->od_q[p_hi] + st->od_q[p_lo]);
	}
	*out_i = acc_i;
	*out_q = acc_q;
	return 1;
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

size_t ddc_decim_process_raw14(struct ddc_decim_engine *d, const uint32_t *words, size_t n_in,
			       int16_t *out_iq14, size_t out_max_samples)
{
	if (!d || !words || !out_iq14 || n_in == 0 || out_max_samples == 0)
		return 0;

	const int do_shift = (d->offset_hz != 0.0);
	size_t written = 0;

	for (size_t i = 0; i < n_in; i++) {
		uint32_t w = words[i];
		float xi = (float)((int16_t)((int32_t)(w << 2) >> 18));
		float xq = (float)((int16_t)((int32_t)(w << 18) >> 18));

		if (do_shift) {
			float ri = xi * d->osc_i - xq * d->osc_q;
			float rq = xi * d->osc_q + xq * d->osc_i;

			xi = ri;
			xq = rq;
			float ni = d->osc_i * d->step_i - d->osc_q * d->step_q;
			float nq = d->osc_i * d->step_q + d->osc_q * d->step_i;

			d->osc_i = ni;
			d->osc_q = nq;
			d->phase += d->omega;
			if (++d->renorm_ctr >= 256u) {
				d->renorm_ctr = 0;
				d->phase = remainder(d->phase, DDC_DECIM_TWO_PI);
				d->osc_i = (float)cos(d->phase);
				d->osc_q = (float)sin(d->phase);
			}
		}

		int ready = 1;

		for (unsigned k = 0; k < d->n_stages; k++) {
			if (!ddc_decim_hb_push(&d->stages[k], xi, xq, &xi, &xq)) {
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

void ddc_decim_pack_cs16(const int16_t *in_iq14, size_t elems, int16_t *out_cs16)
{
	for (size_t k = 0; k < elems; k++) {
		out_cs16[2u * k + 0u] = (int16_t)((int32_t)in_iq14[2u * k + 0u] * 4);
		out_cs16[2u * k + 1u] = (int16_t)((int32_t)in_iq14[2u * k + 1u] * 4);
	}
}

void ddc_decim_pack_cs12(const int16_t *in_iq14, size_t elems, uint8_t *out_cs12)
{
	for (size_t k = 0; k < elems; k++) {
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

	for (size_t k = 0; k < elems; k++) {
		out_cf32[2u * k + 0u] = (float)in_iq14[2u * k + 0u] * inv;
		out_cf32[2u * k + 1u] = (float)in_iq14[2u * k + 1u] * inv;
	}
}

#endif /* W1700K_COMMON_DDC_DECIM_IMPL */
#endif /* DDC_DECIM_IMPLEMENTATION */
