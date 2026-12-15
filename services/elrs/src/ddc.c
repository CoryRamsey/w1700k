// SPDX-License-Identifier: MIT
/* On-demand digital down-converter (elrs.h): extracts one 2.4 GHz ELRS channel window from the
 * wideband capture ring into baseband complex samples at the target modem rate (1.625 Msps for
 * LoRa or 2.6 Msps for FLRC).
 *
 * NCO_MAX is 1600 so at 160 Msps with LO = 2437.9 MHz (100 kHz grid: every channel offset is an
 * integer multiple of 100 kHz), every channel oscillator is exact, periodic, and lazily cached.
 *
 * Decimation path:
 *   - 160 Msps: fused 14-bit unpack + Q15 8-lane NEON NCO + 15-tap CIC-2 (/8) -> 20 Msps
 *     (0.012 dB passband droop, >67 dB alias rejection across ±406 kHz), followed by 2 float
 *     4-accumulator NEON half-band stages (20 -> 10 -> 5.0 Msps: first, wide).
 *   - 80 / 40 Msps: fused float NEON mix_to_pairs + 4 / 3 NEON half-band stages -> 5.0 Msps.
 *   - 5.0 Msps intermediate buffer (`mid_re`/`mid_im`) is cached per burst key so ELRS_HINT_BOTH
 *     LoRa -> FLRC fallback skips the entire wideband DDC and only re-runs the NEON 16-tap
 *     symmetric Blackman windowed-sinc polyphase resampler.
 */
#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include "ddc_taps.h"
#include "elrs.h"

#define STAGES_MAX 4			/* 3 HB stages @ 160/40 Msps, 4 HB stages @ 80 Msps */
#define NCO_MAX 1600			/* exact 100 kHz grid at 160 Msps (160e6 / 100e3 = 1600) */
#define SIDE_MAX DDC_HB_WIDE_SIDE
#define LEAD_SAMPLES 512		/* capture samples before burst to prime filters */
#define WAIT_US 50000
#define WAIT_STEP_US 100
#define MID_FS 5000000.0		/* intermediate rate after decimation cascade */

/* Windowed-sinc polyphase resampler from 5.0 Msps to target rate: 64 phases, 16 taps per phase.
 * Passband ~430 kHz (LoRa ±406 kHz, FLRC ±300 kHz), stopband > 55 dB at adjacent ±1 MHz channel. */
#define RESAMP_PHASES 64
#define RESAMP_TAPS 16
#define RESAMP_HALF (RESAMP_TAPS / 2)

struct stage {
	const float *side;
	int n_side, taps;
	float *ev_re, *ev_im, *od_re, *od_im;
};

struct nco_cached {
	int nco_n;
	float *re, *im;
	int16_t *re16, *im16;
};

struct elrs_ddc {
	const struct elrs_ring_view *v;
	double fs, lo_hz;
	int use_cic8;			/* 1 at 160 Msps: fused Q15 NCO + 15-tap CIC-2 (/8) -> 20 Msps */
	int n_stages, decim, delay;
	struct stage st[STAGES_MAX];
	struct stage st1[STAGES_MAX];	/* path-1 filter stages (allocated only when v->dual_rx) */
	struct nco_cached *nco_cache[ELRS_CHANNELS];
	const float *nco_re, *nco_im;
	const int16_t *nco_re16, *nco_im16;
	int nco_n, last_channel;
	float *mid_re, *mid_im;
	float *mid1_re, *mid1_im;	/* path-1 5.0 Msps intermediate buffer (dual-RX) */
	int mid_cap;
	float *shift_re, *shift_im;
	float *shift1_re, *shift1_im;
	int shift_cap;
	cf *mrc_tmp;			/* resampled path-1 scratch for baseband MRC */
	int mrc_cap;
	float mrc_bp0[1024], mrc_bp1[1024], mrc_brr[1024], mrc_bri[1024];
	/* Single-entry 5.0 Msps mid buffer cache for LoRa -> FLRC fallback on the same burst. */
	int cache_valid;
	int cache_paths_mask;		/* bit 0 = path 0 valid, bit 1 = path 1 valid */
	int cache_channel;
	int64_t cache_first, cache_last, cache_in_first;
	float cache_dc0_i, cache_dc0_q, cache_dc1_i, cache_dc1_q;
	int cache_mid_n;
	float resamp_lora[RESAMP_PHASES][RESAMP_TAPS];
	float resamp_flrc[RESAMP_PHASES][RESAMP_TAPS];
	float resamp_mesh_wide[RESAMP_PHASES][RESAMP_TAPS];
	float resamp_mesh_narrow[RESAMP_PHASES][RESAMP_TAPS];
	_Atomic int lapped;
	_Atomic int64_t converted;
};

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

static int64_t gcd64(int64_t a, int64_t b)
{
	while (b) {
		int64_t t = a % b;

		a = b;
		b = t;
	}
	return a < 0 ? -a : a;
}

static void build_resamp_bank(float bank[RESAMP_PHASES][RESAMP_TAPS], double cutoff_norm)
{
	const double pi = 3.14159265358979323846;

	for (int p = 0; p < RESAMP_PHASES; p++) {
		double frac = (double)p / (double)RESAMP_PHASES;
		double sum = 0.0;

		for (int k = 0; k < RESAMP_TAPS; k++) {
			double x = (double)(k - RESAMP_HALF + 1) - frac;
			double arg = 2.0 * cutoff_norm * x;
			double sinc = fabs(arg) < 1e-12 ? 1.0 : sin(pi * arg) / (pi * arg);
			/* Symmetric Blackman window centered at x = 0 across [-RESAMP_HALF, +RESAMP_HALF]. */
			double u = (x + (double)RESAMP_HALF) / (double)RESAMP_TAPS;
			double win = (u >= 0.0 && u <= 1.0)
					 ? (0.42 - 0.5 * cos(2.0 * pi * u) + 0.08 * cos(4.0 * pi * u))
					 : 0.0;
			double h = 2.0 * cutoff_norm * sinc * win;

			bank[p][k] = (float)h;
			sum += h;
		}
		if (fabs(sum) > 1e-9) {
			for (int k = 0; k < RESAMP_TAPS; k++)
				bank[p][k] = (float)((double)bank[p][k] / sum);
		}
	}
}

void elrs_ddc_free(struct elrs_ddc *d)
{
	if (!d)
		return;
	for (int i = 0; i < STAGES_MAX; i++) {
		free(d->st[i].ev_re);
		free(d->st[i].ev_im);
		free(d->st[i].od_re);
		free(d->st[i].od_im);
		free(d->st1[i].ev_re);
		free(d->st1[i].ev_im);
		free(d->st1[i].od_re);
		free(d->st1[i].od_im);
	}
	for (int ch = 0; ch < ELRS_CHANNELS; ch++) {
		if (d->nco_cache[ch]) {
			free(d->nco_cache[ch]->re);
			free(d->nco_cache[ch]->im);
			free(d->nco_cache[ch]->re16);
			free(d->nco_cache[ch]->im16);
			free(d->nco_cache[ch]);
		}
	}
	free(d->mid_re);
	free(d->mid_im);
	free(d->mid1_re);
	free(d->mid1_im);
	free(d->shift_re);
	free(d->shift_im);
	free(d->shift1_re);
	free(d->shift1_im);
	free(d->mrc_tmp);
	free(d);
}

struct elrs_ddc *elrs_ddc_new(const struct elrs_ring_view *v, double fs, double lo_hz)
{
	struct elrs_ddc *d = calloc(1, sizeof(*d));
	int ok = 1, scale = 1;

	if (!d)
		return NULL;
	d->v = v;
	d->fs = fs;
	d->lo_hz = lo_hz;
	d->last_channel = -1;
	d->decim = (int)(fs / MID_FS + 0.5);
	if (d->decim == 32) {
		/* 160 -> 20 Msps via fused Q15 CIC-2 (/8), then 2 HB stages (20->10->5 Msps). */
		d->use_cic8 = 1;
		d->n_stages = 2;
		d->delay = 7;		/* 15-tap symmetric CIC-2 (/8) group delay */
		scale = 8;
	} else if (d->decim == 16) {
		d->n_stages = 4;
	} else if (d->decim == 8) {
		d->n_stages = 3;
	} else {
		free(d);
		return NULL;
	}
	for (int i = 0; i < d->n_stages; i++) {
		struct stage *s = &d->st[i];
		int from_last = d->n_stages - 1 - i;
		size_t room = (size_t)(2 * SIDE_MAX + ELRS_SLICE_SAMPLES / 2 + 8) * sizeof(float);

		/* Final 10->5 Msps stage uses 15-tap ddc_hb_wide (passband to 1.4 MHz, -63.3 dB
		 * stopband from 3.6 MHz), cleanly protecting the ±406 kHz ELRS channel before the
		 * 16-tap polyphase filter; earlier stages use 7-tap ddc_hb_first. */
		s->side = from_last == 0 ? ddc_hb_wide : ddc_hb_first;
		s->n_side = from_last == 0 ? DDC_HB_WIDE_SIDE : DDC_HB_FIRST_SIDE;
		s->taps = 4 * s->n_side - 1;
		s->ev_re = malloc(room);
		s->ev_im = malloc(room);
		s->od_re = malloc(room);
		s->od_im = malloc(room);
		ok &= s->ev_re && s->ev_im && s->od_re && s->od_im;
		if (v && v->dual_rx) {
			struct stage *s1 = &d->st1[i];

			s1->side = s->side;
			s1->n_side = s->n_side;
			s1->taps = s->taps;
			s1->ev_re = malloc(room);
			s1->ev_im = malloc(room);
			s1->od_re = malloc(room);
			s1->od_im = malloc(room);
			ok &= s1->ev_re && s1->ev_im && s1->od_re && s1->od_im;
		}
		d->delay += scale * (s->taps - 1) / 2;
		scale *= 2;
	}
	d->mid_cap = 131072;	/* up to ~26 ms at 5 Msps */
	d->mid_re = malloc((size_t)d->mid_cap * sizeof(float));
	d->mid_im = malloc((size_t)d->mid_cap * sizeof(float));
	if (v && v->dual_rx) {
		d->mid1_re = malloc((size_t)d->mid_cap * sizeof(float));
		d->mid1_im = malloc((size_t)d->mid_cap * sizeof(float));
		ok &= d->mid1_re && d->mid1_im;
	}
	if (!ok || !d->mid_re || !d->mid_im) {
		elrs_ddc_free(d);
		return NULL;
	}
	/* Cutoff relative to 5.0 Msps:
	 * LoRa BW = 812.5 kHz -> ±406 kHz, passband 480 kHz (0.096 of 5 Msps).
	 * FLRC BW = 600 kHz   -> ±300 kHz, passband 420 kHz (0.084 of 5 Msps). */
	build_resamp_bank(d->resamp_lora, 0.096);
	build_resamp_bank(d->resamp_flrc, 0.084);
	build_resamp_bank(d->resamp_mesh_wide, 0.185);
	build_resamp_bank(d->resamp_mesh_narrow, 0.050);
	return d;
}

static void reset_stage_bank(struct stage *bank, int n_stages)
{
	for (int i = 0; i < n_stages; i++) {
		struct stage *s = &bank[i];
		size_t bytes = (size_t)(2 * s->n_side) * sizeof(float);

		memset(s->ev_re, 0, bytes);
		memset(s->ev_im, 0, bytes);
		memset(s->od_re, 0, bytes);
		memset(s->od_im, 0, bytes);
	}
}

static int prepare_nco(struct elrs_ddc *d, int channel)
{
	if (d->last_channel == channel && d->nco_re)
		return 1;
	struct nco_cached *c = d->nco_cache[channel];

	if (!c) {
		int64_t hz = (int64_t)llround(elrs_channel_hz(channel) - d->lo_hz);
		int64_t rate = (int64_t)llround(d->fs);
		int64_t period = rate / gcd64(hz ? hz : rate, rate);
		int nco_n = period <= NCO_MAX ? (int)period : NCO_MAX;
		size_t len = (size_t)(nco_n + ELRS_SLICE_SAMPLES + 16);

		c = calloc(1, sizeof(*c));
		if (!c)
			return 0;
		c->nco_n = nco_n;
		c->re = malloc(len * sizeof(float));
		c->im = malloc(len * sizeof(float));
		c->re16 = malloc(len * sizeof(int16_t));
		c->im16 = malloc(len * sizeof(int16_t));
		if (!c->re || !c->im || !c->re16 || !c->im16) {
			free(c->re);
			free(c->im);
			free(c->re16);
			free(c->im16);
			free(c);
			return 0;
		}
		double step = -6.28318530717958647692 * (double)hz / (double)rate;
		double sr = cos(step), si = sin(step);
		double cr = 1.0, ci = 0.0;

		for (int n = 0; n < nco_n; n++) {
			if ((n & 63) == 0 && n > 0) {
				double a = -6.28318530717958647692 * (double)((hz * (int64_t)n) % rate) / (double)rate;

				cr = cos(a);
				ci = sin(a);
			}
			c->re[n] = (float)cr;
			c->im[n] = (float)ci;
			c->re16[n] = (int16_t)lrint(cr * 32767.0);
			c->im16[n] = (int16_t)lrint(ci * 32767.0);
			double nr = cr * sr - ci * si;
			double ni = cr * si + ci * sr;

			cr = nr;
			ci = ni;
		}
		for (int n = nco_n; n < nco_n + ELRS_SLICE_SAMPLES + 16; n++) {
			c->re[n] = c->re[n - nco_n];
			c->im[n] = c->im[n - nco_n];
			c->re16[n] = c->re16[n - nco_n];
			c->im16[n] = c->im16[n - nco_n];
		}
		d->nco_cache[channel] = c;
	}
	d->nco_re = c->re;
	d->nco_im = c->im;
	d->nco_re16 = c->re16;
	d->nco_im16 = c->im16;
	d->nco_n = c->nco_n;
	d->last_channel = channel;
	return 1;
}

static inline int16_t clamp_s16(int32_t v)
{
	if (v > 32767)
		return 32767;
	if (v < -32768)
		return -32768;
	return (int16_t)v;
}

/* Fused 14-bit unpack + DC subtract + Q15 NCO + 15-tap CIC-2 (/8: [1..8..1]/64) writing
 * even/odd 20 Msps float pairs directly into stage 0's ev/od buffers.
 * `n` must be a multiple of 16; writes n/16 pairs to ev_re/od_re/ev_im/od_im. */
static void cic8_mix_to_pairs(const uint32_t *restrict x, int n,
			      const int16_t *restrict c16, const int16_t *restrict s16,
			      float dc_i, float dc_q, int32_t *wprev_r, int32_t *wprev_i,
			      float *restrict ev_re, float *restrict od_re,
			      float *restrict ev_im, float *restrict od_im)
{
	int i = 0, k = 0;

#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dci4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_i * 4.0f)));
	const int16x8_t v_dcq4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_q * 4.0f)));
	const float32x4_t v_scale = vdupq_n_f32(1.0f / 128.0f);
	int32_t wpr = *wprev_r, wpi = *wprev_i;

	for (; i + 64 <= n; i += 64, k += 4) {
		int32_t evr[4], odr[4], evi[4], odi[4];

		for (int g = 0; g < 4; g++) {
			int off0 = i + g * 16;
			int off1 = off0 + 8;

			/* Even block (8 samples) */
			int16x8x2_t raw0 = vld2q_s16((const int16_t *)(const void *)(x + off0));
			int16x8_t vq0 = vqsubq_s16(vshlq_n_s16(raw0.val[0], 2), v_dcq4);
			int16x8_t vi0 = vqsubq_s16(vshlq_n_s16(raw0.val[1], 2), v_dci4);
			int16x8_t cv0 = vld1q_s16(c16 + off0);
			int16x8_t sv0 = vld1q_s16(s16 + off0);
			int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
			int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
			int32_t sr0 = vaddlvq_s16(mr0);
			int32_t si0 = vaddlvq_s16(mi0);
			int32_t wr0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr0), w03),
							   vget_high_s16(mr0), w47));
			int32_t wi0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi0), w03),
							   vget_high_s16(mi0), w47));

			/* Odd block (8 samples) */
			int16x8x2_t raw1 = vld2q_s16((const int16_t *)(const void *)(x + off1));
			int16x8_t vq1 = vqsubq_s16(vshlq_n_s16(raw1.val[0], 2), v_dcq4);
			int16x8_t vi1 = vqsubq_s16(vshlq_n_s16(raw1.val[1], 2), v_dci4);
			int16x8_t cv1 = vld1q_s16(c16 + off1);
			int16x8_t sv1 = vld1q_s16(s16 + off1);
			int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
			int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
			int32_t sr1 = vaddlvq_s16(mr1);
			int32_t si1 = vaddlvq_s16(mi1);
			int32_t wr1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr1), w03),
							   vget_high_s16(mr1), w47));
			int32_t wi1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi1), w03),
							   vget_high_s16(mi1), w47));

			evr[g] = wpr + (sr0 << 3) - wr0;
			odr[g] = wr0 + (sr1 << 3) - wr1;
			wpr = wr1;
			evi[g] = wpi + (si0 << 3) - wi0;
			odi[g] = wi0 + (si1 << 3) - wi1;
			wpi = wi1;
		}
		vst1q_f32(ev_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(evr)), v_scale));
		vst1q_f32(od_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(odr)), v_scale));
		vst1q_f32(ev_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(evi)), v_scale));
		vst1q_f32(od_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(odi)), v_scale));
	}
	*wprev_r = wpr;
	*wprev_i = wpi;
#endif
	int32_t wpr_s = *wprev_r, wpi_s = *wprev_i;
	const int32_t dci_s = (int32_t)lrintf(dc_i);
	const int32_t dcq_s = (int32_t)lrintf(dc_q);

	for (; i + 16 <= n; i += 16, k++) {
		int32_t sr0 = 0, si0 = 0, wr0 = 0, wi0 = 0;
		int32_t sr1 = 0, si1 = 0, wr1 = 0, wi1 = 0;

		for (int j = 0; j < 8; j++) {
			uint32_t word = x[i + j];
			int32_t vi = unpack_iq14_i(word) - dci_s;
			int32_t vq = unpack_iq14_q(word) - dcq_s;
			int32_t cv = c16[i + j], sv = s16[i + j];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr0 += mr; si0 += mi;
			wr0 += j * mr; wi0 += j * mi;
		}
		for (int j = 0; j < 8; j++) {
			uint32_t word = x[i + 8 + j];
			int32_t vi = unpack_iq14_i(word) - dci_s;
			int32_t vq = unpack_iq14_q(word) - dcq_s;
			int32_t cv = c16[i + 8 + j], sv = s16[i + 8 + j];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr1 += mr; si1 += mi;
			wr1 += j * mr; wi1 += j * mi;
		}
		ev_re[k] = (float)(wpr_s + (sr0 * 8) - wr0) * (1.0f / 128.0f);
		od_re[k] = (float)(wr0 + (sr1 * 8) - wr1) * (1.0f / 128.0f);
		wpr_s = wr1;
		ev_im[k] = (float)(wpi_s + (si0 * 8) - wi0) * (1.0f / 128.0f);
		od_im[k] = (float)(wi0 + (si1 * 8) - wi1) * (1.0f / 128.0f);
		wpi_s = wi1;
	}
	*wprev_r = wpr_s;
	*wprev_i = wpi_s;
}

/* Single-path extraction (path 0 or 1) from dual-RX 128-bit beats (160 -> 20 Msps). */
static void cic8_mix_to_pairs_dual_one(const uint32_t *restrict x, int n, int path_idx,
				       const int16_t *restrict c16, const int16_t *restrict s16,
				       float dc_i, float dc_q, int32_t *wprev_r, int32_t *wprev_i,
				       float *restrict ev_re, float *restrict od_re,
				       float *restrict ev_im, float *restrict od_im)
{
	int i = 0, k = 0;
	const int p_off = path_idx ? 2 : 0;

#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dci4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_i * 4.0f)));
	const int16x8_t v_dcq4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_q * 4.0f)));
	const float32x4_t v_scale = vdupq_n_f32(1.0f / 128.0f);
	int32_t wpr = *wprev_r, wpi = *wprev_i;

	for (; i + 64 <= n; i += 64, k += 4) {
		int32_t evr[4], odr[4], evi[4], odi[4];

		for (int g = 0; g < 4; g++) {
			int off0 = i + g * 16;
			int off1 = off0 + 8;
			const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * off0);
			uint64x2x2_t blk0 = vld2q_u64(bp);
			uint64x2x2_t blk1 = vld2q_u64(bp + 4);
			uint64x2x2_t blk2 = vld2q_u64(bp + 8);
			uint64x2x2_t blk3 = vld2q_u64(bp + 12);
			int16x8x2_t raw0 = path_idx
				? vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]), vreinterpretq_s16_u64(blk1.val[1]))
				: vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]), vreinterpretq_s16_u64(blk1.val[0]));
			int16x8x2_t raw1 = path_idx
				? vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]), vreinterpretq_s16_u64(blk3.val[1]))
				: vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]), vreinterpretq_s16_u64(blk3.val[0]));

			int16x8_t vq0 = vqsubq_s16(vshlq_n_s16(raw0.val[0], 2), v_dcq4);
			int16x8_t vi0 = vqsubq_s16(vshlq_n_s16(raw0.val[1], 2), v_dci4);
			int16x8_t cv0 = vld1q_s16(c16 + off0), sv0 = vld1q_s16(s16 + off0);
			int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
			int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
			int32_t sr0 = vaddlvq_s16(mr0), si0 = vaddlvq_s16(mi0);
			int32_t wr0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr0), w03),
							   vget_high_s16(mr0), w47));
			int32_t wi0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi0), w03),
							   vget_high_s16(mi0), w47));

			int16x8_t vq1 = vqsubq_s16(vshlq_n_s16(raw1.val[0], 2), v_dcq4);
			int16x8_t vi1 = vqsubq_s16(vshlq_n_s16(raw1.val[1], 2), v_dci4);
			int16x8_t cv1 = vld1q_s16(c16 + off1), sv1 = vld1q_s16(s16 + off1);
			int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
			int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
			int32_t sr1 = vaddlvq_s16(mr1), si1 = vaddlvq_s16(mi1);
			int32_t wr1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr1), w03),
							   vget_high_s16(mr1), w47));
			int32_t wi1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi1), w03),
							   vget_high_s16(mi1), w47));

			evr[g] = wpr + (sr0 << 3) - wr0;
			odr[g] = wr0 + (sr1 << 3) - wr1;
			wpr = wr1;
			evi[g] = wpi + (si0 << 3) - wi0;
			odi[g] = wi0 + (si1 << 3) - wi1;
			wpi = wi1;
		}
		vst1q_f32(ev_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(evr)), v_scale));
		vst1q_f32(od_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(odr)), v_scale));
		vst1q_f32(ev_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(evi)), v_scale));
		vst1q_f32(od_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(odi)), v_scale));
	}
	*wprev_r = wpr;
	*wprev_i = wpi;
#endif
	int32_t wpr_s = *wprev_r, wpi_s = *wprev_i;
	const int32_t dci_s = (int32_t)lrintf(dc_i);
	const int32_t dcq_s = (int32_t)lrintf(dc_q);

	for (; i + 16 <= n; i += 16, k++) {
		int32_t sr0 = 0, si0 = 0, wr0 = 0, wi0 = 0;
		int32_t sr1 = 0, si1 = 0, wr1 = 0, wi1 = 0;

		for (int j = 0; j < 8; j++) {
			int idx = i + j;
			uint32_t word = x[((idx >> 1) << 2) + (idx & 1) + p_off];
			int32_t vi = unpack_iq14_i(word) - dci_s;
			int32_t vq = unpack_iq14_q(word) - dcq_s;
			int32_t cv = c16[idx], sv = s16[idx];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr0 += mr; si0 += mi;
			wr0 += j * mr; wi0 += j * mi;
		}
		for (int j = 0; j < 8; j++) {
			int idx = i + 8 + j;
			uint32_t word = x[((idx >> 1) << 2) + (idx & 1) + p_off];
			int32_t vi = unpack_iq14_i(word) - dci_s;
			int32_t vq = unpack_iq14_q(word) - dcq_s;
			int32_t cv = c16[idx], sv = s16[idx];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr1 += mr; si1 += mi;
			wr1 += j * mr; wi1 += j * mi;
		}
		ev_re[k] = (float)(wpr_s + (sr0 * 8) - wr0) * (1.0f / 128.0f);
		od_re[k] = (float)(wr0 + (sr1 * 8) - wr1) * (1.0f / 128.0f);
		wpr_s = wr1;
		ev_im[k] = (float)(wpi_s + (si0 * 8) - wi0) * (1.0f / 128.0f);
		od_im[k] = (float)(wi0 + (si1 * 8) - wi1) * (1.0f / 128.0f);
		wpi_s = wi1;
	}
	*wprev_r = wpr_s;
	*wprev_i = wpi_s;
}

/* Shared-pass dual-RX extraction of BOTH paths (RX0 & RX1) from 128-bit beats (160 -> 20 Msps).
 * Reads each beat ONCE from DRAM and shares ONE NCO load across both chains. */
static void cic8_mix_to_pairs_dual_both(const uint32_t *restrict x, int n,
					const int16_t *restrict c16, const int16_t *restrict s16,
					float dc0_i, float dc0_q, float dc1_i, float dc1_q,
					int32_t *wp0_r, int32_t *wp0_i,
					float *restrict ev0_re, float *restrict od0_re,
					float *restrict ev0_im, float *restrict od0_im,
					int32_t *wp1_r, int32_t *wp1_i,
					float *restrict ev1_re, float *restrict od1_re,
					float *restrict ev1_im, float *restrict od1_im)
{
	int i = 0, k = 0;

#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dc0i4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc0_i * 4.0f)));
	const int16x8_t v_dc0q4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc0_q * 4.0f)));
	const int16x8_t v_dc1i4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc1_i * 4.0f)));
	const int16x8_t v_dc1q4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc1_q * 4.0f)));
	const float32x4_t v_scale = vdupq_n_f32(1.0f / 128.0f);
	int32_t w0r = *wp0_r, w0i = *wp0_i, w1r = *wp1_r, w1i = *wp1_i;

	for (; i + 64 <= n; i += 64, k += 4) {
		int32_t a_evr[4], a_odr[4], a_evi[4], a_odi[4];
		int32_t b_evr[4], b_odr[4], b_evi[4], b_odi[4];

		for (int g = 0; g < 4; g++) {
			int off0 = i + g * 16;
			int off1 = off0 + 8;
			const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * off0);
			uint64x2x2_t blk0 = vld2q_u64(bp);
			uint64x2x2_t blk1 = vld2q_u64(bp + 4);
			uint64x2x2_t blk2 = vld2q_u64(bp + 8);
			uint64x2x2_t blk3 = vld2q_u64(bp + 12);
			int16x8_t cv0 = vld1q_s16(c16 + off0), sv0 = vld1q_s16(s16 + off0);
			int16x8_t cv1 = vld1q_s16(c16 + off1), sv1 = vld1q_s16(s16 + off1);

			/* Path 0 */
			{
				int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]),
							     vreinterpretq_s16_u64(blk1.val[0]));
				int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]),
							     vreinterpretq_s16_u64(blk3.val[0]));
				int16x8_t vq0 = vqsubq_s16(vshlq_n_s16(raw0.val[0], 2), v_dc0q4);
				int16x8_t vi0 = vqsubq_s16(vshlq_n_s16(raw0.val[1], 2), v_dc0i4);
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int32_t sr0 = vaddlvq_s16(mr0), si0 = vaddlvq_s16(mi0);
				int32_t wr0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr0), w03),
								   vget_high_s16(mr0), w47));
				int32_t wi0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi0), w03),
								   vget_high_s16(mi0), w47));

				int16x8_t vq1 = vqsubq_s16(vshlq_n_s16(raw1.val[0], 2), v_dc0q4);
				int16x8_t vi1 = vqsubq_s16(vshlq_n_s16(raw1.val[1], 2), v_dc0i4);
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32_t sr1 = vaddlvq_s16(mr1), si1 = vaddlvq_s16(mi1);
				int32_t wr1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr1), w03),
								   vget_high_s16(mr1), w47));
				int32_t wi1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi1), w03),
								   vget_high_s16(mi1), w47));

				a_evr[g] = w0r + (sr0 << 3) - wr0;
				a_odr[g] = wr0 + (sr1 << 3) - wr1;
				w0r = wr1;
				a_evi[g] = w0i + (si0 << 3) - wi0;
				a_odi[g] = wi0 + (si1 << 3) - wi1;
				w0i = wi1;
			}
			/* Path 1 (reuses blk0..3 and cv0..sv1) */
			{
				int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]),
							     vreinterpretq_s16_u64(blk1.val[1]));
				int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]),
							     vreinterpretq_s16_u64(blk3.val[1]));
				int16x8_t vq0 = vqsubq_s16(vshlq_n_s16(raw0.val[0], 2), v_dc1q4);
				int16x8_t vi0 = vqsubq_s16(vshlq_n_s16(raw0.val[1], 2), v_dc1i4);
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int32_t sr0 = vaddlvq_s16(mr0), si0 = vaddlvq_s16(mi0);
				int32_t wr0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr0), w03),
								   vget_high_s16(mr0), w47));
				int32_t wi0 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi0), w03),
								   vget_high_s16(mi0), w47));

				int16x8_t vq1 = vqsubq_s16(vshlq_n_s16(raw1.val[0], 2), v_dc1q4);
				int16x8_t vi1 = vqsubq_s16(vshlq_n_s16(raw1.val[1], 2), v_dc1i4);
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32_t sr1 = vaddlvq_s16(mr1), si1 = vaddlvq_s16(mi1);
				int32_t wr1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mr1), w03),
								   vget_high_s16(mr1), w47));
				int32_t wi1 = vaddvq_s32(vmlal_s16(vmull_s16(vget_low_s16(mi1), w03),
								   vget_high_s16(mi1), w47));

				b_evr[g] = w1r + (sr0 << 3) - wr0;
				b_odr[g] = wr0 + (sr1 << 3) - wr1;
				w1r = wr1;
				b_evi[g] = w1i + (si0 << 3) - wi0;
				b_odi[g] = wi0 + (si1 << 3) - wi1;
				w1i = wi1;
			}
		}
		vst1q_f32(ev0_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(a_evr)), v_scale));
		vst1q_f32(od0_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(a_odr)), v_scale));
		vst1q_f32(ev0_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(a_evi)), v_scale));
		vst1q_f32(od0_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(a_odi)), v_scale));
		vst1q_f32(ev1_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(b_evr)), v_scale));
		vst1q_f32(od1_re + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(b_odr)), v_scale));
		vst1q_f32(ev1_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(b_evi)), v_scale));
		vst1q_f32(od1_im + k, vmulq_f32(vcvtq_f32_s32(vld1q_s32(b_odi)), v_scale));
	}
	*wp0_r = w0r; *wp0_i = w0i;
	*wp1_r = w1r; *wp1_i = w1i;
#endif
	int32_t w0r_s = *wp0_r, w0i_s = *wp0_i, w1r_s = *wp1_r, w1i_s = *wp1_i;
	const int32_t dc0i_s = (int32_t)lrintf(dc0_i), dc0q_s = (int32_t)lrintf(dc0_q);
	const int32_t dc1i_s = (int32_t)lrintf(dc1_i), dc1q_s = (int32_t)lrintf(dc1_q);

	for (; i + 16 <= n; i += 16, k++) {
		int32_t s0r0 = 0, s0i0 = 0, u0r0 = 0, u0i0 = 0;
		int32_t s0r1 = 0, s0i1 = 0, u0r1 = 0, u0i1 = 0;
		int32_t s1r0 = 0, s1i0 = 0, u1r0 = 0, u1i0 = 0;
		int32_t s1r1 = 0, s1i1 = 0, u1r1 = 0, u1i1 = 0;

		for (int j = 0; j < 8; j++) {
			int idx = i + j;
			int bi = ((idx >> 1) << 2) + (idx & 1);
			uint32_t word0 = x[bi], word1 = x[bi + 2];
			int32_t cv = c16[idx], sv = s16[idx];
			int32_t v0i = unpack_iq14_i(word0) - dc0i_s, v0q = unpack_iq14_q(word0) - dc0q_s;
			int32_t m0r = (v0i * cv - v0q * sv) >> 14, m0i = (v0i * sv + v0q * cv) >> 14;
			int32_t v1i = unpack_iq14_i(word1) - dc1i_s, v1q = unpack_iq14_q(word1) - dc1q_s;
			int32_t m1r = (v1i * cv - v1q * sv) >> 14, m1i = (v1i * sv + v1q * cv) >> 14;

			s0r0 += m0r; s0i0 += m0i; u0r0 += j * m0r; u0i0 += j * m0i;
			s1r0 += m1r; s1i0 += m1i; u1r0 += j * m1r; u1i0 += j * m1i;
		}
		for (int j = 0; j < 8; j++) {
			int idx = i + 8 + j;
			int bi = ((idx >> 1) << 2) + (idx & 1);
			uint32_t word0 = x[bi], word1 = x[bi + 2];
			int32_t cv = c16[idx], sv = s16[idx];
			int32_t v0i = unpack_iq14_i(word0) - dc0i_s, v0q = unpack_iq14_q(word0) - dc0q_s;
			int32_t m0r = (v0i * cv - v0q * sv) >> 14, m0i = (v0i * sv + v0q * cv) >> 14;
			int32_t v1i = unpack_iq14_i(word1) - dc1i_s, v1q = unpack_iq14_q(word1) - dc1q_s;
			int32_t m1r = (v1i * cv - v1q * sv) >> 14, m1i = (v1i * sv + v1q * cv) >> 14;

			s0r1 += m0r; s0i1 += m0i; u0r1 += j * m0r; u0i1 += j * m0i;
			s1r1 += m1r; s1i1 += m1i; u1r1 += j * m1r; u1i1 += j * m1i;
		}
		ev0_re[k] = (float)(w0r_s + (s0r0 * 8) - u0r0) * (1.0f / 128.0f);
		od0_re[k] = (float)(u0r0 + (s0r1 * 8) - u0r1) * (1.0f / 128.0f);
		w0r_s = u0r1;
		ev0_im[k] = (float)(w0i_s + (s0i0 * 8) - u0i0) * (1.0f / 128.0f);
		od0_im[k] = (float)(u0i0 + (s0i1 * 8) - u0i1) * (1.0f / 128.0f);
		w0i_s = u0i1;
		ev1_re[k] = (float)(w1r_s + (s1r0 * 8) - u1r0) * (1.0f / 128.0f);
		od1_re[k] = (float)(u1r0 + (s1r1 * 8) - u1r1) * (1.0f / 128.0f);
		w1r_s = u1r1;
		ev1_im[k] = (float)(w1i_s + (s1i0 * 8) - u1i0) * (1.0f / 128.0f);
		od1_im[k] = (float)(u1i0 + (s1i1 * 8) - u1i1) * (1.0f / 128.0f);
		w1i_s = u1i1;
	}
	*wp0_r = w0r_s; *wp0_i = w0i_s;
	*wp1_r = w1r_s; *wp1_i = w1i_s;
}

/* Fused unpack + DC subtract + float NCO mix + even/odd split (for 80 / 40 Msps). */
static void mix_to_pairs(const uint32_t *restrict x, const float *restrict c, const float *restrict sn,
			 int n, float dc_i, float dc_q,
			 float *restrict ev_re, float *restrict od_re,
			 float *restrict ev_im, float *restrict od_im)
{
	int i = 0, k = 0;

#if defined(__ARM_NEON)
	const float32x4_t v_dci = vdupq_n_f32(dc_i);
	const float32x4_t v_dcq = vdupq_n_f32(dc_q);

	for (; i + 8 <= n; i += 8, k += 4) {
		int16x8x2_t raw = vld2q_s16((const int16_t *)(const void *)(x + i));
		int16x8_t q16 = vshrq_n_s16(vshlq_n_s16(raw.val[0], 2), 2);
		int16x8_t i16 = vshrq_n_s16(vshlq_n_s16(raw.val[1], 2), 2);
		float32x4_t vi0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i16))), v_dci);
		float32x4_t vi1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i16))), v_dci);
		float32x4_t vq0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q16))), v_dcq);
		float32x4_t vq1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q16))), v_dcq);
		float32x4_t c0 = vld1q_f32(c + i), s0 = vld1q_f32(sn + i);
		float32x4_t c1 = vld1q_f32(c + i + 4), s1 = vld1q_f32(sn + i + 4);
		float32x4_t mr0 = vfmsq_f32(vmulq_f32(vi0, c0), vq0, s0);
		float32x4_t mi0 = vfmaq_f32(vmulq_f32(vi0, s0), vq0, c0);
		float32x4_t mr1 = vfmsq_f32(vmulq_f32(vi1, c1), vq1, s1);
		float32x4_t mi1 = vfmaq_f32(vmulq_f32(vi1, s1), vq1, c1);

		vst1q_f32(ev_re + k, vuzp1q_f32(mr0, mr1));
		vst1q_f32(od_re + k, vuzp2q_f32(mr0, mr1));
		vst1q_f32(ev_im + k, vuzp1q_f32(mi0, mi1));
		vst1q_f32(od_im + k, vuzp2q_f32(mi0, mi1));
	}
#endif
	for (; i < n; i += 2, k++) {
		uint32_t w0 = x[i], w1 = x[i + 1];
		float vi0 = (float)unpack_iq14_i(w0) - dc_i;
		float vq0 = (float)unpack_iq14_q(w0) - dc_q;
		float vi1 = (float)unpack_iq14_i(w1) - dc_i;
		float vq1 = (float)unpack_iq14_q(w1) - dc_q;

		ev_re[k] = vi0 * c[i] - vq0 * sn[i];
		ev_im[k] = vi0 * sn[i] + vq0 * c[i];
		od_re[k] = vi1 * c[i + 1] - vq1 * sn[i + 1];
		od_im[k] = vi1 * sn[i + 1] + vq1 * c[i + 1];
	}
}

/* Single-path float NCO mix from dual-RX 128-bit beats (80 / 40 Msps). */
static void mix_to_pairs_dual_one(const uint32_t *restrict x, int path_idx,
				  const float *restrict c, const float *restrict sn,
				  int n, float dc_i, float dc_q,
				  float *restrict ev_re, float *restrict od_re,
				  float *restrict ev_im, float *restrict od_im)
{
	int i = 0, k = 0;
	const int p_off = path_idx ? 2 : 0;

#if defined(__ARM_NEON)
	const float32x4_t v_dci = vdupq_n_f32(dc_i);
	const float32x4_t v_dcq = vdupq_n_f32(dc_q);

	for (; i + 8 <= n; i += 8, k += 4) {
		const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * i);
		uint64x2x2_t b0 = vld2q_u64(bp);
		uint64x2x2_t b1 = vld2q_u64(bp + 4);
		int16x8x2_t raw = path_idx
			? vuzpq_s16(vreinterpretq_s16_u64(b0.val[1]), vreinterpretq_s16_u64(b1.val[1]))
			: vuzpq_s16(vreinterpretq_s16_u64(b0.val[0]), vreinterpretq_s16_u64(b1.val[0]));
		int16x8_t q16 = vshrq_n_s16(vshlq_n_s16(raw.val[0], 2), 2);
		int16x8_t i16 = vshrq_n_s16(vshlq_n_s16(raw.val[1], 2), 2);
		float32x4_t vi0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i16))), v_dci);
		float32x4_t vi1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i16))), v_dci);
		float32x4_t vq0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q16))), v_dcq);
		float32x4_t vq1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q16))), v_dcq);
		float32x4_t c0 = vld1q_f32(c + i), s0 = vld1q_f32(sn + i);
		float32x4_t c1 = vld1q_f32(c + i + 4), s1 = vld1q_f32(sn + i + 4);
		float32x4_t mr0 = vfmsq_f32(vmulq_f32(vi0, c0), vq0, s0);
		float32x4_t mi0 = vfmaq_f32(vmulq_f32(vi0, s0), vq0, c0);
		float32x4_t mr1 = vfmsq_f32(vmulq_f32(vi1, c1), vq1, s1);
		float32x4_t mi1 = vfmaq_f32(vmulq_f32(vi1, s1), vq1, c1);

		vst1q_f32(ev_re + k, vuzp1q_f32(mr0, mr1));
		vst1q_f32(od_re + k, vuzp2q_f32(mr0, mr1));
		vst1q_f32(ev_im + k, vuzp1q_f32(mi0, mi1));
		vst1q_f32(od_im + k, vuzp2q_f32(mi0, mi1));
	}
#endif
	for (; i < n; i += 2, k++) {
		const uint32_t *beat = x + 2 * i + p_off;
		float vi0 = (float)unpack_iq14_i(beat[0]) - dc_i;
		float vq0 = (float)unpack_iq14_q(beat[0]) - dc_q;
		float vi1 = (float)unpack_iq14_i(beat[1]) - dc_i;
		float vq1 = (float)unpack_iq14_q(beat[1]) - dc_q;

		ev_re[k] = vi0 * c[i] - vq0 * sn[i];
		ev_im[k] = vi0 * sn[i] + vq0 * c[i];
		od_re[k] = vi1 * c[i + 1] - vq1 * sn[i + 1];
		od_im[k] = vi1 * sn[i + 1] + vq1 * c[i + 1];
	}
}

/* Shared-pass dual-RX float NCO mix of BOTH paths from 128-bit beats (80 / 40 Msps). */
static void mix_to_pairs_dual_both(const uint32_t *restrict x,
				   const float *restrict c, const float *restrict sn, int n,
				   float dc0_i, float dc0_q, float dc1_i, float dc1_q,
				   float *restrict ev0_re, float *restrict od0_re,
				   float *restrict ev0_im, float *restrict od0_im,
				   float *restrict ev1_re, float *restrict od1_re,
				   float *restrict ev1_im, float *restrict od1_im)
{
	int i = 0, k = 0;

#if defined(__ARM_NEON)
	const float32x4_t v_dc0i = vdupq_n_f32(dc0_i), v_dc0q = vdupq_n_f32(dc0_q);
	const float32x4_t v_dc1i = vdupq_n_f32(dc1_i), v_dc1q = vdupq_n_f32(dc1_q);

	for (; i + 8 <= n; i += 8, k += 4) {
		const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * i);
		uint64x2x2_t b0 = vld2q_u64(bp);
		uint64x2x2_t b1 = vld2q_u64(bp + 4);
		float32x4_t c0 = vld1q_f32(c + i), s0 = vld1q_f32(sn + i);
		float32x4_t c1 = vld1q_f32(c + i + 4), s1 = vld1q_f32(sn + i + 4);

		int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[0]), vreinterpretq_s16_u64(b1.val[0]));
		int16x8_t q0_16 = vshrq_n_s16(vshlq_n_s16(raw0.val[0], 2), 2);
		int16x8_t i0_16 = vshrq_n_s16(vshlq_n_s16(raw0.val[1], 2), 2);
		float32x4_t vi0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i0_16))), v_dc0i);
		float32x4_t vi1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i0_16))), v_dc0i);
		float32x4_t vq0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q0_16))), v_dc0q);
		float32x4_t vq1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q0_16))), v_dc0q);
		float32x4_t mr0 = vfmsq_f32(vmulq_f32(vi0, c0), vq0, s0);
		float32x4_t mi0 = vfmaq_f32(vmulq_f32(vi0, s0), vq0, c0);
		float32x4_t mr1 = vfmsq_f32(vmulq_f32(vi1, c1), vq1, s1);
		float32x4_t mi1 = vfmaq_f32(vmulq_f32(vi1, s1), vq1, c1);

		vst1q_f32(ev0_re + k, vuzp1q_f32(mr0, mr1));
		vst1q_f32(od0_re + k, vuzp2q_f32(mr0, mr1));
		vst1q_f32(ev0_im + k, vuzp1q_f32(mi0, mi1));
		vst1q_f32(od0_im + k, vuzp2q_f32(mi0, mi1));

		int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[1]), vreinterpretq_s16_u64(b1.val[1]));
		int16x8_t q1_16 = vshrq_n_s16(vshlq_n_s16(raw1.val[0], 2), 2);
		int16x8_t i1_16 = vshrq_n_s16(vshlq_n_s16(raw1.val[1], 2), 2);
		float32x4_t ui0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i1_16))), v_dc1i);
		float32x4_t ui1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i1_16))), v_dc1i);
		float32x4_t uq0 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q1_16))), v_dc1q);
		float32x4_t uq1 = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q1_16))), v_dc1q);
		float32x4_t nr0 = vfmsq_f32(vmulq_f32(ui0, c0), uq0, s0);
		float32x4_t ni0 = vfmaq_f32(vmulq_f32(ui0, s0), uq0, c0);
		float32x4_t nr1 = vfmsq_f32(vmulq_f32(ui1, c1), uq1, s1);
		float32x4_t ni1 = vfmaq_f32(vmulq_f32(ui1, s1), uq1, c1);

		vst1q_f32(ev1_re + k, vuzp1q_f32(nr0, nr1));
		vst1q_f32(od1_re + k, vuzp2q_f32(nr0, nr1));
		vst1q_f32(ev1_im + k, vuzp1q_f32(ni0, ni1));
		vst1q_f32(od1_im + k, vuzp2q_f32(ni0, ni1));
	}
#endif
	for (; i < n; i += 2, k++) {
		const uint32_t *beat = x + 2 * i;
		float v0i0 = (float)unpack_iq14_i(beat[0]) - dc0_i;
		float v0q0 = (float)unpack_iq14_q(beat[0]) - dc0_q;
		float v0i1 = (float)unpack_iq14_i(beat[1]) - dc0_i;
		float v0q1 = (float)unpack_iq14_q(beat[1]) - dc0_q;
		float v1i0 = (float)unpack_iq14_i(beat[2]) - dc1_i;
		float v1q0 = (float)unpack_iq14_q(beat[2]) - dc1_q;
		float v1i1 = (float)unpack_iq14_i(beat[3]) - dc1_i;
		float v1q1 = (float)unpack_iq14_q(beat[3]) - dc1_q;

		ev0_re[k] = v0i0 * c[i] - v0q0 * sn[i];
		ev0_im[k] = v0i0 * sn[i] + v0q0 * c[i];
		od0_re[k] = v0i1 * c[i + 1] - v0q1 * sn[i + 1];
		od0_im[k] = v0i1 * sn[i + 1] + v0q1 * c[i + 1];
		ev1_re[k] = v1i0 * c[i] - v1q0 * sn[i];
		ev1_im[k] = v1i0 * sn[i] + v1q0 * c[i];
		od1_re[k] = v1i1 * c[i + 1] - v1q1 * sn[i + 1];
		od1_im[k] = v1i1 * sn[i + 1] + v1q1 * c[i + 1];
	}
}

/* 4-accumulator NEON halfband FIR writing linear output arrays. */
static inline __attribute__((always_inline)) void
halfband_ri(const float *restrict ev_re, const float *restrict od_re,
	    const float *restrict ev_im, const float *restrict od_im,
	    float *restrict out_re, float *restrict out_im,
	    int m, const float *h, int n)
{
	int i = 0;

#if defined(__ARM_NEON)
	const float32x4_t v_half = vdupq_n_f32(0.5f);

	for (; i + 8 <= m; i += 8) {
		float32x4_t r0 = vmulq_f32(v_half, vld1q_f32(od_re + i));
		float32x4_t r1 = vmulq_f32(v_half, vld1q_f32(od_re + i + 4));
		float32x4_t m0 = vmulq_f32(v_half, vld1q_f32(od_im + i));
		float32x4_t m1 = vmulq_f32(v_half, vld1q_f32(od_im + i + 4));

		for (int j = 0; j < n; j++) {
			float32x4_t vh = vdupq_n_f32(h[j]);
			float32x4_t sr0 = vaddq_f32(vld1q_f32(ev_re + i + n - 1 - j),
						    vld1q_f32(ev_re + i + n + j));
			float32x4_t sr1 = vaddq_f32(vld1q_f32(ev_re + i + 4 + n - 1 - j),
						    vld1q_f32(ev_re + i + 4 + n + j));
			float32x4_t si0 = vaddq_f32(vld1q_f32(ev_im + i + n - 1 - j),
						    vld1q_f32(ev_im + i + n + j));
			float32x4_t si1 = vaddq_f32(vld1q_f32(ev_im + i + 4 + n - 1 - j),
						    vld1q_f32(ev_im + i + 4 + n + j));

			r0 = vfmaq_f32(r0, sr0, vh);
			r1 = vfmaq_f32(r1, sr1, vh);
			m0 = vfmaq_f32(m0, si0, vh);
			m1 = vfmaq_f32(m1, si1, vh);
		}
		vst1q_f32(out_re + i, r0);
		vst1q_f32(out_re + i + 4, r1);
		vst1q_f32(out_im + i, m0);
		vst1q_f32(out_im + i + 4, m1);
	}
#endif
	for (; i < m; i++) {
		float ar = 0.5f * od_re[i], ai = 0.5f * od_im[i];

		for (int j = 0; j < n; j++) {
			float hj = h[j];

			ar += hj * (ev_re[i + n - 1 - j] + ev_re[i + n + j]);
			ai += hj * (ev_im[i + n - 1 - j] + ev_im[i + n + j]);
		}
		out_re[i] = ar;
		out_im[i] = ai;
	}
}

/* 4-accumulator NEON halfband FIR fused with even/odd de-interleave into next stage. */
static inline __attribute__((always_inline)) void
halfband_pairs_ri(const float *restrict ev_re, const float *restrict od_re,
		  const float *restrict ev_im, const float *restrict od_im,
		  float *restrict dst_ev_re, float *restrict dst_od_re,
		  float *restrict dst_ev_im, float *restrict dst_od_im,
		  int m, const float *h, int n)
{
	int i = 0, k = 0;

#if defined(__ARM_NEON)
	const float32x4_t v_half = vdupq_n_f32(0.5f);

	for (; i + 8 <= m; i += 8, k += 4) {
		float32x4_t r0 = vmulq_f32(v_half, vld1q_f32(od_re + i));
		float32x4_t r1 = vmulq_f32(v_half, vld1q_f32(od_re + i + 4));
		float32x4_t m0 = vmulq_f32(v_half, vld1q_f32(od_im + i));
		float32x4_t m1 = vmulq_f32(v_half, vld1q_f32(od_im + i + 4));

		for (int j = 0; j < n; j++) {
			float32x4_t vh = vdupq_n_f32(h[j]);
			float32x4_t sr0 = vaddq_f32(vld1q_f32(ev_re + i + n - 1 - j),
						    vld1q_f32(ev_re + i + n + j));
			float32x4_t sr1 = vaddq_f32(vld1q_f32(ev_re + i + 4 + n - 1 - j),
						    vld1q_f32(ev_re + i + 4 + n + j));
			float32x4_t si0 = vaddq_f32(vld1q_f32(ev_im + i + n - 1 - j),
						    vld1q_f32(ev_im + i + n + j));
			float32x4_t si1 = vaddq_f32(vld1q_f32(ev_im + i + 4 + n - 1 - j),
						    vld1q_f32(ev_im + i + 4 + n + j));

			r0 = vfmaq_f32(r0, sr0, vh);
			r1 = vfmaq_f32(r1, sr1, vh);
			m0 = vfmaq_f32(m0, si0, vh);
			m1 = vfmaq_f32(m1, si1, vh);
		}
		vst1q_f32(dst_ev_re + k, vuzp1q_f32(r0, r1));
		vst1q_f32(dst_od_re + k, vuzp2q_f32(r0, r1));
		vst1q_f32(dst_ev_im + k, vuzp1q_f32(m0, m1));
		vst1q_f32(dst_od_im + k, vuzp2q_f32(m0, m1));
	}
#endif
	for (; i < m; i += 2, k++) {
		float r0 = 0.5f * od_re[i], r1 = 0.5f * od_re[i + 1];
		float m0 = 0.5f * od_im[i], m1 = 0.5f * od_im[i + 1];

		for (int j = 0; j < n; j++) {
			float hj = h[j];

			r0 += hj * (ev_re[i + n - 1 - j] + ev_re[i + n + j]);
			r1 += hj * (ev_re[i + 1 + n - 1 - j] + ev_re[i + 1 + n + j]);
			m0 += hj * (ev_im[i + n - 1 - j] + ev_im[i + n + j]);
			m1 += hj * (ev_im[i + 1 + n - 1 - j] + ev_im[i + 1 + n + j]);
		}
		dst_ev_re[k] = r0;
		dst_od_re[k] = r1;
		dst_ev_im[k] = m0;
		dst_od_im[k] = m1;
	}
}

static void halve(struct stage *s, int m, float *restrict ore, float *restrict oim)
{
	int n = s->n_side;

	if (n == DDC_HB_FIRST_SIDE)
		halfband_ri(s->ev_re, s->od_re, s->ev_im, s->od_im, ore, oim, m, s->side, DDC_HB_FIRST_SIDE);
	else
		halfband_ri(s->ev_re, s->od_re, s->ev_im, s->od_im, ore, oim, m, s->side, DDC_HB_WIDE_SIDE);
	memmove(s->ev_re, s->ev_re + m, (size_t)(2 * n - 1) * sizeof(float));
	memmove(s->ev_im, s->ev_im + m, (size_t)(2 * n - 1) * sizeof(float));
	memmove(s->od_re, s->od_re + m, (size_t)n * sizeof(float));
	memmove(s->od_im, s->od_im + m, (size_t)n * sizeof(float));
}

static void halve_to_next(struct stage *s, int m, struct stage *next)
{
	int n = s->n_side;
	float *nev_re = next->ev_re + 2 * next->n_side - 1;
	float *nod_re = next->od_re + next->n_side;
	float *nev_im = next->ev_im + 2 * next->n_side - 1;
	float *nod_im = next->od_im + next->n_side;

	if (n == DDC_HB_FIRST_SIDE)
		halfband_pairs_ri(s->ev_re, s->od_re, s->ev_im, s->od_im,
				  nev_re, nod_re, nev_im, nod_im, m, s->side, DDC_HB_FIRST_SIDE);
	else
		halfband_pairs_ri(s->ev_re, s->od_re, s->ev_im, s->od_im,
				  nev_re, nod_re, nev_im, nod_im, m, s->side, DDC_HB_WIDE_SIDE);
	memmove(s->ev_re, s->ev_re + m, (size_t)(2 * n - 1) * sizeof(float));
	memmove(s->ev_im, s->ev_im + m, (size_t)(2 * n - 1) * sizeof(float));
	memmove(s->od_re, s->od_re + m, (size_t)n * sizeof(float));
	memmove(s->od_im, s->od_im + m, (size_t)n * sizeof(float));
}

int elrs_ddc_lapped(const struct elrs_ddc *d)
{
	return atomic_load_explicit(&d->lapped, memory_order_relaxed);
}

int64_t elrs_ddc_converted(const struct elrs_ddc *d)
{
	return atomic_load_explicit(&d->converted, memory_order_relaxed);
}

/* ---- Post-resampler segmented coherent baseband MRC (for FLRC / GFSK / Meshtastic) ------------ */

static int ensure_mrc_cap(struct elrs_ddc *d, int need)
{
	if (need <= d->mrc_cap)
		return 1;
	cf *nb = realloc(d->mrc_tmp, (size_t)need * sizeof(*nb));

	if (!nb)
		return 0;
	d->mrc_tmp = nb;
	d->mrc_cap = need;
	return 1;
}

static inline void mrc_weights(double p0, double p1, double r_re, double r_im,
			       double n0, double n1, int seg_samples, int have_noise,
			       float *alpha0, float *w1r, float *w1i)
{
	double p_tot = p0 + p1;
	double p01 = p0 * p1;
	double r2 = r_re * r_re + r_im * r_im;
	double coh_thr = (seg_samples > 0 && seg_samples < 400) ? (16.0 / (double)seg_samples) : 0.04;

	if (p_tot <= 1e-18) {
		*alpha0 = 0.70710678f;
		*w1r = 0.70710678f;
		*w1i = 0.0f;
		return;
	}
	/* Guard against a muted/dead path with near-zero quiet noise and tiny crosstalk (<= -20 dB
	 * relative to the live path) claiming infinite SNR over a live noisy path. */
	int dead_xt0 = have_noise && n1 > 1e-18 && n0 <= 1e-6 * n1 && p0 <= 1e-2 * p1;
	int dead_xt1 = have_noise && n0 > 1e-18 && n1 <= 1e-6 * n0 && p1 <= 1e-2 * p0;

	/* Coherent MRC when cross-correlation |r| > sqrt(coh_thr) (0.20 for >=400 samples) using
	 * noise-aware sqrt(S_i)/N_i weighting; otherwise SNR-based selection diversity so a dead,
	 * noisy, or jammed antenna never overrides a clean path. */
	if (dead_xt0 && !dead_xt1) {
		*alpha0 = 0.0f;
		*w1r = 1.0f;
		*w1i = 0.0f;
		return;
	}
	if (dead_xt1 && !dead_xt0) {
		*alpha0 = 1.0f;
		*w1r = 0.0f;
		*w1i = 0.0f;
		return;
	}
	if (p01 > 1e-18 && r2 > coh_thr * p01) {
		double r_mag = sqrt(r2);
		float a0, a1;

		if (have_noise && (n0 > 1e-18 || n1 > 1e-18)) {
			/* Floor noise at 1e-9 * p_tot so a dead zero-noise path with tiny crosstalk
			 * never gets infinite SNR weight over a live noisy path, while a genuinely
			 * noiseless strong signal still dominates cleanly. */
			double n_floor = 1e-9 * p_tot;
			double n0_eff = n0 > n_floor ? n0 : n_floor;
			double n1_eff = n1 > n_floor ? n1 : n_floor;
			double s0 = p0 > n0_eff ? (p0 - n0_eff) : 0.0;
			double s1 = p1 > n1_eff ? (p1 - n1_eff) : 0.0;
			double fl0 = r2 / p1;
			double fl1 = r2 / p0;

			if (p0 > 1e-6 * p_tot && s0 < fl0)
				s0 = fl0;
			if (p1 > 1e-6 * p_tot && s1 < fl1)
				s1 = fl1;
			double g0 = sqrt(s0) / n0_eff;
			double g1 = sqrt(s1) / n1_eff;
			double gn = hypot(g0, g1);

			if (gn > 1e-30) {
				a0 = (float)(g0 / gn);
				a1 = (float)(g1 / gn);
			} else {
				double inv_tot = 1.0 / p_tot;

				a0 = (float)sqrt(p0 * inv_tot);
				a1 = (float)sqrt(p1 * inv_tot);
			}
		} else {
			double inv_tot = 1.0 / p_tot;

			a0 = (float)sqrt(p0 * inv_tot);
			a1 = (float)sqrt(p1 * inv_tot);
		}
		*alpha0 = a0;
		*w1r = a1 * (float)(r_re / r_mag);
		*w1i = a1 * (float)(r_im / r_mag);
	} else if (have_noise && (n0 > 1e-18 || n1 > 1e-18)) {
		double n_floor = 1e-9 * p_tot;
		double n0_eff = n0 > n_floor ? n0 : n_floor;
		double n1_eff = n1 > n_floor ? n1 : n_floor;
		double s0 = p0 > n0_eff ? (p0 - n0_eff) : 0.0;
		double s1 = p1 > n1_eff ? (p1 - n1_eff) : 0.0;
		double snr0 = s0 / n0_eff;
		double snr1 = s1 / n1_eff;

		if (snr0 >= snr1) {
			*alpha0 = 1.0f;
			*w1r = 0.0f;
			*w1i = 0.0f;
		} else {
			*alpha0 = 0.0f;
			*w1r = 1.0f;
			*w1i = 0.0f;
		}
	} else if (p0 >= p1) {
		*alpha0 = 1.0f;
		*w1r = 0.0f;
		*w1i = 0.0f;
	} else {
		*alpha0 = 0.0f;
		*w1r = 1.0f;
		*w1i = 0.0f;
	}
}

static void mrc_apply_range(cf *restrict x0, const cf *restrict x1, int s, int e,
			    float alpha0, float w1r, float w1i)
{
	int k = s;
#if defined(__ARM_NEON)
	float *f0 = (float *)(void *)x0;
	const float *f1 = (const float *)(const void *)x1;
	const float32x4_t va0 = vdupq_n_f32(alpha0);
	const float32x4_t vw1r = vdupq_n_f32(w1r);
	const float32x4_t vw1i = vdupq_n_f32(w1i);

	for (; k + 4 <= e; k += 4) {
		float32x4x2_t a = vld2q_f32(f0 + 2 * k);
		float32x4x2_t b = vld2q_f32(f1 + 2 * k);
		float32x4_t yr = vfmsq_f32(vfmaq_f32(vmulq_f32(va0, a.val[0]), vw1r, b.val[0]), vw1i, b.val[1]);
		float32x4_t yi = vfmaq_f32(vfmaq_f32(vmulq_f32(va0, a.val[1]), vw1r, b.val[1]), vw1i, b.val[0]);
		float32x4x2_t outv = { .val = { yr, yi } };

		vst2q_f32(f0 + 2 * k, outv);
	}
#endif
	for (; k < e; k++) {
		float r0 = crealf(x0[k]), i0 = cimagf(x0[k]);
		float r1 = crealf(x1[k]), i1 = cimagf(x1[k]);

		x0[k] = (alpha0 * r0 + w1r * r1 - w1i * i1) +
			I * (alpha0 * i0 + w1r * i1 + w1i * r1);
	}
}

/* Estimate per-path quiet-block noise variance (power per sample) across the burst so
 * mrc_weights() applies true sqrt(S_i)/N_i weighting and SNR selection even across long
 * multi-chunk bursts whose middle chunks contain no quiet lead-in/tail. */
static int mrc_estimate_noise(const cf *restrict x0, const cf *restrict x1, int n,
			      double *sig0_sq, double *sig1_sq)
{
	enum { BLK = 32, NSAMP = 64 };
	int nf = n / BLK;

	*sig0_sq = 0.0;
	*sig1_sq = 0.0;
	if (nf < 4)
		return 0;
	int ns = nf < NSAMP ? nf : NSAMP;
	float ep0[NSAMP], ep1[NSAMP], s0[NSAMP], s1[NSAMP];

	for (int j = 0; j < ns; j++) {
		int b = (ns == nf) ? j : (int)((int64_t)j * (nf - 1) / (ns - 1));
		int off = b * BLK;
		float p0 = 0.0f, p1 = 0.0f;

		for (int k = 0; k < BLK; k++) {
			float r0 = crealf(x0[off + k]), i0 = cimagf(x0[off + k]);
			float r1 = crealf(x1[off + k]), i1 = cimagf(x1[off + k]);

			p0 += r0 * r0 + i0 * i0;
			p1 += r1 * r1 + i1 * i1;
		}
		ep0[j] = p0;
		ep1[j] = p1;
		int k0 = j, k1 = j;

		for (; k0 > 0 && s0[k0 - 1] > p0; k0--)
			s0[k0] = s0[k0 - 1];
		s0[k0] = p0;
		for (; k1 > 0 && s1[k1 - 1] > p1; k1--)
			s1[k1] = s1[k1 - 1];
		s1[k1] = p1;
	}
	int q_lo = ns / 10;
	int q_hi = ns - 1 - q_lo;
	float lo0 = s0[q_lo], hi0 = s0[q_hi];
	float lo1 = s1[q_lo], hi1 = s1[q_hi];
	float r0 = (lo0 > 1e-18f) ? (hi0 / lo0) : (hi0 > 1e-18f ? 1e6f : 0.0f);
	float r1 = (lo1 > 1e-18f) ? (hi1 / lo1) : (hi1 > 1e-18f ? 1e6f : 0.0f);

	if (r0 <= 2.0f && r1 <= 2.0f)
		return 0;

	/* Use TX-off quiet blocks identified by the higher-contrast path to measure both paths'
	 * unbiased noise+interference variance simultaneously. */
	const float *ref = (r0 >= r1) ? ep0 : ep1;
	float ref_thr = 1.6f * ((r0 >= r1) ? lo0 : lo1);
	double sum0 = 0.0, sum1 = 0.0;
	int cnt = 0;

	for (int j = 0; j < ns; j++) {
		if (ref[j] <= ref_thr) {
			sum0 += (double)ep0[j];
			sum1 += (double)ep1[j];
			cnt++;
		}
	}
	if (cnt <= 0)
		return 0;
	*sig0_sq = sum0 / ((double)cnt * (double)BLK);
	*sig1_sq = sum1 / ((double)cnt * (double)BLK);
	return 1;
}

/* Per-segment coherent MRC at the resampled channel-filtered rate (after >55 dB selectivity).
 * Splits at quiet turnaround gaps (>= 2 blocks) or >60-deg antenna phase jumps so TX + TLM
 * packets from different physical locations inside one burst each get exact coherent phase. */
static void mrc_combine_chunk(struct elrs_ddc *d, cf *restrict x0, const cf *restrict x1, int n,
			      double sig0_sq, double sig1_sq, int have_noise)
{
	enum { BLK = 32, MAX_BLKS = 1024 };
	float *b_p0 = d->mrc_bp0, *b_p1 = d->mrc_bp1, *b_rr = d->mrc_brr, *b_ri = d->mrc_bri;
	int nb = (n + BLK - 1) / BLK;
	const float inv_n0 = (have_noise && sig0_sq > 1e-18) ? (float)(1.0 / (sig0_sq * (double)BLK)) : 0.0f;
	const float inv_n1 = (have_noise && sig1_sq > 1e-18) ? (float)(1.0 / (sig1_sq * (double)BLK)) : 0.0f;
	const int norm_et = (inv_n0 > 0.0f && inv_n1 > 0.0f);

	if (nb <= 0)
		return;
	if (nb > MAX_BLKS)
		nb = MAX_BLKS;

	float e_min = 1e30f, e_max = 0.0f;
	double tot_p0 = 0.0, tot_p1 = 0.0, tot_rr = 0.0, tot_ri = 0.0;

	for (int b = 0; b < nb; b++) {
		int s = b * BLK;
		int e = s + BLK;

		if (e > n)
			e = n;
		float p0 = 0.0f, p1 = 0.0f, rr = 0.0f, ri = 0.0f;
		int k = s;
#if defined(__ARM_NEON)
		const float *f0 = (const float *)(const void *)x0;
		const float *f1 = (const float *)(const void *)x1;
		float32x4_t vp0 = vdupq_n_f32(0.0f), vp1 = vdupq_n_f32(0.0f);
		float32x4_t vrr = vdupq_n_f32(0.0f), vri = vdupq_n_f32(0.0f);

		for (; k + 4 <= e; k += 4) {
			float32x4x2_t a = vld2q_f32(f0 + 2 * k);
			float32x4x2_t b_ = vld2q_f32(f1 + 2 * k);

			vp0 = vfmaq_f32(vfmaq_f32(vp0, a.val[0], a.val[0]), a.val[1], a.val[1]);
			vp1 = vfmaq_f32(vfmaq_f32(vp1, b_.val[0], b_.val[0]), b_.val[1], b_.val[1]);
			vrr = vfmaq_f32(vfmaq_f32(vrr, a.val[0], b_.val[0]), a.val[1], b_.val[1]);
			vri = vfmsq_f32(vfmaq_f32(vri, a.val[1], b_.val[0]), a.val[0], b_.val[1]);
		}
		p0 = vaddvq_f32(vp0);
		p1 = vaddvq_f32(vp1);
		rr = vaddvq_f32(vrr);
		ri = vaddvq_f32(vri);
#endif
		for (; k < e; k++) {
			float r0 = crealf(x0[k]), i0 = cimagf(x0[k]);
			float r1 = crealf(x1[k]), i1 = cimagf(x1[k]);

			p0 += r0 * r0 + i0 * i0;
			p1 += r1 * r1 + i1 * i1;
			rr += r0 * r1 + i0 * i1;
			ri += i0 * r1 - r0 * i1;
		}
		b_p0[b] = p0;
		b_p1[b] = p1;
		b_rr[b] = rr;
		b_ri[b] = ri;
		tot_p0 += p0;
		tot_p1 += p1;
		tot_rr += rr;
		tot_ri += ri;
		float et = norm_et ? (p0 * inv_n0 + p1 * inv_n1) : (p0 + p1);

		if (e - s == BLK && et < e_min)
			e_min = et;
		if (et > e_max)
			e_max = et;
	}
	if (e_min > e_max)
		e_min = e_max;

	int use_quiet = (e_max > 6.0f * e_min && e_max > 0.0f);
	float q_thr = (e_min > 0.0f) ? (3.0f * e_min) : (1e-6f * e_max);

	if (norm_et && q_thr < 4.0f)
		q_thr = 4.0f;
	int applied_to = 0, seg_n = 0, seg_samples = 0, quiet_run = 0, last_active_b = -1, have_seg = 0;
	double seg_p0 = 0.0, seg_p1 = 0.0, seg_rr = 0.0, seg_ri = 0.0;
	float last_a0 = 1.0f, last_w1r = 0.0f, last_w1i = 0.0f;

	for (int b = 0; b < nb; b++) {
		int s = b * BLK;
		int e = s + BLK;

		if (e > n)
			e = n;
		float et = norm_et ? (b_p0[b] * inv_n0 + b_p1[b] * inv_n1) : (b_p0[b] + b_p1[b]);
		int is_q = use_quiet && (et < q_thr);

		if (is_q) {
			quiet_run++;
			if (seg_n > 0 && quiet_run >= 2) {
				int seg_end = (last_active_b + 1) * BLK;

				if (seg_end > n)
					seg_end = n;
				mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri,
					    (double)seg_samples * sig0_sq, (double)seg_samples * sig1_sq,
					    seg_samples, have_noise, &last_a0, &last_w1r, &last_w1i);
				mrc_apply_range(x0, x1, applied_to, seg_end, last_a0, last_w1r, last_w1i);
				applied_to = seg_end;
				have_seg = 1;
				seg_n = 0;
				seg_samples = 0;
				seg_p0 = seg_p1 = seg_rr = seg_ri = 0.0;
			}
			continue;
		}
		quiet_run = 0;
		if (seg_n >= 4) {
			double sr2 = seg_rr * seg_rr + seg_ri * seg_ri;
			double sp01 = seg_p0 * seg_p1;
			double br2 = (double)b_rr[b] * (double)b_rr[b] + (double)b_ri[b] * (double)b_ri[b];
			double bp01 = (double)b_p0[b] * (double)b_p1[b];

			if (sp01 > 1e-18 && sr2 > 0.25 * sp01 && bp01 > 1e-18 && br2 > 0.25 * bp01) {
				double dot = seg_rr * (double)b_rr[b] + seg_ri * (double)b_ri[b];

				if (dot < 0.5 * sqrt(sr2 * br2)) {
					int seg_end = b * BLK;

					mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri,
						    (double)seg_samples * sig0_sq, (double)seg_samples * sig1_sq,
						    seg_samples, have_noise, &last_a0, &last_w1r, &last_w1i);
					mrc_apply_range(x0, x1, applied_to, seg_end, last_a0, last_w1r, last_w1i);
					applied_to = seg_end;
					have_seg = 1;
					seg_n = 0;
					seg_samples = 0;
					seg_p0 = seg_p1 = seg_rr = seg_ri = 0.0;
				}
			}
		}
		seg_p0 += b_p0[b];
		seg_p1 += b_p1[b];
		seg_rr += b_rr[b];
		seg_ri += b_ri[b];
		seg_n++;
		seg_samples += (e - s);
		last_active_b = b;
	}
	if (seg_n > 0) {
		mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri,
			    (double)seg_samples * sig0_sq, (double)seg_samples * sig1_sq,
			    seg_samples, have_noise, &last_a0, &last_w1r, &last_w1i);
		mrc_apply_range(x0, x1, applied_to, n, last_a0, last_w1r, last_w1i);
	} else if (applied_to < n) {
		if (!have_seg)
			mrc_weights(tot_p0, tot_p1, tot_rr, tot_ri,
				    (double)n * sig0_sq, (double)n * sig1_sq,
				    n, have_noise, &last_a0, &last_w1r, &last_w1i);
		mrc_apply_range(x0, x1, applied_to, n, last_a0, last_w1r, last_w1i);
	}
}

static void mrc_combine(struct elrs_ddc *d, cf *restrict x0, const cf *restrict x1, int n)
{
	const int step = 32768;
	double sig0_sq = 0.0, sig1_sq = 0.0;
	int have_noise = mrc_estimate_noise(x0, x1, n, &sig0_sq, &sig1_sq);

	for (int off = 0; off < n; off += step) {
		int m = n - off;

		if (m > step)
			m = step;
		mrc_combine_chunk(d, x0 + off, x1 + off, m, sig0_sq, sig1_sq, have_noise);
	}
}

static int resample_mid(const float (*bank)[RESAMP_TAPS], const float *restrict src_re,
			const float *restrict src_im, int mid_n, double start_mid, double step,
			cf *restrict out, int max_out)
{
	double pos = start_mid;
	double end_mid = (double)(mid_n - RESAMP_HALF - 1);
	int out_n = 0;

	while (pos <= end_mid && out_n < max_out) {
		int idx = (int)floor(pos);
		double frac = pos - (double)idx;
		int phase = (int)floor(frac * (double)RESAMP_PHASES + 0.5);

		if (phase >= RESAMP_PHASES) {
			phase = 0;
			idx++;
		}
		if (idx - RESAMP_HALF + 1 < 0 || idx + RESAMP_HALF >= mid_n)
			break;
		const float *restrict h = bank[phase];
		const float *restrict re = src_re + (idx - RESAMP_HALF + 1);
		const float *restrict im = src_im + (idx - RESAMP_HALF + 1);
		float acc_re, acc_im;

#if defined(__ARM_NEON)
		float32x4_t vr0 = vmulq_f32(vld1q_f32(h), vld1q_f32(re));
		float32x4_t vi0 = vmulq_f32(vld1q_f32(h), vld1q_f32(im));
		float32x4_t vr1 = vmulq_f32(vld1q_f32(h + 4), vld1q_f32(re + 4));
		float32x4_t vi1 = vmulq_f32(vld1q_f32(h + 4), vld1q_f32(im + 4));

		vr0 = vfmaq_f32(vr0, vld1q_f32(h + 8), vld1q_f32(re + 8));
		vi0 = vfmaq_f32(vi0, vld1q_f32(h + 8), vld1q_f32(im + 8));
		vr1 = vfmaq_f32(vr1, vld1q_f32(h + 12), vld1q_f32(re + 12));
		vi1 = vfmaq_f32(vi1, vld1q_f32(h + 12), vld1q_f32(im + 12));
		acc_re = vaddvq_f32(vaddq_f32(vr0, vr1));
		acc_im = vaddvq_f32(vaddq_f32(vi0, vi1));
#else
		acc_re = 0.0f;
		acc_im = 0.0f;
		for (int k = 0; k < RESAMP_TAPS; k++) {
			acc_re += h[k] * re[k];
			acc_im += h[k] * im[k];
		}
#endif
		out[out_n++] = acc_re + I * acc_im;
		pos += step;
	}
	return out_n;
}

static void shift_mid_freq(const float *restrict in_re, const float *restrict in_im,
			   float *restrict out_re, float *restrict out_im, int mid_n, double fine_hz)
{
	double wstep = -6.28318530717958647692 * fine_hz / MID_FS;
	double sr = cos(wstep), si = sin(wstep);
	double cr = 1.0, ci = 0.0;

	for (int k = 0; k < mid_n; k++) {
		if ((k & 255) == 0 && k > 0) {
			double ang = wstep * (double)k;

			cr = cos(ang);
			ci = sin(ang);
		}
		float mr = in_re[k], mi = in_im[k];
		float cfr = (float)cr, cfi = (float)ci;

		out_re[k] = mr * cfr - mi * cfi;
		out_im[k] = mr * cfi + mi * cfr;
		double nr = cr * sr - ci * si;
		double ni = cr * si + ci * sr;

		cr = nr;
		ci = ni;
	}
}

/* Common DDC extraction engine supporting single-RX and dual-RX (PATH0, PATH1, MRC, and
 * uncombined dual IQ when out1 != NULL). */
static int ddc_extract_common(struct elrs_ddc *d, int channel, int64_t first, int64_t last,
			      int rx_mode, float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			      double out_fs, double max_span_s, int auto_center,
			      cf *out0, cf *out1, int max_out,
			      int64_t *out_start_sample, double *out_freq_hz)
{
	const int dual_ring = (d->v && d->v->dual_rx) ? 1 : 0;
	const int slice_samples = elrs_ring_slice_samples(d->v);
	const int want_dual_iq = (out1 != NULL);
	const int eff_mode = !dual_ring ? ELRS_DDC_PATH0 : (want_dual_iq ? ELRS_DDC_MRC : rx_mode);
	const int need_mask = (eff_mode == ELRS_DDC_MRC) ? 3 : (eff_mode == ELRS_DDC_PATH1 ? 2 : 1);
	int64_t in_first, in_pos, in_last;
	int mid_n = 0;
	const float (*bank)[RESAMP_TAPS] = (out_fs > 2.9e6)   ? d->resamp_mesh_wide
					 : (out_fs > 2.0e6)   ? d->resamp_flrc
					 : (out_fs > 1.2e6)   ? d->resamp_lora
							      : d->resamp_mesh_narrow;
	double step = MID_FS / out_fs;

	if (out_freq_hz)
		*out_freq_hz = elrs_channel_hz(channel);
	if (channel < 0 || channel >= ELRS_CHANNELS || max_out <= 0 || last <= first || !out0)
		return 0;
	{
		int64_t max_span = (int64_t)llround(max_span_s * d->fs);

		if (last - first > max_span)
			last = first + max_span;
	}

	atomic_store_explicit(&d->lapped, 0, memory_order_relaxed);
	atomic_store_explicit(&d->converted, 0, memory_order_relaxed);

	/* Cache hit only when every required path was populated with identical burst/DC keys. */
	int dc_match = ((!(need_mask & 1)) || (d->cache_dc0_i == dc0_i && d->cache_dc0_q == dc0_q)) &&
		       ((!(need_mask & 2)) || (d->cache_dc1_i == dc1_i && d->cache_dc1_q == dc1_q));

	if (d->cache_valid && (d->cache_paths_mask & need_mask) == need_mask &&
	    d->cache_channel == channel && d->cache_first == first && d->cache_last == last && dc_match) {
		in_first = d->cache_in_first;
		mid_n = d->cache_mid_n;
	} else {
		d->cache_valid = 0;
		d->cache_paths_mask = 0;
		if (!prepare_nco(d, channel))
			return 0;
		if (need_mask & 1)
			reset_stage_bank(d->st, d->n_stages);
		if (need_mask & 2)
			reset_stage_bank(d->st1, d->n_stages);

		in_first = first > LEAD_SAMPLES ? first - LEAD_SAMPLES : 0;
		in_first -= in_first % d->decim;
		in_pos = in_first;
		in_last = last + d->delay + (int64_t)(RESAMP_TAPS * d->decim);
		in_last += (d->decim - (in_last % d->decim)) % d->decim;

		/* Ensure 5.0 Msps mid buffer(s) hold the entire window. */
		int64_t need_mid = (in_last - in_first) / d->decim + 64;
		if (need_mid > d->mid_cap) {
			float *nre = realloc(d->mid_re, (size_t)need_mid * sizeof(float));
			float *nim = realloc(d->mid_im, (size_t)need_mid * sizeof(float));

			if (nre)
				d->mid_re = nre;
			if (nim)
				d->mid_im = nim;
			if (!nre || !nim)
				return 0;
			if (dual_ring) {
				float *n1re = realloc(d->mid1_re, (size_t)need_mid * sizeof(float));
				float *n1im = realloc(d->mid1_im, (size_t)need_mid * sizeof(float));

				if (n1re)
					d->mid1_re = n1re;
				if (n1im)
					d->mid1_im = n1im;
				if (!n1re || !n1im)
					return 0;
			}
			d->mid_cap = (int)need_mid;
		}

		int32_t wprev0_r = 0, wprev0_i = 0, wprev1_r = 0, wprev1_i = 0;
		int64_t converted = 0;
		int lapped = 0;

		while (in_pos < in_last) {
			struct stage *s0 = &d->st[0];
			struct stage *s1 = &d->st1[0];
			uint64_t seq = (uint64_t)(in_pos / slice_samples);
			int at = (int)(in_pos % slice_samples);
			int n = slice_samples - at;
			const uint32_t *w = elrs_ring_slice(d->v, seq);

			for (int waited = 0; !w && !d->v->final && seq >= elrs_ring_completed(d->v) && waited < WAIT_US;
			     waited += WAIT_STEP_US) {
				const struct timespec nap = { 0, WAIT_STEP_US * 1000L };

				nanosleep(&nap, NULL);
				w = elrs_ring_slice(d->v, seq);
			}
			if (!w) {
				lapped = seq < elrs_ring_completed(d->v);
				break;
			}
			if (n > in_last - in_pos)
				n = (int)(in_last - in_pos);
			n -= n % d->decim;
			if (n <= 0)
				break;

			if (in_pos + n < in_last) {
				uint64_t nseq = (uint64_t)((in_pos + n) / slice_samples);
				const uint8_t *nxt = d->v->slices +
						     (nseq % d->v->n_slices) * (uint64_t)ELRS_SLICE_BYTES;

				__builtin_prefetch(nxt, 0, 1);
				__builtin_prefetch(nxt + 64, 0, 1);
			}

			int nco_off = (int)(in_pos % d->nco_n);
			int m;

			if (!dual_ring) {
				if (d->use_cic8) {
					cic8_mix_to_pairs(w + at, n, d->nco_re16 + nco_off, d->nco_im16 + nco_off,
							  dc0_i, dc0_q, &wprev0_r, &wprev0_i,
							  s0->ev_re + 2 * s0->n_side - 1, s0->od_re + s0->n_side,
							  s0->ev_im + 2 * s0->n_side - 1, s0->od_im + s0->n_side);
					m = n / 16;
				} else {
					mix_to_pairs(w + at, d->nco_re + nco_off, d->nco_im + nco_off, n, dc0_i, dc0_q,
						     s0->ev_re + 2 * s0->n_side - 1, s0->od_re + s0->n_side,
						     s0->ev_im + 2 * s0->n_side - 1, s0->od_im + s0->n_side);
					m = n / 2;
				}
			} else if (need_mask == 3) {
				if (d->use_cic8) {
					cic8_mix_to_pairs_dual_both(
						w + 2 * at, n, d->nco_re16 + nco_off, d->nco_im16 + nco_off,
						dc0_i, dc0_q, dc1_i, dc1_q, &wprev0_r, &wprev0_i,
						s0->ev_re + 2 * s0->n_side - 1, s0->od_re + s0->n_side,
						s0->ev_im + 2 * s0->n_side - 1, s0->od_im + s0->n_side,
						&wprev1_r, &wprev1_i,
						s1->ev_re + 2 * s1->n_side - 1, s1->od_re + s1->n_side,
						s1->ev_im + 2 * s1->n_side - 1, s1->od_im + s1->n_side);
					m = n / 16;
				} else {
					mix_to_pairs_dual_both(
						w + 2 * at, d->nco_re + nco_off, d->nco_im + nco_off, n,
						dc0_i, dc0_q, dc1_i, dc1_q,
						s0->ev_re + 2 * s0->n_side - 1, s0->od_re + s0->n_side,
						s0->ev_im + 2 * s0->n_side - 1, s0->od_im + s0->n_side,
						s1->ev_re + 2 * s1->n_side - 1, s1->od_re + s1->n_side,
						s1->ev_im + 2 * s1->n_side - 1, s1->od_im + s1->n_side);
					m = n / 2;
				}
			} else {
				int pidx = (need_mask == 2) ? 1 : 0;
				struct stage *sd = pidx ? s1 : s0;
				float dci = pidx ? dc1_i : dc0_i;
				float dcq = pidx ? dc1_q : dc0_q;
				int32_t *wpr = pidx ? &wprev1_r : &wprev0_r;
				int32_t *wpi = pidx ? &wprev1_i : &wprev0_i;

				if (d->use_cic8) {
					cic8_mix_to_pairs_dual_one(
						w + 2 * at, n, pidx, d->nco_re16 + nco_off, d->nco_im16 + nco_off,
						dci, dcq, wpr, wpi,
						sd->ev_re + 2 * sd->n_side - 1, sd->od_re + sd->n_side,
						sd->ev_im + 2 * sd->n_side - 1, sd->od_im + sd->n_side);
					m = n / 16;
				} else {
					mix_to_pairs_dual_one(
						w + 2 * at, pidx, d->nco_re + nco_off, d->nco_im + nco_off, n,
						dci, dcq,
						sd->ev_re + 2 * sd->n_side - 1, sd->od_re + sd->n_side,
						sd->ev_im + 2 * sd->n_side - 1, sd->od_im + sd->n_side);
					m = n / 2;
				}
			}
			/* Ensure all slice reads complete before checking whether the ring lapped. */
			atomic_thread_fence(memory_order_acquire);
			if (!elrs_ring_slice(d->v, seq)) {
				lapped = 1;
				break;
			}
			in_pos += n;
			converted += n;

			int m_out = 0;

			if (need_mask & 1) {
				int mm = m;

				for (int i = 0; i < d->n_stages; i++, mm /= 2) {
					struct stage *s = &d->st[i];
					struct stage *next = i + 1 < d->n_stages ? &d->st[i + 1] : NULL;

					if (!next) {
						halve(s, mm, d->mid_re + mid_n, d->mid_im + mid_n);
						m_out = mm;
						break;
					}
					halve_to_next(s, mm, next);
				}
			}
			if (need_mask & 2) {
				int mm = m;

				for (int i = 0; i < d->n_stages; i++, mm /= 2) {
					struct stage *s = &d->st1[i];
					struct stage *next = i + 1 < d->n_stages ? &d->st1[i + 1] : NULL;

					if (!next) {
						halve(s, mm, d->mid1_re + mid_n, d->mid1_im + mid_n);
						m_out = mm;
						break;
					}
					halve_to_next(s, mm, next);
				}
			}
			mid_n += m_out;
		}

		atomic_store_explicit(&d->lapped, lapped, memory_order_relaxed);
		atomic_store_explicit(&d->converted, converted, memory_order_relaxed);
		if (lapped)
			return 0;
		if (mid_n > RESAMP_TAPS) {
			d->cache_valid = 1;
			d->cache_paths_mask = need_mask;
			d->cache_channel = channel;
			d->cache_first = first;
			d->cache_last = last;
			d->cache_in_first = in_first;
			d->cache_dc0_i = dc0_i;
			d->cache_dc0_q = dc0_q;
			d->cache_dc1_i = dc1_i;
			d->cache_dc1_q = dc1_q;
			d->cache_mid_n = mid_n;
		}
	}

	if (mid_n <= RESAMP_TAPS)
		return 0;

	/* Skip lead-in so output starts at or just before `first`.
	 * mid[k] corresponds to capture sample: in_first + k * d->decim - d->delay. */
	double start_mid = (double)(first - in_first + d->delay) / (double)d->decim;

	if (start_mid < (double)RESAMP_HALF)
		start_mid = (double)RESAMP_HALF;
	if (out_start_sample)
		*out_start_sample = in_first + (int64_t)llround(start_mid * (double)d->decim) - d->delay;

	const float *src0_re = (need_mask == 2) ? d->mid1_re : d->mid_re;
	const float *src0_im = (need_mask == 2) ? d->mid1_im : d->mid_im;
	const float *src1_re = (need_mask == 3) ? d->mid1_re : NULL;
	const float *src1_im = (need_mask == 3) ? d->mid1_im : NULL;

	/* Optional coarse frequency centering for Meshtastic channels that fall between 1 MHz ELRS grid centers. */
	if (auto_center && mid_n > RESAMP_TAPS + 64) {
		int s0 = (int)start_mid;
		int s1 = mid_n - 2;

		if (s0 < 0)
			s0 = 0;
		int span = s1 - s0;
		int stride = span > 8192 ? (span / 8192) : 1;
		double ar = 0.0, ai = 0.0;
		int cnt = 0;

		for (int k = s0; k < s1; k += stride) {
			float r0 = src0_re[k], i0 = src0_im[k];
			float r1 = src0_re[k + 1], i1 = src0_im[k + 1];

			ar += (double)(r0 * r1 + i0 * i1);
			ai += (double)(r0 * i1 - i0 * r1);
			if (src1_re) {
				float a0 = src1_re[k], b0 = src1_im[k];
				float a1 = src1_re[k + 1], b1 = src1_im[k + 1];

				ar += (double)(a0 * a1 + b0 * b1);
				ai += (double)(a0 * b1 - b0 * a1);
			}
			cnt++;
		}
		if (cnt >= 128 && (ar * ar + ai * ai) > 1e-6) {
			double fine_hz = atan2(ai, ar) * (MID_FS / 6.28318530717958647692);

			if (fabs(fine_hz) > 15000.0 && fabs(fine_hz) <= 1.25e6) {
				if (mid_n > d->shift_cap) {
					float *nre = realloc(d->shift_re, (size_t)mid_n * sizeof(float));
					float *nim = realloc(d->shift_im, (size_t)mid_n * sizeof(float));

					if (nre)
						d->shift_re = nre;
					if (nim)
						d->shift_im = nim;
					int ok_sh = (nre && nim);

					if (ok_sh && dual_ring) {
						float *n1r = realloc(d->shift1_re, (size_t)mid_n * sizeof(float));
						float *n1i = realloc(d->shift1_im, (size_t)mid_n * sizeof(float));

						if (n1r)
							d->shift1_re = n1r;
						if (n1i)
							d->shift1_im = n1i;
						ok_sh = (n1r && n1i);
					}
					if (ok_sh)
						d->shift_cap = mid_n;
				}
				if (d->shift_re && d->shift_im && d->shift_cap >= mid_n &&
				    (!src1_re || (d->shift1_re && d->shift1_im))) {
					shift_mid_freq(src0_re, src0_im, d->shift_re, d->shift_im, mid_n, fine_hz);
					src0_re = d->shift_re;
					src0_im = d->shift_im;
					if (src1_re) {
						shift_mid_freq(src1_re, src1_im, d->shift1_re, d->shift1_im, mid_n, fine_hz);
						src1_re = d->shift1_re;
						src1_im = d->shift1_im;
					}
					if (out_freq_hz)
						*out_freq_hz = elrs_channel_hz(channel) + fine_hz;
				}
			}
		}
	}

	int out_n = resample_mid(bank, src0_re, src0_im, mid_n, start_mid, step, out0, max_out);

	if (need_mask == 3 && out_n > 0) {
		if (want_dual_iq) {
			(void)resample_mid(bank, src1_re, src1_im, mid_n, start_mid, step, out1, out_n);
		} else if (ensure_mrc_cap(d, out_n)) {
			int out1_n = resample_mid(bank, src1_re, src1_im, mid_n, start_mid, step, d->mrc_tmp, out_n);

			if (out1_n == out_n)
				mrc_combine(d, out0, d->mrc_tmp, out_n);
		}
	} else if (want_dual_iq && out_n > 0) {
		/* Caller requested dual IQ on a single-RX ring: mirror path 0 cleanly. */
		memcpy(out1, out0, (size_t)out_n * sizeof(cf));
	}
	return out_n;
}

int elrs_ddc_extract(struct elrs_ddc *d, int channel, int64_t first, int64_t last, float dc_i, float dc_q,
		     double out_fs, cf *out, int max_out, int64_t *out_start_sample)
{
	return ddc_extract_common(d, channel, first, last, ELRS_DDC_MRC, dc_i, dc_q, dc_i, dc_q,
				  out_fs, 0.06, 0, out, NULL, max_out, out_start_sample, NULL);
}

int elrs_ddc_extract_dual(struct elrs_ddc *d, int channel, int64_t first, int64_t last, int rx_mode,
			  float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			  double out_fs, cf *out, int max_out, int64_t *out_start_sample)
{
	return ddc_extract_common(d, channel, first, last, rx_mode, dc0_i, dc0_q, dc1_i, dc1_q,
				  out_fs, 0.06, 0, out, NULL, max_out, out_start_sample, NULL);
}

int elrs_ddc_extract_dual_iq(struct elrs_ddc *d, int channel, int64_t first, int64_t last,
			     float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			     double out_fs, cf *out0, cf *out1, int max_out, int64_t *out_start_sample)
{
	return ddc_extract_common(d, channel, first, last, ELRS_DDC_MRC, dc0_i, dc0_q, dc1_i, dc1_q,
				  out_fs, 0.06, 0, out0, out1, max_out, out_start_sample, NULL);
}

int elrs_ddc_extract_mesh(struct elrs_ddc *d, int channel, int64_t first, int64_t last, float dc_i, float dc_q,
			  double out_fs, double max_span_s, cf *out, int max_out,
			  int64_t *out_start_sample, double *out_freq_hz)
{
	if (max_span_s < 0.06)
		max_span_s = 0.06;
	if (max_span_s > 0.50)
		max_span_s = 0.50;
	return ddc_extract_common(d, channel, first, last, ELRS_DDC_MRC, dc_i, dc_q, dc_i, dc_q,
				  out_fs, max_span_s, 1, out, NULL, max_out, out_start_sample, out_freq_hz);
}

int elrs_ddc_extract_mesh_dual(struct elrs_ddc *d, int channel, int64_t first, int64_t last, int rx_mode,
			       float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			       double out_fs, double max_span_s, cf *out, int max_out,
			       int64_t *out_start_sample, double *out_freq_hz)
{
	if (max_span_s < 0.06)
		max_span_s = 0.06;
	if (max_span_s > 0.50)
		max_span_s = 0.50;
	return ddc_extract_common(d, channel, first, last, rx_mode, dc0_i, dc0_q, dc1_i, dc1_q,
				  out_fs, max_span_s, 1, out, NULL, max_out, out_start_sample, out_freq_hz);
}
