// SPDX-License-Identifier: MIT
/* On-demand cascaded DDC + selective channel filter for ESB (esb.h).
 *
 * Extracts any nRF24 channel (0..125, 2400..2525 MHz) from the wideband capture ring:
 *   160 Msps -> fused 1-shift Q15 NCO + 15-tap CIC-2 (/8) -> 20 Msps -> Q15 32-tap 5:2 polyphase FIR -> 8.0 Msps
 *    80 Msps -> fused 1-shift Q15 NCO +  7-tap CIC-2 (/4) -> 20 Msps -> Q15 32-tap 5:2 polyphase FIR -> 8.0 Msps
 *    40 Msps -> 2 half-band stages (/4)                   -> 10 Msps -> 5:4 polyphase FIR             -> 8.0 Msps
 *
 * Zero per-burst mallocs, ARM64 NEON vectorization, dual-channel shared-pass extraction at 160 & 80 Msps,
 * >24 dB rejection at +-2 MHz (>77 dB at +-2.5 MHz), and exact integer samples/symbol (4, 8, 32).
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
#include "esb.h"

#define STAGES_MAX 4			/* up to 3 HB stages @ 80 Msps, 2 HB stages @ 160/40 Msps */
#define NCO_MAX 1600			/* exact 100 kHz grid at 160 Msps (including 2462.5 MHz) */
#define SIDE_MAX DDC_HB_WIDE_SIDE
#define LEAD_SAMPLES 256
#define WAIT_US 50000
#define WAIT_STEP_US 100
#define MID_FS 10000000.0		/* 10.0 Msps intermediate stream */

/* Exact 5:4 polyphase resampler (10.0 Msps -> 8.0 Msps, step = 1.25 = 5/4):
 * Only 4 phases (0.00, 0.25, 0.50, 0.75), 24 taps per phase -> sharp ~1.4 MHz channel filter! */
#define RESAMP_PHASES 4
#define RESAMP_TAPS 24
#define RESAMP_HALF (RESAMP_TAPS / 2)

#define FIR20_TAPS 32
#define FIR20_PHASES 2

struct stage {
	const float *side;
	int n_side, taps;
	float *ev_re, *ev_im, *od_re, *od_im;
};

struct nco_cached {
	int nco_n, need_dc, need_dc_burst;
	float *re, *im;
	int16_t *re16, *im16;
};

struct esb_ddc {
	const struct esb_ring_view *v;
	double fs, lo_hz;
	int cic_r;			/* 8 at 160 Msps (/8 CIC-2), 4 at 80 Msps (/4 CIC-2) -> 20 Msps -> 5:2 Q15 FIR -> 8 Msps; 0 at 40 Msps */
	int need_dc;			/* 1 only when channel is within +-2.5 MHz of LO (ch 60..65) */
	int need_dc_burst;		/* 1 when 0.25 MHz <= |off| < 2.5 MHz (exact per-burst DC mean, zero signal bias) */
	int n_stages, decim, delay;
	struct stage st[STAGES_MAX];
	int16_t fir20[FIR20_PHASES][FIR20_TAPS];	/* 32-tap Q15 20->8 Msps (5:2) polyphase channel filter */
	int16_t *c8_re[4], *c8_im[4];	/* 20 Msps split int16 buffers (4 slots for 2-ch dual-RX MRC batching) */
	int c8_cap;
	struct nco_cached *nco_cache[ESB_NCHAN];
	const float *nco_re, *nco_im;
	const int16_t *nco_re16, *nco_im16;
	int nco_n, last_ch;
	float *tmp_re, *tmp_im;
	float *mid_re, *mid_im;
	int mid_cap;
	cf *mrc_tmp;			/* 8 Msps path-1 scratch for dual-RX coherent MRC */
	int mrc_cap;
	float mrc_bp0[1536], mrc_bp1[1536], mrc_brr[1536], mrc_bri[1536];
	float resamp[RESAMP_PHASES][RESAMP_TAPS];
	_Atomic int lapped;
	_Atomic int64_t converted;
};

static double bessel_i0(double x)
{
	double sum = 1.0, term = 1.0;
	double half = 0.5 * x;

	for (int k = 1; k <= 20; k++) {
		double r = half / (double)k;

		term *= r * r;
		sum += term;
	}
	return sum;
}

static void build_fir20(int16_t fir[FIR20_PHASES][FIR20_TAPS], double cutoff_hz, double beta)
{
	const double fs20 = 20000000.0;
	const double fc = cutoff_hz / fs20;
	const double inv_i0 = 1.0 / bessel_i0(beta);
	const int half = FIR20_TAPS / 2;

	for (int ph = 0; ph < FIR20_PHASES; ph++) {
		double frac = 0.5 * (double)ph;
		double h[FIR20_TAPS];
		double sum = 0.0;

		for (int i = 0; i < FIR20_TAPS; i++) {
			double x = (double)(i - (half - 1)) - frac;
			double r = x / (double)half;
			double arg = 1.0 - r * r;
			double win = (fabs(r) <= 1.0)
					 ? (bessel_i0(beta * sqrt(arg > 0.0 ? arg : 0.0)) * inv_i0)
					 : 0.0;
			double sinc = fabs(x) < 1e-9 ? 2.0 * fc
						     : sin(6.283185307179586 * fc * x) / (3.141592653589793 * x);

			h[i] = sinc * win;
			sum += h[i];
		}
		for (int i = 0; i < FIR20_TAPS; i++)
			fir[ph][i] = (int16_t)lrint((h[i] / sum) * 32767.0);
	}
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

static void build_resamp_bank(float bank[RESAMP_PHASES][RESAMP_TAPS], double cutoff_hz)
{
	const double fc = cutoff_hz / MID_FS;

	for (int p = 0; p < RESAMP_PHASES; p++) {
		double frac = (double)p / (double)RESAMP_PHASES;
		double sum = 0.0;

		for (int k = 0; k < RESAMP_TAPS; k++) {
			double x = (double)(k - RESAMP_HALF + 1) - frac;
			double u = (x + (double)RESAMP_HALF) / (double)RESAMP_TAPS;
			double win = (u >= 0.0 && u <= 1.0)
					 ? (0.35875 - 0.48829 * cos(6.283185307179586 * u) +
					    0.14128 * cos(12.566370614359172 * u) -
					    0.01168 * cos(18.84955592153876 * u))
					 : 0.0;
			double sinc = fabs(x) < 1e-9 ? 2.0 * fc
						     : sin(6.283185307179586 * fc * x) / (3.141592653589793 * x);
			double tap = sinc * win;

			bank[p][k] = (float)tap;
			sum += tap;
		}
		if (fabs(sum) > 1e-9) {
			for (int k = 0; k < RESAMP_TAPS; k++)
				bank[p][k] = (float)(bank[p][k] / sum);
		}
	}
}

void esb_ddc_free(struct esb_ddc *d)
{
	if (!d)
		return;
	for (int i = 0; i < STAGES_MAX; i++) {
		free(d->st[i].ev_re);
		free(d->st[i].ev_im);
		free(d->st[i].od_re);
		free(d->st[i].od_im);
	}
	for (int i = 0; i < ESB_NCHAN; i++) {
		if (d->nco_cache[i]) {
			free(d->nco_cache[i]->re);
			free(d->nco_cache[i]->im);
			free(d->nco_cache[i]->re16);
			free(d->nco_cache[i]->im16);
			free(d->nco_cache[i]);
		}
	}
	for (int i = 0; i < 4; i++) {
		free(d->c8_re[i]);
		free(d->c8_im[i]);
	}
	free(d->tmp_re);
	free(d->tmp_im);
	free(d->mid_re);
	free(d->mid_im);
	free(d->mrc_tmp);
	free(d);
}

struct esb_ddc *esb_ddc_new(const struct esb_ring_view *v, double fs, double lo_hz)
{
	struct esb_ddc *d = calloc(1, sizeof(*d));
	int ok = 1, scale = 1;

	if (!d)
		return NULL;
	d->v = v;
	d->fs = fs;
	d->lo_hz = lo_hz;
	d->last_ch = -1;
	d->decim = (int)lrint(fs / MID_FS);
	if (d->decim == 16 || d->decim == 8) {
		/* Direct 160 -> /8 or 80 -> /4 CIC-2 -> 20.0 Msps -> 8.0 Msps (32-tap Q15 5:2 FIR).
		 * Zero stack-buffer copy, zero unaligned /10 loads, >77 dB rejection at +-2.5 MHz. */
		d->cic_r = (d->decim == 16) ? 8 : 4;
		d->decim = (d->decim == 16) ? 20 : 10;
		d->n_stages = 0;
		d->c8_cap = 220000;	/* > 10.5 ms @ 20 Msps (no reallocs under normal 10 ms cap) */
		for (int i = 0; i < 4; i++) {
			d->c8_re[i] = malloc((size_t)d->c8_cap * sizeof(int16_t));
			d->c8_im[i] = malloc((size_t)d->c8_cap * sizeof(int16_t));
			ok &= d->c8_re[i] && d->c8_im[i];
		}
		build_fir20(d->fir20, 1280000.0, 6.0);
	} else if (d->decim == 4) {
		d->n_stages = 2;
	} else {
		free(d);
		return NULL;
	}
	for (int i = 0; i < d->n_stages; i++) {
		struct stage *s = &d->st[i];
		int from_last = d->n_stages - 1 - i;
		size_t room = (size_t)(2 * SIDE_MAX + ESB_SLICE_SAMPLES / 2) * sizeof(float);

		/* Passband is <= 1.4 MHz out of 20 Msps (0.070) at final stage: ddc_hb_wide
		 * (15 taps, flat to 2.8 MHz, -63.3 dB stopband from 7.2 MHz) is 3x faster than
		 * 47-tap sharp with identical selectivity after the 1.4 MHz polyphase filter. */
		s->side = from_last == 0 ? ddc_hb_wide : ddc_hb_first;
		s->n_side = from_last == 0 ? DDC_HB_WIDE_SIDE : DDC_HB_FIRST_SIDE;
		s->taps = 4 * s->n_side - 1;
		s->ev_re = malloc(room);
		s->ev_im = malloc(room);
		s->od_re = malloc(room);
		s->od_im = malloc(room);
		ok &= s->ev_re && s->ev_im && s->od_re && s->od_im;
		d->delay += scale * (s->taps - 1) / 2;
		scale *= 2;
	}
	d->tmp_re = malloc(ESB_SLICE_SAMPLES * sizeof(float));
	d->tmp_im = malloc(ESB_SLICE_SAMPLES * sizeof(float));
	d->mid_cap = 32768;
	d->mid_re = malloc((size_t)d->mid_cap * sizeof(float));
	d->mid_im = malloc((size_t)d->mid_cap * sizeof(float));
	if (!ok || !d->tmp_re || !d->tmp_im || !d->mid_re || !d->mid_im) {
		esb_ddc_free(d);
		return NULL;
	}
	/* 1.32 MHz passband cleanly passes 2 Mbps GFSK (±320 kHz + CFO) while rejecting ±2 MHz neighbors. */
	build_resamp_bank(d->resamp, 1320000.0);
	return d;
}

static void reset_stages(struct esb_ddc *d)
{
	for (int i = 0; i < d->n_stages; i++) {
		struct stage *s = &d->st[i];

		memset(s->ev_re, 0, (size_t)(2 * s->n_side) * sizeof(float));
		memset(s->ev_im, 0, (size_t)(2 * s->n_side) * sizeof(float));
		memset(s->od_re, 0, (size_t)(2 * s->n_side) * sizeof(float));
		memset(s->od_im, 0, (size_t)(2 * s->n_side) * sizeof(float));
	}
}

static void pairs(const float *restrict in, int m, float *restrict ev, float *restrict od)
{
	int k = 0;
#if defined(__ARM_NEON)
	for (; k + 4 <= m; k += 4) {
		float32x4x2_t v = vld2q_f32(in + 2 * k);

		vst1q_f32(ev + k, v.val[0]);
		vst1q_f32(od + k, v.val[1]);
	}
#endif
	for (; k < m; k++) {
		ev[k] = in[2 * k];
		od[k] = in[2 * k + 1];
	}
}

static void halve_rail(float *restrict ev, float *restrict od, const float *side, int ns, int m, float *restrict out)
{
	int k = 0;
#if defined(__ARM_NEON)
	const float32x4_t v_half = vdupq_n_f32(0.5f);

	for (; k + 4 <= m; k += 4) {
		float32x4_t sum = vmulq_f32(v_half, vld1q_f32(od + k));

		for (int j = 0; j < ns; j++) {
			float32x4_t a = vld1q_f32(ev + k + ns - 1 - j);
			float32x4_t b = vld1q_f32(ev + k + ns + j);

			sum = vmlaq_n_f32(sum, vaddq_f32(a, b), side[j]);
		}
		vst1q_f32(out + k, sum);
	}
#endif
	for (; k < m; k++) {
		float sum = 0.5f * od[k];

		for (int j = 0; j < ns; j++)
			sum += side[j] * (ev[k + ns - 1 - j] + ev[k + ns + j]);
		out[k] = sum;
	}
	memmove(ev, ev + m, (size_t)(2 * ns - 1) * sizeof(float));
	memmove(od, od + m, (size_t)ns * sizeof(float));
}

static void halve(struct stage *s, int m, float *out_re, float *out_im)
{
	halve_rail(s->ev_re, s->od_re, s->side, s->n_side, m, out_re);
	halve_rail(s->ev_im, s->od_im, s->side, s->n_side, m, out_im);
}

static int prepare_nco(struct esb_ddc *d, int channel)
{
	if (d->last_ch == channel && d->nco_re)
		return 1;
	struct nco_cached *c = d->nco_cache[channel];

	if (!c) {
		int64_t hz = (int64_t)llround(esb_channel_hz(channel) - d->lo_hz);
		int64_t rate = (int64_t)llround(d->fs);
		int64_t period = rate / gcd64(hz ? hz : rate, rate);
		int nco_n = period <= NCO_MAX ? (int)period : NCO_MAX;
		size_t len = (size_t)(nco_n + ESB_SLICE_SAMPLES);

		c = calloc(1, sizeof(*c));
		if (!c)
			return 0;
		c->nco_n = nco_n;
		c->need_dc = llabs(hz) < 2500000ll;
		c->need_dc_burst = llabs(hz) >= 250000ll && llabs(hz) < 2500000ll;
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
		for (int n = nco_n; n < nco_n + ESB_SLICE_SAMPLES; n++) {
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
	d->need_dc = c->need_dc;
	d->need_dc_burst = c->need_dc_burst;
	d->last_ch = channel;
	return 1;
}

static inline void unpack_iq14(uint32_t word, int32_t *out_i, int32_t *out_q)
{
	int32_t ui = (int32_t)((word >> 16) & 0x3fffu);
	int32_t uq = (int32_t)(word & 0x3fffu);

	if (ui & 0x2000)
		ui -= 0x4000;
	if (uq & 0x2000)
		uq -= 0x4000;
	*out_i = ui;
	*out_q = uq;
}

/* Measure exact per-burst I/Q DC mean over a coprime-strided sample of in_first..in_last
 * (for channels 0.25..2.5 MHz from LO where signal has zero DC component).
 * Odd stride coprime to 5 avoids aliasing 0.5/1.0/1.5 MHz carriers onto DC (e.g. step=160 @ 80 Msps). */
static void measure_burst_dc_single(const struct esb_ddc *d, int64_t in_first, int64_t in_last,
				    float *dc_i, float *dc_q)
{
	int64_t span = in_last - in_first;

	if (span <= 0)
		return;
	int64_t step = span / 512;

	if (step < 1)
		step = 1;
	step |= 1;
	if ((step % 5) == 0)
		step += 2;
	int64_t sum_i = 0, sum_q = 0;
	int cnt = 0;

	for (int64_t pos = in_first; pos < in_last; pos += step) {
		uint64_t seq = (uint64_t)(pos / ESB_SLICE_SAMPLES);
		int at = (int)(pos % ESB_SLICE_SAMPLES);
		const uint32_t *w = esb_ring_slice(d->v, seq);

		if (!w)
			continue;
		int32_t vi, vq;

		unpack_iq14(w[at], &vi, &vq);
		sum_i += vi;
		sum_q += vq;
		cnt++;
	}
	if (cnt >= 32) {
		*dc_i = (float)sum_i / (float)cnt;
		*dc_q = (float)sum_q / (float)cnt;
	}
}

static void measure_burst_dc_dual(const struct esb_ddc *d, int64_t in_first, int64_t in_last,
				  float *dc0_i, float *dc0_q, float *dc1_i, float *dc1_q)
{
	const int slice_samples = esb_ring_slice_samples(d->v);
	int64_t span = in_last - in_first;

	if (span <= 0 || slice_samples <= 0)
		return;
	int64_t step = span / 512;

	if (step < 1)
		step = 1;
	step |= 1;
	if ((step % 5) == 0)
		step += 2;
	int64_t s0i = 0, s0q = 0, s1i = 0, s1q = 0;
	int cnt = 0;

	for (int64_t pos = in_first; pos < in_last; pos += step) {
		uint64_t seq = (uint64_t)(pos / slice_samples);
		int at = (int)(pos % slice_samples);
		const uint32_t *w = esb_ring_slice(d->v, seq);

		if (!w)
			continue;
		int32_t i0, q0, i1, q1;
		/* Dual-RX 128-bit beat layout: [p0(2k), p0(2k+1), p1(2k), p1(2k+1)]. */
		int bi = ((at >> 1) << 2) + (at & 1);

		unpack_iq14(w[bi], &i0, &q0);
		unpack_iq14(w[bi + 2], &i1, &q1);
		s0i += i0;
		s0q += q0;
		s1i += i1;
		s1q += q1;
		cnt++;
	}
	if (cnt >= 32) {
		*dc0_i = (float)s0i / (float)cnt;
		*dc0_q = (float)s0q / (float)cnt;
		*dc1_i = (float)s1i / (float)cnt;
		*dc1_q = (float)s1q / (float)cnt;
	}
}

static int ensure_c8_cap(struct esb_ddc *d, int need)
{
	if (need <= d->c8_cap)
		return 1;
	for (int s = 0; s < 4; s++) {
		int16_t *nr = realloc(d->c8_re[s], (size_t)need * sizeof(int16_t));
		int16_t *ni = realloc(d->c8_im[s], (size_t)need * sizeof(int16_t));

		if (nr)
			d->c8_re[s] = nr;
		if (ni)
			d->c8_im[s] = ni;
		if (!nr || !ni)
			return 0;
	}
	d->c8_cap = need;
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

/* Fused 1-shift Q15 NCO + 15-tap CIC-2 (/8) over n (multiple of 8) 160 Msps input samples.
 * Output k is centered symmetrically at input sample 8*k (exact 20.0 Msps, 1.0x ADC scale). */
static int cic8_chunk_single(const uint32_t *restrict x, int n,
			     const int16_t *restrict c16, const int16_t *restrict s16,
			     int do_dc, float dc_i, float dc_q,
			     int32_t *wprev_r, int32_t *wprev_i,
			     int16_t *restrict dst_r, int16_t *restrict dst_i)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dci4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_i * 4.0f)) : 0);
	const int16x8_t v_dcq4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_q * 4.0f)) : 0);
	int32_t wp_arr[2] = { *wprev_r, *wprev_i };
	int32x2_t wprev = vld1_s32(wp_arr);

	for (; i + 32 <= n; i += 32) {
		int32x4_t y01, y23;

		__builtin_prefetch(x + i + 64, 0, 0);
		for (int half = 0; half < 2; half++) {
			int off = i + half * 16;
			int16x8x2_t raw0 = vld2q_s16((const int16_t *)(const void *)(x + off));
			int16x8x2_t raw1 = vld2q_s16((const int16_t *)(const void *)(x + off + 8));
			int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
			int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

			if (do_dc) {
				vq0 = vqsubq_s16(vq0, v_dcq4); vi0 = vqsubq_s16(vi0, v_dci4);
				vq1 = vqsubq_s16(vq1, v_dcq4); vi1 = vqsubq_s16(vi1, v_dci4);
			}
			int16x8_t cv0 = vld1q_s16(c16 + off), sv0 = vld1q_s16(s16 + off);
			int16x8_t cv1 = vld1q_s16(c16 + off + 8), sv1 = vld1q_s16(s16 + off + 8);
			int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
			int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
			int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
			int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
			int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
						  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
			int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
			int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
			int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
			int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
			int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
			int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wprev, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

			wprev = vget_high_s32(wv);
			if (half == 0)
				y01 = yv;
			else
				y23 = yv;
		}
		int16x8_t comb = vcombine_s16(vqrshrn_n_s32(y01, 7), vqrshrn_n_s32(y23, 7));

		vst1_s16(dst_r + out_n, vget_low_s16(vuzp1q_s16(comb, comb)));
		vst1_s16(dst_i + out_n, vget_low_s16(vuzp2q_s16(comb, comb)));
		out_n += 4;
	}
	vst1_s32(wp_arr, wprev);
	*wprev_r = wp_arr[0];
	*wprev_i = wp_arr[1];
#endif
	int32_t wpr = *wprev_r, wpi = *wprev_i;
	const int32_t dci_s = do_dc ? (int32_t)lrintf(dc_i) : 0;
	const int32_t dcq_s = do_dc ? (int32_t)lrintf(dc_q) : 0;

	for (; i + 8 <= n; i += 8) {
		int32_t sr = 0, si = 0, wr = 0, wi = 0;

		for (int j = 0; j < 8; j++) {
			uint32_t word = x[i + j];
			int32_t vi = ((int32_t)(word << 2) >> 18) - dci_s;
			int32_t vq = ((int32_t)(word << 18) >> 18) - dcq_s;
			int32_t cv = c16[i + j], sv = s16[i + j];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr += mr; si += mi;
			wr += j * mr; wi += j * mi;
		}
		dst_r[out_n] = clamp_s16((wpr + 8 * sr - wr + 64) >> 7);
		dst_i[out_n] = clamp_s16((wpi + 8 * si - wi + 64) >> 7);
		wpr = wr; wpi = wi;
		out_n++;
	}
	*wprev_r = wpr;
	*wprev_i = wpi;
	return out_n;
}

/* Dual-channel fused 1-shift Q15 NCO + CIC-2 (/8): reads & unpacks 160 Msps IQ ONCE for 2 channels. */
static int cic8_chunk_dual(const uint32_t *restrict x, int n,
			   const int16_t *restrict c0, const int16_t *restrict s0, int do_dc0,
			   const int16_t *restrict c1, const int16_t *restrict s1, int do_dc1,
			   float dc_i, float dc_q,
			   int32_t *wp0_r, int32_t *wp0_i, int16_t *restrict dr0, int16_t *restrict di0,
			   int32_t *wp1_r, int32_t *wp1_i, int16_t *restrict dr1, int16_t *restrict di1)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dci4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_i * 4.0f)));
	const int16x8_t v_dcq4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_q * 4.0f)));
	int32_t wp0a[2] = { *wp0_r, *wp0_i }, wp1a[2] = { *wp1_r, *wp1_i };
	int32x2_t wp0 = vld1_s32(wp0a), wp1 = vld1_s32(wp1a);

	for (; i + 32 <= n; i += 32) {
		int32x4_t a01, a23, b01, b23;

		__builtin_prefetch(x + i + 64, 0, 0);
		for (int half = 0; half < 2; half++) {
			int off = i + half * 16;
			int16x8x2_t raw0 = vld2q_s16((const int16_t *)(const void *)(x + off));
			int16x8x2_t raw1 = vld2q_s16((const int16_t *)(const void *)(x + off + 8));
			int16x8_t base_q0 = vshlq_n_s16(raw0.val[0], 2), base_i0 = vshlq_n_s16(raw0.val[1], 2);
			int16x8_t base_q1 = vshlq_n_s16(raw1.val[0], 2), base_i1 = vshlq_n_s16(raw1.val[1], 2);

			/* Channel 0 */
			{
				int16x8_t vq0 = do_dc0 ? vqsubq_s16(base_q0, v_dcq4) : base_q0;
				int16x8_t vi0 = do_dc0 ? vqsubq_s16(base_i0, v_dci4) : base_i0;
				int16x8_t vq1 = do_dc0 ? vqsubq_s16(base_q1, v_dcq4) : base_q1;
				int16x8_t vi1 = do_dc0 ? vqsubq_s16(base_i1, v_dci4) : base_i1;
				int16x8_t cv0 = vld1q_s16(c0 + off), sv0 = vld1q_s16(s0 + off);
				int16x8_t cv1 = vld1q_s16(c0 + off + 8), sv1 = vld1q_s16(s0 + off + 8);
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
							  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
				int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
				int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
				int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
				int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
				int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
				int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wp0, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

				wp0 = vget_high_s32(wv);
				if (half == 0)
					a01 = yv;
				else
					a23 = yv;
			}
			/* Channel 1 */
			{
				int16x8_t vq0 = do_dc1 ? vqsubq_s16(base_q0, v_dcq4) : base_q0;
				int16x8_t vi0 = do_dc1 ? vqsubq_s16(base_i0, v_dci4) : base_i0;
				int16x8_t vq1 = do_dc1 ? vqsubq_s16(base_q1, v_dcq4) : base_q1;
				int16x8_t vi1 = do_dc1 ? vqsubq_s16(base_i1, v_dci4) : base_i1;
				int16x8_t cv0 = vld1q_s16(c1 + off), sv0 = vld1q_s16(s1 + off);
				int16x8_t cv1 = vld1q_s16(c1 + off + 8), sv1 = vld1q_s16(s1 + off + 8);
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
							  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
				int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
				int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
				int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
				int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
				int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
				int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wp1, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

				wp1 = vget_high_s32(wv);
				if (half == 0)
					b01 = yv;
				else
					b23 = yv;
			}
		}
		int16x8_t ca = vcombine_s16(vqrshrn_n_s32(a01, 7), vqrshrn_n_s32(a23, 7));
		int16x8_t cb = vcombine_s16(vqrshrn_n_s32(b01, 7), vqrshrn_n_s32(b23, 7));

		vst1_s16(dr0 + out_n, vget_low_s16(vuzp1q_s16(ca, ca)));
		vst1_s16(di0 + out_n, vget_low_s16(vuzp2q_s16(ca, ca)));
		vst1_s16(dr1 + out_n, vget_low_s16(vuzp1q_s16(cb, cb)));
		vst1_s16(di1 + out_n, vget_low_s16(vuzp2q_s16(cb, cb)));
		out_n += 4;
	}
	vst1_s32(wp0a, wp0); *wp0_r = wp0a[0]; *wp0_i = wp0a[1];
	vst1_s32(wp1a, wp1); *wp1_r = wp1a[0]; *wp1_i = wp1a[1];
#endif
	if (i < n) {
		int r0 = cic8_chunk_single(x + i, n - i, c0 + i, s0 + i, do_dc0, dc_i, dc_q,
					   wp0_r, wp0_i, dr0 + out_n, di0 + out_n);
		(void)cic8_chunk_single(x + i, n - i, c1 + i, s1 + i, do_dc1, dc_i, dc_q,
					wp1_r, wp1_i, dr1 + out_n, di1 + out_n);
		out_n += r0;
	}
	return out_n;
}

static int ensure_mrc_cap(struct esb_ddc *d, int need)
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

static inline void mrc_weights(double p0, double p1, double r_re, double r_im, int ortho,
			       float *alpha0, float *w1r, float *w1i)
{
	double p_tot = p0 + p1;
	double p01 = p0 * p1;
	double r2 = r_re * r_re + r_im * r_im;

	if (p_tot <= 1e-18) {
		*alpha0 = 0.70710678f;
		*w1r = ortho ? -0.70710678f : 0.70710678f;
		*w1i = 0.0f;
		return;
	}
	/* Coherent MRC when cross-correlation |r| > 0.20 (coh > 0.04); otherwise selection diversity
	 * so a dead/null antenna or uncorrelated interferer never injects noise.
	 * In orthogonal-complement mode (ortho=1), apply unit-norm w_perp = [a1, -a0 * (r/|r|)]
	 * (phase-rotated [-conj(w1), alpha0] so alpha0 stays real >= 0) to null a dominant interferer. */
	if (p01 > 1e-18 && r2 > 0.04 * p01) {
		double r_mag = sqrt(r2);
		double inv_tot = 1.0 / p_tot;
		float a0 = (float)sqrt(p0 * inv_tot);
		float a1 = (float)sqrt(p1 * inv_tot);
		float ur = (float)(r_re / r_mag);
		float ui = (float)(r_im / r_mag);

		if (ortho) {
			*alpha0 = a1;
			*w1r = -a0 * ur;
			*w1i = -a0 * ui;
		} else {
			*alpha0 = a0;
			*w1r = a1 * ur;
			*w1i = a1 * ui;
		}
	} else if ((p0 >= p1) != (ortho != 0)) {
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
		float32x4_t yr = vmlsq_f32(vmlaq_f32(vmulq_f32(va0, a.val[0]), vw1r, b.val[0]), vw1i, b.val[1]);
		float32x4_t yi = vmlaq_f32(vmlaq_f32(vmulq_f32(va0, a.val[1]), vw1r, b.val[1]), vw1i, b.val[0]);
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

/* Per-segment coherent Maximal Ratio Combining of two 8.0 Msps complex baseband streams (x0 in-place).
 * Splits at TX/RX turnaround gaps (>= 16 us quiet) or >60-deg antenna phase jumps so TX + ACK packets
 * from different physical locations in the same burst each get their own exact coherent phase weights. */
static void mrc_combine_chunk(struct esb_ddc *d, cf *restrict x0, const cf *restrict x1, int n, int ortho)
{
	enum { BLK = 64, MAX_BLKS = 1024 };
	float *b_p0 = d->mrc_bp0, *b_p1 = d->mrc_bp1, *b_rr = d->mrc_brr, *b_ri = d->mrc_bri;
	int nb = (n + BLK - 1) / BLK;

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

			vp0 = vmlaq_f32(vmlaq_f32(vp0, a.val[0], a.val[0]), a.val[1], a.val[1]);
			vp1 = vmlaq_f32(vmlaq_f32(vp1, b_.val[0], b_.val[0]), b_.val[1], b_.val[1]);
			vrr = vmlaq_f32(vmlaq_f32(vrr, a.val[0], b_.val[0]), a.val[1], b_.val[1]);
			vri = vmlsq_f32(vmlaq_f32(vri, a.val[1], b_.val[0]), a.val[0], b_.val[1]);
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
		float et = p0 + p1;

		if (e - s == BLK && et < e_min)
			e_min = et;
		if (et > e_max)
			e_max = et;
	}
	if (e_min > e_max)
		e_min = e_max;

	int use_quiet = (e_max > 6.0f * e_min && e_max > 0.0f);
	float q_thr = (e_min > 0.0f) ? (3.0f * e_min) : (1e-6f * e_max);
	int applied_to = 0;
	int seg_n = 0;
	double seg_p0 = 0.0, seg_p1 = 0.0, seg_rr = 0.0, seg_ri = 0.0;
	int quiet_run = 0;
	int last_active_b = -1;
	float last_a0 = 1.0f, last_w1r = 0.0f, last_w1i = 0.0f;
	int have_seg = 0;

	for (int b = 0; b < nb; b++) {
		float et = b_p0[b] + b_p1[b];
		int is_q = use_quiet && (et < q_thr);

		if (is_q) {
			quiet_run++;
			if (seg_n > 0 && quiet_run >= 2) {
				int seg_end = (last_active_b + 1) * BLK;

				if (seg_end > n)
					seg_end = n;
				mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri, ortho, &last_a0, &last_w1r, &last_w1i);
				mrc_apply_range(x0, x1, applied_to, seg_end, last_a0, last_w1r, last_w1i);
				applied_to = seg_end;
				have_seg = 1;
				seg_n = 0;
				seg_p0 = seg_p1 = seg_rr = seg_ri = 0.0;
			}
			continue;
		}
		quiet_run = 0;
		/* Detect sudden >60-deg antenna phase jump between back-to-back transmitters with no gap. */
		if (seg_n >= 4) {
			double sr2 = seg_rr * seg_rr + seg_ri * seg_ri;
			double sp01 = seg_p0 * seg_p1;
			double br2 = (double)b_rr[b] * (double)b_rr[b] + (double)b_ri[b] * (double)b_ri[b];
			double bp01 = (double)b_p0[b] * (double)b_p1[b];

			if (sp01 > 1e-18 && sr2 > 0.25 * sp01 && bp01 > 1e-18 && br2 > 0.25 * bp01) {
				double dot = seg_rr * (double)b_rr[b] + seg_ri * (double)b_ri[b];

				if (dot < 0.5 * sqrt(sr2 * br2)) {
					int seg_end = b * BLK;

					mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri, ortho, &last_a0, &last_w1r, &last_w1i);
					mrc_apply_range(x0, x1, applied_to, seg_end, last_a0, last_w1r, last_w1i);
					applied_to = seg_end;
					have_seg = 1;
					seg_n = 0;
					seg_p0 = seg_p1 = seg_rr = seg_ri = 0.0;
				}
			}
		}
		seg_p0 += b_p0[b];
		seg_p1 += b_p1[b];
		seg_rr += b_rr[b];
		seg_ri += b_ri[b];
		seg_n++;
		last_active_b = b;
	}
	if (seg_n > 0) {
		mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri, ortho, &last_a0, &last_w1r, &last_w1i);
		mrc_apply_range(x0, x1, applied_to, n, last_a0, last_w1r, last_w1i);
	} else if (applied_to < n) {
		if (!have_seg)
			mrc_weights(tot_p0, tot_p1, tot_rr, tot_ri, ortho, &last_a0, &last_w1r, &last_w1i);
		mrc_apply_range(x0, x1, applied_to, n, last_a0, last_w1r, last_w1i);
	}
}

static void mrc_combine(struct esb_ddc *d, cf *restrict x0, const cf *restrict x1, int n, int ortho)
{
	const int step = 65536;

	for (int off = 0; off < n; off += step) {
		int m = n - off;

		if (m > step)
			m = step;
		mrc_combine_chunk(d, x0 + off, x1 + off, m, ortho);
	}
}

/* Dual-RX fused 1-shift Q15 NCO + CIC-2 (/8) over n (multiple of 8) dual-path time samples
 * (n/2 beats = 2*n words: w0,w1 = path 0 t,t+1; w2,w3 = path 1 t,t+1). Shares ONE NCO load. */
static int cic8_chunk_dual_rx(const uint32_t *restrict x, int n,
			      const int16_t *restrict c16, const int16_t *restrict s16, int do_dc,
			      float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			      int32_t *wp0_r, int32_t *wp0_i, int16_t *restrict dr0, int16_t *restrict di0,
			      int32_t *wp1_r, int32_t *wp1_i, int16_t *restrict dr1, int16_t *restrict di1)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dc0i4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc0_i * 4.0f)) : 0);
	const int16x8_t v_dc0q4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc0_q * 4.0f)) : 0);
	const int16x8_t v_dc1i4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc1_i * 4.0f)) : 0);
	const int16x8_t v_dc1q4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc1_q * 4.0f)) : 0);
	int32_t wp0a[2] = { *wp0_r, *wp0_i }, wp1a[2] = { *wp1_r, *wp1_i };
	int32x2_t wp0 = vld1_s32(wp0a), wp1 = vld1_s32(wp1a);

	for (; i + 32 <= n; i += 32) {
		int32x4_t a01, a23, b01, b23;

		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		for (int half = 0; half < 2; half++) {
			int off = i + half * 16;
			const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * off);
			uint64x2x2_t blk0 = vld2q_u64(bp);
			uint64x2x2_t blk1 = vld2q_u64(bp + 4);
			uint64x2x2_t blk2 = vld2q_u64(bp + 8);
			uint64x2x2_t blk3 = vld2q_u64(bp + 12);
			int16x8_t cv0 = vld1q_s16(c16 + off), sv0 = vld1q_s16(s16 + off);
			int16x8_t cv1 = vld1q_s16(c16 + off + 8), sv1 = vld1q_s16(s16 + off + 8);

			/* Path 0 */
			{
				int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]),
							     vreinterpretq_s16_u64(blk1.val[0]));
				int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]),
							     vreinterpretq_s16_u64(blk3.val[0]));
				int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
				int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

				if (do_dc) {
					vq0 = vqsubq_s16(vq0, v_dc0q4); vi0 = vqsubq_s16(vi0, v_dc0i4);
					vq1 = vqsubq_s16(vq1, v_dc0q4); vi1 = vqsubq_s16(vi1, v_dc0i4);
				}
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
							  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
				int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
				int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
				int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
				int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
				int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
				int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wp0, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

				wp0 = vget_high_s32(wv);
				if (half == 0)
					a01 = yv;
				else
					a23 = yv;
			}
			/* Path 1 */
			{
				int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]),
							     vreinterpretq_s16_u64(blk1.val[1]));
				int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]),
							     vreinterpretq_s16_u64(blk3.val[1]));
				int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
				int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

				if (do_dc) {
					vq0 = vqsubq_s16(vq0, v_dc1q4); vi0 = vqsubq_s16(vi0, v_dc1i4);
					vq1 = vqsubq_s16(vq1, v_dc1q4); vi1 = vqsubq_s16(vi1, v_dc1i4);
				}
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
							  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
				int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
				int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
				int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
				int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
				int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
				int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wp1, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

				wp1 = vget_high_s32(wv);
				if (half == 0)
					b01 = yv;
				else
					b23 = yv;
			}
		}
		int16x8_t ca = vcombine_s16(vqrshrn_n_s32(a01, 7), vqrshrn_n_s32(a23, 7));
		int16x8_t cb = vcombine_s16(vqrshrn_n_s32(b01, 7), vqrshrn_n_s32(b23, 7));

		vst1_s16(dr0 + out_n, vget_low_s16(vuzp1q_s16(ca, ca)));
		vst1_s16(di0 + out_n, vget_low_s16(vuzp2q_s16(ca, ca)));
		vst1_s16(dr1 + out_n, vget_low_s16(vuzp1q_s16(cb, cb)));
		vst1_s16(di1 + out_n, vget_low_s16(vuzp2q_s16(cb, cb)));
		out_n += 4;
	}
	vst1_s32(wp0a, wp0); *wp0_r = wp0a[0]; *wp0_i = wp0a[1];
	vst1_s32(wp1a, wp1); *wp1_r = wp1a[0]; *wp1_i = wp1a[1];
#endif
	int32_t w0r = *wp0_r, w0i = *wp0_i;
	int32_t w1r = *wp1_r, w1i = *wp1_i;
	const int32_t dc0i_s = do_dc ? (int32_t)lrintf(dc0_i) : 0;
	const int32_t dc0q_s = do_dc ? (int32_t)lrintf(dc0_q) : 0;
	const int32_t dc1i_s = do_dc ? (int32_t)lrintf(dc1_i) : 0;
	const int32_t dc1q_s = do_dc ? (int32_t)lrintf(dc1_q) : 0;

	for (; i + 8 <= n; i += 8) {
		int32_t s0r = 0, s0i = 0, u0r = 0, u0i = 0;
		int32_t s1r = 0, s1i = 0, u1r = 0, u1i = 0;

		for (int j = 0; j < 8; j++) {
			int idx = i + j;
			int bi = (idx >> 1) * 4 + (idx & 1);
			uint32_t word0 = x[bi];
			uint32_t word1 = x[bi + 2];
			int32_t cv = c16[idx], sv = s16[idx];

			int32_t v0i = ((int32_t)(word0 << 2) >> 18) - dc0i_s;
			int32_t v0q = ((int32_t)(word0 << 18) >> 18) - dc0q_s;
			int32_t m0r = (v0i * cv - v0q * sv) >> 14;
			int32_t m0i = (v0i * sv + v0q * cv) >> 14;

			s0r += m0r; s0i += m0i;
			u0r += j * m0r; u0i += j * m0i;

			int32_t v1i = ((int32_t)(word1 << 2) >> 18) - dc1i_s;
			int32_t v1q = ((int32_t)(word1 << 18) >> 18) - dc1q_s;
			int32_t m1r = (v1i * cv - v1q * sv) >> 14;
			int32_t m1i = (v1i * sv + v1q * cv) >> 14;

			s1r += m1r; s1i += m1i;
			u1r += j * m1r; u1i += j * m1i;
		}
		dr0[out_n] = clamp_s16((w0r + 8 * s0r - u0r + 64) >> 7);
		di0[out_n] = clamp_s16((w0i + 8 * s0i - u0i + 64) >> 7);
		dr1[out_n] = clamp_s16((w1r + 8 * s1r - u1r + 64) >> 7);
		di1[out_n] = clamp_s16((w1i + 8 * s1i - u1i + 64) >> 7);
		w0r = u0r; w0i = u0i;
		w1r = u1r; w1i = u1i;
		out_n++;
	}
	*wp0_r = w0r; *wp0_i = w0i;
	*wp1_r = w1r; *wp1_i = w1i;
	return out_n;
}

/* Single-path extraction (path 0 or path 1) from dual-RX 128-bit beats (160 -> 20 Msps). */
static int cic8_chunk_dual_one_path(const uint32_t *restrict x, int n, int path_idx,
				    const int16_t *restrict c16, const int16_t *restrict s16, int do_dc,
				    float dc_i, float dc_q,
				    int32_t *wprev_r, int32_t *wprev_i,
				    int16_t *restrict dst_r, int16_t *restrict dst_i)
{
	int out_n = 0;
	int i = 0;
	const int p_off = path_idx ? 2 : 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dci4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_i * 4.0f)) : 0);
	const int16x8_t v_dcq4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_q * 4.0f)) : 0);
	int32_t wp_arr[2] = { *wprev_r, *wprev_i };
	int32x2_t wprev = vld1_s32(wp_arr);

	for (; i + 32 <= n; i += 32) {
		int32x4_t y01, y23;

		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		for (int half = 0; half < 2; half++) {
			int off = i + half * 16;
			const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * off);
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
			int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
			int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

			if (do_dc) {
				vq0 = vqsubq_s16(vq0, v_dcq4); vi0 = vqsubq_s16(vi0, v_dci4);
				vq1 = vqsubq_s16(vq1, v_dcq4); vi1 = vqsubq_s16(vi1, v_dci4);
			}
			int16x8_t cv0 = vld1q_s16(c16 + off), sv0 = vld1q_s16(s16 + off);
			int16x8_t cv1 = vld1q_s16(c16 + off + 8), sv1 = vld1q_s16(s16 + off + 8);
			int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
			int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
			int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
			int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
			int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
						  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
			int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
			int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
			int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
			int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
			int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
			int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wprev, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

			wprev = vget_high_s32(wv);
			if (half == 0)
				y01 = yv;
			else
				y23 = yv;
		}
		int16x8_t comb = vcombine_s16(vqrshrn_n_s32(y01, 7), vqrshrn_n_s32(y23, 7));

		vst1_s16(dst_r + out_n, vget_low_s16(vuzp1q_s16(comb, comb)));
		vst1_s16(dst_i + out_n, vget_low_s16(vuzp2q_s16(comb, comb)));
		out_n += 4;
	}
	vst1_s32(wp_arr, wprev);
	*wprev_r = wp_arr[0];
	*wprev_i = wp_arr[1];
#endif
	int32_t wpr = *wprev_r, wpi = *wprev_i;
	const int32_t dci_s = do_dc ? (int32_t)lrintf(dc_i) : 0;
	const int32_t dcq_s = do_dc ? (int32_t)lrintf(dc_q) : 0;

	for (; i + 8 <= n; i += 8) {
		int32_t sr = 0, si = 0, wr = 0, wi = 0;

		for (int j = 0; j < 8; j++) {
			int idx = i + j;
			uint32_t word = x[(idx >> 1) * 4 + (idx & 1) + p_off];
			int32_t vi = ((int32_t)(word << 2) >> 18) - dci_s;
			int32_t vq = ((int32_t)(word << 18) >> 18) - dcq_s;
			int32_t cv = c16[idx], sv = s16[idx];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr += mr; si += mi;
			wr += j * mr; wi += j * mi;
		}
		dst_r[out_n] = clamp_s16((wpr + 8 * sr - wr + 64) >> 7);
		dst_i[out_n] = clamp_s16((wpi + 8 * si - wi + 64) >> 7);
		wpr = wr; wpi = wi;
		out_n++;
	}
	*wprev_r = wpr;
	*wprev_i = wpi;
	return out_n;
}

/* Shared-pass 2-channel extraction from dual-RX beats (for two strong fast-path bursts). */
static int cic8_chunk_dual_2ch(const uint32_t *restrict x, int n,
			       int path0, const int16_t *restrict c0, const int16_t *restrict s0, int do_dc0,
			       float dc0_i, float dc0_q,
			       int path1, const int16_t *restrict c1, const int16_t *restrict s1, int do_dc1,
			       float dc1_i, float dc1_q,
			       int32_t *wp0_r, int32_t *wp0_i, int16_t *restrict dr0, int16_t *restrict di0,
			       int32_t *wp1_r, int32_t *wp1_i, int16_t *restrict dr1, int16_t *restrict di1)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dc0i4 = vdupq_n_s16(do_dc0 ? clamp_s16((int32_t)lrintf(dc0_i * 4.0f)) : 0);
	const int16x8_t v_dc0q4 = vdupq_n_s16(do_dc0 ? clamp_s16((int32_t)lrintf(dc0_q * 4.0f)) : 0);
	const int16x8_t v_dc1i4 = vdupq_n_s16(do_dc1 ? clamp_s16((int32_t)lrintf(dc1_i * 4.0f)) : 0);
	const int16x8_t v_dc1q4 = vdupq_n_s16(do_dc1 ? clamp_s16((int32_t)lrintf(dc1_q * 4.0f)) : 0);
	int32_t wp0a[2] = { *wp0_r, *wp0_i }, wp1a[2] = { *wp1_r, *wp1_i };
	int32x2_t wp0 = vld1_s32(wp0a), wp1 = vld1_s32(wp1a);
	const int same_path = (path0 == path1);

	for (; i + 32 <= n; i += 32) {
		int32x4_t a01, a23, b01, b23;

		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		for (int half = 0; half < 2; half++) {
			int off = i + half * 16;
			const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * off);
			uint64x2x2_t blk0 = vld2q_u64(bp);
			uint64x2x2_t blk1 = vld2q_u64(bp + 4);
			uint64x2x2_t blk2 = vld2q_u64(bp + 8);
			uint64x2x2_t blk3 = vld2q_u64(bp + 12);
			int16x8x2_t r0a = path0
				? vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]), vreinterpretq_s16_u64(blk1.val[1]))
				: vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]), vreinterpretq_s16_u64(blk1.val[0]));
			int16x8x2_t r1a = path0
				? vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]), vreinterpretq_s16_u64(blk3.val[1]))
				: vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]), vreinterpretq_s16_u64(blk3.val[0]));
			int16x8_t bq0 = vshlq_n_s16(r0a.val[0], 2), bi0 = vshlq_n_s16(r0a.val[1], 2);
			int16x8_t bq1 = vshlq_n_s16(r1a.val[0], 2), bi1 = vshlq_n_s16(r1a.val[1], 2);

			/* Channel 0 */
			{
				int16x8_t vq0 = do_dc0 ? vqsubq_s16(bq0, v_dc0q4) : bq0;
				int16x8_t vi0 = do_dc0 ? vqsubq_s16(bi0, v_dc0i4) : bi0;
				int16x8_t vq1 = do_dc0 ? vqsubq_s16(bq1, v_dc0q4) : bq1;
				int16x8_t vi1 = do_dc0 ? vqsubq_s16(bi1, v_dc0i4) : bi1;
				int16x8_t cv0 = vld1q_s16(c0 + off), sv0 = vld1q_s16(s0 + off);
				int16x8_t cv1 = vld1q_s16(c0 + off + 8), sv1 = vld1q_s16(s0 + off + 8);
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
							  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
				int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
				int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
				int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
				int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
				int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
				int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wp0, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

				wp0 = vget_high_s32(wv);
				if (half == 0)
					a01 = yv;
				else
					a23 = yv;
			}
			/* Channel 1 */
			{
				int16x8_t cq0 = bq0, ci0 = bi0, cq1 = bq1, ci1 = bi1;

				if (!same_path) {
					int16x8x2_t r0b = path1
						? vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]), vreinterpretq_s16_u64(blk1.val[1]))
						: vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]), vreinterpretq_s16_u64(blk1.val[0]));
					int16x8x2_t r1b = path1
						? vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]), vreinterpretq_s16_u64(blk3.val[1]))
						: vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]), vreinterpretq_s16_u64(blk3.val[0]));
					cq0 = vshlq_n_s16(r0b.val[0], 2); ci0 = vshlq_n_s16(r0b.val[1], 2);
					cq1 = vshlq_n_s16(r1b.val[0], 2); ci1 = vshlq_n_s16(r1b.val[1], 2);
				}
				int16x8_t vq0 = do_dc1 ? vqsubq_s16(cq0, v_dc1q4) : cq0;
				int16x8_t vi0 = do_dc1 ? vqsubq_s16(ci0, v_dc1i4) : ci0;
				int16x8_t vq1 = do_dc1 ? vqsubq_s16(cq1, v_dc1q4) : cq1;
				int16x8_t vi1 = do_dc1 ? vqsubq_s16(ci1, v_dc1i4) : ci1;
				int16x8_t cv0 = vld1q_s16(c1 + off), sv0 = vld1q_s16(s1 + off);
				int16x8_t cv1 = vld1q_s16(c1 + off + 8), sv1 = vld1q_s16(s1 + off + 8);
				int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
				int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
				int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
				int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
				int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
							  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
				int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
				int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
				int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
				int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
				int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
				int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(wp1, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

				wp1 = vget_high_s32(wv);
				if (half == 0)
					b01 = yv;
				else
					b23 = yv;
			}
		}
		int16x8_t ca = vcombine_s16(vqrshrn_n_s32(a01, 7), vqrshrn_n_s32(a23, 7));
		int16x8_t cb = vcombine_s16(vqrshrn_n_s32(b01, 7), vqrshrn_n_s32(b23, 7));

		vst1_s16(dr0 + out_n, vget_low_s16(vuzp1q_s16(ca, ca)));
		vst1_s16(di0 + out_n, vget_low_s16(vuzp2q_s16(ca, ca)));
		vst1_s16(dr1 + out_n, vget_low_s16(vuzp1q_s16(cb, cb)));
		vst1_s16(di1 + out_n, vget_low_s16(vuzp2q_s16(cb, cb)));
		out_n += 4;
	}
	vst1_s32(wp0a, wp0); *wp0_r = wp0a[0]; *wp0_i = wp0a[1];
	vst1_s32(wp1a, wp1); *wp1_r = wp1a[0]; *wp1_i = wp1a[1];
#endif
	if (i < n) {
		int r0 = cic8_chunk_dual_one_path(x + 2 * i, n - i, path0, c0 + i, s0 + i, do_dc0,
						  dc0_i, dc0_q, wp0_r, wp0_i, dr0 + out_n, di0 + out_n);
		(void)cic8_chunk_dual_one_path(x + 2 * i, n - i, path1, c1 + i, s1 + i, do_dc1,
					       dc1_i, dc1_q, wp1_r, wp1_i, dr1 + out_n, di1 + out_n);
		out_n += r0;
	}
	return out_n;
}

#if defined(__ARM_NEON)
static inline int32x4_t cic8_neon_mix16(int16x8_t vi0, int16x8_t vq0, int16x8_t vi1, int16x8_t vq1,
					int16x8_t cv0, int16x8_t sv0, int16x8_t cv1, int16x8_t sv1,
					int16x4_t w03, int16x4_t w47, int32x2_t *wp)
{
	int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
	int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
	int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
	int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
	int32x4_t sv = vpaddq_s32(vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mi0)),
				  vpaddq_s32(vpaddlq_s16(mr1), vpaddlq_s16(mi1)));
	int32x4_t wr0 = vmlal_s16(vmull_s16(vget_low_s16(mr0), w03), vget_high_s16(mr0), w47);
	int32x4_t wi0 = vmlal_s16(vmull_s16(vget_low_s16(mi0), w03), vget_high_s16(mi0), w47);
	int32x4_t wr1 = vmlal_s16(vmull_s16(vget_low_s16(mr1), w03), vget_high_s16(mr1), w47);
	int32x4_t wi1 = vmlal_s16(vmull_s16(vget_low_s16(mi1), w03), vget_high_s16(mi1), w47);
	int32x4_t wv = vpaddq_s32(vpaddq_s32(wr0, wi0), vpaddq_s32(wr1, wi1));
	int32x4_t yv = vsubq_s32(vaddq_s32(vcombine_s32(*wp, vget_low_s32(wv)), vshlq_n_s32(sv, 3)), wv);

	*wp = vget_high_s32(wv);
	return yv;
}
#endif

/* Shared-pass 2-channel extraction from dual-RX beats where at least one channel uses MRC.
 * Reads each 16-sample dual-RX beat from DRAM once, unpacks path 0 and path 1 once, and
 * mixes+CICs both channels out of NEON registers (halves worker DRAM bandwidth on MRC overlaps). */
static int cic8_chunk_dual_2ch_mrc(const uint32_t *restrict x, int n,
				   int mode0, const int16_t *restrict c0, const int16_t *restrict s0, int do_dc0,
				   int mode1, const int16_t *restrict c1, const int16_t *restrict s1, int do_dc1,
				   float dc0_i, float dc0_q, float dc1_i, float dc1_q,
				   int32_t *wp0a_r, int32_t *wp0a_i, int16_t *restrict dr0a, int16_t *restrict di0a,
				   int32_t *wp0b_r, int32_t *wp0b_i, int16_t *restrict dr0b, int16_t *restrict di0b,
				   int32_t *wp1a_r, int32_t *wp1a_i, int16_t *restrict dr1a, int16_t *restrict di1a,
				   int32_t *wp1b_r, int32_t *wp1b_i, int16_t *restrict dr1b, int16_t *restrict di1b)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	static const int16_t w47_a[4] = { 4, 5, 6, 7 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x4_t w47 = vld1_s16(w47_a);
	const int16x8_t v_dc0i4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc0_i * 4.0f)));
	const int16x8_t v_dc0q4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc0_q * 4.0f)));
	const int16x8_t v_dc1i4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc1_i * 4.0f)));
	const int16x8_t v_dc1q4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc1_q * 4.0f)));
	int32_t w0aa[2] = { *wp0a_r, *wp0a_i }, w0ba[2] = { *wp0b_r, *wp0b_i };
	int32_t w1aa[2] = { *wp1a_r, *wp1a_i }, w1ba[2] = { *wp1b_r, *wp1b_i };
	int32x2_t wp0a = vld1_s32(w0aa), wp0b = vld1_s32(w0ba);
	int32x2_t wp1a = vld1_s32(w1aa), wp1b = vld1_s32(w1ba);

	for (; i + 32 <= n; i += 32) {
		int32x4_t a0_01 = vdupq_n_s32(0), a0_23 = vdupq_n_s32(0);
		int32x4_t b0_01 = vdupq_n_s32(0), b0_23 = vdupq_n_s32(0);
		int32x4_t a1_01 = vdupq_n_s32(0), a1_23 = vdupq_n_s32(0);
		int32x4_t b1_01 = vdupq_n_s32(0), b1_23 = vdupq_n_s32(0);

		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		for (int half = 0; half < 2; half++) {
			int off = i + half * 16;
			const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * off);
			uint64x2x2_t blk0 = vld2q_u64(bp);
			uint64x2x2_t blk1 = vld2q_u64(bp + 4);
			uint64x2x2_t blk2 = vld2q_u64(bp + 8);
			uint64x2x2_t blk3 = vld2q_u64(bp + 12);

			/* Unpack path 0 and path 1 ONCE for both channels. */
			int16x8x2_t r0p0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]), vreinterpretq_s16_u64(blk1.val[0]));
			int16x8x2_t r1p0 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]), vreinterpretq_s16_u64(blk3.val[0]));
			int16x8_t p0q0 = vshlq_n_s16(r0p0.val[0], 2), p0i0 = vshlq_n_s16(r0p0.val[1], 2);
			int16x8_t p0q1 = vshlq_n_s16(r1p0.val[0], 2), p0i1 = vshlq_n_s16(r1p0.val[1], 2);

			int16x8x2_t r0p1 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]), vreinterpretq_s16_u64(blk1.val[1]));
			int16x8x2_t r1p1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]), vreinterpretq_s16_u64(blk3.val[1]));
			int16x8_t p1q0 = vshlq_n_s16(r0p1.val[0], 2), p1i0 = vshlq_n_s16(r0p1.val[1], 2);
			int16x8_t p1q1 = vshlq_n_s16(r1p1.val[0], 2), p1i1 = vshlq_n_s16(r1p1.val[1], 2);

			/* Channel 0 */
			{
				int16x8_t cv0 = vld1q_s16(c0 + off), sv0 = vld1q_s16(s0 + off);
				int16x8_t cv1 = vld1q_s16(c0 + off + 8), sv1 = vld1q_s16(s0 + off + 8);

				if (mode0 == ESB_DDC_MRC) {
					int16x8_t qi0 = do_dc0 ? vqsubq_s16(p0q0, v_dc0q4) : p0q0;
					int16x8_t ii0 = do_dc0 ? vqsubq_s16(p0i0, v_dc0i4) : p0i0;
					int16x8_t qi1 = do_dc0 ? vqsubq_s16(p0q1, v_dc0q4) : p0q1;
					int16x8_t ii1 = do_dc0 ? vqsubq_s16(p0i1, v_dc0i4) : p0i1;
					int32x4_t ya = cic8_neon_mix16(ii0, qi0, ii1, qi1, cv0, sv0, cv1, sv1, w03, w47, &wp0a);
					int16x8_t qj0 = do_dc0 ? vqsubq_s16(p1q0, v_dc1q4) : p1q0;
					int16x8_t ij0 = do_dc0 ? vqsubq_s16(p1i0, v_dc1i4) : p1i0;
					int16x8_t qj1 = do_dc0 ? vqsubq_s16(p1q1, v_dc1q4) : p1q1;
					int16x8_t ij1 = do_dc0 ? vqsubq_s16(p1i1, v_dc1i4) : p1i1;
					int32x4_t yb = cic8_neon_mix16(ij0, qj0, ij1, qj1, cv0, sv0, cv1, sv1, w03, w47, &wp0b);

					if (half == 0) { a0_01 = ya; b0_01 = yb; }
					else { a0_23 = ya; b0_23 = yb; }
				} else {
					int use1 = (mode0 == ESB_DDC_PATH1);
					int16x8_t qi0 = use1 ? p1q0 : p0q0, ii0 = use1 ? p1i0 : p0i0;
					int16x8_t qi1 = use1 ? p1q1 : p0q1, ii1 = use1 ? p1i1 : p0i1;

					if (do_dc0) {
						int16x8_t dqi = use1 ? v_dc1q4 : v_dc0q4;
						int16x8_t dii = use1 ? v_dc1i4 : v_dc0i4;

						qi0 = vqsubq_s16(qi0, dqi); ii0 = vqsubq_s16(ii0, dii);
						qi1 = vqsubq_s16(qi1, dqi); ii1 = vqsubq_s16(ii1, dii);
					}
					int32x4_t ya = cic8_neon_mix16(ii0, qi0, ii1, qi1, cv0, sv0, cv1, sv1, w03, w47, &wp0a);

					if (half == 0) a0_01 = ya;
					else a0_23 = ya;
				}
			}
			/* Channel 1 */
			{
				int16x8_t cv0 = vld1q_s16(c1 + off), sv0 = vld1q_s16(s1 + off);
				int16x8_t cv1 = vld1q_s16(c1 + off + 8), sv1 = vld1q_s16(s1 + off + 8);

				if (mode1 == ESB_DDC_MRC) {
					int16x8_t qi0 = do_dc1 ? vqsubq_s16(p0q0, v_dc0q4) : p0q0;
					int16x8_t ii0 = do_dc1 ? vqsubq_s16(p0i0, v_dc0i4) : p0i0;
					int16x8_t qi1 = do_dc1 ? vqsubq_s16(p0q1, v_dc0q4) : p0q1;
					int16x8_t ii1 = do_dc1 ? vqsubq_s16(p0i1, v_dc0i4) : p0i1;
					int32x4_t ya = cic8_neon_mix16(ii0, qi0, ii1, qi1, cv0, sv0, cv1, sv1, w03, w47, &wp1a);
					int16x8_t qj0 = do_dc1 ? vqsubq_s16(p1q0, v_dc1q4) : p1q0;
					int16x8_t ij0 = do_dc1 ? vqsubq_s16(p1i0, v_dc1i4) : p1i0;
					int16x8_t qj1 = do_dc1 ? vqsubq_s16(p1q1, v_dc1q4) : p1q1;
					int16x8_t ij1 = do_dc1 ? vqsubq_s16(p1i1, v_dc1i4) : p1i1;
					int32x4_t yb = cic8_neon_mix16(ij0, qj0, ij1, qj1, cv0, sv0, cv1, sv1, w03, w47, &wp1b);

					if (half == 0) { a1_01 = ya; b1_01 = yb; }
					else { a1_23 = ya; b1_23 = yb; }
				} else {
					int use1 = (mode1 == ESB_DDC_PATH1);
					int16x8_t qi0 = use1 ? p1q0 : p0q0, ii0 = use1 ? p1i0 : p0i0;
					int16x8_t qi1 = use1 ? p1q1 : p0q1, ii1 = use1 ? p1i1 : p0i1;

					if (do_dc1) {
						int16x8_t dqi = use1 ? v_dc1q4 : v_dc0q4;
						int16x8_t dii = use1 ? v_dc1i4 : v_dc0i4;

						qi0 = vqsubq_s16(qi0, dqi); ii0 = vqsubq_s16(ii0, dii);
						qi1 = vqsubq_s16(qi1, dqi); ii1 = vqsubq_s16(ii1, dii);
					}
					int32x4_t ya = cic8_neon_mix16(ii0, qi0, ii1, qi1, cv0, sv0, cv1, sv1, w03, w47, &wp1a);

					if (half == 0) a1_01 = ya;
					else a1_23 = ya;
				}
			}
		}
		int16x8_t c0a = vcombine_s16(vqrshrn_n_s32(a0_01, 7), vqrshrn_n_s32(a0_23, 7));

		vst1_s16(dr0a + out_n, vget_low_s16(vuzp1q_s16(c0a, c0a)));
		vst1_s16(di0a + out_n, vget_low_s16(vuzp2q_s16(c0a, c0a)));
		if (mode0 == ESB_DDC_MRC) {
			int16x8_t c0b = vcombine_s16(vqrshrn_n_s32(b0_01, 7), vqrshrn_n_s32(b0_23, 7));

			vst1_s16(dr0b + out_n, vget_low_s16(vuzp1q_s16(c0b, c0b)));
			vst1_s16(di0b + out_n, vget_low_s16(vuzp2q_s16(c0b, c0b)));
		}
		int16x8_t c1a = vcombine_s16(vqrshrn_n_s32(a1_01, 7), vqrshrn_n_s32(a1_23, 7));

		vst1_s16(dr1a + out_n, vget_low_s16(vuzp1q_s16(c1a, c1a)));
		vst1_s16(di1a + out_n, vget_low_s16(vuzp2q_s16(c1a, c1a)));
		if (mode1 == ESB_DDC_MRC) {
			int16x8_t c1b = vcombine_s16(vqrshrn_n_s32(b1_01, 7), vqrshrn_n_s32(b1_23, 7));

			vst1_s16(dr1b + out_n, vget_low_s16(vuzp1q_s16(c1b, c1b)));
			vst1_s16(di1b + out_n, vget_low_s16(vuzp2q_s16(c1b, c1b)));
		}
		out_n += 4;
	}
	vst1_s32(w0aa, wp0a); *wp0a_r = w0aa[0]; *wp0a_i = w0aa[1];
	vst1_s32(w0ba, wp0b); *wp0b_r = w0ba[0]; *wp0b_i = w0ba[1];
	vst1_s32(w1aa, wp1a); *wp1a_r = w1aa[0]; *wp1a_i = w1aa[1];
	vst1_s32(w1ba, wp1b); *wp1b_r = w1ba[0]; *wp1b_i = w1ba[1];
#endif
	if (i < n) {
		int r0;

		if (mode0 == ESB_DDC_MRC) {
			r0 = cic8_chunk_dual_rx(x + 2 * i, n - i, c0 + i, s0 + i, do_dc0,
						dc0_i, dc0_q, dc1_i, dc1_q,
						wp0a_r, wp0a_i, dr0a + out_n, di0a + out_n,
						wp0b_r, wp0b_i, dr0b + out_n, di0b + out_n);
		} else {
			int p0 = (mode0 == ESB_DDC_PATH1) ? 1 : 0;

			r0 = cic8_chunk_dual_one_path(x + 2 * i, n - i, p0, c0 + i, s0 + i, do_dc0,
						      p0 ? dc1_i : dc0_i, p0 ? dc1_q : dc0_q,
						      wp0a_r, wp0a_i, dr0a + out_n, di0a + out_n);
		}
		if (mode1 == ESB_DDC_MRC) {
			(void)cic8_chunk_dual_rx(x + 2 * i, n - i, c1 + i, s1 + i, do_dc1,
						 dc0_i, dc0_q, dc1_i, dc1_q,
						 wp1a_r, wp1a_i, dr1a + out_n, di1a + out_n,
						 wp1b_r, wp1b_i, dr1b + out_n, di1b + out_n);
		} else {
			int p1 = (mode1 == ESB_DDC_PATH1) ? 1 : 0;

			(void)cic8_chunk_dual_one_path(x + 2 * i, n - i, p1, c1 + i, s1 + i, do_dc1,
						       p1 ? dc1_i : dc0_i, p1 ? dc1_q : dc0_q,
						       wp1a_r, wp1a_i, dr1a + out_n, di1a + out_n);
		}
		out_n += r0;
	}
	return out_n;
}

#if defined(__ARM_NEON)
/* Deinterleaved 16-sample Q15 NCO mix + 7-tap CIC-2 (/4) -> 4 real + 4 imag int16 outputs at 20 Msps.
 * Each 4-sample block has triangular weights {1,2,3,4,3,2,1} (sum=16) on 2x-ADC mixed samples ->
 * DC gain = 32x ADC; vqrshrn_n_s32(..., 5) yields exact 1.0x ADC with zero int16 saturation. */
static inline void cic4_neon_mix16_store(int16x8_t vi0, int16x8_t vq0, int16x8_t vi1, int16x8_t vq1,
					 int16x8_t cv0, int16x8_t sv0, int16x8_t cv1, int16x8_t sv1,
					 int16x4_t w03, int32_t *wpr, int32_t *wpi,
					 int16_t *restrict dst_r, int16_t *restrict dst_i)
{
	int16x8_t mr0 = vhsubq_s16(vqdmulhq_s16(vi0, cv0), vqdmulhq_s16(vq0, sv0));
	int16x8_t mi0 = vhaddq_s16(vqdmulhq_s16(vi0, sv0), vqdmulhq_s16(vq0, cv0));
	int16x8_t mr1 = vhsubq_s16(vqdmulhq_s16(vi1, cv1), vqdmulhq_s16(vq1, sv1));
	int16x8_t mi1 = vhaddq_s16(vqdmulhq_s16(vi1, sv1), vqdmulhq_s16(vq1, cv1));
	int32x4_t sr = vpaddq_s32(vpaddlq_s16(mr0), vpaddlq_s16(mr1));
	int32x4_t si = vpaddq_s32(vpaddlq_s16(mi0), vpaddlq_s16(mi1));
	int32x4_t wr = vpaddq_s32(vpaddq_s32(vmull_s16(vget_low_s16(mr0), w03),
					     vmull_s16(vget_high_s16(mr0), w03)),
				  vpaddq_s32(vmull_s16(vget_low_s16(mr1), w03),
					     vmull_s16(vget_high_s16(mr1), w03)));
	int32x4_t wi = vpaddq_s32(vpaddq_s32(vmull_s16(vget_low_s16(mi0), w03),
					     vmull_s16(vget_high_s16(mi0), w03)),
				  vpaddq_s32(vmull_s16(vget_low_s16(mi1), w03),
					     vmull_s16(vget_high_s16(mi1), w03)));
	int32x4_t pr = vextq_s32(vdupq_n_s32(*wpr), wr, 3);
	int32x4_t pi = vextq_s32(vdupq_n_s32(*wpi), wi, 3);
	int32x4_t yr = vsubq_s32(vaddq_s32(pr, vshlq_n_s32(sr, 2)), wr);
	int32x4_t yi = vsubq_s32(vaddq_s32(pi, vshlq_n_s32(si, 2)), wi);

	*wpr = vgetq_lane_s32(wr, 3);
	*wpi = vgetq_lane_s32(wi, 3);
	vst1_s16(dst_r, vqrshrn_n_s32(yr, 5));
	vst1_s16(dst_i, vqrshrn_n_s32(yi, 5));
}
#endif

/* Fused 1-shift Q15 NCO + 7-tap CIC-2 (/4) over n (multiple of 4) 80 Msps input samples.
 * Output k is centered symmetrically at input sample 4*k (exact 20.0 Msps, 1.0x ADC scale). */
static int cic4_chunk_single(const uint32_t *restrict x, int n,
			     const int16_t *restrict c16, const int16_t *restrict s16,
			     int do_dc, float dc_i, float dc_q,
			     int32_t *wprev_r, int32_t *wprev_i,
			     int16_t *restrict dst_r, int16_t *restrict dst_i)
{
	int out_n = 0;
	int i = 0;
	int32_t wpr = *wprev_r, wpi = *wprev_i;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x8_t v_dci4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_i * 4.0f)) : 0);
	const int16x8_t v_dcq4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_q * 4.0f)) : 0);

	for (; i + 16 <= n; i += 16) {
		__builtin_prefetch(x + i + 64, 0, 0);
		int16x8x2_t raw0 = vld2q_s16((const int16_t *)(const void *)(x + i));
		int16x8x2_t raw1 = vld2q_s16((const int16_t *)(const void *)(x + i + 8));
		int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
		int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

		if (do_dc) {
			vq0 = vqsubq_s16(vq0, v_dcq4); vi0 = vqsubq_s16(vi0, v_dci4);
			vq1 = vqsubq_s16(vq1, v_dcq4); vi1 = vqsubq_s16(vi1, v_dci4);
		}
		int16x8_t cv0 = vld1q_s16(c16 + i), sv0 = vld1q_s16(s16 + i);
		int16x8_t cv1 = vld1q_s16(c16 + i + 8), sv1 = vld1q_s16(s16 + i + 8);

		cic4_neon_mix16_store(vi0, vq0, vi1, vq1, cv0, sv0, cv1, sv1,
				      w03, &wpr, &wpi, dst_r + out_n, dst_i + out_n);
		out_n += 4;
	}
#endif
	const int32_t dci_s = do_dc ? (int32_t)lrintf(dc_i) : 0;
	const int32_t dcq_s = do_dc ? (int32_t)lrintf(dc_q) : 0;

	for (; i + 4 <= n; i += 4) {
		int32_t sr = 0, si = 0, wr = 0, wi = 0;

		for (int j = 0; j < 4; j++) {
			uint32_t word = x[i + j];
			int32_t vi = ((int32_t)(word << 2) >> 18) - dci_s;
			int32_t vq = ((int32_t)(word << 18) >> 18) - dcq_s;
			int32_t cv = c16[i + j], sv = s16[i + j];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr += mr; si += mi;
			wr += j * mr; wi += j * mi;
		}
		dst_r[out_n] = clamp_s16((wpr + 4 * sr - wr + 16) >> 5);
		dst_i[out_n] = clamp_s16((wpi + 4 * si - wi + 16) >> 5);
		wpr = wr; wpi = wi;
		out_n++;
	}
	*wprev_r = wpr;
	*wprev_i = wpi;
	return out_n;
}

/* Dual-channel fused 1-shift Q15 NCO + CIC-2 (/4): reads & unpacks 80 Msps IQ ONCE for 2 channels. */
static int cic4_chunk_dual(const uint32_t *restrict x, int n,
			   const int16_t *restrict c0, const int16_t *restrict s0, int do_dc0,
			   const int16_t *restrict c1, const int16_t *restrict s1, int do_dc1,
			   float dc_i, float dc_q,
			   int32_t *wp0_r, int32_t *wp0_i, int16_t *restrict dr0, int16_t *restrict di0,
			   int32_t *wp1_r, int32_t *wp1_i, int16_t *restrict dr1, int16_t *restrict di1)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x8_t v_dci4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_i * 4.0f)));
	const int16x8_t v_dcq4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc_q * 4.0f)));
	int32_t w0r = *wp0_r, w0i = *wp0_i, w1r = *wp1_r, w1i = *wp1_i;

	for (; i + 16 <= n; i += 16) {
		__builtin_prefetch(x + i + 64, 0, 0);
		int16x8x2_t raw0 = vld2q_s16((const int16_t *)(const void *)(x + i));
		int16x8x2_t raw1 = vld2q_s16((const int16_t *)(const void *)(x + i + 8));
		int16x8_t bq0 = vshlq_n_s16(raw0.val[0], 2), bi0 = vshlq_n_s16(raw0.val[1], 2);
		int16x8_t bq1 = vshlq_n_s16(raw1.val[0], 2), bi1 = vshlq_n_s16(raw1.val[1], 2);

		cic4_neon_mix16_store(do_dc0 ? vqsubq_s16(bi0, v_dci4) : bi0,
				      do_dc0 ? vqsubq_s16(bq0, v_dcq4) : bq0,
				      do_dc0 ? vqsubq_s16(bi1, v_dci4) : bi1,
				      do_dc0 ? vqsubq_s16(bq1, v_dcq4) : bq1,
				      vld1q_s16(c0 + i), vld1q_s16(s0 + i),
				      vld1q_s16(c0 + i + 8), vld1q_s16(s0 + i + 8),
				      w03, &w0r, &w0i, dr0 + out_n, di0 + out_n);
		cic4_neon_mix16_store(do_dc1 ? vqsubq_s16(bi0, v_dci4) : bi0,
				      do_dc1 ? vqsubq_s16(bq0, v_dcq4) : bq0,
				      do_dc1 ? vqsubq_s16(bi1, v_dci4) : bi1,
				      do_dc1 ? vqsubq_s16(bq1, v_dcq4) : bq1,
				      vld1q_s16(c1 + i), vld1q_s16(s1 + i),
				      vld1q_s16(c1 + i + 8), vld1q_s16(s1 + i + 8),
				      w03, &w1r, &w1i, dr1 + out_n, di1 + out_n);
		out_n += 4;
	}
	*wp0_r = w0r; *wp0_i = w0i;
	*wp1_r = w1r; *wp1_i = w1i;
#endif
	if (i < n) {
		int r0 = cic4_chunk_single(x + i, n - i, c0 + i, s0 + i, do_dc0, dc_i, dc_q,
					   wp0_r, wp0_i, dr0 + out_n, di0 + out_n);
		(void)cic4_chunk_single(x + i, n - i, c1 + i, s1 + i, do_dc1, dc_i, dc_q,
					wp1_r, wp1_i, dr1 + out_n, di1 + out_n);
		out_n += r0;
	}
	return out_n;
}

/* Dual-RX fused 1-shift Q15 NCO + CIC-2 (/4) over n (multiple of 4) dual-path time samples
 * (80 Msps -> 20 Msps). Shares ONE NCO load across path 0 and path 1. */
static int cic4_chunk_dual_rx(const uint32_t *restrict x, int n,
			      const int16_t *restrict c16, const int16_t *restrict s16, int do_dc,
			      float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			      int32_t *wp0_r, int32_t *wp0_i, int16_t *restrict dr0, int16_t *restrict di0,
			      int32_t *wp1_r, int32_t *wp1_i, int16_t *restrict dr1, int16_t *restrict di1)
{
	int out_n = 0;
	int i = 0;
	int32_t w0r = *wp0_r, w0i = *wp0_i, w1r = *wp1_r, w1i = *wp1_i;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x8_t v_dc0i4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc0_i * 4.0f)) : 0);
	const int16x8_t v_dc0q4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc0_q * 4.0f)) : 0);
	const int16x8_t v_dc1i4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc1_i * 4.0f)) : 0);
	const int16x8_t v_dc1q4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc1_q * 4.0f)) : 0);

	for (; i + 16 <= n; i += 16) {
		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * i);
		uint64x2x2_t blk0 = vld2q_u64(bp);
		uint64x2x2_t blk1 = vld2q_u64(bp + 4);
		uint64x2x2_t blk2 = vld2q_u64(bp + 8);
		uint64x2x2_t blk3 = vld2q_u64(bp + 12);
		int16x8_t cv0 = vld1q_s16(c16 + i), sv0 = vld1q_s16(s16 + i);
		int16x8_t cv1 = vld1q_s16(c16 + i + 8), sv1 = vld1q_s16(s16 + i + 8);

		/* Path 0 */
		{
			int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]),
						     vreinterpretq_s16_u64(blk1.val[0]));
			int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]),
						     vreinterpretq_s16_u64(blk3.val[0]));
			int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
			int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

			if (do_dc) {
				vq0 = vqsubq_s16(vq0, v_dc0q4); vi0 = vqsubq_s16(vi0, v_dc0i4);
				vq1 = vqsubq_s16(vq1, v_dc0q4); vi1 = vqsubq_s16(vi1, v_dc0i4);
			}
			cic4_neon_mix16_store(vi0, vq0, vi1, vq1, cv0, sv0, cv1, sv1,
					      w03, &w0r, &w0i, dr0 + out_n, di0 + out_n);
		}
		/* Path 1 */
		{
			int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]),
						     vreinterpretq_s16_u64(blk1.val[1]));
			int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]),
						     vreinterpretq_s16_u64(blk3.val[1]));
			int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
			int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

			if (do_dc) {
				vq0 = vqsubq_s16(vq0, v_dc1q4); vi0 = vqsubq_s16(vi0, v_dc1i4);
				vq1 = vqsubq_s16(vq1, v_dc1q4); vi1 = vqsubq_s16(vi1, v_dc1i4);
			}
			cic4_neon_mix16_store(vi0, vq0, vi1, vq1, cv0, sv0, cv1, sv1,
					      w03, &w1r, &w1i, dr1 + out_n, di1 + out_n);
		}
		out_n += 4;
	}
#endif
	const int32_t dc0i_s = do_dc ? (int32_t)lrintf(dc0_i) : 0;
	const int32_t dc0q_s = do_dc ? (int32_t)lrintf(dc0_q) : 0;
	const int32_t dc1i_s = do_dc ? (int32_t)lrintf(dc1_i) : 0;
	const int32_t dc1q_s = do_dc ? (int32_t)lrintf(dc1_q) : 0;

	for (; i + 4 <= n; i += 4) {
		int32_t s0r = 0, s0i = 0, u0r = 0, u0i = 0;
		int32_t s1r = 0, s1i = 0, u1r = 0, u1i = 0;

		for (int j = 0; j < 4; j++) {
			int idx = i + j;
			int bi = (idx >> 1) * 4 + (idx & 1);
			uint32_t word0 = x[bi];
			uint32_t word1 = x[bi + 2];
			int32_t cv = c16[idx], sv = s16[idx];

			int32_t v0i = ((int32_t)(word0 << 2) >> 18) - dc0i_s;
			int32_t v0q = ((int32_t)(word0 << 18) >> 18) - dc0q_s;
			int32_t m0r = (v0i * cv - v0q * sv) >> 14;
			int32_t m0i = (v0i * sv + v0q * cv) >> 14;

			s0r += m0r; s0i += m0i;
			u0r += j * m0r; u0i += j * m0i;

			int32_t v1i = ((int32_t)(word1 << 2) >> 18) - dc1i_s;
			int32_t v1q = ((int32_t)(word1 << 18) >> 18) - dc1q_s;
			int32_t m1r = (v1i * cv - v1q * sv) >> 14;
			int32_t m1i = (v1i * sv + v1q * cv) >> 14;

			s1r += m1r; s1i += m1i;
			u1r += j * m1r; u1i += j * m1i;
		}
		dr0[out_n] = clamp_s16((w0r + 4 * s0r - u0r + 16) >> 5);
		di0[out_n] = clamp_s16((w0i + 4 * s0i - u0i + 16) >> 5);
		dr1[out_n] = clamp_s16((w1r + 4 * s1r - u1r + 16) >> 5);
		di1[out_n] = clamp_s16((w1i + 4 * s1i - u1i + 16) >> 5);
		w0r = u0r; w0i = u0i;
		w1r = u1r; w1i = u1i;
		out_n++;
	}
	*wp0_r = w0r; *wp0_i = w0i;
	*wp1_r = w1r; *wp1_i = w1i;
	return out_n;
}

/* Single-path extraction (path 0 or path 1) from dual-RX 128-bit beats (80 -> 20 Msps). */
static int cic4_chunk_dual_one_path(const uint32_t *restrict x, int n, int path_idx,
				    const int16_t *restrict c16, const int16_t *restrict s16, int do_dc,
				    float dc_i, float dc_q,
				    int32_t *wprev_r, int32_t *wprev_i,
				    int16_t *restrict dst_r, int16_t *restrict dst_i)
{
	int out_n = 0;
	int i = 0;
	const int p_off = path_idx ? 2 : 0;
	int32_t wpr = *wprev_r, wpi = *wprev_i;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x8_t v_dci4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_i * 4.0f)) : 0);
	const int16x8_t v_dcq4 = vdupq_n_s16(do_dc ? clamp_s16((int32_t)lrintf(dc_q * 4.0f)) : 0);

	for (; i + 16 <= n; i += 16) {
		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * i);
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
		int16x8_t vq0 = vshlq_n_s16(raw0.val[0], 2), vi0 = vshlq_n_s16(raw0.val[1], 2);
		int16x8_t vq1 = vshlq_n_s16(raw1.val[0], 2), vi1 = vshlq_n_s16(raw1.val[1], 2);

		if (do_dc) {
			vq0 = vqsubq_s16(vq0, v_dcq4); vi0 = vqsubq_s16(vi0, v_dci4);
			vq1 = vqsubq_s16(vq1, v_dcq4); vi1 = vqsubq_s16(vi1, v_dci4);
		}
		cic4_neon_mix16_store(vi0, vq0, vi1, vq1,
				      vld1q_s16(c16 + i), vld1q_s16(s16 + i),
				      vld1q_s16(c16 + i + 8), vld1q_s16(s16 + i + 8),
				      w03, &wpr, &wpi, dst_r + out_n, dst_i + out_n);
		out_n += 4;
	}
#endif
	const int32_t dci_s = do_dc ? (int32_t)lrintf(dc_i) : 0;
	const int32_t dcq_s = do_dc ? (int32_t)lrintf(dc_q) : 0;

	for (; i + 4 <= n; i += 4) {
		int32_t sr = 0, si = 0, wr = 0, wi = 0;

		for (int j = 0; j < 4; j++) {
			int idx = i + j;
			uint32_t word = x[(idx >> 1) * 4 + (idx & 1) + p_off];
			int32_t vi = ((int32_t)(word << 2) >> 18) - dci_s;
			int32_t vq = ((int32_t)(word << 18) >> 18) - dcq_s;
			int32_t cv = c16[idx], sv = s16[idx];
			int32_t mr = (vi * cv - vq * sv) >> 14;
			int32_t mi = (vi * sv + vq * cv) >> 14;

			sr += mr; si += mi;
			wr += j * mr; wi += j * mi;
		}
		dst_r[out_n] = clamp_s16((wpr + 4 * sr - wr + 16) >> 5);
		dst_i[out_n] = clamp_s16((wpi + 4 * si - wi + 16) >> 5);
		wpr = wr; wpi = wi;
		out_n++;
	}
	*wprev_r = wpr;
	*wprev_i = wpi;
	return out_n;
}

/* Shared-pass 2-channel extraction from dual-RX beats at 80 Msps (strong fast-path bursts). */
static int cic4_chunk_dual_2ch(const uint32_t *restrict x, int n,
			       int path0, const int16_t *restrict c0, const int16_t *restrict s0, int do_dc0,
			       float dc0_i, float dc0_q,
			       int path1, const int16_t *restrict c1, const int16_t *restrict s1, int do_dc1,
			       float dc1_i, float dc1_q,
			       int32_t *wp0_r, int32_t *wp0_i, int16_t *restrict dr0, int16_t *restrict di0,
			       int32_t *wp1_r, int32_t *wp1_i, int16_t *restrict dr1, int16_t *restrict di1)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x8_t v_dc0i4 = vdupq_n_s16(do_dc0 ? clamp_s16((int32_t)lrintf(dc0_i * 4.0f)) : 0);
	const int16x8_t v_dc0q4 = vdupq_n_s16(do_dc0 ? clamp_s16((int32_t)lrintf(dc0_q * 4.0f)) : 0);
	const int16x8_t v_dc1i4 = vdupq_n_s16(do_dc1 ? clamp_s16((int32_t)lrintf(dc1_i * 4.0f)) : 0);
	const int16x8_t v_dc1q4 = vdupq_n_s16(do_dc1 ? clamp_s16((int32_t)lrintf(dc1_q * 4.0f)) : 0);
	int32_t w0r = *wp0_r, w0i = *wp0_i, w1r = *wp1_r, w1i = *wp1_i;
	const int same_path = (path0 == path1);

	for (; i + 16 <= n; i += 16) {
		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * i);
		uint64x2x2_t blk0 = vld2q_u64(bp);
		uint64x2x2_t blk1 = vld2q_u64(bp + 4);
		uint64x2x2_t blk2 = vld2q_u64(bp + 8);
		uint64x2x2_t blk3 = vld2q_u64(bp + 12);
		int16x8x2_t r0a = path0
			? vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]), vreinterpretq_s16_u64(blk1.val[1]))
			: vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]), vreinterpretq_s16_u64(blk1.val[0]));
		int16x8x2_t r1a = path0
			? vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]), vreinterpretq_s16_u64(blk3.val[1]))
			: vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]), vreinterpretq_s16_u64(blk3.val[0]));
		int16x8_t bq0 = vshlq_n_s16(r0a.val[0], 2), bi0 = vshlq_n_s16(r0a.val[1], 2);
		int16x8_t bq1 = vshlq_n_s16(r1a.val[0], 2), bi1 = vshlq_n_s16(r1a.val[1], 2);

		cic4_neon_mix16_store(do_dc0 ? vqsubq_s16(bi0, v_dc0i4) : bi0,
				      do_dc0 ? vqsubq_s16(bq0, v_dc0q4) : bq0,
				      do_dc0 ? vqsubq_s16(bi1, v_dc0i4) : bi1,
				      do_dc0 ? vqsubq_s16(bq1, v_dc0q4) : bq1,
				      vld1q_s16(c0 + i), vld1q_s16(s0 + i),
				      vld1q_s16(c0 + i + 8), vld1q_s16(s0 + i + 8),
				      w03, &w0r, &w0i, dr0 + out_n, di0 + out_n);

		int16x8_t cq0 = bq0, ci0 = bi0, cq1 = bq1, ci1 = bi1;

		if (!same_path) {
			int16x8x2_t r0b = path1
				? vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]), vreinterpretq_s16_u64(blk1.val[1]))
				: vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]), vreinterpretq_s16_u64(blk1.val[0]));
			int16x8x2_t r1b = path1
				? vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]), vreinterpretq_s16_u64(blk3.val[1]))
				: vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]), vreinterpretq_s16_u64(blk3.val[0]));
			cq0 = vshlq_n_s16(r0b.val[0], 2); ci0 = vshlq_n_s16(r0b.val[1], 2);
			cq1 = vshlq_n_s16(r1b.val[0], 2); ci1 = vshlq_n_s16(r1b.val[1], 2);
		}
		cic4_neon_mix16_store(do_dc1 ? vqsubq_s16(ci0, v_dc1i4) : ci0,
				      do_dc1 ? vqsubq_s16(cq0, v_dc1q4) : cq0,
				      do_dc1 ? vqsubq_s16(ci1, v_dc1i4) : ci1,
				      do_dc1 ? vqsubq_s16(cq1, v_dc1q4) : cq1,
				      vld1q_s16(c1 + i), vld1q_s16(s1 + i),
				      vld1q_s16(c1 + i + 8), vld1q_s16(s1 + i + 8),
				      w03, &w1r, &w1i, dr1 + out_n, di1 + out_n);
		out_n += 4;
	}
	*wp0_r = w0r; *wp0_i = w0i;
	*wp1_r = w1r; *wp1_i = w1i;
#endif
	if (i < n) {
		int r0 = cic4_chunk_dual_one_path(x + 2 * i, n - i, path0, c0 + i, s0 + i, do_dc0,
						  dc0_i, dc0_q, wp0_r, wp0_i, dr0 + out_n, di0 + out_n);
		(void)cic4_chunk_dual_one_path(x + 2 * i, n - i, path1, c1 + i, s1 + i, do_dc1,
					       dc1_i, dc1_q, wp1_r, wp1_i, dr1 + out_n, di1 + out_n);
		out_n += r0;
	}
	return out_n;
}

/* Shared-pass 2-channel extraction from dual-RX beats at 80 Msps where >=1 channel uses MRC. */
static int cic4_chunk_dual_2ch_mrc(const uint32_t *restrict x, int n,
				   int mode0, const int16_t *restrict c0, const int16_t *restrict s0, int do_dc0,
				   int mode1, const int16_t *restrict c1, const int16_t *restrict s1, int do_dc1,
				   float dc0_i, float dc0_q, float dc1_i, float dc1_q,
				   int32_t *wp0a_r, int32_t *wp0a_i, int16_t *restrict dr0a, int16_t *restrict di0a,
				   int32_t *wp0b_r, int32_t *wp0b_i, int16_t *restrict dr0b, int16_t *restrict di0b,
				   int32_t *wp1a_r, int32_t *wp1a_i, int16_t *restrict dr1a, int16_t *restrict di1a,
				   int32_t *wp1b_r, int32_t *wp1b_i, int16_t *restrict dr1b, int16_t *restrict di1b)
{
	int out_n = 0;
	int i = 0;
#if defined(__ARM_NEON)
	static const int16_t w03_a[4] = { 0, 1, 2, 3 };
	const int16x4_t w03 = vld1_s16(w03_a);
	const int16x8_t v_dc0i4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc0_i * 4.0f)));
	const int16x8_t v_dc0q4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc0_q * 4.0f)));
	const int16x8_t v_dc1i4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc1_i * 4.0f)));
	const int16x8_t v_dc1q4 = vdupq_n_s16(clamp_s16((int32_t)lrintf(dc1_q * 4.0f)));
	int32_t w0ar = *wp0a_r, w0ai = *wp0a_i, w0br = *wp0b_r, w0bi = *wp0b_i;
	int32_t w1ar = *wp1a_r, w1ai = *wp1a_i, w1br = *wp1b_r, w1bi = *wp1b_i;

	for (; i + 16 <= n; i += 16) {
		__builtin_prefetch(x + 2 * i + 128, 0, 0);
		const uint64_t *bp = (const uint64_t *)(const void *)(x + 2 * i);
		uint64x2x2_t blk0 = vld2q_u64(bp);
		uint64x2x2_t blk1 = vld2q_u64(bp + 4);
		uint64x2x2_t blk2 = vld2q_u64(bp + 8);
		uint64x2x2_t blk3 = vld2q_u64(bp + 12);

		int16x8x2_t r0p0 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[0]), vreinterpretq_s16_u64(blk1.val[0]));
		int16x8x2_t r1p0 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[0]), vreinterpretq_s16_u64(blk3.val[0]));
		int16x8_t p0q0 = vshlq_n_s16(r0p0.val[0], 2), p0i0 = vshlq_n_s16(r0p0.val[1], 2);
		int16x8_t p0q1 = vshlq_n_s16(r1p0.val[0], 2), p0i1 = vshlq_n_s16(r1p0.val[1], 2);

		int16x8x2_t r0p1 = vuzpq_s16(vreinterpretq_s16_u64(blk0.val[1]), vreinterpretq_s16_u64(blk1.val[1]));
		int16x8x2_t r1p1 = vuzpq_s16(vreinterpretq_s16_u64(blk2.val[1]), vreinterpretq_s16_u64(blk3.val[1]));
		int16x8_t p1q0 = vshlq_n_s16(r0p1.val[0], 2), p1i0 = vshlq_n_s16(r0p1.val[1], 2);
		int16x8_t p1q1 = vshlq_n_s16(r1p1.val[0], 2), p1i1 = vshlq_n_s16(r1p1.val[1], 2);

		/* Channel 0 */
		{
			int16x8_t cv0 = vld1q_s16(c0 + i), sv0 = vld1q_s16(s0 + i);
			int16x8_t cv1 = vld1q_s16(c0 + i + 8), sv1 = vld1q_s16(s0 + i + 8);

			if (mode0 == ESB_DDC_MRC) {
				cic4_neon_mix16_store(do_dc0 ? vqsubq_s16(p0i0, v_dc0i4) : p0i0,
						      do_dc0 ? vqsubq_s16(p0q0, v_dc0q4) : p0q0,
						      do_dc0 ? vqsubq_s16(p0i1, v_dc0i4) : p0i1,
						      do_dc0 ? vqsubq_s16(p0q1, v_dc0q4) : p0q1,
						      cv0, sv0, cv1, sv1, w03, &w0ar, &w0ai,
						      dr0a + out_n, di0a + out_n);
				cic4_neon_mix16_store(do_dc0 ? vqsubq_s16(p1i0, v_dc1i4) : p1i0,
						      do_dc0 ? vqsubq_s16(p1q0, v_dc1q4) : p1q0,
						      do_dc0 ? vqsubq_s16(p1i1, v_dc1i4) : p1i1,
						      do_dc0 ? vqsubq_s16(p1q1, v_dc1q4) : p1q1,
						      cv0, sv0, cv1, sv1, w03, &w0br, &w0bi,
						      dr0b + out_n, di0b + out_n);
			} else {
				int use1 = (mode0 == ESB_DDC_PATH1);
				int16x8_t qi0 = use1 ? p1q0 : p0q0, ii0 = use1 ? p1i0 : p0i0;
				int16x8_t qi1 = use1 ? p1q1 : p0q1, ii1 = use1 ? p1i1 : p0i1;

				if (do_dc0) {
					int16x8_t dqi = use1 ? v_dc1q4 : v_dc0q4;
					int16x8_t dii = use1 ? v_dc1i4 : v_dc0i4;

					qi0 = vqsubq_s16(qi0, dqi); ii0 = vqsubq_s16(ii0, dii);
					qi1 = vqsubq_s16(qi1, dqi); ii1 = vqsubq_s16(ii1, dii);
				}
				cic4_neon_mix16_store(ii0, qi0, ii1, qi1, cv0, sv0, cv1, sv1,
						      w03, &w0ar, &w0ai, dr0a + out_n, di0a + out_n);
			}
		}
		/* Channel 1 */
		{
			int16x8_t cv0 = vld1q_s16(c1 + i), sv0 = vld1q_s16(s1 + i);
			int16x8_t cv1 = vld1q_s16(c1 + i + 8), sv1 = vld1q_s16(s1 + i + 8);

			if (mode1 == ESB_DDC_MRC) {
				cic4_neon_mix16_store(do_dc1 ? vqsubq_s16(p0i0, v_dc0i4) : p0i0,
						      do_dc1 ? vqsubq_s16(p0q0, v_dc0q4) : p0q0,
						      do_dc1 ? vqsubq_s16(p0i1, v_dc0i4) : p0i1,
						      do_dc1 ? vqsubq_s16(p0q1, v_dc0q4) : p0q1,
						      cv0, sv0, cv1, sv1, w03, &w1ar, &w1ai,
						      dr1a + out_n, di1a + out_n);
				cic4_neon_mix16_store(do_dc1 ? vqsubq_s16(p1i0, v_dc1i4) : p1i0,
						      do_dc1 ? vqsubq_s16(p1q0, v_dc1q4) : p1q0,
						      do_dc1 ? vqsubq_s16(p1i1, v_dc1i4) : p1i1,
						      do_dc1 ? vqsubq_s16(p1q1, v_dc1q4) : p1q1,
						      cv0, sv0, cv1, sv1, w03, &w1br, &w1bi,
						      dr1b + out_n, di1b + out_n);
			} else {
				int use1 = (mode1 == ESB_DDC_PATH1);
				int16x8_t qi0 = use1 ? p1q0 : p0q0, ii0 = use1 ? p1i0 : p0i0;
				int16x8_t qi1 = use1 ? p1q1 : p0q1, ii1 = use1 ? p1i1 : p0i1;

				if (do_dc1) {
					int16x8_t dqi = use1 ? v_dc1q4 : v_dc0q4;
					int16x8_t dii = use1 ? v_dc1i4 : v_dc0i4;

					qi0 = vqsubq_s16(qi0, dqi); ii0 = vqsubq_s16(ii0, dii);
					qi1 = vqsubq_s16(qi1, dqi); ii1 = vqsubq_s16(ii1, dii);
				}
				cic4_neon_mix16_store(ii0, qi0, ii1, qi1, cv0, sv0, cv1, sv1,
						      w03, &w1ar, &w1ai, dr1a + out_n, di1a + out_n);
			}
		}
		out_n += 4;
	}
	*wp0a_r = w0ar; *wp0a_i = w0ai;
	*wp0b_r = w0br; *wp0b_i = w0bi;
	*wp1a_r = w1ar; *wp1a_i = w1ai;
	*wp1b_r = w1br; *wp1b_i = w1bi;
#endif
	if (i < n) {
		int r0;

		if (mode0 == ESB_DDC_MRC) {
			r0 = cic4_chunk_dual_rx(x + 2 * i, n - i, c0 + i, s0 + i, do_dc0,
						dc0_i, dc0_q, dc1_i, dc1_q,
						wp0a_r, wp0a_i, dr0a + out_n, di0a + out_n,
						wp0b_r, wp0b_i, dr0b + out_n, di0b + out_n);
		} else {
			int p0 = (mode0 == ESB_DDC_PATH1) ? 1 : 0;

			r0 = cic4_chunk_dual_one_path(x + 2 * i, n - i, p0, c0 + i, s0 + i, do_dc0,
						      p0 ? dc1_i : dc0_i, p0 ? dc1_q : dc0_q,
						      wp0a_r, wp0a_i, dr0a + out_n, di0a + out_n);
		}
		if (mode1 == ESB_DDC_MRC) {
			(void)cic4_chunk_dual_rx(x + 2 * i, n - i, c1 + i, s1 + i, do_dc1,
						 dc0_i, dc0_q, dc1_i, dc1_q,
						 wp1a_r, wp1a_i, dr1a + out_n, di1a + out_n,
						 wp1b_r, wp1b_i, dr1b + out_n, di1b + out_n);
		} else {
			int p1 = (mode1 == ESB_DDC_PATH1) ? 1 : 0;

			(void)cic4_chunk_dual_one_path(x + 2 * i, n - i, p1, c1 + i, s1 + i, do_dc1,
						       p1 ? dc1_i : dc0_i, p1 ? dc1_q : dc0_q,
						       wp1a_r, wp1a_i, dr1a + out_n, di1a + out_n);
		}
		out_n += r0;
	}
	return out_n;
}

static inline float fir20_dot(const int16_t *restrict h, const int16_t *restrict x)
{
#if defined(__ARM_NEON)
	int16x8_t x0 = vld1q_s16(x), x1 = vld1q_s16(x + 8);
	int16x8_t x2 = vld1q_s16(x + 16), x3 = vld1q_s16(x + 24);
	int16x8_t h0 = vld1q_s16(h), h1 = vld1q_s16(h + 8);
	int16x8_t h2 = vld1q_s16(h + 16), h3 = vld1q_s16(h + 24);
	int32x4_t acc = vmull_s16(vget_low_s16(x0), vget_low_s16(h0));

	acc = vmlal_s16(acc, vget_high_s16(x0), vget_high_s16(h0));
	acc = vmlal_s16(acc, vget_low_s16(x1), vget_low_s16(h1));
	acc = vmlal_s16(acc, vget_high_s16(x1), vget_high_s16(h1));
	acc = vmlal_s16(acc, vget_low_s16(x2), vget_low_s16(h2));
	acc = vmlal_s16(acc, vget_high_s16(x2), vget_high_s16(h2));
	acc = vmlal_s16(acc, vget_low_s16(x3), vget_low_s16(h3));
	acc = vmlal_s16(acc, vget_high_s16(x3), vget_high_s16(h3));
	return (float)vaddvq_s32(acc) * (1.0f / 32767.0f);
#else
	int32_t s = 0;

	for (int m = 0; m < FIR20_TAPS; m++)
		s += (int32_t)h[m] * (int32_t)x[m];
	return (float)s * (1.0f / 32767.0f);
#endif
}

static void mrc_apply_c8_range(int16_t *restrict r0, int16_t *restrict i0,
			       const int16_t *restrict r1, const int16_t *restrict i1,
			       int s, int e, float alpha0, float w1r, float w1i)
{
	int16_t qa0 = clamp_s16((int32_t)lrintf(alpha0 * 32767.0f));
	int16_t qw1r = clamp_s16((int32_t)lrintf(w1r * 32767.0f));
	int16_t qw1i = clamp_s16((int32_t)lrintf(w1i * 32767.0f));
	int k = s;
#if defined(__ARM_NEON)
	const int16x8_t v_a0 = vdupq_n_s16(qa0);
	const int16x8_t v_w1r = vdupq_n_s16(qw1r);
	const int16x8_t v_w1i = vdupq_n_s16(qw1i);

	for (; k + 8 <= e; k += 8) {
		int16x8_t vr0 = vld1q_s16(r0 + k), vi0 = vld1q_s16(i0 + k);
		int16x8_t vr1 = vld1q_s16(r1 + k), vi1 = vld1q_s16(i1 + k);
		int16x8_t yr = vqsubq_s16(vqaddq_s16(vqdmulhq_s16(vr0, v_a0), vqdmulhq_s16(vr1, v_w1r)),
					  vqdmulhq_s16(vi1, v_w1i));
		int16x8_t yi = vqaddq_s16(vqaddq_s16(vqdmulhq_s16(vi0, v_a0), vqdmulhq_s16(vi1, v_w1r)),
					  vqdmulhq_s16(vr1, v_w1i));

		vst1q_s16(r0 + k, yr);
		vst1q_s16(i0 + k, yi);
	}
#endif
	for (; k < e; k++) {
		int32_t a0r = r0[k], a0i = i0[k], a1r = r1[k], a1i = i1[k];
		int32_t yr = ((a0r * qa0 + a1r * qw1r - a1i * qw1i) + 16384) >> 15;
		int32_t yi = ((a0i * qa0 + a1i * qw1r + a1r * qw1i) + 16384) >> 15;

		r0[k] = clamp_s16(yr);
		i0[k] = clamp_s16(yi);
	}
}

/* Pre-FIR coherent MRC at 20.0 Msps: estimates channel-filtered per-8us-block MRC weights via a
 * 1.0 Msps subsampled phase-0 FIR probe (8x cheaper than full 2-path FIR), combines path 0 & 1
 * in-place into (r0, i0) with Q15 NEON, so the full 32-tap fir20_to_8 only runs ONCE. */
static void mrc_combine_c8(struct esb_ddc *d, const int16_t fir0[FIR20_TAPS],
			   int16_t *restrict r0, int16_t *restrict i0,
			   const int16_t *restrict r1, const int16_t *restrict i1,
			   int c8_n, int ortho)
{
	enum { PROBE_STEP = 40, PROBES_PER_BLK = 4, BLK20 = PROBE_STEP * PROBES_PER_BLK, MAX_BLKS = 1536 };
	const int center = FIR20_TAPS / 2 - 1;
	int usable = c8_n - FIR20_TAPS;

	if (usable < PROBE_STEP)
		return;
	int nb = (usable + BLK20 - 1) / BLK20;

	if (nb > MAX_BLKS)
		nb = MAX_BLKS;

	float *b_p0 = d->mrc_bp0, *b_p1 = d->mrc_bp1, *b_rr = d->mrc_brr, *b_ri = d->mrc_bri;
	float e_min = 1e30f, e_max = 0.0f;
	double tot_p0 = 0.0, tot_p1 = 0.0, tot_rr = 0.0, tot_ri = 0.0;

	for (int b = 0; b < nb; b++) {
		int s = b * BLK20;
		int e = s + BLK20;

		if (e > usable)
			e = usable;
		float p0 = 0.0f, p1 = 0.0f, rr = 0.0f, ri = 0.0f;
		int cnt = 0;

		for (int pos = s; pos < e; pos += PROBE_STEP) {
			float x0r = fir20_dot(fir0, r0 + pos);
			float x0i = fir20_dot(fir0, i0 + pos);
			float x1r = fir20_dot(fir0, r1 + pos);
			float x1i = fir20_dot(fir0, i1 + pos);

			p0 += x0r * x0r + x0i * x0i;
			p1 += x1r * x1r + x1i * x1i;
			rr += x0r * x1r + x0i * x1i;
			ri += x0i * x1r - x0r * x1i;
			cnt++;
		}
		b_p0[b] = p0;
		b_p1[b] = p1;
		b_rr[b] = rr;
		b_ri[b] = ri;
		tot_p0 += p0;
		tot_p1 += p1;
		tot_rr += rr;
		tot_ri += ri;
		float et = p0 + p1;

		if (cnt == PROBES_PER_BLK && et < e_min)
			e_min = et;
		if (et > e_max)
			e_max = et;
	}
	if (e_min > e_max)
		e_min = e_max;

	int use_quiet = (e_max > 6.0f * e_min && e_max > 0.0f);
	float q_thr = (e_min > 0.0f) ? (3.0f * e_min) : (1e-6f * e_max);
	int applied_to = 0;
	int seg_n = 0;
	double seg_p0 = 0.0, seg_p1 = 0.0, seg_rr = 0.0, seg_ri = 0.0;
	int quiet_run = 0;
	int last_active_b = -1;
	float last_a0 = 1.0f, last_w1r = 0.0f, last_w1i = 0.0f;
	int have_seg = 0;

	for (int b = 0; b < nb; b++) {
		float et = b_p0[b] + b_p1[b];
		int is_q = use_quiet && (et < q_thr);

		if (is_q) {
			quiet_run++;
			if (seg_n > 0 && quiet_run >= 2) {
				/* End segment midway into the quiet gap (+BLK20/2 + center) so FIR tails
				 * of the active packet see constant weights well past the packet end. */
				int seg_end = (last_active_b + 1) * BLK20 + center + (BLK20 >> 1);

				if (seg_end > c8_n)
					seg_end = c8_n;
				mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri, ortho, &last_a0, &last_w1r, &last_w1i);
				mrc_apply_c8_range(r0, i0, r1, i1, applied_to, seg_end, last_a0, last_w1r, last_w1i);
				applied_to = seg_end;
				have_seg = 1;
				seg_n = 0;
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
					int seg_end = b * BLK20 + center;

					if (seg_end > c8_n)
						seg_end = c8_n;
					mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri, ortho, &last_a0, &last_w1r, &last_w1i);
					mrc_apply_c8_range(r0, i0, r1, i1, applied_to, seg_end, last_a0, last_w1r, last_w1i);
					applied_to = seg_end;
					have_seg = 1;
					seg_n = 0;
					seg_p0 = seg_p1 = seg_rr = seg_ri = 0.0;
				}
			}
		}
		seg_p0 += b_p0[b];
		seg_p1 += b_p1[b];
		seg_rr += b_rr[b];
		seg_ri += b_ri[b];
		seg_n++;
		last_active_b = b;
	}
	if (seg_n > 0) {
		mrc_weights(seg_p0, seg_p1, seg_rr, seg_ri, ortho, &last_a0, &last_w1r, &last_w1i);
		mrc_apply_c8_range(r0, i0, r1, i1, applied_to, c8_n, last_a0, last_w1r, last_w1i);
	} else if (applied_to < c8_n) {
		if (!have_seg)
			mrc_weights(tot_p0, tot_p1, tot_rr, tot_ri, ortho, &last_a0, &last_w1r, &last_w1i);
		mrc_apply_c8_range(r0, i0, r1, i1, applied_to, c8_n, last_a0, last_w1r, last_w1i);
	}
}

/* 32-tap Q15 5:2 polyphase channel-select FIR (20.0 Msps -> exact 8.0 Msps).
 * Output 2*k is centered at in_20[5*k + 15] = in_first + (5*k + 15) * cic_r.
 * Output 2*k+1 is centered at in_20[5*k + 17.5] = in_first + (5*k + 17.5) * cic_r. */
static int fir20_to_8(const int16_t (*fir)[FIR20_TAPS],
		      const int16_t *restrict re, const int16_t *restrict im, int c8_n,
		      int64_t in_first, int64_t first, int cic_r,
		      cf *out, int max_out, int64_t *out_start_sample)
{
	const int center = FIR20_TAPS / 2 - 1;	/* 15 for 32-tap */
	const int64_t step2 = 5 * (int64_t)cic_r;	/* 40 @ 160 Msps, 20 @ 80 Msps */

	if (c8_n < FIR20_TAPS + 8)
		return 0;
	int k_start = (int)((first - in_first - (int64_t)center * cic_r + step2 / 2) / step2);
	int k_end = (c8_n - (FIR20_TAPS + 2)) / 5 + 1;

	if (k_start < 1)
		k_start = 1;
	if (k_start >= k_end)
		return 0;
	if (out_start_sample)
		*out_start_sample = in_first + (int64_t)(5 * k_start + center) * (int64_t)cic_r;

	int out_n = 0;
	int k = k_start;
	const float inv_q15 = 1.0f / 32767.0f;

#if defined(__ARM_NEON)
	float *out_f = (float *)(void *)out;
	const float32x4_t v_sc = vdupq_n_f32(inv_q15);
	const int16x8_t h00 = vld1q_s16(fir[0]), h01 = vld1q_s16(fir[0] + 8);
	const int16x8_t h02 = vld1q_s16(fir[0] + 16), h03 = vld1q_s16(fir[0] + 24);
	const int16x8_t h10 = vld1q_s16(fir[1]), h11 = vld1q_s16(fir[1] + 8);
	const int16x8_t h12 = vld1q_s16(fir[1] + 16), h13 = vld1q_s16(fir[1] + 24);

	for (; k < k_end && out_n + 2 <= max_out; k++) {
		int i0 = k * 5;
		int i1 = i0 + 2;
		const int16_t *r0 = re + i0, *q0 = im + i0;
		const int16_t *r1 = re + i1, *q1 = im + i1;
		int16x8_t x0, x1, x2, x3;

		x0 = vld1q_s16(r0); x1 = vld1q_s16(r0 + 8); x2 = vld1q_s16(r0 + 16); x3 = vld1q_s16(r0 + 24);
		int32x4_t ar0 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h00)), vget_high_s16(x0), vget_high_s16(h00));
		ar0 = vmlal_s16(ar0, vget_low_s16(x1), vget_low_s16(h01));
		ar0 = vmlal_s16(ar0, vget_high_s16(x1), vget_high_s16(h01));
		ar0 = vmlal_s16(ar0, vget_low_s16(x2), vget_low_s16(h02));
		ar0 = vmlal_s16(ar0, vget_high_s16(x2), vget_high_s16(h02));
		ar0 = vmlal_s16(ar0, vget_low_s16(x3), vget_low_s16(h03));
		ar0 = vmlal_s16(ar0, vget_high_s16(x3), vget_high_s16(h03));

		x0 = vld1q_s16(q0); x1 = vld1q_s16(q0 + 8); x2 = vld1q_s16(q0 + 16); x3 = vld1q_s16(q0 + 24);
		int32x4_t ai0 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h00)), vget_high_s16(x0), vget_high_s16(h00));
		ai0 = vmlal_s16(ai0, vget_low_s16(x1), vget_low_s16(h01));
		ai0 = vmlal_s16(ai0, vget_high_s16(x1), vget_high_s16(h01));
		ai0 = vmlal_s16(ai0, vget_low_s16(x2), vget_low_s16(h02));
		ai0 = vmlal_s16(ai0, vget_high_s16(x2), vget_high_s16(h02));
		ai0 = vmlal_s16(ai0, vget_low_s16(x3), vget_low_s16(h03));
		ai0 = vmlal_s16(ai0, vget_high_s16(x3), vget_high_s16(h03));

		x0 = vld1q_s16(r1); x1 = vld1q_s16(r1 + 8); x2 = vld1q_s16(r1 + 16); x3 = vld1q_s16(r1 + 24);
		int32x4_t ar1 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h10)), vget_high_s16(x0), vget_high_s16(h10));
		ar1 = vmlal_s16(ar1, vget_low_s16(x1), vget_low_s16(h11));
		ar1 = vmlal_s16(ar1, vget_high_s16(x1), vget_high_s16(h11));
		ar1 = vmlal_s16(ar1, vget_low_s16(x2), vget_low_s16(h12));
		ar1 = vmlal_s16(ar1, vget_high_s16(x2), vget_high_s16(h12));
		ar1 = vmlal_s16(ar1, vget_low_s16(x3), vget_low_s16(h13));
		ar1 = vmlal_s16(ar1, vget_high_s16(x3), vget_high_s16(h13));

		x0 = vld1q_s16(q1); x1 = vld1q_s16(q1 + 8); x2 = vld1q_s16(q1 + 16); x3 = vld1q_s16(q1 + 24);
		int32x4_t ai1 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h10)), vget_high_s16(x0), vget_high_s16(h10));
		ai1 = vmlal_s16(ai1, vget_low_s16(x1), vget_low_s16(h11));
		ai1 = vmlal_s16(ai1, vget_high_s16(x1), vget_high_s16(h11));
		ai1 = vmlal_s16(ai1, vget_low_s16(x2), vget_low_s16(h12));
		ai1 = vmlal_s16(ai1, vget_high_s16(x2), vget_high_s16(h12));
		ai1 = vmlal_s16(ai1, vget_low_s16(x3), vget_low_s16(h13));
		ai1 = vmlal_s16(ai1, vget_high_s16(x3), vget_high_s16(h13));

		int32x4_t o = vpaddq_s32(vpaddq_s32(ar0, ai0), vpaddq_s32(ar1, ai1));

		vst1q_f32(out_f + 2 * out_n, vmulq_f32(vcvtq_f32_s32(o), v_sc));
		out_n += 2;
	}
#endif
	for (; k < k_end && out_n < max_out; k++) {
		int i0 = k * 5;
		int i1 = i0 + 2;
		int32_t sr0 = 0, si0 = 0;

		for (int m = 0; m < FIR20_TAPS; m++) {
			int32_t h = fir[0][m];

			sr0 += h * re[i0 + m];
			si0 += h * im[i0 + m];
		}
		out[out_n++] = (float)sr0 * inv_q15 + I * ((float)si0 * inv_q15);
		if (out_n >= max_out)
			break;
		int32_t sr1 = 0, si1 = 0;

		for (int m = 0; m < FIR20_TAPS; m++) {
			int32_t h = fir[1][m];

			sr1 += h * re[i1 + m];
			si1 += h * im[i1 + m];
		}
		out[out_n++] = (float)sr1 * inv_q15 + I * ((float)si1 * inv_q15);
	}
	return out_n;
}

/* Streaming L1D-resident 32-tap Q15 5:2 polyphase FIR (20.0 -> 8.0 Msps):
 * Eliminates 256 KiB per-worker c8_re/im L2/DDR4 spill on single-path extractions while
 * producing bit-for-bit identical output to monolithic fir20_to_8(). */
#define FIR20_STREAM_CAP 640	/* >= 512 (single-RX 80 Msps slice /4) + 39 carry */

struct fir20_stream {
	int16_t re[FIR20_STREAM_CAP];
	int16_t im[FIR20_STREAM_CAP];
	int buf_n;
	int64_t buf_base;
	int k_start;
	int k_next;
	int out_n;
};

static inline void fir20_stream_init(struct fir20_stream *s, int64_t in_first, int64_t first, int cic_r)
{
	const int center = FIR20_TAPS / 2 - 1;
	const int64_t step2 = 5 * (int64_t)cic_r;
	int ks = (int)((first - in_first - (int64_t)center * cic_r + step2 / 2) / step2);

	if (ks < 1)
		ks = 1;
	s->buf_n = 0;
	s->buf_base = 0;
	s->k_start = ks;
	s->k_next = ks;
	s->out_n = 0;
}

static void fir20_stream_drain(struct fir20_stream *s,
			       const int16_t (*fir)[FIR20_TAPS],
			       cf *out, int max_out)
{
	int64_t total_c8 = s->buf_base + s->buf_n;

	if (total_c8 >= FIR20_TAPS + 8) {
		int k_end = (int)((total_c8 - (FIR20_TAPS + 2)) / 5 + 1);
		int k = s->k_next;
		int out_n = s->out_n;
		const float inv_q15 = 1.0f / 32767.0f;

		if (k < k_end && out_n < max_out) {
#if defined(__ARM_NEON)
			float *out_f = (float *)(void *)out;
			const float32x4_t v_sc = vdupq_n_f32(inv_q15);
			const int16x8_t h00 = vld1q_s16(fir[0]), h01 = vld1q_s16(fir[0] + 8);
			const int16x8_t h02 = vld1q_s16(fir[0] + 16), h03 = vld1q_s16(fir[0] + 24);
			const int16x8_t h10 = vld1q_s16(fir[1]), h11 = vld1q_s16(fir[1] + 8);
			const int16x8_t h12 = vld1q_s16(fir[1] + 16), h13 = vld1q_s16(fir[1] + 24);

			for (; k < k_end && out_n + 2 <= max_out; k++) {
				int i0 = (int)((int64_t)k * 5 - s->buf_base);
				int i1 = i0 + 2;
				const int16_t *r0 = s->re + i0, *q0 = s->im + i0;
				const int16_t *r1 = s->re + i1, *q1 = s->im + i1;
				int16x8_t x0, x1, x2, x3;

				x0 = vld1q_s16(r0); x1 = vld1q_s16(r0 + 8); x2 = vld1q_s16(r0 + 16); x3 = vld1q_s16(r0 + 24);
				int32x4_t ar0 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h00)), vget_high_s16(x0), vget_high_s16(h00));
				ar0 = vmlal_s16(ar0, vget_low_s16(x1), vget_low_s16(h01));
				ar0 = vmlal_s16(ar0, vget_high_s16(x1), vget_high_s16(h01));
				ar0 = vmlal_s16(ar0, vget_low_s16(x2), vget_low_s16(h02));
				ar0 = vmlal_s16(ar0, vget_high_s16(x2), vget_high_s16(h02));
				ar0 = vmlal_s16(ar0, vget_low_s16(x3), vget_low_s16(h03));
				ar0 = vmlal_s16(ar0, vget_high_s16(x3), vget_high_s16(h03));

				x0 = vld1q_s16(q0); x1 = vld1q_s16(q0 + 8); x2 = vld1q_s16(q0 + 16); x3 = vld1q_s16(q0 + 24);
				int32x4_t ai0 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h00)), vget_high_s16(x0), vget_high_s16(h00));
				ai0 = vmlal_s16(ai0, vget_low_s16(x1), vget_low_s16(h01));
				ai0 = vmlal_s16(ai0, vget_high_s16(x1), vget_high_s16(h01));
				ai0 = vmlal_s16(ai0, vget_low_s16(x2), vget_low_s16(h02));
				ai0 = vmlal_s16(ai0, vget_high_s16(x2), vget_high_s16(h02));
				ai0 = vmlal_s16(ai0, vget_low_s16(x3), vget_low_s16(h03));
				ai0 = vmlal_s16(ai0, vget_high_s16(x3), vget_high_s16(h03));

				x0 = vld1q_s16(r1); x1 = vld1q_s16(r1 + 8); x2 = vld1q_s16(r1 + 16); x3 = vld1q_s16(r1 + 24);
				int32x4_t ar1 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h10)), vget_high_s16(x0), vget_high_s16(h10));
				ar1 = vmlal_s16(ar1, vget_low_s16(x1), vget_low_s16(h11));
				ar1 = vmlal_s16(ar1, vget_high_s16(x1), vget_high_s16(h11));
				ar1 = vmlal_s16(ar1, vget_low_s16(x2), vget_low_s16(h12));
				ar1 = vmlal_s16(ar1, vget_high_s16(x2), vget_high_s16(h12));
				ar1 = vmlal_s16(ar1, vget_low_s16(x3), vget_low_s16(h13));
				ar1 = vmlal_s16(ar1, vget_high_s16(x3), vget_high_s16(h13));

				x0 = vld1q_s16(q1); x1 = vld1q_s16(q1 + 8); x2 = vld1q_s16(q1 + 16); x3 = vld1q_s16(q1 + 24);
				int32x4_t ai1 = vmlal_s16(vmull_s16(vget_low_s16(x0), vget_low_s16(h10)), vget_high_s16(x0), vget_high_s16(h10));
				ai1 = vmlal_s16(ai1, vget_low_s16(x1), vget_low_s16(h11));
				ai1 = vmlal_s16(ai1, vget_high_s16(x1), vget_high_s16(h11));
				ai1 = vmlal_s16(ai1, vget_low_s16(x2), vget_low_s16(h12));
				ai1 = vmlal_s16(ai1, vget_high_s16(x2), vget_high_s16(h12));
				ai1 = vmlal_s16(ai1, vget_low_s16(x3), vget_low_s16(h13));
				ai1 = vmlal_s16(ai1, vget_high_s16(x3), vget_high_s16(h13));

				int32x4_t o = vpaddq_s32(vpaddq_s32(ar0, ai0), vpaddq_s32(ar1, ai1));

				vst1q_f32(out_f + 2 * out_n, vmulq_f32(vcvtq_f32_s32(o), v_sc));
				out_n += 2;
			}
#endif
			for (; k < k_end && out_n < max_out; k++) {
				int i0 = (int)((int64_t)k * 5 - s->buf_base);
				int i1 = i0 + 2;
				int32_t sr0 = 0, si0 = 0;

				for (int m = 0; m < FIR20_TAPS; m++) {
					int32_t h = fir[0][m];

					sr0 += h * s->re[i0 + m];
					si0 += h * s->im[i0 + m];
				}
				out[out_n++] = (float)sr0 * inv_q15 + I * ((float)si0 * inv_q15);
				if (out_n >= max_out)
					break;
				int32_t sr1 = 0, si1 = 0;

				for (int m = 0; m < FIR20_TAPS; m++) {
					int32_t h = fir[1][m];

					sr1 += h * s->re[i1 + m];
					si1 += h * s->im[i1 + m];
				}
				out[out_n++] = (float)sr1 * inv_q15 + I * ((float)si1 * inv_q15);
			}
			s->k_next = k;
			s->out_n = out_n;
		}
	}

	int64_t drop = (int64_t)s->k_next * 5 - s->buf_base;

	if (drop > s->buf_n)
		drop = s->buf_n;
	if (drop > 0) {
		int keep = s->buf_n - (int)drop;

		if (keep > 0) {
			memmove(s->re, s->re + drop, (size_t)keep * sizeof(int16_t));
			memmove(s->im, s->im + drop, (size_t)keep * sizeof(int16_t));
		}
		s->buf_base += drop;
		s->buf_n = keep;
	}
}

static int extract_cic(struct esb_ddc *d, int64_t first, int64_t last, float dc_i, float dc_q,
		       cf *out, int max_out, int64_t *out_start_sample)
{
	const int r = d->cic_r;
	const int64_t align = ~(int64_t)(r - 1);
	const int64_t lead = 30 * (int64_t)r;
	const int64_t tail = 35 * (int64_t)r;
	int64_t in_first = (first > lead ? first - lead : 0) & align;
	int64_t in_last = (last + tail + r - 1) & align;

	if (d->need_dc_burst)
		measure_burst_dc_single(d, in_first, in_last, &dc_i, &dc_q);

	struct fir20_stream fs;
	int32_t wprev_r = 0, wprev_i = 0;
	int64_t in_pos = in_first;

	fir20_stream_init(&fs, in_first, first, r);
	while (in_pos < in_last && fs.out_n < max_out) {
		uint64_t seq = (uint64_t)(in_pos / ESB_SLICE_SAMPLES);
		int at = (int)(in_pos % ESB_SLICE_SAMPLES);
		int n = ESB_SLICE_SAMPLES - at;
		const uint32_t *w = esb_ring_slice(d->v, seq);

		for (int waited = 0; !w && !d->v->final && seq >= esb_ring_completed(d->v) && waited < WAIT_US;
		     waited += WAIT_STEP_US) {
			const struct timespec nap = { 0, WAIT_STEP_US * 1000L };

			nanosleep(&nap, NULL);
			w = esb_ring_slice(d->v, seq);
		}
		if (!w) {
			atomic_store_explicit(&d->lapped, seq < esb_ring_completed(d->v), memory_order_relaxed);
			break;
		}
		if (n > in_last - in_pos)
			n = (int)(in_last - in_pos);
		n &= ~(r - 1);
		if (n <= 0)
			break;

		const int16_t *c16 = d->nco_re16 + (in_pos % d->nco_n);
		const int16_t *s16 = d->nco_im16 + (in_pos % d->nco_n);
		int got;

		if (r == 8)
			got = cic8_chunk_single(w + at, n, c16, s16, d->need_dc, dc_i, dc_q,
						&wprev_r, &wprev_i, fs.re + fs.buf_n, fs.im + fs.buf_n);
		else
			got = cic4_chunk_single(w + at, n, c16, s16, d->need_dc, dc_i, dc_q,
						&wprev_r, &wprev_i, fs.re + fs.buf_n, fs.im + fs.buf_n);
		if (!esb_ring_slice(d->v, seq)) {
			atomic_store_explicit(&d->lapped, 1, memory_order_relaxed);
			break;
		}
		fs.buf_n += got;
		fir20_stream_drain(&fs, d->fir20, out, max_out);
		in_pos += n;
		atomic_fetch_add_explicit(&d->converted, (int64_t)n, memory_order_relaxed);
	}
	if (fs.out_n > 0 && out_start_sample)
		*out_start_sample = in_first + (int64_t)(5 * fs.k_start + (FIR20_TAPS / 2 - 1)) * (int64_t)r;
	return fs.out_n;
}

static int extract_cic_dual(struct esb_ddc *d, int64_t first, int64_t last, int rx_mode,
			    float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			    cf *out, int max_out, int64_t *out_start_sample)
{
	const int r = d->cic_r;
	const int shift = (r == 8) ? 3 : 2;
	const int64_t align = ~(int64_t)(r - 1);
	const int64_t lead = 30 * (int64_t)r;
	const int64_t tail = 35 * (int64_t)r;
	const int slice_samples = esb_ring_slice_samples(d->v);
	int64_t in_first = (first > lead ? first - lead : 0) & align;
	int64_t in_last = (last + tail + r - 1) & align;
	const int single_path = (rx_mode == ESB_DDC_PATH0 || rx_mode == ESB_DDC_PATH1);

	if (d->need_dc_burst)
		measure_burst_dc_dual(d, in_first, in_last, &dc0_i, &dc0_q, &dc1_i, &dc1_q);

	if (single_path) {
		const int path_idx = (rx_mode == ESB_DDC_PATH1) ? 1 : 0;
		const float sp_dci = path_idx ? dc1_i : dc0_i;
		const float sp_dcq = path_idx ? dc1_q : dc0_q;
		struct fir20_stream fs;
		int32_t wp0_r = 0, wp0_i = 0;
		int64_t in_pos = in_first;

		fir20_stream_init(&fs, in_first, first, r);
		while (in_pos < in_last && fs.out_n < max_out) {
			uint64_t seq = (uint64_t)(in_pos / slice_samples);
			int at = (int)(in_pos % slice_samples);
			int n = slice_samples - at;
			const uint32_t *w = esb_ring_slice(d->v, seq);

			for (int waited = 0; !w && !d->v->final && seq >= esb_ring_completed(d->v) && waited < WAIT_US;
			     waited += WAIT_STEP_US) {
				const struct timespec nap = { 0, WAIT_STEP_US * 1000L };

				nanosleep(&nap, NULL);
				w = esb_ring_slice(d->v, seq);
			}
			if (!w) {
				atomic_store_explicit(&d->lapped, seq < esb_ring_completed(d->v), memory_order_relaxed);
				break;
			}
			if (n > in_last - in_pos)
				n = (int)(in_last - in_pos);
			n &= ~(r - 1);
			if (n <= 0)
				break;

			const int16_t *c16 = d->nco_re16 + (in_pos % d->nco_n);
			const int16_t *s16 = d->nco_im16 + (in_pos % d->nco_n);
			int got;

			if (r == 8)
				got = cic8_chunk_dual_one_path(w + 2 * at, n, path_idx, c16, s16, d->need_dc,
							       sp_dci, sp_dcq,
							       &wp0_r, &wp0_i, fs.re + fs.buf_n, fs.im + fs.buf_n);
			else
				got = cic4_chunk_dual_one_path(w + 2 * at, n, path_idx, c16, s16, d->need_dc,
							       sp_dci, sp_dcq,
							       &wp0_r, &wp0_i, fs.re + fs.buf_n, fs.im + fs.buf_n);
			if (!esb_ring_slice(d->v, seq)) {
				atomic_store_explicit(&d->lapped, 1, memory_order_relaxed);
				break;
			}
			fs.buf_n += got;
			fir20_stream_drain(&fs, d->fir20, out, max_out);
			in_pos += n;
			atomic_fetch_add_explicit(&d->converted, (int64_t)n, memory_order_relaxed);
		}
		if (fs.out_n > 0 && out_start_sample)
			*out_start_sample = in_first + (int64_t)(5 * fs.k_start + (FIR20_TAPS / 2 - 1)) * (int64_t)r;
		return fs.out_n;
	}

	int need = (int)((in_last - in_first) >> shift) + 16;

	if (!ensure_c8_cap(d, need))
		return 0;

	int16_t *r0 = d->c8_re[0], *i0 = d->c8_im[0];
	int16_t *r1 = d->c8_re[1], *i1 = d->c8_im[1];
	int c8_n = 0;
	int32_t wp0_r = 0, wp0_i = 0, wp1_r = 0, wp1_i = 0;
	int64_t in_pos = in_first;

	while (in_pos < in_last) {
		uint64_t seq = (uint64_t)(in_pos / slice_samples);
		int at = (int)(in_pos % slice_samples);
		int n = slice_samples - at;
		const uint32_t *w = esb_ring_slice(d->v, seq);

		for (int waited = 0; !w && !d->v->final && seq >= esb_ring_completed(d->v) && waited < WAIT_US;
		     waited += WAIT_STEP_US) {
			const struct timespec nap = { 0, WAIT_STEP_US * 1000L };

			nanosleep(&nap, NULL);
			w = esb_ring_slice(d->v, seq);
		}
		if (!w) {
			atomic_store_explicit(&d->lapped, seq < esb_ring_completed(d->v), memory_order_relaxed);
			break;
		}
		if (n > in_last - in_pos)
			n = (int)(in_last - in_pos);
		n &= ~(r - 1);
		if (n <= 0)
			break;

		const int16_t *c16 = d->nco_re16 + (in_pos % d->nco_n);
		const int16_t *s16 = d->nco_im16 + (in_pos % d->nco_n);

		if (r == 8)
			c8_n += cic8_chunk_dual_rx(w + 2 * at, n, c16, s16, d->need_dc,
						   dc0_i, dc0_q, dc1_i, dc1_q,
						   &wp0_r, &wp0_i, r0 + c8_n, i0 + c8_n,
						   &wp1_r, &wp1_i, r1 + c8_n, i1 + c8_n);
		else
			c8_n += cic4_chunk_dual_rx(w + 2 * at, n, c16, s16, d->need_dc,
						   dc0_i, dc0_q, dc1_i, dc1_q,
						   &wp0_r, &wp0_i, r0 + c8_n, i0 + c8_n,
						   &wp1_r, &wp1_i, r1 + c8_n, i1 + c8_n);
		if (!esb_ring_slice(d->v, seq)) {
			atomic_store_explicit(&d->lapped, 1, memory_order_relaxed);
			break;
		}
		in_pos += n;
		atomic_fetch_add_explicit(&d->converted, (int64_t)n, memory_order_relaxed);
	}
	mrc_combine_c8(d, d->fir20[0], r0, i0, r1, i1, c8_n, rx_mode == ESB_DDC_ORTHO);
	return fir20_to_8(d->fir20, r0, i0, c8_n, in_first, first, r, out, max_out, out_start_sample);
}

void esb_ddc_extract2_dual(struct esb_ddc *d,
			   int ch0, int64_t first0, int64_t last0, int mode0, cf *out0, int max_out0,
			   int64_t *out_start0, int *n_out0,
			   int ch1, int64_t first1, int64_t last1, int mode1, cf *out1, int max_out1,
			   int64_t *out_start1, int *n_out1,
			   float dc0_i, float dc0_q, float dc1_i, float dc1_q)
{
	*n_out0 = 0;
	*n_out1 = 0;
	if (!d || !d->cic_r || mode0 == ESB_DDC_ORTHO || mode1 == ESB_DDC_ORTHO ||
	    ch0 < 0 || ch0 >= ESB_NCHAN || ch1 < 0 || ch1 >= ESB_NCHAN ||
	    max_out0 <= 0 || max_out1 <= 0 || last0 <= first0 || last1 <= first1) {
		*n_out0 = esb_ddc_extract_dual(d, ch0, first0, last0, mode0, dc0_i, dc0_q, dc1_i, dc1_q,
					       out0, max_out0, out_start0);
		*n_out1 = esb_ddc_extract_dual(d, ch1, first1, last1, mode1, dc0_i, dc0_q, dc1_i, dc1_q,
					       out1, max_out1, out_start1);
		return;
	}
	if (!d->v->dual_rx) {
		esb_ddc_extract2(d, ch0, first0, last0, out0, max_out0, out_start0, n_out0,
				 ch1, first1, last1, out1, max_out1, out_start1, n_out1, dc0_i, dc0_q);
		return;
	}
	const int r = d->cic_r;
	const int shift = (r == 8) ? 3 : 2;
	const int64_t align = ~(int64_t)(r - 1);
	const int64_t lead = 30 * (int64_t)r;
	const int64_t tail = 35 * (int64_t)r;
	int64_t max_span = (int64_t)llround(0.01 * d->fs);

	if (last0 - first0 > max_span)
		last0 = first0 + max_span;
	if (last1 - first1 > max_span)
		last1 = first1 + max_span;

	int64_t f0 = (first0 > lead ? first0 - lead : 0) & align;
	int64_t l0 = (last0 + tail + r - 1) & align;
	int64_t f1 = (first1 > lead ? first1 - lead : 0) & align;
	int64_t l1 = (last1 + tail + r - 1) & align;
	int64_t ov_f = f0 > f1 ? f0 : f1;
	int64_t ov_l = l0 < l1 ? l0 : l1;

	if (ov_l <= ov_f || !prepare_nco(d, ch0) || !prepare_nco(d, ch1)) {
		*n_out0 = esb_ddc_extract_dual(d, ch0, first0, last0, mode0, dc0_i, dc0_q, dc1_i, dc1_q,
					       out0, max_out0, out_start0);
		*n_out1 = esb_ddc_extract_dual(d, ch1, first1, last1, mode1, dc0_i, dc0_q, dc1_i, dc1_q,
					       out1, max_out1, out_start1);
		return;
	}
	struct nco_cached *nc0 = d->nco_cache[ch0];
	struct nco_cached *nc1 = d->nco_cache[ch1];
	int need0 = (int)((l0 - f0) >> shift) + 16;
	int need1 = (int)((l1 - f1) >> shift) + 16;

	if (!ensure_c8_cap(d, need0 > need1 ? need0 : need1))
		return;

	const int slice_samples = esb_ring_slice_samples(d->v);
	if (nc0->need_dc_burst || nc1->need_dc_burst) {
		int64_t df = f0 < f1 ? f0 : f1;
		int64_t dl = l0 > l1 ? l0 : l1;

		measure_burst_dc_dual(d, df, dl, &dc0_i, &dc0_q, &dc1_i, &dc1_q);
	}
	const int any_mrc = (mode0 == ESB_DDC_MRC || mode1 == ESB_DDC_MRC);
	const int p0_idx = (mode0 == ESB_DDC_PATH1) ? 1 : 0;
	const int p1_idx = (mode1 == ESB_DDC_PATH1) ? 1 : 0;
	const float c0_dci = p0_idx ? dc1_i : dc0_i, c0_dcq = p0_idx ? dc1_q : dc0_q;
	const float c1_dci = p1_idx ? dc1_i : dc0_i, c1_dcq = p1_idx ? dc1_q : dc0_q;

	atomic_store_explicit(&d->lapped, 0, memory_order_relaxed);
	int16_t *r0a = d->c8_re[0], *i0a = d->c8_im[0];
	int16_t *r0b = d->c8_re[1], *i0b = d->c8_im[1];
	int16_t *r1a = d->c8_re[2], *i1a = d->c8_im[2];
	int16_t *r1b = d->c8_re[3], *i1b = d->c8_im[3];
	int n0 = 0, n1 = 0;
	int32_t wp0ar = 0, wp0ai = 0, wp0br = 0, wp0bi = 0;
	int32_t wp1ar = 0, wp1ai = 0, wp1br = 0, wp1bi = 0;
	int64_t u_first = f0 < f1 ? f0 : f1;
	int64_t u_last = l0 > l1 ? l0 : l1;
	int64_t pos = u_first;

	while (pos < u_last) {
		uint64_t seq = (uint64_t)(pos / slice_samples);
		int at = (int)(pos % slice_samples);
		int n = slice_samples - at;
		const uint32_t *w = esb_ring_slice(d->v, seq);

		for (int waited = 0; !w && !d->v->final && seq >= esb_ring_completed(d->v) && waited < WAIT_US;
		     waited += WAIT_STEP_US) {
			const struct timespec nap = { 0, WAIT_STEP_US * 1000L };

			nanosleep(&nap, NULL);
			w = esb_ring_slice(d->v, seq);
		}
		if (!w) {
			atomic_store_explicit(&d->lapped, seq < esb_ring_completed(d->v), memory_order_relaxed);
			break;
		}
		if (n > u_last - pos)
			n = (int)(u_last - pos);
		n &= ~(r - 1);
		if (n <= 0)
			break;

		int64_t cur = pos;
		int64_t end = pos + n;
		int64_t conv_add = 0;

		while (cur < end) {
			int a0 = (cur >= f0 && cur < l0);
			int a1 = (cur >= f1 && cur < l1);
			int64_t next = end;

			if (!a0 && f0 > cur && f0 < next) next = f0;
			if (a0 && l0 > cur && l0 < next) next = l0;
			if (!a1 && f1 > cur && f1 < next) next = f1;
			if (a1 && l1 > cur && l1 < next) next = l1;
			int seg = (int)(next - cur);
			const uint32_t *xp = w + 2 * ((int)(cur - pos) + at);

			if (a0 && a1) {
				int got;

				if (any_mrc) {
					if (r == 8)
						got = cic8_chunk_dual_2ch_mrc(
							xp, seg,
							mode0, nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n), nc0->need_dc,
							mode1, nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n), nc1->need_dc,
							dc0_i, dc0_q, dc1_i, dc1_q,
							&wp0ar, &wp0ai, r0a + n0, i0a + n0,
							&wp0br, &wp0bi, r0b + n0, i0b + n0,
							&wp1ar, &wp1ai, r1a + n1, i1a + n1,
							&wp1br, &wp1bi, r1b + n1, i1b + n1);
					else
						got = cic4_chunk_dual_2ch_mrc(
							xp, seg,
							mode0, nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n), nc0->need_dc,
							mode1, nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n), nc1->need_dc,
							dc0_i, dc0_q, dc1_i, dc1_q,
							&wp0ar, &wp0ai, r0a + n0, i0a + n0,
							&wp0br, &wp0bi, r0b + n0, i0b + n0,
							&wp1ar, &wp1ai, r1a + n1, i1a + n1,
							&wp1br, &wp1bi, r1b + n1, i1b + n1);
				} else {
					if (r == 8)
						got = cic8_chunk_dual_2ch(
							xp, seg,
							p0_idx, nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n),
							nc0->need_dc, c0_dci, c0_dcq,
							p1_idx, nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n),
							nc1->need_dc, c1_dci, c1_dcq,
							&wp0ar, &wp0ai, r0a + n0, i0a + n0,
							&wp1ar, &wp1ai, r1a + n1, i1a + n1);
					else
						got = cic4_chunk_dual_2ch(
							xp, seg,
							p0_idx, nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n),
							nc0->need_dc, c0_dci, c0_dcq,
							p1_idx, nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n),
							nc1->need_dc, c1_dci, c1_dcq,
							&wp0ar, &wp0ai, r0a + n0, i0a + n0,
							&wp1ar, &wp1ai, r1a + n1, i1a + n1);
				}
				n0 += got;
				n1 += got;
				conv_add += (int64_t)seg * 2;
			} else if (a0) {
				if (mode0 == ESB_DDC_MRC) {
					if (r == 8)
						n0 += cic8_chunk_dual_rx(xp, seg,
									 nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n),
									 nc0->need_dc, dc0_i, dc0_q, dc1_i, dc1_q,
									 &wp0ar, &wp0ai, r0a + n0, i0a + n0,
									 &wp0br, &wp0bi, r0b + n0, i0b + n0);
					else
						n0 += cic4_chunk_dual_rx(xp, seg,
									 nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n),
									 nc0->need_dc, dc0_i, dc0_q, dc1_i, dc1_q,
									 &wp0ar, &wp0ai, r0a + n0, i0a + n0,
									 &wp0br, &wp0bi, r0b + n0, i0b + n0);
				} else {
					if (r == 8)
						n0 += cic8_chunk_dual_one_path(xp, seg, p0_idx,
									       nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n),
									       nc0->need_dc, c0_dci, c0_dcq,
									       &wp0ar, &wp0ai, r0a + n0, i0a + n0);
					else
						n0 += cic4_chunk_dual_one_path(xp, seg, p0_idx,
									       nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n),
									       nc0->need_dc, c0_dci, c0_dcq,
									       &wp0ar, &wp0ai, r0a + n0, i0a + n0);
				}
				conv_add += seg;
			} else if (a1) {
				if (mode1 == ESB_DDC_MRC) {
					if (r == 8)
						n1 += cic8_chunk_dual_rx(xp, seg,
									 nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n),
									 nc1->need_dc, dc0_i, dc0_q, dc1_i, dc1_q,
									 &wp1ar, &wp1ai, r1a + n1, i1a + n1,
									 &wp1br, &wp1bi, r1b + n1, i1b + n1);
					else
						n1 += cic4_chunk_dual_rx(xp, seg,
									 nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n),
									 nc1->need_dc, dc0_i, dc0_q, dc1_i, dc1_q,
									 &wp1ar, &wp1ai, r1a + n1, i1a + n1,
									 &wp1br, &wp1bi, r1b + n1, i1b + n1);
				} else {
					if (r == 8)
						n1 += cic8_chunk_dual_one_path(xp, seg, p1_idx,
									       nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n),
									       nc1->need_dc, c1_dci, c1_dcq,
									       &wp1ar, &wp1ai, r1a + n1, i1a + n1);
					else
						n1 += cic4_chunk_dual_one_path(xp, seg, p1_idx,
									       nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n),
									       nc1->need_dc, c1_dci, c1_dcq,
									       &wp1ar, &wp1ai, r1a + n1, i1a + n1);
				}
				conv_add += seg;
			}
			cur = next;
		}
		if (!esb_ring_slice(d->v, seq)) {
			atomic_store_explicit(&d->lapped, 1, memory_order_relaxed);
			break;
		}
		pos = end;
		if (conv_add > 0)
			atomic_fetch_add_explicit(&d->converted, conv_add, memory_order_relaxed);
	}
	if (mode0 == ESB_DDC_MRC)
		mrc_combine_c8(d, d->fir20[0], r0a, i0a, r0b, i0b, n0, 0);
	*n_out0 = fir20_to_8(d->fir20, r0a, i0a, n0, f0, first0, r, out0, max_out0, out_start0);
	if (mode1 == ESB_DDC_MRC)
		mrc_combine_c8(d, d->fir20[0], r1a, i1a, r1b, i1b, n1, 0);
	*n_out1 = fir20_to_8(d->fir20, r1a, i1a, n1, f1, first1, r, out1, max_out1, out_start1);
}

void esb_ddc_extract2(struct esb_ddc *d,
		      int ch0, int64_t first0, int64_t last0, cf *out0, int max_out0,
		      int64_t *out_start0, int *n_out0,
		      int ch1, int64_t first1, int64_t last1, cf *out1, int max_out1,
		      int64_t *out_start1, int *n_out1,
		      float dc_i, float dc_q)
{
	*n_out0 = 0;
	*n_out1 = 0;
	if (!d || !d->cic_r || d->v->dual_rx || ch0 < 0 || ch0 >= ESB_NCHAN || ch1 < 0 || ch1 >= ESB_NCHAN ||
	    max_out0 <= 0 || max_out1 <= 0 || last0 <= first0 || last1 <= first1) {
		*n_out0 = esb_ddc_extract(d, ch0, first0, last0, dc_i, dc_q, out0, max_out0, out_start0);
		*n_out1 = esb_ddc_extract(d, ch1, first1, last1, dc_i, dc_q, out1, max_out1, out_start1);
		return;
	}
	const int r = d->cic_r;
	const int shift = (r == 8) ? 3 : 2;
	const int64_t align = ~(int64_t)(r - 1);
	const int64_t lead = 30 * (int64_t)r;
	const int64_t tail = 35 * (int64_t)r;
	int64_t max_span = (int64_t)llround(0.01 * d->fs);

	if (last0 - first0 > max_span)
		last0 = first0 + max_span;
	if (last1 - first1 > max_span)
		last1 = first1 + max_span;

	int64_t f0 = (first0 > lead ? first0 - lead : 0) & align;
	int64_t l0 = (last0 + tail + r - 1) & align;
	int64_t f1 = (first1 > lead ? first1 - lead : 0) & align;
	int64_t l1 = (last1 + tail + r - 1) & align;
	int64_t ov_f = f0 > f1 ? f0 : f1;
	int64_t ov_l = l0 < l1 ? l0 : l1;

	if (ov_l <= ov_f || !prepare_nco(d, ch0) || !prepare_nco(d, ch1)) {
		*n_out0 = esb_ddc_extract(d, ch0, first0, last0, dc_i, dc_q, out0, max_out0, out_start0);
		*n_out1 = esb_ddc_extract(d, ch1, first1, last1, dc_i, dc_q, out1, max_out1, out_start1);
		return;
	}
	struct nco_cached *nc0 = d->nco_cache[ch0];
	struct nco_cached *nc1 = d->nco_cache[ch1];
	int need0 = (int)((l0 - f0) >> shift) + 16;
	int need1 = (int)((l1 - f1) >> shift) + 16;

	if (!ensure_c8_cap(d, need0 > need1 ? need0 : need1))
		return;

	atomic_store_explicit(&d->lapped, 0, memory_order_relaxed);
	int16_t *r0 = d->c8_re[0], *i0 = d->c8_im[0];
	int16_t *r1 = d->c8_re[1], *i1 = d->c8_im[1];
	int n0 = 0, n1 = 0;
	int32_t wp0r = 0, wp0i = 0, wp1r = 0, wp1i = 0;
	int64_t u_first = f0 < f1 ? f0 : f1;
	int64_t u_last = l0 > l1 ? l0 : l1;

	if (nc0->need_dc_burst || nc1->need_dc_burst)
		measure_burst_dc_single(d, u_first, u_last, &dc_i, &dc_q);
	int64_t pos = u_first;

	while (pos < u_last) {
		uint64_t seq = (uint64_t)(pos / ESB_SLICE_SAMPLES);
		int at = (int)(pos % ESB_SLICE_SAMPLES);
		int n = ESB_SLICE_SAMPLES - at;
		const uint32_t *w = esb_ring_slice(d->v, seq);

		for (int waited = 0; !w && !d->v->final && seq >= esb_ring_completed(d->v) && waited < WAIT_US;
		     waited += WAIT_STEP_US) {
			const struct timespec nap = { 0, WAIT_STEP_US * 1000L };

			nanosleep(&nap, NULL);
			w = esb_ring_slice(d->v, seq);
		}
		if (!w) {
			atomic_store_explicit(&d->lapped, seq < esb_ring_completed(d->v), memory_order_relaxed);
			break;
		}
		if (n > u_last - pos)
			n = (int)(u_last - pos);
		n &= ~(r - 1);
		if (n <= 0)
			break;

		/* Partition slice [pos, pos+n) by active channel boundaries {f0, l0, f1, l1}. */
		int64_t cur = pos;
		int64_t end = pos + n;
		int64_t conv_add = 0;

		while (cur < end) {
			int a0 = (cur >= f0 && cur < l0);
			int a1 = (cur >= f1 && cur < l1);
			int64_t next = end;

			if (!a0 && f0 > cur && f0 < next) next = f0;
			if (a0 && l0 > cur && l0 < next) next = l0;
			if (!a1 && f1 > cur && f1 < next) next = f1;
			if (a1 && l1 > cur && l1 < next) next = l1;
			int seg = (int)(next - cur);
			const uint32_t *xp = w + (int)(cur - pos) + at;

			if (a0 && a1) {
				int got = (r == 8)
					? cic8_chunk_dual(xp, seg,
							  nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n), nc0->need_dc,
							  nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n), nc1->need_dc,
							  dc_i, dc_q,
							  &wp0r, &wp0i, r0 + n0, i0 + n0,
							  &wp1r, &wp1i, r1 + n1, i1 + n1)
					: cic4_chunk_dual(xp, seg,
							  nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n), nc0->need_dc,
							  nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n), nc1->need_dc,
							  dc_i, dc_q,
							  &wp0r, &wp0i, r0 + n0, i0 + n0,
							  &wp1r, &wp1i, r1 + n1, i1 + n1);
				n0 += got;
				n1 += got;
				conv_add += (int64_t)seg * 2;
			} else if (a0) {
				n0 += (r == 8)
					? cic8_chunk_single(xp, seg,
							    nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n), nc0->need_dc,
							    dc_i, dc_q, &wp0r, &wp0i, r0 + n0, i0 + n0)
					: cic4_chunk_single(xp, seg,
							    nc0->re16 + (cur % nc0->nco_n), nc0->im16 + (cur % nc0->nco_n), nc0->need_dc,
							    dc_i, dc_q, &wp0r, &wp0i, r0 + n0, i0 + n0);
				conv_add += seg;
			} else if (a1) {
				n1 += (r == 8)
					? cic8_chunk_single(xp, seg,
							    nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n), nc1->need_dc,
							    dc_i, dc_q, &wp1r, &wp1i, r1 + n1, i1 + n1)
					: cic4_chunk_single(xp, seg,
							    nc1->re16 + (cur % nc1->nco_n), nc1->im16 + (cur % nc1->nco_n), nc1->need_dc,
							    dc_i, dc_q, &wp1r, &wp1i, r1 + n1, i1 + n1);
				conv_add += seg;
			}
			cur = next;
		}
		if (!esb_ring_slice(d->v, seq)) {
			atomic_store_explicit(&d->lapped, 1, memory_order_relaxed);
			break;
		}
		pos = end;
		if (conv_add > 0)
			atomic_fetch_add_explicit(&d->converted, conv_add, memory_order_relaxed);
	}
	*n_out0 = fir20_to_8(d->fir20, r0, i0, n0, f0, first0, r, out0, max_out0, out_start0);
	*n_out1 = fir20_to_8(d->fir20, r1, i1, n1, f1, first1, r, out1, max_out1, out_start1);
}

int esb_ddc_lapped(const struct esb_ddc *d)
{
	return atomic_load_explicit(&d->lapped, memory_order_relaxed);
}

int64_t esb_ddc_converted(const struct esb_ddc *d)
{
	return atomic_load_explicit(&d->converted, memory_order_relaxed);
}

static int extract_hb_path(struct esb_ddc *d, int path_idx, int64_t first, int64_t last,
			   float dc_i, float dc_q, cf *out, int max_out, int64_t *out_start_sample)
{
	const int dual = d->v->dual_rx ? 1 : 0;
	const int slice_samples = esb_ring_slice_samples(d->v);
	int64_t in_first, in_pos, in_last;
	int mid_n = 0, out_n = 0;

	reset_stages(d);

	in_first = first > LEAD_SAMPLES ? first - LEAD_SAMPLES : 0;
	in_first -= in_first % d->decim;
	in_pos = in_first;
	in_last = last + d->delay + (int64_t)(RESAMP_TAPS * d->decim);
	in_last += (d->decim - (in_last % d->decim)) % d->decim;

	int64_t need_mid = (in_last - in_first) / d->decim + 64;

	if (need_mid > d->mid_cap) {
		float *nre = realloc(d->mid_re, (size_t)need_mid * sizeof(float));
		float *nim = realloc(d->mid_im, (size_t)need_mid * sizeof(float));

		if (!nre || !nim) {
			if (nre)
				d->mid_re = nre;
			if (nim)
				d->mid_im = nim;
			return 0;
		}
		d->mid_re = nre;
		d->mid_im = nim;
		d->mid_cap = (int)need_mid;
	}

	while (in_pos < in_last) {
		struct stage *s0 = &d->st[0];
		uint64_t seq = (uint64_t)(in_pos / slice_samples);
		int at = (int)(in_pos % slice_samples);
		int n = slice_samples - at;
		const uint32_t *w = esb_ring_slice(d->v, seq);

		for (int waited = 0; !w && !d->v->final && seq >= esb_ring_completed(d->v) && waited < WAIT_US;
		     waited += WAIT_STEP_US) {
			const struct timespec nap = { 0, WAIT_STEP_US * 1000L };

			nanosleep(&nap, NULL);
			w = esb_ring_slice(d->v, seq);
		}
		if (!w) {
			atomic_store_explicit(&d->lapped, seq < esb_ring_completed(d->v), memory_order_relaxed);
			break;
		}
		if (n > in_last - in_pos)
			n = (int)(in_last - in_pos);
		n -= n % d->decim;
		if (n <= 0)
			break;

		int m;

		{
			const float *restrict c = d->nco_re + (in_pos % d->nco_n);
			const float *restrict sn = d->nco_im + (in_pos % d->nco_n);
			float *restrict ev_re = s0->ev_re + 2 * s0->n_side - 1;
			float *restrict od_re = s0->od_re + s0->n_side;
			float *restrict ev_im = s0->ev_im + 2 * s0->n_side - 1;
			float *restrict od_im = s0->od_im + s0->n_side;
			int i = 0, k = 0;

			if (dual) {
				const uint32_t *restrict x = w + 2 * at;
				const int p_off = path_idx ? 2 : 0;

				for (; i < n; i += 2, k++) {
					uint32_t w0 = x[2 * i + p_off], w1 = x[2 * i + p_off + 1];
					float vi0 = (float)((int32_t)(w0 << 2) >> 18) - dc_i;
					float vq0 = (float)((int32_t)(w0 << 18) >> 18) - dc_q;
					float vi1 = (float)((int32_t)(w1 << 2) >> 18) - dc_i;
					float vq1 = (float)((int32_t)(w1 << 18) >> 18) - dc_q;

					ev_re[k] = vi0 * c[i] - vq0 * sn[i];
					ev_im[k] = vi0 * sn[i] + vq0 * c[i];
					od_re[k] = vi1 * c[i + 1] - vq1 * sn[i + 1];
					od_im[k] = vi1 * sn[i + 1] + vq1 * c[i + 1];
				}
			} else {
				const uint32_t *restrict x = w + at;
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
					float32x4_t c0 = vld1q_f32(c + i), s0v = vld1q_f32(sn + i);
					float32x4_t c1 = vld1q_f32(c + i + 4), s1v = vld1q_f32(sn + i + 4);
					float32x4_t mr0 = vfmsq_f32(vmulq_f32(vi0, c0), vq0, s0v);
					float32x4_t mi0 = vfmaq_f32(vmulq_f32(vi0, s0v), vq0, c0);
					float32x4_t mr1 = vfmsq_f32(vmulq_f32(vi1, c1), vq1, s1v);
					float32x4_t mi1 = vfmaq_f32(vmulq_f32(vi1, s1v), vq1, c1);

					vst1q_f32(ev_re + k, vuzp1q_f32(mr0, mr1));
					vst1q_f32(od_re + k, vuzp2q_f32(mr0, mr1));
					vst1q_f32(ev_im + k, vuzp1q_f32(mi0, mi1));
					vst1q_f32(od_im + k, vuzp2q_f32(mi0, mi1));
				}
#endif
				for (; i < n; i += 2, k++) {
					uint32_t w0 = x[i], w1 = x[i + 1];
					float vi0 = (float)((int32_t)(w0 << 2) >> 18) - dc_i;
					float vq0 = (float)((int32_t)(w0 << 18) >> 18) - dc_q;
					float vi1 = (float)((int32_t)(w1 << 2) >> 18) - dc_i;
					float vq1 = (float)((int32_t)(w1 << 18) >> 18) - dc_q;

					ev_re[k] = vi0 * c[i] - vq0 * sn[i];
					ev_im[k] = vi0 * sn[i] + vq0 * c[i];
					od_re[k] = vi1 * c[i + 1] - vq1 * sn[i + 1];
					od_im[k] = vi1 * sn[i + 1] + vq1 * c[i + 1];
				}
			}
			m = n / 2;
		}

		if (!esb_ring_slice(d->v, seq)) {
			atomic_store_explicit(&d->lapped, 1, memory_order_relaxed);
			break;
		}
		in_pos += n;
		if (path_idx == 0)
			atomic_fetch_add_explicit(&d->converted, (int64_t)n, memory_order_relaxed);

		for (int i = 0; i < d->n_stages; i++, m /= 2) {
			struct stage *s = &d->st[i];
			struct stage *next = i + 1 < d->n_stages ? &d->st[i + 1] : NULL;

			if (!next) {
				halve(s, m, d->mid_re + mid_n, d->mid_im + mid_n);
				mid_n += m;
				break;
			}
			halve(s, m, d->tmp_re, d->tmp_im);
			pairs(d->tmp_re, m / 2, next->ev_re + 2 * next->n_side - 1, next->od_re + next->n_side);
			pairs(d->tmp_im, m / 2, next->ev_im + 2 * next->n_side - 1, next->od_im + next->n_side);
		}
	}

	if (mid_n <= RESAMP_TAPS)
		return 0;

	/* Exact 5:4 polyphase resample from 10.0 Msps -> 8.0 Msps (step = 5/4 = 1.25). */
	int64_t start_q = (int64_t)llround(((double)(first - in_first + d->delay) / (double)d->decim) * 4.0);

	if (start_q < (int64_t)(RESAMP_HALF * 4))
		start_q = (int64_t)(RESAMP_HALF * 4);
	if (out_start_sample)
		*out_start_sample = in_first + (int64_t)llround(((double)start_q / 4.0) * (double)d->decim) - d->delay;

	int64_t q = start_q;
	int64_t end_q = (int64_t)(mid_n - RESAMP_HALF - 1) * 4;

#if defined(__ARM_NEON)
	/* Pairwise 2-output NEON resampler: halves horizontal reduction stalls and writes 2 cf at once. */
	float *out_f = (float *)(void *)out;

	while (q + 5 <= end_q && out_n + 2 <= max_out) {
		int idx0 = (int)(q >> 2), ph0 = (int)(q & 3);
		int idx1 = (int)((q + 5) >> 2), ph1 = (int)((q + 5) & 3);

		if (idx0 - RESAMP_HALF + 1 < 0 || idx1 + RESAMP_HALF >= mid_n)
			break;
		const float *h0 = d->resamp[ph0], *h1 = d->resamp[ph1];
		const float *r0 = d->mid_re + (idx0 - RESAMP_HALF + 1);
		const float *i0 = d->mid_im + (idx0 - RESAMP_HALF + 1);
		const float *r1 = d->mid_re + (idx1 - RESAMP_HALF + 1);
		const float *i1 = d->mid_im + (idx1 - RESAMP_HALF + 1);
		float32x4_t vr0 = vdupq_n_f32(0.0f), vi0 = vdupq_n_f32(0.0f);
		float32x4_t vr1 = vdupq_n_f32(0.0f), vi1 = vdupq_n_f32(0.0f);

		for (int k = 0; k < RESAMP_TAPS; k += 4) {
			float32x4_t hv0 = vld1q_f32(h0 + k);
			float32x4_t hv1 = vld1q_f32(h1 + k);

			vr0 = vmlaq_f32(vr0, hv0, vld1q_f32(r0 + k));
			vi0 = vmlaq_f32(vi0, hv0, vld1q_f32(i0 + k));
			vr1 = vmlaq_f32(vr1, hv1, vld1q_f32(r1 + k));
			vi1 = vmlaq_f32(vi1, hv1, vld1q_f32(i1 + k));
		}
		float32x4_t p0 = vpaddq_f32(vr0, vi0);
		float32x4_t p1 = vpaddq_f32(vr1, vi1);

		vst1q_f32(out_f + 2 * out_n, vpaddq_f32(p0, p1));
		out_n += 2;
		q += 10;
	}
#endif
	while (q <= end_q && out_n < max_out) {
		int idx = (int)(q >> 2);
		int phase = (int)(q & 3);

		if (idx - RESAMP_HALF + 1 < 0 || idx + RESAMP_HALF >= mid_n)
			break;
		const float *h = d->resamp[phase];
		const float *re = d->mid_re + (idx - RESAMP_HALF + 1);
		const float *im = d->mid_im + (idx - RESAMP_HALF + 1);
		float acc_re = 0.0f, acc_im = 0.0f;

		for (int k = 0; k < RESAMP_TAPS; k++) {
			acc_re += h[k] * re[k];
			acc_im += h[k] * im[k];
		}
		out[out_n++] = acc_re + I * acc_im;
		q += 5;				/* +1.25 input samples per output sample */
	}
	return out_n;
}

int esb_ddc_extract_dual(struct esb_ddc *d, int channel, int64_t first, int64_t last,
			 int rx_mode, float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			 cf *out, int max_out, int64_t *out_start_sample)
{
	if (!d || channel < 0 || channel >= ESB_NCHAN || max_out <= 0 || last <= first)
		return 0;
	{
		int64_t max_span = (int64_t)llround(0.01 * d->fs);	/* cap at 10 ms */

		if (last - first > max_span)
			last = first + max_span;
	}
	if (!prepare_nco(d, channel))
		return 0;
	atomic_store_explicit(&d->lapped, 0, memory_order_relaxed);
	if (d->cic_r) {
		if (d->v->dual_rx)
			return extract_cic_dual(d, first, last, rx_mode, dc0_i, dc0_q, dc1_i, dc1_q,
						out, max_out, out_start_sample);
		return extract_cic(d, first, last, dc0_i, dc0_q, out, max_out, out_start_sample);
	}
	if (!d->v->dual_rx || rx_mode == ESB_DDC_PATH0)
		return extract_hb_path(d, 0, first, last, dc0_i, dc0_q, out, max_out, out_start_sample);
	if (rx_mode == ESB_DDC_PATH1)
		return extract_hb_path(d, 1, first, last, dc1_i, dc1_q, out, max_out, out_start_sample);
	if (!ensure_mrc_cap(d, max_out))
		return 0;
	int n0 = extract_hb_path(d, 0, first, last, dc0_i, dc0_q, out, max_out, out_start_sample);
	int n1 = extract_hb_path(d, 1, first, last, dc1_i, dc1_q, d->mrc_tmp, max_out, NULL);
	int nm = n0 < n1 ? n0 : n1;

	if (nm > 0)
		mrc_combine(d, out, d->mrc_tmp, nm, rx_mode == ESB_DDC_ORTHO);
	return nm;
}

int esb_ddc_extract(struct esb_ddc *d, int channel, int64_t first, int64_t last, float dc_i, float dc_q,
		    cf *out, int max_out, int64_t *out_start_sample)
{
	return esb_ddc_extract_dual(d, channel, first, last, ESB_DDC_MRC, dc_i, dc_q, dc_i, dc_q,
				    out, max_out, out_start_sample);
}
