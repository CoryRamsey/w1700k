// SPDX-License-Identifier: MIT
/* GFSK non-coherent quadrature discriminator and symbol slicer for ESB / XN297 (esb.h).
 *
 * Computes instantaneous frequency via fast arg(x[n] * conj(x[n-1])) ONCE per burst (4-lane
 * ARM64 NEON vectorized), estimates CFO via 2-means FSK rail midpoint clustering over active-
 * envelope samples [act_first, act_last], and slices each candidate symbol rate using a single
 * O(N) sliding-window pass over the active window.
 */
#include <math.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include "esb.h"

#define MAX_SPS 32

/* Fast rational atan2f approximation (max error < 0.005 rad = 0.28 deg, ~8x faster than libm). */
static inline float fast_atan2f(float y, float x)
{
	const float pi = 3.14159265f;
	const float pi2 = 1.57079633f;
	float ax = fabsf(x), ay = fabsf(y);

	if (ax < 1e-20f && ay < 1e-20f)
		return 0.0f;
	float a = (ax < ay) ? (ax / ay) : (ay / ax);
	float s = a * a;
	float r = ((-0.0464964749f * s + 0.15931422f) * s - 0.327622764f) * s * a + a;

	if (ay > ax)
		r = pi2 - r;
	if (x < 0.0f)
		r = pi - r;
	return y < 0.0f ? -r : r;
}

#if defined(__ARM_NEON)
static inline float32x4_t neon_atan2f(float32x4_t y, float32x4_t x)
{
	const float32x4_t v_zero = vdupq_n_f32(0.0f);
	const float32x4_t v_eps = vdupq_n_f32(1e-20f);
	const float32x4_t v_pi = vdupq_n_f32(3.14159265f);
	const float32x4_t v_pi2 = vdupq_n_f32(1.57079633f);
	const float32x4_t c0 = vdupq_n_f32(-0.0464964749f);
	const float32x4_t c1 = vdupq_n_f32(0.15931422f);
	const float32x4_t c2 = vdupq_n_f32(-0.327622764f);

	float32x4_t ax = vabsq_f32(x);
	float32x4_t ay = vabsq_f32(y);
	float32x4_t mn = vminq_f32(ax, ay);
	float32x4_t mx = vmaxq_f32(ax, ay);
	float32x4_t denom = vmaxq_f32(mx, v_eps);
	/* 1 Newton-Raphson step -> ~16-bit reciprocal accuracy (exceeds 0.005 rad polynomial). */
	float32x4_t inv = vrecpeq_f32(denom);

	inv = vmulq_f32(inv, vrecpsq_f32(denom, inv));
	float32x4_t a = vmulq_f32(mn, inv);
	float32x4_t s = vmulq_f32(a, a);
	float32x4_t poly = vmlaq_f32(c2, s, vmlaq_f32(c1, s, c0));
	float32x4_t r = vmlaq_f32(a, vmulq_f32(poly, s), a);

	r = vbslq_f32(vcgtq_f32(ay, ax), vsubq_f32(v_pi2, r), r);
	r = vbslq_f32(vcltq_f32(x, v_zero), vsubq_f32(v_pi, r), r);
	r = vbslq_f32(vcltq_f32(y, v_zero), vnegq_f32(r), r);
	return vbslq_f32(vcltq_f32(mx, v_eps), v_zero, r);
}
#endif

static void seg_estimate(const float *freq, const float *pwr, int lo, int hi,
			 int *act_first_out, int *act_last_out,
			 double *mean_freq_out, float *mean_pwr_out, float *p_thr_out)
{
	float peak_p = 0.0f;

	for (int i = lo; i < hi; i++)
		if (pwr[i] > peak_p)
			peak_p = pwr[i];

	float p_thr = 0.12f * peak_p;
	float p_sum = 0.0f, f_sum = 0.0f;
	float f_min = 1e9f, f_max = -1e9f;
	int active_n = 0, valid_f_n = 0, act_first = lo, act_last = hi;

	while (act_first < hi && pwr[act_first] < p_thr)
		act_first++;
	while (act_last > act_first && pwr[act_last - 1] < p_thr)
		act_last--;
	if (act_first >= act_last) {
		act_first = lo;
		act_last = hi;
	}
	/* Stride to ~1000..2048 representative active samples using an odd stride coprime to
	 * 2/4/5/8/32 (preventing harmonic aliasing with sps or periodic packet spacings) and
	 * copy valid frequencies into an L1-resident buffer so 2-means runs in ~60 us. */
	int act_len = act_last - act_first;
	int step = act_len > 2048 ? (((act_len + 2047) / 2048) | 1) : 1;

	if (step > 1 && (step % 5) == 0)
		step += 2;
	float fbuf[2048];

	for (int i = act_first; i < act_last; i += step) {
		if (pwr[i] >= p_thr) {
			float f = freq[i];

			p_sum += pwr[i];
			active_n++;
			/* Ignore +-pi phase-wrap / inter-packet PA-turnaround spikes (> 1.5 MHz). */
			if (fabsf(f) <= 1.2f && valid_f_n < 2048) {
				fbuf[valid_f_n++] = f;
				f_sum += f;
				if (f < f_min)
					f_min = f;
				if (f > f_max)
					f_max = f;
			}
		}
	}

	double mean = 0.0;

	if (valid_f_n >= 4 && f_max > f_min + 1e-4f) {
		/* Initialize 2-means at the outlier-trimmed sample mean (NOT 0.5*(f_min+f_max),
		 * which a single +pi turnaround spike shifts into an empty region so 2-means
		 * clusters {all FSK bits} vs {spikes} and ruins CFO for the entire burst!). */
		float mid = f_sum / (float)valid_f_n;

		for (int iter = 0; iter < 8; iter++) {
			float lo_s = 0.0f, hi_s = 0.0f;
			int lo_n = 0, hi_n = 0;
			float max_dev = iter == 0 ? 1.2f : 0.60f;
			float dead = iter >= 2 ? 0.04f : 0.0f;

			for (int i = 0; i < valid_f_n; i++) {
				float f = fbuf[i];
				float d = fabsf(f - mid);

				if (d > max_dev || d < dead)
					continue;
				if (f <= mid) {
					lo_s += f;
					lo_n++;
				} else {
					hi_s += f;
					hi_n++;
				}
			}
			if (lo_n == 0 || hi_n == 0)
				break;
			float next_mid = 0.5f * (lo_s / (float)lo_n + hi_s / (float)hi_n);
			float delta = fabsf(next_mid - mid);

			mid = next_mid;
			if (iter >= 1 && delta < 0.002f)
				break;
		}
		mean = (double)mid;
	}

	if (mean_freq_out)
		*mean_freq_out = mean;
	if (mean_pwr_out)
		*mean_pwr_out = active_n > 0 ? (p_sum / (float)active_n) : 0.0f;
	if (p_thr_out)
		*p_thr_out = p_thr;
	if (act_first_out)
		*act_first_out = act_first;
	if (act_last_out)
		*act_last_out = act_last;
}

int esb_demod_prep(const cf *iq, int nsamp, float *freq, float *pwr,
		   double *mean_freq, float *mean_pwr, float *p_thr_out,
		   int *act_first_out, int *act_last_out)
{
	if (!iq || !freq || !pwr || nsamp < 4) {
		if (mean_freq)
			*mean_freq = 0.0;
		if (mean_pwr)
			*mean_pwr = 0.0f;
		if (p_thr_out)
			*p_thr_out = 0.0f;
		if (act_first_out)
			*act_first_out = 0;
		if (act_last_out)
			*act_last_out = 0;
		return 0;
	}

	int nf = nsamp - 1;
	int n = 0;

#if defined(__ARM_NEON)
	const float *iqf = (const float *)(const void *)iq;

	if (nf >= 8) {
		float32x4x2_t prev = vld2q_f32(iqf);

		for (; n + 8 <= nf; n += 4) {
			float32x4x2_t nxt = vld2q_f32(iqf + 2 * (n + 4));
			float32x4_t cur_r = vextq_f32(prev.val[0], nxt.val[0], 1);
			float32x4_t cur_i = vextq_f32(prev.val[1], nxt.val[1], 1);
			float32x4_t re = vmlaq_f32(vmulq_f32(cur_r, prev.val[0]), cur_i, prev.val[1]);
			float32x4_t im = vmlsq_f32(vmulq_f32(cur_i, prev.val[0]), cur_r, prev.val[1]);
			float32x4_t pv = vmlaq_f32(vmulq_f32(cur_r, cur_r), cur_i, cur_i);

			vst1q_f32(freq + n, neon_atan2f(im, re));
			vst1q_f32(pwr + n, pv);
			prev = nxt;
		}
	}
	for (; n + 4 <= nf; n += 4) {
		float32x4x2_t prev = vld2q_f32(iqf + 2 * n);
		float32x4x2_t cur = vld2q_f32(iqf + 2 * (n + 1));
		float32x4_t re = vmlaq_f32(vmulq_f32(cur.val[0], prev.val[0]), cur.val[1], prev.val[1]);
		float32x4_t im = vmlsq_f32(vmulq_f32(cur.val[1], prev.val[0]), cur.val[0], prev.val[1]);
		float32x4_t pv = vmlaq_f32(vmulq_f32(cur.val[0], cur.val[0]), cur.val[1], cur.val[1]);

		vst1q_f32(freq + n, neon_atan2f(im, re));
		vst1q_f32(pwr + n, pv);
	}
#endif
	for (; n < nf; n++) {
		float ar = crealf(iq[n + 1]), ai = cimagf(iq[n + 1]);
		float pr = crealf(iq[n]), pi_v = cimagf(iq[n]);
		float re = ar * pr + ai * pi_v;
		float im = ai * pr - ar * pi_v;
		float p = ar * ar + ai * ai;

		freq[n] = fast_atan2f(im, re);
		pwr[n] = p;
	}

	if (mean_freq || mean_pwr || p_thr_out || act_first_out || act_last_out)
		seg_estimate(freq, pwr, 0, nf, act_first_out, act_last_out, mean_freq, mean_pwr, p_thr_out);
	return nf;
}

void esb_demod_prep_lpf(const cf *iq, int nsamp, int lo, int hi, int act_first, int act_last,
			double mean_freq, int half_taps, float *freq_out, float *pwr_out,
			double *mean_freq_out, float *p_thr_out)
{
	if (!iq || !freq_out || !pwr_out || nsamp < 4)
		return;
	int nf = nsamp - 1;

	if (lo < 0)
		lo = 0;
	if (hi > nf)
		hi = nf;
	if (hi <= lo)
		return;

	/* Symmetric Bartlett/triangular LPF frequency-shifted to mean_freq (unity gain at CFO,
	 * zero group delay, exact sample alignment with iq[]/freq[]/pwr[]):
	 *   half_taps=2 (5-tap): [1,2,3,2,1]/9 for 1 Mbps
	 *   half_taps=4 (9-tap): [1,2,3,4,5,4,3,2,1]/25 for 250 kbps */
	int m_max = (half_taps >= 4) ? 4 : 2;
	float h[5];
	float cr[5], ci[5];
	float inv_sum = (m_max == 4) ? (1.0f / 25.0f) : (1.0f / 9.0f);

	h[0] = (float)(m_max + 1) * inv_sum;
	cr[0] = h[0];
	ci[0] = 0.0f;
	for (int m = 1; m <= m_max; m++) {
		double ang = mean_freq * (double)m;

		h[m] = (float)(m_max + 1 - m) * inv_sum;
		cr[m] = h[m] * (float)cos(ang);
		ci[m] = h[m] * (float)sin(ang);
	}

	/* Compute y[lo] first, then stream y[n+1] and output freq_out[n], pwr_out[n] for n in [lo, hi). */
	float pr = 0.0f, pi_v = 0.0f;
	int idx = lo;
#if defined(__ARM_NEON)
	int vec_lo = (lo + 1 > m_max) ? (lo + 1) : m_max;
	int vec_hi = (hi + 1 < nsamp - m_max) ? (hi + 1) : (nsamp - m_max);

	/* Leading scalar boundary where idx == lo or idx - m_max < 0. */
	for (; idx <= hi && idx < vec_lo; idx++) {
		float yr = cr[0] * crealf(iq[idx]);
		float yi = cr[0] * cimagf(iq[idx]);

		for (int m = 1; m <= m_max; m++) {
			int i_m = idx - m >= 0 ? idx - m : 0;
			int i_p = idx + m < nsamp ? idx + m : nsamp - 1;
			float mr = crealf(iq[i_m]), mi = cimagf(iq[i_m]);
			float pr_s = crealf(iq[i_p]), pi_s = cimagf(iq[i_p]);
			float cm = cr[m], sm = ci[m];

			yr += cm * (mr + pr_s) + sm * (pi_s - mi);
			yi += cm * (mi + pi_s) + sm * (mr - pr_s);
		}
		if (idx > lo) {
			int n = idx - 1;
			float re = yr * pr + yi * pi_v;
			float im = yi * pr - yr * pi_v;

			freq_out[n] = fast_atan2f(im, re);
			pwr_out[n] = yr * yr + yi * yi;
		}
		pr = yr;
		pi_v = yi;
	}
	/* 4-lane NEON interior: safe unguarded [idx - m_max .. idx + 3 + m_max] + neon_atan2f. */
	if (idx == vec_lo && idx + 4 <= vec_hi) {
		const float *iqf = (const float *)(const void *)iq;
		float32x4_t v_cr[5], v_ci[5];

		for (int m = 0; m <= m_max; m++) {
			v_cr[m] = vdupq_n_f32(cr[m]);
			v_ci[m] = vdupq_n_f32(ci[m]);
		}
		float32x4_t v_pr = vdupq_n_f32(pr);
		float32x4_t v_pi = vdupq_n_f32(pi_v);

		for (; idx + 4 <= vec_hi; idx += 4) {
			float32x4x2_t c0 = vld2q_f32(iqf + 2 * idx);
			float32x4_t yr = vmulq_f32(v_cr[0], c0.val[0]);
			float32x4_t yi = vmulq_f32(v_cr[0], c0.val[1]);

			for (int m = 1; m <= m_max; m++) {
				float32x4x2_t lm = vld2q_f32(iqf + 2 * (idx - m));
				float32x4x2_t lp = vld2q_f32(iqf + 2 * (idx + m));

				yr = vmlaq_f32(vmlaq_f32(yr, v_cr[m], vaddq_f32(lm.val[0], lp.val[0])),
					       v_ci[m], vsubq_f32(lp.val[1], lm.val[1]));
				yi = vmlaq_f32(vmlaq_f32(yi, v_cr[m], vaddq_f32(lm.val[1], lp.val[1])),
					       v_ci[m], vsubq_f32(lm.val[0], lp.val[0]));
			}
			float32x4_t prev_r = vextq_f32(v_pr, yr, 3);
			float32x4_t prev_i = vextq_f32(v_pi, yi, 3);
			float32x4_t re = vmlaq_f32(vmulq_f32(yr, prev_r), yi, prev_i);
			float32x4_t im = vmlsq_f32(vmulq_f32(yi, prev_r), yr, prev_i);
			float32x4_t pv = vmlaq_f32(vmulq_f32(yr, yr), yi, yi);

			vst1q_f32(freq_out + (idx - 1), neon_atan2f(im, re));
			vst1q_f32(pwr_out + (idx - 1), pv);
			v_pr = yr;
			v_pi = yi;
		}
		pr = vgetq_lane_f32(v_pr, 3);
		pi_v = vgetq_lane_f32(v_pi, 3);
	}
#endif
	for (; idx <= hi; idx++) {
		float yr = cr[0] * crealf(iq[idx]);
		float yi = cr[0] * cimagf(iq[idx]);

		for (int m = 1; m <= m_max; m++) {
			int i_m = idx - m >= 0 ? idx - m : 0;
			int i_p = idx + m < nsamp ? idx + m : nsamp - 1;
			float mr = crealf(iq[i_m]), mi = cimagf(iq[i_m]);
			float pr_s = crealf(iq[i_p]), pi_s = cimagf(iq[i_p]);
			float cm = cr[m], sm = ci[m];

			/* x[n-m]*e^{+j*w*m} + x[n+m]*e^{-j*w*m} */
			yr += cm * (mr + pr_s) + sm * (pi_s - mi);
			yi += cm * (mi + pi_s) + sm * (mr - pr_s);
		}
		if (idx > lo) {
			int n = idx - 1;
			float re = yr * pr + yi * pi_v;
			float im = yi * pr - yr * pi_v;

			freq_out[n] = fast_atan2f(im, re);
			pwr_out[n] = yr * yr + yi * yi;
		}
		pr = yr;
		pi_v = yi;
	}
	if (mean_freq_out || p_thr_out) {
		int af = act_first > lo ? act_first : lo;
		int al = act_last < hi ? act_last : hi;

		if (al - af >= 16)
			seg_estimate(freq_out, pwr_out, af, al, NULL, NULL, mean_freq_out, NULL, p_thr_out);
	}
}

static void seg_push_or_merge(const float *freq, const float *pwr, int rs, int re,
			      struct esb_demod_seg *segs, int *n_segs, int max_segs)
{
	if (re - rs < 160)
		return;
	struct esb_demod_seg cur;

	seg_estimate(freq, pwr, rs, re, &cur.first, &cur.last, &cur.mean_freq, &cur.mean_pwr, &cur.p_thr);
	if (cur.last - cur.first < 120)
		return;
	if (*n_segs > 0) {
		struct esb_demod_seg *prev = &segs[*n_segs - 1];
		float p_lo = prev->mean_pwr < cur.mean_pwr ? prev->mean_pwr : cur.mean_pwr;
		float p_hi = prev->mean_pwr > cur.mean_pwr ? prev->mean_pwr : cur.mean_pwr;

		/* Merge adjacent active runs from the same transmitter (within 6 dB power & 60 kHz CFO)
		 * in O(1) without re-scanning the growing prefix. */
		if (p_hi <= 4.0f * p_lo + 1e-12f && fabs(cur.mean_freq - prev->mean_freq) <= 0.047) {
			double w0 = (double)(prev->last - prev->first);
			double w1 = (double)(cur.last - cur.first);
			double inv = 1.0 / (w0 + w1);

			prev->last = cur.last;
			prev->mean_freq = (prev->mean_freq * w0 + cur.mean_freq * w1) * inv;
			prev->mean_pwr = (float)(((double)prev->mean_pwr * w0 + (double)cur.mean_pwr * w1) * inv);
			if (cur.p_thr < prev->p_thr)
				prev->p_thr = cur.p_thr;
			return;
		}
	}
	if (*n_segs < max_segs) {
		segs[(*n_segs)++] = cur;
	} else if (max_segs > 0) {
		struct esb_demod_seg *prev = &segs[max_segs - 1];

		prev->last = cur.last;
		if (cur.p_thr < prev->p_thr)
			prev->p_thr = cur.p_thr;
	}
}

/* Split a burst into active segments with independent local power thresholds and CFO estimates so a
 * strong nearby ACK/monitor (-41 dBm, -142 kHz) sharing a burst with weaker video packets (-76 dBm,
 * +167 kHz) never trims out or CFO-biases the weaker transmitter. */
int esb_demod_segments(const float *freq, const float *pwr, int nf, float noise_floor,
		       struct esb_demod_seg *segs, int max_segs)
{
	enum { BLK = 64, MAX_BLKS = 1024 };

	if (!freq || !pwr || !segs || max_segs <= 0 || nf < 160)
		return 0;

	int blk_sz = BLK;

	if ((nf + blk_sz - 1) / blk_sz > MAX_BLKS)
		blk_sz = (nf + MAX_BLKS - 1) / MAX_BLKS;
	int nb = (nf + blk_sz - 1) / blk_sz;
	float blk_p[MAX_BLKS];
	float p_min = 1e30f, p_max = 0.0f;

	for (int b = 0; b < nb; b++) {
		int s = b * blk_sz;
		int e = s + blk_sz;

		if (e > nf)
			e = nf;
		float sum = 0.0f;

		for (int i = s; i < e; i++)
			sum += pwr[i];
		float mp = sum / (float)(e - s);

		blk_p[b] = mp;
		if (e - s == blk_sz && mp < p_min)
			p_min = mp;
		if (mp > p_max)
			p_max = mp;
	}
	if (p_min > p_max)
		p_min = p_max;
	if (noise_floor > 0.0f && noise_floor < p_min)
		p_min = noise_floor;

	int use_quiet = (p_max > 4.5f * p_min && p_max > 0.0f);
	float q_thr = (p_min > 0.0f) ? (2.2f * p_min) : (1e-6f * p_max);
	int n_segs = 0;
	int in_run = 0, run_start = 0, last_act = 0, quiet_run = 0;
	double run_p_sum = 0.0;
	int run_blks = 0;

	for (int b = 0; b < nb; b++) {
		float mp = blk_p[b];
		int is_q = use_quiet && (mp < q_thr);

		if (is_q) {
			quiet_run++;
			if (in_run && quiet_run >= 2) {
				int rs = run_start * blk_sz;
				int re = (last_act + 1) * blk_sz;

				if (re > nf)
					re = nf;
				seg_push_or_merge(freq, pwr, rs, re, segs, &n_segs, max_segs);
				in_run = 0;
				run_p_sum = 0.0;
				run_blks = 0;
			}
			continue;
		}
		quiet_run = 0;
		/* Split immediately on a >8 dB (6.3x) sudden power step between back-to-back transmitters. */
		if (in_run && run_blks >= 2) {
			float avg = (float)(run_p_sum / (double)run_blks);

			if (mp > 6.3f * avg || avg > 6.3f * mp) {
				int rs = run_start * blk_sz;
				int re = b * blk_sz;

				seg_push_or_merge(freq, pwr, rs, re, segs, &n_segs, max_segs);
				run_start = b;
				run_p_sum = 0.0;
				run_blks = 0;
			}
		}
		if (!in_run) {
			in_run = 1;
			run_start = b;
			run_p_sum = 0.0;
			run_blks = 0;
		}
		run_p_sum += (double)mp;
		run_blks++;
		last_act = b;
	}
	if (in_run) {
		int rs = run_start * blk_sz;
		int re = (last_act + 1) * blk_sz;

		if (re > nf)
			re = nf;
		seg_push_or_merge(freq, pwr, rs, re, segs, &n_segs, max_segs);
	}
	if (n_segs == 0) {
		seg_estimate(freq, pwr, 0, nf, &segs[0].first, &segs[0].last,
			     &segs[0].mean_freq, &segs[0].mean_pwr, &segs[0].p_thr);
		n_segs = 1;
	}
	return n_segs;
}

static inline float interp_f(const float *arr, int n, float pos)
{
	if (pos <= 0.0f)
		return arr[0];
	if (pos >= (float)(n - 1))
		return arr[n - 1];
	int i = (int)pos;
	float f = pos - (float)i;

	return arr[i] + f * (arr[i + 1] - arr[i]);
}

int esb_demod_slice_soft(const float *freq, const float *pwr, int nf, int act_first, int act_last,
			 int sps, double mean_freq, float p_thr, uint8_t *bits, float *soft,
			 int max_bits, int *start_sample_out)
{
	static const float g8[8] = {
		0.0450f, 0.0955f, 0.1574f, 0.2021f, 0.2021f, 0.1574f, 0.0955f, 0.0450f,
	};
	static const float g32[32] = {
		0.007995f, 0.010107f, 0.012578f, 0.015411f, 0.018589f, 0.022075f, 0.025809f, 0.029706f,
		0.033661f, 0.037552f, 0.041242f, 0.044594f, 0.047470f, 0.049748f, 0.051327f, 0.052135f,
		0.052135f, 0.051327f, 0.049748f, 0.047470f, 0.044594f, 0.041242f, 0.037552f, 0.033661f,
		0.029706f, 0.025809f, 0.022075f, 0.018589f, 0.015411f, 0.012578f, 0.010107f, 0.007995f,
	};

	if (!freq || !pwr || !bits || nf < sps || sps < 2 || sps > MAX_SPS || max_bits <= 0)
		return 0;

	int pad = 4 * sps;
	int lo = act_first > pad ? act_first - pad : 0;
	int hi = act_last + pad < nf ? act_last + pad : nf;

	if (hi - lo < sps) {
		lo = 0;
		hi = nf;
	}

	const float bias = (float)((double)sps * mean_freq);
	const float p_thr_sym = p_thr * (float)sps * 0.5f;
	float metric[MAX_SPS] = { 0 };
	int nsym[MAX_SPS] = { 0 };
	const int mask = (sps & (sps - 1)) == 0 ? (sps - 1) : 0;

	/* Single O(search_len) sliding-window pass over up to 256 symbols evaluates all `sps` phases. */
	int search_hi = lo + 256 * sps;

	if (search_hi > hi)
		search_hi = hi;
	float win_f = 0.0f, win_p = 0.0f;

	for (int j = 0; j < sps; j++) {
		win_f += freq[lo + j];
		win_p += pwr[lo + j];
	}
	int phase = 0;

	for (int start = lo; start + sps <= search_hi; start++) {
		if (win_p >= p_thr_sym) {
			metric[phase] += fabsf(win_f - bias);
			nsym[phase]++;
		}
		if (mask)
			phase = (phase + 1) & mask;
		else if (++phase == sps)
			phase = 0;
		if (start + sps < search_hi) {
			win_f += freq[start + sps] - freq[start];
			win_p += pwr[start + sps] - pwr[start];
		}
	}

	int best_phase = 0;
	float best_metric = -1.0f;

	for (int p = 0; p < sps; p++) {
		if (nsym[p] > 0) {
			float m = metric[p] / (float)nsym[p];

			if (m > best_metric) {
				best_metric = m;
				best_phase = p;
			}
		}
	}

	int s0 = lo + best_phase;
	int nbits = 0;
	float pos = (float)s0;
	const float fsps = (float)sps;
	const float fhi = (float)hi;
	float prev_sym = 0.0f;
	int have_prev = 0;
	const float mf = (float)mean_freq;

	if (start_sample_out)
		*start_sample_out = s0;
	/* Slice [s0, hi) with full-symbol Gaussian matched filter + Gardner timing recovery so
	 * weak bursts gain +2.1..2.4 dB discriminator SNR while staying locked across ppm drift. */
	if (sps == 4) {
		const int nf4 = nf - 4;

		while (pos + 4.0f <= fhi && nbits < max_bits) {
			int i = (int)pos;
			float f = pos - (float)i;
			float f0 = freq[i], f1 = freq[i + 1], f2 = freq[i + 2], f3 = freq[i + 3];
			float f4 = (i < nf4) ? freq[i + 4] : f3;
			float s_lo = 0.15f * (f0 + f3) + 0.35f * (f1 + f2);
			float d_hi = 0.15f * (f4 - f0) + 0.20f * (f3 - f1);
			float sym = s_lo + f * d_hi - mf;
			float asym = fabsf(sym);

			bits[nbits] = sym > 0.0f ? 1u : 0u;
			if (soft)
				soft[nbits] = asym;
			nbits++;
			if (have_prev && i > 0) {
				int hi_half = (f >= 0.5f);
				int mi = hi_half ? i : i - 1;

				if (pwr[mi] >= p_thr) {
					float y_mid = hi_half
							      ? (f0 + (f - 0.5f) * (f1 - f0) - mf)
							      : (freq[i - 1] + (f + 0.5f) * (f0 - freq[i - 1]) - mf);
					float aym = fabsf(y_mid);

					if (aym <= 0.65f && asym <= 0.65f) {
						if ((sym > 0.0f) != (prev_sym > 0.0f)) {
							float err = y_mid / (fabsf(sym - prev_sym) + 0.15f);

							if (sym > prev_sym)
								err = -err;
							if (err > 0.5f)
								err = 0.5f;
							else if (err < -0.5f)
								err = -0.5f;
							pos += 0.24f * err;
						} else if (nbits < 32 &&
							   asym < 0.20f * aym &&
							   fabsf(prev_sym) < 0.20f * aym) {
							pos += 1.0f;
						}
					}
				}
			}
			prev_sym = sym;
			have_prev = 1;
			pos += 4.0f;
		}
		return nbits;
	}
	while (pos + fsps <= fhi && nbits < max_bits) {
		float sym;

		if (sps == 8) {
			int i0 = (int)(pos + 0.5f);

			if (i0 < 0)
				i0 = 0;
			if (i0 + 8 > nf)
				break;
			sym = g8[0] * (freq[i0 + 0] + freq[i0 + 7]) +
			      g8[1] * (freq[i0 + 1] + freq[i0 + 6]) +
			      g8[2] * (freq[i0 + 2] + freq[i0 + 5]) +
			      g8[3] * (freq[i0 + 3] + freq[i0 + 4]) - mf;
		} else if (sps == 32) {
			int i0 = (int)(pos + 0.5f);
			float d = 0.0f;

			if (i0 < 0)
				i0 = 0;
			if (i0 + 32 > nf)
				break;
			for (int j = 0; j < 16; j++)
				d += g32[j] * (freq[i0 + j] + freq[i0 + 31 - j]);
			sym = d - mf;
		} else {
			int i0 = (int)(pos + 0.5f);
			float d = 0.0f;

			if (i0 < 0)
				i0 = 0;
			if (i0 + sps > nf)
				break;
			for (int j = 0; j < sps; j++)
				d += freq[i0 + j];
			sym = d / fsps - mf;
		}
		bits[nbits] = sym > 0.0f ? 1u : 0u;
		if (soft)
			soft[nbits] = fabsf(sym);
		nbits++;

		if (have_prev) {
			float mid = pos - 0.5f;
			int mi = (int)(mid + 0.5f);

			if (mi >= 0 && mi < nf && pwr[mi] >= p_thr) {
				float y_mid = interp_f(freq, nf, mid) - mf;

				if ((sym > 0.0f) != (prev_sym > 0.0f)) {
					float denom = fabsf(sym - prev_sym) + 0.15f;
					float err = y_mid / denom;

					if (sym > prev_sym)
						err = -err;
					if (err > 0.5f)
						err = 0.5f;
					else if (err < -0.5f)
						err = -0.5f;
					pos += 0.16f * fsps * err;
				} else if (fabsf(sym) < 0.20f * fabsf(y_mid) && fabsf(prev_sym) < 0.20f * fabsf(y_mid)) {
					/* Escape exact ±0.5-bit zero-crossing equilibrium on preamble transitions. */
					pos += 0.25f * fsps;
				}
			}
		}
		prev_sym = sym;
		have_prev = 1;
		pos += fsps;
	}
	return nbits;
}

int esb_demod_slice(const float *freq, const float *pwr, int nf, int act_first, int act_last,
		    int sps, double mean_freq, float p_thr, uint8_t *bits, int max_bits, int *start_sample_out)
{
	return esb_demod_slice_soft(freq, pwr, nf, act_first, act_last, sps, mean_freq, p_thr,
				    bits, NULL, max_bits, start_sample_out);
}

int esb_demod_into(const cf *iq, int nsamp, int sps, float *freq, float *pwr,
		   uint8_t *bits, int max_bits, double *mean_freq, float *mean_pwr)
{
	double mw = 0.0;
	float mp = 0.0f, p_thr = 0.0f;
	int af = 0, al = 0;
	int nf = esb_demod_prep(iq, nsamp, freq, pwr, &mw, &mp, &p_thr, &af, &al);

	if (mean_freq)
		*mean_freq = mw;
	if (mean_pwr)
		*mean_pwr = mp;
	if (nf < sps)
		return 0;
	return esb_demod_slice(freq, pwr, nf, af, al, sps, mw, p_thr, bits, max_bits, NULL);
}
