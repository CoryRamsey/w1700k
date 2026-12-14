// SPDX-License-Identifier: MIT
/* ExpressLRS 2.4 GHz LoRa demodulator (elrs.h).
 *
 * Operates on 2x oversampled baseband samples at 1.625 Msps (BW = 812.5 kHz) for SF5..SF8:
 *   - L500: SF5, CR_LI_4_6, 8 bytes (OTA4), 12-sym preamble
 *   - L333: SF5, CR_LI_4_8, 13 bytes (OTA8), 12-sym preamble
 *   - L250: SF6, CR_LI_4_8, 8 bytes (OTA4), 14-sym preamble
 *   - L150: SF7, CR_LI_4_8, 8 bytes (OTA4), 12-sym preamble
 *   - L100: SF7, CR_LI_4_8, 13 bytes (OTA8), 12-sym preamble
 *   - L50:  SF8, CR_LI_4_8, 8 bytes (OTA4), 12-sym preamble
 *
 * Signal chain:
 *   1. Preamble detection: slides chip-rate dechirp FFTs looking for >= 5 consecutive constant-bin
 *      upchirps, then locates the 2.25-symbol downchirp SFD after the 2 sync-word symbols.
 *   2. Joint CFO + STO recovery from upchirp peak (STO + CFO) and downchirp peak (-STO + CFO),
 *      with parabolic peak interpolation for fractional CFO and OSR=2 phase selection for STO.
 *   3. Dechirp + FFT symbol extraction + Gray encoding.
 *   4. Deinterleaving + Hamming(4,6) / Hamming(4,8) FEC + optional whitening:
 *      Uses standard LoRa diagonal deinterleaver by default, or empirical SX1280 CR_LI
 *      bit-permutation + whitening tables loaded at runtime via --li-table without recompiling.
 */
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include "elrs.h"

#define SF_MIN 5
#define SF_MAX 8
#define N_MAX (1 << SF_MAX)		/* 256 chips for SF8 */
#define MAX_PAYLOAD_SYMS 64

struct elrs_lora_rx {
	struct elrs_li_table li;
	uint8_t bitrev[SF_MAX - SF_MIN + 1][N_MAX];
	float tw_re[SF_MAX - SF_MIN + 1][N_MAX];
	float tw_im[SF_MAX - SF_MIN + 1][N_MAX];
	float up_re[SF_MAX - SF_MIN + 1][N_MAX];
	float up_im[SF_MAX - SF_MIN + 1][N_MAX];
	float dn_re[SF_MAX - SF_MIN + 1][N_MAX];
	float dn_im[SF_MAX - SF_MIN + 1][N_MAX];
	float pre_ring[6][N_MAX];	/* rolling mean-normalized 6-symbol preamble spectrum ring (path 0) */
	float pre_ring1[6][N_MAX];	/* path-1 rolling preamble spectrum ring (dual-RX) */
	cf *conj_buf;
	int conj_cap;
	cf *conj_buf1;
	int conj_cap1;
	cf *mrc_buf;
	int mrc_cap;
	int last_sf;
};

/* ---- --li-table file loader ------------------------------------------------------------------- */

static int find_lora_rate(int sf, int cr, int ota_bytes)
{
	for (int r = 0; r < ELRS_RATE_COUNT; r++) {
		if (elrs_rates[r].modem == ELRS_MODEM_LORA &&
		    elrs_rates[r].sf == sf &&
		    elrs_rates[r].cr == cr &&
		    elrs_rates[r].ota_bytes == ota_bytes)
			return r;
	}
	return -1;
}

int elrs_li_table_load(struct elrs_li_table *t, const char *path, char *err, size_t err_sz)
{
	FILE *f = fopen(path, "r");
	char line[2048];
	int section = -1;		/* -1 none, 0..ELRS_RATE_COUNT-1 lora, 100 flrc */
	int lineno = 0;

	memset(t, 0, sizeof(*t));
	if (!f) {
		if (err && err_sz)
			snprintf(err, err_sz, "cannot open %s", path);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		char *p = line;

		lineno++;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			continue;
		/* Strip inline comments and trailing whitespace. */
		char *hash = strchr(p, '#');
		if (hash)
			*hash = '\0';
		size_t len = strlen(p);
		while (len > 0 && isspace((unsigned char)p[len - 1]))
			p[--len] = '\0';
		if (!len)
			continue;

		if (p[0] == '[') {
			int sf = 0, cr = 0, ota = 0;

			if (!strcmp(p, "[flrc]")) {
				section = 100;
			} else if (sscanf(p, "[lora %d %d %d]", &sf, &cr, &ota) == 3) {
				int r = find_lora_rate(sf, cr, ota);

				if (r < 0) {
					if (err && err_sz)
						snprintf(err, err_sz, "%s:%d: unknown lora rate SF%d CR4/%d %dB",
							 path, lineno, sf, cr, ota);
					fclose(f);
					return -1;
				}
				section = r;
				t->lora[r].active = 1;
			} else {
				if (err && err_sz)
					snprintf(err, err_sz, "%s:%d: bad section header '%s'", path, lineno, p);
				fclose(f);
				return -1;
			}
			continue;
		}

		char *eq = strchr(p, '=');
		if (!eq || section < 0) {
			if (err && err_sz)
				snprintf(err, err_sz, "%s:%d: expected key = value inside section", path, lineno);
			fclose(f);
			return -1;
		}
		*eq++ = '\0';
		char *key = p;
		size_t klen = strlen(key);
		while (klen > 0 && isspace((unsigned char)key[klen - 1]))
			key[--klen] = '\0';
		while (*eq && isspace((unsigned char)*eq))
			eq++;

		if (section == 100) {
			if (!strcmp(key, "poly")) {
				unsigned int g0 = 0, g1 = 0;

				if (sscanf(eq, "%o %o", &g0, &g1) != 2 || g0 > 0177u || g1 > 0177u) {
					if (err && err_sz)
						snprintf(err, err_sz, "%s:%d: poly expects two octal K=7 generators",
							 path, lineno);
					fclose(f);
					return -1;
				}
				t->flrc_has_poly = 1;
				t->flrc_g0 = (uint8_t)g0;
				t->flrc_g1 = (uint8_t)g1;
			} else if (!strcmp(key, "perm")) {
				int count = 0;
				char *tok = eq;

				while (*tok) {
					char *end;
					long v = strtol(tok, &end, 0);

					if (end == tok || v < 0 || v >= ELRS_LI_BITS_MAX || count >= ELRS_LI_BITS_MAX) {
						if (err && err_sz)
							snprintf(err, err_sz, "%s:%d: bad flrc perm entry", path, lineno);
						fclose(f);
						return -1;
					}
					t->flrc_perm[count++] = (uint16_t)v;
					tok = end;
					while (*tok && (isspace((unsigned char)*tok) || *tok == ','))
						tok++;
				}
				t->flrc_perm_len = count;
				t->flrc_has_perm = count > 0;
			} else {
				if (err && err_sz)
					snprintf(err, err_sz, "%s:%d: unknown flrc key '%s'", path, lineno, key);
				fclose(f);
				return -1;
			}
		} else {
			struct elrs_lora_li_entry *e = &t->lora[section];

			if (!strcmp(key, "symbols")) {
				char *end;
				long v = strtol(eq, &end, 10);

				if (end == eq || *end != '\0' || v < 1 || v > MAX_PAYLOAD_SYMS) {
					if (err && err_sz)
						snprintf(err, err_sz, "%s:%d: symbols must be 1..%d",
							 path, lineno, MAX_PAYLOAD_SYMS);
					fclose(f);
					return -1;
				}
				e->n_sym = (int)v;
			} else if (!strcmp(key, "perm")) {
				int count = 0;
				char *tok = eq;

				while (*tok) {
					char *end;
					long v = strtol(tok, &end, 0);

					if (end == tok || v < 0 || v >= ELRS_LI_BITS_MAX || count >= ELRS_LI_BITS_MAX) {
						if (err && err_sz)
							snprintf(err, err_sz, "%s:%d: bad lora perm entry", path, lineno);
						fclose(f);
						return -1;
					}
					e->perm[count++] = (uint16_t)v;
					tok = end;
					while (*tok && (isspace((unsigned char)*tok) || *tok == ','))
						tok++;
				}
				e->perm_len = count;
			} else if (!strcmp(key, "whiten")) {
				int count = 0;
				char *tok = eq;

				while (*tok) {
					char *end;
					long v = strtol(tok, &end, 16);

					if (end == tok || v < 0 || v > 255 || count >= 16) {
						if (err && err_sz)
							snprintf(err, err_sz, "%s:%d: bad whiten hex byte", path, lineno);
						fclose(f);
						return -1;
					}
					e->whiten[count++] = (uint8_t)v;
					tok = end;
					while (*tok && (isspace((unsigned char)*tok) || *tok == ','))
						tok++;
				}
				e->has_whiten = count > 0;
			} else {
				if (err && err_sz)
					snprintf(err, err_sz, "%s:%d: unknown lora key '%s'", path, lineno, key);
				fclose(f);
				return -1;
			}
		}
	}
	fclose(f);
	return 0;
}

/* ---- chirp tables, split-rail NEON FFT, and lifecycle ----------------------------------------- */

static void lora_fft(const struct elrs_lora_rx *rx, int idx, int n, float *restrict re, float *restrict im)
{
	const float *tw_re = rx->tw_re[idx];
	const float *tw_im = rx->tw_im[idx];

#if defined(__ARM_NEON)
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
	{
		const float32x4_t wr = vld1q_f32(tw_re + 4);
		const float32x4_t wi = vld1q_f32(tw_im + 4);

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
	for (int len = 16; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = tw_re + half;
		const float *restrict wi_tab = tw_im + half;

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
		const float *restrict wr_tab = tw_re + half;
		const float *restrict wi_tab = tw_im + half;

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

struct elrs_lora_rx *elrs_lora_new(const struct elrs_li_table *li)
{
	struct elrs_lora_rx *rx = calloc(1, sizeof(*rx));
	const double pi = 3.14159265358979323846;

	if (!rx)
		return NULL;
	if (li)
		rx->li = *li;
	for (int sf = SF_MIN; sf <= SF_MAX; sf++) {
		int idx = sf - SF_MIN;
		int n = 1 << sf;

		for (int i = 0; i < n; i++) {
			int r = 0;

			for (int b = 0; b < sf; b++)
				r = (r << 1) | ((i >> b) & 1);
			rx->bitrev[idx][i] = (uint8_t)r;
		}
		for (int len = 8; len <= n; len <<= 1) {
			int half = len >> 1;

			for (int j = 0; j < half; j++) {
				double a = -2.0 * pi * (double)j / (double)len;

				rx->tw_re[idx][half + j] = (float)cos(a);
				rx->tw_im[idx][half + j] = (float)sin(a);
			}
		}
		for (int k = 0; k < n; k++) {
			double t = (double)k;
			double phase = 2.0 * pi * (t * t / (2.0 * (double)n) - 0.5 * t);
			float c = (float)cos(phase), s = (float)sin(phase);

			rx->up_re[idx][k] = c;
			rx->up_im[idx][k] = s;
			rx->dn_re[idx][k] = c;
			rx->dn_im[idx][k] = -s;
		}
	}
	return rx;
}

void elrs_lora_free(struct elrs_lora_rx *rx)
{
	if (!rx)
		return;
	free(rx->conj_buf);
	free(rx->conj_buf1);
	free(rx->mrc_buf);
	free(rx);
}

/* ---- Hamming(4, 6) and Hamming(4, 8) decoders ------------------------------------------------- */

/* Extended Hamming(8,4) SECDED: codeword = [d0 d1 d2 d3 p0 p1 p2 p3]
 *   p0 = d0 ^ d1 ^ d2
 *   p1 = d1 ^ d2 ^ d3
 *   p2 = d0 ^ d1 ^ d3
 *   p3 = d0 ^ d2 ^ d3
 * Single-bit data syndromes have weight 3 (0x0D, 0x07, 0x0B, 0x0E); single-bit parity syndromes
 * have weight 1 (0x01, 0x02, 0x04, 0x08); even-weight non-zero syndromes (weight 2 or 4) detect
 * uncorrectable 2-bit errors. */
static uint8_t hamming_decode_4_8(uint8_t cw, int *corr, int *uncorr)
{
	uint8_t d0 = cw & 1u, d1 = (cw >> 1) & 1u, d2 = (cw >> 2) & 1u, d3 = (cw >> 3) & 1u;
	uint8_t p0 = (cw >> 4) & 1u, p1 = (cw >> 5) & 1u, p2 = (cw >> 6) & 1u, p3 = (cw >> 7) & 1u;
	uint8_t s0 = d0 ^ d1 ^ d2 ^ p0;
	uint8_t s1 = d1 ^ d2 ^ d3 ^ p1;
	uint8_t s2 = d0 ^ d1 ^ d3 ^ p2;
	uint8_t s3 = d0 ^ d2 ^ d3 ^ p3;
	uint8_t syn = (uint8_t)(s0 | (s1 << 1) | (s2 << 2) | (s3 << 3));

	if (syn == 0x0Du) {
		d0 ^= 1u;
		if (corr) (*corr)++;
	} else if (syn == 0x07u) {
		d1 ^= 1u;
		if (corr) (*corr)++;
	} else if (syn == 0x0Bu) {
		d2 ^= 1u;
		if (corr) (*corr)++;
	} else if (syn == 0x0Eu) {
		d3 ^= 1u;
		if (corr) (*corr)++;
	} else if (syn == 0x01u || syn == 0x02u || syn == 0x04u || syn == 0x08u) {
		if (corr) (*corr)++;
	} else if (syn != 0u) {
		if (uncorr) (*uncorr)++;
	}
	return (uint8_t)(d0 | (d1 << 1) | (d2 << 2) | (d3 << 3));
}

/* Hamming(6,4): codeword = [d0 d1 d2 d3 p0 p1]
 *   p0 = d0 ^ d1 ^ d2
 *   p1 = d1 ^ d2 ^ d3
 * Non-zero syndrome (s0 | s1) detects any 1-bit error in the codeword (32 parity checks per 8B packet). */
static uint8_t hamming_decode_4_6(uint8_t cw, int *uncorr)
{
	uint8_t d0 = cw & 1u, d1 = (cw >> 1) & 1u, d2 = (cw >> 2) & 1u, d3 = (cw >> 3) & 1u;
	uint8_t p0 = (cw >> 4) & 1u, p1 = (cw >> 5) & 1u;

	if (((d0 ^ d1 ^ d2 ^ p0) | (d1 ^ d2 ^ d3 ^ p1)) && uncorr)
		(*uncorr)++;
	return (uint8_t)(cw & 0x0Fu);
}

/* Standard LoRa whitening sequence (LFSR, verified against SX1280 CR_LI hardware & gr-lora_sdr). */
static const uint8_t lora_whiten_seq[16] = {
	0xFFu, 0xFEu, 0xFCu, 0xF8u, 0xF0u, 0xE1u, 0xC2u, 0x85u,
	0x0Bu, 0x17u, 0x2Fu, 0x5Eu, 0xBCu, 0x78u, 0xF1u, 0xE3u,
};

/* Number of payload symbols for implicit-header SX1280 CR_LI LoRa packet of `ota_bytes` bytes.
 * On SX1280, SF7/SF8 encode the first 8 payload symbols at reduced rate (SF - 2 bits/sym) and the
 * remainder at SF bits/sym; SF5/SF6 encode all payload symbols at SF bits/sym. */
static int lora_payload_symbols(const struct elrs_lora_rx *rx, int rate_id)
{
	const struct elrs_rate_info *ri = &elrs_rates[rate_id];
	const struct elrs_lora_li_entry *li = &rx->li.lora[rate_id];

	if (li->active && li->n_sym > 0)
		return li->n_sym;
	int total_bits = ri->ota_bytes * 2 * ri->cr;

	if (ri->sf >= 7) {
		int rem = total_bits - 8 * (ri->sf - 2);

		return 8 + (rem > 0 ? (rem + ri->sf - 1) / ri->sf : 0);
	}
	return (total_bits + ri->sf - 1) / ri->sf;
}

/* Deinterleave symbols -> codewords -> Hamming decode -> dewhiten -> payload bytes.
 * extra_bin_off allows +/-1 integer bin-slip retry for SF5/SF6 at low SNR.
 * Returns number of uncorrectable codewords (0 = clean); stores single-bit corrections in *out_corr. */
static int lora_decode_payload(const struct elrs_lora_rx *rx, int rate_id, const uint16_t *syms, int n_sym,
			       int extra_bin_off, uint8_t *out_bytes, int *out_corr)
{
	const struct elrs_rate_info *ri = &elrs_rates[rate_id];
	const struct elrs_lora_li_entry *li = &rx->li.lora[rate_id];
	int sf = ri->sf, cr = ri->cr, ota = ri->ota_bytes;
	int n = 1 << sf;
	int mask = n - 1;
	int nibbles = ota * 2;
	uint8_t raw_bits[ELRS_LI_BITS_MAX] = { 0 };
	uint8_t code_bits[ELRS_LI_BITS_MAX] = { 0 };
	int total_raw = 0;
	int corr = 0, uncorr = 0;

	if (li->active && li->perm_len >= nibbles * cr) {
		/* Pluggable empirical permutation: raw binary Gray labels at full SF bits/sym. */
		total_raw = n_sym * sf;
		if (total_raw > ELRS_LI_BITS_MAX)
			total_raw = ELRS_LI_BITS_MAX;
		for (int s = 0; s < n_sym; s++) {
			uint16_t sv = (uint16_t)(((int)syms[s] + extra_bin_off) & mask);
			uint16_t g = (uint16_t)(sv ^ (sv >> 1));

			for (int b = 0; b < sf; b++) {
				int idx = s * sf + b;

				if (idx < ELRS_LI_BITS_MAX)
					raw_bits[idx] = (uint8_t)((g >> b) & 1u);
			}
		}
		for (int k = 0; k < nibbles * cr; k++) {
			int src = li->perm[k];

			code_bits[k] = src < total_raw ? raw_bits[src] : 0;
		}
	} else {
		/* Native SX1280 LORA_CR_LI decoder:
		 *   1. For SF >= 7, first 8 symbols are reduced-rate (SF - 2 bits/sym) at (4*v + 1) mod N.
		 *      Snap integer bin slip delta in {-2,-1,0,1,2} maximizing ((syms[s]+delta-1) & 3) == 0.
		 *   2. Subtract the 1-bin SX1280 payload offset on SF >= 7 (SF5/SF6 have 0 offset after
		 *      snapping to the 2 extra sync upchirps), Gray-encode, pack LSB-first into raw_bits[].
		 *   3. Rectangular transpose CR_LI deinterleaver: codeword k bit j is raw_bits[k + j * nibbles]. */
		int delta = 0;

		if (sf >= 7 && n_sym >= 8) {
			static const int cand_d[5] = { 0, -1, 1, -2, 2 };
			int best_cnt = -1;

			for (int di = 0; di < 5; di++) {
				int d = cand_d[di];
				int cnt = 0;

				for (int s = 0; s < 8; s++) {
					if ((((int)syms[s] + d - 1) & 3) == 0)
						cnt++;
				}
				if (cnt > best_cnt) {
					best_cnt = cnt;
					delta = d;
				}
			}
		}

		int bin_off = (sf >= 7) ? (delta - 1) : extra_bin_off;

		for (int s = 0; s < n_sym; s++) {
			uint16_t a = (uint16_t)(((int)syms[s] + bin_off) & mask);
			int reduced = (sf >= 7 && s < 8);
			uint16_t v = reduced ? (uint16_t)(a >> 2) : a;
			int nb = reduced ? (sf - 2) : sf;
			uint16_t g = (uint16_t)(v ^ (v >> 1));

			for (int b = 0; b < nb; b++) {
				if (total_raw < ELRS_LI_BITS_MAX)
					raw_bits[total_raw++] = (uint8_t)((g >> b) & 1u);
			}
		}

		for (int k = 0; k < nibbles; k++) {
			for (int j = 0; j < cr; j++) {
				int src = k + j * nibbles;

				code_bits[k * cr + j] = (src < total_raw) ? raw_bits[src] : 0;
			}
		}
	}

	if (ota <= 0)
		return 0;
	if (ota > 13)
		ota = 13;
	memset(out_bytes, 0, (size_t)ota);
	for (int nib = 0; nib < nibbles; nib++) {
		uint8_t cw = 0;

		for (int b = 0; b < cr; b++)
			cw |= (uint8_t)(code_bits[nib * cr + b] << b);
		uint8_t d = (cr == 8) ? hamming_decode_4_8(cw, &corr, &uncorr) : hamming_decode_4_6(cw, &uncorr);

		if ((nib & 1) == 0)
			out_bytes[nib / 2] = d;
		else
			out_bytes[nib / 2] |= (uint8_t)(d << 4);
	}
	if (li->active && li->has_whiten) {
		for (int i = 0; i < ota; i++)
			out_bytes[i] ^= li->whiten[i];
	} else if (!(li->active && li->perm_len >= nibbles * cr)) {
		for (int i = 0; i < ota; i++)
			out_bytes[i] ^= lora_whiten_seq[i];
	}
	if (out_corr)
		*out_corr = corr;
	return uncorr;
}

/* ---- dechirp FFT helper ----------------------------------------------------------------------- */

static int dechirp_peak_ref(const struct elrs_lora_rx *rx, int sf, const cf *samples, int stride,
			    const float *restrict ref_re, const float *restrict ref_im,
			    float *peak_mag2, float *mean_mag2, float *frac_bin, double *out_pwr)
{
	int idx = sf - SF_MIN;
	int n = 1 << sf;
	float re[N_MAX], im[N_MAX], mag2[N_MAX];
	const uint8_t *br = rx->bitrev[idx];
	double pwr = 0.0;
	int best = 0;
	float best_p = -1.0f, sum_p = 0.0f;

	for (int k = 0; k < n; k++) {
		cf s = samples[k * stride];
		float sr = crealf(s), si = cimagf(s);
		float rr = ref_re[k], ri = ref_im[k];
		int dst = br[k];

		re[dst] = sr * rr - si * ri;
		im[dst] = sr * ri + si * rr;
		if (out_pwr)
			pwr += (double)(sr * sr + si * si);
	}
	lora_fft(rx, idx, n, re, im);
	int k = 0;
#if defined(__ARM_NEON)
	float32x4_t v_sum = vdupq_n_f32(0.0f);

	for (; k + 4 <= n; k += 4) {
		float32x4_t rv = vld1q_f32(re + k);
		float32x4_t iv = vld1q_f32(im + k);
		float32x4_t pv = vfmaq_f32(vmulq_f32(rv, rv), iv, iv);

		vst1q_f32(mag2 + k, pv);
		v_sum = vaddq_f32(v_sum, pv);
	}
	sum_p = vaddvq_f32(v_sum);
	for (int j = 0; j < n; j++) {
		if (mag2[j] > best_p) {
			best_p = mag2[j];
			best = j;
		}
	}
#else
	for (; k < n; k++) {
		float p = re[k] * re[k] + im[k] * im[k];

		mag2[k] = p;
		sum_p += p;
		if (p > best_p) {
			best_p = p;
			best = k;
		}
	}
#endif
	if (out_pwr)
		*out_pwr = pwr;
	if (peak_mag2)
		*peak_mag2 = best_p;
	if (mean_mag2)
		*mean_mag2 = (sum_p - best_p) / (float)(n - 1);
	if (frac_bin) {
		int bm = (best + n - 1) & (n - 1);
		int bp = (best + 1) & (n - 1);
		float am = sqrtf(mag2[bm]);
		float a0 = sqrtf(best_p);
		float ap = sqrtf(mag2[bp]);
		float denom = am - 2.0f * a0 + ap;
		float delta = fabsf(denom) > 1e-9f ? 0.5f * (am - ap) / denom : 0.0f;

		if (delta > 0.5f)
			delta = 0.5f;
		if (delta < -0.5f)
			delta = -0.5f;
		*frac_bin = delta;
	}
	return best;
}

static void dechirp_fft_cplx(const struct elrs_lora_rx *rx, int sf, const cf *samples, int stride,
			     const float *restrict ref_re, const float *restrict ref_im,
			     float *restrict re, float *restrict im, float *restrict mag2)
{
	int idx = sf - SF_MIN;
	int n = 1 << sf;
	const uint8_t *br = rx->bitrev[idx];

	for (int k = 0; k < n; k++) {
		cf s = samples[k * stride];
		float sr = crealf(s), si = cimagf(s);
		float rr = ref_re[k], ri = ref_im[k];
		int dst = br[k];

		re[dst] = sr * rr - si * ri;
		im[dst] = sr * ri + si * rr;
	}
	lora_fft(rx, idx, n, re, im);
	int k = 0;
#if defined(__ARM_NEON)
	for (; k + 4 <= n; k += 4) {
		float32x4_t rv = vld1q_f32(re + k);
		float32x4_t iv = vld1q_f32(im + k);

		vst1q_f32(mag2 + k, vfmaq_f32(vmulq_f32(rv, rv), iv, iv));
	}
#else
	for (; k < n; k++)
		mag2[k] = re[k] * re[k] + im[k] * im[k];
#endif
}

static void dechirp_mag2(const struct elrs_lora_rx *rx, int sf, const cf *samples, int stride,
			 const float *restrict ref_re, const float *restrict ref_im, float *restrict mag2)
{
	float re[N_MAX], im[N_MAX];

	dechirp_fft_cplx(rx, sf, samples, stride, ref_re, ref_im, re, im, mag2);
}

static int mag2_peak(const float *mag2, int n, float *peak_mag2, float *mean_mag2, float *frac_bin)
{
	int best = 0;
	float best_p = -1.0f, sum_p = 0.0f;

	for (int k = 0; k < n; k++) {
		float p = mag2[k];

		sum_p += p;
		if (p > best_p) {
			best_p = p;
			best = k;
		}
	}
	if (peak_mag2)
		*peak_mag2 = best_p;
	if (mean_mag2)
		*mean_mag2 = (sum_p - best_p) / (float)(n - 1);
	if (frac_bin) {
		int bm = (best + n - 1) & (n - 1);
		int bp = (best + 1) & (n - 1);
		float am = sqrtf(mag2[bm]);
		float a0 = sqrtf(best_p);
		float ap = sqrtf(mag2[bp]);
		float denom = am - 2.0f * a0 + ap;
		float delta = fabsf(denom) > 1e-9f ? 0.5f * (am - ap) / denom : 0.0f;

		if (delta > 0.5f)
			delta = 0.5f;
		if (delta < -0.5f)
			delta = -0.5f;
		*frac_bin = delta;
	}
	return best;
}

static int dechirp_peak(struct elrs_lora_rx *rx, int sf, const cf *samples, int stride, int downchirp_ref,
			float *peak_mag2, float *mean_mag2, float *frac_bin)
{
	int idx = sf - SF_MIN;
	const float *ref_re = downchirp_ref ? rx->up_re[idx] : rx->dn_re[idx];
	const float *ref_im = downchirp_ref ? rx->up_im[idx] : rx->dn_im[idx];

	return dechirp_peak_ref(rx, sf, samples, stride, ref_re, ref_im, peak_mag2, mean_mag2, frac_bin, NULL);
}

static int wrap_signed(int bin, int n)
{
	bin %= n;
	if (bin < 0)
		bin += n;
	return bin >= n / 2 ? bin - n : bin;
}

/* Try to demodulate all LoRa packets for a given SF across `samples` (at 1.625 Msps, OSR=2). */
static int demod_for_sf(struct elrs_lora_rx *rx, const cf *samples, int n_samples, int sf, unsigned int rate_mask,
			struct elrs_lora_pkt *out, int max_out)
{
	const int sf_idx = sf - SF_MIN;
	const int n = 1 << sf;
	const int sym_len = 2 * n;	/* samples per symbol at OSR=2 */
	/* Exact Gamma(M,1) extreme-value CFAR thresholds for M=6 non-coherent preamble integration
	 * and M=2 SFD integration across N = 2^SF bins (joint pure-noise FAR < 1e-6 while preserving
	 * >99% detection well below the payload decoding floor for every SF5..SF8). */
	static const float pre_thr_tbl[SF_MAX - SF_MIN + 1] = { 3.6f, 3.8f, 4.1f, 4.4f };
	static const float sfd_thr_tbl[SF_MAX - SF_MIN + 1] = { 6.6f, 6.9f, 7.3f, 7.7f };
	const int pre_m = 6;
	const float pre_thr = pre_thr_tbl[sf_idx];
	const float sfd_thr = sfd_thr_tbl[sf_idx];
	int found = 0;
	int pos = 0;

	/* Which rates use this SF? */
	int cand_rates[2], n_cand = 0;

	for (int r = 0; r < ELRS_RATE_COUNT; r++) {
		if (elrs_rates[r].modem == ELRS_MODEM_LORA && elrs_rates[r].sf == sf &&
		    (!rate_mask || (rate_mask & (1u << r))))
			cand_rates[n_cand++] = r;
	}
	if (!n_cand)
		return 0;

	int min_syms = 999;
	for (int i = 0; i < n_cand; i++) {
		int s = lora_payload_symbols(rx, cand_rates[i]);

		if (s < min_syms)
			min_syms = s;
	}

	int rcnt = 0;

	/* Step by full symbol (pos += sym_len): LoRa preambles are T_sym-periodic so any timing
	 * offset puts 100% coherent peak energy in (k0 + dt) mod N with 0 dB loss and 2x fewer FFTs.
	 * Reuse a single dechirp_mag2() per symbol via a mean-normalized 6-symbol rolling ring buffer
	 * (14x fewer FFTs than rescanning M=6 every half-symbol; burst edges cannot collapse Gamma(6)). */
	while (pos + (3 + min_syms) * sym_len <= n_samples && pos + sym_len <= n_samples && found < max_out) {
		float spec[N_MAX];
		float p0 = 0.0f, m0 = 0.0f;

		dechirp_mag2(rx, sf, samples + pos, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], spec);
		int k0 = mag2_peak(spec, n, &p0, &m0, NULL);
		float inv_m0 = 1.0f / (m0 + 1e-9f);
		float *ring_slot = rx->pre_ring[rcnt % pre_m];

		for (int k = 0; k < n; k++)
			ring_slot[k] = spec[k] * inv_m0;
		rcnt++;

		int cur = pos + sym_len;
		int run = 0;

		if (p0 >= 6.0f * (m0 + 1e-9f)) {
			/* High-SNR fast path: >= 5 consecutive single-symbol matching upchirps. */
			run = 1;
			while (cur + sym_len <= n_samples && run < 18) {
				float pk = 0.0f, mn = 0.0f;
				int kk = dechirp_peak(rx, sf, samples + cur, 2, 0, &pk, &mn, NULL);
				int diff = wrap_signed(kk - k0, n);

				if (pk < 5.0f * (mn + 1e-9f) || abs(diff) > 1)
					break;
				run++;
				cur += sym_len;
			}
		}

		if (run < 5) {
			/* Weak-signal path: sum the 6 mean-normalized spectra in rx->pre_ring (0 extra FFTs). */
			if (rcnt < pre_m) {
				pos += sym_len;
				continue;
			}
			float acc[N_MAX] = { 0 };

			for (int m = 0; m < pre_m; m++) {
				const float *slot = rx->pre_ring[m];

				for (int k = 0; k < n; k++)
					acc[k] += slot[k];
			}
			float psum = 0.0f, msum = 0.0f;
			int k_int = mag2_peak(acc, n, &psum, &msum, NULL);

			if (psum < pre_thr * (msum + 1e-9f)) {
				pos += sym_len;
				continue;
			}
			/* Burst-edge guard: require >= 4 of the 6 symbols to carry local energy >= 1.8x mean
			 * at bin k_int (+/-1), rejecting single-symbol Wi-Fi/BLE burst edges. */
			int active_slots = 0;
			int k_l = (k_int + n - 1) & (n - 1);
			int k_r = (k_int + 1) & (n - 1);

			for (int m = 0; m < pre_m; m++) {
				const float *slot = rx->pre_ring[m];
				float v = slot[k_int];

				if (slot[k_l] > v)
					v = slot[k_l];
				if (slot[k_r] > v)
					v = slot[k_r];
				if (v >= 1.8f)
					active_slots++;
			}
			if (active_slots < 4) {
				pos += sym_len;
				continue;
			}
			k0 = k_int;
			run = pre_m;
			cur = pos + sym_len;
			int miss = 0;

			while (cur + sym_len <= n_samples && run < 16) {
				dechirp_mag2(rx, sf, samples + cur, 2,
					     rx->dn_re[sf_idx], rx->dn_im[sf_idx], spec);
				float mean_s = 0.0f;

				for (int k = 0; k < n; k++)
					mean_s += spec[k];
				mean_s /= (float)n;
				float local_pk = spec[k0];
				float l1 = spec[(k0 + n - 1) & (n - 1)];
				float r1 = spec[(k0 + 1) & (n - 1)];

				if (l1 > local_pk)
					local_pk = l1;
				if (r1 > local_pk)
					local_pk = r1;
				if (local_pk >= 2.2f * (mean_s + 1e-9f)) {
					run++;
					cur += sym_len;
					miss = 0;
				} else {
					cur += sym_len;
					if (++miss >= 2)
						break;
				}
			}
			if (miss > 0)
				cur -= miss * sym_len;
		}

		/* Search forward from `cur` for the 2.25 downchirps (SFD).
		 * Sum per-symbol mean-normalized SFD spectra so loud burst edges on 1 symbol cannot
		 * dominate the sum, while weak packets (SNR < 0 dB) pass cleanly. */
		int sfd_search_start = cur;
		int sfd_search_end = cur + 4 * sym_len;

		if (sfd_search_end + 2 * sym_len > n_samples)
			sfd_search_end = n_samples - 2 * sym_len;

		int sfd_pos = -1;
		int k_dn = 0;
		float best_dn_score = 0.0f;

		for (int sp = sfd_search_start; sp <= sfd_search_end; sp += n / 2) {
			float m1[N_MAX], m2[N_MAX], msum[N_MAX];

			dechirp_mag2(rx, sf, samples + sp, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], m1);
			dechirp_mag2(rx, sf, samples + sp + sym_len, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], m2);

			float pk1 = 0.0f, mn1 = 0.0f, pk2 = 0.0f, mn2 = 0.0f, pks = 0.0f, mns = 0.0f;
			int kd1 = mag2_peak(m1, n, &pk1, &mn1, NULL);
			int kd2 = mag2_peak(m2, n, &pk2, &mn2, NULL);
			float inv1 = 1.0f / (mn1 + 1e-9f);
			float inv2 = 1.0f / (mn2 + 1e-9f);

			for (int k = 0; k < n; k++)
				msum[k] = m1[k] * inv1 + m2[k] * inv2;
			int kds = mag2_peak(msum, n, &pks, &mns, NULL);
			float r1 = pk1 * inv1;
			float r2 = pk2 * inv2;
			float rs = pks / (mns + 1e-9f);
			/* Require BOTH downchirps to carry energy at the summed peak bin kds (+/-1)
			 * so two unrelated noise peaks cannot trigger a weak SFD. */
			float s1_at = m1[kds];
			float s2_at = m2[kds];
			float s1_l = m1[(kds + n - 1) & (n - 1)], s1_r = m1[(kds + 1) & (n - 1)];
			float s2_l = m2[(kds + n - 1) & (n - 1)], s2_r = m2[(kds + 1) & (n - 1)];

			if (s1_l > s1_at)
				s1_at = s1_l;
			if (s1_r > s1_at)
				s1_at = s1_r;
			if (s2_l > s2_at)
				s2_at = s2_l;
			if (s2_r > s2_at)
				s2_at = s2_r;
			int single_ok = (r1 > 6.0f && r2 > 6.0f && abs(wrap_signed(kd2 - kd1, n)) <= 1);
			int sum_ok = (rs >= sfd_thr && s1_at * inv1 >= 2.5f && s2_at * inv2 >= 2.5f);

			if (single_ok || sum_ok) {
				/* Reject if sp - sym_len is already a strong downchirp (that would mean sp is 1 sym late). */
				float pk_prev = 0.0f, mn_prev = 0.0f;

				if (sp >= sym_len)
					dechirp_peak(rx, sf, samples + sp - sym_len, 2, 1, &pk_prev, &mn_prev, NULL);
				if (pk_prev > 0.5f * pk1 && pk_prev > 6.0f * (mn_prev + 1e-9f))
					continue;
				float score = single_ok ? (r1 + r2) : (2.0f * rs);

				if (score > best_dn_score) {
					best_dn_score = score;
					sfd_pos = sp;
					k_dn = single_ok ? kd1 : kds;
				}
			}
		}
		if (sfd_pos < 0) {
			pos = cur > pos ? cur : (pos + sym_len);
			rcnt = 0;
			continue;
		}

		/* Jointly resolve exact SFD start (STO = 0) and CFO on the SAME symbol grid using
		 * multi-symbol non-coherent upchirp (4..6 syms) + downchirp (2 syms) spectrum integration
		 * to cut weak-SNR CFO/STO variance by ~5x. */
		int ku_here = k0;
		if (sfd_pos >= 3 * sym_len) {
			float uacc[N_MAX] = { 0 }, uspec[N_MAX];
			int ucnt = 0;

			for (int u = 3; u <= 6; u++) {
				int up = sfd_pos - u * sym_len;

				if (up < 0)
					break;
				dechirp_mag2(rx, sf, samples + up, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], uspec);
				for (int k = 0; k < n; k++)
					uacc[k] += uspec[k];
				ucnt++;
			}
			if (ucnt > 0)
				ku_here = mag2_peak(uacc, n, NULL, NULL, NULL);
		}
		int best_sfd = sfd_pos;
		double cfo_bins = 0.0;
		float best_align_score = -1.0f;

		for (int wrap = 0; wrap < 2; wrap++) {
			double diff = (double)wrap_signed(ku_here - k_dn, n);

			if (wrap == 1)
				diff += (diff >= 0.0 ? -(double)n : (double)n);
			int cand_base = sfd_pos - (int)llround(diff);

			/* Fine search ±4 samples around cand_base for exact OSR=2 sample alignment. */
			for (int d = -4; d <= 4; d++) {
				int cand = cand_base + d;

				if (cand < 3 * sym_len || cand + 2 * sym_len > n_samples)
					continue;
				float uacc[N_MAX] = { 0 }, dacc[N_MAX] = { 0 }, spec[N_MAX];
				int ucnt = 0;

				for (int u = 3; u <= 6; u++) {
					int up = cand - u * sym_len;

					if (up < 0)
						break;
					dechirp_mag2(rx, sf, samples + up, 2,
						     rx->dn_re[sf_idx], rx->dn_im[sf_idx], spec);
					for (int k = 0; k < n; k++)
						uacc[k] += spec[k];
					ucnt++;
				}
				dechirp_mag2(rx, sf, samples + cand, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], dacc);
				dechirp_mag2(rx, sf, samples + cand + sym_len, 2,
					     rx->up_re[sf_idx], rx->up_im[sf_idx], spec);
				for (int k = 0; k < n; k++)
					dacc[k] += spec[k];

				float pku = 0.0f, mnu = 0.0f, fbu = 0.0f;
				float pkd = 0.0f, mnd = 0.0f, fbd = 0.0f;
				float pks0 = 0.0f, mns0 = 0.0f;
				int ku = mag2_peak(uacc, n, &pku, &mnu, &fbu);
				int kd1 = mag2_peak(dacc, n, &pkd, &mnd, &fbd);
				int ks0 = dechirp_peak(rx, sf, samples + cand - 2 * sym_len, 2, 0, &pks0, &mns0, NULL);

				/* At true SFD start:
				 * 1. preamble upchirps have ku ≈ kd1 (both equal CFO, small!)
				 * 2. cand - 2*sym_len (sync0) differs from ku by ~+8 (not 0!). */
				int cfo_diff = abs(wrap_signed(ku - kd1, n));
				int s0_diff = wrap_signed(ks0 - ku, n);
				double cfo_est = 0.5 * ((double)wrap_signed(ku, n) + fbu +
							(double)wrap_signed(kd1, n) + fbd);

				/* Require |CFO| <= 0.15 * BW (~122 kHz = +/-50 ppm at 2.44 GHz) to reject
				 * adjacent-channel (+/-1 MHz -> +/-187.5 kHz alias) bleedthrough at low SNR. */
				if (cfo_diff > 1 || fabs(cfo_est) > (double)n * 0.15)
					continue;
				float score = pkd + pku / (float)(ucnt > 0 ? ucnt : 1);
				if (abs(s0_diff - 8) <= 1)
					score *= 2.0f;
				if (score > best_align_score) {
					best_align_score = score;
					best_sfd = cand;
					cfo_bins = cfo_est;
				}
			}
		}
		if (best_align_score < 0.0f) {
			pos = cur > pos ? cur : (pos + sym_len);
			rcnt = 0;
			continue;
		}

		double cfo_hz = cfo_bins * (ELRS_LORA_BW_HZ / (double)n);
		double phase_step = -6.28318530717958647692 * cfo_bins / (double)n;
		int max_cand_syms = 0;

		for (int i = 0; i < n_cand; i++) {
			int ns = lora_payload_symbols(rx, cand_rates[i]);

			if (ns > max_cand_syms)
				max_cand_syms = ns;
		}
		if (max_cand_syms > MAX_PAYLOAD_SYMS)
			max_cand_syms = MAX_PAYLOAD_SYMS;

		/* Precompute fused CFO-derotation * downchirp reference ONCE per packet via phasor recurrence. */
		float cfo_ref_re[N_MAX], cfo_ref_im[N_MAX];
		{
			int sf_idx = sf - SF_MIN;
			const float *dnr = rx->dn_re[sf_idx];
			const float *dni = rx->dn_im[sf_idx];
			double sr = cos(phase_step), si = sin(phase_step);
			double cr = 1.0, ci = 0.0;

			for (int k = 0; k < n; k++) {
				if ((k & 63) == 0 && k > 0) {
					double ang = phase_step * (double)k;

					cr = cos(ang);
					ci = sin(ang);
				}
				float rr = (float)cr, ri = (float)ci;

				cfo_ref_re[k] = dnr[k] * rr - dni[k] * ri;
				cfo_ref_im[k] = dnr[k] * ri + dni[k] * rr;
				double nr = cr * sr - ci * si;
				double ni = cr * si + ci * sr;

				cr = nr;
				ci = ni;
			}
		}

		/* Payload start after best_sfd:
		 * - SF >= 7: 2.25 symbols (= 4*n + n/2 samples at OSR=2) after SFD.
		 * - SF <= 6: SX1280 transmits 2 extra unmodulated upchirps right after the 2.25-sym SFD
		 *   (total 4.25 symbols = 8*n + n/2 samples). Dechirp those 2 upchirps with the
		 *   CFO-derotated reference to snap the payload grid to sub-chip accuracy. */
		int payload_start = best_sfd + 4 * n + n / 2;

		if (sf <= 6) {
			int ext_pos = payload_start;

			payload_start = best_sfd + 8 * n + n / 2;
			if (ext_pos >= 0 && ext_pos + 2 * sym_len <= n_samples) {
				float pke0 = 0.0f, mne0 = 0.0f, fbe0 = 0.0f;
				float pke1 = 0.0f, mne1 = 0.0f, fbe1 = 0.0f;
				int ke0 = dechirp_peak_ref(rx, sf, samples + ext_pos, 2, cfo_ref_re, cfo_ref_im,
							   &pke0, &mne0, &fbe0, NULL);
				int ke1 = dechirp_peak_ref(rx, sf, samples + ext_pos + sym_len, 2, cfo_ref_re,
							   cfo_ref_im, &pke1, &mne1, &fbe1, NULL);

				if (pke0 > 5.0f * (mne0 + 1e-9f) && pke1 > 5.0f * (mne1 + 1e-9f) &&
				    abs(wrap_signed(ke1 - ke0, n)) <= 1) {
					double dt_chips = 0.5 * ((double)wrap_signed(ke0, n) + (double)fbe0 +
								 (double)wrap_signed(ke1, n) + (double)fbe1);

					if (fabs(dt_chips) <= 4.0) {
						int snapped = payload_start - (int)llround(2.0 * dt_chips);

						if (snapped >= 0)
							payload_start = snapped;
					}
				}
			}
		}

		/* Extract payload symbols with fused CFO derotation + dechirp. */
		uint16_t syms[MAX_PAYLOAD_SYMS];
		double sym_snr[MAX_PAYLOAD_SYMS], sym_pwr[MAX_PAYLOAD_SYMS];
		int extracted = 0;

		for (int s = 0; s < max_cand_syms; s++) {
			int sp = payload_start + s * sym_len;

			if (sp + sym_len > n_samples)
				break;
			float pk = 0.0f, mn = 0.0f;
			double pwr = 0.0;
			int bin = dechirp_peak_ref(rx, sf, samples + sp, 2, cfo_ref_re, cfo_ref_im,
						   &pk, &mn, NULL, &pwr);

			syms[s] = (uint16_t)bin;
			sym_snr[s] = (double)pk / ((double)mn + 1e-9);
			sym_pwr[s] = pwr / (double)n;
			extracted++;
		}

		/* Choose matching rate(s) for this SF (when both OTA4 and OTA8 share an SF, e.g.,
		 * L500 vs L333 at SF5 or L150 vs L100 at SF7, select by continuous symbol energy).
		 * Requiring active energy immediately across best_syms..best_syms+1 as well as the
		 * tail prevents a back-to-back downlink L500 packet from being misclassified as L333. */
		int chosen = -1;
		int best_syms = 0;

		for (int i = 0; i < n_cand; i++) {
			int r = cand_rates[i];
			int ns = lora_payload_symbols(rx, r);

			if (extracted < ns)
				continue;
			if (chosen < 0) {
				chosen = r;
				best_syms = ns;
			} else if (ns > best_syms) {
				/* Expected pure-noise peak/mean ratio H_N = sum_{k=1}^N 1/k:
				 * SF5(32)=4.06, SF6(64)=4.74, SF7(128)=5.43, SF8(256)=6.12.
				 * Requiring extra symbols > H_N + margin (>8 sigma above noise mean)
				 * prevents L150/L500 (OTA4) from ever misclassifying as L100/L333 (OTA8),
				 * while still promoting genuine weak OTA8 packets down to -9 dB SNR. */
				double noise_h = (sf <= 5) ? 4.1 : (sf == 6) ? 4.8 : (sf == 7) ? 5.5 : 6.1;
				double sym_thr = noise_h + 2.5;
				int extra = ns - best_syms;
				int active = 0;
				double extra_sum = 0.0;
				double bridge_snr = (best_syms + 1 < ns)
							? 0.5 * (sym_snr[best_syms] + sym_snr[best_syms + 1])
							: sym_snr[best_syms];
				int bridge_ok = (sym_snr[best_syms] > sym_thr &&
						 (best_syms + 1 >= ns || sym_snr[best_syms + 1] > sym_thr));
				int tail_ok = (sym_snr[ns - 1] > sym_thr);

				for (int s = best_syms; s < ns; s++) {
					extra_sum += sym_snr[s];
					if (sym_snr[s] > sym_thr)
						active++;
				}
				double mean_extra = extra_sum / (double)(extra > 0 ? extra : 1);
				int strong_match = (bridge_ok && tail_ok && active * 4 >= extra * 3);
				int weak_match = (bridge_snr > noise_h + 2.5 && sym_snr[ns - 1] > noise_h + 2.0 &&
						  mean_extra > noise_h + 3.0);

				if (strong_match || weak_match) {
					chosen = r;
					best_syms = ns;
				}
			}
		}

		if (chosen >= 0 && found < max_out) {
			struct elrs_lora_pkt cand;
			int preamble_start = best_sfd - (elrs_rates[chosen].preamble_syms + 2) * sym_len;
			double pwr_sum = 0.0, snr_sum = 0.0;

			for (int s = 0; s < best_syms; s++) {
				pwr_sum += sym_pwr[s];
				snr_sum += sym_snr[s];
			}
			double mean_sym_snr = snr_sum / (double)(best_syms > 0 ? best_syms : 1);
			double noise_h = (sf <= 5) ? 4.1 : (sf == 6) ? 4.8 : (sf == 7) ? 5.5 : 6.1;

			/* Reject noise/clutter candidates whose payload mean peak/mean does not rise
			 * meaningfully above the pure-noise harmonic expectation H_N. */
			if (mean_sym_snr < noise_h + 1.2) {
				pos = best_sfd + 2 * sym_len;
				rcnt = 0;
				continue;
			}
			if (preamble_start < 0)
				preamble_start = pos;
			memset(&cand, 0, sizeof(cand));
			cand.rate_id = chosen;
			cand.sf = sf;
			cand.cr = elrs_rates[chosen].cr;
			cand.len = elrs_rates[chosen].ota_bytes;
			cand.sample_offset = preamble_start;
			cand.end_offset = payload_start + best_syms * sym_len;
			cand.cfo_hz = (float)cfo_hz;
			cand.power = (float)(pwr_sum / (double)(best_syms > 0 ? best_syms : 1));
			/* Processing gain of N-point dechirp FFT is N; linear SNR ≈ (peak/mean - 1) / N. */
			double lin_snr = (mean_sym_snr - 1.0) / (double)n;
			cand.snr_db = (float)(10.0 * log10(lin_snr > 1e-4 ? lin_snr : 1e-4));
			int best_corr = 0;
			int best_uncorr = lora_decode_payload(rx, chosen, syms, best_syms, 0, cand.bytes, &best_corr);

			/* If Hamming FEC detected uncorrectable errors (or >= 3 single-bit corrections on CR 4/8):
			 * 1. For SF5/SF6, also try +/-1 integer bin slip (weak-SNR CFO rounding off by 1 bin).
			 * 2. Retry adjacent OSR=2 half-chip sample alignments (+/- 1 sample) to recover from
			 *    half-chip STO boundary straddling on real RF bursts. */
			if ((cand.cr == 8 && (best_uncorr > 0 || best_corr >= 3)) ||
			    (cand.cr == 6 && best_uncorr > 0)) {
				if (sf <= 6) {
					static const int bin_slips[2] = { -1, 1 };

					for (int bi = 0; bi < 2 && (best_uncorr > 0 || best_corr > 0); bi++) {
						uint8_t alt_bytes[13];
						int alt_corr = 0;
						int alt_uncorr = lora_decode_payload(rx, chosen, syms, best_syms,
										     bin_slips[bi], alt_bytes,
										     &alt_corr);

						if (alt_uncorr < best_uncorr ||
						    (alt_uncorr == best_uncorr && alt_corr < best_corr)) {
							memcpy(cand.bytes, alt_bytes, (size_t)cand.len);
							best_uncorr = alt_uncorr;
							best_corr = alt_corr;
						}
					}
				}
				static const int shifts[2] = { 1, -1 };

				for (int si = 0; si < 2 && (best_uncorr > 0 || best_corr > 0); si++) {
					int sh = shifts[si];
					int alt_start = payload_start + sh;

					if (alt_start < 0 || alt_start + best_syms * sym_len > n_samples)
						continue;
					uint16_t alt_syms[MAX_PAYLOAD_SYMS];

					for (int s = 0; s < best_syms; s++) {
						alt_syms[s] = (uint16_t)dechirp_peak_ref(
							rx, sf, samples + alt_start + s * sym_len, 2,
							cfo_ref_re, cfo_ref_im, NULL, NULL, NULL, NULL);
					}
					int n_btry = (sf <= 6) ? 3 : 1;
					static const int btry[3] = { 0, -1, 1 };

					for (int bi = 0; bi < n_btry && (best_uncorr > 0 || best_corr > 0); bi++) {
						uint8_t alt_bytes[13];
						int alt_corr = 0;
						int alt_uncorr = lora_decode_payload(rx, chosen, alt_syms, best_syms,
										     btry[bi], alt_bytes, &alt_corr);

						if (alt_uncorr < best_uncorr ||
						    (alt_uncorr == best_uncorr && alt_corr < best_corr)) {
							memcpy(cand.bytes, alt_bytes, (size_t)cand.len);
							best_uncorr = alt_uncorr;
							best_corr = alt_corr;
						}
					}
				}
			}
			cand.fec_uncorr = best_uncorr;
			/* Drop uncorrectable clutter candidates before emitting (saves proto work & false stats). */
			if (best_uncorr > (!rate_mask ? 1 : 2)) {
				pos = best_sfd + 2 * sym_len;
				rcnt = 0;
				continue;
			}
			out[found++] = cand;
			pos = (int)cand.end_offset;
			rcnt = 0;
		} else {
			pos = best_sfd + 2 * sym_len;
			rcnt = 0;
		}
	}
	return found;
}

static int demod_all_sfs(struct elrs_lora_rx *rx, const cf *samples, int n_samples, unsigned int rate_mask,
			 struct elrs_lora_pkt *out, int max_out)
{
	int total = 0;
	int order[SF_MAX - SF_MIN + 1];
	int n_order = 0;

	/* Try last locked SF first during blind search to skip redundant full-buffer scans. */
	if (!rate_mask && rx->last_sf >= SF_MIN && rx->last_sf <= SF_MAX)
		order[n_order++] = rx->last_sf;
	for (int sf = SF_MIN; sf <= SF_MAX; sf++) {
		if (!n_order || sf != order[0])
			order[n_order++] = sf;
	}

	for (int i = 0; i < n_order && total < max_out; i++) {
		int sf = order[i];
		int got = demod_for_sf(rx, samples, n_samples, sf, rate_mask, out + total, max_out - total);

		if (got > 0) {
			int has_clean = 0;

			for (int k = 0; k < got; k++) {
				if (out[total + k].fec_uncorr == 0) {
					has_clean = 1;
					break;
				}
			}
			total += got;
			if (has_clean) {
				rx->last_sf = sf;
				/* Stop scanning other SFs on blind search ONLY once a clean packet is found. */
				if (!rate_mask)
					break;
			}
		}
	}
	return total;
}

static int demod_inverted(struct elrs_lora_rx *rx, const cf *samples, int n_samples, unsigned int rate_mask,
			  struct elrs_lora_pkt *out, int max_out)
{
	if (n_samples > rx->conj_cap) {
		cf *nb = realloc(rx->conj_buf, (size_t)n_samples * sizeof(cf));

		if (!nb)
			return 0;
		rx->conj_buf = nb;
		rx->conj_cap = n_samples;
	}
	for (int i = 0; i < n_samples; i++)
		rx->conj_buf[i] = conjf(samples[i]);
	int got = demod_all_sfs(rx, rx->conj_buf, n_samples, rate_mask, out, max_out);

	for (int i = 0; i < got; i++) {
		out[i].iq_invert = 1;
		out[i].cfo_hz = -out[i].cfo_hz;
	}
	return got;
}

int elrs_lora_demod_ex(struct elrs_lora_rx *rx, const cf *samples, int n_samples, unsigned int rate_mask,
		       int iq_mode, struct elrs_lora_pkt *out, int max_out)
{
	if (!rx || !samples || n_samples < 512 || max_out <= 0)
		return 0;
	if (iq_mode == ELRS_IQ_NORMAL)
		return demod_all_sfs(rx, samples, n_samples, rate_mask, out, max_out);
	if (iq_mode == ELRS_IQ_INVERTED)
		return demod_inverted(rx, samples, n_samples, rate_mask, out, max_out);

	/* ELRS_IQ_AUTO: try normal IQ first; if 0 clean packets, try conjugated LORA_IQ_INVERTED. */
	int n_norm = demod_all_sfs(rx, samples, n_samples, rate_mask, out, max_out);
	int norm_clean = 0;

	for (int i = 0; i < n_norm; i++) {
		if (out[i].fec_uncorr == 0) {
			norm_clean = 1;
			break;
		}
	}
	if (norm_clean)
		return n_norm;

	struct elrs_lora_pkt inv_tmp[16];
	int inv_cap = max_out < 16 ? max_out : 16;
	int n_inv = demod_inverted(rx, samples, n_samples, rate_mask, inv_tmp, inv_cap);
	int inv_clean = 0;

	for (int i = 0; i < n_inv; i++) {
		if (inv_tmp[i].fec_uncorr == 0) {
			inv_clean = 1;
			break;
		}
	}
	if (inv_clean || (n_norm == 0 && n_inv > 0)) {
		memcpy(out, inv_tmp, (size_t)n_inv * sizeof(out[0]));
		return n_inv;
	}
	return n_norm;
}

int elrs_lora_demod(struct elrs_lora_rx *rx, const cf *samples, int n_samples, unsigned int rate_mask,
		    struct elrs_lora_pkt *out, int max_out)
{
	return elrs_lora_demod_ex(rx, samples, n_samples, rate_mask, ELRS_IQ_AUTO, out, max_out);
}

/* ---- Dual-RX Post-Dechirp Coherent MRC LoRa Demodulator --------------------------------------- */

static int ensure_lora_mrc_buf(struct elrs_lora_rx *rx, int need)
{
	if (need <= rx->mrc_cap)
		return 1;
	cf *nb = realloc(rx->mrc_buf, (size_t)need * sizeof(cf));

	if (!nb)
		return 0;
	rx->mrc_buf = nb;
	rx->mrc_cap = need;
	return 1;
}

static void lora_mrc_combine(const cf *restrict s0, const cf *restrict s1, cf *restrict dst, int n,
			     float w0, float w1r, float w1i)
{
	int k = 0;
#if defined(__ARM_NEON)
	const float *f0 = (const float *)(const void *)s0;
	const float *f1 = (const float *)(const void *)s1;
	float *fd = (float *)(void *)dst;
	const float32x4_t vw0 = vdupq_n_f32(w0);
	const float32x4_t vw1r = vdupq_n_f32(w1r);
	const float32x4_t vw1i = vdupq_n_f32(w1i);

	for (; k + 4 <= n; k += 4) {
		float32x4x2_t a = vld2q_f32(f0 + 2 * k);
		float32x4x2_t b = vld2q_f32(f1 + 2 * k);
		float32x4_t yr = vfmsq_f32(vfmaq_f32(vmulq_f32(vw0, a.val[0]), vw1r, b.val[0]), vw1i, b.val[1]);
		float32x4_t yi = vfmaq_f32(vfmaq_f32(vmulq_f32(vw0, a.val[1]), vw1r, b.val[1]), vw1i, b.val[0]);
		float32x4x2_t outv = { .val = { yr, yi } };

		vst2q_f32(fd + 2 * k, outv);
	}
#endif
	for (; k < n; k++) {
		float r0 = crealf(s0[k]), i0 = cimagf(s0[k]);
		float r1 = crealf(s1[k]), i1 = cimagf(s1[k]);

		dst[k] = (w0 * r0 + w1r * r1 - w1i * i1) +
			 I * (w0 * i0 + w1r * i1 + w1i * r1);
	}
}

/* Estimate exact complex MRC weights in the dechirped preamble + SFD peak bin(s), where LoRa's
 * +15..+24 dB dechirp gain makes phase + SNR estimation rock-solid even at -13..-14 dB baseband SNR.
 * Accumulates R01, P0, P1 over identical (symbol, bin) terms so 0 <= coh^2 <= 1, and applies
 * symmetric dead-antenna selection-diversity guards + Cauchy-Schwarz sqrt(S_i)/noise_i weights. */
static void estimate_lora_mrc_weights(const struct elrs_lora_rx *rx, int sf,
				      const cf *s0, const cf *s1, int n_samples, int best_sfd,
				      const float *cfo_dn_re, const float *cfo_dn_im,
				      const float *cfo_up_re, const float *cfo_up_im,
				      float *out_w0, float *out_w1r, float *out_w1i)
{
	const int n = 1 << sf;
	const int sym_len = 2 * n;
	const int mask = n - 1;
	const int bins[3] = { mask, 0, 1 };
	float c0r[8][3], c0i[8][3], c1r[8][3], c1i[8][3];
	float n0_m[8], n1_m[8];
	double bin_score[3] = { 0.0, 0.0, 0.0 };
	int n_cal = 0;

	/* Collect up to 6 aligned preamble upchirps + 2 SFD downchirps. */
	for (int sidx = 0; sidx < 8; sidx++) {
		int sp;
		const float *r_re, *r_im;

		if (sidx < 6) {
			sp = best_sfd - (sidx + 3) * sym_len;
			r_re = cfo_dn_re;
			r_im = cfo_dn_im;
		} else {
			sp = best_sfd + (sidx - 6) * sym_len;
			r_re = cfo_up_re;
			r_im = cfo_up_im;
		}
		if (sp < 0 || sp + sym_len > n_samples)
			continue;

		float re0[N_MAX], im0[N_MAX], mag0[N_MAX];
		float re1[N_MAX], im1[N_MAX], mag1[N_MAX];

		dechirp_fft_cplx(rx, sf, s0 + sp, 2, r_re, r_im, re0, im0, mag0);
		dechirp_fft_cplx(rx, sf, s1 + sp, 2, r_re, r_im, re1, im1, mag1);

		double sum0 = 0.0, sum1 = 0.0;

		for (int k = 0; k < n; k++) {
			sum0 += (double)mag0[k];
			sum1 += (double)mag1[k];
		}
		double ex0 = (double)mag0[mask] + (double)mag0[0] + (double)mag0[1];
		double ex1 = (double)mag1[mask] + (double)mag1[0] + (double)mag1[1];
		float nv0 = (float)((sum0 - ex0) / (double)(n - 3));
		float nv1 = (float)((sum1 - ex1) / (double)(n - 3));

		if (nv0 < 0.0f)
			nv0 = 0.0f;
		if (nv1 < 0.0f)
			nv1 = 0.0f;
		n0_m[n_cal] = nv0;
		n1_m[n_cal] = nv1;
		for (int bi = 0; bi < 3; bi++) {
			int b = bins[bi];

			c0r[n_cal][bi] = re0[b];
			c0i[n_cal][bi] = im0[b];
			c1r[n_cal][bi] = re1[b];
			c1i[n_cal][bi] = im1[b];
			bin_score[bi] += (double)mag0[b] / ((double)nv0 + 1e-9) +
					 (double)mag1[b] / ((double)nv1 + 1e-9);
		}
		n_cal++;
	}

	if (n_cal == 0) {
		*out_w0 = 0.70710678f;
		*out_w1r = 0.70710678f;
		*out_w1i = 0.0f;
		return;
	}

	/* Pick peak bin among {-1, 0, +1}, plus adjacent split bin if energy > 35% of peak. */
	int best_bi = 1;

	if (bin_score[0] > bin_score[best_bi])
		best_bi = 0;
	if (bin_score[2] > bin_score[best_bi])
		best_bi = 2;

	int use_bi[2] = { best_bi, -1 };
	int n_use = 1;
	int adj_bi = -1;
	double adj_sc = 0.0;

	for (int bi = 0; bi < 3; bi++) {
		if (bi != best_bi && bin_score[bi] > adj_sc) {
			adj_sc = bin_score[bi];
			adj_bi = bi;
		}
	}
	if (adj_bi >= 0 && adj_sc > 0.35 * bin_score[best_bi])
		use_bi[n_use++] = adj_bi;

	double r01_re = 0.0, r01_im = 0.0, p0_sum = 0.0, p1_sum = 0.0;
	double noise0_sum = 0.0, noise1_sum = 0.0;

	for (int m = 0; m < n_cal; m++) {
		noise0_sum += (double)n_use * (double)n0_m[m];
		noise1_sum += (double)n_use * (double)n1_m[m];
		for (int ui = 0; ui < n_use; ui++) {
			int bi = use_bi[ui];
			double x0r = (double)c0r[m][bi], x0i = (double)c0i[m][bi];
			double x1r = (double)c1r[m][bi], x1i = (double)c1i[m][bi];

			p0_sum += x0r * x0r + x0i * x0i;
			p1_sum += x1r * x1r + x1i * x1i;
			/* R01 = X0 * conj(X1) -> aligns s1 to s0: w1 ~ R01 / |R01| */
			r01_re += x0r * x1r + x0i * x1i;
			r01_im += x0i * x1r - x0r * x1i;
		}
	}

	double s0_ex = p0_sum > noise0_sum ? (p0_sum - noise0_sum) : 0.0;
	double s1_ex = p1_sum > noise1_sum ? (p1_sum - noise1_sum) : 0.0;
	/* Common noise floor protects noiseless synthetic signals while preserving exact
	 * unequal-noise Cauchy-Schwarz weighting sqrt(S_i) / noise_i when noise > 0. */
	double n_floor = 1e-6 * (p0_sum > p1_sum ? p0_sum : p1_sum) + 1e-18;
	double n0_eff = noise0_sum > n_floor ? noise0_sum : n_floor;
	double n1_eff = noise1_sum > n_floor ? noise1_sum : n_floor;
	double r2 = r01_re * r01_re + r01_im * r01_im;
	int ok0 = (s0_ex > 0.8 * noise0_sum && p0_sum > 1e-18);
	int ok1 = (s1_ex > 0.8 * noise1_sum && p1_sum > 1e-18);
	int coh_ok = (p0_sum > 1e-18 && p1_sum > 1e-18 && r2 >= 0.20 * p0_sum * p1_sum);

	if (ok0 && ok1 && coh_ok) {
		double w0_raw = sqrt(s0_ex) / n0_eff;
		double w1_raw = sqrt(s1_ex) / n1_eff;
		double norm = hypot(w0_raw, w1_raw);
		double r_mag = sqrt(r2);

		if (norm > 1e-18 && r_mag > 1e-18) {
			*out_w0 = (float)(w0_raw / norm);
			*out_w1r = (float)((w1_raw / norm) * (r01_re / r_mag));
			*out_w1i = (float)((w1_raw / norm) * (r01_im / r_mag));
			return;
		}
	}

	/* Selection diversity fallback (dead/disconnected antenna or incoherent interferer). */
	double snr0 = s0_ex / n0_eff;
	double snr1 = s1_ex / n1_eff;

	if (snr0 > snr1 || (snr0 == snr1 && p0_sum >= p1_sum)) {
		*out_w0 = 1.0f;
		*out_w1r = 0.0f;
		*out_w1i = 0.0f;
	} else {
		*out_w0 = 0.0f;
		*out_w1r = 1.0f;
		*out_w1i = 0.0f;
	}
}

/* Count how many of the 6 ring slots have local peak (+/-1) >= slot_thr at bin k_int. */
static int count_ring_active(const float ring[6][N_MAX], int n, int k_int, float slot_thr)
{
	int active = 0;
	int k_l = (k_int + n - 1) & (n - 1);
	int k_r = (k_int + 1) & (n - 1);

	for (int m = 0; m < 6; m++) {
		float v = ring[m][k_int];

		if (ring[m][k_l] > v)
			v = ring[m][k_l];
		if (ring[m][k_r] > v)
			v = ring[m][k_r];
		if (v >= slot_thr)
			active++;
	}
	return active;
}

static int count_dual_ring_active(const float ring0[6][N_MAX], const float ring1[6][N_MAX],
				  int n, int k_int, float slot_thr)
{
	int active = 0;
	int k_l = (k_int + n - 1) & (n - 1);
	int k_r = (k_int + 1) & (n - 1);

	for (int m = 0; m < 6; m++) {
		float vc = 0.5f * (ring0[m][k_int] + ring1[m][k_int]);
		float vl = 0.5f * (ring0[m][k_l] + ring1[m][k_l]);
		float vr = 0.5f * (ring0[m][k_r] + ring1[m][k_r]);
		float v = vc;

		if (vl > v)
			v = vl;
		if (vr > v)
			v = vr;
		if (v >= slot_thr)
			active++;
	}
	return active;
}

/* Dual-RX demodulator for one SF across synchronized (s0, s1) 1.625 Msps baseband streams. */
static int demod_for_sf_dual(struct elrs_lora_rx *rx, const cf *s0, const cf *s1, int n_samples,
			     int sf, unsigned int rate_mask, struct elrs_lora_pkt *out, int max_out)
{
	const int sf_idx = sf - SF_MIN;
	const int n = 1 << sf;
	const int sym_len = 2 * n;
	/* Recalibrated Gamma(12,1) preamble & Gamma(4,1) SFD CFAR thresholds (3x-10x stricter FAR
	 * than single-RX), plus slightly tightened single-antenna fallback thresholds (+0.2 / +0.35)
	 * so a dead/disconnected second antenna suffers ~0 dB detection loss with 0 extra FFTs. */
	static const float pre_thr_dual_tbl[SF_MAX - SF_MIN + 1] = { 2.90f, 3.05f, 3.25f, 3.40f };
	static const float pre_thr_fb_tbl[SF_MAX - SF_MIN + 1] = { 3.80f, 4.00f, 4.30f, 4.60f };
	static const float sfd_thr_dual_tbl[SF_MAX - SF_MIN + 1] = { 4.70f, 4.90f, 5.10f, 5.30f };
	static const float sfd_thr_fb_tbl[SF_MAX - SF_MIN + 1] = { 6.95f, 7.25f, 7.65f, 8.05f };
	const int pre_m = 6;
	const float pre_thr_dual = pre_thr_dual_tbl[sf_idx];
	const float pre_thr_fb = pre_thr_fb_tbl[sf_idx];
	const float sfd_thr_dual = sfd_thr_dual_tbl[sf_idx];
	const float sfd_thr_fb = sfd_thr_fb_tbl[sf_idx];
	int found = 0;
	int pos = 0;

	int cand_rates[2], n_cand = 0;

	for (int r = 0; r < ELRS_RATE_COUNT; r++) {
		if (elrs_rates[r].modem == ELRS_MODEM_LORA && elrs_rates[r].sf == sf &&
		    (!rate_mask || (rate_mask & (1u << r))))
			cand_rates[n_cand++] = r;
	}
	if (!n_cand)
		return 0;

	int min_syms = 999;

	for (int i = 0; i < n_cand; i++) {
		int s = lora_payload_symbols(rx, cand_rates[i]);

		if (s < min_syms)
			min_syms = s;
	}

	int rcnt = 0;

	while (pos + (3 + min_syms) * sym_len <= n_samples && pos + sym_len <= n_samples && found < max_out) {
		float spec0[N_MAX], spec1[N_MAX], spec_d[N_MAX];
		float p0 = 0.0f, m0 = 0.0f, p1 = 0.0f, m1 = 0.0f, pd = 0.0f, md = 0.0f;

		dechirp_mag2(rx, sf, s0 + pos, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], spec0);
		dechirp_mag2(rx, sf, s1 + pos, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], spec1);
		int k0_0 = mag2_peak(spec0, n, &p0, &m0, NULL);
		int k0_1 = mag2_peak(spec1, n, &p1, &m1, NULL);
		float inv0 = 1.0f / (m0 + 1e-9f);
		float inv1 = 1.0f / (m1 + 1e-9f);
		float *slot0 = rx->pre_ring[rcnt % pre_m];
		float *slot1 = rx->pre_ring1[rcnt % pre_m];

		for (int k = 0; k < n; k++) {
			float v0 = spec0[k] * inv0;
			float v1 = spec1[k] * inv1;

			slot0[k] = v0;
			slot1[k] = v1;
			spec_d[k] = 0.5f * (v0 + v1);
		}
		rcnt++;
		int k0_d = mag2_peak(spec_d, n, &pd, &md, NULL);
		float r0 = p0 * inv0, r1 = p1 * inv1, rd = pd / (md + 1e-9f);

		int k0 = k0_d;
		int cur = pos + sym_len;
		int run = 0;

		if (rd >= 4.5f || r0 >= 6.0f || r1 >= 6.0f) {
			if (rd < 4.5f)
				k0 = (r0 >= r1) ? k0_0 : k0_1;
			run = 1;
			while (cur + sym_len <= n_samples && run < 18) {
				float c0[N_MAX], c1[N_MAX], cd[N_MAX];
				float cp0 = 0.0f, cm0 = 0.0f, cp1 = 0.0f, cm1 = 0.0f, cpd = 0.0f, cmd = 0.0f;

				dechirp_mag2(rx, sf, s0 + cur, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], c0);
				dechirp_mag2(rx, sf, s1 + cur, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], c1);
				int kk0 = mag2_peak(c0, n, &cp0, &cm0, NULL);
				int kk1 = mag2_peak(c1, n, &cp1, &cm1, NULL);
				float ci0 = 1.0f / (cm0 + 1e-9f), ci1 = 1.0f / (cm1 + 1e-9f);

				for (int k = 0; k < n; k++)
					cd[k] = 0.5f * (c0[k] * ci0 + c1[k] * ci1);
				int kkd = mag2_peak(cd, n, &cpd, &cmd, NULL);
				int ok = (cpd >= 4.0f * (cmd + 1e-9f) && abs(wrap_signed(kkd - k0, n)) <= 1) ||
					 (cp0 >= 5.0f * (cm0 + 1e-9f) && abs(wrap_signed(kk0 - k0, n)) <= 1) ||
					 (cp1 >= 5.0f * (cm1 + 1e-9f) && abs(wrap_signed(kk1 - k0, n)) <= 1);

				if (!ok)
					break;
				run++;
				cur += sym_len;
			}
		}

		if (run < 5) {
			if (rcnt < pre_m) {
				pos += sym_len;
				continue;
			}
			float acc0[N_MAX] = { 0 }, acc1[N_MAX] = { 0 }, acc_d[N_MAX] = { 0 };

			for (int m = 0; m < pre_m; m++) {
				const float *r0s = rx->pre_ring[m];
				const float *r1s = rx->pre_ring1[m];

				for (int k = 0; k < n; k++) {
					acc0[k] += r0s[k];
					acc1[k] += r1s[k];
				}
			}
			for (int k = 0; k < n; k++)
				acc_d[k] = 0.5f * (acc0[k] + acc1[k]);

			float pd_s = 0.0f, md_s = 0.0f, p0_s = 0.0f, m0_s = 0.0f, p1_s = 0.0f, m1_s = 0.0f;
			int kd_i = mag2_peak(acc_d, n, &pd_s, &md_s, NULL);
			int k0_i = mag2_peak(acc0, n, &p0_s, &m0_s, NULL);
			int k1_i = mag2_peak(acc1, n, &p1_s, &m1_s, NULL);

			int matched = 0;

			if (pd_s >= pre_thr_dual * (md_s + 1e-9f) &&
			    count_dual_ring_active(rx->pre_ring, rx->pre_ring1, n, kd_i, 1.65f) >= 4) {
				k0 = kd_i;
				matched = 1;
			} else if (p0_s >= pre_thr_fb * (m0_s + 1e-9f) &&
				   count_ring_active(rx->pre_ring, n, k0_i, 1.8f) >= 4) {
				k0 = k0_i;
				matched = 1;
			} else if (p1_s >= pre_thr_fb * (m1_s + 1e-9f) &&
				   count_ring_active(rx->pre_ring1, n, k1_i, 1.8f) >= 4) {
				k0 = k1_i;
				matched = 1;
			}
			if (!matched) {
				pos += sym_len;
				continue;
			}
			run = pre_m;
			cur = pos + sym_len;
			int miss = 0;

			while (cur + sym_len <= n_samples && run < 16) {
				float c0[N_MAX], c1[N_MAX];

				dechirp_mag2(rx, sf, s0 + cur, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], c0);
				dechirp_mag2(rx, sf, s1 + cur, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], c1);
				float ms0 = 0.0f, ms1 = 0.0f;

				for (int k = 0; k < n; k++) {
					ms0 += c0[k];
					ms1 += c1[k];
				}
				ms0 /= (float)n;
				ms1 /= (float)n;
				float ci0 = 1.0f / (ms0 + 1e-9f), ci1 = 1.0f / (ms1 + 1e-9f);
				int kl = (k0 + n - 1) & (n - 1), kr = (k0 + 1) & (n - 1);
				float l0 = c0[k0];

				if (c0[kl] > l0) l0 = c0[kl];
				if (c0[kr] > l0) l0 = c0[kr];
				float l1 = c1[k0];

				if (c1[kl] > l1) l1 = c1[kl];
				if (c1[kr] > l1) l1 = c1[kr];
				float ld = 0.5f * (c0[k0] * ci0 + c1[k0] * ci1);
				float ldl = 0.5f * (c0[kl] * ci0 + c1[kl] * ci1);
				float ldr = 0.5f * (c0[kr] * ci0 + c1[kr] * ci1);

				if (ldl > ld) ld = ldl;
				if (ldr > ld) ld = ldr;
				if (ld >= 1.8f || l0 * ci0 >= 2.2f || l1 * ci1 >= 2.2f) {
					run++;
					cur += sym_len;
					miss = 0;
				} else {
					cur += sym_len;
					if (++miss >= 2)
						break;
				}
			}
			if (miss > 0)
				cur -= miss * sym_len;
		}

		/* Dual-RX SFD downchirp search with Gamma(4,1) CFAR + single-antenna dead-chain fallback. */
		int sfd_search_start = cur;
		int sfd_search_end = cur + 4 * sym_len;

		if (sfd_search_end + 2 * sym_len > n_samples)
			sfd_search_end = n_samples - 2 * sym_len;

		int sfd_pos = -1;
		int k_dn = 0;
		float best_dn_score = 0.0f;

		for (int sp = sfd_search_start; sp <= sfd_search_end; sp += n / 2) {
			float m1_0[N_MAX], m1_1[N_MAX], m2_0[N_MAX], m2_1[N_MAX];
			float sum0[N_MAX], sum1[N_MAX], sum_d[N_MAX];

			dechirp_mag2(rx, sf, s0 + sp, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], m1_0);
			dechirp_mag2(rx, sf, s1 + sp, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], m1_1);
			dechirp_mag2(rx, sf, s0 + sp + sym_len, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], m2_0);
			dechirp_mag2(rx, sf, s1 + sp + sym_len, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], m2_1);

			float pk1_0 = 0.0f, mn1_0 = 0.0f, pk1_1 = 0.0f, mn1_1 = 0.0f;
			float pk2_0 = 0.0f, mn2_0 = 0.0f, pk2_1 = 0.0f, mn2_1 = 0.0f;

			(void)mag2_peak(m1_0, n, &pk1_0, &mn1_0, NULL);
			(void)mag2_peak(m1_1, n, &pk1_1, &mn1_1, NULL);
			(void)mag2_peak(m2_0, n, &pk2_0, &mn2_0, NULL);
			(void)mag2_peak(m2_1, n, &pk2_1, &mn2_1, NULL);
			float i10 = 1.0f / (mn1_0 + 1e-9f), i11 = 1.0f / (mn1_1 + 1e-9f);
			float i20 = 1.0f / (mn2_0 + 1e-9f), i21 = 1.0f / (mn2_1 + 1e-9f);

			for (int k = 0; k < n; k++) {
				float a0 = m1_0[k] * i10, a1 = m1_1[k] * i11;
				float b0 = m2_0[k] * i20, b1 = m2_1[k] * i21;

				sum0[k] = a0 + b0;
				sum1[k] = a1 + b1;
				sum_d[k] = 0.5f * (sum0[k] + sum1[k]);
			}
			float pks_d = 0.0f, mns_d = 0.0f, pks0 = 0.0f, mns0 = 0.0f, pks1 = 0.0f, mns1 = 0.0f;
			int kds_d = mag2_peak(sum_d, n, &pks_d, &mns_d, NULL);
			int kds0 = mag2_peak(sum0, n, &pks0, &mns0, NULL);
			int kds1 = mag2_peak(sum1, n, &pks1, &mns1, NULL);
			float rs_d = pks_d / (mns_d + 1e-9f);
			float rs0 = pks0 / (mns0 + 1e-9f);
			float rs1 = pks1 / (mns1 + 1e-9f);

			int ok = 0;
			int cand_kdn = kds_d;
			float score = 0.0f;

			if (rs_d >= sfd_thr_dual) {
				int kl = (kds_d + n - 1) & (n - 1), kr = (kds_d + 1) & (n - 1);
				float d1 = 0.5f * (m1_0[kds_d] * i10 + m1_1[kds_d] * i11);
				float d1l = 0.5f * (m1_0[kl] * i10 + m1_1[kl] * i11);
				float d1r = 0.5f * (m1_0[kr] * i10 + m1_1[kr] * i11);
				float d2 = 0.5f * (m2_0[kds_d] * i20 + m2_1[kds_d] * i21);
				float d2l = 0.5f * (m2_0[kl] * i20 + m2_1[kl] * i21);
				float d2r = 0.5f * (m2_0[kr] * i20 + m2_1[kr] * i21);

				if (d1l > d1) d1 = d1l;
				if (d1r > d1) d1 = d1r;
				if (d2l > d2) d2 = d2l;
				if (d2r > d2) d2 = d2r;
				if (d1 >= 2.0f && d2 >= 2.0f) {
					ok = 1;
					cand_kdn = kds_d;
					score = 2.0f * rs_d;
				}
			}
			if (!ok && rs0 >= sfd_thr_fb) {
				int kl = (kds0 + n - 1) & (n - 1), kr = (kds0 + 1) & (n - 1);
				float d1 = m1_0[kds0];
				float d2 = m2_0[kds0];

				if (m1_0[kl] > d1) d1 = m1_0[kl];
				if (m1_0[kr] > d1) d1 = m1_0[kr];
				if (m2_0[kl] > d2) d2 = m2_0[kl];
				if (m2_0[kr] > d2) d2 = m2_0[kr];
				if (d1 * i10 >= 2.5f && d2 * i20 >= 2.5f) {
					ok = 1;
					cand_kdn = kds0;
					score = 1.5f * rs0;
				}
			}
			if (!ok && rs1 >= sfd_thr_fb) {
				int kl = (kds1 + n - 1) & (n - 1), kr = (kds1 + 1) & (n - 1);
				float d1 = m1_1[kds1];
				float d2 = m2_1[kds1];

				if (m1_1[kl] > d1) d1 = m1_1[kl];
				if (m1_1[kr] > d1) d1 = m1_1[kr];
				if (m2_1[kl] > d2) d2 = m2_1[kl];
				if (m2_1[kr] > d2) d2 = m2_1[kr];
				if (d1 * i11 >= 2.5f && d2 * i21 >= 2.5f) {
					ok = 1;
					cand_kdn = kds1;
					score = 1.5f * rs1;
				}
			}

			if (ok) {
				if (sp >= sym_len) {
					float mp0[N_MAX], mp1[N_MAX], mpd[N_MAX];
					float pp0 = 0.0f, mp_0 = 0.0f, pp1 = 0.0f, mp_1 = 0.0f, ppd = 0.0f, mpd_m = 0.0f;

					dechirp_mag2(rx, sf, s0 + sp - sym_len, 2,
						     rx->up_re[sf_idx], rx->up_im[sf_idx], mp0);
					dechirp_mag2(rx, sf, s1 + sp - sym_len, 2,
						     rx->up_re[sf_idx], rx->up_im[sf_idx], mp1);
					(void)mag2_peak(mp0, n, &pp0, &mp_0, NULL);
					(void)mag2_peak(mp1, n, &pp1, &mp_1, NULL);
					float ip0 = 1.0f / (mp_0 + 1e-9f), ip1 = 1.0f / (mp_1 + 1e-9f);

					for (int k = 0; k < n; k++)
						mpd[k] = 0.5f * (mp0[k] * ip0 + mp1[k] * ip1);
					(void)mag2_peak(mpd, n, &ppd, &mpd_m, NULL);
					float r_prev = ppd / (mpd_m + 1e-9f);
					float r_cur1 = 0.5f * (pk1_0 * i10 + pk1_1 * i11);

					if (r_prev > 0.5f * r_cur1 && r_prev > 4.5f)
						continue;
				}
				if (score > best_dn_score) {
					best_dn_score = score;
					sfd_pos = sp;
					k_dn = cand_kdn;
				}
			}
		}
		if (sfd_pos < 0) {
			pos = cur > pos ? cur : (pos + sym_len);
			rcnt = 0;
			continue;
		}

		/* Mean-normalized dual-RX upchirp + downchirp fine STO/CFO alignment. */
		int ku_here = k0;

		if (sfd_pos >= 3 * sym_len) {
			float uacc[N_MAX] = { 0 }, u0[N_MAX], u1[N_MAX];
			int ucnt = 0;

			for (int u = 3; u <= 6; u++) {
				int up = sfd_pos - u * sym_len;

				if (up < 0)
					break;
				float pk0_u = 0.0f, mn0_u = 0.0f, pk1_u = 0.0f, mn1_u = 0.0f;

				dechirp_mag2(rx, sf, s0 + up, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], u0);
				dechirp_mag2(rx, sf, s1 + up, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], u1);
				(void)mag2_peak(u0, n, &pk0_u, &mn0_u, NULL);
				(void)mag2_peak(u1, n, &pk1_u, &mn1_u, NULL);
				float iu0 = 1.0f / (mn0_u + 1e-9f), iu1 = 1.0f / (mn1_u + 1e-9f);

				for (int k = 0; k < n; k++)
					uacc[k] += u0[k] * iu0 + u1[k] * iu1;
				ucnt++;
			}
			if (ucnt > 0)
				ku_here = mag2_peak(uacc, n, NULL, NULL, NULL);
		}

		int best_sfd = sfd_pos;
		double cfo_bins = 0.0;
		float best_align_score = -1.0f;

		for (int wrap = 0; wrap < 2; wrap++) {
			double diff = (double)wrap_signed(ku_here - k_dn, n);

			if (wrap == 1)
				diff += (diff >= 0.0 ? -(double)n : (double)n);
			int cand_base = sfd_pos - (int)llround(diff);

			for (int d = -4; d <= 4; d++) {
				int cand = cand_base + d;

				if (cand < 3 * sym_len || cand + 2 * sym_len > n_samples)
					continue;
				float uacc[N_MAX] = { 0 }, dacc[N_MAX] = { 0 }, t0[N_MAX], t1[N_MAX];
				int ucnt = 0;

				for (int u = 3; u <= 6; u++) {
					int up = cand - u * sym_len;

					if (up < 0)
						break;
					float p0u = 0.0f, m0u = 0.0f, p1u = 0.0f, m1u = 0.0f;

					dechirp_mag2(rx, sf, s0 + up, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], t0);
					dechirp_mag2(rx, sf, s1 + up, 2, rx->dn_re[sf_idx], rx->dn_im[sf_idx], t1);
					(void)mag2_peak(t0, n, &p0u, &m0u, NULL);
					(void)mag2_peak(t1, n, &p1u, &m1u, NULL);
					float i0u = 1.0f / (m0u + 1e-9f), i1u = 1.0f / (m1u + 1e-9f);

					for (int k = 0; k < n; k++)
						uacc[k] += t0[k] * i0u + t1[k] * i1u;
					ucnt++;
				}
				for (int sd = 0; sd < 2; sd++) {
					int dp = cand + sd * sym_len;
					float p0d = 0.0f, m0d = 0.0f, p1d = 0.0f, m1d = 0.0f;

					dechirp_mag2(rx, sf, s0 + dp, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], t0);
					dechirp_mag2(rx, sf, s1 + dp, 2, rx->up_re[sf_idx], rx->up_im[sf_idx], t1);
					(void)mag2_peak(t0, n, &p0d, &m0d, NULL);
					(void)mag2_peak(t1, n, &p1d, &m1d, NULL);
					float i0d = 1.0f / (m0d + 1e-9f), i1d = 1.0f / (m1d + 1e-9f);

					for (int k = 0; k < n; k++)
						dacc[k] += t0[k] * i0d + t1[k] * i1d;
				}
				/* Sync0 normalized dual spectrum check */
				float s0spec[N_MAX];
				{
					float p0s = 0.0f, m0s = 0.0f, p1s = 0.0f, m1s = 0.0f;

					dechirp_mag2(rx, sf, s0 + cand - 2 * sym_len, 2,
						     rx->dn_re[sf_idx], rx->dn_im[sf_idx], t0);
					dechirp_mag2(rx, sf, s1 + cand - 2 * sym_len, 2,
						     rx->dn_re[sf_idx], rx->dn_im[sf_idx], t1);
					(void)mag2_peak(t0, n, &p0s, &m0s, NULL);
					(void)mag2_peak(t1, n, &p1s, &m1s, NULL);
					float i0s = 1.0f / (m0s + 1e-9f), i1s = 1.0f / (m1s + 1e-9f);

					for (int k = 0; k < n; k++)
						s0spec[k] = t0[k] * i0s + t1[k] * i1s;
				}

				float pku = 0.0f, mnu = 0.0f, fbu = 0.0f;
				float pkd = 0.0f, mnd = 0.0f, fbd = 0.0f;
				int ku = mag2_peak(uacc, n, &pku, &mnu, &fbu);
				int kd1 = mag2_peak(dacc, n, &pkd, &mnd, &fbd);
				int ks0 = mag2_peak(s0spec, n, NULL, NULL, NULL);
				int cfo_diff = abs(wrap_signed(ku - kd1, n));
				int s0_diff = wrap_signed(ks0 - ku, n);
				double cfo_est = 0.5 * ((double)wrap_signed(ku, n) + fbu +
							(double)wrap_signed(kd1, n) + fbd);

				if (cfo_diff > 1 || fabs(cfo_est) > (double)n * 0.15)
					continue;
				float score = pkd + pku / (float)(ucnt > 0 ? ucnt : 1);

				if (abs(s0_diff - 8) <= 1)
					score *= 2.0f;
				if (score > best_align_score) {
					best_align_score = score;
					best_sfd = cand;
					cfo_bins = cfo_est;
				}
			}
		}
		if (best_align_score < 0.0f) {
			pos = cur > pos ? cur : (pos + sym_len);
			rcnt = 0;
			continue;
		}

		double cfo_hz = cfo_bins * (ELRS_LORA_BW_HZ / (double)n);
		double phase_step = -6.28318530717958647692 * cfo_bins / (double)n;
		int max_cand_syms = 0;

		for (int i = 0; i < n_cand; i++) {
			int ns = lora_payload_symbols(rx, cand_rates[i]);

			if (ns > max_cand_syms)
				max_cand_syms = ns;
		}
		if (max_cand_syms > MAX_PAYLOAD_SYMS)
			max_cand_syms = MAX_PAYLOAD_SYMS;

		/* Precompute fused CFO-derotated downchirp & upchirp references ONCE per packet. */
		float cfo_ref_re[N_MAX], cfo_ref_im[N_MAX];
		float cfo_up_re[N_MAX], cfo_up_im[N_MAX];
		{
			const float *dnr = rx->dn_re[sf_idx];
			const float *dni = rx->dn_im[sf_idx];
			const float *upr = rx->up_re[sf_idx];
			const float *upi = rx->up_im[sf_idx];
			double sr = cos(phase_step), si = sin(phase_step);
			double cr = 1.0, ci = 0.0;

			for (int k = 0; k < n; k++) {
				if ((k & 63) == 0 && k > 0) {
					double ang = phase_step * (double)k;

					cr = cos(ang);
					ci = sin(ang);
				}
				float rr = (float)cr, ri = (float)ci;

				cfo_ref_re[k] = dnr[k] * rr - dni[k] * ri;
				cfo_ref_im[k] = dnr[k] * ri + dni[k] * rr;
				cfo_up_re[k] = upr[k] * rr - upi[k] * ri;
				cfo_up_im[k] = upr[k] * ri + upi[k] * rr;
				double nr = cr * sr - ci * si;
				double ni = cr * si + ci * sr;

				cr = nr;
				ci = ni;
			}
		}

		/* Estimate exact post-dechirp coherent MRC weights across preamble + SFD. */
		float w0 = 1.0f, w1r = 0.0f, w1i = 0.0f;

		estimate_lora_mrc_weights(rx, sf, s0, s1, n_samples, best_sfd,
					  cfo_ref_re, cfo_ref_im, cfo_up_re, cfo_up_im,
					  &w0, &w1r, &w1i);

		/* Coherently combine [comb_start .. comb_end] into rx->mrc_buf for payload + SF5/6 ext + retries. */
		int raw_pay_start = best_sfd + (sf <= 6 ? 8 : 4) * n + n / 2;
		int comb_start = (sf <= 6) ? (best_sfd + 4 * n + n / 2 - 12) : (raw_pay_start - 4);
		int comb_end = raw_pay_start + max_cand_syms * sym_len + 12;

		if (comb_start < 0)
			comb_start = 0;
		if (comb_end > n_samples)
			comb_end = n_samples;
		int comb_len = comb_end - comb_start;

		if (comb_len <= 0 || !ensure_lora_mrc_buf(rx, comb_len)) {
			pos = best_sfd + 2 * sym_len;
			rcnt = 0;
			continue;
		}
		lora_mrc_combine(s0 + comb_start, s1 + comb_start, rx->mrc_buf, comb_len, w0, w1r, w1i);

		/* Payload start + SF5/6 extended-upchirp snap on coherently combined mrc_buf. */
		int payload_start = best_sfd + 4 * n + n / 2;

		if (sf <= 6) {
			int ext_pos = payload_start;

			payload_start = best_sfd + 8 * n + n / 2;
			if (ext_pos >= comb_start && ext_pos + 2 * sym_len <= comb_end) {
				float pke0 = 0.0f, mne0 = 0.0f, fbe0 = 0.0f;
				float pke1 = 0.0f, mne1 = 0.0f, fbe1 = 0.0f;
				int ke0 = dechirp_peak_ref(rx, sf, rx->mrc_buf + (ext_pos - comb_start), 2,
							   cfo_ref_re, cfo_ref_im, &pke0, &mne0, &fbe0, NULL);
				int ke1 = dechirp_peak_ref(rx, sf, rx->mrc_buf + (ext_pos + sym_len - comb_start), 2,
							   cfo_ref_re, cfo_ref_im, &pke1, &mne1, &fbe1, NULL);

				if (pke0 > 5.0f * (mne0 + 1e-9f) && pke1 > 5.0f * (mne1 + 1e-9f) &&
				    abs(wrap_signed(ke1 - ke0, n)) <= 1) {
					double dt_chips = 0.5 * ((double)wrap_signed(ke0, n) + (double)fbe0 +
								 (double)wrap_signed(ke1, n) + (double)fbe1);

					if (fabs(dt_chips) <= 4.0) {
						int snapped = payload_start - (int)llround(2.0 * dt_chips);

						if (snapped >= comb_start)
							payload_start = snapped;
					}
				}
			}
		}

		/* Extract payload symbols from coherently combined mrc_buf (+3.0 dB MRC gain!). */
		uint16_t syms[MAX_PAYLOAD_SYMS];
		double sym_snr[MAX_PAYLOAD_SYMS], sym_pwr[MAX_PAYLOAD_SYMS];
		int extracted = 0;

		for (int s = 0; s < max_cand_syms; s++) {
			int sp = payload_start + s * sym_len;

			if (sp < comb_start || sp + sym_len > comb_end)
				break;
			float pk = 0.0f, mn = 0.0f;
			double pwr = 0.0;
			int bin = dechirp_peak_ref(rx, sf, rx->mrc_buf + (sp - comb_start), 2,
						   cfo_ref_re, cfo_ref_im, &pk, &mn, NULL, &pwr);

			syms[s] = (uint16_t)bin;
			sym_snr[s] = (double)pk / ((double)mn + 1e-9);
			sym_pwr[s] = pwr / (double)n;
			extracted++;
		}

		int chosen = -1;
		int best_syms = 0;

		for (int i = 0; i < n_cand; i++) {
			int r = cand_rates[i];
			int ns = lora_payload_symbols(rx, r);

			if (extracted < ns)
				continue;
			if (chosen < 0) {
				chosen = r;
				best_syms = ns;
			} else if (ns > best_syms) {
				double noise_h = (sf <= 5) ? 4.1 : (sf == 6) ? 4.8 : (sf == 7) ? 5.5 : 6.1;
				double sym_thr = noise_h + 2.5;
				int extra = ns - best_syms;
				int active = 0;
				double extra_sum = 0.0;
				double bridge_snr = (best_syms + 1 < ns)
							? 0.5 * (sym_snr[best_syms] + sym_snr[best_syms + 1])
							: sym_snr[best_syms];
				int bridge_ok = (sym_snr[best_syms] > sym_thr &&
						 (best_syms + 1 >= ns || sym_snr[best_syms + 1] > sym_thr));
				int tail_ok = (sym_snr[ns - 1] > sym_thr);

				for (int s = best_syms; s < ns; s++) {
					extra_sum += sym_snr[s];
					if (sym_snr[s] > sym_thr)
						active++;
				}
				double mean_extra = extra_sum / (double)(extra > 0 ? extra : 1);
				int strong_match = (bridge_ok && tail_ok && active * 4 >= extra * 3);
				int weak_match = (bridge_snr > noise_h + 2.5 && sym_snr[ns - 1] > noise_h + 2.0 &&
						  mean_extra > noise_h + 3.0);

				if (strong_match || weak_match) {
					chosen = r;
					best_syms = ns;
				}
			}
		}

		if (chosen >= 0 && found < max_out) {
			struct elrs_lora_pkt cand;
			int preamble_start = best_sfd - (elrs_rates[chosen].preamble_syms + 2) * sym_len;
			double pwr_sum = 0.0, snr_sum = 0.0;

			for (int s = 0; s < best_syms; s++) {
				pwr_sum += sym_pwr[s];
				snr_sum += sym_snr[s];
			}
			double mean_sym_snr = snr_sum / (double)(best_syms > 0 ? best_syms : 1);
			double noise_h = (sf <= 5) ? 4.1 : (sf == 6) ? 4.8 : (sf == 7) ? 5.5 : 6.1;

			if (mean_sym_snr < noise_h + 1.2) {
				pos = best_sfd + 2 * sym_len;
				rcnt = 0;
				continue;
			}
			if (preamble_start < 0)
				preamble_start = pos;
			memset(&cand, 0, sizeof(cand));
			cand.rate_id = chosen;
			cand.sf = sf;
			cand.cr = elrs_rates[chosen].cr;
			cand.len = elrs_rates[chosen].ota_bytes;
			cand.sample_offset = preamble_start;
			cand.end_offset = payload_start + best_syms * sym_len;
			cand.cfo_hz = (float)cfo_hz;
			cand.power = (float)(pwr_sum / (double)(best_syms > 0 ? best_syms : 1));
			double lin_snr = (mean_sym_snr - 1.0) / (double)n;
			cand.snr_db = (float)(10.0 * log10(lin_snr > 1e-4 ? lin_snr : 1e-4));
			int best_corr = 0;
			int best_uncorr = lora_decode_payload(rx, chosen, syms, best_syms, 0, cand.bytes, &best_corr);

			if ((cand.cr == 8 && (best_uncorr > 0 || best_corr >= 3)) ||
			    (cand.cr == 6 && best_uncorr > 0)) {
				if (sf <= 6) {
					static const int bin_slips[2] = { -1, 1 };

					for (int bi = 0; bi < 2 && (best_uncorr > 0 || best_corr > 0); bi++) {
						uint8_t alt_bytes[13];
						int alt_corr = 0;
						int alt_uncorr = lora_decode_payload(rx, chosen, syms, best_syms,
										     bin_slips[bi], alt_bytes,
										     &alt_corr);

						if (alt_uncorr < best_uncorr ||
						    (alt_uncorr == best_uncorr && alt_corr < best_corr)) {
							memcpy(cand.bytes, alt_bytes, (size_t)cand.len);
							best_uncorr = alt_uncorr;
							best_corr = alt_corr;
						}
					}
				}
				static const int shifts[2] = { 1, -1 };

				for (int si = 0; si < 2 && (best_uncorr > 0 || best_corr > 0); si++) {
					int sh = shifts[si];
					int alt_start = payload_start + sh;

					if (alt_start < comb_start || alt_start + best_syms * sym_len > comb_end)
						continue;
					uint16_t alt_syms[MAX_PAYLOAD_SYMS];

					for (int s = 0; s < best_syms; s++) {
						alt_syms[s] = (uint16_t)dechirp_peak_ref(
							rx, sf, rx->mrc_buf + (alt_start + s * sym_len - comb_start),
							2, cfo_ref_re, cfo_ref_im, NULL, NULL, NULL, NULL);
					}
					int n_btry = (sf <= 6) ? 3 : 1;
					static const int btry[3] = { 0, -1, 1 };

					for (int bi = 0; bi < n_btry && (best_uncorr > 0 || best_corr > 0); bi++) {
						uint8_t alt_bytes[13];
						int alt_corr = 0;
						int alt_uncorr = lora_decode_payload(rx, chosen, alt_syms, best_syms,
										     btry[bi], alt_bytes, &alt_corr);

						if (alt_uncorr < best_uncorr ||
						    (alt_uncorr == best_uncorr && alt_corr < best_corr)) {
							memcpy(cand.bytes, alt_bytes, (size_t)cand.len);
							best_uncorr = alt_uncorr;
							best_corr = alt_corr;
						}
					}
				}
			}
			cand.fec_uncorr = best_uncorr;
			if (best_uncorr > (!rate_mask ? 1 : 2)) {
				pos = best_sfd + 2 * sym_len;
				rcnt = 0;
				continue;
			}
			out[found++] = cand;
			pos = (int)cand.end_offset;
			rcnt = 0;
		} else {
			pos = best_sfd + 2 * sym_len;
			rcnt = 0;
		}
	}
	return found;
}

static int demod_all_sfs_dual(struct elrs_lora_rx *rx, const cf *s0, const cf *s1, int n_samples,
			      unsigned int rate_mask, struct elrs_lora_pkt *out, int max_out)
{
	int total = 0;
	int order[SF_MAX - SF_MIN + 1];
	int n_order = 0;

	if (!rate_mask && rx->last_sf >= SF_MIN && rx->last_sf <= SF_MAX)
		order[n_order++] = rx->last_sf;
	for (int sf = SF_MIN; sf <= SF_MAX; sf++) {
		if (!n_order || sf != order[0])
			order[n_order++] = sf;
	}

	for (int i = 0; i < n_order && total < max_out; i++) {
		int sf = order[i];
		int got = demod_for_sf_dual(rx, s0, s1, n_samples, sf, rate_mask, out + total, max_out - total);

		if (got > 0) {
			int has_clean = 0;

			for (int k = 0; k < got; k++) {
				if (out[total + k].fec_uncorr == 0) {
					has_clean = 1;
					break;
				}
			}
			total += got;
			if (has_clean) {
				rx->last_sf = sf;
				if (!rate_mask)
					break;
			}
		}
	}
	return total;
}

static int demod_inverted_dual(struct elrs_lora_rx *rx, const cf *s0, const cf *s1, int n_samples,
			       unsigned int rate_mask, struct elrs_lora_pkt *out, int max_out)
{
	if (n_samples > rx->conj_cap) {
		cf *nb = realloc(rx->conj_buf, (size_t)n_samples * sizeof(cf));

		if (!nb)
			return 0;
		rx->conj_buf = nb;
		rx->conj_cap = n_samples;
	}
	if (n_samples > rx->conj_cap1) {
		cf *nb = realloc(rx->conj_buf1, (size_t)n_samples * sizeof(cf));

		if (!nb)
			return 0;
		rx->conj_buf1 = nb;
		rx->conj_cap1 = n_samples;
	}
	for (int i = 0; i < n_samples; i++) {
		rx->conj_buf[i] = conjf(s0[i]);
		rx->conj_buf1[i] = conjf(s1[i]);
	}
	int got = demod_all_sfs_dual(rx, rx->conj_buf, rx->conj_buf1, n_samples, rate_mask, out, max_out);

	for (int i = 0; i < got; i++) {
		out[i].iq_invert = 1;
		out[i].cfo_hz = -out[i].cfo_hz;
	}
	return got;
}

int elrs_lora_demod_dual_ex(struct elrs_lora_rx *rx, const cf *s0, const cf *s1, int n_samples,
			    unsigned int rate_mask, int iq_mode, struct elrs_lora_pkt *out, int max_out)
{
	if (!rx || !s0 || !s1 || n_samples < 512 || max_out <= 0)
		return 0;
	if (iq_mode == ELRS_IQ_NORMAL)
		return demod_all_sfs_dual(rx, s0, s1, n_samples, rate_mask, out, max_out);
	if (iq_mode == ELRS_IQ_INVERTED)
		return demod_inverted_dual(rx, s0, s1, n_samples, rate_mask, out, max_out);

	int n_norm = demod_all_sfs_dual(rx, s0, s1, n_samples, rate_mask, out, max_out);
	int norm_clean = 0;

	for (int i = 0; i < n_norm; i++) {
		if (out[i].fec_uncorr == 0) {
			norm_clean = 1;
			break;
		}
	}
	if (norm_clean)
		return n_norm;

	struct elrs_lora_pkt inv_tmp[16];
	int inv_cap = max_out < 16 ? max_out : 16;
	int n_inv = demod_inverted_dual(rx, s0, s1, n_samples, rate_mask, inv_tmp, inv_cap);
	int inv_clean = 0;

	for (int i = 0; i < n_inv; i++) {
		if (inv_tmp[i].fec_uncorr == 0) {
			inv_clean = 1;
			break;
		}
	}
	if (inv_clean || (n_norm == 0 && n_inv > 0)) {
		memcpy(out, inv_tmp, (size_t)n_inv * sizeof(out[0]));
		return n_inv;
	}
	return n_norm;
}
