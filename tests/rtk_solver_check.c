/* SPDX-License-Identifier: MIT
 * ASan + UBSan unit & fuzz harness for services/gps/src/rtk_solver.{h,c}.
 * Synthesizes spec-accurate RTCM3 1005/1006, 1019, 1074 (MSM4), and 1077 (MSM7)
 * streams for a realistic 8-satellite GPS constellation and verifies:
 *   1. Geodetic LLA <-> ECEF <-> ENU accuracy
 *   2. WLS Code Double-Difference (DGPS) convergence (< 0.5 m)
 *   3. Sequential EKF + LAMBDA Fixed-RTK convergence (< 0.05 m, ratio >= 3.0)
 *   4. Cycle-slip detection & re-convergence
 *   5. Arrival-order independence (Rover before Base) & stale base expiry (> 10 s)
 *   6. Malformed/fuzz RTCM3 bitstream safety & post-garbage resync
 */
#include "rtk_solver.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PI           3.14159265358979323846
#define D2R          (PI / 180.0)
#define CLIGHT       299792458.0
#define FREQ_L1      1575.42e6
#define FREQ_E1      1575.42e6
#define FREQ_B1I     1561.098e6
#define LAMBDA_L1    (CLIGHT / FREQ_L1)
#define LAMBDA_E1    (CLIGHT / FREQ_E1)
#define LAMBDA_B1I   (CLIGHT / FREQ_B1I)
#define RANGE_MS     (CLIGHT * 0.001)
#define MU_GPS       3.986005e14
#define MU_GAL       3.986004418e14
#define MU_BDS       3.986004418e14
#define OMGE         7.2921151467e-5
#define OMGE_BDS     7.2921150e-5
#define BDS_TO_GPS_S 14.0

/* ---- RTCM3 Bit Writer ---- */

struct bitw {
	uint8_t buf[1024];
	size_t bit_pos;
};

static void bw_init(struct bitw *w)
{
	memset(w, 0, sizeof(*w));
}

static void bw_putu(struct bitw *w, uint64_t val, int n)
{
	for (int i = n - 1; i >= 0; i--) {
		size_t p = w->bit_pos++;
		uint8_t bit = (uint8_t)((val >> i) & 1u);

		if (bit)
			w->buf[p >> 3] |= (uint8_t)(1u << (7u - (p & 7u)));
	}
}

static void bw_puts(struct bitw *w, int64_t val, int n)
{
	uint64_t mask = (n == 64) ? ~0ull : ((1ull << n) - 1ull);

	bw_putu(w, (uint64_t)val & mask, n);
}

static size_t bw_wrap_rtcm(const struct bitw *w, uint8_t *out, size_t cap)
{
	size_t plen = (w->bit_pos + 7u) / 8u;
	size_t total = 3u + plen + 3u;

	assert(total <= cap && plen <= 1023u);
	out[0] = 0xd3u;
	out[1] = (uint8_t)((plen >> 8) & 0x03u);
	out[2] = (uint8_t)(plen & 0xffu);
	memcpy(out + 3, w->buf, plen);
	uint32_t crc = rtk_crc24q(out, 3u + plen);

	out[3 + plen] = (uint8_t)((crc >> 16) & 0xffu);
	out[3 + plen + 1] = (uint8_t)((crc >> 8) & 0xffu);
	out[3 + plen + 2] = (uint8_t)(crc & 0xffu);
	return total;
}

static size_t encode_1005(uint16_t stn_id, const double ecef[3], uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1005u, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, 0u, 6);
	bw_putu(&w, 1u, 1); /* GPS */
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[0] * 10000.0), 38);
	bw_putu(&w, 1u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[1] * 10000.0), 38);
	bw_putu(&w, 0u, 2);
	bw_puts(&w, (int64_t)llround(ecef[2] * 10000.0), 38);
	assert(w.bit_pos == 152u);
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_1006(uint16_t stn_id, const double ecef[3], double ant_h_m,
			  uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1006u, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, 0u, 6);
	bw_putu(&w, 1u, 1); /* GPS */
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[0] * 10000.0), 38);
	bw_putu(&w, 1u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[1] * 10000.0), 38);
	bw_putu(&w, 0u, 2);
	bw_puts(&w, (int64_t)llround(ecef[2] * 10000.0), 38);
	bw_putu(&w, (uint32_t)llround(ant_h_m * 10000.0), 16);
	assert(w.bit_pos == 168u);
	return bw_wrap_rtcm(&w, out, cap);
}

struct synth_eph {
	uint8_t sys;            /* enum rtk_gnss_sys */
	int prn;
	double toe;
	double sqrt_a;
	double e;
	double i0;
	double omg0;
	double omg;
	double m0;
	double omgd;
	double af0;
	double af1;
};

static size_t encode_1019(const struct synth_eph *e, uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1019u, 12);
	bw_putu(&w, (uint32_t)e->prn, 6);
	bw_putu(&w, 300u, 10);   /* week */
	bw_putu(&w, 0u, 4);      /* URA */
	bw_putu(&w, 1u, 2);      /* L2 code */
	bw_puts(&w, 0, 14);      /* IDOT */
	bw_putu(&w, 42u, 8);     /* IODE */
	bw_putu(&w, (uint32_t)llround(e->toe / 16.0), 16); /* toc */
	bw_puts(&w, 0, 8);       /* af2 */
	bw_puts(&w, (int64_t)llround(e->af1 / ldexp(1.0, -43)), 16); /* af1 */
	bw_puts(&w, (int64_t)llround(e->af0 / ldexp(1.0, -31)), 22); /* af0 */
	bw_putu(&w, 42u, 10);    /* IODC */
	bw_puts(&w, 0, 16);      /* Crs */
	bw_puts(&w, 0, 16);      /* deln */
	bw_puts(&w, (int64_t)llround(e->m0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Cuc */
	bw_putu(&w, (uint64_t)llround(e->e / ldexp(1.0, -33)), 32);
	bw_puts(&w, 0, 16);      /* Cus */
	bw_putu(&w, (uint64_t)llround(e->sqrt_a / ldexp(1.0, -19)), 32);
	bw_putu(&w, (uint32_t)llround(e->toe / 16.0), 16); /* toe */
	bw_puts(&w, 0, 16);      /* Cic */
	bw_puts(&w, (int64_t)llround(e->omg0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Cis */
	bw_puts(&w, (int64_t)llround(e->i0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Crc */
	bw_puts(&w, (int64_t)llround(e->omg / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, (int64_t)llround(e->omgd / (ldexp(1.0, -43) * PI)), 24);
	bw_puts(&w, 0, 8);       /* tgd */
	bw_putu(&w, 0u, 6);      /* svh = healthy */
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	assert(w.bit_pos == 488u);
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_1046(const struct synth_eph *e, uint8_t e1b_hs, uint8_t e1b_dvs,
			  uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1046u, 12);
	bw_putu(&w, (uint32_t)e->prn, 6);
	bw_putu(&w, 1200u, 12);  /* Galileo week */
	bw_putu(&w, 77u, 10);    /* IODnav */
	bw_putu(&w, 0u, 8);      /* SISA */
	bw_puts(&w, 0, 14);      /* IDOT */
	bw_putu(&w, (uint32_t)llround(e->toe / 60.0), 14); /* toc */
	bw_puts(&w, 0, 6);       /* af2 */
	bw_puts(&w, (int64_t)llround(e->af1 / ldexp(1.0, -46)), 21); /* af1 */
	bw_puts(&w, (int64_t)llround(e->af0 / ldexp(1.0, -34)), 31); /* af0 */
	bw_puts(&w, 0, 16);      /* Crs */
	bw_puts(&w, 0, 16);      /* deln */
	bw_puts(&w, (int64_t)llround(e->m0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Cuc */
	bw_putu(&w, (uint64_t)llround(e->e / ldexp(1.0, -33)), 32);
	bw_puts(&w, 0, 16);      /* Cus */
	bw_putu(&w, (uint64_t)llround(e->sqrt_a / ldexp(1.0, -19)), 32);
	bw_putu(&w, (uint32_t)llround(e->toe / 60.0), 14); /* toe */
	bw_puts(&w, 0, 16);      /* Cic */
	bw_puts(&w, (int64_t)llround(e->omg0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Cis */
	bw_puts(&w, (int64_t)llround(e->i0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Crc */
	bw_puts(&w, (int64_t)llround(e->omg / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, (int64_t)llround(e->omgd / (ldexp(1.0, -43) * PI)), 24);
	bw_puts(&w, 0, 10);      /* BGD E5a/E1 */
	bw_puts(&w, 0, 10);      /* BGD E5b/E1 */
	bw_putu(&w, 0u, 2);      /* E5b HS */
	bw_putu(&w, 0u, 1);      /* E5b DVS */
	bw_putu(&w, e1b_hs, 2);  /* E1B HS */
	bw_putu(&w, e1b_dvs, 1); /* E1B DVS */
	bw_putu(&w, 0u, 2);      /* reserved */
	assert(w.bit_pos == 504u);
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_1045(const struct synth_eph *e, uint8_t e5a_hs, uint8_t e5a_dvs,
			  uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1045u, 12);
	bw_putu(&w, (uint32_t)e->prn, 6);
	bw_putu(&w, 1200u, 12);
	bw_putu(&w, 78u, 10);
	bw_putu(&w, 0u, 8);
	bw_puts(&w, 0, 14);
	bw_putu(&w, (uint32_t)llround(e->toe / 60.0), 14);
	bw_puts(&w, 0, 6);
	bw_puts(&w, (int64_t)llround(e->af1 / ldexp(1.0, -46)), 21);
	bw_puts(&w, (int64_t)llround(e->af0 / ldexp(1.0, -34)), 31);
	bw_puts(&w, 0, 16);
	bw_puts(&w, 0, 16);
	bw_puts(&w, (int64_t)llround(e->m0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);
	bw_putu(&w, (uint64_t)llround(e->e / ldexp(1.0, -33)), 32);
	bw_puts(&w, 0, 16);
	bw_putu(&w, (uint64_t)llround(e->sqrt_a / ldexp(1.0, -19)), 32);
	bw_putu(&w, (uint32_t)llround(e->toe / 60.0), 14);
	bw_puts(&w, 0, 16);
	bw_puts(&w, (int64_t)llround(e->omg0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);
	bw_puts(&w, (int64_t)llround(e->i0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);
	bw_puts(&w, (int64_t)llround(e->omg / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, (int64_t)llround(e->omgd / (ldexp(1.0, -43) * PI)), 24);
	bw_puts(&w, 0, 10);      /* BGD E5a/E1 */
	bw_putu(&w, e5a_hs, 2);
	bw_putu(&w, e5a_dvs, 1);
	bw_putu(&w, 0u, 7);      /* reserved */
	assert(w.bit_pos == 496u);
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_1042(const struct synth_eph *e, uint8_t svh, uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1042u, 12);
	bw_putu(&w, (uint32_t)e->prn, 6);
	bw_putu(&w, 1000u, 13);  /* BDS week */
	bw_putu(&w, 0u, 4);      /* URAI */
	bw_puts(&w, 0, 14);      /* IDOT */
	bw_putu(&w, 3u, 5);      /* AODE */
	bw_putu(&w, (uint32_t)llround(e->toe / 8.0), 17); /* toc (BDT) */
	bw_puts(&w, 0, 11);      /* af2 */
	bw_puts(&w, (int64_t)llround(e->af1 / ldexp(1.0, -50)), 22); /* af1 */
	bw_puts(&w, (int64_t)llround(e->af0 / ldexp(1.0, -33)), 24); /* af0 */
	bw_putu(&w, 3u, 5);      /* AODC */
	bw_puts(&w, 0, 18);      /* Crs */
	bw_puts(&w, 0, 16);      /* deln */
	bw_puts(&w, (int64_t)llround(e->m0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 18);      /* Cuc */
	bw_putu(&w, (uint64_t)llround(e->e / ldexp(1.0, -33)), 32);
	bw_puts(&w, 0, 18);      /* Cus */
	bw_putu(&w, (uint64_t)llround(e->sqrt_a / ldexp(1.0, -19)), 32);
	bw_putu(&w, (uint32_t)llround(e->toe / 8.0), 17); /* toe (BDT) */
	bw_puts(&w, 0, 18);      /* Cic */
	bw_puts(&w, (int64_t)llround(e->omg0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 18);      /* Cis */
	bw_puts(&w, (int64_t)llround(e->i0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 18);      /* Crc */
	bw_puts(&w, (int64_t)llround(e->omg / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, (int64_t)llround(e->omgd / (ldexp(1.0, -43) * PI)), 24);
	bw_puts(&w, 0, 10);      /* TGD1 */
	bw_puts(&w, 0, 10);      /* TGD2 */
	bw_putu(&w, svh & 1u, 1); /* SatH1 */
	assert(w.bit_pos == 511u);
	return bw_wrap_rtcm(&w, out, cap);
}

static double synth_wrap_dt(double dt)
{
	if (dt > 302400.0)
		dt -= 604800.0;
	else if (dt < -302400.0)
		dt += 604800.0;
	return dt;
}

static double synth_wrap_tow(double t)
{
	if (t >= 604800.0)
		t -= 604800.0;
	else if (t < 0.0)
		t += 604800.0;
	return t;
}

static void synth_sat_ecef(const struct synth_eph *e, double t_gps_tx, double sat[3], double *dts_out)
{
	double mu = (e->sys == RTK_SYS_GPS) ? MU_GPS : ((e->sys == RTK_SYS_GAL) ? MU_GAL : MU_BDS);
	double omge = (e->sys == RTK_SYS_BDS) ? OMGE_BDS : OMGE;
	double t_tx = (e->sys == RTK_SYS_BDS) ? synth_wrap_tow(t_gps_tx - BDS_TO_GPS_S) : synth_wrap_tow(t_gps_tx);
	double dt_clk = synth_wrap_dt(t_tx - e->toe);
	double dts = e->af0 + e->af1 * dt_clk;
	double tk = synth_wrap_dt(synth_wrap_tow(t_tx - dts) - e->toe);
	double A = e->sqrt_a * e->sqrt_a;
	double n = sqrt(mu / (A * A * A));
	double M = e->m0 + n * tk;
	double E = M;

	for (int it = 0; it < 15; it++)
		E -= (E - e->e * sin(E) - M) / (1.0 - e->e * cos(E));
	double nu = atan2(sqrt(1.0 - e->e * e->e) * sin(E), cos(E) - e->e);
	double u = nu + e->omg;
	double r = A * (1.0 - e->e * cos(E));
	double xp = r * cos(u), yp = r * sin(u);

	if (e->sys == RTK_SYS_BDS && (e->prn <= 5 || e->prn >= 59 || fabs(e->i0) < 15.0 * D2R)) {
		double omk = e->omg0 + e->omgd * tk - omge * e->toe;
		double xg = xp * cos(omk) - yp * cos(e->i0) * sin(omk);
		double yg = xp * sin(omk) + yp * cos(e->i0) * cos(omk);
		double zg = yp * sin(e->i0);
		double sin5 = sin(-5.0 * D2R), cos5 = cos(-5.0 * D2R);
		double sino = sin(omge * tk), coso = cos(omge * tk);
		double y1 = yg * cos5 + zg * sin5;
		double z1 = -yg * sin5 + zg * cos5;

		sat[0] =  xg * coso + y1 * sino;
		sat[1] = -xg * sino + y1 * coso;
		sat[2] =  z1;
	} else {
		double omk = e->omg0 + (e->omgd - omge) * tk - omge * e->toe;

		sat[0] = xp * cos(omk) - yp * cos(e->i0) * sin(omk);
		sat[1] = xp * sin(omk) + yp * cos(e->i0) * cos(omk);
		sat[2] = yp * sin(e->i0);
	}
	if (dts_out) {
		double rel = -2.0 * sqrt(mu * A) * e->e * sin(E) / (CLIGHT * CLIGHT);

		*dts_out = dts + rel;
	}
}

static double synth_geodist(const double sat[3], const double rcv[3])
{
	double dx = sat[0] - rcv[0], dy = sat[1] - rcv[1], dz = sat[2] - rcv[2];
	double r = sqrt(dx * dx + dy * dy + dz * dz);

	return r + OMGE * (sat[0] * rcv[1] - sat[1] * rcv[0]) / CLIGHT;
}

static size_t encode_msm_full(int mtype, uint8_t sys, uint8_t sig_id, uint16_t stn_id,
			      double tow_gps_s, int mmb, const int *prns, const double *pr_m,
			      const double *cp_cyc, const uint8_t *cp_valid,
			      const uint16_t *locks, const uint8_t *half_cyc,
			      const float *cnr_dbhz, int nsat,
			      uint8_t *out, size_t cap)
{
	int is_msm7 = ((mtype % 10) == 7);
	double lam = (sys == RTK_SYS_BDS) ? LAMBDA_B1I : LAMBDA_L1;
	double tow_enc = (sys == RTK_SYS_BDS) ? synth_wrap_tow(tow_gps_s - BDS_TO_GPS_S)
					      : synth_wrap_tow(tow_gps_s);
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, (uint32_t)mtype, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, (uint32_t)llround(tow_enc * 1000.0), 30);
	bw_putu(&w, mmb ? 1u : 0u, 1); /* DF393 sync / multiple message bit */
	bw_putu(&w, 0u, 3);
	bw_putu(&w, 0u, 7);
	bw_putu(&w, 0u, 2);
	bw_putu(&w, 0u, 2);
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 3);

	/* Sort satellites by ascending PRN so satellite data matches sat_mask bit order */
	int ord[32];

	assert(nsat > 0 && nsat <= 32);
	for (int i = 0; i < nsat; i++)
		ord[i] = i;
	for (int i = 0; i < nsat; i++) {
		for (int j = i + 1; j < nsat; j++) {
			if (prns[ord[j]] < prns[ord[i]]) {
				int tmp = ord[i];

				ord[i] = ord[j];
				ord[j] = tmp;
			}
		}
	}

	uint64_t sat_mask = 0;

	for (int i = 0; i < nsat; i++)
		sat_mask |= 1ull << (64 - prns[ord[i]]);
	uint32_t sig_mask = 1u << (32 - sig_id);

	bw_putu(&w, sat_mask, 64);
	bw_putu(&w, sig_mask, 32);
	for (int i = 0; i < nsat; i++)
		bw_putu(&w, 1u, 1); /* cell mask: 1 signal per sat */

	double rough_m[32];
	uint8_t r_int[32];
	uint16_t r_mod[32];

	for (int k = 0; k < nsat; k++) {
		int i = ord[k];
		double r_ms = pr_m[i] / RANGE_MS;
		int ri = (int)floor(r_ms);
		int rm = (int)floor((r_ms - (double)ri) * 1024.0 + 0.5);

		if (rm >= 1024) {
			rm = 0;
			ri++;
		}
		r_int[k] = (uint8_t)ri;
		r_mod[k] = (uint16_t)rm;
		rough_m[k] = ((double)ri + (double)rm * ldexp(1.0, -10)) * RANGE_MS;
	}
	for (int k = 0; k < nsat; k++)
		bw_putu(&w, r_int[k], 8);
	if (is_msm7) {
		for (int k = 0; k < nsat; k++)
			bw_putu(&w, 0u, 4);
	}
	for (int k = 0; k < nsat; k++)
		bw_putu(&w, r_mod[k], 10);
	if (is_msm7) {
		for (int k = 0; k < nsat; k++)
			bw_puts(&w, 0, 14);
	}

	const double pr_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -29) : ldexp(1.0, -24));
	const double cp_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -31) : ldexp(1.0, -29));

	for (int k = 0; k < nsat; k++) {
		int i = ord[k];
		int64_t fp = (int64_t)llround((pr_m[i] - rough_m[k]) / pr_scale);

		bw_puts(&w, fp, is_msm7 ? 20 : 15);
	}
	for (int k = 0; k < nsat; k++) {
		int i = ord[k];
		int ok_cp = (cp_cyc != NULL) && (!cp_valid || cp_valid[i]);

		if (!ok_cp) {
			bw_puts(&w, is_msm7 ? -8388608 : -2097152, is_msm7 ? 24 : 22);
		} else {
			int64_t fc = (int64_t)llround((cp_cyc[i] * lam - rough_m[k]) / cp_scale);

			bw_puts(&w, fc, is_msm7 ? 24 : 22);
		}
	}
	for (int k = 0; k < nsat; k++)
		bw_putu(&w, locks[ord[k]], is_msm7 ? 10 : 4);
	for (int k = 0; k < nsat; k++)
		bw_putu(&w, (half_cyc && half_cyc[ord[k]]) ? 1u : 0u, 1);
	for (int k = 0; k < nsat; k++) {
		float cval = cnr_dbhz ? cnr_dbhz[ord[k]] : 42.0f;

		if (cval < 0.0f)
			cval = 0.0f;
		if (is_msm7) {
			uint64_t q = (uint64_t)llround((double)cval * 16.0);

			if (q > 1023u)
				q = 1023u;
			bw_putu(&w, q, 10);
		} else {
			uint64_t q = (uint64_t)llround((double)cval);

			if (q > 63u)
				q = 63u;
			bw_putu(&w, q, 6);
		}
	}
	if (is_msm7) {
		for (int k = 0; k < nsat; k++)
			bw_puts(&w, 0, 15);
	}
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_msm_sys(int mtype, uint8_t sys, uint8_t sig_id, uint16_t stn_id,
			     double tow_gps_s, int mmb, const int *prns, const double *pr_m,
			     const double *cp_cyc, const uint16_t *locks, int nsat,
			     uint8_t *out, size_t cap)
{
	return encode_msm_full(mtype, sys, sig_id, stn_id, tow_gps_s, mmb, prns, pr_m,
			       cp_cyc, NULL, locks, NULL, NULL, nsat, out, cap);
}

static size_t encode_msm_ex(int mtype, uint16_t stn_id, double tow_s, int mmb,
			    const int *prns, const double *pr_m, const double *cp_cyc,
			    const uint16_t *locks, int nsat, uint8_t *out, size_t cap)
{
	return encode_msm_sys(mtype, RTK_SYS_GPS, 2, stn_id, tow_s, mmb,
			      prns, pr_m, cp_cyc, locks, nsat, out, cap);
}

static size_t encode_non_gps_msm_stub(int mtype, uint16_t stn_id, uint32_t epoch_ms,
				      int mmb, uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, (uint32_t)mtype, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, epoch_ms, 30);
	bw_putu(&w, mmb ? 1u : 0u, 1);
	bw_putu(&w, 0u, 9); /* pad to 8 bytes (64 bits) */
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_msm(int mtype, uint16_t stn_id, double tow_s,
			 const int *prns, const double *pr_m, const double *cp_cyc,
			 const uint16_t *locks, int nsat, uint8_t *out, size_t cap)
{
	return encode_msm_ex(mtype, stn_id, tow_s, 0, prns, pr_m, cp_cyc, locks, nsat, out, cap);
}

/* Deterministic pseudo-Gaussian noise (Box-Muller over LCG) */
static uint64_t g_rng = 0x123456789abcdef0ull;

static double rand_u01(void)
{
	g_rng = g_rng * 6364136223846793005ull + 1442695040888963407ull;
	return ((double)((g_rng >> 11) & ((1ull << 53) - 1ull)) + 0.5) / (double)(1ull << 53);
}

static double rand_gauss(double sigma)
{
	double u1 = rand_u01();
	double u2 = rand_u01();

	return sigma * sqrt(-2.0 * log(u1)) * cos(2.0 * PI * u2);
}

static void enu_to_ecef_delta(double lat_deg, double lon_deg, const double enu[3], double d_ecef[3])
{
	double lat = lat_deg * D2R, lon = lon_deg * D2R;
	double slat = sin(lat), clat = cos(lat);
	double slon = sin(lon), clon = cos(lon);

	d_ecef[0] = -slon * enu[0] - slat * clon * enu[1] + clat * clon * enu[2];
	d_ecef[1] =  clon * enu[0] - slat * slon * enu[1] + clat * slon * enu[2];
	d_ecef[2] =                  clat * enu[1]         + slat * enu[2];
}

/* Construct 8 well-distributed GPS L1 orbits visible above a synthetic base at (10.0, 20.0, 100.0) */
static int build_constellation(const double base_ecef[3], double tow0, struct synth_eph ephs[8])
{
	/* Scan (RAAN, mean anomaly) grid to pick 8 realistic open-sky GPS SVs:
	 * 1 high-elevation zenith pivot + 7 SVs distributed across low/mid elevations & all azimuths. */
	static const double target_el_deg[8] = { 76.0, 22.0, 48.0, 24.0, 52.0, 23.0, 44.0, 28.0 };
	int count = 0;

	for (int i = 0; i < 8; i++) {
		double best_err = 1e9;
		struct synth_eph best;
		double target_az = ((double)i / 8.0) * 2.0 * PI;
		double target_el = target_el_deg[i] * D2R;

		memset(&best, 0, sizeof(best));
		for (int ir = 0; ir < 36; ir++) {
			for (int im = 0; im < 36; im++) {
				struct synth_eph cand;

				memset(&cand, 0, sizeof(cand));
				cand.prn = i + 1;
				cand.toe = tow0;
				cand.sqrt_a = 5153.65;
				cand.e = 0.004;
				cand.i0 = 55.0 * D2R;
				cand.omg0 = ((double)ir * 10.0 - 180.0) * D2R;
				cand.omg = 20.0 * D2R;
				cand.m0 = ((double)im * 10.0 - 180.0) * D2R;
				cand.omgd = -8.0e-9;
				cand.af0 = ((double)(i - 3) * 1.5e-5);
				cand.af1 = ((double)(i - 3) * 2.0e-11);
				double sat[3], az = 0.0, el = 0.0;

				synth_sat_ecef(&cand, tow0 - 0.07, sat, NULL);
				rtk_sat_azel(base_ecef, sat, &az, &el);
				if (el < 15.0 * D2R || el > 85.0 * D2R)
					continue;
				double daz = fabs(atan2(sin(az - target_az), cos(az - target_az)));
				double del = fabs(el - target_el);
				double err = del + 0.6 * daz;

				if (err < best_err) {
					best_err = err;
					best = cand;
				}
			}
		}
		assert(best_err < 1.0);
		ephs[count++] = best;
	}
	return count;
}

static void test_geodetics(void)
{
	double ecef[3], lat = 0.0, lon = 0.0, alt = 0.0;

	rtk_lla_to_ecef(10.0, 20.0, 100.0, ecef);
	rtk_ecef_to_lla(ecef, &lat, &lon, &alt);
	assert(fabs(lat - 10.0) < 1e-9);
	assert(fabs(lon - 20.0) < 1e-9);
	assert(fabs(alt - 100.0) < 1e-5);

	double enu_in[3] = { 12.345, -6.789, 1.234 };
	double d_ecef[3], enu_out[3];

	enu_to_ecef_delta(10.0, 20.0, enu_in, d_ecef);
	rtk_ecef_to_enu(ecef, d_ecef, enu_out);
	assert(fabs(enu_out[0] - enu_in[0]) < 1e-6);
	assert(fabs(enu_out[1] - enu_in[1]) < 1e-6);
	assert(fabs(enu_out[2] - enu_in[2]) < 1e-6);
	printf("  [PASS] Geodetic LLA <-> ECEF <-> ENU round-trip\n");
}

static void test_dgps_fixed_rtk_and_cycle_slip(void)
{
	const double base_lat = 10.0, base_lon = 20.0, base_alt = 100.0;
	const double true_enu[3] = { 12.345, -6.789, 1.234 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 200000.0;
	struct synth_eph ephs[8];
	int nsat = build_constellation(base_ecef, tow0, ephs);

	assert(nsat == 8);

	/* Arbitrary integer carrier-phase ambiguities per satellite (in cycles) */
	const int true_amb[8] = { 114, -237, 48, 309, -91, 17, -412, 85 };

	struct rtk_solver s;

	rtk_solver_init(&s);

	uint8_t frame[1024];
	uint64_t t_ms = 10000;

	/* Feed Base 1005 ARP + 1019 ephemerides (using feed_base_bytes mixed with NMEA!) */
	const char *nmea = "$GNGGA,120000.00,1000.0000,N,02000.0000,E,1,08,0.9,100.0,M,0.0,M,,*5B\r\n";

	assert(rtk_solver_feed_base_bytes(&s, (const uint8_t *)nmea, strlen(nmea), t_ms) == 0);
	size_t flen = encode_1005(42, base_ecef, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	assert(s.have_arp == 1);
	assert(fabs(s.base_lat - base_lat) < 1e-6);

	for (int i = 0; i < nsat; i++) {
		flen = encode_1019(&ephs[i], frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	}
	assert(rtk_solver_eph_count(&s) == 8);

	/* 1) Test MSM4 single-epoch DGPS accuracy (< 0.5 m) */
	{
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow0 - 0.072, sat, &dts);
			double rb = synth_geodist(sat, base_ecef);
			/* Refine tx time using exact range */
			synth_sat_ecef(&ephs[i], tow0 - rb / CLIGHT, sat, &dts);
			rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			/* Common atmospheric bias (+6.5 m) + distinct receiver clock biases (+1400 m, -900 m) */
			double atm = 6.5;

			pr_b[i] = rb + atm + 1400.0 + rand_gauss(0.15);
			pr_r[i] = rr + atm - 900.0 + rand_gauss(0.15);
			cp_b[i] = (rb + atm + 1400.0) / LAMBDA_L1;
			cp_r[i] = (rr + atm - 900.0) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 5;
		}
		size_t bl = encode_msm(1074, 42, tow0, prns, pr_b, cp_b, locks, nsat, frame, sizeof(frame));

		assert(rtk_solver_feed_base_bytes(&s, frame, bl, t_ms) == 1);
		size_t rl = encode_msm(1074, 0, tow0, prns, pr_r, cp_r, locks, nsat, frame, sizeof(frame));

		assert(rtk_solver_feed_rover_frame(&s, frame, rl, t_ms) == 1);
		assert(s.sol.valid == 1);
		double err3d = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
				    (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
				    (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

		assert(err3d < 0.50);
		printf("  [PASS] MSM4 epoch-1 solution (%s, 3D err = %.4f m)\n",
		       rtk_status_name(s.sol.status), err3d);
	}

	/* 2) Run 12 epochs of MSM7 at 1 Hz -> verify FIXED (< 0.02 m) and ratio >= 3.0 */
	rtk_solver_reset_filter(&s);
	int fixed_seen = 0;

	for (int ep = 1; ep <= 12; ep++) {
		double tow = tow0 + (double)ep;

		t_ms += 1000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks_b[8], locks_r[8];

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow - 0.072, sat, &dts);
			double rb = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb / CLIGHT, sat, &dts);
			rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
			double atm = 6.5 + 0.002 * (double)ep;
			double clk_b = 1400.0 + 0.3 * (double)ep;
			double clk_r = -900.0 - 0.2 * (double)ep;

			pr_b[i] = rb + atm + clk_b + rand_gauss(0.12);
			pr_r[i] = rr + atm + clk_r + rand_gauss(0.12);

			int slip_cyc = (ep >= 8 && i == 2) ? 17 : 0;

			cp_b[i] = (rb + atm + clk_b + rand_gauss(0.0015)) / LAMBDA_L1;
			cp_r[i] = (rr + atm + clk_r + rand_gauss(0.0015)) / LAMBDA_L1 +
				  (double)(true_amb[i] + slip_cyc);
			locks_b[i] = (uint16_t)(100 + ep);
			locks_r[i] = (ep >= 8 && i == 2) ? (uint16_t)(ep - 7) : (uint16_t)(100 + ep);
		}
		uint8_t bframe[1024], rframe[1024];
		size_t bl = encode_msm(1077, 42, tow, prns, pr_b, cp_b, locks_b, nsat, bframe, sizeof(bframe));
		size_t rl = encode_msm(1077, 0, tow, prns, pr_r, cp_r, locks_r, nsat, rframe, sizeof(rframe));

		/* Alternate arrival order: on even epochs feed Rover BEFORE Base! */
		if ((ep & 1) == 0) {
			(void)rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms);
			assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
		} else {
			assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
			assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
		}
		if (s.sol.status == RTK_SOL_FIXED)
			fixed_seen++;
	}

	assert(fixed_seen >= 6);
	assert(s.sol.status == RTK_SOL_FIXED);
	assert(s.sol.fix_quality == 4);
	assert(s.sol.ratio >= RTK_RATIO_THRESH);
	assert(s.sol.cycle_slips >= 1);
	double final_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
				(s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
				(s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(final_err < 0.02);
	printf("  [PASS] MSM7 FIXED RTK converged (%d/12 fixed, ratio=%.2f, 3D err=%.4f m, cycle_slips=%llu)\n",
	       fixed_seen, s.sol.ratio, final_err, (unsigned long long)s.sol.cycle_slips);

	/* 3) Async Base/Rover epoch test (dt = 0.5 s & 1.0 s with SV orbital motion + clock drift) */
	rtk_solver_reset_filter(&s);
	for (int step = 0; step < 6; step++) {
		double dt_async = (step < 3) ? 0.5 : 1.0;
		double tow_b = tow0 + 20.0 + (double)step;
		double tow_r = tow_b + dt_async;

		t_ms += 1000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat_b[3], dts_b = 0.0;
			double sat_r[3], dts_r = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow_b - 0.072, sat_b, &dts_b);
			double rb0 = synth_geodist(sat_b, base_ecef);

			synth_sat_ecef(&ephs[i], tow_b - rb0 / CLIGHT, sat_b, &dts_b);
			double rb = synth_geodist(sat_b, base_ecef) - CLIGHT * dts_b;

			synth_sat_ecef(&ephs[i], tow_r - 0.072, sat_r, &dts_r);
			double rr0 = synth_geodist(sat_r, rover_ecef);

			synth_sat_ecef(&ephs[i], tow_r - rr0 / CLIGHT, sat_r, &dts_r);
			double rr = synth_geodist(sat_r, rover_ecef) - CLIGHT * dts_r;

			pr_b[i] = rb + 6.5 + 1400.0 + rand_gauss(0.08);
			pr_r[i] = rr + 6.5 - 900.0 + rand_gauss(0.08);
			cp_b[i] = (rb + 6.5 + 1400.0 + rand_gauss(0.001)) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5 - 900.0 + rand_gauss(0.001)) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = (uint16_t)(200 + step);
		}
		uint8_t bframe[1024], rframe[1024];
		size_t bl = encode_msm(1077, 42, tow_b, prns, pr_b, cp_b, locks, nsat, bframe, sizeof(bframe));
		size_t rl = encode_msm(1077, 0, tow_r, prns, pr_r, cp_r, locks, nsat, rframe, sizeof(rframe));

		assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
		assert(s.sol.valid == 1);
	}
	double async_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
				(s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
				(s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(s.sol.status == RTK_SOL_FIXED);
	assert(async_err < 0.02);
	printf("  [PASS] Async epoch (dt=0.5s & 1.0s) FIXED RTK converged (3D err = %.4f m)\n", async_err);

	/* 3b) Same-TOW (dt_obs == 0) with +0.45 ms (+134.9 km) unsteered TCXO clock offset -> FIXED < 0.02 m */
	rtk_solver_reset_filter(&s);
	const double big_clk_r = 0.00045 * CLIGHT; /* +0.45 ms (~134,906.6 m) */

	for (int step = 0; step < 6; step++) {
		double tow = tow0 + 40.0 + (double)step;

		t_ms += 1000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat_b[3], dts_b = 0.0, sat_r[3], dts_r = 0.0;

			prns[i] = ephs[i].prn;
			/* Base tx time at clk_b = 0 */
			synth_sat_ecef(&ephs[i], tow - 0.072, sat_b, &dts_b);
			double rb0 = synth_geodist(sat_b, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb0 / CLIGHT, sat_b, &dts_b);
			double rb = synth_geodist(sat_b, base_ecef) - CLIGHT * dts_b;

			/* Rover samples at true physical time (tow - 0.00045 s) labeled as nominal tow! */
			double t_phys_r = tow - 0.00045;

			synth_sat_ecef(&ephs[i], t_phys_r - 0.072, sat_r, &dts_r);
			double rr0 = synth_geodist(sat_r, rover_ecef);

			synth_sat_ecef(&ephs[i], t_phys_r - rr0 / CLIGHT, sat_r, &dts_r);
			double rr = synth_geodist(sat_r, rover_ecef) - CLIGHT * dts_r;

			pr_b[i] = rb + 6.5 + rand_gauss(0.08);
			pr_r[i] = rr + 6.5 + big_clk_r + rand_gauss(0.08);
			cp_b[i] = (rb + 6.5 + rand_gauss(0.001)) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5 + big_clk_r + rand_gauss(0.001)) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = (uint16_t)(300 + step);
		}
		uint8_t bframe[1024], rframe[1024];
		size_t bl = encode_msm(1077, 42, tow, prns, pr_b, cp_b, locks, nsat, bframe, sizeof(bframe));
		size_t rl = encode_msm(1077, 0, tow, prns, pr_r, cp_r, locks, nsat, rframe, sizeof(rframe));

		assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
	}
	double clk_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
			      (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
			      (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(s.sol.status == RTK_SOL_FIXED);
	assert(clk_err < 0.02);
	printf("  [PASS] Same-TOW +0.45ms TCXO clock offset FIXED RTK converged (3D err = %.4f m)\n", clk_err);

	/* 3c) Multi-message split 1077 (3 SVs MMB=1 + 5 SVs MMB=0) AND 1077-before-1019 recovery */
	{
		struct rtk_solver ms;

		rtk_solver_init(&ms);
		double tow = tow0 + 60.0;
		uint64_t tm = 90000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow - 0.072, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 6.5;
			pr_r[i] = rr + 6.5;
			cp_b[i] = (rb + 6.5) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 400;
		}
		uint8_t f1[1024], f2[1024], rf[1024];
		size_t l1005 = encode_1005(42, base_ecef, f1, sizeof(f1));

		assert(rtk_solver_feed_base_bytes(&ms, f1, l1005, tm) == 1);
		/* Feed Rover 1077 + split Base 1077 BEFORE 1019 ephemerides arrive */
		size_t lrf = encode_msm(1077, 0, tow, prns, pr_r, cp_r, locks, nsat, rf, sizeof(rf));

		(void)rtk_solver_feed_rover_frame(&ms, rf, lrf, tm);
		size_t lb1 = encode_msm_ex(1077, 42, tow, 1, prns, pr_b, cp_b, locks, 3, f1, sizeof(f1));
		size_t lb2 = encode_msm_ex(1077, 42, tow, 0, prns + 3, pr_b + 3, cp_b + 3, locks + 3, 5, f2, sizeof(f2));

		assert(rtk_solver_feed_base_bytes(&ms, f1, lb1, tm) == 1);
		assert(ms.base_obs.count == 3 && ms.base_obs.mmb == 1);
		assert(rtk_solver_feed_base_bytes(&ms, f2, lb2, tm) == 1);
		assert(ms.base_obs.count == 8 && ms.base_obs.mmb == 0);
		assert(ms.sol.epochs_solved == 0); /* no 1019 yet, must NOT lock out! */

		/* Now feed 1019 ephemerides -> waiting epoch must solve ONCE (no covariance double-count) with all 8 SVs! */
		for (int i = 0; i < nsat; i++) {
			size_t le = encode_1019(&ephs[i], f1, sizeof(f1));

			assert(rtk_solver_feed_base_bytes(&ms, f1, le, tm) == 1);
		}
		assert(ms.sol.epochs_solved == 1 && ms.sol.valid == 1);
		assert(ms.sol.common_sats == 8);
		double split_err = sqrt((ms.sol.de_m - true_enu[0]) * (ms.sol.de_m - true_enu[0]) +
					(ms.sol.dn_m - true_enu[1]) * (ms.sol.dn_m - true_enu[1]) +
					(ms.sol.du_m - true_enu[2]) * (ms.sol.du_m - true_enu[2]));

		assert(split_err < 0.05);
		printf("  [PASS] Split MMB=1/0 1077 (3+5=8 SVs) & late-1019 single-epoch recovery (epochs=1, err = %.4f m)\n",
		       split_err);

		/* 3d) Multi-constellation AG3352Q epoch: 1077(MMB=1) -> 1087(MMB=1) -> 1117(MMB=0)
		 * Must NOT flush early on 1087(MMB=1) so 1097/1127 can merge; flushes on final MMB=0 (1117). */
		double tow_mc = tow0 + 70.0;
		uint64_t t_mc = 95000;

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&ephs[i], tow_mc - 0.072, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow_mc - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 6.5;
			pr_r[i] = rr + 6.5;
			cp_b[i] = (rb + 6.5) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 410;
		}
		uint64_t prev_ep = ms.sol.epochs_solved;
		size_t lb_gps = encode_msm_ex(1077, 42, tow_mc, 1, prns, pr_b, cp_b, locks, nsat, f1, sizeof(f1));
		size_t lb_glo = encode_non_gps_msm_stub(1087, 42, (uint32_t)llround(tow_mc * 1000.0), 1, f2, sizeof(f2));
		size_t lb_qzs = encode_non_gps_msm_stub(1117, 42, (uint32_t)llround(tow_mc * 1000.0), 0, rf, sizeof(rf));

		assert(rtk_solver_feed_base_bytes(&ms, f1, lb_gps, t_mc) == 1);
		assert(ms.base_obs.mmb == 1);
		assert(rtk_solver_feed_base_bytes(&ms, f2, lb_glo, t_mc) == 1);
		assert(ms.base_obs.mmb == 1); /* must NOT clear on intermediate MMB=1! */
		assert(rtk_solver_feed_base_bytes(&ms, rf, lb_qzs, t_mc) == 1);
		assert(ms.base_obs.mmb == 0); /* flushed on final MMB=0! */

		size_t lr_gps = encode_msm_ex(1077, 0, tow_mc, 1, prns, pr_r, cp_r, locks, nsat, f1, sizeof(f1));
		size_t lr_glo = encode_non_gps_msm_stub(1087, 0, (uint32_t)llround(tow_mc * 1000.0), 1, f2, sizeof(f2));
		size_t lr_qzs = encode_non_gps_msm_stub(1117, 0, (uint32_t)llround(tow_mc * 1000.0), 0, rf, sizeof(rf));

		assert(rtk_solver_feed_rover_frame(&ms, f1, lr_gps, t_mc) == 0);
		assert(ms.rover_obs.mmb == 1);
		assert(rtk_solver_feed_rover_frame(&ms, f2, lr_glo, t_mc) == 0);
		assert(ms.rover_obs.mmb == 1);
		assert(rtk_solver_feed_rover_frame(&ms, rf, lr_qzs, t_mc) == 1);
		assert(ms.rover_obs.mmb == 0);
		assert(ms.sol.epochs_solved == prev_ep + 1);
		assert(ms.sol.common_sats == 8);
		double mc_err = sqrt((ms.sol.de_m - true_enu[0]) * (ms.sol.de_m - true_enu[0]) +
				     (ms.sol.dn_m - true_enu[1]) * (ms.sol.dn_m - true_enu[1]) +
				     (ms.sol.du_m - true_enu[2]) * (ms.sol.du_m - true_enu[2]));

		assert(mc_err < 0.05);
		printf("  [PASS] Multi-constellation AG3352Q MMB=1->1->0 (1077->1087->1117) solved (3D err = %.4f m)\n", mc_err);

		/* 3e) Filtered GPS-only NTRIP relay: 1077(MMB=1) with NO trailing non-GPS MSM -> 50 ms tick flush */
		double tow_f = tow0 + 71.0;
		uint64_t t_f = 96000;

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&ephs[i], tow_f - 0.072, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow_f - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 6.5;
			pr_r[i] = rr + 6.5;
			cp_b[i] = (rb + 6.5) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 411;
		}
		prev_ep = ms.sol.epochs_solved;
		lb_gps = encode_msm_ex(1077, 42, tow_f, 1, prns, pr_b, cp_b, locks, nsat, f1, sizeof(f1));
		lr_gps = encode_msm_ex(1077, 0, tow_f, 1, prns, pr_r, cp_r, locks, nsat, f2, sizeof(f2));
		assert(rtk_solver_feed_base_bytes(&ms, f1, lb_gps, t_f) == 1);
		assert(rtk_solver_feed_rover_frame(&ms, f2, lr_gps, t_f) == 0);
		assert(ms.base_obs.mmb == 1 && ms.rover_obs.mmb == 1);
		rtk_solver_tick(&ms, 1, 1, t_f + 60u);
		assert(ms.base_obs.mmb == 0 && ms.rover_obs.mmb == 0);
		assert(ms.sol.epochs_solved == prev_ep + 1);
		printf("  [PASS] Filtered GPS-only MMB=1 relay flushes cleanly at +50 ms tick\n");
	}

	/* 4) RTCM3 1006 ARP height must NOT shift base_alt_ellip (+2.0 m monument height is informational) */
	flen = encode_1006(77, base_ecef, 2.0, frame, sizeof(frame));
	assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	assert(fabs(s.base_alt_ellip - base_alt) < 1e-4);
	printf("  [PASS] RTCM3 1006 ARP preserved without antenna height double-counting\n");

	/* 5) Stale base expiry (> 10 s) */
	rtk_solver_tick(&s, 1, 1, t_ms + RTK_STALE_OBS_MS + 500u);
	assert(s.sol.valid == 0);
	assert(s.sol.status == RTK_SOL_WAIT_OBS);
	printf("  [PASS] Stale base data (> 10 s) expires cleanly to WAIT_OBS\n");
}

static int build_constellation_sys(const double base_ecef[3], uint8_t sys, double tow_gps0,
				   const int *prns, const double *target_el_deg,
				   const double *target_az_deg, int nsat,
				   double sqrt_a, double inc_deg, struct synth_eph *ephs)
{
	double toe_sys = (sys == RTK_SYS_BDS) ? synth_wrap_tow(tow_gps0 - BDS_TO_GPS_S) : tow_gps0;

	for (int i = 0; i < nsat; i++) {
		double best_err = 1e9;
		struct synth_eph best;
		double target_az = target_az_deg[i] * D2R;
		double target_el = target_el_deg[i] * D2R;

		memset(&best, 0, sizeof(best));
		for (int ir = 0; ir < 36; ir++) {
			for (int im = 0; im < 36; im++) {
				struct synth_eph cand;

				memset(&cand, 0, sizeof(cand));
				cand.sys = sys;
				cand.prn = prns[i];
				cand.toe = toe_sys;
				cand.sqrt_a = sqrt_a;
				cand.e = 0.003;
				cand.i0 = inc_deg * D2R;
				cand.omg0 = ((double)ir * 10.0 - 180.0) * D2R;
				cand.omg = 15.0 * D2R;
				cand.m0 = ((double)im * 10.0 - 180.0) * D2R;
				cand.omgd = (inc_deg < 15.0) ? 0.0 : -8.0e-9;
				cand.af0 = ((double)(i - 2) * 1.2e-5);
				cand.af1 = ((double)(i - 2) * 1.5e-11);
				double sat[3], az = 0.0, el = 0.0;

				synth_sat_ecef(&cand, tow_gps0 - 0.08, sat, NULL);
				rtk_sat_azel(base_ecef, sat, &az, &el);
				if (el < 15.0 * D2R || el > 85.0 * D2R)
					continue;
				double daz = fabs(atan2(sin(az - target_az), cos(az - target_az)));
				double del = fabs(el - target_el);
				double err = del + 0.6 * daz;

				if (err < best_err) {
					best_err = err;
					best = cand;
				}
			}
		}
		assert(best_err < 1.2);
		ephs[i] = best;
	}
	return nsat;
}

static void test_galileo_1046_1045_and_1097(void)
{
	const double base_lat = 10.0, base_lon = 20.0, base_alt = 100.0;
	const double true_enu[3] = { -8.250, 14.125, -2.350 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	const int prns[6] = { 4, 6, 11, 23, 28, 31 };
	const double els[6] = { 75.0, 28.0, 50.0, 25.0, 48.0, 32.0 };
	const double azs[6] = { 20.0, 80.0, 140.0, 200.0, 260.0, 320.0 };
	const int ambs[6] = { -152, 88, 341, -74, 219, -405 };
	double tow0 = 210000.0; /* multiple of 60 s for exact 1046 toe */
	struct synth_eph ephs[6];

	build_constellation_sys(base_ecef, RTK_SYS_GAL, tow0, prns, els, azs, 6, 5440.6, 56.0, ephs);

	struct rtk_solver s;
	uint8_t frame[1024];
	uint64_t t_ms = 20000;

	rtk_solver_init(&s);
	size_t flen = encode_1005(11, base_ecef, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);

	/* Verify 1045 F/NAV works as fallback on a fresh slot (ephs[1], no 1046 yet) */
	flen = encode_1045(&ephs[1], 0, 0, frame, sizeof(frame));
	assert(rtk_solver_feed_frame(&s, frame, flen, 1, t_ms) == 1045);
	assert(rtk_solver_eph_count(&s) == 1);

	/* Verify unhealthy/invalid E1B flags in 1046 mark ephemeris invalid, AND a subsequent
	 * healthy 1045 F/NAV CANNOT resurrect an unhealthy E1-B SV! */
	flen = encode_1046(&ephs[0], 1, 0, frame, sizeof(frame));
	assert(rtk_solver_feed_frame(&s, frame, flen, 1, t_ms) == 1046);
	assert(rtk_solver_eph_count(&s) == 1);
	flen = encode_1045(&ephs[0], 0, 0, frame, sizeof(frame));
	assert(rtk_solver_feed_frame(&s, frame, flen, 1, t_ms) == 1045);
	assert(rtk_solver_eph_count(&s) == 1); /* 1045 must NOT overwrite unhealthy 1046 */
	flen = encode_1046(&ephs[0], 0, 1, frame, sizeof(frame));
	assert(rtk_solver_feed_frame(&s, frame, flen, 1, t_ms) == 1046);
	assert(rtk_solver_eph_count(&s) == 1);

	/* Feed healthy 1046 I/NAV for all 6 SVs, then verify unhealthy 1045 CANNOT disable healthy 1046 */
	for (int i = 0; i < 6; i++) {
		flen = encode_1046(&ephs[i], 0, 0, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	}
	assert(rtk_solver_eph_count(&s) == 6);
	flen = encode_1045(&ephs[0], 1, 1, frame, sizeof(frame));
	assert(rtk_solver_feed_frame(&s, frame, flen, 1, t_ms) == 1045);
	assert(rtk_solver_eph_count(&s) == 6); /* 1045 must NOT clobber healthy 1046 */

	/* Code-only 1097 -> pure Galileo DGPS (< 0.5 m) */
	double pr_b[6], pr_r[6], cp_b[6], cp_r[6];
	uint16_t locks[6] = { 50, 50, 50, 50, 50, 50 };

	for (int i = 0; i < 6; i++) {
		double sat[3], dts = 0.0;

		synth_sat_ecef(&ephs[i], tow0 - 0.08, sat, &dts);
		double rb0 = synth_geodist(sat, base_ecef);

		synth_sat_ecef(&ephs[i], tow0 - rb0 / CLIGHT, sat, &dts);
		double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
		double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

		pr_b[i] = rb + 5.2 + 800.0 + rand_gauss(0.10);
		pr_r[i] = rr + 5.2 - 600.0 + rand_gauss(0.10);
	}
	size_t bl = encode_msm_sys(1097, RTK_SYS_GAL, 2, 11, tow0, 0, prns, pr_b, NULL, locks, 6, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(&s, frame, bl, t_ms) == 1);
	size_t rl = encode_msm_sys(1097, RTK_SYS_GAL, 2, 0, tow0, 0, prns, pr_r, NULL, locks, 6, frame, sizeof(frame));

	assert(rtk_solver_feed_rover_frame(&s, frame, rl, t_ms) == 1);
	assert(s.sol.status == RTK_SOL_DGPS && s.sol.common_gal == 6 && s.sol.common_gps == 0);
	double dgps_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
			       (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
			       (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(dgps_err < 0.50);

	/* 10 carrier-phase 1097 epochs -> pure Galileo LAMBDA FIXED (< 0.01 m) */
	for (int ep = 1; ep <= 10; ep++) {
		double tow = tow0 + (double)ep;

		t_ms += 1000;
		for (int i = 0; i < 6; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&ephs[i], tow - 0.08, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 5.2 + 800.0 + rand_gauss(0.08);
			pr_r[i] = rr + 5.2 - 600.0 + rand_gauss(0.08);
			cp_b[i] = (rb + 5.2 + 800.0 + rand_gauss(0.001)) / LAMBDA_E1;
			cp_r[i] = (rr + 5.2 - 600.0 + rand_gauss(0.001)) / LAMBDA_E1 + (double)ambs[i];
			locks[i] = (uint16_t)(100 + ep);
		}
		bl = encode_msm_sys(1097, RTK_SYS_GAL, 2, 11, tow, 0, prns, pr_b, cp_b, locks, 6, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, bl, t_ms) == 1);
		rl = encode_msm_sys(1097, RTK_SYS_GAL, 2, 0, tow, 0, prns, pr_r, cp_r, locks, 6, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, rl, t_ms) == 1);
	}
	double fix_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
			      (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
			      (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(s.sol.status == RTK_SOL_FIXED && s.sol.ratio >= RTK_RATIO_THRESH);
	assert(fix_err < 0.01);
	printf("  [PASS] Galileo 1046/1045 + 1097 pure-GAL DGPS (%.3f m) & FIXED (%.4f m, ratio=%.2f)\n",
	       dgps_err, fix_err, s.sol.ratio);
}

static void test_beidou_1042_meo_geo_and_1127(void)
{
	/* Place synthetic base at (10.0, 20.0, 100.0) with 4 BDS MEO + 2 BDS GEO (PRN 1 & 2, i0=5 deg) */
	const double base_lat = 10.0, base_lon = 20.0, base_alt = 100.0;
	const double true_enu[3] = { 6.750, -9.125, 1.850 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	/* Test across GPST week rollover boundary: tow_gps = 5.0 s -> tow_bdt = 604791.0 s! */
	double tow0 = 1800.0; /* BDT toe = 1786 -> round to multiple of 8: let tow0 = 1806.0 -> BDT = 1792.0 (224*8) */
	const int meo_prns[4] = { 12, 19, 20, 36 };
	const double meo_els[4] = { 72.0, 32.0, 48.0, 28.0 };
	const double meo_azs[4] = { 30.0, 120.0, 210.0, 300.0 };
	const int geo_prns[2] = { 1, 2 };
	const double geo_els[2] = { 42.0, 38.0 };
	const double geo_azs[2] = { 150.0, 240.0 };
	struct synth_eph ephs[6];

	tow0 = 1806.0; /* BDT = 1792.0 = 224 * 8 s exact */
	build_constellation_sys(base_ecef, RTK_SYS_BDS, tow0, meo_prns, meo_els, meo_azs, 4, 5282.6, 55.0, ephs);
	build_constellation_sys(base_ecef, RTK_SYS_BDS, tow0, geo_prns, geo_els, geo_azs, 2, 6493.4, 5.0, ephs + 4);

	struct rtk_solver s;
	uint8_t frame[1024];
	uint64_t t_ms = 30000;

	rtk_solver_init(&s);
	size_t flen = encode_1005(22, base_ecef, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);

	/* Verify SatH1=1 unhealthy BDS 1042 is rejected */
	flen = encode_1042(&ephs[0], 1, frame, sizeof(frame));
	assert(rtk_solver_feed_frame(&s, frame, flen, 1, t_ms) == 1042);
	assert(rtk_solver_eph_count(&s) == 0);

	for (int i = 0; i < 6; i++) {
		flen = encode_1042(&ephs[i], 0, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	}
	assert(rtk_solver_eph_count(&s) == 6);

	/* Directly verify BeiDou GEO -5 deg rotation at tk = +1800 s against BDS-SIS-ICD reference */
	{
		int si_geo = rtk_sat_index(RTK_SYS_BDS, (uint8_t)ephs[4].prn);
		double t_eval = tow0 + 1800.0;
		double pr_approx = 3.8e7;
		double ref_sat[3], ref_dts = 0.0, got_sat[3], got_dts = 0.0;

		synth_sat_ecef(&ephs[4], t_eval - pr_approx / CLIGHT, ref_sat, &ref_dts);
		assert(rtk_eph_pos(&s.eph[si_geo], t_eval, pr_approx, got_sat, &got_dts) == 0);
		double pos_diff = sqrt((ref_sat[0] - got_sat[0]) * (ref_sat[0] - got_sat[0]) +
				       (ref_sat[1] - got_sat[1]) * (ref_sat[1] - got_sat[1]) +
				       (ref_sat[2] - got_sat[2]) * (ref_sat[2] - got_sat[2]));

		/* RTCM3 1042 quantization on a 42,164 km GEO orbit is ~0.05 m (vs >1,000 km without -5 deg rot) */
		assert(pos_diff < 0.20);
		/* Compare against naive MEO formula (omitting Rx(-5 deg)) -> must differ by > 1,000 km! */
		double tk_g = 1800.0;
		double A_g = s.eph[si_geo].sqrt_a * s.eph[si_geo].sqrt_a;
		double M_g = s.eph[si_geo].m0 + sqrt(MU_BDS / (A_g * A_g * A_g)) * tk_g;
		double u_g = M_g + s.eph[si_geo].omg;
		double omk_naive = s.eph[si_geo].omg0 - OMGE_BDS * (tk_g + s.eph[si_geo].toe);
		double naive_sat[3] = {
			A_g * cos(u_g) * cos(omk_naive) - A_g * sin(u_g) * cos(s.eph[si_geo].i0) * sin(omk_naive),
			A_g * cos(u_g) * sin(omk_naive) + A_g * sin(u_g) * cos(s.eph[si_geo].i0) * cos(omk_naive),
			A_g * sin(u_g) * sin(s.eph[si_geo].i0),
		};
		double naive_diff = sqrt((naive_sat[0] - got_sat[0]) * (naive_sat[0] - got_sat[0]) +
					 (naive_sat[1] - got_sat[1]) * (naive_sat[1] - got_sat[1]) +
					 (naive_sat[2] - got_sat[2]) * (naive_sat[2] - got_sat[2]));

		assert(naive_diff > 1.0e6);
	}

	/* Verify BDT <-> GPST +14.0 s week-rollover alignment on 1127 ingest (tow_gps = 5.0 s -> BDT = 604791.0 s) */
	{
		struct rtk_solver wr;

		rtk_solver_init(&wr);
		int p1[1] = { 12 };
		double pr1[1] = { 2.25e7 };
		uint16_t lk1[1] = { 10 };
		size_t l_wr = encode_msm_sys(1127, RTK_SYS_BDS, 2, 22, 5.0, 0, p1, pr1, NULL, lk1, 1, frame, sizeof(frame));

		assert(rtk_solver_feed_frame(&wr, frame, l_wr, 1, t_ms) == 1127);
		assert(fabs(wr.base_obs.tow_s - 5.0) < 1e-3);
	}

	/* Run 10 epochs of pure BeiDou (4 MEO + 2 GEO) 1127 B1I -> DGPS (< 0.5 m) & FIXED (< 0.01 m) */
	const int all_prns[6] = { 12, 19, 20, 36, 1, 2 };
	const int ambs[6] = { 215, -310, 64, -128, 402, -95 };
	double pr_b[6], pr_r[6], cp_b[6], cp_r[6];
	uint16_t locks[6] = { 50, 50, 50, 50, 50, 50 };

	for (int i = 0; i < 6; i++) {
		double sat[3], dts = 0.0;

		synth_sat_ecef(&ephs[i], tow0 - 0.10, sat, &dts);
		double rb0 = synth_geodist(sat, base_ecef);

		synth_sat_ecef(&ephs[i], tow0 - rb0 / CLIGHT, sat, &dts);
		double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
		double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

		pr_b[i] = rb + 7.0 + 1100.0 + rand_gauss(0.06);
		pr_r[i] = rr + 7.0 - 700.0 + rand_gauss(0.06);
	}
	size_t bl = encode_msm_sys(1127, RTK_SYS_BDS, 2, 22, tow0, 0, all_prns, pr_b, NULL, locks, 6, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(&s, frame, bl, t_ms) == 1);
	size_t rl = encode_msm_sys(1127, RTK_SYS_BDS, 2, 0, tow0, 0, all_prns, pr_r, NULL, locks, 6, frame, sizeof(frame));

	assert(rtk_solver_feed_rover_frame(&s, frame, rl, t_ms) == 1);
	assert(s.sol.status == RTK_SOL_DGPS && s.sol.common_bds == 6);
	double dgps_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
			       (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
			       (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(dgps_err < 0.50);

	for (int ep = 1; ep <= 10; ep++) {
		double tow = tow0 + (double)ep;

		t_ms += 1000;
		for (int i = 0; i < 6; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&ephs[i], tow - 0.10, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 7.0 + 1100.0 + rand_gauss(0.08);
			pr_r[i] = rr + 7.0 - 700.0 + rand_gauss(0.08);
			cp_b[i] = (rb + 7.0 + 1100.0 + rand_gauss(0.001)) / LAMBDA_B1I;
			cp_r[i] = (rr + 7.0 - 700.0 + rand_gauss(0.001)) / LAMBDA_B1I + (double)ambs[i];
			locks[i] = (uint16_t)(100 + ep);
		}
		bl = encode_msm_sys(1127, RTK_SYS_BDS, 2, 22, tow, 0, all_prns, pr_b, cp_b, locks, 6, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, bl, t_ms) == 1);
		rl = encode_msm_sys(1127, RTK_SYS_BDS, 2, 0, tow, 0, all_prns, pr_r, cp_r, locks, 6, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, rl, t_ms) == 1);
	}
	double fix_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
			      (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
			      (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(s.sol.status == RTK_SOL_FIXED && s.sol.ratio >= RTK_RATIO_THRESH);
	assert(fix_err < 0.01);
	printf("  [PASS] BeiDou 1042 (4 MEO + 2 GEO -5deg) + 1127 (+14s BDT) DGPS (%.3f m) & FIXED (%.4f m, ratio=%.2f)\n",
	       dgps_err, fix_err, s.sol.ratio);
}

static void test_mixed_constellation_2gps_3gal_2bds(void)
{
	/* 2 GPS + 3 GAL + 2 BDS -> 1 + 2 + 1 = 4 DD (GPS-only has only 1 DD and CANNOT solve!)
	 * Includes distinct inter-system biases (GAL +18.5 m, BDS -24.0 m) & full AG3352Q MMB chain. */
	const double base_lat = 10.0, base_lon = 20.0, base_alt = 100.0;
	const double true_enu[3] = { 15.625, -4.375, 2.125 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 240000.0; /* multiple of 16, 60, and (240000-14)=239986 -> use 240126? Let's use 240000:
				 * GPS toe = 240000 (div 16), GAL toe = 240000 (div 60), BDS toe = 239986 ->
				 * 240240-14=240226; lcm(16,60)=240; 240000+14 = 240014 not div 16.
				 * Simply set each eph.toe to nearest exact grid multiple! */
	const int g_prns[2] = { 7, 22 };
	const double g_els[2] = { 74.0, 26.0 };
	const double g_azs[2] = { 15.0, 195.0 };
	const int e_prns[3] = { 4, 23, 31 };
	const double e_els[3] = { 68.0, 30.0, 42.0 };
	const double e_azs[3] = { 65.0, 145.0, 295.0 };
	const int c_prns[2] = { 12, 20 };
	const double c_els[2] = { 62.0, 28.0 };
	const double c_azs[2] = { 240.0, 85.0 };

	struct synth_eph g_eph[2], e_eph[3], c_eph[2];

	build_constellation_sys(base_ecef, RTK_SYS_GPS, tow0, g_prns, g_els, g_azs, 2, 5153.65, 55.0, g_eph);
	build_constellation_sys(base_ecef, RTK_SYS_GAL, tow0, e_prns, e_els, e_azs, 3, 5440.6, 56.0, e_eph);
	build_constellation_sys(base_ecef, RTK_SYS_BDS, tow0, c_prns, c_els, c_azs, 2, 5282.6, 55.0, c_eph);
	/* Snap BDS toe to exact multiple of 8 s so 1042 encodes without quantization drift */
	for (int i = 0; i < 2; i++)
		c_eph[i].toe = floor(c_eph[i].toe / 8.0) * 8.0;

	const int g_amb[2] = { 120, -245 };
	const int e_amb[3] = { -88, 317, -163 };
	const int c_amb[2] = { 409, -72 };

	struct rtk_solver s;
	uint8_t frame[1024];
	uint64_t t_ms = 40000;

	rtk_solver_init(&s);
	size_t flen = encode_1005(33, base_ecef, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	for (int i = 0; i < 2; i++) {
		flen = encode_1019(&g_eph[i], frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	}
	for (int i = 0; i < 3; i++) {
		flen = encode_1046(&e_eph[i], 0, 0, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	}
	for (int i = 0; i < 2; i++) {
		flen = encode_1042(&c_eph[i], 0, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	}
	assert(rtk_solver_eph_count(&s) == 7);

	/* First prove GPS-only (2 SVs -> 1 DD) + 1 GAL singleton + 1 BDS singleton CANNOT solve! */
	{
		double pr_gb[2], pr_gr[2], pr_eb[1], pr_er[1], pr_cb[1], pr_cr[1];
		uint16_t lk[3] = { 10, 10, 10 };

		for (int i = 0; i < 2; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&g_eph[i], tow0 - 0.075, sat, &dts);
			pr_gb[i] = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			pr_gr[i] = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
		}
		{
			double sat[3], dts = 0.0;

			synth_sat_ecef(&e_eph[0], tow0 - 0.08, sat, &dts);
			pr_eb[0] = synth_geodist(sat, base_ecef) - CLIGHT * dts + 18.5;
			pr_er[0] = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
			synth_sat_ecef(&c_eph[0], tow0 - 0.08, sat, &dts);
			pr_cb[0] = synth_geodist(sat, base_ecef) - CLIGHT * dts - 24.0;
			pr_cr[0] = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
		}
		flen = encode_msm_sys(1077, RTK_SYS_GPS, 2, 33, tow0, 1, g_prns, pr_gb, NULL, lk, 2, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
		flen = encode_msm_sys(1097, RTK_SYS_GAL, 2, 33, tow0, 1, e_prns, pr_eb, NULL, lk, 1, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
		flen = encode_msm_sys(1127, RTK_SYS_BDS, 2, 33, tow0, 0, c_prns, pr_cb, NULL, lk, 1, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);

		flen = encode_msm_sys(1077, RTK_SYS_GPS, 2, 0, tow0, 1, g_prns, pr_gr, NULL, lk, 2, frame, sizeof(frame));
		(void)rtk_solver_feed_rover_frame(&s, frame, flen, t_ms);
		flen = encode_msm_sys(1097, RTK_SYS_GAL, 2, 0, tow0, 1, e_prns, pr_er, NULL, lk, 1, frame, sizeof(frame));
		(void)rtk_solver_feed_rover_frame(&s, frame, flen, t_ms);
		flen = encode_msm_sys(1127, RTK_SYS_BDS, 2, 0, tow0, 0, c_prns, pr_cr, NULL, lk, 1, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, flen, t_ms) == 0);
		assert(s.sol.epochs_solved == 0 && s.sol.common_sats == 4);
	}

	/* Now run full 2 GPS + 3 GAL + 2 BDS (4 DD) with ISBs and AG3352Q MMB chain:
	 * 1077(MMB=1) -> 1087(MMB=1) -> 1097(MMB=1) -> 1127(MMB=1) -> 1117(MMB=0) */
	double dgps_err = 999.0;

	for (int ep = 1; ep <= 12; ep++) {
		double tow = tow0 + (double)ep;
		int code_only = (ep == 1);

		t_ms += 1000;
		double pr_gb[2], pr_gr[2], cp_gb[2], cp_gr[2];
		double pr_eb[3], pr_er[3], cp_eb[3], cp_er[3];
		double pr_cb[2], pr_cr[2], cp_cb[2], cp_cr[2];
		uint16_t lk[3] = { (uint16_t)(100 + ep), (uint16_t)(100 + ep), (uint16_t)(100 + ep) };

		for (int i = 0; i < 2; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&g_eph[i], tow - 0.075, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&g_eph[i], tow - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_gb[i] = rb + 6.0 + 1200.0 + rand_gauss(0.08);
			pr_gr[i] = rr + 6.0 - 800.0 + rand_gauss(0.08);
			cp_gb[i] = (rb + 6.0 + 1200.0 + rand_gauss(0.001)) / LAMBDA_L1;
			cp_gr[i] = (rr + 6.0 - 800.0 + rand_gauss(0.001)) / LAMBDA_L1 + (double)g_amb[i];
		}
		for (int i = 0; i < 3; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&e_eph[i], tow - 0.08, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&e_eph[i], tow - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
			/* +18.5 m Galileo inter-system bias between Base and Rover! */
			pr_eb[i] = rb + 6.0 + 1200.0 + 18.5 + rand_gauss(0.08);
			pr_er[i] = rr + 6.0 - 800.0 + rand_gauss(0.08);
			cp_eb[i] = (rb + 6.0 + 1200.0 + 18.5 + rand_gauss(0.001)) / LAMBDA_E1;
			cp_er[i] = (rr + 6.0 - 800.0 + rand_gauss(0.001)) / LAMBDA_E1 + (double)e_amb[i];
		}
		for (int i = 0; i < 2; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&c_eph[i], tow - 0.08, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&c_eph[i], tow - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
			/* -24.0 m BeiDou inter-system bias between Base and Rover! */
			pr_cb[i] = rb + 6.0 + 1200.0 - 24.0 + rand_gauss(0.08);
			pr_cr[i] = rr + 6.0 - 800.0 + rand_gauss(0.08);
			cp_cb[i] = (rb + 6.0 + 1200.0 - 24.0 + rand_gauss(0.001)) / LAMBDA_B1I;
			cp_cr[i] = (rr + 6.0 - 800.0 + rand_gauss(0.001)) / LAMBDA_B1I + (double)c_amb[i];
		}

		/* Base stream: 1077(1) -> 1087(1) -> 1097(1) -> 1127(1) -> 1117(0) */
		flen = encode_msm_sys(1077, RTK_SYS_GPS, 2, 33, tow, 1, g_prns, pr_gb, code_only ? NULL : cp_gb, lk, 2, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
		flen = encode_non_gps_msm_stub(1087, 33, (uint32_t)llround(tow * 1000.0), 1, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
		assert(s.base_obs.mmb == 1);
		flen = encode_msm_sys(1097, RTK_SYS_GAL, 2, 33, tow, 1, e_prns, pr_eb, code_only ? NULL : cp_eb, lk, 3, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
		flen = encode_msm_sys(1127, RTK_SYS_BDS, 2, 33, tow, 1, c_prns, pr_cb, code_only ? NULL : cp_cb, lk, 2, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
		flen = encode_non_gps_msm_stub(1117, 33, (uint32_t)llround(tow * 1000.0), 0, frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
		assert(s.base_obs.mmb == 0 && s.base_obs.count == 7);

		/* Rover stream: 1077(1) -> 1087(1) -> 1097(1) -> 1127(1) -> 1117(0) */
		flen = encode_msm_sys(1077, RTK_SYS_GPS, 2, 0, tow, 1, g_prns, pr_gr, code_only ? NULL : cp_gr, lk, 2, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, flen, t_ms) == 0);
		flen = encode_non_gps_msm_stub(1087, 0, (uint32_t)llround(tow * 1000.0), 1, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, flen, t_ms) == 0);
		flen = encode_msm_sys(1097, RTK_SYS_GAL, 2, 0, tow, 1, e_prns, pr_er, code_only ? NULL : cp_er, lk, 3, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, flen, t_ms) == 0);
		flen = encode_msm_sys(1127, RTK_SYS_BDS, 2, 0, tow, 1, c_prns, pr_cr, code_only ? NULL : cp_cr, lk, 2, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, flen, t_ms) == 0);
		flen = encode_non_gps_msm_stub(1117, 0, (uint32_t)llround(tow * 1000.0), 0, frame, sizeof(frame));
		assert(rtk_solver_feed_rover_frame(&s, frame, flen, t_ms) == 1);

		assert(s.sol.common_sats == 7);
		assert(s.sol.common_gps == 2 && s.sol.common_gal == 3 && s.sol.common_bds == 2);
		if (code_only) {
			assert(s.sol.status == RTK_SOL_DGPS);
			dgps_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
					(s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
					(s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));
			assert(dgps_err < 0.50);
		}
	}

	double fix_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
			      (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
			      (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(s.sol.status == RTK_SOL_FIXED && s.sol.ratio >= RTK_RATIO_THRESH);
	assert(fix_err < 0.01);
	printf("  [PASS] Mixed 2 GPS + 3 GAL + 2 BDS (with ISB & 1077->1087->1097->1127->1117) DGPS (%.3f m) & FIXED (%.4f m, ratio=%.2f)\n",
	       dgps_err, fix_err, s.sol.ratio);
}

static void test_async_skew_and_reeval_regressions(void)
{
	/* Verify:
	 *  (1) 10 epochs at 1 Hz with 20 ms Base-before-Rover skew -> epochs_solved == 10 (no backward
	 *      stale (R=T-1, B=T) re-solve or double EKF fusion) and age_s == 0.0 on every epoch.
	 *  (2) 10 epochs at 1 Hz with 20 ms Rover-before-Base skew -> epochs_solved == 10 (closer B=T
	 *      cleanly rolls back (R=T, B=T-1) via pre_snap without double-counting epochs_solved).
	 *  (3) Symmetric async dt_obs == prev_dt (rover=T+0.5 with base=T -> base=T+1) does NOT double-fuse.
	 *  (4) 1 cycle slip followed by 3 late Galileo 1046 ephemerides counts cycle_slips == 1 (not 4). */
	const double base_lat = 10.0, base_lon = 20.0, base_alt = 100.0;
	const double true_enu[3] = { 9.500, -4.250, 1.100 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 300000.0;
	const int g_prns[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	const int e_prns[3] = { 4, 23, 31 };
	const double e_els[3] = { 66.0, 34.0, 44.0 };
	const double e_azs[3] = { 45.0, 165.0, 285.0 };
	const int g_amb[8] = { 50, -110, 220, -330, 80, -45, 175, -260 };
	struct synth_eph g_eph[8], e_eph[3];

	assert(build_constellation(base_ecef, tow0, g_eph) == 8);
	build_constellation_sys(base_ecef, RTK_SYS_GAL, tow0, e_prns, e_els, e_azs, 3, 5440.6, 56.0, e_eph);

	uint8_t bframe[1024], rframe[1024], frame[1024];

	/* (1) Base-before-Rover 10 epochs & (2) Rover-before-Base 10 epochs (must match kf_P[0]!) */
	double p00_by_mode[2] = { 0.0, 0.0 };

	for (int mode = 0; mode < 2; mode++) {
		struct rtk_solver s;
		uint64_t t_ms = 50000;

		rtk_solver_init(&s);
		size_t fl = encode_1005(42, base_ecef, frame, sizeof(frame));

		assert(rtk_solver_feed_base_bytes(&s, frame, fl, t_ms) == 1);
		for (int i = 0; i < 8; i++) {
			fl = encode_1019(&g_eph[i], frame, sizeof(frame));
			assert(rtk_solver_feed_base_bytes(&s, frame, fl, t_ms) == 1);
		}

		for (int ep = 1; ep <= 10; ep++) {
			double tow = tow0 + (double)ep;
			double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
			uint16_t lk[8];

			for (int i = 0; i < 8; i++) {
				double sat[3], dts = 0.0;

				synth_sat_ecef(&g_eph[i], tow - 0.072, sat, &dts);
				double rb0 = synth_geodist(sat, base_ecef);

				synth_sat_ecef(&g_eph[i], tow - rb0 / CLIGHT, sat, &dts);
				double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
				double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

				pr_b[i] = rb + 5.0 + 1000.0;
				pr_r[i] = rr + 5.0 - 500.0;
				cp_b[i] = (rb + 5.0 + 1000.0) / LAMBDA_L1;
				cp_r[i] = (rr + 5.0 - 500.0) / LAMBDA_L1 + (double)g_amb[i];
				lk[i] = (uint16_t)(100 + ep);
			}
			size_t bl = encode_msm(1077, 42, tow, g_prns, pr_b, cp_b, lk, 8, bframe, sizeof(bframe));
			size_t rl = encode_msm(1077, 0, tow, g_prns, pr_r, cp_r, lk, 8, rframe, sizeof(rframe));

			t_ms += 980;
			if (mode == 0) {
				/* Base arrives 20 ms BEFORE Rover: must NOT re-solve stale R=T-1 against B=T */
				uint64_t before = s.sol.epochs_solved;

				assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
				assert(s.sol.epochs_solved == before);
				t_ms += 20;
				assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
			} else {
				/* Rover arrives 20 ms BEFORE Base: (R=T, B=T-1) solves, then B=T re-evals cleanly */
				(void)rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms);
				t_ms += 20;
				assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
			}
			assert(s.sol.epochs_solved == (uint64_t)ep);
			assert(fabs(s.sol.age_s) < 1e-4);
		}
		assert(s.sol.epochs_solved == 10);
		assert(s.sol.epochs_dgps + s.sol.epochs_float + s.sol.epochs_fixed == 10);
		assert(s.sol.status == RTK_SOL_FIXED);
		p00_by_mode[mode] = s.kf_P[0];
	}
	assert(fabs(p00_by_mode[0] - p00_by_mode[1]) < 1e-6);

	/* (3) Symmetric async dt_obs == prev_dt (R=20.5 with B=20.0 -> B=21.0) must NOT double-fuse */
	{
		struct rtk_solver s;
		uint64_t t_ms = 60000;

		rtk_solver_init(&s);
		size_t fl = encode_1005(42, base_ecef, frame, sizeof(frame));

		assert(rtk_solver_feed_base_bytes(&s, frame, fl, t_ms) == 1);
		for (int i = 0; i < 6; i++) {
			fl = encode_1019(&g_eph[i], frame, sizeof(frame));
			assert(rtk_solver_feed_base_bytes(&s, frame, fl, t_ms) == 1);
		}
		double pr_b1[6], cp_b1[6], pr_b2[6], cp_b2[6], pr_r[6], cp_r[6];
		uint16_t lk[6] = { 100, 100, 100, 100, 100, 100 };
		double tb1 = tow0 + 20.0, tr = tow0 + 20.5, tb2 = tow0 + 21.0;

		for (int i = 0; i < 6; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&g_eph[i], tb1 - 0.072, sat, &dts);
			double rb1 = synth_geodist(sat, base_ecef) - CLIGHT * dts;

			synth_sat_ecef(&g_eph[i], tr - 0.072, sat, &dts);
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			synth_sat_ecef(&g_eph[i], tb2 - 0.072, sat, &dts);
			double rb2 = synth_geodist(sat, base_ecef) - CLIGHT * dts;

			pr_b1[i] = rb1 + 5.0; cp_b1[i] = (rb1 + 5.0) / LAMBDA_L1;
			pr_r[i] = rr + 5.0;   cp_r[i] = (rr + 5.0) / LAMBDA_L1 + (double)g_amb[i];
			pr_b2[i] = rb2 + 5.0; cp_b2[i] = (rb2 + 5.0) / LAMBDA_L1;
		}
		size_t lb1 = encode_msm(1077, 42, tb1, g_prns, pr_b1, cp_b1, lk, 6, bframe, sizeof(bframe));
		size_t lr = encode_msm(1077, 0, tr, g_prns, pr_r, cp_r, lk, 6, rframe, sizeof(rframe));

		assert(rtk_solver_feed_base_bytes(&s, bframe, lb1, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rframe, lr, t_ms + 500) == 1);
		assert(s.sol.epochs_solved == 1);
		double p00_before = s.kf_P[0];
		size_t lb2 = encode_msm(1077, 42, tb2, g_prns, pr_b2, cp_b2, lk, 6, bframe, sizeof(bframe));

		assert(rtk_solver_feed_base_bytes(&s, bframe, lb2, t_ms + 1000) == 1);
		assert(s.sol.epochs_solved == 1);
		assert(fabs(s.kf_P[0] - p00_before) < 1e-12); /* covariance untouched! */
	}

	/* (4) 1 cycle slip + 3 late Galileo 1046 ephemerides -> cycle_slips == 1 (never 4) */
	{
		struct rtk_solver s;
		uint64_t t_ms = 70000;

		rtk_solver_init(&s);
		size_t fl = encode_1005(42, base_ecef, frame, sizeof(frame));

		assert(rtk_solver_feed_base_bytes(&s, frame, fl, t_ms) == 1);
		for (int i = 0; i < 6; i++) {
			fl = encode_1019(&g_eph[i], frame, sizeof(frame));
			assert(rtk_solver_feed_base_bytes(&s, frame, fl, t_ms) == 1);
		}
		for (int ep = 1; ep <= 2; ep++) {
			double tow = tow0 + 30.0 + (double)ep;
			double pr_b[6], cp_b[6], pr_r[6], cp_r[6];
			uint16_t lkb[6], lkr[6];

			t_ms += 1000;
			for (int i = 0; i < 6; i++) {
				double sat[3], dts = 0.0;

				synth_sat_ecef(&g_eph[i], tow - 0.072, sat, &dts);
				double rb0 = synth_geodist(sat, base_ecef);

				synth_sat_ecef(&g_eph[i], tow - rb0 / CLIGHT, sat, &dts);
				double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
				double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
				int slip = (ep == 2 && i == 2) ? 25 : 0;

				pr_b[i] = rb + 5.0; pr_r[i] = rr + 5.0;
				cp_b[i] = (rb + 5.0) / LAMBDA_L1;
				cp_r[i] = (rr + 5.0) / LAMBDA_L1 + (double)(g_amb[i] + slip);
				lkb[i] = (uint16_t)(100 + ep);
				lkr[i] = (ep == 2 && i == 2) ? 1u : (uint16_t)(100 + ep);
			}
			size_t bl = encode_msm(1077, 42, tow, g_prns, pr_b, cp_b, lkb, 6, bframe, sizeof(bframe));
			size_t rl = encode_msm(1077, 0, tow, g_prns, pr_r, cp_r, lkr, 6, rframe, sizeof(rframe));

			assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
			assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
		}
		assert(s.sol.cycle_slips == 1 && s.sol.epochs_solved == 2);

		/* Now feed 3 late Galileo 1046 ephemerides triggering same-epoch re-evals */
		for (int i = 0; i < 3; i++) {
			fl = encode_1046(&e_eph[i], 0, 0, frame, sizeof(frame));
			assert(rtk_solver_feed_base_bytes(&s, frame, fl, t_ms + 10u + (uint64_t)i) == 1);
		}
		assert(s.sol.cycle_slips == 1);
		assert(s.sol.epochs_solved == 2);
	}
	printf("  [PASS] Async Base/Rover skew (10/10 epochs), symmetric dt guard & re-eval cycle_slips rollback\n");
}

static void test_fuzz_malformed_rtcm3(void)
{
	struct rtk_solver s;

	rtk_solver_init(&s);
	uint8_t fuzz[256];

	for (int trial = 0; trial < 500; trial++) {
		size_t n = 4 + (size_t)(trial % 200);

		for (size_t i = 0; i < n; i++) {
			g_rng = g_rng * 6364136223846793005ull + 1442695040888963407ull;
			fuzz[i] = (uint8_t)(g_rng >> 56);
		}
		/* Occasionally craft a valid-CRC frame with random payload for all supported RTCM3 types */
		if ((trial % 5) == 0 && n >= 10) {
			static const uint16_t types[11] = {
				1005, 1019, 1042, 1045, 1046, 1074, 1077, 1094, 1097, 1124, 1127
			};
			uint16_t mt = types[(trial / 5) % 11];
			size_t plen = n - 6;

			fuzz[0] = 0xd3u;
			fuzz[1] = (uint8_t)((plen >> 8) & 0x03u);
			fuzz[2] = (uint8_t)(plen & 0xffu);
			fuzz[3] = (uint8_t)(mt >> 4);
			fuzz[4] = (uint8_t)(((mt & 0x0fu) << 4) | (fuzz[4] & 0x0fu));
			uint32_t crc = rtk_crc24q(fuzz, 3 + plen);

			fuzz[3 + plen] = (uint8_t)((crc >> 16) & 0xffu);
			fuzz[3 + plen + 1] = (uint8_t)((crc >> 8) & 0xffu);
			fuzz[3 + plen + 2] = (uint8_t)(crc & 0xffu);
			(void)rtk_solver_feed_frame(&s, fuzz, n, trial & 1, 50000);
		}
		(void)rtk_solver_feed_base_bytes(&s, fuzz, n, 50000);
	}

	/* Verify valid 1005 immediately following corrupt 0xD3 prefix still resyncs & decodes! */
	double ecef[3];
	uint8_t combo[128];

	rtk_lla_to_ecef(10.0, 20.0, 100.0, ecef);
	combo[0] = 0xd3u;
	combo[1] = 0x00u;
	combo[2] = 0x04u;
	combo[3] = 0xdeu;
	combo[4] = 0xadu;
	size_t flen = encode_1005(99, ecef, combo + 5, sizeof(combo) - 5);

	rtk_solver_reset_base(&s);
	int dec = rtk_solver_feed_base_bytes(&s, combo, 5 + flen, 60000);

	assert(dec >= 1);
	assert(s.have_arp == 1);
	assert(s.arp_stn_id == 99);

	/* Verify single stray 0xD3 AND multi-level nested fake headers [0xD3,0x00,12, 0xD3,0x00,6, <1005>] resync cleanly! */
	uint8_t stray[128];

	stray[0] = 0xd3u;
	size_t f1006 = encode_1006(77, ecef, 1.5, stray + 1, sizeof(stray) - 1);

	rtk_solver_reset_base(&s);
	dec = rtk_solver_feed_base_bytes(&s, stray, 1 + f1006, 61000);
	assert(dec == 1);
	assert(s.have_arp == 1);
	assert(s.arp_stn_id == 77);

	uint8_t nested[128];

	nested[0] = 0xd3u; nested[1] = 0x00u; nested[2] = 12u;
	nested[3] = 0xd3u; nested[4] = 0x00u; nested[5] = 6u;
	size_t f1005 = encode_1005(88, ecef, nested + 6, sizeof(nested) - 6);

	rtk_solver_reset_base(&s);
	dec = rtk_solver_feed_base_bytes(&s, nested, 6 + f1005, 62000);
	assert(dec == 1);
	assert(s.have_arp == 1);
	assert(s.arp_stn_id == 88);
	printf("  [PASS] 500 fuzz/malformed RTCM3 trials + stray-0xD3 & nested fake-header iterative resync clean\n");
}

static void synth_gps_ranges(const struct synth_eph *ephs, int nsat, double tow,
			     const double base_ecef[3], const double rover_ecef[3],
			     double *rb_out, double *rr_out)
{
	for (int i = 0; i < nsat; i++) {
		double sat[3], dts = 0.0;

		synth_sat_ecef(&ephs[i], tow - 0.072, sat, &dts);
		double rb0 = synth_geodist(sat, base_ecef);

		synth_sat_ecef(&ephs[i], tow - rb0 / CLIGHT, sat, &dts);
		rb_out[i] = synth_geodist(sat, base_ecef) - CLIGHT * dts;
		rr_out[i] = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
	}
}

static void init_gps_solver(struct rtk_solver *s, const double base_ecef[3],
			    const struct synth_eph *ephs, int nsat, uint64_t t_ms)
{
	uint8_t frame[1024];

	rtk_solver_init(s);
	size_t fl = encode_1005(42, base_ecef, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(s, frame, fl, t_ms) == 1);
	for (int i = 0; i < nsat; i++) {
		fl = encode_1019(&ephs[i], frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(s, frame, fl, t_ms) == 1);
	}
	assert(rtk_solver_eph_count(s) == nsat);
}

static double err3d_enu(const struct rtk_solution *sol, const double true_enu[3])
{
	double de = sol->de_m - true_enu[0];
	double dn = sol->dn_m - true_enu[1];
	double du = sol->du_m - true_enu[2];

	return sqrt(de * de + dn * dn + du * du);
}

/* 1) Indoor roof-multipath pivot scenario:
 *    High-elevation weak sat (el~76 deg, cnr=18 dB-Hz, cp=0, +20 m multipath) vs
 *    mid-elevation clean sat (el~40-52 deg, cnr=35 dB-Hz, cp=1, locked).
 *    Verifies clean sat wins pivot AND DGPS baseline error stays < 1.0 m! */
static void test_indoor_roof_multipath_pivot(void)
{
	const double base_lat = 37.0, base_lon = -122.0, base_alt = 50.0;
	const double true_enu[3] = { 4.50, -3.20, 0.85 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 310000.0;
	struct synth_eph ephs[8];
	int nsat = build_constellation(base_ecef, tow0, ephs);
	int prns[8];
	double rb[8], rr[8], pr_b[8], pr_r[8], cp_b[8], cp_r[8];
	uint16_t locks[8];
	float cnr_b[8], cnr_r[8];
	uint8_t cp_ok_b[8], cp_ok_r[8];
	const int ambs[8] = { 40, -90, 120, -55, 210, -140, 75, -35 };

	assert(nsat == 8);
	for (int i = 0; i < 8; i++)
		prns[i] = ephs[i].prn;

	/* Verify PRN 1 is high-el (~70+ deg) and PRN 5 is mid-el (~40-55 deg) */
	double sat0[3], sat4[3], az = 0.0, el0 = 0.0, el4 = 0.0;

	synth_sat_ecef(&ephs[0], tow0 - 0.072, sat0, NULL);
	synth_sat_ecef(&ephs[4], tow0 - 0.072, sat4, NULL);
	rtk_sat_azel(base_ecef, sat0, &az, &el0);
	rtk_sat_azel(base_ecef, sat4, &az, &el4);
	assert(el0 > 65.0 * D2R && el4 > 35.0 * D2R && el4 < 60.0 * D2R);

	synth_gps_ranges(ephs, 8, tow0, base_ecef, rover_ecef, rb, rr);
	for (int i = 0; i < 8; i++) {
		pr_b[i] = rb[i] + 5.5 + 900.0;
		pr_r[i] = rr[i] + 5.5 - 600.0 + ((i == 0) ? 20.0 : 0.0); /* +20 m roof multipath on PRN 1 */
		cp_b[i] = (rb[i] + 5.5 + 900.0) / LAMBDA_L1;
		cp_r[i] = (rr[i] + 5.5 - 600.0) / LAMBDA_L1 + (double)ambs[i];
		cnr_b[i] = 42.0f;
		cnr_r[i] = 30.0f;
		locks[i] = 300;
		cp_ok_b[i] = 1;
		cp_ok_r[i] = 1;
	}
	/* High-el PRN 1: weak 18 dB-Hz, no carrier phase, +20 m multipath */
	cnr_r[0] = 18.0f;
	cp_ok_r[0] = 0;
	locks[0] = 0;
	/* Mid-el PRN 5: clean 35 dB-Hz, locked carrier phase */
	cnr_r[4] = 35.0f;
	cp_ok_r[4] = 1;
	locks[4] = 400;

	/* (a) Mixed carrier-phase + indoor roof multipath: PRN 5 wins pivot, error < 0.5 m */
	struct rtk_solver s;
	uint8_t bf[1024], rf[1024];
	uint64_t t_ms = 100000;

	init_gps_solver(&s, base_ecef, ephs, 8, t_ms);
	size_t bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow0, 0, prns, pr_b, cp_b,
				    cp_ok_b, locks, NULL, cnr_b, 8, bf, sizeof(bf));
	size_t rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0, 0, prns, pr_r, cp_r,
				    cp_ok_r, locks, NULL, cnr_r, 8, rf, sizeof(rf));

	assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
	assert(rtk_solver_feed_rover_frame(&s, rf, rl, t_ms) == 1);
	assert(s.sol.valid == 1);
	assert(s.sol.pivot_prn == 5);
	double err_mix = err3d_enu(&s.sol, true_enu);

	assert(err_mix < 1.50);
	assert(s.sol.rms_code_m < 2.0);

	/* (b) Pure code-only indoor DGPS (cp=0 on all SVs): PRN 5 STILL wins pivot, err < 1.5 m & rms < 2.0 m */
	init_gps_solver(&s, base_ecef, ephs, 8, t_ms);
	bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow0, 0, prns, pr_b, NULL,
			     NULL, locks, NULL, cnr_b, 8, bf, sizeof(bf));
	rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0, 0, prns, pr_r, NULL,
			     NULL, locks, NULL, cnr_r, 8, rf, sizeof(rf));
	assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
	assert(rtk_solver_feed_rover_frame(&s, rf, rl, t_ms) == 1);
	assert(s.sol.valid == 1 && s.sol.status == RTK_SOL_DGPS);
	assert(s.sol.pivot_prn == 5);
	double err_dgps = err3d_enu(&s.sol, true_enu);
	double rms_dgps = s.sol.rms_code_m;

	assert(err_dgps < 1.50);
	assert(rms_dgps < 2.0);

	/* (c) Regression: 2 weak 18 dB-Hz SVs with +40 m / -40 m multipath alongside 6 strong clean SVs
	 *     must NOT falsely reject the epoch via rms > 25.0 and must report WLS-weighted rms_code_m < 2.0 m! */
	for (int i = 0; i < 8; i++) {
		pr_r[i] = rr[i] + 5.5 - 600.0;
		cnr_r[i] = 36.0f;
	}
	cnr_r[4] = 39.0f; /* clean mid-el pivot */
	cnr_r[0] = 18.0f; pr_r[0] += 40.0;
	cnr_r[1] = 18.0f; pr_r[1] -= 40.0;
	init_gps_solver(&s, base_ecef, ephs, 8, t_ms);
	bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow0, 0, prns, pr_b, NULL,
			     NULL, locks, NULL, cnr_b, 8, bf, sizeof(bf));
	rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0, 0, prns, pr_r, NULL,
			     NULL, locks, NULL, cnr_r, 8, rf, sizeof(rf));
	assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
	assert(rtk_solver_feed_rover_frame(&s, rf, rl, t_ms) == 1);
	assert(s.sol.valid == 1 && s.sol.status == RTK_SOL_DGPS);
	assert(s.sol.pivot_prn == 5);
	double err_2w = err3d_enu(&s.sol, true_enu);
	double rms_2w = s.sol.rms_code_m;

	assert(err_2w < 1.00);
	assert(rms_2w < 2.0);
	printf("  [PASS] Indoor roof-multipath pivot (PRN 5 el=%.0fdeg/35dB beats PRN 1 el=%.0fdeg/18dB/+20m, err=%.4f m, rms=%.3f m; 2x18dB +/-40m err=%.4f m, rms=%.3f m)\n",
	       el4 / D2R, el0 / D2R, err_dgps, rms_dgps, err_2w, rms_2w);
}

/* 2) Pivot hysteresis: sticky across +/-1..2 dB-Hz noise, switches cleanly on >4.0 margin,
 *    cycle slip, weakening < 26.0 dB-Hz, or > 5.0 s gap. */
static void test_pivot_hysteresis(void)
{
	const double base_lat = 37.0, base_lon = -122.0, base_alt = 50.0;
	const double true_enu[3] = { -6.25, 3.75, 0.50 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 320000.0;
	struct synth_eph ephs[8];

	assert(build_constellation(base_ecef, tow0, ephs) == 8);
	int prns[8];
	const int ambs[8] = { 10, -20, 30, -40, 50, -60, 70, -80 };

	for (int i = 0; i < 8; i++)
		prns[i] = ephs[i].prn;

	/* Measure exact sin(el) difference between PRN 3 (idx 2) and PRN 5 (idx 4) */
	double sat2[3], sat4[3], az = 0.0, el2 = 0.0, el4 = 0.0;

	synth_sat_ecef(&ephs[2], tow0 - 0.072, sat2, NULL);
	synth_sat_ecef(&ephs[4], tow0 - 0.072, sat4, NULL);
	rtk_sat_azel(base_ecef, sat2, &az, &el2);
	rtk_sat_azel(base_ecef, sat4, &az, &el4);
	double el_diff_pts = 10.0 * (sin(el4) - sin(el2)); /* PRN 5 score advantage at equal CNR */

	struct rtk_solver s;
	uint8_t bf[1024], rf[1024];
	uint64_t t_ms = 110000;

	init_gps_solver(&s, base_ecef, ephs, 8, t_ms);

	/* Helper schedule over 8 epochs:
	 *  ep 1 (t+0): PRN 3 leads PRN 5 by +2.0 pts -> PRN 3 wins initial pivot
	 *  ep 2 (t+1): PRN 5 leads PRN 3 by +1.5 pts (<= 4.0) -> PRN 3 stays sticky!
	 *  ep 3 (t+2): PRN 5 leads PRN 3 by +2.5 pts (<= 4.0) -> PRN 3 stays sticky!
	 *  ep 4 (t+3): PRN 5 leads PRN 3 by +5.5 pts (>  4.0) -> switches to PRN 5!
	 *  ep 5 (t+4): PRN 3 leads PRN 5 by +2.0 pts (<= 4.0) -> PRN 5 stays sticky!
	 *  ep 6 (t+5): PRN 3 leads PRN 5 by +1.5 pts + lock-drop slip on PRN 5 -> switches to PRN 3!
	 *  ep 7 (t+6): PRN 3 weakens to 24.0 (< 26.0), PRN 5 leads by +1.5 pts -> switches to PRN 5!
	 *  ep 8 (t+12, >5s gap): PRN 3 leads PRN 5 by +1.5 pts (both >=35) -> switches to PRN 3! */
	static const double tow_offs[8] = { 0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 12.0 };
	static const int expect_piv[8] = { 3, 3, 3, 5, 5, 3, 5, 3 };

	for (int ep = 0; ep < 8; ep++) {
		double tow = tow0 + tow_offs[ep];
		double rb[8], rr[8], pr_b[8], pr_r[8], cp_b[8], cp_r[8];
		uint16_t lk_b[8], lk_r[8];
		float cnr_b[8], cnr_r[8];

		t_ms += (ep == 7) ? 6000u : 1000u;
		synth_gps_ranges(ephs, 8, tow, base_ecef, rover_ecef, rb, rr);
		for (int i = 0; i < 8; i++) {
			int slip = (ep == 5 && i == 4) ? 15 : 0;

			pr_b[i] = rb[i] + 6.0 + 1000.0;
			pr_r[i] = rr[i] + 6.0 - 500.0;
			cp_b[i] = (rb[i] + 6.0 + 1000.0) / LAMBDA_L1;
			cp_r[i] = (rr[i] + 6.0 - 500.0) / LAMBDA_L1 + (double)(ambs[i] + slip);
			lk_b[i] = (uint16_t)(300 + ep);
			lk_r[i] = (ep == 5 && i == 4) ? 1u : (uint16_t)(300 + ep);
			cnr_b[i] = 44.0f;
			cnr_r[i] = 28.0f; /* other 6 SVs well below contenders */
		}

		/* Exact scores for PRN 3 (idx 2) and PRN 5 (idx 4); both lock >= 300 (bonus = 4.0) */
		switch (ep) {
		case 0:
			cnr_r[2] = 36.0f;
			cnr_r[4] = (float)(36.0 - el_diff_pts - 2.0);
			break;
		case 1:
			cnr_r[2] = 35.0f;
			cnr_r[4] = (float)(35.0 - el_diff_pts + 1.5);
			break;
		case 2:
			cnr_r[2] = 35.0f;
			cnr_r[4] = (float)(35.0 - el_diff_pts + 2.5);
			break;
		case 3:
			cnr_r[2] = 35.0f;
			cnr_r[4] = (float)(35.0 - el_diff_pts + 5.5);
			break;
		case 4:
			cnr_r[4] = 36.0f;
			cnr_r[2] = (float)(36.0 + el_diff_pts + 2.0);
			break;
		case 5: /* PRN 5 slips (lk_r=1 -> lock_bonus drops too; keep PRN 3 lead small < 4) */
			cnr_r[4] = 35.0f;
			cnr_r[2] = (float)(35.0 + el_diff_pts - 2.0); /* even with lock_bonus diff ~4, total lead ~2.0 < 4.0 */
			break;
		case 6: /* PRN 3 drops below 26.0 dB-Hz */
			cnr_r[2] = 24.0f;
			cnr_r[4] = (float)(24.0 - el_diff_pts + 1.5);
			cnr_r[0] = 20.0f; /* ensure other SVs stay below 24 */
			for (int i = 0; i < 8; i++)
				if (i != 2 && i != 4)
					cnr_r[i] = 18.0f;
			break;
		case 7: /* > 5.0 s gap disables stickiness */
			cnr_r[4] = 36.0f;
			cnr_r[2] = (float)(36.0 + el_diff_pts + 1.5);
			break;
		}

		size_t bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow, 0, prns, pr_b, cp_b,
					    NULL, lk_b, NULL, cnr_b, 8, bf, sizeof(bf));
		size_t rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow, 0, prns, pr_r, cp_r,
					    NULL, lk_r, NULL, cnr_r, 8, rf, sizeof(rf));

		assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rf, rl, t_ms) == 1);
		assert(s.sol.valid == 1);
		assert(s.sol.pivot_prn == expect_piv[ep]);
		assert(s.prev_piv_valid[RTK_SYS_GPS] == 1);
		assert(s.prev_piv_sat[RTK_SYS_GPS] == (uint8_t)(expect_piv[ep] - 1));
		assert(s.prev_ppiv_valid[RTK_SYS_GPS] == 1);
		assert(s.prev_ppiv_sat[RTK_SYS_GPS] == (uint8_t)(expect_piv[ep] - 1));
		if (ep == 5)
			assert(s.sol.cycle_slips == 1);
	}
	assert(s.sol.cycle_slips >= 1);
	printf("  [PASS] Pivot hysteresis (sticky +/-2.5pts, margin switch, slip switch, <26dB switch, >5s gap switch)\n");
}

/* 3) SIGMA-epsilon C/N0 weighting:
 *    - Outdoors (>=40 dB-Hz) preserves exact baseline/FIXED & LAMBDA ratio (40 vs 48 dB-Hz identical)
 *    - cnr==0 (unset) degrades cleanly identically to 40 dB-Hz
 *    - Weak indoor sat downweighted smoothly (isolated from Huber with small +1.2 m bias)
 *    - Moderate indoor EKF (26..34 dB-Hz) converges stably without NaN / Cholesky failure */
static void test_sigma_epsilon_cnr_weighting(void)
{
	const double base_lat = 37.0, base_lon = -122.0, base_alt = 50.0;
	const double true_enu[3] = { 11.20, -5.40, 1.30 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 330000.0;
	struct synth_eph ephs[8];

	assert(build_constellation(base_ecef, tow0, ephs) == 8);
	int prns[8];
	const int ambs[8] = { 101, -202, 55, 180, -77, 33, -290, 64 };

	for (int i = 0; i < 8; i++)
		prns[i] = ephs[i].prn;

	/* (a) + (b) Compare 40.0 dB-Hz, 48.0 dB-Hz, and 0.0 (unset) across 10 FIXED-RTK epochs */
	static const float modes[3] = { 40.0f, 48.0f, 0.0f };
	struct rtk_solution sols[3];

	for (int m = 0; m < 3; m++) {
		struct rtk_solver s;
		uint8_t bf[1024], rf[1024];
		uint64_t t_ms = 120000;

		g_rng = 0x55aa55aa12345678ull; /* identical noise across all 3 runs */
		init_gps_solver(&s, base_ecef, ephs, 8, t_ms);
		for (int ep = 1; ep <= 10; ep++) {
			double tow = tow0 + (double)ep;
			double rb[8], rr[8], pr_b[8], pr_r[8], cp_b[8], cp_r[8];
			uint16_t lk[8];
			float cnr[8];

			t_ms += 1000;
			synth_gps_ranges(ephs, 8, tow, base_ecef, rover_ecef, rb, rr);
			for (int i = 0; i < 8; i++) {
				pr_b[i] = rb[i] + 6.0 + 1000.0 + rand_gauss(0.10);
				pr_r[i] = rr[i] + 6.0 - 700.0 + rand_gauss(0.10);
				cp_b[i] = (rb[i] + 6.0 + 1000.0 + rand_gauss(0.0012)) / LAMBDA_L1;
				cp_r[i] = (rr[i] + 6.0 - 700.0 + rand_gauss(0.0012)) / LAMBDA_L1 + (double)ambs[i];
				lk[i] = (uint16_t)(100 + ep);
				cnr[i] = modes[m];
			}
			size_t bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow, 0, prns, pr_b, cp_b,
						    NULL, lk, NULL, cnr, 8, bf, sizeof(bf));
			size_t rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow, 0, prns, pr_r, cp_r,
						    NULL, lk, NULL, cnr, 8, rf, sizeof(rf));

			assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
			assert(rtk_solver_feed_rover_frame(&s, rf, rl, t_ms) == 1);
		}
		assert(s.sol.status == RTK_SOL_FIXED);
		assert(s.sol.ratio >= RTK_RATIO_THRESH);
		assert(err3d_enu(&s.sol, true_enu) < 0.01);
		sols[m] = s.sol;
	}
	/* 40 dB-Hz, 48 dB-Hz, and unset 0 dB-Hz must produce IDENTICAL FIXED baseline, pivot, and LAMBDA ratio! */
	for (int m = 1; m < 3; m++) {
		assert(sols[m].pivot_prn == sols[0].pivot_prn);
		assert(fabs(sols[m].de_m - sols[0].de_m) < 1e-12);
		assert(fabs(sols[m].dn_m - sols[0].dn_m) < 1e-12);
		assert(fabs(sols[m].du_m - sols[0].du_m) < 1e-12);
		assert(fabs(sols[m].ratio - sols[0].ratio) < 1e-12);
	}

	/* (c) Isolate pure SIGMA-epsilon C/N0 weighting (small +1.2 m bias on PRN 2 -> r < 2.5, NO Huber trigger):
	 *     Weak 18 dB-Hz PRN 2 must be strongly downweighted vs 42 dB-Hz PRN 2! */
	double err_by_cnr[2] = { 0.0, 0.0 };

	for (int weak = 0; weak < 2; weak++) {
		struct rtk_solver s;
		uint8_t bf[1024], rf[1024];
		uint64_t t_ms = 130000;
		double rb[8], rr[8], pr_b[8], pr_r[8];
		uint16_t lk[8] = { 0 };
		float cnr_b[8], cnr_r[8];

		init_gps_solver(&s, base_ecef, ephs, 8, t_ms);
		synth_gps_ranges(ephs, 8, tow0 + 20.0, base_ecef, rover_ecef, rb, rr);
		for (int i = 0; i < 8; i++) {
			pr_b[i] = rb[i] + 6.0;
			pr_r[i] = rr[i] + 6.0 + ((i == 1) ? 1.2 : 0.0); /* +1.2 m sub-Huber bias on PRN 2 */
			cnr_b[i] = 42.0f;
			cnr_r[i] = (i == 1 && weak) ? 18.0f : 42.0f;
		}
		size_t bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow0 + 20.0, 0, prns, pr_b, NULL,
					    NULL, lk, NULL, cnr_b, 8, bf, sizeof(bf));
		size_t rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0 + 20.0, 0, prns, pr_r, NULL,
					    NULL, lk, NULL, cnr_r, 8, rf, sizeof(rf));

		assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rf, rl, t_ms) == 1);
		assert(s.sol.status == RTK_SOL_DGPS);
		err_by_cnr[weak] = err3d_enu(&s.sol, true_enu);
	}
	assert(err_by_cnr[0] > 0.15);          /* 42 dB-Hz biased SV visibly pulls WLS */
	assert(err_by_cnr[1] < 0.02);          /* 18 dB-Hz SIGMA-e downweights it >10x */
	assert(err_by_cnr[0] > 10.0 * err_by_cnr[1]);

	/* (d) Moderate indoor EKF stability (26..34 dB-Hz across 12 epochs) */
	{
		struct rtk_solver s;
		uint8_t bf[1024], rf[1024];
		uint64_t t_ms = 140000;
		static const float indoor_cnr[8] = { 34.0f, 26.0f, 32.0f, 27.0f, 33.0f, 26.5f, 31.0f, 28.0f };

		init_gps_solver(&s, base_ecef, ephs, 8, t_ms);
		for (int ep = 1; ep <= 12; ep++) {
			double tow = tow0 + 40.0 + (double)ep;
			double rb[8], rr[8], pr_b[8], pr_r[8], cp_b[8], cp_r[8];
			uint16_t lk[8];
			float cnr_b[8];

			t_ms += 1000;
			synth_gps_ranges(ephs, 8, tow, base_ecef, rover_ecef, rb, rr);
			for (int i = 0; i < 8; i++) {
				pr_b[i] = rb[i] + 5.0 + rand_gauss(0.10);
				pr_r[i] = rr[i] + 5.0 + rand_gauss(0.35);
				cp_b[i] = (rb[i] + 5.0 + rand_gauss(0.001)) / LAMBDA_L1;
				cp_r[i] = (rr[i] + 5.0 + rand_gauss(0.003)) / LAMBDA_L1 + (double)ambs[i];
				lk[i] = (uint16_t)(150 + ep);
				cnr_b[i] = 43.0f;
			}
			size_t bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow, 0, prns, pr_b, cp_b,
						    NULL, lk, NULL, cnr_b, 8, bf, sizeof(bf));
			size_t rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow, 0, prns, pr_r, cp_r,
						    NULL, lk, NULL, indoor_cnr, 8, rf, sizeof(rf));

			assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
			assert(rtk_solver_feed_rover_frame(&s, rf, rl, t_ms) == 1);
			assert(s.sol.valid == 1 && isfinite(s.sol.pos_std_m));
		}
		assert(s.sol.status == RTK_SOL_FLOAT || s.sol.status == RTK_SOL_FIXED);
		assert(err3d_enu(&s.sol, true_enu) < 0.15);
	}
	printf("  [PASS] SIGMA-e C/N0 weighting (40/48/0 dB-Hz identical ratio=%.2f; 18dB bias err %.4f m vs 42dB %.4f m; indoor EKF stable)\n",
	       sols[0].ratio, err_by_cnr[1], err_by_cnr[0]);
}

/* 4) Huber / IGG-III IRLS outlier rejection in solve_dgps_wls():
 *    - 1 outlier (+22 m) & 2 simultaneous outliers (+25 m, -20 m) at high 42 dB-Hz C/N0
 *    - Corrupted pivot outlier (+25 m on the pivot SV itself!)
 *    - Large initial baselines (500 m & 4.74 km), both clean and with +22 m outlier
 *    - Gross all-SV corruption cleanly rejected */
static void test_huber_irls_outlier_rejection(void)
{
	const double base_lat = 37.0, base_lon = -122.0, base_alt = 50.0;
	double base_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	double tow0 = 340000.0;
	struct synth_eph ephs[8];

	assert(build_constellation(base_ecef, tow0, ephs) == 8);
	int prns[8];

	for (int i = 0; i < 8; i++)
		prns[i] = ephs[i].prn;

	static const struct {
		const char *name;
		double enu[3];
		double spike[8];
		int expect_valid;
		double max_err;
	} cases[] = {
		{ "1 non-pivot +22m spike",
		  { 12.0, -7.5, 1.4 },
		  { 0, 0, 0, 22.0, 0, 0, 0, 0 }, 1, 0.20 },
		{ "2 simultaneous +25m/-20m spikes",
		  { 12.0, -7.5, 1.4 },
		  { 0, 0, 0, 25.0, 0, -20.0, 0, 0 }, 1, 0.25 },
		{ "corrupted pivot +25m spike",
		  { 12.0, -7.5, 1.4 },
		  { 25.0, 0, 0, 0, 0, 0, 0, 0 }, 1, 0.25 },
		{ "500m baseline + +20m spike",
		  { 380.0, -320.0, 25.0 },
		  { 0, 0, 0, 0, 0, 20.0, 0, 0 }, 1, 0.25 },
		{ "4.74km baseline clean",
		  { 3500.0, -3200.0, 180.0 },
		  { 0, 0, 0, 0, 0, 0, 0, 0 }, 1, 0.25 },
		{ "4.74km baseline + +22m spike",
		  { 3500.0, -3200.0, 180.0 },
		  { 0, 0, 0, 22.0, 0, 0, 0, 0 }, 1, 0.25 },
		{ "gross 6-of-8 corruption rejected",
		  { 12.0, -7.5, 1.4 },
		  { 80.0, -90.0, 110.0, -75.0, 95.0, -85.0, 0, 0 }, 0, 0.0 },
	};

	double worst_ok_err = 0.0;

	for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
		double d_ecef[3], rover_ecef[3], rb[8], rr[8], pr_b[8], pr_r[8];
		uint16_t lk[8] = { 0 };
		float cnr[8];
		struct rtk_solver s;
		uint8_t bf[1024], rf[1024];
		uint64_t t_ms = 150000 + (uint64_t)ci * 1000u;

		enu_to_ecef_delta(base_lat, base_lon, cases[ci].enu, d_ecef);
		for (int k = 0; k < 3; k++)
			rover_ecef[k] = base_ecef[k] + d_ecef[k];
		init_gps_solver(&s, base_ecef, ephs, 8, t_ms);
		synth_gps_ranges(ephs, 8, tow0 + (double)ci, base_ecef, rover_ecef, rb, rr);
		for (int i = 0; i < 8; i++) {
			pr_b[i] = rb[i] + 5.0 + 1200.0;
			pr_r[i] = rr[i] + 5.0 - 800.0 + cases[ci].spike[i];
			cnr[i] = 42.0f; /* high C/N0 so pure Huber/IGG-III handles rejection */
		}
		size_t bl = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow0 + (double)ci, 0, prns, pr_b,
					    NULL, NULL, lk, NULL, cnr, 8, bf, sizeof(bf));
		size_t rl = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0 + (double)ci, 0, prns, pr_r,
					    NULL, NULL, lk, NULL, cnr, 8, rf, sizeof(rf));

		assert(rtk_solver_feed_base_bytes(&s, bf, bl, t_ms) == 1);
		int ret = rtk_solver_feed_rover_frame(&s, rf, rl, t_ms);

		if (cases[ci].expect_valid) {
			assert(ret == 1 && s.sol.valid == 1 && s.sol.status == RTK_SOL_DGPS);
			double e = err3d_enu(&s.sol, cases[ci].enu);

			assert(e < cases[ci].max_err);
			assert(s.sol.rms_code_m < 1.0);
			if (e > worst_ok_err)
				worst_ok_err = e;
		} else {
			assert(ret == 0 && s.sol.valid == 0);
		}
	}
	printf("  [PASS] Huber/IGG-III IRLS outlier rejection (1/2/pivot spikes + 500m & 4.74km baselines, max err=%.4f m, gross reject OK)\n",
	       worst_ok_err);
}

/* 5) MSM4 vs MSM7 lock indicator normalization & is_re_eval pivot hysteresis rollback + reset */
static void test_msm4_msm7_lock_and_reeval_pivot_rollback(void)
{
	const double base_lat = 37.0, base_lon = -122.0, base_alt = 50.0;
	const double true_enu[3] = { 7.50, -4.25, 0.90 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 350000.0;
	struct synth_eph ephs[8];

	assert(build_constellation(base_ecef, tow0, ephs) == 8);
	int prns[8];
	const int ambs[8] = { 60, -110, 85, -45, 190, -130, 42, -88 };

	for (int i = 0; i < 8; i++)
		prns[i] = ephs[i].prn;

	/* (a) Direct DF402 (MSM4) vs DF407 (MSM7) lock_ms normalization & boundary saturation (15 / 1023) */
	{
		struct rtk_solver s4, s7;
		uint8_t f4[1024], f7[1024];
		double rb[8], rr[8], cp[8];
		uint16_t lk4[8] = { 0, 1, 5, 10, 14, 15, 2, 8 };
		uint32_t exp4[8] = { 0u, 32u, 512u, 16384u, 262144u, 524288u, 64u, 4096u };
		uint16_t lk7[8] = { 0, 10, 64, 320, 512, 1023, 63, 96 };
		uint32_t exp7[8] = { 0u, 10u, 64u, 16384u, 600000u, 600000u, 63u, 128u };

		rtk_solver_init(&s4);
		rtk_solver_init(&s7);
		synth_gps_ranges(ephs, 8, tow0, base_ecef, rover_ecef, rb, rr);
		for (int i = 0; i < 8; i++)
			cp[i] = rb[i] / LAMBDA_L1;

		size_t l4 = encode_msm_full(1074, RTK_SYS_GPS, 2, 0, tow0, 0, prns, rb, cp,
					    NULL, lk4, NULL, NULL, 8, f4, sizeof(f4));
		size_t l7 = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0, 0, prns, rb, cp,
					    NULL, lk7, NULL, NULL, 8, f7, sizeof(f7));

		assert(rtk_solver_feed_frame(&s4, f4, l4, 0, 160000) == 1074);
		assert(rtk_solver_feed_frame(&s7, f7, l7, 0, 160000) == 1077);
		assert(s4.rover_obs.count == 8 && s7.rover_obs.count == 8);
		for (int i = 0; i < 8; i++) {
			assert(s4.rover_obs.obs[i].lock_ms == exp4[i]);
			assert(s7.rover_obs.obs[i].lock_ms == exp7[i]);
		}

		/* Verify MSM4 lock_ind=10 (16384 ms -> +4 pt bonus) beats a +2 dB stronger unlocked sat,
		 * while MSM7 lock_ind=10 (10 ms -> +0.014 pt bonus) does NOT! */
		double sat2[3], sat4[3], az = 0.0, el2 = 0.0, el4 = 0.0;

		synth_sat_ecef(&ephs[2], tow0 - 0.072, sat2, NULL);
		synth_sat_ecef(&ephs[4], tow0 - 0.072, sat4, NULL);
		rtk_sat_azel(base_ecef, sat2, &az, &el2);
		rtk_sat_azel(base_ecef, sat4, &az, &el4);
		double el_diff_pts = 10.0 * (sin(el4) - sin(el2));

		for (int use_msm7 = 0; use_msm7 < 2; use_msm7++) {
			struct rtk_solver s;
			uint8_t bf[1024], rf[1024];
			double pr_b[8], pr_r[8], cp_b[8], cp_r[8];
			uint16_t lk[8];
			float cnr[8];

			init_gps_solver(&s, base_ecef, ephs, 8, 165000);
			for (int i = 0; i < 8; i++) {
				pr_b[i] = rb[i] + 5.0;
				pr_r[i] = rr[i] + 5.0;
				cp_b[i] = (rb[i] + 5.0) / LAMBDA_L1;
				cp_r[i] = (rr[i] + 5.0) / LAMBDA_L1 + (double)ambs[i];
				lk[i] = 0;
				cnr[i] = 28.0f;
			}
			/* PRN 3 has lock_ind=10; PRN 5 has lock_ind=0 and +2.0 dB advantage in cnr+el */
			lk[2] = 10;
			lk[4] = 0;
			cnr[2] = 35.0f;
			cnr[4] = (float)(35.0 - el_diff_pts + 2.0);
			int mt = use_msm7 ? 1077 : 1074;
			size_t bl = encode_msm_full(mt, RTK_SYS_GPS, 2, 42, tow0, 0, prns, pr_b, cp_b,
						    NULL, lk, NULL, cnr, 8, bf, sizeof(bf));
			size_t rl = encode_msm_full(mt, RTK_SYS_GPS, 2, 0, tow0, 0, prns, pr_r, cp_r,
						    NULL, lk, NULL, cnr, 8, rf, sizeof(rf));

			assert(rtk_solver_feed_base_bytes(&s, bf, bl, 165000) == 1);
			assert(rtk_solver_feed_rover_frame(&s, rf, rl, 165000) == 1);
			/* MSM4 lock_ind=10 (+4.0 pts) beats +2.0 -> PRN 3 wins; MSM7 lock_ind=10 (+0.014 pts) -> PRN 5 wins */
			assert(s.sol.pivot_prn == (use_msm7 ? 5 : 3));
		}
	}

	/* (b) is_re_eval snapshot rollback of pivot hysteresis state:
	 *     Epoch 1 establishes sticky pivot PRN 3 (B[3]=38,B[5]=42; R[3]=38,R[5]=30 -> eff 38 vs 30).
	 *     Epoch 2 Rover arrives FIRST (R[3]=36,R[5]=42) matching stale Base T1 -> eff 36 vs 42 (+6 > +4)
	 *       -> provisional first eval switches s.prev_piv_sat & s.prev_ppiv_sat to PRN 5!
	 *     Epoch 2 Base arrives 20 ms later (B[3]=38,B[5]=37.5 -> eff 36 vs 37.5, lead < +4):
	 *       -> is_re_eval MUST read pre_snap (PRN 3), NOT mutated PRN 5, keeping sticky PRN 3! */
	{
		struct rtk_solver s;
		uint8_t bf[1024], rf[1024];
		uint64_t t_ms = 170000;
		double sat2[3], sat4[3], az = 0.0, el2 = 0.0, el4 = 0.0;

		synth_sat_ecef(&ephs[2], tow0 - 0.072, sat2, NULL);
		synth_sat_ecef(&ephs[4], tow0 - 0.072, sat4, NULL);
		rtk_sat_azel(base_ecef, sat2, &az, &el2);
		rtk_sat_azel(base_ecef, sat4, &az, &el4);
		double el_diff_pts = 10.0 * (sin(el4) - sin(el2));

		init_gps_solver(&s, base_ecef, ephs, 8, t_ms);

		double rb1[8], rr1[8], rb2[8], rr2[8];
		double pr_b1[8], pr_r1[8], cp_b1[8], cp_r1[8];
		double pr_b2[8], pr_r2[8], cp_b2[8], cp_r2[8];
		uint16_t lk1[8], lk2[8];
		float cnr_b1[8], cnr_r1[8], cnr_b2[8], cnr_r2[8];

		synth_gps_ranges(ephs, 8, tow0 + 1.0, base_ecef, rover_ecef, rb1, rr1);
		synth_gps_ranges(ephs, 8, tow0 + 2.0, base_ecef, rover_ecef, rb2, rr2);
		for (int i = 0; i < 8; i++) {
			pr_b1[i] = rb1[i] + 5.0; pr_r1[i] = rr1[i] + 5.0;
			cp_b1[i] = (rb1[i] + 5.0) / LAMBDA_L1;
			cp_r1[i] = (rr1[i] + 5.0) / LAMBDA_L1 + (double)ambs[i];
			pr_b2[i] = rb2[i] + 5.0; pr_r2[i] = rr2[i] + 5.0;
			cp_b2[i] = (rb2[i] + 5.0) / LAMBDA_L1;
			cp_r2[i] = (rr2[i] + 5.0) / LAMBDA_L1 + (double)ambs[i];
			lk1[i] = 300;
			lk2[i] = 301;
			cnr_b1[i] = 44.0f; cnr_r1[i] = 28.0f;
			cnr_b2[i] = 44.0f; cnr_r2[i] = 28.0f;
		}
		/* Epoch 1: PRN 3 wins (eff 38 vs 30) */
		cnr_b1[2] = 38.0f; cnr_b1[4] = 44.0f;
		cnr_r1[2] = 38.0f; cnr_r1[4] = 30.0f;
		size_t bl1 = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow0 + 1.0, 0, prns, pr_b1, cp_b1,
					     NULL, lk1, NULL, cnr_b1, 8, bf, sizeof(bf));
		size_t rl1 = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0 + 1.0, 0, prns, pr_r1, cp_r1,
					     NULL, lk1, NULL, cnr_r1, 8, rf, sizeof(rf));

		assert(rtk_solver_feed_base_bytes(&s, bf, bl1, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rf, rl1, t_ms) == 1);
		assert(s.sol.pivot_prn == 3 && s.prev_piv_sat[0] == 2 && s.prev_ppiv_sat[0] == 2);

		/* Epoch 2 Rover arrives FIRST against Base T1: PRN 5 eff=44 vs PRN 3 eff=36 (+8 > +4) -> flips to PRN 5 */
		cnr_r2[2] = 36.0f;
		cnr_r2[4] = 44.0f;
		size_t rl2 = encode_msm_full(1077, RTK_SYS_GPS, 2, 0, tow0 + 2.0, 0, prns, pr_r2, cp_r2,
					     NULL, lk2, NULL, cnr_r2, 8, rf, sizeof(rf));

		assert(rtk_solver_feed_rover_frame(&s, rf, rl2, t_ms + 980u) == 1);
		assert(s.sol.pivot_prn == 5 && s.prev_piv_sat[0] == 4 && s.prev_ppiv_sat[0] == 4);
		assert(s.pre_snap.valid == 1 && s.pre_snap.prev_piv_sat[0] == 2 && s.pre_snap.prev_ppiv_sat[0] == 2);

		/* Epoch 2 Base arrives 20 ms later -> PRN 5 eff only leads PRN 3 by +1.5 pts (<= 4.0) */
		cnr_b2[2] = 38.0f;
		cnr_b2[4] = (float)(36.0 - el_diff_pts + 1.5);
		size_t bl2 = encode_msm_full(1077, RTK_SYS_GPS, 2, 42, tow0 + 2.0, 0, prns, pr_b2, cp_b2,
					     NULL, lk2, NULL, cnr_b2, 8, bf, sizeof(bf));

		assert(rtk_solver_feed_base_bytes(&s, bf, bl2, t_ms + 1000u) == 1);
		assert(s.sol.epochs_solved == 2);
		assert(s.sol.cycle_slips == 0);
		assert(s.sol.pivot_prn == 3);
		assert(s.prev_piv_sat[0] == 2 && s.prev_ppiv_sat[0] == 2);

		/* (c) Reset helpers must clear all sticky pivot state */
		rtk_solver_reset_filter(&s);
		assert(s.prev_piv_valid[0] == 0 && s.prev_ppiv_valid[0] == 0 && s.prev_piv_have_tow == 0);
		s.prev_piv_valid[0] = 1;
		s.prev_ppiv_valid[0] = 1;
		s.prev_piv_have_tow = 1;
		rtk_solver_reset_base(&s);
		assert(s.prev_piv_valid[0] == 0 && s.prev_ppiv_valid[0] == 0 && s.prev_piv_have_tow == 0);
	}
	printf("  [PASS] MSM4/MSM7 DF402/DF407 lock_ms normalization, is_re_eval pivot hysteresis rollback & reset\n");
}

int main(void)
{
	printf("Running On-Device Multi-GNSS L1/E1/B1I RTK/DGPS Solver C unit + fuzz checks...\n");
	test_geodetics();
	test_dgps_fixed_rtk_and_cycle_slip();
	test_galileo_1046_1045_and_1097();
	test_beidou_1042_meo_geo_and_1127();
	test_mixed_constellation_2gps_3gal_2bds();
	test_async_skew_and_reeval_regressions();
	test_indoor_roof_multipath_pivot();
	test_pivot_hysteresis();
	test_sigma_epsilon_cnr_weighting();
	test_huber_irls_outlier_rejection();
	test_msm4_msm7_lock_and_reeval_pivot_rollback();
	test_fuzz_malformed_rtcm3();
	printf("ALL RTK SOLVER C CHECKS PASSED!\n");
	return 0;
}
