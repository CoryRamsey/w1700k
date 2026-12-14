/* SPDX-License-Identifier: MIT
 * Zero-dependency C11 RTCM3 decoder + Multi-GNSS L1/E1/B1I Differential / Float-RTK / Fixed-RTK
 * solver (GPS + Galileo + BeiDou).
 */
#include "rtk_solver.h"

#include <float.h>
#include <math.h>
#include <string.h>

#define PI           3.14159265358979323846
#define D2R          (PI / 180.0)
#define R2D          (180.0 / PI)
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
#define OMGE_GPS     7.2921151467e-5
#define OMGE_BDS     7.2921150e-5
#define BDS_TO_GPS_S 14.0
#define WGS84_A      6378137.0
#define WGS84_F      (1.0 / 298.257223563)
#define WGS84_E2     (WGS84_F * (2.0 - WGS84_F))

#define PR_MIN_M     1.5e7
#define PR_MAX_M     4.6e7   /* Covers MEO (20-29 Mm) and BeiDou IGSO/GEO (35-42 Mm) */
#define SQRTA_MIN    4000.0
#define SQRTA_MAX    7000.0  /* Covers GPS/GAL/BDS MEO and BDS IGSO/GEO (~6493 m^0.5) */

#define EL_MASK_RAD  (10.0 * D2R)
#define SIGMA_CODE   0.35    /* Base L1/E1/B1I pseudorange std dev (m) */
#define SIGMA_PHASE  0.004   /* Base L1/E1/B1I carrier phase std dev (m) */
#define MAX_BASE_M   100000.0 /* Sanity cap: 100 km max local mesh baseline */

#define CNR_REF_DBHZ        40.0    /* SIGMA-epsilon C/N0 anchor (outdoors >= 40 dB-Hz -> 1.0x) */
#define CNR_DEFICIT_MAX_C   26.0    /* Max code C/N0 deficit (20x sigma / 400x variance) */
#define CNR_DEFICIT_MAX_P   20.0    /* Max phase C/N0 deficit (10x sigma / 100x variance) */
#define PIVOT_STICKY_MIN_CNR 26.0   /* Minimum eff_cnr (dB-Hz) for sticky pivot retention */
#define PIVOT_HYST_MARGIN   4.0     /* Challenger score margin required to unseat sticky pivot */
#define LOCK_MS_MAX         600000u /* Cap normalized MSM4/MSM7 lock duration at 10 min */
#define IRLS_K0             2.5     /* Huber / IGG-III inlier standardized residual threshold */
#define IRLS_K1             8.0     /* IGG-III gross-outlier cutoff */
#define IRLS_W_MIN_HUBER    1e-3    /* Minimum convex Huber weight (strictly positive -> SPD) */
#define IRLS_W_MIN_IGG      1e-4    /* Minimum IGG-III weight (strictly positive -> SPD) */

/* ---- Unified Satellite Indexing ---- */

int rtk_sat_index(uint8_t sys, uint8_t prn)
{
	if (sys == RTK_SYS_GPS && prn >= 1 && prn <= RTK_MAX_GPS_PRN)
		return RTK_SAT_OFF_GPS + (int)(prn - 1);
	if (sys == RTK_SYS_GAL && prn >= 1 && prn <= RTK_MAX_GAL_PRN)
		return RTK_SAT_OFF_GAL + (int)(prn - 1);
	if (sys == RTK_SYS_BDS && prn >= 1 && prn <= RTK_MAX_BDS_PRN)
		return RTK_SAT_OFF_BDS + (int)(prn - 1);
	return -1;
}

/* ---- CRC-24Q (RTCM3 standard polynomial 0x1864CFB) ---- */

uint32_t rtk_crc24q(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0;

	for (size_t i = 0; i < len; i++) {
		crc ^= (uint32_t)buf[i] << 16;
		for (int b = 0; b < 8; b++) {
			crc <<= 1;
			if (crc & 0x1000000u)
				crc ^= 0x1864cfbu;
		}
	}
	return crc & 0xffffffu;
}

/* ---- Bounds-checked RTCM3 Bit Reader ---- */

struct rtcm_bits {
	const uint8_t *buf;
	size_t bit_len;
	size_t pos;
	int err;
};

static void bits_init(struct rtcm_bits *b, const uint8_t *buf, size_t byte_len)
{
	b->buf = buf;
	b->bit_len = byte_len * 8u;
	b->pos = 0;
	b->err = 0;
}

static uint32_t getbitu(struct rtcm_bits *b, int n)
{
	if (n <= 0 || n > 32 || b->err || b->pos + (size_t)n > b->bit_len) {
		b->err = 1;
		return 0;
	}
	uint32_t v = 0;

	for (int i = 0; i < n; i++) {
		size_t p = b->pos++;
		uint8_t bit = (b->buf[p >> 3] >> (7u - (p & 7u))) & 1u;

		v = (v << 1) | bit;
	}
	return v;
}

static int32_t getbits(struct rtcm_bits *b, int n)
{
	if (n <= 0 || n > 32) {
		b->err = 1;
		return 0;
	}
	uint32_t u = getbitu(b, n);

	if (b->err)
		return 0;
	if (n < 32 && (u & (1u << (n - 1))))
		u |= (~0u << n);
	return (int32_t)u;
}

static uint64_t getbitu64(struct rtcm_bits *b, int n)
{
	if (n <= 0 || n > 64 || b->err || b->pos + (size_t)n > b->bit_len) {
		b->err = 1;
		return 0;
	}
	uint64_t v = 0;

	for (int i = 0; i < n; i++) {
		size_t p = b->pos++;
		uint8_t bit = (b->buf[p >> 3] >> (7u - (p & 7u))) & 1u;

		v = (v << 1) | bit;
	}
	return v;
}

static int64_t getbits38(struct rtcm_bits *b)
{
	int32_t hi = getbits(b, 32);
	uint32_t lo = getbitu(b, 6);

	if (b->err)
		return 0;
	return ((int64_t)hi * 64ll) + (int64_t)lo;
}

/* ---- Geodetic Helpers ---- */

void rtk_lla_to_ecef(double lat_deg, double lon_deg, double alt_ellip, double ecef[3])
{
	double lat = lat_deg * D2R;
	double lon = lon_deg * D2R;
	double slat = sin(lat), clat = cos(lat);
	double slon = sin(lon), clon = cos(lon);
	double N = WGS84_A / sqrt(1.0 - WGS84_E2 * slat * slat);

	ecef[0] = (N + alt_ellip) * clat * clon;
	ecef[1] = (N + alt_ellip) * clat * slon;
	ecef[2] = (N * (1.0 - WGS84_E2) + alt_ellip) * slat;
}

void rtk_ecef_to_lla(const double ecef[3], double *lat_deg, double *lon_deg, double *alt_ellip)
{
	double x = ecef[0], y = ecef[1], z = ecef[2];
	double p = sqrt(x * x + y * y);
	double lon = atan2(y, x);
	double lat = atan2(z, p * (1.0 - WGS84_E2));
	double N = WGS84_A;

	for (int it = 0; it < 8; it++) {
		double slat = sin(lat);

		N = WGS84_A / sqrt(1.0 - WGS84_E2 * slat * slat);
		double lat_next = atan2(z + WGS84_E2 * N * slat, p);

		if (fabs(lat_next - lat) < 1e-12) {
			lat = lat_next;
			break;
		}
		lat = lat_next;
	}
	double slat = sin(lat), clat = cos(lat);

	N = WGS84_A / sqrt(1.0 - WGS84_E2 * slat * slat);
	double alt = (fabs(clat) > 1e-6) ? (p / clat - N) : (fabs(z) / fmax(fabs(slat), 1e-6) - N * (1.0 - WGS84_E2));

	if (lat_deg)
		*lat_deg = lat * R2D;
	if (lon_deg)
		*lon_deg = lon * R2D;
	if (alt_ellip)
		*alt_ellip = alt;
}

void rtk_ecef_to_enu(const double ref_ecef[3], const double d_ecef[3], double enu[3])
{
	double lat_deg = 0.0, lon_deg = 0.0, alt = 0.0;

	rtk_ecef_to_lla(ref_ecef, &lat_deg, &lon_deg, &alt);
	double lat = lat_deg * D2R, lon = lon_deg * D2R;
	double slat = sin(lat), clat = cos(lat);
	double slon = sin(lon), clon = cos(lon);
	double dx = d_ecef[0], dy = d_ecef[1], dz = d_ecef[2];

	enu[0] = -slon * dx + clon * dy;
	enu[1] = -slat * clon * dx - slat * slon * dy + clat * dz;
	enu[2] =  clat * clon * dx + clat * slon * dy + slat * dz;
}

double rtk_sat_azel(const double rcv_ecef[3], const double sat_ecef[3],
		    double *az_rad, double *el_rad)
{
	double d[3] = {
		sat_ecef[0] - rcv_ecef[0],
		sat_ecef[1] - rcv_ecef[1],
		sat_ecef[2] - rcv_ecef[2]
	};
	double r = sqrt(d[0] * d[0] + d[1] * d[1] + d[2] * d[2]);

	if (r < 1.0) {
		if (az_rad)
			*az_rad = 0.0;
		if (el_rad)
			*el_rad = 0.0;
		return 0.0;
	}
	double enu[3];

	rtk_ecef_to_enu(rcv_ecef, d, enu);
	double h = sqrt(enu[0] * enu[0] + enu[1] * enu[1]);
	double el = atan2(enu[2], h);
	double az = atan2(enu[0], enu[1]);

	if (az < 0.0)
		az += 2.0 * PI;
	if (az_rad)
		*az_rad = az;
	if (el_rad)
		*el_rad = el;
	return el;
}

static double wrap_gps_dt(double dt)
{
	if (dt > 302400.0)
		dt -= 604800.0;
	else if (dt < -302400.0)
		dt += 604800.0;
	return dt;
}

static double wrap_tow_week(double tow)
{
	if (tow >= 604800.0)
		tow -= 604800.0;
	else if (tow < 0.0)
		tow += 604800.0;
	return tow;
}

static double geodist(const double sat_ecef[3], const double rcv_ecef[3], double los[3])
{
	double dx = sat_ecef[0] - rcv_ecef[0];
	double dy = sat_ecef[1] - rcv_ecef[1];
	double dz = sat_ecef[2] - rcv_ecef[2];
	double r = sqrt(dx * dx + dy * dy + dz * dz);

	if (r < 1e5 || !isfinite(r))
		return -1.0;
	if (los) {
		los[0] = dx / r;
		los[1] = dy / r;
		los[2] = dz / r;
	}
	/* Sagnac Earth-rotation range correction */
	return r + OMGE_GPS * (sat_ecef[0] * rcv_ecef[1] - sat_ecef[1] * rcv_ecef[0]) / CLIGHT;
}

/* ---- Multi-GNSS Broadcast Ephemeris -> SV ECEF & Clock (GPS / Galileo / BeiDou) ---- */

int rtk_eph_pos(const struct rtk_eph *e, double tow_gps_rx, double pr_m,
		double sat_ecef[3], double *dts_out)
{
	if (!e || !e->valid || e->svh != 0 || e->sys >= RTK_NSYS)
		return -1;
	if (e->sqrt_a < SQRTA_MIN || e->sqrt_a > SQRTA_MAX || e->e < 0.0 || e->e >= 0.05)
		return -1;
	if (!isfinite(pr_m) || pr_m < PR_MIN_M || pr_m > PR_MAX_M)
		return -1;

	const double mu = (e->sys == RTK_SYS_GPS) ? MU_GPS :
			  ((e->sys == RTK_SYS_GAL) ? MU_GAL : MU_BDS);
	const double omge = (e->sys == RTK_SYS_BDS) ? OMGE_BDS : OMGE_GPS;

	/* Convert unified GPST receive time into constellation time (BDT = GPST - 14.0 s) */
	double t_tx = tow_gps_rx - pr_m / CLIGHT;

	if (e->sys == RTK_SYS_BDS)
		t_tx -= BDS_TO_GPS_S;
	t_tx = wrap_tow_week(t_tx);

	double dt_clk = wrap_gps_dt(t_tx - e->toc);

	if (fabs(dt_clk) > 14400.0)
		return -1;
	double dts = e->af0 + e->af1 * dt_clk + e->af2 * dt_clk * dt_clk;
	double t = wrap_tow_week(t_tx - dts);
	double tk = wrap_gps_dt(t - e->toe);

	if (fabs(tk) > 14400.0)
		return -1;

	double A = e->sqrt_a * e->sqrt_a;
	double n0 = sqrt(mu / (A * A * A));
	double n = n0 + e->deln;
	double M = e->m0 + n * tk;
	double E = M;

	for (int it = 0; it < 15; it++) {
		double f = E - e->e * sin(E) - M;
		double fp = 1.0 - e->e * cos(E);

		if (fabs(fp) < 1e-12)
			return -1;
		double dE = f / fp;

		E -= dE;
		if (fabs(dE) < 1e-13)
			break;
	}
	double sinE = sin(E), cosE = cos(E);
	double nu = atan2(sqrt(1.0 - e->e * e->e) * sinE, cosE - e->e);
	double phi = nu + e->omg;
	double sin2p = sin(2.0 * phi), cos2p = cos(2.0 * phi);

	double du = e->cus * sin2p + e->cuc * cos2p;
	double dr = e->crs * sin2p + e->crc * cos2p;
	double di = e->cis * sin2p + e->cic * cos2p;

	double u = phi + du;
	double r = A * (1.0 - e->e * cosE) + dr;
	double inc = e->i0 + di + e->idot * tk;

	double xp = r * cos(u);
	double yp = r * sin(u);
	double cosI = cos(inc), sinI = sin(inc);

	if (e->sys == RTK_SYS_BDS && (e->prn <= 5 || e->prn >= 59 || fabs(e->i0) < 15.0 * D2R)) {
		/* BDS-SIS-ICD GEO rotation: Rz(OMGE_BDS * tk) * Rx(-5 deg) * [xg, yg, zg]^T */
		double omk = e->omg0 + e->omgd * tk - omge * e->toe;
		double cosO = cos(omk), sinO = sin(omk);
		double xg = xp * cosO - yp * cosI * sinO;
		double yg = xp * sinO + yp * cosI * cosO;
		double zg = yp * sinI;
		double sin5 = sin(-5.0 * D2R), cos5 = cos(-5.0 * D2R);
		double sino = sin(omge * tk), coso = cos(omge * tk);
		double y1 = yg * cos5 + zg * sin5;
		double z1 = -yg * sin5 + zg * cos5;

		sat_ecef[0] =  xg * coso + y1 * sino;
		sat_ecef[1] = -xg * sino + y1 * coso;
		sat_ecef[2] =  z1;
	} else {
		double omk = e->omg0 + (e->omgd - omge) * tk - omge * e->toe;
		double cosO = cos(omk), sinO = sin(omk);

		sat_ecef[0] = xp * cosO - yp * cosI * sinO;
		sat_ecef[1] = xp * sinO + yp * cosI * cosO;
		sat_ecef[2] = yp * sinI;
	}

	double rel = -2.0 * sqrt(mu * A) * e->e * sinE / (CLIGHT * CLIGHT);

	if (dts_out)
		*dts_out = dts + rel;

	if (!isfinite(sat_ecef[0]) || !isfinite(sat_ecef[1]) || !isfinite(sat_ecef[2]))
		return -1;
	return 0;
}

/* ---- RTCM3 Message Decoders (1005/1006, 1019, 1042, 1045/1046, MSM4/MSM7) ---- */

static int decode_rtcm_1005_1006(struct rtk_solver *s, struct rtcm_bits *b,
				 int mtype, int is_base, uint64_t now_ms)
{
	/* Only apply ARP from the Base stream (rover shouldn't overwrite base ARP) */
	if (!is_base)
		return mtype;

	uint32_t stn_id = getbitu(b, 12);
	(void)getbitu(b, 6); /* ITRF year */
	(void)getbitu(b, 4); /* GPS/GLO/GAL/Ref indicators */
	int64_t ix = getbits38(b);
	(void)getbitu(b, 2); /* osc + reserved */
	int64_t iy = getbits38(b);
	(void)getbitu(b, 2); /* quarter cycle */
	int64_t iz = getbits38(b);
	if (mtype == 1006)
		(void)getbitu(b, 16); /* DF028 antenna height above monument; DF025..DF027 are already ARP */
	if (b->err)
		return -1;

	double ecef[3] = { (double)ix * 0.0001, (double)iy * 0.0001, (double)iz * 0.0001 };
	double r = sqrt(ecef[0] * ecef[0] + ecef[1] * ecef[1] + ecef[2] * ecef[2]);

	if (!isfinite(r) || r < 6.25e6 || r > 6.50e6)
		return -1;

	/* If base ARP moved significantly (> 1 m), reset ambiguity filter */
	if (s->have_arp) {
		double dx = ecef[0] - s->base_ecef[0];
		double dy = ecef[1] - s->base_ecef[1];
		double dz = ecef[2] - s->base_ecef[2];

		if (dx * dx + dy * dy + dz * dz > 1.0)
			rtk_solver_reset_filter(s);
	}

	s->have_arp = 1;
	s->arp_stn_id = (uint16_t)stn_id;
	memcpy(s->base_ecef, ecef, sizeof(ecef));
	rtk_ecef_to_lla(ecef, &s->base_lat, &s->base_lon, &s->base_alt_ellip);
	s->arp_rx_ms = now_ms;

	s->sol.have_base_arp = 1;
	memcpy(s->sol.base_ecef, ecef, sizeof(ecef));
	s->sol.base_lat = s->base_lat;
	s->sol.base_lon = s->base_lon;
	s->sol.base_alt_ellip = s->base_alt_ellip;
	return mtype;
}

static int decode_rtcm_1019(struct rtk_solver *s, struct rtcm_bits *b, uint64_t now_ms)
{
	uint32_t prn = getbitu(b, 6);
	uint32_t week = getbitu(b, 10);
	(void)getbitu(b, 4); /* URA */
	(void)getbitu(b, 2); /* L2 code */
	int32_t idot = getbits(b, 14);
	uint32_t iode = getbitu(b, 8);
	uint32_t toc = getbitu(b, 16);
	int32_t af2 = getbits(b, 8);
	int32_t af1 = getbits(b, 16);
	int32_t af0 = getbits(b, 22);
	uint32_t iodc = getbitu(b, 10);
	int32_t crs = getbits(b, 16);
	int32_t deln = getbits(b, 16);
	int32_t m0 = getbits(b, 32);
	int32_t cuc = getbits(b, 16);
	uint32_t ecc = getbitu(b, 32);
	int32_t cus = getbits(b, 16);
	uint32_t sqrta = getbitu(b, 32);
	uint32_t toe = getbitu(b, 16);
	int32_t cic = getbits(b, 16);
	int32_t omg0 = getbits(b, 32);
	int32_t cis = getbits(b, 16);
	int32_t i0 = getbits(b, 32);
	int32_t crc = getbits(b, 16);
	int32_t omg = getbits(b, 32);
	int32_t omgd = getbits(b, 24);
	int32_t tgd = getbits(b, 8);
	uint32_t svh = getbitu(b, 6);
	(void)getbitu(b, 2); /* L2 P + fit interval */

	int si = rtk_sat_index(RTK_SYS_GPS, (uint8_t)prn);

	if (b->err || si < 0)
		return -1;

	struct rtk_eph *e = &s->eph[si];

	e->sys = RTK_SYS_GPS;
	e->prn = (uint8_t)prn;
	e->week = (uint16_t)week;
	e->svh = (uint8_t)svh;
	e->iode = (uint16_t)iode;
	e->iodc = (uint16_t)iodc;
	e->toc = (double)toc * 16.0;
	e->toe = (double)toe * 16.0;
	e->af2 = (double)af2 * ldexp(1.0, -55);
	e->af1 = (double)af1 * ldexp(1.0, -43);
	e->af0 = (double)af0 * ldexp(1.0, -31);
	e->crs = (double)crs * ldexp(1.0, -5);
	e->deln = (double)deln * ldexp(1.0, -43) * PI;
	e->m0 = (double)m0 * ldexp(1.0, -31) * PI;
	e->cuc = (double)cuc * ldexp(1.0, -29);
	e->e = (double)ecc * ldexp(1.0, -33);
	e->cus = (double)cus * ldexp(1.0, -29);
	e->sqrt_a = (double)sqrta * ldexp(1.0, -19);
	e->cic = (double)cic * ldexp(1.0, -29);
	e->omg0 = (double)omg0 * ldexp(1.0, -31) * PI;
	e->cis = (double)cis * ldexp(1.0, -29);
	e->i0 = (double)i0 * ldexp(1.0, -31) * PI;
	e->crc = (double)crc * ldexp(1.0, -5);
	e->omg = (double)omg * ldexp(1.0, -31) * PI;
	e->omgd = (double)omgd * ldexp(1.0, -43) * PI;
	e->idot = (double)idot * ldexp(1.0, -43) * PI;
	e->tgd = (double)tgd * ldexp(1.0, -31);
	e->rx_ms = now_ms;
	e->valid = (e->svh == 0 && e->sqrt_a >= SQRTA_MIN && e->sqrt_a <= SQRTA_MAX && e->e < 0.05) ? 1 : 0;
	s->eph_count++;
	return 1019;
}

static int decode_rtcm_1045_1046(struct rtk_solver *s, struct rtcm_bits *b,
				 int mtype, uint64_t now_ms)
{
	uint32_t prn = getbitu(b, 6);
	uint32_t week = getbitu(b, 12);
	uint32_t iodnav = getbitu(b, 10);
	(void)getbitu(b, 8); /* SISA */
	int32_t idot = getbits(b, 14);
	uint32_t toc = getbitu(b, 14);
	int32_t af2 = getbits(b, 6);
	int32_t af1 = getbits(b, 21);
	int32_t af0 = getbits(b, 31);
	int32_t crs = getbits(b, 16);
	int32_t deln = getbits(b, 16);
	int32_t m0 = getbits(b, 32);
	int32_t cuc = getbits(b, 16);
	uint32_t ecc = getbitu(b, 32);
	int32_t cus = getbits(b, 16);
	uint32_t sqrta = getbitu(b, 32);
	uint32_t toe = getbitu(b, 14);
	int32_t cic = getbits(b, 16);
	int32_t omg0 = getbits(b, 32);
	int32_t cis = getbits(b, 16);
	int32_t i0 = getbits(b, 32);
	int32_t crc = getbits(b, 16);
	int32_t omg = getbits(b, 32);
	int32_t omgd = getbits(b, 24);
	int32_t bgd_e5a = getbits(b, 10);
	int32_t bgd_use = bgd_e5a;
	uint32_t svh = 0;

	if (mtype == 1046) {
		int32_t bgd_e5b = getbits(b, 10);
		(void)getbitu(b, 2); /* E5b HS */
		(void)getbitu(b, 1); /* E5b DVS */
		uint32_t e1b_hs = getbitu(b, 2);
		uint32_t e1b_dvs = getbitu(b, 1);
		(void)getbitu(b, 2); /* reserved */

		bgd_use = bgd_e5b;
		svh = (e1b_hs << 1) | e1b_dvs;
	} else {
		uint32_t e5a_hs = getbitu(b, 2);
		uint32_t e5a_dvs = getbitu(b, 1);
		(void)getbitu(b, 7); /* reserved */

		svh = (e5a_hs << 1) | e5a_dvs;
	}

	int si = rtk_sat_index(RTK_SYS_GAL, (uint8_t)prn);

	if (b->err || si < 0)
		return -1;

	struct rtk_eph *e = &s->eph[si];

	/* Galileo 1045 (F/NAV) only carries E5a health/clock; never overwrite a fresh
	 * authoritative 1046 (I/NAV, E1-B health/clock), whether healthy or unhealthy. */
	if (mtype == 1045 && e->sys == RTK_SYS_GAL && e->is_inav &&
	    e->rx_ms > 0 && now_ms <= e->rx_ms + 14400000ULL)
		return 1045;

	e->sys = RTK_SYS_GAL;
	e->prn = (uint8_t)prn;
	e->is_inav = (mtype == 1046) ? 1u : 0u;
	e->week = (uint16_t)week;
	e->svh = (uint8_t)svh;
	e->iode = (uint16_t)iodnav;
	e->iodc = (uint16_t)iodnav;
	e->toc = (double)toc * 60.0;
	e->toe = (double)toe * 60.0;
	e->af2 = (double)af2 * ldexp(1.0, -59);
	e->af1 = (double)af1 * ldexp(1.0, -46);
	e->af0 = (double)af0 * ldexp(1.0, -34);
	e->crs = (double)crs * ldexp(1.0, -5);
	e->deln = (double)deln * ldexp(1.0, -43) * PI;
	e->m0 = (double)m0 * ldexp(1.0, -31) * PI;
	e->cuc = (double)cuc * ldexp(1.0, -29);
	e->e = (double)ecc * ldexp(1.0, -33);
	e->cus = (double)cus * ldexp(1.0, -29);
	e->sqrt_a = (double)sqrta * ldexp(1.0, -19);
	e->cic = (double)cic * ldexp(1.0, -29);
	e->omg0 = (double)omg0 * ldexp(1.0, -31) * PI;
	e->cis = (double)cis * ldexp(1.0, -29);
	e->i0 = (double)i0 * ldexp(1.0, -31) * PI;
	e->crc = (double)crc * ldexp(1.0, -5);
	e->omg = (double)omg * ldexp(1.0, -31) * PI;
	e->omgd = (double)omgd * ldexp(1.0, -43) * PI;
	e->idot = (double)idot * ldexp(1.0, -43) * PI;
	e->tgd = (double)bgd_use * ldexp(1.0, -32);
	e->rx_ms = now_ms;
	e->valid = (e->svh == 0 && e->sqrt_a >= SQRTA_MIN && e->sqrt_a <= SQRTA_MAX && e->e < 0.05) ? 1 : 0;
	s->eph_count++;
	return mtype;
}

static int decode_rtcm_1042(struct rtk_solver *s, struct rtcm_bits *b, uint64_t now_ms)
{
	uint32_t prn = getbitu(b, 6);
	uint32_t week = getbitu(b, 13);
	(void)getbitu(b, 4); /* URAI */
	int32_t idot = getbits(b, 14);
	uint32_t aode = getbitu(b, 5);
	uint32_t toc = getbitu(b, 17);
	int32_t af2 = getbits(b, 11);
	int32_t af1 = getbits(b, 22);
	int32_t af0 = getbits(b, 24);
	uint32_t aodc = getbitu(b, 5);
	int32_t crs = getbits(b, 18);
	int32_t deln = getbits(b, 16);
	int32_t m0 = getbits(b, 32);
	int32_t cuc = getbits(b, 18);
	uint32_t ecc = getbitu(b, 32);
	int32_t cus = getbits(b, 18);
	uint32_t sqrta = getbitu(b, 32);
	uint32_t toe = getbitu(b, 17);
	int32_t cic = getbits(b, 18);
	int32_t omg0 = getbits(b, 32);
	int32_t cis = getbits(b, 18);
	int32_t i0 = getbits(b, 32);
	int32_t crc = getbits(b, 18);
	int32_t omg = getbits(b, 32);
	int32_t omgd = getbits(b, 24);
	int32_t tgd1 = getbits(b, 10);
	(void)getbits(b, 10); /* TGD2 */
	uint32_t svh = getbitu(b, 1); /* SatH1: 0 = healthy */

	int si = rtk_sat_index(RTK_SYS_BDS, (uint8_t)prn);

	if (b->err || si < 0)
		return -1;

	struct rtk_eph *e = &s->eph[si];

	e->sys = RTK_SYS_BDS;
	e->prn = (uint8_t)prn;
	e->week = (uint16_t)week;
	e->svh = (uint8_t)svh;
	e->iode = (uint16_t)aode;
	e->iodc = (uint16_t)aodc;
	e->toc = (double)toc * 8.0;
	e->toe = (double)toe * 8.0;
	e->af2 = (double)af2 * ldexp(1.0, -66);
	e->af1 = (double)af1 * ldexp(1.0, -50);
	e->af0 = (double)af0 * ldexp(1.0, -33);
	e->crs = (double)crs * ldexp(1.0, -6);
	e->deln = (double)deln * ldexp(1.0, -43) * PI;
	e->m0 = (double)m0 * ldexp(1.0, -31) * PI;
	e->cuc = (double)cuc * ldexp(1.0, -31);
	e->e = (double)ecc * ldexp(1.0, -33);
	e->cus = (double)cus * ldexp(1.0, -31);
	e->sqrt_a = (double)sqrta * ldexp(1.0, -19);
	e->cic = (double)cic * ldexp(1.0, -31);
	e->omg0 = (double)omg0 * ldexp(1.0, -31) * PI;
	e->cis = (double)cis * ldexp(1.0, -31);
	e->i0 = (double)i0 * ldexp(1.0, -31) * PI;
	e->crc = (double)crc * ldexp(1.0, -6);
	e->omg = (double)omg * ldexp(1.0, -31) * PI;
	e->omgd = (double)omgd * ldexp(1.0, -43) * PI;
	e->idot = (double)idot * ldexp(1.0, -43) * PI;
	e->tgd = (double)tgd1 * 1e-10;
	e->rx_ms = now_ms;
	e->valid = (e->svh == 0 && e->sqrt_a >= SQRTA_MIN && e->sqrt_a <= SQRTA_MAX && e->e < 0.05) ? 1 : 0;
	s->eph_count++;
	return 1042;
}

static int msm_sig_prio(uint8_t sys, uint8_t sig_id)
{
	if (sys == RTK_SYS_GPS) {
		/* L1: 2=L1 C/A (preferred), 3=L1 P, 4=L1 Z-track */
		if (sig_id == 2)
			return 3;
		if (sig_id == 3 || sig_id == 4)
			return 1;
		return 0;
	}
	if (sys == RTK_SYS_GAL) {
		/* E1: 2=E1 C (AG3352Q), 5=E1 B+C, 4=E1 B, 3=E1 A, 6=E1 A+B+C */
		if (sig_id == 2)
			return 4;
		if (sig_id == 5)
			return 3;
		if (sig_id == 4)
			return 2;
		if (sig_id == 3 || sig_id == 6)
			return 1;
		return 0;
	}
	if (sys == RTK_SYS_BDS) {
		/* B1I: 2=B1I (AG3352Q), 3=B1I Q, 4=B1I I+Q */
		if (sig_id == 2)
			return 3;
		if (sig_id == 3 || sig_id == 4)
			return 1;
		return 0;
	}
	return 0;
}

static double sys_lambda_m(uint8_t sys)
{
	if (sys == RTK_SYS_BDS)
		return LAMBDA_B1I;
	if (sys == RTK_SYS_GAL)
		return LAMBDA_E1;
	return LAMBDA_L1;
}

/* Convert RTCM3 DF402 (MSM4 4-bit) or DF407 (MSM7 10-bit) lock time indicator to ms */
static uint32_t msm_lock_ms(uint16_t ind, int is_msm7)
{
	if (!is_msm7) {
		if (ind == 0u)
			return 0u;
		if (ind > 15u)
			ind = 15u;
		uint32_t ms = 32u << (uint32_t)(ind - 1u);

		return (ms > LOCK_MS_MAX) ? LOCK_MS_MAX : ms;
	}
	if (ind < 64u)
		return (uint32_t)ind;
	uint32_t k = (uint32_t)(ind - 32u) / 32u;

	if (k >= 14u)
		return LOCK_MS_MAX;
	uint32_t ms = ((uint32_t)ind - 32u * k) << k;

	return (ms > LOCK_MS_MAX) ? LOCK_MS_MAX : ms;
}

static int decode_rtcm_msm(struct rtk_solver *s, struct rtcm_bits *b,
			   int mtype, uint8_t sys, int is_base, uint64_t now_ms)
{
	int is_msm7 = ((mtype % 10) == 7);
	uint32_t stn_id = getbitu(b, 12);
	uint32_t tow_ms = getbitu(b, 30);
	int mmb = (int)getbitu(b, 1);  /* DF393 multiple message bit (1 = more MSM frames follow) */
	(void)getbitu(b, 3);  /* IODS */
	(void)getbitu(b, 7);  /* reserved */
	(void)getbitu(b, 2);  /* clock steering */
	(void)getbitu(b, 2);  /* external clock */
	(void)getbitu(b, 1);  /* smoothing indicator */
	(void)getbitu(b, 3);  /* smoothing interval */
	uint64_t sat_mask = getbitu64(b, 64);
	uint32_t sig_mask = getbitu(b, 32);

	if (b->err || tow_ms >= 604800000u)
		return -1;

	/* Convert epoch time to unified GPST (BDT lags GPST by exactly 14.0 s) */
	double tow_s = (double)tow_ms * 1e-3;

	if (sys == RTK_SYS_BDS)
		tow_s = wrap_tow_week(tow_s + BDS_TO_GPS_S);

	struct rtk_epoch_obs *dst = is_base ? &s->base_obs : &s->rover_obs;
	int same_epoch = (dst->valid && dst->stn_id == (uint16_t)stn_id &&
			  fabs(wrap_gps_dt(dst->tow_s - tow_s)) < 1e-4);

	uint8_t sats[64];
	uint8_t sigs[32];
	int nsat = 0, nsig = 0;

	for (int i = 0; i < 64; i++) {
		if (sat_mask & (1ull << (63 - i)))
			sats[nsat++] = (uint8_t)(i + 1);
	}
	for (int j = 0; j < 32; j++) {
		if (sig_mask & (1u << (31 - j)))
			sigs[nsig++] = (uint8_t)(j + 1);
	}
	if (nsat == 0 || nsig == 0) {
		/* Empty constellation MSM with MMB=0 still terminates an active epoch */
		if (same_epoch && mmb == 0) {
			dst->mmb = 0;
			dst->rx_ms = now_ms;
			return mtype;
		}
		return 0;
	}
	if (nsat * nsig > 64)
		return -1;

	uint8_t cell_mask[64];
	int ncell = 0;

	for (int i = 0; i < nsat * nsig; i++) {
		uint32_t cm = getbitu(b, 1);

		cell_mask[i] = (uint8_t)cm;
		if (cm)
			ncell++;
	}
	if (b->err || ncell <= 0 || ncell > 64)
		return -1;

	/* Satellite data */
	uint8_t r_int[64];
	uint16_t r_mod[64];

	for (int i = 0; i < nsat; i++)
		r_int[i] = (uint8_t)getbitu(b, 8);
	if (is_msm7) {
		for (int i = 0; i < nsat; i++)
			(void)getbitu(b, 4); /* extended sat info */
	}
	for (int i = 0; i < nsat; i++)
		r_mod[i] = (uint16_t)getbitu(b, 10);
	if (is_msm7) {
		for (int i = 0; i < nsat; i++)
			(void)getbits(b, 14); /* rough phase range rate */
	}
	if (b->err)
		return -1;

	/* Signal data */
	int32_t fine_pr[64];
	int32_t fine_cp[64];
	uint16_t lock_ind[64];
	uint8_t half_cyc[64];
	float cnr[64];

	if (is_msm7) {
		for (int c = 0; c < ncell; c++)
			fine_pr[c] = getbits(b, 20);
		for (int c = 0; c < ncell; c++)
			fine_cp[c] = getbits(b, 24);
		for (int c = 0; c < ncell; c++)
			lock_ind[c] = (uint16_t)getbitu(b, 10);
		for (int c = 0; c < ncell; c++)
			half_cyc[c] = (uint8_t)getbitu(b, 1);
		for (int c = 0; c < ncell; c++)
			cnr[c] = (float)getbitu(b, 10) * 0.0625f;
		for (int c = 0; c < ncell; c++)
			(void)getbits(b, 15); /* fine phase range rate */
	} else {
		for (int c = 0; c < ncell; c++)
			fine_pr[c] = getbits(b, 15);
		for (int c = 0; c < ncell; c++)
			fine_cp[c] = getbits(b, 22);
		for (int c = 0; c < ncell; c++)
			lock_ind[c] = (uint16_t)getbitu(b, 4);
		for (int c = 0; c < ncell; c++)
			half_cyc[c] = (uint8_t)getbitu(b, 1);
		for (int c = 0; c < ncell; c++)
			cnr[c] = (float)getbitu(b, 6);
	}
	if (b->err)
		return -1;

	if (!same_epoch) {
		memset(dst, 0, sizeof(*dst));
		dst->valid = 1;
		dst->stn_id = (uint16_t)stn_id;
		dst->tow_s = tow_s;
	}
	dst->mmb = mmb;
	dst->rx_ms = now_ms;

	int cidx = 0;
	const int32_t pr_inval = is_msm7 ? -524288 : -16384;
	const int32_t cp_inval = is_msm7 ? -8388608 : -2097152;
	const double pr_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -29) : ldexp(1.0, -24));
	const double cp_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -31) : ldexp(1.0, -29));
	const double lambda_m = sys_lambda_m(sys);

	for (int i = 0; i < nsat; i++) {
		double rough_m = (r_int[i] == 255u)
				 ? 0.0
				 : ((double)r_int[i] + (double)r_mod[i] * ldexp(1.0, -10)) * RANGE_MS;

		for (int j = 0; j < nsig; j++) {
			if (!cell_mask[i * nsig + j])
				continue;
			int c = cidx++;
			uint8_t prn = sats[i];
			uint8_t sig_id = sigs[j];
			int sat_idx = rtk_sat_index(sys, prn);
			int prio = msm_sig_prio(sys, sig_id);

			if (sat_idx < 0 || prio <= 0)
				continue;
			if (r_int[i] == 255u)
				continue;

			int slot = -1;

			for (int k = 0; k < dst->count; k++) {
				if (dst->obs[k].sat_idx == (uint8_t)sat_idx) {
					slot = k;
					break;
				}
			}
			if (slot >= 0 && msm_sig_prio(sys, dst->obs[slot].sig_id) >= prio)
				continue;
			if (slot < 0) {
				if (dst->count >= RTK_MAX_EPOCH_OBS)
					continue;
				slot = dst->count++;
			}

			struct rtk_sv_obs *o = &dst->obs[slot];

			memset(o, 0, sizeof(*o));
			o->sys = sys;
			o->prn = prn;
			o->sat_idx = (uint8_t)sat_idx;
			o->sig_id = sig_id;
			o->lock_ind = lock_ind[c];
			o->lock_ms = msm_lock_ms(lock_ind[c], is_msm7);
			o->half_cyc = half_cyc[c];
			o->cnr_dbhz = cnr[c];
			o->lambda_m = lambda_m;
			if (fine_pr[c] != pr_inval) {
				double pr = rough_m + (double)fine_pr[c] * pr_scale;

				if (isfinite(pr) && pr > PR_MIN_M && pr < PR_MAX_M) {
					o->has_pr = 1;
					o->pr_m = pr;
				}
			}
			if (fine_cp[c] != cp_inval) {
				double cp_m = rough_m + (double)fine_cp[c] * cp_scale;

				if (isfinite(cp_m) && cp_m > PR_MIN_M && cp_m < PR_MAX_M) {
					o->has_cp = 1;
					o->cp_cyc = cp_m / lambda_m;
				}
			}
		}
	}

	if (dst->count == 0)
		return mtype;

	if (!same_epoch) {
		if (is_base)
			s->base_msm_epochs++;
		else
			s->rover_msm_epochs++;
	}
	return mtype;
}

/* ---- Linear Algebra Primitives (Small Dense SPD Cholesky & Linear Solvers) ---- */

static int cholesky_decomp(double *L, const double *A, int n)
{
	memset(L, 0, (size_t)(n * n) * sizeof(double));
	for (int i = 0; i < n; i++) {
		for (int j = 0; j <= i; j++) {
			double sum = A[i * n + j];

			for (int k = 0; k < j; k++)
				sum -= L[i * n + k] * L[j * n + k];
			if (i == j) {
				if (!isfinite(sum) || sum <= 1e-12)
					return -1;
				L[i * n + j] = sqrt(sum);
			} else {
				L[i * n + j] = sum / L[j * n + j];
				if (!isfinite(L[i * n + j]))
					return -1;
			}
		}
	}
	return 0;
}

static void cholesky_solve_vec(const double *L, int n, const double *b, double *x)
{
	for (int i = 0; i < n; i++) {
		double sum = b[i];

		for (int k = 0; k < i; k++)
			sum -= L[i * n + k] * x[k];
		x[i] = sum / L[i * n + i];
	}
	for (int i = n - 1; i >= 0; i--) {
		double sum = x[i];

		for (int k = i + 1; k < n; k++)
			sum -= L[k * n + i] * x[k];
		x[i] = sum / L[i * n + i];
	}
}

/* Solve A * X = B where A is n x n SPD and B is n x m (row-major).
 * Supports B == X (in-place per column). Returns 0 on success. */
static int spd_solve_mat(const double *A, int n, const double *B, double *X, int m)
{
	double L[RTK_MAX_KF_OBS * RTK_MAX_KF_OBS];

	if (n <= 0 || n > RTK_MAX_KF_OBS || m <= 0)
		return -1;
	if (cholesky_decomp(L, A, n) != 0)
		return -1;

	double col_b[RTK_MAX_KF_OBS], col_x[RTK_MAX_KF_OBS];

	for (int j = 0; j < m; j++) {
		for (int i = 0; i < n; i++)
			col_b[i] = B[i * m + j];
		cholesky_solve_vec(L, n, col_b, col_x);
		for (int i = 0; i < n; i++) {
			if (!isfinite(col_x[i]))
				return -1;
			X[i * m + j] = col_x[i];
		}
	}
	return 0;
}

/* ---- Exact LAMBDA Integer Ambiguity Resolution (LTDL + Z-Reduction + Bounded SE Search) ---- */

static int ltdl_decomp(const double *Q, int n, double *L, double *D)
{
	double A[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];

	if (n <= 0 || n > RTK_MAX_FILTER_SV)
		return -1;
	memcpy(A, Q, (size_t)(n * n) * sizeof(double));
	memset(L, 0, (size_t)(n * n) * sizeof(double));
	for (int i = 0; i < n; i++)
		L[i * n + i] = 1.0;

	for (int i = n - 1; i >= 0; i--) {
		D[i] = A[i * n + i];
		if (!isfinite(D[i]) || D[i] <= 1e-12)
			return -1;
		double inv_d = 1.0 / D[i];

		for (int j = 0; j < i; j++)
			L[i * n + j] = A[i * n + j] * inv_d;
		for (int j = 0; j < i; j++) {
			double lj = L[i * n + j] * D[i];

			for (int k = 0; k <= j; k++) {
				A[j * n + k] -= lj * L[i * n + k];
				A[k * n + j] = A[j * n + k];
			}
		}
	}
	return 0;
}

static void lambda_gauss(int n, double *L, double *Z, double *Zinv, int i, int j)
{
	double mu = floor(L[i * n + j] + 0.5);

	if (mu == 0.0 || !isfinite(mu))
		return;
	for (int r = i; r < n; r++)
		L[r * n + j] -= mu * L[r * n + i];
	for (int r = 0; r < n; r++)
		Z[r * n + j] -= mu * Z[r * n + i];
	for (int c = 0; c < n; c++)
		Zinv[i * n + c] += mu * Zinv[j * n + c];
}

static void lambda_perm(int n, double *L, double *D, double *Z, double *Zinv, int k, double delta)
{
	double l = L[(k + 1) * n + k];
	double eta = D[k] / delta;
	double lam = D[k + 1] * l / delta;

	D[k] = eta * D[k + 1];
	D[k + 1] = delta;
	L[(k + 1) * n + k] = lam;

	for (int j = 0; j < k; j++) {
		double a0 = L[k * n + j];
		double a1 = L[(k + 1) * n + j];

		L[k * n + j] = a1 - l * a0;
		L[(k + 1) * n + j] = lam * a1 + eta * a0;
	}
	for (int r = k + 2; r < n; r++) {
		double tmp = L[r * n + k];

		L[r * n + k] = L[r * n + (k + 1)];
		L[r * n + (k + 1)] = tmp;
	}
	for (int r = 0; r < n; r++) {
		double tmp = Z[r * n + k];

		Z[r * n + k] = Z[r * n + (k + 1)];
		Z[r * n + (k + 1)] = tmp;
	}
	for (int c = 0; c < n; c++) {
		double tmp = Zinv[k * n + c];

		Zinv[k * n + c] = Zinv[(k + 1) * n + c];
		Zinv[(k + 1) * n + c] = tmp;
	}
}

static void lambda_reduction(int n, double *L, double *D, double *Z, double *Zinv)
{
	int k = n - 2;
	int k1 = n - 2;
	int guard = 0;

	while (k >= 0 && guard++ < 2048) {
		if (k <= k1) {
			for (int i = k + 1; i < n; i++)
				lambda_gauss(n, L, Z, Zinv, i, k);
		}
		double l = L[(k + 1) * n + k];
		double delta = D[k] + l * l * D[k + 1];

		if (delta < 0.99 * D[k + 1]) {
			lambda_perm(n, L, D, Z, Zinv, k, delta);
			k1 = k;
			k = n - 2;
		} else {
			k--;
		}
	}
}

static int lambda_search(int n, const double *L, const double *D, const double *zs,
			 double *zn_best, double s_out[2])
{
	double dist[RTK_MAX_FILTER_SV];
	double zb[RTK_MAX_FILTER_SV];
	double z[RTK_MAX_FILTER_SV];
	double step[RTK_MAX_FILTER_SV];
	double cands[2][RTK_MAX_FILTER_SV];

	memset(dist, 0, sizeof(dist));
	memset(zb, 0, sizeof(zb));
	memset(z, 0, sizeof(z));
	memset(step, 0, sizeof(step));
	s_out[0] = DBL_MAX;
	s_out[1] = DBL_MAX;

	int k = n - 1;
	int nc = 0;
	int completed = 0;
	double maxdist = DBL_MAX;

	zb[k] = zs[k];
	z[k] = floor(zb[k] + 0.5);
	double y = z[k] - zb[k];

	step[k] = (y <= 0.0) ? 1.0 : -1.0;

	for (int iter = 0; iter < 20000; iter++) {
		double newdist = dist[k] + y * y / D[k];

		if (newdist < maxdist) {
			if (k != 0) {
				k--;
				dist[k] = newdist;
				double acc = zs[k];

				for (int j = k + 1; j < n; j++)
					acc += L[j * n + k] * (z[j] - zb[j]);
				zb[k] = acc;
				z[k] = floor(zb[k] + 0.5);
				y = z[k] - zb[k];
				step[k] = (y <= 0.0) ? 1.0 : -1.0;
			} else {
				if (nc < 2) {
					if (nc == 0 || newdist >= s_out[0]) {
						memcpy(cands[nc], z, (size_t)n * sizeof(double));
						s_out[nc] = newdist;
					} else {
						memcpy(cands[1], cands[0], (size_t)n * sizeof(double));
						s_out[1] = s_out[0];
						memcpy(cands[0], z, (size_t)n * sizeof(double));
						s_out[0] = newdist;
					}
					nc++;
					if (nc == 2)
						maxdist = s_out[1];
				} else {
					if (newdist < s_out[0]) {
						memcpy(cands[1], cands[0], (size_t)n * sizeof(double));
						s_out[1] = s_out[0];
						memcpy(cands[0], z, (size_t)n * sizeof(double));
						s_out[0] = newdist;
					} else if (newdist < s_out[1]) {
						memcpy(cands[1], z, (size_t)n * sizeof(double));
						s_out[1] = newdist;
					}
					maxdist = s_out[1];
				}
				z[0] += step[0];
				y = z[0] - zb[0];
				step[0] = -step[0] - (step[0] > 0.0 ? 1.0 : -1.0);
			}
		} else {
			if (k == n - 1) {
				completed = 1;
				break;
			}
			k++;
			z[k] += step[k];
			y = z[k] - zb[k];
			step[k] = -step[k] - (step[k] > 0.0 ? 1.0 : -1.0);
		}
	}

	if (!completed || nc < 2)
		return -1;
	memcpy(zn_best, cands[0], (size_t)n * sizeof(double));
	return 0;
}

/* Solve integer least squares min_a (a - a_hat)^T Q^{-1} (a - a_hat) via LAMBDA.
 * Returns 0 on success with a_fix[0..n-1] and ratio = s2 / max(s1, 1e-12). */
static int rtk_lambda_resolve(int n, const double *a_hat, const double *Q,
			      double *a_fix, double *ratio_out)
{
	if (n < 2 || n > RTK_MAX_FILTER_SV)
		return -1;

	double L[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];
	double D[RTK_MAX_FILTER_SV];
	double Z[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];
	double Zinv[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];

	if (ltdl_decomp(Q, n, L, D) != 0)
		return -1;

	memset(Z, 0, sizeof(Z));
	memset(Zinv, 0, sizeof(Zinv));
	for (int i = 0; i < n; i++) {
		Z[i * n + i] = 1.0;
		Zinv[i * n + i] = 1.0;
	}
	lambda_reduction(n, L, D, Z, Zinv);

	/* z_hat = Z^T * a_hat */
	double z_hat[RTK_MAX_FILTER_SV];

	for (int i = 0; i < n; i++) {
		double sum = 0.0;

		for (int j = 0; j < n; j++)
			sum += Z[j * n + i] * a_hat[j];
		if (!isfinite(sum))
			return -1;
		z_hat[i] = sum;
	}

	double z_best[RTK_MAX_FILTER_SV];
	double s[2];

	if (lambda_search(n, L, D, z_hat, z_best, s) != 0)
		return -1;

	/* a_fix = Z^{-T} * z_best = Zinv^T * z_best */
	for (int i = 0; i < n; i++) {
		double sum = 0.0;

		for (int j = 0; j < n; j++)
			sum += Zinv[j * n + i] * z_best[j];
		a_fix[i] = floor(sum + 0.5);
	}

	double denom = (s[0] > 1e-12) ? s[0] : 1e-12;
	double ratio = s[1] / denom;

	if (!isfinite(ratio))
		ratio = 0.0;
	if (ratio > 999.9)
		ratio = 999.9;
	*ratio_out = ratio;
	return 0;
}

/* ---- Matched Satellite Pair Structure ---- */

struct rtk_match {
	uint8_t sys;
	uint8_t prn;
	uint8_t sat_idx;
	int has_cp;
	double lambda_m;
	double pr_b, pr_r;
	double cp_b, cp_r;
	uint16_t lock_b, lock_r;
	uint32_t lock_ms_b, lock_ms_r;
	double cnr_b, cnr_r;
	double cnr_min;
	double eff_cnr;
	double piv_score;
	double sat_ecef_r[3];
	double dts_r;
	double sat_ecef_b[3];
	double dts_b;
	double el_rad;
	double az_rad;
	double sig_code;
	double sig_phase;
};

static double match_eff_cnr(double cnr_b, double cnr_r)
{
	if (cnr_b > 0.0 && cnr_r > 0.0)
		return fmin(cnr_b, cnr_r);
	if (cnr_r > 0.0)
		return cnr_r;
	if (cnr_b > 0.0)
		return cnr_b;
	return CNR_REF_DBHZ;
}

static double match_piv_score(double eff_cnr, double el_rad, int has_cp,
			      uint32_t lock_ms_b, uint32_t lock_ms_r)
{
	uint32_t lock_ms = (lock_ms_b < lock_ms_r) ? lock_ms_b : lock_ms_r;
	double lock_bonus = has_cp ? fmin(log2(1.0 + (double)lock_ms * 1e-3), 4.0) : 0.0;

	return eff_cnr + 10.0 * sin(el_rad) + lock_bonus;
}

/* ---- Per-Constellation Robust IRLS Code DD (DGPS) ---- */

static int solve_dgps_wls(const double base_ecef[3], const struct rtk_match *m, int nm,
			  const int piv[RTK_NSYS], double b_out[3], double *rms_out)
{
	double r_b[RTK_MAX_FILTER_SV];

	for (int i = 0; i < nm; i++) {
		double rb = geodist(m[i].sat_ecef_b, base_ecef, NULL);

		if (rb < 0.0)
			return -1;
		r_b[i] = rb - CLIGHT * m[i].dts_b;
	}

	/* Group all satellites by constellation with piv[c] at k = 0 (skipping singletons).
	 * Using pivot-anchored SD Schur-complement form is algebraically identical to exact
	 * Sherman-Morrison DD, manifestly PSD, and gives every SV (including the pivot) an
	 * independent clock-removed residual and Huber/IGG-III weight. */
	int grp_idx[RTK_NSYS][RTK_MAX_FILTER_SV];
	int grp_n[RTK_NSYS] = { 0, 0, 0 };
	double base_inv_v[RTK_NSYS][RTK_MAX_FILTER_SV];
	double sig_sd[RTK_NSYS][RTK_MAX_FILTER_SV];
	double h_w[RTK_NSYS][RTK_MAX_FILTER_SV];
	int n_dd = 0;

	for (int c = 0; c < RTK_NSYS; c++) {
		if (piv[c] < 0)
			continue;
		int pi = piv[c];
		double sp = m[pi].sig_code;

		grp_idx[c][0] = pi;
		base_inv_v[c][0] = 1.0 / (2.0 * sp * sp);
		sig_sd[c][0] = sqrt(2.0) * sp;
		h_w[c][0] = 1.0;
		grp_n[c] = 1;

		for (int i = 0; i < nm; i++) {
			if (m[i].sys != (uint8_t)c || i == pi)
				continue;
			int k = grp_n[c]++;
			double sc = m[i].sig_code;

			grp_idx[c][k] = i;
			base_inv_v[c][k] = 1.0 / (2.0 * sc * sc);
			sig_sd[c][k] = sqrt(2.0) * sc;
			h_w[c][k] = 1.0;
		}
		if (grp_n[c] >= 2)
			n_dd += grp_n[c] - 1;
		else
			grp_n[c] = 0;
	}
	if (n_dd < 3)
		return -1;

	const int use_irls = (n_dd >= 4);
	int stage = 0; /* 0: unweighted linearization, 1: convex Huber (3 iters), 2: IGG-III */
	int stage0_it = 0;
	int stage1_it = 0;
	double b[3] = { 0.0, 0.0, 0.0 };

	for (int it = 0; it < 12; it++) {
		double rcv[3] = { base_ecef[0] + b[0], base_ecef[1] + b[1], base_ecef[2] + b[2] };
		double dd_res[RTK_NSYS][RTK_MAX_FILTER_SV];
		double dh[RTK_NSYS][RTK_MAX_FILTER_SV][3];
		double max_r = 0.0;

		for (int c = 0; c < RTK_NSYS; c++) {
			int nc = grp_n[c];

			if (nc < 2)
				continue;
			double sd_res0 = 0.0;
			double los0[3] = { 0.0, 0.0, 0.0 };
			double sum_w = 0.0;
			double sum_wv = 0.0;

			for (int k = 0; k < nc; k++) {
				int si = grp_idx[c][k];
				double los_i[3];
				double gd_ri = geodist(m[si].sat_ecef_r, rcv, los_i);

				if (gd_ri < 0.0)
					return -1;
				double r_ri = gd_ri - CLIGHT * m[si].dts_r;
				double sd_res = (m[si].pr_r - m[si].pr_b) - (r_ri - r_b[si]);

				if (k == 0) {
					sd_res0 = sd_res;
					los0[0] = los_i[0];
					los0[1] = los_i[1];
					los0[2] = los_i[2];
					dd_res[c][0] = 0.0;
					dh[c][0][0] = 0.0;
					dh[c][0][1] = 0.0;
					dh[c][0][2] = 0.0;
				} else {
					dd_res[c][k] = sd_res - sd_res0;
					dh[c][k][0] = -(los_i[0] - los0[0]);
					dh[c][k][1] = -(los_i[1] - los0[1]);
					dh[c][k][2] = -(los_i[2] - los0[2]);
				}
				double wk = h_w[c][k] * base_inv_v[c][k];

				sum_w += wk;
				sum_wv += wk * dd_res[c][k];
			}
			double mean_v = sum_wv / sum_w;

			for (int k = 0; k < nc; k++) {
				double ek = dd_res[c][k] - mean_v;
				double r = fabs(ek) / sig_sd[c][k];

				if (r > max_r)
					max_r = r;
				if (use_irls && stage == 1) {
					h_w[c][k] = (r <= IRLS_K0)
						    ? 1.0
						    : fmax(IRLS_W_MIN_HUBER, IRLS_K0 / r);
				} else if (use_irls && stage >= 2) {
					if (r <= IRLS_K0) {
						h_w[c][k] = 1.0;
					} else if (r < IRLS_K1) {
						double t = (IRLS_K1 - r) / (IRLS_K1 - IRLS_K0);

						h_w[c][k] = fmax(IRLS_W_MIN_IGG,
								 (IRLS_K0 / r) * t * t);
					} else {
						h_w[c][k] = IRLS_W_MIN_IGG;
					}
				}
			}
		}

		/* Recompute constellation Schur-complement means & normal equations with updated h_w */
		double N[9] = { 0 };
		double g[3] = { 0 };

		for (int c = 0; c < RTK_NSYS; c++) {
			int nc = grp_n[c];

			if (nc < 2)
				continue;
			double sum_w = 0.0;
			double sum_wv = 0.0;
			double sum_wh[3] = { 0.0, 0.0, 0.0 };

			for (int k = 0; k < nc; k++) {
				double wk = h_w[c][k] * base_inv_v[c][k];

				sum_w += wk;
				sum_wv += wk * dd_res[c][k];
				sum_wh[0] += wk * dh[c][k][0];
				sum_wh[1] += wk * dh[c][k][1];
				sum_wh[2] += wk * dh[c][k][2];
			}
			double mean_v = sum_wv / sum_w;
			double mean_h[3] = {
				sum_wh[0] / sum_w,
				sum_wh[1] / sum_w,
				sum_wh[2] / sum_w,
			};

			for (int k = 0; k < nc; k++) {
				double wk = h_w[c][k] * base_inv_v[c][k];
				double ek = dd_res[c][k] - mean_v;
				double hk[3] = {
					dh[c][k][0] - mean_h[0],
					dh[c][k][1] - mean_h[1],
					dh[c][k][2] - mean_h[2],
				};

				for (int r = 0; r < 3; r++) {
					g[r] += wk * hk[r] * ek;
					for (int col = 0; col < 3; col++)
						N[r * 3 + col] += wk * hk[r] * hk[col];
				}
			}
		}

		/* Tiny Tikhonov regularization for numerical safety */
		N[0] += 1e-8;
		N[4] += 1e-8;
		N[8] += 1e-8;

		double L3[9], dx[3];

		if (cholesky_decomp(L3, N, 3) != 0)
			return -1;
		cholesky_solve_vec(L3, 3, g, dx);
		if (!isfinite(dx[0]) || !isfinite(dx[1]) || !isfinite(dx[2]))
			return -1;
		b[0] += dx[0];
		b[1] += dx[1];
		b[2] += dx[2];

		double dx2 = dx[0] * dx[0] + dx[1] * dx[1] + dx[2] * dx[2];

		if (!use_irls) {
			if (dx2 < 1e-8)
				break;
		} else if (stage == 0) {
			stage0_it++;
			if (dx2 < 1e-8 && max_r <= IRLS_K0)
				break;
			if (dx2 < 50.0 * 50.0 || stage0_it >= 2) {
				stage = 1;
				stage1_it = 0;
			}
		} else if (stage == 1) {
			stage1_it++;
			if (dx2 < 1e-8 && max_r <= IRLS_K0)
				break;
			if (stage1_it >= 3)
				stage = 2;
		} else {
			if (dx2 < 1e-8)
				break;
		}
	}

	/* Evaluate post-fit WLS-weighted RMS (DD meter scale) and effective inlier DD count at final b */
	double rcv_fin[3] = { base_ecef[0] + b[0], base_ecef[1] + b[1], base_ecef[2] + b[2] };
	double sum_w_all = 0.0;
	double sum_w_e2 = 0.0;
	double sum_unw_e2 = 0.0;
	int cnt_unw = 0;
	int inlier_dd = 0;

	for (int c = 0; c < RTK_NSYS; c++) {
		int nc = grp_n[c];

		if (nc < 2)
			continue;
		double dd_res[RTK_MAX_FILTER_SV];
		double sd_res0 = 0.0;
		double sum_w = 0.0, sum_wv = 0.0;
		double sum_uw = 0.0, sum_uwv = 0.0;

		for (int k = 0; k < nc; k++) {
			int si = grp_idx[c][k];
			double gd_ri = geodist(m[si].sat_ecef_r, rcv_fin, NULL);

			if (gd_ri < 0.0)
				return -1;
			double r_ri = gd_ri - CLIGHT * m[si].dts_r;
			double sd_res = (m[si].pr_r - m[si].pr_b) - (r_ri - r_b[si]);

			if (k == 0) {
				sd_res0 = sd_res;
				dd_res[0] = 0.0;
			} else {
				dd_res[k] = sd_res - sd_res0;
			}
			double wk = h_w[c][k] * base_inv_v[c][k];
			double uwk = base_inv_v[c][k];

			sum_w += wk;
			sum_wv += wk * dd_res[k];
			sum_uw += uwk;
			sum_uwv += uwk * dd_res[k];
		}
		double mean_v = sum_wv / sum_w;
		double mean_uv = sum_uwv / sum_uw;
		int inliers_c = 0;

		for (int k = 0; k < nc; k++) {
			double wk = h_w[c][k] * base_inv_v[c][k];
			double ek = dd_res[k] - mean_v;
			double euk = dd_res[k] - mean_uv;

			sum_w_all += wk;
			sum_w_e2 += wk * ek * ek;
			sum_unw_e2 += euk * euk;
			cnt_unw++;
			if (h_w[c][k] >= 0.05)
				inliers_c++;
		}
		if (inliers_c >= 2)
			inlier_dd += inliers_c - 1;
	}

	double rms = (sum_w_all > 0.0) ? sqrt(2.0 * sum_w_e2 / sum_w_all) : 999.0;
	double unw_rms = (cnt_unw > 0) ? sqrt(2.0 * sum_unw_e2 / (double)cnt_unw) : 999.0;
	double bnorm = sqrt(b[0] * b[0] + b[1] * b[1] + b[2] * b[2]);

	if (!isfinite(bnorm) || bnorm > MAX_BASE_M || !isfinite(rms) || rms > 25.0)
		return -1;
	if (use_irls && inlier_dd < 3 && unw_rms > 25.0)
		return -1;

	memcpy(b_out, b, sizeof(b));
	if (rms_out)
		*rms_out = rms;
	return 0;
}

/* ---- EKF Float-RTK + LAMBDA Fixed-RTK Helpers ---- */

static int kf_find_sat(const struct rtk_solver *s, uint8_t sat_idx)
{
	for (int i = 0; i < s->kf_n_sv; i++) {
		if (s->kf_sats[i] == sat_idx)
			return i;
	}
	return -1;
}

static void kf_save_snap(const struct rtk_solver *s, struct rtk_kf_snap *sn)
{
	sn->valid = 1;
	sn->kf_init = s->kf_init;
	sn->kf_n_sv = s->kf_n_sv;
	memcpy(sn->kf_sats, s->kf_sats, sizeof(sn->kf_sats));
	memcpy(sn->kf_x, s->kf_x, sizeof(sn->kf_x));
	memcpy(sn->kf_P, s->kf_P, sizeof(sn->kf_P));
	sn->kf_last_ms = s->kf_last_ms;
	sn->kf_last_tow = s->kf_last_tow;
	memcpy(sn->prev_valid, s->prev_valid, sizeof(sn->prev_valid));
	memcpy(sn->prev_lock_b, s->prev_lock_b, sizeof(sn->prev_lock_b));
	memcpy(sn->prev_lock_r, s->prev_lock_r, sizeof(sn->prev_lock_r));
	memcpy(sn->prev_tow, s->prev_tow, sizeof(sn->prev_tow));
	memcpy(sn->prev_l_minus_p, s->prev_l_minus_p, sizeof(sn->prev_l_minus_p));
	memcpy(sn->prev_piv_valid, s->prev_piv_valid, sizeof(sn->prev_piv_valid));
	memcpy(sn->prev_piv_sat, s->prev_piv_sat, sizeof(sn->prev_piv_sat));
	memcpy(sn->prev_ppiv_valid, s->prev_ppiv_valid, sizeof(sn->prev_ppiv_valid));
	memcpy(sn->prev_ppiv_sat, s->prev_ppiv_sat, sizeof(sn->prev_ppiv_sat));
	sn->prev_piv_have_tow = s->prev_piv_have_tow;
	sn->prev_piv_tow = s->prev_piv_tow;
	sn->cycle_slips = s->sol.cycle_slips;
}

static void kf_restore_snap(struct rtk_solver *s, const struct rtk_kf_snap *sn)
{
	s->kf_init = sn->kf_init;
	s->kf_n_sv = sn->kf_n_sv;
	memcpy(s->kf_sats, sn->kf_sats, sizeof(s->kf_sats));
	memcpy(s->kf_x, sn->kf_x, sizeof(s->kf_x));
	memcpy(s->kf_P, sn->kf_P, sizeof(s->kf_P));
	s->kf_last_ms = sn->kf_last_ms;
	s->kf_last_tow = sn->kf_last_tow;
	memcpy(s->prev_valid, sn->prev_valid, sizeof(s->prev_valid));
	memcpy(s->prev_lock_b, sn->prev_lock_b, sizeof(s->prev_lock_b));
	memcpy(s->prev_lock_r, sn->prev_lock_r, sizeof(s->prev_lock_r));
	memcpy(s->prev_tow, sn->prev_tow, sizeof(s->prev_tow));
	memcpy(s->prev_l_minus_p, sn->prev_l_minus_p, sizeof(s->prev_l_minus_p));
	memcpy(s->prev_piv_valid, sn->prev_piv_valid, sizeof(s->prev_piv_valid));
	memcpy(s->prev_piv_sat, sn->prev_piv_sat, sizeof(s->prev_piv_sat));
	memcpy(s->prev_ppiv_valid, sn->prev_ppiv_valid, sizeof(s->prev_ppiv_valid));
	memcpy(s->prev_ppiv_sat, sn->prev_ppiv_sat, sizeof(s->prev_ppiv_sat));
	s->prev_piv_have_tow = sn->prev_piv_have_tow;
	s->prev_piv_tow = sn->prev_piv_tow;
	s->sol.cycle_slips = sn->cycle_slips;
}

/* Read-only cycle-slip check shared by sticky pivot selection and EKF ambiguity propagation */
static int sv_has_slip(const struct rtk_match *mi, double rover_tow,
		       const uint8_t *prev_valid, const uint16_t *prev_lock_b,
		       const uint16_t *prev_lock_r, const double *prev_tow,
		       const double *prev_l_minus_p)
{
	uint8_t sidx = mi->sat_idx;

	if (!mi->has_cp || !prev_valid[sidx])
		return 0;
	double dt_sv = fabs(wrap_gps_dt(rover_tow - prev_tow[sidx]));
	double l_minus_p = (mi->cp_r - mi->cp_b) -
			   (mi->pr_r - mi->pr_b) / mi->lambda_m;

	if (dt_sv > 5.0 ||
	    mi->lock_b < prev_lock_b[sidx] ||
	    mi->lock_r < prev_lock_r[sidx] ||
	    fabs(l_minus_p - prev_l_minus_p[sidx]) > 8.0)
		return 1;
	return 0;
}

static int select_const_pivot(const struct rtk_match *m, int nm, uint8_t sys,
			      int require_cp, int allow_sticky,
			      uint8_t prev_valid, uint8_t prev_sat,
			      double rover_tow,
			      const uint8_t *sv_prev_valid,
			      const uint16_t *sv_prev_lock_b,
			      const uint16_t *sv_prev_lock_r,
			      const double *sv_prev_tow,
			      const double *sv_prev_l_minus_p)
{
	int best_idx = -1;
	double best_score = -1e9;
	int sticky_idx = -1;

	for (int i = 0; i < nm; i++) {
		if (m[i].sys != sys)
			continue;
		if (require_cp && !m[i].has_cp)
			continue;
		if (m[i].piv_score > best_score) {
			best_score = m[i].piv_score;
			best_idx = i;
		}
		if (allow_sticky && prev_valid && m[i].sat_idx == prev_sat)
			sticky_idx = i;
	}
	if (sticky_idx >= 0 && sticky_idx != best_idx &&
	    m[sticky_idx].eff_cnr >= PIVOT_STICKY_MIN_CNR &&
	    !sv_has_slip(&m[sticky_idx], rover_tow, sv_prev_valid,
			 sv_prev_lock_b, sv_prev_lock_r, sv_prev_tow, sv_prev_l_minus_p) &&
	    best_score <= m[sticky_idx].piv_score + PIVOT_HYST_MARGIN)
		return sticky_idx;
	return best_idx;
}

/* Joseph-form multi-constellation EKF measurement update (separate stack frame from LAMBDA).
 * Returns 0 on valid SPD update into upd_x / upd_P, -1 otherwise. */
static int kf_meas_update(const double base_ecef[3], const struct rtk_match *pm, int np,
			  const int ppiv[RTK_NSYS], const int *dd_sat, const int *dd_piv, int n_dd,
			  const double *r_b, const double *new_x, const double *new_P,
			  double *upd_x, double *upd_P)
{
	int new_nx = 3 + np;
	int nm_kf = 2 * n_dd;

	if (n_dd < 3 || nm_kf > RTK_MAX_KF_OBS || new_nx > RTK_MAX_NX)
		return -1;

	double rcv[3] = {
		base_ecef[0] + new_x[0],
		base_ecef[1] + new_x[1],
		base_ecef[2] + new_x[2],
	};
	double los_p[RTK_NSYS][3];
	double r_rp[RTK_NSYS] = { 0.0, 0.0, 0.0 };

	for (int c = 0; c < RTK_NSYS; c++) {
		if (ppiv[c] < 0)
			continue;
		double gd_rp = geodist(pm[ppiv[c]].sat_ecef_r, rcv, los_p[c]);

		if (gd_rp < 0.0)
			return -1;
		r_rp[c] = gd_rp - CLIGHT * pm[ppiv[c]].dts_r;
	}

	double H[RTK_MAX_KF_OBS * RTK_MAX_NX];
	double R[RTK_MAX_KF_OBS * RTK_MAX_KF_OBS];
	double v[RTK_MAX_KF_OBS];

	memset(H, 0, sizeof(H));
	memset(R, 0, sizeof(R));

	for (int i = 0; i < n_dd; i++) {
		int si = dd_sat[i];
		int pi = dd_piv[i];
		int c = (int)pm[si].sys;
		double lam = pm[si].lambda_m;
		double los_i[3];
		double gd_ri = geodist(pm[si].sat_ecef_r, rcv, los_i);

		if (gd_ri < 0.0)
			return -1;
		double r_ri = gd_ri - CLIGHT * pm[si].dts_r;
		double dd_rho = (r_ri - r_b[si]) - (r_rp[c] - r_b[pi]);
		double dd_cp_m = ((pm[si].cp_r - pm[si].cp_b) - (pm[pi].cp_r - pm[pi].cp_b)) * lam;
		double dd_pr_m = (pm[si].pr_r - pm[si].pr_b) - (pm[pi].pr_r - pm[pi].pr_b);
		double dd_n_m = (new_x[3 + si] - new_x[3 + pi]) * lam;

		/* Row i: Carrier-phase DD */
		v[i] = dd_cp_m - (dd_rho + dd_n_m);
		H[i * new_nx + 0] = -(los_i[0] - los_p[c][0]);
		H[i * new_nx + 1] = -(los_i[1] - los_p[c][1]);
		H[i * new_nx + 2] = -(los_i[2] - los_p[c][2]);
		H[i * new_nx + (3 + pi)] = -lam;
		H[i * new_nx + (3 + si)] = lam;

		/* Row n_dd + i: Code DD */
		int ci = n_dd + i;

		v[ci] = dd_pr_m - dd_rho;
		H[ci * new_nx + 0] = -(los_i[0] - los_p[c][0]);
		H[ci * new_nx + 1] = -(los_i[1] - los_p[c][1]);
		H[ci * new_nx + 2] = -(los_i[2] - los_p[c][2]);

		/* Exact block-diagonal DD measurement covariance R (by constellation pivot) */
		double sig_lp2 = 2.0 * pm[pi].sig_phase * pm[pi].sig_phase;
		double sig_cp2 = 2.0 * pm[pi].sig_code * pm[pi].sig_code;

		for (int j = 0; j < n_dd; j++) {
			if (dd_piv[j] != pi)
				continue;
			double rp_ij = sig_lp2 + (i == j ? 2.0 * pm[si].sig_phase * pm[si].sig_phase : 0.0);
			double rc_ij = sig_cp2 + (i == j ? 2.0 * pm[si].sig_code * pm[si].sig_code : 0.0);

			R[i * nm_kf + j] = rp_ij;
			R[ci * nm_kf + (n_dd + j)] = rc_ij;
		}
	}

	/* Reject gross outliers before KF update */
	for (int i = 0; i < nm_kf; i++) {
		if (!isfinite(v[i]) || fabs(v[i]) > 1000.0)
			return -1;
	}

	/* buf_nm serves first as PHt (new_nx x nm_kf), later reused as KR (new_nx x nm_kf) */
	double buf_nm[RTK_MAX_NX * RTK_MAX_KF_OBS];
	double S[RTK_MAX_KF_OBS * RTK_MAX_KF_OBS];

	for (int i = 0; i < new_nx; i++) {
		for (int j = 0; j < nm_kf; j++) {
			double sum = 0.0;

			for (int k = 0; k < new_nx; k++)
				sum += new_P[i * new_nx + k] * H[j * new_nx + k];
			buf_nm[i * nm_kf + j] = sum;
		}
	}
	/* S = H * PHt + R (nm_kf x nm_kf) */
	for (int i = 0; i < nm_kf; i++) {
		for (int j = 0; j < nm_kf; j++) {
			double sum = R[i * nm_kf + j];

			for (int k = 0; k < new_nx; k++)
				sum += H[i * new_nx + k] * buf_nm[k * nm_kf + j];
			S[i * nm_kf + j] = sum;
		}
	}
	for (int i = 0; i < nm_kf; i++) {
		for (int j = i + 1; j < nm_kf; j++) {
			double avg = 0.5 * (S[i * nm_kf + j] + S[j * nm_kf + i]);

			S[i * nm_kf + j] = avg;
			S[j * nm_kf + i] = avg;
		}
	}

	/* Transpose PHt into KT, then solve S * K^T = PHt^T in-place -> KT (nm_kf x new_nx) */
	double KT[RTK_MAX_KF_OBS * RTK_MAX_NX];

	for (int i = 0; i < nm_kf; i++) {
		for (int j = 0; j < new_nx; j++)
			KT[i * new_nx + j] = buf_nm[j * nm_kf + i];
	}
	if (spd_solve_mat(S, nm_kf, KT, KT, new_nx) != 0)
		return -1;

	/* State update: x += K * v */
	for (int i = 0; i < new_nx; i++) {
		double dx = 0.0;

		for (int j = 0; j < nm_kf; j++)
			dx += KT[j * new_nx + i] * v[j];
		upd_x[i] = new_x[i] + dx;
	}

	/* Joseph-form covariance update: P = (I - K*H)*P*(I - K*H)^T + K*R*K^T */
	double IKH[RTK_MAX_NX * RTK_MAX_NX];
	double tmpP[RTK_MAX_NX * RTK_MAX_NX];

	for (int i = 0; i < new_nx; i++) {
		for (int j = 0; j < new_nx; j++) {
			double kh = 0.0;

			for (int k = 0; k < nm_kf; k++)
				kh += KT[k * new_nx + i] * H[k * new_nx + j];
			IKH[i * new_nx + j] = (i == j ? 1.0 : 0.0) - kh;
		}
	}
	for (int i = 0; i < new_nx; i++) {
		for (int j = 0; j < new_nx; j++) {
			double sum = 0.0;

			for (int k = 0; k < new_nx; k++)
				sum += IKH[i * new_nx + k] * new_P[k * new_nx + j];
			tmpP[i * new_nx + j] = sum;
		}
	}
	for (int i = 0; i < new_nx; i++) {
		for (int j = 0; j < new_nx; j++) {
			double sum = 0.0;

			for (int k = 0; k < new_nx; k++)
				sum += tmpP[i * new_nx + k] * IKH[j * new_nx + k];
			upd_P[i * new_nx + j] = sum;
		}
	}
	/* Reuse buf_nm as KR = K * R (new_nx x nm_kf), then add KR * K^T */
	for (int i = 0; i < new_nx; i++) {
		for (int j = 0; j < nm_kf; j++) {
			double sum = 0.0;

			for (int k = 0; k < nm_kf; k++)
				sum += KT[k * new_nx + i] * R[k * nm_kf + j];
			buf_nm[i * nm_kf + j] = sum;
		}
	}
	for (int i = 0; i < new_nx; i++) {
		for (int j = 0; j < new_nx; j++) {
			double sum = 0.0;

			for (int k = 0; k < nm_kf; k++)
				sum += buf_nm[i * nm_kf + k] * KT[k * new_nx + j];
			upd_P[i * new_nx + j] += sum;
		}
	}

	/* Symmetrize & verify SPD diagonal */
	for (int i = 0; i < new_nx; i++) {
		if (!isfinite(upd_x[i]) || !isfinite(upd_P[i * new_nx + i]) ||
		    upd_P[i * new_nx + i] <= 0.0)
			return -1;
		for (int j = i + 1; j < new_nx; j++) {
			double avg = 0.5 * (upd_P[i * new_nx + j] + upd_P[j * new_nx + i]);

			upd_P[i * new_nx + j] = avg;
			upd_P[j * new_nx + i] = avg;
		}
	}
	return 0;
}

static int eval_dd_phase_rms(const double base_ecef[3], const double baseline[3],
			     const struct rtk_match *pm, const int ppiv[RTK_NSYS],
			     const int *dd_sat, const int *dd_piv, int n_dd,
			     const double *r_b, const double *dd_amb, double *rms_out)
{
	double bnorm = sqrt(baseline[0] * baseline[0] +
			    baseline[1] * baseline[1] +
			    baseline[2] * baseline[2]);

	if (!isfinite(bnorm) || bnorm > MAX_BASE_M)
		return -1;

	double rcv[3] = {
		base_ecef[0] + baseline[0],
		base_ecef[1] + baseline[1],
		base_ecef[2] + baseline[2],
	};
	double r_rp[RTK_NSYS] = { 0.0, 0.0, 0.0 };

	for (int c = 0; c < RTK_NSYS; c++) {
		if (ppiv[c] < 0)
			continue;
		double gd_p = geodist(pm[ppiv[c]].sat_ecef_r, rcv, NULL);

		if (gd_p < 0.0)
			return -1;
		r_rp[c] = gd_p - CLIGHT * pm[ppiv[c]].dts_r;
	}

	double sum2 = 0.0;

	for (int i = 0; i < n_dd; i++) {
		int si = dd_sat[i];
		int pi = dd_piv[i];
		int c = (int)pm[si].sys;
		double lam = pm[si].lambda_m;
		double gd_i = geodist(pm[si].sat_ecef_r, rcv, NULL);

		if (gd_i < 0.0)
			return -1;
		double r_ri = gd_i - CLIGHT * pm[si].dts_r;
		double dd_rho = (r_ri - r_b[si]) - (r_rp[c] - r_b[pi]);
		double dd_cp_m = ((pm[si].cp_r - pm[si].cp_b) -
				  (pm[pi].cp_r - pm[pi].cp_b)) * lam;
		double res = dd_cp_m - (dd_rho + dd_amb[i] * lam);

		sum2 += res * res;
	}
	*rms_out = sqrt(sum2 / (double)n_dd);
	return isfinite(*rms_out) ? 0 : -1;
}

static void solve_epoch(struct rtk_solver *s, uint64_t now_ms)
{
	if (!s->have_arp || !s->base_obs.valid || !s->rover_obs.valid)
		return;
	if (s->base_obs.mmb || s->rover_obs.mmb)
		return;
	if (now_ms > s->base_obs.rx_ms + RTK_STALE_OBS_MS)
		return;
	if (now_ms > s->arp_rx_ms + RTK_STALE_ARP_MS)
		return;

	double dt_obs = fabs(wrap_gps_dt(s->rover_obs.tow_s - s->base_obs.tow_s));

	if (dt_obs > RTK_EPOCH_TOL_S)
		return;
	int cur_eph_cnt = rtk_solver_eph_count(s);
	int same_rover = (s->have_solved_pair &&
			  fabs(wrap_gps_dt(s->rover_obs.tow_s - s->last_solved_rover_tow)) < 1e-4);
	int same_base = (s->have_solved_pair &&
			 fabs(wrap_gps_dt(s->base_obs.tow_s - s->last_solved_base_tow)) < 1e-4);

	if (same_rover && same_base) {
		if (s->rover_obs.count == s->last_solved_rover_cnt &&
		    s->base_obs.count == s->last_solved_base_cnt &&
		    cur_eph_cnt == s->last_solved_eph_cnt)
			return;
	} else if (same_rover && !same_base) {
		double prev_dt = fabs(wrap_gps_dt(s->last_solved_rover_tow - s->last_solved_base_tow));

		/* Never re-solve an already-solved rover epoch against a same-or-worse aligned base epoch */
		if (dt_obs >= prev_dt - 1e-4)
			return;
	}

	/* Match common GPS + Galileo + BeiDou satellites with valid ephemeris & el >= 10 deg */
	struct rtk_match m[RTK_MAX_FILTER_SV];
	int nm = 0;
	int sys_cnt[RTK_NSYS] = { 0, 0, 0 };
	int sys_ph_cnt[RTK_NSYS] = { 0, 0, 0 };
	int n_phase = 0;

	for (int ir = 0; ir < s->rover_obs.count; ir++) {
		const struct rtk_sv_obs *ro = &s->rover_obs.obs[ir];

		if (!ro->has_pr || ro->sat_idx >= RTK_MAX_SAT || ro->sys >= RTK_NSYS)
			continue;
		const struct rtk_sv_obs *bo = NULL;

		for (int ib = 0; ib < s->base_obs.count; ib++) {
			if (s->base_obs.obs[ib].sat_idx == ro->sat_idx && s->base_obs.obs[ib].has_pr) {
				bo = &s->base_obs.obs[ib];
				break;
			}
		}
		if (!bo)
			continue;
		const struct rtk_eph *ep = &s->eph[ro->sat_idx];
		double sat_ecef_r[3], dts_r = 0.0;
		double sat_ecef_b[3], dts_b = 0.0;

		/* Evaluate Base & Rover SV positions separately (handles unsteered TCXO clock offsets) */
		if (rtk_eph_pos(ep, s->rover_obs.tow_s, ro->pr_m, sat_ecef_r, &dts_r) != 0)
			continue;
		if (rtk_eph_pos(ep, s->base_obs.tow_s, bo->pr_m, sat_ecef_b, &dts_b) != 0)
			continue;
		double az = 0.0, el = 0.0;

		rtk_sat_azel(s->base_ecef, sat_ecef_r, &az, &el);
		if (el < EL_MASK_RAD)
			continue;

		int has_cp = (ro->has_cp && bo->has_cp && !ro->half_cyc && !bo->half_cyc) ? 1 : 0;
		double cnr_b = (double)bo->cnr_dbhz;
		double cnr_r = (double)ro->cnr_dbhz;
		double cnr_min = (cnr_b > 0.0 && cnr_r > 0.0) ? fmin(cnr_b, cnr_r) : 0.0;
		double eff_cnr = match_eff_cnr(cnr_b, cnr_r);
		double piv_score = match_piv_score(eff_cnr, el, has_cp, bo->lock_ms, ro->lock_ms);
		int slot = -1;

		if (nm < RTK_MAX_FILTER_SV) {
			slot = nm++;
		} else {
			/* Table full (>24 SVs): replace lowest-quality entry from a constellation with >=3 SVs */
			double worst_score = 1e9;

			for (int k = 0; k < nm; k++) {
				if (sys_cnt[m[k].sys] < 3)
					continue;
				double score = (m[k].has_cp ? 25.0 : 0.0) + m[k].piv_score;

				if (score < worst_score) {
					worst_score = score;
					slot = k;
				}
			}
			double cand_score = (has_cp ? 25.0 : 0.0) + piv_score;

			if (slot < 0 || cand_score <= worst_score)
				continue;
			sys_cnt[m[slot].sys]--;
			if (m[slot].has_cp) {
				sys_ph_cnt[m[slot].sys]--;
				n_phase--;
			}
		}

		struct rtk_match *dst = &m[slot];

		dst->sys = ro->sys;
		dst->prn = ro->prn;
		dst->sat_idx = ro->sat_idx;
		dst->lambda_m = ro->lambda_m;
		dst->pr_b = bo->pr_m;
		dst->pr_r = ro->pr_m;
		dst->cp_b = bo->cp_cyc;
		dst->cp_r = ro->cp_cyc;
		dst->lock_b = bo->lock_ind;
		dst->lock_r = ro->lock_ind;
		dst->lock_ms_b = bo->lock_ms;
		dst->lock_ms_r = ro->lock_ms;
		dst->cnr_b = cnr_b;
		dst->cnr_r = cnr_r;
		dst->cnr_min = cnr_min;
		dst->eff_cnr = eff_cnr;
		dst->piv_score = piv_score;
		dst->has_cp = has_cp;
		memcpy(dst->sat_ecef_r, sat_ecef_r, sizeof(sat_ecef_r));
		dst->dts_r = dts_r;
		memcpy(dst->sat_ecef_b, sat_ecef_b, sizeof(sat_ecef_b));
		dst->dts_b = dts_b;
		dst->el_rad = el;
		dst->az_rad = az;

		sys_cnt[ro->sys]++;
		if (has_cp) {
			sys_ph_cnt[ro->sys]++;
			n_phase++;
		}
	}

	/* Elevation + SIGMA-epsilon C/N0 measurement weighting (outdoors >= 40 dB-Hz -> 1.0x) */
	int strong_cnt = 0;

	for (int i = 0; i < nm; i++) {
		if (m[i].eff_cnr >= 24.0)
			strong_cnt++;
	}
	for (int i = 0; i < nm; i++) {
		double sin_el = fmax(sin(m[i].el_rad), 0.17);
		double elev_fac = sqrt(1.0 + 1.0 / (sin_el * sin_el));
		double cnr_def = (m[i].eff_cnr > 0.0 && m[i].eff_cnr < CNR_REF_DBHZ)
				 ? (CNR_REF_DBHZ - m[i].eff_cnr)
				 : 0.0;
		double def_code = fmin(cnr_def, CNR_DEFICIT_MAX_C);
		double def_phase = fmin(cnr_def, CNR_DEFICIT_MAX_P);
		double cnr_fac_code = pow(10.0, def_code / 20.0);
		double cnr_fac_phase = pow(10.0, def_phase / 20.0);

		if (strong_cnt >= 5 && !m[i].has_cp && m[i].eff_cnr < 22.0)
			cnr_fac_code *= 2.0;

		m[i].sig_code = SIGMA_CODE * elev_fac * cnr_fac_code;
		m[i].sig_phase = SIGMA_PHASE * elev_fac * cnr_fac_phase;
	}

	s->sol.common_sats = nm;
	s->sol.common_gps = sys_cnt[RTK_SYS_GPS];
	s->sol.common_gal = sys_cnt[RTK_SYS_GAL];
	s->sol.common_bds = sys_cnt[RTK_SYS_BDS];
	s->sol.phase_sats = n_phase;
	s->sol.tow_s = s->rover_obs.tow_s;
	s->sol.age_s = dt_obs;

	/* Select one composite-scored sticky pivot per constellation with >= 2 matched SVs.
	 * On same-epoch re-evaluation, read prior sticky & slip state from pre_snap so rollback is exact. */
	int is_re_eval = (same_rover && s->pre_snap.valid);
	const uint8_t *ref_piv_valid = is_re_eval ? s->pre_snap.prev_piv_valid : s->prev_piv_valid;
	const uint8_t *ref_piv_sat = is_re_eval ? s->pre_snap.prev_piv_sat : s->prev_piv_sat;
	uint8_t ref_piv_have_tow = is_re_eval ? s->pre_snap.prev_piv_have_tow : s->prev_piv_have_tow;
	double ref_piv_tow = is_re_eval ? s->pre_snap.prev_piv_tow : s->prev_piv_tow;
	const uint8_t *ref_sv_valid = is_re_eval ? s->pre_snap.prev_valid : s->prev_valid;
	const uint16_t *ref_sv_lock_b = is_re_eval ? s->pre_snap.prev_lock_b : s->prev_lock_b;
	const uint16_t *ref_sv_lock_r = is_re_eval ? s->pre_snap.prev_lock_r : s->prev_lock_r;
	const double *ref_sv_tow = is_re_eval ? s->pre_snap.prev_tow : s->prev_tow;
	const double *ref_sv_lmp = is_re_eval ? s->pre_snap.prev_l_minus_p : s->prev_l_minus_p;
	int allow_piv_sticky = (ref_piv_have_tow &&
				fabs(wrap_gps_dt(s->rover_obs.tow_s - ref_piv_tow)) <= 5.0);

	int piv[RTK_NSYS] = { -1, -1, -1 };
	int n_dd_code = 0;

	for (int c = 0; c < RTK_NSYS; c++) {
		if (sys_cnt[c] < 2)
			continue;
		int prefer_cp = (sys_ph_cnt[c] >= 2);

		piv[c] = select_const_pivot(m, nm, (uint8_t)c, prefer_cp, allow_piv_sticky,
					    ref_piv_valid[c], ref_piv_sat[c], s->rover_obs.tow_s,
					    ref_sv_valid, ref_sv_lock_b, ref_sv_lock_r,
					    ref_sv_tow, ref_sv_lmp);
		if (piv[c] >= 0)
			n_dd_code += sys_cnt[c] - 1;
	}
	if (n_dd_code < 3)
		return;

	/* Primary pivot PRN for telemetry: GPS pivot if active, else highest-score pivot */
	int primary_piv = piv[RTK_SYS_GPS];

	if (primary_piv < 0) {
		double best_sc = -1e9;

		for (int c = 0; c < RTK_NSYS; c++) {
			if (piv[c] >= 0 && m[piv[c]].piv_score > best_sc) {
				best_sc = m[piv[c]].piv_score;
				primary_piv = piv[c];
			}
		}
	}

	/* Step 1: Per-Constellation Robust IRLS Code DD (DGPS) */
	double b_dgps[3], rms_code = 0.0;

	if (solve_dgps_wls(s->base_ecef, m, nm, piv, b_dgps, &rms_code) != 0)
		return;

	/* Latch solved epoch pair only after WLS succeeds. On same-rover re-evaluation (closer base
	 * or late ephemeris), roll back to pre-epoch prior so kf_P, epochs_solved, sticky pivots,
	 * and cycle_slips are never double-counted. */
	if (is_re_eval)
		kf_restore_snap(s, &s->pre_snap);
	else
		kf_save_snap(s, &s->pre_snap);

	for (int c = 0; c < RTK_NSYS; c++) {
		if (piv[c] >= 0) {
			s->prev_piv_valid[c] = 1;
			s->prev_piv_sat[c] = m[piv[c]].sat_idx;
		} else {
			s->prev_piv_valid[c] = 0;
			s->prev_piv_sat[c] = 0;
		}
	}
	s->prev_piv_have_tow = 1;
	s->prev_piv_tow = s->rover_obs.tow_s;

	s->have_solved_pair = 1;
	s->last_solved_rover_tow = s->rover_obs.tow_s;
	s->last_solved_base_tow = s->base_obs.tow_s;
	s->last_solved_rover_cnt = s->rover_obs.count;
	s->last_solved_base_cnt = s->base_obs.count;
	s->last_solved_eph_cnt = cur_eph_cnt;

	double b_best[3];

	memcpy(b_best, b_dgps, sizeof(b_best));
	enum rtk_sol_status sol_st = RTK_SOL_DGPS;
	int fix_q = 2;
	double ratio = 0.0;
	double rms_phase = 0.0;
	double pos_std = rms_code;

	/* Step 2: Gather phase-capable SVs from constellations with >= 2 phase SVs */
	struct rtk_match pm[RTK_MAX_FILTER_SV];
	int np = 0;
	int ppiv[RTK_NSYS] = { -1, -1, -1 };
	int dd_sat[RTK_MAX_FILTER_SV];
	int dd_piv[RTK_MAX_FILTER_SV];
	int n_dd = 0;
	int allow_ppiv_sticky = (s->kf_init &&
				 now_ms <= s->kf_last_ms + RTK_STALE_OBS_MS &&
				 fabs(wrap_gps_dt(s->rover_obs.tow_s - s->kf_last_tow)) <= 5.0);

	for (int c = 0; c < RTK_NSYS; c++) {
		if (sys_ph_cnt[c] < 2)
			continue;
		int best_m = select_const_pivot(m, nm, (uint8_t)c, 1, allow_ppiv_sticky,
						s->prev_ppiv_valid[c], s->prev_ppiv_sat[c],
						s->rover_obs.tow_s, s->prev_valid,
						s->prev_lock_b, s->prev_lock_r,
						s->prev_tow, s->prev_l_minus_p);

		if (best_m < 0)
			continue;
		int p_idx = np;

		ppiv[c] = p_idx;
		pm[np++] = m[best_m];
		for (int i = 0; i < nm; i++) {
			if (i != best_m && m[i].sys == (uint8_t)c && m[i].has_cp) {
				dd_sat[n_dd] = np;
				dd_piv[n_dd] = p_idx;
				n_dd++;
				pm[np++] = m[i];
			}
		}
	}

	/* Sequential EKF Float-RTK + LAMBDA Fixed-RTK when >= 3 phase double differences exist */
	int kf_committed = 0;

	if (n_dd >= 3 && np <= RTK_MAX_FILTER_SV) {
		double dt_kf = 1.0;
		int time_reset = 0;

		if (!s->kf_init || now_ms > s->kf_last_ms + RTK_STALE_OBS_MS) {
			time_reset = 1;
		} else {
			dt_kf = fabs(wrap_gps_dt(s->rover_obs.tow_s - s->kf_last_tow));
			if (dt_kf < 0.05)
				dt_kf = 0.05;
			if (dt_kf > 10.0)
				time_reset = 1;
		}

		int new_nx = 3 + np;
		double new_x[RTK_MAX_NX];
		double new_P[RTK_MAX_NX * RTK_MAX_NX];

		memset(new_x, 0, sizeof(new_x));
		memset(new_P, 0, sizeof(new_P));

		if (time_reset) {
			memcpy(new_x, b_dgps, 3 * sizeof(double));
			new_P[0 * new_nx + 0] = 9.0;
			new_P[1 * new_nx + 1] = 9.0;
			new_P[2 * new_nx + 2] = 9.0;
		} else {
			double jump2 = (b_dgps[0] - s->kf_x[0]) * (b_dgps[0] - s->kf_x[0]) +
				       (b_dgps[1] - s->kf_x[1]) * (b_dgps[1] - s->kf_x[1]) +
				       (b_dgps[2] - s->kf_x[2]) * (b_dgps[2] - s->kf_x[2]);
			int old_nx = 3 + s->kf_n_sv;

			if (jump2 > 0.64) {
				memcpy(new_x, b_dgps, 3 * sizeof(double));
				new_P[0 * new_nx + 0] = 16.0;
				new_P[1 * new_nx + 1] = 16.0;
				new_P[2 * new_nx + 2] = 16.0;
			} else {
				memcpy(new_x, s->kf_x, 3 * sizeof(double));
				double q_pos = (0.04 * 0.04) * dt_kf;

				for (int r = 0; r < 3; r++) {
					for (int c = 0; c < 3; c++)
						new_P[r * new_nx + c] = s->kf_P[r * old_nx + c];
					new_P[r * new_nx + r] += q_pos;
				}
			}
		}

		int old_idx[RTK_MAX_FILTER_SV];
		int old_nx = 3 + s->kf_n_sv;

		for (int i = 0; i < np; i++) {
			uint8_t sidx = pm[i].sat_idx;
			int oi = time_reset ? -1 : kf_find_sat(s, sidx);
			double l_minus_p = (pm[i].cp_r - pm[i].cp_b) -
					   (pm[i].pr_r - pm[i].pr_b) / pm[i].lambda_m;
			int slip = 0;

			if (oi >= 0 &&
			    sv_has_slip(&pm[i], s->rover_obs.tow_s, s->prev_valid,
					s->prev_lock_b, s->prev_lock_r,
					s->prev_tow, s->prev_l_minus_p)) {
				slip = 1;
				s->sol.cycle_slips++;
			}
			if (oi < 0 || slip) {
				old_idx[i] = -1;
				new_x[3 + i] = l_minus_p;
				new_P[(3 + i) * new_nx + (3 + i)] = 60.0 * 60.0;
			} else {
				old_idx[i] = oi;
				new_x[3 + i] = s->kf_x[3 + oi];
				if (new_P[0 * new_nx + 0] < 15.0) {
					for (int r = 0; r < 3; r++) {
						double v = s->kf_P[r * old_nx + (3 + oi)];

						new_P[r * new_nx + (3 + i)] = v;
						new_P[(3 + i) * new_nx + r] = v;
					}
				}
			}
		}
		for (int i = 0; i < np; i++) {
			if (old_idx[i] < 0)
				continue;
			for (int j = 0; j < np; j++) {
				if (old_idx[j] < 0)
					continue;
				new_P[(3 + i) * new_nx + (3 + j)] =
					s->kf_P[(3 + old_idx[i]) * old_nx + (3 + old_idx[j])];
			}
			new_P[(3 + i) * new_nx + (3 + i)] += 1e-8 * dt_kf;
		}

		double r_b[RTK_MAX_FILTER_SV];
		int geom_ok = 1;

		for (int i = 0; i < np; i++) {
			double gd_b = geodist(pm[i].sat_ecef_b, s->base_ecef, NULL);

			if (gd_b < 0.0) {
				geom_ok = 0;
				break;
			}
			r_b[i] = gd_b - CLIGHT * pm[i].dts_b;
		}

		double upd_x[RTK_MAX_NX];
		double upd_P[RTK_MAX_NX * RTK_MAX_NX];

		if (geom_ok &&
		    kf_meas_update(s->base_ecef, pm, np, ppiv, dd_sat, dd_piv, n_dd,
				   r_b, new_x, new_P, upd_x, upd_P) == 0) {
			/* Commit EKF state */
			kf_committed = 1;
			s->kf_init = 1;
			s->kf_n_sv = np;
			for (int c = 0; c < RTK_NSYS; c++) {
				if (ppiv[c] >= 0) {
					s->prev_ppiv_valid[c] = 1;
					s->prev_ppiv_sat[c] = pm[ppiv[c]].sat_idx;
				} else {
					s->prev_ppiv_valid[c] = 0;
					s->prev_ppiv_sat[c] = 0;
				}
			}
			for (int i = 0; i < np; i++) {
				uint8_t sidx = pm[i].sat_idx;

				s->kf_sats[i] = sidx;
				s->prev_valid[sidx] = 1;
				s->prev_lock_b[sidx] = pm[i].lock_b;
				s->prev_lock_r[sidx] = pm[i].lock_r;
				s->prev_tow[sidx] = s->rover_obs.tow_s;
				s->prev_l_minus_p[sidx] = (pm[i].cp_r - pm[i].cp_b) -
							  (pm[i].pr_r - pm[i].pr_b) / pm[i].lambda_m;
			}
			memcpy(s->kf_x, upd_x, (size_t)new_nx * sizeof(double));
			memcpy(s->kf_P, upd_P, (size_t)(new_nx * new_nx) * sizeof(double));
			s->kf_last_ms = now_ms;
			s->kf_last_tow = s->rover_obs.tow_s;

			/* Form per-constellation DD float ambiguities a_hat */
			double a_hat[RTK_MAX_FILTER_SV];

			for (int i = 0; i < n_dd; i++)
				a_hat[i] = upd_x[3 + dd_sat[i]] - upd_x[3 + dd_piv[i]];

			double flt_rms = 999.0;
			int flt_ok = (eval_dd_phase_rms(s->base_ecef, upd_x, pm, ppiv,
							dd_sat, dd_piv, n_dd, r_b,
							a_hat, &flt_rms) == 0);
			double tr_p = upd_P[0 * new_nx + 0] +
				      upd_P[1 * new_nx + 1] +
				      upd_P[2 * new_nx + 2];

			rms_phase = flt_rms;
			if (flt_ok && flt_rms < 0.25 && tr_p < 4.0) {
				memcpy(b_best, upd_x, 3 * sizeof(double));
				sol_st = RTK_SOL_FLOAT;
				fix_q = 5;
				pos_std = sqrt(tr_p);
			}

			/* Step 3: Multi-Constellation LAMBDA Integer Ambiguity Resolution */
			if (n_dd >= 4 && tr_p < 2.25) {
				double Q_aa[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];
				double Q_ba[3 * RTK_MAX_FILTER_SV];

				for (int i = 0; i < n_dd; i++) {
					int si = dd_sat[i];
					int pi = dd_piv[i];

					for (int r = 0; r < 3; r++)
						Q_ba[r * n_dd + i] =
							upd_P[r * new_nx + (3 + si)] -
							upd_P[r * new_nx + (3 + pi)];
					for (int j = 0; j < n_dd; j++) {
						int sj = dd_sat[j];
						int pj = dd_piv[j];

						Q_aa[i * n_dd + j] =
							upd_P[(3 + si) * new_nx + (3 + sj)] -
							upd_P[(3 + si) * new_nx + (3 + pj)] -
							upd_P[(3 + pi) * new_nx + (3 + sj)] +
							upd_P[(3 + pi) * new_nx + (3 + pj)];
					}
				}
				for (int i = 0; i < n_dd; i++) {
					for (int j = i + 1; j < n_dd; j++) {
						double avg = 0.5 * (Q_aa[i * n_dd + j] +
								    Q_aa[j * n_dd + i]);

						Q_aa[i * n_dd + j] = avg;
						Q_aa[j * n_dd + i] = avg;
					}
				}

				double a_fix[RTK_MAX_FILTER_SV];
				double cand_ratio = 0.0;

				if (rtk_lambda_resolve(n_dd, a_hat, Q_aa, a_fix, &cand_ratio) == 0) {
					ratio = cand_ratio;
					if (cand_ratio >= RTK_RATIO_THRESH) {
						double da[RTK_MAX_FILTER_SV];
						double qinv_da[RTK_MAX_FILTER_SV];

						for (int i = 0; i < n_dd; i++)
							da[i] = a_hat[i] - a_fix[i];
						if (spd_solve_mat(Q_aa, n_dd, da, qinv_da, 1) == 0) {
							double b_fix[3];

							for (int r = 0; r < 3; r++) {
								double corr = 0.0;

								for (int i = 0; i < n_dd; i++)
									corr += Q_ba[r * n_dd + i] * qinv_da[i];
								b_fix[r] = upd_x[r] - corr;
							}
							double fx_rms = 999.0;

							if (eval_dd_phase_rms(s->base_ecef, b_fix, pm, ppiv,
									      dd_sat, dd_piv, n_dd, r_b,
									      a_fix, &fx_rms) == 0 &&
							    fx_rms < 0.05) {
								memcpy(b_best, b_fix, sizeof(b_fix));
								rms_phase = fx_rms;
								sol_st = RTK_SOL_FIXED;
								fix_q = 4;
								pos_std = fmax(fx_rms, 0.005);
							}
						}
					}
				}
			}
		}
	}
	if (!kf_committed) {
		memset(s->prev_ppiv_valid, 0, sizeof(s->prev_ppiv_valid));
		memset(s->prev_ppiv_sat, 0, sizeof(s->prev_ppiv_sat));
	}

	/* Populate final solution (strictly finite-checked) */
	double rover_ecef[3] = {
		s->base_ecef[0] + b_best[0],
		s->base_ecef[1] + b_best[1],
		s->base_ecef[2] + b_best[2],
	};
	double enu[3];

	rtk_ecef_to_enu(s->base_ecef, b_best, enu);
	double lat = 0.0, lon = 0.0, alt_e = 0.0;

	rtk_ecef_to_lla(rover_ecef, &lat, &lon, &alt_e);
	double blen = sqrt(enu[0] * enu[0] + enu[1] * enu[1] + enu[2] * enu[2]);

	if (!isfinite(lat) || !isfinite(lon) || !isfinite(alt_e) ||
	    !isfinite(enu[0]) || !isfinite(enu[1]) || !isfinite(enu[2]) ||
	    !isfinite(blen) || blen > MAX_BASE_M)
		return;

	s->sol.status = sol_st;
	s->sol.valid = 1;
	s->sol.fix_quality = fix_q;
	s->sol.pivot_prn = (primary_piv >= 0) ? m[primary_piv].prn : 0;
	memcpy(s->sol.rover_ecef, rover_ecef, sizeof(rover_ecef));
	s->sol.lat = lat;
	s->sol.lon = lon;
	s->sol.alt_ellip = alt_e;
	s->sol.alt_msl = s->have_geoid_sep ? (alt_e - s->geoid_sep_m) : alt_e;
	s->sol.de_m = enu[0];
	s->sol.dn_m = enu[1];
	s->sol.du_m = enu[2];
	s->sol.baseline_m = blen;
	s->sol.ratio = isfinite(ratio) ? ratio : 0.0;
	s->sol.rms_code_m = isfinite(rms_code) ? rms_code : 0.0;
	s->sol.rms_phase_m = isfinite(rms_phase) ? rms_phase : 0.0;
	s->sol.pos_std_m = isfinite(pos_std) ? pos_std : 0.0;
	s->sol.solved_ms = now_ms;
	if (is_re_eval) {
		if (s->pre_snap.last_status == RTK_SOL_FIXED && s->sol.epochs_fixed > 0)
			s->sol.epochs_fixed--;
		else if (s->pre_snap.last_status == RTK_SOL_FLOAT && s->sol.epochs_float > 0)
			s->sol.epochs_float--;
		else if (s->pre_snap.last_status == RTK_SOL_DGPS && s->sol.epochs_dgps > 0)
			s->sol.epochs_dgps--;
	} else {
		s->sol.epochs_solved++;
	}
	s->pre_snap.last_status = sol_st;
	if (sol_st == RTK_SOL_FIXED)
		s->sol.epochs_fixed++;
	else if (sol_st == RTK_SOL_FLOAT)
		s->sol.epochs_float++;
	else
		s->sol.epochs_dgps++;
}

/* ---- Public API ---- */

void rtk_solver_init(struct rtk_solver *s)
{
	if (!s)
		return;
	memset(s, 0, sizeof(*s));
	s->sol.status = RTK_SOL_IDLE;
}

void rtk_solver_reset_filter(struct rtk_solver *s)
{
	if (!s)
		return;
	s->kf_init = 0;
	s->kf_n_sv = 0;
	memset(s->kf_sats, 0, sizeof(s->kf_sats));
	memset(s->kf_x, 0, sizeof(s->kf_x));
	memset(s->kf_P, 0, sizeof(s->kf_P));
	memset(s->prev_valid, 0, sizeof(s->prev_valid));
	memset(s->prev_piv_valid, 0, sizeof(s->prev_piv_valid));
	memset(s->prev_piv_sat, 0, sizeof(s->prev_piv_sat));
	memset(s->prev_ppiv_valid, 0, sizeof(s->prev_ppiv_valid));
	memset(s->prev_ppiv_sat, 0, sizeof(s->prev_ppiv_sat));
	s->prev_piv_have_tow = 0;
	s->prev_piv_tow = 0.0;
	memset(&s->pre_snap, 0, sizeof(s->pre_snap));
	s->have_solved_pair = 0;
	s->kf_last_ms = 0;
	s->kf_last_tow = 0.0;
}

void rtk_solver_reset_base(struct rtk_solver *s)
{
	if (!s)
		return;
	s->have_arp = 0;
	s->arp_stn_id = 0;
	s->arp_rx_ms = 0;
	memset(s->base_ecef, 0, sizeof(s->base_ecef));
	s->base_lat = s->base_lon = s->base_alt_ellip = 0.0;
	memset(&s->base_obs, 0, sizeof(s->base_obs));
	memset(&s->base_framer, 0, sizeof(s->base_framer));
	s->have_solved_pair = 0;
	rtk_solver_reset_filter(s);
	s->sol.valid = 0;
	s->sol.fix_quality = 0;
	s->sol.have_base_arp = 0;
	s->sol.common_sats = 0;
	s->sol.common_gps = 0;
	s->sol.common_gal = 0;
	s->sol.common_bds = 0;
	s->sol.phase_sats = 0;
	s->sol.ratio = 0.0;
}

int rtk_solver_feed_frame(struct rtk_solver *s, const uint8_t *frame, size_t len,
			  int is_base, uint64_t now_ms)
{
	if (!s || !frame || len < 8 || frame[0] != 0xd3u)
		return -1;
	if ((frame[1] & 0xfcu) != 0)
		return -1;
	size_t plen = ((size_t)(frame[1] & 0x03u) << 8) | frame[2];

	if (len != 3 + plen + 3 || plen < 2)
		return -1;
	uint32_t calc = rtk_crc24q(frame, len - 3);
	uint32_t rx = ((uint32_t)frame[len - 3] << 16) |
		      ((uint32_t)frame[len - 2] << 8) |
		      (uint32_t)frame[len - 1];

	if (calc != rx)
		return -1;

	struct rtcm_bits b;

	bits_init(&b, frame + 3, plen);
	int mtype = (int)getbitu(&b, 12);

	if (b.err)
		return -1;
	if (is_base)
		s->base_frames++;

	switch (mtype) {
	case 1005:
	case 1006:
		return decode_rtcm_1005_1006(s, &b, mtype, is_base, now_ms);
	case 1019:
		return decode_rtcm_1019(s, &b, now_ms);
	case 1042:
		return decode_rtcm_1042(s, &b, now_ms);
	case 1045:
	case 1046:
		return decode_rtcm_1045_1046(s, &b, mtype, now_ms);
	case 1074:
	case 1077:
		return decode_rtcm_msm(s, &b, mtype, RTK_SYS_GPS, is_base, now_ms);
	case 1094:
	case 1097:
		return decode_rtcm_msm(s, &b, mtype, RTK_SYS_GAL, is_base, now_ms);
	case 1124:
	case 1127:
		return decode_rtcm_msm(s, &b, mtype, RTK_SYS_BDS, is_base, now_ms);
	default:
		/* RTCM 10403.3 §3.5.12: DF393 (MMB) spans ALL constellations in an epoch
		 * (e.g. AG3352Q emits 1077 MMB=1 -> 1087 MMB=1 -> 1097 MMB=1 -> 1127 MMB=1 -> 1117 MMB=0).
		 * Only clear dst->mmb when an unsupported MSM frame arrives with MMB=0 so
		 * Galileo (109x) and BeiDou (112x) frames following GLONASS (108x) merge cleanly. */
		if (mtype >= 1071 && mtype <= 1137 && (mtype % 10) >= 1 && (mtype % 10) <= 7) {
			uint32_t stn_id = getbitu(&b, 12);
			(void)getbitu(&b, 30); /* constellation epoch time */
			int mmb = (int)getbitu(&b, 1); /* DF393 MMB */

			if (!b.err && mmb == 0) {
				struct rtk_epoch_obs *dst = is_base ? &s->base_obs : &s->rover_obs;

				if (dst->valid && dst->mmb && dst->stn_id == (uint16_t)stn_id) {
					dst->mmb = 0;
					return mtype;
				}
			}
		}
		return 0;
	}
}

static void framer_resync_inplace(struct rtk_rtcm_framer *f, size_t start_idx)
{
	/* Shift buffered bytes left to the next 0xD3 preamble starting at start_idx, zero stack cost. */
	for (size_t k = start_idx; k < f->len; k++) {
		if (f->buf[k] == 0xd3u) {
			size_t rem = f->len - k;

			memmove(f->buf, f->buf + k, rem);
			f->len = rem;
			f->want = 0;
			f->active = 1;
			return;
		}
	}
	f->active = 0;
	f->len = 0;
	f->want = 0;
}

int rtk_solver_feed_base_bytes(struct rtk_solver *s, const uint8_t *data, size_t len,
			       uint64_t now_ms)
{
	if (!s || !data || len == 0)
		return 0;
	struct rtk_rtcm_framer *f = &s->base_framer;
	int decoded = 0;

	for (size_t i = 0; i < len; i++) {
		uint8_t byte = data[i];

		if (!f->active) {
			if (byte == 0xd3u) {
				f->active = 1;
				f->buf[0] = byte;
				f->len = 1;
				f->want = 0;
			}
			continue;
		}

		if (f->len >= sizeof(f->buf)) {
			framer_resync_inplace(f, 1);
			if (!f->active) {
				if (byte == 0xd3u) {
					f->active = 1;
					f->buf[0] = byte;
					f->len = 1;
					f->want = 0;
				}
				continue;
			}
		}
		f->buf[f->len++] = byte;

		/* Iteratively validate headers & CRCs, resyncing in-place on any bad header or bad CRC.
		 * Every continue strictly shrinks f->len, guaranteeing bounded O(len) completion. */
		while (f->active && f->len >= 3) {
			if (f->want == 0) {
				size_t plen = ((size_t)(f->buf[1] & 0x03u) << 8) | f->buf[2];
				size_t want = 3 + plen + 3;

				if ((f->buf[1] & 0xfcu) != 0 || plen < 2 || want > sizeof(f->buf)) {
					framer_resync_inplace(f, 1);
					continue;
				}
				f->want = want;
			}
			if (f->len < f->want)
				break;

			uint32_t calc = rtk_crc24q(f->buf, f->want - 3);
			uint32_t rx = ((uint32_t)f->buf[f->want - 3] << 16) |
				      ((uint32_t)f->buf[f->want - 2] << 8) |
				      (uint32_t)f->buf[f->want - 1];

			if (calc == rx) {
				f->frames++;
				f->bytes += f->want;
				int mt = rtk_solver_feed_frame(s, f->buf, f->want, 1, now_ms);

				if (mt >= 0)
					decoded++;
				if (mt > 0)
					solve_epoch(s, now_ms);
				framer_resync_inplace(f, f->want);
			} else {
				f->bad_crc++;
				framer_resync_inplace(f, 1);
			}
		}
	}
	return decoded;
}

int rtk_solver_feed_rover_frame(struct rtk_solver *s, const uint8_t *frame, size_t len,
				uint64_t now_ms)
{
	if (!s || !frame || len < 8)
		return 0;
	int mt = rtk_solver_feed_frame(s, frame, len, 0, now_ms);

	if (mt > 0) {
		uint64_t prev_solved = s->sol.epochs_solved;

		solve_epoch(s, now_ms);
		return (s->sol.epochs_solved > prev_solved) ? 1 : 0;
	}
	return 0;
}

void rtk_solver_tick(struct rtk_solver *s, int link_connected, int solver_enabled,
		     uint64_t now_ms)
{
	if (!s)
		return;
	if (!solver_enabled) {
		s->sol.status = RTK_SOL_IDLE;
		s->sol.valid = 0;
		s->sol.fix_quality = 0;
		return;
	}
	if (!link_connected) {
		s->sol.status = RTK_SOL_CONNECTING;
		s->sol.valid = 0;
		s->sol.fix_quality = 0;
		return;
	}
	/* Filtered NTRIP / str2str relays can strip trailing MSM frames without rewriting
	 * MMB=1; flush any pending MMB=1 epoch after 50 ms so solving never stalls. */
	int flushed = 0;

	if (s->base_obs.valid && s->base_obs.mmb && now_ms >= s->base_obs.rx_ms + 50u) {
		s->base_obs.mmb = 0;
		flushed = 1;
	}
	if (s->rover_obs.valid && s->rover_obs.mmb && now_ms >= s->rover_obs.rx_ms + 50u) {
		s->rover_obs.mmb = 0;
		flushed = 1;
	}
	if (flushed)
		solve_epoch(s, now_ms);

	/* Expire stale solution if base obs or solved epoch is older than RTK_STALE_OBS_MS */
	if (s->sol.valid &&
	    ((s->sol.solved_ms > 0 && now_ms > s->sol.solved_ms + RTK_STALE_OBS_MS) ||
	     (s->base_obs.valid && now_ms > s->base_obs.rx_ms + RTK_STALE_OBS_MS))) {
		s->sol.valid = 0;
		s->sol.fix_quality = 0;
		s->sol.status = RTK_SOL_WAIT_OBS;
		s->sol.common_sats = 0;
		s->sol.common_gps = 0;
		s->sol.common_gal = 0;
		s->sol.common_bds = 0;
		s->sol.phase_sats = 0;
		rtk_solver_reset_filter(s);
	}
	if (!s->sol.valid)
		s->sol.status = RTK_SOL_WAIT_OBS;
}

const char *rtk_status_name(enum rtk_sol_status st)
{
	switch (st) {
	case RTK_SOL_CONNECTING: return "CONNECTING";
	case RTK_SOL_WAIT_OBS:   return "WAIT_OBS";
	case RTK_SOL_DGPS:       return "DGPS";
	case RTK_SOL_FLOAT:      return "FLOAT";
	case RTK_SOL_FIXED:      return "FIXED";
	case RTK_SOL_IDLE:
	default:                 return "IDLE";
	}
}

int rtk_solver_eph_count(const struct rtk_solver *s)
{
	if (!s)
		return 0;
	int n = 0;

	for (int i = 0; i < RTK_MAX_SAT; i++) {
		if (s->eph[i].valid)
			n++;
	}
	return n;
}
