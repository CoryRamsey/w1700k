/* SPDX-License-Identifier: MIT
 * Zero-dependency NMEA 4.11 + Airoha $PAIR + RTCM 3.x (CRC-24Q) demuxer and parser.
 */
#define _GNU_SOURCE
#include "gpsd.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int gnss_clock_should_set(int *doubted, int64_t *by_ms, int64_t off_ms)
{
	const int64_t slack_ms = 250ll;
	int64_t apart = 0;

	if (!doubted || !by_ms)
		return 0;
	if (off_ms <= slack_ms && off_ms >= -slack_ms) {
		*doubted = 0;
		return 0;
	}
	if (*doubted && !__builtin_sub_overflow(off_ms, *by_ms, &apart) &&
	    apart <= slack_ms && apart >= -slack_ms) {
		*doubted = 0;
		return 1;
	}
	*doubted = 1;
	*by_ms = off_ms;
	return 0;
}

const char *gps_mode_name(enum gps_op_mode m)
{
	switch (m) {
	case GPS_MODE_STANDARD: return "standard";
	case GPS_MODE_RTK_MSM4: return "rtk_msm4";
	case GPS_MODE_RTK_MSM7: return "rtk_msm7";
	case GPS_MODE_RTK_BASE: return "rtk_base";
	case GPS_MODE_WAAS:
	default:                return "waas";
	}
}

int gps_mode_parse(const char *s, enum gps_op_mode *out)
{
	if (!s || !out) return -1;
	if (!strcmp(s, "waas"))     { *out = GPS_MODE_WAAS;     return 0; }
	if (!strcmp(s, "standard")) { *out = GPS_MODE_STANDARD; return 0; }
	if (!strcmp(s, "rtk_msm4")) { *out = GPS_MODE_RTK_MSM4; return 0; }
	if (!strcmp(s, "rtk_msm7")) { *out = GPS_MODE_RTK_MSM7; return 0; }
	if (!strcmp(s, "rtk_base")) { *out = GPS_MODE_RTK_BASE; return 0; }
	return -1;
}

const char *rtcm_msg_name(uint16_t t)
{
	switch (t) {
	case 1005: return "Station ARP (XYZ)";
	case 1006: return "Station ARP + Height";
	case 1019: return "GPS Ephemeris";
	case 1020: return "GLONASS Ephemeris";
	case 1042: return "BeiDou Ephemeris";
	case 1044: return "QZSS Ephemeris";
	case 1045: return "Galileo F/NAV Eph";
	case 1046: return "Galileo I/NAV Eph";
	case 1074: return "GPS MSM4";
	case 1075: return "GPS MSM5";
	case 1077: return "GPS MSM7";
	case 1084: return "GLONASS MSM4";
	case 1085: return "GLONASS MSM5";
	case 1087: return "GLONASS MSM7";
	case 1094: return "Galileo MSM4";
	case 1095: return "Galileo MSM5";
	case 1097: return "Galileo MSM7";
	case 1114: return "QZSS MSM4";
	case 1117: return "QZSS MSM7";
	case 1124: return "BeiDou MSM4";
	case 1125: return "BeiDou MSM5";
	case 1127: return "BeiDou MSM7";
	case 1230: return "GLONASS Code-Phase Bias";
	default:   return "RTCM3 Message";
	}
}

const char *nmea_sig_name(const char *talker, int sig_id)
{
	if (!talker) return "L1";
	if (!strcmp(talker, "GP")) {
		if (sig_id == 1) return "L1 C/A";
		if (sig_id == 6) return "L2C";
		if (sig_id == 7 || sig_id == 8) return "L5";
		return "L1";
	}
	if (!strcmp(talker, "GL")) return sig_id == 3 ? "G2" : "G1 OF";
	if (!strcmp(talker, "GA")) {
		if (sig_id == 7) return "E1 BC";
		if (sig_id == 1) return "E5a";
		if (sig_id == 2) return "E5b";
		return "E1";
	}
	if (!strcmp(talker, "GB") || !strcmp(talker, "BD")) {
		if (sig_id == 1) return "B1I";
		if (sig_id == 3) return "B1C";
		if (sig_id == 5) return "B2a";
		return "B1";
	}
	if (!strcmp(talker, "GQ")) return sig_id == 7 ? "L5" : "L1 C/A";
	return "L1";
}

const char *jam_band_name(int band)
{
	switch (band) {
	case 1:  return "GLONASS G1";
	case 2:  return "BeiDou B1I";
	default: return "GPS L1";
	}
}

double jam_band_center_mhz(int band)
{
	switch (band) {
	case 1:  return 1602.00;
	case 2:  return 1561.098;
	default: return 1575.42;
	}
}

uint8_t wf_db_to_q(double db)
{
	if (!isfinite(db))
		return 0;
	double scaled = (db + 6.0) * 4.0;

	if (scaled < 0.0)
		return 0;
	if (scaled > 255.0)
		return 255;
	return (uint8_t)llround(scaled);
}

float wf_q_to_db(uint8_t q)
{
	return -6.0f + (float)q * 0.25f;
}

void gnss_clear_waterfall(struct gnss_state *st)
{
	if (!st)
		return;
	memset(st->wf, 0, sizeof(st->wf));
	st->wf_seq = 0;
	st->dirty = 1;
}

void gnss_set_rtk_ref(struct gnss_state *st, double lat, double lon, double alt)
{
	if (!st)
		return;
	st->rtk_ref_custom = 1;
	st->rtk_ref_lat = lat;
	st->rtk_ref_lon = lon;
	st->rtk_ref_alt = alt;
	st->dirty = 1;
}

void gnss_reset_survey(struct gnss_state *st)
{
	st->survey_count = 0;
	st->survey_wsum = 0.0;
	st->survey_lat_w = st->survey_lon_w = st->survey_alt_w = 0.0;
	st->survey_lat = st->survey_lon = st->survey_alt = 0.0;
	st->survey_lat_min = st->survey_lat_max = 0.0;
	st->survey_lon_min = st->survey_lon_max = 0.0;
	st->survey_pt_head = 0;
	st->survey_pt_count = 0;
	st->rtk_head = 0;
	st->rtk_count = 0;
	st->rtk_sol_head = 0;
	st->rtk_sol_count = 0;
	st->rtk_ref_custom = 0;
	st->rtk_ref_lat = st->rtk_ref_lon = st->rtk_ref_alt = 0.0;
	st->dirty = 1;
}

void gnss_init(struct gnss_state *st)
{
	memset(st, 0, sizeof(*st));
	st->mode = GPS_MODE_WAAS;
	st->rate_ms = 1000;
	st->hw_sbas = -1;
	st->hw_dgps = -1;
	st->hw_rtcm_mode = -2;
	st->hw_rtcm_1005 = -1;
	st->hw_rtcm_ephem = -1;
	st->hw_aic = -1;
	st->last_ack.cmd_id = -1;
	st->jam_continuous = 0;
	st->jam_bands[0] = 0;
	st->jam_bands[1] = 1;
	st->jam_bands[2] = 2;
	st->jam_band_count = 3;
	st->jam_band_cursor = 0;
	st->jam_dwell_ms = 3000;
}

/* ---- RTCM 3.x CRC-24Q (poly 0x1864CFB) ---- */
static uint32_t rtcm_crc24q(const uint8_t *buf, size_t len)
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

static void handle_rtcm_frame(struct gnss_state *st, const uint8_t *frame, size_t total, uint64_t now_ms)
{
	if (total < 8)
		return;
	uint32_t calc = rtcm_crc24q(frame, total - 3);
	uint32_t got = ((uint32_t)frame[total - 3] << 16) |
		       ((uint32_t)frame[total - 2] << 8) |
		       (uint32_t)frame[total - 1];
	if (calc != got) {
		st->rtcm_bad_crc++;
		return;
	}
	uint16_t mtype = (uint16_t)(((uint16_t)frame[3] << 4) | ((frame[4] >> 4) & 0x0fu));

	st->rtcm_frames++;
	st->rtcm_bytes += total;
	st->dirty = 1;
	if (st->on_rtcm)
		st->on_rtcm(st->cb_ctx, frame, total);

	struct rtcm_stat *slot = NULL;
	for (int i = 0; i < GPSD_MAX_RTCM_TYPES; i++) {
		if (st->rtcm_types[i].used && st->rtcm_types[i].msg_type == mtype) {
			slot = &st->rtcm_types[i];
			break;
		}
		if (!st->rtcm_types[i].used && !slot)
			slot = &st->rtcm_types[i];
	}
	if (slot) {
		slot->used = 1;
		slot->msg_type = mtype;
		slot->count++;
		slot->last_len = (uint32_t)total;
		slot->last_ms = now_ms;
	}
}

/* ---- NMEA helpers ---- */
static int nmea_verify_checksum(const char *s, size_t *body_len_out)
{
	if (!s || s[0] != '$')
		return 0;
	const char *star = strchr(s + 1, '*');
	if (!star || !isxdigit((unsigned char)star[1]) || !isxdigit((unsigned char)star[2]))
		return 0;
	uint8_t x = 0;
	for (const char *p = s + 1; p < star; p++)
		x ^= (uint8_t)*p;
	char hex[3] = { star[1], star[2], 0 };
	unsigned long want = strtoul(hex, NULL, 16);
	if (x != (uint8_t)want)
		return 0;
	if (body_len_out)
		*body_len_out = (size_t)(star - (s + 1));
	return 1;
}

static int split_fields(char *buf, char *fields[], int max_f)
{
	int n = 0;
	char *p = buf;

	while (n < max_f) {
		fields[n++] = p;
		char *c = strchr(p, ',');
		if (!c)
			break;
		*c = '\0';
		p = c + 1;
	}
	return n;
}

static int parse_finite_double(const char *s, double *out)
{
	if (!s || !*s)
		return 0;
	char *end = NULL;
	double v = strtod(s, &end);

	if (end == s || *end != '\0' || !isfinite(v))
		return 0;
	*out = v;
	return 1;
}

static int parse_ddmm(const char *s, const char *hemi, double *out, double max_deg)
{
	if (!s || !*s || !hemi || !*hemi)
		return 0;
	if (max_deg <= 90.0) {
		if (*hemi != 'N' && *hemi != 'S')
			return 0;
	} else {
		if (*hemi != 'E' && *hemi != 'W')
			return 0;
	}
	char *end = NULL;
	double raw = strtod(s, &end);

	if (end == s || *end != '\0' || !isfinite(raw) || raw < 0.0 || raw > max_deg * 100.0)
		return 0;
	int deg = (int)(raw / 100.0);
	double mins = raw - (double)deg * 100.0;

	if (mins < 0.0 || mins >= 60.0)
		return 0;
	double v = (double)deg + mins / 60.0;

	if (!isfinite(v) || v > max_deg)
		return 0;
	if (*hemi == 'S' || *hemi == 'W')
		v = -v;
	*out = v;
	return 1;
}

static int parse_bounded_nonneg(const char *s, double max_val, double *out)
{
	if (!s || !*s)
		return 0;
	char *end = NULL;
	double v = strtod(s, &end);
	if (end == s || *end != '\0' || !isfinite(v) || v < 0.0 || v >= max_val)
		return 0;
	*out = v;
	return 1;
}

static void clear_fix_telemetry(struct gnss_state *st)
{
	st->have_fix = 0;
	st->have_clock_off = 0;
	st->clock_off_ms = 0;
	st->utc_epoch_ms = 0;
	st->last_utc_ms = 0;
	st->utc_date[0] = '\0';
	st->utc_time[0] = '\0';
	st->have_gst = 0;
	st->gst_rms = 0.0;
	st->gst_maj = 0.0;
	st->gst_min = 0.0;
	st->gst_orient = 0.0;
	st->gst_lat_sd = 0.0;
	st->gst_lon_sd = 0.0;
	st->gst_alt_sd = 0.0;
	st->have_epe = 0;
	st->epe_h = 0.0;
	st->epe_v = 0.0;
}

static void apply_epe(struct gnss_state *st, const char *fh, const char *fv)
{
	double h = 0.0, v = 0.0;

	/* AG3352Q emits 9999000.00 sentinel when unlocked; reject sentinels/negatives/NaN or no-fix. */
	if (st->have_fix &&
	    parse_bounded_nonneg(fh, 9999.0, &h) &&
	    parse_bounded_nonneg(fv, 9999.0, &v)) {
		st->epe_h = h;
		st->epe_v = v;
		st->have_epe = 1;
	} else {
		st->epe_h = 0.0;
		st->epe_v = 0.0;
		st->have_epe = 0;
	}
	st->dirty = 1;
}

static void format_utc_time(const char *hhmmss, char *out, size_t cap)
{
	if (!hhmmss || strlen(hhmmss) < 6)
		return;
	if (hhmmss[6] == '.' && hhmmss[7])
		snprintf(out, cap, "%.2s:%.2s:%.2s.%s", hhmmss, hhmmss + 2, hhmmss + 4, hhmmss + 7);
	else
		snprintf(out, cap, "%.2s:%.2s:%.2s", hhmmss, hhmmss + 2, hhmmss + 4);
}

static void update_survey(struct gnss_state *st)
{
	if (!st->have_fix || (fabs(st->lat) < 1e-6 && fabs(st->lon) < 1e-6))
		return;
	double hd = (st->hdop > 0.2 && st->hdop < 50.0) ? st->hdop : 2.0;
	double w = 1.0 / (hd * hd);

	if (st->survey_count == 0) {
		st->survey_lat_min = st->survey_lat_max = st->lat;
		st->survey_lon_min = st->survey_lon_max = st->lon;
	} else {
		if (st->lat < st->survey_lat_min) st->survey_lat_min = st->lat;
		if (st->lat > st->survey_lat_max) st->survey_lat_max = st->lat;
		if (st->lon < st->survey_lon_min) st->survey_lon_min = st->lon;
		if (st->lon > st->survey_lon_max) st->survey_lon_max = st->lon;
	}
	st->survey_count++;
	st->survey_wsum += w;
	st->survey_lat_w += w * st->lat;
	st->survey_lon_w += w * st->lon;
	if (st->have_alt)
		st->survey_alt_w += w * st->alt_msl;
	st->survey_lat = st->survey_lat_w / st->survey_wsum;
	st->survey_lon = st->survey_lon_w / st->survey_wsum;
	st->survey_alt = st->survey_alt_w / st->survey_wsum;

	/* Relative (dN, dE) in meters from current running survey mean */
	double cos_lat = cos(st->survey_lat * (3.14159265358979323846 / 180.0));
	float dn = (float)((st->lat - st->survey_lat) * 111319.5);
	float de = (float)((st->lon - st->survey_lon) * 111319.5 * cos_lat);
	st->survey_pts[st->survey_pt_head].dn_m = dn;
	st->survey_pts[st->survey_pt_head].de_m = de;
	st->survey_pt_head = (st->survey_pt_head + 1) % GPSD_SURVEY_PTS;
	if (st->survey_pt_count < GPSD_SURVEY_PTS)
		st->survey_pt_count++;
}

static void record_rtk_epoch(struct gnss_state *st, uint64_t now_ms, int have_pos)
{
	struct rtk_epoch *e = &st->rtk_hist[st->rtk_head];

	memset(e, 0, sizeof(*e));
	e->ts_ms = now_ms;
	e->fix_quality = (uint8_t)(st->fix_quality >= 0 && st->fix_quality <= 9 ? st->fix_quality : 0);
	e->fix_dims = (uint8_t)(st->fix_dims >= 1 && st->fix_dims <= 3 ? st->fix_dims : 1);
	e->sats_used = (uint8_t)(st->sats_used_gga > 255 ? 255 : (st->sats_used_gga < 0 ? 0 : st->sats_used_gga));
	e->hdop = (float)st->hdop;
	if (have_pos) {
		e->have_pos = 1;
		e->lat = st->lat;
		e->lon = st->lon;
		e->have_alt = st->have_alt ? 1 : 0;
		e->alt_msl = st->have_alt ? st->alt_msl : 0.0;
	}
	st->rtk_head = (st->rtk_head + 1) % GPSD_RTK_HIST;
	if (st->rtk_count < GPSD_RTK_HIST)
		st->rtk_count++;
}

void gnss_record_rtk_sol_epoch(struct gnss_state *st, uint64_t now_ms, int replace_last,
			       int fix_quality, int sats_used, double pos_std_m,
			       double lat, double lon, double alt_msl)
{
	if (!st || !isfinite(lat) || !isfinite(lon) || !isfinite(alt_msl))
		return;
	int idx = st->rtk_sol_head;

	if (replace_last && st->rtk_sol_count > 0) {
		idx = (st->rtk_sol_head - 1 + GPSD_RTK_HIST) % GPSD_RTK_HIST;
	} else {
		st->rtk_sol_head = (st->rtk_sol_head + 1) % GPSD_RTK_HIST;
		if (st->rtk_sol_count < GPSD_RTK_HIST)
			st->rtk_sol_count++;
	}
	struct rtk_epoch *e = &st->rtk_sol_hist[idx];

	memset(e, 0, sizeof(*e));
	e->ts_ms = now_ms;
	e->fix_quality = (uint8_t)(fix_quality >= 0 && fix_quality <= 9 ? fix_quality : 0);
	e->fix_dims = 3;
	e->sats_used = (uint8_t)(sats_used > 255 ? 255 : (sats_used < 0 ? 0 : sats_used));
	e->hdop = isfinite(pos_std_m) ? (float)pos_std_m : 0.0f;
	e->have_pos = 1;
	e->lat = lat;
	e->lon = lon;
	e->have_alt = 1;
	e->alt_msl = alt_msl;
}

static int fix_bucket(uint8_t q)
{
	if (q == 4) return 4; /* RTK Fix */
	if (q == 5) return 3; /* RTK Float */
	if (q == 2) return 2; /* WAAS / DGPS */
	if (q == 1) return 1; /* Standalone 3D/2D */
	return 0;             /* No Fix */
}

void gnss_compute_rtk_stats_buf(const struct rtk_epoch *hist, int head, int count,
				int ref_custom, double ref_lat, double ref_lon, double ref_alt,
				int use_survey_ref, double survey_lat, double survey_lon, double survey_alt,
				struct rtk_stats *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!hist || count <= 0)
		return;
	if (count > GPSD_RTK_HIST)
		count = GPSD_RTK_HIST;

	int n = count;
	int start = (head - n + GPSD_RTK_HIST) % GPSD_RTK_HIST;

	out->total_epochs = n;
	out->ref_custom = ref_custom;
	if (ref_custom) {
		out->ref_lat = ref_lat;
		out->ref_lon = ref_lon;
		out->ref_alt = ref_alt;
	} else if (use_survey_ref) {
		out->ref_lat = survey_lat;
		out->ref_lon = survey_lon;
		out->ref_alt = survey_alt;
	} else {
		/* Quality-weighted running mean (FIXED=100, FLOAT=10, DGPS/other=1) */
		double wsum = 0.0, slat = 0.0, slon = 0.0, salt = 0.0, walt = 0.0;

		for (int i = 0; i < n; i++) {
			const struct rtk_epoch *e = &hist[(start + i) % GPSD_RTK_HIST];

			if (!e->have_pos)
				continue;
			double w = (e->fix_quality == 4) ? 100.0 : (e->fix_quality == 5 ? 10.0 : 1.0);

			wsum += w;
			slat += w * e->lat;
			slon += w * e->lon;
			if (e->have_alt) {
				walt += w;
				salt += w * e->alt_msl;
			}
		}
		if (wsum > 0.0) {
			out->ref_lat = slat / wsum;
			out->ref_lon = slon / wsum;
			out->ref_alt = (walt > 0.0) ? (salt / walt) : 0.0;
		}
	}

	double cos_lat = cos(out->ref_lat * (3.14159265358979323846 / 180.0));
	float r2d[GPSD_RTK_HIST];
	int nv = 0, nu = 0;
	double sum_n2 = 0.0, sum_e2 = 0.0, sum_u2 = 0.0;
	double min_n = 0.0, max_n = 0.0, min_e = 0.0, max_e = 0.0, min_u = 0.0, max_u = 0.0;
	int prev_b = -1;

	for (int i = 0; i < n; i++) {
		const struct rtk_epoch *e = &hist[(start + i) % GPSD_RTK_HIST];
		int b = fix_bucket(e->fix_quality);

		out->fix_counts[b]++;
		if (prev_b >= 0 && b != prev_b)
			out->transitions++;
		prev_b = b;

		if (!e->have_pos)
			continue;
		double dn = (e->lat - out->ref_lat) * 111319.5;
		double de = (e->lon - out->ref_lon) * 111319.5 * cos_lat;
		double du = e->have_alt ? (e->alt_msl - out->ref_alt) : 0.0;
		double r = hypot(dn, de);

		if (nv == 0) {
			min_n = max_n = dn;
			min_e = max_e = de;
		} else {
			if (dn < min_n) min_n = dn;
			if (dn > max_n) max_n = dn;
			if (de < min_e) min_e = de;
			if (de > max_e) max_e = de;
		}
		if (e->have_alt) {
			if (nu == 0) {
				min_u = max_u = du;
			} else {
				if (du < min_u) min_u = du;
				if (du > max_u) max_u = du;
			}
			sum_u2 += du * du;
			nu++;
		}
		sum_n2 += dn * dn;
		sum_e2 += de * de;
		if (r > out->max_2d_m)
			out->max_2d_m = r;
		r2d[nv++] = (float)r;
		out->last_dn_m = dn;
		out->last_de_m = de;
		out->last_du_m = du;
	}
	out->valid_epochs = nv;
	if (nv <= 0)
		return;

	out->rms_n_m = sqrt(sum_n2 / (double)nv);
	out->rms_e_m = sqrt(sum_e2 / (double)nv);
	out->rms_u_m = nu > 0 ? sqrt(sum_u2 / (double)nu) : 0.0;
	out->rms_2d_m = sqrt((sum_n2 + sum_e2) / (double)nv);
	out->rms_3d_m = sqrt((sum_n2 + sum_e2 + (nu > 0 ? sum_u2 : 0.0)) / (double)nv);
	out->span_n_m = max_n - min_n;
	out->span_e_m = max_e - min_e;
	out->span_u_m = nu > 0 ? (max_u - min_u) : 0.0;

	/* Exact insertion sort of radial horizontal errors for CEP50 & CEP95 */
	for (int i = 1; i < nv; i++) {
		float key = r2d[i];
		int j = i - 1;

		while (j >= 0 && r2d[j] > key) {
			r2d[j + 1] = r2d[j];
			j--;
		}
		r2d[j + 1] = key;
	}
	int i50 = (nv - 1) / 2;
	int i95 = (int)ceil(0.95 * (double)nv) - 1;

	if (i95 < 0)
		i95 = 0;
	if (i95 >= nv)
		i95 = nv - 1;
	out->cep50_m = (double)r2d[i50];
	out->cep95_m = (double)r2d[i95];
}

void gnss_compute_rtk_stats(const struct gnss_state *st, struct rtk_stats *out)
{
	if (!st) {
		if (out)
			memset(out, 0, sizeof(*out));
		return;
	}
	gnss_compute_rtk_stats_buf(st->rtk_hist, st->rtk_head, st->rtk_count,
				   st->rtk_ref_custom, st->rtk_ref_lat, st->rtk_ref_lon, st->rtk_ref_alt,
				   st->survey_count > 0, st->survey_lat, st->survey_lon, st->survey_alt,
				   out);
}

static int talker_to_sysid(const char *t)
{
	if (!t) return 0;
	if (!strncmp(t, "GP", 2)) return 1;
	if (!strncmp(t, "GL", 2)) return 2;
	if (!strncmp(t, "GA", 2)) return 3;
	if (!strncmp(t, "GB", 2) || !strncmp(t, "BD", 2)) return 4;
	if (!strncmp(t, "GQ", 2) || !strncmp(t, "QZ", 2)) return 5;
	return 0;
}

static int is_sat_used(const struct gnss_state *st, const char *talker, int prn, uint64_t now_ms)
{
	int sid = talker_to_sysid(talker);
	for (int i = 0; i < 8; i++) {
		if (st->gsa[i].count <= 0) continue;
		if (now_ms > st->gsa[i].last_ms && now_ms - st->gsa[i].last_ms > 5000) continue;
		if (st->gsa[i].sys_id != 0 && sid != 0 && st->gsa[i].sys_id != sid) continue;
		for (int k = 0; k < st->gsa[i].count; k++) {
			if (st->gsa[i].prns[k] == prn)
				return 1;
		}
	}
	return 0;
}

static void refresh_sat_used_flags(struct gnss_state *st, uint64_t now_ms)
{
	for (int i = 0; i < GPSD_MAX_SATS; i++) {
		if (!st->sats[i].active) continue;
		st->sats[i].used = is_sat_used(st, st->sats[i].talker, st->sats[i].prn, now_ms);
	}
}

static void push_raw_tail(struct gnss_state *st, const char *line)
{
	size_t n = strlen(line);

	if (n >= GPSD_RAW_LINE_MAX)
		n = GPSD_RAW_LINE_MAX - 1;
	memcpy(st->raw_tail[st->raw_tail_head], line, n);
	st->raw_tail[st->raw_tail_head][n] = '\0';
	st->raw_tail_head = (st->raw_tail_head + 1) % GPSD_RAW_TAIL;
	if (st->raw_tail_count < GPSD_RAW_TAIL)
		st->raw_tail_count++;
}

static void recompute_jam_stats(struct gnss_state *st)
{
	uint16_t vals[GPSD_JAM_BINS];
	int n = 0;
	uint16_t peak = 0;
	int peak_slot = -1;

	for (int i = 0; i < GPSD_JAM_BINS; i++) {
		uint16_t v = st->jam_bins[i];
		if (v == 0)
			continue;
		vals[n++] = v;
		if (v > peak) {
			peak = v;
			peak_slot = i;
		}
	}
	st->jam_bin_count = n;
	if (n == 0) {
		st->jam_floor = 0;
		st->jam_peak = 0;
		st->jam_peak_mhz = 0.0;
		st->jam_peak_db = 0.0;
		return;
	}
	/* Insertion sort for exact median noise floor */
	for (int i = 1; i < n; i++) {
		uint16_t key = vals[i];
		int j = i - 1;
		while (j >= 0 && vals[j] > key) {
			vals[j + 1] = vals[j];
			j--;
		}
		vals[j + 1] = key;
	}
	st->jam_floor = vals[n / 2];
	st->jam_peak = peak;
	if (st->jam_floor > 0 && peak > 0)
		st->jam_peak_db = 20.0 * log10((double)peak / (double)st->jam_floor);
	else
		st->jam_peak_db = 0.0;

	int total_sw = st->jam_sweeps_total > 0 ? st->jam_sweeps_total : 10;
	if (peak_slot >= 0 && st->jam_start_hz > 0 && st->jam_step_hz > 0) {
		double span_hz = (double)total_sw * (double)st->jam_step_hz;
		double fhz = (double)st->jam_start_hz +
			     (((double)peak_slot + 0.5) / (double)GPSD_JAM_BINS) * span_hz;
		st->jam_peak_mhz = fhz / 1e6;
	} else {
		st->jam_peak_mhz = 0.0;
	}
}

void gnss_record_waterfall(struct gnss_state *st, uint64_t now_ms)
{
	if (!st || st->jam_recorded || st->jam_bin_count <= 0 || st->jam_floor == 0)
		return;
	int b = st->jam_band;

	if (b < 0 || b >= GPSD_WF_BANDS)
		b = 0;
	struct wf_band_ring *ring = &st->wf[b];
	struct wf_sweep *sw = &ring->rows[ring->head];

	memset(sw, 0, sizeof(*sw));
	sw->seq = ++st->wf_seq;
	sw->ts_ms = now_ms;
	sw->start_hz = st->jam_start_hz;
	sw->step_hz = st->jam_step_hz;
	sw->bw_hz = st->jam_bw_hz;
	sw->floor = st->jam_floor;
	sw->peak = st->jam_peak;
	sw->peak_mhz = (float)st->jam_peak_mhz;
	sw->peak_db = (float)st->jam_peak_db;
	sw->agc_valid = st->agc_valid ? 1 : 0;
	sw->agc_avg = st->agc_valid
		      ? (st->agc_adc[0] + st->agc_adc[1] + st->agc_adc[2] + st->agc_adc[3]) / 4
		      : 0;
	double fl = (double)st->jam_floor;

	for (int i = 0; i < GPSD_JAM_BINS; i++) {
		uint16_t v = st->jam_bins[i];
		double db = (v > 0 && fl > 0.0) ? 20.0 * log10((double)v / fl) : -6.0;

		sw->bins_q[i] = wf_db_to_q(db);
	}
	ring->head = (ring->head + 1) % GPSD_WF_DEPTH;
	if (ring->count < GPSD_WF_DEPTH)
		ring->count++;
	ring->last_ms = now_ms;
	ring->last_peak_db = sw->peak_db;
	ring->last_peak_mhz = sw->peak_mhz;
	st->jam_recorded = 1;
	st->dirty = 1;
	if (st->on_wf_sweep)
		st->on_wf_sweep(st->cb_ctx, b, sw);
}

static void handle_pair(struct gnss_state *st, char *f[], int nf, uint64_t now_ms)
{
	st->cnt_pair++;
	if (!strcmp(f[0], "PAIR001") && nf >= 3) {
		int cid = atoi(f[1]);
		int res = atoi(f[2]);
		st->last_ack.cmd_id = cid;
		st->last_ack.result = res;
		st->last_ack.last_ms = now_ms;
		if (st->on_ack)
			st->on_ack(st->cb_ctx, cid, res);
	} else if (!strcmp(f[0], "PAIR010") && nf >= 2) {
		int ptype = atoi(f[1]);
		int psys = (nf >= 3 && *f[2]) ? atoi(f[2]) : -1;
		int pwn = (nf >= 4 && *f[3]) ? atoi(f[3]) : -1;
		int ptow = (nf >= 5 && *f[4]) ? atoi(f[4]) : -1;

		st->pair010_count++;
		st->last_pair010_ms = now_ms;
		if (st->on_pair010)
			st->on_pair010(st->cb_ctx, ptype, psys, pwn, ptow);
	} else if (!strcmp(f[0], "PAIR021") && nf >= 4) {
		snprintf(st->fw_version, sizeof(st->fw_version), "%s", f[1]);
		snprintf(st->fw_band, sizeof(st->fw_band), "%s", f[2]);
		snprintf(st->fw_nav, sizeof(st->fw_nav), "%s", f[3]);
	} else if (!strcmp(f[0], "PAIR051") && nf >= 2) {
		st->hw_rate_ms = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIR067") && nf >= 7) {
		for (int i = 0; i < 6; i++)
			st->constellations[i] = atoi(f[1 + i]);
		st->have_constellations = 1;
	} else if (!strcmp(f[0], "PAIR075") && nf >= 2) {
		st->hw_aic = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIR401") && nf >= 2) {
		st->hw_dgps = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIR411") && nf >= 2) {
		st->hw_sbas = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIR433") && nf >= 2) {
		st->hw_rtcm_mode = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIR435") && nf >= 2) {
		st->hw_rtcm_1005 = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIR437") && nf >= 2) {
		st->hw_rtcm_ephem = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIR865") && nf >= 2) {
		st->hw_baud = atoi(f[1]);
	} else if (!strcmp(f[0], "PAIREPE") && nf >= 3) {
		st->cnt_epe++;
		apply_epe(st, f[1], f[2]);
	} else if (!strcmp(f[0], "PAIRAGC") && nf >= 9) {
		st->agc_tick = (uint32_t)strtoul(f[1], NULL, 10);
		int sum = 0;
		for (int i = 0; i < 4; i++) {
			st->agc_adc[i] = atoi(f[2 + i]);
			sum += st->agc_adc[i];
		}
		st->agc_lna = (int)strtol(f[6], NULL, 16);
		st->agc_pga = (int)strtol(f[7], NULL, 16);
		st->agc_lock = (int)strtol(f[8], NULL, 16);
		st->agc_valid = 1;
		st->agc_last_ms = now_ms;
		int avg = sum / 4;
		if (avg < 0) avg = 0;
		if (avg > 65535) avg = 65535;
		st->agc_hist[st->agc_hist_head] = (uint16_t)avg;
		st->agc_hist_head = (st->agc_hist_head + 1) % GPSD_AGC_HIST;
		if (st->agc_hist_count < GPSD_AGC_HIST)
			st->agc_hist_count++;
	} else if (!strcmp(f[0], "PAIRJAM") && nf >= 2) {
		int kind = atoi(f[1]);
		if (!st->jam_want_scan) {
			/* Ignore trailing $PAIRJAM after scan completion/cancel so looping
			 * AG3352Q output cannot re-arm jam_scanning or wipe jam_bins.
			 * If we were not in scan mode at all (e.g. post-crash restart), notify
			 * the daemon so it can recover the receiver via $PAIR004. */
			if (!st->jam_in_scan_mode && st->on_unexpected_jam &&
			    (kind == 1 || kind == 2 || kind == 3 || kind == 4))
				st->on_unexpected_jam(st->cb_ctx);
			return;
		}
		if (kind == 1 && nf >= 8) {
			/* $PAIRJAM,1,<count>,<start_hz>,<num_sweeps>,<step_hz>,<bw_hz>,<band> */
			uint64_t start_hz = strtoull(f[3], NULL, 10);
			int rx_band = st->jam_band;
			if (start_hz > 0) {
				if (start_hz < 1568000000ULL)
					rx_band = 2; /* BeiDou B1I */
				else if (start_hz < 1590000000ULL)
					rx_band = 0; /* GPS L1 */
				else
					rx_band = 1; /* GLONASS G1 */
				/* Reject stale in-flight $PAIRJAM,1 from a previous band */
				if (st->jam_in_scan_mode && rx_band != st->jam_band)
					return;
			}
			st->jam_start_hz = start_hz;
			st->jam_sweeps_total = atoi(f[4]);
			if (st->jam_sweeps_total < 1)
				st->jam_sweeps_total = 10;
			else if (st->jam_sweeps_total > 100)
				st->jam_sweeps_total = 100;
			st->jam_step_hz = (uint32_t)strtoul(f[5], NULL, 10);
			st->jam_bw_hz = (uint32_t)strtoul(f[6], NULL, 10);
			st->jam_band = rx_band;
			memset(st->jam_bins, 0, sizeof(st->jam_bins));
			st->jam_bin_count = 0;
			st->jam_sweeps_done = 0;
			st->jam_floor = 0;
			st->jam_peak = 0;
			st->jam_peak_mhz = 0.0;
			st->jam_peak_db = 0.0;
			st->jam_scanning = 1;
			st->jam_got_hdr = 1;
			st->jam_err = 0;
			st->jam_recorded = 0;
			st->jam_seq_stride = (st->jam_band == 1) ? 5 : 10;
			st->jam_req_ms = now_ms;
		} else if (kind == 2 && nf >= 4) {
			/* $PAIRJAM,2,<seq>,<b0>,<b1>,... (5 chunks/sweep, 231 bins/sweep).
			 * GPS L1 / BDS B1I use seq stride 10 (1..5, 11..15, ...);
			 * GLONASS G1 uses seq stride 5 (1..5, 6..10, 11..15, ...). */
			static const int chunk_offs[5] = { 0, 49, 98, 147, 195 };
			if (!st->jam_scanning || !st->jam_got_hdr)
				return;
			int seq = atoi(f[2]);
			if (seq >= 1) {
				if (st->jam_seq_stride != 5 && seq >= 6 && seq <= 10)
					st->jam_seq_stride = 5;
				int stride = (st->jam_seq_stride == 5) ? 5 : 10;
				int sweep = (seq - 1) / stride;
				int chunk = (seq - 1) % stride;
				int total_sw = st->jam_sweeps_total > 0 ? st->jam_sweeps_total : 10;
				if (sweep >= total_sw) {
					/* Firmware keeps sweeping past total_sw in mode 2; stop cleanly */
					st->jam_sweeps_done = total_sw;
					st->jam_scanning = 0;
					st->jam_want_scan = 0;
					st->jam_got_hdr = 0;
					st->jam_err = 0;
					st->jam_last_ms = now_ms;
					recompute_jam_stats(st);
					gnss_record_waterfall(st, now_ms);
					if (st->on_jam_done)
						st->on_jam_done(st->cb_ctx);
				} else if (chunk >= 0 && chunk < 5) {
					int base = sweep * 231 + chunk_offs[chunk];
					int total_raw = total_sw * 231;
					for (int k = 3; k < nf; k++) {
						int v = atoi(f[k]);
						if (v < 1) v = 1;
						if (v > 65535) v = 65535;
						int raw_idx = base + (k - 3);
						int slot = (int)(((uint64_t)raw_idx * GPSD_JAM_BINS) /
								 (uint64_t)total_raw);
						if (slot >= 0 && slot < GPSD_JAM_BINS &&
						    (uint16_t)v > st->jam_bins[slot]) {
							st->jam_bins[slot] = (uint16_t)v;
						}
					}
					if (sweep + 1 > st->jam_sweeps_done)
						st->jam_sweeps_done = sweep + 1;
					st->jam_req_ms = now_ms;
					st->jam_last_ms = now_ms;
					recompute_jam_stats(st);
					if (sweep == total_sw - 1 && chunk == 4) {
						st->jam_scanning = 0;
						st->jam_want_scan = 0;
						st->jam_got_hdr = 0;
						st->jam_err = 0;
						gnss_record_waterfall(st, now_ms);
						if (st->on_jam_done)
							st->on_jam_done(st->cb_ctx);
					}
				}
			}
		} else if (kind == 0) {
			if (!st->jam_scanning || !st->jam_got_hdr)
				return;

			st->jam_scanning = 0;
			st->jam_want_scan = 0;
			st->jam_got_hdr = 0;
			st->jam_err = 0;
			st->jam_last_ms = now_ms;
			recompute_jam_stats(st);
			gnss_record_waterfall(st, now_ms);
			if (st->on_jam_done)
				st->on_jam_done(st->cb_ctx);
		} else if (kind == 4) {
			/* On AG3352Q V2.6.0, $PAIRJAM,4 is an interleaved tuning/busy heartbeat on
			 * GLONASS G1 & BeiDou B1I (both before $PAIRJAM,1 and between sweeps) —
			 * ignore without aborting so the 25 s scan timeout handles stuck scans. */
		}
	}
	st->dirty = 1;
}

static void parse_nmea_fields(struct gnss_state *st, const char *line, size_t blen, uint64_t now_ms)
{
	char copy[512];
	if (blen >= sizeof(copy))
		blen = sizeof(copy) - 1;
	memcpy(copy, line + 1, blen);
	copy[blen] = '\0';

	char *f[64];
	int nf = split_fields(copy, f, 64);
	if (nf < 1)
		return;

	if (strncmp(f[0], "PAIR", 4) == 0) {
		handle_pair(st, f, nf, now_ms);
		return;
	}
	if (strlen(f[0]) < 5)
		return;

	const char *talker = f[0];
	const char *kind = f[0] + 2;

	if (!strcmp(kind, "GGA") && nf >= 12) {
		double tmp = 0.0;

		st->cnt_gga++;
		st->fix_quality = *f[6] ? atoi(f[6]) : 0;
		st->sats_used_gga = *f[7] ? atoi(f[7]) : 0;
		if (parse_finite_double(f[8], &tmp) && tmp >= 0.0) st->hdop = tmp;
		if (parse_finite_double(f[9], &tmp)) { st->alt_msl = tmp; st->have_alt = 1; }
		if (parse_finite_double(f[11], &tmp)) { st->geoid_sep = tmp; st->have_geoid = 1; }
		double lat = 0, lon = 0;
		if (st->fix_quality >= 1 && st->fix_quality <= 5 &&
		    parse_ddmm(f[2], f[3], &lat, 90.0) && parse_ddmm(f[4], f[5], &lon, 180.0)) {
			format_utc_time(f[1], st->utc_time, sizeof(st->utc_time));
			st->lat = lat;
			st->lon = lon;
			st->have_fix = 1;
			st->last_fix_ms = now_ms;
			update_survey(st);
			record_rtk_epoch(st, now_ms, 1);
		} else if (st->fix_quality == 0) {
			clear_fix_telemetry(st);
			record_rtk_epoch(st, now_ms, 0);
		}
		st->dirty = 1;
	} else if (!strcmp(kind, "RMC") && nf >= 10) {
		double tmp = 0.0;

		st->cnt_rmc++;
		st->rmc_valid = (f[2][0] == 'A');
		if (!st->rmc_valid) {
			if (st->have_fix && st->fix_quality >= 1 && st->fix_quality <= 5) {
				/* Marginal indoor lock: GGA already reported a valid fix while RMC
				 * is still 'V'. Preserve have_fix/position/time/GST/EPE and clear
				 * only RMC-derived date/clock offset so 1980 epochs never leak. */
				st->utc_date[0] = '\0';
				st->utc_epoch_ms = 0;
				st->last_utc_ms = 0;
				st->have_clock_off = 0;
				st->clock_off_ms = 0;
			} else {
				clear_fix_telemetry(st);
			}
		} else {
			format_utc_time(f[1], st->utc_time, sizeof(st->utc_time));
			double lat = 0, lon = 0;
			if (parse_ddmm(f[3], f[4], &lat, 90.0) && parse_ddmm(f[5], f[6], &lon, 180.0)) {
				st->lat = lat;
				st->lon = lon;
				st->have_fix = 1;
				st->last_fix_ms = now_ms;
			}
		}
		if (parse_finite_double(f[7], &tmp) && tmp >= 0.0) {
			st->speed_knots = tmp;
			st->speed_kmh = st->speed_knots * 1.852;
			st->speed_ms = st->speed_knots * 0.514444;
		}
		if (parse_finite_double(f[8], &tmp)) {
			st->course_true = tmp;
			st->have_course = 1;
		}
		if (st->rmc_valid && strlen(f[9]) == 6 &&
		    isdigit((unsigned char)f[9][0]) && isdigit((unsigned char)f[9][1]) &&
		    isdigit((unsigned char)f[9][2]) && isdigit((unsigned char)f[9][3]) &&
		    isdigit((unsigned char)f[9][4]) && isdigit((unsigned char)f[9][5])) {
			int dd = (f[9][0] - '0') * 10 + (f[9][1] - '0');
			int mm = (f[9][2] - '0') * 10 + (f[9][3] - '0');
			int raw_yy = (f[9][4] - '0') * 10 + (f[9][5] - '0');
			int yy = (raw_yy >= 80) ? (1900 + raw_yy) : (2000 + raw_yy);
			if (yy >= 2024 && yy < 2080 && mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31) {
				snprintf(st->utc_date, sizeof(st->utc_date), "%04d-%02d-%02d", yy, mm, dd);
				if (strlen(f[1]) >= 6 &&
				    isdigit((unsigned char)f[1][0]) && isdigit((unsigned char)f[1][1]) &&
				    isdigit((unsigned char)f[1][2]) && isdigit((unsigned char)f[1][3]) &&
				    isdigit((unsigned char)f[1][4]) && isdigit((unsigned char)f[1][5])) {
					struct tm tm;
					memset(&tm, 0, sizeof(tm));
					tm.tm_year = yy - 1900;
					tm.tm_mon = mm - 1;
					tm.tm_mday = dd;
					tm.tm_hour = (f[1][0] - '0') * 10 + (f[1][1] - '0');
					tm.tm_min = (f[1][2] - '0') * 10 + (f[1][3] - '0');
					tm.tm_sec = (f[1][4] - '0') * 10 + (f[1][5] - '0');
					if (tm.tm_hour <= 23 && tm.tm_min <= 59 && tm.tm_sec <= 60) {
						time_t sec = timegm(&tm);
						int ms = 0;
						if (f[1][6] == '.' && f[1][7]) {
							double frac = strtod(f[1] + 6, NULL);
							if (isfinite(frac) && frac >= 0.0 && frac < 1.0)
								ms = (int)llround(frac * 1000.0);
							if (ms > 999)
								ms = 999;
						}
						if (sec > 1704067200 && sec < 3471292800LL) {
							st->utc_epoch_ms = (int64_t)sec * 1000ll + ms;
							st->last_utc_ms = now_ms;
							struct timespec sys_ts;
							clock_gettime(CLOCK_REALTIME, &sys_ts);
							int64_t sys_ms = (int64_t)sys_ts.tv_sec * 1000ll + sys_ts.tv_nsec / 1000000ll;
							st->clock_off_ms = sys_ms - st->utc_epoch_ms;
							st->have_clock_off = 1;
							if (st->on_utc_fix)
								st->on_utc_fix(st->cb_ctx, st->utc_epoch_ms,
									       st->utc_epoch_ms - sys_ms);
						}
					}
				}
			} else {
				st->utc_date[0] = '\0';
				st->utc_epoch_ms = 0;
				st->last_utc_ms = 0;
				st->have_clock_off = 0;
				st->clock_off_ms = 0;
			}
		} else if (st->rmc_valid) {
			st->utc_date[0] = '\0';
			st->utc_epoch_ms = 0;
			st->last_utc_ms = 0;
			st->have_clock_off = 0;
			st->clock_off_ms = 0;
		}
		st->dirty = 1;
	} else if (!strcmp(kind, "GSA") && nf >= 18) {
		double tmp = 0.0;

		st->cnt_gsa++;
		int dims = *f[2] ? atoi(f[2]) : 1;
		if (dims >= 1 && dims <= 3)
			st->fix_dims = dims;
		if (parse_finite_double(f[15], &tmp) && tmp >= 0.0) st->pdop = tmp;
		if (parse_finite_double(f[16], &tmp) && tmp >= 0.0) st->hdop = tmp;
		if (parse_finite_double(f[17], &tmp) && tmp >= 0.0) st->vdop = tmp;
		int sys_id = (nf >= 19 && *f[18]) ? atoi(f[18]) : talker_to_sysid(talker);
		if (sys_id >= 0 && sys_id < 8) {
			st->gsa[sys_id].sys_id = sys_id;
			st->gsa[sys_id].count = 0;
			st->gsa[sys_id].last_ms = now_ms;
			for (int k = 3; k <= 14; k++) {
				if (*f[k]) {
					int prn = atoi(f[k]);
					if (prn > 0)
						st->gsa[sys_id].prns[st->gsa[sys_id].count++] = prn;
				}
			}
			refresh_sat_used_flags(st, now_ms);
		}
		st->dirty = 1;
	} else if (!strcmp(kind, "GSV") && nf >= 4) {
		st->cnt_gsv++;
		int total_msgs = atoi(f[1]);
		int msg_nr = atoi(f[2]);
		int total_sats = atoi(f[3]);
		if (total_msgs < 1 || msg_nr < 1 || msg_nr > total_msgs)
			return;
		int rem = total_sats - (msg_nr - 1) * 4;
		if (rem < 0) rem = 0;
		if (rem > 4) rem = 4;
		/* NMEA 4.11 trailing signal ID sits after the `rem` 4-field sat tuples */
		int sig_idx = 4 + rem * 4;
		int sig_id = (nf > sig_idx && *f[sig_idx]) ? atoi(f[sig_idx]) : 0;
		char tk[3] = { talker[0], talker[1], '\0' };

		for (int i = 0; i < rem; i++) {
			int base = 4 + i * 4;
			if (base + 3 >= nf || !*f[base])
				continue;
			int prn = atoi(f[base]);
			if (prn <= 0)
				continue;
			int elev = *f[base + 1] ? atoi(f[base + 1]) : -1;
			int azim = *f[base + 2] ? atoi(f[base + 2]) : -1;
			int snr = *f[base + 3] ? atoi(f[base + 3]) : -1;

			struct sat_info *slot = NULL;
			for (int s = 0; s < GPSD_MAX_SATS; s++) {
				if (st->sats[s].active &&
				    st->sats[s].prn == prn &&
				    st->sats[s].sig_id == sig_id &&
				    strcmp(st->sats[s].talker, tk) == 0) {
					slot = &st->sats[s];
					break;
				}
				if (!st->sats[s].active && !slot)
					slot = &st->sats[s];
			}
			if (slot) {
				slot->active = 1;
				memcpy(slot->talker, tk, 3);
				slot->prn = prn;
				slot->sig_id = sig_id;
				slot->elev = elev;
				slot->azim = azim;
				slot->snr = snr;
				slot->used = is_sat_used(st, tk, prn, now_ms);
				slot->last_ms = now_ms;
			}
		}
		st->dirty = 1;
	} else if (!strcmp(kind, "GST") && nf >= 9) {
		st->cnt_gst++;
		double rms = 0.0, maj = 0.0, minv = 0.0, orient = 0.0;
		double lat_sd = 0.0, lon_sd = 0.0, alt_sd = 0.0;
		/* AG3352Q emits 99999 sentinels when unlocked; reject sentinels/negatives/NaN or no-fix. */
		int ok = st->have_fix &&
			 parse_bounded_nonneg(f[6], 9999.0, &lat_sd) &&
			 parse_bounded_nonneg(f[7], 9999.0, &lon_sd);

		if (ok && *f[2] && !parse_bounded_nonneg(f[2], 9999.0, &rms))
			ok = 0;
		if (ok && *f[3] && !parse_bounded_nonneg(f[3], 9999.0, &maj))
			ok = 0;
		if (ok && *f[4] && !parse_bounded_nonneg(f[4], 9999.0, &minv))
			ok = 0;
		if (ok && *f[5]) {
			char *end = NULL;
			double v = strtod(f[5], &end);
			if (end == f[5] || *end != '\0' || !isfinite(v) || v < 0.0 || v > 360.0)
				ok = 0;
			else
				orient = v;
		}
		if (ok && *f[8] && !parse_bounded_nonneg(f[8], 9999.0, &alt_sd))
			ok = 0;

		if (ok) {
			st->gst_rms = rms;
			st->gst_maj = maj;
			st->gst_min = minv;
			st->gst_orient = orient;
			st->gst_lat_sd = lat_sd;
			st->gst_lon_sd = lon_sd;
			st->gst_alt_sd = alt_sd;
			st->have_gst = 1;
		} else {
			st->gst_rms = 0.0;
			st->gst_maj = 0.0;
			st->gst_min = 0.0;
			st->gst_orient = 0.0;
			st->gst_lat_sd = 0.0;
			st->gst_lon_sd = 0.0;
			st->gst_alt_sd = 0.0;
			st->have_gst = 0;
		}
		st->dirty = 1;
	} else if (!strcmp(kind, "VTG") && nf >= 8) {
		double tmp = 0.0;

		st->cnt_vtg++;
		if (parse_finite_double(f[1], &tmp)) { st->course_true = tmp; st->have_course = 1; }
		if (parse_finite_double(f[3], &tmp)) st->course_mag = tmp;
		if (parse_finite_double(f[5], &tmp) && tmp >= 0.0) st->speed_knots = tmp;
		if (parse_finite_double(f[7], &tmp) && tmp >= 0.0) { st->speed_kmh = tmp; st->speed_ms = st->speed_kmh / 3.6; }
	} else if (!strcmp(kind, "ZDA") && nf >= 5) {
		st->cnt_zda++;
		if (*f[2] && *f[3] && *f[4]) {
			int yy = atoi(f[4]), mo = atoi(f[3]), da = atoi(f[2]);
			if ((st->have_fix || st->rmc_valid) &&
			    yy >= 2024 && yy < 2080 && mo >= 1 && mo <= 12 && da >= 1 && da <= 31) {
				format_utc_time(f[1], st->utc_time, sizeof(st->utc_time));
				snprintf(st->utc_date, sizeof(st->utc_date), "%04d-%02d-%02d",
					 yy, mo, da);
			} else if (yy < 2024 || yy >= 2080) {
				st->utc_date[0] = '\0';
				st->utc_epoch_ms = 0;
				st->last_utc_ms = 0;
				st->have_clock_off = 0;
				st->clock_off_ms = 0;
			}
		}
		st->dirty = 1;
	} else if (!strcmp(kind, "GLL")) {
		st->cnt_gll++;
	} else if (!strcmp(kind, "EPE") && nf >= 3) {
		st->cnt_epe++;
		apply_epe(st, f[1], f[2]);
	}
}

static void handle_nmea_line(struct gnss_state *st, const char *line, uint64_t now_ms)
{
	/* Ignore Airoha binary 0x232b ($+#) packets interleaved during $PAIR392 jam scans */
	if (line[0] == '$' && line[1] == '+' && line[2] == '#')
		return;
	size_t blen = 0;
	if (!nmea_verify_checksum(line, &blen)) {
		if (!st->jam_scanning)
			st->nmea_bad_csum++;
		return;
	}
	st->nmea_sentences++;
	if (strncmp(line, "$PAIRJAM,2,", 11) != 0 && strncmp(line, "$PAIRJAM,3,", 11) != 0)
		push_raw_tail(st, line);
	parse_nmea_fields(st, line, blen, now_ms);
	/* Forward clean NMEA after parsing (so system clock sync runs before consumers see RMC). */
	if (st->on_nmea &&
	    strncmp(line, "$PAIRAGC", 8) != 0 &&
	    strncmp(line, "$PAIRJAM", 8) != 0)
		st->on_nmea(st->cb_ctx, line, strlen(line));
}

void gnss_feed(struct gnss_state *st, const uint8_t *data, size_t len, uint64_t now_ms)
{
	st->last_rx_ms = now_ms;
	for (size_t i = 0; i < len; i++) {
		uint8_t b = data[i];

		if (st->in_rtcm) {
			st->rtcm_buf[st->rtcm_len++] = b;
			if (st->rtcm_len == 3) {
				if ((st->rtcm_buf[1] & 0xfcu) != 0) {
					/* False 0xD3 sync, abort RTCM frame */
					st->in_rtcm = 0;
					st->rtcm_len = 0;
					continue;
				}
				size_t plen = ((size_t)(st->rtcm_buf[1] & 0x03u) << 8) | st->rtcm_buf[2];
				st->rtcm_want = 3 + plen + 3;
				if (st->rtcm_want > sizeof(st->rtcm_buf) || plen < 2) {
					st->in_rtcm = 0;
					st->rtcm_len = 0;
				}
			} else if (st->rtcm_len >= 3 && st->rtcm_len >= st->rtcm_want) {
				handle_rtcm_frame(st, st->rtcm_buf, st->rtcm_len, now_ms);
				st->in_rtcm = 0;
				st->rtcm_len = 0;
			}
			continue;
		}

		if (b == 0xd3u && !st->nmea_active && !st->jam_scanning) {
			st->in_rtcm = 1;
			st->rtcm_buf[0] = b;
			st->rtcm_len = 1;
			st->rtcm_want = 0;
			continue;
		}

		if (b == '$') {
			st->nmea_active = 1;
			st->nmea_len = 0;
			st->nmea_buf[st->nmea_len++] = '$';
		} else if (st->nmea_active) {
			if (b == '\r' || b == '\n') {
				st->nmea_buf[st->nmea_len] = '\0';
				if (st->nmea_len >= 6)
					handle_nmea_line(st, st->nmea_buf, now_ms);
				st->nmea_active = 0;
				st->nmea_len = 0;
			} else if (st->nmea_len + 1 < sizeof(st->nmea_buf)) {
				st->nmea_buf[st->nmea_len++] = (char)b;
			} else {
				st->nmea_active = 0;
				st->nmea_len = 0;
				if (!st->jam_scanning)
					st->nmea_bad_csum++;
			}
		}
	}
}

void gnss_prune_sats(struct gnss_state *st, uint64_t now_ms)
{
	for (int i = 0; i < GPSD_MAX_SATS; i++) {
		if (st->sats[i].active && now_ms > st->sats[i].last_ms && now_ms - st->sats[i].last_ms > 6000) {
			st->sats[i].active = 0;
			st->dirty = 1;
		}
	}
}
