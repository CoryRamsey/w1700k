// SPDX-License-Identifier: MIT
/*
 * C unit tests for w1700k-fpvd (T2-01):
 *   1. Channel table bounds & lookups (48 x 5.8 GHz + 16 x 2.4 GHz = 64 ch)
 *   2. Real synthetic NTSC FM modulation -> demod -> H/V sync lock -> luma bars -> JPEG
 *   3. Real synthetic PAL FM modulation -> demod -> H/V sync lock -> PAL detect -> JPEG
 *   4. Negative scanner check (unmodulated CW & noise -> video_detected == 0)
 *   5. Dual-RX diversity selection (strong Ch1 vs noisy Ch0)
 *   6. MT7996 14-bit slice unpack (1-RX & 2-RX sign extension)
 *   7. HTTP JSON control parser validation & rejection
 */
#include "fpv.h"
#include "hw/mt7996/iq_format.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_jpeg_sof0(const uint8_t *jpg, size_t len, int *w_out, int *h_out, int *comp_out)
{
	if (len < 20 || jpg[0] != 0xff || jpg[1] != 0xd8 ||
	    jpg[len - 2] != 0xff || jpg[len - 1] != 0xd9)
		return -1;
	size_t i = 2;

	while (i + 4 <= len) {
		if (jpg[i] != 0xff)
			return -1;
		while (i < len && jpg[i] == 0xff)
			i++;
		if (i >= len)
			return -1;
		uint8_t marker = jpg[i++];

		if (marker == 0xd9 || marker == 0xda)
			break;
		if (i + 2 > len)
			return -1;
		uint16_t slen = (uint16_t)(((uint16_t)jpg[i] << 8) | jpg[i + 1]);

		if (slen < 2 || i + slen > len)
			return -1;
		if (marker == 0xc0 && slen >= 9) {
			*h_out = ((int)jpg[i + 3] << 8) | jpg[i + 4];
			*w_out = ((int)jpg[i + 5] << 8) | jpg[i + 6];
			*comp_out = jpg[i + 7];
			return 0;
		}
		i += slen;
	}
	return -1;
}

static void test_channels(void)
{
	assert(fpv_channel_count() == 64);
	int count_5g = 0, count_2g = 0;

	for (int i = 0; i < fpv_channel_count(); i++) {
		const struct fpv_channel *ch = fpv_channel_at(i);

		assert(ch != NULL);
		assert(fpv_freq_valid(ch->band, (double)ch->freq_mhz));
		if (ch->band == 1)
			count_5g++;
		else if (ch->band == 0)
			count_2g++;
	}
	assert(count_5g == 48);
	assert(count_2g == 16);

	const struct fpv_channel *r4 = fpv_channel_find("r4");

	assert(r4 != NULL && r4->band == 1 && r4->freq_mhz == 5769);
	const struct fpv_channel *g3 = fpv_channel_find("2G3");

	assert(g3 != NULL && g3->band == 0 && g3->freq_mhz == 2450);
	assert(fpv_channel_find("Z9") == NULL);
	assert(!fpv_freq_valid(0, 5800.0));
	assert(!fpv_freq_valid(1, 2450.0));
	assert(!fpv_freq_valid(2, 6000.0));
}

static void test_fm_pipeline_std(int std, int color)
{
	struct fpv_demod *d = calloc(1, sizeof(*d));
	struct fpv_frame *fr = calloc(1, sizeof(*fr));
	int16_t *iq = malloc(16384 * 2 * sizeof(int16_t));
	uint8_t *jpg = malloc(FPV_MAX_JPEG_BYTES);

	assert(d && fr && iq && jpg);
	assert(fpv_demod_init(d, FPV_STD_AUTO, color) == 0);

	struct fpv_synth_state s;

	fpv_synth_init(&s, std, color, std == FPV_STD_PAL ? "F2" : "R4", std == FPV_STD_PAL ? 5760 : 5769);

	int got_frames = 0;

	/* Feed ~3 full fields (~1,200,000 IQ pairs @ 20 Msps) */
	for (int blk = 0; blk < 75; blk++) {
		fpv_synth_generate_iq20(&s, iq, 16384);
		fpv_demod_feed_iq20(d, iq, NULL, 16384, 0);
		if (fpv_demod_take_frame(d, fr))
			got_frames++;
	}

	assert(got_frames >= 2);
	assert(d->hsync_locked == 1);
	assert(d->vsync_locked == 1);
	assert(d->detected_std == std);

	/* Verify H-sync autocorrelation scanner identifies the exact standard */
	struct fpv_hsync_result hr;

	assert(d->scan_ring_filled == 1);
	fpv_detect_hsync(d->scan_ring, d->scan_ring_cap, &hr);
	assert(hr.video_detected == 1);
	assert(hr.detected_std == std);
	assert(hr.best_score >= 0.35f);

	/* Verify SMPTE luminance gradient (left white bar > right black bar on middle scanlines) */
	long left_sum = 0, right_sum = 0;

	for (int y = 90; y < 110; y++) {
		for (int x = 10; x < 30; x++)
			left_sum += fr->y[y * FPV_FRAME_W + x];
		for (int x = 290; x < 310; x++)
			right_sum += fr->y[y * FPV_FRAME_W + x];
	}
	assert(left_sum > right_sum + 20000);

	/* Verify Baseline JPEG output */
	size_t jlen = fpv_jpeg_encode(fr->y, fr->u, fr->v, fr->width, fr->height,
				      color, 80, jpg, FPV_MAX_JPEG_BYTES);
	int w = 0, h = 0, comp = 0;

	assert(jlen > 500 && jlen < FPV_MAX_JPEG_BYTES);
	assert(parse_jpeg_sof0(jpg, jlen, &w, &h, &comp) == 0);
	assert(w == FPV_FRAME_W && h == FPV_FRAME_H);
	assert(comp == (color ? 3 : 1));

	fpv_demod_free(d);
	free(d);
	free(fr);
	free(iq);
	free(jpg);
}

/*
 * Regression: chroma axes against a hand-built NTSC signal (not fpv_synth, so a shared
 * sign error cannot hide): C = U*sin(wt) + V*cos(wt), burst = -sin(wt). Left half of the
 * picture carries +V only (red), right half +U only (blue).
 */
static void test_ntsc_chroma_axes(void)
{
	struct fpv_demod *d = calloc(1, sizeof(*d));
	struct fpv_frame *fr = calloc(1, sizeof(*fr));
	int16_t *iq = malloc(1271 * 2 * sizeof(int16_t));
	const double w = 2.0 * 3.14159265358979323846 * FPV_NTSC_SC_HZ / FPV_FM_FS_HZ;
	const double rad_per_v = 2.0 * 3.14159265358979323846 * 4000000.0 / FPV_FM_FS_HZ;
	double ph = 0.0;
	int got = 0;

	assert(d && fr && iq);
	assert(fpv_demod_init(d, FPV_STD_NTSC, 1) == 0);
	for (int field = 0; field < 4; field++) {
		for (int l = 0; l < 262; l++) {
			for (int p = 0; p < 1271; p++) {
				double v = 0.0;

				if (l < 3)
					v = (p % 635 < 540) ? -0.30 : 0.0;
				else if (p < 94)
					v = -0.30;
				else if (p >= 106 && p < 156)
					v = -0.15 * sin(w * p);
				else if (p >= 210 && p < 1234 && l >= 20 && l < 20 + FPV_FRAME_H)
					v = 0.50 + ((p < 722) ? 0.25 * cos(w * p) : 0.25 * sin(w * p));
				ph += v * rad_per_v;
				iq[2 * p] = (int16_t)(4800.0 * cos(ph));
				iq[2 * p + 1] = (int16_t)(4800.0 * sin(ph));
			}
			fpv_demod_feed_iq20(d, iq, NULL, 1271, 0);
			if (fpv_demod_take_frame(d, fr))
				got++;
		}
	}
	assert(got >= 2 && d->hsync_locked == 1);

	long lu = 0, lv = 0, ru = 0, rv = 0;
	int n = 0;

	for (int y = 40; y < 80; y++) {
		for (int x = 20; x < 60; x++, n++) {
			lu += fr->u[y * (FPV_FRAME_W / 2) + x];
			lv += fr->v[y * (FPV_FRAME_W / 2) + x];
			ru += fr->u[y * (FPV_FRAME_W / 2) + x + 80];
			rv += fr->v[y * (FPV_FRAME_W / 2) + x + 80];
		}
	}
	lu /= n; lv /= n; ru /= n; rv /= n;
	assert(lv > 128 + 20 && labs(lu - 128) < 12); /* +V only: red, not green */
	assert(ru > 128 + 20 && labs(rv - 128) < 12); /* +U only: blue */

	fpv_demod_free(d);
	free(d);
	free(fr);
	free(iq);
}

/*
 * Regression: a receiver DC offset stronger than the carrier (LO on the channel centre)
 * must not capture the discriminator.
 */
static void test_dc_offset_rejection(void)
{
	struct fpv_demod *d = calloc(1, sizeof(*d));
	struct fpv_frame *fr = calloc(1, sizeof(*fr));
	int16_t *iq = malloc(16384 * 2 * sizeof(int16_t));
	struct fpv_synth_state s;
	int got = 0;

	assert(d && fr && iq);
	assert(fpv_demod_init(d, FPV_STD_AUTO, 1) == 0);
	fpv_synth_init(&s, FPV_STD_NTSC, 1, "R8", 5917);
	for (int blk = 0; blk < 75; blk++) {
		fpv_synth_generate_iq20(&s, iq, 16384);
		for (int i = 0; i < 16384; i++) {
			iq[2 * i] = (int16_t)(iq[2 * i] + 2500);       /* |DC| = 6500 > 4800 carrier */
			iq[2 * i + 1] = (int16_t)(iq[2 * i + 1] - 6000);
		}
		fpv_demod_feed_iq20(d, iq, NULL, 16384, 0);
		if (fpv_demod_take_frame(d, fr))
			got++;
	}
	assert(got >= 2);
	assert(d->hsync_locked == 1);
	assert(d->vsync_locked == 1);

	long left_sum = 0, right_sum = 0;

	for (int y = 90; y < 110; y++) {
		for (int x = 10; x < 30; x++)
			left_sum += fr->y[y * FPV_FRAME_W + x];
		for (int x = 290; x < 310; x++)
			right_sum += fr->y[y * FPV_FRAME_W + x];
	}
	assert(left_sum > right_sum + 20000);

	fpv_demod_free(d);
	free(d);
	free(fr);
	free(iq);
}

static void test_negative_noise_and_cw(void)
{
	float *buf = calloc(20000, sizeof(float));

	assert(buf != NULL);
	/* Pure DC / unmodulated CW */
	for (int i = 0; i < 20000; i++)
		buf[i] = 0.05f;
	struct fpv_hsync_result hr;

	fpv_detect_hsync(buf, 20000, &hr);
	assert(hr.video_detected == 0);

	/* Deterministic white noise */
	uint32_t rng = 0x12345678u;

	for (int i = 0; i < 20000; i++) {
		rng = rng * 1664525u + 1013904223u;
		buf[i] = ((float)(rng >> 16) / 32768.0f) - 1.0f;
	}
	fpv_detect_hsync(buf, 20000, &hr);
	assert(hr.video_detected == 0);
	free(buf);
}

static void test_dual_rx_diversity_and_unpack(void)
{
	/* Verify 14-bit sign extension in single-RX and dual-RX slice unpack */
	uint8_t *slice = calloc(1, FPV_SLICE_BYTES);
	int16_t *c0 = malloc(FPV_SLICE_SAMPLES * 2 * sizeof(int16_t));
	int16_t *c1 = malloc(FPV_SLICE_SAMPLES * 2 * sizeof(int16_t));

	assert(slice && c0 && c1);
	uint32_t *w = (uint32_t *)slice;

	/*
	 * Verify 14-bit sign extension & hardware beat layout per include/hw/mt7996/iq_format.h:
	 *   - I in [29:16], Q in [13:0] via MT7996_IQ_WORD(i, q)
	 *   - Dual-RX 128-bit beat: [w0, w1 = path 0 t, t+1; w2, w3 = path 1 t, t+1]
	 */
	w[0] = MT7996_IQ_WORD(1234, -2345);
	w[1] = MT7996_IQ_WORD(-8192, 8191);
	w[2] = MT7996_IQ_WORD(-500, 700);
	w[3] = MT7996_IQ_WORD(4095, -4096);
	int n1 = 0, n2 = 0;

	fpv_unpack_mt7996_slice(slice, c0, NULL, 0, &n1);
	assert(n1 == FPV_SLICE_SAMPLES);
	assert(c0[0] == 1234 && c0[1] == -2345);
	assert(c0[2] == -8192 && c0[3] == 8191);

	fpv_unpack_mt7996_slice(slice, c0, c1, 1, &n2);
	assert(n2 == FPV_SLICE_SAMPLES / 2);
	assert(c0[0] == 1234 && c0[1] == -2345);
	assert(c0[2] == -8192 && c0[3] == 8191);
	assert(c1[0] == -500 && c1[1] == 700);
	assert(c1[2] == 4095 && c1[3] == -4096);

	/* Dual-RX diversity: weak noise on Ch0, strong NTSC FM signal on Ch1 */
	struct fpv_demod *d = calloc(1, sizeof(*d));
	struct fpv_frame *fr = calloc(1, sizeof(*fr));
	int16_t *weak = calloc(16384 * 2, sizeof(int16_t));
	int16_t *strong = malloc(16384 * 2 * sizeof(int16_t));

	assert(d && fr && weak && strong);
	assert(fpv_demod_init(d, FPV_STD_NTSC, 0) == 0);
	struct fpv_synth_state s;

	fpv_synth_init(&s, FPV_STD_NTSC, 0, "R1", 5658);
	int frames = 0;

	for (int b = 0; b < 50; b++) {
		fpv_synth_generate_iq20(&s, strong, 16384);
		fpv_demod_feed_iq20(d, weak, strong, 16384, 1);
		if (fpv_demod_take_frame(d, fr))
			frames++;
	}
	assert(d->active_ch == 1);
	assert(d->hsync_locked == 1);
	assert(frames >= 1);

	fpv_demod_free(d);
	free(d);
	free(fr);
	free(weak);
	free(strong);
	free(slice);
	free(c0);
	free(c1);
}

static void test_http_control_validation(void)
{
	struct fpv_app *app = calloc(1, sizeof(*app));
	char err[160];

	assert(app != NULL);
	pthread_mutex_init(&app->cfg_lock, NULL);
	app->band = 1;
	app->freq_mhz = 5769;
	snprintf(app->channel_id, sizeof(app->channel_id), "R4");
	app->jpeg_quality = 78;

	/* Valid transitions */
	assert(fpv_http_apply_control_json(app, "{\"channel\":\"2G3\",\"standard\":\"pal\",\"color\":false,\"diversity\":true,\"quality\":85}", err, sizeof(err)) == 0);
	assert(app->band == 0 && app->freq_mhz == 2450 && strcmp(app->channel_id, "2G3") == 0);
	assert(app->req_std == FPV_STD_PAL && app->color_mode == 0 && app->diversity == 1 && app->jpeg_quality == 85);

	/* Rejections */
	assert(fpv_http_apply_control_json(app, "{\"channel\":\"NOPE\"}", err, sizeof(err)) != 0);
	assert(fpv_http_apply_control_json(app, "{\"freq_mhz\":9999}", err, sizeof(err)) != 0);
	assert(fpv_http_apply_control_json(app, "{\"band\":2}", err, sizeof(err)) != 0);
	assert(fpv_http_apply_control_json(app, "{\"standard\":\"secam\"}", err, sizeof(err)) != 0);
	assert(fpv_http_apply_control_json(app, "{\"quality\":5}", err, sizeof(err)) != 0);
	assert(fpv_http_apply_control_json(app, "not json", err, sizeof(err)) != 0);

	pthread_mutex_destroy(&app->cfg_lock);
	free(app);
}

int main(void)
{
	test_channels();
	test_fm_pipeline_std(FPV_STD_NTSC, 1);
	test_fm_pipeline_std(FPV_STD_NTSC, 0);
	test_fm_pipeline_std(FPV_STD_PAL, 1);
	test_ntsc_chroma_axes();
	test_dc_offset_rejection();
	test_negative_noise_and_cw();
	test_dual_rx_diversity_and_unpack();
	test_http_control_validation();
	puts("fpv_check: ALL PASS");
	return 0;
}
