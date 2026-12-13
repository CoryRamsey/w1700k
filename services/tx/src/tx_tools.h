/* SPDX-License-Identifier: MIT
 * Full-duplex ARM + DSP RF tools and compatible SDR TX network server.
 */
#ifndef TX_TOOLS_H
#define TX_TOOLS_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include "radio_tx_hal.h"
#include "selftest.h"

/* Helper: detect current RX capture sample rate (40 MHz at BW20, 80 MHz at BW40, 160 MHz at BW80) */
static double detect_rx_fs(const struct radio_io *io, uint32_t band)
{
	uint32_t mux = 0;
	if (!r32(io, 0x830ad448u + (band << 20), &mux)) {
		uint32_t m = (mux >> 16) & 3u;
		return (double)(40000000u << (3u - m));
	}
	return 40e6;
}

/* =========================================================================
 * 1. BENCH: DSP vs WM vs MEM_DMA (DSP0/1/2) vs Host CTL streaming
 * ========================================================================= */
static int cmd_bench(const struct radio_io *io, uint32_t band)
{
	if (band > 2u) return -1;
	if (wm_unlock_guarded(io, 0) || stage_wm_helper(io) || dsp_boot_tx(io, band))
		return -1;
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(band);

	w32(io, dtcm + 0x0cu, 0x8308fc08u);
	w32(io, dtcm + 0x10u, 0x00000c00u);
	w32(io, dtcm + 0x60u, 8192u);
	w32(io, dtcm + 0x08u, DSP_CMD_BENCH);
	usleep(100000);
	uint32_t sw_cyc = 0, buf_cyc = 0, paced_cyc = 0;
	r32(io, dtcm + 0x64u, &sw_cyc);
	r32(io, dtcm + 0x68u, &buf_cyc);
	r32(io, dtcm + 0x6cu, &paced_cyc);
	printf("DSP%u (640 MHz) -> BN+0xfc08 (8192 samples):\n", band);
	printf("  unrolled sw:       %u cyc (%.2f cyc/samp -> %.3f Msps)\n",
	       sw_cyc, sw_cyc / 8192.0, 640.0 / (sw_cyc / 8192.0));
	printf("  DTCM lw + reg sw:  %u cyc (%.2f cyc/samp -> %.3f Msps)\n",
	       buf_cyc, buf_cyc / 8192.0, 640.0 / (buf_cyc / 8192.0));
	printf("  rdcycle paced:     %u cyc (%.2f cyc/samp -> %.3f Msps)\n",
	       paced_cyc, paced_cyc / 8192.0, 640.0 / (paced_cyc / 8192.0));

	uint32_t wm_cyc = 0;
	if (!wm_call(io, WM_HELPER_CODE_ADDR, 2u, 0x8308fc08u + (band << 20), 8192u, &wm_cyc) && wm_cyc > 0) {
		printf("WM (720 MHz) -> 0x%08x (8192 samples):\n", 0x8308fc08u + (band << 20));
		printf("  unrolled sw:       %u cyc (%.2f cyc/samp -> %.3f Msps)\n",
		       wm_cyc, wm_cyc / 8192.0, 720.0 / (wm_cyc / 8192.0));
	}

	printf("MEM_DMA 4096 B (ULM1 patch SRAM -> DSP0/1/2 DTCM):\n");
	for (uint32_t b = 0; b < 3; b++) {
		uint32_t dst = MT7996_DSP_MCU_DTCM(b) + 0x1000u;
		uint32_t cyc = 0;
		if (!wm_call(io, WM_HELPER_CODE_ADDR, 3u, dst, 4096u, &cyc) && !(cyc & 0x80000000u) && cyc > 0) {
			double us = (double)cyc / 720.0;
			printf("  -> DSP%u DTCM: %u cyc (%.2f us -> %.1f MB/s = %.1f Msps)\n",
			       b, cyc, us, 4096.0 / us, 1024.0 / us);
		}
	}

	static uint32_t dummy[WM_HELPER_MAX_WORDS];
	for (unsigned i = 0; i < WM_HELPER_MAX_WORDS; i++) dummy[i] = 0x00000c00u;
	double t0 = now_sec();
	unsigned bursts = 32;
	for (unsigned i = 0; i < bursts; i++)
		if (fast_write_words(io, dtcm + 0x100u, dummy, WM_HELPER_MAX_WORDS)) return -1;
	double dt = now_sec() - t0;
	if (dt <= 0.0) dt = 1e-6;
	double nwords = (double)bursts * WM_HELPER_MAX_WORDS;
	printf("Host CTL -> Patch SRAM -> WM memcpy -> DSP%u DTCM (%.1f KiB):\n", band, nwords * 4.0 / 1024.0);
	printf("  32-bit IQ:  %.3f Msps (%.2f MB/s)\n", nwords / dt / 1e6, nwords * 4.0 / dt / 1e6);
	printf("  8-bit x2:   %.3f Msps (packed cs8 via PLAY_RING_I8)\n", 2.0 * nwords / dt / 1e6);
	return 0;
}

/* =========================================================================
 * 2. AUTOCAL: Closed-Loop ARM+DSP TX LO Leakage & IQ Imbalance Calibrator
 * ========================================================================= */
struct autocal_result {
	double fs_rx;
	double before_sig_db;
	double before_imrr_db;
	double before_lo_dbc;
	double after_sig_db;
	double after_imrr_db;
	double after_lo_dbc;
	int32_t i_bias;
	int32_t q_bias;
	int32_t iq_gain;
	int32_t iq_phase;
};

static int run_autocal_loopback(struct dev *d, const struct radio_io *io,
				uint32_t band, double freq_mhz,
				struct autocal_result *out)
{
	if (!d || !io || !out || band > 2u) return -1;
	memset(out, 0, sizeof(*out));
	uint32_t rd_unlock = 0;
	if (wm_verify_lpbk_guard(io, &rd_unlock) != 0) return -1;
	if (stage_wm_helper(io) || dsp_boot_tx(io, band)) return -1;
	if (freq_mhz > 0.0) {
		struct radio_err err = { "" };
		uint64_t hz = (uint64_t)llround(freq_mhz * 1e6);
		radio_rf(io, MT7996_PROBE_CTL_RF_TUNE, band, (uint32_t)hz, (uint32_t)(hz >> 32), NULL, &err);
	}
	double fs_rx = detect_rx_fs(io, band);
	out->fs_rx = fs_rx;
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(band);

	if (adie_loopback_enable_guarded(io, band) != 0) {
		adie_loopback_disable(io, band);
		return -1;
	}
	if (tx_dfe_arm(io, band, 0x1u, 0x00000c00u, 0) != 0) {
		tx_dfe_disarm(io, band);
		adie_loopback_disable(io, band);
		return -1;
	}

	/* Run DSP LIVE_NCO at +1.250 MHz @ 5.000 Msps (period = 128, zero slip!) */
	double fs_tx = 5.0e6, f_tone = 1.25e6;
	int32_t i_bias = 0, q_bias = -1024, gq = 16384, pq = 0;
	w32(io, dtcm + 0x0cu, 0x8308fc08u);
	w32(io, dtcm + 0x10u, 0x00000c00u);
	w32(io, dtcm + 0x14u, 128u); /* 5.000 Msps */
	w32(io, dtcm + 0x30u, (uint32_t)i_bias);
	w32(io, dtcm + 0x34u, (uint32_t)q_bias);
	w32(io, dtcm + 0x38u, (uint32_t)gq);
	w32(io, dtcm + 0x3cu, (uint32_t)pq);
	w32(io, dtcm + 0x40u, 600u);
	w32(io, dtcm + 0x44u, (uint32_t)llround((f_tone / fs_tx) * 4294967296.0));
	w32(io, dtcm + 0x08u, DSP_CMD_LIVE_NCO);

	int rc = -1;
	double sig_db = 0, img_db = 0, dc_db = 0;
	uint32_t *buf = NULL;
	int n = rx_capture_buf(d, io, band, 8, &buf, NULL);
	if (n < 4096 || !buf) { free(buf); goto out; }
	dft_tone(buf, n, fs_rx, +f_tone, &sig_db, NULL);
	dft_tone(buf, n, fs_rx, -f_tone, &img_db, NULL);
	dft_tone(buf, n, fs_rx, 0.0,     &dc_db,  NULL);
	free(buf);
	out->before_sig_db = sig_db;
	out->before_imrr_db = sig_db - img_db;
	out->before_lo_dbc = dc_db - sig_db;

	/* Phase 1: Optimize IQ Gain & Phase (coordinate descent on IMRR) */
	int steps_iq[4] = { 256, 64, 16, 4 };
	double best_img = img_db;
	for (int s = 0; s < 4 && !g_stop; s++) {
		int step = steps_iq[s];
		for (int axis = 0; axis < 2; axis++) {
			for (int dir = -1; dir <= 1; dir += 2) {
				int32_t tgq = gq + (axis == 0 ? dir * step : 0);
				int32_t tpq = pq + (axis == 1 ? dir * step : 0);
				w32(io, dtcm + 0x38u, (uint32_t)tgq);
				w32(io, dtcm + 0x3cu, (uint32_t)tpq);
				usleep(5000);
				buf = NULL;
				n = rx_capture_buf(d, io, band, 8, &buf, NULL);
				if (n < 4096 || !buf) { free(buf); continue; }
				double im = 0;
				dft_tone(buf, n, fs_rx, -f_tone, &im, NULL);
				free(buf);
				if (im < best_img - 0.15) {
					best_img = im;
					gq = tgq; pq = tpq;
				} else {
					w32(io, dtcm + 0x38u, (uint32_t)gq);
					w32(io, dtcm + 0x3cu, (uint32_t)pq);
				}
			}
		}
	}

	/* Phase 2: Optimize DC/LO Leakage (i_bias, q_bias) */
	int steps_dc[4] = { 16, 4, 2, 1 };
	double best_dc = dc_db;
	for (int s = 0; s < 4 && !g_stop; s++) {
		int step = steps_dc[s];
		for (int axis = 0; axis < 2; axis++) {
			for (int dir = -1; dir <= 1; dir += 2) {
				int32_t tib = i_bias + (axis == 0 ? dir * step : 0);
				int32_t tqb = q_bias + (axis == 1 ? dir * step : 0);
				w32(io, dtcm + 0x30u, (uint32_t)tib);
				w32(io, dtcm + 0x34u, (uint32_t)tqb);
				usleep(5000);
				buf = NULL;
				n = rx_capture_buf(d, io, band, 8, &buf, NULL);
				if (n < 4096 || !buf) { free(buf); continue; }
				double dc = 0;
				dft_tone(buf, n, fs_rx, 0.0, &dc, NULL);
				free(buf);
				if (dc < best_dc - 0.2) {
					best_dc = dc;
					i_bias = tib; q_bias = tqb;
				} else {
					w32(io, dtcm + 0x30u, (uint32_t)i_bias);
					w32(io, dtcm + 0x34u, (uint32_t)q_bias);
				}
			}
		}
	}

	/* Final verification capture */
	buf = NULL;
	n = rx_capture_buf(d, io, band, 16, &buf, NULL);
	if (n >= 4096 && buf) {
		dft_tone(buf, n, fs_rx, +f_tone, &sig_db, NULL);
		dft_tone(buf, n, fs_rx, -f_tone, &img_db, NULL);
		dft_tone(buf, n, fs_rx, 0.0,     &dc_db,  NULL);
		free(buf);
		out->after_sig_db = sig_db;
		out->after_imrr_db = sig_db - img_db;
		out->after_lo_dbc = dc_db - sig_db;
		out->i_bias = i_bias;
		out->q_bias = q_bias;
		out->iq_gain = gq;
		out->iq_phase = pq;
		rc = 0;
	} else {
		free(buf);
	}
out:
	w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
	tx_dfe_disarm(io, band);
	adie_loopback_disable(io, band);
	return rc;
}

static int cmd_autocal(struct dev *d, const struct radio_io *io, uint32_t band, double freq_mhz)
{
	struct autocal_result r;
	if (run_autocal_loopback(d, io, band, freq_mhz, &r) != 0)
		return -1;
	printf("AUTOCAL Band %u (fs_rx=%.0f Msps, f_tone=+1.25 MHz, loopback ePA OFF):\n", band, r.fs_rx / 1e6);
	printf("  BEFORE: Sig=%+.1f dB | IMRR=%.1f dB | LO/DC=%+.1f dBc  (ib=0 qb=-1024 gq=16384 pq=0)\n",
	       r.before_sig_db, r.before_imrr_db, r.before_lo_dbc);
	printf("  AFTER:  Sig=%+.1f dB | IMRR=%.1f dB | LO/DC=%+.1f dBc  (ib=%d qb=%d gq=%d pq=%d)\n",
	       r.after_sig_db, r.after_imrr_db, r.after_lo_dbc, r.i_bias, r.q_bias, r.iq_gain, r.iq_phase);
	printf("  CLI args: --i-trim %d --q-trim %d --iq-gain %d --iq-phase %d\n",
	       r.i_bias, r.q_bias + 1024, r.iq_gain, r.iq_phase);
	return 0;
}

/* =========================================================================
 * 3. VNA: Full-Duplex Vector Loopback S21 / Frequency Response Sweeper
 * ========================================================================= */
static int cmd_vna(struct dev *d, const struct radio_io *io, uint32_t band,
		   double f0_khz, double f1_khz, int steps)
{
	if (band > 2u || steps < 1 || steps > 2000) return -1;
	if (wm_unlock_guarded(io, 0) || stage_wm_helper(io) || dsp_boot_tx(io, band)) return -1;
	double fs_rx = detect_rx_fs(io, band);
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(band);

	if (adie_loopback_enable_guarded(io, band) != 0) {
		adie_loopback_disable(io, band);
		return -1;
	}
	if (tx_dfe_arm(io, band, 0x1u, 0x00000c00u, 0) != 0) {
		tx_dfe_disarm(io, band);
		adie_loopback_disable(io, band);
		return -1;
	}

	double fs_tx = 16.0e6;
	w32(io, dtcm + 0x0cu, 0x8308fc08u);
	w32(io, dtcm + 0x10u, 0x00000c00u);
	w32(io, dtcm + 0x14u, 40u); /* 16.000 Msps PLAY_LOOP */

	printf("VNA Loopback Sweep — Band %u (fs_tx=16.0 Msps, fs_rx=%.0f Msps, ePA OFF):\n", band, fs_rx / 1e6);
	printf("  %9s | %8s | %8s | %9s | %10s\n", "Freq(MHz)", "Mag(dB)", "IMRR(dB)", "ZOH(dBc)", "Phase(deg)");
	printf("  ----------+----------+----------+-----------+-----------\n");

	uint32_t wf[1024];
	for (int k = 0; k < steps && !g_stop; k++) {
		double f_khz = (steps == 1) ? f0_khz : f0_khz + (f1_khz - f0_khz) * (double)k / (double)(steps - 1);
		if (fabs(f_khz) < 200.0) f_khz = (f_khz >= 0 ? 250.0 : -250.0);
		double f_hz = f_khz * 1e3;
		/* Snap to exact bin of 1024-sample buffer @ 16 Msps (15.625 kHz spacing) for zero spectral leakage */
		int bin = (int)llround(f_hz / (fs_tx / 1024.0));
		double f_exact = bin * (fs_tx / 1024.0);
		for (int i = 0; i < 1024; i++) {
			double ph = 2.0 * M_PI * (double)bin * (double)i / 1024.0;
			wf[i] = pack_sample((int32_t)llround(500.0 * cos(ph)), (int32_t)llround(500.0 * sin(ph)), 0, 0);
		}
		w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
		fast_write_words(io, dtcm + DSP_TX_BUF_OFFSET, wf, 1024);
		w32(io, dtcm + 0x18u, 1024u);
		w32(io, dtcm + 0x08u, DSP_CMD_PLAY_LOOP);

		uint32_t *buf = NULL;
		int n = rx_capture_buf(d, io, band, 8, &buf, NULL);
		if (n >= 4096) {
			double sig_db = 0, img_db = 0, zoh_db = 0, ph_deg = 0;
			double f_zoh = (f_exact > 0) ? (f_exact - fs_tx) : (f_exact + fs_tx);
			dft_tone(buf, n, fs_rx, f_exact, &sig_db, &ph_deg);
			dft_tone(buf, n, fs_rx, -f_exact, &img_db, NULL);
			dft_tone(buf, n, fs_rx, f_zoh, &zoh_db, NULL);
			printf("  %+9.3f | %+8.2f | %8.1f | %+9.1f | %+10.1f\n",
			       f_exact / 1e6, sig_db, sig_db - img_db, zoh_db - sig_db, ph_deg);
			free(buf);
		}
	}

	w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
	tx_dfe_disarm(io, band);
	adie_loopback_disable(io, band);
	return 0;
}

/* =========================================================================
 * 4. RADAR: Full-Duplex FMCW Pulse-Compression Dechirp Engine
 * ========================================================================= */
static int cmd_radar(struct dev *d, const struct radio_io *io, uint32_t band, double bw_khz, unsigned len)
{
	if (band > 2u || !isfinite(bw_khz) || bw_khz <= 0.0) return -1;
	if (wm_unlock_guarded(io, 0) || stage_wm_helper(io) || dsp_boot_tx(io, band)) return -1;
	double fs_rx = detect_rx_fs(io, band);
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(band);

	if (adie_loopback_enable_guarded(io, band) != 0) {
		adie_loopback_disable(io, band);
		return -1;
	}
	if (tx_dfe_arm(io, band, 0x1u, 0x00000c00u, 0) != 0) {
		tx_dfe_disarm(io, band);
		adie_loopback_disable(io, band);
		return -1;
	}

	/* On-DSP continuous FMCW chirp @ 5.000 Msps (period=128, zero slip!), sweep [-bw/2, +bw/2] */
	double fs_tx = 5.0e6;
	if (bw_khz < 10.0) bw_khz = 10.0;
	if (bw_khz > 4400.0) bw_khz = 4400.0;
	double f0_hz = -0.5 * bw_khz * 1e3;
	double f1_hz = +0.5 * bw_khz * 1e3;
	if (len < 256 || len > 8192) len = 1024;
	int32_t f0_inc = (int32_t)llround((f0_hz / fs_tx) * 4294967296.0);
	int32_t df_inc = (int32_t)llround(((f1_hz - f0_hz) / (double)len / fs_tx) * 4294967296.0);

	w32(io, dtcm + 0x0cu, 0x8308fc08u);
	w32(io, dtcm + 0x10u, 0x00000c00u);
	w32(io, dtcm + 0x14u, 128u); /* 5.000 Msps */
	w32(io, dtcm + 0x30u, 0);
	w32(io, dtcm + 0x34u, (uint32_t)-1024);
	w32(io, dtcm + 0x38u, 16384u);
	w32(io, dtcm + 0x3cu, 0);
	w32(io, dtcm + 0x40u, 600u);
	w32(io, dtcm + 0x44u, (uint32_t)f0_inc);
	w32(io, dtcm + 0x48u, (uint32_t)df_inc);
	w32(io, dtcm + 0x4cu, len);
	w32(io, dtcm + 0x50u, 0u); /* sawtooth chirp */
	w32(io, dtcm + 0x08u, DSP_CMD_MOD_FMCW);

	uint32_t *buf = NULL;
	int n = rx_capture_buf(d, io, band, 24, &buf, NULL);
	uint32_t sweeps = 0;
	r32(io, dtcm + 0x5cu, &sweeps);

	w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
	tx_dfe_disarm(io, band);
	adie_loopback_disable(io, band);

	if (n < 16384 || !buf) { free(buf); return -1; }

	/* Matched-filter pulse compression via radix-2 FFT on ARM (N = 16384 RX samples) */
	int N = 16384;
	double *rx_r = calloc((size_t)N, sizeof(double)), *rx_i = calloc((size_t)N, sizeof(double));
	double *ref_r = calloc((size_t)N, sizeof(double)), *ref_i = calloc((size_t)N, sizeof(double));
	double *mag = malloc((size_t)N * sizeof(double));
	if (!rx_r || !rx_i || !ref_r || !ref_i || !mag) {
		free(mag); free(rx_r); free(rx_i); free(ref_r); free(ref_i); free(buf);
		return -1;
	}
	double mean_r = 0, mean_i = 0;
	for (int i = 0; i < N; i++) {
		rx_r[i] = unpack_s14(buf[i]);
		rx_i[i] = unpack_s14(buf[i] >> 16);
		mean_r += rx_r[i]; mean_i += rx_i[i];
	}
	mean_r /= N; mean_i /= N;
	for (int i = 0; i < N; i++) { rx_r[i] -= mean_r; rx_i[i] -= mean_i; }

	/* Synthesize single reference chirp at fs_rx (duration = len / fs_tx) */
	double T = (double)len / fs_tx;
	int M = (int)llround(T * fs_rx);
	if (M < 64) M = 64;
	if (M > N / 2) M = N / 2;
	for (int i = 0; i < M; i++) {
		double t = (double)i / fs_rx;
		double win = 0.54 - 0.46 * cos(2.0 * M_PI * i / (double)(M - 1)); /* Hamming sidelobe suppression */
		double ph = 2.0 * M_PI * (f0_hz * t + 0.5 * (f1_hz - f0_hz) * t * t / T);
		ref_r[i] = win * cos(ph);
		ref_i[i] = win * sin(ph);
	}
	fft_c64(rx_r, rx_i, N, 0);
	fft_c64(ref_r, ref_i, N, 0);
	/* Cross-correlation: IFFT(RX * conj(REF)) */
	for (int i = 0; i < N; i++) {
		double ar = rx_r[i], ai = rx_i[i], br = ref_r[i], bi = -ref_i[i];
		rx_r[i] = ar * br - ai * bi;
		rx_i[i] = ar * bi + ai * br;
	}
	fft_c64(rx_r, rx_i, N, 1);

	/* Find peak compressed pulse & measure PSLR and -3 dB pulse width */
	double pk_val = 0; int pk_idx = 0;
	for (int i = 0; i < N; i++) {
		mag[i] = hypot(rx_r[i], rx_i[i]);
		if (mag[i] > pk_val) { pk_val = mag[i]; pk_idx = i; }
	}
	/* Measure -3 dB width around pk_idx and highest sidelobe (12..M/2 samples away, excluding next period!) */
	int w3 = 0;
	for (int k = -20; k <= 20; k++)
		if (mag[(pk_idx + k + N) % N] >= pk_val * 0.7071) w3++;
	double sl_max = 0, noise_sum = 0; int ncnt = 0;
	for (int k = 16; k < M - 16; k++) {
		double v = mag[(pk_idx + k) % N];
		if (v > sl_max) sl_max = v;
		noise_sum += v * v; ncnt++;
	}
	double pslr = 20.0 * log10((pk_val + 1e-12) / (sl_max + 1e-12));
	double noise_rms = ncnt > 0 ? sqrt(noise_sum / (double)ncnt) : 0.0;
	double snr = 20.0 * log10((pk_val + 1e-12) / (noise_rms + 1e-12));
	double dt_ns = (double)w3 / fs_rx * 1e9;
	double dr_m = 3e8 / (2.0 * bw_khz * 1e3);

	printf("FMCW RADAR Pulse Compression — Band %u (BW=%.1f MHz, T=%.1f us, %u DSP sweeps, ePA OFF):\n",
	       band, bw_khz / 1e3, T * 1e6, sweeps);
	printf("  Compressed Peak SNR:   +%.1f dB (processing gain ~%.1f dB)\n", snr, 10.0 * log10(bw_khz * 1e3 * T));
	printf("  Peak-to-Sidelobe PSLR: %.1f dB (Hamming-weighted)\n", pslr);
	printf("  -3 dB Pulse Width:     %d RX samples (%.1f ns) | Theoretical range res: %.1f m\n", w3, dt_ns, dr_m);

	free(mag); free(rx_r); free(rx_i); free(ref_r); free(ref_i); free(buf);
	return 0;
}

/* =========================================================================
 * 5. RELAY: Full-Duplex ARM+DSP Cross-Band GFSK Digital Transponder Demo
 * ========================================================================= */
static int demod_gfsk_packet(const uint32_t *words, int n, double fs_rx, double bitrate_hz,
			     const char *sync_prefix, char *out_text, int max_bytes)
{
	if (!words || !sync_prefix || !out_text || n <= 0 || max_bytes <= 0 ||
	    fs_rx <= 0.0 || bitrate_hz <= 0.0)
		return -1;
	int sps = (int)llround(fs_rx / bitrate_hz);
	if (sps < 4 || n < sps * 64) return -1;
	double mean_r = 0, mean_i = 0;
	for (int i = 0; i < n; i++) { mean_r += unpack_s14(words[i]); mean_i += unpack_s14(words[i] >> 16); }
	mean_r /= n; mean_i /= n;

	/* Simple moving-average LPF (boxcar = sps/2) + FM discriminator */
	int wlen = sps / 2;
	double *ir = calloc((size_t)n, sizeof(double)), *iq = calloc((size_t)n, sizeof(double));
	if (!ir || !iq) { free(ir); free(iq); return -1; }
	double sr = 0, si = 0;
	for (int i = 0; i < n; i++) {
		double r = unpack_s14(words[i]) - mean_r, q = unpack_s14(words[i] >> 16) - mean_i;
		sr += r; si += q;
		if (i >= wlen) {
			sr -= (unpack_s14(words[i - wlen]) - mean_r);
			si -= (unpack_s14(words[i - wlen] >> 16) - mean_i);
		}
		ir[i] = sr; iq[i] = si;
	}
	double *df = calloc((size_t)n, sizeof(double));
	if (!df) { free(ir); free(iq); return -1; }
	for (int i = 1; i < n; i++) {
		double re = ir[i] * ir[i - 1] + iq[i] * iq[i - 1];
		double im = iq[i] * ir[i - 1] - ir[i] * iq[i - 1];
		df[i] = atan2(im, re);
	}
	free(ir); free(iq);

	/* Find best bit timing phase (0..sps-1) by max average |df| */
	int best_off = 0; double best_eye = 0;
	int nbits = (n - sps) / sps;
	if (nbits <= 0) { free(df); return -1; }
	for (int o = 0; o < sps; o++) {
		double acc = 0;
		for (int b = 1; b < nbits; b++) acc += fabs(df[b * sps + o]);
		if (acc > best_eye) { best_eye = acc; best_off = o; }
	}
	uint8_t *bits = malloc((size_t)nbits);
	if (!bits) { free(df); return -1; }
	size_t plen = strlen(sync_prefix);
	for (int pol = 0; pol < 2; pol++) {
		for (int b = 0; b < nbits; b++)
			bits[b] = ((df[b * sps + best_off] > 0.0) ^ pol) ? 1 : 0;
		for (int pos = 0; pos + (int)(max_bytes * 8) <= nbits; pos++) {
			int match = 1;
			for (size_t k = 0; k < plen && match; k++) {
				uint8_t byte = 0;
				for (int j = 0; j < 8; j++) byte = (uint8_t)((byte << 1) | bits[pos + (int)k * 8 + j]);
				if (byte != (uint8_t)sync_prefix[k]) match = 0;
			}
			if (match) {
				for (int k = 0; k < max_bytes; k++) {
					uint8_t byte = 0;
					for (int j = 0; j < 8; j++) byte = (uint8_t)((byte << 1) | bits[pos + k * 8 + j]);
					out_text[k] = (char)byte;
				}
				out_text[max_bytes] = '\0';
				free(df);
				free(bits);
				return 0;
			}
		}
	}
	free(df);
	free(bits);
	return -1;
}

static int cmd_relay(struct dev *d, const struct radio_io *io, uint32_t band_a, uint32_t band_b, const char *msg)
{
	if (band_a > 2u || band_b > 2u) return -1;
	if (wm_unlock_guarded(io, 0) || stage_wm_helper(io) || dsp_boot_tx(io, band_a) || dsp_boot_tx(io, band_b))
		return -1;

	/* Pad/format 32-byte packet starting with "W1700K:" */
	char pkt[33];
	memset(pkt, ' ', 32); pkt[32] = '\0';
	snprintf(pkt, 33, "W1700K:%s", msg);
	for (int i = 0; i < 32; i++) if (pkt[i] == '\0') pkt[i] = ' ';

	uint32_t words[8];
	memcpy(words, pkt, 32);

	/* Step 1: On-DSP GFSK TX on Band A (1 Mbps @ 5.000 Msps, sps=5, dev=250 kHz), ARM RX & demodulate */
	double fs_a = detect_rx_fs(io, band_a);
	uint32_t dtcm_a = MT7996_DSP_MCU_DTCM(band_a);
	if (adie_loopback_enable_guarded(io, band_a) != 0) {
		adie_loopback_disable(io, band_a);
		return -1;
	}
	if (tx_dfe_arm(io, band_a, 0x1u, 0x00000c00u, 0) != 0) {
		tx_dfe_disarm(io, band_a);
		adie_loopback_disable(io, band_a);
		return -1;
	}
	fast_write_words(io, dtcm_a + DSP_TX_BUF_OFFSET, words, 8);
	w32(io, dtcm_a + 0x0cu, 0x8308fc08u);
	w32(io, dtcm_a + 0x10u, 0x00000c00u);
	w32(io, dtcm_a + 0x14u, 128u); /* 5.000 Msps (zero slip!) */
	w32(io, dtcm_a + 0x30u, 0);
	w32(io, dtcm_a + 0x34u, (uint32_t)-1024);
	w32(io, dtcm_a + 0x38u, 16384u);
	w32(io, dtcm_a + 0x3cu, 0);
	w32(io, dtcm_a + 0x40u, 600u);
	w32(io, dtcm_a + 0x44u, 0); /* baseband */
	w32(io, dtcm_a + 0x4cu, 5u); /* sps=5 -> exact 1.000 Mbps @ 5.000 Msps */
	w32(io, dtcm_a + 0x50u, (uint32_t)llround((250e3 / 5e6) * 4294967296.0));
	w32(io, dtcm_a + 0x54u, 256u); /* 32 bytes = 256 bits */
	w32(io, dtcm_a + 0x58u, 1u);   /* loop */
	w32(io, dtcm_a + 0x08u, DSP_CMD_MOD_GFSK);

	uint32_t *buf_a = NULL;
	int na = rx_capture_buf(d, io, band_a, 16, &buf_a, NULL);
	w32(io, dtcm_a + 0x08u, DSP_CMD_IDLE);
	tx_dfe_disarm(io, band_a);
	adie_loopback_disable(io, band_a);

	char rx_a[33] = { 0 };
	int ok_a = (na > 0 && buf_a) ? demod_gfsk_packet(buf_a, na, fs_a, 1e6, "W1700K:", rx_a, 32) : -1;
	free(buf_a);
	printf("RELAY Stage 1 (Band %u on-DSP GFSK -> ARM demod): %s -> '%s'\n",
	       band_a, ok_a == 0 ? "DECODED" : "MISS", ok_a == 0 ? rx_a : "");
	if (ok_a != 0) return -1;

	/* Step 2: ARM modifies tag & forwards to Band B on-DSP GFSK TX, verify reception on Band B! */
	char fwd[33];
	memcpy(fwd, rx_a, 33);
	memcpy(fwd, "RELAY!:", 7);
	memcpy(words, fwd, 32);

	double fs_b = detect_rx_fs(io, band_b);
	uint32_t dtcm_b = MT7996_DSP_MCU_DTCM(band_b);
	if (adie_loopback_enable_guarded(io, band_b) != 0) {
		adie_loopback_disable(io, band_b);
		return -1;
	}
	if (tx_dfe_arm(io, band_b, 0x1u, 0x00000c00u, 0) != 0) {
		tx_dfe_disarm(io, band_b);
		adie_loopback_disable(io, band_b);
		return -1;
	}
	fast_write_words(io, dtcm_b + DSP_TX_BUF_OFFSET, words, 8);
	w32(io, dtcm_b + 0x0cu, 0x8308fc08u);
	w32(io, dtcm_b + 0x10u, 0x00000c00u);
	w32(io, dtcm_b + 0x14u, 128u);
	w32(io, dtcm_b + 0x30u, 0);
	w32(io, dtcm_b + 0x34u, (uint32_t)-1024);
	w32(io, dtcm_b + 0x38u, 16384u);
	w32(io, dtcm_b + 0x3cu, 0);
	w32(io, dtcm_b + 0x40u, 600u);
	w32(io, dtcm_b + 0x44u, 0);
	w32(io, dtcm_b + 0x4cu, 5u);
	w32(io, dtcm_b + 0x50u, (uint32_t)llround((250e3 / 5e6) * 4294967296.0));
	w32(io, dtcm_b + 0x54u, 256u);
	w32(io, dtcm_b + 0x58u, 1u);
	w32(io, dtcm_b + 0x08u, DSP_CMD_MOD_GFSK);

	uint32_t *buf_b = NULL;
	int nb = rx_capture_buf(d, io, band_b, 16, &buf_b, NULL);
	w32(io, dtcm_b + 0x08u, DSP_CMD_IDLE);
	tx_dfe_disarm(io, band_b);
	adie_loopback_disable(io, band_b);

	char rx_b[33] = { 0 };
	int ok_b = (nb > 0 && buf_b) ? demod_gfsk_packet(buf_b, nb, fs_b, 1e6, "RELAY!:", rx_b, 32) : -1;
	free(buf_b);
	printf("RELAY Stage 2 (ARM forward -> Band %u on-DSP GFSK -> verify): %s -> '%s'\n",
	       band_b, ok_b == 0 ? "DECODED" : "MISS", ok_b == 0 ? rx_b : "");
	return ok_b;
}

/* =========================================================================
 * 5b. SELFTEST: Closed-Loop On-Die Loopback RF Self-Test Harness (T3-06)
 *     Strictly enforces 'LPBK' guard (TX_MODE=loopback, ePA OFF, 0 mW external).
 * ========================================================================= */
static int selftest_run_hw_band(struct dev *d, const struct radio_io *io, uint32_t band,
				const struct selftest_guard_state *guard,
				const struct selftest_limits *lim,
				const char *dump_dir,
				struct selftest_band_result *out,
				char *err, size_t err_len)
{
	if (!d || !io || !out || !lim || band > 2u) {
		if (err && err_len) snprintf(err, err_len, "invalid hardware selftest arguments");
		return -1;
	}
	memset(out, 0, sizeof(*out));
	out->band = band;
	out->freq_mhz = band == 0u ? 2442.0 : band == 1u ? 5180.0 : 6105.0;

	/* Fail-closed 'LPBK' safety interlock verification before touching DSP or A-die */
	if (selftest_guard_verify(guard, err, err_len) != 0) {
		out->lpbk_guard_verified = 0;
		out->epa_off = 0;
		out->pass = 0;
		snprintf(out->fail_reason, sizeof(out->fail_reason), "%s",
			 (err && err[0]) ? err : "LPBK guard verification failed");
		return -1;
	}
	uint32_t rd_unlock = 0;
	if (wm_verify_lpbk_guard(io, &rd_unlock) != 0) {
		if (err && err_len)
			snprintf(err, err_len, "WM LPBK guard readback failed (got %#x)", rd_unlock);
		out->lpbk_guard_verified = 0;
		out->epa_off = 0;
		out->pass = 0;
		snprintf(out->fail_reason, sizeof(out->fail_reason), "WM LPBK readback mismatch");
		return -1;
	}
	out->lpbk_guard_verified = 1;
	out->epa_off = 1;

	if (stage_wm_helper(io) || dsp_boot_tx(io, band)) {
		if (err && err_len) snprintf(err, err_len, "failed to boot DSP%u TX engine", band);
		out->pass = 0;
		snprintf(out->fail_reason, sizeof(out->fail_reason), "DSP boot failed");
		return -1;
	}

	double fs_rx = detect_rx_fs(io, band);
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(band);

	if (adie_loopback_enable_guarded(io, band) != 0) {
		adie_loopback_disable(io, band);
		if (err && err_len) snprintf(err, err_len, "guarded loopback A-die enable rejected by WM");
		out->pass = 0;
		snprintf(out->fail_reason, sizeof(out->fail_reason), "guarded loopback enable denied");
		return -1;
	}
	if (tx_dfe_arm(io, band, 0x1u, 0x00000c00u, 0) != 0) {
		tx_dfe_disarm(io, band);
		adie_loopback_disable(io, band);
		if (err && err_len) snprintf(err, err_len, "TX DFE arm failed");
		out->pass = 0;
		snprintf(out->fail_reason, sizeof(out->fail_reason), "TX DFE arm failed");
		return -1;
	}

	w32(io, dtcm + 0x0cu, 0x8308fc08u);
	w32(io, dtcm + 0x10u, 0x00000c00u);
	w32(io, dtcm + 0x30u, 0u);
	w32(io, dtcm + 0x34u, (uint32_t)-1024);
	w32(io, dtcm + 0x38u, 16384u);
	w32(io, dtcm + 0x3cu, 0u);
	w32(io, dtcm + 0x40u, 600u);

	/* 1. CW tone (+1.25 MHz @ 5.0 Msps LIVE_NCO) -> SNR, IMRR, LO/DC leakage */
	{
		const double fs_tx = 5.0e6;
		const double f_tone = 1.25e6;
		w32(io, dtcm + 0x14u, 128u);
		w32(io, dtcm + 0x44u, (uint32_t)llround((f_tone / fs_tx) * 4294967296.0));
		w32(io, dtcm + 0x08u, DSP_CMD_LIVE_NCO);
		usleep(5000);

		uint32_t *raw = NULL;
		char cw_path[512] = "";
		if (dump_dir && *dump_dir)
			snprintf(cw_path, sizeof(cw_path), "%s/band%u_cw.iq", dump_dir, band);
		int n = rx_capture_buf(d, io, band, 8, &raw, cw_path[0] ? cw_path : NULL);
		w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
		if (n >= 8192 && raw) {
			float *iq = malloc(2u * 8192u * sizeof(float));
			if (iq) {
				selftest_unpack_raw14(raw, 8192u, iq);
				struct selftest_cw_metrics cw_pos = { 0 }, cw_neg = { 0 };
				selftest_analyze_cw_f32(iq, 8192u, fs_rx, +f_tone, &cw_pos);
				selftest_analyze_cw_f32(iq, 8192u, fs_rx, -f_tone, &cw_neg);
				/* Pick the stronger sideband sign in case of A-die mixer inversion */
				const struct selftest_cw_metrics *best =
					(cw_pos.tone_mag_db >= cw_neg.tone_mag_db) ? &cw_pos : &cw_neg;
				out->cw_snr_db = best->cw_snr_db;
				out->imrr_db = best->imrr_db;
				out->lo_leakage_db = best->lo_leakage_db;
				free(iq);
			}
		}
		free(raw);
	}

	/* 2. Passband flatness sweep (-6..+6 MHz @ 16.0 Msps PLAY_LOOP) */
	{
		static const double sweep_hz[SELFTEST_FLATNESS_TONES] = {
			-6.0e6, -4.0e6, -2.0e6, 1.0e6, 2.0e6, 4.0e6, 6.0e6
		};
		const double fs_tx = 16.0e6;
		double mags[SELFTEST_FLATNESS_TONES];
		int n_mags = 0;
		uint32_t *wf = malloc(1024u * sizeof(uint32_t));
		if (wf) {
			w32(io, dtcm + 0x14u, 40u); /* 16.0 Msps */
			for (size_t k = 0; k < SELFTEST_FLATNESS_TONES && !g_stop; k++) {
				int bin = (int)llround(sweep_hz[k] / (fs_tx / 1024.0));
				double f_ex = (double)bin * (fs_tx / 1024.0);
				for (int i = 0; i < 1024; i++) {
					double ph = 2.0 * M_PI * (double)bin * (double)i / 1024.0;
					wf[i] = pack_sample((int32_t)llround(500.0 * cos(ph)),
							    (int32_t)llround(500.0 * sin(ph)), 0, 0);
				}
				w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
				fast_write_words(io, dtcm + DSP_TX_BUF_OFFSET, wf, 1024u);
				w32(io, dtcm + 0x18u, 1024u);
				w32(io, dtcm + 0x08u, DSP_CMD_PLAY_LOOP);
				usleep(3000);

				uint32_t *raw = NULL;
				int n = rx_capture_buf(d, io, band, 8, &raw, NULL);
				if (n >= 4096 && raw) {
					float *iq = malloc(2u * 4096u * sizeof(float));
					if (iq) {
						selftest_unpack_raw14(raw, 4096u, iq);
						struct selftest_cw_metrics mp = { 0 }, mn = { 0 };
						selftest_analyze_cw_f32(iq, 4096u, fs_rx, +f_ex, &mp);
						selftest_analyze_cw_f32(iq, 4096u, fs_rx, -f_ex, &mn);
						mags[n_mags++] = (mp.tone_mag_db >= mn.tone_mag_db)
								 ? mp.tone_mag_db : mn.tone_mag_db;
						free(iq);
					}
				}
				free(raw);
			}
			w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
			free(wf);
		}
		out->flatness_db = (n_mags == SELFTEST_FLATNESS_TONES)
				   ? selftest_flatness_from_mags(mags, (size_t)n_mags) : 99.0;
	}

	/* 3. Closed-loop ESB GFSK packet (1 Mbps, dev 160 kHz, +1.0 MHz IF @ 5.0 Msps MOD_GFSK) */
	{
		uint8_t bits[SELFTEST_ESB_TOTAL_BITS + 16];
		size_t nb = selftest_esb_build_bits(SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
						    SELFTEST_ESB_PAYLOAD_LEN, 1u, 1u,
						    bits, sizeof(bits));
		uint8_t packed[32];
		memset(packed, 0, sizeof(packed));
		for (size_t i = 0; i < nb; i++)
			if (bits[i]) packed[i >> 3] |= (uint8_t)(1u << (7u - (i & 7u)));
		uint32_t words[8];
		memcpy(words, packed, sizeof(words));

		fast_write_words(io, dtcm + DSP_TX_BUF_OFFSET, words, 8u);
		w32(io, dtcm + 0x14u, 128u); /* 5.0 Msps */
		w32(io, dtcm + 0x44u, (uint32_t)llround((1.0e6 / 5.0e6) * 4294967296.0));
		w32(io, dtcm + 0x4cu, 5u);   /* sps = 5 -> 1.0 Mbps */
		w32(io, dtcm + 0x50u, (uint32_t)llround((160.0e3 / 5.0e6) * 4294967296.0));
		w32(io, dtcm + 0x54u, (uint32_t)nb);
		w32(io, dtcm + 0x58u, 1u);   /* loop */
		w32(io, dtcm + 0x08u, DSP_CMD_MOD_GFSK);
		usleep(5000);

		uint32_t *raw = NULL;
		char esb_path[512] = "";
		if (dump_dir && *dump_dir)
			snprintf(esb_path, sizeof(esb_path), "%s/band%u_esb.iq", dump_dir, band);
		int n = rx_capture_buf(d, io, band, 32, &raw, esb_path[0] ? esb_path : NULL);
		w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
		if (n >= 16384 && raw) {
			float *iq = malloc(2u * (size_t)n * sizeof(float));
			if (iq) {
				selftest_unpack_raw14(raw, (size_t)n, iq);
				struct selftest_esb_result er_pos, er_neg;
				selftest_esb_demod_f32(iq, (size_t)n, fs_rx, 1.0e6, +1.0e6,
						       SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
						       SELFTEST_ESB_PAYLOAD_LEN, 1u, 1u, &er_pos);
				selftest_esb_demod_f32(iq, (size_t)n, fs_rx, 1.0e6, -1.0e6,
						       SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
						       SELFTEST_ESB_PAYLOAD_LEN, 1u, 1u, &er_neg);
				const struct selftest_esb_result *er =
					(er_pos.decode_ok || er_pos.bit_errors <= er_neg.bit_errors)
					? &er_pos : &er_neg;
				out->esb_decode_ok = er->decode_ok;
				out->esb_crc_ok = er->crc_ok;
				out->esb_bit_errors = er->bit_errors;
				out->esb_total_bits = er->total_bits;
				out->esb_ber = er->ber;
				free(iq);
			}
		}
		free(raw);
	}

	/* 4. Closed-loop LoRa SF7 / BW812.5kHz (ELRS L150 SYNC via DSP MOD_LORA) */
	{
		uint8_t ota[SELFTEST_LORA_OTA_BYTES];
		uint16_t syms[SELFTEST_LORA_N_SYMS];
		selftest_lora_build_elrs_sync(SELFTEST_ELRS_UID, ota);
		selftest_lora_encode_symbols(ota, syms);

		uint32_t words[12];
		memset(words, 0, sizeof(words));
		memcpy(words, syms, sizeof(syms));
		fast_write_words(io, dtcm + DSP_TX_BUF_OFFSET, words, 11u);

		/* 6.5306 Msps (period = 98 @ 640 MHz), osr = 8 -> BW = 816.3 kHz (within 0.47% of 812.5 kHz) */
		const double fs_lora_tx = 640.0e6 / 98.0;
		const double bw_lora_tx = fs_lora_tx / 8.0;
		w32(io, dtcm + 0x14u, 98u);
		w32(io, dtcm + 0x18u, SELFTEST_LORA_N_SYMS);
		w32(io, dtcm + 0x44u, (uint32_t)llround((-600.0e3 / fs_lora_tx) * 4294967296.0));
		w32(io, dtcm + 0x4cu, SELFTEST_LORA_SF);
		w32(io, dtcm + 0x50u, 8u);
		w32(io, dtcm + 0x54u, (1u << 16) | SELFTEST_LORA_N_PRE);
		w32(io, dtcm + 0x58u, SELFTEST_LORA_SYNC_WORD);
		w32(io, dtcm + 0x08u, DSP_CMD_MOD_LORA);
		usleep(8000);

		uint32_t *raw = NULL;
		char lora_path[512] = "";
		if (dump_dir && *dump_dir)
			snprintf(lora_path, sizeof(lora_path), "%s/band%u_lora.iq", dump_dir, band);
		int n = rx_capture_buf(d, io, band, 192, &raw, lora_path[0] ? lora_path : NULL);
		w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
		if (n >= 262144 && raw) {
			float *iq = malloc(2u * (size_t)n * sizeof(float));
			if (iq) {
				selftest_unpack_raw14(raw, (size_t)n, iq);
				struct selftest_lora_result lr_neg, lr_pos;
				selftest_lora_demod_f32(iq, (size_t)n, fs_rx, bw_lora_tx, -600.0e3,
							SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
							SELFTEST_LORA_SYNC_WORD,
							syms, SELFTEST_LORA_N_SYMS, ota,
							SELFTEST_ELRS_UID, &lr_neg);
				selftest_lora_demod_f32(iq, (size_t)n, fs_rx, bw_lora_tx, +600.0e3,
							SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
							SELFTEST_LORA_SYNC_WORD,
							syms, SELFTEST_LORA_N_SYMS, ota,
							SELFTEST_ELRS_UID, &lr_pos);
				const struct selftest_lora_result *lr =
					(lr_neg.decode_ok || lr_neg.symbol_errors <= lr_pos.symbol_errors)
					? &lr_neg : &lr_pos;
				out->lora_decode_ok = lr->decode_ok;
				out->lora_crc_ok = lr->crc_ok;
				out->lora_symbol_errors = lr->symbol_errors;
				out->lora_bit_errors = lr->bit_errors;
				out->lora_total_bits = lr->total_bits;
				out->lora_ber = lr->ber;
				free(iq);
			}
		}
		free(raw);
	}

	w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
	tx_dfe_disarm(io, band);
	adie_loopback_disable(io, band);

	selftest_evaluate_band(out, lim);
	return 0;
}

static int selftest_execute(struct dev *d, const struct radio_io *io,
			    int band_arg, int mode, int allow_antenna, int synthetic,
			    enum selftest_impairment impair, const char *dump_dir,
			    struct selftest_report *rep)
{
	memset(rep, 0, sizeof(*rep));
	rep->synthetic = synthetic ? 1 : 0;
	rep->limits = selftest_default_limits();
	snprintf(rep->tx_mode, sizeof(rep->tx_mode), "%s", tx_mode_name(mode));

	struct selftest_guard_state g = {
		.tx_mode = mode,
		.allow_antenna = allow_antenna ? 1 : 0,
		.epa_enabled = (mode == TX_MODE_ANTENNA) ? 1 : 0,
		.wm_unlock_word = synthetic ? SELFTEST_LPBK_MAGIC : 0u,
	};

	/* Pre-check mode/antenna/epa before touching hardware at all (fail-closed!) */
	if (mode != TX_MODE_LOOPBACK || allow_antenna) {
		selftest_guard_verify(&g, rep->err, sizeof(rep->err));
		rep->ok = 0;
		rep->pass = 0;
		rep->lpbk_guard_verified = 0;
		rep->epa_off = 0;
		return -1;
	}

	if (!synthetic) {
		char owner[64] = "";
		if (tx_state_owned_by_other(tx_state_path(), owner, sizeof(owner))) {
			snprintf(rep->err, sizeof(rep->err),
				 "selftest rejected: radio is held by %s (stop it first)",
				 owner[0] ? owner : "another service");
			rep->ok = 0;
			rep->pass = 0;
			return -1;
		}
		if (!d || d->fd < 0 || !io || ensure_radio_up(d, io, 0) != 0) {
			snprintf(rep->err, sizeof(rep->err), "radio bringup failed for hardware selftest");
			rep->ok = 0;
			rep->pass = 0;
			return -1;
		}
		if (wm_verify_lpbk_guard(io, &g.wm_unlock_word) != 0) {
			snprintf(rep->err, sizeof(rep->err),
				 "selftest rejected: WM LPBK guard verification failed (got %#x)",
				 g.wm_unlock_word);
			rep->ok = 0;
			rep->pass = 0;
			return -1;
		}
	}

	if (selftest_guard_verify(&g, rep->err, sizeof(rep->err)) != 0) {
		rep->ok = 0;
		rep->pass = 0;
		rep->lpbk_guard_verified = 0;
		rep->epa_off = 0;
		return -1;
	}

	rep->lpbk_guard_verified = 1;
	rep->epa_off = 1;

	int b_start = (band_arg < 0) ? 0 : band_arg;
	int b_end = (band_arg < 0) ? 2 : band_arg;
	if (b_start < 0 || b_end > 2 || b_start > b_end) {
		snprintf(rep->err, sizeof(rep->err), "invalid band %d (expected 0, 1, 2, or all)", band_arg);
		rep->ok = 0;
		rep->pass = 0;
		return -1;
	}

	int all_pass = 1;
	for (int b = b_start; b <= b_end; b++) {
		struct selftest_band_result *br = &rep->bands[rep->n_bands];
		int brc;
		if (synthetic) {
			brc = selftest_run_synthetic_band((uint32_t)b, &g, &rep->limits,
							  impair, dump_dir, br,
							  rep->err, sizeof(rep->err));
		} else {
			brc = selftest_run_hw_band(d, io, (uint32_t)b, &g, &rep->limits,
						   dump_dir, br,
						   rep->err, sizeof(rep->err));
		}
		rep->n_bands++;
		if (brc != 0 || !br->pass)
			all_pass = 0;
	}

	rep->ok = 1;
	rep->pass = (rep->n_bands > 0 && all_pass) ? 1 : 0;
	return rep->pass ? 0 : -1;
}

static int cmd_selftest(struct dev *d, const struct radio_io *io,
			int band_arg, int json_out, int synthetic,
			int mode, int allow_antenna,
			enum selftest_impairment impair, const char *dump_dir)
{
	struct selftest_report *rep = calloc(1, sizeof(*rep));
	if (!rep) return -1;

	int rc = selftest_execute(d, io, band_arg, mode, allow_antenna, synthetic, impair, dump_dir, rep);
	if (json_out) {
		char *buf = malloc(8192u);
		if (buf && selftest_format_json(rep, buf, 8192u) > 0)
			fputs(buf, stdout);
		free(buf);
	} else {
		selftest_print_summary(rep);
	}
	fflush(stdout);
	free(rep);
	return rc;
}

/* =========================================================================
 * 6. SERVE: Standard SDR TX Network API (TCP/UDP IQ + JSON/HTTP Control Plane)
 *    Compatible with GNU Radio TCP/UDP Sink (CF32/CS16/CS8), SoapySDR, Python
 *    Plus Embedded Benchtop RF Signal Generator WebUI SPA (:7702 / Hub /svc/tx/)
 * ========================================================================= */
extern const unsigned char tx_web_index_html[];
extern const size_t tx_web_index_html_len;

#define TX_SRV_RESP_CAP 16384u

enum tx_gen_mode {
	TX_GEN_IDLE = 0,
	TX_GEN_TONE = 1,
	TX_GEN_TWOTONE = 2,
	TX_GEN_SIGGEN = 3,
	TX_GEN_FMCW = 4,
	TX_GEN_GFSK = 5,
	TX_GEN_LORA = 6,
	TX_GEN_IQ_STREAM = 7,
};

struct srv_state {
	pthread_mutex_t lock;
	struct dev *d;
	const struct radio_io *io;
	const char *status_path;
	uint32_t band;
	int mode; /* TX_MODE_LOOPBACK | TX_MODE_DIGITAL | TX_MODE_ANTENNA */
	double freq_mhz;
	double rate_msps;
	double gain_db;
	int amp;
	int32_t i_bias, q_bias, iq_gain, iq_phase;
	int fmt; /* 0=cf32, 1=cs16, 2=cs8 */
	int armed;
	int streaming;
	int siggen_active;
	int gen_mode;
	double tone1_khz;
	double tone2_khz;
	int tone_amp;
	char siggen_preset[16];
	double fmcw_f0_khz;
	double fmcw_f1_khz;
	uint32_t fmcw_len;
	int fmcw_tri;
	int fmcw_amp;
	char gfsk_text[256];
	double gfsk_bitrate_kbps;
	double gfsk_dev_khz;
	double gfsk_if_khz;
	int gfsk_loop;
	int lora_sf;
	double lora_bw_khz;
	int lora_pre;
	int lora_sw;
	double lora_if_khz;
	int lora_loop;
	int has_rf_metrics;
	double last_imrr_db;
	double last_lo_dbc;
	uint32_t synth_seq;
	int use_dma_tx; /* 1 when kernel W1700K_SDR_CAP_STREAM_TX + WM TXBR bridge active */
	uint32_t head;
	int allow_antenna;
	int synthetic;
	int lpbk_guard_verified;
	int has_last_selftest;
	struct selftest_report *last_selftest;
	int iq_port;
	int ctl_port;
	int tcp_iq;
	int udp_iq;
	atomic_int iq_stop;
};

static const char *tx_gen_mode_name(int gm)
{
	switch (gm) {
	case TX_GEN_TONE:      return "tone";
	case TX_GEN_TWOTONE:   return "twotone";
	case TX_GEN_SIGGEN:    return "siggen";
	case TX_GEN_FMCW:      return "fmcw";
	case TX_GEN_GFSK:      return "gfsk";
	case TX_GEN_LORA:      return "lora";
	case TX_GEN_IQ_STREAM: return "iq_stream";
	default:               return "idle";
	}
}

static size_t tx_json_escape(const char *src, char *dst, size_t cap)
{
	if (!dst || cap == 0u) return 0u;
	size_t w = 0u;
	if (!src) { dst[0] = '\0'; return 0u; }
	for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
		char esc[8];
		const char *rep = NULL;
		size_t rlen = 0u;
		if (*p == '"') { rep = "\\\""; rlen = 2u; }
		else if (*p == '\\') { rep = "\\\\"; rlen = 2u; }
		else if (*p == '\n') { rep = "\\n"; rlen = 2u; }
		else if (*p == '\r') { rep = "\\r"; rlen = 2u; }
		else if (*p == '\t') { rep = "\\t"; rlen = 2u; }
		else if (*p < 0x20u || *p == 0x7fu) {
			int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
			if (n > 0) { rep = esc; rlen = (size_t)n; }
		}
		if (rep) {
			if (w + rlen >= cap) break;
			memcpy(dst + w, rep, rlen);
			w += rlen;
		} else {
			if (w + 1u >= cap) break;
			dst[w++] = (char)*p;
		}
	}
	dst[w] = '\0';
	return w;
}

static void srv_format_gen_summary(const struct srv_state *s, char *out, size_t cap)
{
	if (!out || cap == 0u) return;
	if (!s || !s->armed || s->gen_mode == TX_GEN_IDLE) {
		snprintf(out, cap, "Idle (Muted)");
		return;
	}
	switch (s->gen_mode) {
	case TX_GEN_TONE:
		snprintf(out, cap, "CW %+.1f kHz", s->tone1_khz);
		break;
	case TX_GEN_TWOTONE:
		snprintf(out, cap, "2-Tone %+.0f / %+.0f kHz", s->tone1_khz, s->tone2_khz);
		break;
	case TX_GEN_SIGGEN:
		snprintf(out, cap, "SIGGEN %s", s->siggen_preset[0] ? s->siggen_preset : "bw20");
		break;
	case TX_GEN_FMCW:
		snprintf(out, cap, "FMCW %+.0f..%+.0f kHz (%s)",
			 s->fmcw_f0_khz, s->fmcw_f1_khz, s->fmcw_tri ? "tri" : "saw");
		break;
	case TX_GEN_GFSK:
		snprintf(out, cap, "GFSK %.0f kbps dev %.0f kHz (%zu B)",
			 s->gfsk_bitrate_kbps, s->gfsk_dev_khz, strlen(s->gfsk_text));
		break;
	case TX_GEN_LORA:
		snprintf(out, cap, "LoRa SF%d BW%.0f kHz", s->lora_sf, s->lora_bw_khz);
		break;
	case TX_GEN_IQ_STREAM:
		snprintf(out, cap, "IQ Stream %s @ %.3f Msps",
			 s->fmt == 0 ? "CF32" : s->fmt == 1 ? "CS16" : "CS8", s->rate_msps);
		break;
	default:
		snprintf(out, cap, "Idle (Muted)");
		break;
	}
}

static void srv_format_gen_params_json(const struct srv_state *s, char *out, size_t cap)
{
	if (!out || cap == 0u) return;
	if (!s) { snprintf(out, cap, "{}"); return; }
	switch (s->gen_mode) {
	case TX_GEN_TONE:
		snprintf(out, cap, "{\"freq_khz\":%.2f,\"amp\":%d}", s->tone1_khz, s->tone_amp);
		break;
	case TX_GEN_TWOTONE:
		snprintf(out, cap, "{\"f1_khz\":%.2f,\"f2_khz\":%.2f,\"amp\":%d}",
			 s->tone1_khz, s->tone2_khz, s->tone_amp);
		break;
	case TX_GEN_SIGGEN: {
		char ep[32];
		tx_json_escape(s->siggen_preset, ep, sizeof(ep));
		snprintf(out, cap, "{\"preset\":\"%s\"}", ep);
		break;
	}
	case TX_GEN_FMCW:
		snprintf(out, cap, "{\"f0_khz\":%.2f,\"f1_khz\":%.2f,\"len\":%u,\"sweep_us\":%.1f,\"tri\":%s,\"amp\":%d}",
			 s->fmcw_f0_khz, s->fmcw_f1_khz, s->fmcw_len, (double)s->fmcw_len / 5.0,
			 s->fmcw_tri ? "true" : "false", s->fmcw_amp);
		break;
	case TX_GEN_GFSK: {
		char etxt[520];
		tx_json_escape(s->gfsk_text, etxt, sizeof(etxt));
		snprintf(out, cap,
			 "{\"text\":\"%s\",\"bitrate_kbps\":%.1f,\"dev_khz\":%.1f,\"if_khz\":%.1f,\"loop\":%s}",
			 etxt, s->gfsk_bitrate_kbps, s->gfsk_dev_khz, s->gfsk_if_khz,
			 s->gfsk_loop ? "true" : "false");
		break;
	}
	case TX_GEN_LORA:
		snprintf(out, cap,
			 "{\"sf\":%d,\"bw_khz\":%.1f,\"preamble\":%d,\"sync_word\":%d,\"if_khz\":%.1f,\"loop\":%s}",
			 s->lora_sf, s->lora_bw_khz, s->lora_pre, s->lora_sw, s->lora_if_khz,
			 s->lora_loop ? "true" : "false");
		break;
	case TX_GEN_IQ_STREAM:
		snprintf(out, cap, "{\"format\":\"%s\",\"rate_msps\":%.3f,\"port\":%d}",
			 s->fmt == 0 ? "cf32" : s->fmt == 1 ? "cs16" : "cs8", s->rate_msps, s->iq_port);
		break;
	default:
		snprintf(out, cap, "{}");
		break;
	}
}

static void srv_write_status(const char *path, const struct srv_state *s, const char *state_str);

static void srv_disarm(struct srv_state *s)
{
	int was_active = s->armed || s->gen_mode != TX_GEN_IDLE || s->siggen_active;
	if (s->armed && !s->synthetic) {
		uint32_t dtcm = MT7996_DSP_MCU_DTCM(s->band);
		if (s->use_dma_tx)
			w32(s->io, MT7996_PROBE_TXBR_CTRL, MT7996_PROBE_TXBR_CTRL_IDLE);
		w32(s->io, dtcm + 0x08u, DSP_CMD_IDLE);
		tx_dfe_disarm(s->io, s->band); /* also disarms SIGGEN_START + BN+0xb004 */
		if (s->mode == TX_MODE_ANTENNA) adie_tx_antenna_disable(s->io, s->band);
		else if (s->mode == TX_MODE_LOOPBACK) adie_loopback_disable(s->io, s->band);
	}
	s->armed = 0;
	s->streaming = 0;
	s->siggen_active = 0;
	s->gen_mode = TX_GEN_IDLE;
	snprintf(s->siggen_preset, sizeof(s->siggen_preset), "off");
	if (was_active)
		srv_write_status(s->status_path, s, "ready");
}

static int srv_arm(struct srv_state *s)
{
	if (s->armed) return 0;
	if (s->mode == TX_MODE_ANTENNA && !s->allow_antenna)
		return -1;
	if (s->synthetic) {
		s->armed = 1;
		srv_write_status(s->status_path, s, "active");
		return 0;
	}
	if (dsp_boot_tx(s->io, s->band) != 0)
		return -1;
	if (s->mode == TX_MODE_ANTENNA) {
		adie_tx_antenna_enable(s->io, s->band);
	} else if (s->mode == TX_MODE_LOOPBACK) {
		if (adie_loopback_enable_guarded(s->io, s->band) != 0) {
			adie_loopback_disable(s->io, s->band);
			return -1;
		}
	}
	uint32_t idle = pack_sample(0, 0, s->i_bias, s->q_bias + 1024);
	if (tx_dfe_arm(s->io, s->band, 0x1u, idle, (int)llround(s->gain_db * 8.0)) != 0) {
		tx_dfe_disarm(s->io, s->band);
		if (s->mode == TX_MODE_ANTENNA) adie_tx_antenna_disable(s->io, s->band);
		else if (s->mode == TX_MODE_LOOPBACK) adie_loopback_disable(s->io, s->band);
		return -1;
	}
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(s->band);
	w32(s->io, dtcm + 0x0cu, 0x8308fc08u);
	w32(s->io, dtcm + 0x10u, idle);
	w32(s->io, dtcm + 0x30u, (uint32_t)s->i_bias);
	w32(s->io, dtcm + 0x34u, (uint32_t)s->q_bias);
	w32(s->io, dtcm + 0x38u, (uint32_t)s->iq_gain);
	w32(s->io, dtcm + 0x3cu, (uint32_t)s->iq_phase);
	w32(s->io, dtcm + 0x40u, (uint32_t)s->amp);
	s->armed = 1;
	s->siggen_active = 0;
	srv_write_status(s->status_path, s, "active");
	return 0;
}

/* Prepare TX datapath for any DSP-driven mode (clears SIGGEN & re-arms TONEGEN if needed). */
static int srv_prepare_dsp_mode(struct srv_state *s)
{
	if (srv_arm(s) != 0)
		return -1;
	if (!s->synthetic) {
		uint32_t dtcm = MT7996_DSP_MCU_DTCM(s->band);
		if (s->streaming) {
			if (s->use_dma_tx)
				w32(s->io, MT7996_PROBE_TXBR_CTRL, MT7996_PROBE_TXBR_CTRL_IDLE);
			s->streaming = 0;
		}
		w32(s->io, dtcm + 0x08u, DSP_CMD_IDLE);
		uint32_t idle = pack_sample(0, 0, s->i_bias, s->q_bias + 1024);
		if (s->siggen_active) {
			if (tx_siggen_disarm(s->io, s->band) != 0)
				return -1;
			if (tx_tonegen_arm(s->io, s->band, idle) != 0)
				return -1;
			s->siggen_active = 0;
		}
		w32(s->io, dtcm + 0x10u, idle);
		w32(s->io, dtcm + 0x30u, (uint32_t)s->i_bias);
		w32(s->io, dtcm + 0x34u, (uint32_t)s->q_bias);
		w32(s->io, dtcm + 0x38u, (uint32_t)s->iq_gain);
		w32(s->io, dtcm + 0x3cu, (uint32_t)s->iq_phase);
		w32(s->io, dtcm + 0x40u, (uint32_t)s->amp);
	} else {
		s->streaming = 0;
		s->siggen_active = 0;
	}
	snprintf(s->siggen_preset, sizeof(s->siggen_preset), "off");
	return 0;
}

/* Depth-1 string-aware JSON object key lookup (prevents false matches inside string values). */
static const char *tx_json_find_val(const char *s, const char *key)
{
	if (!s || !key) return NULL;
	size_t klen = strlen(key);
	const char *p = s;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (*p != '{') return NULL;
	int depth = 0;
	while (*p) {
		if (*p == '"') {
			const char *ks = p + 1;
			const char *ke = ks;
			while (*ke && *ke != '"') {
				if (*ke == '\\' && ke[1]) ke += 2;
				else ke++;
			}
			if (*ke != '"') return NULL;
			const char *after = ke + 1;
			while (*after == ' ' || *after == '\t' || *after == '\r' || *after == '\n') after++;
			if (depth == 1 && *after == ':' && (size_t)(ke - ks) == klen && memcmp(ks, key, klen) == 0) {
				after++;
				while (*after == ' ' || *after == '\t' || *after == '\r' || *after == '\n') after++;
				return after;
			}
			p = ke + 1;
			continue;
		}
		if (*p == '{' || *p == '[') depth++;
		else if (*p == '}' || *p == ']') {
			depth--;
			if (depth <= 0) break;
		}
		p++;
	}
	return NULL;
}

static int json_get_num(const char *s, const char *key, double *out)
{
	const char *p = tx_json_find_val(s, key);
	if (!p || *p == '\0' || *p == '"') return 0;
	if (*p != '-' && *p != '+' && (*p < '0' || *p > '9')) return 0;
	char *end = NULL;
	double v = strtod(p, &end);
	if (end == p || !isfinite(v)) return 0;
	while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') end++;
	if (*end != '\0' && *end != ',' && *end != '}' && *end != ']') return 0;
	*out = v;
	return 1;
}

static int json_get_str(const char *s, const char *key, char *out, size_t max)
{
	if (!out || max == 0u) return 0;
	const char *p = tx_json_find_val(s, key);
	if (!p || *p != '"') return 0;
	p++;
	size_t n = 0u;
	while (*p && *p != '"') {
		char ch = *p++;
		if (ch == '\\') {
			if (!*p) return 0;
			char esc = *p++;
			if (esc == 'n') ch = '\n';
			else if (esc == 'r') ch = '\r';
			else if (esc == 't') ch = '\t';
			else ch = esc;
		}
		if (n + 1u < max) out[n++] = ch;
	}
	if (*p != '"') return 0;
	out[n] = '\0';
	return 1;
}

static int json_get_bool(const char *s, const char *key, int *out)
{
	const char *p = tx_json_find_val(s, key);
	if (!p) return 0;
	if (!strncmp(p, "true", 4) &&
	    (p[4] == '\0' || p[4] == ',' || p[4] == '}' || p[4] == ']' ||
	     p[4] == ' ' || p[4] == '\t' || p[4] == '\r' || p[4] == '\n')) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5) &&
	    (p[5] == '\0' || p[5] == ',' || p[5] == '}' || p[5] == ']' ||
	     p[5] == ' ' || p[5] == '\t' || p[5] == '\r' || p[5] == '\n')) {
		*out = 0;
		return 1;
	}
	double v = 0.0;
	if (json_get_num(s, key, &v)) {
		*out = (v != 0.0) ? 1 : 0;
		return 1;
	}
	return 0;
}

static int json_has_key(const char *s, const char *key)
{
	return tx_json_find_val(s, key) != NULL;
}

/* Strictly validate selftest JSON parameters (band, synthetic, impair) with zero UB. */
static int parse_selftest_params(const char *body, int daemon_synthetic,
				 int *out_band, int *out_syn,
				 enum selftest_impairment *out_impair,
				 char *err, size_t err_len)
{
	*out_band = -1;
	*out_syn = daemon_synthetic ? 1 : 0;
	*out_impair = SELFTEST_IMPAIR_NONE;
	if (!body || !*body) return 0;

	if (json_has_key(body, "band")) {
		char bstr[32] = "";
		double bv = -1.0;
		if (json_get_str(body, "band", bstr, sizeof(bstr))) {
			if (!strcmp(bstr, "all")) *out_band = -1;
			else if (!strcmp(bstr, "0")) *out_band = 0;
			else if (!strcmp(bstr, "1")) *out_band = 1;
			else if (!strcmp(bstr, "2")) *out_band = 2;
			else {
				snprintf(err, err_len, "invalid band (expected 0, 1, 2, or all)");
				return -1;
			}
		} else if (json_get_num(body, "band", &bv)) {
			if (!isfinite(bv) || bv < 0.0 || bv > 2.0 || floor(bv) != bv) {
				snprintf(err, err_len, "band out of range [0..2]");
				return -1;
			}
			*out_band = (int)bv;
		} else {
			snprintf(err, err_len, "invalid band value (expected 0, 1, 2, or \"all\")");
			return -1;
		}
	}

	if (json_has_key(body, "synthetic")) {
		int syn_b = 0;
		if (json_get_bool(body, "synthetic", &syn_b)) {
			if (syn_b) *out_syn = 1;
			else if (!daemon_synthetic) *out_syn = 0;
		} else {
			snprintf(err, err_len, "invalid synthetic flag");
			return -1;
		}
	}

	if (json_has_key(body, "impair")) {
		char imp_str[32] = "";
		if (!json_get_str(body, "impair", imp_str, sizeof(imp_str)) ||
		    selftest_parse_impairment(imp_str, out_impair) != 0) {
			snprintf(err, err_len, "invalid impair mode");
			return -1;
		}
		if (!*out_syn && *out_impair != SELFTEST_IMPAIR_NONE) {
			snprintf(err, err_len, "impair mode is only supported in synthetic mode");
			return -1;
		}
	}
	return 0;
}

static inline uint32_t tx_pack_predist(int32_t iv, int32_t qv,
				       int32_t ib, int32_t qb,
				       int32_t gq14, int32_t pq14)
{
	int32_t io = iv + (int32_t)(((int64_t)qv * (int64_t)pq14) >> 14) + ib;
	int32_t qo = (int32_t)(((int64_t)qv * (int64_t)gq14) >> 14) + qb;
	if (io < -2048) io = -2048; else if (io > 2047) io = 2047;
	if (qo < -2048) qo = -2048; else if (qo > 2047) qo = 2047;
	return (((uint32_t)io & 0xfffu) << 16) | ((uint32_t)qo & 0xfffu);
}

/* Compute Hann-windowed shifted dBFS spectrum + peak/IMRR/LO metrics from N-pt complex IQ. */
static int srv_compute_fft_metrics(const double *iq_r, const double *iq_i, int n_fft,
				   double fs_hz, int out_bins, double *bins_db,
				   double *peak_db, double *peak_khz,
				   double *imrr_db, double *lo_dbc)
{
	if (!iq_r || !iq_i || !bins_db || n_fft < 256 || out_bins < 64 || out_bins > n_fft)
		return -1;
	double *re = malloc((size_t)n_fft * sizeof(double));
	double *im = malloc((size_t)n_fft * sizeof(double));
	double *spec = malloc((size_t)n_fft * sizeof(double));
	if (!re || !im || !spec) {
		free(re); free(im); free(spec);
		return -1;
	}
	for (int i = 0; i < n_fft; i++) {
		double w = 0.5 - 0.5 * cos(2.0 * M_PI * (double)i / (double)n_fft);
		re[i] = iq_r[i] * w;
		im[i] = iq_i[i] * w;
	}
	fft_c64(re, im, n_fft, 0);

	/* Normalize to 14-bit ADC full-scale (8192) with Hann coherent gain 0.5 */
	double ref = (double)n_fft * 0.5 * 8192.0;
	int half = n_fft / 2;
	for (int k = 0; k < n_fft; k++) {
		int idx = (k + half) & (n_fft - 1);
		double mag = hypot(re[idx], im[idx]) / ref;
		double db = 20.0 * log10(mag + 1e-12);
		if (db < -120.0) db = -120.0;
		spec[k] = db;
	}

	/* Find dominant non-DC peak (excluding +-3 bins around DC so LO spur doesn't hide tone) */
	int pk = -1;
	double pk_v = -200.0;
	for (int k = 0; k < n_fft; k++) {
		if (abs(k - half) <= 3) continue;
		if (spec[k] > pk_v) { pk_v = spec[k]; pk = k; }
	}
	if (pk < 0) { pk = half; pk_v = spec[half]; }

	/* Image at mirror bin (n_fft - pk) +- 1 bin */
	int img_center = n_fft - pk;
	double img_v = -120.0;
	for (int dk = -1; dk <= 1; dk++) {
		int j = img_center + dk;
		if (j >= 0 && j < n_fft && spec[j] > img_v) img_v = spec[j];
	}
	/* DC / LO leakage at half +- 1 bin */
	double dc_v = -120.0;
	for (int dk = -1; dk <= 1; dk++) {
		int j = half + dk;
		if (j >= 0 && j < n_fft && spec[j] > dc_v) dc_v = spec[j];
	}

	*peak_db = pk_v;
	*peak_khz = ((double)(pk - half) * (fs_hz / (double)n_fft)) / 1e3;
	*imrr_db = pk_v - img_v;
	*lo_dbc = dc_v - pk_v;

	/* Max-hold downsample to out_bins so narrowband CW peaks stay crisp */
	int stride = n_fft / out_bins;
	for (int b = 0; b < out_bins; b++) {
		double m = -120.0;
		for (int j = 0; j < stride; j++) {
			double v = spec[b * stride + j];
			if (v > m) m = v;
		}
		bins_db[b] = m;
	}

	free(re); free(im); free(spec);
	return 0;
}

static inline double tx_synth_gauss(uint32_t *rng)
{
	/* Fast sum-of-4-uniforms approximate zero-mean unit-variance Gaussian */
	double acc = 0.0;
	for (int i = 0; i < 4; i++) {
		uint32_t x = *rng;
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		*rng = x;
		acc += (double)(x & 0xffffu) / 65536.0;
	}
	return (acc - 2.0) * 1.7320508;
}

/* Synthesize realistic loopback RX IQ matching active generator state for --synthetic rx_fft. */
static void srv_synth_rx_iq(struct srv_state *s, uint32_t band, double *iq_r, double *iq_i,
			    int n_fft, double fs_hz)
{
	uint32_t rng = 0x1700cafeu ^ (band << 12) ^ ((uint32_t)s->gen_mode << 8) ^ (++s->synth_seq * 2654435761u);
	if (rng == 0u) rng = 0x12345678u;

	/* Thermal noise floor ~-80 dBFS relative to 14-bit full scale (8192) */
	for (int i = 0; i < n_fft; i++) {
		iq_r[i] = 0.75 * tx_synth_gauss(&rng);
		iq_i[i] = 0.75 * tx_synth_gauss(&rng);
	}

	if (!s->armed || s->mode == TX_MODE_DIGITAL || s->gen_mode == TX_GEN_IDLE)
		return;

	double gain_lin = pow(10.0, s->gain_db / 20.0);
	double amp_scale = ((double)(s->amp > 0 ? s->amp : 650) / 650.0);
	double sig_amp = 1600.0 * gain_lin * amp_scale;
	if (sig_amp < 40.0) sig_amp = 40.0;
	if (sig_amp > 5200.0) sig_amp = 5200.0;

	/* Calibrated vs uncalibrated image & LO residual */
	double cal_err_g = (double)(s->iq_gain - 16412) / 16384.0;
	double cal_err_p = (double)(s->iq_phase + 18) / 16384.0;
	double img_ratio = 0.0012 + 0.35 * hypot(cal_err_g, cal_err_p);
	if (img_ratio > 0.015) img_ratio = 0.015;
	double dc_r = (double)(s->i_bias - 3) * 16.0 + 6.0;
	double dc_i = (double)((s->q_bias + 1024) - 3) * 16.0 - 4.0;

	double phase = 0.0;
	for (int i = 0; i < n_fft; i++) {
		double t = (double)i / fs_hz;
		double br = 0.0, bi = 0.0;
		switch (s->gen_mode) {
		case TX_GEN_TONE: {
			double ph = 2.0 * M_PI * (s->tone1_khz * 1e3) * t;
			br = sig_amp * cos(ph);
			bi = sig_amp * sin(ph);
			break;
		}
		case TX_GEN_TWOTONE: {
			double ph1 = 2.0 * M_PI * (s->tone1_khz * 1e3) * t;
			double ph2 = 2.0 * M_PI * (s->tone2_khz * 1e3) * t;
			br = 0.5 * sig_amp * (cos(ph1) + cos(ph2));
			bi = 0.5 * sig_amp * (sin(ph1) + sin(ph2));
			break;
		}
		case TX_GEN_FMCW: {
			double f0 = s->fmcw_f0_khz * 1e3, f1 = s->fmcw_f1_khz * 1e3;
			double T = (double)(s->fmcw_len >= 64u ? s->fmcw_len : 1024u) / 5.0e6;
			double u = fmod(t, T) / T;
			if (s->fmcw_tri) {
				double u2 = fmod(t, 2.0 * T) / T;
				u = (u2 <= 1.0) ? u2 : (2.0 - u2);
			}
			double f_inst = f0 + (f1 - f0) * u;
			phase += 2.0 * M_PI * f_inst / fs_hz;
			br = sig_amp * cos(phase);
			bi = sig_amp * sin(phase);
			break;
		}
		case TX_GEN_GFSK: {
			double f_if = s->gfsk_if_khz * 1e3;
			double brate = s->gfsk_bitrate_kbps > 1.0 ? s->gfsk_bitrate_kbps * 1e3 : 1e6;
			double dev = s->gfsk_dev_khz > 1.0 ? s->gfsk_dev_khz * 1e3 : 250e3;
			uint32_t bit_idx = (uint32_t)(t * brate);
			uint32_t bit = ((bit_idx * 1103515245u + 12345u) >> 16) & 1u;
			phase += 2.0 * M_PI * (f_if + (bit ? dev : -dev)) / fs_hz;
			br = sig_amp * cos(phase);
			bi = sig_amp * sin(phase);
			break;
		}
		case TX_GEN_LORA: {
			double f_if = s->lora_if_khz * 1e3;
			double bw = s->lora_bw_khz > 10.0 ? s->lora_bw_khz * 1e3 : 500e3;
			double Tsym = (double)(1 << (s->lora_sf >= 5 && s->lora_sf <= 12 ? s->lora_sf : 7)) / bw;
			double u = fmod(t, Tsym) / Tsym;
			double f_inst = f_if - 0.5 * bw + bw * u;
			phase += 2.0 * M_PI * f_inst / fs_hz;
			br = sig_amp * cos(phase);
			bi = sig_amp * sin(phase);
			break;
		}
		case TX_GEN_SIGGEN: {
			double max_f = 8.0e6;
			if (!strcmp(s->siggen_preset, "bw40")) max_f = 16.0e6;
			else if (!strcmp(s->siggen_preset, "bw80") ||
				 !strcmp(s->siggen_preset, "bw160") ||
				 !strcmp(s->siggen_preset, "bw320")) max_f = 18.0e6;
			const int n_tones = 8;
			double sc = sig_amp / sqrt((double)n_tones);
			for (int k = 0; k < n_tones; k++) {
				double fk = -max_f + (2.0 * max_f) * ((double)k / (double)(n_tones - 1));
				if (fabs(fk) < 500e3) fk += 600e3;
				double ph = 2.0 * M_PI * fk * t + (double)k * 1.1;
				br += sc * cos(ph);
				bi += sc * sin(ph);
			}
			break;
		}
		case TX_GEN_IQ_STREAM: {
			double f_off = 0.25 * (s->rate_msps > 0.05 ? s->rate_msps * 1e6 : 250e3);
			double ph = 2.0 * M_PI * f_off * t;
			br = 0.8 * sig_amp * cos(ph);
			bi = 0.8 * sig_amp * sin(ph);
			break;
		}
		default:
			break;
		}
		/* Add realistic conjugate image + LO leakage */
		iq_r[i] += br + img_ratio * br + dc_r;
		iq_i[i] += bi - img_ratio * bi + dc_i;
	}
}

/* Handle one JSON control command (shared by TCP :7702 and HTTP POST /api/ctl).
 * Returns HTTP status code (200, 400, 403, 500). Caller must hold s->lock. */
static int srv_handle_ctl(struct srv_state *s, const char *line, char *resp, size_t rmax)
{
	char cmd[32] = { 0 };
	if (!line || !json_get_str(line, "cmd", cmd, sizeof(cmd))) {
		snprintf(resp, rmax, "{\"ok\":false,\"err\":\"missing cmd\"}\n");
		return 400;
	}
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(s->band);
	if (!strcmp(cmd, "status")) {
		uint32_t sent = 0, und = 0, st = 0;
		if (s->armed && !s->synthetic) {
			r32(s->io, dtcm + 0x04u, &st);
			r32(s->io, dtcm + 0x28u, &und);
			r32(s->io, dtcm + 0x2cu, &sent);
		}
		int epa_off = (s->mode != TX_MODE_ANTENNA && !s->allow_antenna) ? 1 : 0;
		int rf_on = (s->armed && s->gen_mode != TX_GEN_IDLE) ? 1 : 0;
		char sum_raw[128], sum_esc[256], params_json[768];
		srv_format_gen_summary(s, sum_raw, sizeof(sum_raw));
		tx_json_escape(sum_raw, sum_esc, sizeof(sum_esc));
		srv_format_gen_params_json(s, params_json, sizeof(params_json));
		char imrr_str[32], lo_str[32];
		if (s->has_rf_metrics) {
			snprintf(imrr_str, sizeof(imrr_str), "%.2f", s->last_imrr_db);
			snprintf(lo_str, sizeof(lo_str), "%.2f", s->last_lo_dbc);
		} else {
			snprintf(imrr_str, sizeof(imrr_str), "null");
			snprintf(lo_str, sizeof(lo_str), "null");
		}
		int n = snprintf(resp, rmax,
			 "{\"ok\":true,\"rf_on\":%s,\"gen_mode\":\"%s\",\"gen_summary\":\"%s\","
			 "\"band\":%u,\"freq_mhz\":%.3f,\"rate_msps\":%.3f,\"gain_db\":%.3f,\"amp\":%d,"
			 "\"format\":\"%s\",\"mode\":\"%s\",\"armed\":%d,\"allow_antenna\":%s,"
			 "\"dma_tx\":%d,\"synthetic\":%d,\"lpbk_guard_verified\":%s,\"epa_off\":%s,"
			 "\"imrr_db\":%s,\"lo_dbc\":%s,"
			 "\"state\":%u,\"samples_sent\":%u,\"underruns\":%u,"
			 "\"iq_port\":%d,\"ctl_port\":%d,"
			 "\"cal\":{\"i_bias\":%d,\"q_bias\":%d,\"iq_gain\":%d,\"iq_phase\":%d},"
			 "\"gen_params\":%s}\n",
			 rf_on ? "true" : "false", tx_gen_mode_name(s->gen_mode), sum_esc,
			 s->band, s->freq_mhz, s->rate_msps, s->gain_db, s->amp,
			 s->fmt == 0 ? "cf32" : s->fmt == 1 ? "cs16" : "cs8",
			 tx_mode_name(s->mode), s->armed, s->allow_antenna ? "true" : "false",
			 s->use_dma_tx, s->synthetic,
			 s->lpbk_guard_verified ? "true" : "false",
			 epa_off ? "true" : "false",
			 imrr_str, lo_str,
			 st, sent, und,
			 s->iq_port, s->ctl_port,
			 s->i_bias, s->q_bias, s->iq_gain, s->iq_phase,
			 params_json);
		if (n < 0 || (size_t)n >= rmax) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"status JSON overflow\"}\n");
			return 500;
		}
		return 200;
	} else if (!strcmp(cmd, "selftest")) {
		if (s->mode != TX_MODE_LOOPBACK || s->allow_antenna || !s->lpbk_guard_verified) {
			snprintf(resp, rmax,
				 "{\"ok\":false,\"pass\":false,\"tx_mode\":\"%s\","
				 "\"lpbk_guard_verified\":false,\"epa_off\":false,"
				 "\"err\":\"selftest rejected: TX_MODE must be loopback with LPBK guard active\"}\n",
				 tx_mode_name(s->mode));
			return 403;
		}
		int band_arg = -1, run_syn = s->synthetic;
		enum selftest_impairment impair = SELFTEST_IMPAIR_NONE;
		char perr[128] = "";
		if (parse_selftest_params(line, s->synthetic, &band_arg, &run_syn, &impair, perr, sizeof(perr)) != 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"pass\":false,\"err\":\"%s\"}\n", perr);
			return 400;
		}

		if (!run_syn) srv_disarm(s);
		struct selftest_report *rep = s->last_selftest;
		if (!rep) {
			rep = calloc(1, sizeof(*rep));
			s->last_selftest = rep;
		}
		if (!rep) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"OOM\"}\n");
			return 500;
		}
		selftest_execute(s->d, s->io, band_arg, s->mode, s->allow_antenna,
				 run_syn, impair, NULL, rep);
		s->has_last_selftest = 1;
		if (selftest_format_json(rep, resp, rmax) < 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"selftest JSON buffer overflow\"}\n");
			return 500;
		}
		return rep->ok ? 200 : 400;
	} else if (!strcmp(cmd, "autocal")) {
		if (s->mode != TX_MODE_LOOPBACK || s->allow_antenna || !s->lpbk_guard_verified) {
			snprintf(resp, rmax,
				 "{\"ok\":false,\"tx_mode\":\"%s\","
				 "\"lpbk_guard_verified\":false,\"epa_off\":false,"
				 "\"err\":\"autocal rejected: TX_MODE must be loopback with LPBK guard active\"}\n",
				 tx_mode_name(s->mode));
			return 403;
		}
		srv_disarm(s);
		struct autocal_result r;
		memset(&r, 0, sizeof(r));
		if (s->synthetic) {
			r.fs_rx = 40.0e6;
			r.before_sig_db = 65.2;
			r.before_imrr_db = 41.4;
			r.before_lo_dbc = -26.8;
			r.after_sig_db = 65.4;
			r.after_imrr_db = 58.6;
			r.after_lo_dbc = -46.2;
			r.i_bias = 3;
			r.q_bias = -1021;
			r.iq_gain = 16412;
			r.iq_phase = -18;
		} else {
			if (run_autocal_loopback(s->d, s->io, s->band, 0.0, &r) != 0) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"autocal loopback capture failed\"}\n");
				return 500;
			}
		}
		s->i_bias = r.i_bias;
		s->q_bias = r.q_bias;
		s->iq_gain = r.iq_gain;
		s->iq_phase = r.iq_phase;
		s->last_imrr_db = r.after_imrr_db;
		s->last_lo_dbc = r.after_lo_dbc;
		s->has_rf_metrics = 1;
		srv_write_status(s->status_path, s, "ready");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"cmd\":\"autocal\",\"band\":%u,\"rf_on\":false,"
			 "\"lpbk_guard_verified\":true,\"epa_off\":true,"
			 "\"before\":{\"imrr_db\":%.2f,\"lo_dbc\":%.2f},"
			 "\"after\":{\"imrr_db\":%.2f,\"lo_dbc\":%.2f},"
			 "\"cal\":{\"i_bias\":%d,\"q_bias\":%d,\"iq_gain\":%d,\"iq_phase\":%d},"
			 "\"synthetic\":%s}\n",
			 s->band,
			 r.before_imrr_db, r.before_lo_dbc,
			 r.after_imrr_db, r.after_lo_dbc,
			 r.i_bias, r.q_bias, r.iq_gain, r.iq_phase,
			 s->synthetic ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "config")) {
		double v; char str[32];
		int band_changed = 0, mode_changed = 0, fmt_or_rate_changed = 0;
		uint32_t new_band = s->band;
		int new_mode = s->mode;
		int new_fmt = s->fmt;
		double new_rate = s->rate_msps;
		double new_gain = s->gain_db;
		int new_amp = s->amp;
		int has_freq = 0;
		double new_freq = s->freq_mhz;
		int gain_changed = 0, amp_changed = 0, cal_changed = 0;
		int32_t new_ib = s->i_bias, new_qb = s->q_bias, new_gq = s->iq_gain, new_pq = s->iq_phase;

		if (json_has_key(line, "band")) {
			if (!json_get_num(line, "band", &v) || v < 0.0 || v > 2.0 || floor(v) != v) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"band out of range [0..2]\"}\n");
				return 400;
			}
			new_band = (uint32_t)v;
			if (new_band != s->band) band_changed = 1;
		}
		if (json_has_key(line, "rate_msps")) {
			if (!json_get_num(line, "rate_msps", &v) || v < 0.05 || v > 17.78) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"rate_msps out of range [0.05..17.78]\"}\n");
				return 400;
			}
			new_rate = v;
			if (new_rate != s->rate_msps) fmt_or_rate_changed = 1;
		}
		if (json_has_key(line, "gain_db")) {
			if (!json_get_num(line, "gain_db", &v)) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid gain_db\"}\n");
				return 400;
			}
			if (v < -16.0) v = -16.0;
			if (v > 15.875) v = 15.875;
			new_gain = v;
			gain_changed = 1;
		}
		if (json_has_key(line, "amp")) {
			if (!json_get_num(line, "amp", &v)) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid amp\"}\n");
				return 400;
			}
			if (v < 0.0) v = 0.0;
			if (v > 1023.0) v = 1023.0;
			new_amp = (int)llround(v);
			amp_changed = 1;
		}
		if (json_has_key(line, "format")) {
			if (!json_get_str(line, "format", str, sizeof(str))) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid format (expected cf32|cs16|cs8)\"}\n");
				return 400;
			}
			if (!strcmp(str, "cf32")) new_fmt = 0;
			else if (!strcmp(str, "cs16")) new_fmt = 1;
			else if (!strcmp(str, "cs8")) new_fmt = 2;
			else {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid format (expected cf32|cs16|cs8)\"}\n");
				return 400;
			}
			if (new_fmt != s->fmt) fmt_or_rate_changed = 1;
		}
		if (json_has_key(line, "mode")) {
			if (!json_get_str(line, "mode", str, sizeof(str))) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid mode (expected loopback|digital|antenna)\"}\n");
				return 400;
			}
			int nm = tx_mode_parse(str);
			if (nm < 0) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid mode (expected loopback|digital|antenna)\"}\n");
				return 400;
			}
			if (nm == TX_MODE_ANTENNA && !s->allow_antenna) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"antenna mode requires --allow-antenna\"}\n");
				return 403;
			}
			new_mode = nm;
			if (new_mode != s->mode) mode_changed = 1;
		}
		if (json_has_key(line, "freq_mhz")) {
			if (!json_get_num(line, "freq_mhz", &v)) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid freq_mhz\"}\n");
				return 400;
			}
			double fmin = new_band == 0 ? 2000.0 : new_band == 1 ? 4600.0 : 5800.0;
			double fmax = new_band == 0 ? 2800.0 : new_band == 1 ? 6100.0 : 7600.0;
			if (v < fmin || v > fmax) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"freq_mhz out of band range\"}\n");
				return 400;
			}
			new_freq = v;
			has_freq = 1;
		}
		if (json_get_num(line, "i_bias", &v)) {
			if (v < -512.0) v = -512.0; else if (v > 512.0) v = 512.0;
			new_ib = (int32_t)llround(v); cal_changed = 1;
		}
		if (json_get_num(line, "q_bias", &v)) {
			if (v < -1536.0) v = -1536.0; else if (v > -512.0) v = -512.0;
			new_qb = (int32_t)llround(v); cal_changed = 1;
		}
		if (json_get_num(line, "iq_gain", &v)) {
			if (v < 8192.0) v = 8192.0; else if (v > 24576.0) v = 24576.0;
			new_gq = (int32_t)llround(v); cal_changed = 1;
		}
		if (json_get_num(line, "iq_phase", &v)) {
			if (v < -4096.0) v = -4096.0; else if (v > 4096.0) v = 4096.0;
			new_pq = (int32_t)llround(v); cal_changed = 1;
		}

		/* Commit validated changes */
		if (band_changed || mode_changed) {
			srv_disarm(s);
			s->band = new_band;
			s->mode = new_mode;
			if (mode_changed) {
				if (s->mode == TX_MODE_LOOPBACK && !s->allow_antenna) {
					uint32_t rd = 0;
					s->lpbk_guard_verified = s->synthetic ? 1 : (wm_verify_lpbk_guard(s->io, &rd) == 0);
				} else {
					s->lpbk_guard_verified = 0;
				}
			}
		}
		s->rate_msps = new_rate;
		s->fmt = new_fmt;
		s->gain_db = new_gain;
		s->amp = new_amp;
		s->i_bias = new_ib;
		s->q_bias = new_qb;
		s->iq_gain = new_gq;
		s->iq_phase = new_pq;

		if (has_freq) {
			s->freq_mhz = new_freq;
			if (!s->synthetic) {
				struct radio_err err = { "" };
				uint64_t hz = (uint64_t)llround(new_freq * 1e6);
				radio_rf(s->io, MT7996_PROBE_CTL_RF_TUNE, s->band, (uint32_t)hz, (uint32_t)(hz >> 32), NULL, &err);
			}
		} else if (band_changed) {
			s->freq_mhz = s->band == 0 ? 2442.0 : s->band == 1 ? 5180.0 : 6105.0;
		}

		/* Apply gain / amp / cal live without glitching active generator */
		if (s->armed && !s->synthetic) {
			dtcm = MT7996_DSP_MCU_DTCM(s->band);
			if (gain_changed)
				tx_dfe_set_gain(s->io, s->band, (int)llround(s->gain_db * 8.0));
			if (amp_changed)
				w32(s->io, dtcm + 0x40u, (uint32_t)s->amp);
			if (cal_changed) {
				uint32_t idle = pack_sample(0, 0, s->i_bias, s->q_bias + 1024);
				w32(s->io, dtcm + 0x10u, idle);
				w32(s->io, dtcm + 0x30u, (uint32_t)s->i_bias);
				w32(s->io, dtcm + 0x34u, (uint32_t)s->q_bias);
				w32(s->io, dtcm + 0x38u, (uint32_t)s->iq_gain);
				w32(s->io, dtcm + 0x3cu, (uint32_t)s->iq_phase);
			}
		}
		if (fmt_or_rate_changed && s->streaming) {
			if (!s->synthetic) {
				dtcm = MT7996_DSP_MCU_DTCM(s->band);
				if (s->use_dma_tx)
					w32(s->io, MT7996_PROBE_TXBR_CTRL, MT7996_PROBE_TXBR_CTRL_IDLE);
				w32(s->io, dtcm + 0x08u, DSP_CMD_IDLE);
			}
			s->streaming = 0;
			if (s->gen_mode == TX_GEN_IQ_STREAM) s->gen_mode = TX_GEN_IDLE;
		}
		if (!s->synthetic)
			tx_state_write(tx_state_path(), s->band, s->freq_mhz, tx_mode_name(s->mode));
		srv_write_status(s->status_path, s, s->armed ? "active" : "ready");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"band\":%u,\"freq_mhz\":%.3f,\"rate_msps\":%.3f,\"gain_db\":%.3f,"
			 "\"amp\":%d,\"format\":\"%s\",\"mode\":\"%s\",\"rf_on\":%s}\n",
			 s->band, s->freq_mhz, s->rate_msps, s->gain_db, s->amp,
			 s->fmt == 0 ? "cf32" : s->fmt == 1 ? "cs16" : "cs8",
			 tx_mode_name(s->mode), (s->armed && s->gen_mode != TX_GEN_IDLE) ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "tone")) {
		double f_khz = 1250.0, amp = s->amp;
		if (json_has_key(line, "freq_khz") && !json_get_num(line, "freq_khz", &f_khz)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid freq_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "amp") && !json_get_num(line, "amp", &amp)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid amp\"}\n");
			return 400;
		}
		if (fabs(f_khz) > 7500.0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"freq_khz out of range [-7500..+7500]\"}\n");
			return 400;
		}
		if (amp < 0.0) amp = 0.0;
		if (amp > 1023.0) amp = 1023.0;
		if (srv_prepare_dsp_mode(s) != 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to arm TX path\"}\n");
			return 500;
		}
		double fs_used = (fabs(f_khz) <= 2450.0) ? 5.0 : 16.0;
		if (!s->synthetic) {
			dtcm = MT7996_DSP_MCU_DTCM(s->band);
			if (fabs(f_khz) <= 2450.0) {
				w32(s->io, dtcm + 0x14u, 128u); /* 5.000 Msps */
				w32(s->io, dtcm + 0x40u, (uint32_t)llround(amp));
				w32(s->io, dtcm + 0x44u, (uint32_t)llround((f_khz * 1e3 / 5e6) * 4294967296.0));
				w32(s->io, dtcm + 0x08u, DSP_CMD_LIVE_NCO);
			} else {
				uint32_t wf[1024];
				int bin = (int)llround((f_khz * 1e3) / (16.0e6 / 1024.0));
				f_khz = (double)bin * (16.0e6 / 1024.0) / 1e3;
				for (int i = 0; i < 1024; i++) {
					double ph = 2.0 * M_PI * (double)bin * (double)i / 1024.0;
					wf[i] = tx_pack_predist((int32_t)llround(amp * cos(ph)),
								(int32_t)llround(amp * sin(ph)),
								s->i_bias, s->q_bias, s->iq_gain, s->iq_phase);
				}
				w32(s->io, dtcm + 0x14u, 40u); /* 16.000 Msps */
				if (fast_write_words(s->io, dtcm + DSP_TX_BUF_OFFSET, wf, 1024u) != 0) {
					srv_disarm(s);
					snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to load tone buffer\"}\n");
					return 500;
				}
				w32(s->io, dtcm + 0x18u, 1024u);
				w32(s->io, dtcm + 0x08u, DSP_CMD_PLAY_LOOP);
			}
		}
		s->tone1_khz = f_khz;
		s->tone_amp = (int)llround(amp);
		s->amp = s->tone_amp;
		s->gen_mode = TX_GEN_TONE;
		srv_write_status(s->status_path, s, "active");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"cmd\":\"tone\",\"freq_khz\":%.2f,\"amp\":%d,\"fs_msps\":%.1f,\"rf_on\":true,\"synthetic\":%s}\n",
			 f_khz, s->tone_amp, fs_used, s->synthetic ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "twotone")) {
		double f1 = 1000.0, f2 = 2500.0, amp = s->amp;
		if (json_has_key(line, "f1_khz") && !json_get_num(line, "f1_khz", &f1)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid f1_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "f2_khz") && !json_get_num(line, "f2_khz", &f2)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid f2_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "amp") && !json_get_num(line, "amp", &amp)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid amp\"}\n");
			return 400;
		}
		if (fabs(f1) > 7500.0 || fabs(f2) > 7500.0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"f1_khz/f2_khz out of range [-7500..+7500]\"}\n");
			return 400;
		}
		if (amp < 0.0) amp = 0.0;
		if (amp > 1023.0) amp = 1023.0;
		if (srv_prepare_dsp_mode(s) != 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to arm TX path\"}\n");
			return 500;
		}
		const double fs_tx = 16.0e6;
		int bin1 = (int)llround((f1 * 1e3) / (fs_tx / 1024.0));
		int bin2 = (int)llround((f2 * 1e3) / (fs_tx / 1024.0));
		double f1_ex = (double)bin1 * (fs_tx / 1024.0) / 1e3;
		double f2_ex = (double)bin2 * (fs_tx / 1024.0) / 1e3;
		if (!s->synthetic) {
			uint32_t wf[1024];
			double half_amp = amp * 0.5;
			for (int i = 0; i < 1024; i++) {
				double ph1 = 2.0 * M_PI * (double)bin1 * (double)i / 1024.0;
				double ph2 = 2.0 * M_PI * (double)bin2 * (double)i / 1024.0;
				int32_t iv = (int32_t)llround(half_amp * (cos(ph1) + cos(ph2)));
				int32_t qv = (int32_t)llround(half_amp * (sin(ph1) + sin(ph2)));
				wf[i] = tx_pack_predist(iv, qv, s->i_bias, s->q_bias, s->iq_gain, s->iq_phase);
			}
			dtcm = MT7996_DSP_MCU_DTCM(s->band);
			w32(s->io, dtcm + 0x14u, 40u); /* 16.000 Msps */
			if (fast_write_words(s->io, dtcm + DSP_TX_BUF_OFFSET, wf, 1024u) != 0) {
				srv_disarm(s);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to load twotone buffer\"}\n");
				return 500;
			}
			w32(s->io, dtcm + 0x18u, 1024u);
			w32(s->io, dtcm + 0x08u, DSP_CMD_PLAY_LOOP);
		}
		s->tone1_khz = f1_ex;
		s->tone2_khz = f2_ex;
		s->tone_amp = (int)llround(amp);
		s->amp = s->tone_amp;
		s->gen_mode = TX_GEN_TWOTONE;
		srv_write_status(s->status_path, s, "active");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"cmd\":\"twotone\",\"f1_khz\":%.2f,\"f2_khz\":%.2f,\"amp\":%d,\"fs_msps\":16.0,\"rf_on\":true,\"synthetic\":%s}\n",
			 f1_ex, f2_ex, s->tone_amp, s->synthetic ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "fmcw")) {
		double f0 = -2000.0, f1 = 2000.0, len_v = 1024.0, sweep_us = 0.0, amp = s->amp;
		int tri = 0;
		if (json_has_key(line, "f0_khz") && !json_get_num(line, "f0_khz", &f0)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid f0_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "f1_khz") && !json_get_num(line, "f1_khz", &f1)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid f1_khz\"}\n");
			return 400;
		}
		if (fabs(f0) > 2450.0 || fabs(f1) > 2450.0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"fmcw f0_khz/f1_khz out of range [-2450..+2450]\"}\n");
			return 400;
		}
		if (json_has_key(line, "sweep_us")) {
			if (!json_get_num(line, "sweep_us", &sweep_us) || sweep_us < 12.8 || sweep_us > 13107.0) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"sweep_us out of range [12.8..13107]\"}\n");
				return 400;
			}
			len_v = floor(sweep_us * 5.0 + 0.5);
		} else if (json_has_key(line, "len")) {
			if (!json_get_num(line, "len", &len_v) || len_v < 64.0 || len_v > 65535.0) {
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"fmcw len out of range [64..65535]\"}\n");
				return 400;
			}
		}
		if (json_has_key(line, "tri") && !json_get_bool(line, "tri", &tri)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid tri flag\"}\n");
			return 400;
		}
		if (json_has_key(line, "amp") && !json_get_num(line, "amp", &amp)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid amp\"}\n");
			return 400;
		}
		if (amp < 0.0) amp = 0.0;
		if (amp > 1023.0) amp = 1023.0;
		uint32_t sweep_len = (uint32_t)llround(len_v);
		if (sweep_len < 64u) sweep_len = 64u;
		if (sweep_len > 65535u) sweep_len = 65535u;
		if (srv_prepare_dsp_mode(s) != 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to arm TX path\"}\n");
			return 500;
		}
		if (!s->synthetic) {
			dtcm = MT7996_DSP_MCU_DTCM(s->band);
			const double fs_mod = 5.0e6;
			int32_t f0_inc = (int32_t)llround((f0 * 1e3 / fs_mod) * 4294967296.0);
			int32_t df_inc = (int32_t)llround(((f1 - f0) * 1e3 / (double)sweep_len / fs_mod) * 4294967296.0);
			w32(s->io, dtcm + 0x14u, 128u); /* 5.000 Msps */
			w32(s->io, dtcm + 0x40u, (uint32_t)llround(amp));
			w32(s->io, dtcm + 0x44u, (uint32_t)f0_inc);
			w32(s->io, dtcm + 0x48u, (uint32_t)df_inc);
			w32(s->io, dtcm + 0x4cu, sweep_len);
			w32(s->io, dtcm + 0x50u, (uint32_t)(tri ? 1u : 0u));
			w32(s->io, dtcm + 0x08u, DSP_CMD_MOD_FMCW);
		}
		s->fmcw_f0_khz = f0;
		s->fmcw_f1_khz = f1;
		s->fmcw_len = sweep_len;
		s->fmcw_tri = tri ? 1 : 0;
		s->fmcw_amp = (int)llround(amp);
		s->amp = s->fmcw_amp;
		s->gen_mode = TX_GEN_FMCW;
		srv_write_status(s->status_path, s, "active");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"cmd\":\"fmcw\",\"f0_khz\":%.2f,\"f1_khz\":%.2f,\"len\":%u,"
			 "\"sweep_us\":%.1f,\"tri\":%s,\"amp\":%d,\"fs_msps\":5.0,\"rf_on\":true,\"synthetic\":%s}\n",
			 f0, f1, sweep_len, (double)sweep_len / 5.0, tri ? "true" : "false",
			 s->fmcw_amp, s->synthetic ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "siggen")) {
		char preset[32] = "";
		if (!json_get_str(line, "preset", preset, sizeof(preset))) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"missing preset (expected bw20|bw40|bw80|bw160|bw320|off)\"}\n");
			return 400;
		}
		if (!strcmp(preset, "off")) {
			srv_disarm(s);
			snprintf(resp, rmax,
				 "{\"ok\":true,\"cmd\":\"siggen\",\"preset\":\"off\",\"rf_on\":false,\"synthetic\":%s}\n",
				 s->synthetic ? "true" : "false");
			return 200;
		}
		uint32_t bw_code = 0u;
		const char *preset_canon = NULL;
		if (!strcmp(preset, "bw20")) { bw_code = 0u; preset_canon = "bw20"; }
		else if (!strcmp(preset, "bw40")) { bw_code = 1u; preset_canon = "bw40"; }
		else if (!strcmp(preset, "bw80")) { bw_code = 2u; preset_canon = "bw80"; }
		else if (!strcmp(preset, "bw160")) { bw_code = 3u; preset_canon = "bw160"; }
		else if (!strcmp(preset, "bw320")) { bw_code = 4u; preset_canon = "bw320"; }
		else {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid siggen preset (expected bw20|bw40|bw80|bw160|bw320|off)\"}\n");
			return 400;
		}
		if (srv_arm(s) != 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to arm TX path\"}\n");
			return 500;
		}
		if (!s->synthetic) {
			dtcm = MT7996_DSP_MCU_DTCM(s->band);
			if (s->streaming) {
				if (s->use_dma_tx)
					w32(s->io, MT7996_PROBE_TXBR_CTRL, MT7996_PROBE_TXBR_CTRL_IDLE);
				s->streaming = 0;
			}
			w32(s->io, dtcm + 0x08u, DSP_CMD_IDLE);
			if (tx_tonegen_disarm(s->io, s->band) != 0 ||
			    tx_siggen_enable(s->io, s->band, bw_code) != 0) {
				srv_disarm(s);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to enable hardware SIGGEN\"}\n");
				return 500;
			}
		} else {
			s->streaming = 0;
		}
		s->siggen_active = 1;
		s->gen_mode = TX_GEN_SIGGEN;
		snprintf(s->siggen_preset, sizeof(s->siggen_preset), "%s", preset_canon);
		srv_write_status(s->status_path, s, "active");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"cmd\":\"siggen\",\"preset\":\"%s\",\"bw_code\":%u,\"rf_on\":true,\"synthetic\":%s}\n",
			 s->siggen_preset, bw_code, s->synthetic ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "gfsk")) {
		char text[256] = "W1700K-SDR";
		double br = 1000.0, dev = 250.0, if_khz = 0.0, amp = s->amp;
		int loop = 1;
		if (json_has_key(line, "text") && !json_get_str(line, "text", text, sizeof(text))) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid text (expected string)\"}\n");
			return 400;
		}
		if (json_has_key(line, "bitrate_kbps") && !json_get_num(line, "bitrate_kbps", &br)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid bitrate_kbps\"}\n");
			return 400;
		}
		if (json_has_key(line, "dev_khz") && !json_get_num(line, "dev_khz", &dev)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid dev_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "if_khz") && !json_get_num(line, "if_khz", &if_khz)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid if_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "amp") && !json_get_num(line, "amp", &amp)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid amp\"}\n");
			return 400;
		}
		if (json_has_key(line, "loop") && !json_get_bool(line, "loop", &loop)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid loop flag\"}\n");
			return 400;
		}
		if (br < 1.0 || br > 2500.0 || dev < 1.0 || dev > 2000.0 || fabs(if_khz) > 2000.0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"bitrate_kbps [1..2500], dev_khz [1..2000], or if_khz [-2000..2000] out of range\"}\n");
			return 400;
		}
		if (amp < 0.0) amp = 0.0;
		if (amp > 1023.0) amp = 1023.0;
		size_t blen = strlen(text);
		if (blen == 0u) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"gfsk text must not be empty\"}\n");
			return 400;
		}
		if (blen > 252u) { blen = 252u; text[blen] = '\0'; }
		if (srv_prepare_dsp_mode(s) != 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to arm TX path\"}\n");
			return 500;
		}
		if (!s->synthetic) {
			dtcm = MT7996_DSP_MCU_DTCM(s->band);
			uint32_t words[64] = { 0 };
			memcpy(words, text, blen);
			if (fast_write_words(s->io, dtcm + DSP_TX_BUF_OFFSET, words, (unsigned)((blen + 3u) / 4u)) != 0) {
				srv_disarm(s);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to load GFSK payload\"}\n");
				return 500;
			}
			uint32_t sps = (uint32_t)llround(5000.0 / br);
			if (sps < 4u) sps = 5u;
			w32(s->io, dtcm + 0x14u, 128u);
			w32(s->io, dtcm + 0x40u, (uint32_t)llround(amp));
			w32(s->io, dtcm + 0x44u, (uint32_t)llround((if_khz * 1e3 / 5e6) * 4294967296.0));
			w32(s->io, dtcm + 0x4cu, sps);
			w32(s->io, dtcm + 0x50u, (uint32_t)llround((dev * 1e3 / 5e6) * 4294967296.0));
			w32(s->io, dtcm + 0x54u, (uint32_t)(blen * 8u));
			w32(s->io, dtcm + 0x58u, (uint32_t)(loop ? 1u : 0u));
			w32(s->io, dtcm + 0x08u, DSP_CMD_MOD_GFSK);
		}
		snprintf(s->gfsk_text, sizeof(s->gfsk_text), "%s", text);
		s->gfsk_bitrate_kbps = br;
		s->gfsk_dev_khz = dev;
		s->gfsk_if_khz = if_khz;
		s->gfsk_loop = loop ? 1 : 0;
		s->amp = (int)llround(amp);
		s->gen_mode = TX_GEN_GFSK;
		srv_write_status(s->status_path, s, "active");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"cmd\":\"gfsk\",\"bytes\":%zu,\"bitrate_kbps\":%.1f,\"dev_khz\":%.1f,\"if_khz\":%.1f,\"rf_on\":true,\"synthetic\":%s}\n",
			 blen, br, dev, if_khz, s->synthetic ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "lora")) {
		double sf = 7.0, bw = 500.0, pre = 8.0, sw = 0x12, if_khz = 0.0, amp = s->amp;
		int loop = 1;
		if (json_has_key(line, "sf") && !json_get_num(line, "sf", &sf)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid sf\"}\n");
			return 400;
		}
		if (json_has_key(line, "bw_khz") && !json_get_num(line, "bw_khz", &bw)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid bw_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "preamble") && !json_get_num(line, "preamble", &pre)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid preamble\"}\n");
			return 400;
		}
		if (json_has_key(line, "sync_word") && !json_get_num(line, "sync_word", &sw)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid sync_word\"}\n");
			return 400;
		}
		if (json_has_key(line, "if_khz") && !json_get_num(line, "if_khz", &if_khz)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid if_khz\"}\n");
			return 400;
		}
		if (json_has_key(line, "amp") && !json_get_num(line, "amp", &amp)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid amp\"}\n");
			return 400;
		}
		if (json_has_key(line, "loop") && !json_get_bool(line, "loop", &loop)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid loop flag\"}\n");
			return 400;
		}
		if (sf < 5.0 || sf > 12.0 || floor(sf) != sf || bw < 10.0 || bw > 2500.0 ||
		    pre < 0.0 || pre > 255.0 || sw < 0.0 || sw > 255.0 || fabs(if_khz) > 2000.0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"lora parameters out of range\"}\n");
			return 400;
		}
		if (amp < 0.0) amp = 0.0;
		if (amp > 1023.0) amp = 1023.0;
		if (srv_prepare_dsp_mode(s) != 0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to arm TX path\"}\n");
			return 500;
		}
		uint32_t osr = (uint32_t)llround(5000.0 / bw);
		if (osr < 4u) osr = 10u;
		if (!s->synthetic) {
			dtcm = MT7996_DSP_MCU_DTCM(s->band);
			uint16_t syms[16] = { 10, 25, 42, 63, 88, 105, 17, 99, 5, 120, 33, 77, 12, 54, 91, 2 };
			uint32_t words[8];
			memcpy(words, syms, sizeof(syms));
			if (fast_write_words(s->io, dtcm + DSP_TX_BUF_OFFSET, words, 8u) != 0) {
				srv_disarm(s);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"failed to load LoRa symbols\"}\n");
				return 500;
			}
			w32(s->io, dtcm + 0x14u, 128u); /* 5.000 Msps */
			w32(s->io, dtcm + 0x18u, 16u);
			w32(s->io, dtcm + 0x40u, (uint32_t)llround(amp));
			w32(s->io, dtcm + 0x44u, (uint32_t)llround((if_khz * 1e3 / 5e6) * 4294967296.0));
			w32(s->io, dtcm + 0x4cu, (uint32_t)sf);
			w32(s->io, dtcm + 0x50u, osr);
			w32(s->io, dtcm + 0x54u, ((uint32_t)(loop ? 1u : 0u) << 16) | ((uint32_t)pre & 0xffffu));
			w32(s->io, dtcm + 0x58u, (uint32_t)sw);
			w32(s->io, dtcm + 0x08u, DSP_CMD_MOD_LORA);
		}
		s->lora_sf = (int)sf;
		s->lora_bw_khz = bw;
		s->lora_pre = (int)pre;
		s->lora_sw = (int)sw;
		s->lora_if_khz = if_khz;
		s->lora_loop = loop ? 1 : 0;
		s->amp = (int)llround(amp);
		s->gen_mode = TX_GEN_LORA;
		srv_write_status(s->status_path, s, "active");
		snprintf(resp, rmax,
			 "{\"ok\":true,\"cmd\":\"lora\",\"sf\":%d,\"bw_khz\":%.1f,\"osr\":%u,\"if_khz\":%.1f,\"rf_on\":true,\"synthetic\":%s}\n",
			 (int)sf, bw, osr, if_khz, s->synthetic ? "true" : "false");
		return 200;
	} else if (!strcmp(cmd, "rx_fft")) {
		/* Strictly read-only RX spectrum capture (never arms TX or A-die). */
		double rb = s->band, bins_v = 256.0, sl = 8.0;
		if (json_has_key(line, "band") && !json_get_num(line, "band", &rb)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid band\"}\n");
			return 400;
		}
		if (json_has_key(line, "bins") && !json_get_num(line, "bins", &bins_v)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid bins\"}\n");
			return 400;
		}
		if (json_has_key(line, "slices") && !json_get_num(line, "slices", &sl)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"invalid slices\"}\n");
			return 400;
		}
		int bins = (int)llround(bins_v);
		if (rb < 0.0 || rb > 2.0 || floor(rb) != rb || sl < 1.0 || sl > 64.0 ||
		    (bins != 64 && bins != 128 && bins != 256 && bins != 512 && bins != 1024)) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"rx_fft invalid band [0..2], slices [1..64], or bins (64|128|256|512|1024)\"}\n");
			return 400;
		}

		double fs_rx = 40.0e6;
		int n_fft = 2048;
		double *iq_r = NULL, *iq_i = NULL;
		double *bins_db = malloc((size_t)bins * sizeof(double));
		if (!bins_db) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"OOM\"}\n");
			return 500;
		}
		if (s->synthetic) {
			iq_r = malloc((size_t)n_fft * sizeof(double));
			iq_i = malloc((size_t)n_fft * sizeof(double));
			if (!iq_r || !iq_i) {
				free(iq_r); free(iq_i); free(bins_db);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"OOM\"}\n");
				return 500;
			}
			srv_synth_rx_iq(s, (uint32_t)rb, iq_r, iq_i, n_fft, fs_rx);
		} else {
			uint32_t *raw = NULL;
			fs_rx = detect_rx_fs(s->io, (uint32_t)rb);
			int n = rx_capture_buf(s->d, s->io, (uint32_t)rb, (unsigned)sl, &raw, NULL);
			if (n < 1024 || !raw) {
				free(raw); free(bins_db);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"rx capture failed\"}\n");
				return 500;
			}
			n_fft = (n >= 4096) ? 4096 : (n >= 2048 ? 2048 : 1024);
			iq_r = malloc((size_t)n_fft * sizeof(double));
			iq_i = malloc((size_t)n_fft * sizeof(double));
			if (!iq_r || !iq_i) {
				free(raw); free(iq_r); free(iq_i); free(bins_db);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"OOM\"}\n");
				return 500;
			}
			for (int i = 0; i < n_fft; i++) {
				iq_r[i] = (double)unpack_s14(raw[i]);
				iq_i[i] = (double)unpack_s14(raw[i] >> 16);
			}
			free(raw);
		}

		double peak_db = -120.0, peak_khz = 0.0, imrr_db = 0.0, lo_dbc = -120.0;
		int frc = srv_compute_fft_metrics(iq_r, iq_i, n_fft, fs_rx, bins, bins_db,
						  &peak_db, &peak_khz, &imrr_db, &lo_dbc);
		free(iq_r); free(iq_i);
		if (frc != 0) {
			free(bins_db);
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"FFT failed\"}\n");
			return 500;
		}
		if (s->armed && s->mode == TX_MODE_LOOPBACK && s->gen_mode != TX_GEN_IDLE) {
			s->last_imrr_db = imrr_db;
			s->last_lo_dbc = lo_dbc;
			s->has_rf_metrics = 1;
		}

		int rf_on = (s->armed && s->gen_mode != TX_GEN_IDLE) ? 1 : 0;
		size_t pos = 0u;
		int w = snprintf(resp, rmax,
				 "{\"ok\":true,\"cmd\":\"rx_fft\",\"band\":%u,\"fs_msps\":%.2f,\"bins\":%d,"
				 "\"peak_db\":%.2f,\"peak_khz\":%.2f,\"imrr_db\":%.2f,\"lo_dbc\":%.2f,"
				 "\"rf_on\":%s,\"gen_mode\":\"%s\",\"synthetic\":%s,\"bins_db\":[",
				 (uint32_t)rb, fs_rx / 1e6, bins,
				 peak_db, peak_khz, imrr_db, lo_dbc,
				 rf_on ? "true" : "false", tx_gen_mode_name(s->gen_mode),
				 s->synthetic ? "true" : "false");
		if (w < 0 || (size_t)w >= rmax) {
			free(bins_db);
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"rx_fft JSON overflow\"}\n");
			return 500;
		}
		pos = (size_t)w;
		for (int i = 0; i < bins; i++) {
			int bn = snprintf(resp + pos, rmax - pos, "%s%.1f", i ? "," : "", bins_db[i]);
			if (bn < 0 || pos + (size_t)bn + 4u >= rmax) {
				free(bins_db);
				snprintf(resp, rmax, "{\"ok\":false,\"err\":\"rx_fft JSON overflow\"}\n");
				return 500;
			}
			pos += (size_t)bn;
		}
		free(bins_db);
		snprintf(resp + pos, rmax - pos, "]}\n");
		return 200;
	} else if (!strcmp(cmd, "rx_cap")) {
		double rb = s->band, sl = 16, tf = 1500.0;
		json_get_num(line, "band", &rb);
		json_get_num(line, "slices", &sl);
		json_get_num(line, "probe_khz", &tf);
		if (rb < 0.0 || rb > 2.0 || sl < 1.0 || sl > 256.0) {
			snprintf(resp, rmax, "{\"ok\":false,\"err\":\"rx_cap band [0..2] or slices [1..256] invalid\"}\n");
			return 400;
		}
		if (s->synthetic) {
			snprintf(resp, rmax,
				 "{\"ok\":true,\"band\":%u,\"samples\":%u,\"fs_rx_msps\":40.0,"
				 "\"probe_khz\":%.1f,\"sig_db\":65.00,\"imrr_db\":55.00,\"lo_dbc\":-45.00,\"synthetic\":true}\n",
				 (uint32_t)rb, (unsigned)sl * 2048u, tf);
			return 200;
		}
		uint32_t *buf = NULL;
		double fs_rx = detect_rx_fs(s->io, (uint32_t)rb);
		int n = rx_capture_buf(s->d, s->io, (uint32_t)rb, (unsigned)sl, &buf, NULL);
		if (n >= 4096 && buf) {
			double sig = 0, img = 0, dc = 0;
			dft_tone(buf, n, fs_rx, +tf * 1e3, &sig, NULL);
			dft_tone(buf, n, fs_rx, -tf * 1e3, &img, NULL);
			dft_tone(buf, n, fs_rx, 0.0,       &dc,  NULL);
			snprintf(resp, rmax,
				 "{\"ok\":true,\"band\":%u,\"samples\":%d,\"fs_rx_msps\":%.1f,"
				 "\"probe_khz\":%.1f,\"sig_db\":%.2f,\"imrr_db\":%.2f,\"lo_dbc\":%.2f}\n",
				 (uint32_t)rb, n, fs_rx / 1e6, tf, sig, sig - img, dc - sig);
			free(buf);
			return 200;
		}
		free(buf);
		snprintf(resp, rmax, "{\"ok\":false,\"err\":\"rx capture failed\"}\n");
		return 500;
	} else if (!strcmp(cmd, "stop")) {
		srv_disarm(s);
		snprintf(resp, rmax, "{\"ok\":true,\"cmd\":\"stop\",\"rf_on\":false}\n");
		return 200;
	} else {
		snprintf(resp, rmax, "{\"ok\":false,\"err\":\"unknown cmd\"}\n");
		return 400;
	}
}

static void srv_ring_push(struct srv_state *s, uint32_t dtcm, const uint32_t *words, unsigned nw)
{
	if (!nw) return;
	if (s->use_dma_tx) {
		if (dev_stream_tx_send(s->d, words, (size_t)nw * 4u, 2000u) == 0) {
			s->head += nw;
			return;
		}
		/* Fall back cleanly to CTL+MEM_DMA if DMA TX reports an error */
		w32(s->io, MT7996_PROBE_TXBR_CTRL, MT7996_PROBE_TXBR_CTRL_IDLE);
		s->use_dma_tx = 0;
	}
	fast_ring_push(s->io, dtcm, words, nw, &s->head);
}

/* Convert incoming network IQ bytes (CF32 / CS16 / CS8) into DSP words and push to DTCM ring.
 * Caller must hold s->lock. */
static void srv_push_iq_bytes_locked(struct srv_state *s, const uint8_t *raw, size_t len)
{
	if (len < 4u || s->synthetic) return;
	if (!s->armed && srv_arm(s) != 0) return;
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(s->band);
	if (!s->streaming) {
		if (s->siggen_active) {
			uint32_t idle = pack_sample(0, 0, s->i_bias, s->q_bias + 1024);
			if (tx_siggen_disarm(s->io, s->band) != 0 ||
			    tx_tonegen_arm(s->io, s->band, idle) != 0)
				return;
			s->siggen_active = 0;
			snprintf(s->siggen_preset, sizeof(s->siggen_preset), "off");
		}
		w32(s->io, dtcm + 0x08u, DSP_CMD_IDLE);
		uint32_t period = (uint32_t)llround(640.0 / s->rate_msps);
		if (period < 36u) period = 36u;
		w32(s->io, dtcm + 0x14u, period);
		w32(s->io, dtcm + 0x1cu, RING_MASK);
		w32(s->io, dtcm + 0x20u, 0);
		w32(s->io, dtcm + 0x24u, 0);
		w32(s->io, dtcm + 0x28u, 0);
		s->head = 0;
		if (s->use_dma_tx) {
			w32(s->io, MT7996_PROBE_TXBR_RING_BASE, dtcm + DSP_TX_BUF_OFFSET);
			w32(s->io, MT7996_PROBE_TXBR_RING_MASK, RING_MASK);
			w32(s->io, MT7996_PROBE_TXBR_HEAD_ADDR, dtcm + 0x20u);
			w32(s->io, MT7996_PROBE_TXBR_TAIL_ADDR, dtcm + 0x24u);
			w32(s->io, MT7996_PROBE_TXBR_CTRL, MT7996_PROBE_TXBR_CTRL_BRIDGE);
		}
		w32(s->io, dtcm + 0x08u, (s->fmt == 2) ? DSP_CMD_PLAY_RING_I8 : DSP_CMD_PLAY_RING);
		s->streaming = 1;
		s->gen_mode = TX_GEN_IQ_STREAM;
		srv_write_status(s->status_path, s, "active");
	}
	uint32_t words[WM_HELPER_MAX_WORDS];
	unsigned nw = 0;
	if (s->fmt == 0) { /* CF32: 8 bytes/sample */
		size_t ns = len / 8u;
		const float *fp = (const float *)raw;
		for (size_t i = 0; i < ns; i++) {
			words[nw++] = pack_sample(clamp_f32_to_i32(fp[2*i], (double)s->amp),
						  clamp_f32_to_i32(fp[2*i+1], (double)s->amp),
						  s->i_bias, s->q_bias + 1024);
			if (nw == WM_HELPER_MAX_WORDS) {
				srv_ring_push(s, dtcm, words, nw);
				nw = 0;
			}
		}
	} else if (s->fmt == 1) { /* CS16: 4 bytes/sample */
		size_t ns = len / 4u;
		const int16_t *sp = (const int16_t *)raw;
		double sc = (double)s->amp / 32767.0;
		for (size_t i = 0; i < ns; i++) {
			words[nw++] = pack_sample((int32_t)llround(sp[2*i] * sc),
						  (int32_t)llround(sp[2*i+1] * sc),
						  s->i_bias, s->q_bias + 1024);
			if (nw == WM_HELPER_MAX_WORDS) {
				srv_ring_push(s, dtcm, words, nw);
				nw = 0;
			}
		}
	} else { /* CS8: 2 bytes/sample -> 2 samples per u32 word (PLAY_RING_I8!) */
		size_t nwords = len / 4u;
		const uint32_t *wp = (const uint32_t *)raw;
		for (size_t i = 0; i < nwords; i++) {
			words[nw++] = wp[i];
			if (nw == WM_HELPER_MAX_WORDS) {
				srv_ring_push(s, dtcm, words, nw);
				nw = 0;
			}
		}
	}
	if (nw > 0) srv_ring_push(s, dtcm, words, nw);
}

static void srv_push_iq_bytes(struct srv_state *s, const uint8_t *raw, size_t len)
{
	if (len < 4u) return;
	pthread_mutex_lock(&s->lock);
	srv_push_iq_bytes_locked(s, raw, len);
	pthread_mutex_unlock(&s->lock);
}

static int make_listen_sock(const char *listen_ip, int port, int is_udp)
{
	int fd = socket(AF_INET, (is_udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
	if (fd < 0) return -1;
	int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_ANY),
		.sin_port = htons((uint16_t)port),
	};
	if (listen_ip && *listen_ip && strcmp(listen_ip, "0.0.0.0") != 0) {
		if (inet_pton(AF_INET, listen_ip, &sa.sin_addr) != 1) {
			close(fd);
			return -1;
		}
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
	if (!is_udp && listen(fd, 8) < 0) { close(fd); return -1; }
	return fd;
}

static void srv_send_all(int fd, const char *buf, size_t len)
{
	size_t off = 0;
	while (off < len) {
		ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
		if (w <= 0) {
			if (w < 0 && errno == EINTR) continue;
			break;
		}
		off += (size_t)w;
	}
}

static void srv_write_status(const char *path, const struct srv_state *s, const char *state_str)
{
	if (!path || !*path) return;
	int epa_off = (s->mode != TX_MODE_ANTENNA && !s->allow_antenna) ? 1 : 0;
	int rf_on = (s->armed && s->gen_mode != TX_GEN_IDLE) ? 1 : 0;
	char sum_raw[128], sum_esc[256];
	srv_format_gen_summary(s, sum_raw, sizeof(sum_raw));
	tx_json_escape(sum_raw, sum_esc, sizeof(sum_esc));
	char imrr_str[32], lo_str[32];
	if (s->has_rf_metrics) {
		snprintf(imrr_str, sizeof(imrr_str), "%.2f", s->last_imrr_db);
		snprintf(lo_str, sizeof(lo_str), "%.2f", s->last_lo_dbc);
	} else {
		snprintf(imrr_str, sizeof(imrr_str), "null");
		snprintf(lo_str, sizeof(lo_str), "null");
	}
	char body[2048];
	int n = snprintf(body, sizeof(body),
			 "{\"state\":\"%s\",\"rf_on\":%s,\"gen_mode\":\"%s\",\"gen_summary\":\"%s\","
			 "\"band\":%u,\"freq_mhz\":%.3f,\"rate_msps\":%.3f,\"gain_db\":%.3f,"
			 "\"mode\":\"%s\",\"armed\":%d,\"allow_antenna\":%s,\"dma_tx\":%d,\"synthetic\":%d,"
			 "\"lpbk_guard_verified\":%s,\"epa_off\":%s,"
			 "\"imrr_db\":%s,\"lo_dbc\":%s,\"iq_port\":%d,\"ctl_port\":%d}\n",
			 state_str, rf_on ? "true" : "false", tx_gen_mode_name(s->gen_mode), sum_esc,
			 s->band, s->freq_mhz, s->rate_msps, s->gain_db,
			 tx_mode_name(s->mode), s->armed, s->allow_antenna ? "true" : "false",
			 s->use_dma_tx, s->synthetic,
			 s->lpbk_guard_verified ? "true" : "false",
			 epa_off ? "true" : "false",
			 imrr_str, lo_str, s->iq_port, s->ctl_port);
	if (n > 0 && (size_t)n < sizeof(body))
		(void)tx_write_file_atomic(path, body);
}

static void srv_send_http_json(int fd, int status, const char *status_text, const char *body)
{
	size_t blen = body ? strlen(body) : 0u;
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: application/json\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Cache-Control: no-store\r\n"
			    "Content-Length: %zu\r\n"
			    "Connection: close\r\n\r\n",
			    status, status_text, blen);
	if (hlen > 0 && (size_t)hlen < sizeof(hdr))
		srv_send_all(fd, hdr, (size_t)hlen);
	if (blen > 0)
		srv_send_all(fd, body, blen);
}

static void srv_send_http_html(int fd, int head_only)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 200 OK\r\n"
			    "Content-Type: text/html; charset=utf-8\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Cache-Control: no-store\r\n"
			    "Content-Length: %zu\r\n"
			    "Connection: close\r\n\r\n",
			    tx_web_index_html_len);
	if (hlen > 0 && (size_t)hlen < sizeof(hdr))
		srv_send_all(fd, hdr, (size_t)hlen);
	if (!head_only && tx_web_index_html_len > 0u)
		srv_send_all(fd, (const char *)tx_web_index_html, tx_web_index_html_len);
}

static const char *http_status_reason(int code)
{
	switch (code) {
	case 200: return "OK";
	case 400: return "Bad Request";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 413: return "Payload Too Large";
	default:  return "Internal Server Error";
	}
}

/* Parse HTTP headers for Content-Length & Transfer-Encoding.
 * Returns:
 *   0  -> OK (*out_len populated)
 *  -1  -> 400 Bad Request (duplicate/malformed Content-Length)
 *  -2  -> 501 Not Implemented (Transfer-Encoding not supported)
 *  -3  -> 413 Payload Too Large (Content-Length > 4096)
 */
static int parse_http_content_length(const char *hdrs, size_t hdr_len, size_t *out_len)
{
	*out_len = 0u;
	int seen_cl = 0;
	const char *p = hdrs;
	const char *end = hdrs + hdr_len;
	while (p < end) {
		const char *eol = memchr(p, '\n', (size_t)(end - p));
		size_t llen = eol ? (size_t)(eol - p) : (size_t)(end - p);
		if (llen >= 18u && strncasecmp(p, "Transfer-Encoding:", 18u) == 0)
			return -2;
		if (llen >= 15u && strncasecmp(p, "Content-Length:", 15u) == 0) {
			if (seen_cl) return -1;
			seen_cl = 1;
			const char *v = p + 15u;
			const char *lend = p + llen;
			while (v < lend && (*v == ' ' || *v == '\t')) v++;
			if (v >= lend || *v < '0' || *v > '9') return -1;
			unsigned long cl = 0;
			while (v < lend && *v >= '0' && *v <= '9') {
				if (cl > 4096ul) return -3;
				cl = cl * 10ul + (unsigned long)(*v - '0');
				v++;
			}
			while (v < lend && (*v == ' ' || *v == '\t' || *v == '\r')) v++;
			if (v != lend) return -1;
			if (cl > 4096ul) return -3;
			*out_len = (size_t)cl;
		}
		if (!eol) break;
		p = eol + 1;
	}
	return 0;
}

static void srv_handle_http(struct srv_state *s, int fd, const char *req, size_t req_len)
{
	const char *hdr_end = strstr(req, "\r\n\r\n");
	const char *body = hdr_end ? (hdr_end + 4) : "";
	(void)req_len;

	char method[16] = "", target[128] = "";
	if (sscanf(req, "%15s %127s", method, target) != 2) {
		srv_send_http_json(fd, 400, "Bad Request", "{\"ok\":false,\"err\":\"malformed HTTP request\"}\n");
		return;
	}
	/* Strip optional query string for route matching */
	char path[128];
	snprintf(path, sizeof(path), "%s", target);
	char *qmark = strchr(path, '?');
	if (qmark) *qmark = '\0';

	if (!strcmp(method, "OPTIONS")) {
		srv_send_http_json(fd, 200, "OK", "{\"ok\":true}\n");
		return;
	}

	if (!strcmp(path, "/") || !strcmp(path, "/index.html")) {
		if (!strcmp(method, "GET") || !strcmp(method, "HEAD")) {
			srv_send_http_html(fd, !strcmp(method, "HEAD"));
			return;
		}
		srv_send_http_json(fd, 405, "Method Not Allowed",
				   "{\"ok\":false,\"err\":\"use GET /\"}\n");
		return;
	}

	if (!strcmp(path, "/api/status")) {
		if (strcmp(method, "GET") != 0) {
			srv_send_http_json(fd, 405, "Method Not Allowed",
					   "{\"ok\":false,\"err\":\"use GET /api/status\"}\n");
			return;
		}
		char *resp = malloc(TX_SRV_RESP_CAP);
		if (!resp) {
			srv_send_http_json(fd, 500, "Internal Server Error", "{\"ok\":false,\"err\":\"OOM\"}\n");
			return;
		}
		pthread_mutex_lock(&s->lock);
		int st_code = srv_handle_ctl(s, "{\"cmd\":\"status\"}", resp, TX_SRV_RESP_CAP);
		pthread_mutex_unlock(&s->lock);
		srv_send_http_json(fd, st_code, http_status_reason(st_code), resp);
		free(resp);
		return;
	}

	if (!strcmp(path, "/api/ctl")) {
		if (strcmp(method, "POST") != 0) {
			srv_send_http_json(fd, 405, "Method Not Allowed",
					   "{\"ok\":false,\"err\":\"use POST /api/ctl\"}\n");
			return;
		}
		const char *bp = body;
		while (*bp == ' ' || *bp == '\t' || *bp == '\r' || *bp == '\n') bp++;
		if (*bp != '{') {
			srv_send_http_json(fd, 400, "Bad Request",
					   "{\"ok\":false,\"err\":\"JSON object body required\"}\n");
			return;
		}
		char *resp = malloc(TX_SRV_RESP_CAP);
		if (!resp) {
			srv_send_http_json(fd, 500, "Internal Server Error", "{\"ok\":false,\"err\":\"OOM\"}\n");
			return;
		}
		pthread_mutex_lock(&s->lock);
		int st_code = srv_handle_ctl(s, bp, resp, TX_SRV_RESP_CAP);
		pthread_mutex_unlock(&s->lock);
		srv_send_http_json(fd, st_code, http_status_reason(st_code), resp);
		free(resp);
		return;
	}

	if (!strcmp(path, "/api/selftest")) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0) {
			srv_send_http_json(fd, 405, "Method Not Allowed",
					   "{\"ok\":false,\"err\":\"use GET or POST /api/selftest\"}\n");
			return;
		}
		pthread_mutex_lock(&s->lock);
		int allowed = (s->mode == TX_MODE_LOOPBACK && !s->allow_antenna && s->lpbk_guard_verified);
		if (!allowed) {
			char rej[256];
			snprintf(rej, sizeof(rej),
				 "{\"ok\":false,\"pass\":false,\"tx_mode\":\"%s\","
				 "\"lpbk_guard_verified\":false,\"epa_off\":false,"
				 "\"err\":\"selftest rejected: TX_MODE must be loopback with LPBK guard active\"}\n",
				 tx_mode_name(s->mode));
			pthread_mutex_unlock(&s->lock);
			srv_send_http_json(fd, 403, "Forbidden", rej);
			return;
		}
		char *resp = malloc(8192u);
		if (!resp) {
			pthread_mutex_unlock(&s->lock);
			srv_send_http_json(fd, 500, "Internal Server Error", "{\"ok\":false,\"err\":\"OOM\"}\n");
			return;
		}
		if (!strcmp(method, "GET")) {
			if (s->has_last_selftest && s->last_selftest) {
				if (selftest_format_json(s->last_selftest, resp, 8192u) < 0)
					snprintf(resp, 8192u, "{\"ok\":false,\"err\":\"JSON overflow\"}\n");
			} else {
				snprintf(resp, 8192u,
					 "{\"ok\":true,\"status\":\"idle\",\"tx_mode\":\"loopback\","
					 "\"synthetic\":%s,\"lpbk_guard_verified\":true,\"epa_off\":true,\"bands\":[]}\n",
					 s->synthetic ? "true" : "false");
			}
			pthread_mutex_unlock(&s->lock);
			srv_send_http_json(fd, 200, "OK", resp);
			free(resp);
			return;
		}

		/* POST /api/selftest: execute closed-loop loopback self-test */
		int band_arg = -1, run_syn = s->synthetic;
		enum selftest_impairment impair = SELFTEST_IMPAIR_NONE;
		char perr[128] = "";
		if (parse_selftest_params(body, s->synthetic, &band_arg, &run_syn, &impair, perr, sizeof(perr)) != 0) {
			snprintf(resp, 8192u,
				 "{\"ok\":false,\"pass\":false,\"tx_mode\":\"loopback\","
				 "\"lpbk_guard_verified\":true,\"epa_off\":true,\"err\":\"%s\"}\n", perr);
			pthread_mutex_unlock(&s->lock);
			srv_send_http_json(fd, 400, "Bad Request", resp);
			free(resp);
			return;
		}

		if (!run_syn) srv_disarm(s);
		if (!s->last_selftest)
			s->last_selftest = calloc(1, sizeof(*s->last_selftest));
		if (!s->last_selftest) {
			pthread_mutex_unlock(&s->lock);
			free(resp);
			srv_send_http_json(fd, 500, "Internal Server Error", "{\"ok\":false,\"err\":\"OOM\"}\n");
			return;
		}
		selftest_execute(s->d, s->io, band_arg, s->mode, s->allow_antenna,
				 run_syn, impair, NULL, s->last_selftest);
		int rep_ok = s->last_selftest->ok;
		s->has_last_selftest = 1;
		if (selftest_format_json(s->last_selftest, resp, 8192u) < 0) {
			snprintf(resp, 8192u, "{\"ok\":false,\"err\":\"selftest JSON overflow\"}\n");
			rep_ok = 0;
		}
		pthread_mutex_unlock(&s->lock);
		if (rep_ok)
			srv_send_http_json(fd, 200, "OK", resp);
		else
			srv_send_http_json(fd, 400, "Bad Request", resp);
		free(resp);
		return;
	}

	srv_send_http_json(fd, 404, "Not Found", "{\"ok\":false,\"err\":\"not found\"}\n");
}

/* Dedicated TX IQ feeder thread: services TCP/UDP :7701 continuously without blocking :7702 JSON/HTTP. */
static void *srv_iq_thread(void *arg)
{
	struct srv_state *st = (struct srv_state *)arg;
	int iq_cli = -1;
	uint8_t *rxbuf = malloc(8192u + 8u);
	uint8_t *ubuf = malloc(8192u);
	if (!rxbuf || !ubuf) {
		free(rxbuf);
		free(ubuf);
		return NULL;
	}
	size_t carry_len = 0;

	while (!g_stop && !atomic_load(&st->iq_stop)) {
		struct pollfd pfds[3] = {
			{ .fd = st->tcp_iq, .events = POLLIN },
			{ .fd = st->udp_iq, .events = POLLIN },
			{ .fd = iq_cli,     .events = POLLIN },
		};
		int r = poll(pfds, 3, 100);
		if (r <= 0) continue;

		if (pfds[0].revents & POLLIN) {
			int c = accept4(st->tcp_iq, NULL, NULL, SOCK_CLOEXEC);
			if (c >= 0) {
				if (iq_cli >= 0) close(iq_cli);
				iq_cli = c;
				carry_len = 0;
				int one = 1;
				setsockopt(iq_cli, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			}
		}
		if (pfds[1].revents & POLLIN) {
			ssize_t n = recv(st->udp_iq, ubuf, 8192u, MSG_DONTWAIT);
			if (n > 0) srv_push_iq_bytes(st, ubuf, (size_t)n);
		}
		if (iq_cli >= 0 && (pfds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
			ssize_t n = recv(iq_cli, rxbuf + carry_len, 8192u, MSG_DONTWAIT);
			if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
				close(iq_cli);
				iq_cli = -1;
				carry_len = 0;
				pthread_mutex_lock(&st->lock);
				if (st->streaming || st->gen_mode == TX_GEN_IQ_STREAM)
					srv_disarm(st);
				pthread_mutex_unlock(&st->lock);
			} else if (n > 0) {
				size_t total = carry_len + (size_t)n;
				pthread_mutex_lock(&st->lock);
				if (!st->synthetic) {
					size_t align = (st->fmt == 0) ? 8u : 4u;
					size_t send_len = (total / align) * align;
					if (send_len > 0)
						srv_push_iq_bytes_locked(st, rxbuf, send_len);
					carry_len = total - send_len;
					if (carry_len > 0)
						memmove(rxbuf, rxbuf + send_len, carry_len);
				} else {
					carry_len = 0;
				}
				pthread_mutex_unlock(&st->lock);
			}
		}
	}
	if (iq_cli >= 0) close(iq_cli);
	free(rxbuf);
	free(ubuf);
	return NULL;
}

static int is_http_prefix(const char *buf, size_t len)
{
	if (len >= 4 && !memcmp(buf, "GET ", 4)) return 1;
	if (len >= 5 && !memcmp(buf, "POST ", 5)) return 1;
	if (len >= 4 && !memcmp(buf, "PUT ", 4)) return 1;
	if (len >= 5 && !memcmp(buf, "HEAD ", 5)) return 1;
	if (len >= 7 && !memcmp(buf, "DELETE ", 7)) return 1;
	if (len >= 8 && !memcmp(buf, "OPTIONS ", 8)) return 1;
	return 0;
}

#define TX_CTL_MAX_CLIENTS 8

struct tx_ctl_client {
	int fd;
	int is_http_port;
	double t0;
	size_t len;
	char buf[8192];
};

static void tx_ctl_client_close(struct tx_ctl_client *c)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	c->is_http_port = 0;
	c->t0 = 0.0;
	c->len = 0;
	c->buf[0] = '\0';
}

static int tx_ctl_accept(int lfd, int is_http_port, struct tx_ctl_client *pool)
{
	int c = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
	if (c < 0) return -1;
	int slot = -1;
	for (int i = 0; i < TX_CTL_MAX_CLIENTS; i++) {
		if (pool[i].fd < 0) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		/* Evict the oldest idle (len == 0) client so idle sockets cannot starve Hub/SoapySDR. */
		int victim = -1;
		double oldest = 0.0;
		for (int i = 0; i < TX_CTL_MAX_CLIENTS; i++) {
			if (pool[i].fd >= 0 && pool[i].len == 0 && (victim < 0 || pool[i].t0 < oldest)) {
				oldest = pool[i].t0;
				victim = i;
			}
		}
		if (victim < 0) {
			close(c);
			return -1;
		}
		tx_ctl_client_close(&pool[victim]);
		slot = victim;
	}
	int one = 1;
	struct timeval snd_tv = { .tv_sec = 2, .tv_usec = 0 };
	setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));
	pool[slot].fd = c;
	pool[slot].is_http_port = is_http_port;
	pool[slot].t0 = now_sec();
	pool[slot].len = 0;
	pool[slot].buf[0] = '\0';
	return slot;
}

static int cmd_serve(struct dev *d, const struct radio_io *io, const char *listen_ip, int iq_port, int ctl_port,
		     int http_port, uint32_t band, int mode, int allow_antenna, int synthetic, const char *status_path)
{
	if (band > 2u) return -1;
	if (mode < 0 || mode > TX_MODE_ANTENNA) {
		fprintf(stderr, "w1700k-txd: invalid TX mode\n");
		return -1;
	}
	if (mode == TX_MODE_ANTENNA && !allow_antenna) {
		fprintf(stderr, "w1700k-txd: antenna mode requires --allow-antenna\n");
		return -1;
	}

	int use_dma_tx = 0;
	int lpbk_ok = 0;
	if (!synthetic) {
		char owner[64] = "";
		if (tx_state_owned_by_other(tx_state_path(), owner, sizeof(owner))) {
			fprintf(stderr, "w1700k-txd: radio is held by %s (stop it first)\n",
				owner[0] ? owner : "another service");
			return -1;
		}
		if (ensure_radio_up(d, io, 0)) return -1;
		if (wm_unlock_guarded(io, allow_antenna) || stage_wm_helper(io) || dsp_boot_tx(io, band)) {
			(void)wm_lock(io);
			return -1;
		}
		if (mode == TX_MODE_LOOPBACK && !allow_antenna) {
			uint32_t rd = 0;
			lpbk_ok = (wm_verify_lpbk_guard(io, &rd) == 0);
		}
		uint32_t txbr_magic = 0;
		r32(io, MT7996_PROBE_TXBR_MAGIC, &txbr_magic);
		use_dma_tx = (dev_has_stream_tx(d) && txbr_magic == MT7996_PROBE_TXBR_MAGIC_VAL) ? 1 : 0;
	} else {
		lpbk_ok = (mode == TX_MODE_LOOPBACK && !allow_antenna) ? 1 : 0;
	}

	int tcp_iq = make_listen_sock(listen_ip, iq_port, 0);
	int udp_iq = make_listen_sock(listen_ip, iq_port, 1);
	int tcp_ctl = make_listen_sock(listen_ip, ctl_port, 0);
	int tcp_http = (http_port > 0 && http_port != ctl_port) ? make_listen_sock(listen_ip, http_port, 0) : -1;
	if (tcp_iq < 0 || udp_iq < 0 || tcp_ctl < 0 || (http_port > 0 && http_port != ctl_port && tcp_http < 0)) {
		perror("socket/bind");
		if (!synthetic) (void)wm_lock(io);
		if (tcp_iq >= 0) close(tcp_iq);
		if (udp_iq >= 0) close(udp_iq);
		if (tcp_ctl >= 0) close(tcp_ctl);
		if (tcp_http >= 0) close(tcp_http);
		return -1;
	}

	struct srv_state st = {
		.d = d, .io = io, .status_path = status_path, .band = band, .mode = mode,
		.freq_mhz = band == 0 ? 2442.0 : band == 1 ? 5180.0 : 6105.0,
		.rate_msps = 0.25, .gain_db = 0.0, .amp = 650,
		.i_bias = 0, .q_bias = -1024, .iq_gain = 16384, .iq_phase = 0,
		.fmt = 0, .gen_mode = TX_GEN_IDLE,
		.tone1_khz = 1250.0, .tone2_khz = 2500.0, .tone_amp = 650,
		.siggen_preset = "off",
		.fmcw_f0_khz = -2000.0, .fmcw_f1_khz = 2000.0, .fmcw_len = 1024u, .fmcw_tri = 0, .fmcw_amp = 650,
		.gfsk_text = "W1700K-SDR", .gfsk_bitrate_kbps = 1000.0, .gfsk_dev_khz = 250.0, .gfsk_if_khz = 0.0, .gfsk_loop = 1,
		.lora_sf = 7, .lora_bw_khz = 500.0, .lora_pre = 8, .lora_sw = 0x12, .lora_if_khz = 0.0, .lora_loop = 1,
		.use_dma_tx = use_dma_tx, .allow_antenna = allow_antenna,
		.synthetic = synthetic, .lpbk_guard_verified = lpbk_ok,
		.iq_port = iq_port, .ctl_port = ctl_port,
		.tcp_iq = tcp_iq, .udp_iq = udp_iq,
	};
	atomic_init(&st.iq_stop, 0);
	pthread_mutex_init(&st.lock, NULL);
	if (!synthetic)
		tx_state_write(tx_state_path(), st.band, st.freq_mhz, tx_mode_name(st.mode));
	srv_write_status(status_path, &st, "ready");
	printf("w1700k-txd serve listening (2-thread) on %s: IQ TCP/UDP :%d (CF32/CS16/CS8), Control/HTTP/WebUI TCP :%d, "
	       "band=%u mode=%s allow_antenna=%d lpbk=%d synthetic=%d path=%s\n",
	       listen_ip && *listen_ip ? listen_ip : "0.0.0.0",
	       iq_port, ctl_port, band, tx_mode_name(mode), allow_antenna, lpbk_ok, synthetic,
	       synthetic ? "SYNTHETIC" : (use_dma_tx ? "WFDMA0-TX17+MEM_DMA" : "CTL+MEM_DMA"));
	fflush(stdout);

	pthread_t iq_tid;
	int have_iq_tid = (pthread_create(&iq_tid, NULL, srv_iq_thread, &st) == 0);

	struct tx_ctl_client *pool = calloc(TX_CTL_MAX_CLIENTS, sizeof(*pool));
	char *rpc_resp = malloc(TX_SRV_RESP_CAP);
	if (pool) {
		for (int i = 0; i < TX_CTL_MAX_CLIENTS; i++)
			pool[i].fd = -1;
	}

	/* Main thread: multi-client JSON control, HTTP WebUI/API & full-duplex RX capture loop */
	while (!g_stop && pool && rpc_resp) {
		struct pollfd pfds[2 + TX_CTL_MAX_CLIENTS];
		pfds[0] = (struct pollfd){ .fd = tcp_ctl,  .events = POLLIN };
		pfds[1] = (struct pollfd){ .fd = tcp_http, .events = POLLIN };
		for (int i = 0; i < TX_CTL_MAX_CLIENTS; i++)
			pfds[2 + i] = (struct pollfd){ .fd = pool[i].fd, .events = POLLIN };

		int r = poll(pfds, 2 + TX_CTL_MAX_CLIENTS, 200);
		double now = now_sec();
		for (int i = 0; i < TX_CTL_MAX_CLIENTS; i++) {
			if (pool[i].fd < 0) continue;
			double age = now - pool[i].t0;
			if ((pool[i].len > 0 || pool[i].is_http_port) && age > 5.0) {
				if (pool[i].is_http_port || is_http_prefix(pool[i].buf, pool[i].len))
					srv_send_http_json(pool[i].fd, 408, "Request Timeout",
							   "{\"ok\":false,\"err\":\"HTTP request timeout\"}\n");
				tx_ctl_client_close(&pool[i]);
			} else if (pool[i].len == 0 && !pool[i].is_http_port && age > 30.0) {
				tx_ctl_client_close(&pool[i]);
			}
		}
		if (r <= 0) continue;

		if (pfds[0].revents & POLLIN)
			(void)tx_ctl_accept(tcp_ctl, 0, pool);
		if (tcp_http >= 0 && (pfds[1].revents & POLLIN))
			(void)tx_ctl_accept(tcp_http, 1, pool);

		for (int i = 0; i < TX_CTL_MAX_CLIENTS; i++) {
			struct tx_ctl_client *c = &pool[i];
			if (c->fd < 0 || !(pfds[2 + i].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			if (c->len >= sizeof(c->buf) - 1u) {
				if (c->is_http_port || is_http_prefix(c->buf, c->len))
					srv_send_http_json(c->fd, 413, "Payload Too Large",
							   "{\"ok\":false,\"err\":\"request too large\"}\n");
				tx_ctl_client_close(c);
				continue;
			}
			ssize_t n = recv(c->fd, c->buf + c->len, sizeof(c->buf) - 1u - c->len, MSG_DONTWAIT);
			if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
				tx_ctl_client_close(c);
				continue;
			}
			if (n < 0) continue;
			c->len += (size_t)n;
			c->buf[c->len] = '\0';
			if (c->is_http_port || is_http_prefix(c->buf, c->len)) {
				char *hdr_end = strstr(c->buf, "\r\n\r\n");
				if (hdr_end) {
					size_t hdr_bytes = (size_t)(hdr_end + 4 - c->buf);
					size_t clen = 0;
					int cl_rc = parse_http_content_length(c->buf, hdr_bytes, &clen);
					if (cl_rc == -2) {
						srv_send_http_json(c->fd, 501, "Not Implemented",
								   "{\"ok\":false,\"err\":\"Transfer-Encoding not supported\"}\n");
						tx_ctl_client_close(c);
					} else if (cl_rc == -1) {
						srv_send_http_json(c->fd, 400, "Bad Request",
								   "{\"ok\":false,\"err\":\"invalid or duplicate Content-Length\"}\n");
						tx_ctl_client_close(c);
					} else if (cl_rc == -3 || hdr_bytes + clen > sizeof(c->buf) - 1u) {
						srv_send_http_json(c->fd, 413, "Payload Too Large",
								   "{\"ok\":false,\"err\":\"HTTP payload too large\"}\n");
						tx_ctl_client_close(c);
					} else if (c->len >= hdr_bytes + clen) {
						c->buf[hdr_bytes + clen] = '\0';
						srv_handle_http(&st, c->fd, c->buf, hdr_bytes + clen);
						tx_ctl_client_close(c);
					}
				}
				continue;
			}
			char *start = c->buf;
			char *nl;
			while ((nl = strchr(start, '\n')) != NULL) {
				*nl = '\0';
				if (*start && strchr(start, '{')) {
					pthread_mutex_lock(&st.lock);
					(void)srv_handle_ctl(&st, start, rpc_resp, TX_SRV_RESP_CAP);
					pthread_mutex_unlock(&st.lock);
					srv_send_all(c->fd, rpc_resp, strlen(rpc_resp));
				}
				start = nl + 1;
				c->t0 = now_sec();
			}
			size_t rem = (size_t)(c->buf + c->len - start);
			if (rem > 0 && start != c->buf)
				memmove(c->buf, start, rem);
			c->len = rem;
			c->buf[c->len] = '\0';
		}
	}

	if (pool) {
		for (int i = 0; i < TX_CTL_MAX_CLIENTS; i++)
			tx_ctl_client_close(&pool[i]);
		free(pool);
	}
	free(rpc_resp);
	atomic_store(&st.iq_stop, 1);
	if (have_iq_tid) pthread_join(iq_tid, NULL);
	pthread_mutex_lock(&st.lock);
	srv_disarm(&st);
	srv_write_status(status_path, &st, "stopped");
	free(st.last_selftest);
	st.last_selftest = NULL;
	pthread_mutex_unlock(&st.lock);
	pthread_mutex_destroy(&st.lock);
	if (!synthetic) {
		(void)wm_lock(io);
		tx_state_clear_if_owned(tx_state_path());
	}
	if (tcp_http >= 0) close(tcp_http);
	close(tcp_iq); close(udp_iq); close(tcp_ctl);
	return 0;
}

#endif
