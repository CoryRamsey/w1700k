// SPDX-License-Identifier: MIT
#ifndef W1700K_FPV_H
#define W1700K_FPV_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FPV_DEFAULT_PORT        57030
#define FPV_FRAME_W             320
#define FPV_FRAME_H             240
#define FPV_YUV_Y_BYTES         (FPV_FRAME_W * FPV_FRAME_H)
#define FPV_YUV_UV_BYTES        ((FPV_FRAME_W / 2) * (FPV_FRAME_H / 2))
#define FPV_MAX_JPEG_BYTES      262144
#define FPV_MOSAIC_SLOTS        4
#define FPV_MOSAIC_MAX_SPAN_MHZ 128
#define FPV_MAX_CHANNELS        64
#define FPV_HTTP_CLIENTS_MAX    16
#define FPV_SLICE_SAMPLES       2048
#define FPV_SLICE_BYTES         8192

/* Baseband FM discriminator rate (20 Msps) and CVBS video rate (10 Msps). */
#define FPV_FM_FS_HZ            20000000.0
#define FPV_CVBS_FS_HZ          10000000.0

/* NTSC (15.73426 kHz -> 635.56 samples @ 10 Msps) and PAL (15.625 kHz -> 640.0 samples @ 10 Msps). */
#define FPV_NTSC_LINE_SAMPLES   635.556f
#define FPV_PAL_LINE_SAMPLES    640.000f
#define FPV_NTSC_SC_HZ          3579545.45
#define FPV_PAL_SC_HZ           4433618.75

/* Hardware LO bounds (MT7976 Band 0 & MT7977 Band 1). */
#define FPV_B0_MIN_MHZ          2080.0
#define FPV_B0_MAX_MHZ          2750.0
#define FPV_B1_MIN_MHZ          4650.0
#define FPV_B1_MAX_MHZ          7580.0

enum fpv_src_mode {
	FPV_SRC_RADIO = 0,
	FPV_SRC_FILE = 1,
	FPV_SRC_DEMO = 2,
};

enum fpv_std {
	FPV_STD_AUTO = 0,
	FPV_STD_NTSC = 1,
	FPV_STD_PAL  = 2,
};

struct fpv_channel {
	const char *id;         /* e.g. "R4", "F1", "A8", "B3", "E5", "L1", "2G3", "2C1" */
	const char *group;      /* "R", "F", "A", "B", "E", "L", "2G", "2C" */
	int band;               /* 0 = 2.4 GHz (MT7976), 1 = 5.8 GHz (MT7977) */
	int freq_mhz;
};

struct fpv_scan_entry {
	float rssi_dbm;
	float hsync_score;
	int video_detected;
	int detected_std;       /* FPV_STD_AUTO (none), FPV_STD_NTSC, FPV_STD_PAL */
	uint64_t updated_ms;
};

struct fpv_hsync_result {
	float ntsc_score;
	float pal_score;
	float best_score;
	int detected_std;       /* FPV_STD_AUTO (none), FPV_STD_NTSC, FPV_STD_PAL */
	int video_detected;
};

struct fpv_frame {
	uint8_t y[FPV_YUV_Y_BYTES];
	uint8_t u[FPV_YUV_UV_BYTES];
	uint8_t v[FPV_YUV_UV_BYTES];
	int width;
	int height;
	int color;
	int std;                /* FPV_STD_NTSC or FPV_STD_PAL */
	uint64_t seq;
	uint64_t ts_ms;
};

struct fpv_demod {
	/* Half-band /2 decimator history (I, Q) for 2 channels (dual-RX diversity) */
	float hb_i[2][8];
	float hb_q[2][8];
	int hb_phase[2];

	/* Quadrature FM discriminator previous sample */
	float prev_i[2];
	float prev_q[2];

	/* Post-FM baseband LPF (/2 -> 10 Msps) + rolling AFC */
	float bb_prev;
	int bb_decim_phase;
	float afc_dc;
	float dc_i[2], dc_q[2]; /* tracked receiver IQ DC offset per RX path */
	float sc_cos[704], sc_sin[704]; /* subcarrier reference per line sample */
	int sc_std;             /* standard the tables hold + 1 (0 = none) */
	int resync;             /* input gap: drop output until the next field boundary */
	float afc_khz;

	/* Dual-RX diversity power estimators */
	float pwr_ema[2];
	int active_ch;

	/* CVBS sync & line state */
	float sync_min;
	float white_max;
	float blank_lvl;
	int below_sync;
	int sync_run;
	int line_pos;           /* samples since last H-sync falling edge */
	float line_period;      /* flywheel PLL line period in 10 Msps samples */
	int hsync_locked;
	int hsync_miss;
	int hsync_good;
	int vsync_locked;
	int vsync_broad_cnt;
	int cur_line;
	int field_lines;
	int detected_std;       /* FPV_STD_NTSC or FPV_STD_PAL */
	int req_std;            /* FPV_STD_AUTO / NTSC / PAL */
	int color_mode;         /* 1 = color, 0 = mono */

	/* Line buffer at 10 Msps (max 700 samples/line) */
	float line_buf[704];
	int line_buf_len;

	/* Working frame being rasterized */
	uint8_t work_y[FPV_YUV_Y_BYTES];
	uint8_t work_u[FPV_YUV_UV_BYTES];
	uint8_t work_v[FPV_YUV_UV_BYTES];
	int frame_ready;
	uint64_t frames_decoded;

	/* Rolling CVBS buffer for H-sync autocorrelation scanner (20000 samples = 2 ms @ 10 Msps) */
	float *scan_ring;
	int scan_ring_cap;
	int scan_ring_pos;
	int scan_ring_filled;
	float last_hsync_score;
};

struct fpv_synth_state {
	int std;                /* FPV_STD_NTSC or FPV_STD_PAL */
	int color;
	int pattern_id;         /* 0=SMPTE bars (default), 1=reversed, 2=center-bright, 3=bands */
	int frame_idx;
	int line_idx;
	int sample_in_line;
	double fm_phase;
	char ch_label[16];
	int freq_mhz;
};

struct fpv_mosaic_plan {
	char   preset[16];                      /* "R1-R4", "R5-R8", or "custom" */
	int    band;                            /* 0 (2.4G) or 1 (5.8G) */
	double lo_mhz;                          /* (f_min + f_max) / 2.0 */
	int    rate_msps;                       /* 160 */
	char   ch_ids[FPV_MOSAIC_SLOTS][16];
	int    freq_mhz[FPV_MOSAIC_SLOTS];
	double offset_mhz[FPV_MOSAIC_SLOTS];    /* freq_mhz[i] - lo_mhz */
};

struct fpv_mosaic_slot_stat {
	char     channel[16];
	int      freq_mhz;
	double   offset_mhz;
	int      locked;
	int      hsync_locked;
	int      vsync_locked;
	int      std;
	float    rssi_dbm;
	float    snr_db;
	float    hsync_score;
	float    fps;
	uint64_t frames;
};

struct fpv_app {
	enum fpv_src_mode src_mode;
	char dev_path[256];
	char input_file[256];
	char listen_addr[64];
	char load_cmd[256];
	char eeprom_path[256];
	char status_file[256];
	char state_file[256];
	char port_file[256];

	int http_port;
	int bound_http_port;
	int pump_cpu;

	pthread_mutex_t cfg_lock;
	int band;               /* 0 = 2.4 GHz, 1 = 5.8 GHz */
	int freq_mhz;
	char channel_id[16];
	int req_std;            /* FPV_STD_AUTO / NTSC / PAL */
	int color_mode;         /* 1 = color, 0 = mono */
	int diversity;          /* 1 = dual-RX, 0 = single-RX */
	int jpeg_quality;       /* 30..95 */
	int scan_active;        /* 1 = sweeping channels */
	int scan_cursor;
	int gain_auto;
	int lna;
	int lpf;
	int tune_pending;
	int band_pending;

	/* T3-04: 4-Channel Simultaneous 160 Msps Mosaic state (mosaic_enabled=0 default) */
	int mosaic_enabled;
	int mosaic_pending;
	int mosaic_audio_slot;  /* 0..3 */
	struct fpv_mosaic_plan mosaic_plan;
	struct fpv_mosaic_slot_stat mosaic_slots[FPV_MOSAIC_SLOTS];

	char state_str[32];
	char error_str[192];

	/* Live metrics */
	int hsync_locked;
	int vsync_locked;
	int detected_std;
	float hsync_score;
	float rssi_dbm;
	float rssi_ch0_dbm;
	float rssi_ch1_dbm;
	int active_rx_ch;
	float afc_khz;
	float fps;
	uint64_t frames_decoded;
	uint64_t slices_total;
	uint64_t slices_lost;
	int http_clients;

	struct fpv_scan_entry scan_table[FPV_MAX_CHANNELS];

	/* Latest encoded JPEG frame protected by frame_lock */
	pthread_mutex_t frame_lock;
	uint8_t *jpeg_buf;
	size_t jpeg_len;
	uint64_t jpeg_seq;
	int jpeg_w;
	int jpeg_h;
	uint8_t *slot_jpeg[FPV_MOSAIC_SLOTS];
	size_t slot_jpeg_len[FPV_MOSAIC_SLOTS];

	atomic_int stopping;
	pthread_t http_thread;
	int http_started;
};

/* ---- fpv_channels.c -------------------------------------------------------------------------- */
int fpv_channel_count(void);
const struct fpv_channel *fpv_channel_at(int idx);
const struct fpv_channel *fpv_channel_find(const char *id);
int fpv_channel_find_by_freq(int band, int freq_mhz);
int fpv_freq_valid(int band, double freq_mhz);
const char *fpv_std_name(int std);
int fpv_parse_std(const char *s, int *out);

/* ---- fpv_dsp.c ------------------------------------------------------------------------------- */
int fpv_demod_init(struct fpv_demod *d, int req_std, int color_mode);
void fpv_demod_free(struct fpv_demod *d);
void fpv_demod_reset(struct fpv_demod *d);
/* The input skipped samples: show no field that straddles the gap. */
void fpv_demod_discontinuity(struct fpv_demod *d);
void fpv_detect_hsync(const float *cvbs, int n, struct fpv_hsync_result *out);
void fpv_demod_feed_iq20(struct fpv_demod *d, const int16_t *iq0, const int16_t *iq1,
			 int n_pairs, int diversity);
void fpv_demod_feed_iq40(struct fpv_demod *d, const int16_t *iq0, const int16_t *iq1,
			 int n_pairs, int diversity);
void fpv_unpack_mt7996_slice(const uint8_t *slice, int16_t *out_ch0, int16_t *out_ch1,
			     int dual_rx, int *n_pairs_out);
int fpv_demod_take_frame(struct fpv_demod *d, struct fpv_frame *out);

void fpv_synth_init(struct fpv_synth_state *s, int std, int color, const char *ch_label, int freq_mhz);
void fpv_synth_generate_iq20(struct fpv_synth_state *s, int16_t *iq_out, int n_pairs);

/* ---- fpv_jpeg.c ------------------------------------------------------------------------------ */
size_t fpv_jpeg_encode(const uint8_t *y, const uint8_t *u, const uint8_t *v,
		       int width, int height, int color, int quality,
		       uint8_t *out, size_t out_cap);

/* ---- fpv_http.c ------------------------------------------------------------------------------ */
int fpv_build_status_json(struct fpv_app *app, char *buf, size_t cap);
int fpv_build_scan_json(struct fpv_app *app, char *buf, size_t cap);
int fpv_http_apply_control_json(struct fpv_app *app, const char *body, char *err, size_t err_cap);
void *fpv_http_thread_main(void *arg);

#endif /* W1700K_FPV_H */
