// SPDX-License-Identifier: MIT
/*
 * w1700k-ddcd: On-unit 1 GbE wideband-to-narrowband Digital Downconverter (DDC) VFO
 * and rtl_tcp-compatible exporter (T1-07).
 *
 * Captures 40-160 Msps wideband IQ from /dev/w1700k-sdr (or offline --input-file /
 * deterministic --synth-tone-hz test mode) and serves up to 4 independent digitally-tuned
 * narrowband VFO streams (CS16 / CF32 / CU8 over TCP or optional UDP) plus an rtl_tcp
 * server (12-byte RTL0 header + 5-byte big-endian command protocol + CU8 stream).
 */
#ifndef W1700K_DDC_H
#define W1700K_DDC_H

#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define DDC_MAX_VFOS 4
#define DDC_MAX_STAGES 7		/* up to 128x decimation (160 Msps -> 1.25 Msps) */
#define DDC_HB_RING 32
#define DDC_HB_MASK (DDC_HB_RING - 1u)
#define DDC_SLICE_SAMPLES 2048u
#define DDC_SLICE_BYTES 8192u
#define DDC_MAX_CLIENTS_PER_VFO 4
#define DDC_TCP_REM_MAX 12u		/* max unit: 12 B RTL0 header, 8 B CF32, 4 B CS16, 2 B CU8 */
#define DDC_DEFAULT_HTTP_PORT 57025
#define DDC_DEFAULT_VFO_BASE_PORT 57026
#define DDC_DEFAULT_RTLTCP_PORT 1234
#define DDC_DEFAULT_IIOD_PORT 30431
#define IIOD_MAX_CLIENTS 8
#define IIOD_RING_BYTES (512u * 1024u)	/* 512 KiB (131072 CS16 samples), power of 2 */
#define DDC_FULL_SCALE 8192.0f

/* rtl_tcp protocol constants */
#define RTLTCP_HDR_BYTES 12u
#define RTLTCP_CMD_BYTES 5u
#define RTLTCP_TUNER_R820T 5u
#define RTLTCP_GAIN_COUNT 29u

#define RTLTCP_CMD_SET_FREQ 0x01u
#define RTLTCP_CMD_SET_SAMPLE_RATE 0x02u
#define RTLTCP_CMD_SET_GAIN_MODE 0x03u
#define RTLTCP_CMD_SET_GAIN 0x04u
#define RTLTCP_CMD_SET_FREQ_CORR 0x05u
#define RTLTCP_CMD_SET_IF_GAIN 0x06u
#define RTLTCP_CMD_SET_TEST_MODE 0x07u
#define RTLTCP_CMD_SET_AGC_MODE 0x08u
#define RTLTCP_CMD_SET_DIRECT_SAMP 0x09u
#define RTLTCP_CMD_SET_OFFSET_TUNE 0x0au
#define RTLTCP_CMD_SET_RTL_XTAL 0x0bu
#define RTLTCP_CMD_SET_TUNER_XTAL 0x0cu
#define RTLTCP_CMD_SET_GAIN_INDEX 0x0du
#define RTLTCP_CMD_SET_BIAS_TEE 0x0eu

enum ddc_fmt {
	DDC_FMT_CS16 = 0,	/* interleaved int16 LE I, Q (14-bit scale) */
	DDC_FMT_CF32 = 1,	/* interleaved float32 LE I, Q normalized to [-1, 1] */
	DDC_FMT_CU8 = 2		/* interleaved uint8 I, Q centered at 127.5 (rtl_tcp) */
};

enum ddc_source_mode {
	DDC_SRC_RADIO = 0,
	DDC_SRC_FILE = 1,
	DDC_SRC_SYNTH = 2
};

struct ddc_hb_stage {
	const float *side;
	unsigned n_side;
	unsigned pos;
	int have_even;
	float hold_i, hold_q;
	float ev_i[DDC_HB_RING];
	float ev_q[DDC_HB_RING];
	float od_i[DDC_HB_RING];
	float od_q[DDC_HB_RING];
};

struct ddc_dsp {
	double fs_in;
	double offset_hz;
	unsigned decim;
	unsigned n_stages;
	enum ddc_fmt fmt;
	float cu8_scale;	/* default 127.0f / 8192.0f */
	double omega;
	double phase;
	float osc_i, osc_q;
	float step_i, step_q;
	unsigned renorm_ctr;
	struct ddc_hb_stage stages[DDC_MAX_STAGES];
};

struct ddc_tcp_client {
	int fd;
	uint8_t rem[DDC_TCP_REM_MAX];
	uint8_t rem_len;
	uint64_t stall_since_ms;
};

struct rtltcp_cmd {
	uint8_t cmd;
	uint32_t param;
};

struct rtltcp_state {
	int listen_fd;
	int port;
	struct ddc_tcp_client client;
	uint8_t rx_buf[RTLTCP_CMD_BYTES];
	size_t rx_used;
	uint64_t center_hz;
	uint32_t sample_rate_hz;
	int gain_mode;		/* 0=auto, 1=manual */
	int gain_tenth_db;
	int ppm;
	int agc_mode;
	int gain_index;
	uint64_t cmds_rx;
	uint64_t bytes_tx;
	uint64_t drops;
	struct ddc_dsp dsp;
};

struct ddc_vfo_chan {
	int id;
	int enabled;
	int listen_fd;
	int tcp_port;
	struct ddc_tcp_client clients[DDC_MAX_CLIENTS_PER_VFO];
	int udp_fd;
	int udp_enabled;
	char udp_host[32];
	int udp_port;
	struct sockaddr_in udp_addr;
	double offset_hz;
	unsigned decim;
	enum ddc_fmt fmt;
	uint64_t bytes_tx;
	uint64_t samples_tx;
	uint64_t drops;
	struct ddc_dsp dsp;
};

enum iiod_gain_mode {
	IIOD_GAIN_SLOW_ATTACK = 0,
	IIOD_GAIN_FAST_ATTACK = 1,
	IIOD_GAIN_MANUAL = 2
};

struct iiod_client_slot {
	int used;
	int fd;
	int slot_id;
	pthread_t thr;
	struct ddc_app *app;
};

struct iiod_state {
	int listen_fd;
	int port;
	int started;
	pthread_t accept_thr;

	/* Protected by app->cfg_lock */
	uint64_t center_hz;
	uint32_t sample_rate_hz;
	uint32_t rf_bandwidth_hz;
	unsigned decim;
	enum iiod_gain_mode gain_mode;
	double gain_db;
	int32_t xo_correction;
	int rx_lo_powerdown;
	uint64_t tx_lo_hz;
	int tx_lo_powerdown;
	int filter_fir_en;
	int quad_track_en;
	int rf_dc_track_en;
	int bb_dc_track_en;
	struct ddc_dsp dsp;

	/* Lock-free counters / fast-path flags */
	atomic_int streaming;
	atomic_int clients_connected;
	_Atomic uint64_t cmds_rx;
	_Atomic uint64_t bytes_tx;
	_Atomic uint64_t drops;

	/* Protected by buf_lock (strictly INNER to app->cfg_lock; never lock cfg_lock under buf_lock) */
	pthread_mutex_t buf_lock;
	pthread_cond_t buf_cond;
	int buf_lock_init;
	int buf_open;
	int buf_owner_slot;
	uint32_t buf_mask;
	size_t buf_samples_count;
	unsigned buf_count;
	uint8_t *ring;
	size_t ring_head;
	size_t ring_tail;
	size_t ring_used;

	/* Protected by slots_lock (only used by accept_thr & client join/cleanup) */
	pthread_mutex_t slots_lock;
	int slots_lock_init;
	struct iiod_client_slot slots[IIOD_MAX_CLIENTS];
};

struct ddc_app {
	/* Configuration */
	enum ddc_source_mode src_mode;
	char dev_path[128];
	char input_file[256];
	char listen_addr[32];
	char status_file[256];
	char state_file[256];
	char sdr_state_file[256];
	char sdr_lock_file[256];
	char port_file[256];
	char load_cmd[256];
	char eeprom_path[256];
	int http_port;
	int http_bound_port;
	int vfo_base_port;
	int rtltcp_port;
	int iiod_port;
	int legacy_endpoints;
	int rf_lo_pinned;
	double ddc_offset_hz;
	uint32_t iiod_init_rate_hz;
	int band;		/* 0=2.4G, 1=5G, 2=6G */
	double lo_hz;
	double fs_in;		/* 40e6, 80e6, 160e6 */
	int filter_mhz;
	int lna, lpf;		/* lna < 0 -> auto AGC */
	int pump_cpu;
	double synth_tone_hz;
	int synth_amp;

	/* Runtime state protected by cfg_lock */
	pthread_mutex_t cfg_lock;
	char state_str[32];
	char error_str[160];
	uint64_t slices_in;
	uint64_t slices_gap;
	uint64_t prev_bytes_tx;
	uint64_t prev_stat_ms;
	uint64_t throughput_bps;
	int radio_tune_pending;
	double radio_tune_lo_hz;
	int radio_gain_pending;
	int radio_req_lna, radio_req_lpf;

	struct ddc_vfo_chan vfos[DDC_MAX_VFOS];
	struct rtltcp_state rtltcp;
	struct iiod_state iiod;
	atomic_int state_dirty;
	atomic_int stopping;
};

/* ---- DSP helpers (ddc_dsp.c) ----------------------------------------------------------------- */

int ddc_decim_valid(unsigned decim);
size_t ddc_fmt_sample_bytes(enum ddc_fmt fmt);
const char *ddc_fmt_name(enum ddc_fmt fmt);
int ddc_fmt_parse(const char *s, enum ddc_fmt *out);

void ddc_dsp_init(struct ddc_dsp *d, double fs_in, double offset_hz, unsigned decim, enum ddc_fmt fmt);
void ddc_dsp_reset(struct ddc_dsp *d);

/* Process `n_in` complex int16 samples (interleaved I,Q) into packed CS16/CF32/CU8 bytes.
 * Returns number of output bytes written; sets *out_samples to complex samples produced. */
size_t ddc_dsp_process_ci16(struct ddc_dsp *d, const int16_t *in_iq, size_t n_in,
			    uint8_t *out_bytes, size_t out_cap, size_t *out_samples);

/* Unpack MT7996 raw 14-bit words (I in [29:16], Q in [13:0]) into interleaved int16 I,Q pairs. */
void ddc_unpack_raw14(const uint32_t *words, size_t count, int16_t *out_iq);

/* Pack float I,Q pair into CS16 / CF32 / CU8. */
size_t ddc_pack_sample(enum ddc_fmt fmt, float i_val, float q_val, float cu8_scale, uint8_t *dst);

/* ---- rtl_tcp helpers (rtltcp.c) -------------------------------------------------------------- */

/* Format 12-byte RTL0 dongle header into out[12]. */
void rtltcp_build_header(uint8_t out[RTLTCP_HDR_BYTES], uint32_t tuner_type, uint32_t gain_count);

/* Decode one 5-byte big-endian rtl_tcp command from in[5]. */
void rtltcp_decode_cmd(const uint8_t in[RTLTCP_CMD_BYTES], struct rtltcp_cmd *out);

/* Pick best power-of-2 decimation factor (1..128) for requested rtl_tcp sample rate. */
unsigned rtltcp_pick_decim(double fs_in, uint32_t req_rate_hz);

/* Apply decoded rtl_tcp command to state (caller holds app->cfg_lock if app != NULL). */
void rtltcp_apply_cmd(struct rtltcp_state *rt, const struct rtltcp_cmd *c,
		      int band, double lo_hz, double fs_in,
		      int *want_retune_out, double *new_lo_out);

/* Non-blocking TCP stream sender preserving sample/header byte-boundary alignment on partial EAGAIN. */
typedef ssize_t (*ddc_send_fn)(int fd, const void *buf, size_t len, void *ctx);

void ddc_tcp_client_reset(struct ddc_tcp_client *cli, int fd);
void ddc_tcp_client_close(struct ddc_tcp_client *cli);
int ddc_tcp_send_aligned_fn(struct ddc_tcp_client *cli, const uint8_t *buf, size_t len,
			    size_t unit_bytes, uint64_t *bytes_tx, uint64_t *drops,
			    ddc_send_fn send_fn, void *ctx);
int ddc_tcp_send_aligned(struct ddc_tcp_client *cli, const uint8_t *buf, size_t len,
			 size_t unit_bytes, uint64_t *bytes_tx, uint64_t *drops);

/* ---- IIOD (libiio v0.25 network backend) server (iiod.c) ------------------------------------- */

int iiod_init(struct ddc_app *app);
int iiod_start(struct ddc_app *app, int listen_fd, int bound_port);
void iiod_stop(struct ddc_app *app);
void iiod_destroy(struct ddc_app *app);
void iiod_push_cs16(struct iiod_state *iio, const uint8_t *cs16_bytes, size_t n_bytes);

/* ---- HTTP & status helpers (ddc_http.c) ------------------------------------------------------ */

size_t ddc_build_status_json(struct ddc_app *app, char *buf, size_t cap);
int ddc_valid_lo_for_band(int band, double lo_hz);
int ddc_valid_unicast_ipv4(const char *ip, struct in_addr *out);
void *ddc_http_thread(void *arg);

#endif /* W1700K_DDC_H */
