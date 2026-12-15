/* SPDX-License-Identifier: MIT */
/* nRF24 / Enhanced ShockBurst / XN297 2.4 GHz wideband passive sniffer:
 * shared types, RF constants, bounded string builder, and module interfaces. */
#ifndef ESB_H
#define ESB_H

#include <complex.h>
#include <stddef.h>
#include <stdint.h>

#include "aoa.h"
#include "esb_rc.h"
#include "gps.h"
#include "rc_gfsk.h"

typedef float _Complex cf;

/* Stream ring geometry (matches w1700k_sdr driver and sniffer/src/front.h). */
#define ESB_SLICE_SAMPLES 2048
#define ESB_SLICE_BYTES 8192

/* nRF24 2.4 GHz grid: 126 channels at 2400..2525 MHz, 1 MHz spacing (nRF24L01+ PS §6.3). */
#define ESB_NCHAN 126
#define ESB_CH0_HZ 2400000000.0
#define ESB_CH_SPACING_HZ 1000000.0
#define ESB_DEFAULT_FS 160000000.0
#define ESB_DEFAULT_LO_HZ 2462500000.0
#define ESB_DEFAULT_PCAP_PORT 57014
#define ESB_DEFAULT_HTTP_PORT 57015

/* DDC output sample rate: exact 8.0 Msps at 160, 80, and 40 Msps capture rates
 * -> exact integer samples/symbol: 4 (2 Mbps), 8 (1 Mbps), 32 (250 kbps). */
#define ESB_CHAN_FS_HZ 8000000.0

/* Packet limits (nRF24L01+ PS §7.3). */
#define ESB_ADDR_MIN 3
#define ESB_ADDR_MAX 5
#define ESB_PAYLOAD_MAX 32
#define ESB_CRC_MAX 2
#define ESB_BODY_BITS_MAX (ESB_ADDR_MAX * 8 + 9 + ESB_PAYLOAD_MAX * 8 + ESB_CRC_MAX * 8)

/* Rate bitmask flags. */
#define ESB_RATE_MASK_2M   (1u << 0)
#define ESB_RATE_MASK_1M   (1u << 1)
#define ESB_RATE_MASK_250K (1u << 2)
#define ESB_RATE_MASK_ALL  (ESB_RATE_MASK_2M | ESB_RATE_MASK_1M | ESB_RATE_MASK_250K)

/* Gain tracking sentinel (matches SNIFF_GAIN_UNKNOWN / ELRS_GAIN_UNKNOWN). */
#define ESB_GAIN_UNKNOWN (-1.0f)
#define ESB_GAINS 16
#define ESB_FIX_KEEPS_S 2.5

static inline double esb_channel_hz(int ch)
{
	return ESB_CH0_HZ + ESB_CH_SPACING_HZ * (double)ch;
}

/* ---- stream ring view ------------------------------------------------------------------------- */

struct esb_ring_view {
	const uint64_t *completed;
	const uint32_t *ctrl;
	const uint8_t *slices;
	uint32_t n_slices, slots;
	int final;
	int dual_rx;			/* 1 = 2-path interleaved beats (1024 time samples/slice per path) */
};

static inline int esb_ring_slice_samples(const struct esb_ring_view *v)
{
	return (v && v->dual_rx) ? (ESB_SLICE_SAMPLES / 2) : ESB_SLICE_SAMPLES;
}

static inline uint64_t esb_ring_completed(const struct esb_ring_view *v)
{
	return __atomic_load_n(v->completed, __ATOMIC_ACQUIRE);
}

static inline const uint32_t *esb_ring_slice(const struct esb_ring_view *v, uint64_t seq)
{
	uint64_t done = esb_ring_completed(v);
	uint64_t keep = v->n_slices > v->slots + 64 ? (uint64_t)(v->n_slices - v->slots - 64) : 0;

	if (seq >= done || done - seq > keep)
		return NULL;
	if (((v->ctrl[seq % v->n_slices] >> 16) & 0x3fffu) != ESB_SLICE_BYTES)
		return NULL;
	return (const uint32_t *)(const void *)(v->slices + (seq % v->n_slices) * (uint64_t)ESB_SLICE_BYTES);
}

/* ---- overflow-safe bounded string builder (esb_proto.c) --------------------------------------- */

struct esb_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

void esb_sb_init(struct esb_sb *sb, char *buf, size_t cap);
void esb_sb_puts(struct esb_sb *sb, const char *s);
void esb_sb_printf(struct esb_sb *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void esb_sb_put_json_str(struct esb_sb *sb, const char *s);

/* ---- framing, CRC & XN297 (esb_proto.c) ------------------------------------------------------- */

#define XN297_SCRAMBLE_LEN 42
extern const uint8_t xn297_scramble[XN297_SCRAMBLE_LEN];

uint16_t esb_crc(const uint8_t *bits, int nbits, uint16_t poly, uint16_t init, int width);
uint8_t esb_crc8(const uint8_t *bits, int nbits);
uint16_t esb_crc16(const uint8_t *bits, int nbits);
uint8_t esb_bitrev8(uint8_t b);

enum esb_kind {
	ESB_ENHANCED = 0,
	ESB_LEGACY = 1,
	ESB_XN297 = 2,
	ESB_XN297_ENHANCED = 3,
	ESB_EXT9 = 4,			/* 9-bit extended header (MSB=1 + seq8) + 31B payload = 257b + CRC16 */
	ESB_FLYSKY_AFHDS2A = 5,		/* FlySky AFHDS 2A (A7105 500 kbps GFSK) */
	ESB_FRSKY_D8 = 6,		/* FrSky ACCST D8 (CC2500 100 kbps 2-FSK) */
	ESB_FRSKY_D16 = 7,		/* FrSky ACCST D16 v1.x (CC2500 100 kbps 2-FSK) */
	ESB_DSM2 = 8,			/* Spektrum DSM2 (CYRF6936 1 Mchip/s DSSS, 10-bit) */
	ESB_DSMX = 9,			/* Spektrum DSMX (CYRF6936 1 Mchip/s DSSS, 11-bit) */
	ESB_HOTT = 10,			/* Graupner HoTT (CC2500 115.2 kbps GFSK) */
	ESB_SFHSS = 11,			/* Futaba S-FHSS (CC2500 125 kbps GFSK) */
	ESB_TFHSS = 12,			/* Futaba T-FHSS (CC2500 250 kbps GFSK) */
	ESB_JETI_EX = 13		/* Jeti Duplex EX (250 kbps GFSK) */
};

struct esb_packet {
	uint8_t addr[ESB_ADDR_MAX];
	int addr_len;
	uint8_t payload[ESB_PAYLOAD_MAX];
	int payload_len;
	int pid, no_ack;
	int crc_len;			/* 1 or 2 */
	uint16_t crc;			/* validated CRC value */
	enum esb_kind kind;
	int bit_offset;			/* bit offset in demodulated burst where address began */
	int ambig_leg32;		/* 1 if single-packet ESB_EXT9 also passed 256b Legacy CRC-16 */
};

struct esb_scan_cfg {
	int try_enhanced;		/* ESB with 9-bit PCF (default 1) */
	int try_legacy;			/* Legacy ShockBurst without PCF (default 0) */
	int try_xn297;			/* Real XN297 (0x71 0x0F 0x55 preamble, standard + enhanced) */
	uint16_t xn297_crc_init;	/* default 0xB5D2 */
	uint16_t xn297_crc_xorout;	/* extra final XOR mask for vendor clones (default 0x0000) */
	int crc8;			/* also try 1-byte CRC (default 0) */
	int require_preamble;		/* verify 0xAA/0x55 preamble before ESB address (default 1) */
	int addr_min, addr_max;		/* 3..5 */
};

#define ESB_KNOWN_ADDR_MAX 32

struct esb_known_addr {
	uint8_t addr[ESB_ADDR_MAX];
	uint32_t prefix4;		/* big-endian first 4 bytes for fast O(1) prefix match */
	int addr_len;
	enum esb_kind kind;
	int last_payload_len;		/* most common payload length (0..32), or -1 if unknown */
};

void esb_scan_cfg_default(struct esb_scan_cfg *cfg);

typedef void (*esb_found_fn)(void *ctx, const struct esb_packet *p);

#define ESB_SCAN_PACK_MAX_BITS 16384
#define ESB_SCAN_SCRATCH_BYTES (8u * (ESB_SCAN_PACK_MAX_BITS / 8u + 1u))

int esb_scan(const uint8_t *bits, int nbits, const struct esb_scan_cfg *cfg, esb_found_fn cb, void *ctx);
int esb_scan_soft(const uint8_t *bits, const float *soft, int nbits, const struct esb_scan_cfg *cfg,
		  const struct esb_known_addr *known, int n_known, int *chase_repaired_out,
		  esb_found_fn cb, void *ctx);
int esb_scan_soft_scratch(const uint8_t *bits, const float *soft, int nbits, const struct esb_scan_cfg *cfg,
			  const struct esb_known_addr *known, int n_known, int *chase_repaired_out,
			  void *scratch, size_t scratch_bytes, esb_found_fn cb, void *ctx);

/* ---- wideband 126-channel burst detector (esb_detect.c) --------------------------------------- */

struct esb_burst {
	int channel;			/* 0..125 */
	int64_t first, last;		/* capture sample indices */
	float power, floor;		/* linear power & channel floor in ADC^2 units */
	float p0, p1;			/* mean active-look power on path 0 / path 1 (dual-RX) */
	float min_p0, min_p1;		/* minimum active-look power on path 0 / path 1 (dual-RX) */
	int has_aoa;			/* 1 if dual-RX coherent cross-correlation was measured */
	double aoa_r10_re, aoa_r10_im;	/* sum(X1 * conj(X0)) over active channel bins */
	double aoa_e0, aoa_e1;		/* sum(|X0|^2), sum(|X1|^2) over active channel bins */
};

struct esb_detect_cfg {
	double fs, lo_hz;
	float open_db, strong_db;
	double max_us;			/* default 1600 us (covers full 32B 250 kbps packet = 1316 us) */
	int dual_rx;			/* 1 = 2-path interleaved beats (paths 0 & 1 combined in detector) */
	uint8_t chan_mask[16];		/* 126-bit mask of enabled channels (all 0 = all 0..125) */
};

struct esb_detect;
typedef void (*esb_burst_fn)(void *ctx, const struct esb_burst *b);

struct esb_detect *esb_detect_new(const struct esb_detect_cfg *cfg, esb_burst_fn cb, void *ctx);
void esb_detect_free(struct esb_detect *d);
int esb_detect_stride(const struct esb_detect *d);
void esb_detect_slice(struct esb_detect *d, uint64_t seq, const uint32_t *words);
void esb_detect_reset(struct esb_detect *d);
/* Target-lock detector modes:
 * - ESB_TLOCK_OFF:  normal open_thr, full +-1 MHz peak/hysteresis suppression.
 * - ESB_TLOCK_FULL: -1.5 dB quiet open_thr, bypass +-1 MHz suppression.
 * - ESB_TLOCK_SAFE: -1.5 dB quiet open_thr, keep full +-1 MHz suppression on adjacent focused
 *                   channels (blocks 2-3x FHSS ghosts) while preserving weak locked channels
 *                   next to stronger unfocused unrelated neighbors (< 6x). */
#define ESB_TLOCK_OFF  0
#define ESB_TLOCK_FULL 1
#define ESB_TLOCK_SAFE 2

/* Restrict burst detection to a subset of channels (126-bit mask); lo==0 && hi==0 scans all usable. */
void esb_detect_set_focus(struct esb_detect *d, uint64_t lo, uint64_t hi);
void esb_detect_set_target_lock(struct esb_detect *d, int enable);
void esb_detect_usable_mask(const struct esb_detect *d, uint64_t *lo, uint64_t *hi);
void esb_detect_dc(const struct esb_detect *d, float *i, float *q);
void esb_detect_dc2(const struct esb_detect *d, float *i0, float *q0, float *i1, float *q1);
int esb_detect_take_peak(struct esb_detect *d);
int esb_detect_take_clips(struct esb_detect *d);
int esb_detect_take_hots(struct esb_detect *d);
float esb_detect_floor(const struct esb_detect *d, int ch);
uint64_t esb_detect_images(const struct esb_detect *d);

/* ---- on-demand cascaded half-band DDC (esb_ddc.c) --------------------------------------------- */

struct esb_ddc;

/* Dual-RX path selection mode for esb_ddc_extract_dual() / esb_ddc_extract2_dual(). */
#define ESB_DDC_MRC   0			/* coherent dual-RX MRC combining (paths 0 & 1) */
#define ESB_DDC_PATH0 1			/* single-path extraction of path 0 from dual-RX beats */
#define ESB_DDC_PATH1 2			/* single-path extraction of path 1 from dual-RX beats */
#define ESB_DDC_ORTHO 3			/* dual-RX orthogonal-complement spatial nulling w_perp */

struct esb_ddc *esb_ddc_new(const struct esb_ring_view *v, double fs, double lo_hz);
void esb_ddc_free(struct esb_ddc *d);
/* Extract channel [first, last] into `out` at exact 8.0 Msps.
 * When ring view has dual_rx enabled, extracts both paths and applies coherent MRC combining.
 * Returns number of output samples written (<= max_out). */
int esb_ddc_extract(struct esb_ddc *d, int channel, int64_t first, int64_t last, float dc_i, float dc_q,
		    cf *out, int max_out, int64_t *out_start_sample);
int esb_ddc_extract_dual(struct esb_ddc *d, int channel, int64_t first, int64_t last,
			 int rx_mode, float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			 cf *out, int max_out, int64_t *out_start_sample);
/* Extract two overlapping channels at 160 Msps in a single shared pass over the capture ring.
 * Falls back to two sequential extractions when capture rate != 160 Msps. */
void esb_ddc_extract2(struct esb_ddc *d,
		      int ch0, int64_t first0, int64_t last0, cf *out0, int max_out0,
		      int64_t *out_start0, int *n_out0,
		      int ch1, int64_t first1, int64_t last1, cf *out1, int max_out1,
		      int64_t *out_start1, int *n_out1,
		      float dc_i, float dc_q);
void esb_ddc_extract2_dual(struct esb_ddc *d,
			   int ch0, int64_t first0, int64_t last0, int mode0, cf *out0, int max_out0,
			   int64_t *out_start0, int *n_out0,
			   int ch1, int64_t first1, int64_t last1, int mode1, cf *out1, int max_out1,
			   int64_t *out_start1, int *n_out1,
			   float dc0_i, float dc0_q, float dc1_i, float dc1_q);
int esb_ddc_lapped(const struct esb_ddc *d);
int64_t esb_ddc_converted(const struct esb_ddc *d);

/* ---- GFSK demodulator (esb_demod.c) ----------------------------------------------------------- */

/* Demodulate `nsamp` complex baseband samples at `sps` samples/symbol into hard bits.
 * Estimates CFO strictly over the active burst envelope (ignoring leading/trailing noise),
 * returning mean frequency in rad/sample via `mean_freq` and active-burst mean power via `mean_pwr`.
 * For multi-rate scanning of one burst, call `esb_demod_prep` once and `esb_demod_slice` per rate. */
#define ESB_DEMOD_SEGS_MAX 16

struct esb_demod_seg {
	int first, last;
	double mean_freq;
	float mean_pwr;
	float p_thr;
};

int esb_demod_prep(const cf *iq, int nsamp, float *freq_scratch, float *pwr_scratch,
		   double *mean_freq, float *mean_pwr, float *p_thr_out,
		   int *act_first_out, int *act_last_out);
/* CFO-centered symmetric pre-discriminator complex LPF over [lo, hi) for weak 1M (half_taps=2)
 * and 250k (half_taps=4) links, writing aligned freq[]/pwr[] without mutating iq[]. */
void esb_demod_prep_lpf(const cf *iq, int nsamp, int lo, int hi, int act_first, int act_last,
			double mean_freq, int half_taps, float *freq_out, float *pwr_out,
			double *mean_freq_out, float *p_thr_out);
int esb_demod_segments(const float *freq, const float *pwr, int nf, float noise_floor,
		       struct esb_demod_seg *segs, int max_segs);
int esb_demod_slice(const float *freq, const float *pwr, int nf, int act_first, int act_last,
		    int sps, double mean_freq, float p_thr, uint8_t *bits, int max_bits, int *start_sample_out);
int esb_demod_slice_soft(const float *freq, const float *pwr, int nf, int act_first, int act_last,
			 int sps, double mean_freq, float p_thr, uint8_t *bits, float *soft,
			 int max_bits, int *start_sample_out);
int esb_demod_into(const cf *iq, int nsamp, int sps, float *freq_scratch, float *pwr_scratch,
		   uint8_t *bits, int max_bits, double *mean_freq, float *mean_pwr);

/* ---- thread-safe per-device tracker (esb_track.c) --------------------------------------------- */

#define ESB_TRACK_MAX 2048

struct esb_track_cfg {
	int confirm_crc16;		/* hits before enhanced CRC-16 device confirmed (default 2) */
	int confirm_other;		/* hits before CRC-8 / legacy / XN297 confirmed (default 3) */
	double expire_ms;		/* forget silent devices after this ms (default 30000) */
	int keep_payload;		/* retain last payload (default 1) */
};

struct esb_rx_meta {
	uint64_t t_ns;
	int channel;
	int rate_bps;
	float rssi_dbfs;
	float noise_dbfs;
	float rssi_dbm;
	float noise_dbm;
	int have_dbm;
	float cfo_hz;
	int has_fix;
	struct gps_fix fix;
	int has_aoa;
	float aoa_raw_phase_rad;
	float aoa_phase_deg;
	float aoa_bearing_deg;
	float aoa_mirror_deg;
	float aoa_coherence;
	int aoa_mirror_ambiguous;
};

struct esb_hid_info {
	int detected;			/* 1 if packet matches known wireless HID signature */
	int unencrypted;		/* 1 if unencrypted HID report (plain keystroke / mouse) */
	int mousejack_exposure;		/* 1 if passive MouseJack exposure indicator (receive-only) */
	const char *vendor;		/* "Logitech-Unifying", "Microsoft-HID", "nRF24-HID", or "" */
};

void esb_classify_hid(const struct esb_packet *p, int rate_bps, struct esb_hid_info *out);

struct esb_tracker;

void esb_track_cfg_default(struct esb_track_cfg *cfg);
struct esb_tracker *esb_track_new(const struct esb_track_cfg *cfg);
void esb_track_free(struct esb_tracker *t);
void esb_track_set_keep_payload(struct esb_tracker *t, int keep);
void esb_track_clear(struct esb_tracker *t);
/* Fold in one validated packet. Returns 1 if device just became confirmed, 2 if already confirmed, 0 if unconfirmed. */
int esb_track_add(struct esb_tracker *t, const struct esb_packet *p, const struct esb_rx_meta *m);
/* Fold in a pre-decoded wideband GFSK RC packet (FlySky AFHDS 2A / FrSky D8 / FrSky D16),
 * optionally returning the merged per-device RC state snapshot in `rc_out`. */
int esb_track_add_rc(struct esb_tracker *t, const struct esb_packet *p, const struct esb_rx_meta *m,
		     const struct esb_rc_frame *rcf, struct esb_rc_frame *rc_out);
int esb_track_prefers_legacy(struct esb_tracker *t, const uint8_t *addr, int addr_len, int rate_bps);
int esb_track_snapshot_known(struct esb_tracker *t, int rate_bps, struct esb_known_addr *out, int max_out);
/* Union observed channel masks of all confirmed devices matching `prefix[0..prefix_len-1]`. */
int esb_track_focus_mask(struct esb_tracker *t, const uint8_t *prefix, int prefix_len,
			 uint64_t *lo_out, uint64_t *hi_out);
void esb_track_expire(struct esb_tracker *t, uint64_t now_ns);
void esb_track_counts(struct esb_tracker *t, int *total_devs, int *confirmed_devs);
void esb_track_hid_counts(struct esb_tracker *t, int *hid_devs, int *unenc_devs, int *mousejack_devs);
void esb_track_rc_counts(struct esb_tracker *t, int *rc_devs);
int esb_track_rc_json(struct esb_tracker *t, char *buf, size_t cap, uint64_t now_ns);
int esb_track_rc_json_aoa(struct esb_tracker *t, const struct aoa_cal *cal, char *buf, size_t cap, uint64_t now_ns);
int esb_track_json(struct esb_tracker *t, char *buf, size_t cap, uint64_t now_ns);
int esb_track_json_aoa(struct esb_tracker *t, const struct aoa_cal *cal, char *buf, size_t cap, uint64_t now_ns);
int esb_track_get_raw_phase(struct esb_tracker *t, const char *addr_hex,
			    float *raw_phase_rad, float *coherence, int *channel);
/* Format a single validated packet/device SSE event JSON into buf; returns length written. */
int esb_packet_json(const struct esb_packet *p, const struct esb_rx_meta *m, int confirmed,
		    int include_payload, char *buf, size_t cap);
int esb_packet_json_rc(const struct esb_packet *p, const struct esb_rx_meta *m,
		       const struct esb_rc_frame *rcf, int confirmed,
		       int include_payload, char *buf, size_t cap);

/* ---- classic PCAP DLT_USER0 writer (esb_capture.c) -------------------------------------------- */

#define ESB_DLT_USER0 147
#define ESB_PCAP_MAGIC 0xa1b2c3d4u
#define ESB_PCAP_VERSION 1
#define ESB_PCAP_HDR_LEN 18
#define ESB_CAP_PREAMBLE_LEN 24
#define ESB_CAP_RECORD_MAX (16 + ESB_PCAP_HDR_LEN + ESB_PAYLOAD_MAX)

enum esb_rate_code { ESB_RATE_250K = 0, ESB_RATE_1M = 1, ESB_RATE_2M = 2 };

size_t esb_cap_preamble(uint8_t *out);
size_t esb_cap_record(uint8_t *out, const struct esb_packet *p, const struct esb_rx_meta *m, int include_payload);

/* ---- pipeline (esb_pipe.c) -------------------------------------------------------------------- */

struct esb_pipe_cfg {
	double fs, lo_hz;
	int workers;
	int pump_cpu;			/* >= 0: exclude this core from detector/workers so pump thread never stalls them */
	int dual_rx;			/* 1 = coherent 2-path MRC (default live); 0 = single-path */
	int follow;			/* 1 = lock to active/hopping ESB channels + periodic/chase discovery */
	unsigned int rate_mask;		/* ESB_RATE_MASK_* */
	struct esb_scan_cfg scan;
	struct esb_track_cfg track;
	int include_payload;		/* emit payloads in PCAP, SSE, and tracker JSON (default 1; --no-payloads to strip) */
	int try_rc_gfsk;		/* enable wideband GFSK RC demodulators (AFHDS 2A, FrSky, HoTT, S/T-FHSS, Jeti EX) */
	int try_rc_dsss;		/* enable CYRF6936 1 Mchip/s DSSS demodulator (Spektrum DSM2/DSMX) */
	const char *events_sock_path;	/* optional non-blocking SigWatch Unix event socket (default /tmp/w1700k-events.sock) */
	int have_cal;
	float cal_db;
	int have_noise;
	float noise_dbm;
	float open_db, strong_db;
	double max_burst_us;
	double drop_s;
	int verbose;
	uint8_t chan_mask[16];
	const char *aoa_cal_path;	/* optional override for AoA calibration JSON path */
};

struct esb_pipe_stats {
	uint64_t slices, slices_lost;
	uint64_t bursts, bursts_dropped, bursts_lapped, images;
	uint64_t packets, packets_confirmed, duplicates, rc_gfsk_packets, rc_dsss_packets;
	uint64_t converted, located, clock_sets;
	int devices_total, devices_confirmed, queued;
	int hid_devices, hid_unencrypted, mousejack_exposed;
	int rc_devices;
	int tracking, tracked_channels;
	uint64_t ddc_fast, ddc_mrc, ddc_batched, ddc_ortho, chase_repaired;
	float floor_dbfs[ESB_NCHAN];
	uint64_t ch_bursts[ESB_NCHAN];
	uint64_t ch_dropped[ESB_NCHAN];
	uint64_t ch_packets[ESB_NCHAN];
};

struct esb_pipe;
typedef void (*esb_pcap_fn)(void *ctx, const uint8_t *rec, size_t len);
typedef void (*esb_event_fn)(void *ctx, const char *json, size_t len);

struct esb_pipe *esb_pipe_new(const struct esb_pipe_cfg *cfg, const struct esb_ring_view *view,
			      esb_pcap_fn on_pcap, esb_event_fn on_event, void *ctx);
void esb_pipe_free(struct esb_pipe *p);
int esb_pipe_start(struct esb_pipe *p, uint64_t from_seq, uint64_t epoch_ns);
void esb_pipe_stop(struct esb_pipe *p);
void esb_pipe_drain(struct esb_pipe *p, uint64_t upto_seq);
void esb_pipe_stats(struct esb_pipe *p, struct esb_pipe_stats *out);
int esb_pipe_take_peak(struct esb_pipe *p);
int esb_pipe_take_clips(struct esb_pipe *p);
int esb_pipe_take_hots(struct esb_pipe *p);
int esb_pipe_fix(struct esb_pipe *p, int64_t at, const struct gps_fix *fix);
int64_t esb_pipe_newest(struct esb_pipe *p);
void esb_pipe_gain(struct esb_pipe *p, int64_t at, float less_db);
uint64_t esb_pipe_time_ns(struct esb_pipe *p, int64_t sample);
int esb_pipe_devices_json(struct esb_pipe *p, char *dst, size_t cap);
int esb_pipe_rc_json(struct esb_pipe *p, char *dst, size_t cap);
void esb_pipe_clear_devices(struct esb_pipe *p);
void esb_pipe_set_flags(struct esb_pipe *p, int include_payload, int try_xn297, int try_legacy, int crc8);
void esb_pipe_set_rc_gfsk(struct esb_pipe *p, int enable);
void esb_pipe_set_rc_dsss(struct esb_pipe *p, int enable);
struct esb_focus_info {
	int active;
	char addr[12];
	uint64_t ch_lo, ch_hi;
	int n_channels;
};

void esb_pipe_set_target_focus(struct esb_pipe *p, const char *addr_hex,
			       uint64_t extra_lo, uint64_t extra_hi);
void esb_pipe_get_target_focus(struct esb_pipe *p, struct esb_focus_info *out);
void esb_pipe_set_emit_events(struct esb_pipe *p, int enable);
void esb_pipe_set_aoa_cal(struct esb_pipe *p, const struct aoa_cal *cal);
int esb_pipe_get_aoa_target_phase(struct esb_pipe *p, const char *addr_hex,
				  float *raw_phase_rad, float *coherence, double *freq_hz);
int esb_pipe_get_aoa_last(struct esb_pipe *p, struct aoa_estimate *out);

/* ---- HTTP/1.1 + SSE server (esb_http.c) ------------------------------------------------------- */

struct esb_http_stats {
	int listening;
	int sse_clients;
	uint64_t requests;
	uint64_t sse_accepted, sse_dropped, bytes_sent;
};

typedef int (*esb_json_fn)(void *ctx, char *buf, size_t cap);
typedef int (*esb_control_fn)(void *ctx, const char *method, const char *body, char *resp, size_t resp_cap);

struct esb_http;

struct esb_http *esb_http_new(const char *address, int port, size_t ring_bytes,
			      esb_json_fn on_status, esb_json_fn on_devices,
			      esb_control_fn on_control, void *ctx);
void esb_http_set_aoa_cb(struct esb_http *h, esb_control_fn on_aoa);
void esb_http_set_rc_cb(struct esb_http *h, esb_json_fn on_rc);
int esb_http_start(struct esb_http *h);
void esb_http_stop(struct esb_http *h, int flush_ms);
void esb_http_emit(struct esb_http *h, const char *json, size_t len);
int esb_http_has_clients(const struct esb_http *h);
void esb_http_stats(struct esb_http *h, struct esb_http_stats *out);
int esb_http_port(struct esb_http *h);

/* Embedded SPA (generated by esb/build.py from esb/web/index.html). */
extern const unsigned char esb_web_index_html[];
extern const size_t esb_web_index_html_len;

#endif
