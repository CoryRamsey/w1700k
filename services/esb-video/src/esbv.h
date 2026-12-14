/* SPDX-License-Identifier: MIT */
/*
 * w1700k-esb-videod — Native C11 ESB 2.4 GHz Video Transmitter Monitor.
 *
 * Consumes a streaming DLT_USER0 (147) ESB PCAP feed (unix:///tmp/esb.sock,
 * TCP host:port, or local PCAP file), groups multi-pipe /38 transmitters,
 * classifies video transmitters, reconstructs 4:2:0 Baseline JPEG streams
 * via dual-anchor MCU slice stitching, and serves REST/SSE/MJPEG + embedded SPA.
 */
#ifndef ESBV_H
#define ESBV_H

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

/* ---- PCAP & ESB protocol constants ---- */

#define ESBV_PCAP_MAGIC_MICRO_LE 0xa1b2c3d4u
#define ESBV_PCAP_MAGIC_MICRO_BE 0xd4c3b2a1u
#define ESBV_PCAP_MAGIC_NANO_LE  0xa1b23c4du
#define ESBV_PCAP_MAGIC_NANO_BE  0x4d3cb2a1u
#define ESBV_LINKTYPE_USER0      147u

#define ESBV_HDR_SIZE            18u
#define ESBV_MAX_PACKET_BYTES    65536u
#define ESBV_ADDR_MAX            5u
#define ESBV_MAX_PAYLOAD         256u

#define ESBV_FLAG_CRC16          0x01u
#define ESBV_FLAG_ESB            0x02u
#define ESBV_FLAG_XN297          0x04u
#define ESBV_FLAG_NO_ACK         0x08u
#define ESBV_FLAG_HAVE_DBM       0x10u
#define ESBV_FLAG_VIDEO257       0x20u

#define ESBV_RATE_250K           0u
#define ESBV_RATE_1M             1u
#define ESBV_RATE_2M             2u

/* ---- Dynamic string/byte buffer ---- */

struct esbv_sbuf {
	char *data;
	size_t len;
	size_t cap;
	int oom;
};

void esbv_sbuf_init(struct esbv_sbuf *b, size_t initial_cap);
void esbv_sbuf_free(struct esbv_sbuf *b);
void esbv_sbuf_reset(struct esbv_sbuf *b);
int esbv_sbuf_reserve(struct esbv_sbuf *b, size_t extra);
void esbv_sbuf_append(struct esbv_sbuf *b, const void *src, size_t n);
void esbv_sbuf_puts(struct esbv_sbuf *b, const char *s);
void esbv_sbuf_putc(struct esbv_sbuf *b, char c);
void esbv_sbuf_printf(struct esbv_sbuf *b, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
void esbv_sbuf_json_str(struct esbv_sbuf *b, const char *s);
void esbv_sbuf_json_hex(struct esbv_sbuf *b, const uint8_t *data, size_t len);
void esbv_format_iso8601_ms(int64_t ms, char *out, size_t cap);
int64_t esbv_now_utc_ms(void);
uint64_t esbv_mono_ms(void);

/* ---- PCAP parser (esbv_pcap.c) ---- */

struct esbv_pcap_global_hdr {
	uint32_t magic;
	uint16_t version_major;
	uint16_t version_minor;
	int32_t thiszone;
	uint32_t sigfigs;
	uint32_t snaplen;
	uint32_t linktype;
	int nanosec;
	int big_endian;
};

enum esbv_pkt_kind {
	ESBV_KIND_RAW = 0,
	ESBV_KIND_ACK = 1,
	ESBV_KIND_EMPTY = 2,
	ESBV_KIND_VIDEO_START = 3,
	ESBV_KIND_AUDIO_BURST = 4,
	ESBV_KIND_VIDEO_EOI = 5,
	ESBV_KIND_VIDEO_RST = 6,
	ESBV_KIND_VIDEO_BURST = 7,
	ESBV_KIND_FHSS_SYNC = 8,
	ESBV_KIND_FHSS_PAD = 9,
	ESBV_KIND_FHSS_DATA = 10,
	ESBV_KIND_HID_KEEPALIVE = 11,
	ESBV_KIND_HID_MOUSE = 12,
	ESBV_KIND_HID_REPORT = 13,
	ESBV_KIND_HID_OTHER = 14,
};

struct esbv_decoded_frame {
	uint8_t kind_id;
	char kind[24];
	char summary[96];
	int sub_idx;
	char dir_type[16];
	int has_seq;
	uint8_t seq;
	int has_ack;
	uint8_t ack;
};

struct esbv_packet {
	uint64_t id;
	uint32_t ts_sec;
	uint32_t ts_usec;
	double timestamp;
	int64_t received_at_ms;
	uint8_t version;
	uint8_t channel;
	int freq_mhz;
	uint8_t addr_len;
	uint8_t flags;
	int crc_ok;
	int is_esb;
	int no_ack;
	int rate_2mbps;
	const char *mode;
	uint8_t pid;
	int8_t rssi;
	int8_t noise;
	int snr;
	uint8_t crc_len;
	uint16_t crc;
	uint16_t payload_len;
	uint16_t stored_payload_len;
	uint8_t addr_bytes[6];
	char address[20];
	uint8_t payload[ESBV_MAX_PAYLOAD];
	char device_id[24];
	struct esbv_decoded_frame decoded;
};

int esbv_pcap_parse_global_hdr(const uint8_t hdr[24], struct esbv_pcap_global_hdr *out);
void esbv_pcap_parse_rec_hdr(const struct esbv_pcap_global_hdr *gh, const uint8_t hdr[16],
			     uint32_t *ts_sec, uint32_t *ts_sub, uint32_t *incl_len);
const char *esbv_mode_name(uint8_t flags);
void esbv_format_addr(const uint8_t *addr, size_t n, char *out, size_t cap);
void esbv_decode_payload(struct esbv_packet *p);
int esbv_parse_esb_frame(const uint8_t *raw, size_t raw_len, struct esbv_packet *out);
void esbv_packet_to_json(struct esbv_sbuf *b, const struct esbv_packet *p);

/* ---- Classifier & Device Tracker (esbv_classifier.c) ---- */

enum esbv_category {
	ESBV_CAT_NOISE = 0,
	ESBV_CAT_OTHER = 1,
	ESBV_CAT_HID = 2,
	ESBV_CAT_VIDEO_TX = 3,
};

struct esbv_classifier_cfg {
	int min_packets;
	int min_payload_len;
	int min_confidence;
};

struct esbv_peer_cluster {
	char label[32];
	uint64_t packet_count;
	double avg_rssi;
	int8_t min_rssi;
	int8_t max_rssi;
	char dir_types[16][16];
	int dir_type_count;
};

struct esbv_device_summary {
	char id[24];
	char display_addr[24];
	char addresses[4][20];
	int addr_count;
	uint8_t addr_len;
	int category;
	int confidence;
	int is_video_tx;
	char reasons[8][96];
	int reason_count;
	char active_mode[32];
	uint64_t total_packets;
	uint64_t total_bytes;
	double packets_per_sec;
	double bytes_per_sec;
	double peak_pps;
	double avg_payload_len;
	uint16_t max_payload_len;
	double large_payload_pct;
	double no_ack_or_sb_pct;
	int channels[256];
	uint64_t channel_counts[256];
	int channel_count;
	uint8_t current_channel;
	int current_freq_mhz;
	int8_t min_rssi;
	double avg_rssi;
	int8_t max_rssi;
	double avg_noise;
	double avg_snr;
	uint64_t mode_counts[4];
	struct esbv_peer_cluster peers[2];
	int peer_count;
	int64_t first_seen_ms;
	int64_t last_seen_ms;
};

struct esbv_throughput_point {
	int64_t ts;
	double matched_pps;
	double matched_kbps;
	double filtered_pps;
};

struct esbv_stats_snapshot {
	uint64_t total_packets;
	uint64_t matched_packets;
	uint64_t filtered_packets;
	uint64_t matched_bytes;
	int video_tx_devices;
	int filtered_hid_devices;
	int filtered_other_devices;
	int filtered_noise_devices;
	uint64_t channel_activity[256];
	struct esbv_throughput_point history[60];
	int history_count;
};

struct esbv_tracker;

struct esbv_classifier_cfg esbv_classifier_default_cfg(void);
void esbv_device_group_key(const uint8_t *addr, size_t n, char *out, size_t cap);
int esbv_is_preamble_shift_ghost(const uint8_t *cand, size_t cand_len, const uint8_t primary[5]);
const char *esbv_category_name(int cat);

struct esbv_tracker *esbv_tracker_new(struct esbv_classifier_cfg cfg);
void esbv_tracker_free(struct esbv_tracker *t);
int esbv_tracker_ingest(struct esbv_tracker *t, struct esbv_packet *pkt);
void esbv_tracker_reset(struct esbv_tracker *t);
/* Lightweight stats-only snapshot with zero heap allocations. */
void esbv_tracker_stats_only(struct esbv_tracker *t, struct esbv_stats_snapshot *out_stats);
/* Returns heap-allocated array of device summaries (*out_count entries); caller must free(). */
struct esbv_device_summary *esbv_tracker_snapshot(struct esbv_tracker *t, int include_all,
						  struct esbv_stats_snapshot *out_stats,
						  int *out_count);
/* Returns heap-allocated array of packets (newest first, up to limit); caller must free(). */
struct esbv_packet *esbv_tracker_device_packets(struct esbv_tracker *t, const char *device_id,
						int limit, int *out_count);
void esbv_stats_to_json(struct esbv_sbuf *b, const struct esbv_stats_snapshot *st);
void esbv_device_summary_to_json(struct esbv_sbuf *b, const struct esbv_device_summary *d);

/* ---- JPEG Bitstream, MCU Counter & Transcoder (esbv_jpeg.c) ---- */

#define ESBV_VIDEO_DEFAULT_WIDTH   480
#define ESBV_VIDEO_DEFAULT_HEIGHT  272
#define ESBV_VIDEO_DEFAULT_DRI     30
#define ESBV_VIDEO_DEFAULT_QUALITY 55

size_t esbv_build_jpeg_header(int w, int h, int dri, int quality, uint8_t *out, size_t cap);
void esbv_count_clean_mcus_420(const uint8_t *data, size_t len, int max_mcus,
			       int *out_mcus, int *out_rem_bits, int *out_invalid);
int esbv_splice_mcus_420(const uint8_t *new_pref, size_t new_len,
			 const uint8_t *prev_row, size_t prev_len,
			 int split_mcu, int total_mcus,
			 uint8_t **out_buf, size_t *out_len);
int esbv_build_black_row_slice(int width, int quality, uint8_t **out_buf, size_t *out_len);
int esbv_transcode_slice_420(const uint8_t *src, size_t src_len,
			     int src_mcus, int src_q,
			     int dst_mcus, int dst_q,
			     uint8_t **out_buf, size_t *out_len);
int esbv_extract_jpeg_scan_data(const uint8_t *jpg, size_t len,
				const uint8_t **out_scan, size_t *out_scan_len);
int esbv_validate_jpeg_scan(const uint8_t *scan, size_t len);
int esbv_quality_for_camera_level(uint8_t level, int fallback);

/* ---- Dual-Anchor Video Stream & Manager (esbv_video.c) ---- */

struct esbv_video_params {
	int width;
	int height;
	int dri;
	int quality;
};

struct esbv_video_stats {
	char device_id[24];
	int has_video;
	uint64_t frames_decoded;
	double fps;
	uint64_t video_packets;
	uint64_t audio_packets;
	uint64_t arq_recovered_pkts;
	double packet_loss_pct;
	int last_frame_bytes;
	int last_slices;
	uint8_t quality_byte;
	char aligned_mode[24];
	int width;
	int height;
	int dri;
	int64_t last_frame_at_ms;
};

struct esbv_rst_seg {
	int unw_pkt;
	int end_pkt;
	int rst_mod;
	int clean;
	int terminated;
	int max_lost_rsts;
	uint8_t *prefix_data;
	size_t prefix_len;
	uint8_t *data;
	size_t data_len;
};

struct esbv_video_stream;
struct esbv_video_mgr;

typedef void (*esbv_frame_notify_cb)(void *ctx, const char *device_id, uint64_t seq);
typedef void (*esbv_audio_cb)(void *ctx, const char *device_id,
			      const int16_t *pcm, size_t n_samples);

int16_t esbv_alaw_to_pcm16(uint8_t a);
struct esbv_video_params esbv_video_default_params(void);
struct esbv_video_params esbv_video_params_normalize(struct esbv_video_params p);
int esbv_seq_delta_254(uint8_t prev, uint8_t cur, int *out_wrapped);
void esbv_assign_rows_dual_anchor(const struct esbv_rst_seg *segs, int n,
				  int has_start, int has_end, int total_rows,
				  int *out_rows);

struct esbv_video_stream *esbv_video_stream_new(const char *device_id,
						struct esbv_video_params params,
						esbv_frame_notify_cb on_frame, void *cb_ctx);
void esbv_video_stream_free(struct esbv_video_stream *d);
void esbv_video_stream_ingest(struct esbv_video_stream *d, const struct esbv_packet *pkt);
void esbv_video_stream_flush(struct esbv_video_stream *d);
void esbv_video_stream_stats(struct esbv_video_stream *d, struct esbv_video_stats *out);
void esbv_video_stream_sub_add(struct esbv_video_stream *d);
void esbv_video_stream_sub_del(struct esbv_video_stream *d);
void esbv_video_stream_audio_sub_add(struct esbv_video_stream *d);
void esbv_video_stream_audio_sub_del(struct esbv_video_stream *d);
void esbv_video_stream_set_audio_cb(struct esbv_video_stream *d, esbv_audio_cb cb, void *ctx);
/* Copies latest JPEG into heap buffer (*out_buf, *out_len); returns 1 on success, 0 if none. */
int esbv_video_stream_latest_frame(struct esbv_video_stream *d,
				   const struct esbv_video_params *custom_params,
				   uint8_t **out_buf, size_t *out_len, uint64_t *out_seq);
uint64_t esbv_video_stream_latest_seq(struct esbv_video_stream *d);

struct esbv_video_mgr *esbv_video_mgr_new(struct esbv_video_params params,
					  esbv_frame_notify_cb on_frame, void *cb_ctx);
void esbv_video_mgr_free(struct esbv_video_mgr *m);
void esbv_video_mgr_ingest(struct esbv_video_mgr *m, const struct esbv_packet *pkt);
void esbv_video_mgr_reset(struct esbv_video_mgr *m);
void esbv_video_mgr_flush_all(struct esbv_video_mgr *m);
int esbv_video_mgr_sub_add(struct esbv_video_mgr *m, const char *device_id);
void esbv_video_mgr_sub_del(struct esbv_video_mgr *m, const char *device_id);
int esbv_video_mgr_audio_sub_add(struct esbv_video_mgr *m, const char *device_id);
void esbv_video_mgr_audio_sub_del(struct esbv_video_mgr *m, const char *device_id);
void esbv_video_mgr_set_audio_cb(struct esbv_video_mgr *m, esbv_audio_cb cb, void *ctx);
int esbv_video_mgr_latest_frame(struct esbv_video_mgr *m, const char *device_id, int create,
				const struct esbv_video_params *custom_params,
				uint8_t **out_buf, size_t *out_len, uint64_t *out_seq);
int esbv_video_mgr_has_stream(struct esbv_video_mgr *m, const char *device_id);
uint64_t esbv_video_mgr_latest_seq(struct esbv_video_mgr *m, const char *device_id);
/* Returns heap-allocated array of video stats (*out_count entries); caller must free(). */
struct esbv_video_stats *esbv_video_mgr_stats(struct esbv_video_mgr *m, int *out_count);
void esbv_video_stats_to_json(struct esbv_sbuf *b, const struct esbv_video_stats *vs);

/* ---- Upstream Source Runner (esbv_source.c) ---- */

struct esbv_source_status {
	char address[256];
	char mode[16]; /* "tcp", "unix", or "pcap_file" */
	int connected;
	char last_error[160];
	int64_t connected_at_ms;
	int reconnects;
	uint32_t link_type;
};

struct esbv_source;
typedef void (*esbv_packet_cb)(void *ctx, struct esbv_packet *pkt);

struct esbv_source *esbv_source_new(const char *source_addr, const char *pcap_file,
				    esbv_packet_cb on_packet, void *cb_ctx);
void esbv_source_free(struct esbv_source *s);
int esbv_source_start(struct esbv_source *s);
void esbv_source_stop(struct esbv_source *s);
void esbv_source_status(struct esbv_source *s, struct esbv_source_status *out);
void esbv_source_status_to_json(struct esbv_sbuf *b, const struct esbv_source_status *st);

/* ---- HTTP / SSE / MJPEG Server (esbv_http.c) ---- */

struct esbv_unit_status {
	char state[16];
	char source[256];
	char source_mode[16];
	int source_connected;
	char error[160];
	int video_tx_devices;
	uint64_t matched_packets;
	uint64_t filtered_packets;
	uint64_t frames_decoded;
	double fps;
};

struct esbv_server;

struct esbv_server *esbv_server_new(struct esbv_tracker *tracker,
				    struct esbv_source *source,
				    const char *listen_addr,
				    const char *web_dir);
void esbv_server_free(struct esbv_server *s);
int esbv_server_bound_port(const struct esbv_server *s);
void esbv_server_handle_packet(struct esbv_server *s, struct esbv_packet *pkt);
void esbv_server_unit_status(struct esbv_server *s, struct esbv_unit_status *out);
void esbv_unit_status_to_json(struct esbv_sbuf *b, const struct esbv_unit_status *us);
int esbv_server_poll(struct esbv_server *s, int timeout_ms);
void esbv_server_wake(struct esbv_server *s);

#endif /* ESBV_H */
