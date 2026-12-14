// SPDX-License-Identifier: MIT
/*
 * Leader-side federated stream merge & deduplication engine (T3-02):
 *   - ESB multi-node boundary-overlap packet merge/dedup (120 ms window, strongest RSSI)
 *     + DLT_USER0 (147) ESB PCAP record formatter for /tmp/esb-mesh.sock relay
 *   - Federated SigWatch / DroneID / ESB / Sniffer track coalescing (500 ms window)
 *     + automatic 3+ node 2D RSSI trilateration
 *   - Multi-node tri-band (2.4 / 5 / 6 GHz) stitched spectrum merge
 */
#ifndef W1700K_MESH_FEDERATE_H
#define W1700K_MESH_FEDERATE_H

#include "mesh.h"
#include "trilat.h"

#define MESH_ESB_DEDUP_WINDOW_MS 400u
#define MESH_ESB_RING_MAX        4096
#define MESH_ESB_HASH_BUCKETS    8192
#define MESH_ESB_TRACKS_MAX      48
#define MESH_ESB_ADDR_HEX_MAX    16
#define MESH_ESB_PAYLOAD_MAX     32

#define MESH_TRACK_COALESCE_MS   500u
#define MESH_TRACK_TRILAT_AGE_MS 10000u
#define MESH_FED_TRACKS_MAX      64
#define MESH_FED_NODE_OBS_MAX    (MESH_MAX_PEERS + 1)

#define MESH_SPEC_SLICES_MAX     24
#define MESH_SPEC_BINS_MAX       128
#define MESH_SPEC_STITCH_BINS    64

struct mesh_esb_pkt {
	char node_id[MESH_NODE_ID_MAX];
	char addr_hex[MESH_ESB_ADDR_HEX_MAX];
	uint8_t channel;
	uint8_t pid;
	uint16_t crc;
	int8_t rssi_dbm;
	uint8_t flags;		/* 0 -> default ESBV_FLAG_CRC16|ESBV_FLAG_ESB|ESBV_FLAG_HAVE_DBM */
	uint8_t rate_code;	/* 0=250k, 1=1M, 2=2M (default 2) */
	uint8_t payload_len;
	uint8_t payload[MESH_ESB_PAYLOAD_MAX];
	uint32_t payload_hash;
	uint64_t ts_ms;
	uint64_t rf_ts_us;	/* exact RF capture epoch microseconds (0 = wall-clock fallback) */
};

struct mesh_esb_node_counter {
	char node_id[MESH_NODE_ID_MAX];
	uint64_t pkts;
	int rf_off_valid;
	int rf_off_locked;
	int64_t rf_off_us;
	int64_t rf_outlier_cand_us;
	int rf_outlier_cnt;
};

struct mesh_esb_node_stat {
	char node_id[MESH_NODE_ID_MAX];
	int8_t rssi_dbm;
	uint32_t pkts;
	uint64_t last_seen_ms;
};

struct mesh_esb_track {
	int in_use;
	char addr_hex[MESH_ESB_ADDR_HEX_MAX];
	uint32_t unique_pkts;
	uint32_t dedup_pkts;
	int8_t best_rssi_dbm;
	char best_node_id[MESH_NODE_ID_MAX];
	uint8_t last_channel;
	uint8_t min_channel;
	uint8_t max_channel;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	int node_count;
	struct mesh_esb_node_stat nodes[MESH_FED_NODE_OBS_MAX];
};

struct mesh_track_obs {
	char category[16];	/* "sigwatch", "droneid", "esb", "sniffer", "elrs", "fpv" */
	char key[48];		/* mac / uas_id / tx_id / addr_hex */
	char label[48];		/* alert type / SSID / model */
	char node_id[MESH_NODE_ID_MAX];
	int freq_mhz;
	float rssi_dbm;
	float snr_db;
	int has_node_pos;
	double node_lat;
	double node_lon;
	float ref_rssi_1m;
	float path_loss_n;
	uint64_t ts_ms;
};

struct mesh_fed_node_obs {
	char node_id[MESH_NODE_ID_MAX];
	float rssi_dbm;
	float snr_db;
	int has_pos;
	double lat;
	double lon;
	float ref_rssi_1m;
	float path_loss_n;
	uint64_t ts_ms;
};

struct mesh_fed_track {
	int in_use;
	char category[16];
	char key[48];
	char label[48];
	int freq_mhz;
	uint32_t total_obs;
	uint32_t dedup_coalesced;
	float best_rssi_dbm;
	char best_node_id[MESH_NODE_ID_MAX];
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	int node_count;
	struct mesh_fed_node_obs nodes[MESH_FED_NODE_OBS_MAX];
	struct mesh_trilat_fix fix;
};

struct mesh_spec_slice {
	int in_use;
	char node_id[MESH_NODE_ID_MAX];
	int band;		/* 0 = 2.4G, 1 = 5G, 2 = 6G */
	int freq_start_mhz;
	int freq_end_mhz;
	int bin_count;
	int8_t bins_dbm[MESH_SPEC_BINS_MAX];
	uint64_t ts_ms;
};

struct mesh_federate {
	/* ESB merge & dedup */
	uint64_t esb_total_rx;
	uint64_t esb_local_rx;
	uint64_t esb_peer_rx;
	uint64_t esb_unique_pkts;
	uint64_t esb_dedup_dropped;
	uint64_t esb_relayed_out;
	int esb_node_counter_n;
	struct mesh_esb_node_counter esb_node_counters[MESH_FED_NODE_OBS_MAX];
	uint64_t esb_local_rf_ref_us;
	uint64_t esb_local_mono_ref_ms;
	struct mesh_esb_pkt esb_ring[MESH_ESB_RING_MAX];
	uint64_t esb_ring_raw_rf_us[MESH_ESB_RING_MAX];
	uint32_t esb_ring_node_mask[MESH_ESB_RING_MAX];
	uint8_t esb_ring_is_local[MESH_ESB_RING_MAX];
	int8_t esb_ring_node_idx[MESH_ESB_RING_MAX];
	uint16_t esb_ring_bucket[MESH_ESB_RING_MAX];
	int16_t esb_hash_head[MESH_ESB_HASH_BUCKETS];
	int16_t esb_hash_next[MESH_ESB_RING_MAX];
	int16_t esb_hash_prev[MESH_ESB_RING_MAX];
	int esb_hash_inited;
	int esb_ring_head;
	int esb_ring_count;
	struct mesh_esb_track esb_tracks[MESH_ESB_TRACKS_MAX];

	/* Federated intelligence tracks */
	uint64_t track_total_rx;
	uint64_t track_dedup_coalesced;
	struct mesh_fed_track tracks[MESH_FED_TRACKS_MAX];

	/* Stitched spectrum slices */
	uint64_t spec_updates;
	struct mesh_spec_slice spec_slices[MESH_SPEC_SLICES_MAX];
};

void mesh_fed_init(struct mesh_federate *f);

/* Ingest an ESB packet.
 * Returns: 1 if unique (new packet), 0 if deduplicated within 120 ms, -1 if invalid.
 * If best_out != NULL and rc >= 0, copies the winning packet record into *best_out. */
int mesh_fed_ingest_esb(struct mesh_federate *f, const struct mesh_esb_pkt *pkt,
			struct mesh_esb_pkt *best_out);
int mesh_fed_ingest_esb_ex(struct mesh_federate *f, const struct mesh_esb_pkt *pkt,
			   int is_local, struct mesh_esb_pkt *best_out);

/* Build standard 24-byte DLT_USER0 (147) PCAP global header for /tmp/esb-mesh.sock clients. */
void mesh_fed_esb_pcap_global_hdr(uint8_t out[24]);

/* Encode a deduplicated ESB packet as a 16-byte PCAP record + 18-byte DLT_USER0 ESB header + payload.
 * Returns encoded byte length (>0) or -1 on error. */
int mesh_fed_esb_pcap_record(const struct mesh_esb_pkt *pkt, uint8_t *out, size_t cap);

/* Ingest a federated track observation (SigWatch / DroneID / ESB / Sniffer / ELRS / FPV).
 * Uses c (optional) to fall back to node's known GPS position if !obs->has_node_pos.
 * Returns track slot index >= 0 on success, -1 on invalid input. */
int mesh_fed_ingest_track(struct mesh_federate *f, const struct mesh_cluster *c,
			  const struct mesh_track_obs *obs);

/* Ingest a compact spectrum band slice (band 0/1/2) from a node. Returns 0 on success, -1 on error. */
int mesh_fed_ingest_spectrum(struct mesh_federate *f, const struct mesh_spec_slice *slice);

/* JSON serializers */
int mesh_fed_format_esb_json(const struct mesh_federate *f, const char *relay_sock,
			     int relay_clients, char *buf, size_t cap);
int mesh_fed_format_tracks_json(const struct mesh_federate *f, char *buf, size_t cap);
int mesh_fed_format_single_track_json(const struct mesh_fed_track *t, char *buf, size_t cap);
int mesh_fed_format_spectrum_json(const struct mesh_federate *f, char *buf, size_t cap);

#endif /* W1700K_MESH_FEDERATE_H */
