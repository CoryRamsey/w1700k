// SPDX-License-Identifier: MIT
/*
 * Leader-side federated stream merge & deduplication engine (T3-02).
 */
#include "federate.h"

#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct fsb {
	char *buf;
	size_t cap;
	size_t len;
	int trunc;
};

static void fsb_init(struct fsb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->trunc = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void fsb_puts(struct fsb *s, const char *str)
{
	if (!str || s->cap == 0)
		return;
	while (*str) {
		if (s->len + 1 >= s->cap) {
			s->trunc = 1;
			break;
		}
		s->buf[s->len++] = *str++;
	}
	s->buf[s->len] = '\0';
}

static void fsb_printf(struct fsb *s, const char *fmt, ...)
{
	if (s->cap == 0 || s->len + 1 >= s->cap) {
		s->trunc = 1;
		return;
	}
	va_list ap;

	va_start(ap, fmt);
	int r = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (r < 0 || (size_t)r >= s->cap - s->len) {
		s->len = s->cap - 1;
		s->buf[s->len] = '\0';
		s->trunc = 1;
	} else {
		s->len += (size_t)r;
	}
}

static void fsb_json_str(struct fsb *s, const char *str)
{
	fsb_puts(s, "\"");
	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			fsb_printf(s, "\\%c", (char)*p);
		else if (*p == '\n')
			fsb_puts(s, "\\n");
		else if (*p == '\r')
			fsb_puts(s, "\\r");
		else if (*p == '\t')
			fsb_puts(s, "\\t");
		else if (*p < 0x20u || *p == 0x7fu)
			fsb_printf(s, "\\u%04x", (unsigned)*p);
		else if (s->len + 1 < s->cap) {
			s->buf[s->len++] = (char)*p;
			s->buf[s->len] = '\0';
		} else {
			s->trunc = 1;
		}
	}
	fsb_puts(s, "\"");
}

static void put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)(v >> 24);
}

static int normalize_hex_addr(const char *in, char *out, size_t cap)
{
	if (!in || !out || cap < 5)
		return -1;
	size_t n = 0;

	for (const char *p = in; *p; p++) {
		if (*p == ':' || *p == '-' || *p == ' ')
			continue;
		if (!isxdigit((unsigned char)*p))
			return -1;
		if (n + 1 >= cap || n >= 10)
			return -1;
		out[n++] = (char)toupper((unsigned char)*p);
	}
	if (n < 4 || (n % 2) != 0)
		return -1;
	out[n] = '\0';
	return 0;
}

static uint64_t abs_diff_u64(uint64_t a, uint64_t b)
{
	return (a >= b) ? (a - b) : (b - a);
}

static void esb_hash_init(struct mesh_federate *f)
{
	for (int i = 0; i < MESH_ESB_HASH_BUCKETS; i++)
		f->esb_hash_head[i] = -1;
	for (int i = 0; i < MESH_ESB_RING_MAX; i++) {
		f->esb_hash_next[i] = -1;
		f->esb_hash_prev[i] = -1;
		f->esb_ring_node_idx[i] = -1;
	}
	f->esb_hash_inited = 1;
}

static uint16_t esb_hash_bucket(uint8_t ch, uint8_t pid, uint16_t crc)
{
	uint32_t h = ((uint32_t)crc * 2654435761u) ^ ((uint32_t)ch << 7) ^ ((uint32_t)pid << 14);

	return (uint16_t)(h & (MESH_ESB_HASH_BUCKETS - 1u));
}

static void esb_hash_unlink(struct mesh_federate *f, int idx)
{
	uint16_t b = f->esb_ring_bucket[idx];
	int16_t prev = f->esb_hash_prev[idx];
	int16_t next = f->esb_hash_next[idx];

	if (prev >= 0)
		f->esb_hash_next[prev] = next;
	else if (f->esb_hash_head[b] == idx)
		f->esb_hash_head[b] = next;
	if (next >= 0)
		f->esb_hash_prev[next] = prev;
	f->esb_hash_prev[idx] = -1;
	f->esb_hash_next[idx] = -1;
}

static void esb_hash_link(struct mesh_federate *f, int idx, uint16_t b)
{
	int16_t old_head = f->esb_hash_head[b];

	f->esb_ring_bucket[idx] = b;
	f->esb_hash_prev[idx] = -1;
	f->esb_hash_next[idx] = old_head;
	if (old_head >= 0)
		f->esb_hash_prev[old_head] = (int16_t)idx;
	f->esb_hash_head[b] = (int16_t)idx;
}

#define MESH_RF_TS_MAX_SAFE ((uint64_t)INT64_MAX / 2ull)

static uint64_t apply_rf_offset(uint64_t raw_us, int64_t off_us)
{
	if (raw_us == 0)
		return 0;
	if (off_us >= 0) {
		uint64_t add = (uint64_t)off_us;

		return (raw_us > UINT64_MAX - add) ? UINT64_MAX : (raw_us + add);
	}
	uint64_t neg = (uint64_t)(-(off_us + 1ll)) + 1ull;

	return (raw_us > neg) ? (raw_us - neg) : 1ull;
}

static int signed_diff_u64_checked(uint64_t a, uint64_t b, int64_t *out)
{
	if (!out)
		return -1;
	if (a >= b) {
		uint64_t d = a - b;

		if (d > (uint64_t)INT64_MAX)
			return -1;
		*out = (int64_t)d;
		return 0;
	}
	uint64_t d = b - a;

	if (d > (uint64_t)INT64_MAX)
		return -1;
	*out = -(int64_t)d;
	return 0;
}

void mesh_fed_init(struct mesh_federate *f)
{
	if (!f)
		return;
	memset(f, 0, sizeof(*f));
	esb_hash_init(f);
}

static struct mesh_esb_track *find_or_alloc_esb_track(struct mesh_federate *f,
						      const char *addr_hex,
						      uint64_t ts_ms)
{
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_ms = UINT64_MAX;

	for (int i = 0; i < MESH_ESB_TRACKS_MAX; i++) {
		if (f->esb_tracks[i].in_use) {
			if (strcmp(f->esb_tracks[i].addr_hex, addr_hex) == 0)
				return &f->esb_tracks[i];
			if (f->esb_tracks[i].last_seen_ms < oldest_ms) {
				oldest_ms = f->esb_tracks[i].last_seen_ms;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}

	int slot = (free_idx >= 0) ? free_idx : oldest_idx;
	struct mesh_esb_track *tr = &f->esb_tracks[slot];

	memset(tr, 0, sizeof(*tr));
	tr->in_use = 1;
	snprintf(tr->addr_hex, sizeof(tr->addr_hex), "%s", addr_hex);
	tr->best_rssi_dbm = -128;
	tr->min_channel = 125;
	tr->max_channel = 0;
	tr->first_seen_ms = ts_ms;
	tr->last_seen_ms = ts_ms;
	return tr;
}

static void update_esb_track_node(struct mesh_esb_track *tr, const char *node_id,
				  int8_t rssi_dbm, uint64_t ts_ms)
{
	for (int i = 0; i < tr->node_count; i++) {
		if (strcmp(tr->nodes[i].node_id, node_id) == 0) {
			tr->nodes[i].rssi_dbm = rssi_dbm;
			tr->nodes[i].pkts++;
			tr->nodes[i].last_seen_ms = ts_ms;
			return;
		}
	}
	if (tr->node_count < MESH_FED_NODE_OBS_MAX) {
		struct mesh_esb_node_stat *ns = &tr->nodes[tr->node_count++];

		memset(ns, 0, sizeof(*ns));
		snprintf(ns->node_id, sizeof(ns->node_id), "%s", node_id);
		ns->rssi_dbm = rssi_dbm;
		ns->pkts = 1;
		ns->last_seen_ms = ts_ms;
	}
}

static uint32_t fnv1a_hash(const uint8_t *data, size_t len)
{
	uint32_t h = 2166136261u;

	for (size_t i = 0; i < len; i++) {
		h ^= (uint32_t)data[i];
		h *= 16777619u;
	}
	return h;
}

static int inc_esb_node_counter(struct mesh_federate *f, const char *node_id)
{
	for (int i = 0; i < f->esb_node_counter_n; i++) {
		if (strcmp(f->esb_node_counters[i].node_id, node_id) == 0) {
			f->esb_node_counters[i].pkts++;
			return i;
		}
	}
	if (f->esb_node_counter_n < MESH_FED_NODE_OBS_MAX) {
		int idx = f->esb_node_counter_n++;
		struct mesh_esb_node_counter *nc = &f->esb_node_counters[idx];

		memset(nc, 0, sizeof(*nc));
		snprintf(nc->node_id, sizeof(nc->node_id), "%s", node_id);
		nc->pkts = 1;
		return idx;
	}
	return -1;
}

int mesh_fed_ingest_esb_ex(struct mesh_federate *f, const struct mesh_esb_pkt *pkt,
			   int is_local, struct mesh_esb_pkt *best_out)
{
	if (!f || !pkt || pkt->channel > 125 || !mesh_node_id_valid(pkt->node_id))
		return -1;
	if (pkt->payload_len > MESH_ESB_PAYLOAD_MAX)
		return -1;

	char norm_addr[MESH_ESB_ADDR_HEX_MAX];

	if (normalize_hex_addr(pkt->addr_hex, norm_addr, sizeof(norm_addr)) != 0)
		return -1;

	if (!f->esb_hash_inited)
		esb_hash_init(f);

	uint32_t phash = pkt->payload_len > 0 ? fnv1a_hash(pkt->payload, pkt->payload_len) : 0u;

	f->esb_total_rx++;
	if (is_local)
		f->esb_local_rx++;
	else
		f->esb_peer_rx++;
	int node_idx = inc_esb_node_counter(f, pkt->node_id);
	uint32_t node_bit = (node_idx >= 0 && node_idx < 32) ? (1u << (unsigned)node_idx) : 0u;

	/* Normalize peer RF timestamps into the leader's clock domain when RTC-less units
	 * differ by > 5 s (preserving exact sub-ms intra-burst spacing and leaving NTP-synced
	 * units / tests with <= 5 s skew completely untouched). */
	uint64_t raw_rf_us = pkt->rf_ts_us;
	uint64_t eff_rf_us = raw_rf_us;

	if (is_local) {
		if (raw_rf_us > 0 && raw_rf_us <= MESH_RF_TS_MAX_SAFE) {
			f->esb_local_rf_ref_us = raw_rf_us;
			f->esb_local_mono_ref_ms = pkt->ts_ms;
		}
	} else if (raw_rf_us > 0 && raw_rf_us <= MESH_RF_TS_MAX_SAFE &&
		   f->esb_local_rf_ref_us > 0 && f->esb_local_rf_ref_us <= MESH_RF_TS_MAX_SAFE &&
		   node_idx >= 0) {
		struct mesh_esb_node_counter *nc = &f->esb_node_counters[node_idx];
		int64_t dt_ms = 0;

		if (signed_diff_u64_checked(pkt->ts_ms, f->esb_local_mono_ref_ms, &dt_ms) == 0 &&
		    dt_ms > -86400000ll && dt_ms < 86400000ll) {
			int64_t leader_est_us = (int64_t)f->esb_local_rf_ref_us + dt_ms * 1000ll;
			int64_t raw_diff_us = 0;

			if (!__builtin_sub_overflow(leader_est_us, (int64_t)raw_rf_us, &raw_diff_us)) {
				if (!nc->rf_off_valid) {
					if (raw_diff_us > 5000000ll || raw_diff_us < -5000000ll) {
						nc->rf_off_valid = 1;
						nc->rf_off_locked = 0;
						nc->rf_off_us = raw_diff_us;
					}
				} else {
					uint64_t est_adj = apply_rf_offset(raw_rf_us, nc->rf_off_us);
					int64_t adj_err = 0;

					if (signed_diff_u64_checked(est_adj, (uint64_t)leader_est_us, &adj_err) != 0 ||
					    adj_err > 5000000ll || adj_err < -5000000ll) {
						if (raw_diff_us > 5000000ll || raw_diff_us < -5000000ll) {
							nc->rf_off_us = raw_diff_us;
							nc->rf_off_locked = 0;
						} else {
							nc->rf_off_valid = 0;
							nc->rf_off_locked = 0;
							nc->rf_off_us = 0;
						}
					}
				}
				if (nc->rf_off_valid)
					eff_rf_us = apply_rf_offset(raw_rf_us, nc->rf_off_us);
			}
		}
	}

	struct mesh_esb_track *tr = find_or_alloc_esb_track(f, norm_addr, pkt->ts_ms);

	update_esb_track_node(tr, pkt->node_id, pkt->rssi_dbm, pkt->ts_ms);
	if (pkt->channel < tr->min_channel)
		tr->min_channel = pkt->channel;
	if (pkt->channel > tr->max_channel)
		tr->max_channel = pkt->channel;
	tr->last_channel = pkt->channel;
	if (pkt->ts_ms > tr->last_seen_ms)
		tr->last_seen_ms = pkt->ts_ms;
	if (pkt->rssi_dbm > tr->best_rssi_dbm || !tr->best_node_id[0]) {
		tr->best_rssi_dbm = pkt->rssi_dbm;
		snprintf(tr->best_node_id, sizeof(tr->best_node_id), "%s", pkt->node_id);
	}

	/* O(1) hash-bucket lookup for cross-node duplicate within MESH_ESB_DEDUP_WINDOW_MS.
	 * Never deduplicate two packets from the same node_id (legitimate ARQ retransmissions
	 * or repeated telemetry/video payloads). Skip lookup when only 1 node has been seen. */
	uint16_t b = esb_hash_bucket(pkt->channel, pkt->pid, pkt->crc);

	for (int16_t idx = (f->esb_node_counter_n > 1) ? f->esb_hash_head[b] : -1;
	     idx >= 0; idx = f->esb_hash_next[idx]) {
		struct mesh_esb_pkt *e = &f->esb_ring[idx];

		if (strcmp(e->node_id, pkt->node_id) == 0)
			continue;
		if (node_bit != 0u && (f->esb_ring_node_mask[idx] & node_bit) != 0u)
			continue;

		int pay_match = (e->payload_len == 0 || pkt->payload_len == 0 ||
				 (e->payload_len == pkt->payload_len && e->payload_hash == phash));

		if (e->channel == pkt->channel &&
		    e->pid == pkt->pid &&
		    e->crc == pkt->crc &&
		    pay_match &&
		    strcmp(e->addr_hex, norm_addr) == 0 &&
		    abs_diff_u64(e->ts_ms, pkt->ts_ms) <= MESH_ESB_DEDUP_WINDOW_MS) {
			uint64_t e_raw_rf = f->esb_ring_raw_rf_us[idx];
			int e_is_local = f->esb_ring_is_local[idx] ? 1 : 0;
			int e_node_idx = (int)f->esb_ring_node_idx[idx];

			/* Exact sub-ms RF clock calibration + ARQ outlier protection when local + peer
			 * (or two calibrated peers) observe matching packets within the arrival window. */
			if (raw_rf_us > 0 && raw_rf_us <= MESH_RF_TS_MAX_SAFE &&
			    e_raw_rf > 0 && e_raw_rf <= MESH_RF_TS_MAX_SAFE) {
				if ((is_local ? 1 : 0) != e_is_local) {
					int peer_idx = is_local ? e_node_idx : node_idx;
					uint64_t loc_rf = is_local ? raw_rf_us : e_raw_rf;
					uint64_t peer_rf = is_local ? e_raw_rf : raw_rf_us;
					int64_t exact_off = 0;

					if (peer_idx >= 0 && peer_idx < f->esb_node_counter_n &&
					    signed_diff_u64_checked(loc_rf, peer_rf, &exact_off) == 0) {
						struct mesh_esb_node_counter *pnc = &f->esb_node_counters[peer_idx];
						int64_t delta_off = 0;

						if (pnc->rf_off_locked) {
							int ovf = __builtin_sub_overflow(exact_off, pnc->rf_off_us, &delta_off);

							if (ovf || delta_off > 2000ll || delta_off < -2000ll) {
								/* >2 ms calibrated RF discrepancy: likely a cross-node ARQ
								 * retransmit (11-67 ms later), NOT a duplicate. Require 5
								 * consecutive consistent outliers before re-locking (real
								 * clock step or initial lock onto an ARQ). */
								int64_t odiff = 0;

								if (pnc->rf_outlier_cnt > 0 &&
								    !__builtin_sub_overflow(exact_off, pnc->rf_outlier_cand_us, &odiff) &&
								    odiff >= -1500ll && odiff <= 1500ll) {
									pnc->rf_outlier_cnt++;
								} else {
									pnc->rf_outlier_cand_us = exact_off;
									pnc->rf_outlier_cnt = 1;
								}
								if (pnc->rf_outlier_cnt >= 5) {
									pnc->rf_off_us = exact_off;
									pnc->rf_off_valid = 1;
									pnc->rf_off_locked = 1;
									pnc->rf_outlier_cnt = 0;
									if (!is_local)
										eff_rf_us = apply_rf_offset(raw_rf_us, pnc->rf_off_us);
								} else {
									continue;
								}
							} else {
								pnc->rf_outlier_cnt = 0;
								if (delta_off >= -1500ll && delta_off <= 1500ll) {
									int64_t step = (delta_off >= 0)
											? (delta_off + 4ll) / 8ll
											: (delta_off - 4ll) / 8ll;

									pnc->rf_off_us += step;
								}
								if (!is_local)
									eff_rf_us = apply_rf_offset(raw_rf_us, pnc->rf_off_us);
							}
						} else if (exact_off > 1000ll || exact_off < -1000ll) {
							pnc->rf_off_us = exact_off;
							pnc->rf_off_valid = 1;
							pnc->rf_off_locked = 1;
							pnc->rf_outlier_cnt = 0;
							if (!is_local)
								eff_rf_us = apply_rf_offset(raw_rf_us, pnc->rf_off_us);
						}
					}
				} else if (!is_local && !e_is_local &&
					   node_idx >= 0 && node_idx < f->esb_node_counter_n &&
					   e_node_idx >= 0 && e_node_idx < f->esb_node_counter_n &&
					   f->esb_node_counters[node_idx].rf_off_locked &&
					   f->esb_node_counters[e_node_idx].rf_off_locked &&
					   e->rf_ts_us > 0 && eff_rf_us > 0 &&
					   abs_diff_u64(e->rf_ts_us, eff_rf_us) > 2000ull) {
					continue;
				}
			}

			f->esb_dedup_dropped++;
			tr->dedup_pkts++;
			f->esb_ring_node_mask[idx] |= node_bit;

			/* Keep strongest RSSI copy */
			if (pkt->rssi_dbm > e->rssi_dbm) {
				e->rssi_dbm = pkt->rssi_dbm;
				snprintf(e->node_id, sizeof(e->node_id), "%s", pkt->node_id);
				if (pkt->payload_len > 0) {
					e->payload_len = pkt->payload_len;
					e->payload_hash = phash;
					memcpy(e->payload, pkt->payload, pkt->payload_len);
				}
				if (eff_rf_us > 0)
					e->rf_ts_us = eff_rf_us;
			}
			if (best_out)
				*best_out = *e;
			return 0;
		}
	}

	/* Unique packet: evict oldest slot from hash if ring full, then append */
	int dst_idx = f->esb_ring_head;

	if (f->esb_ring_count == MESH_ESB_RING_MAX)
		esb_hash_unlink(f, dst_idx);

	struct mesh_esb_pkt *dst = &f->esb_ring[dst_idx];

	*dst = *pkt;
	dst->payload_hash = phash;
	dst->rf_ts_us = eff_rf_us;
	snprintf(dst->addr_hex, sizeof(dst->addr_hex), "%s", norm_addr);
	if (dst->rate_code > 2)
		dst->rate_code = 2; /* 2M */
	f->esb_ring_raw_rf_us[dst_idx] = raw_rf_us;
	f->esb_ring_is_local[dst_idx] = is_local ? 1u : 0u;
	f->esb_ring_node_idx[dst_idx] = (int8_t)node_idx;
	f->esb_ring_node_mask[dst_idx] = node_bit;
	esb_hash_link(f, dst_idx, b);
	f->esb_ring_head = (f->esb_ring_head + 1) % MESH_ESB_RING_MAX;
	if (f->esb_ring_count < MESH_ESB_RING_MAX)
		f->esb_ring_count++;
	f->esb_unique_pkts++;
	tr->unique_pkts++;
	if (best_out)
		*best_out = *dst;
	return 1;
}

int mesh_fed_ingest_esb(struct mesh_federate *f, const struct mesh_esb_pkt *pkt,
			struct mesh_esb_pkt *best_out)
{
	return mesh_fed_ingest_esb_ex(f, pkt, 0, best_out);
}

void mesh_fed_esb_pcap_global_hdr(uint8_t out[24])
{
	memset(out, 0, 24);
	put_le32(out + 0, 0xa1b2c3d4u);	/* microsecond LE PCAP */
	put_le16(out + 4, 2u);		/* major 2 */
	put_le16(out + 6, 4u);		/* minor 4 */
	put_le32(out + 16, 65535u);	/* snaplen */
	put_le32(out + 20, 147u);	/* DLT_USER0 */
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

int mesh_fed_esb_pcap_record(const struct mesh_esb_pkt *pkt, uint8_t *out, size_t cap)
{
	if (!pkt || !out || pkt->payload_len > MESH_ESB_PAYLOAD_MAX)
		return -1;
	size_t incl = 18u + (size_t)pkt->payload_len;
	size_t total = 16u + incl;

	if (cap < total)
		return -1;

	struct timespec rt;
	uint32_t ts_sec = 0;
	uint32_t ts_usec = 0;

	if (pkt->rf_ts_us > 0) {
		uint64_t sec64 = pkt->rf_ts_us / 1000000ull;

		ts_sec = (sec64 > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)sec64;
		ts_usec = (uint32_t)(pkt->rf_ts_us % 1000000ull);
	} else if (clock_gettime(CLOCK_REALTIME, &rt) == 0 && rt.tv_sec >= 0) {
		ts_sec = (uint32_t)rt.tv_sec;
		ts_usec = (uint32_t)(rt.tv_nsec / 1000L);
	} else {
		ts_sec = (uint32_t)(pkt->ts_ms / 1000ull);
		ts_usec = (uint32_t)((pkt->ts_ms % 1000ull) * 1000ull);
	}

	/* 16-byte PCAP record header */
	put_le32(out + 0, ts_sec);
	put_le32(out + 4, ts_usec);
	put_le32(out + 8, (uint32_t)incl);
	put_le32(out + 12, (uint32_t)incl);

	/* 18-byte DLT_USER0 ESB pseudo-header */
	uint8_t *h = out + 16;

	memset(h, 0, 18);
	h[0] = 1u; /* version */
	h[1] = pkt->channel;
	size_t alen = strlen(pkt->addr_hex) / 2u;

	if (alen > 5u)
		alen = 5u;
	h[2] = (uint8_t)alen;
	h[3] = pkt->flags;
	h[4] = pkt->pid;
	h[5] = (uint8_t)pkt->rssi_dbm;
	h[6] = (uint8_t)(-95); /* nominal noise floor */
	h[7] = pkt->rate_code <= 2u ? pkt->rate_code : 2u;
	put_le16(h + 8, pkt->crc);
	put_le16(h + 10, pkt->payload_len);
	for (size_t i = 0; i < alen; i++) {
		int hi = hex_nibble(pkt->addr_hex[i * 2]);
		int lo = hex_nibble(pkt->addr_hex[i * 2 + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		h[12 + i] = (uint8_t)((hi << 4) | lo);
	}
	h[17] = (pkt->flags & 0x20u) ? 1u : 0u; /* ESB_EXT9 / VIDEO257 */
	if (pkt->payload_len > 0)
		memcpy(out + 16 + 18, pkt->payload, pkt->payload_len);
	return (int)total;
}

/* ---- Federated Intelligence Tracks + RSSI Trilateration -------------------------------------- */

static int category_valid(const char *cat)
{
	if (!cat || !cat[0])
		return 0;
	return strcmp(cat, "sigwatch") == 0 ||
	       strcmp(cat, "droneid") == 0 ||
	       strcmp(cat, "esb") == 0 ||
	       strcmp(cat, "sniffer") == 0 ||
	       strcmp(cat, "elrs") == 0 ||
	       strcmp(cat, "fpv") == 0;
}

static int lookup_cluster_pos(const struct mesh_cluster *c, const char *node_id,
			      double *lat_out, double *lon_out)
{
	if (!c || !node_id)
		return 0;
	if (strcmp(c->node_id, node_id) == 0 && c->has_gps) {
		*lat_out = c->lat;
		*lon_out = c->lon;
		return 1;
	}
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (p->in_use && strcmp(p->node_id, node_id) == 0 && p->has_gps) {
			*lat_out = p->lat;
			*lon_out = p->lon;
			return 1;
		}
	}
	return 0;
}

int mesh_fed_ingest_track(struct mesh_federate *f, const struct mesh_cluster *c,
			  const struct mesh_track_obs *obs)
{
	if (!f || !obs || !category_valid(obs->category) || !obs->key[0] ||
	    !mesh_node_id_valid(obs->node_id))
		return -1;
	if (!isfinite((double)obs->rssi_dbm) || obs->rssi_dbm < -140.0f || obs->rssi_dbm > 20.0f)
		return -1;
	if (!isfinite((double)obs->snr_db) || obs->snr_db < -100.0f || obs->snr_db > 150.0f)
		return -1;
	if (obs->has_node_pos) {
		if (!isfinite(obs->node_lat) || !isfinite(obs->node_lon) ||
		    obs->node_lat < -90.0 || obs->node_lat > 90.0 ||
		    obs->node_lon < -180.0 || obs->node_lon > 180.0)
			return -1;
	}

	f->track_total_rx++;

	int slot = -1;
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_ms = UINT64_MAX;

	for (int i = 0; i < MESH_FED_TRACKS_MAX; i++) {
		if (f->tracks[i].in_use) {
			if (strcmp(f->tracks[i].category, obs->category) == 0 &&
			    strcmp(f->tracks[i].key, obs->key) == 0) {
				slot = i;
				break;
			}
			if (f->tracks[i].last_seen_ms < oldest_ms) {
				oldest_ms = f->tracks[i].last_seen_ms;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}

	if (slot < 0) {
		slot = (free_idx >= 0) ? free_idx : oldest_idx;
		memset(&f->tracks[slot], 0, sizeof(f->tracks[slot]));
		f->tracks[slot].in_use = 1;
		snprintf(f->tracks[slot].category, sizeof(f->tracks[slot].category), "%s", obs->category);
		snprintf(f->tracks[slot].key, sizeof(f->tracks[slot].key), "%s", obs->key);
		f->tracks[slot].best_rssi_dbm = -140.0f;
		f->tracks[slot].first_seen_ms = obs->ts_ms;
		f->tracks[slot].last_seen_ms = obs->ts_ms;
	}

	struct mesh_fed_track *tr = &f->tracks[slot];

	if (obs->label[0])
		snprintf(tr->label, sizeof(tr->label), "%s", obs->label);
	if (obs->freq_mhz > 0)
		tr->freq_mhz = obs->freq_mhz;

	/* Check if another node reported this target within 500 ms (cross-node dedup) */
	int coalesced = 0;

	for (int i = 0; i < tr->node_count; i++) {
		if (strcmp(tr->nodes[i].node_id, obs->node_id) != 0 &&
		    abs_diff_u64(tr->nodes[i].ts_ms, obs->ts_ms) <= MESH_TRACK_COALESCE_MS) {
			coalesced = 1;
			break;
		}
	}
	if (coalesced) {
		tr->dedup_coalesced++;
		f->track_dedup_coalesced++;
	}
	tr->total_obs++;
	if (obs->ts_ms > tr->last_seen_ms)
		tr->last_seen_ms = obs->ts_ms;

	/* Resolve node position (explicit observation pos or cluster GPS pos) */
	int has_pos = obs->has_node_pos ? 1 : 0;
	double lat = obs->node_lat;
	double lon = obs->node_lon;

	if (!has_pos && lookup_cluster_pos(c, obs->node_id, &lat, &lon))
		has_pos = 1;

	/* Upsert per-node observation */
	int nidx = -1;

	for (int i = 0; i < tr->node_count; i++) {
		if (strcmp(tr->nodes[i].node_id, obs->node_id) == 0) {
			nidx = i;
			break;
		}
	}
	if (nidx < 0) {
		if (tr->node_count < MESH_FED_NODE_OBS_MAX) {
			nidx = tr->node_count++;
		} else {
			/* Evict oldest node observation */
			uint64_t min_t = UINT64_MAX;

			nidx = 0;
			for (int i = 0; i < tr->node_count; i++) {
				if (tr->nodes[i].ts_ms < min_t) {
					min_t = tr->nodes[i].ts_ms;
					nidx = i;
				}
			}
		}
		memset(&tr->nodes[nidx], 0, sizeof(tr->nodes[nidx]));
		snprintf(tr->nodes[nidx].node_id, sizeof(tr->nodes[nidx].node_id), "%s", obs->node_id);
	}

	tr->nodes[nidx].rssi_dbm = obs->rssi_dbm;
	tr->nodes[nidx].snr_db = obs->snr_db;
	if (has_pos) {
		tr->nodes[nidx].has_pos = 1;
		tr->nodes[nidx].lat = lat;
		tr->nodes[nidx].lon = lon;
	}
	tr->nodes[nidx].ref_rssi_1m = obs->ref_rssi_1m;
	tr->nodes[nidx].path_loss_n = obs->path_loss_n;
	tr->nodes[nidx].ts_ms = obs->ts_ms;

	/* Recompute strongest receiver and attempt 3+ node RSSI trilateration */
	tr->best_rssi_dbm = -140.0f;
	tr->best_node_id[0] = '\0';

	struct mesh_rssi_obs robs[MESH_TRILAT_MAX_NODES];
	int rcnt = 0;

	for (int i = 0; i < tr->node_count; i++) {
		const struct mesh_fed_node_obs *no = &tr->nodes[i];

		if (no->rssi_dbm > tr->best_rssi_dbm || !tr->best_node_id[0]) {
			tr->best_rssi_dbm = no->rssi_dbm;
			memcpy(tr->best_node_id, no->node_id, sizeof(tr->best_node_id));
			tr->best_node_id[sizeof(tr->best_node_id) - 1] = '\0';
		}
		if (no->has_pos && rcnt < MESH_TRILAT_MAX_NODES &&
		    abs_diff_u64(tr->last_seen_ms, no->ts_ms) <= MESH_TRACK_TRILAT_AGE_MS) {
			robs[rcnt].lat = no->lat;
			robs[rcnt].lon = no->lon;
			robs[rcnt].rssi_dbm = no->rssi_dbm;
			robs[rcnt].ref_rssi_1m = no->ref_rssi_1m;
			robs[rcnt].path_loss_n = no->path_loss_n;
			rcnt++;
		}
	}

	if (rcnt >= 3) {
		struct mesh_trilat_fix fix;

		if (mesh_trilat_solve(robs, rcnt, &fix) == 0 && fix.valid)
			tr->fix = fix;
		else
			memset(&tr->fix, 0, sizeof(tr->fix));
	} else {
		memset(&tr->fix, 0, sizeof(tr->fix));
	}

	return slot;
}

/* ---- Stitched Tri-Band Spectrum Merge -------------------------------------------------------- */

int mesh_fed_ingest_spectrum(struct mesh_federate *f, const struct mesh_spec_slice *slice)
{
	if (!f || !slice || !mesh_node_id_valid(slice->node_id))
		return -1;
	if (slice->band < 0 || slice->band > 2)
		return -1;
	if (slice->freq_start_mhz <= 0 || slice->freq_end_mhz <= slice->freq_start_mhz)
		return -1;
	if (slice->bin_count <= 0 || slice->bin_count > MESH_SPEC_BINS_MAX)
		return -1;

	int slot = -1;
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_ms = UINT64_MAX;

	for (int i = 0; i < MESH_SPEC_SLICES_MAX; i++) {
		if (f->spec_slices[i].in_use) {
			if (strcmp(f->spec_slices[i].node_id, slice->node_id) == 0 &&
			    f->spec_slices[i].band == slice->band) {
				slot = i;
				break;
			}
			if (f->spec_slices[i].ts_ms < oldest_ms) {
				oldest_ms = f->spec_slices[i].ts_ms;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}

	if (slot < 0)
		slot = (free_idx >= 0) ? free_idx : oldest_idx;

	f->spec_slices[slot] = *slice;
	f->spec_slices[slot].in_use = 1;
	f->spec_updates++;
	return 0;
}

/* ---- JSON Serializers ------------------------------------------------------------------------ */

int mesh_fed_format_esb_json(const struct mesh_federate *f, const char *relay_sock,
			     int relay_clients, char *buf, size_t cap)
{
	if (!f || !buf || cap < 128)
		return -1;
	struct fsb s;

	fsb_init(&s, buf, cap);
	fsb_printf(&s, "{\"ok\":true,\"total_rx\":%llu,\"local_rx\":%llu,\"peer_rx\":%llu,"
		   "\"unique_packets\":%llu,\"dedup_dropped\":%llu,\"relayed_out\":%llu,"
		   "\"dedup_window_ms\":%u,\"per_node_counts\":{",
		   (unsigned long long)f->esb_total_rx,
		   (unsigned long long)f->esb_local_rx,
		   (unsigned long long)f->esb_peer_rx,
		   (unsigned long long)f->esb_unique_pkts,
		   (unsigned long long)f->esb_dedup_dropped,
		   (unsigned long long)f->esb_relayed_out,
		   (unsigned)MESH_ESB_DEDUP_WINDOW_MS);
	for (int i = 0; i < f->esb_node_counter_n; i++) {
		if (i > 0)
			fsb_puts(&s, ",");
		fsb_json_str(&s, f->esb_node_counters[i].node_id);
		fsb_printf(&s, ":%llu", (unsigned long long)f->esb_node_counters[i].pkts);
	}
	fsb_puts(&s, "},\"relay_sock\":");
	fsb_json_str(&s, relay_sock ? relay_sock : "");
	fsb_printf(&s, ",\"relay_clients\":%d,\"tracks\":[", relay_clients);

	int emitted = 0;

	for (int i = 0; i < MESH_ESB_TRACKS_MAX; i++) {
		const struct mesh_esb_track *tr = &f->esb_tracks[i];

		if (!tr->in_use)
			continue;
		if (emitted++ > 0)
			fsb_puts(&s, ",");
		fsb_puts(&s, "{\"addr\":");
		fsb_json_str(&s, tr->addr_hex);
		fsb_printf(&s, ",\"unique_pkts\":%u,\"dedup_pkts\":%u,"
			   "\"best_rssi_dbm\":%d,\"best_node_id\":",
			   (unsigned)tr->unique_pkts, (unsigned)tr->dedup_pkts,
			   (int)tr->best_rssi_dbm);
		fsb_json_str(&s, tr->best_node_id);
		fsb_printf(&s, ",\"last_channel\":%u,\"min_channel\":%u,\"max_channel\":%u,"
			   "\"last_seen_ms\":%llu,\"nodes\":[",
			   (unsigned)tr->last_channel, (unsigned)tr->min_channel,
			   (unsigned)tr->max_channel, (unsigned long long)tr->last_seen_ms);
		for (int j = 0; j < tr->node_count; j++) {
			if (j > 0)
				fsb_puts(&s, ",");
			fsb_puts(&s, "{\"node_id\":");
			fsb_json_str(&s, tr->nodes[j].node_id);
			fsb_printf(&s, ",\"rssi_dbm\":%d,\"pkts\":%u}",
				   (int)tr->nodes[j].rssi_dbm, (unsigned)tr->nodes[j].pkts);
		}
		fsb_puts(&s, "]}");
	}

	fsb_puts(&s, "],\"recent\":[");
	int rlimit = f->esb_ring_count < 32 ? f->esb_ring_count : 32;

	for (int i = 0; i < rlimit; i++) {
		int idx = (f->esb_ring_head - 1 - i + MESH_ESB_RING_MAX) % MESH_ESB_RING_MAX;
		const struct mesh_esb_pkt *p = &f->esb_ring[idx];

		if (i > 0)
			fsb_puts(&s, ",");
		fsb_puts(&s, "{\"node_id\":");
		fsb_json_str(&s, p->node_id);
		fsb_puts(&s, ",\"addr\":");
		fsb_json_str(&s, p->addr_hex);
		fsb_printf(&s, ",\"channel\":%u,\"freq_mhz\":%u,\"pid\":%u,\"crc\":%u,"
			   "\"rssi_dbm\":%d,\"payload_len\":%u,\"ts_ms\":%llu}",
			   (unsigned)p->channel, (unsigned)(2400u + p->channel),
			   (unsigned)p->pid, (unsigned)p->crc, (int)p->rssi_dbm,
			   (unsigned)p->payload_len, (unsigned long long)p->ts_ms);
	}
	fsb_puts(&s, "]}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

static void format_track_obj(struct fsb *s, const struct mesh_fed_track *t)
{
	fsb_puts(s, "{\"category\":");
	fsb_json_str(s, t->category);
	fsb_puts(s, ",\"key\":");
	fsb_json_str(s, t->key);
	fsb_puts(s, ",\"label\":");
	fsb_json_str(s, t->label);
	fsb_printf(s, ",\"freq_mhz\":%d,\"total_obs\":%u,\"dedup_coalesced\":%u,"
		   "\"best_rssi_dbm\":%.1f,\"best_node_id\":",
		   t->freq_mhz, (unsigned)t->total_obs, (unsigned)t->dedup_coalesced,
		   isfinite(t->best_rssi_dbm) ? (double)t->best_rssi_dbm : -120.0);
	fsb_json_str(s, t->best_node_id);
	fsb_printf(s, ",\"last_seen_ms\":%llu,\"nodes\":[",
		   (unsigned long long)t->last_seen_ms);
	for (int j = 0; j < t->node_count; j++) {
		const struct mesh_fed_node_obs *no = &t->nodes[j];

		if (j > 0)
			fsb_puts(s, ",");
		fsb_puts(s, "{\"node_id\":");
		fsb_json_str(s, no->node_id);
		fsb_printf(s, ",\"rssi_dbm\":%.1f,\"snr_db\":%.1f,\"ts_ms\":%llu}",
			   isfinite(no->rssi_dbm) ? (double)no->rssi_dbm : -120.0,
			   isfinite(no->snr_db) ? (double)no->snr_db : 0.0,
			   (unsigned long long)no->ts_ms);
	}
	fsb_puts(s, "]");
	if (t->fix.valid && isfinite(t->fix.lat) && isfinite(t->fix.lon) && isfinite(t->fix.err_m)) {
		fsb_printf(s, ",\"trilat\":{\"valid\":true,\"lat\":%.6f,\"lon\":%.6f,"
			   "\"err_m\":%.2f,\"nodes_used\":%d}",
			   t->fix.lat, t->fix.lon, t->fix.err_m, t->fix.nodes_used);
	} else {
		fsb_puts(s, ",\"trilat\":null");
	}
	fsb_puts(s, "}");
}

int mesh_fed_format_single_track_json(const struct mesh_fed_track *t, char *buf, size_t cap)
{
	if (!t || !buf || cap < 64)
		return -1;
	struct fsb s;

	fsb_init(&s, buf, cap);
	format_track_obj(&s, t);
	if (s.trunc)
		return -1;
	return (int)s.len;
}

int mesh_fed_format_tracks_json(const struct mesh_federate *f, char *buf, size_t cap)
{
	if (!f || !buf || cap < 128)
		return -1;
	struct fsb s;

	fsb_init(&s, buf, cap);
	fsb_printf(&s, "{\"ok\":true,\"total_rx\":%llu,\"dedup_coalesced\":%llu,"
		   "\"coalesce_window_ms\":%u,\"tracks\":[",
		   (unsigned long long)f->track_total_rx,
		   (unsigned long long)f->track_dedup_coalesced,
		   (unsigned)MESH_TRACK_COALESCE_MS);
	int emitted = 0;

	for (int i = 0; i < MESH_FED_TRACKS_MAX; i++) {
		if (!f->tracks[i].in_use)
			continue;
		if (emitted++ > 0)
			fsb_puts(&s, ",");
		format_track_obj(&s, &f->tracks[i]);
	}
	fsb_puts(&s, "]}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

int mesh_fed_format_spectrum_json(const struct mesh_federate *f, char *buf, size_t cap)
{
	if (!f || !buf || cap < 256)
		return -1;

	static const struct {
		int band;
		const char *key;
		int fstart;
		int fend;
	} bands[3] = {
		{ 0, "2.4g", 2400, 2500 },
		{ 1, "5g",   5150, 5895 },
		{ 2, "6g",   5925, 7125 },
	};

	struct fsb s;

	fsb_init(&s, buf, cap);
	fsb_printf(&s, "{\"ok\":true,\"updates\":%llu,\"bands\":{",
		   (unsigned long long)f->spec_updates);

	for (int b = 0; b < 3; b++) {
		int16_t merged[MESH_SPEC_STITCH_BINS];
		uint8_t covered[MESH_SPEC_STITCH_BINS];
		int contribs = 0;

		memset(covered, 0, sizeof(covered));
		for (int k = 0; k < MESH_SPEC_STITCH_BINS; k++)
			merged[k] = -120;

		int bstart = bands[b].fstart;
		int bend = bands[b].fend;
		int bspan = bend - bstart;

		for (int i = 0; i < MESH_SPEC_SLICES_MAX; i++) {
			const struct mesh_spec_slice *sl = &f->spec_slices[i];

			if (!sl->in_use || sl->band != bands[b].band || sl->bin_count <= 0)
				continue;
			contribs++;
			for (int k = 0; k < MESH_SPEC_STITCH_BINS; k++) {
				int f_mhz = bstart + (bspan * k) / (MESH_SPEC_STITCH_BINS - 1);

				if (f_mhz < sl->freq_start_mhz || f_mhz > sl->freq_end_mhz)
					continue;
				int sspan = sl->freq_end_mhz - sl->freq_start_mhz;
				int si = (sspan > 0)
					 ? (int)(((long)(f_mhz - sl->freq_start_mhz) * (sl->bin_count - 1)) / sspan)
					 : 0;

				if (si < 0)
					si = 0;
				if (si >= sl->bin_count)
					si = sl->bin_count - 1;
				int16_t v = (int16_t)sl->bins_dbm[si];

				if (!covered[k] || v > merged[k]) {
					merged[k] = v;
					covered[k] = 1;
				}
			}
		}

		if (b > 0)
			fsb_puts(&s, ",");
		fsb_printf(&s, "\"%s\":{\"band\":%d,\"freq_start_mhz\":%d,\"freq_end_mhz\":%d,"
			   "\"contributors\":%d,\"bins_dbm\":[",
			   bands[b].key, bands[b].band, bstart, bend, contribs);
		if (contribs > 0) {
			for (int k = 0; k < MESH_SPEC_STITCH_BINS; k++) {
				if (k > 0)
					fsb_puts(&s, ",");
				fsb_printf(&s, "%d", (int)merged[k]);
			}
		}
		fsb_puts(&s, "]}");
	}

	fsb_puts(&s, "},\"slices\":[");
	int emitted = 0;

	for (int i = 0; i < MESH_SPEC_SLICES_MAX; i++) {
		const struct mesh_spec_slice *sl = &f->spec_slices[i];

		if (!sl->in_use)
			continue;
		if (emitted++ > 0)
			fsb_puts(&s, ",");
		fsb_puts(&s, "{\"node_id\":");
		fsb_json_str(&s, sl->node_id);
		fsb_printf(&s, ",\"band\":%d,\"freq_start_mhz\":%d,\"freq_end_mhz\":%d,"
			   "\"bin_count\":%d,\"ts_ms\":%llu}",
			   sl->band, sl->freq_start_mhz, sl->freq_end_mhz,
			   sl->bin_count, (unsigned long long)sl->ts_ms);
	}
	fsb_puts(&s, "]}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}
