// SPDX-License-Identifier: MIT
/*
 * Multi-pipe /38 ESB device grouper, preamble-shift ghost suppressor,
 * bimodal RSSI peer detector, and video transmitter heuristic classifier.
 */
#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esbv.h"

#define DEVICE_RING_SMALL  8
#define DEVICE_RING_FULL   200
#define RATE_BUCKET_MS     100
#define RATE_BUCKET_COUNT  50 /* 50 * 100ms = 5.0 s sliding window */
#define RATE_WINDOW_SEC    5.0
#define HISTORY_POINTS       60
#define MIN_VIDEOTX_PPS      12.0
#define MIN_VIDEOTX_PPS_WEAK 1.5
#define MAX_DEVICES          2048
#define DEV_HASH_SIZE        4096
#define MAX_VTX_CACHE        256
#define NOISE_EXPIRE_MS      60000

static inline double esbv_fin(double v)
{
	return isfinite(v) ? v : 0.0;
}

static const char hex_digits[] = "0123456789abcdef";

static const char *const MODE_NAMES[4] = {
	"ESB Video 257b",
	"ShockBurst",
	"ESB NO_ACK",
	"ESB ACK",
};

static inline int flags_to_mode_idx(uint8_t flags)
{
	if (flags & ESBV_FLAG_VIDEO257)
		return 0;
	if ((flags & ESBV_FLAG_ESB) == 0)
		return 1;
	if (flags & ESBV_FLAG_NO_ACK)
		return 2;
	return 3;
}

static inline uint64_t hash_u64(uint64_t x)
{
	x ^= x >> 30;
	x *= 0xbf58476d1ce4e5b9ull;
	x ^= x >> 27;
	x *= 0x94d049bb133111ebull;
	x ^= x >> 31;
	return x;
}

struct rate_bucket {
	int64_t tick;
	uint32_t pkts;
	uint32_t bytes;
};

struct rate_window {
	struct rate_bucket buckets[RATE_BUCKET_COUNT];
	int64_t last_tick;
	uint64_t total_pkts;
	uint64_t total_bytes;
};

static void rw_advance(struct rate_window *w, int64_t cur_tick)
{
	if (w->last_tick == 0) {
		w->last_tick = cur_tick;
		return;
	}
	if (cur_tick <= w->last_tick)
		return;
	int64_t diff = cur_tick - w->last_tick;

	if (diff >= RATE_BUCKET_COUNT) {
		memset(w->buckets, 0, sizeof(w->buckets));
		w->total_pkts = 0;
		w->total_bytes = 0;
		w->last_tick = cur_tick;
		return;
	}
	for (int64_t t = w->last_tick + 1; t <= cur_tick; t++) {
		int idx = (int)(t % RATE_BUCKET_COUNT);

		if (idx < 0)
			idx += RATE_BUCKET_COUNT;
		struct rate_bucket *b = &w->buckets[idx];

		if (b->tick != 0 && b->tick <= cur_tick - RATE_BUCKET_COUNT) {
			w->total_pkts -= b->pkts;
			w->total_bytes -= b->bytes;
			memset(b, 0, sizeof(*b));
		}
	}
	w->last_tick = cur_tick;
}

static void rw_add(struct rate_window *w, int64_t now_ms, uint32_t payload_bytes)
{
	int64_t tick = now_ms / RATE_BUCKET_MS;

	if (tick <= 0)
		tick = 1;
	rw_advance(w, tick);
	int idx = (int)(tick % RATE_BUCKET_COUNT);

	if (idx < 0)
		idx += RATE_BUCKET_COUNT;
	struct rate_bucket *b = &w->buckets[idx];

	if (b->tick != tick) {
		if (b->tick != 0) {
			w->total_pkts -= b->pkts;
			w->total_bytes -= b->bytes;
		}
		b->tick = tick;
		b->pkts = 0;
		b->bytes = 0;
	}
	b->pkts++;
	b->bytes += payload_bytes;
	w->total_pkts++;
	w->total_bytes += payload_bytes;
}

static void rw_rates(const struct rate_window *w, int64_t now_ms, int64_t first_seen_ms,
		     double *out_pps, double *out_bps)
{
	int64_t cur_tick = now_ms / RATE_BUCKET_MS;

	if (cur_tick <= 0)
		cur_tick = 1;
	int64_t cutoff_tick = cur_tick - RATE_BUCKET_COUNT + 1;
	uint64_t count = 0, bytes = 0;

	if (cur_tick <= w->last_tick) {
		count = w->total_pkts;
		bytes = w->total_bytes;
	} else {
		for (int i = 0; i < RATE_BUCKET_COUNT; i++) {
			const struct rate_bucket *b = &w->buckets[i];

			if (b->tick >= cutoff_tick && b->tick <= cur_tick) {
				count += b->pkts;
				bytes += b->bytes;
			}
		}
	}
	if (count == 0) {
		*out_pps = 0.0;
		*out_bps = 0.0;
		return;
	}
	double span = (double)(now_ms - first_seen_ms) / 1000.0;

	if (span < 0.5)
		span = 0.5;
	if (span > RATE_WINDOW_SEC)
		span = RATE_WINDOW_SEC;
	*out_pps = (double)count / span;
	*out_bps = (double)bytes / span;
}

struct device_state {
	uint64_t key;
	char id[24];
	uint8_t addr_len;
	uint8_t raw_addr[6];
	uint8_t pipe_mask;
	char addrs[4][20];
	int addr_count;

	int64_t first_seen_ms;
	int64_t last_seen_ms;
	double last_stream;

	uint64_t total_packets;
	uint64_t total_bytes;
	uint64_t large_pkts;
	uint64_t no_ack_or_sb;
	uint64_t empty_ack_pkts;
	uint64_t fhss_frame_pkt;
	uint64_t sb_video_pkt;
	uint64_t video_start_pkts;
	uint64_t video_rst_pkts;
	uint64_t hid_pkts;
	uint16_t max_payload;

	int64_t rssi_sum;
	int64_t noise_sum;
	int8_t min_rssi;
	int8_t max_rssi;
	uint64_t rssi_hist[128];

	char weak_dirs[16][16];
	int weak_dir_count;
	char strong_dirs[16][16];
	int strong_dir_count;

	uint64_t channel_counts[256];
	int unique_channels;
	uint8_t current_channel;

	uint64_t mode_counts[4];
	int last_mode_idx;

	struct rate_window window;
	double peak_pps;

	struct esbv_packet *recent;
	int recent_cap;
	int recent_head;
	int recent_count;

	int category;
	int confidence;
	char ghost_of[24];
	uint64_t seen_vtx_gen;
};

struct esbv_tracker {
	pthread_mutex_t mu;
	struct esbv_classifier_cfg cfg;

	struct device_state **devices;
	int dev_count;
	int dev_cap;
	int32_t hash_slot[DEV_HASH_SIZE];
	struct device_state *vtx_devs[MAX_VTX_CACHE];
	int vtx_count;
	uint64_t vtx_gen;

	uint64_t total_packets;
	uint64_t matched_packets;
	uint64_t filtered_packets;
	uint64_t matched_bytes;

	uint64_t channel_activity[256];

	int64_t cur_sec;
	uint64_t cur_matched_pkts;
	uint64_t cur_matched_bytes;
	uint64_t cur_filtered_pkts;
	struct esbv_throughput_point history[HISTORY_POINTS];
	int history_count;
};

struct esbv_classifier_cfg esbv_classifier_default_cfg(void)
{
	return (struct esbv_classifier_cfg){
		.min_packets = 5,
		.min_payload_len = 24,
		.min_confidence = 50,
	};
}

const char *esbv_category_name(int cat)
{
	switch (cat) {
	case ESBV_CAT_VIDEO_TX:
		return "video_tx";
	case ESBV_CAT_HID:
		return "hid";
	case ESBV_CAT_OTHER:
		return "other";
	default:
		return "noise";
	}
}

static uint64_t pack_device_key(const uint8_t *addr, size_t n)
{
	if (n > 6)
		n = 6;
	uint64_t key = (uint64_t)n << 48;

	for (size_t i = 0; i < n; i++) {
		uint8_t b = addr[i];

		if (n == 5 && i == 4)
			b &= 0xfcu;
		key |= (uint64_t)b << (8u * (n - 1u - i));
	}
	return key;
}

void esbv_device_group_key(const uint8_t *addr, size_t n, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	if (n == 5 && cap >= 18) {
		uint8_t base = addr[4] & 0xfcu;

		out[0] = hex_digits[addr[0] >> 4];
		out[1] = hex_digits[addr[0] & 0x0fu];
		out[2] = ':';
		out[3] = hex_digits[addr[1] >> 4];
		out[4] = hex_digits[addr[1] & 0x0fu];
		out[5] = ':';
		out[6] = hex_digits[addr[2] >> 4];
		out[7] = hex_digits[addr[2] & 0x0fu];
		out[8] = ':';
		out[9] = hex_digits[addr[3] >> 4];
		out[10] = hex_digits[addr[3] & 0x0fu];
		out[11] = ':';
		out[12] = hex_digits[base >> 4];
		out[13] = hex_digits[base & 0x0fu];
		out[14] = '/';
		out[15] = '3';
		out[16] = '8';
		out[17] = '\0';
		return;
	}
	esbv_format_addr(addr, n, out, cap);
}

int esbv_is_preamble_shift_ghost(const uint8_t *cand, size_t cand_len, const uint8_t primary[5])
{
	if (!cand || !primary || cand_len < 3 || cand_len > 5)
		return 0;
	uint64_t cand_val = 0;

	for (size_t i = 0; i < cand_len; i++)
		cand_val = (cand_val << 8) | (uint64_t)cand[i];

	static const uint8_t preambles[2] = { 0x55, 0xaa };

	for (int pi = 0; pi < 2; pi++) {
		uint64_t pre = preambles[pi];
		uint64_t stream = (pre << 48) | (pre << 40) |
				  ((uint64_t)primary[0] << 32) |
				  ((uint64_t)primary[1] << 24) |
				  ((uint64_t)primary[2] << 16) |
				  ((uint64_t)primary[3] << 8) |
				  (uint64_t)primary[4];
		for (unsigned shift = 1; shift <= 8; shift++) {
			uint64_t shifted5 = (stream >> shift) & 0xFFFFFFFFFFull;
			uint64_t target = 0;
			uint64_t ignore_mask = 0;

			if (cand_len == 5) {
				target = shifted5;
				if (shift == 1)
					ignore_mask = 0x01ull;
			} else if (cand_len == 4) {
				target = shifted5 >> 8;
			} else {
				target = shifted5 >> 16;
			}
			uint64_t diff = (cand_val ^ target) & ~ignore_mask;

			if (__builtin_popcountll(diff) <= 1)
				return 1;
		}
	}
	return 0;
}

static void dev_free(struct device_state *d)
{
	if (!d)
		return;
	free(d->recent);
	free(d);
}

static void hash_reset_locked(struct esbv_tracker *t)
{
	for (int i = 0; i < DEV_HASH_SIZE; i++)
		t->hash_slot[i] = -1;
}

static int hash_find_locked(const struct esbv_tracker *t, uint64_t key)
{
	uint32_t pos = (uint32_t)(hash_u64(key) & (DEV_HASH_SIZE - 1));

	for (int step = 0; step < DEV_HASH_SIZE; step++) {
		int32_t idx = t->hash_slot[pos];

		if (idx < 0)
			return -1;
		if (t->devices[idx]->key == key)
			return idx;
		pos = (pos + 1u) & (DEV_HASH_SIZE - 1);
	}
	return -1;
}

static void hash_insert_locked(struct esbv_tracker *t, int dev_idx)
{
	uint64_t key = t->devices[dev_idx]->key;
	uint32_t pos = (uint32_t)(hash_u64(key) & (DEV_HASH_SIZE - 1));

	for (int step = 0; step < DEV_HASH_SIZE; step++) {
		if (t->hash_slot[pos] < 0) {
			t->hash_slot[pos] = (int32_t)dev_idx;
			return;
		}
		pos = (pos + 1u) & (DEV_HASH_SIZE - 1);
	}
}

/* Open-addressed backward-shift deletion (Knuth Algorithm R): O(1) amortized, zero tombstones. */
static void hash_delete_locked(struct esbv_tracker *t, int dev_idx)
{
	uint64_t key = t->devices[dev_idx]->key;
	uint32_t pos = (uint32_t)(hash_u64(key) & (DEV_HASH_SIZE - 1));

	for (int step = 0; step < DEV_HASH_SIZE; step++) {
		int32_t idx = t->hash_slot[pos];

		if (idx < 0)
			return;
		if (idx == dev_idx) {
			uint32_t hole = pos;
			uint32_t cur = (hole + 1u) & (DEV_HASH_SIZE - 1);

			while (t->hash_slot[cur] >= 0) {
				int32_t eidx = t->hash_slot[cur];
				uint32_t home = (uint32_t)(hash_u64(t->devices[eidx]->key) &
							   (DEV_HASH_SIZE - 1));
				uint32_t dist_cur = (cur - home) & (DEV_HASH_SIZE - 1);
				uint32_t dist_hole = (hole - home) & (DEV_HASH_SIZE - 1);

				if (dist_hole < dist_cur) {
					t->hash_slot[hole] = eidx;
					hole = cur;
				}
				cur = (cur + 1u) & (DEV_HASH_SIZE - 1);
			}
			t->hash_slot[hole] = -1;
			return;
		}
		pos = (pos + 1u) & (DEV_HASH_SIZE - 1);
	}
}

static void vtx_cache_add_locked(struct esbv_tracker *t, struct device_state *dev)
{
	for (int i = 0; i < t->vtx_count; i++) {
		if (t->vtx_devs[i] == dev)
			return;
	}
	if (t->vtx_count < MAX_VTX_CACHE)
		t->vtx_devs[t->vtx_count++] = dev;
	t->vtx_gen++;
}

static void vtx_cache_remove_locked(struct esbv_tracker *t, struct device_state *dev)
{
	for (int i = 0; i < t->vtx_count; i++) {
		if (t->vtx_devs[i] == dev) {
			t->vtx_devs[i] = t->vtx_devs[t->vtx_count - 1];
			t->vtx_count--;
			t->vtx_gen++;
			return;
		}
	}
}

static void remove_dev_at_locked(struct esbv_tracker *t, int victim)
{
	struct device_state *old = t->devices[victim];

	if (old->category == ESBV_CAT_VIDEO_TX)
		vtx_cache_remove_locked(t, old);
	hash_delete_locked(t, victim);
	dev_free(old);
	int last = t->dev_count - 1;

	if (victim < last) {
		struct device_state *moved = t->devices[last];
		uint64_t moved_key = moved->key;

		t->devices[victim] = moved;
		t->devices[last] = NULL;
		/* Update hash entry that still points to 'last' -> 'victim' */
		uint32_t pos = (uint32_t)(hash_u64(moved_key) & (DEV_HASH_SIZE - 1));

		for (int step = 0; step < DEV_HASH_SIZE; step++) {
			if (t->hash_slot[pos] == last) {
				t->hash_slot[pos] = (int32_t)victim;
				break;
			}
			if (t->hash_slot[pos] < 0)
				break;
			pos = (pos + 1u) & (DEV_HASH_SIZE - 1);
		}
	} else {
		t->devices[victim] = NULL;
	}
	t->dev_count = last;
}

struct esbv_tracker *esbv_tracker_new(struct esbv_classifier_cfg cfg)
{
	struct esbv_tracker *t = calloc(1, sizeof(*t));

	if (!t)
		return NULL;
	if (cfg.min_packets <= 0)
		cfg.min_packets = 5;
	if (cfg.min_payload_len <= 0)
		cfg.min_payload_len = 24;
	if (cfg.min_confidence <= 0)
		cfg.min_confidence = 50;
	t->cfg = cfg;
	hash_reset_locked(t);
	pthread_mutex_init(&t->mu, NULL);
	return t;
}

void esbv_tracker_free(struct esbv_tracker *t)
{
	if (!t)
		return;
	for (int i = 0; i < t->dev_count; i++)
		dev_free(t->devices[i]);
	free(t->devices);
	pthread_mutex_destroy(&t->mu);
	free(t);
}

void esbv_tracker_reset(struct esbv_tracker *t)
{
	if (!t)
		return;
	pthread_mutex_lock(&t->mu);
	for (int i = 0; i < t->dev_count; i++)
		dev_free(t->devices[i]);
	t->dev_count = 0;
	hash_reset_locked(t);
	t->vtx_count = 0;
	t->vtx_gen++;
	t->total_packets = 0;
	t->matched_packets = 0;
	t->filtered_packets = 0;
	t->matched_bytes = 0;
	memset(t->channel_activity, 0, sizeof(t->channel_activity));
	t->cur_sec = 0;
	t->cur_matched_pkts = 0;
	t->cur_matched_bytes = 0;
	t->cur_filtered_pkts = 0;
	t->history_count = 0;
	pthread_mutex_unlock(&t->mu);
}

static void history_push(struct esbv_tracker *t, struct esbv_throughput_point pt)
{
	if (t->history_count < HISTORY_POINTS) {
		t->history[t->history_count++] = pt;
	} else {
		memmove(&t->history[0], &t->history[1],
			(HISTORY_POINTS - 1) * sizeof(t->history[0]));
		t->history[HISTORY_POINTS - 1] = pt;
	}
}

static void roll_history_locked(struct esbv_tracker *t, int64_t sec)
{
	if (t->cur_sec == 0) {
		t->cur_sec = sec;
		return;
	}
	if (sec <= t->cur_sec)
		return;
	history_push(t, (struct esbv_throughput_point){
		.ts = t->cur_sec,
		.matched_pps = (double)t->cur_matched_pkts,
		.matched_kbps = (double)t->cur_matched_bytes / 1024.0,
		.filtered_pps = (double)t->cur_filtered_pkts,
	});
	int64_t gap = sec - t->cur_sec - 1;

	if (gap > 5)
		gap = 5;
	for (int64_t i = 1; i <= gap; i++) {
		history_push(t, (struct esbv_throughput_point){
			.ts = t->cur_sec + i,
		});
	}
	t->cur_sec = sec;
	t->cur_matched_pkts = 0;
	t->cur_matched_bytes = 0;
	t->cur_filtered_pkts = 0;
}

static const char *find_ghost_parent_locked(const struct esbv_tracker *t,
					    const struct device_state *dev)
{
	if (dev->addr_len < 3 || dev->addr_len > 5 || t->vtx_count == 0)
		return NULL;
	for (int i = 0; i < t->vtx_count; i++) {
		const struct device_state *other = t->vtx_devs[i];

		if (other == dev || other->category != ESBV_CAT_VIDEO_TX || other->addr_len != 5)
			continue;
		if (other->total_packets < 20 || dev->total_packets * 10 >= other->total_packets)
			continue;
		if (esbv_is_preamble_shift_ghost(dev->raw_addr, dev->addr_len, other->raw_addr))
			return other->id;
	}
	return NULL;
}

static void set_dev_category_locked(struct esbv_tracker *t, struct device_state *dev, int new_cat)
{
	int old_cat = dev->category;

	if (old_cat == new_cat)
		return;
	dev->category = new_cat;
	if (new_cat == ESBV_CAT_VIDEO_TX)
		vtx_cache_add_locked(t, dev);
	else if (old_cat == ESBV_CAT_VIDEO_TX)
		vtx_cache_remove_locked(t, dev);
}

static void classify_locked(struct esbv_tracker *t, struct device_state *dev, double pps)
{
	if (dev->total_packets < (uint64_t)t->cfg.min_packets) {
		set_dev_category_locked(t, dev, ESBV_CAT_NOISE);
		dev->confidence = 0;
		dev->ghost_of[0] = '\0';
		return;
	}

	const char *parent = find_ghost_parent_locked(t, dev);

	if (parent) {
		set_dev_category_locked(t, dev, ESBV_CAT_NOISE);
		dev->confidence = 0;
		snprintf(dev->ghost_of, sizeof(dev->ghost_of), "%s", parent);
		return;
	}
	dev->ghost_of[0] = '\0';

	double total = (double)dev->total_packets;
	double large_ratio = (double)dev->large_pkts / total;
	double no_ack_ratio = (double)dev->no_ack_or_sb / total;
	double hid_ratio = (double)(dev->hid_pkts + dev->empty_ack_pkts) / total;
	double avg_payload = (double)dev->total_bytes / total;
	double eff_pps = pps > dev->peak_pps ? pps : dev->peak_pps;

	if (no_ack_ratio < 0.25 && avg_payload < 16.0 &&
	    (hid_ratio > 0.3 || dev->empty_ack_pkts > 0)) {
		set_dev_category_locked(t, dev, ESBV_CAT_HID);
		dev->confidence = 0;
		return;
	}

	int score = 0;

	if (large_ratio >= 0.55 || (dev->sb_video_pkt >= 5 && large_ratio >= 0.35))
		score += 35;
	else if (large_ratio >= 0.30)
		score += 15;
	if (no_ack_ratio >= 0.70)
		score += 30;
	if (dev->unique_channels >= 3)
		score += 15;
	if (dev->addr_count >= 2)
		score += 15;
	if (eff_pps >= 20.0)
		score += 10;
	if (dev->sb_video_pkt > 0)
		score += 15;
	else if ((double)dev->fhss_frame_pkt / total >= 0.50)
		score += 10;
	if (score > 100)
		score = 100;

	int has_video_markers = (dev->video_start_pkts >= 1 || dev->video_rst_pkts >= 2);
	double min_pps = has_video_markers ? MIN_VIDEOTX_PPS_WEAK : MIN_VIDEOTX_PPS;

	dev->confidence = score;
	if (score >= t->cfg.min_confidence && eff_pps >= min_pps)
		set_dev_category_locked(t, dev, ESBV_CAT_VIDEO_TX);
	else if (no_ack_ratio < 0.25 && avg_payload < 16.0)
		set_dev_category_locked(t, dev, ESBV_CAT_HID);
	else
		set_dev_category_locked(t, dev, ESBV_CAT_OTHER);
}

static void add_dir_type(char arr[16][16], int *cnt, const char *dir)
{
	if (!dir || !dir[0] || *cnt >= 16)
		return;
	for (int i = 0; i < *cnt; i++) {
		if (strcmp(arr[i], dir) == 0)
			return;
	}
	snprintf(arr[*cnt], 16, "%s", dir);
	(*cnt)++;
}

static void add_sorted_addr(struct device_state *dev, const char *addr)
{
	for (int i = 0; i < dev->addr_count; i++) {
		if (strcmp(dev->addrs[i], addr) == 0)
			return;
	}
	if (dev->addr_count >= 4)
		return;
	int pos = dev->addr_count;

	while (pos > 0 && strcmp(dev->addrs[pos - 1], addr) > 0) {
		memcpy(dev->addrs[pos], dev->addrs[pos - 1], sizeof(dev->addrs[0]));
		pos--;
	}
	snprintf(dev->addrs[pos], sizeof(dev->addrs[0]), "%s", addr);
	dev->addr_count++;
}

static void dev_push_recent(struct device_state *dev, const struct esbv_packet *pkt)
{
	/* Lazy-allocate recent packet ring: 0 B for 1-2 pkt noise, 8 slots for non-video,
	 * 200 slots only for confirmed VIDEO_TX devices (cuts noise RSS from ~45 MB to <3 MB). */
	if (dev->category == ESBV_CAT_VIDEO_TX && dev->recent_cap < DEVICE_RING_FULL) {
		struct esbv_packet *nb = calloc(DEVICE_RING_FULL, sizeof(*nb));

		if (nb) {
			if (dev->recent && dev->recent_count > 0 && dev->recent_cap > 0) {
				int start = (dev->recent_head - dev->recent_count + dev->recent_cap) %
					    dev->recent_cap;
				for (int i = 0; i < dev->recent_count; i++)
					nb[i] = dev->recent[(start + i) % dev->recent_cap];
			}
			free(dev->recent);
			dev->recent = nb;
			dev->recent_cap = DEVICE_RING_FULL;
			dev->recent_head = dev->recent_count % DEVICE_RING_FULL;
		}
	} else if (!dev->recent && dev->total_packets >= 3) {
		struct esbv_packet *nb = calloc(DEVICE_RING_SMALL, sizeof(*nb));

		if (nb) {
			dev->recent = nb;
			dev->recent_cap = DEVICE_RING_SMALL;
			dev->recent_head = 0;
			dev->recent_count = 0;
		}
	}
	if (!dev->recent || dev->recent_cap == 0)
		return;
	dev->recent[dev->recent_head] = *pkt;
	dev->recent_head = (dev->recent_head + 1) % dev->recent_cap;
	if (dev->recent_count < dev->recent_cap)
		dev->recent_count++;
}

static void prune_stale_noise_locked(struct esbv_tracker *t, int64_t now_ms)
{
	if (now_ms <= NOISE_EXPIRE_MS || t->dev_count <= 128)
		return;
	int64_t cutoff = now_ms - NOISE_EXPIRE_MS;
	int i = 0;

	while (i < t->dev_count) {
		const struct device_state *d = t->devices[i];

		if (d->category == ESBV_CAT_NOISE && d->total_packets < 3 &&
		    d->last_seen_ms < cutoff) {
			remove_dev_at_locked(t, i);
		} else {
			i++;
		}
	}
}

static struct device_state *find_or_create_dev_locked(struct esbv_tracker *t,
						      const struct esbv_packet *pkt,
						      int64_t now_ms)
{
	uint64_t key = pack_device_key(pkt->addr_bytes, pkt->addr_len);
	int existing = hash_find_locked(t, key);

	if (existing >= 0)
		return t->devices[existing];

	/* Evict oldest low-packet noise device if table hits MAX_DEVICES */
	if (t->dev_count >= MAX_DEVICES) {
		int victim = -1;

		for (int i = 0; i < t->dev_count; i++) {
			if (t->devices[i]->category == ESBV_CAT_VIDEO_TX)
				continue;
			if (victim < 0 ||
			    (t->devices[i]->category == ESBV_CAT_NOISE &&
			     t->devices[victim]->category != ESBV_CAT_NOISE) ||
			    t->devices[i]->last_seen_ms < t->devices[victim]->last_seen_ms) {
				victim = i;
			}
		}
		if (victim < 0)
			return NULL;
		remove_dev_at_locked(t, victim);
	}

	if (t->dev_count >= t->dev_cap) {
		int ncap = t->dev_cap ? t->dev_cap * 2 : 32;

		if (ncap > MAX_DEVICES)
			ncap = MAX_DEVICES;
		struct device_state **nd = realloc(t->devices, (size_t)ncap * sizeof(*nd));

		if (!nd)
			return NULL;
		t->devices = nd;
		t->dev_cap = ncap;
	}

	struct device_state *dev = calloc(1, sizeof(*dev));

	if (!dev)
		return NULL;
	dev->key = key;
	esbv_device_group_key(pkt->addr_bytes, pkt->addr_len, dev->id, sizeof(dev->id));
	dev->addr_len = pkt->addr_len;
	if (pkt->addr_len > 0)
		memcpy(dev->raw_addr, pkt->addr_bytes, pkt->addr_len);
	dev->first_seen_ms = now_ms;
	dev->last_seen_ms = now_ms;
	dev->min_rssi = pkt->rssi;
	dev->max_rssi = pkt->rssi;
	dev->category = ESBV_CAT_NOISE;

	int idx = t->dev_count++;

	t->devices[idx] = dev;
	hash_insert_locked(t, idx);
	return dev;
}

int esbv_tracker_ingest(struct esbv_tracker *t, struct esbv_packet *pkt)
{
	if (!t || !pkt)
		return 0;
	pthread_mutex_lock(&t->mu);

	int64_t now_ms = pkt->received_at_ms;

	if (now_ms <= 0) {
		now_ms = esbv_now_utc_ms();
		pkt->received_at_ms = now_ms;
	}

	struct device_state *dev = find_or_create_dev_locked(t, pkt, now_ms);

	if (!dev) {
		pthread_mutex_unlock(&t->mu);
		return 0;
	}
	memcpy(pkt->device_id, dev->id, sizeof(pkt->device_id));

	int new_trait = 0;

	if (pkt->addr_len == 5) {
		uint8_t bit = (uint8_t)(1u << (pkt->addr_bytes[4] & 0x03u));

		if ((dev->pipe_mask & bit) == 0) {
			dev->pipe_mask |= bit;
			add_sorted_addr(dev, pkt->address);
			new_trait = 1;
		}
	} else if (dev->addr_count == 0) {
		add_sorted_addr(dev, pkt->address);
		new_trait = 1;
	}

	dev->last_seen_ms = now_ms;
	dev->last_stream = pkt->timestamp;
	dev->total_packets++;
	dev->total_bytes += pkt->payload_len;
	if (pkt->payload_len > dev->max_payload)
		dev->max_payload = pkt->payload_len;
	if ((int)pkt->payload_len >= t->cfg.min_payload_len)
		dev->large_pkts++;
	if (!pkt->is_esb || pkt->no_ack || (pkt->flags & ESBV_FLAG_VIDEO257))
		dev->no_ack_or_sb++;
	if (pkt->is_esb && !pkt->no_ack && pkt->payload_len == 0)
		dev->empty_ack_pkts++;

	switch (pkt->decoded.kind_id) {
	case ESBV_KIND_FHSS_SYNC:
	case ESBV_KIND_FHSS_PAD:
	case ESBV_KIND_FHSS_DATA:
		dev->fhss_frame_pkt++;
		break;
	case ESBV_KIND_VIDEO_START:
		dev->sb_video_pkt++;
		if (dev->video_start_pkts == 0)
			new_trait = 1;
		dev->video_start_pkts++;
		break;
	case ESBV_KIND_VIDEO_RST:
		dev->sb_video_pkt++;
		if (dev->video_rst_pkts < 2)
			new_trait = 1;
		dev->video_rst_pkts++;
		break;
	case ESBV_KIND_VIDEO_BURST:
	case ESBV_KIND_VIDEO_EOI:
		dev->sb_video_pkt++;
		break;
	case ESBV_KIND_HID_KEEPALIVE:
	case ESBV_KIND_HID_MOUSE:
	case ESBV_KIND_HID_REPORT:
		dev->hid_pkts++;
		break;
	default:
		break;
	}

	dev->rssi_sum += pkt->rssi;
	dev->noise_sum += pkt->noise;
	if (pkt->rssi < dev->min_rssi)
		dev->min_rssi = pkt->rssi;
	if (pkt->rssi > dev->max_rssi)
		dev->max_rssi = pkt->rssi;
	int ridx = -(int)pkt->rssi;

	if (ridx >= 0 && ridx < 128)
		dev->rssi_hist[ridx]++;
	if (pkt->decoded.dir_type[0]) {
		if (pkt->rssi < -58)
			add_dir_type(dev->weak_dirs, &dev->weak_dir_count, pkt->decoded.dir_type);
		else
			add_dir_type(dev->strong_dirs, &dev->strong_dir_count, pkt->decoded.dir_type);
	}

	if (dev->channel_counts[pkt->channel] == 0) {
		dev->unique_channels++;
		new_trait = 1;
	}
	dev->channel_counts[pkt->channel]++;
	dev->current_channel = pkt->channel;

	int midx = flags_to_mode_idx(pkt->flags);

	dev->mode_counts[midx]++;
	dev->last_mode_idx = midx;

	rw_add(&dev->window, now_ms, pkt->payload_len);
	double pps = 0.0, bps = 0.0;

	rw_rates(&dev->window, now_ms, dev->first_seen_ms, &pps, &bps);
	if (dev->total_packets >= (uint64_t)t->cfg.min_packets && pps > dev->peak_pps) {
		double prev_peak = dev->peak_pps;

		dev->peak_pps = pps;
		if (dev->category != ESBV_CAT_VIDEO_TX &&
		    ((prev_peak < MIN_VIDEOTX_PPS && pps >= MIN_VIDEOTX_PPS) ||
		     (prev_peak < MIN_VIDEOTX_PPS_WEAK && pps >= MIN_VIDEOTX_PPS_WEAK)))
			new_trait = 1;
	}

	if (new_trait || dev->seen_vtx_gen != t->vtx_gen ||
	    dev->total_packets <= (uint64_t)(t->cfg.min_packets + 2) ||
	    (dev->total_packets & 31u) == 0) {
		classify_locked(t, dev, pps);
		dev->seen_vtx_gen = t->vtx_gen;
	}

	dev_push_recent(dev, pkt);

	t->total_packets++;
	roll_history_locked(t, now_ms / 1000);
	if ((t->total_packets & 2047u) == 0)
		prune_stale_noise_locked(t, now_ms);

	int is_video = (dev->category == ESBV_CAT_VIDEO_TX);

	if (is_video) {
		t->matched_packets++;
		t->matched_bytes += pkt->payload_len;
		t->channel_activity[pkt->channel]++;
		t->cur_matched_pkts++;
		t->cur_matched_bytes += pkt->payload_len;
	} else {
		t->filtered_packets++;
		t->cur_filtered_pkts++;
	}

	pthread_mutex_unlock(&t->mu);
	return is_video;
}

static double round1(double v)
{
	return round(v * 10.0) / 10.0;
}

static int cmp_str16(const void *a, const void *b)
{
	return strcmp((const char *)a, (const char *)b);
}

static void detect_peers(const struct device_state *dev, struct esbv_peer_cluster out[2],
			 int *out_count)
{
	*out_count = 0;
	if ((int)dev->max_rssi - (int)dev->min_rssi < 14)
		return;
	uint64_t weak_cnt = 0, strong_cnt = 0;
	int64_t weak_sum = 0, strong_sum = 0;
	int8_t weak_min = 0, weak_max = -127;
	int8_t strong_min = 0, strong_max = -127;

	for (int neg = 0; neg < 128; neg++) {
		uint64_t cnt = dev->rssi_hist[neg];

		if (cnt == 0)
			continue;
		int8_t r = (int8_t)(-neg);

		if (r < -58) {
			weak_cnt += cnt;
			weak_sum += (int64_t)r * (int64_t)cnt;
			if (weak_min == 0 || r < weak_min)
				weak_min = r;
			if (r > weak_max)
				weak_max = r;
		} else {
			strong_cnt += cnt;
			strong_sum += (int64_t)r * (int64_t)cnt;
			if (strong_min == 0 || r < strong_min)
				strong_min = r;
			if (r > strong_max)
				strong_max = r;
		}
	}

	if (weak_cnt < 5 || strong_cnt < 5)
		return;
	double weak_avg = (double)weak_sum / (double)weak_cnt;
	double strong_avg = (double)strong_sum / (double)strong_cnt;

	if (strong_avg - weak_avg < 12.0)
		return;

	memset(out, 0, 2 * sizeof(*out));
	snprintf(out[0].label, sizeof(out[0].label), "Peer A (Remote / TX)");
	out[0].packet_count = weak_cnt;
	out[0].avg_rssi = round1(weak_avg);
	out[0].min_rssi = weak_min;
	out[0].max_rssi = weak_max;
	out[0].dir_type_count = dev->weak_dir_count;
	if (dev->weak_dir_count > 0) {
		memcpy(out[0].dir_types, dev->weak_dirs, (size_t)dev->weak_dir_count * 16);
		qsort(out[0].dir_types, (size_t)out[0].dir_type_count, 16, cmp_str16);
	}

	snprintf(out[1].label, sizeof(out[1].label), "Peer B (Near / RX)");
	out[1].packet_count = strong_cnt;
	out[1].avg_rssi = round1(strong_avg);
	out[1].min_rssi = strong_min;
	out[1].max_rssi = strong_max;
	out[1].dir_type_count = dev->strong_dir_count;
	if (dev->strong_dir_count > 0) {
		memcpy(out[1].dir_types, dev->strong_dirs, (size_t)dev->strong_dir_count * 16);
		qsort(out[1].dir_types, (size_t)out[1].dir_type_count, 16, cmp_str16);
	}
	*out_count = 2;
}

static void build_reasons(const struct device_state *dev, struct esbv_classifier_cfg cfg,
			  double pps, char reasons[8][96], int *count)
{
	*count = 0;
	if (dev->ghost_of[0]) {
		snprintf(reasons[(*count)++], 96, "Preamble-shift ghost alias of %s", dev->ghost_of);
		return;
	}
	if (dev->total_packets < (uint64_t)cfg.min_packets) {
		snprintf(reasons[(*count)++], 96, "Insufficient packets (%llu < %d)",
			 (unsigned long long)dev->total_packets, cfg.min_packets);
		return;
	}

	double total = (double)dev->total_packets;
	double large_ratio = (double)dev->large_pkts / total;
	double no_ack_ratio = (double)dev->no_ack_or_sb / total;
	double hid_ratio = (double)(dev->hid_pkts + dev->empty_ack_pkts) / total;
	double avg_payload = (double)dev->total_bytes / total;
	double eff_pps = pps > dev->peak_pps ? pps : dev->peak_pps;

	if (no_ack_ratio < 0.25 && avg_payload < 16.0 &&
	    (hid_ratio > 0.3 || dev->empty_ack_pkts > 0)) {
		snprintf(reasons[(*count)++], 96,
			 "ESB Auto-ACK peripheral (avg %.1f B payload, %llu ACKs)",
			 avg_payload, (unsigned long long)dev->empty_ack_pkts);
		return;
	}

	if (large_ratio >= 0.55 || (dev->sb_video_pkt >= 5 && large_ratio >= 0.35)) {
		snprintf(reasons[(*count)++], 96,
			 "Near-MTU payloads (%.0f%% >= %dB, avg %.1fB)",
			 large_ratio * 100.0, cfg.min_payload_len, avg_payload);
	} else if (large_ratio >= 0.30) {
		snprintf(reasons[(*count)++], 96,
			 "Mixed large payloads (%.0f%% >= %dB)",
			 large_ratio * 100.0, cfg.min_payload_len);
	}
	if (no_ack_ratio >= 0.70) {
		snprintf(reasons[(*count)++], 96,
			 "Unidirectional/TDD NO_ACK or ShockBurst (%.0f%%)",
			 no_ack_ratio * 100.0);
	}
	if (dev->unique_channels >= 3) {
		snprintf(reasons[(*count)++], 96,
			 "FHSS hopping across %d channels", dev->unique_channels);
	}
	if (dev->addr_count >= 2) {
		snprintf(reasons[(*count)++], 96,
			 "Multi-pipe address rotation (%d pipes)", dev->addr_count);
	}
	int has_video_markers = (dev->video_start_pkts >= 1 || dev->video_rst_pkts >= 2);
	double min_pps = has_video_markers ? MIN_VIDEOTX_PPS_WEAK : MIN_VIDEOTX_PPS;

	if (eff_pps >= 20.0) {
		snprintf(reasons[(*count)++], 96,
			 "High packet rate (peak %.0f pkt/s)", eff_pps);
	} else if (eff_pps < min_pps) {
		snprintf(reasons[(*count)++], 96,
			 "Low packet rate (peak %.1f pkt/s < %.1f required for video TX)",
			 eff_pps, min_pps);
	} else if (has_video_markers && eff_pps < MIN_VIDEOTX_PPS) {
		snprintf(reasons[(*count)++], 96,
			 "Weak JPEG marker stream (peak %.1f pkt/s, %llu starts, %llu RSTs)",
			 eff_pps, (unsigned long long)dev->video_start_pkts,
			 (unsigned long long)dev->video_rst_pkts);
	}
	if (dev->sb_video_pkt > 0) {
		snprintf(reasons[(*count)++], 96,
			 "ShockBurst 32B video bursts (%llu pkts)",
			 (unsigned long long)dev->sb_video_pkt);
	} else if ((double)dev->fhss_frame_pkt / total >= 0.50) {
		snprintf(reasons[(*count)++], 96,
			 "Sub-framed 0x0f/1e/2d/3c media stream");
	}
}

static void build_summary(const struct device_state *dev, struct esbv_classifier_cfg cfg,
			  int64_t now_ms, struct esbv_device_summary *s)
{
	memset(s, 0, sizeof(*s));
	snprintf(s->id, sizeof(s->id), "%s", dev->id);
	s->addr_count = dev->addr_count;
	for (int i = 0; i < dev->addr_count; i++)
		snprintf(s->addresses[i], sizeof(s->addresses[i]), "%s", dev->addrs[i]);
	s->addr_len = dev->addr_len;

	if (dev->addr_count == 1) {
		snprintf(s->display_addr, sizeof(s->display_addr), "%s", dev->addrs[0]);
	} else if (dev->addr_count > 1 && dev->addr_len == 5 &&
		   strlen(dev->addrs[0]) == 14 && strlen(dev->addrs[dev->addr_count - 1]) == 14) {
		snprintf(s->display_addr, sizeof(s->display_addr), "%.14s..%.2s",
			 dev->addrs[0], dev->addrs[dev->addr_count - 1] + 12);
	} else {
		snprintf(s->display_addr, sizeof(s->display_addr), "%s", dev->id);
	}

	s->category = dev->category;
	s->confidence = dev->confidence;
	s->is_video_tx = (dev->category == ESBV_CAT_VIDEO_TX);

	double pps = 0.0, bps = 0.0;

	rw_rates(&dev->window, now_ms, dev->first_seen_ms, &pps, &bps);
	build_reasons(dev, cfg, pps, s->reasons, &s->reason_count);

	const char *last_mode = MODE_NAMES[dev->last_mode_idx];

	if (dev->sb_video_pkt > 0 &&
	    (dev->last_mode_idx == 0 || dev->last_mode_idx == 1)) {
		snprintf(s->active_mode, sizeof(s->active_mode), "Live JPEG Video Stream");
	} else if (dev->fhss_frame_pkt > 0 && dev->last_mode_idx == 2) {
		snprintf(s->active_mode, sizeof(s->active_mode), "FHSS Stream (ESB NO_ACK)");
	} else {
		snprintf(s->active_mode, sizeof(s->active_mode), "%s", last_mode);
	}

	double total = dev->total_packets ? (double)dev->total_packets : 1.0;
	double avg_rssi = (double)dev->rssi_sum / total;
	double avg_noise = (double)dev->noise_sum / total;

	s->total_packets = dev->total_packets;
	s->total_bytes = dev->total_bytes;
	s->packets_per_sec = round1(pps);
	s->bytes_per_sec = round1(bps);
	s->peak_pps = round1(dev->peak_pps);
	s->avg_payload_len = round1((double)dev->total_bytes / total);
	s->max_payload_len = dev->max_payload;
	s->large_payload_pct = round1(((double)dev->large_pkts / total) * 100.0);
	s->no_ack_or_sb_pct = round1(((double)dev->no_ack_or_sb / total) * 100.0);

	for (int ch = 0; ch < 256; ch++) {
		if (dev->channel_counts[ch] > 0) {
			s->channels[s->channel_count++] = ch;
			s->channel_counts[ch] = dev->channel_counts[ch];
		}
	}
	s->current_channel = dev->current_channel;
	s->current_freq_mhz = 2400 + (int)dev->current_channel;
	s->min_rssi = dev->min_rssi;
	s->avg_rssi = round1(avg_rssi);
	s->max_rssi = dev->max_rssi;
	s->avg_noise = round1(avg_noise);
	s->avg_snr = round1(avg_rssi - avg_noise);
	memcpy(s->mode_counts, dev->mode_counts, sizeof(s->mode_counts));
	detect_peers(dev, s->peers, &s->peer_count);
	s->first_seen_ms = dev->first_seen_ms;
	s->last_seen_ms = dev->last_seen_ms;
}

static int cmp_summary(const void *pa, const void *pb)
{
	const struct esbv_device_summary *a = pa;
	const struct esbv_device_summary *b = pb;

	if (a->is_video_tx != b->is_video_tx)
		return b->is_video_tx - a->is_video_tx;
	if (a->total_packets != b->total_packets)
		return (a->total_packets > b->total_packets) ? -1 : 1;
	return strcmp(a->id, b->id);
}

static void fill_stats_locked(const struct esbv_tracker *t, struct esbv_stats_snapshot *out_stats)
{
	memset(out_stats, 0, sizeof(*out_stats));
	out_stats->total_packets = t->total_packets;
	out_stats->matched_packets = t->matched_packets;
	out_stats->filtered_packets = t->filtered_packets;
	out_stats->matched_bytes = t->matched_bytes;
	memcpy(out_stats->channel_activity, t->channel_activity,
	       sizeof(out_stats->channel_activity));
	out_stats->history_count = t->history_count;
	if (t->history_count > 0) {
		memcpy(out_stats->history, t->history,
		       (size_t)t->history_count * sizeof(out_stats->history[0]));
	}
	for (int i = 0; i < t->dev_count; i++) {
		switch (t->devices[i]->category) {
		case ESBV_CAT_VIDEO_TX:
			out_stats->video_tx_devices++;
			break;
		case ESBV_CAT_HID:
			out_stats->filtered_hid_devices++;
			break;
		case ESBV_CAT_OTHER:
			out_stats->filtered_other_devices++;
			break;
		default:
			out_stats->filtered_noise_devices++;
			break;
		}
	}
}

void esbv_tracker_stats_only(struct esbv_tracker *t, struct esbv_stats_snapshot *out_stats)
{
	if (!out_stats)
		return;
	if (!t) {
		memset(out_stats, 0, sizeof(*out_stats));
		return;
	}
	pthread_mutex_lock(&t->mu);
	fill_stats_locked(t, out_stats);
	pthread_mutex_unlock(&t->mu);
}

struct esbv_device_summary *esbv_tracker_snapshot(struct esbv_tracker *t, int include_all,
						  struct esbv_stats_snapshot *out_stats,
						  int *out_count)
{
	if (out_count)
		*out_count = 0;
	if (!t)
		return NULL;

	pthread_mutex_lock(&t->mu);
	int64_t now_ms = esbv_now_utc_ms();

	if (out_stats)
		fill_stats_locked(t, out_stats);

	/* Pass 1: count matching devices so we only allocate exact want_cnt entries
	 * instead of calloc(2048, ~4.7 KB) = ~9.6 MB per call. */
	int want_cnt = 0;

	if (!include_all && t->vtx_count < MAX_VTX_CACHE) {
		want_cnt = t->vtx_count;
	} else {
		for (int i = 0; i < t->dev_count; i++) {
			const struct device_state *dev = t->devices[i];

			if (!include_all && dev->category != ESBV_CAT_VIDEO_TX)
				continue;
			if (include_all && dev->category == ESBV_CAT_NOISE && dev->total_packets < 3)
				continue;
			want_cnt++;
		}
	}

	struct esbv_device_summary *out = want_cnt > 0 ? calloc((size_t)want_cnt, sizeof(*out)) : NULL;
	int cnt = 0;

	if (out) {
		if (!include_all && t->vtx_count < MAX_VTX_CACHE) {
			for (int i = 0; i < t->vtx_count && cnt < want_cnt; i++) {
				build_summary(t->vtx_devs[i], t->cfg, now_ms, &out[cnt]);
				cnt++;
			}
		} else {
			for (int i = 0; i < t->dev_count && cnt < want_cnt; i++) {
				const struct device_state *dev = t->devices[i];

				if (!include_all && dev->category != ESBV_CAT_VIDEO_TX)
					continue;
				if (include_all && dev->category == ESBV_CAT_NOISE && dev->total_packets < 3)
					continue;
				build_summary(dev, t->cfg, now_ms, &out[cnt]);
				cnt++;
			}
		}
	}
	pthread_mutex_unlock(&t->mu);

	if (cnt > 1 && out)
		qsort(out, (size_t)cnt, sizeof(*out), cmp_summary);
	if (out_count)
		*out_count = cnt;
	return out;
}

struct esbv_packet *esbv_tracker_device_packets(struct esbv_tracker *t, const char *device_id,
						int limit, int *out_count)
{
	if (out_count)
		*out_count = 0;
	if (!t || !device_id || !device_id[0])
		return NULL;

	pthread_mutex_lock(&t->mu);
	const struct device_state *found = NULL;

	for (int i = 0; i < t->dev_count; i++) {
		if (strcmp(t->devices[i]->id, device_id) == 0) {
			found = t->devices[i];
			break;
		}
	}
	if (!found || found->recent_count == 0) {
		pthread_mutex_unlock(&t->mu);
		return NULL;
	}
	int n = found->recent_count;

	if (limit > 0 && limit < n)
		n = limit;
	struct esbv_packet *res = malloc((size_t)n * sizeof(*res));

	if (res) {
		for (int i = 0; i < n; i++) {
			int idx = (found->recent_head - 1 - i + found->recent_cap) %
				  found->recent_cap;
			res[i] = found->recent[idx];
		}
		if (out_count)
			*out_count = n;
	}
	pthread_mutex_unlock(&t->mu);
	return res;
}

/* ---- JSON serialization ---- */

void esbv_stats_to_json(struct esbv_sbuf *b, const struct esbv_stats_snapshot *st)
{
	esbv_sbuf_printf(b,
			 "{\"total_packets\":%llu,\"matched_packets\":%llu,"
			 "\"filtered_packets\":%llu,\"matched_bytes\":%llu,"
			 "\"video_tx_devices\":%d,\"filtered_hid_devices\":%d,"
			 "\"filtered_other_devices\":%d,\"filtered_noise_devices\":%d,"
			 "\"channel_activity\":{",
			 (unsigned long long)st->total_packets,
			 (unsigned long long)st->matched_packets,
			 (unsigned long long)st->filtered_packets,
			 (unsigned long long)st->matched_bytes,
			 st->video_tx_devices, st->filtered_hid_devices,
			 st->filtered_other_devices, st->filtered_noise_devices);
	int first = 1;

	for (int ch = 0; ch < 256; ch++) {
		if (st->channel_activity[ch] == 0)
			continue;
		esbv_sbuf_printf(b, "%s\"%d\":%llu", first ? "" : ",", ch,
				 (unsigned long long)st->channel_activity[ch]);
		first = 0;
	}
	esbv_sbuf_puts(b, "},\"history\":[");
	for (int i = 0; i < st->history_count; i++) {
		const struct esbv_throughput_point *pt = &st->history[i];

		esbv_sbuf_printf(b, "%s{\"ts\":%lld,\"matched_pps\":%.1f,"
				 "\"matched_kbps\":%.3f,\"filtered_pps\":%.1f}",
				 i ? "," : "", (long long)pt->ts,
				 esbv_fin(pt->matched_pps), esbv_fin(pt->matched_kbps),
				 esbv_fin(pt->filtered_pps));
	}
	esbv_sbuf_puts(b, "]}");
}

void esbv_device_summary_to_json(struct esbv_sbuf *b, const struct esbv_device_summary *d)
{
	char first_iso[32], last_iso[32];

	esbv_format_iso8601_ms(d->first_seen_ms, first_iso, sizeof(first_iso));
	esbv_format_iso8601_ms(d->last_seen_ms, last_iso, sizeof(last_iso));

	esbv_sbuf_puts(b, "{\"id\":");
	esbv_sbuf_json_str(b, d->id);
	esbv_sbuf_puts(b, ",\"display_addr\":");
	esbv_sbuf_json_str(b, d->display_addr);
	esbv_sbuf_puts(b, ",\"addresses\":[");
	for (int i = 0; i < d->addr_count; i++) {
		if (i)
			esbv_sbuf_putc(b, ',');
		esbv_sbuf_json_str(b, d->addresses[i]);
	}
	esbv_sbuf_printf(b, "],\"addr_len\":%u,\"category\":", (unsigned)d->addr_len);
	esbv_sbuf_json_str(b, esbv_category_name(d->category));
	esbv_sbuf_printf(b, ",\"confidence\":%d,\"is_video_tx\":%s,\"reasons\":[",
			 d->confidence, d->is_video_tx ? "true" : "false");
	for (int i = 0; i < d->reason_count; i++) {
		if (i)
			esbv_sbuf_putc(b, ',');
		esbv_sbuf_json_str(b, d->reasons[i]);
	}
	esbv_sbuf_puts(b, "],\"active_mode\":");
	esbv_sbuf_json_str(b, d->active_mode);
	esbv_sbuf_printf(b,
			 ",\"total_packets\":%llu,\"total_bytes\":%llu,"
			 "\"packets_per_sec\":%.1f,\"bytes_per_sec\":%.1f,\"peak_pps\":%.1f,"
			 "\"avg_payload_len\":%.1f,\"max_payload_len\":%u,"
			 "\"large_payload_pct\":%.1f,\"no_ack_or_sb_pct\":%.1f,\"channels\":[",
			 (unsigned long long)d->total_packets,
			 (unsigned long long)d->total_bytes,
			 esbv_fin(d->packets_per_sec), esbv_fin(d->bytes_per_sec), esbv_fin(d->peak_pps),
			 esbv_fin(d->avg_payload_len), (unsigned)d->max_payload_len,
			 esbv_fin(d->large_payload_pct), esbv_fin(d->no_ack_or_sb_pct));
	for (int i = 0; i < d->channel_count; i++)
		esbv_sbuf_printf(b, "%s%d", i ? "," : "", d->channels[i]);
	esbv_sbuf_puts(b, "],\"channel_counts\":{");
	for (int i = 0; i < d->channel_count; i++) {
		int ch = d->channels[i];

		esbv_sbuf_printf(b, "%s\"%d\":%llu", i ? "," : "", ch,
				 (unsigned long long)d->channel_counts[ch]);
	}
	esbv_sbuf_printf(b,
			 "},\"current_channel\":%u,\"current_freq_mhz\":%d,"
			 "\"min_rssi\":%d,\"avg_rssi\":%.1f,\"max_rssi\":%d,"
			 "\"avg_noise\":%.1f,\"avg_snr\":%.1f,\"mode_counts\":{",
			 (unsigned)d->current_channel, d->current_freq_mhz,
			 (int)d->min_rssi, esbv_fin(d->avg_rssi), (int)d->max_rssi,
			 esbv_fin(d->avg_noise), esbv_fin(d->avg_snr));
	int first = 1;

	for (int i = 0; i < 4; i++) {
		if (d->mode_counts[i] == 0)
			continue;
		if (!first)
			esbv_sbuf_putc(b, ',');
		esbv_sbuf_json_str(b, MODE_NAMES[i]);
		esbv_sbuf_printf(b, ":%llu", (unsigned long long)d->mode_counts[i]);
		first = 0;
	}
	esbv_sbuf_puts(b, "},\"peers\":");
	if (d->peer_count == 0) {
		esbv_sbuf_puts(b, "null");
	} else {
		esbv_sbuf_putc(b, '[');
		for (int i = 0; i < d->peer_count; i++) {
			const struct esbv_peer_cluster *pc = &d->peers[i];

			if (i)
				esbv_sbuf_putc(b, ',');
			esbv_sbuf_puts(b, "{\"label\":");
			esbv_sbuf_json_str(b, pc->label);
			esbv_sbuf_printf(b,
					 ",\"packet_count\":%llu,\"avg_rssi\":%.1f,"
					 "\"min_rssi\":%d,\"max_rssi\":%d",
					 (unsigned long long)pc->packet_count,
					 esbv_fin(pc->avg_rssi), (int)pc->min_rssi, (int)pc->max_rssi);
			if (pc->dir_type_count > 0) {
				esbv_sbuf_puts(b, ",\"dir_types\":[");
				for (int j = 0; j < pc->dir_type_count; j++) {
					if (j)
						esbv_sbuf_putc(b, ',');
					esbv_sbuf_json_str(b, pc->dir_types[j]);
				}
				esbv_sbuf_putc(b, ']');
			}
			esbv_sbuf_putc(b, '}');
		}
		esbv_sbuf_putc(b, ']');
	}
	esbv_sbuf_printf(b, ",\"first_seen\":\"%s\",\"last_seen\":\"%s\"}", first_iso, last_iso);
}
