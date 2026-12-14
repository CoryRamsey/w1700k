// SPDX-License-Identifier: MIT
/*
 * Dual-anchor 4:2:0 Baseline JPEG frame reassembler, timestamp reorder buffer,
 * per-row entropy slice cache, idle-viewer lazy materializer, and multi-device manager.
 */
#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esbv.h"

#define REORDER_WINDOW_SEC     0.035
#define MAX_REORDER_BUF        512
#define MAX_FRAME_SLOTS        900
#define MAX_FRAME_DURATION_SEC 0.25
#define FRAME_GAP_SPLIT_SEC    0.022
#define POST_EOI_HOLDOFF_SEC   0.045
#define MAX_IDLE_PENDING       3
#define VIEWER_ACTIVE_TTL_MS   10000
#define MAX_FRAME_TIMES        512
#define MAX_STREAMS            128
#define MAX_SUB_INTENTS        64
#define LOSS_WIN_BUCKETS       10
#define AUDIO_MAX_PKTS         64
#define AUDIO_MAX_SAMPLES      (23 + (AUDIO_MAX_PKTS - 1) * 31)
#define AUDIO_BURST_TIMEOUT_S  0.020

struct loss_bucket {
	int64_t sec;
	uint32_t expected;
	uint32_t received;
};

struct byte_vec {
	uint8_t *data;
	size_t len;
	size_t cap;
	int oom;
};

struct decoded_pkt {
	double ts;
	int64_t recv_ms;
	uint8_t channel;
	uint8_t seq;
	uint8_t data[31];
	int is_video;
	int is_audio;
	const char *aligned;
};

struct frame_pkt_slot {
	int unw_seq;
	int dt_mismatch;
	int tdm_wrap;
	uint8_t wire_seq;
	uint8_t data[31];
	uint8_t len;
};

struct cached_slice {
	uint8_t *data;
	size_t len;
	int clean;
	uint8_t q_level;
	int64_t updated_ms;
};

struct pending_idle_frame {
	int has_start_anchor;
	int has_end_anchor;
	int short_tdm_frame;
	uint8_t frame_q_level;
	int expected_frame_pkts;
	int64_t now_ms;
	struct frame_pkt_slot *slots;
	int slot_count;
};

struct esbv_video_stream {
	_Atomic int refcnt;
	pthread_mutex_t mu;
	char device_id[24];
	struct esbv_video_params params;

	uint8_t active_q_level;
	int active_quality;
	uint8_t full_hdr[700];
	size_t full_hdr_len;
	uint8_t *black_row_slice;
	size_t black_row_len;

	/* Timestamp reorder buffer */
	struct decoded_pkt *reorder_buf;
	int reorder_head;
	int reorder_len;
	int reorder_cap;
	double max_seen_ts;

	int in_audio;
	double audio_start_ts;
	uint8_t audio_start_seq;
	uint8_t audio_channel;
	int audio_exp_pkts;
	int audio_burst_active;
	uint64_t audio_slot_mask;
	uint8_t audio_burst_raw[AUDIO_MAX_SAMPLES];
	int audio_sub_count;
	esbv_audio_cb audio_cb;
	void *audio_cb_ctx;
	int16_t audio_emit_pcm[AUDIO_MAX_SAMPLES];
	size_t audio_emit_samples;

	int wait_next_frame;
	double last_eoi_ts;
	int pending_eoi;
	int64_t pending_eoi_ms;
	uint64_t pending_eoi_mono_ms;
	int has_frame;
	int has_start_anchor;
	int short_tdm_frame;
	uint8_t frame_q_level;
	uint8_t frame_start_seq;
	int expected_frame_pkts;
	int64_t frame_start_ms;
	double frame_start_ts;
	int64_t last_pkt_ms;
	double last_pkt_ts;
	uint8_t last_channel;
	uint8_t last_seq;
	int has_last_seq;
	int last_was_eoi;
	int unw_seq;

	struct frame_pkt_slot cur_slots[MAX_FRAME_SLOTS];
	int cur_slot_count;
	uint8_t cur_quality;
	char aligned_mode[24];

	/* Reusable per-stream scratch buffers (avoids per-frame malloc/realloc churn) */
	struct byte_vec scratch_seg_buf;
	uint8_t *scratch_scan;
	size_t scratch_scan_cap;

	uint64_t expected_pkts;
	uint64_t received_pkts;
	struct loss_bucket loss_win[LOSS_WIN_BUCKETS];
	int64_t loss_win_last_sec;
	uint64_t video_pkts;
	uint64_t audio_pkts;
	uint64_t arq_recovered_pkts;

	struct cached_slice *slice_cache;
	int slice_rows;

	uint64_t frames_decoded;
	int64_t frame_times[MAX_FRAME_TIMES];
	int frame_time_count;
	uint8_t *latest_jpeg;
	size_t latest_jpeg_len;
	int latest_stale;
	int last_frame_bytes;
	int last_slices;
	int64_t last_frame_ms;

	int sub_count;
	int64_t last_viewer_ms;
	struct pending_idle_frame idle_pending[MAX_IDLE_PENDING];
	int idle_pending_count;

	esbv_frame_notify_cb on_frame;
	void *cb_ctx;
};

struct esbv_video_params esbv_video_default_params(void)
{
	return (struct esbv_video_params){
		.width = ESBV_VIDEO_DEFAULT_WIDTH,
		.height = ESBV_VIDEO_DEFAULT_HEIGHT,
		.dri = ESBV_VIDEO_DEFAULT_DRI,
		.quality = ESBV_VIDEO_DEFAULT_QUALITY,
	};
}

struct esbv_video_params esbv_video_params_normalize(struct esbv_video_params p)
{
	if (p.width <= 0)
		p.width = ESBV_VIDEO_DEFAULT_WIDTH;
	if (p.height <= 0)
		p.height = ESBV_VIDEO_DEFAULT_HEIGHT;
	if (p.width < 160)
		p.width = 160;
	if (p.width > 1920)
		p.width = 1920;
	if (p.height < 120)
		p.height = 120;
	if (p.height > 1080)
		p.height = 1080;
	p.width = (p.width / 16) * 16;
	p.height = (p.height / 16) * 16;
	if (p.dri <= 0)
		p.dri = p.width / 16;
	if (p.quality < 10 || p.quality > 98)
		p.quality = ESBV_VIDEO_DEFAULT_QUALITY;
	return p;
}

int esbv_seq_delta_254(uint8_t prev, uint8_t cur, int *out_wrapped)
{
	if (prev >= 1 && prev <= 254 && cur >= 1 && cur <= 254) {
		if (cur > prev) {
			if (out_wrapped)
				*out_wrapped = 0;
			return (int)(cur - prev);
		}
		if (cur < prev) {
			if (out_wrapped)
				*out_wrapped = 1;
			return (int)(254 - prev + cur);
		}
		if (out_wrapped)
			*out_wrapped = 0;
		return 0;
	}
	if (out_wrapped)
		*out_wrapped = (cur < prev);
	return (int)((uint8_t)(cur - prev));
}

static int is_sync4(const uint8_t *p, uint8_t v)
{
	return p[0] == v && p[1] == v && p[2] == v && p[3] == v;
}

static int extract_video_payload(const struct esbv_packet *pkt, struct decoded_pkt *out)
{
	if (!pkt || pkt->stored_payload_len != 32)
		return 0;
	const uint8_t *pl = pkt->payload;
	int64_t recv_ms = pkt->received_at_ms > 0 ? pkt->received_at_ms : esbv_now_utc_ms();

	if (pkt->flags & ESBV_FLAG_VIDEO257) {
		out->ts = pkt->timestamp;
		out->recv_ms = recv_ms;
		out->channel = pkt->channel;
		out->seq = pl[0];
		memcpy(out->data, pl + 1, 31);
		out->is_video = is_sync4(out->data, 0x5a);
		out->is_audio = is_sync4(out->data, 0xa5);
		out->aligned = "native_257b";
		return 1;
	}

	if (!pkt->is_esb) {
		if (is_sync4(pl + 1, 0x5a) || is_sync4(pl + 1, 0xa5)) {
			out->ts = pkt->timestamp;
			out->recv_ms = recv_ms;
			out->channel = pkt->channel;
			out->seq = pl[0];
			memcpy(out->data, pl + 1, 31);
			out->is_video = is_sync4(out->data, 0x5a);
			out->is_audio = is_sync4(out->data, 0xa5);
			out->aligned = "native";
			return 1;
		}
		if (pl[0] & 0x80u) {
			uint8_t lb = (uint8_t)((pkt->crc >> 15) & 1u);
			uint8_t tmp[32];

			for (int i = 0; i < 32; i++) {
				uint8_t nxt = (i < 31) ? (uint8_t)(pl[i + 1] >> 7) : lb;

				tmp[i] = (uint8_t)((pl[i] << 1) | nxt);
			}
			out->ts = pkt->timestamp;
			out->recv_ms = recv_ms;
			out->channel = pkt->channel;
			out->seq = tmp[0];
			memcpy(out->data, tmp + 1, 31);
			out->is_video = is_sync4(out->data, 0x5a);
			out->is_audio = is_sync4(out->data, 0xa5);
			out->aligned = "shifted_256b";
			return 1;
		}
	}
	return 0;
}

static void free_idle_frame(struct pending_idle_frame *pf)
{
	free(pf->slots);
	memset(pf, 0, sizeof(*pf));
}

static int find_eoi(const uint8_t *data, size_t len)
{
	for (size_t i = 0; i + 1 < len; i++) {
		if (data[i] == 0xFF && data[i + 1] == 0xD9)
			return (int)i;
	}
	return -1;
}

static uint8_t *sanitize_slice_copy(const uint8_t *src, size_t len, size_t *out_len)
{
	int needs_escape = 0;

	for (size_t i = 0; i < len; i++) {
		if (src[i] == 0xFF) {
			if (i + 1 < len && src[i + 1] == 0x00) {
				i++;
				continue;
			}
			needs_escape = 1;
			break;
		}
	}
	if (!needs_escape) {
		uint8_t *cp = malloc(len ? len : 1);

		if (!cp)
			return NULL;
		if (len)
			memcpy(cp, src, len);
		*out_len = len;
		return cp;
	}

	uint8_t *buf = malloc(len * 2 + 2);

	if (!buf)
		return NULL;
	size_t o = 0;

	for (size_t i = 0; i < len; i++) {
		if (src[i] == 0xFF) {
			if (i + 1 < len && src[i + 1] == 0x00) {
				buf[o++] = 0xFF;
				buf[o++] = 0x00;
				i++;
			} else if (i + 1 < len && src[i + 1] == 0xD9) {
				break;
			} else {
				buf[o++] = 0xFF;
				buf[o++] = 0x00;
			}
		} else {
			buf[o++] = src[i];
		}
	}
	*out_len = o;
	return buf;
}

void esbv_assign_rows_dual_anchor(const struct esbv_rst_seg *segs, int n,
				  int has_start, int has_end, int total_rows,
				  int *out_rows)
{
	for (int i = 0; i < n; i++)
		out_rows[i] = -1;
	if (n <= 0 || total_rows <= 0)
		return;

	int *fwd = malloc((size_t)n * sizeof(int));
	int *bwd = malloc((size_t)n * sizeof(int));

	if (!fwd || !bwd) {
		free(fwd);
		free(bwd);
		return;
	}
	for (int i = 0; i < n; i++) {
		fwd[i] = -1;
		bwd[i] = -1;
	}

	/* 1. Forward pass from verified 5a5a5a5a frame start (row 0) */
	if (has_start && segs[0].rst_mod == -1) {
		fwd[0] = 0;
		for (int i = 1; i < n; i++) {
			int prev = fwd[i - 1];

			if (prev < 0 || segs[i].rst_mod < 0)
				break;
			int want_mod = (segs[i].rst_mod + 1) % 8;
			int step = ((want_mod - prev) % 8 + 8) % 8;

			if (step == 0)
				step = 8;
			int max_k = 1 + segs[i - 1].max_lost_rsts;

			if (step > max_k || step + 8 <= max_k)
				break;
			int cand = prev + step;

			if (cand >= total_rows)
				break;
			fwd[i] = cand;
		}
	}

	/* 2. Backward pass from verified EOI marker (row total_rows - 1) */
	if (has_end && n <= total_rows) {
		int last = n - 1;
		int last_row = total_rows - 1;

		if (segs[last].rst_mod == -1) {
			if (last_row == 0 && segs[last].max_lost_rsts < 8)
				bwd[last] = 0;
		} else if (segs[last].rst_mod >= 0) {
			int want_mod = (segs[last].rst_mod + 1) % 8;
			int step = ((last_row - want_mod) % 8 + 8) % 8;

			if (step <= segs[last].max_lost_rsts && step + 8 > segs[last].max_lost_rsts) {
				int cand = last_row - step;

				if (cand >= 1 && cand < total_rows)
					bwd[last] = cand;
			}
		}

		for (int i = last - 1; i >= 0; i--) {
			int next = bwd[i + 1];

			if (next <= 0)
				break;
			int max_k = 1 + segs[i].max_lost_rsts;

			if (segs[i].rst_mod == -1) {
				int step = next;

				if (step >= 1 && step <= max_k && step + 8 > max_k)
					bwd[i] = 0;
				break;
			}
			if (segs[i].rst_mod < 0)
				break;
			int want_mod = (segs[i].rst_mod + 1) % 8;
			int step = ((next - want_mod) % 8 + 8) % 8;

			if (step == 0)
				step = 8;
			if (step > max_k || step + 8 <= max_k)
				break;
			int cand = next - step;

			if (cand < 1 || cand >= next)
				break;
			bwd[i] = cand;
		}
	}

	/* 3. Merge forward & backward proven rows */
	int max_fwd_idx = -1, max_fwd_row = -1;

	for (int i = 0; i < n; i++) {
		int f = fwd[i], b = bwd[i];

		if (f >= 0 && b >= 0) {
			if (f == b) {
				out_rows[i] = f;
				max_fwd_idx = i;
				max_fwd_row = f;
			}
		} else if (f >= 0) {
			out_rows[i] = f;
			max_fwd_idx = i;
			max_fwd_row = f;
		}
	}
	for (int i = 0; i < n; i++) {
		if (out_rows[i] >= 0 || bwd[i] < 0)
			continue;
		if (i > max_fwd_idx && bwd[i] > max_fwd_row)
			out_rows[i] = bwd[i];
	}

	free(fwd);
	free(bwd);
}

static void record_frame_stats_locked(struct esbv_video_stream *d, int slices, int64_t now_ms)
{
	d->frames_decoded++;
	d->last_slices = slices;
	d->last_frame_ms = now_ms;

	if (d->frame_time_count >= MAX_FRAME_TIMES) {
		memmove(&d->frame_times[0], &d->frame_times[1],
			(MAX_FRAME_TIMES - 1) * sizeof(d->frame_times[0]));
		d->frame_time_count = MAX_FRAME_TIMES - 1;
	}
	d->frame_times[d->frame_time_count++] = now_ms;

	int64_t cutoff = now_ms - 6000;
	int trim = 0;

	while (trim < d->frame_time_count && d->frame_times[trim] < cutoff)
		trim++;
	if (trim > 0) {
		memmove(&d->frame_times[0], &d->frame_times[trim],
			(size_t)(d->frame_time_count - trim) * sizeof(d->frame_times[0]));
		d->frame_time_count -= trim;
	}
}

static int estimate_raw_jpeg_bytes_locked(const struct esbv_video_stream *d, int rows)
{
	size_t n = d->full_hdr_len + 2;

	if (rows > 1)
		n += (size_t)(rows - 1) * 2;
	for (int r = 0; r < rows && r < d->slice_rows; r++) {
		if (d->slice_cache[r].len > 0)
			n += d->slice_cache[r].len;
		else
			n += d->black_row_len;
	}
	return (int)n;
}

static uint8_t *stitch_raw_jpeg_locked(const struct esbv_video_stream *d, int rows, size_t *out_len)
{
	size_t total = (size_t)estimate_raw_jpeg_bytes_locked(d, rows);
	uint8_t *buf = malloc(total + 16);

	if (!buf)
		return NULL;
	size_t pos = 0;

	memcpy(buf + pos, d->full_hdr, d->full_hdr_len);
	pos += d->full_hdr_len;
	for (int r = 0; r < rows && r < d->slice_rows; r++) {
		if (r > 0) {
			buf[pos++] = 0xFF;
			buf[pos++] = (uint8_t)(0xD0 + ((r - 1) % 8));
		}
		if (d->slice_cache[r].data && d->slice_cache[r].len > 0) {
			memcpy(buf + pos, d->slice_cache[r].data, d->slice_cache[r].len);
			pos += d->slice_cache[r].len;
		} else if (d->black_row_slice && d->black_row_len > 0) {
			memcpy(buf + pos, d->black_row_slice, d->black_row_len);
			pos += d->black_row_len;
		}
	}
	buf[pos++] = 0xFF;
	buf[pos++] = 0xD9;
	*out_len = pos;
	return buf;
}

static void loss_win_add_locked(struct esbv_video_stream *d, int64_t now_ms,
				uint32_t exp_delta, uint32_t rec_delta)
{
	int64_t sec = now_ms / 1000;

	if (sec <= 0)
		sec = 1;
	int idx = (int)(sec % LOSS_WIN_BUCKETS);

	if (idx < 0)
		idx += LOSS_WIN_BUCKETS;
	if (d->loss_win[idx].sec != sec) {
		d->loss_win[idx].sec = sec;
		d->loss_win[idx].expected = 0;
		d->loss_win[idx].received = 0;
	}
	d->loss_win[idx].expected += exp_delta;
	d->loss_win[idx].received += rec_delta;
	if (sec > d->loss_win_last_sec)
		d->loss_win_last_sec = sec;
}

static void loss_win_recover_locked(struct esbv_video_stream *d)
{
	if (d->loss_win_last_sec <= 0)
		return;
	int best = -1;
	int64_t best_sec = -1;
	int64_t cutoff = d->loss_win_last_sec - LOSS_WIN_BUCKETS;

	for (int i = 0; i < LOSS_WIN_BUCKETS; i++) {
		struct loss_bucket *b = &d->loss_win[i];

		if (b->sec > cutoff && b->sec <= d->loss_win_last_sec &&
		    b->received < b->expected && b->sec > best_sec) {
			best_sec = b->sec;
			best = i;
		}
	}
	if (best >= 0)
		d->loss_win[best].received++;
}

static void flush_audio_burst_locked(struct esbv_video_stream *d)
{
	if (!d->audio_burst_active)
		return;
	d->audio_burst_active = 0;
	if (d->audio_sub_count <= 0 || !d->audio_cb || d->audio_exp_pkts <= 0)
		return;
	int cnt = d->audio_exp_pkts;

	if (cnt > AUDIO_MAX_PKTS)
		cnt = AUDIO_MAX_PKTS;
	size_t out_n = 0;

	for (int s = 0; s < cnt; s++) {
		size_t off = (s == 0) ? 0u : (23u + (size_t)(s - 1) * 31u);
		size_t n = (s == 0) ? 23u : 31u;

		if ((d->audio_slot_mask & (1ull << (unsigned)s)) != 0u) {
			for (size_t k = 0; k < n && out_n < AUDIO_MAX_SAMPLES; k++)
				d->audio_emit_pcm[out_n++] = esbv_alaw_to_pcm16(d->audio_burst_raw[off + k]);
		} else {
			/* Fill missing burst packet with zero PCM silence to prevent glitching. */
			for (size_t k = 0; k < n && out_n < AUDIO_MAX_SAMPLES; k++)
				d->audio_emit_pcm[out_n++] = 0;
		}
	}
	d->audio_emit_samples = out_n;
}

static void update_active_q_hdr_only_locked(struct esbv_video_stream *d, uint8_t new_level)
{
	int new_q = esbv_quality_for_camera_level(new_level, d->params.quality);

	d->active_q_level = new_level;
	d->active_quality = new_q;
	d->full_hdr_len = esbv_build_jpeg_header(d->params.width, d->params.height,
						 d->params.dri, new_q,
						 d->full_hdr, sizeof(d->full_hdr));
	uint8_t *new_blk = NULL;
	size_t new_blk_len = 0;

	if (esbv_build_black_row_slice(d->params.width, new_q, &new_blk, &new_blk_len)) {
		free(d->black_row_slice);
		d->black_row_slice = new_blk;
		d->black_row_len = new_blk_len;
	}
}

static void transcode_stale_rows_locked(struct esbv_video_stream *d, int old_q,
					uint8_t new_level, int new_q)
{
	if (old_q == new_q) {
		for (int r = 0; r < d->slice_rows; r++) {
			if (d->slice_cache[r].len > 0)
				d->slice_cache[r].q_level = new_level;
		}
		return;
	}
	int mcus_per_row = d->params.width / 16;

	for (int r = 0; r < d->slice_rows; r++) {
		struct cached_slice *sc = &d->slice_cache[r];

		if (!sc->data || sc->len == 0 || sc->q_level == new_level)
			continue;
		int src_q = sc->q_level ? esbv_quality_for_camera_level(sc->q_level, old_q) : old_q;
		uint8_t *tc = NULL;
		size_t tc_len = 0;

		if (esbv_transcode_slice_420(sc->data, sc->len, mcus_per_row, src_q,
					     mcus_per_row, new_q, &tc, &tc_len)) {
			free(sc->data);
			sc->data = tc;
			sc->len = tc_len;
			sc->q_level = new_level;
		}
	}
	d->latest_stale = 1;
}

static void switch_active_q_level_locked(struct esbv_video_stream *d, uint8_t new_level)
{
	int old_q = d->active_quality;
	int new_q = esbv_quality_for_camera_level(new_level, d->params.quality);

	update_active_q_hdr_only_locked(d, new_level);
	transcode_stale_rows_locked(d, old_q, new_level, new_q);
}

static int cache_lossless_rows_locked(struct esbv_video_stream *d, const uint8_t *scan,
				      size_t scan_len, uint8_t q_level, int64_t now_ms)
{
	int row_idx = 0;
	size_t start = 0;

	for (size_t i = 0; i + 1 < scan_len && row_idx < d->slice_rows; i++) {
		if (scan[i] == 0xFF && scan[i + 1] >= 0xD0 && scan[i + 1] <= 0xD7) {
			size_t slen = i - start;
			uint8_t *cp = malloc(slen ? slen : 1);

			if (cp) {
				if (slen)
					memcpy(cp, scan + start, slen);
				free(d->slice_cache[row_idx].data);
				d->slice_cache[row_idx].data = cp;
				d->slice_cache[row_idx].len = slen;
				d->slice_cache[row_idx].clean = 1;
				d->slice_cache[row_idx].q_level = q_level;
				d->slice_cache[row_idx].updated_ms = now_ms;
			}
			row_idx++;
			start = i + 2;
			i++;
		}
	}
	if (row_idx < d->slice_rows && start < scan_len) {
		size_t slen = scan_len - start;
		uint8_t *cp = malloc(slen);

		if (cp) {
			memcpy(cp, scan + start, slen);
			free(d->slice_cache[row_idx].data);
			d->slice_cache[row_idx].data = cp;
			d->slice_cache[row_idx].len = slen;
			d->slice_cache[row_idx].clean = 1;
			d->slice_cache[row_idx].q_level = q_level;
			d->slice_cache[row_idx].updated_ms = now_ms;
		}
		row_idx++;
	}
	return row_idx;
}

static void bv_append(struct byte_vec *v, const uint8_t *src, size_t n)
{
	if (!n || v->oom)
		return;
	if (n > (size_t)-1 - v->len) {
		v->oom = 1;
		return;
	}
	if (v->len + n > v->cap) {
		size_t need = v->len + n;
		size_t ncap = v->cap ? v->cap : 512;

		while (ncap < need) {
			if (ncap > (size_t)-1 / 2) {
				ncap = need;
				break;
			}
			ncap *= 2;
		}
		uint8_t *p = realloc(v->data, ncap);

		if (!p) {
			v->oom = 1;
			return;
		}
		v->data = p;
		v->cap = ncap;
	}
	memcpy(v->data + v->len, src, n);
	v->len += n;
}

static uint64_t process_frame_locked(struct esbv_video_stream *d,
				     const struct frame_pkt_slot *slots, int slot_count,
				     int has_start_anchor, int has_end_anchor,
				     int short_tdm_frame, uint8_t frame_q_level,
				     int expected_frame_pkts, int64_t now_ms, int count_stats)
{
	if (slot_count <= 0 || (!has_start_anchor && !has_end_anchor))
		return 0;

	if (frame_q_level == 0)
		frame_q_level = d->active_q_level;

	int span_verified = 0;
	int span_short = short_tdm_frame;

	if (has_start_anchor && has_end_anchor && expected_frame_pkts > 0) {
		int actual_span = slots[slot_count - 1].unw_seq;
		int diff = actual_span - expected_frame_pkts;

		if (diff < 0)
			diff = -diff;
		if (diff <= 16) {
			span_verified = 1;
			span_short = 0;
		} else if (actual_span < expected_frame_pkts - 64) {
			span_short = 1;
		}
	}

	int rows = d->slice_rows > 0 ? d->slice_rows : 17;

	/* Fast path: 100% lossless full frame from 5a5a5a5a to FF D9 */
	if (has_start_anchor && has_end_anchor && !span_short) {
		int lossless = (slots[0].unw_seq == 0) && (!slots[0].dt_mismatch || span_verified);

		for (int i = 1; i < slot_count && lossless; i++) {
			if ((slots[i].dt_mismatch && !span_verified) ||
			    slots[i].unw_seq != slots[i - 1].unw_seq + 1)
				lossless = 0;
		}
		if (lossless) {
			size_t raw_len = 0;

			for (int i = 0; i < slot_count; i++)
				raw_len += slots[i].len;
			if (raw_len > 1000) {
				if (raw_len > d->scratch_scan_cap) {
					size_t ncap = d->scratch_scan_cap ? d->scratch_scan_cap : 16384;

					while (ncap < raw_len)
						ncap *= 2;
					uint8_t *nb = realloc(d->scratch_scan, ncap);

					if (nb) {
						d->scratch_scan = nb;
						d->scratch_scan_cap = ncap;
					}
				}
				uint8_t *scan = (raw_len <= d->scratch_scan_cap) ? d->scratch_scan : NULL;

				if (scan) {
					size_t pos = 0;

					for (int i = 0; i < slot_count; i++) {
						memcpy(scan + pos, slots[i].data, slots[i].len);
						pos += slots[i].len;
					}
					if (esbv_validate_jpeg_scan(scan, raw_len)) {
						int old_q = d->active_quality;
						int q_changed = (frame_q_level != 0 &&
								 frame_q_level != d->active_q_level);

						if (q_changed)
							update_active_q_hdr_only_locked(d, frame_q_level);
						int filled = cache_lossless_rows_locked(d, scan, raw_len,
											d->active_q_level, now_ms);
						/* Only transcode cached rows if lossless frame did NOT overwrite all rows */
						if (q_changed && filled < d->slice_rows)
							transcode_stale_rows_locked(d, old_q, d->active_q_level,
										    d->active_quality);
						uint64_t notify_seq = 0;

						if (count_stats) {
							record_frame_stats_locked(d, rows, now_ms);
							size_t jlen = d->full_hdr_len + raw_len + 2;

							if (d->sub_count == 0) {
								d->last_frame_bytes = (int)jlen;
								d->latest_stale = 1;
							} else {
								uint8_t *jpg = malloc(jlen);

								if (jpg) {
									memcpy(jpg, d->full_hdr, d->full_hdr_len);
									memcpy(jpg + d->full_hdr_len, scan, raw_len);
									jpg[d->full_hdr_len + raw_len] = 0xFF;
									jpg[d->full_hdr_len + raw_len + 1] = 0xD9;
									free(d->latest_jpeg);
									d->latest_jpeg = jpg;
									d->latest_jpeg_len = jlen;
									d->last_frame_bytes = (int)jlen;
									d->latest_stale = 0;
									notify_seq = d->frames_decoded;
								}
							}
						} else {
							d->latest_stale = 1;
						}
						return notify_seq;
					}
				}
			}
		}
	}

	if (frame_q_level != 0 && frame_q_level != d->active_q_level)
		switch_active_q_level_locked(d, frame_q_level);

	int mcus_per_row = d->params.width / 16;
	int min_row_bytes = mcus_per_row * 4 + 2;

	if (min_row_bytes < 18)
		min_row_bytes = 18;
	int eff_min_row_bytes = min_row_bytes;

	if (expected_frame_pkts >= 200) {
		int avg_row_bytes = (expected_frame_pkts * 31) / rows;
		int cand = (avg_row_bytes * 45) / 100;

		if (cand > eff_min_row_bytes)
			eff_min_row_bytes = cand;
	}
	int clean_obs_count = 0, min_clean_obs = 0;

	for (int r = 0; r < d->slice_rows; r++) {
		if (d->slice_cache[r].clean && (int)d->slice_cache[r].len >= min_row_bytes) {
			clean_obs_count++;
			if (min_clean_obs == 0 || (int)d->slice_cache[r].len < min_clean_obs)
				min_clean_obs = (int)d->slice_cache[r].len;
		}
	}
	if (clean_obs_count >= 4) {
		if (expected_frame_pkts < 200) {
			int cand = (min_clean_obs * 80) / 100;

			if (cand > eff_min_row_bytes)
				eff_min_row_bytes = cand;
		} else {
			int cap_bytes = (min_clean_obs * 85) / 100;

			if (cap_bytes < min_row_bytes)
				cap_bytes = min_row_bytes;
			if (eff_min_row_bytes > cap_bytes)
				eff_min_row_bytes = cap_bytes;
		}
	}

	/* Extract RST-delimited segments */
	int seg_cap = 32;
	int seg_count = 0;
	struct esbv_rst_seg *segs = calloc((size_t)seg_cap, sizeof(*segs));

	if (!segs)
		return 0;

	int cur_rst = has_start_anchor ? -1 : -2;
	int cur_start_pkt = slots[0].unw_seq;
	int cur_clean = has_start_anchor && (slots[0].unw_seq == 0);
	int cur_max_lost = 0;
	struct byte_vec cur_buf = d->scratch_seg_buf;

	cur_buf.len = 0;
	cur_buf.oom = 0;
	uint8_t *cur_prefix = NULL;
	size_t cur_prefix_len = 0;
	int prefix_frozen = !cur_clean;
	uint8_t prev_last_byte = 0;
	int has_prev = 0;

#define EMIT_SEG(END_PKT, TERM) do { \
	if (cur_rst != -2) { \
		if (seg_count >= seg_cap) { \
			int ncap = seg_cap * 2; \
			struct esbv_rst_seg *ns = realloc(segs, (size_t)ncap * sizeof(*ns)); \
			if (ns) { \
				segs = ns; \
				seg_cap = ncap; \
			} \
		} \
		if (seg_count < seg_cap) { \
			uint8_t *full_cp = malloc(cur_buf.len ? cur_buf.len : 1); \
			if (full_cp) { \
				if (cur_buf.len) \
					memcpy(full_cp, cur_buf.data, cur_buf.len); \
				uint8_t *pref_cp = NULL; \
				size_t pref_len = 0; \
				if (!prefix_frozen) { \
					pref_cp = malloc(cur_buf.len ? cur_buf.len : 1); \
					if (pref_cp && cur_buf.len) \
						memcpy(pref_cp, cur_buf.data, cur_buf.len); \
					pref_len = pref_cp ? cur_buf.len : 0; \
				} else { \
					pref_cp = cur_prefix; \
					pref_len = cur_prefix_len; \
					cur_prefix = NULL; \
					cur_prefix_len = 0; \
				} \
				segs[seg_count++] = (struct esbv_rst_seg){ \
					.unw_pkt = cur_start_pkt, \
					.end_pkt = (END_PKT), \
					.rst_mod = cur_rst, \
					.clean = cur_clean, \
					.terminated = (TERM), \
					.max_lost_rsts = cur_max_lost, \
					.prefix_data = pref_cp, \
					.prefix_len = pref_len, \
					.data = full_cp, \
					.data_len = cur_buf.len, \
				}; \
			} \
		} \
	} \
	free(cur_prefix); \
	cur_prefix = NULL; \
	cur_prefix_len = 0; \
} while (0)

	for (int si = 0; si < slot_count; si++) {
		const struct frame_pkt_slot *sl = &slots[si];
		const uint8_t *b = sl->data;
		size_t blen = sl->len;

		int wrap_unverified = sl->tdm_wrap &&
				      (span_short || (!has_start_anchor && !span_verified));
		int past_expected = has_start_anchor && expected_frame_pkts > 0 &&
				    sl->unw_seq > expected_frame_pkts + 16;
		int ambig = (sl->dt_mismatch && !span_verified) || wrap_unverified || past_expected;
		int contiguous = (si > 0) && !ambig && (sl->unw_seq == slots[si - 1].unw_seq + 1);

		if (si > 0 && !contiguous) {
			if (!prefix_frozen) {
				free(cur_prefix);
				cur_prefix = malloc(cur_buf.len ? cur_buf.len : 1);
				if (cur_prefix && cur_buf.len)
					memcpy(cur_prefix, cur_buf.data, cur_buf.len);
				cur_prefix_len = cur_prefix ? cur_buf.len : 0;
				prefix_frozen = 1;
			}
			cur_clean = 0;
			if (ambig) {
				cur_max_lost += 100;
			} else {
				int gap = sl->unw_seq - slots[si - 1].unw_seq - 1;

				if (gap > 0)
					cur_max_lost += 1 + (gap * 31 + 2) / eff_min_row_bytes;
				else
					cur_max_lost += 1;
			}
		}

		/* Boundary FF -> D0..D7 across consecutive packets */
		if (has_prev && contiguous && prev_last_byte == 0xFF &&
		    blen > 0 && b[0] >= 0xD0 && b[0] <= 0xD7) {
			if (cur_buf.len > 0 && cur_buf.data[cur_buf.len - 1] == 0xFF)
				cur_buf.len--;
			EMIT_SEG(sl->unw_seq, 1);
			cur_rst = (int)(b[0] - 0xD0);
			cur_start_pkt = sl->unw_seq;
			cur_clean = 1;
			cur_max_lost = 0;
			prefix_frozen = 0;
			cur_buf.len = 0;
			b++;
			blen--;
		}

		size_t start = 0;

		for (size_t k = 0; k + 1 < blen; k++) {
			if (b[k] == 0xFF && b[k + 1] >= 0xD0 && b[k + 1] <= 0xD7) {
				bv_append(&cur_buf, b + start, k - start);
				EMIT_SEG(sl->unw_seq, 1);
				cur_rst = (int)(b[k + 1] - 0xD0);
				cur_start_pkt = sl->unw_seq;
				cur_clean = 1;
				cur_max_lost = 0;
				prefix_frozen = 0;
				cur_buf.len = 0;
				start = k + 2;
				k++;
			}
		}
		if (start < blen)
			bv_append(&cur_buf, b + start, blen - start);
		if (sl->len > 0) {
			prev_last_byte = sl->data[sl->len - 1];
			has_prev = 1;
		} else {
			has_prev = 0;
		}
	}
	if (cur_buf.len > 0)
		EMIT_SEG(slots[slot_count - 1].unw_seq, has_end_anchor);

#undef EMIT_SEG

	d->scratch_seg_buf = cur_buf;
	d->scratch_seg_buf.len = 0;
	free(cur_prefix);

	uint64_t notify_seq = 0;

	if (seg_count > 0) {
		int *row_map = malloc((size_t)seg_count * sizeof(int));

		if (row_map) {
			esbv_assign_rows_dual_anchor(segs, seg_count,
						     has_start_anchor, has_end_anchor,
						     rows, row_map);
			int updated = 0;

			for (int i = 0; i < seg_count; i++) {
				int row_idx = row_map[i];

				if (row_idx < 0 || row_idx >= d->slice_rows)
					continue;
				const struct esbv_rst_seg *seg = &segs[i];

				/* Case 1: complete contiguous terminated slice */
				if (seg->clean && seg->terminated) {
					if (seg->data_len >= 16) {
						size_t slen = 0;
						uint8_t *san = sanitize_slice_copy(seg->data,
										   seg->data_len,
										   &slen);
						if (san) {
							int mcus = 0, rem = 0, inv = 0;

							esbv_count_clean_mcus_420(san, slen,
										  mcus_per_row + 2,
										  &mcus, &rem, &inv);
							if (!inv && mcus == mcus_per_row && rem <= 7) {
								free(d->slice_cache[row_idx].data);
								d->slice_cache[row_idx].data = san;
								d->slice_cache[row_idx].len = slen;
								d->slice_cache[row_idx].clean = 1;
								d->slice_cache[row_idx].q_level = d->active_q_level;
								d->slice_cache[row_idx].updated_ms = now_ms;
								updated++;
								san = NULL;
							}
							free(san);
						}
					}
					continue;
				}

				/* Case 2: lossless bit-level MCU-prefix partial-row recovery */
				struct cached_slice *cached = &d->slice_cache[row_idx];
				int allow_partial = !cached->clean ||
						    (now_ms - cached->updated_ms > 800);

				if (allow_partial && seg->prefix_len >= 32 &&
				    (cached->len == 0 || cached->q_level == d->active_q_level)) {
					size_t plen = 0;
					uint8_t *san_p = sanitize_slice_copy(seg->prefix_data,
									     seg->prefix_len, &plen);
					if (san_p) {
						int mcus = 0, rem = 0, inv = 0;

						esbv_count_clean_mcus_420(san_p, plen, mcus_per_row,
									  &mcus, &rem, &inv);
						if (!inv && mcus >= 4) {
							int safe_mcus = mcus - 2;

							if (safe_mcus >= mcus_per_row)
								safe_mcus = mcus_per_row - 1;
							if (safe_mcus >= 2) {
								const uint8_t *prev_row = cached->len ? cached->data : d->black_row_slice;
								size_t prev_len = cached->len ? cached->len : d->black_row_len;
								uint8_t *spliced = NULL;
								size_t spliced_len = 0;

								if (esbv_splice_mcus_420(san_p, plen,
											 prev_row, prev_len,
											 safe_mcus, mcus_per_row,
											 &spliced, &spliced_len)) {
									free(cached->data);
									cached->data = spliced;
									cached->len = spliced_len;
									cached->clean = 0;
									cached->q_level = d->active_q_level;
									cached->updated_ms = now_ms;
									updated++;
								}
							}
						}
						free(san_p);
					}
				}
			}

			if (updated > 0) {
				if (!count_stats) {
					d->latest_stale = 1;
				} else if (d->sub_count == 0) {
					record_frame_stats_locked(d, updated, now_ms);
					d->last_frame_bytes = estimate_raw_jpeg_bytes_locked(d, rows);
					d->latest_stale = 1;
				} else {
					size_t jlen = 0;
					uint8_t *jpg = stitch_raw_jpeg_locked(d, rows, &jlen);

					if (jpg) {
						record_frame_stats_locked(d, updated, now_ms);
						free(d->latest_jpeg);
						d->latest_jpeg = jpg;
						d->latest_jpeg_len = jlen;
						d->last_frame_bytes = (int)jlen;
						d->latest_stale = 0;
						notify_seq = d->frames_decoded;
					}
				}
			}
			free(row_map);
		}
	}

	for (int i = 0; i < seg_count; i++) {
		free(segs[i].data);
		free(segs[i].prefix_data);
	}
	free(segs);
	return notify_seq;
}

static int viewer_active_locked(const struct esbv_video_stream *d, int64_t now_ms)
{
	if (d->sub_count > 0)
		return 1;
	return d->last_viewer_ms > 0 && (now_ms - d->last_viewer_ms) < VIEWER_ACTIVE_TTL_MS;
}

static void materialize_idle_frames_locked(struct esbv_video_stream *d)
{
	if (d->idle_pending_count == 0)
		return;
	for (int i = 0; i < d->idle_pending_count; i++) {
		struct pending_idle_frame *pf = &d->idle_pending[i];

		process_frame_locked(d, pf->slots, pf->slot_count,
				     pf->has_start_anchor, pf->has_end_anchor,
				     pf->short_tdm_frame, pf->frame_q_level,
				     pf->expected_frame_pkts, pf->now_ms, 0);
		free_idle_frame(pf);
	}
	d->idle_pending_count = 0;
}

static void flush_expired_pending_eoi_locked(struct esbv_video_stream *d, int64_t now_ms);

static void ensure_latest_jpeg_locked(struct esbv_video_stream *d)
{
	flush_expired_pending_eoi_locked(d, esbv_now_utc_ms());
	materialize_idle_frames_locked(d);
	if (!d->latest_stale || d->frames_decoded == 0 || d->slice_rows <= 0)
		return;
	size_t jlen = 0;
	uint8_t *jpg = stitch_raw_jpeg_locked(d, d->slice_rows, &jlen);

	if (jpg) {
		free(d->latest_jpeg);
		d->latest_jpeg = jpg;
		d->latest_jpeg_len = jlen;
		d->last_frame_bytes = (int)jlen;
		d->latest_stale = 0;
	}
}

static uint64_t finalize_frame_locked(struct esbv_video_stream *d, int64_t now_ms,
				      int has_end_anchor)
{
	if (d->cur_slot_count == 0)
		return 0;
	if (!d->has_start_anchor && !has_end_anchor)
		return 0;

	/* Idle-viewer fast path */
	if (!viewer_active_locked(d, now_ms)) {
		size_t raw_bytes = d->full_hdr_len + 2;

		for (int i = 0; i < d->cur_slot_count; i++)
			raw_bytes += d->cur_slots[i].len;
		struct frame_pkt_slot *cp = malloc((size_t)d->cur_slot_count * sizeof(*cp));

		if (cp) {
			memcpy(cp, d->cur_slots, (size_t)d->cur_slot_count * sizeof(*cp));
			struct pending_idle_frame pf = {
				.has_start_anchor = d->has_start_anchor,
				.has_end_anchor = has_end_anchor,
				.short_tdm_frame = d->short_tdm_frame,
				.frame_q_level = d->frame_q_level,
				.expected_frame_pkts = d->expected_frame_pkts,
				.now_ms = now_ms,
				.slots = cp,
				.slot_count = d->cur_slot_count,
			};
			if (d->idle_pending_count >= MAX_IDLE_PENDING) {
				free_idle_frame(&d->idle_pending[0]);
				memmove(&d->idle_pending[0], &d->idle_pending[1],
					(MAX_IDLE_PENDING - 1) * sizeof(d->idle_pending[0]));
				d->idle_pending[MAX_IDLE_PENDING - 1] = pf;
			} else {
				d->idle_pending[d->idle_pending_count++] = pf;
			}
		}
		int rows = d->slice_rows > 0 ? d->slice_rows : 17;

		record_frame_stats_locked(d, rows, now_ms);
		d->last_frame_bytes = (int)raw_bytes;
		d->latest_stale = 1;
		return 0;
	}

	return process_frame_locked(d, d->cur_slots, d->cur_slot_count,
				    d->has_start_anchor, has_end_anchor,
				    d->short_tdm_frame, d->frame_q_level,
				    d->expected_frame_pkts, now_ms, 1);
}

static void reset_cur_frame_locked(struct esbv_video_stream *d)
{
	d->has_frame = 0;
	d->has_start_anchor = 0;
	d->short_tdm_frame = 0;
	d->frame_q_level = 0;
	d->frame_start_seq = 0;
	d->expected_frame_pkts = 0;
	d->cur_slot_count = 0;
	d->pending_eoi = 0;
	d->pending_eoi_ms = 0;
	d->pending_eoi_mono_ms = 0;
}

static inline uint8_t wire_seq_for_unw(uint8_t start_seq, int unw_seq)
{
	return (uint8_t)(1 + (((int)start_seq - 1 + unw_seq) % 254));
}

static int frame_hole_count_locked(const struct esbv_video_stream *d)
{
	if (!d->has_frame || d->cur_slot_count <= 0)
		return 0;
	int span = d->cur_slots[d->cur_slot_count - 1].unw_seq - d->cur_slots[0].unw_seq + 1;

	return span > d->cur_slot_count ? (span - d->cur_slot_count) : 0;
}

static int find_slot_pos_locked(const struct esbv_video_stream *d, int unw_seq, int *out_found)
{
	int lo = 0, hi = d->cur_slot_count;

	while (lo < hi) {
		int mid = lo + (hi - lo) / 2;

		if (d->cur_slots[mid].unw_seq < unw_seq)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (out_found)
		*out_found = (lo < d->cur_slot_count && d->cur_slots[lo].unw_seq == unw_seq);
	return lo;
}

static int slot_has_wire_seq_locked(const struct esbv_video_stream *d, uint8_t seq)
{
	if (!d->has_frame || d->cur_slot_count <= 0 || seq < 1 || seq > 254)
		return 0;
	if (d->frame_start_seq < 1 || d->frame_start_seq > 254)
		return 0;
	int max_unw = d->cur_slots[d->cur_slot_count - 1].unw_seq;
	int base_u = esbv_seq_delta_254(d->frame_start_seq, seq, NULL);

	for (int u = base_u; u <= max_unw; u += 254) {
		int found = 0;
		int pos = find_slot_pos_locked(d, u, &found);

		if (found && d->cur_slots[pos].wire_seq == seq)
			return 1;
	}
	return 0;
}

/*
 * Selective ARQ retransmission harvester:
 * Maps a late/retransmitted packet's wire seq (1..254) to a unique/recent
 * missing unw_seq hole in cur_slots[] and inserts it in sorted order.
 * Returns 1 if harvested into a hole, 0 otherwise (never corrupts existing slots).
 */
static int try_harvest_arq_locked(struct esbv_video_stream *d, const struct decoded_pkt *dp,
				  int allow_broad)
{
	if (!d->has_frame || d->cur_slot_count < 2 || d->cur_slot_count >= MAX_FRAME_SLOTS)
		return 0;
	if (dp->is_video || dp->is_audio)
		return 0;
	if (d->frame_start_seq < 1 || d->frame_start_seq > 254 || dp->seq < 1 || dp->seq > 254)
		return 0;
	if (frame_hole_count_locked(d) <= 0)
		return 0;
	/* Never stuff an EOI marker packet into an interior frame hole */
	if (find_eoi(dp->data, 31) >= 0)
		return 0;

	int min_unw = d->cur_slots[0].unw_seq;
	int max_unw = d->cur_slots[d->cur_slot_count - 1].unw_seq;
	int base_u = esbv_seq_delta_254(d->frame_start_seq, dp->seq, NULL);

	int total_matches = 0;
	int last_u = -1, last_ins = -1;
	int recent_matches = 0;
	int recent_u = -1, recent_ins = -1;

	for (int u = base_u; u < max_unw; u += 254) {
		if (u <= min_unw)
			continue;
		int found = 0;
		int ins = find_slot_pos_locked(d, u, &found);

		if (found || ins <= 0 || ins >= d->cur_slot_count)
			continue;
		/* Verify neighboring slots agree with the frame's mod-254 phase */
		if (wire_seq_for_unw(d->frame_start_seq, d->cur_slots[ins - 1].unw_seq) !=
		    d->cur_slots[ins - 1].wire_seq)
			continue;
		if (wire_seq_for_unw(d->frame_start_seq, d->cur_slots[ins].unw_seq) !=
		    d->cur_slots[ins].wire_seq)
			continue;

		total_matches++;
		last_u = u;
		last_ins = ins;
		if (max_unw - u <= 16) {
			recent_matches++;
			recent_u = u;
			recent_ins = ins;
		}
	}

	int chosen_u = -1;
	int chosen_ins = -1;

	if (total_matches == 1) {
		if (allow_broad || (max_unw - last_u <= 16)) {
			chosen_u = last_u;
			chosen_ins = last_ins;
		}
	} else if (total_matches > 1 && !d->pending_eoi && recent_matches == 1) {
		chosen_u = recent_u;
		chosen_ins = recent_ins;
	}
	if (chosen_u < 0 || chosen_ins <= 0 || chosen_ins >= d->cur_slot_count)
		return 0;

	memmove(&d->cur_slots[chosen_ins + 1], &d->cur_slots[chosen_ins],
		(size_t)(d->cur_slot_count - chosen_ins) * sizeof(d->cur_slots[0]));
	struct frame_pkt_slot *sl = &d->cur_slots[chosen_ins];

	sl->unw_seq = chosen_u;
	sl->dt_mismatch = 0;
	sl->tdm_wrap = (dp->seq == 1 && d->cur_slots[chosen_ins - 1].unw_seq == chosen_u - 1) ? 1 : 0;
	sl->wire_seq = dp->seq;
	sl->len = 31;
	memcpy(sl->data, dp->data, 31);
	d->cur_slot_count++;

	/* Clear gap-induced dt_mismatch on the successor slot once the hole immediately before it heals */
	if (chosen_ins + 1 < d->cur_slot_count &&
	    d->cur_slots[chosen_ins + 1].unw_seq == chosen_u + 1) {
		d->cur_slots[chosen_ins + 1].dt_mismatch = 0;
		if (sl->tdm_wrap)
			d->cur_slots[chosen_ins + 1].tdm_wrap = 0;
	}

	d->arq_recovered_pkts++;
	d->video_pkts++;
	if (d->received_pkts < d->expected_pkts)
		d->received_pkts++;
	loss_win_recover_locked(d);
	return 1;
}

static uint64_t flush_pending_eoi_locked(struct esbv_video_stream *d, int64_t now_ms)
{
	if (!d->pending_eoi)
		return 0;
	uint64_t notify_seq = 0;

	if (d->has_frame && d->cur_slot_count >= 8) {
		int64_t fms = d->pending_eoi_ms > 0 ? d->pending_eoi_ms : now_ms;

		notify_seq = finalize_frame_locked(d, fms, 1);
	}
	reset_cur_frame_locked(d);
	return notify_seq;
}

static void flush_expired_pending_eoi_locked(struct esbv_video_stream *d, int64_t now_ms)
{
	if (!d->pending_eoi || d->pending_eoi_mono_ms == 0)
		return;
	uint64_t elapsed = esbv_mono_ms() - d->pending_eoi_mono_ms;

	if (elapsed >= (uint64_t)(POST_EOI_HOLDOFF_SEC * 1000.0) + 20u)
		(void)flush_pending_eoi_locked(d, now_ms);
}

/* Detect back-to-back missed-SOF JPEG Huffman entropy packets leaking into an incomplete
 * G.711 A-law audio burst on the same channel. Uniform random JPEG bytes decode under A-law
 * to white full-scale companded noise (rms > 5500, |r1| < 0.42, |r2| < 0.42, >= 5 opposite-sign
 * > 8000 jumps), whereas voice, quiet rooms, constant rail, and all pure tones 0..4 kHz have
 * max(|r1|, |r2|) >= 0.50 or low RMS. */
static int alaw_pkt_is_jpeg_entropy(const uint8_t data[31])
{
	int32_t s[31];
	int64_t sum_sq = 0, e1 = 0, c1 = 0, e2 = 0, c2 = 0;
	int flips = 0;

	for (int i = 0; i < 31; i++) {
		int32_t v = (int32_t)esbv_alaw_to_pcm16(data[i]);

		s[i] = v;
		sum_sq += (int64_t)v * (int64_t)v;
	}
	/* rms > 5500 => sum_sq / 31 > 30,250,000 => sum_sq > 937,750,000 */
	if (sum_sq <= 937750000LL)
		return 0;
	for (int i = 0; i < 30; i++) {
		int64_t a = s[i], b = s[i + 1];

		e1 += a * a + b * b;
		c1 += a * b;
		if (((s[i] ^ s[i + 1]) < 0) && (llabs(a - b) > 8000))
			flips++;
	}
	if (flips < 5 || e1 <= 0)
		return 0;
	if (2.0 * fabs((double)c1) >= 0.42 * (double)e1)
		return 0;
	for (int i = 0; i < 29; i++) {
		int64_t a = s[i], b = s[i + 2];

		e2 += a * a + b * b;
		c2 += a * b;
	}
	if (e2 <= 0)
		return 0;
	return 2.0 * fabs((double)c2) < 0.42 * (double)e2;
}

static uint64_t process_ordered_locked(struct esbv_video_stream *d, const struct decoded_pkt *dp)
{
	int64_t now_ms = dp->recv_ms > 0 ? dp->recv_ms : esbv_now_utc_ms();
	uint64_t notify_seq = 0;

	/* Post-EOI ARQ harvesting window: collect missing holes before finalizing EOI frame */
	if (d->pending_eoi) {
		if (dp->is_video || dp->is_audio) {
			uint64_t s = flush_pending_eoi_locked(d, now_ms);

			if (s)
				notify_seq = s;
		} else if (dp->ts >= d->last_eoi_ts &&
			   dp->ts - d->last_eoi_ts < POST_EOI_HOLDOFF_SEC) {
			d->last_pkt_ms = now_ms;
			if (try_harvest_arq_locked(d, dp, 1) && frame_hole_count_locked(d) == 0) {
				uint64_t s = flush_pending_eoi_locked(d, now_ms);

				if (s)
					notify_seq = s;
			}
			return notify_seq;
		} else {
			uint64_t s = flush_pending_eoi_locked(d, now_ms);

			if (s)
				notify_seq = s;
			d->wait_next_frame = 0;
		}
	}

	/* Late packet arriving past REORDER_WINDOW_SEC (dp->ts < d->last_pkt_ts):
	 * NEVER overwrite last_seq/last_pkt_ts backward or jump unw_seq; only attempt safe ARQ
	 * hole recovery inside the active frame, otherwise drop cleanly. */
	if (d->has_last_seq && dp->ts < d->last_pkt_ts) {
		if (!dp->is_video && !dp->is_audio && d->has_frame &&
		    !d->in_audio && !d->wait_next_frame &&
		    dp->ts >= d->frame_start_ts - 0.010 &&
		    !slot_has_wire_seq_locked(d, dp->seq)) {
			(void)try_harvest_arq_locked(d, dp, 1);
		}
		return notify_seq;
	}

	/* Suppress duplicate SOF (e.g. leaked mesh copy arriving mid-frame within 50 ms) BEFORE
	 * mutating last_seq / last_pkt_ts so a mid-frame duplicate SOF is a pure no-op. */
	if (dp->is_video && d->has_frame && d->has_start_anchor &&
	    d->frame_start_seq == dp->seq && fabs(dp->ts - d->frame_start_ts) <= 0.050 &&
	    d->cur_slot_count > 0 && d->cur_slots[0].len == 21 &&
	    memcmp(d->cur_slots[0].data, dp->data + 10, 21) == 0) {
		return notify_seq;
	}

	if (d->has_last_seq && !dp->is_video && !dp->is_audio) {
		double dt = dp->ts - d->last_pkt_ts;
		int wrapped = 0;
		int dseq = esbv_seq_delta_254(d->last_seq, dp->seq, &wrapped);

		if (dt >= 0.0 && dt < 0.010 && dseq == 0)
			return notify_seq;
		if (dt >= 0.0 && dt < FRAME_GAP_SPLIT_SEC && dseq >= 238) {
			if (d->has_frame && !d->in_audio && !d->wait_next_frame)
				(void)try_harvest_arq_locked(d, dp, 0);
			return notify_seq;
		}
		if (dt >= 0.0 && dt < 0.00012 && dseq > 2) {
			if (d->has_frame && !d->in_audio && !d->wait_next_frame)
				(void)try_harvest_arq_locked(d, dp, 1);
			return notify_seq;
		}
		if (dp->seq == 254 && dt >= 0.0 && dt < 0.00035 && dseq > 30) {
			if (d->has_frame && !d->in_audio && !d->wait_next_frame)
				(void)try_harvest_arq_locked(d, dp, 1);
			return notify_seq;
		}
		if (dt >= 0.0 && dt < 0.00022 && dseq > 1 &&
		    dp->channel == d->last_channel && !d->in_audio && !d->wait_next_frame) {
			if (d->has_frame) {
				if (try_harvest_arq_locked(d, dp, 1))
					return notify_seq;
				if (slot_has_wire_seq_locked(d, dp->seq))
					return notify_seq;
			}
		}
		if (d->has_frame && !d->in_audio && !d->wait_next_frame &&
		    dt >= 0.0 && dt < FRAME_GAP_SPLIT_SEC &&
		    !(wrapped && dt >= 0.006 && dt <= 0.025)) {
			int dt_pkts = (int)(dt / 0.000161 + 0.5);

			if (dseq > dt_pkts + 16) {
				if (try_harvest_arq_locked(d, dp, 1))
					return notify_seq;
			}
		}
	}

	if (d->has_last_seq && !dp->is_video && !dp->is_audio &&
	    !d->in_audio && !d->last_was_eoi && !d->wait_next_frame &&
	    dp->channel == d->last_channel) {
		double dt = dp->ts - d->last_pkt_ts;
		int wrapped = 0;
		int delta = esbv_seq_delta_254(d->last_seq, dp->seq, &wrapped);
		double max_dt = wrapped ? 0.016 : 0.008;
		int dt_pkts = (dt > 0.0) ? (int)(dt / 0.000161 + 0.5) : 0;

		/* Reject non-contiguous selective ARQ jumps (delta >> elapsed packet time)
		 * while preserving 100% of real RF burst drops (where delta ~= dt / 161 us). */
		if (dt > 0.0 && dt < max_dt && delta >= 1 && delta <= 20 && delta <= dt_pkts + 3) {
			d->expected_pkts += (uint64_t)delta;
			d->received_pkts++;
			loss_win_add_locked(d, now_ms, (uint32_t)delta, 1u);
		}
	}

	uint8_t prev_seq = d->last_seq;
	double prev_ts = d->last_pkt_ts;

	d->last_seq = dp->seq;
	d->last_pkt_ts = dp->ts;
	d->last_channel = dp->channel;
	d->last_pkt_ms = now_ms;
	d->last_was_eoi = 0;

	/* Audio burst marker (a5a5a5a5 <cnt> <~cnt> <b6> <b7> + 23 G.711 A-law samples) */
	if (dp->is_audio) {
		if (d->in_audio && dp->channel == d->audio_channel &&
		    dp->seq == d->audio_start_seq &&
		    dp->ts - d->audio_start_ts >= -0.005 &&
		    dp->ts - d->audio_start_ts < AUDIO_BURST_TIMEOUT_S) {
			d->audio_pkts++;
			return notify_seq;
		}
		if (d->audio_burst_active)
			flush_audio_burst_locked(d);
		if (d->has_frame && d->cur_slot_count >= 8)
			notify_seq = finalize_frame_locked(d, now_ms, 0);
		d->in_audio = 1;
		d->audio_start_ts = dp->ts;
		d->audio_start_seq = dp->seq;
		d->audio_channel = dp->channel;
		d->audio_exp_pkts = 0;
		d->audio_slot_mask = 0;
		if ((uint8_t)(dp->data[4] ^ dp->data[5]) == 0xffu &&
		    dp->data[4] >= 1 && dp->data[4] <= AUDIO_MAX_PKTS) {
			d->audio_exp_pkts = (int)dp->data[4];
			if (d->audio_sub_count > 0 && d->audio_cb) {
				memcpy(d->audio_burst_raw, dp->data + 8, 23);
				d->audio_slot_mask = 1ull;
				d->audio_burst_active = 1;
				if (d->audio_exp_pkts == 1)
					flush_audio_burst_locked(d);
			}
		}
		d->wait_next_frame = 0;
		reset_cur_frame_locked(d);
		d->audio_pkts++;
		return notify_seq;
	}

	/* Video frame start marker (5a5a5a5a) */
	if (dp->is_video) {
		if (d->audio_burst_active)
			flush_audio_burst_locked(d);
		if (d->has_frame && d->cur_slot_count >= 8)
			notify_seq = finalize_frame_locked(d, now_ms, 0);
		d->in_audio = 0;
		d->wait_next_frame = 0;
		d->has_frame = 1;
		d->has_start_anchor = 1;
		d->short_tdm_frame = 0;
		d->frame_q_level = 0;
		d->frame_start_seq = dp->seq;
		d->frame_start_ms = now_ms;
		d->frame_start_ts = dp->ts;
		d->unw_seq = 0;
		d->has_last_seq = 1;
		d->expected_frame_pkts = 0;

		d->cur_quality = dp->data[4];
		if ((uint8_t)(dp->data[4] ^ dp->data[5]) == 0xff &&
		    (uint8_t)(dp->data[6] ^ dp->data[7]) == 0xff) {
			int exp = (int)dp->data[4] | ((int)dp->data[6] << 8);

			if (exp >= 32 && exp <= MAX_FRAME_SLOTS) {
				d->expected_frame_pkts = exp;
				if (exp > 254 && dp->seq >= 1 && dp->seq <= 254 &&
				    (int)dp->seq + (exp % 254) > 254)
					d->short_tdm_frame = 1;
			}
		}
		if (dp->data[8] == 0xf0) {
			uint8_t hi = dp->data[9] >> 4;
			uint8_t lo = dp->data[9] & 0x0fu;

			if (hi + lo == 0x0f && hi >= 1) {
				d->frame_q_level = hi;
				d->cur_quality = dp->data[9];
			}
		}

		d->cur_slot_count = 0;
		struct frame_pkt_slot *sl = &d->cur_slots[d->cur_slot_count++];

		sl->unw_seq = 0;
		sl->dt_mismatch = 0;
		sl->tdm_wrap = 0;
		sl->wire_seq = dp->seq;
		sl->len = 21;
		memcpy(sl->data, dp->data + 10, 21);
		d->video_pkts++;
		return notify_seq;
	}

	if (d->wait_next_frame) {
		if (dp->ts - d->last_eoi_ts < POST_EOI_HOLDOFF_SEC)
			return 0;
		d->wait_next_frame = 0;
	}

	if (d->in_audio) {
		int audio_done = 0;
		double adt = dp->ts - d->audio_start_ts;

		if (dp->channel != d->audio_channel) {
			audio_done = 1;
		} else if (d->audio_exp_pkts > 0 && adt <= AUDIO_BURST_TIMEOUT_S) {
			double exp_dur = (double)d->audio_exp_pkts * 0.000180 + 0.0025;
			int aidx = esbv_seq_delta_254(d->audio_start_seq, dp->seq, NULL);

			if ((adt > exp_dur && dp->ts - prev_ts > 0.0015) ||
			    (dp->ts - prev_ts > 0.002 && (double)aidx * 0.000161 < adt - 0.004) ||
			    alaw_pkt_is_jpeg_entropy(dp->data)) {
				audio_done = 1;
			} else if (aidx >= 1 && aidx < d->audio_exp_pkts) {
				d->audio_pkts++;
				if (d->audio_burst_active && d->audio_sub_count > 0 && d->audio_cb) {
					uint64_t bit = 1ull << (unsigned)aidx;

					if ((d->audio_slot_mask & bit) == 0u) {
						memcpy(d->audio_burst_raw + 23u + (size_t)(aidx - 1) * 31u,
						       dp->data, 31);
						d->audio_slot_mask |= bit;
					}
					uint64_t full = (d->audio_exp_pkts >= 64)
							? ~0ull
							: ((1ull << (unsigned)d->audio_exp_pkts) - 1ull);

					if ((d->audio_slot_mask & full) == full)
						flush_audio_burst_locked(d);
				}
				return 0;
			} else if (adt > 0.008 && dp->ts - prev_ts > 0.002) {
				audio_done = 1;
			} else if (adt > 0.015) {
				audio_done = 1;
			} else {
				d->audio_pkts++;
				return 0;
			}
		} else if (adt > 0.008 && dp->ts - prev_ts > 0.002) {
			audio_done = 1;
		} else if (adt > AUDIO_BURST_TIMEOUT_S) {
			audio_done = 1;
		} else {
			d->audio_pkts++;
			return 0;
		}
		if (audio_done) {
			if (d->audio_burst_active)
				flush_audio_burst_locked(d);
			d->in_audio = 0;
			d->has_last_seq = 0;
		}
	}

	d->video_pkts++;

	int dt_mismatch = 0;
	int tdm_wrap = 0;

	if (!d->has_frame) {
		d->has_frame = 1;
		d->has_start_anchor = 0;
		d->short_tdm_frame = 0;
		d->frame_q_level = 0;
		d->frame_start_seq = dp->seq;
		d->expected_frame_pkts = 0;
		d->frame_start_ms = now_ms;
		d->frame_start_ts = dp->ts;
		d->unw_seq = 0;
		d->has_last_seq = 1;
		d->cur_slot_count = 0;
	} else {
		double gap_dt = dp->ts - prev_ts;

		if (dp->ts - d->frame_start_ts > MAX_FRAME_DURATION_SEC ||
		    gap_dt > FRAME_GAP_SPLIT_SEC) {
			if (d->cur_slot_count >= 8) {
				uint64_t s = finalize_frame_locked(d, now_ms, 0);

				if (s)
					notify_seq = s;
			}
			d->frame_start_ms = now_ms;
			d->frame_start_ts = dp->ts;
			d->has_start_anchor = 0;
			d->short_tdm_frame = 0;
			d->frame_q_level = 0;
			d->frame_start_seq = dp->seq;
			d->expected_frame_pkts = 0;
			d->unw_seq = 0;
			d->cur_slot_count = 0;
		} else if (d->has_last_seq) {
			int wrapped = 0;
			int dseq = esbv_seq_delta_254(prev_seq, dp->seq, &wrapped);

			if (dseq == 0)
				return notify_seq;
			tdm_wrap = wrapped;
			if (wrapped && d->has_start_anchor && !d->short_tdm_frame &&
			    gap_dt >= 0.006 && gap_dt <= 0.025) {
				dt_mismatch = 0;
			} else {
				double video_dt = gap_dt;
				int tol_pkts = 8;

				if (wrapped && gap_dt >= 0.006 && gap_dt <= 0.025) {
					video_dt = gap_dt - 0.0091;
					if (video_dt < 0.0)
						video_dt = 0.0;
					tol_pkts = 18;
				}
				int dt_pkts = (int)(video_dt / 0.000161 + 0.5);

				if (gap_dt > 0.025) {
					while (dseq + 127 < dt_pkts)
						dseq += 254;
				}
				int diff = dt_pkts - dseq;

				if (diff < 0)
					diff = -diff;
				if (diff > tol_pkts)
					dt_mismatch = 1;
			}
			d->unw_seq += dseq;
		}
	}

	int eoi_idx = find_eoi(dp->data, 31);

	if (eoi_idx >= 0) {
		d->last_was_eoi = 1;
		d->wait_next_frame = 1;
		d->last_eoi_ts = dp->ts;
		if (d->cur_slot_count < MAX_FRAME_SLOTS) {
			struct frame_pkt_slot *sl = &d->cur_slots[d->cur_slot_count++];

			sl->unw_seq = d->unw_seq;
			sl->dt_mismatch = dt_mismatch;
			sl->tdm_wrap = tdm_wrap;
			sl->wire_seq = dp->seq;
			sl->len = (uint8_t)eoi_idx;
			if (eoi_idx > 0)
				memcpy(sl->data, dp->data, (size_t)eoi_idx);
		}
		if (d->cur_slot_count >= 8) {
			if (frame_hole_count_locked(d) > 0 && d->cur_slot_count < MAX_FRAME_SLOTS &&
			    d->frame_start_seq >= 1 && d->frame_start_seq <= 254) {
				d->pending_eoi = 1;
				d->pending_eoi_ms = now_ms;
				d->pending_eoi_mono_ms = esbv_mono_ms();
				return notify_seq;
			}
			uint64_t seq2 = finalize_frame_locked(d, now_ms, 1);

			if (seq2)
				notify_seq = seq2;
		}
		reset_cur_frame_locked(d);
		return notify_seq;
	}

	if (d->cur_slot_count < MAX_FRAME_SLOTS) {
		struct frame_pkt_slot *sl = &d->cur_slots[d->cur_slot_count++];

		sl->unw_seq = d->unw_seq;
		sl->dt_mismatch = dt_mismatch;
		sl->tdm_wrap = tdm_wrap;
		sl->wire_seq = dp->seq;
		sl->len = 31;
		memcpy(sl->data, dp->data, 31);
	}
	if (d->cur_slot_count >= MAX_FRAME_SLOTS) {
		uint64_t seq2 = finalize_frame_locked(d, now_ms, 0);

		if (seq2)
			notify_seq = seq2;
		reset_cur_frame_locked(d);
	}
	return notify_seq;
}

static uint64_t drain_reorder_locked(struct esbv_video_stream *d, double cutoff_ts)
{
	uint64_t latest_notify = 0;

	while (d->reorder_head < d->reorder_len &&
	       d->reorder_buf[d->reorder_head].ts <= cutoff_ts) {
		uint64_t s = process_ordered_locked(d, &d->reorder_buf[d->reorder_head]);

		if (s)
			latest_notify = s;
		d->reorder_head++;
	}
	if (d->reorder_head == d->reorder_len) {
		d->reorder_head = 0;
		d->reorder_len = 0;
	} else if (d->reorder_head >= 256) {
		int rem = d->reorder_len - d->reorder_head;

		memmove(d->reorder_buf, d->reorder_buf + d->reorder_head,
			(size_t)rem * sizeof(*d->reorder_buf));
		d->reorder_len = rem;
		d->reorder_head = 0;
	}
	return latest_notify;
}

static int ensure_reorder_cap(struct esbv_video_stream *d, int need)
{
	if (need <= d->reorder_cap)
		return 0;
	int ncap = d->reorder_cap ? d->reorder_cap * 2 : 512;

	while (ncap < need)
		ncap *= 2;
	struct decoded_pkt *p = realloc(d->reorder_buf, (size_t)ncap * sizeof(*p));

	if (!p)
		return -1;
	d->reorder_buf = p;
	d->reorder_cap = ncap;
	return 0;
}

/* ---- Public DeviceStream API ---- */

static void esbv_video_stream_destroy(struct esbv_video_stream *d)
{
	if (!d)
		return;
	free(d->black_row_slice);
	free(d->reorder_buf);
	free(d->latest_jpeg);
	free(d->scratch_seg_buf.data);
	free(d->scratch_scan);
	if (d->slice_cache) {
		for (int r = 0; r < d->slice_rows; r++)
			free(d->slice_cache[r].data);
		free(d->slice_cache);
	}
	for (int i = 0; i < d->idle_pending_count; i++)
		free_idle_frame(&d->idle_pending[i]);
	pthread_mutex_destroy(&d->mu);
	free(d);
}

static inline void stream_retain(struct esbv_video_stream *d)
{
	atomic_fetch_add_explicit(&d->refcnt, 1, memory_order_relaxed);
}

static inline void stream_release(struct esbv_video_stream *d)
{
	if (d && atomic_fetch_sub_explicit(&d->refcnt, 1, memory_order_acq_rel) == 1)
		esbv_video_stream_destroy(d);
}

struct esbv_video_stream *esbv_video_stream_new(const char *device_id,
						struct esbv_video_params params,
						esbv_frame_notify_cb on_frame, void *cb_ctx)
{
	struct esbv_video_stream *d = calloc(1, sizeof(*d));

	if (!d)
		return NULL;
	atomic_init(&d->refcnt, 1);
	pthread_mutex_init(&d->mu, NULL);
	snprintf(d->device_id, sizeof(d->device_id), "%s", device_id ? device_id : "");
	d->params = esbv_video_params_normalize(params);
	d->active_quality = d->params.quality;
	d->full_hdr_len = esbv_build_jpeg_header(d->params.width, d->params.height,
						 d->params.dri, d->params.quality,
						 d->full_hdr, sizeof(d->full_hdr));
	esbv_build_black_row_slice(d->params.width, d->params.quality,
				   &d->black_row_slice, &d->black_row_len);
	d->slice_rows = d->params.height / 16;
	if (d->slice_rows <= 0)
		d->slice_rows = 17;
	d->slice_cache = calloc((size_t)d->slice_rows, sizeof(*d->slice_cache));
	if (!d->slice_cache) {
		esbv_video_stream_destroy(d);
		return NULL;
	}
	d->on_frame = on_frame;
	d->cb_ctx = cb_ctx;
	return d;
}

void esbv_video_stream_free(struct esbv_video_stream *d)
{
	stream_release(d);
}

static int reorder_has_exact_dup(const struct decoded_pkt *active, int active_len,
				 int center, const struct decoded_pkt *dp)
{
	int lo = center - 12;
	int hi = center + 12;

	if (lo < 0)
		lo = 0;
	if (hi > active_len)
		hi = active_len;
	for (int i = lo; i < hi; i++) {
		double dt = fabs(active[i].ts - dp->ts);

		if (dt > 0.025)
			continue;
		if (active[i].seq == dp->seq &&
		    (dt < 0.0001 || memcmp(active[i].data, dp->data, 31) == 0))
			return 1;
	}
	return 0;
}

static void ingest_decoded(struct esbv_video_stream *d, const struct decoded_pkt *dp)
{
	uint64_t notify_seq = 0;
	char dev_id[24];
	esbv_frame_notify_cb cb = NULL;
	void *cb_ctx = NULL;
	esbv_audio_cb acb = NULL;
	void *acb_ctx = NULL;
	int16_t pcm_out[AUDIO_MAX_SAMPLES];
	size_t pcm_n = 0;

	pthread_mutex_lock(&d->mu);
	if (dp->aligned && dp->aligned[0])
		snprintf(d->aligned_mode, sizeof(d->aligned_mode), "%s", dp->aligned);

	if (d->max_seen_ts > 0.0 && dp->ts < d->max_seen_ts - 2.0) {
		uint64_t s = drain_reorder_locked(d, d->max_seen_ts + 1.0);

		if (s)
			notify_seq = s;
		if (d->pending_eoi) {
			uint64_t s2 = flush_pending_eoi_locked(d, dp->recv_ms);

			if (s2)
				notify_seq = s2;
		}
		if (d->audio_burst_active)
			flush_audio_burst_locked(d);
		d->max_seen_ts = 0.0;
		d->has_last_seq = 0;
		d->wait_next_frame = 0;
		d->in_audio = 0;
		reset_cur_frame_locked(d);
	}

	if (dp->ts > d->max_seen_ts)
		d->max_seen_ts = dp->ts;

	int active_len = d->reorder_len - d->reorder_head;

	if (active_len > 0) {
		struct decoded_pkt *active = d->reorder_buf + d->reorder_head;
		struct decoded_pkt *last = &active[active_len - 1];

		if (dp->ts >= last->ts) {
			if (reorder_has_exact_dup(active, active_len, active_len - 1, dp)) {
				pthread_mutex_unlock(&d->mu);
				return;
			}
			if (ensure_reorder_cap(d, d->reorder_len + 1) == 0)
				d->reorder_buf[d->reorder_len++] = *dp;
		} else {
			int lo = 0, hi = active_len;

			while (lo < hi) {
				int mid = lo + (hi - lo) / 2;

				if (active[mid].ts >= dp->ts)
					hi = mid;
				else
					lo = mid + 1;
			}
			int rel = lo;

			if (reorder_has_exact_dup(active, active_len, rel, dp)) {
				pthread_mutex_unlock(&d->mu);
				return;
			}
			int abs_idx = d->reorder_head + rel;

			if (ensure_reorder_cap(d, d->reorder_len + 1) == 0) {
				memmove(&d->reorder_buf[abs_idx + 1], &d->reorder_buf[abs_idx],
					(size_t)(d->reorder_len - abs_idx) * sizeof(*dp));
				d->reorder_buf[abs_idx] = *dp;
				d->reorder_len++;
			}
		}
	} else {
		d->reorder_head = 0;
		d->reorder_len = 0;
		if (ensure_reorder_cap(d, 1) == 0)
			d->reorder_buf[d->reorder_len++] = *dp;
	}

	double cutoff = d->max_seen_ts - REORDER_WINDOW_SEC;

	if (d->reorder_len - d->reorder_head > MAX_REORDER_BUF)
		cutoff = d->reorder_buf[d->reorder_len - MAX_REORDER_BUF / 2].ts;
	uint64_t s = drain_reorder_locked(d, cutoff);

	if (s)
		notify_seq = s;
	if (notify_seq && d->on_frame) {
		cb = d->on_frame;
		cb_ctx = d->cb_ctx;
		snprintf(dev_id, sizeof(dev_id), "%s", d->device_id);
	}
	if (d->audio_emit_samples > 0 && d->audio_cb) {
		pcm_n = d->audio_emit_samples;
		if (pcm_n > AUDIO_MAX_SAMPLES)
			pcm_n = AUDIO_MAX_SAMPLES;
		memcpy(pcm_out, d->audio_emit_pcm, pcm_n * sizeof(int16_t));
		d->audio_emit_samples = 0;
		acb = d->audio_cb;
		acb_ctx = d->audio_cb_ctx;
		snprintf(dev_id, sizeof(dev_id), "%s", d->device_id);
	}
	pthread_mutex_unlock(&d->mu);

	if (cb)
		cb(cb_ctx, dev_id, notify_seq);
	if (acb && pcm_n > 0)
		acb(acb_ctx, dev_id, pcm_out, pcm_n);
}

void esbv_video_stream_ingest(struct esbv_video_stream *d, const struct esbv_packet *pkt)
{
	if (!d || !pkt)
		return;
	struct decoded_pkt dp;

	if (!extract_video_payload(pkt, &dp))
		return;
	ingest_decoded(d, &dp);
}

void esbv_video_stream_flush(struct esbv_video_stream *d)
{
	if (!d)
		return;
	uint64_t notify_seq = 0;
	char dev_id[24];
	esbv_frame_notify_cb cb = NULL;
	void *cb_ctx = NULL;
	esbv_audio_cb acb = NULL;
	void *acb_ctx = NULL;
	int16_t pcm_out[AUDIO_MAX_SAMPLES];
	size_t pcm_n = 0;

	pthread_mutex_lock(&d->mu);
	if (d->reorder_len > d->reorder_head) {
		uint64_t s = drain_reorder_locked(d, d->max_seen_ts + 1.0);

		if (s)
			notify_seq = s;
	}
	if (d->audio_burst_active)
		flush_audio_burst_locked(d);
	if (d->pending_eoi) {
		uint64_t s = flush_pending_eoi_locked(d, esbv_now_utc_ms());

		if (s)
			notify_seq = s;
	} else if (d->has_frame && d->cur_slot_count >= 8) {
		uint64_t s = finalize_frame_locked(d, esbv_now_utc_ms(), 0);

		if (s)
			notify_seq = s;
		reset_cur_frame_locked(d);
	}
	if (notify_seq && d->on_frame) {
		cb = d->on_frame;
		cb_ctx = d->cb_ctx;
		snprintf(dev_id, sizeof(dev_id), "%s", d->device_id);
	}
	if (d->audio_emit_samples > 0 && d->audio_cb) {
		pcm_n = d->audio_emit_samples;
		if (pcm_n > AUDIO_MAX_SAMPLES)
			pcm_n = AUDIO_MAX_SAMPLES;
		memcpy(pcm_out, d->audio_emit_pcm, pcm_n * sizeof(int16_t));
		d->audio_emit_samples = 0;
		acb = d->audio_cb;
		acb_ctx = d->audio_cb_ctx;
		snprintf(dev_id, sizeof(dev_id), "%s", d->device_id);
	}
	pthread_mutex_unlock(&d->mu);

	if (cb)
		cb(cb_ctx, dev_id, notify_seq);
	if (acb && pcm_n > 0)
		acb(acb_ctx, dev_id, pcm_out, pcm_n);
}

void esbv_video_stream_sub_add(struct esbv_video_stream *d)
{
	if (!d)
		return;
	pthread_mutex_lock(&d->mu);
	d->sub_count++;
	d->last_viewer_ms = esbv_now_utc_ms();
	ensure_latest_jpeg_locked(d);
	pthread_mutex_unlock(&d->mu);
}

void esbv_video_stream_sub_del(struct esbv_video_stream *d)
{
	if (!d)
		return;
	pthread_mutex_lock(&d->mu);
	if (d->sub_count > 0)
		d->sub_count--;
	d->last_viewer_ms = esbv_now_utc_ms();
	pthread_mutex_unlock(&d->mu);
}

void esbv_video_stream_audio_sub_add(struct esbv_video_stream *d)
{
	if (!d)
		return;
	pthread_mutex_lock(&d->mu);
	d->audio_sub_count++;
	pthread_mutex_unlock(&d->mu);
}

void esbv_video_stream_audio_sub_del(struct esbv_video_stream *d)
{
	if (!d)
		return;
	pthread_mutex_lock(&d->mu);
	if (d->audio_sub_count > 0)
		d->audio_sub_count--;
	if (d->audio_sub_count == 0) {
		d->audio_burst_active = 0;
		d->audio_emit_samples = 0;
	}
	pthread_mutex_unlock(&d->mu);
}

void esbv_video_stream_set_audio_cb(struct esbv_video_stream *d, esbv_audio_cb cb, void *ctx)
{
	if (!d)
		return;
	pthread_mutex_lock(&d->mu);
	d->audio_cb = cb;
	d->audio_cb_ctx = ctx;
	pthread_mutex_unlock(&d->mu);
}

uint64_t esbv_video_stream_latest_seq(struct esbv_video_stream *d)
{
	if (!d)
		return 0;
	pthread_mutex_lock(&d->mu);
	uint64_t seq = d->frames_decoded;

	pthread_mutex_unlock(&d->mu);
	return seq;
}

static uint8_t *render_custom_params_locked(struct esbv_video_stream *d,
					    struct esbv_video_params p,
					    size_t *out_len)
{
	int rows = p.height / 16;

	if (rows <= 0)
		return NULL;
	int any = 0;

	for (int r = 0; r < rows && r < d->slice_rows; r++) {
		if (d->slice_cache[r].len > 0) {
			any = 1;
			break;
		}
	}
	if (!any)
		return NULL;

	uint8_t hdr[700];
	size_t hdr_len = esbv_build_jpeg_header(p.width, p.height, p.dri, p.quality,
						hdr, sizeof(hdr));
	uint8_t *blk = NULL;
	size_t blk_len = 0;

	if (!esbv_build_black_row_slice(p.width, p.quality, &blk, &blk_len))
		return NULL;

	int src_mcus = d->params.width / 16;
	int dst_mcus = p.width / 16;
	struct byte_vec out = { 0 };

	bv_append(&out, hdr, hdr_len);
	for (int r = 0; r < rows; r++) {
		if (r > 0) {
			uint8_t rst[2] = { 0xFF, (uint8_t)(0xD0 + ((r - 1) % 8)) };

			bv_append(&out, rst, 2);
		}
		if (r < d->slice_rows && d->slice_cache[r].data && d->slice_cache[r].len > 0) {
			const struct cached_slice *sc = &d->slice_cache[r];
			int src_q = sc->q_level ?
				    esbv_quality_for_camera_level(sc->q_level, d->active_quality) :
				    d->active_quality;
			if (src_mcus == dst_mcus && src_q == p.quality) {
				bv_append(&out, sc->data, sc->len);
			} else {
				uint8_t *tc = NULL;
				size_t tc_len = 0;

				if (esbv_transcode_slice_420(sc->data, sc->len, src_mcus, src_q,
							     dst_mcus, p.quality, &tc, &tc_len)) {
					bv_append(&out, tc, tc_len);
					free(tc);
				} else {
					bv_append(&out, blk, blk_len);
				}
			}
		} else {
			bv_append(&out, blk, blk_len);
		}
	}
	uint8_t eoi[2] = { 0xFF, 0xD9 };

	bv_append(&out, eoi, 2);
	free(blk);
	if (out.oom) {
		free(out.data);
		*out_len = 0;
		return NULL;
	}
	*out_len = out.len;
	return out.data;
}

int esbv_video_stream_latest_frame(struct esbv_video_stream *d,
				   const struct esbv_video_params *custom_params,
				   uint8_t **out_buf, size_t *out_len, uint64_t *out_seq)
{
	if (out_buf)
		*out_buf = NULL;
	if (out_len)
		*out_len = 0;
	if (out_seq)
		*out_seq = 0;
	if (!d || !out_buf || !out_len)
		return 0;

	pthread_mutex_lock(&d->mu);
	d->last_viewer_ms = esbv_now_utc_ms();

	int use_default = 1;
	struct esbv_video_params norm = d->params;

	if (custom_params) {
		norm = esbv_video_params_normalize(*custom_params);
		if (norm.width != d->params.width || norm.height != d->params.height ||
		    norm.dri != d->params.dri || norm.quality != d->params.quality)
			use_default = 0;
	}

	if (use_default) {
		ensure_latest_jpeg_locked(d);
		if (!d->latest_jpeg || d->latest_jpeg_len == 0) {
			pthread_mutex_unlock(&d->mu);
			return 0;
		}
		uint8_t *cp = malloc(d->latest_jpeg_len);

		if (!cp) {
			pthread_mutex_unlock(&d->mu);
			return 0;
		}
		memcpy(cp, d->latest_jpeg, d->latest_jpeg_len);
		*out_buf = cp;
		*out_len = d->latest_jpeg_len;
		if (out_seq)
			*out_seq = d->frames_decoded;
		pthread_mutex_unlock(&d->mu);
		return 1;
	}

	flush_expired_pending_eoi_locked(d, esbv_now_utc_ms());
	materialize_idle_frames_locked(d);
	size_t clen = 0;
	uint8_t *cjpg = render_custom_params_locked(d, norm, &clen);

	if (cjpg && clen > 0) {
		*out_buf = cjpg;
		*out_len = clen;
		if (out_seq)
			*out_seq = d->frames_decoded;
		pthread_mutex_unlock(&d->mu);
		return 1;
	}
	free(cjpg);
	pthread_mutex_unlock(&d->mu);
	return 0;
}

void esbv_video_stream_stats(struct esbv_video_stream *d, struct esbv_video_stats *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!d)
		return;

	pthread_mutex_lock(&d->mu);
	int64_t now_ms = esbv_now_utc_ms();

	flush_expired_pending_eoi_locked(d, now_ms);
	int64_t cutoff = now_ms - 5000;
	int recent_frames = 0;

	for (int i = 0; i < d->frame_time_count; i++) {
		if (d->frame_times[i] > cutoff)
			recent_frames++;
	}
	double fps = (double)recent_frames / 5.0;

	if (d->frame_time_count >= 2 && recent_frames >= 2) {
		double span = (double)(now_ms - d->frame_times[d->frame_time_count - recent_frames]) / 1000.0;

		if (span >= 0.5 && span < 5.0)
			fps = (double)recent_frames / span;
	}

	double loss_pct = 0.0;

	if (d->loss_win_last_sec > 0) {
		uint64_t win_exp = 0, win_rec = 0;
		int64_t cutoff_sec = d->loss_win_last_sec - LOSS_WIN_BUCKETS;

		for (int i = 0; i < LOSS_WIN_BUCKETS; i++) {
			const struct loss_bucket *b = &d->loss_win[i];

			if (b->sec > cutoff_sec && b->sec <= d->loss_win_last_sec) {
				win_exp += b->expected;
				win_rec += b->received;
			}
		}
		if (win_exp > 0 && win_exp >= win_rec)
			loss_pct = (double)(win_exp - win_rec) * 100.0 / (double)win_exp;
	} else if (d->expected_pkts > 0 && d->expected_pkts >= d->received_pkts) {
		loss_pct = (double)(d->expected_pkts - d->received_pkts) * 100.0 /
			   (double)d->expected_pkts;
	}

	snprintf(out->device_id, sizeof(out->device_id), "%s", d->device_id);
	out->has_video = (d->frames_decoded > 0 || d->video_pkts > 0);
	out->frames_decoded = d->frames_decoded;
	out->fps = isfinite(fps) ? floor(fps * 10.0) / 10.0 : 0.0;
	out->video_packets = d->video_pkts;
	out->audio_packets = d->audio_pkts;
	out->arq_recovered_pkts = d->arq_recovered_pkts;
	out->packet_loss_pct = isfinite(loss_pct) ? floor(loss_pct * 10.0) / 10.0 : 0.0;
	out->last_frame_bytes = d->last_frame_bytes;
	out->last_slices = d->last_slices;
	out->quality_byte = d->cur_quality;
	snprintf(out->aligned_mode, sizeof(out->aligned_mode), "%s", d->aligned_mode);
	out->width = d->params.width;
	out->height = d->params.height;
	out->dri = d->params.dri;
	out->last_frame_at_ms = d->last_frame_ms;
	pthread_mutex_unlock(&d->mu);
}

/* ---- Multi-device Video Manager ---- */

struct sub_intent {
	char device_id[24];
	int video_subs;
	int audio_subs;
};

struct esbv_video_mgr {
	pthread_mutex_t mu;
	struct esbv_video_params params;
	esbv_frame_notify_cb on_frame;
	void *cb_ctx;
	esbv_audio_cb audio_cb;
	void *audio_cb_ctx;
	struct esbv_video_stream *streams[MAX_STREAMS];
	int count;
	struct sub_intent intents[MAX_SUB_INTENTS];
	int intent_count;
};

static struct sub_intent *mgr_find_intent_locked(struct esbv_video_mgr *m, const char *device_id,
						 int create)
{
	for (int i = 0; i < m->intent_count; i++) {
		if (strcmp(m->intents[i].device_id, device_id) == 0)
			return &m->intents[i];
	}
	if (!create || m->intent_count >= MAX_SUB_INTENTS)
		return NULL;
	struct sub_intent *si = &m->intents[m->intent_count++];

	memset(si, 0, sizeof(*si));
	snprintf(si->device_id, sizeof(si->device_id), "%s", device_id);
	return si;
}

static void mgr_gc_intent_locked(struct esbv_video_mgr *m, const char *device_id)
{
	for (int i = 0; i < m->intent_count; i++) {
		if (strcmp(m->intents[i].device_id, device_id) == 0) {
			if (m->intents[i].video_subs <= 0 && m->intents[i].audio_subs <= 0) {
				m->intents[i] = m->intents[m->intent_count - 1];
				m->intent_count--;
			}
			return;
		}
	}
}

struct esbv_video_mgr *esbv_video_mgr_new(struct esbv_video_params params,
					  esbv_frame_notify_cb on_frame, void *cb_ctx)
{
	struct esbv_video_mgr *m = calloc(1, sizeof(*m));

	if (!m)
		return NULL;
	pthread_mutex_init(&m->mu, NULL);
	m->params = esbv_video_params_normalize(params);
	m->on_frame = on_frame;
	m->cb_ctx = cb_ctx;
	return m;
}

void esbv_video_mgr_free(struct esbv_video_mgr *m)
{
	if (!m)
		return;
	for (int i = 0; i < m->count; i++)
		stream_release(m->streams[i]);
	pthread_mutex_destroy(&m->mu);
	free(m);
}

static struct esbv_video_stream *mgr_find_locked(struct esbv_video_mgr *m, const char *device_id,
						 int create)
{
	for (int i = 0; i < m->count; i++) {
		if (strcmp(m->streams[i]->device_id, device_id) == 0)
			return m->streams[i];
	}
	if (!create)
		return NULL;
	if (m->count >= MAX_STREAMS) {
		/* Evict least-recently-active unsubscribed stream so long deployments
		 * with transient RF addresses never permanently hit MAX_STREAMS. */
		int victim = -1;
		int64_t oldest_ms = 0;

		for (int i = 0; i < m->count; i++) {
			struct esbv_video_stream *cand = m->streams[i];

			pthread_mutex_lock(&cand->mu);
			int subs = cand->sub_count + cand->audio_sub_count;
			int64_t act = cand->last_pkt_ms;

			if (cand->last_frame_ms > act)
				act = cand->last_frame_ms;
			if (cand->last_viewer_ms > act)
				act = cand->last_viewer_ms;
			pthread_mutex_unlock(&cand->mu);
			if (subs == 0 && (victim < 0 || act < oldest_ms)) {
				victim = i;
				oldest_ms = act;
			}
		}
		if (victim < 0)
			return NULL;
		stream_release(m->streams[victim]);
		if (victim < m->count - 1)
			memmove(&m->streams[victim], &m->streams[victim + 1],
				(size_t)(m->count - 1 - victim) * sizeof(m->streams[0]));
		m->streams[--m->count] = NULL;
	}
	struct esbv_video_stream *s = esbv_video_stream_new(device_id, m->params,
							    m->on_frame, m->cb_ctx);
	if (!s)
		return NULL;
	s->audio_cb = m->audio_cb;
	s->audio_cb_ctx = m->audio_cb_ctx;
	struct sub_intent *si = mgr_find_intent_locked(m, device_id, 0);

	if (si) {
		s->sub_count = si->video_subs;
		s->audio_sub_count = si->audio_subs;
	}
	m->streams[m->count++] = s;
	return s;
}

void esbv_video_mgr_set_audio_cb(struct esbv_video_mgr *m, esbv_audio_cb cb, void *ctx)
{
	if (!m)
		return;
	struct esbv_video_stream *snap[MAX_STREAMS];
	int n = 0;

	pthread_mutex_lock(&m->mu);
	m->audio_cb = cb;
	m->audio_cb_ctx = ctx;
	for (int i = 0; i < m->count; i++) {
		snap[n++] = m->streams[i];
		stream_retain(m->streams[i]);
	}
	pthread_mutex_unlock(&m->mu);
	for (int i = 0; i < n; i++) {
		esbv_video_stream_set_audio_cb(snap[i], cb, ctx);
		stream_release(snap[i]);
	}
}

void esbv_video_mgr_ingest(struct esbv_video_mgr *m, const struct esbv_packet *pkt)
{
	if (!m || !pkt || !pkt->device_id[0])
		return;
	struct decoded_pkt dp;

	if (!extract_video_payload(pkt, &dp))
		return;
	pthread_mutex_lock(&m->mu);
	struct esbv_video_stream *s = mgr_find_locked(m, pkt->device_id, 1);

	if (s)
		stream_retain(s);
	pthread_mutex_unlock(&m->mu);
	if (s) {
		ingest_decoded(s, &dp);
		stream_release(s);
	}
}

void esbv_video_mgr_reset(struct esbv_video_mgr *m)
{
	if (!m)
		return;
	struct esbv_video_stream *old[MAX_STREAMS];
	int n = 0;

	pthread_mutex_lock(&m->mu);
	for (int i = 0; i < m->count; i++) {
		old[n++] = m->streams[i];
		m->streams[i] = NULL;
	}
	m->count = 0;
	pthread_mutex_unlock(&m->mu);
	for (int i = 0; i < n; i++)
		stream_release(old[i]);
}

void esbv_video_mgr_flush_all(struct esbv_video_mgr *m)
{
	if (!m)
		return;
	struct esbv_video_stream *snap[MAX_STREAMS];
	int n = 0;

	pthread_mutex_lock(&m->mu);
	for (int i = 0; i < m->count; i++) {
		snap[n++] = m->streams[i];
		stream_retain(m->streams[i]);
	}
	pthread_mutex_unlock(&m->mu);
	for (int i = 0; i < n; i++) {
		esbv_video_stream_flush(snap[i]);
		stream_release(snap[i]);
	}
}

int esbv_video_mgr_sub_add(struct esbv_video_mgr *m, const char *device_id)
{
	if (!m || !device_id || !device_id[0])
		return 0;
	pthread_mutex_lock(&m->mu);
	struct esbv_video_stream *s = mgr_find_locked(m, device_id, 0);

	if (s) {
		struct sub_intent *si = mgr_find_intent_locked(m, device_id, 1);

		if (si)
			si->video_subs++;
		stream_retain(s);
	}
	pthread_mutex_unlock(&m->mu);
	if (s) {
		esbv_video_stream_sub_add(s);
		stream_release(s);
		return 1;
	}
	return 0;
}

void esbv_video_mgr_sub_del(struct esbv_video_mgr *m, const char *device_id)
{
	if (!m || !device_id || !device_id[0])
		return;
	pthread_mutex_lock(&m->mu);
	struct sub_intent *si = mgr_find_intent_locked(m, device_id, 0);

	if (si && si->video_subs > 0)
		si->video_subs--;
	mgr_gc_intent_locked(m, device_id);
	struct esbv_video_stream *s = mgr_find_locked(m, device_id, 0);

	if (s)
		stream_retain(s);
	pthread_mutex_unlock(&m->mu);
	if (s) {
		esbv_video_stream_sub_del(s);
		stream_release(s);
	}
}

int esbv_video_mgr_audio_sub_add(struct esbv_video_mgr *m, const char *device_id)
{
	if (!m || !device_id || !device_id[0])
		return 0;
	pthread_mutex_lock(&m->mu);
	struct esbv_video_stream *s = mgr_find_locked(m, device_id, 0);

	if (s) {
		struct sub_intent *si = mgr_find_intent_locked(m, device_id, 1);

		if (si)
			si->audio_subs++;
		stream_retain(s);
	}
	pthread_mutex_unlock(&m->mu);
	if (s) {
		esbv_video_stream_audio_sub_add(s);
		stream_release(s);
		return 1;
	}
	return 0;
}

void esbv_video_mgr_audio_sub_del(struct esbv_video_mgr *m, const char *device_id)
{
	if (!m || !device_id || !device_id[0])
		return;
	pthread_mutex_lock(&m->mu);
	struct sub_intent *si = mgr_find_intent_locked(m, device_id, 0);

	if (si && si->audio_subs > 0)
		si->audio_subs--;
	mgr_gc_intent_locked(m, device_id);
	struct esbv_video_stream *s = mgr_find_locked(m, device_id, 0);

	if (s)
		stream_retain(s);
	pthread_mutex_unlock(&m->mu);
	if (s) {
		esbv_video_stream_audio_sub_del(s);
		stream_release(s);
	}
}

int esbv_video_mgr_has_stream(struct esbv_video_mgr *m, const char *device_id)
{
	if (!m || !device_id || !device_id[0])
		return 0;
	pthread_mutex_lock(&m->mu);
	int found = (mgr_find_locked(m, device_id, 0) != NULL);

	pthread_mutex_unlock(&m->mu);
	return found;
}

uint64_t esbv_video_mgr_latest_seq(struct esbv_video_mgr *m, const char *device_id)
{
	if (!m || !device_id || !device_id[0])
		return 0;
	pthread_mutex_lock(&m->mu);
	struct esbv_video_stream *s = mgr_find_locked(m, device_id, 0);

	if (s)
		stream_retain(s);
	pthread_mutex_unlock(&m->mu);
	uint64_t seq = 0;

	if (s) {
		seq = esbv_video_stream_latest_seq(s);
		stream_release(s);
	}
	return seq;
}

int esbv_video_mgr_latest_frame(struct esbv_video_mgr *m, const char *device_id, int create,
				const struct esbv_video_params *custom_params,
				uint8_t **out_buf, size_t *out_len, uint64_t *out_seq)
{
	if (!m || !device_id || !device_id[0])
		return 0;
	pthread_mutex_lock(&m->mu);
	struct esbv_video_stream *s = mgr_find_locked(m, device_id, create);

	if (s)
		stream_retain(s);
	pthread_mutex_unlock(&m->mu);
	int ok = 0;

	if (s) {
		ok = esbv_video_stream_latest_frame(s, custom_params, out_buf, out_len, out_seq);
		stream_release(s);
	}
	return ok;
}

struct esbv_video_stats *esbv_video_mgr_stats(struct esbv_video_mgr *m, int *out_count)
{
	if (out_count)
		*out_count = 0;
	if (!m)
		return NULL;
	struct esbv_video_stream *snap[MAX_STREAMS];
	int n = 0;

	pthread_mutex_lock(&m->mu);
	for (int i = 0; i < m->count; i++) {
		snap[n++] = m->streams[i];
		stream_retain(m->streams[i]);
	}
	pthread_mutex_unlock(&m->mu);

	struct esbv_video_stats *res = n > 0 ? calloc((size_t)n, sizeof(*res)) : NULL;

	for (int i = 0; i < n; i++) {
		if (res)
			esbv_video_stream_stats(snap[i], &res[i]);
		stream_release(snap[i]);
	}
	if (res && out_count)
		*out_count = n;
	return res;
}

void esbv_video_stats_to_json(struct esbv_sbuf *b, const struct esbv_video_stats *vs)
{
	esbv_sbuf_printf(b,
			 "{\"has_video\":%s,\"frames_decoded\":%llu,\"fps\":%.1f,"
			 "\"video_packets\":%llu,\"audio_packets\":%llu,"
			 "\"arq_recovered_pkts\":%llu,"
			 "\"packet_loss_pct\":%.1f,\"last_frame_bytes\":%d,"
			 "\"last_slices\":%d",
			 vs->has_video ? "true" : "false",
			 (unsigned long long)vs->frames_decoded,
			 isfinite(vs->fps) ? vs->fps : 0.0,
			 (unsigned long long)vs->video_packets,
			 (unsigned long long)vs->audio_packets,
			 (unsigned long long)vs->arq_recovered_pkts,
			 isfinite(vs->packet_loss_pct) ? vs->packet_loss_pct : 0.0,
			 vs->last_frame_bytes, vs->last_slices);
	if (vs->quality_byte != 0)
		esbv_sbuf_printf(b, ",\"quality_byte\":%u", (unsigned)vs->quality_byte);
	if (vs->aligned_mode[0]) {
		esbv_sbuf_puts(b, ",\"aligned_mode\":");
		esbv_sbuf_json_str(b, vs->aligned_mode);
	}
	esbv_sbuf_printf(b, ",\"width\":%d,\"height\":%d,\"dri\":%d",
			 vs->width, vs->height, vs->dri);
	if (vs->last_frame_at_ms > 0) {
		char iso[32];

		esbv_format_iso8601_ms(vs->last_frame_at_ms, iso, sizeof(iso));
		esbv_sbuf_printf(b, ",\"last_frame_at\":\"%s\"", iso);
	}
	esbv_sbuf_putc(b, '}');
}
