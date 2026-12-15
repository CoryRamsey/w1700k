// SPDX-License-Identifier: MIT
/* Thread-safe per-device tracker and overflow-safe JSON serializers (esb.h).
 *
 * Groups validated packets by (address, rate, protocol kind), tracks the 126-channel
 * hop mask and per-channel hit counts, applies two-hit confirmation (2 hits for ESB
 * CRC-16, 3 hits for CRC-8 / legacy / XN297) to eliminate false-positive noise devices,
 * and omits payloads unless explicitly enabled (privacy by default).
 */
#include <ctype.h>
#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "esb.h"

struct esb_device {
	int used;
	uint8_t addr[ESB_ADDR_MAX];
	int addr_len;
	int rate_bps;
	enum esb_kind kind;
	int crc_len;
	uint8_t chan_mask[16];
	uint32_t chan_hits[ESB_NCHAN];
	uint32_t chan_last_s[ESB_NCHAN];	/* (t_ns / 1e9) + 1 when t_ns > 0, else 0 */
	uint64_t hits;
	int confirmed;
	uint64_t first_ns, last_ns;
	int last_channel;
	float rssi_dbfs, noise_dbfs;
	float rssi_dbm, noise_dbm;
	int have_dbm;
	float cfo_hz;
	int has_fix;
	struct gps_fix fix;
	int has_aoa;
	struct aoa_smoother aoa_sm;
	float aoa_bearing_deg;
	float aoa_mirror_deg;
	float aoa_phase_deg;
	float aoa_coherence;
	int aoa_mirror_ambiguous;
	int last_pid, last_no_ack;
	int last_payload_len;
	uint8_t last_payload[ESB_PAYLOAD_MAX];
	uint16_t plen_hits[ESB_PAYLOAD_MAX + 1];
	int hid_detected;
	int hid_unencrypted;
	int mousejack_exposure;
	char hid_vendor[24];
	int has_rc;
	struct esb_rc_frame rc;
	uint64_t rc_packets;
	uint64_t rc_first_ns, rc_last_ns;
	float rc_pkt_rate_hz;
};

#define TRACK_HTAB_SIZE 8192
#define TRACK_HTAB_MASK (TRACK_HTAB_SIZE - 1u)

struct esb_tracker {
	struct esb_track_cfg cfg;
	pthread_mutex_t lock;
	struct esb_device devs[ESB_TRACK_MAX];
	int16_t htab[TRACK_HTAB_SIZE];		/* O(1) L1-resident hash index into devs[], -1 empty */
	int16_t conf_list[ESB_TRACK_MAX];	/* compact list of confirmed device indices */
	int n_conf;
};

static inline uint32_t track_hash(const uint8_t *addr, int addr_len, int rate_bps, enum esb_kind kind)
{
	uint32_t h = 2166136261u ^ (uint32_t)addr_len ^ ((uint32_t)kind << 4) ^ ((uint32_t)rate_bps >> 12);

	for (int i = 0; i < addr_len; i++) {
		h ^= addr[i];
		h *= 16777619u;
	}
	return h ^ (h >> 16);
}

static void track_rebuild_index_locked(struct esb_tracker *t)
{
	for (int i = 0; i < TRACK_HTAB_SIZE; i++)
		t->htab[i] = -1;
	t->n_conf = 0;
	for (int i = 0; i < ESB_TRACK_MAX; i++) {
		const struct esb_device *e = &t->devs[i];

		if (!e->used)
			continue;
		uint32_t slot = track_hash(e->addr, e->addr_len, e->rate_bps, e->kind) & TRACK_HTAB_MASK;

		while (t->htab[slot] >= 0)
			slot = (slot + 1u) & TRACK_HTAB_MASK;
		t->htab[slot] = (int16_t)i;
		if (e->confirmed)
			t->conf_list[t->n_conf++] = (int16_t)i;
	}
}

static struct esb_device *track_find_locked(struct esb_tracker *t, const uint8_t *addr,
					    int addr_len, int rate_bps, enum esb_kind kind)
{
	uint32_t slot = track_hash(addr, addr_len, rate_bps, kind) & TRACK_HTAB_MASK;

	for (;;) {
		int16_t idx = t->htab[slot];

		if (idx < 0)
			return NULL;
		struct esb_device *e = &t->devs[idx];

		if (e->used && e->addr_len == addr_len && e->rate_bps == rate_bps && e->kind == kind &&
		    memcmp(e->addr, addr, (size_t)addr_len) == 0)
			return e;
		slot = (slot + 1u) & TRACK_HTAB_MASK;
	}
}

static const char *kind_name(enum esb_kind k)
{
	switch (k) {
	case ESB_ENHANCED:
		return "esb";
	case ESB_LEGACY:
		return "legacy";
	case ESB_XN297:
		return "xn297";
	case ESB_XN297_ENHANCED:
		return "xn297_esb";
	case ESB_EXT9:
		return "esb9";
	case ESB_FLYSKY_AFHDS2A:
		return "flysky_afhds2a";
	case ESB_FRSKY_D8:
		return "frsky_d8";
	case ESB_FRSKY_D16:
		return "frsky_d16";
	case ESB_DSM2:
		return "dsm2";
	case ESB_DSMX:
		return "dsmx";
	case ESB_HOTT:
		return "hott";
	case ESB_SFHSS:
		return "sfhss";
	case ESB_TFHSS:
		return "tfhss";
	case ESB_JETI_EX:
		return "jeti_ex";
	}
	return "esb";
}

static int popcount64(uint64_t x)
{
	int c = 0;

	while (x) {
		x &= x - 1ull;
		c++;
	}
	return c;
}

/* 100% passive wireless HID / MouseJack exposure classifier (receive-only; zero TX).
 * Requires strict vendor frame length + checksum validation so non-HID telemetry never false-triggers. */
void esb_classify_hid(const struct esb_packet *p, int rate_bps, struct esb_hid_info *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->vendor = "";
	if (!p || p->kind != ESB_ENHANCED || p->addr_len != 5 || p->payload_len < 5 ||
	    p->payload_len > ESB_PAYLOAD_MAX)
		return;

	const uint8_t *b = p->payload;
	int len = p->payload_len;

	/* Two's-complement checksum (Logitech Unifying / compatible nRF24 HID): sum(all bytes) & 0xFF == 0 */
	uint8_t sum = 0;

	for (int i = 0; i < len; i++)
		sum = (uint8_t)(sum + b[i]);

	if (sum == 0) {
		uint8_t ftype = b[1];

		if (rate_bps == 2000000) {
			if ((len == 10 && (ftype == 0xC1 || ftype == 0xC2)) || (len == 22 && ftype == 0xC3)) {
				out->detected = 1;
				out->unencrypted = 1;
				out->mousejack_exposure = 1;
				out->vendor = "Logitech-Unifying";
				return;
			}
			if (len == 22 && ftype == 0xD3) {
				/* AES-128 encrypted Logitech Unifying keyboard report */
				out->detected = 1;
				out->unencrypted = 0;
				out->mousejack_exposure = 0;
				out->vendor = "Logitech-Unifying";
				return;
			}
			if ((len == 5 && ftype == 0x40) || (len == 10 && ftype == 0x4F)) {
				/* Logitech Unifying keep-alive / link control frame */
				out->detected = 1;
				out->unencrypted = 0;
				out->mousejack_exposure = 0;
				out->vendor = "Logitech-Unifying";
				return;
			}
		} else if (rate_bps == 1000000 && (len == 10 || len == 11) &&
			   b[0] == 0x00 && (ftype == 0xC1 || ftype == 0xC2)) {
			out->detected = 1;
			out->unencrypted = 1;
			out->mousejack_exposure = 1;
			out->vendor = "nRF24-HID";
			return;
		}
	}

	/* Microsoft 2.4 GHz unencrypted wireless HID (2 Mbps, 16..19 bytes, XOR-0xFF checksum) */
	if (rate_bps == 2000000 && len >= 16 && len <= 19 &&
	    (b[0] == 0x0A || b[0] == 0x08) && (b[1] == 0x78 || b[1] == 0x38 || b[1] == 0x90)) {
		uint8_t x = 0;

		for (int i = 0; i < len; i++)
			x ^= b[i];
		if (x == 0xFF) {
			out->detected = 1;
			out->unencrypted = 1;
			out->mousejack_exposure = 1;
			out->vendor = "Microsoft-HID";
		}
	}
}

/* Detect 1..7 bit preamble-shifted shadows of an active confirmed device's [preamble || addr]
 * (both right-shifted into preamble s=1..7 like ab4ad4d4e6, ab4a54d4e6, 55a56a6a73, 55a56a,
 * aad2b5, aab4ad AND left-shifted s=9..15 like ad2b53539d from 0x55 || 5695a9a9cc..cf).
 * Explicitly skips s == 8 (shift == 0) so byte-aligned sibling pipes (cc/cd/ce/cf) are never matched. */
static int is_shifted_shadow_locked(const struct esb_tracker *t, const struct esb_device *cand)
{
	if (cand->kind >= ESB_FLYSKY_AFHDS2A)
		return 0;
	uint64_t cval = 0;
	int cbits = cand->addr_len * 8;

	for (int k = 0; k < cand->addr_len; k++)
		cval = (cval << 8) | cand->addr[k];

	for (int ci = 0; ci < t->n_conf; ci++) {
		const struct esb_device *e = &t->devs[t->conf_list[ci]];

		if (!e->used || !e->confirmed || e == cand || e->kind >= ESB_FLYSKY_AFHDS2A)
			continue;
		if (e->hits < 10 || e->rate_bps != cand->rate_bps || e->addr_len < 4)
			continue;
		if (cand->hits * 10 >= e->hits)
			continue;
		uint64_t pre = (e->addr[0] & 0x80u) ? 0xAAull : 0x55ull;
		uint64_t base = pre;
		int bbits = 8 + e->addr_len * 8;

		for (int k = 0; k < e->addr_len; k++)
			base = (base << 8) | e->addr[k];
		for (int s = 1; s <= 19; s++) {
			if (s == 8 || s == 16)
				continue;	/* byte-aligned shift == 0: never suppress sibling pipes! */
			int ov = bbits - s;

			if (ov > cbits)
				ov = cbits;
			if (ov < 24)
				break;
			uint64_t mask = (ov == 64) ? ~0ull : ((1ull << ov) - 1ull);
			uint64_t sb = (base >> (bbits - s - ov)) & mask;
			uint64_t sc = (cval >> (cbits - ov)) & mask;
			int max_err = ov >= 32 ? 2 : 1;

			if (popcount64(sb ^ sc) <= max_err)
				return 1;
		}
	}
	return 0;
}

void esb_track_cfg_default(struct esb_track_cfg *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->confirm_crc16 = 2;
	cfg->confirm_other = 3;
	cfg->expire_ms = 300000.0;
	cfg->keep_payload = 1;
}

struct esb_tracker *esb_track_new(const struct esb_track_cfg *cfg)
{
	struct esb_tracker *t = calloc(1, sizeof(*t));

	if (!t)
		return NULL;
	if (cfg)
		t->cfg = *cfg;
	else
		esb_track_cfg_default(&t->cfg);
	if (t->cfg.confirm_crc16 < 1)
		t->cfg.confirm_crc16 = 1;
	if (t->cfg.confirm_other < 1)
		t->cfg.confirm_other = 1;
	pthread_mutex_init(&t->lock, NULL);
	track_rebuild_index_locked(t);
	return t;
}

void esb_track_free(struct esb_tracker *t)
{
	if (!t)
		return;
	pthread_mutex_destroy(&t->lock);
	free(t);
}

void esb_track_set_keep_payload(struct esb_tracker *t, int keep)
{
	if (!t)
		return;
	pthread_mutex_lock(&t->lock);
	t->cfg.keep_payload = keep ? 1 : 0;
	if (!t->cfg.keep_payload) {
		for (int i = 0; i < ESB_TRACK_MAX; i++) {
			t->devs[i].last_payload_len = 0;
			memset(t->devs[i].last_payload, 0, sizeof(t->devs[i].last_payload));
		}
	}
	pthread_mutex_unlock(&t->lock);
}

void esb_track_clear(struct esb_tracker *t)
{
	if (!t)
		return;
	pthread_mutex_lock(&t->lock);
	memset(t->devs, 0, sizeof(t->devs));
	track_rebuild_index_locked(t);
	pthread_mutex_unlock(&t->lock);
}

static void expire_locked(struct esb_tracker *t, uint64_t now_ns)
{
	if (t->cfg.expire_ms <= 0.0 || !now_ns)
		return;
	uint64_t ttl_ns = (uint64_t)(t->cfg.expire_ms * 1e6);
	int removed = 0;

	for (int i = 0; i < ESB_TRACK_MAX; i++) {
		if (t->devs[i].used && now_ns > t->devs[i].last_ns && now_ns - t->devs[i].last_ns > ttl_ns) {
			memset(&t->devs[i], 0, sizeof(t->devs[i]));
			removed = 1;
		}
	}
	if (removed)
		track_rebuild_index_locked(t);
}

static int track_add_impl(struct esb_tracker *t, const struct esb_packet *p, const struct esb_rx_meta *m,
			  const struct esb_rc_frame *pre_rc, struct esb_rc_frame *rc_out)
{
	if (!t || !p || !m)
		return 0;

	pthread_mutex_lock(&t->lock);
	struct esb_device *d = track_find_locked(t, p->addr, p->addr_len, m->rate_bps, p->kind);
	int is_new = 0;

	if (!d) {
		int free_idx = -1;

		for (int i = 0; i < ESB_TRACK_MAX; i++) {
			if (!t->devs[i].used) {
				free_idx = i;
				break;
			}
		}
		if (free_idx < 0) {
			expire_locked(t, m->t_ns);
			for (int i = 0; i < ESB_TRACK_MAX; i++) {
				if (!t->devs[i].used) {
					free_idx = i;
					break;
				}
			}
		}
		int evicted = 0;

		if (free_idx < 0) {
			/* Evict the oldest unconfirmed device first, otherwise oldest overall. */
			int best_unconf = -1, best_any = 0;

			for (int i = 0; i < ESB_TRACK_MAX; i++) {
				if (!t->devs[i].confirmed &&
				    (best_unconf < 0 || t->devs[i].last_ns < t->devs[best_unconf].last_ns))
					best_unconf = i;
				if (t->devs[i].last_ns < t->devs[best_any].last_ns)
					best_any = i;
			}
			free_idx = best_unconf >= 0 ? best_unconf : best_any;
			evicted = 1;
		}
		d = &t->devs[free_idx];
		memset(d, 0, sizeof(*d));
		d->used = 1;
		d->addr_len = p->addr_len;
		memcpy(d->addr, p->addr, (size_t)p->addr_len);
		d->rate_bps = m->rate_bps;
		d->kind = p->kind;
		d->crc_len = p->crc_len;
		d->first_ns = m->t_ns;
		is_new = 1;
		if (evicted) {
			track_rebuild_index_locked(t);
		} else {
			uint32_t slot = track_hash(d->addr, d->addr_len, d->rate_bps, d->kind) & TRACK_HTAB_MASK;

			while (t->htab[slot] >= 0)
				slot = (slot + 1u) & TRACK_HTAB_MASK;
			t->htab[slot] = (int16_t)free_idx;
		}
	}

	d->hits++;
	if (m->t_ns < d->first_ns)
		d->first_ns = m->t_ns;
	d->crc_len = p->crc_len;
	if (m->channel >= 0 && m->channel < ESB_NCHAN) {
		uint32_t ts_s = m->t_ns > 0 ? (uint32_t)(m->t_ns / 1000000000ull) + 1u : 0u;

		d->chan_mask[m->channel >> 3] |= (uint8_t)(1u << (m->channel & 7));
		d->chan_hits[m->channel]++;
		if (ts_s > d->chan_last_s[m->channel])
			d->chan_last_s[m->channel] = ts_s;
	}
	if (d->hits == 1 || m->t_ns >= d->last_ns) {
		d->last_ns = m->t_ns;
		d->last_channel = m->channel;
		d->rssi_dbfs = m->rssi_dbfs;
		d->noise_dbfs = m->noise_dbfs;
		d->rssi_dbm = m->rssi_dbm;
		d->noise_dbm = m->noise_dbm;
		d->have_dbm = m->have_dbm;
		d->cfo_hz = m->cfo_hz;
		if (m->has_fix) {
			d->has_fix = 1;
			d->fix = m->fix;
		}
		d->last_pid = p->pid;
		d->last_no_ack = p->no_ack;
		if (t->cfg.keep_payload && p->payload_len > 0 && p->payload_len <= ESB_PAYLOAD_MAX) {
			d->last_payload_len = p->payload_len;
			memcpy(d->last_payload, p->payload, (size_t)p->payload_len);
		} else {
			d->last_payload_len = 0;
		}
	} else if (m->has_fix && !d->has_fix) {
		d->has_fix = 1;
		d->fix = m->fix;
	}
	if (m->has_aoa) {
		if (!d->aoa_sm.initialized)
			aoa_smoother_init(&d->aoa_sm, 0.25f);
		aoa_smoother_update(&d->aoa_sm, m->aoa_raw_phase_rad, m->aoa_coherence);
		d->has_aoa = 1;
		d->aoa_bearing_deg = m->aoa_bearing_deg;
		d->aoa_mirror_deg = m->aoa_mirror_deg;
		d->aoa_phase_deg = m->aoa_phase_deg;
		d->aoa_coherence = m->aoa_coherence;
		d->aoa_mirror_ambiguous = m->aoa_mirror_ambiguous;
	}

	if (p->payload_len >= 0 && p->payload_len <= ESB_PAYLOAD_MAX &&
	    d->plen_hits[p->payload_len] < UINT16_MAX)
		d->plen_hits[p->payload_len]++;

	struct esb_hid_info hi;

	esb_classify_hid(p, m->rate_bps, &hi);
	if (hi.detected) {
		d->hid_detected = 1;
		if (hi.vendor && hi.vendor[0]) {
			struct esb_sb vsb;

			esb_sb_init(&vsb, d->hid_vendor, sizeof(d->hid_vendor));
			esb_sb_puts(&vsb, hi.vendor);
		}
		if (hi.unencrypted)
			d->hid_unencrypted = 1;
		if (hi.mousejack_exposure)
			d->mousejack_exposure = 1;
	}

	{
		struct esb_rc_frame rcf;
		int have_rc = 0;

		if (pre_rc && pre_rc->proto != ESB_RC_NONE) {
			rcf = *pre_rc;
			have_rc = 1;
		} else if (p->kind < ESB_FLYSKY_AFHDS2A && esb_rc_decode(p->payload, p->payload_len, &rcf)) {
			have_rc = 1;
		}
		if (have_rc) {
			rcf.stream_t_ns = m->t_ns;
			if (!d->has_rc) {
				d->has_rc = 1;
				d->rc = rcf;
				if (rcf.hub_raw_len > 0 || rcf.sport_raw_len > 0) {
					memset(&d->rc.stream, 0, sizeof(d->rc.stream));
					esb_rc_merge(&d->rc, &rcf);
				}
				d->rc_first_ns = m->t_ns;
				d->rc_last_ns = m->t_ns;
				d->rc_packets = 1;
				d->rc_pkt_rate_hz = 0.0f;
			} else {
				d->rc_packets++;
				if (m->t_ns < d->rc_first_ns)
					d->rc_first_ns = m->t_ns;
				if (m->t_ns >= d->rc_last_ns) {
					esb_rc_merge(&d->rc, &rcf);
					if (m->t_ns > d->rc_last_ns) {
						uint64_t dt_ns = m->t_ns - d->rc_last_ns;

						if (dt_ns >= 1000000ull && dt_ns <= 5000000000ull) {
							float inst = (float)(1e9 / (double)dt_ns);

							d->rc_pkt_rate_hz = (d->rc_pkt_rate_hz > 0.0f)
									    ? (d->rc_pkt_rate_hz * 0.75f + inst * 0.25f)
									    : inst;
						} else if (m->t_ns > d->rc_first_ns) {
							double span = (double)(m->t_ns - d->rc_first_ns) * 1e-9;

							if (span > 0.001)
								d->rc_pkt_rate_hz = (float)((double)(d->rc_packets - 1) / span);
						}
						d->rc_last_ns = m->t_ns;
					}
				} else if (d->rc.proto == rcf.proto) {
					esb_rc_backfill(&d->rc, &rcf);
				}
			}
			if (rc_out)
				*rc_out = d->rc;
		}
	}

	int is_rc_gfsk = (p->kind >= ESB_FLYSKY_AFHDS2A);
	int need = (is_rc_gfsk || ((p->kind == ESB_ENHANCED || p->kind == ESB_EXT9) && p->crc_len == 2 && p->addr_len >= 4))
			   ? t->cfg.confirm_crc16
			   : t->cfg.confirm_other;
	int eff_hits = (p->kind == ESB_LEGACY && p->payload_len >= 0 && p->payload_len <= ESB_PAYLOAD_MAX)
			       ? (int)d->plen_hits[p->payload_len]
			       : (int)d->hits;
	int ret;

	if (d->confirmed) {
		ret = 2;
	} else if (is_shifted_shadow_locked(t, d)) {
		/* Preamble-shifted ghost of an active confirmed device on this channel: drop
		 * from both device table and PCAP/SSE output (return -1). */
		memset(d, 0, sizeof(*d));
		track_rebuild_index_locked(t);
		ret = -1;
	} else if (eff_hits >= need) {
		d->confirmed = 1;
		t->conf_list[t->n_conf++] = (int16_t)(d - t->devs);
		ret = 1;
	} else {
		ret = 0;
	}
	(void)is_new;
	pthread_mutex_unlock(&t->lock);
	return ret;
}

int esb_track_add(struct esb_tracker *t, const struct esb_packet *p, const struct esb_rx_meta *m)
{
	return track_add_impl(t, p, m, NULL, NULL);
}

int esb_track_add_rc(struct esb_tracker *t, const struct esb_packet *p, const struct esb_rx_meta *m,
		     const struct esb_rc_frame *rcf, struct esb_rc_frame *rc_out)
{
	return track_add_impl(t, p, m, rcf, rc_out);
}

int esb_track_prefers_legacy(struct esb_tracker *t, const uint8_t *addr, int addr_len, int rate_bps)
{
	int has_leg = 0, has_ext9 = 0;

	if (!t || !addr || addr_len <= 0)
		return 0;
	pthread_mutex_lock(&t->lock);
	for (int i = 0; i < ESB_TRACK_MAX; i++) {
		const struct esb_device *e = &t->devs[i];

		if (!e->used || e->addr_len != addr_len || e->rate_bps != rate_bps)
			continue;
		if (memcmp(e->addr, addr, (size_t)addr_len) != 0)
			continue;
		if (e->kind == ESB_LEGACY && e->plen_hits[ESB_PAYLOAD_MAX] > 0)
			has_leg = 1;
		else if (e->kind == ESB_EXT9 && e->hits > 0)
			has_ext9 = 1;
	}
	pthread_mutex_unlock(&t->lock);
	return has_leg && !has_ext9;
}

int esb_track_focus_mask(struct esb_tracker *t, const uint8_t *prefix, int prefix_len,
			 uint64_t *lo_out, uint64_t *hi_out)
{
	uint64_t lo = 0, hi = 0;
	int matches = 0;

	if (lo_out)
		*lo_out = 0;
	if (hi_out)
		*hi_out = 0;
	if (!t || !prefix || prefix_len < 1 || prefix_len > ESB_ADDR_MAX)
		return 0;

	uint64_t ch_hits[ESB_NCHAN] = { 0 };
	uint32_t ch_last_s[ESB_NCHAN] = { 0 };
	uint64_t raw_lo = 0, raw_hi = 0;
	uint64_t max_hits = 0;
	uint32_t max_last_s = 0;

	pthread_mutex_lock(&t->lock);
	for (int ci = 0; ci < t->n_conf; ci++) {
		const struct esb_device *e = &t->devs[t->conf_list[ci]];

		if (!e->used || !e->confirmed || e->addr_len < prefix_len)
			continue;
		if (memcmp(e->addr, prefix, (size_t)prefix_len) != 0)
			continue;
		matches++;
		for (int c = 0; c < ESB_NCHAN; c++) {
			if ((e->chan_mask[c >> 3] >> (c & 7)) & 1u) {
				if (c < 64)
					raw_lo |= 1ull << c;
				else
					raw_hi |= 1ull << (c - 64);
				ch_hits[c] += e->chan_hits[c] > 0 ? e->chan_hits[c] : 1u;
				if (ch_hits[c] > max_hits)
					max_hits = ch_hits[c];
				if (e->chan_last_s[c] > ch_last_s[c]) {
					ch_last_s[c] = e->chan_last_s[c];
					if (ch_last_s[c] > max_last_s)
						max_last_s = ch_last_s[c];
				}
			}
		}
	}
	pthread_mutex_unlock(&t->lock);

	if (max_hits >= 4) {
		/* Once the target has active multi-hit channels, exclude 1-hit bleed channels
		 * and stale channels inactive for > 45 s relative to the target's newest hit. */
		for (int c = 0; c < ESB_NCHAN; c++) {
			if (ch_hits[c] < 2)
				continue;
			if (max_last_s > ch_last_s[c] && ch_last_s[c] > 0 &&
			    max_last_s - ch_last_s[c] > 45u)
				continue;
			if (c < 64)
				lo |= 1ull << c;
			else
				hi |= 1ull << (c - 64);
		}
		if ((lo | hi) == 0) {
			lo = raw_lo;
			hi = raw_hi;
		}
	} else {
		lo = raw_lo;
		hi = raw_hi;
	}
	if (lo_out)
		*lo_out = lo;
	if (hi_out)
		*hi_out = hi;
	return matches;
}

int esb_track_snapshot_known(struct esb_tracker *t, int rate_bps, struct esb_known_addr *out, int max_out)
{
	if (!t || !out || max_out <= 0)
		return 0;
	if (max_out > ESB_KNOWN_ADDR_MAX)
		max_out = ESB_KNOWN_ADDR_MAX;

	uint64_t hits_arr[ESB_KNOWN_ADDR_MAX];
	int n = 0;

	pthread_mutex_lock(&t->lock);
	for (int ci = 0; ci < t->n_conf; ci++) {
		const struct esb_device *e = &t->devs[t->conf_list[ci]];

		if (!e->used || !e->confirmed || e->addr_len != ESB_ADDR_MAX || e->crc_len != 2)
			continue;
		if (e->rate_bps != rate_bps)
			continue;
		if (e->kind != ESB_ENHANCED && e->kind != ESB_EXT9 && e->kind != ESB_LEGACY)
			continue;

		int best_pl = -1;
		uint16_t best_cnt = 0;

		for (int pl = 0; pl <= ESB_PAYLOAD_MAX; pl++) {
			if (e->plen_hits[pl] > best_cnt) {
				best_cnt = e->plen_hits[pl];
				best_pl = pl;
			}
		}

		struct esb_known_addr ka;

		memcpy(ka.addr, e->addr, ESB_ADDR_MAX);
		ka.prefix4 = ((uint32_t)e->addr[0] << 24) | ((uint32_t)e->addr[1] << 16) |
			     ((uint32_t)e->addr[2] << 8) | (uint32_t)e->addr[3];
		ka.addr_len = e->addr_len;
		ka.kind = e->kind;
		ka.last_payload_len = best_pl;

		/* Insertion-sort top max_out devices by descending hits. */
		int pos = n;

		if (pos == max_out) {
			if (e->hits <= hits_arr[max_out - 1])
				continue;
			pos = max_out - 1;
		} else {
			n++;
		}
		while (pos > 0 && hits_arr[pos - 1] < e->hits) {
			out[pos] = out[pos - 1];
			hits_arr[pos] = hits_arr[pos - 1];
			pos--;
		}
		out[pos] = ka;
		hits_arr[pos] = e->hits;
	}
	pthread_mutex_unlock(&t->lock);
	return n;
}

void esb_track_expire(struct esb_tracker *t, uint64_t now_ns)
{
	if (!t)
		return;
	pthread_mutex_lock(&t->lock);
	expire_locked(t, now_ns);
	pthread_mutex_unlock(&t->lock);
}

void esb_track_counts(struct esb_tracker *t, int *total_devs, int *confirmed_devs)
{
	int tot = 0, conf = 0;

	if (t) {
		pthread_mutex_lock(&t->lock);
		for (int i = 0; i < ESB_TRACK_MAX; i++) {
			if (!t->devs[i].used)
				continue;
			tot++;
			if (t->devs[i].confirmed)
				conf++;
		}
		pthread_mutex_unlock(&t->lock);
	}
	if (total_devs)
		*total_devs = tot;
	if (confirmed_devs)
		*confirmed_devs = conf;
}

void esb_track_hid_counts(struct esb_tracker *t, int *hid_devs, int *unenc_devs, int *mousejack_devs)
{
	int hid = 0, unenc = 0, mj = 0;

	if (t) {
		pthread_mutex_lock(&t->lock);
		for (int i = 0; i < ESB_TRACK_MAX; i++) {
			const struct esb_device *d = &t->devs[i];

			if (!d->used || !d->confirmed)
				continue;
			if (d->hid_detected)
				hid++;
			if (d->hid_unencrypted)
				unenc++;
			if (d->mousejack_exposure)
				mj++;
		}
		pthread_mutex_unlock(&t->lock);
	}
	if (hid_devs)
		*hid_devs = hid;
	if (unenc_devs)
		*unenc_devs = unenc;
	if (mousejack_devs)
		*mousejack_devs = mj;
}

void esb_track_rc_counts(struct esb_tracker *t, int *rc_devs)
{
	int rc = 0;

	if (t) {
		pthread_mutex_lock(&t->lock);
		for (int i = 0; i < ESB_TRACK_MAX; i++) {
			const struct esb_device *d = &t->devs[i];

			if (d->used && d->confirmed && d->has_rc)
				rc++;
		}
		pthread_mutex_unlock(&t->lock);
	}
	if (rc_devs)
		*rc_devs = rc;
}

static void sb_put_hex(struct esb_sb *sb, const uint8_t *bytes, int len)
{
	static const char hex[] = "0123456789abcdef";

	esb_sb_puts(sb, "\"");
	for (int i = 0; i < len; i++) {
		char pair[3] = { hex[bytes[i] >> 4], hex[bytes[i] & 0x0f], '\0' };
		esb_sb_puts(sb, pair);
	}
	esb_sb_puts(sb, "\"");
}

static int parse_hex_addr(const char *hex, uint8_t out[ESB_ADDR_MAX])
{
	if (!hex || !*hex)
		return 0;
	size_t slen = strlen(hex);

	if (slen < 4u || slen > (size_t)(ESB_ADDR_MAX * 2) || (slen & 1u))
		return 0;
	int n = (int)(slen / 2);

	for (int i = 0; i < n; i++) {
		int hi = tolower((unsigned char)hex[2 * i]);
		int lo = tolower((unsigned char)hex[2 * i + 1]);
		int vhi = (hi >= '0' && hi <= '9') ? (hi - '0') : (hi >= 'a' && hi <= 'f') ? (10 + hi - 'a') : -1;
		int vlo = (lo >= '0' && lo <= '9') ? (lo - '0') : (lo >= 'a' && lo <= 'f') ? (10 + lo - 'a') : -1;

		if (vhi < 0 || vlo < 0)
			return 0;
		out[i] = (uint8_t)((vhi << 4) | vlo);
	}
	return n;
}

int esb_track_get_raw_phase(struct esb_tracker *t, const char *addr_hex,
			    float *raw_phase_rad, float *coherence, int *channel)
{
	uint8_t want[ESB_ADDR_MAX];
	int want_len = parse_hex_addr(addr_hex, want);

	if (!t || want_len <= 0)
		return -1;
	pthread_mutex_lock(&t->lock);
	const struct esb_device *best = NULL;

	for (int i = 0; i < ESB_TRACK_MAX; i++) {
		const struct esb_device *d = &t->devs[i];

		if (!d->used || !d->has_aoa || d->addr_len != want_len)
			continue;
		if (memcmp(d->addr, want, (size_t)want_len) != 0)
			continue;
		if (!best || (d->confirmed && !best->confirmed) ||
		    (d->confirmed == best->confirmed && d->hits > best->hits))
			best = d;
	}
	int rc = -1;

	if (best && aoa_smoother_get_phase(&best->aoa_sm, raw_phase_rad, coherence) == 0) {
		if (channel)
			*channel = best->last_channel;
		rc = 0;
	}
	pthread_mutex_unlock(&t->lock);
	return rc;
}

static inline double esb_fin(double v)
{
	return isfinite(v) ? v : 0.0;
}

int esb_track_json_aoa(struct esb_tracker *t, const struct aoa_cal *cal, char *buf, size_t cap, uint64_t now_ns)
{
	struct esb_sb sb;

	esb_sb_init(&sb, buf, cap);
	esb_sb_puts(&sb, "[");
	if (!t) {
		esb_sb_puts(&sb, "]");
		return (int)sb.len;
	}
	pthread_mutex_lock(&t->lock);
	if (now_ns)
		expire_locked(t, now_ns);
	int keep_payload = t->cfg.keep_payload;
	int first = 1;

	for (int i = 0; i < ESB_TRACK_MAX; i++) {
		const struct esb_device *d = &t->devs[i];
		char item[2048];
		struct esb_sb isb;

		if (!d->used || !d->confirmed)
			continue;
		esb_sb_init(&isb, item, sizeof(item));
		if (!first)
			esb_sb_puts(&isb, ",");

		esb_sb_puts(&isb, "{\"addr\":");
		sb_put_hex(&isb, d->addr, d->addr_len);
		esb_sb_printf(&isb,
			      ",\"addr_len\":%d,\"kind\":\"%s\",\"rate_bps\":%d,\"crc_len\":%d,"
			      "\"hits\":%llu,\"first_ns\":%llu,\"last_ns\":%llu,"
			      "\"rssi_dbfs\":%.1f,\"noise_dbfs\":%.1f,\"cfo_hz\":%.0f,"
			      "\"last_pid\":%d,\"last_no_ack\":%d,\"last_payload_len\":%d",
			      d->addr_len, kind_name(d->kind), d->rate_bps, d->crc_len,
			      (unsigned long long)d->hits, (unsigned long long)d->first_ns,
			      (unsigned long long)d->last_ns, esb_fin((double)d->rssi_dbfs),
			      esb_fin((double)d->noise_dbfs), esb_fin((double)d->cfo_hz),
			      d->last_pid, d->last_no_ack, d->last_payload_len);
		if (d->have_dbm)
			esb_sb_printf(&isb, ",\"rssi_dbm\":%.1f,\"noise_dbm\":%.1f",
				      esb_fin((double)d->rssi_dbm), esb_fin((double)d->noise_dbm));
		if (d->has_aoa) {
			float b_deg = d->aoa_bearing_deg;
			float m_deg = d->aoa_mirror_deg;
			float p_deg = d->aoa_phase_deg;
			float coh = d->aoa_coherence;
			int mir = d->aoa_mirror_ambiguous;
			struct aoa_estimate est;

			if (aoa_smoother_estimate(&d->aoa_sm, cal, AOA_BAND_2G4,
						  esb_channel_hz(d->last_channel), &est) == 0 && est.valid) {
				b_deg = est.bearing_deg;
				m_deg = est.mirror_deg;
				p_deg = est.cal_phase_deg;
				coh = est.coherence;
				mir = est.mirror_ambiguous;
			}
			esb_sb_printf(&isb,
				      ",\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,"
				      "\"phase_deg\":%.1f,\"coherence\":%.3f,\"mirror_ambiguous\":%s",
				      esb_fin((double)b_deg), esb_fin((double)m_deg),
				      esb_fin((double)p_deg), esb_fin((double)coh),
				      mir ? "true" : "false");
		}
		if (d->has_fix)
			esb_sb_printf(&isb, ",\"rx_gps\":{\"lat\":%.7f,\"lon\":%.7f,\"alt_m\":%.1f}",
				      esb_fin(d->fix.lat), esb_fin(d->fix.lon), esb_fin(d->fix.alt_m));
		esb_sb_printf(&isb, ",\"hid_unencrypted\":%s,\"mousejack_exposure\":%s",
			      d->hid_unencrypted ? "true" : "false",
			      d->mousejack_exposure ? "true" : "false");
		if (d->hid_detected && d->hid_vendor[0]) {
			esb_sb_puts(&isb, ",\"hid_vendor\":");
			esb_sb_put_json_str(&isb, d->hid_vendor);
		}
		if (d->has_rc) {
			esb_sb_puts(&isb, ",\"rc\":");
			esb_rc_format_json(&d->rc, d->rc_pkt_rate_hz, d->rc_packets, &isb);
		}
		if (keep_payload && d->last_payload_len > 0) {
			esb_sb_puts(&isb, ",\"last_payload\":");
			sb_put_hex(&isb, d->last_payload, d->last_payload_len);
		}
		esb_sb_puts(&isb, ",\"channels\":[");
		int cfirst = 1;

		for (int c = 0; c < ESB_NCHAN; c++) {
			if (d->chan_mask[c >> 3] & (1u << (c & 7))) {
				if (!cfirst)
					esb_sb_puts(&isb, ",");
				cfirst = 0;
				esb_sb_printf(&isb, "%d", c);
			}
		}
		esb_sb_puts(&isb, "]}");
		if (isb.truncated || sb.len + isb.len + 2 >= sb.cap)
			break;
		esb_sb_puts(&sb, isb.buf);
		first = 0;
	}
	pthread_mutex_unlock(&t->lock);
	esb_sb_puts(&sb, "]");
	return (int)sb.len;
}

int esb_track_json(struct esb_tracker *t, char *buf, size_t cap, uint64_t now_ns)
{
	return esb_track_json_aoa(t, NULL, buf, cap, now_ns);
}

int esb_track_rc_json_aoa(struct esb_tracker *t, const struct aoa_cal *cal, char *buf, size_t cap, uint64_t now_ns)
{
	struct esb_sb sb;

	esb_sb_init(&sb, buf, cap);
	esb_sb_puts(&sb, "[");
	if (!t) {
		esb_sb_puts(&sb, "]");
		return (int)sb.len;
	}
	pthread_mutex_lock(&t->lock);
	if (now_ns)
		expire_locked(t, now_ns);
	int first = 1;

	for (int i = 0; i < ESB_TRACK_MAX; i++) {
		const struct esb_device *d = &t->devs[i];
		char item[2048];
		struct esb_sb isb;

		if (!d->used || !d->confirmed || !d->has_rc)
			continue;
		esb_sb_init(&isb, item, sizeof(item));
		if (!first)
			esb_sb_puts(&isb, ",");
		esb_sb_puts(&isb, "{\"addr\":");
		sb_put_hex(&isb, d->addr, d->addr_len);
		esb_sb_puts(&isb, ",\"proto\":");
		esb_sb_put_json_str(&isb, esb_rc_proto_slug(d->rc.proto));
		if (d->rc.has_tx_id) {
			int w = d->rc.tx_id_bytes >= 2 && d->rc.tx_id_bytes <= 4 ? (int)d->rc.tx_id_bytes * 2 : 8;

			esb_sb_printf(&isb, ",\"tx_id\":\"0x%0*x\"", w, (unsigned)d->rc.tx_id);
		}
		uint64_t last_seen_ms = (now_ns > d->last_ns) ? ((now_ns - d->last_ns) / 1000000ull) : 0ull;

		esb_sb_printf(&isb,
			      ",\"kind\":\"%s\",\"rate_bps\":%d,\"channel\":%d,\"hits\":%llu,"
			      "\"rssi_dbfs\":%.1f,\"last_ns\":%llu,\"last_seen_ms\":%llu",
			      kind_name(d->kind), d->rate_bps, d->last_channel,
			      (unsigned long long)d->hits, esb_fin((double)d->rssi_dbfs),
			      (unsigned long long)d->last_ns, (unsigned long long)last_seen_ms);
		if (d->have_dbm)
			esb_sb_printf(&isb, ",\"rssi_dbm\":%.1f", esb_fin((double)d->rssi_dbm));
		if (d->rc.has_lqi)
			esb_sb_printf(&isb, ",\"lq\":%u", (unsigned)d->rc.rx_lqi);
		if (d->has_aoa) {
			float b_deg = d->aoa_bearing_deg;
			struct aoa_estimate est;

			if (aoa_smoother_estimate(&d->aoa_sm, cal, AOA_BAND_2G4,
						  esb_channel_hz(d->last_channel), &est) == 0 && est.valid)
				b_deg = est.bearing_deg;
			esb_sb_printf(&isb, ",\"aoa_deg\":%.1f", esb_fin((double)b_deg));
		}
		esb_sb_puts(&isb, ",\"rc\":");
		esb_rc_format_json(&d->rc, d->rc_pkt_rate_hz, d->rc_packets, &isb);
		esb_sb_puts(&isb, "}");
		if (isb.truncated || sb.len + isb.len + 2 >= sb.cap)
			break;
		esb_sb_puts(&sb, isb.buf);
		first = 0;
	}
	pthread_mutex_unlock(&t->lock);
	esb_sb_puts(&sb, "]");
	return (int)sb.len;
}

int esb_track_rc_json(struct esb_tracker *t, char *buf, size_t cap, uint64_t now_ns)
{
	return esb_track_rc_json_aoa(t, NULL, buf, cap, now_ns);
}

int esb_packet_json_rc(const struct esb_packet *p, const struct esb_rx_meta *m,
		       const struct esb_rc_frame *rcf_in, int confirmed,
		       int include_payload, char *buf, size_t cap)
{
	struct esb_sb sb;

	esb_sb_init(&sb, buf, cap);
	esb_sb_puts(&sb, "{\"type\":\"packet\",\"addr\":");
	sb_put_hex(&sb, p->addr, p->addr_len);
	esb_sb_printf(&sb,
		      ",\"addr_len\":%d,\"kind\":\"%s\",\"channel\":%d,\"freq_mhz\":%d,"
		      "\"rate_bps\":%d,\"pid\":%d,\"no_ack\":%d,\"payload_len\":%d,"
		      "\"crc_len\":%d,\"crc\":\"0x%0*x\",\"confirmed\":%s,\"t_ns\":%llu,"
		      "\"rssi_dbfs\":%.1f,\"noise_dbfs\":%.1f,\"cfo_hz\":%.0f",
		      p->addr_len, kind_name(p->kind), m->channel, 2400 + m->channel,
		      m->rate_bps, p->pid, p->no_ack, p->payload_len, p->crc_len,
		      p->crc_len * 2, (unsigned)p->crc, confirmed ? "true" : "false",
		      (unsigned long long)m->t_ns, esb_fin((double)m->rssi_dbfs),
		      esb_fin((double)m->noise_dbfs), esb_fin((double)m->cfo_hz));
	if (m->have_dbm)
		esb_sb_printf(&sb, ",\"rssi_dbm\":%.1f,\"noise_dbm\":%.1f",
			      esb_fin((double)m->rssi_dbm), esb_fin((double)m->noise_dbm));
	if (m->has_aoa)
		esb_sb_printf(&sb,
			      ",\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,"
			      "\"phase_deg\":%.1f,\"coherence\":%.3f,\"mirror_ambiguous\":%s",
			      esb_fin((double)m->aoa_bearing_deg), esb_fin((double)m->aoa_mirror_deg),
			      esb_fin((double)m->aoa_phase_deg), esb_fin((double)m->aoa_coherence),
			      m->aoa_mirror_ambiguous ? "true" : "false");
	if (m->has_fix)
		esb_sb_printf(&sb, ",\"rx_gps\":{\"lat\":%.7f,\"lon\":%.7f,\"alt_m\":%.1f}",
			      esb_fin(m->fix.lat), esb_fin(m->fix.lon), esb_fin(m->fix.alt_m));
	{
		struct esb_hid_info hi;

		esb_classify_hid(p, m->rate_bps, &hi);
		esb_sb_printf(&sb, ",\"hid_unencrypted\":%s,\"mousejack_exposure\":%s",
			      hi.unencrypted ? "true" : "false",
			      hi.mousejack_exposure ? "true" : "false");
		if (hi.detected && hi.vendor && hi.vendor[0]) {
			esb_sb_puts(&sb, ",\"hid_vendor\":");
			esb_sb_put_json_str(&sb, hi.vendor);
		}
	}
	if (rcf_in && rcf_in->proto != ESB_RC_NONE) {
		esb_sb_puts(&sb, ",\"rc\":");
		esb_rc_format_json(rcf_in, 0.0f, 0, &sb);
	} else {
		struct esb_rc_frame rcf;

		if (p->kind < ESB_FLYSKY_AFHDS2A && esb_rc_decode(p->payload, p->payload_len, &rcf)) {
			esb_sb_puts(&sb, ",\"rc\":");
			esb_rc_format_json(&rcf, 0.0f, 0, &sb);
		}
	}
	if (include_payload && p->payload_len > 0) {
		esb_sb_puts(&sb, ",\"payload\":");
		sb_put_hex(&sb, p->payload, p->payload_len);
	}
	esb_sb_puts(&sb, "}");
	if (sb.truncated) {
		if (cap > 0)
			buf[0] = '\0';
		return 0;
	}
	return (int)sb.len;
}

int esb_packet_json(const struct esb_packet *p, const struct esb_rx_meta *m, int confirmed,
		    int include_payload, char *buf, size_t cap)
{
	return esb_packet_json_rc(p, m, NULL, confirmed, include_payload, buf, cap);
}
