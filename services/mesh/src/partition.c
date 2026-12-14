// SPDX-License-Identifier: MIT
/*
 * Deterministic same-role RF band partition planner (T3-02).
 */
#include "partition.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

struct part_node {
	char node_id[MESH_NODE_ID_MAX];
	uint8_t mac[6];
	char role[MESH_ROLE_MAX];
};

static int role_is_partitionable(const char *r)
{
	if (!r || !r[0])
		return 0;
	return strcmp(r, "esb") == 0 ||
	       strcmp(r, "spectrum") == 0 ||
	       strcmp(r, "sniffer") == 0 ||
	       strcmp(r, "sigwatch") == 0 ||
	       strcmp(r, "droneid") == 0 ||
	       strcmp(r, "fpv") == 0 ||
	       strcmp(r, "elrs") == 0 ||
	       strcmp(r, "auracast") == 0 ||
	       strcmp(r, "ism") == 0 ||
	       strcmp(r, "radar") == 0;
}

static int normalize_single_role(const char *r, char *out, size_t cap)
{
	if (!r || !r[0] || !out || cap == 0)
		return 0;
	if (strcmp(r, "esb") == 0 || strcmp(r, "esb-video") == 0) {
		snprintf(out, cap, "esb");
		return 1;
	}
	if (strcmp(r, "sniffer+sigwatch") == 0 || strcmp(r, "sniffer") == 0) {
		snprintf(out, cap, "sniffer");
		return 1;
	}
	if (strcmp(r, "sigwatch") == 0) {
		snprintf(out, cap, "sigwatch");
		return 1;
	}
	if (strcmp(r, "spectrum") == 0) {
		snprintf(out, cap, "spectrum");
		return 1;
	}
	if (strcmp(r, "droneid") == 0) {
		snprintf(out, cap, "droneid");
		return 1;
	}
	if (strcmp(r, "fpv") == 0) {
		snprintf(out, cap, "fpv");
		return 1;
	}
	if (strcmp(r, "elrs") == 0) {
		snprintf(out, cap, "elrs");
		return 1;
	}
	if (strcmp(r, "auracast") == 0) {
		snprintf(out, cap, "auracast");
		return 1;
	}
	if (strcmp(r, "ism") == 0) {
		snprintf(out, cap, "ism");
		return 1;
	}
	if (strcmp(r, "radar") == 0) {
		snprintf(out, cap, "radar");
		return 1;
	}
	return 0;
}

int mesh_partition_canonical_role(const char *active_svc, const char *assigned_role,
				  char *out, size_t cap)
{
	if (!out || cap == 0)
		return 0;
	out[0] = '\0';
	if (active_svc && strcmp(active_svc, "idle") != 0 &&
	    normalize_single_role(active_svc, out, cap))
		return 1;
	if (assigned_role && strcmp(assigned_role, "idle") != 0 &&
	    normalize_single_role(assigned_role, out, cap))
		return 1;
	return 0;
}

static int compare_part_node(const struct part_node *a, const struct part_node *b)
{
	int cmp = strcmp(a->node_id, b->node_id);

	if (cmp != 0)
		return cmp;
	return memcmp(a->mac, b->mac, 6);
}

int mesh_esb_diversity_valid(const struct mesh_esb_diversity_cfg *cfg)
{
	if (!cfg)
		return -1;
	if (!cfg->enabled)
		return 0;
	if (cfg->lo_mhz < 2400 || cfg->lo_mhz > 2525)
		return -1;
	if (cfg->filter_mhz != 20 && cfg->filter_mhz != 40 &&
	    cfg->filter_mhz != 80 && cfg->filter_mhz != 160 &&
	    cfg->filter_mhz != 320)
		return -1;
	if (cfg->chan_start < 0 || cfg->chan_start > 125 ||
	    cfg->chan_end < 0 || cfg->chan_end > 125 ||
	    cfg->chan_start > cfg->chan_end)
		return -1;
	size_t alen = strnlen(cfg->target_addr, sizeof(cfg->target_addr));

	if (alen > 10u)
		return -1;
	for (size_t i = 0; i < alen; i++) {
		if (!isxdigit((unsigned char)cfg->target_addr[i]))
			return -1;
	}
	return 0;
}

static int esb_half_mhz_lo_khz(int s_mhz, int e_mhz)
{
	int lo_khz = ((s_mhz + e_mhz) / 2) * 1000 + 500;

	if (lo_khz > 2524500)
		lo_khz = 2524500;
	if (lo_khz < 2400500)
		lo_khz = 2400500;
	return lo_khz;
}

static void fill_esb_slot(struct mesh_band_partition *p, int slot, int count,
			  const struct mesh_esb_diversity_cfg *div)
{
	p->band_mask = MESH_BAND_2G4;
	p->band_id = 0;

	if (count <= 1) {
		/* 100% legacy single-node default (2462.5 MHz half-channel LO) */
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2525;
		p->lo_mhz = 2460;
		p->lo_khz = 2462500;
		p->filter_mhz = 320;
		p->chan_start = 0;
		p->chan_end = 125;
		p->overlap_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "wide");
		snprintf(p->label, sizeof(p->label), "wide 2400-2525 MHz");
		return;
	}

	if (div && div->enabled && mesh_esb_diversity_valid(div) == 0) {
		p->freq_start_mhz = 2400 + div->chan_start;
		p->freq_end_mhz = 2400 + div->chan_end;
		p->lo_mhz = div->lo_mhz;
		p->lo_khz = (div->lo_mhz >= 2525) ? 2524500 : (div->lo_mhz * 1000 + 500);
		p->filter_mhz = div->filter_mhz;
		p->chan_start = div->chan_start;
		p->chan_end = div->chan_end;
		p->overlap_mhz = div->chan_end - div->chan_start + 1;
		snprintf(p->band_mode, sizeof(p->band_mode), "diversity");
		snprintf(p->label, sizeof(p->label), "diversity %d MHz ch %d-%d",
			 div->lo_mhz, div->chan_start, div->chan_end);
		return;
	}

	if (count == 2) {
		p->overlap_mhz = 9;
		if (slot == 0) {
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2470;
			p->lo_khz = 2435500;
			p->lo_mhz = 2435;
			p->filter_mhz = 80;
			p->chan_start = 0;
			p->chan_end = 70;
			snprintf(p->band_mode, sizeof(p->band_mode), "ism");
			snprintf(p->label, sizeof(p->label), "ism 2400-2470 MHz");
		} else {
			p->freq_start_mhz = 2462;
			p->freq_end_mhz = 2525;
			p->lo_khz = 2493500;
			p->lo_mhz = 2493;
			p->filter_mhz = 80;
			p->chan_start = 62;
			p->chan_end = 125;
			snprintf(p->band_mode, sizeof(p->band_mode), "oob");
			snprintf(p->label, sizeof(p->label), "oob 2462-2525 MHz");
		}
		return;
	}

	if (count == 3) {
		/* 3-node smart ESB split: 2 staggered spatial-diversity partners on noisy ISM + 1
		 * dedicated node on clean OOB (2462-2525), all .5 MHz LOs & 80 MHz LPF/80 Msps.
		 * Staggering ISM LOs (2433.5 MHz ch 0-69 vs 2435.5 MHz ch 0-70) keeps every assigned
		 * channel within |off| <= 35.5 <= 36.0 MHz, preserves >=2x diversity across ALL
		 * ch 0-70 (ch 70 covered by slot 1 + OOB slot 2), and eliminates dual-node +-0.5 MHz
		 * ZIF DC-notch overlap ({33,34} vs {35,36}). */
		p->filter_mhz = 80;
		if (slot == 0) {
			p->overlap_mhz = 8;
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2469;
			p->lo_khz = 2433500;
			p->lo_mhz = 2433;
			p->chan_start = 0;
			p->chan_end = 69;
			snprintf(p->band_mode, sizeof(p->band_mode), "ism-div");
			snprintf(p->label, sizeof(p->label), "ism-div 2400-2469 MHz");
		} else if (slot == 1) {
			p->overlap_mhz = 9;
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2470;
			p->lo_khz = 2435500;
			p->lo_mhz = 2435;
			p->chan_start = 0;
			p->chan_end = 70;
			snprintf(p->band_mode, sizeof(p->band_mode), "ism-div");
			snprintf(p->label, sizeof(p->label), "ism-div 2400-2470 MHz");
		} else {
			p->overlap_mhz = 9;
			p->freq_start_mhz = 2462;
			p->freq_end_mhz = 2525;
			p->lo_khz = 2493500;
			p->lo_mhz = 2493;
			p->chan_start = 62;
			p->chan_end = 125;
			snprintf(p->band_mode, sizeof(p->band_mode), "oob");
			snprintf(p->label, sizeof(p->label), "oob 2462-2525 MHz");
		}
		return;
	}

	/* 4+ nodes: equal non-blind sub-bands across 2400..2525 MHz with 6 MHz overlap guards */
	int total_span = 125;
	int base_lo = 2400 + (total_span * slot) / count;
	int base_hi = 2400 + (total_span * (slot + 1)) / count;
	int s = (slot == 0) ? 2400 : (base_lo - 3);
	int e = (slot == count - 1) ? 2525 : (base_hi + 3);

	if (s < 2400)
		s = 2400;
	if (e > 2525)
		e = 2525;
	int span = e - s;

	p->freq_start_mhz = s;
	p->freq_end_mhz = e;
	p->lo_khz = esb_half_mhz_lo_khz(s, e);
	p->lo_mhz = p->lo_khz / 1000;
	if (span <= 40)
		p->filter_mhz = 40;
	else if (span <= 80)
		p->filter_mhz = 80;
	else
		p->filter_mhz = 160;
	p->chan_start = s - 2400;
	p->chan_end = e - 2400;
	p->overlap_mhz = 6;
	snprintf(p->band_mode, sizeof(p->band_mode), "sub");
	snprintf(p->label, sizeof(p->label), "sub %d-%d MHz", s, e);
}

static void fill_triband_slot(struct mesh_band_partition *p, int slot, int count, int is_spectrum)
{
	p->chan_start = -1;
	p->chan_end = -1;
	p->filter_mhz = 0;
	p->overlap_mhz = 0;

	if (count <= 1) {
		p->band_mask = MESH_BAND_2G4 | MESH_BAND_5G | MESH_BAND_6G;
		p->band_id = -1;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 7125;
		p->lo_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "all");
		snprintf(p->label, sizeof(p->label), "2.4+5+6 GHz");
		return;
	}

	if (count == 2) {
		if (slot == 0) {
			p->band_mask = MESH_BAND_2G4;
			p->band_id = 0;
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2500;
			p->lo_mhz = 2450;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
			snprintf(p->label, sizeof(p->label),
				 is_spectrum ? "2.4 GHz (100%%)" : "2.4 GHz");
		} else {
			p->band_mask = MESH_BAND_5G | MESH_BAND_6G;
			p->band_id = 1;
			p->freq_start_mhz = 5150;
			p->freq_end_mhz = 7125;
			p->lo_mhz = 5800;
			snprintf(p->band_mode, sizeof(p->band_mode), "5+6g");
			snprintf(p->label, sizeof(p->label), "5+6 GHz");
		}
		return;
	}

	if (count == 3) {
		if (slot == 0) {
			p->band_mask = MESH_BAND_2G4;
			p->band_id = 0;
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2500;
			p->lo_mhz = 2450;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
			snprintf(p->label, sizeof(p->label),
				 is_spectrum ? "2.4 GHz (100%%)" : "2.4 GHz");
		} else if (slot == 1) {
			p->band_mask = MESH_BAND_5G;
			p->band_id = 1;
			p->freq_start_mhz = 5150;
			p->freq_end_mhz = 5895;
			p->lo_mhz = 5520;
			snprintf(p->band_mode, sizeof(p->band_mode), "5g");
			snprintf(p->label, sizeof(p->label), "5 GHz");
		} else {
			p->band_mask = MESH_BAND_6G;
			p->band_id = 2;
			p->freq_start_mhz = 5925;
			p->freq_end_mhz = 7125;
			p->lo_mhz = 6525;
			snprintf(p->band_mode, sizeof(p->band_mode), "6g");
			snprintf(p->label, sizeof(p->label), "6 GHz");
		}
		return;
	}

	/* 4+ nodes: slot 0 gets dedicated 2.4 GHz; remaining M nodes split 5 GHz and 6 GHz sub-ranges */
	if (slot == 0) {
		p->band_mask = MESH_BAND_2G4;
		p->band_id = 0;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2500;
		p->lo_mhz = 2450;
		snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
		snprintf(p->label, sizeof(p->label), is_spectrum ? "2.4 GHz (100%%)" : "2.4 GHz");
		return;
	}

	int rem = count - 1;
	int n5 = rem / 2;
	int n6 = rem - n5;
	int ridx = slot - 1;

	if (ridx < n5) {
		int span = 5895 - 5150;
		int s = 5150 + (span * ridx) / n5;
		int e = 5150 + (span * (ridx + 1)) / n5;

		if (ridx > 0)
			s -= 10;
		if (ridx < n5 - 1)
			e += 10;
		if (s < 5150)
			s = 5150;
		if (e > 5895)
			e = 5895;
		p->band_mask = MESH_BAND_5G;
		p->band_id = 1;
		p->freq_start_mhz = s;
		p->freq_end_mhz = e;
		p->lo_mhz = (s + e) / 2;
		p->overlap_mhz = (n5 > 1) ? 20 : 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "5g-sub");
		snprintf(p->label, sizeof(p->label), "5G %d-%d MHz", s, e);
	} else {
		int k = ridx - n5;
		int span = 7125 - 5925;
		int s = 5925 + (span * k) / n6;
		int e = 5925 + (span * (k + 1)) / n6;

		if (k > 0)
			s -= 10;
		if (k < n6 - 1)
			e += 10;
		if (s < 5925)
			s = 5925;
		if (e > 7125)
			e = 7125;
		p->band_mask = MESH_BAND_6G;
		p->band_id = 2;
		p->freq_start_mhz = s;
		p->freq_end_mhz = e;
		p->lo_mhz = (s + e) / 2;
		p->overlap_mhz = (n6 > 1) ? 20 : 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "6g-sub");
		snprintf(p->label, sizeof(p->label), "6G %d-%d MHz", s, e);
	}
}

static void fill_droneid_slot(struct mesh_band_partition *p, int slot, int count)
{
	p->chan_start = -1;
	p->chan_end = -1;
	p->filter_mhz = 0;
	p->overlap_mhz = 0;

	if (count <= 1) {
		p->band_mask = MESH_BAND_2G4 | MESH_BAND_5G;
		p->band_id = -1;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 5850;
		p->lo_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "dual");
		snprintf(p->label, sizeof(p->label), "2.4+5.8 GHz");
		return;
	}

	if ((slot % 2) == 0) {
		p->band_mask = MESH_BAND_2G4;
		p->band_id = 0;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2485;
		p->lo_mhz = 2442;
		snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
		snprintf(p->label, sizeof(p->label), "2.4 GHz (band 0)");
	} else {
		p->band_mask = MESH_BAND_5G;
		p->band_id = 1;
		p->freq_start_mhz = 5725;
		p->freq_end_mhz = 5850;
		p->lo_mhz = 5788;
		snprintf(p->band_mode, sizeof(p->band_mode), "5.8g");
		snprintf(p->label, sizeof(p->label), "5.8 GHz (band 1)");
	}
}

static void fill_fpv_slot(struct mesh_band_partition *p, int slot, int count)
{
	p->band_mask = MESH_BAND_5G;
	p->band_id = 1;
	p->chan_start = -1;
	p->chan_end = -1;
	p->filter_mhz = 40;

	if (count <= 1) {
		p->freq_start_mhz = 5333;
		p->freq_end_mhz = 5945;
		p->lo_mhz = 5769; /* R4 */
		p->overlap_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "5.8g-all");
		snprintf(p->label, sizeof(p->label), "5.8 GHz 5333-5945 MHz");
		return;
	}

	if (count == 2) {
		p->overlap_mhz = 37;
		if (slot == 0) {
			p->freq_start_mhz = 5333;
			p->freq_end_mhz = 5695;
			p->lo_mhz = 5510; /* L5 */
			snprintf(p->band_mode, sizeof(p->band_mode), "5.8g-low");
			snprintf(p->label, sizeof(p->label), "5.8G low 5333-5695 MHz");
		} else {
			p->freq_start_mhz = 5658;
			p->freq_end_mhz = 5945;
			p->lo_mhz = 5806; /* R5 */
			snprintf(p->band_mode, sizeof(p->band_mode), "5.8g-high");
			snprintf(p->label, sizeof(p->label), "5.8G high 5658-5945 MHz");
		}
		return;
	}

	int total_span = 5945 - 5333;
	int s = 5333 + (total_span * slot) / count;
	int e = 5333 + (total_span * (slot + 1)) / count;

	if (slot > 0)
		s -= 15;
	if (slot < count - 1)
		e += 15;
	if (s < 5333)
		s = 5333;
	if (e > 5945)
		e = 5945;
	p->freq_start_mhz = s;
	p->freq_end_mhz = e;
	p->lo_mhz = (s + e) / 2;
	p->overlap_mhz = 30;
	snprintf(p->band_mode, sizeof(p->band_mode), "5.8g-sub");
	snprintf(p->label, sizeof(p->label), "5.8G %d-%d MHz", s, e);
}

static void fill_elrs_slot(struct mesh_band_partition *p, int slot, int count)
{
	p->band_mask = MESH_BAND_2G4;
	p->band_id = 0;
	p->chan_start = -1;
	p->chan_end = -1;

	if (count <= 1) {
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2484;
		p->lo_mhz = 2438;
		p->filter_mhz = 320;
		p->overlap_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "wide");
		snprintf(p->label, sizeof(p->label), "2.4 GHz 2400-2483.5 MHz");
		return;
	}

	if (count == 2) {
		p->overlap_mhz = 4;
		p->filter_mhz = 80;
		if (slot == 0) {
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2442;
			p->lo_mhz = 2421;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g-low");
			snprintf(p->label, sizeof(p->label), "2.4G low 2400-2442 MHz");
		} else {
			p->freq_start_mhz = 2438;
			p->freq_end_mhz = 2484;
			p->lo_mhz = 2461;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g-high");
			snprintf(p->label, sizeof(p->label), "2.4G high 2438-2483.5 MHz");
		}
		return;
	}

	int total_span = 84;
	int s = 2400 + (total_span * slot) / count;
	int e = 2400 + (total_span * (slot + 1)) / count;

	if (slot > 0)
		s -= 2;
	if (slot < count - 1)
		e += 2;
	if (s < 2400)
		s = 2400;
	if (e > 2484)
		e = 2484;
	int span = e - s;

	p->freq_start_mhz = s;
	p->freq_end_mhz = e;
	p->lo_mhz = (s + e + 1) / 2;
	p->filter_mhz = (span <= 40) ? 40 : 80;
	p->overlap_mhz = 4;
	snprintf(p->band_mode, sizeof(p->band_mode), "2.4g-sub");
	snprintf(p->label, sizeof(p->label), "2.4G %d-%d MHz", s, e);
}

static void fill_auracast_ism_slot(struct mesh_band_partition *p, int slot, int count, int is_auracast)
{
	p->band_mask = MESH_BAND_2G4;
	p->band_id = 0;

	if (is_auracast) {
		/* w1700k-auracastd boxcar-decimates to a single 4 Msps BLE channel centered on --freq
		 * and ble_freq_to_channel() requires exact even MHz BLE channels. Assign complementary
		 * BLE Primary Advertising channels: ch 38 (2426), ch 39 (2480), ch 37 (2402). */
		static const int adv_ch[3] = { 38, 39, 37 };
		static const int adv_mhz[3] = { 2426, 2480, 2402 };
		int idx = (count <= 1) ? 0 : (slot % 3);
		int ch = adv_ch[idx];
		int mhz = adv_mhz[idx];

		p->freq_start_mhz = mhz - 2;
		p->freq_end_mhz = mhz + 2;
		p->lo_mhz = mhz;
		p->filter_mhz = 40;
		p->chan_start = ch;
		p->chan_end = ch;
		p->overlap_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "ble-ch%d", ch);
		snprintf(p->label, sizeof(p->label), "BLE ch %d (%d MHz)", ch, mhz);
		return;
	}

	if (count <= 1) {
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2484;
		p->lo_mhz = 2440;
		p->filter_mhz = 160;
		p->chan_start = -1;
		p->chan_end = -1;
		p->overlap_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "wide");
		snprintf(p->label, sizeof(p->label), "ISM 2400-2483.5 MHz");
		return;
	}

	if (count == 2) {
		p->overlap_mhz = 6;
		p->filter_mhz = 80;
		p->chan_start = -1;
		p->chan_end = -1;
		if (slot == 0) {
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2444;
			p->lo_mhz = 2422;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g-low");
			snprintf(p->label, sizeof(p->label), "ISM low 2400-2444 MHz");
		} else {
			p->freq_start_mhz = 2438;
			p->freq_end_mhz = 2484;
			p->lo_mhz = 2461;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g-high");
			snprintf(p->label, sizeof(p->label), "ISM high 2438-2483.5 MHz");
		}
		return;
	}

	int total_span = 84;
	int s = 2400 + (total_span * slot) / count;
	int e = 2400 + (total_span * (slot + 1)) / count;

	if (slot > 0)
		s -= 3;
	if (slot < count - 1)
		e += 3;
	if (s < 2400)
		s = 2400;
	if (e > 2484)
		e = 2484;
	int span = e - s;

	p->freq_start_mhz = s;
	p->freq_end_mhz = e;
	p->lo_mhz = (s + e + 1) / 2;
	p->filter_mhz = (span <= 40) ? 40 : 80;
	p->overlap_mhz = 6;
	p->chan_start = -1;
	p->chan_end = -1;
	snprintf(p->band_mode, sizeof(p->band_mode), "2.4g-sub");
	snprintf(p->label, sizeof(p->label), "ISM %d-%d MHz", s, e);
}

static int radar_band_default_ch(int band)
{
	if (band == 0)
		return 6;
	if (band == 2)
		return 37;
	return 36;
}

static int radar_band_chan_valid(int band, int ch)
{
	if (band == 0)
		return ch >= 1 && ch <= 14;
	if (band == 1)
		return ch >= 32 && ch <= 177;
	if (band == 2)
		return ch >= 1 && ch <= 233;
	return 0;
}

static int radar_chan_freq_mhz(int band, int ch)
{
	if (band == 0)
		return (ch == 14) ? 2484 : (2407 + ch * 5);
	if (band == 2)
		return 5950 + ch * 5;
	return 5000 + ch * 5;
}

static void fill_radar_slot(struct mesh_band_partition *p, int slot, int count,
			    const struct mesh_radar_part_cfg *rcfg)
{
	enum mesh_radar_part_mode mode = rcfg ? rcfg->mode : MESH_RADAR_MODE_DUAL_BAND;
	int t_band = (rcfg && rcfg->band >= 0 && rcfg->band <= 2) ? rcfg->band : 1;
	int t_ch = (rcfg && radar_band_chan_valid(t_band, rcfg->channel))
		   ? rcfg->channel
		   : radar_band_default_ch(t_band);

	p->filter_mhz = 20;

	if (count <= 1) {
		int freq = radar_chan_freq_mhz(1, 36);

		p->band_mask = MESH_BAND_5G;
		p->band_id = 1;
		p->freq_start_mhz = freq - 10;
		p->freq_end_mhz = freq + 10;
		p->lo_mhz = freq;
		p->chan_start = 36;
		p->chan_end = 36;
		p->overlap_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "5g");
		snprintf(p->label, sizeof(p->label), "5 GHz ch 36");
		return;
	}

	if (mode == MESH_RADAR_MODE_MULTISTATIC) {
		int freq = radar_chan_freq_mhz(t_band, t_ch);
		const char *bname = (t_band == 0) ? "2.4G" : (t_band == 2 ? "6G" : "5G");

		p->band_mask = (1 << t_band);
		p->band_id = t_band;
		p->freq_start_mhz = freq - 10;
		p->freq_end_mhz = freq + 10;
		p->lo_mhz = freq;
		p->chan_start = t_ch;
		p->chan_end = t_ch;
		p->overlap_mhz = 20;
		snprintf(p->band_mode, sizeof(p->band_mode), "multistatic");
		snprintf(p->label, sizeof(p->label), "multistatic %s ch %d", bname, t_ch);
		return;
	}

	/* dual_band (default): Slot 0 = 5 GHz Band 1, Slot 1 = 2.4 GHz Band 0, Slot 2 = 6 GHz Band 2 */
	int b = 1;
	int ch = 36;
	const char *bmode = "5g";
	const char *bstr = "5 GHz";

	if ((slot % 3) == 1) {
		b = 0;
		ch = 6;
		bmode = "2.4g";
		bstr = "2.4 GHz";
	} else if ((slot % 3) == 2) {
		b = 2;
		ch = 37;
		bmode = "6g";
		bstr = "6 GHz";
	}
	int freq = radar_chan_freq_mhz(b, ch);

	p->band_mask = (1 << b);
	p->band_id = b;
	p->freq_start_mhz = freq - 10;
	p->freq_end_mhz = freq + 10;
	p->lo_mhz = freq;
	p->chan_start = ch;
	p->chan_end = ch;
	p->overlap_mhz = 0;
	snprintf(p->band_mode, sizeof(p->band_mode), "%s", bmode);
	snprintf(p->label, sizeof(p->label), "%s ch %d (dual-band)", bstr, ch);
}

int mesh_partition_compute_full(const struct mesh_cluster *c, int enabled,
				const char *role_filter,
				const struct mesh_radar_part_cfg *radar_cfg,
				const struct mesh_esb_diversity_cfg *esb_div_cfg,
				struct mesh_partition_plan *out)
{
	if (!c || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	out->enabled = enabled ? 1 : 0;
	out->radar_mode = radar_cfg ? radar_cfg->mode : MESH_RADAR_MODE_DUAL_BAND;

	char canon_filter[MESH_ROLE_MAX] = "";

	if (role_filter && role_filter[0]) {
		if (!normalize_single_role(role_filter, canon_filter, sizeof(canon_filter)))
			return -1;
		snprintf(out->role_filter, sizeof(out->role_filter), "%s", canon_filter);
	}

	/* Collect self + all online paired peers with partitionable roles */
	struct part_node nodes[MESH_PARTITION_MAX];
	int n = 0;

	char rbuf[MESH_ROLE_MAX];

	if (mesh_partition_canonical_role(c->active_svc, c->assigned_role, rbuf, sizeof(rbuf))) {
		if (!canon_filter[0] || strcmp(canon_filter, rbuf) == 0) {
			memset(&nodes[n], 0, sizeof(nodes[n]));
			snprintf(nodes[n].node_id, sizeof(nodes[n].node_id), "%s", c->node_id);
			memcpy(nodes[n].mac, c->mac, 6);
			snprintf(nodes[n].role, sizeof(nodes[n].role), "%s", rbuf);
			n++;
		}
	}

	for (int i = 0; i < MESH_MAX_PEERS && n < MESH_PARTITION_MAX; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired || !p->online)
			continue;
		if (!mesh_partition_canonical_role(p->active_svc, p->assigned_role, rbuf, sizeof(rbuf)))
			continue;
		if (canon_filter[0] && strcmp(canon_filter, rbuf) != 0)
			continue;
		memset(&nodes[n], 0, sizeof(nodes[n]));
		snprintf(nodes[n].node_id, sizeof(nodes[n].node_id), "%s", p->node_id);
		memcpy(nodes[n].mac, p->mac, 6);
		snprintf(nodes[n].role, sizeof(nodes[n].role), "%s", rbuf);
		n++;
	}

	/* Deterministic sort by (node_id, mac) */
	for (int i = 0; i < n; i++) {
		for (int j = i + 1; j < n; j++) {
			if (compare_part_node(&nodes[j], &nodes[i]) < 0) {
				struct part_node tmp = nodes[i];

				nodes[i] = nodes[j];
				nodes[j] = tmp;
			}
		}
	}

	static const char *const role_groups[] = {
		"esb", "spectrum", "sniffer", "sigwatch", "droneid",
		"fpv", "elrs", "auracast", "ism", "radar"
	};

	for (size_t g = 0; g < sizeof(role_groups) / sizeof(role_groups[0]); g++) {
		const char *grp = role_groups[g];
		int idx[MESH_PARTITION_MAX];
		int cnt = 0;

		for (int i = 0; i < n; i++) {
			if (strcmp(nodes[i].role, grp) == 0)
				idx[cnt++] = i;
		}
		if (cnt == 0)
			continue;

		for (int k = 0; k < cnt && out->count < MESH_PARTITION_MAX; k++) {
			struct mesh_band_partition *bp = &out->items[out->count++];

			memset(bp, 0, sizeof(*bp));
			snprintf(bp->node_id, sizeof(bp->node_id), "%s", nodes[idx[k]].node_id);
			snprintf(bp->role, sizeof(bp->role), "%s", grp);

			int eff_slot = out->enabled ? k : 0;
			int eff_count = out->enabled ? cnt : 1;

			bp->slot_index = (uint8_t)eff_slot;
			bp->slot_count = (uint8_t)eff_count;

			if (strcmp(grp, "esb") == 0)
				fill_esb_slot(bp, eff_slot, eff_count, esb_div_cfg);
			else if (strcmp(grp, "spectrum") == 0)
				fill_triband_slot(bp, eff_slot, eff_count, 1);
			else if (strcmp(grp, "sniffer") == 0 || strcmp(grp, "sigwatch") == 0)
				fill_triband_slot(bp, eff_slot, eff_count, 0);
			else if (strcmp(grp, "droneid") == 0)
				fill_droneid_slot(bp, eff_slot, eff_count);
			else if (strcmp(grp, "fpv") == 0)
				fill_fpv_slot(bp, eff_slot, eff_count);
			else if (strcmp(grp, "elrs") == 0)
				fill_elrs_slot(bp, eff_slot, eff_count);
			else if (strcmp(grp, "auracast") == 0)
				fill_auracast_ism_slot(bp, eff_slot, eff_count, 1);
			else if (strcmp(grp, "ism") == 0)
				fill_auracast_ism_slot(bp, eff_slot, eff_count, 0);
			else if (strcmp(grp, "radar") == 0)
				fill_radar_slot(bp, eff_slot, eff_count, radar_cfg);

			if (bp->lo_khz == 0 && bp->lo_mhz > 0)
				bp->lo_khz = bp->lo_mhz * 1000;
		}
	}

	(void)role_is_partitionable;
	return out->count;
}

int mesh_partition_compute_ex(const struct mesh_cluster *c, int enabled,
			      const char *role_filter,
			      const struct mesh_radar_part_cfg *radar_cfg,
			      struct mesh_partition_plan *out)
{
	return mesh_partition_compute_full(c, enabled, role_filter, radar_cfg, NULL, out);
}

int mesh_partition_compute(const struct mesh_cluster *c, int enabled,
			   const char *role_filter,
			   struct mesh_partition_plan *out)
{
	return mesh_partition_compute_full(c, enabled, role_filter, NULL, NULL, out);
}

const struct mesh_band_partition *mesh_partition_find_node(const struct mesh_partition_plan *plan,
							   const char *node_id)
{
	if (!plan || !node_id || !node_id[0])
		return NULL;
	for (int i = 0; i < plan->count; i++) {
		if (strcmp(plan->items[i].node_id, node_id) == 0)
			return &plan->items[i];
	}
	return NULL;
}

struct psb {
	char *buf;
	size_t cap;
	size_t len;
	int trunc;
};

static void psb_init(struct psb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->trunc = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void psb_printf(struct psb *s, const char *fmt, ...)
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

int mesh_partition_format_array_json(const struct mesh_partition_plan *plan,
				     char *buf, size_t cap)
{
	if (!plan || !buf || cap < 4)
		return -1;
	struct psb s;

	psb_init(&s, buf, cap);
	psb_printf(&s, "[");
	for (int i = 0; i < plan->count; i++) {
		const struct mesh_band_partition *p = &plan->items[i];

		if (i > 0)
			psb_printf(&s, ",");
		psb_printf(&s,
			   "{\"node_id\":\"%s\",\"role\":\"%s\",\"slot\":%u,\"slots\":%u,"
			   "\"band_mode\":\"%s\",\"label\":\"%s\",\"band_mask\":%d,"
			   "\"band_id\":%d,\"freq_start_mhz\":%d,\"freq_end_mhz\":%d,"
			   "\"lo_mhz\":%d,\"lo_khz\":%d,\"filter_mhz\":%d,\"overlap_mhz\":%d",
			   p->node_id, p->role, (unsigned)p->slot_index, (unsigned)p->slot_count,
			   p->band_mode, p->label, p->band_mask, p->band_id,
			   p->freq_start_mhz, p->freq_end_mhz, p->lo_mhz, p->lo_khz,
			   p->filter_mhz, p->overlap_mhz);
		if (p->chan_start >= 0 && p->chan_end >= 0)
			psb_printf(&s, ",\"chan_start\":%d,\"chan_end\":%d",
				   p->chan_start, p->chan_end);
		psb_printf(&s, "}");
	}
	psb_printf(&s, "]");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

int mesh_partition_format_json(const struct mesh_partition_plan *plan,
			       char *buf, size_t cap)
{
	if (!plan || !buf || cap < 64)
		return -1;
	struct psb s;

	psb_init(&s, buf, cap);
	psb_printf(&s, "{\"ok\":true,\"enabled\":%s,\"role\":\"%s\",\"radar_mode\":\"%s\",\"count\":%d,\"partitions\":",
		   plan->enabled ? "true" : "false",
		   plan->role_filter,
		   plan->radar_mode == MESH_RADAR_MODE_MULTISTATIC ? "multistatic" : "dual_band",
		   plan->count);
	if (s.trunc || s.len + 4 >= s.cap)
		return -1;
	int alen = mesh_partition_format_array_json(plan, s.buf + s.len, s.cap - s.len - 2);

	if (alen < 0)
		return -1;
	s.len += (size_t)alen;
	psb_printf(&s, "}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}
