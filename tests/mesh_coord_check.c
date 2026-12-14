// SPDX-License-Identifier: MIT
/*
 * Pure C11 unit & adversarial harness for T3-02 mesh coordination modules:
 *   1. Deterministic same-role band partitioning (1, 2, 3, 4 nodes across esb, spectrum, sniffer, droneid)
 *      - Verifies 1-node exact legacy defaults and zero blind gaps across all N >= 2 splits
 *   2. ESB boundary-overlap packet deduplication (120 ms window, strongest RSSI kept, distinct preserved)
 *      - Verifies DLT_USER0 (147) PCAP global header & record encoder
 *   3. Federated SigWatch/DroneID coalescing (500 ms window) + 3-node & 4-node RSSI trilateration
 *      - Verifies < 5 m error on synthetic noiseless geometry and graceful rejection of collinear/degenerate anchors
 *   4. Stitched tri-band spectrum merge across multi-node slices
 *   5. Sentry -> Tracker cue selection + thermal (> 85 C sustained) & disconnect failover policy
 */
#include "mesh.h"
#include "partition.h"
#include "trilat.h"
#include "federate.h"
#include "coord.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void add_online_peer(struct mesh_cluster *c, int idx, const char *node_id,
			    uint8_t mac_last, const char *svc, int has_temp, int temp_c)
{
	struct mesh_peer *p = &c->peers[idx];

	memset(p, 0, sizeof(*p));
	p->in_use = 1;
	p->paired = 1;
	p->hmac_authed = 1;
	p->online = 1;
	snprintf(p->node_id, sizeof(p->node_id), "%s", node_id);
	p->mac[0] = 0x02;
	p->mac[5] = mac_last;
	p->ip = 0x0a4d0002u + (uint32_t)idx;
	p->http_port = 80;
	p->mesh_port = 57030;
	snprintf(p->active_svc, sizeof(p->active_svc), "%s", svc);
	snprintf(p->assigned_role, sizeof(p->assigned_role), "%s", svc);
	p->has_temp = (uint8_t)(has_temp ? 1 : 0);
	p->temp_c = (int8_t)temp_c;
	p->last_seen_ms = 1000;
}

static void test_esb_partitioning(void)
{
	uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
	struct mesh_cluster cl;
	struct mesh_partition_plan plan;

	/* 1-node ESB: exact legacy wide default */
	mesh_cluster_init(&cl, "n001", mac, "w1700k");
	snprintf(cl.active_svc, sizeof(cl.active_svc), "esb");
	snprintf(cl.assigned_role, sizeof(cl.assigned_role), "esb");

	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 1);
	assert(plan.items[0].slot_index == 0 && plan.items[0].slot_count == 1);
	assert(strcmp(plan.items[0].band_mode, "wide") == 0);
	assert(plan.items[0].lo_mhz == 2460 && plan.items[0].lo_khz == 2462500);
	assert(plan.items[0].filter_mhz == 320);
	assert(plan.items[0].freq_start_mhz == 2400 && plan.items[0].freq_end_mhz == 2525);
	assert(plan.items[0].chan_start == 0 && plan.items[0].chan_end == 125);

	/* 2-node ESB: ism (2400-2470, lo=2435.5 MHz) + oob (2462-2525, lo=2493.5 MHz), 9-channel overlap, within +-36 MHz */
	add_online_peer(&cl, 0, "n002", 0x02, "esb", 1, 48);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 2);
	assert(strcmp(plan.items[0].node_id, "n001") == 0);
	assert(strcmp(plan.items[1].node_id, "n002") == 0);
	assert(strcmp(plan.items[0].band_mode, "ism") == 0);
	assert(plan.items[0].freq_start_mhz == 2400 && plan.items[0].freq_end_mhz == 2470);
	assert(plan.items[0].lo_mhz == 2435 && plan.items[0].lo_khz == 2435500 && plan.items[0].filter_mhz == 80);
	assert(plan.items[0].chan_start == 0 && plan.items[0].chan_end == 70 && plan.items[0].overlap_mhz == 9);
	assert(plan.items[0].lo_khz % 1000 == 500);
	assert(plan.items[0].lo_mhz - plan.items[0].freq_start_mhz <= 36);
	assert(plan.items[0].freq_end_mhz - plan.items[0].lo_mhz <= 36);
	assert(strcmp(plan.items[1].band_mode, "oob") == 0);
	assert(plan.items[1].freq_start_mhz == 2462 && plan.items[1].freq_end_mhz == 2525);
	assert(plan.items[1].lo_mhz == 2493 && plan.items[1].lo_khz == 2493500 && plan.items[1].filter_mhz == 80);
	assert(plan.items[1].chan_start == 62 && plan.items[1].chan_end == 125 && plan.items[1].overlap_mhz == 9);
	assert(plan.items[1].lo_khz % 1000 == 500);
	assert(plan.items[1].lo_mhz - plan.items[1].freq_start_mhz <= 36);
	assert(plan.items[1].freq_end_mhz - plan.items[1].lo_mhz <= 36);
	assert(plan.items[0].freq_end_mhz - plan.items[1].freq_start_mhz == 8);

	/* Auto-partition disabled -> both revert to legacy 1-node wide */
	assert(mesh_partition_compute(&cl, 0, NULL, &plan) == 2);
	assert(strcmp(plan.items[0].band_mode, "wide") == 0 && plan.items[0].filter_mhz == 320);
	assert(strcmp(plan.items[1].band_mode, "wide") == 0 && plan.items[1].filter_mhz == 320);

	/* 3-node ESB: 2x staggered ISM spatial-diversity partners (2433.5 ch 0-69 & 2435.5 ch 0-70)
	 * + 1x OOB (2462-2525, 2493.5 MHz): >=2x diversity across ALL ch 0-70, |off| <= 35.5 <= 36 MHz,
	 * and zero +-0.5 MHz near-LO overlap ({33,34} vs {35,36}). */
	add_online_peer(&cl, 1, "n003", 0x03, "esb", 1, 49);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 3);
	assert(strcmp(plan.items[0].band_mode, "ism-div") == 0 && plan.items[0].lo_khz == 2433500);
	assert(strcmp(plan.items[1].band_mode, "ism-div") == 0 && plan.items[1].lo_khz == 2435500);
	assert(strcmp(plan.items[2].band_mode, "oob") == 0 && plan.items[2].lo_khz == 2493500);
	assert(plan.items[0].freq_start_mhz == 2400 && plan.items[0].freq_end_mhz == 2469);
	assert(plan.items[0].chan_start == 0 && plan.items[0].chan_end == 69);
	assert(plan.items[1].freq_start_mhz == 2400 && plan.items[1].freq_end_mhz == 2470);
	assert(plan.items[1].chan_start == 0 && plan.items[1].chan_end == 70);
	assert(plan.items[2].freq_start_mhz == 2462 && plan.items[2].freq_end_mhz == 2525);
	for (int i = 0; i < 3; i++) {
		assert(plan.items[i].filter_mhz == 80);
		assert(plan.items[i].lo_khz % 1000 == 500);
		double lo_m = (double)plan.items[i].lo_khz / 1000.0;
		assert(lo_m - (double)plan.items[i].freq_start_mhz <= 36.0);
		assert((double)plan.items[i].freq_end_mhz - lo_m <= 36.0);
	}
	for (int ch = 0; ch <= 125; ch++) {
		int cov = 0, clean_cov = 0;

		for (int i = 0; i < 3; i++) {
			if (ch >= plan.items[i].chan_start && ch <= plan.items[i].chan_end) {
				double off = (2400.0 + (double)ch) - (double)plan.items[i].lo_khz / 1000.0;

				assert(off >= -36.0 && off <= 36.0);
				cov++;
				if (off <= -1.5 || off >= 1.5)
					clean_cov++;
			}
		}
		assert(cov >= (ch <= 70 ? 2 : 1));
		if (ch <= 70)
			assert(clean_cov >= 1);
	}

	/* 4-node ESB: equal non-blind sub-bands with 6 MHz overlap, half-MHz LOs, tightest filter */
	add_online_peer(&cl, 2, "n004", 0x04, "esb", 1, 50);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 4);
	assert(plan.items[0].freq_start_mhz == 2400);
	assert(plan.items[3].freq_end_mhz == 2525);
	for (int i = 0; i < 4; i++) {
		assert(plan.items[i].filter_mhz == 40 || plan.items[i].filter_mhz == 80);
		assert(plan.items[i].lo_khz % 1000 == 500);
		if (i < 3)
			assert(plan.items[i].freq_end_mhz - plan.items[i + 1].freq_start_mhz >= 6);
	}

	/* ESB Macro-Diversity validation & multi-node identical-target assignment */
	struct mesh_esb_diversity_cfg div = {
		.enabled = 1,
		.lo_mhz = 2438,
		.filter_mhz = 80,
		.chan_start = 13,
		.chan_end = 62,
		.target_addr = "aabbccdd",
	};
	assert(mesh_esb_diversity_valid(&div) == 0);

	/* Reject invalid diversity configs */
	struct mesh_esb_diversity_cfg bad = div;

	bad.lo_mhz = 2399;
	assert(mesh_esb_diversity_valid(&bad) != 0);
	bad = div; bad.lo_mhz = 2526;
	assert(mesh_esb_diversity_valid(&bad) != 0);
	bad = div; bad.filter_mhz = 60;
	assert(mesh_esb_diversity_valid(&bad) != 0);
	bad = div; bad.chan_start = 70; bad.chan_end = 60;
	assert(mesh_esb_diversity_valid(&bad) != 0);
	bad = div; bad.chan_end = 126;
	assert(mesh_esb_diversity_valid(&bad) != 0);
	bad = div; snprintf(bad.target_addr, sizeof(bad.target_addr), "aabbccddee0");
	assert(mesh_esb_diversity_valid(&bad) != 0);
	bad = div; snprintf(bad.target_addr, sizeof(bad.target_addr), "aa:bb:cc");
	assert(mesh_esb_diversity_valid(&bad) != 0);

	/* 4-node ESB cluster in diversity mode -> ALL 4 nodes get identical target slice */
	assert(mesh_partition_compute_full(&cl, 1, "esb", NULL, &div, &plan) == 4);
	for (int i = 0; i < 4; i++) {
		assert(strcmp(plan.items[i].band_mode, "diversity") == 0);
		assert(plan.items[i].lo_mhz == 2438);
		assert(plan.items[i].filter_mhz == 80);
		assert(plan.items[i].chan_start == 13 && plan.items[i].chan_end == 62);
		assert(plan.items[i].freq_start_mhz == 2413 && plan.items[i].freq_end_mhz == 2462);
		assert(plan.items[i].overlap_mhz == 50);
		assert(strcmp(plan.items[i].label, "diversity 2438 MHz ch 13-62") == 0);
	}

	/* Disabling diversity cleanly restores standard 2-node ism/oob split */
	div.enabled = 0;
	cl.peers[1].in_use = 0;
	cl.peers[2].in_use = 0;
	assert(mesh_partition_compute_full(&cl, 1, "esb", NULL, &div, &plan) == 2);
	assert(strcmp(plan.items[0].band_mode, "ism") == 0 && plan.items[0].lo_mhz == 2435 && plan.items[0].lo_khz == 2435500);
	assert(strcmp(plan.items[1].band_mode, "oob") == 0 && plan.items[1].lo_mhz == 2493 && plan.items[1].lo_khz == 2493500);
}

static void test_spectrum_sniffer_droneid_partitioning(void)
{
	uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x10 };
	struct mesh_cluster cl;
	struct mesh_partition_plan plan;

	/* Spectrum 1, 2, 3, 4 nodes */
	mesh_cluster_init(&cl, "s01", mac, "w1700k");
	snprintf(cl.active_svc, sizeof(cl.active_svc), "spectrum");
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 1);
	assert(plan.items[0].band_mask == (MESH_BAND_2G4 | MESH_BAND_5G | MESH_BAND_6G));

	add_online_peer(&cl, 0, "s02", 0x11, "spectrum", 1, 50);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 2);
	assert(plan.items[0].band_mask == MESH_BAND_2G4);
	assert(plan.items[1].band_mask == (MESH_BAND_5G | MESH_BAND_6G));

	add_online_peer(&cl, 1, "s03", 0x12, "spectrum", 1, 50);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 3);
	assert(plan.items[0].band_mask == MESH_BAND_2G4);
	assert(plan.items[1].band_mask == MESH_BAND_5G);
	assert(plan.items[2].band_mask == MESH_BAND_6G);

	add_online_peer(&cl, 2, "s04", 0x13, "spectrum", 1, 50);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 4);
	assert(plan.items[0].band_mask == MESH_BAND_2G4);
	assert(plan.items[1].band_mask == MESH_BAND_5G);
	assert(plan.items[2].band_mask == MESH_BAND_6G);
	assert(plan.items[3].band_mask == MESH_BAND_6G);
	assert(plan.items[2].freq_end_mhz >= plan.items[3].freq_start_mhz);

	/* Sniffer 2 & 3 nodes (including sniffer+sigwatch canonicalization) */
	mesh_cluster_init(&cl, "w01", mac, "w1700k");
	snprintf(cl.active_svc, sizeof(cl.active_svc), "sniffer+sigwatch");
	add_online_peer(&cl, 0, "w02", 0x21, "sniffer", 1, 50);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 2);
	assert(plan.items[0].band_mask == MESH_BAND_2G4);
	assert(plan.items[1].band_mask == (MESH_BAND_5G | MESH_BAND_6G));

	add_online_peer(&cl, 1, "w03", 0x22, "sniffer", 1, 50);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 3);
	assert(plan.items[0].band_mask == MESH_BAND_2G4);
	assert(plan.items[1].band_mask == MESH_BAND_5G);
	assert(plan.items[2].band_mask == MESH_BAND_6G);

	/* DroneID 1 & 2 nodes */
	mesh_cluster_init(&cl, "d01", mac, "w1700k");
	snprintf(cl.active_svc, sizeof(cl.active_svc), "droneid");
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 1);
	assert(plan.items[0].band_id == -1);

	add_online_peer(&cl, 0, "d02", 0x31, "droneid", 1, 50);
	assert(mesh_partition_compute(&cl, 1, NULL, &plan) == 2);
	assert(plan.items[0].band_id == 0 && strcmp(plan.items[0].band_mode, "2.4g") == 0);
	assert(plan.items[1].band_id == 1 && strcmp(plan.items[1].band_mode, "5.8g") == 0);

	char jbuf[4096];

	assert(mesh_partition_format_json(&plan, jbuf, sizeof(jbuf)) > 0);
	assert(strstr(jbuf, "\"band_mode\":\"5.8g\"") != NULL);
}

static void test_esb_dedup_and_pcap_relay(void)
{
	struct mesh_federate *fed = calloc(1, sizeof(*fed));

	assert(fed != NULL);
	mesh_fed_init(fed);

	struct mesh_esb_pkt p1, p2, p3, p4, p_same, best;

	memset(&p1, 0, sizeof(p1));
	snprintf(p1.node_id, sizeof(p1.node_id), "esb-a");
	snprintf(p1.addr_hex, sizeof(p1.addr_hex), "aa:bb:cc:dd:ee");
	p1.channel = 66; /* inside overlap zone 62..70 */
	p1.pid = 2;
	p1.crc = 0x1234;
	p1.rssi_dbm = -72;
	p1.payload_len = 4;
	p1.payload[0] = 0xde; p1.payload[1] = 0xad; p1.payload[2] = 0xbe; p1.payload[3] = 0xef;
	p1.ts_ms = 10000;
	p1.rf_ts_us = 1712345678ull * 1000000ull + 654321ull;

	/* First packet accepted as unique */
	assert(mesh_fed_ingest_esb(fed, &p1, &best) == 1);
	assert(strcmp(best.addr_hex, "AABBCCDDEE") == 0);
	assert(best.rssi_dbm == -72);
	assert(best.rf_ts_us == p1.rf_ts_us);

	/* Identical packet from SAME node within 120 ms (e.g. ARQ retransmit) MUST NOT be deduped */
	p_same = p1;
	p_same.ts_ms = 10010;
	p_same.rf_ts_us = 1712345678ull * 1000000ull + 664321ull;
	assert(mesh_fed_ingest_esb(fed, &p_same, &best) == 1);
	assert(fed->esb_unique_pkts == 2 && fed->esb_dedup_dropped == 0);

	/* Overlapping duplicate from sibling node 50 ms later with stronger RSSI (-58 dBm) */
	p2 = p1;
	snprintf(p2.node_id, sizeof(p2.node_id), "esb-b");
	p2.rssi_dbm = -58;
	p2.ts_ms = 10050;
	p2.rf_ts_us = 1712345678ull * 1000000ull + 664400ull;
	assert(mesh_fed_ingest_esb(fed, &p2, &best) == 0);
	assert(best.rssi_dbm == -58);
	assert(strcmp(best.node_id, "esb-b") == 0);
	assert(best.rf_ts_us == p2.rf_ts_us);
	assert(fed->esb_unique_pkts == 2 && fed->esb_dedup_dropped == 1);

	/* Subsequent same-node packet from esb-a AFTER esb-b won best_node_id MUST still not be deduped */
	p_same = p1;
	p_same.ts_ms = 10060;
	assert(mesh_fed_ingest_esb(fed, &p_same, &best) == 1);
	assert(fed->esb_unique_pkts == 3 && fed->esb_dedup_dropped == 1);

	/* Same tuple > MESH_ESB_DEDUP_WINDOW_MS (400 ms) later from sibling node -> preserved as distinct packet */
	p3 = p2;
	p3.ts_ms = 10500;
	assert(mesh_fed_ingest_esb(fed, &p3, &best) == 1);
	assert(fed->esb_unique_pkts == 4);

	/* Different PID within 20 ms -> preserved as distinct packet */
	p4 = p1;
	p4.pid = 3;
	p4.ts_ms = 10020;
	assert(mesh_fed_ingest_esb(fed, &p4, &best) == 1);
	assert(fed->esb_unique_pkts == 5 && fed->esb_dedup_dropped == 1);

	/* Verify PCAP global header + record encoding with exact RF microsecond timestamp */
	uint8_t gh[24], rec[128];

	mesh_fed_esb_pcap_global_hdr(gh);
	assert(gh[0] == 0xd4 && gh[1] == 0xc3 && gh[2] == 0xb2 && gh[3] == 0xa1);
	assert(gh[20] == 147); /* DLT_USER0 */

	int rlen = mesh_fed_esb_pcap_record(&best, rec, sizeof(rec));

	assert(rlen == 16 + 18 + 4);
	uint32_t got_sec = (uint32_t)rec[0] | ((uint32_t)rec[1] << 8) |
			   ((uint32_t)rec[2] << 16) | ((uint32_t)rec[3] << 24);
	uint32_t got_usec = (uint32_t)rec[4] | ((uint32_t)rec[5] << 8) |
			    ((uint32_t)rec[6] << 16) | ((uint32_t)rec[7] << 24);
	assert(got_sec == 1712345678u);
	assert(got_usec == 654321u);
	assert(rec[16] == 1); /* ESB hdr version */
	assert(rec[17] == 66); /* channel */
	assert(rec[18] == 5); /* 5-byte address */
	assert(rec[16 + 12] == 0xaa && rec[16 + 16] == 0xee);

	/* Fallback to CLOCK_REALTIME when rf_ts_us == 0 */
	best.rf_ts_us = 0;
	rlen = mesh_fed_esb_pcap_record(&best, rec, sizeof(rec));
	assert(rlen == 16 + 18 + 4);
	uint32_t fb_sec = (uint32_t)rec[0] | ((uint32_t)rec[1] << 8) |
			  ((uint32_t)rec[2] << 16) | ((uint32_t)rec[3] << 24);
	assert(fb_sec > 1700000000u);

	char jbuf[4096];

	assert(mesh_fed_format_esb_json(fed, "/tmp/esb-mesh.sock", 1, jbuf, sizeof(jbuf)) > 0);
	assert(strstr(jbuf, "\"unique_packets\":5") != NULL);
	assert(strstr(jbuf, "\"dedup_dropped\":1") != NULL);
	free(fed);

	/* High-rate 600-packet cross-node overlap burst (exceeding old 128-slot ring) with 80 ms skew
	 * + RTC-less 214 s clock offset normalization & exact RF-duplicate lock + ring wrap (>2500 pkts) */
	struct mesh_federate *hf = calloc(1, sizeof(*hf));

	assert(hf != NULL);
	mesh_fed_init(hf);
	const uint64_t loc_base_us = 1200000000ull; /* leader uptime 1200 s */
	const uint64_t peer_base_us = 986000000ull; /* follower uptime 986 s (214 s behind) */

	for (int i = 0; i < 600; i++) {
		struct mesh_esb_pkt loc;

		memset(&loc, 0, sizeof(loc));
		snprintf(loc.node_id, sizeof(loc.node_id), "esb-a");
		snprintf(loc.addr_hex, sizeof(loc.addr_hex), "A1B2C3D4CC");
		loc.channel = 87;
		loc.pid = (uint8_t)(i & 3);
		loc.crc = (uint16_t)(0x2000u + (unsigned)i);
		loc.rssi_dbm = -68;
		loc.payload_len = 4;
		loc.payload[0] = (uint8_t)(i & 0xff);
		loc.payload[1] = (uint8_t)((i >> 8) & 0xff);
		loc.payload[2] = 0x55;
		loc.payload[3] = 0xaa;
		loc.ts_ms = 50000ull + (uint64_t)(i / 10); /* 60 ms burst */
		loc.rf_ts_us = loc_base_us + (uint64_t)i * 100ull;
		assert(mesh_fed_ingest_esb_ex(hf, &loc, 1, &best) == 1);
	}
	/* All 600 sibling duplicates arrive 80 ms later -> MUST 100% deduplicate and lock exact 214 s offset */
	for (int i = 0; i < 600; i++) {
		struct mesh_esb_pkt rem;

		memset(&rem, 0, sizeof(rem));
		snprintf(rem.node_id, sizeof(rem.node_id), "esb-b");
		snprintf(rem.addr_hex, sizeof(rem.addr_hex), "A1B2C3D4CC");
		rem.channel = 87;
		rem.pid = (uint8_t)(i & 3);
		rem.crc = (uint16_t)(0x2000u + (unsigned)i);
		rem.rssi_dbm = -62;
		rem.payload_len = 4;
		rem.payload[0] = (uint8_t)(i & 0xff);
		rem.payload[1] = (uint8_t)((i >> 8) & 0xff);
		rem.payload[2] = 0x55;
		rem.payload[3] = 0xaa;
		rem.ts_ms = 50080ull + (uint64_t)(i / 10);
		rem.rf_ts_us = peer_base_us + (uint64_t)i * 100ull;
		assert(mesh_fed_ingest_esb_ex(hf, &rem, 0, &best) == 0);
	}
	assert(hf->esb_unique_pkts == 600);
	assert(hf->esb_dedup_dropped == 600);

	/* Peer-only unique packet now emits with EXACT leader-domain RF timestamp (within 1 us!) */
	struct mesh_esb_pkt rem_u;

	memset(&rem_u, 0, sizeof(rem_u));
	snprintf(rem_u.node_id, sizeof(rem_u.node_id), "esb-b");
	snprintf(rem_u.addr_hex, sizeof(rem_u.addr_hex), "A1B2C3D4CC");
	rem_u.channel = 87;
	rem_u.pid = 2;
	rem_u.crc = 0x9999;
	rem_u.rssi_dbm = -64;
	rem_u.payload_len = 4;
	rem_u.payload[0] = 0xde;
	rem_u.ts_ms = 50200ull;
	rem_u.rf_ts_us = peer_base_us + 75000ull;
	assert(mesh_fed_ingest_esb_ex(hf, &rem_u, 0, &best) == 1);
	assert(best.rf_ts_us == loc_base_us + 75000ull);

	/* Stress ring wraparound (>MESH_ESB_RING_MAX unique packets) verifying hash unlink/link integrity */
	for (int i = 0; i < MESH_ESB_RING_MAX + 512; i++) {
		struct mesh_esb_pkt w;

		memset(&w, 0, sizeof(w));
		snprintf(w.node_id, sizeof(w.node_id), "esb-a");
		snprintf(w.addr_hex, sizeof(w.addr_hex), "A1B2C3D4CD");
		w.channel = (uint8_t)(i % 120);
		w.pid = (uint8_t)(i & 3);
		w.crc = (uint16_t)(0x4000u + (unsigned)i);
		w.rssi_dbm = -70;
		w.payload_len = 2;
		w.payload[0] = (uint8_t)(i & 0xff);
		w.payload[1] = (uint8_t)((i >> 8) & 0xff);
		w.ts_ms = 60000ull + (uint64_t)i;
		w.rf_ts_us = loc_base_us + 10000000ull + (uint64_t)i * 1000ull;
		assert(mesh_fed_ingest_esb_ex(hf, &w, 1, NULL) == 1);
	}
	assert(hf->esb_ring_count == MESH_ESB_RING_MAX);

	/* Adversarial extreme rf_ts_us near UINT64_MAX must NOT trigger signed-overflow UB */
	struct mesh_esb_pkt adv_loc, adv_rem;

	memset(&adv_loc, 0, sizeof(adv_loc));
	snprintf(adv_loc.node_id, sizeof(adv_loc.node_id), "esb-a");
	snprintf(adv_loc.addr_hex, sizeof(adv_loc.addr_hex), "DEADBEEF01");
	adv_loc.channel = 50;
	adv_loc.pid = 1;
	adv_loc.crc = 0xabcd;
	adv_loc.rssi_dbm = -65;
	adv_loc.payload_len = 2;
	adv_loc.payload[0] = 0x11;
	adv_loc.payload[1] = 0x22;
	adv_loc.ts_ms = 90000ull;
	adv_loc.rf_ts_us = 1000ull;
	assert(mesh_fed_ingest_esb_ex(hf, &adv_loc, 1, &best) == 1);

	adv_rem = adv_loc;
	snprintf(adv_rem.node_id, sizeof(adv_rem.node_id), "esb-c");
	adv_rem.ts_ms = 90010ull;
	adv_rem.rf_ts_us = UINT64_MAX - 10ull;
	assert(mesh_fed_ingest_esb_ex(hf, &adv_rem, 0, &best) == 0);

	adv_rem.crc = 0xabce;
	adv_rem.ts_ms = 90020ull;
	assert(mesh_fed_ingest_esb_ex(hf, &adv_rem, 0, &best) == 1);

	free(hf);
}

static void test_trilat_and_federated_tracks(void)
{
	/* Synthetic noiseless 3-node & 4-node geometry around synthetic (10.0, 20.0) */
	double base_lat = 10.0;
	double base_lon = 20.0;
	double m_per_deg_lat = 111194.9266;
	double m_per_deg_lon = m_per_deg_lat * cos(base_lat * 3.14159265358979323846 / 180.0);

	/* True target at (+35 m East, +42 m North) */
	double true_lat = base_lat + 42.0 / m_per_deg_lat;
	double true_lon = base_lon + 35.0 / m_per_deg_lon;

	/* 4 anchors forming a 120 m square */
	double ax[4] = { 0.0, 120.0, 0.0, 120.0 };
	double ay[4] = { 0.0, 0.0, 120.0, 120.0 };
	struct mesh_rssi_obs obs[4];

	for (int i = 0; i < 4; i++) {
		obs[i].lat = base_lat + ay[i] / m_per_deg_lat;
		obs[i].lon = base_lon + ax[i] / m_per_deg_lon;
		double d = mesh_trilat_dist_m(obs[i].lat, obs[i].lon, true_lat, true_lon);

		obs[i].ref_rssi_1m = -40.0f;
		obs[i].path_loss_n = 2.5f;
		obs[i].rssi_dbm = (float)(-40.0 - 10.0 * 2.5 * log10(d));
	}

	/* 3-node fix accuracy < 5 m */
	struct mesh_trilat_fix fix3, fix4;

	assert(mesh_trilat_solve(obs, 3, &fix3) == 0 && fix3.valid);
	assert(fix3.nodes_used == 3);
	double err3 = mesh_trilat_dist_m(fix3.lat, fix3.lon, true_lat, true_lon);

	assert(err3 < 1.0);

	/* 4-node fix accuracy < 5 m */
	assert(mesh_trilat_solve(obs, 4, &fix4) == 0 && fix4.valid);
	assert(fix4.nodes_used == 4);
	double err4 = mesh_trilat_dist_m(fix4.lat, fix4.lon, true_lat, true_lon);

	assert(err4 < 1.0);

	/* Collinear anchors must be rejected gracefully */
	struct mesh_rssi_obs col[3];

	for (int i = 0; i < 3; i++) {
		col[i] = obs[0];
		col[i].lat = base_lat;
		col[i].lon = base_lon + (double)(i * 50) / m_per_deg_lon;
	}
	struct mesh_trilat_fix fix_bad;

	assert(mesh_trilat_solve(col, 3, &fix_bad) != 0 && !fix_bad.valid);

	/* Co-located anchors rejected gracefully */
	col[1] = col[0];
	col[2] = col[0];
	assert(mesh_trilat_solve(col, 3, &fix_bad) != 0 && !fix_bad.valid);

	/* Federated track dedup + automatic trilateration */
	struct mesh_federate *fed = calloc(1, sizeof(*fed));

	assert(fed != NULL);
	mesh_fed_init(fed);
	for (int i = 0; i < 3; i++) {
		struct mesh_track_obs to;

		memset(&to, 0, sizeof(to));
		snprintf(to.category, sizeof(to.category), "droneid");
		snprintf(to.key, sizeof(to.key), "SYNTH-UAS-001");
		snprintf(to.label, sizeof(to.label), "TestQuad");
		snprintf(to.node_id, sizeof(to.node_id), "n%d", i + 1);
		to.freq_mhz = 5800;
		to.rssi_dbm = obs[i].rssi_dbm;
		to.snr_db = 18.0f;
		to.has_node_pos = 1;
		to.node_lat = obs[i].lat;
		to.node_lon = obs[i].lon;
		to.ref_rssi_1m = obs[i].ref_rssi_1m;
		to.path_loss_n = obs[i].path_loss_n;
		to.ts_ms = 5000 + (uint64_t)(i * 100);
		int slot = mesh_fed_ingest_track(fed, NULL, &to);

		assert(slot == 0);
	}
	assert(fed->tracks[0].total_obs == 3);
	assert(fed->tracks[0].dedup_coalesced == 2); /* 2nd and 3rd coalesced within 500 ms */
	assert(fed->tracks[0].fix.valid);
	assert(mesh_trilat_dist_m(fed->tracks[0].fix.lat, fed->tracks[0].fix.lon, true_lat, true_lon) < 1.0);

	/* Reject non-finite / out-of-range snr_db and invalid GPS coordinates */
	struct mesh_track_obs bad_to;

	memset(&bad_to, 0, sizeof(bad_to));
	snprintf(bad_to.category, sizeof(bad_to.category), "sigwatch");
	snprintf(bad_to.key, sizeof(bad_to.key), "BAD-SNR");
	snprintf(bad_to.node_id, sizeof(bad_to.node_id), "n1");
	bad_to.rssi_dbm = -60.0f;
	bad_to.snr_db = INFINITY;
	assert(mesh_fed_ingest_track(fed, NULL, &bad_to) < 0);
	bad_to.snr_db = 10.0f;
	bad_to.has_node_pos = 1;
	bad_to.node_lat = 95.0;
	bad_to.node_lon = 10.0;
	assert(mesh_fed_ingest_track(fed, NULL, &bad_to) < 0);

	/* Stitched spectrum merge across 2.4G + 5G + 6G */
	struct mesh_spec_slice s0, s1;

	memset(&s0, 0, sizeof(s0));
	snprintf(s0.node_id, sizeof(s0.node_id), "n1");
	s0.band = 0; s0.freq_start_mhz = 2400; s0.freq_end_mhz = 2500; s0.bin_count = 8; s0.ts_ms = 6000;
	for (int i = 0; i < 8; i++)
		s0.bins_dbm[i] = (int8_t)(-95 + i * 2);
	assert(mesh_fed_ingest_spectrum(fed, &s0) == 0);

	memset(&s1, 0, sizeof(s1));
	snprintf(s1.node_id, sizeof(s1.node_id), "n2");
	s1.band = 1; s1.freq_start_mhz = 5150; s1.freq_end_mhz = 5895; s1.bin_count = 8; s1.ts_ms = 6010;
	for (int i = 0; i < 8; i++)
		s1.bins_dbm[i] = (int8_t)(-88 + i);
	assert(mesh_fed_ingest_spectrum(fed, &s1) == 0);

	char *sbuf = malloc(8192);

	assert(sbuf != NULL);
	assert(mesh_fed_format_spectrum_json(fed, sbuf, 8192) > 0);
	assert(strstr(sbuf, "\"contributors\":1") != NULL);
	free(sbuf);
	free(fed);
}

static void test_cue_and_failover(void)
{
	uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x40 };
	struct mesh_cluster cl;
	struct mesh_coord co;

	mesh_cluster_init(&cl, "sentry1", mac, "w1700k");
	snprintf(cl.active_svc, sizeof(cl.active_svc), "spectrum");
	snprintf(cl.assigned_role, sizeof(cl.assigned_role), "spectrum");
	cl.has_temp = 1;
	cl.temp_c = 55;

	/* Peer 0: idle healthy follower -> must be selected first! */
	add_online_peer(&cl, 0, "trk-idle", 0x41, "idle", 1, 48);
	/* Peer 1: busy sniffer */
	add_online_peer(&cl, 1, "snif-hot", 0x42, "sniffer", 1, 60);
	/* Peer 2: overheated idle node -> must be skipped! */
	add_online_peer(&cl, 2, "hot-idle", 0x43, "idle", 1, 90);

	mesh_coord_init(&co);
	struct mesh_cue_req req;

	memset(&req, 0, sizeof(req));
	snprintf(req.kind, sizeof(req.kind), "fpv");
	req.band = 1;
	req.freq_mhz = 5800;
	req.bw_mhz = 20;
	req.rssi_dbm = -62.0f;
	snprintf(req.sentry_id, sizeof(req.sentry_id), "sentry1");

	char chosen[MESH_NODE_ID_MAX] = "";
	struct mesh_cue_record rec;

	assert(mesh_coord_dispatch_cue(&co, &cl, &req, 1000, chosen, &rec) == 0);
	assert(strcmp(chosen, "trk-idle") == 0);
	assert(strcmp(rec.status, "dispatched") == 0);

	/* Reject invalid / injection sentry_id */
	struct mesh_cue_req bad_cue = req;

	snprintf(bad_cue.sentry_id, sizeof(bad_cue.sentry_id), "bad\n\"id");
	assert(mesh_coord_dispatch_cue(&co, &cl, &bad_cue, 1001, chosen, &rec) < 0);

	/* Seed healthy baseline at t=1000 */
	struct mesh_failover_event evs[4];

	assert(mesh_coord_eval_failover(&co, &cl, 1000, evs, 4) == 0);

	/* Peer 1 (sniffer) spikes to 89 C (> 85 C) at t=2000 */
	cl.peers[1].temp_c = 89;
	/* At t=2000 (0 ms) and t=6500 (4500 ms < 5000 ms sustain): no failover yet */
	assert(mesh_coord_eval_failover(&co, &cl, 2000, evs, 4) == 0);
	assert(mesh_coord_eval_failover(&co, &cl, 6500, evs, 4) == 0);
	/* At t=7100 (5100 ms >= 5000 ms sustain): thermal failover emitted to trk-idle! */
	assert(mesh_coord_eval_failover(&co, &cl, 7100, evs, 4) == 1);
	assert(strcmp(evs[0].reason, "thermal") == 0);
	assert(strcmp(evs[0].from_node, "snif-hot") == 0);
	assert(strcmp(evs[0].to_node, "trk-idle") == 0);
	assert(strcmp(evs[0].role, "sniffer") == 0);
	assert(strcmp(evs[0].status, "recommended") == 0);

	/* Enable auto_failover and simulate disconnect of a high-priority droneid node */
	co.policy.auto_failover = 1;
	add_online_peer(&cl, 3, "did-node", 0x44, "droneid", 1, 52);
	assert(mesh_coord_eval_failover(&co, &cl, 7500, evs, 4) == 0);
	cl.peers[3].online = 0;
	assert(mesh_coord_eval_failover(&co, &cl, 8500, evs, 4) == 1);
	assert(strcmp(evs[0].reason, "disconnect") == 0);
	assert(strcmp(evs[0].from_node, "did-node") == 0);
	assert(strcmp(evs[0].to_node, "trk-idle") == 0);
	assert(strcmp(evs[0].role, "droneid") == 0);
	assert(strcmp(evs[0].status, "executed") == 0);
}

int main(void)
{
	test_esb_partitioning();
	test_spectrum_sniffer_droneid_partitioning();
	test_esb_dedup_and_pcap_relay();
	test_trilat_and_federated_tracks();
	test_cue_and_failover();
	printf("ALL mesh_coord_check C tests passed!\n");
	return 0;
}
