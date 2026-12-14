// SPDX-License-Identifier: MIT
/*
 * Comprehensive C11 unit tests for w1700k-esb-videod core modules:
 *   esbv_pcap.c, esbv_classifier.c, esbv_jpeg.c, esbv_video.c
 */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esbv.h"

const unsigned char esbv_web_index_html[] = "<html>test</html>";
const size_t esbv_web_index_html_len = sizeof(esbv_web_index_html) - 1;

static int g_passed = 0;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		exit(1); \
	} \
} while (0)

static size_t hex_decode(const char *hex, uint8_t *out, size_t cap)
{
	size_t n = strlen(hex);

	CHECK((n % 2) == 0 && n / 2 <= cap);
	for (size_t i = 0; i < n / 2; i++) {
		unsigned int v = 0;

		CHECK(sscanf(hex + i * 2, "%2x", &v) == 1);
		out[i] = (uint8_t)v;
	}
	return n / 2;
}

static void parse_hex_frame(const char *hex, int64_t recv_ms, struct esbv_packet *out)
{
	uint8_t buf[256];
	size_t n = hex_decode(hex, buf, sizeof(buf));

	CHECK(esbv_parse_esb_frame(buf, n, out) == 0);
	out->received_at_ms = recv_ms;
}

/* Build a valid 30-MCU high-detail Annex K row (~1020 bytes -> ~33 pkts/row) */
static size_t build_high_detail_row(int ac_count, uint8_t *out, size_t cap)
{
	size_t len = 0;

	for (int m = 0; m < 30; m++) {
		uint64_t bits = 0;
		int nbits = 0;

#define EMIT(V, N) do { \
	bits = (bits << (N)) | (uint64_t)(V); \
	nbits += (N); \
	while (nbits >= 8) { \
		nbits -= 8; \
		uint8_t b = (uint8_t)((bits >> nbits) & 0xffu); \
		CHECK(len + 2 <= cap); \
		out[len++] = b; \
		if (b == 0xff) \
			out[len++] = 0x00; \
	} \
} while (0)

		for (int y = 0; y < 4; y++) {
			EMIT(0x0, 2); /* Y DC diff = 0 */
			for (int ac = 0; ac < ac_count; ac++)
				EMIT(0x1, 3); /* Y AC sym 0x01 (00) + val=1 (1) */
			EMIT(0xa, 4); /* Y AC EOB (1010) */
		}
		for (int c = 0; c < 2; c++) {
			EMIT(0x0, 2); /* C DC diff = 0 */
			EMIT(0x0, 2); /* C AC EOB (00) */
		}
#undef EMIT
	}
	return len;
}

/* Parse SOF0 width/height from a generated JPEG */
static int jpeg_get_sof0_dims(const uint8_t *jpg, size_t len, int *w, int *h)
{
	if (!jpg || len < 20 || jpg[0] != 0xFF || jpg[1] != 0xD8)
		return 0;
	if (jpg[len - 2] != 0xFF || jpg[len - 1] != 0xD9)
		return 0;
	size_t i = 2;

	while (i + 4 <= len) {
		if (jpg[i] != 0xFF)
			return 0;
		while (i < len && jpg[i] == 0xFF)
			i++;
		if (i >= len)
			return 0;
		uint8_t marker = jpg[i++];

		if (marker == 0xD9 || marker == 0xDA)
			break;
		if (i + 2 > len)
			return 0;
		size_t seg_len = ((size_t)jpg[i] << 8) | jpg[i + 1];

		if (seg_len < 2 || i + seg_len > len)
			return 0;
		if (marker == 0xC0 && seg_len >= 9) {
			*h = ((int)jpg[i + 3] << 8) | jpg[i + 4];
			*w = ((int)jpg[i + 5] << 8) | jpg[i + 6];
			return 1;
		}
		i += seg_len;
	}
	return 0;
}

static void test_pcap_headers_and_real_frames(void)
{
	/* LE micro, BE micro, LE nano, BE nano, and invalid magic */
	uint8_t gh_le[24] = {
		0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
		0, 0, 0, 0, 0, 0, 0, 0,
		0xff, 0xff, 0x00, 0x00, 0x93, 0x00, 0x00, 0x00,
	};
	struct esbv_pcap_global_hdr gh;

	CHECK(esbv_pcap_parse_global_hdr(gh_le, &gh) == 0);
	CHECK(!gh.big_endian && !gh.nanosec && gh.version_major == 2 &&
	      gh.version_minor == 4 && gh.linktype == ESBV_LINKTYPE_USER0);

	uint8_t gh_be_nano[24] = {
		0xa1, 0xb2, 0x3c, 0x4d, 0x00, 0x02, 0x00, 0x04,
		0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x93,
	};
	CHECK(esbv_pcap_parse_global_hdr(gh_be_nano, &gh) == 0);
	CHECK(gh.big_endian && gh.nanosec && gh.linktype == ESBV_LINKTYPE_USER0);

	uint8_t gh_bad[24] = { 0xde, 0xad, 0xbe, 0xef };

	CHECK(esbv_pcap_parse_global_hdr(gh_bad, &gh) != 0);

	/* Reject frames shorter than 18 bytes */
	struct esbv_packet p;

	CHECK(esbv_parse_esb_frame(gh_bad, 17, &p) != 0);

	/* Real captured ShockBurst 32B video packet (flags=0x11) */
	parse_hex_frame("0117051100b8a1025eaf20005695a9a9cf00d3a00231e590213f31e011d6a7e132103339ea4fad3e08ca032370474cf527da",
			1000, &p);
	CHECK(p.channel == 23 && p.freq_mhz == 2423 && strcmp(p.address, "56:95:a9:a9:cf") == 0);
	CHECK(!p.is_esb && p.payload_len == 32 && p.rssi == -72 && p.noise == -95 && p.snr == 23);
	CHECK(p.rate_2mbps && p.crc_len == 2 && p.crc_ok);
	CHECK(strcmp(p.decoded.kind, "video_burst") == 0 && p.decoded.has_seq && p.decoded.seq == 0xa7);

	/* Real captured FHSS 31B ESB NO_ACK sync packet (flags=0x1b) */
	parse_hex_frame("0136051b03b3a10238791f005695a9a9cf000fa5a51400ebff0599c2010103800909002351e6251900391109000000340c",
			1001, &p);
	CHECK(p.channel == 54 && p.is_esb && p.no_ack && p.payload_len == 31 && p.pid == 3);
	CHECK(strcmp(p.decoded.kind, "fhss_sync") == 0 && strcmp(p.decoded.dir_type, "0x1400") == 0);
	CHECK(p.decoded.has_seq && p.decoded.seq == 0x99 && p.decoded.has_ack && p.decoded.ack == 0xc2);

	/* Real captured Logitech Unifying 5B keepalive (flags=0x13) */
	parse_hex_frame("014f051303c9a10260aa05004a579fff0800004000219f", 1002, &p);
	CHECK(p.channel == 79 && p.is_esb && !p.no_ack && strcmp(p.address, "4a:57:9f:ff:08") == 0);
	CHECK(strcmp(p.decoded.kind, "hid_keepalive") == 0);

	/* 1M CRC-8 with addr_len=6 clamped to 5 */
	parse_hex_frame("0128061201c0a10100420200112233445501abcd", 1003, &p);
	CHECK(!p.rate_2mbps && p.crc_len == 1 && p.crc_ok && p.addr_len == 5);
	CHECK(strcmp(p.address, "11:22:33:44:55") == 0);

	/* Native 257-bit flags=0x33 video start */
	parse_hex_frame("0134053300baa102123420005695a9a9cd00015a5a5a5aed1200fff0c3f2b14e029a29e2801453c530548b400e14a29053c0",
			1004, &p);
	CHECK(strcmp(p.mode, "ESB Video 257b") == 0 && strcmp(p.decoded.kind, "video_start") == 0);
	CHECK(p.decoded.has_seq && p.decoded.seq == 0x01);

	g_passed++;
}

static void test_classifier_separation_and_ghosts(void)
{
	struct esbv_tracker *tr = esbv_tracker_new(esbv_classifier_default_cfg());

	CHECK(tr != NULL);
	int64_t base = esbv_now_utc_ms();

	const char *vtx[4] = {
		"010a051b03b6a10228951f005695a9a9cf000fa5a51400ebff056a9e01fe0380090900ef54162a1900391109000000340c",
		"0117051b03b6a10283891f005695a9a9cc001e5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
		"012c051b03d3a102e6421f005695a9a9cd000fa5a55400abff059f6a0100072d0300aaaaaaaaaaaaaaaaaaaaaa56555555",
		"013a051b03d3a1024d5e1f005695a9a9ce002d555555555555555555555555555515000000090023bba33e000000000000",
	};
	for (int i = 0; i < 20; i++) {
		struct esbv_packet p;

		parse_hex_frame(vtx[i % 4], base + i * 2, &p);
		esbv_tracker_ingest(tr, &p);
	}

	const char *hid[3] = {
		"014f051303c9a10260aa05004a579fff0800004000219f",
		"014f051303caa10259f800004a579fff0800",
		"014f051301c8a10212340a004a579fff080000c20000ffffff000041",
	};
	for (int i = 0; i < 21; i++) {
		struct esbv_packet p;

		parse_hex_frame(hid[i % 3], base + i * 5, &p);
		CHECK(!esbv_tracker_ingest(tr, &p));
	}

	struct esbv_packet noise;

	parse_hex_frame("0143041300baa102a3cd1700700fad460000982aab4ad4d4e6d148483834015a4c7f08e94d04fd2ace",
			base, &noise);
	CHECK(!esbv_tracker_ingest(tr, &noise));

	struct esbv_stats_snapshot st;
	int cnt = 0;
	struct esbv_device_summary *devs = esbv_tracker_snapshot(tr, 0, &st, &cnt);

	CHECK(st.video_tx_devices == 1);
	CHECK(st.filtered_hid_devices == 1);
	CHECK(st.filtered_noise_devices == 1);
	CHECK(cnt == 1);
	CHECK(strcmp(devs[0].display_addr, "56:95:a9:a9:cc..cf") == 0);
	CHECK(devs[0].confidence >= 80);
	CHECK(devs[0].peer_count == 2);
	free(devs);

	/* Preamble-shift ghost suppression + second real TX */
	esbv_tracker_reset(tr);
	for (int i = 0; i < 600; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01;
		raw[1] = (uint8_t)(44 + (i % 5));
		raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = 0xbf;
		raw[6] = 0xa1;
		raw[7] = 2;
		raw[10] = 32;
		raw[12] = 0x56; raw[13] = 0x95; raw[14] = 0xa9; raw[15] = 0xa9;
		raw[16] = (uint8_t)(0xcc + (i & 3));
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (i / 5);
		esbv_tracker_ingest(tr, &p);
	}

	const uint8_t ghosts[5][6] = {
		{ 5, 0xab, 0x4a, 0x54, 0xd4, 0xe6 },
		{ 5, 0xab, 0x4a, 0x54, 0xd4, 0xe7 },
		{ 5, 0xab, 0x4a, 0xd4, 0xd4, 0xe6 },
		{ 5, 0x55, 0xa5, 0x6a, 0x6a, 0x73 },
		{ 3, 0x55, 0xa5, 0x6a, 0x00, 0x00 },
	};
	for (int g = 0; g < 5; g++) {
		for (int i = 0; i < 8; i++) {
			uint8_t raw[50] = { 0 };

			raw[0] = 0x01;
			raw[1] = (uint8_t)(44 + i);
			raw[2] = ghosts[g][0];
			raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
			raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
			memcpy(raw + 12, ghosts[g] + 1, ghosts[g][0]);
			struct esbv_packet p;

			CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
			p.received_at_ms = base + i * 10;
			CHECK(!esbv_tracker_ingest(tr, &p));
		}
	}

	/* Sparse 1 pkt/s unrelated device must not match video_tx */
	for (int i = 0; i < 5; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = (uint8_t)(10 + i); raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
		raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
		raw[12] = 0x12; raw[13] = 0x34; raw[14] = 0x56; raw[15] = 0x78; raw[16] = 0x90;
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (int64_t)i * 2000;
		CHECK(!esbv_tracker_ingest(tr, &p));
	}

	/* Legitimate second camera at high rate must match */
	for (int i = 0; i < 30; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = (uint8_t)(20 + (i % 4)); raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
		raw[12] = 0xc8; raw[13] = 0x21; raw[14] = 0x7a; raw[15] = 0x44;
		raw[16] = (uint8_t)(0x10 + (i & 3));
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + i * 2;
		esbv_tracker_ingest(tr, &p);
	}

	devs = esbv_tracker_snapshot(tr, 0, &st, &cnt);
	CHECK(st.video_tx_devices == 2 && cnt == 2);
	free(devs);
	esbv_tracker_free(tr);
	g_passed++;
}

static void test_jpeg_mcu_splice_black_and_transcode(void)
{
	/* 30 neutral 4:2:0 MCUs */
	uint8_t neutral[120];

	for (int i = 0; i < 30; i++) {
		neutral[i * 4 + 0] = 0x28;
		neutral[i * 4 + 1] = 0xA2;
		neutral[i * 4 + 2] = 0x8A;
		neutral[i * 4 + 3] = 0x00;
	}
	int mcus = 0, rem = 0, inv = 0;

	esbv_count_clean_mcus_420(neutral, sizeof(neutral), 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem == 0);

	/* Black row slice generation across quality levels */
	const int qs[] = { 10, 25, 29, 50, 55, 66, 75, 90 };

	for (size_t i = 0; i < sizeof(qs) / sizeof(qs[0]); i++) {
		uint8_t *blk = NULL;
		size_t blen = 0;

		CHECK(esbv_build_black_row_slice(480, qs[i], &blk, &blen));
		CHECK(esbv_validate_jpeg_scan(blk, blen));
		esbv_count_clean_mcus_420(blk, blen, 32, &mcus, &rem, &inv);
		CHECK(!inv && mcus == 30 && rem <= 7);
		free(blk);
	}

	/* Splice two distinct 30-MCU slices at splitMCU=12 */
	uint8_t row_a[2048], row_b[2048];
	size_t len_a = build_high_detail_row(12, row_a, sizeof(row_a));
	size_t len_b = build_high_detail_row(4, row_b, sizeof(row_b));
	uint8_t *spliced = NULL;
	size_t slen = 0;

	CHECK(esbv_splice_mcus_420(row_a, len_a, row_b, len_b, 12, 30, &spliced, &slen));
	esbv_count_clean_mcus_420(spliced, slen, 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem <= 7);
	CHECK(esbv_validate_jpeg_scan(spliced, slen));
	free(spliced);

	/* Transcode Q=25 -> Q=66 and width resize 30 -> 40 and 30 -> 20 */
	uint8_t *tc1 = NULL, *tc2 = NULL, *tc3 = NULL;
	size_t tc1_len = 0, tc2_len = 0, tc3_len = 0;

	CHECK(esbv_transcode_slice_420(row_a, len_a, 30, 25, 30, 66, &tc1, &tc1_len));
	esbv_count_clean_mcus_420(tc1, tc1_len, 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem <= 7);

	CHECK(esbv_transcode_slice_420(row_a, len_a, 30, 55, 40, 75, &tc2, &tc2_len));
	esbv_count_clean_mcus_420(tc2, tc2_len, 42, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 40 && rem <= 7);

	CHECK(esbv_transcode_slice_420(row_a, len_a, 30, 55, 20, 45, &tc3, &tc3_len));
	esbv_count_clean_mcus_420(tc3, tc3_len, 22, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 20 && rem <= 7);

	free(tc1);
	free(tc2);
	free(tc3);

	/* Mid-MCU truncated slice transcode must never leave half-emitted MCU blocks */
	int trunc_ok = 0;

	for (size_t tlen = 1; tlen < len_a; tlen++) {
		uint8_t *tct = NULL;
		size_t tct_len = 0;

		if (esbv_transcode_slice_420(row_a, tlen, 30, 55, 30, 66, &tct, &tct_len)) {
			CHECK(esbv_validate_jpeg_scan(tct, tct_len));
			esbv_count_clean_mcus_420(tct, tct_len, 32, &mcus, &rem, &inv);
			CHECK(!inv && mcus == 30 && rem <= 7);
			free(tct);
			trunc_ok++;
		}
	}
	CHECK(trunc_ok > 10);

	/* Header builder + scan extraction round-trip */
	uint8_t hdr[700];
	size_t hlen = esbv_build_jpeg_header(480, 272, 30, 55, hdr, sizeof(hdr));

	CHECK(hlen > 500 && hlen < 680);
	uint8_t full[1024];

	memcpy(full, hdr, hlen);
	memcpy(full + hlen, neutral, sizeof(neutral));
	full[hlen + sizeof(neutral)] = 0xFF;
	full[hlen + sizeof(neutral) + 1] = 0xD9;
	const uint8_t *scan = NULL;
	size_t scan_len = 0;

	CHECK(esbv_extract_jpeg_scan_data(full, hlen + sizeof(neutral) + 2, &scan, &scan_len));
	CHECK(scan_len == sizeof(neutral) && memcmp(scan, neutral, sizeof(neutral)) == 0);
	int w = 0, h = 0;

	CHECK(jpeg_get_sof0_dims(full, hlen + sizeof(neutral) + 2, &w, &h));
	CHECK(w == 480 && h == 272);

	g_passed++;
}

static void test_dual_anchor_row_assignment(void)
{
	/* Backward EOI anchoring when 5a5a5a5a dropped */
	struct esbv_rst_seg back[3] = {
		{ .unw_pkt = 10, .end_pkt = 45, .rst_mod = 5, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 45, .end_pkt = 80, .rst_mod = 6, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 80, .end_pkt = 115, .rst_mod = 7, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
	};
	int rows[8];

	esbv_assign_rows_dual_anchor(back, 3, 0, 1, 17, rows);
	CHECK(rows[0] == 14 && rows[1] == 15 && rows[2] == 16);

	/* Bidirectional uneven rows + mid-frame blackout */
	struct esbv_rst_seg bidir[8] = {
		{ .unw_pkt = 0, .end_pkt = 5, .rst_mod = -1, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 5, .end_pkt = 10, .rst_mod = 0, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 10, .end_pkt = 15, .rst_mod = 1, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 15, .end_pkt = 200, .rst_mod = 2, .clean = 0, .terminated = 1, .max_lost_rsts = 12 },
		{ .unw_pkt = 200, .end_pkt = 235, .rst_mod = 4, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 235, .end_pkt = 270, .rst_mod = 5, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 270, .end_pkt = 305, .rst_mod = 6, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 305, .end_pkt = 340, .rst_mod = 7, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
	};
	esbv_assign_rows_dual_anchor(bidir, 8, 1, 1, 17, rows);
	int want_bi[8] = { 0, 1, 2, 3, 13, 14, 15, 16 };

	for (int i = 0; i < 8; i++)
		CHECK(rows[i] == want_bi[i]);

	/* Forward-only ambiguous blackout must return -1 for post-blackout rows */
	esbv_assign_rows_dual_anchor(bidir, 8, 1, 0, 17, rows);
	int want_fwd[8] = { 0, 1, 2, 3, -1, -1, -1, -1 };

	for (int i = 0; i < 8; i++)
		CHECK(rows[i] == want_fwd[i]);

	g_passed++;
}

static void test_video_reorder_high_detail_tdm_wrap_and_lazy(void)
{
	/* 1. Timestamp reorder eliminates interleaved loss */
	struct esbv_video_mgr *mgr = esbv_video_mgr_new(esbv_video_default_params(), NULL, NULL);
	uint8_t base_raw[50];

	hex_decode("0134053300baa102123420005695a9a9cd0000112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		   base_raw, sizeof(base_raw));
	const int order[12] = { 10, 16, 11, 17, 12, 18, 13, 19, 14, 20, 15, 21 };
	int64_t now = esbv_now_utc_ms();

	for (int i = 0; i < 12; i++) {
		uint8_t raw[50];

		memcpy(raw, base_raw, 50);
		raw[18] = (uint8_t)order[i];
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, 50, &p) == 0);
		snprintf(p.device_id, sizeof(p.device_id), "56:95:a9:a9:cc/38");
		p.timestamp = 100.0 + (double)order[i] * 0.000161;
		p.received_at_ms = now;
		esbv_video_mgr_ingest(mgr, &p);
	}
	esbv_video_mgr_flush_all(mgr);
	int vcnt = 0;
	struct esbv_video_stats *vstats = esbv_video_mgr_stats(mgr, &vcnt);

	CHECK(vcnt == 1 && vstats[0].packet_loss_pct == 0.0);
	free(vstats);
	esbv_video_mgr_free(mgr);

	/* 2. High-detail >400-pkt frame + 254->1 TDM wrap + dynamic DQT change + idle lazy materialize */
	struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
							     esbv_video_default_params(), NULL, NULL);
	uint8_t single_row[2048];
	size_t row_len = build_high_detail_row(14, single_row, sizeof(single_row));
	int mcus = 0, rem = 0, inv = 0;

	esbv_count_clean_mcus_420(single_row, row_len, 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem == 0);

	uint8_t scan[32768];
	size_t scan_len = 0;
	const uint8_t start_hdr[10] = { 0x5a, 0x5a, 0x5a, 0x5a, 0x76, 0x89, 0x01, 0xfe, 0xf0, 0xc3 };

	memcpy(scan + scan_len, start_hdr, 10);
	scan_len += 10;
	for (int r = 0; r < 17; r++) {
		if (r > 0) {
			scan[scan_len++] = 0xFF;
			scan[scan_len++] = (uint8_t)(0xD0 + ((r - 1) % 8));
		}
		CHECK(scan_len + row_len + 4 <= sizeof(scan));
		memcpy(scan + scan_len, single_row, row_len);
		scan_len += row_len;
	}
	scan[scan_len++] = 0xFF;
	scan[scan_len++] = 0xD9;

	int total_pkts = (int)((scan_len + 30) / 31);

	CHECK(total_pkts > 350);

	const uint8_t base_hdr[18] = {
		0x01, 0x34, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02, 0x12, 0x34,
		0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcd, 0x00,
	};
	double ts = 100.0;
	int seq = 10;

	for (int i = 0; i < total_pkts; i++) {
		uint8_t raw[50] = { 0 };
		size_t off = (size_t)i * 31;
		size_t ncopy = (scan_len - off) < 31 ? (scan_len - off) : 31;

		memcpy(raw, base_hdr, 18);
		raw[18] = (uint8_t)seq;
		memcpy(raw + 19, scan + off, ncopy);

		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, 50, &p) == 0);
		snprintf(p.device_id, sizeof(p.device_id), "56:95:a9:a9:cc/38");
		p.timestamp = ts;
		p.received_at_ms = now;
		esbv_video_stream_ingest(st, &p);

		if (seq == 254) {
			seq = 1;
			ts += 0.0091;
		} else {
			seq++;
			ts += 0.000161;
		}
	}
	esbv_video_stream_flush(st);

	struct esbv_video_stats s;

	esbv_video_stream_stats(st, &s);
	CHECK(s.frames_decoded == 1 && s.last_slices == 17 && s.packet_loss_pct == 0.0);
	CHECK(s.quality_byte == 0xc3);

	/* Lazy materialization on sub_add / latest_frame */
	esbv_video_stream_sub_add(st);
	uint8_t *jpg = NULL;
	size_t jlen = 0;
	uint64_t jseq = 0;

	CHECK(esbv_video_stream_latest_frame(st, NULL, &jpg, &jlen, &jseq));
	CHECK(jlen > 1000 && jseq == 1);
	int w = 0, h = 0;

	CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 480 && h == 272);
	free(jpg);

	/* Custom geometry/quality rendering (640x480 Q=75) */
	struct esbv_video_params vp = { .width = 640, .height = 480, .dri = 40, .quality = 75 };

	CHECK(esbv_video_stream_latest_frame(st, &vp, &jpg, &jlen, &jseq));
	CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 640 && h == 480);
	free(jpg);

	esbv_video_stream_sub_del(st);
	esbv_video_stream_free(st);
	g_passed++;
}

static void test_json_escaping_and_formatting(void)
{
	struct esbv_sbuf b;

	esbv_sbuf_init(&b, 16);
	esbv_sbuf_json_str(&b, "a\"b\\c\n\r\t\x01z");
	CHECK(!b.oom && strcmp(b.data, "\"a\\\"b\\\\c\\n\\r\\t\\u0001z\"") == 0);
	esbv_sbuf_free(&b);

	struct esbv_unit_status us;

	memset(&us, 0, sizeof(us));
	snprintf(us.state, sizeof(us.state), "running");
	snprintf(us.source, sizeof(us.source), "unix:///tmp/esb.sock");
	snprintf(us.source_mode, sizeof(us.source_mode), "unix");
	us.source_connected = 1;
	us.video_tx_devices = 1;
	us.matched_packets = 42;
	us.frames_decoded = 7;
	us.fps = 14.5;

	esbv_sbuf_init(&b, 64);
	esbv_unit_status_to_json(&b, &us);
	CHECK(!b.oom);
	CHECK(strstr(b.data, "\"state\":\"running\"") != NULL);
	CHECK(strstr(b.data, "\"source_mode\":\"unix\"") != NULL);
	CHECK(strstr(b.data, "\"frames_decoded\":7") != NULL);
	CHECK(strstr(b.data, "\"fps\":14.5") != NULL);
	esbv_sbuf_free(&b);
	g_passed++;
}

static void test_weak_camera_classifier_floor(void)
{
	struct esbv_tracker *tr = esbv_tracker_new(esbv_classifier_default_cfg());

	CHECK(tr != NULL);
	int64_t base = esbv_now_utc_ms();

	/* 1. Weak camera at ~2.0 pps (< 12 pps) with explicit 5a5a5a5a video_start -> MUST classify as video_tx */
	int matched_start = 0;

	for (int i = 0; i < 6; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = (uint8_t)(20 + (i % 3)); raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = (uint8_t)(-86); raw[6] = (uint8_t)(-95); raw[7] = 2; raw[10] = 32;
		raw[12] = 0xaa; raw[13] = 0x11; raw[14] = 0x22; raw[15] = 0x33; raw[16] = 0x40;
		raw[18] = (uint8_t)(1 + i);
		if (i == 0) {
			raw[19] = 0x5a; raw[20] = 0x5a; raw[21] = 0x5a; raw[22] = 0x5a;
		}
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (int64_t)i * 500; /* ~2.0 pps */
		if (esbv_tracker_ingest(tr, &p))
			matched_start = 1;
	}
	CHECK(matched_start);

	/* 2. Weak camera at ~2.0 pps with >= 2 FF D0..D7 RST markers -> MUST classify as video_tx */
	int matched_rst = 0;

	for (int i = 0; i < 6; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = (uint8_t)(30 + (i % 3)); raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = (uint8_t)(-87); raw[6] = (uint8_t)(-95); raw[7] = 2; raw[10] = 32;
		raw[12] = 0xbb; raw[13] = 0x11; raw[14] = 0x22; raw[15] = 0x33; raw[16] = 0x40;
		raw[18] = (uint8_t)(1 + i);
		if (i == 1 || i == 3) {
			raw[25] = 0xFF;
			raw[26] = (uint8_t)(0xD0 + i);
		}
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (int64_t)i * 500;
		if (esbv_tracker_ingest(tr, &p))
			matched_rst = 1;
	}
	CHECK(matched_rst);

	/* 3. Device at ~2.0 pps with only 1 RST marker and no 5a5a5a5a -> MUST NOT classify as video_tx */
	for (int i = 0; i < 6; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = (uint8_t)(40 + (i % 3)); raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = (uint8_t)(-80); raw[6] = (uint8_t)(-95); raw[7] = 2; raw[10] = 32;
		raw[12] = 0xcc; raw[13] = 0x11; raw[14] = 0x22; raw[15] = 0x33; raw[16] = 0x40;
		raw[18] = (uint8_t)(1 + i);
		if (i == 2) {
			raw[25] = 0xFF;
			raw[26] = 0xD0;
		}
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (int64_t)i * 500;
		CHECK(!esbv_tracker_ingest(tr, &p));
	}

	/* 4. Ultra-sparse < 1.5 pps device even with 5a5a5a5a -> MUST NOT classify as video_tx */
	for (int i = 0; i < 6; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = 50; raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = (uint8_t)(-85); raw[6] = (uint8_t)(-95); raw[7] = 2; raw[10] = 32;
		raw[12] = 0xdd; raw[13] = 0x11; raw[14] = 0x22; raw[15] = 0x33; raw[16] = 0x40;
		raw[18] = (uint8_t)(1 + i);
		if (i == 0) {
			raw[19] = 0x5a; raw[20] = 0x5a; raw[21] = 0x5a; raw[22] = 0x5a;
		}
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (int64_t)i * 1000; /* 1.0 pps < 1.5 */
		CHECK(!esbv_tracker_ingest(tr, &p));
	}

	struct esbv_stats_snapshot st;
	int cnt = 0;
	struct esbv_device_summary *devs = esbv_tracker_snapshot(tr, 0, &st, &cnt);

	CHECK(st.video_tx_devices == 2 && cnt == 2);
	free(devs);
	esbv_tracker_free(tr);
	g_passed++;
}

static size_t build_neutral_frame_scan(uint8_t *scan, size_t cap)
{
	uint8_t neutral[120];

	for (int i = 0; i < 30; i++) {
		neutral[i * 4 + 0] = 0x28;
		neutral[i * 4 + 1] = 0xA2;
		neutral[i * 4 + 2] = 0x8A;
		neutral[i * 4 + 3] = 0x00;
	}
	size_t scan_len = 0;
	const uint8_t start_hdr[10] = { 0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3 };

	CHECK(10 + 17 * 122 + 2 <= cap);
	memcpy(scan + scan_len, start_hdr, 10);
	scan_len += 10;
	for (int r = 0; r < 17; r++) {
		if (r > 0) {
			scan[scan_len++] = 0xFF;
			scan[scan_len++] = (uint8_t)(0xD0 + ((r - 1) % 8));
		}
		memcpy(scan + scan_len, neutral, sizeof(neutral));
		scan_len += sizeof(neutral);
	}
	scan[scan_len++] = 0xFF;
	scan[scan_len++] = 0xD9;
	return scan_len;
}

static void make_video_pkt(uint8_t seq, const uint8_t *chunk, size_t ncopy,
			   double ts, int64_t recv_ms, struct esbv_packet *out)
{
	static const uint8_t base_hdr[18] = {
		0x01, 0x34, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02, 0x12, 0x34,
		0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcd, 0x00,
	};
	uint8_t raw[50] = { 0 };

	memcpy(raw, base_hdr, 18);
	raw[18] = seq;
	if (ncopy > 0)
		memcpy(raw + 19, chunk, ncopy);
	CHECK(esbv_parse_esb_frame(raw, 50, out) == 0);
	snprintf(out->device_id, sizeof(out->device_id), "56:95:a9:a9:cc/38");
	out->timestamp = ts;
	out->received_at_ms = recv_ms;
}

static void test_arq_harvesting_and_partial_row(void)
{
	uint8_t scan[4096];
	size_t scan_len = build_neutral_frame_scan(scan, sizeof(scan));
	int total_pkts = (int)((scan_len + 30) / 31);

	CHECK(total_pkts > 60 && total_pkts < 100);
	int64_t now = esbv_now_utc_ms();

	/* 1. Zero-loss fast path: finalizes IMMEDIATELY on EOI (no POST_EOI_HOLDOFF_SEC wait) */
	struct esbv_video_stream *st0 = esbv_video_stream_new("56:95:a9:a9:cc/38",
							      esbv_video_default_params(), NULL, NULL);
	esbv_video_stream_sub_add(st0);
	double ts = 100.0;

	for (int i = 0; i < total_pkts; i++) {
		size_t off = (size_t)i * 31;
		size_t ncopy = (scan_len - off) < 31 ? (scan_len - off) : 31;
		struct esbv_packet p;

		make_video_pkt((uint8_t)(10 + i), scan + off, ncopy, ts, now, &p);
		esbv_video_stream_ingest(st0, &p);
		ts += 0.000161;
	}
	double t_eoi0 = ts - 0.000161;
	/* Push EOI past 35 ms reorder window with a non-marker pkt at +36 ms (< 45 ms holdoff) */
	uint8_t dummy_chunk[31] = { 0 };
	struct esbv_packet p_push;

	make_video_pkt((uint8_t)(10 + total_pkts - 2), dummy_chunk, 31, t_eoi0 + 0.036, now + 36, &p_push);
	esbv_video_stream_ingest(st0, &p_push);
	struct esbv_video_stats vs0;

	esbv_video_stream_stats(st0, &vs0);
	CHECK(vs0.frames_decoded == 1 && vs0.last_slices == 17 && vs0.arq_recovered_pkts == 0);
	esbv_video_stream_free(st0);

	/* 2. Mid-frame ARQ hole-filling (backward dseq >= 238) + immediate EOI once complete */
	struct esbv_video_stream *st1 = esbv_video_stream_new("56:95:a9:a9:cc/38",
							      esbv_video_default_params(), NULL, NULL);
	esbv_video_stream_sub_add(st1);
	ts = 200.0;
	int drop_mid = 12; /* inside row 2 */

	for (int i = 0; i < total_pkts; i++) {
		size_t off = (size_t)i * 31;
		size_t ncopy = (scan_len - off) < 31 ? (scan_len - off) : 31;

		if (i == drop_mid) {
			ts += 0.000161;
			continue;
		}
		struct esbv_packet p;

		make_video_pkt((uint8_t)(10 + i), scan + off, ncopy, ts, now, &p);
		esbv_video_stream_ingest(st1, &p);
		ts += 0.000161;
		/* Retransmit dropped packet #12 right after packet #17 (backward dseq = 249 >= 238) */
		if (i == drop_mid + 5) {
			size_t doff = (size_t)drop_mid * 31;
			size_t dncopy = (scan_len - doff) < 31 ? (scan_len - doff) : 31;
			struct esbv_packet parq;

			make_video_pkt((uint8_t)(10 + drop_mid), scan + doff, dncopy, ts, now, &parq);
			esbv_video_stream_ingest(st1, &parq);
			ts += 0.000161;
			/* Duplicate retransmit of already-received slot #13 MUST be ignored */
			size_t dup_off = (size_t)(drop_mid + 1) * 31;
			struct esbv_packet pdup;

			make_video_pkt((uint8_t)(10 + drop_mid + 1), scan + dup_off, 31, ts, now, &pdup);
			esbv_video_stream_ingest(st1, &pdup);
			ts += 0.000161;
		}
	}
	double t_eoi1 = ts - 0.000161;

	make_video_pkt((uint8_t)(10 + total_pkts - 2), dummy_chunk, 31, t_eoi1 + 0.036, now + 36, &p_push);
	esbv_video_stream_ingest(st1, &p_push);
	struct esbv_video_stats vs1;

	esbv_video_stream_stats(st1, &vs1);
	CHECK(vs1.frames_decoded == 1 && vs1.last_slices == 17 && vs1.arq_recovered_pkts == 1);
	esbv_video_stream_free(st1);

	/* 3. Post-EOI ARQ hole-filling: EOI deferred while holes remain, heals & finalizes when filled */
	struct esbv_video_stream *st2 = esbv_video_stream_new("56:95:a9:a9:cc/38",
							      esbv_video_default_params(), NULL, NULL);
	esbv_video_stream_sub_add(st2);
	ts = 300.0;
	int drop_a = 20, drop_b = 42;

	for (int i = 0; i < total_pkts; i++) {
		if (i == drop_a || i == drop_b) {
			ts += 0.000161;
			continue;
		}
		size_t off = (size_t)i * 31;
		size_t ncopy = (scan_len - off) < 31 ? (scan_len - off) : 31;
		struct esbv_packet p;

		make_video_pkt((uint8_t)(10 + i), scan + off, ncopy, ts, now, &p);
		esbv_video_stream_ingest(st2, &p);
		ts += 0.000161;
	}
	double t_eoi2 = ts - 0.000161;

	/* Send first post-EOI ARQ (drop_a) at +36 ms (< 45 ms holdoff): this drains EOI out of
	 * the 35 ms reorder buffer, verifying EOI is DEFERRED while 2 holes remain! */
	struct esbv_packet pa, pb;

	make_video_pkt((uint8_t)(10 + drop_a), scan + (size_t)drop_a * 31, 31, t_eoi2 + 0.036, now + 36, &pa);
	esbv_video_stream_ingest(st2, &pa);
	struct esbv_video_stats vs2;

	esbv_video_stream_stats(st2, &vs2);
	CHECK(vs2.frames_decoded == 0); /* Deferred waiting for holes! */

	/* Send second post-EOI ARQ (drop_b) at +40 ms (< 45 ms holdoff), then push past reorder window */
	make_video_pkt((uint8_t)(10 + drop_b), scan + (size_t)drop_b * 31, 31, t_eoi2 + 0.040, now + 40, &pb);
	esbv_video_stream_ingest(st2, &pb);
	make_video_pkt((uint8_t)(10 + total_pkts - 2), dummy_chunk, 31, t_eoi2 + 0.080, now + 80, &p_push);
	esbv_video_stream_ingest(st2, &p_push);

	esbv_video_stream_stats(st2, &vs2);
	CHECK(vs2.frames_decoded == 1 && vs2.last_slices == 17 && vs2.arq_recovered_pkts == 2);
	uint8_t *jpg = NULL;
	size_t jlen = 0;
	uint64_t jseq = 0;

	CHECK(esbv_video_stream_latest_frame(st2, NULL, &jpg, &jlen, &jseq));
	int w = 0, h = 0;

	CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 480 && h == 272);
	free(jpg);

	/* 4. Partial-row recovery with 4 clean MCUs and 800 ms clean-row lockout */
	uint8_t detail_row[2048];
	size_t drow_len = build_high_detail_row(10, detail_row, sizeof(detail_row));
	uint8_t scan_p[4096];
	size_t sp_len = 0;
	const uint8_t shdr[10] = { 0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3 };

	memcpy(scan_p + sp_len, shdr, 10);
	sp_len += 10;
	/* Row 0 uses high-detail MCUs (~33 bytes/MCU -> 5 MCUs fit in first 6 pkts); drop pkt 6 so
	 * row 0 has a clean prefix of >= 4 MCUs (< 6 MCUs) followed by a gap! */
	CHECK(sp_len + drow_len + 200 <= sizeof(scan_p));
	memcpy(scan_p + sp_len, detail_row, drow_len);
	sp_len += drow_len;
	scan_p[sp_len++] = 0xFF;
	scan_p[sp_len++] = 0xD9;
	int p_pkts = (int)((sp_len + 30) / 31);
	/* Choose cut_pkt where prefix (21 + (cut_pkt-1)*31 bytes) has 4 or 5 clean MCUs */
	int cut_pkt = -1;

	for (int k = 2; k < p_pkts - 2; k++) {
		size_t pref = 21 + (size_t)(k - 1) * 31;
		int mcus = 0, rem = 0, inv = 0;

		esbv_count_clean_mcus_420(detail_row, pref < drow_len ? pref : drow_len,
					  30, &mcus, &rem, &inv);
		if (!inv && (mcus == 4 || mcus == 5) && pref >= 32) {
			cut_pkt = k;
			break;
		}
	}
	CHECK(cut_pkt > 0);
	/* Feed partial frame at now + 900 ms (> 800 ms clean-row lockout, < 1500 ms old lockout) */
	ts = 301.0;
	for (int i = 0; i < p_pkts; i++) {
		if (i == cut_pkt) {
			ts += 0.000161;
			continue;
		}
		size_t off = (size_t)i * 31;
		size_t ncopy = (sp_len - off) < 31 ? (sp_len - off) : 31;
		struct esbv_packet p;

		make_video_pkt((uint8_t)(10 + i), scan_p + off, ncopy, ts, now + 900, &p);
		esbv_video_stream_ingest(st2, &p);
		ts += 0.000161;
	}
	esbv_video_stream_flush(st2);
	esbv_video_stream_stats(st2, &vs2);
	CHECK(vs2.frames_decoded == 2 && vs2.last_slices >= 1);

	esbv_video_stream_free(st2);
	g_passed++;
}

static void test_multistream_hash_eviction_and_noise_expiry(void)
{
	struct esbv_tracker *tr = esbv_tracker_new(esbv_classifier_default_cfg());

	CHECK(tr != NULL);
	int64_t base = 1000000; /* > NOISE_EXPIRE_MS (60000) so expiry path exercises */

	/* 8 concurrent interleaved video TXs */
	for (int round = 0; round < 30; round++) {
		for (int tx = 0; tx < 8; tx++) {
			uint8_t raw[50] = { 0 };

			raw[0] = 0x01;
			raw[1] = (uint8_t)(10 + ((round + tx) % 6));
			raw[2] = 5;
			raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
			raw[5] = (uint8_t)(-68 - tx);
			raw[6] = (uint8_t)(-95);
			raw[7] = 2;
			raw[10] = 32;
			raw[12] = (uint8_t)(0x20 + tx);
			raw[13] = 0x44;
			raw[14] = 0x88;
			raw[15] = 0x11;
			raw[16] = (uint8_t)(0x40 + (round & 3));
			raw[18] = (uint8_t)(1 + round);
			if (round == 0) {
				raw[19] = 0x5a; raw[20] = 0x5a; raw[21] = 0x5a; raw[22] = 0x5a;
			}
			struct esbv_packet p;

			CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
			p.received_at_ms = base + round * 5;
			esbv_tracker_ingest(tr, &p);
		}
	}

	/* Flood 2500 distinct single-packet noise addresses -> exercises MAX_DEVICES=2048
	 * eviction + open-addressed backward-shift deletion without losing any of the 8 VTXs. */
	for (int i = 0; i < 2500; i++) {
		uint8_t raw[30] = { 0 };

		raw[0] = 0x01;
		raw[1] = (uint8_t)(i % 70);
		raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM;
		raw[5] = (uint8_t)(-88);
		raw[6] = (uint8_t)(-95);
		raw[7] = 2;
		raw[10] = 10;
		raw[12] = 0x70;
		raw[13] = (uint8_t)((i >> 8) & 0xff);
		raw[14] = (uint8_t)(i & 0xff);
		raw[15] = 0x55;
		raw[16] = 0x04;
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + 500 + (i / 10);
		CHECK(!esbv_tracker_ingest(tr, &p));
	}

	struct esbv_stats_snapshot st_only, st_snap;
	int cnt = 0;

	esbv_tracker_stats_only(tr, &st_only);
	struct esbv_device_summary *devs = esbv_tracker_snapshot(tr, 0, &st_snap, &cnt);

	CHECK(cnt == 8);
	CHECK(st_only.video_tx_devices == 8 && st_snap.video_tx_devices == 8);
	CHECK(st_only.total_packets == st_snap.total_packets);
	CHECK(st_only.filtered_noise_devices == st_snap.filtered_noise_devices);
	free(devs);

	/* Advance 70 seconds and push packets to trigger stale noise expiry */
	int64_t later = base + 75000;

	for (int i = 0; i < 2060; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = 12; raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = (uint8_t)(-68); raw[6] = (uint8_t)(-95); raw[7] = 2; raw[10] = 32;
		raw[12] = 0x20; raw[13] = 0x44; raw[14] = 0x88; raw[15] = 0x11; raw[16] = 0x40;
		raw[18] = (uint8_t)(1 + (i % 254));
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = later + i;
		CHECK(esbv_tracker_ingest(tr, &p));
	}

	esbv_tracker_stats_only(tr, &st_only);
	CHECK(st_only.video_tx_devices == 8);
	CHECK(st_only.filtered_noise_devices == 0);

	esbv_tracker_free(tr);
	g_passed++;
}

static void test_mesh_skew_late_pkt_dup_sof_windowed_loss_and_q_osc(void)
{
	uint8_t scan[4096];
	size_t scan_len = build_neutral_frame_scan(scan, sizeof(scan));
	int total_pkts = (int)((scan_len + 30) / 31);
	int64_t base_ms = 500000;

	/* 1. Late negative-dt packet + duplicate SOF + interleaved audio burst + 0.5ms mesh jitter */
	struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
							     esbv_video_default_params(), NULL, NULL);
	esbv_video_stream_sub_add(st);
	double ts = 100.0;

	for (int f = 0; f < 4; f++) {
		/* Alternate quality byte on lossless frames to exercise zero-transcode fast path */
		scan[9] = (f & 1) ? 0xa5 : 0xc3;
		for (int i = 0; i < total_pkts; i++) {
			size_t off = (size_t)i * 31;
			size_t ncopy = (scan_len - off) < 31 ? (scan_len - off) : 31;
			uint8_t seq = (uint8_t)(1 + ((f * 80 + i) % 254));
			double jitter = (i & 1) ? 0.00045 : 0.0; /* 450 us alternating mesh skew */
			struct esbv_packet p;

			make_video_pkt(seq, scan + off, ncopy, ts + jitter, base_ms + f * 150, &p);
			esbv_video_stream_ingest(st, &p);
			/* Duplicate SOF 15 ms later (mid-frame, past slot 30!) -> MUST NOT clobber last_seq or double-decode */
			if (i == 0) {
				struct esbv_packet pdup;

				make_video_pkt(seq, scan + off, ncopy, ts + 0.005, base_ms + f * 150 + 5, &pdup);
				esbv_video_stream_ingest(st, &pdup);
			}
			if (i == 35) {
				struct esbv_packet pdup_mid;
				uint8_t sof_seq = (uint8_t)(1 + ((f * 80) % 254));

				make_video_pkt(sof_seq, scan, 31, ts + 0.00005, base_ms + f * 150 + 6, &pdup_mid);
				esbv_video_stream_ingest(st, &pdup_mid);
			}
			/* Very late stale packet (>50 ms behind) mid-frame -> MUST NOT corrupt seq/loss */
			if (i == 30 && f > 0) {
				struct esbv_packet plate;

				make_video_pkt(200, scan + off, ncopy, ts - 0.060, base_ms + f * 150, &plate);
				esbv_video_stream_ingest(st, &plate);
			}
			ts += 0.000161;
		}
		/* Interleaved audio burst (a5a5a5a5 22 dd 00 ff) with jumping seq -> MUST NOT pollute loss */
		ts += 0.005;
		uint8_t ahdr[31] = { 0xa5, 0xa5, 0xa5, 0xa5, 34, (uint8_t)~34u, 0x00, 0xff };
		struct esbv_packet pa;

		make_video_pkt(210, ahdr, 31, ts, base_ms + f * 150 + 30, &pa);
		esbv_video_stream_ingest(st, &pa);
		for (int a = 1; a < 34; a++) {
			uint8_t apl[31];

			memset(apl, 0x55, sizeof(apl));
			ts += 0.000161;
			make_video_pkt((uint8_t)(1 + ((210 - 1 + a) % 254)), apl, 31, ts,
				       base_ms + f * 150 + 30, &pa);
			esbv_video_stream_ingest(st, &pa);
		}
		ts += 0.080;
	}
	esbv_video_stream_flush(st);
	struct esbv_video_stats vs;

	esbv_video_stream_stats(st, &vs);
	CHECK(vs.frames_decoded == 4);
	CHECK(vs.last_slices == 17);
	CHECK(vs.packet_loss_pct == 0.0);
	CHECK(vs.audio_packets == 4 * 34);
	esbv_video_stream_free(st);

	/* 2. Sliding 10s windowed packet_loss_pct: genuine 20% loss reported, then recovers to 0% */
	struct esbv_video_stream *sw = esbv_video_stream_new("56:95:a9:a9:cc/38",
							     esbv_video_default_params(), NULL, NULL);
	double wts = 200.0;
	int64_t wms = 1000000;
	uint8_t dummy[31] = { 0x11 };

	/* 5 seconds with every 5th packet dropped (~20% loss) */
	for (int sec = 0; sec < 5; sec++) {
		for (int k = 0; k < 50; k++) {
			if (k % 5 == 2) {
				wts += 0.000161;
				continue;
			}
			struct esbv_packet p;

			make_video_pkt((uint8_t)(1 + ((sec * 50 + k) % 254)), dummy, 31,
				       wts, wms + (int64_t)sec * 1000, &p);
			esbv_video_stream_ingest(sw, &p);
			wts += 0.000161;
		}
		wts += 0.050;
	}
	esbv_video_stream_flush(sw);
	esbv_video_stream_stats(sw, &vs);
	CHECK(vs.packet_loss_pct >= 15.0 && vs.packet_loss_pct <= 25.0);

	/* Next 12 seconds with 0% loss -> old 5s buckets expire out of 10s sliding window */
	for (int sec = 5; sec < 17; sec++) {
		for (int k = 0; k < 50; k++) {
			struct esbv_packet p;

			make_video_pkt((uint8_t)(1 + ((sec * 50 + k) % 254)), dummy, 31,
				       wts, wms + (int64_t)sec * 1000, &p);
			esbv_video_stream_ingest(sw, &p);
			wts += 0.000161;
		}
		wts += 0.050;
	}
	esbv_video_stream_flush(sw);
	esbv_video_stream_stats(sw, &vs);
	CHECK(vs.packet_loss_pct == 0.0);
	esbv_video_stream_free(sw);
	g_passed++;
}

struct audio_cap {
	int calls;
	size_t total_samples;
	int16_t last_pcm[2048];
	size_t last_n;
	char last_dev[24];
};

static void on_test_audio(void *ctx, const char *dev_id, const int16_t *pcm, size_t n)
{
	struct audio_cap *c = ctx;

	c->calls++;
	c->total_samples += n;
	snprintf(c->last_dev, sizeof(c->last_dev), "%s", dev_id);
	c->last_n = n < 2048 ? n : 2048;
	memcpy(c->last_pcm, pcm, c->last_n * sizeof(int16_t));
}

static void test_alaw_audio_decoder_and_burst_assembly(void)
{
	/* 1. ITU-T G.711 A-law LUT exact reference values & sign symmetry */
	CHECK(esbv_alaw_to_pcm16(0xD5) == 8);
	CHECK(esbv_alaw_to_pcm16(0x55) == -8);
	CHECK(esbv_alaw_to_pcm16(0xAA) == 32256);
	CHECK(esbv_alaw_to_pcm16(0x2A) == -32256);
	for (int i = 0; i < 128; i++)
		CHECK(esbv_alaw_to_pcm16((uint8_t)(i | 0x80u)) == -esbv_alaw_to_pcm16((uint8_t)i));

	/* 2. Listener-gated burst assembly: 0 calls when unsubscribed, exact 1046 samples + silence fill when subscribed */
	struct audio_cap cap;

	memset(&cap, 0, sizeof(cap));
	struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
							     esbv_video_default_params(), NULL, NULL);
	esbv_video_stream_set_audio_cb(st, on_test_audio, &cap);
	int64_t now = 2000000;
	double ts = 50.0;

	/* Burst 1 with audio_sub_count == 0 -> MUST NOT invoke audio callback (zero idle CPU) */
	uint8_t ahdr[31];

	ahdr[0] = 0xa5; ahdr[1] = 0xa5; ahdr[2] = 0xa5; ahdr[3] = 0xa5;
	ahdr[4] = 34; ahdr[5] = (uint8_t)~34u; ahdr[6] = 0x00; ahdr[7] = 0xff;
	memset(ahdr + 8, 0xD5, 23);
	struct esbv_packet pa;

	make_video_pkt(10, ahdr, 31, ts, now, &pa);
	esbv_video_stream_ingest(st, &pa);
	for (int a = 1; a < 34; a++) {
		uint8_t apl[31];

		memset(apl, 0xD5, 31);
		ts += 0.000161;
		make_video_pkt((uint8_t)(10 + a), apl, 31, ts, now, &pa);
		esbv_video_stream_ingest(st, &pa);
	}
	esbv_video_stream_flush(st);
	CHECK(cap.calls == 0);

	/* Burst 2 with audio_sub_add + slot #5 dropped -> 1046 samples with 31-sample zero silence hole */
	esbv_video_stream_audio_sub_add(st);
	ts += 0.130;
	memset(ahdr + 8, 0xD5, 23); /* +8 */
	make_video_pkt(60, ahdr, 31, ts, now + 130, &pa);
	esbv_video_stream_ingest(st, &pa);
	for (int a = 1; a < 34; a++) {
		ts += 0.000161;
		if (a == 5)
			continue; /* missing slot 5 -> must fill samples [23 + 4*31 .. 23 + 5*31) with 0 */
		uint8_t apl[31];

		memset(apl, (a == 6) ? 0xAA : 0xD5, 31); /* slot 6 = +32256 */
		make_video_pkt((uint8_t)(60 + a), apl, 31, ts, now + 130, &pa);
		esbv_video_stream_ingest(st, &pa);
	}
	esbv_video_stream_flush(st);
	CHECK(cap.calls == 1 && cap.last_n == 1046);
	CHECK(strcmp(cap.last_dev, "56:95:a9:a9:cc/38") == 0);
	CHECK(cap.last_pcm[0] == 8 && cap.last_pcm[22] == 8);
	for (int k = 0; k < 31; k++)
		CHECK(cap.last_pcm[23 + 4 * 31 + k] == 0);
	CHECK(cap.last_pcm[23 + 5 * 31] == 32256);

	/* Burst 3: channel-hop guard (live Burst [7] regression) + duplicate audio header immunity:
	 * Truncated burst on ch 22 (slots 0..24) followed 6 ms later by video packets on ch 58
	 * (missing SOF) whose seq lands in [start_seq+25 .. +33] with 0xAA bytes must NOT bleed
	 * full-scale ±32k pops into the audio burst; missing tail slots must be zero-filled. */
	ts += 0.130;
	memset(ahdr + 8, 0xD5, 23); /* +8 quiet */
	make_video_pkt(100, ahdr, 31, ts, now + 260, &pa);
	pa.channel = 22;
	esbv_video_stream_ingest(st, &pa);
	/* Duplicate audio header 0.5 ms later on same channel/seq must NOT double-flush */
	make_video_pkt(100, ahdr, 31, ts + 0.0005, now + 260, &pa);
	pa.channel = 22;
	esbv_video_stream_ingest(st, &pa);
	for (int a = 1; a < 25; a++) {
		uint8_t apl[31];

		memset(apl, 0xD5, 31);
		ts += 0.000161;
		make_video_pkt((uint8_t)(100 + a), apl, 31, ts, now + 260, &pa);
		pa.channel = 22;
		esbv_video_stream_ingest(st, &pa);
	}
	/* TX hops to channel 58 within 6 ms (< 20 ms AUDIO_BURST_TIMEOUT_S) with dropped video SOF */
	ts += 0.006;
	for (int a = 25; a < 34; a++) {
		uint8_t jpl[31];

		memset(jpl, 0xAA, 31); /* Would decode to +32256 if leaked into audio_burst_raw */
		ts += 0.000161;
		make_video_pkt((uint8_t)(100 + a), jpl, 31, ts, now + 266, &pa);
		pa.channel = 58;
		esbv_video_stream_ingest(st, &pa);
	}
	esbv_video_stream_flush(st);
	CHECK(cap.calls == 2 && cap.last_n == 1046);
	for (size_t k = 0; k < 23u + 24u * 31u; k++)
		CHECK(cap.last_pcm[k] == 8);
	for (size_t k = 23u + 24u * 31u; k < 1046u; k++)
		CHECK(cap.last_pcm[k] == 0);

	/* Burst 4: same-channel missed-SOF JPEG overlap after an incomplete audio burst.
	 * Audio burst on ch 22 declares 34 pkts (~5.5 ms) but stops at slot 20. 9 ms after start
	 * (> exp_dur with > 2 ms silence gap), a new video frame with dropped SOF starts on the SAME
	 * channel 22 with seq values landing in [start_seq+21 .. +33] and 0xAA bytes. The audio
	 * guard must close the burst cleanly with zero-filled trailing slots (0 pops). */
	ts += 0.130;
	memset(ahdr + 8, 0xD5, 23);
	make_video_pkt(150, ahdr, 31, ts, now + 400, &pa);
	pa.channel = 22;
	esbv_video_stream_ingest(st, &pa);
	for (int a = 1; a < 21; a++) {
		uint8_t apl[31];

		memset(apl, 0xD5, 31);
		ts += 0.000161;
		make_video_pkt((uint8_t)(150 + a), apl, 31, ts, now + 400, &pa);
		pa.channel = 22;
		esbv_video_stream_ingest(st, &pa);
	}
	/* 6 ms quiet gap -> adt = 9.2 ms > exp_dur (~8.6 ms), same channel 22, missed SOF */
	ts += 0.006;
	for (int a = 21; a < 34; a++) {
		uint8_t jpl[31];

		memset(jpl, 0xAA, 31);
		ts += 0.000161;
		make_video_pkt((uint8_t)(150 + a), jpl, 31, ts, now + 409, &pa);
		pa.channel = 22;
		esbv_video_stream_ingest(st, &pa);
	}
	esbv_video_stream_flush(st);
	CHECK(cap.calls == 3 && cap.last_n == 1046);
	for (size_t k = 0; k < 23u + 20u * 31u; k++)
		CHECK(cap.last_pcm[k] == 8);
	for (size_t k = 23u + 20u * 31u; k < 1046u; k++)
		CHECK(cap.last_pcm[k] == 0);

	/* Burst 5: sub-8 ms same-channel missed-SOF guard (audio_exp_pkts=16, exp_dur=5.38ms;
	 * stops at slot 10 (~1.6 ms), 4.5 ms gap -> adt=6.1 ms < 8 ms, dt_prev=4.5 ms): must
	 * immediately exit in_audio without falling into the >8ms else-return branch. */
	ts += 0.130;
	ahdr[4] = 16; ahdr[5] = (uint8_t)~16u;
	memset(ahdr + 8, 0xD5, 23);
	make_video_pkt(200, ahdr, 31, ts, now + 540, &pa);
	pa.channel = 22;
	esbv_video_stream_ingest(st, &pa);
	for (int a = 1; a < 11; a++) {
		uint8_t apl[31];

		memset(apl, 0xD5, 31);
		ts += 0.000161;
		make_video_pkt((uint8_t)(200 + a), apl, 31, ts, now + 540, &pa);
		pa.channel = 22;
		esbv_video_stream_ingest(st, &pa);
	}
	/* 4.5 ms quiet gap -> adt = 6.11 ms (< 8 ms, > exp_dur=5.38 ms) */
	ts += 0.0045;
	for (int a = 11; a < 16; a++) {
		uint8_t jpl[31];

		memset(jpl, 0xAA, 31);
		ts += 0.000161;
		make_video_pkt((uint8_t)(200 + a), jpl, 31, ts, now + 546, &pa);
		pa.channel = 22;
		esbv_video_stream_ingest(st, &pa);
	}
	esbv_video_stream_flush(st);
	CHECK(cap.calls == 4 && cap.last_n == 23u + 15u * 31u);
	for (size_t k = 0; k < 23u + 10u * 31u; k++)
		CHECK(cap.last_pcm[k] == 8);
	for (size_t k = 23u + 10u * 31u; k < cap.last_n; k++)
		CHECK(cap.last_pcm[k] == 0);

	/* Burst 6: back-to-back (dt = 161 us, ZERO gap) missed-SOF JPEG Huffman entropy on same
	 * channel 22 inside active audio burst, PLUS loud 2 kHz tone (+32k, 0, -32k, 0) non-FP check. */
	ts += 0.130;
	ahdr[4] = 16; ahdr[5] = (uint8_t)~16u;
	memset(ahdr + 8, 0xD5, 23);
	make_video_pkt(10, ahdr, 31, ts, now + 680, &pa);
	pa.channel = 22;
	esbv_video_stream_ingest(st, &pa);
	/* Slot 1: loud 2 kHz pure tone (0xAA=+32256, 0xD5=+8, 0x2A=-32256, 0x55=-8) -> MUST NOT trigger! */
	{
		uint8_t tone[31];
		const uint8_t pat[4] = { 0xAA, 0xD5, 0x2A, 0x55 };

		for (int i = 0; i < 31; i++)
			tone[i] = pat[i & 3];
		ts += 0.000161;
		make_video_pkt(11, tone, 31, ts, now + 680, &pa);
		pa.channel = 22;
		esbv_video_stream_ingest(st, &pa);
	}
	/* Slots 2..10: back-to-back (dt = 161 us) random JPEG entropy -> pkt #1 must trip audio_done=1! */
	{
		uint32_t rng = 0x13579bdfu;

		for (int a = 2; a < 11; a++) {
			uint8_t jpl[31];

			for (int i = 0; i < 31; i++) {
				rng = rng * 1664525u + 1013904223u;
				jpl[i] = (uint8_t)(rng >> 24);
			}
			ts += 0.000161;
			make_video_pkt((uint8_t)(10 + a), jpl, 31, ts, now + 680, &pa);
			pa.channel = 22;
			esbv_video_stream_ingest(st, &pa);
		}
	}
	esbv_video_stream_flush(st);
	CHECK(cap.calls == 5 && cap.last_n == 23u + 15u * 31u);
	/* Slot 1 (2 kHz tone) preserved; slots 2..15 zero-filled (0 leaked JPEG pops!) */
	CHECK(cap.last_pcm[23] == 32256 && cap.last_pcm[25] == -32256);
	for (size_t k = 23u + 31u; k < cap.last_n; k++)
		CHECK(cap.last_pcm[k] == 0);

	esbv_video_stream_audio_sub_del(st);
	esbv_video_stream_free(st);
	g_passed++;
}

static void test_selective_arq_vs_real_loss_accounting(void)
{
	/* Verify esbv_video.c:1586 rejects selective ARQ jumps (delta > dt_pkts + 3) as phantom loss
	 * while still accurately counting genuine RF packet drops (delta ~= dt / 0.000161). */
	struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
							     esbv_video_default_params(), NULL, NULL);
	double ts = 5000.0;
	int64_t now = 5000000;
	uint8_t pl[31];

	memset(pl, 0x11, sizeof(pl));
	/* 1. Start frame + 10 contiguous packets (0% real loss) */
	uint8_t sof[31] = { 0x5a, 0x5a, 0x5a, 0x5a, 80, (uint8_t)~80, 0, 0xff, 0xf0, 0x5a };
	struct esbv_packet p;

	make_video_pkt(1, sof, 31, ts, now, &p);
	p.channel = 22;
	esbv_video_stream_ingest(st, &p);
	for (int s = 2; s <= 11; s++) {
		ts += 0.000161;
		make_video_pkt((uint8_t)s, pl, 31, ts, now, &p);
		p.channel = 22;
		esbv_video_stream_ingest(st, &p);
	}
	/* Selective ARQ jump: seq 11 -> seq 21 in 1 pkt-time (dt=161us, dt_pkts=1, delta=10 > 4)
	 * followed by seq 21 -> seq 31 in 1 pkt-time: must NOT add 18 phantom lost packets! */
	ts += 0.000161;
	make_video_pkt(21, pl, 31, ts, now, &p);
	p.channel = 22;
	esbv_video_stream_ingest(st, &p);
	ts += 0.000161;
	make_video_pkt(31, pl, 31, ts, now, &p);
	p.channel = 22;
	esbv_video_stream_ingest(st, &p);
	/* Keep going contiguously seq 32..40, then flush reorder buffer to inspect loss */
	for (int s = 32; s <= 40; s++) {
		ts += 0.000161;
		make_video_pkt((uint8_t)s, pl, 31, ts, now, &p);
		p.channel = 22;
		esbv_video_stream_ingest(st, &p);
	}
	esbv_video_stream_flush(st);
	struct esbv_video_stats vs;

	esbv_video_stream_stats(st, &vs);
	CHECK(vs.packet_loss_pct < 0.1);

	/* 2. Real 5-packet RF drop: seq 40 -> seq 46 after 6 * 161 us (dt_pkts=6, delta=6 <= 9)
	 *    must be counted as real loss (5 lost / 25 expected = 20%). */
	ts += 6.0 * 0.000161;
	make_video_pkt(46, pl, 31, ts, now + 2, &p);
	p.channel = 22;
	esbv_video_stream_ingest(st, &p);
	esbv_video_stream_flush(st);
	esbv_video_stream_stats(st, &vs);
	CHECK(vs.packet_loss_pct > 15.0 && vs.packet_loss_pct < 25.0);

	esbv_video_stream_free(st);
	g_passed++;
}

int main(void)
{
	test_pcap_headers_and_real_frames();
	test_classifier_separation_and_ghosts();
	test_jpeg_mcu_splice_black_and_transcode();
	test_dual_anchor_row_assignment();
	test_video_reorder_high_detail_tdm_wrap_and_lazy();
	test_json_escaping_and_formatting();
	test_weak_camera_classifier_floor();
	test_arq_harvesting_and_partial_row();
	test_multistream_hash_eviction_and_noise_expiry();
	test_mesh_skew_late_pkt_dup_sof_windowed_loss_and_q_osc();
	test_alaw_audio_decoder_and_burst_assembly();
	test_selective_arq_vs_real_loss_accounting();
	printf("esb_video_check: %d/%d test groups passed\n", g_passed, g_passed);
	return 0;
}
