// SPDX-License-Identifier: MIT
/*
 * Baseline 4:2:0 JPEG Annex K header builder, fast 8-bit LUT Huffman MCU counter,
 * lossless bit-level MCU splicer, pure-black row generator, and DCT-domain DQT transcoder.
 * Zero external library dependencies (no libjpeg).
 */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "esbv.h"

/* Standard Annex K quantization tables (natural 8x8 order) */
static const int std_quant_lum[64] = {
	16, 11, 10, 16, 24, 40, 51, 61,
	12, 12, 14, 19, 26, 58, 60, 55,
	14, 13, 16, 24, 40, 57, 69, 56,
	14, 17, 22, 29, 51, 87, 80, 62,
	18, 22, 37, 56, 68, 109, 103, 77,
	24, 35, 55, 64, 81, 104, 113, 92,
	49, 64, 78, 87, 103, 121, 120, 101,
	72, 92, 95, 98, 112, 100, 103, 99,
};

static const int std_quant_chr[64] = {
	17, 18, 24, 47, 99, 99, 99, 99,
	18, 21, 26, 66, 99, 99, 99, 99,
	24, 26, 56, 99, 99, 99, 99, 99,
	47, 66, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
};

static const int zigzag[64] = {
	0, 1, 8, 16, 9, 2, 3, 10,
	17, 24, 32, 25, 18, 11, 4, 5,
	12, 19, 26, 33, 40, 48, 41, 34,
	27, 20, 13, 6, 7, 14, 21, 28,
	35, 42, 49, 56, 57, 50, 43, 36,
	29, 22, 15, 23, 30, 37, 44, 51,
	58, 59, 52, 45, 38, 31, 39, 46,
	53, 60, 61, 54, 47, 55, 62, 63,
};

static const uint8_t dc_lum_counts[16] = { 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0 };
static const uint8_t dc_lum_syms[12] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };

static const uint8_t dc_chr_counts[16] = { 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0 };
static const uint8_t dc_chr_syms[12] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };

static const uint8_t ac_lum_counts[16] = { 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d };
static const uint8_t ac_lum_syms[162] = {
	0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
	0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
	0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
	0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
	0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
	0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
	0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
	0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
	0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
	0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
	0xf9, 0xfa,
};

static const uint8_t ac_chr_counts[16] = { 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77 };
static const uint8_t ac_chr_syms[162] = {
	0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
	0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
	0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
	0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
	0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
	0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
	0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
	0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
	0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
	0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
	0xf9, 0xfa,
};

struct huff_table {
	uint8_t lut_sym[256];
	uint8_t lut_len[256];
	int32_t max_code[17];
	int32_t val_ptr[17];
	const uint8_t *syms;
	int sym_count;
	uint16_t enc_code[256];
	uint8_t enc_len[256];
};

static struct huff_table huff_dc_lum;
static struct huff_table huff_dc_chr;
static struct huff_table huff_ac_lum;
static struct huff_table huff_ac_chr;
static int16_t alaw_lut[256];
static pthread_once_t huff_once = PTHREAD_ONCE_INIT;

static void build_huff_table(struct huff_table *t, const uint8_t counts[16],
			     const uint8_t *syms, int sym_count)
{
	memset(t, 0, sizeof(*t));
	t->syms = syms;
	t->sym_count = sym_count;
	int32_t code = 0;
	int32_t idx = 0;

	for (int bits = 1; bits <= 16; bits++) {
		int32_t c = counts[bits - 1];

		if (c == 0) {
			t->max_code[bits] = -1;
		} else {
			t->val_ptr[bits] = idx - code;
			for (int32_t k = 0; k < c; k++) {
				uint8_t sym = syms[idx + k];
				int32_t cur_code = code + k;

				if (t->enc_len[sym] == 0) {
					t->enc_code[sym] = (uint16_t)cur_code;
					t->enc_len[sym] = (uint8_t)bits;
				}
				if (bits <= 8) {
					unsigned shift = (unsigned)(8 - bits);
					int base = (int)cur_code << shift;
					int fill = 1 << shift;

					for (int f = 0; f < fill; f++) {
						t->lut_sym[base + f] = sym;
						t->lut_len[base + f] = (uint8_t)bits;
					}
				}
			}
			code += c;
			t->max_code[bits] = code - 1;
			idx += c;
		}
		code <<= 1;
	}
}

static void init_huff_tables(void)
{
	build_huff_table(&huff_dc_lum, dc_lum_counts, dc_lum_syms, (int)sizeof(dc_lum_syms));
	build_huff_table(&huff_dc_chr, dc_chr_counts, dc_chr_syms, (int)sizeof(dc_chr_syms));
	build_huff_table(&huff_ac_lum, ac_lum_counts, ac_lum_syms, (int)sizeof(ac_lum_syms));
	build_huff_table(&huff_ac_chr, ac_chr_counts, ac_chr_syms, (int)sizeof(ac_chr_syms));
	for (int i = 0; i < 256; i++) {
		uint8_t v = (uint8_t)(i ^ 0x55u);
		int sign = v & 0x80;
		int exp = (v >> 4) & 0x07;
		int mant = v & 0x0f;
		int sample = (exp == 0) ? ((mant << 4) + 8)
					: (((mant << 4) + 0x108) << (exp - 1));

		alaw_lut[i] = (int16_t)(sign ? sample : -sample);
	}
}

static void ensure_huff(void)
{
	pthread_once(&huff_once, init_huff_tables);
}

int16_t esbv_alaw_to_pcm16(uint8_t a)
{
	ensure_huff();
	return alaw_lut[a];
}

static void scale_quant(const int base[64], int quality, uint8_t out[64])
{
	if (quality < 1)
		quality = 1;
	if (quality > 100)
		quality = 100;
	int scale = (quality < 50) ? (5000 / quality) : (200 - 2 * quality);

	for (int i = 0; i < 64; i++) {
		int v = (base[zigzag[i]] * scale + 50) / 100;

		if (v < 1)
			v = 1;
		if (v > 255)
			v = 255;
		out[i] = (uint8_t)v;
	}
}

int esbv_quality_for_camera_level(uint8_t level, int fallback)
{
	switch (level) {
	case 1:  return 10;
	case 2:  return 12;
	case 3:  return 14;
	case 4:  return 16;
	case 5:  return 18;
	case 6:  return 20;
	case 7:  return 22;
	case 8:  return 25;
	case 9:  return 29;
	case 10: return 38;
	case 11: return 50;
	case 12: return 66;
	case 13: return 75;
	case 14: return 82;
	case 15: return 90;
	default: return fallback;
	}
}

static size_t put_bytes(uint8_t *out, size_t pos, size_t cap, const uint8_t *src, size_t n)
{
	if (pos + n <= cap)
		memcpy(out + pos, src, n);
	return pos + n;
}

static size_t write_dht(uint8_t *out, size_t pos, size_t cap, uint8_t tc, uint8_t th,
			const uint8_t counts[16], const uint8_t *syms, size_t nsyms)
{
	uint16_t seg_len = (uint16_t)(2 + 1 + 16 + nsyms);
	uint8_t hdr[5] = {
		0xFF, 0xC4, (uint8_t)(seg_len >> 8), (uint8_t)(seg_len & 0xff),
		(uint8_t)((tc << 4) | th),
	};

	pos = put_bytes(out, pos, cap, hdr, sizeof(hdr));
	pos = put_bytes(out, pos, cap, counts, 16);
	pos = put_bytes(out, pos, cap, syms, nsyms);
	return pos;
}

size_t esbv_build_jpeg_header(int w, int h, int dri, int quality, uint8_t *out, size_t cap)
{
	size_t pos = 0;
	uint8_t soi[2] = { 0xFF, 0xD8 };

	pos = put_bytes(out, pos, cap, soi, 2);

	uint8_t q0[64], q1[64];

	scale_quant(std_quant_lum, quality, q0);
	uint8_t dqt0[5] = { 0xFF, 0xDB, 0x00, 67, 0x00 };

	pos = put_bytes(out, pos, cap, dqt0, 5);
	pos = put_bytes(out, pos, cap, q0, 64);

	scale_quant(std_quant_chr, quality, q1);
	uint8_t dqt1[5] = { 0xFF, 0xDB, 0x00, 67, 0x01 };

	pos = put_bytes(out, pos, cap, dqt1, 5);
	pos = put_bytes(out, pos, cap, q1, 64);

	uint8_t sof0[19] = {
		0xFF, 0xC0, 0x00, 17, 8,
		(uint8_t)((h >> 8) & 0xff), (uint8_t)(h & 0xff),
		(uint8_t)((w >> 8) & 0xff), (uint8_t)(w & 0xff),
		3,
		1, 0x22, 0,
		2, 0x11, 1,
		3, 0x11, 1,
	};

	pos = put_bytes(out, pos, cap, sof0, sizeof(sof0));

	pos = write_dht(out, pos, cap, 0, 0, dc_lum_counts, dc_lum_syms, sizeof(dc_lum_syms));
	pos = write_dht(out, pos, cap, 0, 1, dc_chr_counts, dc_chr_syms, sizeof(dc_chr_syms));
	pos = write_dht(out, pos, cap, 1, 0, ac_lum_counts, ac_lum_syms, sizeof(ac_lum_syms));
	pos = write_dht(out, pos, cap, 1, 1, ac_chr_counts, ac_chr_syms, sizeof(ac_chr_syms));

	if (dri > 0) {
		uint8_t dri_seg[6] = {
			0xFF, 0xDD, 0x00, 0x04,
			(uint8_t)((dri >> 8) & 0xff), (uint8_t)(dri & 0xff),
		};
		pos = put_bytes(out, pos, cap, dri_seg, sizeof(dri_seg));
	}

	uint8_t sos[14] = {
		0xFF, 0xDA, 0x00, 12, 3,
		1, 0x00,
		2, 0x11,
		3, 0x11,
		0x00, 0x3F, 0x00,
	};

	pos = put_bytes(out, pos, cap, sos, sizeof(sos));
	return pos <= cap ? pos : 0;
}

/* ---- Bit reader / writer ---- */

struct bit_reader {
	const uint8_t *data;
	size_t len;
	size_t byte_pos;
	uint64_t bit_buf;
	int n_bits;
	int bits_consumed;
	int eof;
};

static void br_refill(struct bit_reader *br)
{
	while (br->n_bits <= 56 && !br->eof) {
		if (br->byte_pos >= br->len) {
			br->eof = 1;
			return;
		}
		uint8_t b = br->data[br->byte_pos++];

		if (b == 0xff) {
			if (br->byte_pos < br->len && br->data[br->byte_pos] == 0x00) {
				br->byte_pos++;
			} else {
				br->byte_pos--;
				br->eof = 1;
				return;
			}
		}
		br->bit_buf = (br->bit_buf << 8) | (uint64_t)b;
		br->n_bits += 8;
	}
}

static int br_skip_bits(struct bit_reader *br, int n)
{
	if (n == 0)
		return 1;
	if (br->n_bits < n) {
		br_refill(br);
		if (br->n_bits < n)
			return 0;
	}
	br->n_bits -= n;
	br->bits_consumed += n;
	return 1;
}

static int br_read_bits(struct bit_reader *br, int n, int *out_val)
{
	if (n == 0) {
		*out_val = 0;
		return 1;
	}
	if (br->n_bits < n) {
		br_refill(br);
		if (br->n_bits < n)
			return 0;
	}
	br->n_bits -= n;
	br->bits_consumed += n;
	uint64_t mask = (1ull << (unsigned)n) - 1ull;

	*out_val = (int)((br->bit_buf >> (unsigned)br->n_bits) & mask);
	return 1;
}

static int br_decode_huff(struct bit_reader *br, const struct huff_table *t, int *out_sym)
{
	if (br->n_bits < 16 && !br->eof)
		br_refill(br);
	if (br->n_bits >= 8) {
		uint8_t idx = (uint8_t)(br->bit_buf >> (unsigned)(br->n_bits - 8));
		int l = (int)t->lut_len[idx];

		if (l != 0) {
			br->n_bits -= l;
			br->bits_consumed += l;
			*out_sym = (int)t->lut_sym[idx];
			return 1;
		}
	}
	int32_t code = 0;

	for (int bits = 1; bits <= 16; bits++) {
		if (br->n_bits == 0) {
			if (br->eof) {
				*out_sym = -1;
				return 0;
			}
			br_refill(br);
			if (br->n_bits == 0) {
				*out_sym = -1;
				return 0;
			}
		}
		br->n_bits--;
		br->bits_consumed++;
		int32_t bit = (int32_t)((br->bit_buf >> (unsigned)br->n_bits) & 1ull);

		code = (code << 1) | bit;
		if (t->max_code[bits] >= 0 && code <= t->max_code[bits]) {
			int idx = (int)(t->val_ptr[bits] + code);

			if (idx >= 0 && idx < t->sym_count) {
				*out_sym = (int)t->syms[idx];
				return 1;
			}
			*out_sym = -2;
			return 0;
		}
	}
	*out_sym = -2;
	return 0;
}

static int br_remaining_bits(const struct bit_reader *br)
{
	int rem = br->n_bits;

	for (size_t i = br->byte_pos; i < br->len; i++) {
		if (br->data[i] == 0xff) {
			if (i + 1 < br->len && br->data[i + 1] == 0x00) {
				rem += 8;
				i++;
				continue;
			}
			break;
		}
		rem += 8;
	}
	return rem;
}

static int extend_sign(int v, int s)
{
	if (s == 0)
		return 0;
	if (v < (1 << (s - 1)))
		return v - (1 << s) + 1;
	return v;
}

struct bit_writer {
	uint8_t *out;
	size_t len;
	size_t cap;
	uint64_t bit_buf;
	int n_bits;
	int oom;
};

static int bw_init(struct bit_writer *bw, size_t init_cap)
{
	memset(bw, 0, sizeof(*bw));
	if (init_cap < 64)
		init_cap = 64;
	bw->out = malloc(init_cap);
	if (!bw->out) {
		bw->oom = 1;
		return -1;
	}
	bw->cap = init_cap;
	return 0;
}

static void bw_push_byte(struct bit_writer *bw, uint8_t b)
{
	if (bw->oom)
		return;
	if (bw->len + 2 > bw->cap) {
		size_t ncap = bw->cap * 2;
		uint8_t *p = realloc(bw->out, ncap);

		if (!p) {
			bw->oom = 1;
			return;
		}
		bw->out = p;
		bw->cap = ncap;
	}
	bw->out[bw->len++] = b;
	if (b == 0xff)
		bw->out[bw->len++] = 0x00;
}

static void bw_write_bits(struct bit_writer *bw, uint64_t v, int n)
{
	if (n <= 0 || bw->oom)
		return;
	uint64_t mask = (n >= 64) ? ~0ull : ((1ull << (unsigned)n) - 1ull);

	bw->bit_buf = (bw->bit_buf << (unsigned)n) | (v & mask);
	bw->n_bits += n;
	while (bw->n_bits >= 8) {
		bw->n_bits -= 8;
		uint8_t b = (uint8_t)((bw->bit_buf >> (unsigned)bw->n_bits) & 0xffu);

		bw_push_byte(bw, b);
	}
}

static void bw_flush(struct bit_writer *bw)
{
	if (bw->n_bits > 0) {
		int pad = 8 - bw->n_bits;

		bw_write_bits(bw, (1ull << (unsigned)pad) - 1ull, pad);
	}
}

static int value_category(int val)
{
	int av = val < 0 ? -val : val;
	int cat = 0;

	while (av > 0) {
		cat++;
		av >>= 1;
	}
	return cat;
}

static int bw_write_dc(struct bit_writer *bw, const struct huff_table *t, int diff)
{
	if (diff < -2047 || diff > 2047)
		return 0;
	int cat = value_category(diff);

	if (cat > 11 || t->enc_len[cat] == 0)
		return 0;
	bw_write_bits(bw, t->enc_code[cat], t->enc_len[cat]);
	if (cat > 0) {
		int val = diff < 0 ? (diff + (1 << cat) - 1) : diff;

		bw_write_bits(bw, (uint64_t)val, cat);
	}
	return !bw->oom;
}

static int bw_write_ac_sym(struct bit_writer *bw, const struct huff_table *t, uint8_t sym, int val)
{
	if (t->enc_len[sym] == 0)
		return 0;
	bw_write_bits(bw, t->enc_code[sym], t->enc_len[sym]);
	int sz = sym & 0x0f;

	if (sz > 0) {
		int enc = val < 0 ? (val + (1 << sz) - 1) : val;

		bw_write_bits(bw, (uint64_t)enc, sz);
	}
	return !bw->oom;
}

/* ---- MCU Counter ---- */

void esbv_count_clean_mcus_420(const uint8_t *data, size_t len, int max_mcus,
			       int *out_mcus, int *out_rem_bits, int *out_invalid)
{
	ensure_huff();
	struct bit_reader br = { .data = data, .len = len };
	int dc_y = 0, dc_cb = 0, dc_cr = 0;
	int mcus = 0;

	while (max_mcus <= 0 || mcus < max_mcus) {
		struct bit_reader saved = br;

		for (int bi = 0; bi < 6; bi++) {
			const struct huff_table *dc_tbl = (bi < 4) ? &huff_dc_lum : &huff_dc_chr;
			const struct huff_table *ac_tbl = (bi < 4) ? &huff_ac_lum : &huff_ac_chr;
			int s = 0, raw_dc = 0;

			if (!br_decode_huff(&br, dc_tbl, &s)) {
				br = saved;
				*out_mcus = mcus;
				*out_rem_bits = br_remaining_bits(&br);
				*out_invalid = (s == -2);
				return;
			}
			if (s > 11) {
				br = saved;
				*out_mcus = mcus;
				*out_rem_bits = br_remaining_bits(&br);
				*out_invalid = 1;
				return;
			}
			if (!br_read_bits(&br, s, &raw_dc)) {
				br = saved;
				*out_mcus = mcus;
				*out_rem_bits = br_remaining_bits(&br);
				*out_invalid = 0;
				return;
			}
			int diff = extend_sign(raw_dc, s);

			if (bi < 4) {
				dc_y += diff;
				if (dc_y < -260 || dc_y > 260) {
					br = saved;
					*out_mcus = mcus;
					*out_rem_bits = br_remaining_bits(&br);
					*out_invalid = 1;
					return;
				}
			} else if (bi == 4) {
				dc_cb += diff;
				if (dc_cb < -200 || dc_cb > 200) {
					br = saved;
					*out_mcus = mcus;
					*out_rem_bits = br_remaining_bits(&br);
					*out_invalid = 1;
					return;
				}
			} else {
				dc_cr += diff;
				if (dc_cr < -200 || dc_cr > 200) {
					br = saved;
					*out_mcus = mcus;
					*out_rem_bits = br_remaining_bits(&br);
					*out_invalid = 1;
					return;
				}
			}

			int k = 1;

			while (k < 64) {
				int rs = 0;

				if (!br_decode_huff(&br, ac_tbl, &rs)) {
					br = saved;
					*out_mcus = mcus;
					*out_rem_bits = br_remaining_bits(&br);
					*out_invalid = (rs == -2);
					return;
				}
				if (rs == 0x00)
					break;
				int run = rs >> 4;
				int sz = rs & 0x0f;

				k += run;
				if (k >= 64) {
					br = saved;
					*out_mcus = mcus;
					*out_rem_bits = br_remaining_bits(&br);
					*out_invalid = 1;
					return;
				}
				if (sz > 0 && !br_skip_bits(&br, sz)) {
					br = saved;
					*out_mcus = mcus;
					*out_rem_bits = br_remaining_bits(&br);
					*out_invalid = 0;
					return;
				}
				k++;
			}
		}
		mcus++;
	}
	*out_mcus = mcus;
	*out_rem_bits = br_remaining_bits(&br);
	*out_invalid = 0;
}

/* ---- Lossless bit-level MCU splicer ---- */

struct bit_cursor {
	const uint8_t *data;
	size_t len;
	size_t byte_pos;
	int bit_pos;
	uint8_t cur_byte;
	int have_cur;
	int eof;
};

static void bc_init(struct bit_cursor *bc, const uint8_t *data, size_t len)
{
	bc->data = data;
	bc->len = len;
	bc->byte_pos = 0;
	bc->bit_pos = 0;
	bc->cur_byte = 0;
	bc->have_cur = 0;
	bc->eof = 0;
}

static int bc_next_byte(struct bit_cursor *bc)
{
	if (bc->eof || bc->byte_pos >= bc->len) {
		bc->eof = 1;
		bc->have_cur = 0;
		return 0;
	}
	uint8_t b = bc->data[bc->byte_pos++];

	if (b == 0xff) {
		if (bc->byte_pos < bc->len && bc->data[bc->byte_pos] == 0x00) {
			bc->byte_pos++;
		} else {
			bc->byte_pos--;
			bc->eof = 1;
			bc->have_cur = 0;
			return 0;
		}
	}
	bc->cur_byte = b;
	bc->have_cur = 1;
	return 1;
}

static int bc_copy_range(struct bit_cursor *bc, struct bit_writer *bw, int start_bit, int end_bit)
{
	if (start_bit >= end_bit)
		return start_bit == end_bit;
	while (bc->bit_pos < end_bit) {
		if (!bc->have_cur && !bc_next_byte(bc))
			return 0;
		int byte_start = bc->bit_pos & ~7;
		int byte_end = byte_start + 8;

		if (byte_end <= start_bit) {
			bc->bit_pos = byte_end;
			bc->have_cur = 0;
			continue;
		}
		int lo = start_bit > bc->bit_pos ? start_bit : bc->bit_pos;
		int hi = end_bit < byte_end ? end_bit : byte_end;
		int cnt = hi - lo;
		unsigned shift = (unsigned)(byte_end - hi);

		bw_write_bits(bw, (uint64_t)(bc->cur_byte >> shift), cnt);
		bc->bit_pos = hi;
		if (hi == byte_end)
			bc->have_cur = 0;
	}
	return !bw->oom;
}

static int skip_ac_block(struct bit_reader *br, const struct huff_table *ac_tbl)
{
	int k = 1;

	while (k < 64) {
		int rs = 0;

		if (!br_decode_huff(br, ac_tbl, &rs))
			return 0;
		if (rs == 0x00)
			return 1;
		int run = rs >> 4;
		int sz = rs & 0x0f;

		k += run;
		if (k >= 64)
			return 0;
		if (sz > 0 && !br_skip_bits(br, sz))
			return 0;
		k++;
	}
	return 1;
}

static int parse_mcus_track_dc(const uint8_t *data, size_t len, int count,
			       int *out_end_bit, int *out_y, int *out_cb, int *out_cr)
{
	struct bit_reader br = { .data = data, .len = len };
	int dc_y = 0, dc_cb = 0, dc_cr = 0;

	for (int m = 0; m < count; m++) {
		for (int y = 0; y < 4; y++) {
			int s = 0, raw = 0;

			if (!br_decode_huff(&br, &huff_dc_lum, &s) || s > 11 ||
			    !br_read_bits(&br, s, &raw) || !skip_ac_block(&br, &huff_ac_lum))
				return 0;
			dc_y += extend_sign(raw, s);
		}
		int s = 0, raw = 0;

		if (!br_decode_huff(&br, &huff_dc_chr, &s) || s > 11 ||
		    !br_read_bits(&br, s, &raw) || !skip_ac_block(&br, &huff_ac_chr))
			return 0;
		dc_cb += extend_sign(raw, s);

		if (!br_decode_huff(&br, &huff_dc_chr, &s) || s > 11 ||
		    !br_read_bits(&br, s, &raw) || !skip_ac_block(&br, &huff_ac_chr))
			return 0;
		dc_cr += extend_sign(raw, s);
	}
	*out_end_bit = br.bits_consumed;
	*out_y = dc_y;
	*out_cb = dc_cb;
	*out_cr = dc_cr;
	return 1;
}

int esbv_splice_mcus_420(const uint8_t *new_pref, size_t new_len,
			 const uint8_t *prev_row, size_t prev_len,
			 int split_mcu, int total_mcus,
			 uint8_t **out_buf, size_t *out_len)
{
	ensure_huff();
	if (split_mcu <= 0 || split_mcu >= total_mcus || !new_pref || !prev_row ||
	    new_len == 0 || prev_len == 0)
		return 0;

	int new_end_bit = 0, new_y = 0, new_cb = 0, new_cr = 0;

	if (!parse_mcus_track_dc(new_pref, new_len, split_mcu,
				 &new_end_bit, &new_y, &new_cb, &new_cr))
		return 0;

	struct bit_reader br = { .data = prev_row, .len = prev_len };
	int old_y = 0, old_cb = 0, old_cr = 0;

	for (int m = 0; m < split_mcu; m++) {
		for (int y = 0; y < 4; y++) {
			int s = 0, raw = 0;

			if (!br_decode_huff(&br, &huff_dc_lum, &s) || s > 11 ||
			    !br_read_bits(&br, s, &raw) || !skip_ac_block(&br, &huff_ac_lum))
				return 0;
			old_y += extend_sign(raw, s);
		}
		int s = 0, raw = 0;

		if (!br_decode_huff(&br, &huff_dc_chr, &s) || s > 11 ||
		    !br_read_bits(&br, s, &raw) || !skip_ac_block(&br, &huff_ac_chr))
			return 0;
		old_cb += extend_sign(raw, s);

		if (!br_decode_huff(&br, &huff_dc_chr, &s) || s > 11 ||
		    !br_read_bits(&br, s, &raw) || !skip_ac_block(&br, &huff_ac_chr))
			return 0;
		old_cr += extend_sign(raw, s);
	}

	int s_y0 = 0, raw_y0 = 0;

	if (!br_decode_huff(&br, &huff_dc_lum, &s_y0) || s_y0 > 11 ||
	    !br_read_bits(&br, s_y0, &raw_y0))
		return 0;
	int diff_y0 = extend_sign(raw_y0, s_y0);
	int y0_ac_start = br.bits_consumed;

	if (!skip_ac_block(&br, &huff_ac_lum))
		return 0;
	for (int y = 1; y < 4; y++) {
		int sy = 0;

		if (!br_decode_huff(&br, &huff_dc_lum, &sy) || sy > 11 ||
		    !br_skip_bits(&br, sy) || !skip_ac_block(&br, &huff_ac_lum))
			return 0;
	}
	int y123_end = br.bits_consumed;

	int s_cb = 0, raw_cb = 0;

	if (!br_decode_huff(&br, &huff_dc_chr, &s_cb) || s_cb > 11 ||
	    !br_read_bits(&br, s_cb, &raw_cb))
		return 0;
	int diff_cb = extend_sign(raw_cb, s_cb);
	int cb_ac_start = br.bits_consumed;

	if (!skip_ac_block(&br, &huff_ac_chr))
		return 0;
	int cb_ac_end = br.bits_consumed;

	int s_cr = 0, raw_cr = 0;

	if (!br_decode_huff(&br, &huff_dc_chr, &s_cr) || s_cr > 11 ||
	    !br_read_bits(&br, s_cr, &raw_cr))
		return 0;
	int diff_cr = extend_sign(raw_cr, s_cr);
	int cr_ac_start = br.bits_consumed;

	if (!skip_ac_block(&br, &huff_ac_chr))
		return 0;

	for (int m = split_mcu + 1; m < total_mcus; m++) {
		for (int y = 0; y < 4; y++) {
			int sy = 0;

			if (!br_decode_huff(&br, &huff_dc_lum, &sy) || sy > 11 ||
			    !br_skip_bits(&br, sy) || !skip_ac_block(&br, &huff_ac_lum))
				return 0;
		}
		for (int c = 0; c < 2; c++) {
			int sc = 0;

			if (!br_decode_huff(&br, &huff_dc_chr, &sc) || sc > 11 ||
			    !br_skip_bits(&br, sc) || !skip_ac_block(&br, &huff_ac_chr))
				return 0;
		}
	}
	int tail_end_bit = br.bits_consumed;

	int dy = old_y - new_y;
	int dcb = old_cb - new_cb;
	int dcr = old_cr - new_cr;

	if (dy < -260 || dy > 260 || dcb < -160 || dcb > 160 || dcr < -160 || dcr > 160)
		return 0;

	struct bit_writer bw;
	struct bit_cursor bc_new, bc_prev;

	if (bw_init(&bw, prev_len + 32) != 0)
		return 0;
	bc_init(&bc_new, new_pref, new_len);
	bc_init(&bc_prev, prev_row, prev_len);
	if (!bc_copy_range(&bc_new, &bw, 0, new_end_bit) ||
	    !bw_write_dc(&bw, &huff_dc_lum, diff_y0 + dy) ||
	    !bc_copy_range(&bc_prev, &bw, y0_ac_start, y123_end) ||
	    !bw_write_dc(&bw, &huff_dc_chr, diff_cb + dcb) ||
	    !bc_copy_range(&bc_prev, &bw, cb_ac_start, cb_ac_end) ||
	    !bw_write_dc(&bw, &huff_dc_chr, diff_cr + dcr) ||
	    !bc_copy_range(&bc_prev, &bw, cr_ac_start, tail_end_bit)) {
		free(bw.out);
		return 0;
	}
	bw_flush(&bw);
	if (bw.oom) {
		free(bw.out);
		return 0;
	}
	*out_buf = bw.out;
	*out_len = bw.len;
	return 1;
}

/* ---- Pure-black row slice builder (exact Annex K 4:2:0 DCT without IDCT/FDCT) ---- */

static int black_dc_y_for_quality(int quality)
{
	uint8_t q0[64];

	scale_quant(std_quant_lum, quality, q0);
	int ql = q0[0] ? (int)q0[0] : 1;
	int dc = (-1024 - ql / 2) / ql;

	if (dc < -255)
		dc = -255;
	if (dc > 0)
		dc = 0;
	return dc;
}

int esbv_build_black_row_slice(int width, int quality, uint8_t **out_buf, size_t *out_len)
{
	ensure_huff();
	int mcus = width / 16;

	if (mcus <= 0)
		mcus = 1;
	int dc_y = black_dc_y_for_quality(quality);

	struct bit_writer bw;

	if (bw_init(&bw, (size_t)mcus * 6 + 16) != 0)
		return 0;
	for (int m = 0; m < mcus; m++) {
		for (int y = 0; y < 4; y++) {
			int diff = (m == 0 && y == 0) ? dc_y : 0;

			if (!bw_write_dc(&bw, &huff_dc_lum, diff) ||
			    !bw_write_ac_sym(&bw, &huff_ac_lum, 0x00, 0)) {
				free(bw.out);
				return 0;
			}
		}
		for (int c = 0; c < 2; c++) {
			if (!bw_write_dc(&bw, &huff_dc_chr, 0) ||
			    !bw_write_ac_sym(&bw, &huff_ac_chr, 0x00, 0)) {
				free(bw.out);
				return 0;
			}
		}
	}
	bw_flush(&bw);
	if (bw.oom) {
		free(bw.out);
		return 0;
	}
	*out_buf = bw.out;
	*out_len = bw.len;
	return 1;
}

/* ---- DCT-domain DQT transcoder & width resizer ---- */

static int round_div_signed(int num, int den)
{
	if (den <= 0)
		return 0;
	if (num >= 0)
		return (num + den / 2) / den;
	return -((-num + den / 2) / den);
}

static int decode_block_64(struct bit_reader *br, const struct huff_table *dc_tbl,
			   const struct huff_table *ac_tbl, int *dc_pred, int coeff[64])
{
	memset(coeff, 0, 64 * sizeof(int));
	int s = 0, raw = 0;

	if (!br_decode_huff(br, dc_tbl, &s) || s > 11 || !br_read_bits(br, s, &raw))
		return 0;
	*dc_pred += extend_sign(raw, s);
	coeff[0] = *dc_pred;

	int k = 1;

	while (k < 64) {
		int rs = 0;

		if (!br_decode_huff(br, ac_tbl, &rs))
			return 0;
		if (rs == 0x00)
			break;
		int run = rs >> 4;
		int sz = rs & 0x0f;

		k += run;
		if (k >= 64)
			return 0;
		if (sz > 0) {
			int ac_raw = 0;

			if (!br_read_bits(br, sz, &ac_raw))
				return 0;
			coeff[k] = extend_sign(ac_raw, sz);
		}
		k++;
	}
	return 1;
}

static int encode_block_64(struct bit_writer *bw, const struct huff_table *dc_tbl,
			   const struct huff_table *ac_tbl, int *dc_pred, const int coeff[64])
{
	int diff = coeff[0] - *dc_pred;

	*dc_pred = coeff[0];
	if (!bw_write_dc(bw, dc_tbl, diff))
		return 0;

	int last_nz = 0;

	for (int k = 63; k >= 1; k--) {
		if (coeff[k] != 0) {
			last_nz = k;
			break;
		}
	}
	int run = 0;

	for (int k = 1; k <= last_nz; k++) {
		int v = coeff[k];

		if (v == 0) {
			run++;
		} else {
			while (run >= 16) {
				if (!bw_write_ac_sym(bw, ac_tbl, 0xf0, 0))
					return 0;
				run -= 16;
			}
			if (v > 1023)
				v = 1023;
			else if (v < -1023)
				v = -1023;
			int sz = value_category(v);
			uint8_t sym = (uint8_t)((run << 4) | (sz & 0x0f));

			if (!bw_write_ac_sym(bw, ac_tbl, sym, v))
				return 0;
			run = 0;
		}
	}
	if (last_nz < 63) {
		if (!bw_write_ac_sym(bw, ac_tbl, 0x00, 0))
			return 0;
	}
	return !bw->oom;
}

int esbv_transcode_slice_420(const uint8_t *src, size_t src_len,
			     int src_mcus, int src_q,
			     int dst_mcus, int dst_q,
			     uint8_t **out_buf, size_t *out_len)
{
	ensure_huff();
	if (!src || src_len == 0 || src_mcus <= 0 || dst_mcus <= 0)
		return 0;

	uint8_t qs_l[64], qs_c[64], qd_l[64], qd_c[64];

	scale_quant(std_quant_lum, src_q, qs_l);
	scale_quant(std_quant_chr, src_q, qs_c);
	scale_quant(std_quant_lum, dst_q, qd_l);
	scale_quant(std_quant_chr, dst_q, qd_c);
	int same_q = (memcmp(qs_l, qd_l, 64) == 0 && memcmp(qs_c, qd_c, 64) == 0);

	struct bit_reader br = { .data = src, .len = src_len };
	struct bit_writer bw;

	if (bw_init(&bw, src_len + 64) != 0)
		return 0;

	int s_y = 0, s_cb = 0, s_cr = 0;
	int d_y = 0, d_cb = 0, d_cr = 0;
	int copy_mcus = src_mcus < dst_mcus ? src_mcus : dst_mcus;
	int decoded = 0;

	for (int m = 0; m < copy_mcus; m++) {
		int ok_mcu = 1;
		int tmp_y = s_y, tmp_cb = s_cb, tmp_cr = s_cr;
		int mcu_coeff[6][64];

		for (int bi = 0; bi < 6; bi++) {
			const struct huff_table *dc_tbl = (bi < 4) ? &huff_dc_lum : &huff_dc_chr;
			const struct huff_table *ac_tbl = (bi < 4) ? &huff_ac_lum : &huff_ac_chr;
			const uint8_t *qs = (bi < 4) ? qs_l : qs_c;
			const uint8_t *qd = (bi < 4) ? qd_l : qd_c;
			int *sp = (bi < 4) ? &tmp_y : (bi == 4 ? &tmp_cb : &tmp_cr);

			if (!decode_block_64(&br, dc_tbl, ac_tbl, sp, mcu_coeff[bi])) {
				ok_mcu = 0;
				break;
			}
			if (!same_q) {
				for (int k = 0; k < 64; k++) {
					if (mcu_coeff[bi][k] != 0) {
						int nc = round_div_signed(mcu_coeff[bi][k] * (int)qs[k],
									  (int)qd[k]);
						if (nc > 1023)
							nc = 1023;
						else if (nc < -1023)
							nc = -1023;
						mcu_coeff[bi][k] = nc;
					}
				}
			}
		}
		if (!ok_mcu)
			break;
		s_y = tmp_y;
		s_cb = tmp_cb;
		s_cr = tmp_cr;
		for (int bi = 0; bi < 6; bi++) {
			const struct huff_table *dc_tbl = (bi < 4) ? &huff_dc_lum : &huff_dc_chr;
			const struct huff_table *ac_tbl = (bi < 4) ? &huff_ac_lum : &huff_ac_chr;
			int *dp = (bi < 4) ? &d_y : (bi == 4 ? &d_cb : &d_cr);

			if (!encode_block_64(&bw, dc_tbl, ac_tbl, dp, mcu_coeff[bi])) {
				free(bw.out);
				return 0;
			}
		}
		decoded++;
	}

	if (decoded == 0) {
		free(bw.out);
		return 0;
	}

	/* Pad remaining MCUs (if dst_mcus > decoded) with pure black */
	int blk_y = black_dc_y_for_quality(dst_q);

	for (int m = decoded; m < dst_mcus; m++) {
		int blk[64];

		memset(blk, 0, sizeof(blk));
		for (int y = 0; y < 4; y++) {
			blk[0] = blk_y;
			if (!encode_block_64(&bw, &huff_dc_lum, &huff_ac_lum, &d_y, blk)) {
				free(bw.out);
				return 0;
			}
		}
		blk[0] = 0;
		if (!encode_block_64(&bw, &huff_dc_chr, &huff_ac_chr, &d_cb, blk) ||
		    !encode_block_64(&bw, &huff_dc_chr, &huff_ac_chr, &d_cr, blk)) {
			free(bw.out);
			return 0;
		}
	}

	bw_flush(&bw);
	if (bw.oom) {
		free(bw.out);
		return 0;
	}
	*out_buf = bw.out;
	*out_len = bw.len;
	return 1;
}

int esbv_extract_jpeg_scan_data(const uint8_t *jpg, size_t len,
				const uint8_t **out_scan, size_t *out_scan_len)
{
	if (!jpg || len < 4 || jpg[0] != 0xFF || jpg[1] != 0xD8)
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

		if (marker == 0xD9)
			return 0;
		if (i + 2 > len)
			return 0;
		size_t seg_len = ((size_t)jpg[i] << 8) | (size_t)jpg[i + 1];

		if (seg_len < 2 || i + seg_len > len)
			return 0;
		i += seg_len;
		if (marker == 0xDA) {
			size_t end = len;

			if (end >= 2 && jpg[end - 2] == 0xFF && jpg[end - 1] == 0xD9)
				end -= 2;
			if (i >= end)
				return 0;
			*out_scan = jpg + i;
			*out_scan_len = end - i;
			return 1;
		}
	}
	return 0;
}

int esbv_validate_jpeg_scan(const uint8_t *scan, size_t len)
{
	if (!scan || len == 0)
		return 0;
	for (size_t i = 0; i < len; i++) {
		if (scan[i] == 0xFF) {
			if (i + 1 >= len)
				return 0;
			uint8_t nxt = scan[i + 1];

			if (nxt == 0x00 || (nxt >= 0xD0 && nxt <= 0xD7)) {
				i++;
				continue;
			}
			return 0;
		}
	}
	return 1;
}
