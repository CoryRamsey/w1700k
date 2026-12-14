// SPDX-License-Identifier: MIT
/*
 * PCAP stream header parser, 18-byte DLT_USER0 ESB pseudo-header parser,
 * payload dissector, and dynamic JSON string buffer helpers.
 */
#define _GNU_SOURCE
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esbv.h"

static const char hex_digits[] = "0123456789abcdef";

/* ---- Dynamic buffer & JSON helpers ---- */

void esbv_sbuf_init(struct esbv_sbuf *b, size_t initial_cap)
{
	memset(b, 0, sizeof(*b));
	if (initial_cap > 0) {
		b->data = malloc(initial_cap);
		if (b->data) {
			b->cap = initial_cap;
			b->data[0] = '\0';
		} else {
			b->oom = 1;
		}
	}
}

void esbv_sbuf_free(struct esbv_sbuf *b)
{
	free(b->data);
	memset(b, 0, sizeof(*b));
}

void esbv_sbuf_reset(struct esbv_sbuf *b)
{
	b->len = 0;
	b->oom = 0;
	if (b->data && b->cap > 0)
		b->data[0] = '\0';
}

int esbv_sbuf_reserve(struct esbv_sbuf *b, size_t extra)
{
	if (b->oom)
		return -1;
	if (extra > SIZE_MAX - b->len - 1) {
		b->oom = 1;
		return -1;
	}
	size_t need = b->len + extra + 1;

	if (need <= b->cap)
		return 0;
	size_t ncap = b->cap ? b->cap : 256;

	while (ncap < need) {
		if (ncap > SIZE_MAX / 2) {
			ncap = need;
			break;
		}
		ncap *= 2;
	}
	char *p = realloc(b->data, ncap);

	if (!p) {
		b->oom = 1;
		return -1;
	}
	b->data = p;
	b->cap = ncap;
	return 0;
}

void esbv_sbuf_append(struct esbv_sbuf *b, const void *src, size_t n)
{
	if (!n || b->oom)
		return;
	if (esbv_sbuf_reserve(b, n) != 0)
		return;
	memcpy(b->data + b->len, src, n);
	b->len += n;
	b->data[b->len] = '\0';
}

void esbv_sbuf_puts(struct esbv_sbuf *b, const char *s)
{
	if (!s)
		return;
	esbv_sbuf_append(b, s, strlen(s));
}

void esbv_sbuf_putc(struct esbv_sbuf *b, char c)
{
	esbv_sbuf_append(b, &c, 1);
}

void esbv_sbuf_printf(struct esbv_sbuf *b, const char *fmt, ...)
{
	if (b->oom)
		return;
	va_list ap, ap2;

	va_start(ap, fmt);
	va_copy(ap2, ap);
	int n = vsnprintf(NULL, 0, fmt, ap);

	va_end(ap);
	if (n < 0) {
		va_end(ap2);
		return;
	}
	if (esbv_sbuf_reserve(b, (size_t)n) != 0) {
		va_end(ap2);
		return;
	}
	vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap2);
	va_end(ap2);
	b->len += (size_t)n;
}

void esbv_sbuf_json_str(struct esbv_sbuf *b, const char *s)
{
	esbv_sbuf_putc(b, '"');
	if (s) {
		for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
			unsigned char c = *p;

			if (c == '"') {
				esbv_sbuf_append(b, "\\\"", 2);
			} else if (c == '\\') {
				esbv_sbuf_append(b, "\\\\", 2);
			} else if (c == '\n') {
				esbv_sbuf_append(b, "\\n", 2);
			} else if (c == '\r') {
				esbv_sbuf_append(b, "\\r", 2);
			} else if (c == '\t') {
				esbv_sbuf_append(b, "\\t", 2);
			} else if (c < 0x20) {
				char esc[7];

				snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
				esbv_sbuf_append(b, esc, 6);
			} else {
				esbv_sbuf_putc(b, (char)c);
			}
		}
	}
	esbv_sbuf_putc(b, '"');
}

void esbv_sbuf_json_hex(struct esbv_sbuf *b, const uint8_t *data, size_t len)
{
	esbv_sbuf_putc(b, '"');
	if (len > 0 && esbv_sbuf_reserve(b, len * 2) == 0) {
		char *dst = b->data + b->len;

		for (size_t i = 0; i < len; i++) {
			dst[i * 2] = hex_digits[data[i] >> 4];
			dst[i * 2 + 1] = hex_digits[data[i] & 0x0fu];
		}
		b->len += len * 2;
		b->data[b->len] = '\0';
	}
	esbv_sbuf_putc(b, '"');
}

void esbv_format_iso8601_ms(int64_t ms, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	if (ms <= 0) {
		snprintf(out, cap, "1970-01-01T00:00:00Z");
		return;
	}
	time_t sec = (time_t)(ms / 1000);
	int rem = (int)(ms % 1000);

	if (rem < 0) {
		rem += 1000;
		sec--;
	}
	struct tm tm_utc;

	if (!gmtime_r(&sec, &tm_utc)) {
		snprintf(out, cap, "1970-01-01T00:00:00Z");
		return;
	}
	snprintf(out, cap, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
		 tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
		 tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, rem);
}

int64_t esbv_now_utc_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (int64_t)ts.tv_sec * 1000ll + (int64_t)(ts.tv_nsec / 1000000ll);
}

uint64_t esbv_mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000ull);
}

/* ---- Endian readers ---- */

static uint16_t rd_u16_le(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint16_t rd_u16_be(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rd_u32_le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t rd_u32_be(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ---- PCAP header parsing ---- */

int esbv_pcap_parse_global_hdr(const uint8_t hdr[24], struct esbv_pcap_global_hdr *out)
{
	uint32_t raw_magic = rd_u32_le(hdr);
	int be = 0, nano = 0;

	switch (raw_magic) {
	case ESBV_PCAP_MAGIC_MICRO_LE:
		be = 0;
		nano = 0;
		break;
	case ESBV_PCAP_MAGIC_MICRO_BE:
		be = 1;
		nano = 0;
		break;
	case ESBV_PCAP_MAGIC_NANO_LE:
		be = 0;
		nano = 1;
		break;
	case ESBV_PCAP_MAGIC_NANO_BE:
		be = 1;
		nano = 1;
		break;
	default:
		return -1;
	}

	out->magic = raw_magic;
	out->big_endian = be;
	out->nanosec = nano;
	if (be) {
		out->version_major = rd_u16_be(hdr + 4);
		out->version_minor = rd_u16_be(hdr + 6);
		out->thiszone = (int32_t)rd_u32_be(hdr + 8);
		out->sigfigs = rd_u32_be(hdr + 12);
		out->snaplen = rd_u32_be(hdr + 16);
		out->linktype = rd_u32_be(hdr + 20);
	} else {
		out->version_major = rd_u16_le(hdr + 4);
		out->version_minor = rd_u16_le(hdr + 6);
		out->thiszone = (int32_t)rd_u32_le(hdr + 8);
		out->sigfigs = rd_u32_le(hdr + 12);
		out->snaplen = rd_u32_le(hdr + 16);
		out->linktype = rd_u32_le(hdr + 20);
	}
	return 0;
}

void esbv_pcap_parse_rec_hdr(const struct esbv_pcap_global_hdr *gh, const uint8_t hdr[16],
			     uint32_t *ts_sec, uint32_t *ts_sub, uint32_t *incl_len)
{
	if (gh->big_endian) {
		*ts_sec = rd_u32_be(hdr);
		*ts_sub = rd_u32_be(hdr + 4);
		*incl_len = rd_u32_be(hdr + 8);
	} else {
		*ts_sec = rd_u32_le(hdr);
		*ts_sub = rd_u32_le(hdr + 4);
		*incl_len = rd_u32_le(hdr + 8);
	}
}

/* ---- ESB frame & payload decoding ---- */

const char *esbv_mode_name(uint8_t flags)
{
	if (flags & ESBV_FLAG_VIDEO257)
		return "ESB Video 257b";
	if ((flags & ESBV_FLAG_ESB) == 0)
		return "ShockBurst";
	if (flags & ESBV_FLAG_NO_ACK)
		return "ESB NO_ACK";
	return "ESB ACK";
}

void esbv_format_addr(const uint8_t *addr, size_t n, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	if (!addr || n == 0) {
		out[0] = '\0';
		return;
	}
	size_t pos = 0;

	for (size_t i = 0; i < n; i++) {
		if (i > 0) {
			if (pos + 1 >= cap)
				break;
			out[pos++] = ':';
		}
		if (pos + 2 >= cap)
			break;
		out[pos++] = hex_digits[addr[i] >> 4];
		out[pos++] = hex_digits[addr[i] & 0x0fu];
	}
	out[pos] = '\0';
}

static int is_all_byte(const uint8_t *b, size_t n, uint8_t v)
{
	if (n == 0)
		return 0;
	for (size_t i = 0; i < n; i++) {
		if (b[i] != v)
			return 0;
	}
	return 1;
}

static inline void set_lit(char *dst, size_t cap, const char *lit, size_t len)
{
	if (len >= cap)
		len = cap - 1;
	memcpy(dst, lit, len);
	dst[len] = '\0';
}

static inline char *put_str(char *p, const char *s, size_t n)
{
	memcpy(p, s, n);
	return p + n;
}

static inline char *put_hex2(char *p, uint8_t v)
{
	p[0] = hex_digits[v >> 4];
	p[1] = hex_digits[v & 0x0fu];
	return p + 2;
}

void esbv_decode_payload(struct esbv_packet *p)
{
	struct esbv_decoded_frame *d = &p->decoded;

	d->kind_id = ESBV_KIND_RAW;
	d->kind[0] = '\0';
	d->summary[0] = '\0';
	d->sub_idx = 0;
	d->dir_type[0] = '\0';
	d->has_seq = 0;
	d->seq = 0;
	d->has_ack = 0;
	d->ack = 0;

	const uint8_t *pl = p->payload;
	size_t plen = p->stored_payload_len;

	if (p->payload_len == 0 || plen == 0) {
		if (p->is_esb && !p->no_ack) {
			d->kind_id = ESBV_KIND_ACK;
			set_lit(d->kind, sizeof(d->kind), "ack", 3);
			set_lit(d->summary, sizeof(d->summary), "ESB Auto-ACK (empty payload)", 28);
		} else {
			d->kind_id = ESBV_KIND_EMPTY;
			set_lit(d->kind, sizeof(d->kind), "empty", 5);
			set_lit(d->summary, sizeof(d->summary), "Empty payload", 13);
		}
		return;
	}

	/* 32-byte video/audio streaming packet (257-bit aligned or legacy 1-bit shifted) */
	if (plen == 32 && ((p->flags & ESBV_FLAG_VIDEO257) || !p->is_esb)) {
		uint8_t seq = pl[0];
		const uint8_t *shifted = pl + 1;
		uint8_t tmp[32];

		if ((p->flags & ESBV_FLAG_VIDEO257) == 0 && (pl[0] & 0x80u) != 0) {
			uint8_t lb = (uint8_t)((p->crc >> 15) & 1u);

			for (int i = 0; i < 32; i++) {
				uint8_t nxt = (i < 31) ? (uint8_t)(pl[i + 1] >> 7) : lb;

				tmp[i] = (uint8_t)((pl[i] << 1) | nxt);
			}
			seq = tmp[0];
			shifted = tmp + 1;
		}
		d->has_seq = 1;
		d->seq = seq;

		if (shifted[0] == 0x5a && shifted[1] == 0x5a &&
		    shifted[2] == 0x5a && shifted[3] == 0x5a) {
			d->kind_id = ESBV_KIND_VIDEO_START;
			set_lit(d->kind, sizeof(d->kind), "video_start", 11);
			char *o = d->summary;

			o = put_str(o, "JPEG Frame Start (5A5A5A5A) | Q=0x", 34);
			o = put_hex2(o, shifted[4]);
			o = put_str(o, " | Seq 0x", 9);
			o = put_hex2(o, seq);
			*o = '\0';
			return;
		}
		if (shifted[0] == 0xa5 && shifted[1] == 0xa5 &&
		    shifted[2] == 0xa5 && shifted[3] == 0xa5) {
			d->kind_id = ESBV_KIND_AUDIO_BURST;
			set_lit(d->kind, sizeof(d->kind), "audio_burst", 11);
			char *o = d->summary;

			o = put_str(o, "ShockBurst Audio Start (A5A5A5A5) | Seq 0x", 42);
			o = put_hex2(o, seq);
			*o = '\0';
			return;
		}
		for (int i = 0; i < 30; i++) {
			if (shifted[i] == 0xff) {
				uint8_t b1 = shifted[i + 1];

				if (b1 == 0xd9) {
					d->kind_id = ESBV_KIND_VIDEO_EOI;
					set_lit(d->kind, sizeof(d->kind), "video_eoi", 9);
					char *o = d->summary;

					o = put_str(o, "JPEG End of Image (FFD9) | Seq 0x", 33);
					o = put_hex2(o, seq);
					*o = '\0';
					return;
				}
				if (b1 >= 0xd0 && b1 <= 0xd7) {
					d->kind_id = ESBV_KIND_VIDEO_RST;
					set_lit(d->kind, sizeof(d->kind), "video_rst", 9);
					char *o = d->summary;

					o = put_str(o, "JPEG Slice Marker (RST", 22);
					*o++ = (char)('0' + (b1 - 0xd0));
					o = put_str(o, ") | Seq 0x", 10);
					o = put_hex2(o, seq);
					*o = '\0';
					return;
				}
			}
		}
		d->kind_id = ESBV_KIND_VIDEO_BURST;
		set_lit(d->kind, sizeof(d->kind), "video_burst", 11);
		char *o = d->summary;

		o = put_str(o, "ShockBurst 32B JPEG Data | Seq 0x", 33);
		o = put_hex2(o, seq);
		*o = '\0';
		return;
	}

	/* FHSS 31-byte sub-framed stream (hi + lo == 0x0f: 0x0f, 0x1e, 0x2d, 0x3c...) */
	if (p->is_esb && p->no_ack && plen >= 24) {
		uint8_t b0 = pl[0];
		int hi = (int)(b0 >> 4);
		int lo = (int)(b0 & 0x0fu);

		if (hi + lo == 0x0f && hi <= 7) {
			if (hi == 0 && plen >= 10 && pl[1] == 0xa5 && pl[2] == 0xa5 &&
			    (uint8_t)(pl[3] ^ pl[5]) == 0xff &&
			    (uint8_t)(pl[4] ^ pl[6]) == 0xff) {
				char *dt = d->dir_type;

				dt = put_str(dt, "0x", 2);
				dt = put_hex2(dt, pl[3]);
				dt = put_hex2(dt, pl[4]);
				*dt = '\0';
				d->sub_idx = 0;
				d->has_seq = 1;
				d->seq = pl[8];
				d->has_ack = 1;
				d->ack = pl[9];
				d->kind_id = ESBV_KIND_FHSS_SYNC;
				set_lit(d->kind, sizeof(d->kind), "fhss_sync", 9);
				char *o = d->summary;

				o = put_str(o, "Subframe 0 (Sync A5A5) | Dir ", 29);
				o = put_str(o, d->dir_type, 6);
				o = put_str(o, " | Seq 0x", 9);
				o = put_hex2(o, d->seq);
				o = put_str(o, " Ack 0x", 7);
				o = put_hex2(o, d->ack);
				*o = '\0';
				return;
			}
			if (is_all_byte(pl + 1, plen - 1, 0x5a)) {
				d->sub_idx = hi;
				d->kind_id = ESBV_KIND_FHSS_PAD;
				set_lit(d->kind, sizeof(d->kind), "fhss_pad", 8);
				char *o = d->summary;

				o = put_str(o, "Subframe ", 9);
				*o++ = (char)('0' + hi);
				o = put_str(o, " | End-of-Frame Padding (0x5a)", 30);
				*o = '\0';
				return;
			}
			d->sub_idx = hi;
			d->kind_id = ESBV_KIND_FHSS_DATA;
			set_lit(d->kind, sizeof(d->kind), "fhss_data", 9);
			snprintf(d->summary, sizeof(d->summary),
				 "Subframe %d | Media/Control Payload (%zu B)", hi, plen - 1);
			return;
		}
	}

	/* Logitech Unifying / HID-style small Auto-ACK packets */
	if (p->is_esb && !p->no_ack && plen <= 16) {
		if (plen == 5 && pl[0] == 0x00 && pl[1] == 0x40) {
			d->kind_id = ESBV_KIND_HID_KEEPALIVE;
			set_lit(d->kind, sizeof(d->kind), "hid_keepalive", 13);
			set_lit(d->summary, sizeof(d->summary), "HID Keepalive (Logitech-style)", 30);
			return;
		}
		if (plen == 10 && pl[0] == 0x00 && pl[1] == 0xc2) {
			d->kind_id = ESBV_KIND_HID_MOUSE;
			set_lit(d->kind, sizeof(d->kind), "hid_mouse", 9);
			set_lit(d->summary, sizeof(d->summary), "HID Mouse Movement Report", 25);
			return;
		}
		if (plen == 10 && pl[0] == 0x00 && pl[1] == 0x4f) {
			d->kind_id = ESBV_KIND_HID_REPORT;
			set_lit(d->kind, sizeof(d->kind), "hid_report", 10);
			set_lit(d->summary, sizeof(d->summary), "HID Control/Button Report", 25);
			return;
		}
		d->kind_id = ESBV_KIND_HID_OTHER;
		set_lit(d->kind, sizeof(d->kind), "hid_other", 9);
		snprintf(d->summary, sizeof(d->summary), "ESB ACK Control (%zu B)", plen);
		return;
	}

	d->kind_id = ESBV_KIND_RAW;
	set_lit(d->kind, sizeof(d->kind), "raw", 3);
	snprintf(d->summary, sizeof(d->summary), "%s | %u B payload",
		 p->mode ? p->mode : "ESB", (unsigned)p->payload_len);
}

int esbv_parse_esb_frame(const uint8_t *raw, size_t raw_len, struct esbv_packet *out)
{
	if (!raw || !out || raw_len < ESBV_HDR_SIZE)
		return -1;
	out->id = 0;
	out->ts_sec = 0;
	out->ts_usec = 0;
	out->timestamp = 0.0;
	out->received_at_ms = 0;
	out->device_id[0] = '\0';

	uint8_t version = raw[0];
	uint8_t channel = raw[1];
	uint8_t addr_len = raw[2];

	if (addr_len > ESBV_ADDR_MAX)
		addr_len = ESBV_ADDR_MAX;
	uint8_t flags = raw[3];
	uint8_t pid = raw[4];
	int8_t rssi = (int8_t)raw[5];
	int8_t noise = (int8_t)raw[6];
	uint8_t rate_code = raw[7];
	uint16_t crc = rd_u16_le(raw + 8);
	uint16_t payload_len = rd_u16_le(raw + 10);

	size_t avail = raw_len - ESBV_HDR_SIZE;
	size_t plen = payload_len;

	if (plen > avail)
		plen = avail;
	size_t stored = plen > ESBV_MAX_PAYLOAD ? ESBV_MAX_PAYLOAD : plen;

	out->version = version;
	out->channel = channel;
	out->freq_mhz = 2400 + (int)channel;
	out->addr_len = addr_len;
	out->flags = flags;
	out->crc_ok = 1;
	out->is_esb = (flags & ESBV_FLAG_ESB) != 0;
	out->no_ack = (flags & ESBV_FLAG_NO_ACK) != 0;
	out->rate_2mbps = (rate_code == ESBV_RATE_2M);
	out->mode = esbv_mode_name(flags);
	out->pid = pid;
	out->rssi = rssi;
	out->noise = noise;
	out->snr = (int)rssi - (int)noise;
	out->crc_len = (flags & ESBV_FLAG_CRC16) ? 2 : 1;
	out->crc = crc;
	out->payload_len = (uint16_t)plen;
	out->stored_payload_len = (uint16_t)stored;

	memset(out->addr_bytes, 0, sizeof(out->addr_bytes));
	if (addr_len > 0)
		memcpy(out->addr_bytes, raw + 12, addr_len);
	esbv_format_addr(out->addr_bytes, addr_len, out->address, sizeof(out->address));
	if (stored > 0)
		memcpy(out->payload, raw + ESBV_HDR_SIZE, stored);
	esbv_decode_payload(out);
	return 0;
}

void esbv_packet_to_json(struct esbv_sbuf *b, const struct esbv_packet *p)
{
	char ts_iso[32];

	esbv_format_iso8601_ms(p->received_at_ms, ts_iso, sizeof(ts_iso));
	esbv_sbuf_printf(b,
			 "{\"id\":%llu,\"ts_sec\":%u,\"ts_usec\":%u,\"timestamp\":%.6f,"
			 "\"received_at\":\"%s\",\"version\":%u,\"channel\":%u,\"freq_mhz\":%d,"
			 "\"addr_len\":%u,\"flags\":%u,\"crc_ok\":%s,\"is_esb\":%s,"
			 "\"no_ack\":%s,\"rate_2mbps\":%s,\"mode\":",
			 (unsigned long long)p->id, p->ts_sec, p->ts_usec,
			 isfinite(p->timestamp) ? p->timestamp : 0.0,
			 ts_iso, (unsigned)p->version, (unsigned)p->channel, p->freq_mhz,
			 (unsigned)p->addr_len, (unsigned)p->flags,
			 p->crc_ok ? "true" : "false",
			 p->is_esb ? "true" : "false",
			 p->no_ack ? "true" : "false",
			 p->rate_2mbps ? "true" : "false");
	esbv_sbuf_json_str(b, p->mode ? p->mode : "");
	esbv_sbuf_printf(b,
			 ",\"pid\":%u,\"rssi\":%d,\"noise\":%d,\"snr\":%d,"
			 "\"crc_len\":%u,\"crc\":%u,\"payload_len\":%u,\"address\":",
			 (unsigned)p->pid, (int)p->rssi, (int)p->noise, p->snr,
			 (unsigned)p->crc_len, (unsigned)p->crc, (unsigned)p->payload_len);
	esbv_sbuf_json_str(b, p->address);
	esbv_sbuf_puts(b, ",\"payload_hex\":");
	esbv_sbuf_json_hex(b, p->payload, p->stored_payload_len);
	if (p->device_id[0]) {
		esbv_sbuf_puts(b, ",\"device_id\":");
		esbv_sbuf_json_str(b, p->device_id);
	}
	esbv_sbuf_puts(b, ",\"decoded\":{\"kind\":");
	esbv_sbuf_json_str(b, p->decoded.kind);
	esbv_sbuf_puts(b, ",\"summary\":");
	esbv_sbuf_json_str(b, p->decoded.summary);
	if (p->decoded.sub_idx != 0)
		esbv_sbuf_printf(b, ",\"sub_idx\":%d", p->decoded.sub_idx);
	if (p->decoded.dir_type[0]) {
		esbv_sbuf_puts(b, ",\"dir_type\":");
		esbv_sbuf_json_str(b, p->decoded.dir_type);
	}
	if (p->decoded.has_seq)
		esbv_sbuf_printf(b, ",\"seq\":%u", (unsigned)p->decoded.seq);
	if (p->decoded.has_ack)
		esbv_sbuf_printf(b, ",\"ack\":%u", (unsigned)p->decoded.ack);
	esbv_sbuf_puts(b, "}}");
}
