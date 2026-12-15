# SPDX-License-Identifier: MIT
"""Comprehensive test suite for the wideband nRF24 / Enhanced ShockBurst / XN297 sniffer (esb/).

Validates every signal-processing, protocol, privacy, HTTP/SSE, PCAP-over-IP, CLI, and unit
coexistence requirement using a pure-Python/NumPy ground-truth oracle with real nRF24L01+
modulation deviations (+-160 kHz for 250k/1M, +-320 kHz for 2M) and real XN297 framing
(0x71 0x0F 0x55 preamble, 35-byte scramble table, payload bit-reversal, standard and enhanced).
"""
import http.client
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

try:
    import numpy as np
except ImportError:
    np = None

ROOT = Path(__file__).resolve().parents[1]
ESB_BIN = ROOT / 'services/esb/build/host/w1700k-esbd'
ESB_SRC = ROOT / 'services/esb/src'
ESB_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-esb'
ELRS_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-elrs'
SNIFFER_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-sniffer'

XN297_SCRAMBLE = bytes([
    0xe3, 0xb1, 0x4b, 0xea, 0x85, 0xbc, 0xe5, 0x66,
    0x0d, 0xae, 0x8c, 0x88, 0x12, 0x69, 0xee, 0x1f,
    0xc7, 0x62, 0x97, 0xd5, 0x0b, 0x79, 0xca, 0xcc,
    0x1b, 0x5d, 0x19, 0x10, 0x24, 0xd3, 0xdc, 0x3f,
    0x8e, 0xc5, 0x2f,
])

# Real nRF24L01+ PS Table 13/14 frequency deviations (Hz).
REAL_DEVIATION_HZ = {
    250_000: 160_000.0,
    1_000_000: 160_000.0,
    2_000_000: 320_000.0,
}


# ---- Pure-Python / NumPy Ground-Truth Oracle -------------------------------------------------

def bytes_to_bits_msb(data):
    out = []
    for b in data:
        for i in range(7, -1, -1):
            out.append((b >> i) & 1)
    return out


def bitrev8(b):
    r = 0
    for i in range(8):
        if b & (1 << i):
            r |= 1 << (7 - i)
    return r


def crc_bits(bits, poly, init, width):
    mask = (1 << width) - 1
    top = 1 << (width - 1)
    r = init & mask
    for b in bits:
        r ^= (b & 1) << (width - 1)
        if r & top:
            r = ((r << 1) ^ poly) & mask
        else:
            r = (r << 1) & mask
    return r


def crc16_esb(bits, init=0xFFFF):
    return crc_bits(bits, 0x1021, init, 16)


def crc8_esb(bits, init=0xFF):
    return crc_bits(bits, 0x07, init, 8)


def esb_frame_bits(addr, payload, pid=0, no_ack=0, crc_len=2, enhanced=True):
    """Build exact nRF24L01+ PS §7.3 on-air bit sequence (preamble + addr + [PCF] + payload + CRC)."""
    preamble = 0xAA if (addr[0] & 0x80) else 0x55
    body = bytes_to_bits_msb(addr)
    if enhanced:
        plen = len(payload)
        for i in range(5, -1, -1):
            body.append((plen >> i) & 1)
        body.append((pid >> 1) & 1)
        body.append(pid & 1)
        body.append(no_ack & 1)
    body += bytes_to_bits_msb(payload)
    if crc_len == 2:
        c = crc16_esb(body)
        crc_b = [(c >> i) & 1 for i in range(15, -1, -1)]
    else:
        c = crc8_esb(body)
        crc_b = [(c >> i) & 1 for i in range(7, -1, -1)]
    return bytes_to_bits_msb(bytes([preamble])) + body + crc_b


def xn297_frame_bits(addr, payload, crc_init=0xB5D2, crc_xorout=0x0000, enhanced=False, pid=0, no_ack=0):
    """Build exact real XN297 hardware wire bit sequence (0x71 0x0F 0x55 preamble, 5B addr).

    Hardware XN297 computes CRC-16/0x1021 over the unscrambled bitstream
    [addr | (9-bit PCF if enhanced) | bitrev(payload)], then XORs the entire bitstream
    (including CRC) with xn297_scramble[]."""
    assert len(addr) == 5
    pre = bytes_to_bits_msb(bytes([0x71, 0x0F, 0x55]))
    plain = bytes_to_bits_msb(addr)
    if enhanced:
        plen = len(payload)
        for i in range(5, -1, -1):
            plain.append((plen >> i) & 1)
        plain.append((pid >> 1) & 1)
        plain.append(pid & 1)
        plain.append(no_ack & 1)
    plain += bytes_to_bits_msb(bytes(bitrev8(b) for b in payload))
    crc = crc16_esb(plain, crc_init) ^ crc_xorout
    plain += [(crc >> i) & 1 for i in range(15, -1, -1)]
    scr_bits = bytes_to_bits_msb(XN297_SCRAMBLE)
    on_air = [plain[i] ^ (scr_bits[i] if i < len(scr_bits) else 0) for i in range(len(plain))]
    return pre + on_air


def gfsk_modulate(bits, fs, rate_bps, dev_hz=None, bt=0.5):
    """Gaussian FSK baseband waveform at `fs` using real nRF24L01+ deviations."""
    if dev_hz is None:
        dev_hz = REAL_DEVIATION_HZ[rate_bps]
    sps = int(round(fs / rate_bps))
    nrz = np.repeat(np.where(np.asarray(bits, dtype=np.float64) > 0, 1.0, -1.0), sps)
    # Pad with 2 zero-frequency symbols at edges for filter tails
    pad = 2 * sps
    padded = np.concatenate([np.zeros(pad), nrz, np.zeros(pad)])
    # Gaussian pulse shaping filter (BT = 0.5)
    t = np.arange(-2 * sps, 2 * sps + 1, dtype=np.float64) / sps
    sigma = np.sqrt(np.log(2.0)) / (2.0 * np.pi * bt)
    g = np.exp(-0.5 * (t / sigma) ** 2)
    g /= g.sum()
    shaped = np.convolve(padded, g, mode='same')
    phase = np.cumsum(2.0 * np.pi * dev_hz / fs * shaped)
    return np.exp(1j * phase).astype(np.complex64)


def mix_into_scene(scene, iq, t_s, fs, ch, lo_hz, amp, cfo_hz=0.0):
    """Upconvert baseband burst onto RF channel `ch` (2400 + ch MHz) and add into `scene`."""
    start = int(round(t_s * fs))
    end = start + len(iq)
    assert 0 <= start and end <= len(scene), f'burst [{start},{end}] out of scene {len(scene)}'
    f_off = (2400e6 + ch * 1e6) - lo_hz + cfo_hz
    idx = np.arange(len(iq), dtype=np.float64) + start
    carrier = np.exp(1j * 2.0 * np.pi * (f_off / fs) * idx).astype(np.complex64)
    scene[start:end] += (amp * iq * carrier).astype(np.complex64)


def pack_raw14(scene):
    """Pack complex float [-1, 1] into MT7996 14-bit raw stream words (I in high 16, Q in low 16)."""
    n_slices = len(scene) // 2048
    s = scene[:n_slices * 2048]
    vi = np.clip(np.rint(s.real * 8191.0), -8192, 8191).astype(np.int32)
    vq = np.clip(np.rint(s.imag * 8191.0), -8192, 8191).astype(np.int32)
    words = ((vi & 0x3FFF).astype(np.uint32) << 16) | (vq & 0x3FFF).astype(np.uint32)
    return words.astype('<u4').tobytes()


def pack_raw14_dual(path0, path1):
    """Pack two complex float [-1, 1] paths into MT7996 dual-RX 128-bit beats:
    [p0[2k], p0[2k+1], p1[2k], p1[2k+1]] (1024 time samples per 8192-byte slice)."""
    n_slices = min(len(path0), len(path1)) // 1024
    s0 = path0[:n_slices * 1024]
    s1 = path1[:n_slices * 1024]
    def _words(s):
        vi = np.clip(np.rint(s.real * 8191.0), -8192, 8191).astype(np.int32)
        vq = np.clip(np.rint(s.imag * 8191.0), -8192, 8191).astype(np.int32)
        return (((vi & 0x3FFF).astype(np.uint32) << 16) | (vq & 0x3FFF).astype(np.uint32))
    w0 = _words(s0).reshape(-1, 2)
    w1 = _words(s1).reshape(-1, 2)
    beats = np.concatenate([w0, w1], axis=1).reshape(-1)
    return beats.astype('<u4').tobytes()


def pack_ci16(scene):
    n_slices = len(scene) // 2048
    s = scene[:n_slices * 2048]
    vi = np.clip(np.rint(s.real * 8191.0), -8192, 8191).astype(np.int16)
    vq = np.clip(np.rint(s.imag * 8191.0), -8192, 8191).astype(np.int16)
    out = np.empty(len(s) * 2, dtype='<i2')
    out[0::2] = vi
    out[1::2] = vq
    return out.tobytes()


def pack_cf32(scene):
    n_slices = len(scene) // 2048
    s = scene[:n_slices * 2048].astype('<c8')
    return s.tobytes()


def parse_pcap(data):
    """Parse classic PCAP (DLT_USER0 = 147) with 18-byte ESB pseudo-headers."""
    assert len(data) >= 24, f'short pcap ({len(data)} bytes)'
    magic, vmaj, vmin, _, _, snaplen, network = struct.unpack_from('<IHHiIII', data, 0)
    assert magic == 0xA1B2C3D4, f'bad pcap magic {magic:#x}'
    assert (vmaj, vmin) == (2, 4)
    assert network == 147, f'expected DLT_USER0 (147), got {network}'
    pos = 24
    records = []
    while pos + 16 <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from('<IIII', data, pos)
        pos += 16
        assert pos + incl_len <= len(data), 'truncated pcap record'
        body = data[pos:pos + incl_len]
        pos += incl_len
        assert len(body) >= 18
        ver, ch, alen, flags, pid, rssi, noise, rate_code, crc, plen = struct.unpack_from('<BBBBBbbBHH', body, 0)
        addr = body[12:12 + alen]
        payload = body[18:]
        records.append({
            'ts_ns': ts_sec * 1_000_000_000 + ts_usec * 1000,
            'incl_len': incl_len, 'orig_len': orig_len,
            'version': ver, 'channel': ch, 'addr_len': alen, 'flags': flags,
            'crc16': bool(flags & 1), 'enhanced': bool(flags & 2),
            'xn297': bool(flags & 4), 'no_ack': bool(flags & 8),
            'rssi_is_dbm': bool(flags & 16),
            'pid': pid, 'rssi': rssi, 'noise': noise,
            'rate_code': rate_code, 'crc': crc, 'payload_len': plen,
            'addr': addr.hex(), 'payload': payload.hex(),
        })
    assert pos == len(data), 'trailing bytes in pcap'
    return records


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def run_esb(*args, timeout=60):
    return subprocess.run([str(ESB_BIN), *args], capture_output=True, text=True, timeout=timeout)


# ---- 1. C Protocol / Tracker / Capture Unit Tests (with ASan+UBSan) -------------------------

class ProtoUnitTest(unittest.TestCase):
    """Compile a small C test harness directly against esb_proto.c, esb_track.c, esb_capture.c."""

    def test_crc_framing_tracker_and_capture_under_asan(self):
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if not cc:
            self.skipTest('no C compiler found')
        harness = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "esb.h"

struct hit_list {
    struct esb_packet pkts[16];
    int n;
};

static void on_hit(void *ctx, const struct esb_packet *p)
{
    struct hit_list *h = ctx;
    if (h->n < 16)
        h->pkts[h->n++] = *p;
}

static int push_byte(uint8_t *bits, int at, uint8_t b)
{
    for (int i = 7; i >= 0; i--)
        bits[at++] = (b >> i) & 1u;
    return at;
}

int main(void)
{
    /* 1. Gold-standard CRC-16/CCITT-FALSE ("123456789" -> 0x29B1), CRC-8/SMBUS (init 0x00 -> 0xF4),
     *    and nRF24 CRC-8 (poly 0x07, init 0xFF -> 0xFB). */
    const char *check = "123456789";
    uint8_t cbits[72];
    int n = 0;
    for (int i = 0; i < 9; i++)
        n = push_byte(cbits, n, (uint8_t)check[i]);
    assert(esb_crc16(cbits, n) == 0x29B1u);
    assert(esb_crc(cbits, n, 0x07u, 0x00u, 8) == 0xF4u);
    assert(esb_crc8(cbits, n) == 0xFBu);

    /* 2. ESB Enhanced 3/4/5-byte addr, 0-byte ACK & 32-byte payload, preamble check. */
    const uint8_t addr5[5] = { 0xE7, 0xD3, 0xF0, 0x35, 0x77 };
    const uint8_t pay4[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    uint8_t frame[512];
    int k = 0;
    k = push_byte(frame, k, 0xAA); /* preamble matches MSB=1 of 0xE7 */
    int body_start = k;
    for (int i = 0; i < 5; i++) k = push_byte(frame, k, addr5[i]);
    /* 9-bit PCF: len=4, pid=2, no_ack=1 */
    for (int i = 5; i >= 0; i--) frame[k++] = (4 >> i) & 1u;
    frame[k++] = 1; frame[k++] = 0; frame[k++] = 1;
    for (int i = 0; i < 4; i++) k = push_byte(frame, k, pay4[i]);
    uint16_t c16 = esb_crc16(frame + body_start, k - body_start);
    k = push_byte(frame, k, (uint8_t)(c16 >> 8));
    k = push_byte(frame, k, (uint8_t)(c16 & 0xff));

    struct esb_scan_cfg cfg;
    esb_scan_cfg_default(&cfg);
    struct hit_list hl = { 0 };
    assert(esb_scan(frame, k, &cfg, on_hit, &hl) == 1);
    assert(hl.n == 1 && hl.pkts[0].addr_len == 5 && hl.pkts[0].payload_len == 4);
    assert(hl.pkts[0].pid == 2 && hl.pkts[0].no_ack == 1 && hl.pkts[0].crc == c16);
    assert(memcmp(hl.pkts[0].addr, addr5, 5) == 0);
    assert(memcmp(hl.pkts[0].payload, pay4, 4) == 0);

    /* Corrupt preamble: rejected when require_preamble=1, accepted when require_preamble=0. */
    frame[0] ^= 1; frame[1] ^= 1; frame[2] ^= 1;
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan(frame, k, &cfg, on_hit, &hl) == 0);
    cfg.require_preamble = 0;
    assert(esb_scan(frame, k, &cfg, on_hit, &hl) == 1);

    /* 3. Tracker two-hit confirmation & >ESB_TRACK_MAX (2048) unconfirmed eviction safety. */
    assert(ESB_TRACK_MAX == 2048);
    struct esb_track_cfg tcfg;
    esb_track_cfg_default(&tcfg);
    struct esb_tracker *trk = esb_track_new(&tcfg);
    assert(trk != NULL);
    struct esb_rx_meta meta = { .t_ns = 1000000000ull, .channel = 40, .rate_bps = 2000000,
                                .rssi_dbfs = -20.0f, .noise_dbfs = -65.0f,
                                .rssi_dbm = -50.0f, .noise_dbm = -95.0f, .have_dbm = 1 };
    assert(esb_track_add(trk, &hl.pkts[0], &meta) == 0);
    meta.t_ns += 5000000ull; meta.channel = 55;
    assert(esb_track_add(trk, &hl.pkts[0], &meta) == 1); /* confirmed on 2nd hit */

    /* Flood ESB_TRACK_MAX + 200 unique unconfirmed devices: confirmed device must survive! */
    for (int i = 0; i < ESB_TRACK_MAX + 200; i++) {
        struct esb_packet u = hl.pkts[0];
        u.addr[0] = (uint8_t)(i & 0xff);
        u.addr[1] = (uint8_t)((i >> 8) & 0xff);
        u.addr[2] = 0x11;
        meta.t_ns += 1000ull;
        assert(esb_track_add(trk, &u, &meta) == 0);
    }
    int tot = 0, conf = 0;
    esb_track_counts(trk, &tot, &conf);
    assert(tot == ESB_TRACK_MAX && conf == 1);

    /* Default keep_payload=1: JSON includes payload hex "deadbeef"; disabling strips it. */
    char jbuf[4096];
    esb_track_json(trk, jbuf, sizeof(jbuf), 0);
    assert(strstr(jbuf, "e7d3f03577") != NULL);
    assert(strstr(jbuf, "deadbeef") != NULL);
    esb_track_set_keep_payload(trk, 0);
    esb_track_json(trk, jbuf, sizeof(jbuf), 0);
    assert(strstr(jbuf, "deadbeef") == NULL);

    /* Tight buffer: esb_track_json must never truncate mid-object (always ends cleanly with ']'). */
    char tiny[64];
    int tlen = esb_track_json(trk, tiny, sizeof(tiny), 0);
    assert(tlen == 2 && strcmp(tiny, "[]") == 0);

    /* 4. Capture record: privacy strip preserves orig_len, sets incl_len=18. */
    uint8_t rec[ESB_CAP_RECORD_MAX];
    size_t rlen = esb_cap_record(rec, &hl.pkts[0], &meta, 0);
    assert(rlen == 16 + 18);
    uint32_t incl = (uint32_t)rec[8] | ((uint32_t)rec[9] << 8);
    uint32_t orig = (uint32_t)rec[12] | ((uint32_t)rec[13] << 8);
    assert(incl == 18 && orig == 22);
    assert((rec[16 + 3] & 0x10u) != 0); /* have_dbm flag bit */

    size_t rlen2 = esb_cap_record(rec, &hl.pkts[0], &meta, 1);
    assert(rlen2 == 16 + 22);
    assert(memcmp(rec + 16 + 18, pay4, 4) == 0);

    esb_track_free(trk);
    puts("OK");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'unit.c'
            exe = Path(tmp) / 'unit'
            src.write_text(harness)
            base_cmd = [
                cc, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                f'-I{ESB_SRC}', f'-I{ROOT / "services/common/src"}',
                str(src), str(ESB_SRC / 'esb_proto.c'), str(ESB_SRC / 'esb_rc.c'), str(ESB_SRC / 'esb_track.c'),
                str(ESB_SRC / 'esb_capture.c'), str(ROOT / 'services/common/src/aoa.c'), '-lm', '-pthread', '-o', str(exe),
            ]
            # Try ASan+UBSan first, fallback if sanitizer runtime not installed
            res = subprocess.run([*base_cmd, '-fsanitize=address,undefined', '-fno-sanitize-recover=all'],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                res = subprocess.run(base_cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('OK', run.stdout)

    def test_chase_1_2_repair_zero_fp_and_detector_weak_signal_under_asan(self):
        """Verify under ASan+UBSan:
        1. Soft-bit Chase-1/2 CRC-16 repair on confirmed 5B ESB_ENHANCED & ESB_EXT9 (plus packet-0
           preamble-free sync on corrupted preamble) restores exact payloads.
        2. Strict zero-FP guard: unconfirmed addresses, 4B-prefix-only mismatches, and 10,000 random
           noise bits produce 0 Chase repairs and 0 false positives.
        3. esb_detect focused skirt exemption, dual-RX single-antenna null recovery, and zero false
           alarms on pure dual-RX noise."""
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if not cc:
            self.skipTest('no C compiler found')
        harness = r'''
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esb.h"

struct hit_list {
    struct esb_packet pkts[32];
    int n;
};

static void on_hit(void *ctx, const struct esb_packet *p)
{
    struct hit_list *h = ctx;
    if (h->n < 32)
        h->pkts[h->n++] = *p;
}

static int push_byte(uint8_t *bits, int at, uint8_t b)
{
    for (int i = 7; i >= 0; i--)
        bits[at++] = (b >> i) & 1u;
    return at;
}

static int build_esb_frame(uint8_t *out, const uint8_t addr[5], const uint8_t *pay, int plen, int pid, int no_ack)
{
    int k = 0;
    k = push_byte(out, k, (addr[0] & 0x80u) ? 0xAAu : 0x55u);
    int b0 = k;
    for (int i = 0; i < 5; i++) k = push_byte(out, k, addr[i]);
    for (int i = 5; i >= 0; i--) out[k++] = (uint8_t)((plen >> i) & 1);
    out[k++] = (uint8_t)((pid >> 1) & 1);
    out[k++] = (uint8_t)(pid & 1);
    out[k++] = (uint8_t)(no_ack & 1);
    for (int i = 0; i < plen; i++) k = push_byte(out, k, pay[i]);
    uint16_t c16 = esb_crc16(out + b0, k - b0);
    k = push_byte(out, k, (uint8_t)(c16 >> 8));
    k = push_byte(out, k, (uint8_t)(c16 & 0xff));
    return k;
}

static int build_ext9_frame(uint8_t *out, const uint8_t addr[5], const uint8_t pay32[32])
{
    int k = 0;
    k = push_byte(out, k, (addr[0] & 0x80u) ? 0xAAu : 0x55u);
    int b0 = k;
    for (int i = 0; i < 5; i++) k = push_byte(out, k, addr[i]);
    out[k++] = 1u; /* MSB=1 ext9 flag */
    for (int i = 0; i < 32; i++) k = push_byte(out, k, pay32[i]);
    uint16_t c16 = esb_crc16(out + b0, k - b0);
    k = push_byte(out, k, (uint8_t)(c16 >> 8));
    k = push_byte(out, k, (uint8_t)(c16 & 0xff));
    return k;
}

struct det_hits {
    int ch_cnt[ESB_NCHAN];
    int total;
};

static void on_burst(void *ctx, const struct esb_burst *b)
{
    struct det_hits *dh = ctx;
    dh->total++;
    if (b->channel >= 0 && b->channel < ESB_NCHAN)
        dh->ch_cnt[b->channel]++;
}

static uint32_t rng_state = 0x12345678u;
static uint32_t xorshift32(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

static float rand_gauss(void)
{
    float s = 0.0f;
    for (int i = 0; i < 6; i++)
        s += (float)(xorshift32() & 0xffffu) / 65536.0f - 0.5f;
    return s * 1.41421356f;
}

static uint32_t pack14(float fi, float fq)
{
    int32_t vi = (int32_t)lrintf(fi);
    int32_t vq = (int32_t)lrintf(fq);
    if (vi > 8191) vi = 8191;
    if (vi < -8192) vi = -8192;
    if (vq > 8191) vq = 8191;
    if (vq < -8192) vq = -8192;
    return (((uint32_t)vi & 0x3fffu) << 16) | ((uint32_t)vq & 0x3fffu);
}

int main(void)
{
    /* ---- Part 1: Chase-1 / Chase-2 repair + preamble-free sync + zero-FP guards ---- */
    struct esb_track_cfg tcfg;
    esb_track_cfg_default(&tcfg);
    struct esb_tracker *trk = esb_track_new(&tcfg);
    assert(trk != NULL);

    const uint8_t addr_e[5] = { 0xE7, 0xD3, 0xF0, 0x35, 0x77 };
    const uint8_t pay_e[8]  = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    const uint8_t addr_x[5] = { 0x56, 0x95, 0xA9, 0xA9, 0xCC };
    const uint8_t addr_x2[5]= { 0x56, 0x95, 0xA9, 0xA9, 0xCF }; /* sibling pipe (same 4B prefix) */
    const uint8_t addr_u[5] = { 0xCA, 0xFE, 0xBA, 0xBE, 0x01 }; /* unconfirmed */
    uint8_t pay_x[32];
    for (int i = 0; i < 32; i++) pay_x[i] = (uint8_t)(0xA0 + i);

    struct esb_scan_cfg scfg;
    esb_scan_cfg_default(&scfg);
    scfg.try_legacy = 1;

    uint8_t bits[512];
    float soft[512];
    struct hit_list hl = { 0 };
    struct esb_rx_meta meta = { .t_ns = 1000000000ull, .channel = 30, .rate_bps = 2000000 };

    /* Confirm addr_e (ESB_ENHANCED) and addr_x (ESB_EXT9) with 2 clean hits each; addr_u gets 1 hit (unconfirmed). */
    int n_e = build_esb_frame(bits, addr_e, pay_e, 8, 1, 0);
    assert(esb_scan(bits, n_e, &scfg, on_hit, &hl) == 1);
    assert(esb_track_add(trk, &hl.pkts[0], &meta) == 0);
    meta.t_ns += 1000000ull;
    assert(esb_track_add(trk, &hl.pkts[0], &meta) == 1);

    memset(&hl, 0, sizeof(hl));
    int n_x = build_ext9_frame(bits, addr_x, pay_x);
    assert(esb_scan(bits, n_x, &scfg, on_hit, &hl) == 1);
    assert(hl.pkts[0].kind == ESB_EXT9);
    assert(esb_track_add(trk, &hl.pkts[0], &meta) == 0);
    meta.t_ns += 1000000ull;
    assert(esb_track_add(trk, &hl.pkts[0], &meta) == 1);

    memset(&hl, 0, sizeof(hl));
    int n_u = build_esb_frame(bits, addr_u, pay_e, 8, 2, 0);
    assert(esb_scan(bits, n_u, &scfg, on_hit, &hl) == 1);
    assert(esb_track_add(trk, &hl.pkts[0], &meta) == 0); /* still unconfirmed! */

    struct esb_known_addr known[ESB_KNOWN_ADDR_MAX];
    int n_known = esb_track_snapshot_known(trk, 2000000, known, ESB_KNOWN_ADDR_MAX);
    assert(n_known == 2); /* only confirmed addr_e & addr_x; NOT addr_u */

    /* 1a. Chase-1 (1 bit flipped in payload) on confirmed ESB_ENHANCED */
    n_e = build_esb_frame(bits, addr_e, pay_e, 8, 1, 0);
    for (int i = 0; i < n_e; i++) soft[i] = 0.85f;
    bits[8 + 40 + 9 + 19] ^= 1u;
    soft[8 + 40 + 9 + 19] = 0.02f;
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan(bits, n_e, &scfg, on_hit, &hl) == 0);
    int rep = 0;
    assert(esb_scan_soft(bits, soft, n_e, &scfg, known, n_known, &rep, on_hit, &hl) == 1);
    assert(rep == 1 && hl.n == 1 && memcmp(hl.pkts[0].payload, pay_e, 8) == 0);

    /* 1b. Chase-2 (2 bits flipped: 1 in payload + 1 in CRC) on confirmed ESB_ENHANCED */
    n_e = build_esb_frame(bits, addr_e, pay_e, 8, 3, 1);
    for (int i = 0; i < n_e; i++) soft[i] = 0.85f;
    bits[8 + 40 + 9 + 7] ^= 1u;  soft[8 + 40 + 9 + 7] = 0.01f;
    bits[n_e - 3] ^= 1u;         soft[n_e - 3] = 0.03f;
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan(bits, n_e, &scfg, on_hit, &hl) == 0);
    assert(esb_scan_soft(bits, soft, n_e, &scfg, known, n_known, &rep, on_hit, &hl) == 1);
    assert(rep == 1 && hl.n == 1 && memcmp(hl.pkts[0].payload, pay_e, 8) == 0 && hl.pkts[0].pid == 3);

    /* 1c. Packet-0 corrupted preamble (>=3 preamble bits bad) + Chase-2 on confirmed ESB_EXT9 */
    n_x = build_ext9_frame(bits, addr_x, pay_x);
    for (int i = 0; i < n_x; i++) soft[i] = 0.85f;
    bits[0] ^= 1u; bits[1] ^= 1u; bits[2] ^= 1u; /* ruin preamble */
    bits[8 + 40 + 1 + 44] ^= 1u;  soft[8 + 40 + 1 + 44] = 0.02f;
    bits[8 + 40 + 1 + 210] ^= 1u; soft[8 + 40 + 1 + 210] = 0.04f;
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan(bits, n_x, &scfg, on_hit, &hl) == 0);
    assert(esb_scan_soft(bits, soft, n_x, &scfg, known, n_known, &rep, on_hit, &hl) == 1);
    assert(rep == 1 && hl.n == 1 && hl.pkts[0].kind == ESB_EXT9 && memcmp(hl.pkts[0].payload, pay_x, 32) == 0);

    /* 1d. Strict zero-FP guard: UNCONFIRMED address with 1 bit flip must NOT be Chase-repaired! */
    n_u = build_esb_frame(bits, addr_u, pay_e, 8, 2, 0);
    for (int i = 0; i < n_u; i++) soft[i] = 0.85f;
    bits[8 + 40 + 9 + 12] ^= 1u; soft[8 + 40 + 9 + 12] = 0.01f;
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan_soft(bits, soft, n_u, &scfg, known, n_known, &rep, on_hit, &hl) == 0);
    assert(rep == 0 && hl.n == 0);

    /* 1e. Sibling pipe (4B prefix match, 5th byte differs): hard CRC-16 preamble-free sync works,
     *     but 1-bit-corrupted frame MUST NOT trigger Chase repair (strict 5B exact match required). */
    int n_x2 = build_ext9_frame(bits, addr_x2, pay_x);
    for (int i = 0; i < n_x2; i++) soft[i] = 0.85f;
    bits[0] ^= 1u; bits[1] ^= 1u; bits[2] ^= 1u;
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan_soft(bits, soft, n_x2, &scfg, known, n_known, &rep, on_hit, &hl) == 1);
    assert(rep == 0 && hl.n == 1 && hl.pkts[0].addr[4] == 0xCF);
    bits[8 + 40 + 1 + 20] ^= 1u; soft[8 + 40 + 1 + 20] = 0.01f;
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan_soft(bits, soft, n_x2, &scfg, known, n_known, &rep, on_hit, &hl) == 0);
    assert(rep == 0 && hl.n == 0);

    /* 1f. 10,000 random noise bits + random soft weights -> 0 false positives, 0 Chase repairs */
    uint8_t *nbuf = malloc(10000);
    float *sbuf = malloc(10000 * sizeof(float));
    assert(nbuf && sbuf);
    for (int i = 0; i < 10000; i++) {
        nbuf[i] = (uint8_t)(xorshift32() & 1u);
        sbuf[i] = (float)(xorshift32() & 0xffu) / 255.0f;
    }
    memset(&hl, 0, sizeof(hl));
    assert(esb_scan_soft(nbuf, sbuf, 10000, &scfg, known, n_known, &rep, on_hit, &hl) == 0);
    assert(rep == 0);
    free(nbuf);
    free(sbuf);
    esb_track_free(trk);

    /* ---- Part 2: Detector focused skirt exemption + dual-RX null recovery + pure-noise 0 FA ---- */
    struct esb_detect_cfg dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.fs = 80e6;
    dcfg.lo_hz = 2435e6;
    dcfg.open_db = 10.0f;
    dcfg.strong_db = 14.0f;
    dcfg.max_us = 1600.0;
    dcfg.dual_rx = 1;

    struct det_hits dh = { 0 };
    struct esb_detect *det = esb_detect_new(&dcfg, on_burst, &dh);
    assert(det != NULL);

    uint32_t slice[ESB_SLICE_SAMPLES];
    /* 2a. Prime + 400 pure dual-RX noise slices -> MUST emit 0 false-alarm bursts! */
    for (uint64_t seq = 0; seq < 500; seq++) {
        for (int i = 0; i < 1024; i += 2) {
            for (int k = 0; k < 2; k++) {
                slice[2 * i + k]     = pack14(rand_gauss() * 20.0f, rand_gauss() * 20.0f);
                slice[2 * i + 2 + k] = pack14(rand_gauss() * 20.0f, rand_gauss() * 20.0f);
            }
        }
        esb_detect_slice(det, seq, slice);
    }
    assert(dh.total == 0);

    /* 2b. Focused skirt exemption: strong ch 21 (+35 dB) + weak independent ch 24 (+15 dB, 3 MHz away):
     *     - Unfocused suppresses ch 24 (avoids OFDM subcarrier ripple flood on Wi-Fi channels).
     *     - Focused preserves independent ch 24 local peak even with adjacent skirt energy at ch 23! */
    double f21 = (2421e6 - dcfg.lo_hz) / dcfg.fs;
    double f23 = (2423e6 - dcfg.lo_hz) / dcfg.fs;
    double f24 = (2424e6 - dcfg.lo_hz) / dcfg.fs;
    uint64_t seq = 500;
    for (int focused = 0; focused < 2; focused++) {
        memset(&dh, 0, sizeof(dh));
        if (focused)
            esb_detect_set_focus(det, (1ull << 21) | (1ull << 24), 0);
        else
            esb_detect_set_focus(det, 0, 0);
        for (int s = 0; s < 36; s++, seq++) {
            for (int i = 0; i < 1024; i += 2) {
                for (int k = 0; k < 2; k++) {
                    double t = (double)(seq * 1024ull + (uint64_t)(i + k));
                    float re = rand_gauss() * 20.0f, im = rand_gauss() * 20.0f;
                    if (s >= 2 && s < 14) {
                        re += 1800.0f * (float)cos(6.283185307179586 * f21 * t)
                            + 130.0f  * (float)cos(6.283185307179586 * f24 * t)
                            + 95.0f   * (float)cos(6.283185307179586 * f23 * t);
                        im += 1800.0f * (float)sin(6.283185307179586 * f21 * t)
                            + 130.0f  * (float)sin(6.283185307179586 * f24 * t)
                            + 95.0f   * (float)sin(6.283185307179586 * f23 * t);
                    }
                    slice[2 * i + k]     = pack14(re, im);
                    slice[2 * i + 2 + k] = pack14(re, im);
                }
            }
            esb_detect_slice(det, seq, slice);
        }
        assert(dh.ch_cnt[21] >= 1);
        if (!focused)
            assert(dh.ch_cnt[24] == 0);
        else
            assert(dh.ch_cnt[24] >= 1);
    }

    /* 2c. Dual-RX single-antenna null recovery: weak signal on path 0 only, path 1 = pure noise. */
    memset(&dh, 0, sizeof(dh));
    esb_detect_set_focus(det, (1ull << 40), 0);
    double f40 = (2440e6 - dcfg.lo_hz) / dcfg.fs;
    for (int s = 0; s < 36; s++, seq++) {
        for (int i = 0; i < 1024; i += 2) {
            for (int k = 0; k < 2; k++) {
                double t = (double)(seq * 1024ull + (uint64_t)(i + k));
                float r0 = rand_gauss() * 20.0f, i0 = rand_gauss() * 20.0f;
                float r1 = rand_gauss() * 20.0f, i1 = rand_gauss() * 20.0f;
                if (s >= 2 && s < 14) {
                    r0 += 120.0f * (float)cos(6.283185307179586 * f40 * t);
                    i0 += 120.0f * (float)sin(6.283185307179586 * f40 * t);
                }
                slice[2 * i + k]     = pack14(r0, i0);
                slice[2 * i + 2 + k] = pack14(r1, i1);
            }
        }
        esb_detect_slice(det, seq, slice);
    }
    assert(dh.ch_cnt[40] >= 1);

    /* 2d. Target-lock -2.5 dB sensitivity boost & +-1 MHz neighbor bypass. */
    double f42 = (2442e6 - dcfg.lo_hz) / dcfg.fs;
    double f43 = (2443e6 - dcfg.lo_hz) / dcfg.fs;
    /* Weak tone (~9.0 dB SNR, below normal 10 dB open_db): missed when unlocked, caught when target-locked (-1.5 dB). */
    for (int lock = 0; lock < 2; lock++) {
        memset(&dh, 0, sizeof(dh));
        esb_detect_set_focus(det, (1ull << 42), 0);
        esb_detect_set_target_lock(det, lock);
        for (int s = 0; s < 36; s++, seq++) {
            for (int i = 0; i < 1024; i += 2) {
                for (int k = 0; k < 2; k++) {
                    double t = (double)(seq * 1024ull + (uint64_t)(i + k));
                    float r0 = rand_gauss() * 20.0f, i0 = rand_gauss() * 20.0f;
                    float r1 = rand_gauss() * 20.0f, i1 = rand_gauss() * 20.0f;
                    if (s >= 2 && s < 14) {
                        float sr = 12.6f * (float)cos(6.283185307179586 * f42 * t);
                        float si = 12.6f * (float)sin(6.283185307179586 * f42 * t);
                        r0 += sr; i0 += si;
                        r1 += sr; i1 += si;
                    }
                    slice[2 * i + k]     = pack14(r0, i0);
                    slice[2 * i + 2 + k] = pack14(r1, i1);
                }
            }
            esb_detect_slice(det, seq, slice);
        }
        if (!lock)
            assert(dh.ch_cnt[42] == 0);
        else
            assert(dh.ch_cnt[42] >= 1);
    }
    /* Strong +-1 MHz neighbor on ch 43 (+28 dB) + weaker locked target on ch 42 (+16 dB):
     * suppressed without target_lock (pkr >= pk), preserved with target_lock=1! */
    for (int lock = 0; lock < 2; lock++) {
        memset(&dh, 0, sizeof(dh));
        esb_detect_set_focus(det, (1ull << 42) | (1ull << 43), 0);
        esb_detect_set_target_lock(det, lock);
        for (int s = 0; s < 36; s++, seq++) {
            for (int i = 0; i < 1024; i += 2) {
                for (int k = 0; k < 2; k++) {
                    double t = (double)(seq * 1024ull + (uint64_t)(i + k));
                    float re = rand_gauss() * 20.0f, im = rand_gauss() * 20.0f;
                    if (s >= 2 && s < 14) {
                        re += 160.0f * (float)cos(6.283185307179586 * f42 * t)
                            + 900.0f * (float)cos(6.283185307179586 * f43 * t);
                        im += 160.0f * (float)sin(6.283185307179586 * f42 * t)
                            + 900.0f * (float)sin(6.283185307179586 * f43 * t);
                    }
                    slice[2 * i + k]     = pack14(re, im);
                    slice[2 * i + 2 + k] = pack14(re, im);
                }
            }
            esb_detect_slice(det, seq, slice);
        }
        if (!lock)
            assert(dh.ch_cnt[42] == 0);
        else
            assert(dh.ch_cnt[42] >= 1);
    }
    esb_detect_set_target_lock(det, 0);

    /* 2d2. Focused continuous > 7 ms signal (~9.5x above 20 MHz flat Wi-Fi, < 12x new-open threshold)
     * straddling max_looks splits: verifies esb_open.continued=1 preserves WIDE_OPEN_RATIO=4.0f. */
    {
        memset(&dh, 0, sizeof(dh));
        esb_detect_set_focus(det, (1ull << 42), 0);
        esb_detect_set_target_lock(det, 0);
        /* 7.5 ms @ 80 Msps dual-RX (1024 samp/slice = 12.8 us) = 590 slices (> 4x max_us=1.6 ms).
         * ch 42 opens cleanly at s=10..24 before 15-tone flat Wi-Fi starts at s=25; inside Wi-Fi
         * ch 42 sits at ~9.5x Wi-Fi median (strictly < 12x WIDE_SPIKE_RATIO_FOCUSED, > 4x WIDE_OPEN_RATIO). */
        for (int s = 0; s < 640; s++, seq++) {
            int in_wifi = (s >= 25 && s < 610);
            int in_sig = (s >= 10 && s < 600);
            for (int i = 0; i < 1024; i += 2) {
                for (int k = 0; k < 2; k++) {
                    double t = (double)(seq * 1024ull + (uint64_t)(i + k));
                    float re = rand_gauss() * 12.0f, im = rand_gauss() * 12.0f;
                    if (in_wifi) {
                        for (int wch = 35; wch <= 49; wch++) {
                            double fw = ((2400e6 + (double)wch * 1e6) - dcfg.lo_hz) / dcfg.fs;
                            double ph = 6.283185307179586 * fw * t + (double)wch * 0.7;
                            re += 40.0f * (float)cos(ph);
                            im += 40.0f * (float)sin(ph);
                        }
                    }
                    if (in_sig) {
                        double ph = 6.283185307179586 * f42 * t;
                        re += 220.0f * (float)cos(ph);
                        im += 220.0f * (float)sin(ph);
                    }
                    slice[2 * i + k]     = pack14(re, im);
                    slice[2 * i + 2 + k] = pack14(re, im);
                }
            }
            esb_detect_slice(det, seq, slice);
        }
        assert(dh.ch_cnt[42] >= 4);
    }

    /* 2e. Tracker 4-byte prefix multi-pipe focus mask union vs exact 5-byte match. */
    struct esb_tracker *ftrk = esb_track_new(&tcfg);
    assert(ftrk != NULL);
    struct esb_packet fp;
    struct esb_rx_meta fm;
    memset(&fp, 0, sizeof(fp));
    memset(&fm, 0, sizeof(fm));
    fp.addr_len = 5; fp.crc_len = 2; fp.kind = ESB_EXT9; fp.payload_len = 32;
    fm.rate_bps = 2000000;
    const uint8_t p1[5] = { 0xa1, 0xb2, 0xc3, 0xd4, 0x01 };
    const uint8_t p2[5] = { 0xa1, 0xb2, 0xc3, 0xd4, 0x04 };
    const uint8_t p3[5] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
    memcpy(fp.addr, p1, 5);
    fm.t_ns = 1000000ull; fm.channel = 21; esb_track_add(ftrk, &fp, &fm);
    fm.t_ns = 2000000ull; fm.channel = 36; esb_track_add(ftrk, &fp, &fm);
    memcpy(fp.addr, p2, 5);
    fm.t_ns = 3000000ull; fm.channel = 53; esb_track_add(ftrk, &fp, &fm);
    fm.t_ns = 4000000ull; fm.channel = 53; esb_track_add(ftrk, &fp, &fm);
    memcpy(fp.addr, p3, 5);
    fm.t_ns = 5000000ull; fm.channel = 70; esb_track_add(ftrk, &fp, &fm);
    fm.t_ns = 6000000ull; fm.channel = 70; esb_track_add(ftrk, &fp, &fm);
    uint64_t flo = 0, fhi = 0;
    assert(esb_track_focus_mask(ftrk, p1, 4, &flo, &fhi) == 2);
    assert(flo == ((1ull << 21) | (1ull << 36) | (1ull << 53)));
    assert(fhi == 0);
    assert(esb_track_focus_mask(ftrk, p1, 5, &flo, &fhi) == 1);
    assert(flo == ((1ull << 21) | (1ull << 36)));
    assert(fhi == 0);
    assert(esb_track_focus_mask(ftrk, p3, 4, &flo, &fhi) == 1);
    assert(flo == 0 && fhi == (1ull << (70 - 64)));
    esb_track_free(ftrk);

    esb_detect_free(det);
    puts("OK");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'phase2_unit.c'
            exe = Path(tmp) / 'phase2_unit'
            src.write_text(harness)
            base_cmd = [
                cc, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                f'-I{ESB_SRC}', f'-I{ROOT / "services/common/src"}',
                str(src), str(ESB_SRC / 'esb_proto.c'), str(ESB_SRC / 'esb_rc.c'),
                str(ESB_SRC / 'esb_track.c'), str(ESB_SRC / 'esb_detect.c'),
                str(ROOT / 'services/common/src/aoa.c'), '-lm', '-pthread', '-o', str(exe),
            ]
            res = subprocess.run([*base_cmd, '-fsanitize=address,undefined', '-fno-sanitize-recover=all'],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                res = subprocess.run(base_cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('OK', run.stdout)


    def test_discovery_focus_cleanup_unit_under_asan(self):
        """Verify under ASan+UBSan:
        1. esb_detect_usable_mask covers lo (0..63) and hi (64..125) respecting chan_mask.
        2. ESB_TLOCK_SAFE suppresses +-1 MHz ghost bursts on adjacent focused FHSS channels
           (8/9/10) while preserving weak locked channels (9 dB boost & unfocused strong neighbor).
        3. esb_track_focus_mask prunes 1-hit bleed and stale (>45 s) channels on multi-hit
           targets while keeping newly rotated 2-hit hops and never returning an empty mask.
        4. esb_pipe target_lock uses ddc_fast on high-SNR bursts, keeps ddc_mrc on weak bursts,
           throttles <600 us zero-yield clutter on locked channels, and discovers newly rotated
           FHSS channels via rolling sub-band slices without dropping tracking=1."""
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if not cc:
            self.skipTest('no C compiler found')
        harness = r'''
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esb.h"

struct det_hits {
    int ch_cnt[ESB_NCHAN];
    int total;
};

static void on_burst(void *ctx, const struct esb_burst *b)
{
    struct det_hits *dh = ctx;
    dh->total++;
    if (b->channel >= 0 && b->channel < ESB_NCHAN)
        dh->ch_cnt[b->channel]++;
}

static uint32_t rng_state = 0x2468ace1u;
static uint32_t xorshift32(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

static float rand_gauss(void)
{
    float s = 0.0f;
    for (int i = 0; i < 6; i++)
        s += (float)(xorshift32() & 0xffffu) / 65536.0f - 0.5f;
    return s * 1.41421356f;
}

static uint32_t pack14(float fi, float fq)
{
    int32_t vi = (int32_t)lrintf(fi);
    int32_t vq = (int32_t)lrintf(fq);
    if (vi > 8191) vi = 8191;
    if (vi < -8192) vi = -8192;
    if (vq > 8191) vq = 8191;
    if (vq < -8192) vq = -8192;
    return (((uint32_t)vi & 0x3fffu) << 16) | ((uint32_t)vq & 0x3fffu);
}

static int push_byte(uint8_t *bits, int at, uint8_t b)
{
    for (int i = 7; i >= 0; i--)
        bits[at++] = (b >> i) & 1u;
    return at;
}

static int build_esb_frame(uint8_t *out, const uint8_t addr[5], const uint8_t *pay, int plen, int pid)
{
    int k = 0;
    k = push_byte(out, k, (addr[0] & 0x80u) ? 0xAAu : 0x55u);
    int b0 = k;
    for (int i = 0; i < 5; i++) k = push_byte(out, k, addr[i]);
    for (int i = 5; i >= 0; i--) out[k++] = (uint8_t)((plen >> i) & 1);
    out[k++] = (uint8_t)((pid >> 1) & 1);
    out[k++] = (uint8_t)(pid & 1);
    out[k++] = 1u; /* no_ack */
    for (int i = 0; i < plen; i++) k = push_byte(out, k, pay[i]);
    uint16_t c16 = esb_crc16(out + b0, k - b0);
    k = push_byte(out, k, (uint8_t)(c16 >> 8));
    k = push_byte(out, k, (uint8_t)(c16 & 0xff));
    return k;
}

/* Inject a 2 Mbps FSK packet onto a dual-RX ring buffer (1024 samples/slice per path). */
static void mix_gfsk_dual(float *p0i, float *p0q, float *p1i, float *p1q, int total_samp,
                          double fs, double lo_hz, int ch, double t_s,
                          const uint8_t *bits, int nbits, float amp0, float amp1, double phase1)
{
    const int sps = (int)llround(fs / 2000000.0);
    const double df = 320000.0;
    const double f_ch = (2400e6 + (double)ch * 1e6) - lo_hz;
    int s0 = (int)llround(t_s * fs);
    double ph = 0.0;
    for (int bi = 0; bi < nbits; bi++) {
        double f = f_ch + (bits[bi] ? df : -df);
        double dph = 6.283185307179586 * f / fs;
        for (int k = 0; k < sps; k++) {
            int idx = s0 + bi * sps + k;
            if (idx >= 0 && idx < total_samp) {
                float c0 = (float)cos(ph), s_0 = (float)sin(ph);
                float c1 = (float)cos(ph + phase1), s_1 = (float)sin(ph + phase1);
                p0i[idx] += amp0 * c0; p0q[idx] += amp0 * s_0;
                p1i[idx] += amp1 * c1; p1q[idx] += amp1 * s_1;
            }
            ph += dph;
        }
    }
}

static void pack_ring_dual(uint8_t *slices, uint32_t *ctrl, int n_slices,
                           const float *p0i, const float *p0q, const float *p1i, const float *p1q)
{
    for (int s = 0; s < n_slices; s++) {
        ctrl[s] = (uint32_t)ESB_SLICE_BYTES << 16;
        uint32_t *w = (uint32_t *)(void *)(slices + (size_t)s * ESB_SLICE_BYTES);
        int base = s * 1024;
        for (int i = 0; i < 1024; i += 2) {
            for (int k = 0; k < 2; k++) {
                w[2 * i + k]     = pack14(p0i[base + i + k], p0q[base + i + k]);
                w[2 * i + 2 + k] = pack14(p1i[base + i + k], p1q[base + i + k]);
            }
        }
    }
}

int main(void)
{
    /* ---- 1. esb_detect_usable_mask (lo + hi masks with chan_mask) ---- */
    struct esb_detect_cfg dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.fs = 80e6;
    dcfg.lo_hz = 2462.5e6; /* spans ~ch 27..98 across lo and hi! */
    dcfg.open_db = 10.0f;
    dcfg.strong_db = 14.0f;
    dcfg.max_us = 1600.0;
    dcfg.dual_rx = 1;
    for (int c = 30; c <= 90; c++)
        dcfg.chan_mask[c >> 3] |= (uint8_t)(1u << (c & 7));

    struct det_hits dh = { 0 };
    struct esb_detect *det = esb_detect_new(&dcfg, on_burst, &dh);
    assert(det != NULL);
    uint64_t ulo = 0, uhi = 0;
    esb_detect_usable_mask(det, &ulo, &uhi);
    assert(((ulo >> 30) & 1ull) == 1ull);
    assert(((ulo >> 63) & 1ull) == 1ull);
    assert(((ulo >> 29) & 1ull) == 0ull);
    assert(((uhi >> (64 - 64)) & 1ull) == 1ull);
    assert(((uhi >> (90 - 64)) & 1ull) == 1ull);
    assert(((uhi >> (91 - 64)) & 1ull) == 0ull);
    esb_detect_free(det);

    /* ---- 2. ESB_TLOCK_SAFE +-1 MHz ghost suppression vs unfocused strong neighbor ---- */
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.fs = 80e6;
    dcfg.lo_hz = 2435.5e6;
    dcfg.open_db = 10.0f;
    dcfg.strong_db = 14.0f;
    dcfg.max_us = 1600.0;
    dcfg.dual_rx = 1;
    det = esb_detect_new(&dcfg, on_burst, &dh);
    assert(det != NULL);

    uint32_t slice[ESB_SLICE_SAMPLES];
    uint64_t seq = 0;
    for (; seq < 260; seq++) {
        for (int i = 0; i < 1024; i += 2) {
            for (int k = 0; k < 2; k++) {
                slice[2 * i + k]     = pack14(rand_gauss() * 20.0f, rand_gauss() * 20.0f);
                slice[2 * i + 2 + k] = pack14(rand_gauss() * 20.0f, rand_gauss() * 20.0f);
            }
        }
        esb_detect_slice(det, seq, slice);
    }

    /* 2a. Adjacent focused FHSS channels (8, 9, 10) with strong 2M-like signal on ch 9:
     * ESB_TLOCK_FULL spawns ghosts on ch 8/10; ESB_TLOCK_SAFE keeps ch 8 == 0 && ch 10 == 0! */
    double f9 = (2409e6 - dcfg.lo_hz) / dcfg.fs;
    memset(&dh, 0, sizeof(dh));
    esb_detect_set_focus(det, (1ull << 8) | (1ull << 9) | (1ull << 10), 0);
    esb_detect_set_target_lock(det, ESB_TLOCK_SAFE);
    for (int s = 0; s < 40; s++, seq++) {
        for (int i = 0; i < 1024; i += 2) {
            for (int k = 0; k < 2; k++) {
                double t = (double)(seq * 1024ull + (uint64_t)(i + k));
                float re = rand_gauss() * 20.0f, im = rand_gauss() * 20.0f;
                if (s >= 2 && s < 18) {
                    /* Modulated +-320 kHz GFSK-like FM on ch 9 (f_mod=400 kHz, beta=320/400=0.8 rad) */
                    double ph = 6.283185307179586 * f9 * t + 0.8 * sin(6.283185307179586 * 0.005 * t);
                    re += 1400.0f * (float)cos(ph);
                    im += 1400.0f * (float)sin(ph);
                }
                slice[2 * i + k]     = pack14(re, im);
                slice[2 * i + 2 + k] = pack14(re, im);
            }
        }
        esb_detect_slice(det, seq, slice);
    }
    assert(dh.ch_cnt[9] >= 1);
    assert(dh.ch_cnt[8] == 0);
    assert(dh.ch_cnt[10] == 0);

    /* 2b. Weak locked ch 42 (+16 dB) next to strong UNRELATED unfocused ch 43 (+28 dB):
     * suppressed in ESB_TLOCK_OFF, preserved in ESB_TLOCK_SAFE! */
    double f42 = (2442e6 - dcfg.lo_hz) / dcfg.fs;
    double f43 = (2443e6 - dcfg.lo_hz) / dcfg.fs;
    for (int mode = 0; mode < 2; mode++) {
        memset(&dh, 0, sizeof(dh));
        esb_detect_set_focus(det, (1ull << 42), 0); /* ONLY ch 42 is focused! */
        esb_detect_set_target_lock(det, mode ? ESB_TLOCK_SAFE : ESB_TLOCK_OFF);
        for (int s = 0; s < 36; s++, seq++) {
            for (int i = 0; i < 1024; i += 2) {
                for (int k = 0; k < 2; k++) {
                    double t = (double)(seq * 1024ull + (uint64_t)(i + k));
                    float re = rand_gauss() * 20.0f, im = rand_gauss() * 20.0f;
                    if (s >= 2 && s < 14) {
                        re += 160.0f * (float)cos(6.283185307179586 * f42 * t)
                            + 900.0f * (float)cos(6.283185307179586 * f43 * t);
                        im += 160.0f * (float)sin(6.283185307179586 * f42 * t)
                            + 900.0f * (float)sin(6.283185307179586 * f43 * t);
                    }
                    slice[2 * i + k]     = pack14(re, im);
                    slice[2 * i + 2 + k] = pack14(re, im);
                }
            }
            esb_detect_slice(det, seq, slice);
        }
        if (mode == 0)
            assert(dh.ch_cnt[42] == 0);
        else
            assert(dh.ch_cnt[42] >= 1);
    }
    esb_detect_free(det);

    /* ---- 3. esb_track_focus_mask 1-hit bleed & stale (>45 s) pruning ---- */
    struct esb_track_cfg tcfg;
    esb_track_cfg_default(&tcfg);
    struct esb_tracker *trk = esb_track_new(&tcfg);
    assert(trk != NULL);
    struct esb_packet pkt;
    struct esb_rx_meta meta;
    memset(&pkt, 0, sizeof(pkt));
    memset(&meta, 0, sizeof(meta));
    const uint8_t tgt[5] = { 0xa1, 0xb2, 0xc3, 0xd4, 0x01 };
    memcpy(pkt.addr, tgt, 5);
    pkt.addr_len = 5; pkt.crc_len = 2; pkt.kind = ESB_EXT9; pkt.payload_len = 32;
    meta.rate_bps = 2000000;

    /* Stale channel 62: 6 hits at t=20 s */
    for (int i = 0; i < 6; i++) {
        meta.t_ns = 20000000000ull + (uint64_t)i * 1000000ull;
        meta.channel = 62;
        esb_track_add(trk, &pkt, &meta);
    }
    /* Active channels 12 & 23 (10 hits @ t=100 s) and high-band ch 72 (4 hits @ t=95 s) */
    for (int i = 0; i < 10; i++) {
        meta.t_ns = 100000000000ull + (uint64_t)i * 1000000ull;
        meta.channel = 12; esb_track_add(trk, &pkt, &meta);
        meta.channel = 23; esb_track_add(trk, &pkt, &meta);
    }
    for (int i = 0; i < 4; i++) {
        meta.t_ns = 95000000000ull + (uint64_t)i * 1000000ull;
        meta.channel = 72; esb_track_add(trk, &pkt, &meta);
    }
    /* 1-hit adjacent bleed on ch 13 at t=100 s */
    meta.t_ns = 100000000000ull;
    meta.channel = 13;
    esb_track_add(trk, &pkt, &meta);

    uint64_t flo = 0, fhi = 0;
    assert(esb_track_focus_mask(trk, tgt, 4, &flo, &fhi) == 1);
    assert(flo == ((1ull << 12) | (1ull << 23))); /* ch 13 (1-hit bleed) & ch 62 (stale 80s) excluded! */
    assert(fhi == (1ull << (72 - 64)));

    /* Newly rotated FHSS hop on ch 25 gets 2 hits at t=101 s -> immediately included! */
    for (int i = 0; i < 2; i++) {
        meta.t_ns = 101000000000ull + (uint64_t)i * 1000000ull;
        meta.channel = 25;
        esb_track_add(trk, &pkt, &meta);
    }
    assert(esb_track_focus_mask(trk, tgt, 4, &flo, &fhi) == 1);
    assert(flo == ((1ull << 12) | (1ull << 23) | (1ull << 25)));
    assert(fhi == (1ull << (72 - 64)));

    /* Fallback safety: if all multi-hit channels are stale (>45s) and only 1-hit ch 30 is fresh,
     * esb_track_focus_mask must NEVER return an empty mask. */
    meta.t_ns = 200000000000ull;
    meta.channel = 30;
    esb_track_add(trk, &pkt, &meta);
    assert(esb_track_focus_mask(trk, tgt, 4, &flo, &fhi) == 1);
    assert((flo | fhi) != 0);
    esb_track_free(trk);

    /* ---- 4. esb_pipe target_lock: high-SNR uses ddc_fast, weak-SNR keeps ddc_mrc ---- */
    const double fs = 80e6, lo_hz = 2435.5e6;
    const int n_slices = 2200; /* 28.16 ms @ 80 Msps dual-RX */
    const int total_samp = n_slices * 1024;
    float *p0i = calloc((size_t)total_samp, sizeof(float));
    float *p0q = calloc((size_t)total_samp, sizeof(float));
    float *p1i = calloc((size_t)total_samp, sizeof(float));
    float *p1q = calloc((size_t)total_samp, sizeof(float));
    uint8_t *ring_slices = malloc((size_t)n_slices * ESB_SLICE_BYTES);
    uint32_t *ring_ctrl = malloc((size_t)n_slices * sizeof(uint32_t));
    assert(p0i && p0q && p1i && p1q && ring_slices && ring_ctrl);

    uint8_t fbits[512];
    uint8_t pay[32];
    for (int i = 0; i < 32; i++) pay[i] = (uint8_t)('A' + (i % 26));
    for (int strong_case = 0; strong_case < 2; strong_case++) {
        for (int i = 0; i < total_samp; i++) {
            p0i[i] = rand_gauss() * 140.0f; p0q[i] = rand_gauss() * 140.0f;
            p1i[i] = rand_gauss() * 140.0f; p1q[i] = rand_gauss() * 140.0f;
        }
        /* In 1.875 MHz ch BW out of 80 Msps (noise sigma=140 -> ch floor ~919):
         * 32B 2M packets (~172 us = ~3.4 looks @ 51.2 us/look) ensure >= 2 active looks:
         * Strong: amp=2200 (~+37 dB -> ddc_fast); Weak: amp=135 (~+13.0 dB < +15 dB -> ddc_mrc). */
        float amp = strong_case ? 2200.0f : 135.0f;
        for (int k = 0; k < 6; k++) {
            uint8_t pp[32];
            memcpy(pp, pay, 32);
            pp[31] = (uint8_t)('0' + k);
            int nb = build_esb_frame(fbits, tgt, pp, 32, k & 3);
            mix_gfsk_dual(p0i, p0q, p1i, p1q, total_samp, fs, lo_hz, 20,
                          0.004 + k * 0.0035, fbits, nb, amp, amp, 1.57);
        }
        pack_ring_dual(ring_slices, ring_ctrl, n_slices, p0i, p0q, p1i, p1q);

        uint64_t completed = (uint64_t)n_slices;
        struct esb_ring_view rv = {
            .completed = &completed, .ctrl = ring_ctrl, .slices = ring_slices,
            .n_slices = (uint32_t)n_slices + 128u, .slots = 64, .final = 1, .dual_rx = 1,
        };
        struct esb_pipe_cfg pcfg;
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.fs = fs; pcfg.lo_hz = lo_hz; pcfg.workers = 2; pcfg.pump_cpu = -1;
        pcfg.dual_rx = 1; pcfg.follow = 1; pcfg.rate_mask = ESB_RATE_MASK_2M;
        esb_scan_cfg_default(&pcfg.scan);
        esb_track_cfg_default(&pcfg.track);
        pcfg.include_payload = 1;
        pcfg.drop_s = 0.5; /* live-mode rules enabled */

        struct esb_pipe *pipe = esb_pipe_new(&pcfg, &rv, NULL, NULL, NULL);
        assert(pipe != NULL);
        esb_pipe_set_target_focus(pipe, "a1b2c3d4", 1ull << 20, 0);
        assert(esb_pipe_start(pipe, 0, 1000000000ull) == 0);
        esb_pipe_drain(pipe, (uint64_t)n_slices);

        struct esb_pipe_stats st;
        esb_pipe_stats(pipe, &st);
        assert(st.bursts == 6);
        assert(st.bursts_dropped == 0);
        if (strong_case) {
            assert(st.packets == 6);
            assert(st.ddc_fast == 6);
        } else {
            assert(st.packets >= 5);
            assert(st.ddc_mrc >= 5);
        }
        esb_pipe_free(pipe);
    }

    free(p0i); free(p0q); free(p1i); free(p1q);
    free(ring_slices); free(ring_ctrl);
    puts("OK");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'focus_cleanup_unit.c'
            exe = Path(tmp) / 'focus_cleanup_unit'
            src.write_text(harness)
            base_cmd = [
                cc, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                f'-I{ESB_SRC}', f'-I{ROOT / "services/common/src"}',
                f'-I{ROOT / "services/common/third_party/minmea"}',
                str(src),
                str(ESB_SRC / 'esb_pipe.c'), str(ESB_SRC / 'esb_detect.c'),
                str(ESB_SRC / 'esb_ddc.c'), str(ESB_SRC / 'esb_demod.c'),
                str(ESB_SRC / 'esb_proto.c'), str(ESB_SRC / 'esb_track.c'),
                str(ESB_SRC / 'esb_capture.c'), str(ESB_SRC / 'esb_rc.c'),
                str(ESB_SRC / 'rc_gfsk.c'), str(ESB_SRC / 'rc_cc2500_ext.c'),
                str(ESB_SRC / 'rc_spektrum.c'),
                str(ROOT / 'services/common/src/aoa.c'),
                str(ROOT / 'services/common/src/gps.c'),
                str(ROOT / 'services/common/third_party/minmea/minmea.c'),
                '-lm', '-pthread', '-o', str(exe),
            ]
            res = subprocess.run([*base_cmd, '-fsanitize=address,undefined', '-fno-sanitize-recover=all'],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                res = subprocess.run(base_cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('OK', run.stdout)

    def test_rolling_discovery_and_q_hi_q_lo_decoupling_under_asan(self):
        """White-box ASan+UBSan verification of esb_pipe.c internals:
        1. Rolling sub-band discovery keeps tracked channels ALWAYS focused (tracking=1, never (0,0)),
           sweeps all usable untracked channels across lo (0..63) and hi (64..125) in <=7-ch slices,
           backpressure-defers when q_hi >= 4, and probes chronic dead_ch at 1-in-4 sweeps.
        2. Target-lock mode runs lightweight backpressure-gated rolling probes without dropping
           locked channels or promoting probe bursts into q_hi.
        3. q_lo bursts NEVER inflate p->q_depth (which stores q_hi_count only), NEVER promote into
           q_hi when q_hi_count > 0, stay capped at Q_LO_LIVE_MAX=8, and use fast single-path DDC
           unless q_hi is idle AND SNR < +11 dB."""
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if not cc:
            self.skipTest('no C compiler found')
        harness = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esb_pipe.c"

int main(void)
{
    uint64_t completed = 0;
    uint32_t ctrl[64] = { 0 };
    uint8_t *slices = calloc(64, ESB_SLICE_BYTES);
    assert(slices != NULL);

    struct esb_ring_view rv = {
        .completed = &completed, .ctrl = ctrl, .slices = slices,
        .n_slices = 64, .slots = 16, .final = 0, .dual_rx = 1,
    };
    struct esb_pipe_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.fs = 80e6;
    cfg.lo_hz = 2462.5e6; /* spans lo + hi channels (ch ~27..98) */
    cfg.workers = 1;
    cfg.pump_cpu = -1;
    cfg.dual_rx = 1;
    cfg.follow = 1;
    cfg.rate_mask = ESB_RATE_MASK_ALL;
    esb_scan_cfg_default(&cfg.scan);
    esb_track_cfg_default(&cfg.track);
    cfg.drop_s = 0.5; /* live mode */
    for (int c = 30; c <= 85; c++)
        cfg.chan_mask[c >> 3] |= (uint8_t)(1u << (c & 7));

    struct esb_pipe *p = esb_pipe_new(&cfg, &rv, NULL, NULL, NULL);
    assert(p != NULL);

    /* Mark ch 40 (lo) and ch 70 (hi) as active tracked channels; mark ch 45 as chronic dead_ch. */
    const int64_t fs_i = (int64_t)llround(cfg.fs);
    int64_t t_now = 10 * fs_i;
    atomic_store(&p->ch_last_pkt[40], t_now);
    atomic_store(&p->ch_win_bursts[40], 20);
    atomic_store(&p->ch_win_pkts[40], 40);
    atomic_store(&p->ch_last_pkt[70], t_now);
    atomic_store(&p->ch_win_bursts[70], 20);
    atomic_store(&p->ch_win_pkts[70], 40);

    atomic_store(&p->ch_last_pkt[45], INT64_MIN / 2);
    atomic_store(&p->ch_win_bursts[45], 64);
    atomic_store(&p->ch_win_pkts[45], 0);

    /* 1. Rolling discovery sweeps all non-dead usable channels (both lo and hi) in <=7-ch slices,
     *    keeping tracking==1 at all times and visiting dead_ch ch 45 strictly 1-in-4 sweeps. */
    uint64_t seen_lo = 0, seen_hi = 0;
    int dead45_hits = 0;
    follow_tick(p, t_now); /* initializes follow_next_scan */
    assert(atomic_load(&p->tracking) == 1);

    for (int step = 0; step < 36; step++) {
        t_now += (int64_t)llround(0.90 * cfg.fs);
        atomic_store(&p->ch_last_pkt[40], t_now);
        atomic_store(&p->ch_last_pkt[70], t_now);
        follow_tick(p, t_now);
        assert(atomic_load(&p->tracking) == 1);
        int cnt = __builtin_popcountll(p->follow_probe_lo) + __builtin_popcountll(p->follow_probe_hi);
        assert(cnt > 0 && cnt <= FOLLOW_PROBE_SLICE_MAX);
        assert((p->follow_probe_lo & (1ull << 40)) == 0);
        assert((p->follow_probe_hi & (1ull << (70 - 64))) == 0);
        seen_lo |= p->follow_probe_lo;
        seen_hi |= p->follow_probe_hi;
        if ((p->follow_probe_lo >> 45) & 1ull)
            dead45_hits++;
    }
    /* Every non-tracked usable channel in [30..85] was visited (both lo and hi)! */
    uint64_t ulo = 0, uhi = 0;
    esb_detect_usable_mask(p->det, &ulo, &uhi);
    uint64_t exp_lo = ulo & ~(1ull << 40);
    uint64_t exp_hi = uhi & ~(1ull << (70 - 64));
    assert((seen_lo & exp_lo) == exp_lo);
    assert((seen_hi & exp_hi) == exp_hi);
    /* dead_ch ch 45 was probed > 0 times (recovery works) and far less than non-dead (~1-in-4)! */
    assert(dead45_hits >= 1 && dead45_hits <= 2);

    /* 2. Backpressure-deferral: when q_depth >= 4, follow_tick must defer without advancing cursor. */
    t_now += (int64_t)llround(1.0 * cfg.fs);
    atomic_store(&p->ch_last_pkt[40], t_now);
    atomic_store(&p->ch_last_pkt[70], t_now);
    int cur_before = p->follow_probe_cursor;
    atomic_store(&p->q_depth, 4);
    follow_tick(p, t_now);
    assert(p->follow_probe_cursor == cur_before);
    assert(p->follow_probe_until <= t_now);
    atomic_store(&p->q_depth, 0);

    /* 3. Target-lock mode runs rolling probes when q_hi < 3 without dropping tracking=1. */
    esb_pipe_set_target_focus(p, "a1b2c3d4", (1ull << 40), (1ull << (70 - 64)));
    atomic_store(&p->target_last_pkt, t_now);
    follow_tick(p, t_now); /* arm target_probe_next */
    t_now += (int64_t)llround(1.0 * cfg.fs);
    atomic_store(&p->target_last_pkt, t_now);
    follow_tick(p, t_now);
    assert(atomic_load(&p->tracking) == 1);
    int tpc = __builtin_popcountll(p->target_probe_lo) + __builtin_popcountll(p->target_probe_hi);
    assert(tpc > 0 && tpc <= FOLLOW_PROBE_SLICE_MAX);
    assert((p->target_probe_lo & (1ull << 40)) == 0);
    assert((p->target_probe_hi & (1ull << (70 - 64))) == 0);

    /* 4. q_hi / q_lo decoupling:
     *    - Enqueue 1 productive burst into q_hi -> q_hi_count == 1, q_depth == 1.
     *    - Enqueue 16 strong non-productive bursts -> NEVER promote into q_hi, q_lo capped at
     *      Q_LO_LIVE_MAX (8), and p->q_depth MUST remain 1 (NOT 9)! */
    esb_pipe_set_target_focus(p, "", 0, 0);
    struct esb_burst b_hi = {
        .channel = 40, .first = t_now - 100000, .last = t_now,
        .power = 5000.0f, .floor = 100.0f,
        .p0 = 5000.0f, .p1 = 5000.0f, .min_p0 = 4000.0f, .min_p1 = 4000.0f,
    };
    on_burst(p, &b_hi);
    assert(p->q_hi_count == 1);
    assert(atomic_load(&p->q_depth) == 1);

    for (int i = 0; i < 16; i++) {
        struct esb_burst b_lo = {
            .channel = 50 + (i % 6), .first = t_now - 100000, .last = t_now,
            .power = 2000.0f, .floor = 100.0f,
            .p0 = 2000.0f, .p1 = 1500.0f, .min_p0 = 1500.0f, .min_p1 = 1000.0f,
        };
        on_burst(p, &b_lo);
    }
    assert(p->q_hi_count == 1);                 /* ZERO promotion into q_hi when q_hi > 0! */
    assert(p->q_lo_count == Q_LO_LIVE_MAX);     /* q_lo strictly capped at 8! */
    assert(atomic_load(&p->q_depth) == 1);      /* q_depth reflects q_hi_count ONLY! */

    /* 5. burst_rx_mode for non-productive q_lo bursts vs weak/strong target-locked bursts */
    struct esb_burst b_weak = {
        .channel = 52, .first = t_now - 100000, .last = t_now,
        .power = 800.0f, .floor = 100.0f,
        .p0 = 800.0f, .p1 = 700.0f, .min_p0 = 600.0f, .min_p1 = 500.0f,
    };
    /* q_depth == 1 (not idle): q_lo weak burst -> single-path! */
    assert(burst_rx_mode(p, &b_weak, 1) == ESB_DDC_PATH0);
    /* q_depth == 0 (idle) & weak (< +11 dB): q_lo weak burst -> full MRC! */
    atomic_store(&p->q_depth, 0);
    assert(burst_rx_mode(p, &b_weak, 1) == ESB_DDC_MRC);
    /* q_depth == 0 (idle) & moderate (>= +11 dB): q_lo burst -> single-path! */
    struct esb_burst b_med = b_weak;
    b_med.p0 = 1500.0f; b_med.min_p0 = 1000.0f;
    assert(burst_rx_mode(p, &b_med, 1) == ESB_DDC_PATH0);

    /* Target-locked weak burst stays MRC even under heavy load (q_depth == 10),
     * while target-locked strong burst (>= +15 dB avg, >= +11 dB min) uses fast single-path! */
    esb_pipe_set_target_focus(p, "a1b2c3d4", (1ull << 40), 0);
    atomic_store(&p->q_depth, 10);
    struct esb_burst b_tl_weak = b_weak;
    b_tl_weak.channel = 40;
    assert(burst_rx_mode(p, &b_tl_weak, 0) == ESB_DDC_MRC);
    struct esb_burst b_tl_strong = b_hi;
    b_tl_strong.channel = 40;
    assert(burst_rx_mode(p, &b_tl_strong, 0) == ESB_DDC_PATH0);

    esb_pipe_free(p);
    free(slices);
    puts("OK");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'rolling_decouple_unit.c'
            exe = Path(tmp) / 'rolling_decouple_unit'
            src.write_text(harness)
            base_cmd = [
                cc, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                f'-I{ESB_SRC}', f'-I{ROOT / "services/common/src"}',
                f'-I{ROOT / "services/common/third_party/minmea"}',
                str(src),
                str(ESB_SRC / 'esb_detect.c'), str(ESB_SRC / 'esb_ddc.c'),
                str(ESB_SRC / 'esb_demod.c'), str(ESB_SRC / 'esb_proto.c'),
                str(ESB_SRC / 'esb_track.c'), str(ESB_SRC / 'esb_capture.c'),
                str(ESB_SRC / 'esb_rc.c'), str(ESB_SRC / 'rc_gfsk.c'),
                str(ESB_SRC / 'rc_cc2500_ext.c'), str(ESB_SRC / 'rc_spektrum.c'),
                str(ROOT / 'services/common/src/aoa.c'),
                str(ROOT / 'services/common/src/gps.c'),
                str(ROOT / 'services/common/third_party/minmea/minmea.c'),
                '-lm', '-pthread', '-o', str(exe),
            ]
            res = subprocess.run([*base_cmd, '-fsanitize=address,undefined', '-fno-sanitize-recover=all'],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                res = subprocess.run(base_cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('OK', run.stdout)


# ---- 2. Wideband Replay Tests (Real Hardware Modulation & Protocol Validation) --------------

@unittest.skipIf(np is None, 'needs numpy')
@unittest.skipUnless(ESB_BIN.is_file(), f'build {ESB_BIN} first (uv run services/esb/build.py host)')
class WidebandReplayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-esb-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def make_scene(self, dur_s=0.04, fs=160e6, noise_amp=0.004, seed=42):
        rng = np.random.default_rng(seed)
        n = ((int(round(dur_s * fs)) + 2047) // 2048) * 2048
        noise = (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)
        return (noise_amp / np.sqrt(2.0)) * noise

    def test_all_three_rates_real_deviations_and_250k_32byte_max_length(self):
        """All 3 rates with real nRF24L01+ deviations (+-160/160/320 kHz), including a full 32B
        250 kbps packet (1,316 us long, which the original 400 us cap truncated) and ch 115 above ISM."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.03, fs=fs)

        cases = [
            (bytes.fromhex('a1b2c3d4e5'), b'2M-fast-pkt!', 2_000_000, [10, 76], [0.002, 0.005]),
            (bytes.fromhex('1122334455'), b'1M-standard',  1_000_000, [40, 115], [0.008, 0.011]),
            (bytes.fromhex('e7d3f03577'), bytes(range(32)),  250_000, [2, 82], [0.014, 0.019]),
        ]
        for addr, pay, rate, chs, times in cases:
            for idx, (ch, t_s) in enumerate(zip(chs, times)):
                bits = esb_frame_bits(addr, pay, pid=idx & 3, no_ack=1, crc_len=2, enhanced=True)
                iq = gfsk_modulate(bits, fs, rate)  # real nRF24L01+ deviation!
                mix_into_scene(scene, iq, t_s, fs, ch, lo, amp=0.18, cfo_hz=15e3)

        iq_path = self.tmp / 'rates.iq'
        pcap_path = self.tmp / 'rates.pcap'
        json_path = self.tmp / 'rates.json'
        iq_path.write_bytes(pack_raw14(scene))

        # Default includes payloads (no --payloads flag needed!)
        res = run_esb('--replay', str(iq_path), '--rate', '160', '--lo', str(int(lo)),
                      '--write', str(pcap_path), '--write-json', str(json_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = json.loads(res.stdout)
        self.assertEqual(summary['devices_confirmed'], 3, summary)
        self.assertEqual(summary['packets'], 6, summary)

        devs = {d['addr']: d for d in json.loads(json_path.read_text())['devices']}
        self.assertEqual(set(devs.keys()), {'a1b2c3d4e5', '1122334455', 'e7d3f03577'})
        self.assertEqual(devs['e7d3f03577']['rate_bps'], 250_000)
        self.assertEqual(devs['e7d3f03577']['last_payload'], bytes(range(32)).hex())
        self.assertEqual(sorted(devs['1122334455']['channels']), [40, 115])

        recs = parse_pcap(pcap_path.read_bytes())
        self.assertEqual(len(recs), 6)
        by_addr = {r['addr']: r for r in recs}
        self.assertEqual(by_addr['e7d3f03577']['payload_len'], 32)
        self.assertEqual(by_addr['e7d3f03577']['payload'], bytes(range(32)).hex())

    def test_unwhitened_all_zero_payload_with_cfo_decodes_cleanly(self):
        """2-means rail-midpoint CFO handles 95%-zero unwhitened payloads (where mean CFO fails)."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.02, fs=fs)
        addr = bytes.fromhex('0000120001')
        zero_pay = bytes(32)
        for idx, (rate, ch, t_s) in enumerate([
            (2_000_000, 12, 0.002), (2_000_000, 12, 0.005),
            (1_000_000, 50, 0.009), (1_000_000, 50, 0.013),
        ]):
            bits = esb_frame_bits(addr, zero_pay, pid=idx & 3, no_ack=0, crc_len=2, enhanced=True)
            iq = gfsk_modulate(bits, fs, rate)
            mix_into_scene(scene, iq, t_s, fs, ch, lo, amp=0.18, cfo_hz=60e3)
        iq_path = self.tmp / 'zeros.iq'
        iq_path.write_bytes(pack_raw14(scene))
        res = run_esb('--replay', str(iq_path), '--rate', '160', '--lo', str(int(lo)))
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertEqual(s['packets'], 4, s)
        self.assertEqual(s['devices_confirmed'], 2, s)

    def test_broadband_wifi_interferer_rejected_without_flooding_bursts(self):
        """A 20 MHz broadband Wi-Fi burst produces 0 fake ESB bursts and does not block real ESB packets."""
        fs, lo = 160e6, 2462.5e6
        base = self.make_scene(dur_s=0.02, fs=fs)
        # Synthesize a 20 MHz broadband burst centered at 2412 MHz (Wi-Fi ch 1: 2402..2422 MHz) for 400 us.
        rng = np.random.default_rng(7)
        wifi_n = int(round(0.0004 * fs))
        spec = np.zeros(wifi_n, dtype=np.complex64)
        freqs = np.fft.fftfreq(wifi_n, d=1.0 / fs)
        band = np.abs(freqs - (2412e6 - lo)) <= 9.5e6
        spec[band] = (rng.standard_normal(np.count_nonzero(band))
                      + 1j * rng.standard_normal(np.count_nonzero(band))).astype(np.complex64)
        wifi_iq = np.fft.ifft(spec).astype(np.complex64)
        wifi_iq *= 0.25 / (np.sqrt(np.mean(np.abs(wifi_iq) ** 2)) + 1e-12)
        start = int(round(0.003 * fs))

        wifi_only = base.copy()
        wifi_only[start:start + wifi_n] += wifi_iq
        wifi_path = self.tmp / 'wifi_only.iq'
        wifi_path.write_bytes(pack_raw14(wifi_only))
        res_w = run_esb('--replay', str(wifi_path), '--rate', '160', '--lo', str(int(lo)))
        self.assertEqual(res_w.returncode, 0, res_w.stderr)
        sw = json.loads(res_w.stdout)
        self.assertEqual(sw['bursts'], 0, sw)

        # Real 2 Mbps ESB device on channel 76 alongside the 20 MHz Wi-Fi burst.
        esb_only = base.copy()
        addr = bytes.fromhex('de12ad34be')
        for idx, t_s in enumerate([0.006, 0.010]):
            bits = esb_frame_bits(addr, b'real-esb!', pid=idx, no_ack=0, crc_len=2, enhanced=True)
            iq = gfsk_modulate(bits, fs, 2_000_000)
            mix_into_scene(esb_only, iq, t_s, fs, 76, lo, amp=0.18)

        esb_path = self.tmp / 'esb_only.iq'
        esb_path.write_bytes(pack_raw14(esb_only))
        se = json.loads(run_esb('--replay', str(esb_path), '--rate', '160', '--lo', str(int(lo))).stdout)

        coex = esb_only.copy()
        coex[start:start + wifi_n] += wifi_iq
        coex_path = self.tmp / 'wifi_coex.iq'
        coex_path.write_bytes(pack_raw14(coex))
        res = run_esb('--replay', str(coex_path), '--rate', '160', '--lo', str(int(lo)))
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertEqual(s['packets'], 2, s)
        self.assertEqual(s['devices_confirmed'], 1, s)
        self.assertEqual(s['bursts'], se['bursts'], s)

    def test_capture_rates_80_and_40_msps_exact_8msps_ddc(self):
        """Cascaded half-band + 5:4 polyphase DDC produces exact 8.0 Msps at 80 and 40 Msps too."""
        addr = bytes.fromhex('c0ffee1234')
        pay = b'multi-rate'
        for fs_mhz, lo in [(80, 2440.5e6), (40, 2440.5e6)]:
            with self.subTest(fs_mhz=fs_mhz):
                fs = fs_mhz * 1e6
                scene = self.make_scene(dur_s=0.015, fs=fs)
                for idx, ch in enumerate([35, 45]):
                    bits = esb_frame_bits(addr, pay, pid=idx, no_ack=0, crc_len=2, enhanced=True)
                    iq = gfsk_modulate(bits, fs, 1_000_000)
                    mix_into_scene(scene, iq, 0.002 + idx * 0.004, fs, ch, lo, amp=0.18)
                iq_path = self.tmp / f'r{fs_mhz}.iq'
                iq_path.write_bytes(pack_raw14(scene))
                res = run_esb('--replay', str(iq_path), '--rate', str(fs_mhz), '--lo', str(int(lo)))
                self.assertEqual(res.returncode, 0, res.stderr)
                s = json.loads(res.stdout)
                self.assertEqual(s['devices_confirmed'], 1, s)
                self.assertEqual(s['packets'], 2, s)

    def test_hopping_two_hit_confirmation_and_payload_modes(self):
        """Hopping device across 4 channels is confirmed; single-hit device stays unconfirmed;
        payloads are included by default and stripped cleanly with --no-payloads."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.025, fs=fs)
        secret = b'TOP-SECRET-12345'
        dev_a = bytes.fromhex('aa11bb22cc')
        dev_b = bytes.fromhex('9988776655')

        for i, ch in enumerate([10, 35, 62, 95]):
            bits = esb_frame_bits(dev_a, secret, pid=i & 3, crc_len=2, enhanced=True)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), 0.002 + i * 0.004, fs, ch, lo, 0.16)
        # Single-hit device B
        bits_b = esb_frame_bits(dev_b, secret, pid=0, crc_len=2, enhanced=True)
        mix_into_scene(scene, gfsk_modulate(bits_b, fs, 2_000_000), 0.020, fs, 50, lo, 0.16)

        iq_path = self.tmp / 'hop.iq'
        pcap_def = self.tmp / 'hop_def.pcap'
        json_def = self.tmp / 'hop_def.json'
        pcap_strip = self.tmp / 'hop_strip.pcap'
        json_strip = self.tmp / 'hop_strip.json'
        iq_path.write_bytes(pack_raw14(scene))

        # 1. Default mode: payloads INCLUDED in PCAP and JSON
        res = run_esb('--replay', str(iq_path), '--write', str(pcap_def), '--write-json', str(json_def))
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertEqual(s['packets'], 5)
        self.assertEqual(s['devices_total'], 2)
        self.assertEqual(s['devices_confirmed'], 1)

        jdata = json.loads(json_def.read_text())
        self.assertEqual(len(jdata['devices']), 1)
        dev = jdata['devices'][0]
        self.assertEqual(dev['addr'], dev_a.hex())
        self.assertEqual(sorted(dev['channels']), [10, 35, 62, 95])
        self.assertEqual(dev['last_payload'], secret.hex())
        recs_def = parse_pcap(pcap_def.read_bytes())
        self.assertEqual(len(recs_def), 5)
        for r in recs_def:
            self.assertEqual(r['incl_len'], 18 + len(secret))
            self.assertEqual(r['payload'], secret.hex())

        # 2. Explicit --no-payloads: payloads STRIPPED while orig_len preserves over-the-air length
        res2 = run_esb('--replay', str(iq_path), '--no-payloads',
                       '--write', str(pcap_strip), '--write-json', str(json_strip))
        self.assertEqual(res2.returncode, 0, res2.stderr)
        dev2 = json.loads(json_strip.read_text())['devices'][0]
        self.assertNotIn('last_payload', dev2)
        self.assertNotIn(secret.hex(), json_strip.read_text())
        recs_strip = parse_pcap(pcap_strip.read_bytes())
        self.assertEqual(len(recs_strip), 5)
        for r in recs_strip:
            self.assertEqual(r['incl_len'], 18)
            self.assertEqual(r['orig_len'], 18 + len(secret))
            self.assertEqual(r['payload'], '')

    def test_real_xn297_standard_enhanced_legacy_and_crc8(self):
        """Real XN297 (0x71 0x0F 0x55 preamble, standard no-PCF + enhanced 9-bit PCF,
        plus custom crc_init/xorout clone), Legacy ShockBurst, and CRC-8."""
        fs, lo = 160e6, 2462.5e6

        # Part A: Standard XN297 + Enhanced XN297 (default init 0xB5D2) + Legacy + CRC-8
        scene = self.make_scene(dur_s=0.03, fs=fs)
        addr_xn_std = bytes.fromhex('cc8c741234')
        pay_xn_std = bytes.fromhex('0102030405060708')
        addr_xn_enh = bytes.fromhex('d1d2d3d4d5')
        pay_xn_enh = bytes.fromhex('a1a2a3a4a5a6')
        addr_leg = bytes.fromhex('f0e1d2c3b4')
        pay_leg = bytes.fromhex('1020304050607080')
        addr_c8 = bytes.fromhex('3344556677')
        pay_c8 = b'crc8!'

        for i in range(3):
            b1 = xn297_frame_bits(addr_xn_std, pay_xn_std, enhanced=False)
            mix_into_scene(scene, gfsk_modulate(b1, fs, 1_000_000), 0.002 + i * 0.002, fs, 20, lo, 0.16)
            b2 = xn297_frame_bits(addr_xn_enh, pay_xn_enh, enhanced=True, pid=i & 3, no_ack=1)
            mix_into_scene(scene, gfsk_modulate(b2, fs, 1_000_000), 0.010 + i * 0.002, fs, 30, lo, 0.16)
            b3 = esb_frame_bits(addr_leg, pay_leg, crc_len=2, enhanced=False)
            mix_into_scene(scene, gfsk_modulate(b3, fs, 1_000_000), 0.017 + i * 0.002, fs, 40, lo, 0.16)
            b4 = esb_frame_bits(addr_c8, pay_c8, pid=i & 3, crc_len=1, enhanced=True)
            mix_into_scene(scene, gfsk_modulate(b4, fs, 2_000_000), 0.024 + i * 0.0015, fs, 50, lo, 0.16)

        iq_path = self.tmp / 'proto.iq'
        json_path = self.tmp / 'proto.json'
        iq_path.write_bytes(pack_raw14(scene))

        res = run_esb('--replay', str(iq_path), '--xn297', '--legacy', '--crc8',
                      '--payloads', '--write-json', str(json_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        devs = {(d['addr'], d['kind']): d for d in json.loads(json_path.read_text())['devices']}
        self.assertIn((addr_xn_std.hex(), 'xn297'), devs)
        self.assertEqual(devs[(addr_xn_std.hex(), 'xn297')]['last_payload'], pay_xn_std.hex())
        self.assertIn((addr_xn_enh.hex(), 'xn297_esb'), devs)
        self.assertEqual(devs[(addr_xn_enh.hex(), 'xn297_esb')]['last_payload'], pay_xn_enh.hex())
        self.assertIn((addr_leg.hex(), 'legacy'), devs)
        self.assertEqual(devs[(addr_leg.hex(), 'legacy')]['last_payload'], pay_leg.hex())
        self.assertIn((addr_c8.hex(), 'esb'), devs)
        self.assertEqual(devs[(addr_c8.hex(), 'esb')]['crc_len'], 1)
        self.assertEqual(devs[(addr_c8.hex(), 'esb')]['last_payload'], pay_c8.hex())

        # Part B: Vendor clone XN297 with custom crc_init=0x1D0F and xorout=0x5A3C
        scene2 = self.make_scene(dur_s=0.015, fs=fs)
        addr_clone = bytes.fromhex('55aa123456')
        pay_clone = bytes.fromhex('cafebabe11223344')
        for i in range(3):
            bc = xn297_frame_bits(addr_clone, pay_clone, crc_init=0x1D0F, crc_xorout=0x5A3C, enhanced=False)
            mix_into_scene(scene2, gfsk_modulate(bc, fs, 1_000_000), 0.002 + i * 0.003, fs, 25, lo, 0.16)
        iq2 = self.tmp / 'clone.iq'
        j2 = self.tmp / 'clone.json'
        iq2.write_bytes(pack_raw14(scene2))
        res2 = run_esb('--replay', str(iq2), '--xn297-crc-init', '0x1D0F', '--xn297-xorout', '0x5A3C',
                       '--payloads', '--write-json', str(j2))
        self.assertEqual(res2.returncode, 0, res2.stderr)
        devs2 = json.loads(j2.read_text())['devices']
        self.assertEqual(len(devs2), 1)
        self.assertEqual(devs2[0]['addr'], addr_clone.hex())
        self.assertEqual(devs2[0]['last_payload'], pay_clone.hex())

    def test_adjacent_channel_rejection_and_iq_image_suppression(self):
        """Two simultaneous 1 Mbps bursts 2 MHz apart both decode cleanly (selectivity),
        while a -20 dB IQ mirror image is rejected cleanly."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.02, fs=fs)
        a1 = bytes.fromhex('1234567890')
        a2 = bytes.fromhex('fedcba9876')
        for i in range(2):
            b1 = esb_frame_bits(a1, b'chan-40!', pid=i)
            b2 = esb_frame_bits(a2, b'chan-42!', pid=i)
            t = 0.003 + i * 0.006
            mix_into_scene(scene, gfsk_modulate(b1, fs, 1_000_000), t, fs, 40, lo, 0.16)
            mix_into_scene(scene, gfsk_modulate(b2, fs, 1_000_000), t, fs, 42, lo, 0.16)

        # Inject a strong burst on ch 20 (LO - 42.5 MHz) with -20 dB conjugate IQ image at LO + 42.5 MHz (ch 105)
        a3 = bytes.fromhex('deadbeef01')
        strong = np.zeros_like(scene)
        for i in range(2):
            b3 = esb_frame_bits(a3, b'strong-sig', pid=i)
            mix_into_scene(strong, gfsk_modulate(b3, fs, 2_000_000), 0.013 + i * 0.0025, fs, 20, lo, 0.35)
        scene += strong + 0.10 * np.conj(strong)  # -20 dB IQ imbalance image on ch 105!

        iq_path = self.tmp / 'adj.iq'
        j_path = self.tmp / 'adj.json'
        iq_path.write_bytes(pack_raw14(scene))
        res = run_esb('--replay', str(iq_path), '--write-json', str(j_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertGreater(s['images'], 0, 'IQ image suppressor should fire on -20 dB mirror')
        devs = {d['addr']: d for d in json.loads(j_path.read_text())['devices']}
        self.assertEqual(set(devs.keys()), {a1.hex(), a2.hex(), a3.hex()})
        self.assertEqual(devs[a3.hex()]['channels'], [20])

    def test_continuous_legacy_32byte_video_and_zero_byte_acks(self):
        """Back-to-back 32-byte raw ShockBurst (no-PCF, flags=0x11) packets with non-integer
        161.25 us spacing crossing a max_us burst split all decode cleanly without duplicates,
        and 0-byte 5-byte-address ShockBurst ACKs decode as 5B plen=0 (never 4B plen=1)."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.014, fs=fs)
        addrs = [bytes.fromhex(h) for h in ('5695a9a9cc', '5695a9a9cd', '5695a9a9ce', '5695a9a9cf')]
        # 12 back-to-back 32B legacy video packets at 163.25 us spacing (exact +0.5 bit fractional
        # inter-packet phase jump, ~1.96 ms continuous stream) crossing a 1000 us max_burst_us split!
        t0 = 0.003
        for i in range(12):
            addr = addrs[i % 4]
            pay = bytes([(0x80 + i) & 0xFF] + [((i * 37 + k * 13) & 0xFF) for k in range(31)])
            bits = esb_frame_bits(addr, pay, crc_len=2, enhanced=False)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), t0 + i * 0.00016325, fs, 54, lo, 0.16)
        # 4 zero-byte 5B-address legacy ShockBurst ACKs
        for i in range(4):
            bits = esb_frame_bits(addrs[i], b'', crc_len=2, enhanced=False)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), 0.008 + i * 0.0008, fs, 54, lo, 0.16)

        iq_path = self.tmp / 'vid.iq'
        pcap_path = self.tmp / 'vid.pcap'
        iq_path.write_bytes(pack_raw14(scene))

        res = run_esb('--replay', str(iq_path), '--legacy', '--max-burst-us', '1000', '--write', str(pcap_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        recs = parse_pcap(pcap_path.read_bytes())
        vid = [r for r in recs if r['flags'] == 0x11 and r['addr_len'] == 5 and r['payload_len'] == 32]
        acks = [r for r in recs if r['flags'] == 0x11 and r['addr_len'] == 5 and r['payload_len'] == 0]
        bogus_4b = [r for r in recs if r['addr_len'] == 4 and r['addr'] == '5695a9a9']
        self.assertEqual(len(vid), 12, f'expected all 12 back-to-back 32B video packets, got {len(vid)}: {vid}')
        self.assertEqual([int(r['payload'][:2], 16) for r in sorted(vid, key=lambda x: x['ts_ns'])],
                         [0x80 + i for i in range(12)])
        self.assertEqual(len(acks), 4, f'expected 4 5B zero-byte legacy ACKs, got {acks}')
        self.assertEqual(len(bogus_4b), 0, f'0-byte ACKs leaked into 4B plen=1: {bogus_4b}')

    def test_extended_9bit_257bit_video_zero_50pct_loss(self):
        """257-bit frames ([5B addr | 1 (1b) | seq8 (8b) | 31B payload | CRC-16(297b)]) must
        decode 100% cleanly as flags=0x33 (esb9) with payload=[seq8, 31B] — eliminating the
        exact 50% CRC-16-CCITT loss when mis-checked as 256-bit Legacy ShockBurst."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.014, fs=fs)
        addrs = [bytes.fromhex(h) for h in ('5695a9a9cc', '5695a9a9cd', '5695a9a9ce', '5695a9a9cf')]
        expected = []
        t0 = 0.003
        for i in range(20):
            addr = addrs[i % 4]
            seq8 = (0xA0 + i) & 0xFF
            data31 = bytes([((i * 53 + k * 19 + 7) & 0xFF) for k in range(30)] + [0xFF if (i & 1) else 0x00])
            expected.append((addr.hex(), bytes([seq8]) + data31))
            preamble = 0xAA if (addr[0] & 0x80) else 0x55
            body = bytes_to_bits_msb(addr) + [1] + bytes_to_bits_msb(bytes([seq8]) + data31)
            assert len(body) == 40 + 257
            c = crc16_esb(body)
            bits = bytes_to_bits_msb(bytes([preamble])) + body + [(c >> b) & 1 for b in range(15, -1, -1)]
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), t0 + i * 0.000164, fs, 54, lo, 0.16)

        iq_path = self.tmp / 'ext9.iq'
        pcap_path = self.tmp / 'ext9.pcap'
        iq_path.write_bytes(pack_raw14(scene))

        res = run_esb('--replay', str(iq_path), '--legacy', '--workers', '3', '--max-burst-us', '1000',
                      '--write', str(pcap_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        recs = parse_pcap(pcap_path.read_bytes())
        # Verify strict non-decreasing PCAP timestamp order across parallel workers!
        for i in range(1, len(recs)):
            self.assertGreaterEqual(recs[i]['ts_ns'], recs[i - 1]['ts_ns'],
                                    f'out-of-order PCAP timestamps at idx {i}: {recs[i-1]["ts_ns"]} -> {recs[i]["ts_ns"]}')
        ext9 = [r for r in recs if r['flags'] == 0x33]
        leaked_11 = [r for r in recs if r['flags'] == 0x11]
        self.assertEqual(len(ext9), 20, f'expected 20/20 257-bit packets (no 50% loss), got {len(ext9)}')
        self.assertEqual(len(leaked_11), 0, f'257-bit packets leaked to flags=0x11: {leaked_11}')
        for got, (exp_addr, exp_pay) in zip(ext9, expected):
            self.assertEqual(got['addr'], exp_addr)
            self.assertEqual(got['payload_len'], 32)
            self.assertEqual(got['payload'], exp_pay.hex())

    def test_preamble_shift_ghosts_suppressed_from_pcap_and_devices(self):
        """Preamble-shifted ghosts (>>1..7 and <<1, 3B and 5B, exact and 1-bit-flipped) of an
        active confirmed device must be suppressed from both PCAP output and /api/devices,
        while legitimate sibling pipes (same 4B prefix, different LSB) pass untouched."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.025, fs=fs)
        real_cc = bytes.fromhex('5695a9a9cc')
        real_cd = bytes.fromhex('5695a9a9cd')
        ghosts = [
            bytes.fromhex('ab4a54d4e6'),  # >>1 + 1-bit flip (0xd4 -> 0x54)
            bytes.fromhex('ab4ad4d4e6'),  # exact >>1 into 0x55 preamble
            bytes.fromhex('55a56a6a73'),  # exact >>2 into 0x55 preamble
            bytes.fromhex('55a56a'),      # 3-byte truncated >>2
            bytes.fromhex('aad2b5'),      # 3-byte truncated >>3
            bytes.fromhex('aab4ad'),      # 3-byte truncated >>5
            bytes.fromhex('ad2b53539d'),  # <<1 shifted past bit 0
        ]
        # 22 real packets on 56:95:a9:a9:cc in a continuous burst (establishes confirmed parent
        # deterministically before later bursts run)
        t = 0.0025
        for i in range(22):
            pay = bytes([0x14, i & 0xFF, 0x22, 0x33, 0x44, 0x55])
            bits = esb_frame_bits(real_cc, pay, pid=i & 3, crc_len=2, enhanced=True)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), t, fs, 45, lo, 0.16)
            t += 0.00012
        # 2 real sibling pipe packets on 56:95:a9:a9:cd (must NOT be suppressed by s==8!)
        t += 0.0010
        for i in range(2):
            pay = bytes([0x14, 0x80 + i, 0x66, 0x77, 0x88, 0x99])
            bits = esb_frame_bits(real_cd, pay, pid=i & 3, crc_len=2, enhanced=True)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), t, fs, 45, lo, 0.16)
            t += 0.0005
        # Synthetic valid-CRC-16 ghost packets matching all 7 preamble-shift shadow forms
        t += 0.0005
        for i, ga in enumerate(ghosts):
            pay = bytes([0xA0 + i, 0x11, 0x22, 0x33, 0x44, 0x55])
            bits = esb_frame_bits(ga, pay, pid=i & 3, crc_len=2, enhanced=True)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), t, fs, 45, lo, 0.16)
            t += 0.0006

        iq_path = self.tmp / 'ghosts.iq'
        pcap_path = self.tmp / 'ghosts.pcap'
        json_path = self.tmp / 'ghosts.json'
        iq_path.write_bytes(pack_raw14(scene))

        res = run_esb('--replay', str(iq_path), '--legacy', '--workers', '1',
                      '--write', str(pcap_path), '--write-json', str(json_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = json.loads(res.stdout)
        recs = parse_pcap(pcap_path.read_bytes())
        devs = json.loads(json_path.read_text())['devices']

        ghost_hex = {g.hex() for g in ghosts}
        leaked_pcap = [r for r in recs if r['addr'] in ghost_hex]
        self.assertEqual(len(leaked_pcap), 0, f'preamble-shift ghosts leaked into PCAP: {leaked_pcap}')
        self.assertEqual(sum(1 for r in recs if r['addr'] == real_cc.hex()), 22)
        self.assertEqual(sum(1 for r in recs if r['addr'] == real_cd.hex()), 2,
                         'sibling pipe 56:95:a9:a9:cd was falsely suppressed!')
        self.assertEqual({d['addr'] for d in devs}, {real_cc.hex(), real_cd.hex()}, devs)
        self.assertEqual(summary['devices_total'], 2, summary)
        self.assertEqual(summary['devices_confirmed'], 2, summary)

    def test_dead_ch_idle_queue_bypass_zero_drops(self):
        """With live-mode throttling enabled (--drop-ms), a channel with >=16 zero-packet bursts
        (dead_ch=1) must NOT drop bursts while workers are idle (q_tot < 2), so a newly arriving
        ESB device on that same channel still decodes cleanly with zero dropped bursts."""
        fs, lo = 80e6, 2435e6
        scene = self.make_scene(dur_s=0.075, fs=fs)
        ch = 54  # 2454 MHz = LO + 19 MHz (cleanly inside +-36 MHz at 80 Msps)

        # 18 non-ESB narrowband CW clutter bursts spaced 3.2 ms apart -> pushes ch into dead_ch
        # while giving workers headroom to drain (q_tot < 2) even at fast replay speed.
        burst_len = int(round(0.00020 * fs))
        clutter_iq = np.ones(burst_len, dtype=np.complex64)
        for i in range(18):
            mix_into_scene(scene, clutter_iq, 0.002 + i * 0.0032, fs, ch, lo, amp=0.16)

        # Followed immediately by 2 real 2 Mbps ESB packets on the exact same dead_ch channel
        addr = bytes.fromhex('55aa778899')
        for idx in range(2):
            bits = esb_frame_bits(addr, b'wake-dead-ch', pid=idx, crc_len=2, enhanced=True)
            iq = gfsk_modulate(bits, fs, 2_000_000)
            mix_into_scene(scene, iq, 0.062 + idx * 0.004, fs, ch, lo, amp=0.16)

        iq_path = self.tmp / 'dead_ch.iq'
        iq_path.write_bytes(pack_raw14(scene))
        res = run_esb('--replay', str(iq_path), '--rate', '80', '--lo', str(int(lo)),
                      '--drop-ms', '500', '--workers', '4', '--no-follow')
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertGreaterEqual(s['bursts'], 20, s)
        self.assertEqual(s['bursts_dropped'], 0, f'idle workers dropped dead_ch bursts: {s}')
        self.assertEqual(s['packets'], 2, s)
        self.assertEqual(s['devices_confirmed'], 1, s)

    def test_noisy_gfsk_matched_filter_and_slow_rate_lpf_sensitivity(self):
        """Full-symbol Gaussian matched filter + CFO-centered pre-discriminator LPF for 1M/250k +
        live soft-bit Chase-1/2 repair decodes noisy weak-signal packets across all 3 rates."""
        fs, lo = 80e6, 2435e6
        scene = self.make_scene(dur_s=0.060, fs=fs, noise_amp=0.12, seed=71)

        # In 80 Msps noise_amp=0.12 -> in 2.64 MHz DDC passband sigma_ch ~ 0.0218:
        #   2M: 2 initial packets at 0.120 (~14.8 dB) to confirm, then 5 noisy packets at 0.095 (~12.8 dB)
        #   1M: 5 noisy packets at 0.092 (~12.5 dB) with +200 kHz CFO (5-tap CFO-centered LPF)
        #   250k: 4 noisy packets at 0.060 (~8.8 dB!) with -180 kHz CFO (9-tap CFO-centered LPF)
        a_2m = bytes.fromhex('a2b3c4d5e6')
        for idx, (t_s, amp) in enumerate([
            (0.002, 0.120), (0.004, 0.120),
            (0.006, 0.095), (0.008, 0.095), (0.010, 0.095), (0.012, 0.095), (0.014, 0.095),
        ]):
            bits = esb_frame_bits(a_2m, b'weak-2m-gfsk', pid=idx & 3, crc_len=2, enhanced=True)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), t_s, fs, 20, lo, amp=amp, cfo_hz=80e3)

        cases = [
            (bytes.fromhex('1234abcd56'), b'weak-1m-lpf!', 1_000_000, 35, 0.092,  200e3, [0.018, 0.021, 0.024, 0.027, 0.030]),
            (bytes.fromhex('f1e2d3c4b5'), b'weak-250k',      250_000, 50, 0.060, -180e3, [0.035, 0.041, 0.047, 0.053]),
        ]
        for addr, pay, rate, ch, amp, cfo, times in cases:
            for idx, t_s in enumerate(times):
                bits = esb_frame_bits(addr, pay, pid=idx & 3, crc_len=2, enhanced=True)
                iq = gfsk_modulate(bits, fs, rate)
                mix_into_scene(scene, iq, t_s, fs, ch, lo, amp=amp, cfo_hz=cfo)

        iq_path = self.tmp / 'noisy_mf.iq'
        iq_path.write_bytes(pack_raw14(scene))
        res = run_esb('--replay', str(iq_path), '--rate', '80', '--lo', str(int(lo)), '--workers', '1')
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertEqual(s['devices_confirmed'], 3, s)
        self.assertGreaterEqual(s['packets'], 12, s)
        self.assertGreater(s['chase_repaired'], 0, f'expected Chase-1/2 to repair noisy packets: {s}')

    def test_dual_rx_ortho_spatial_nulling_cochannel_interferer(self):
        """Pass-2 orthogonal-complement spatial nulling (w_perp) recovers a weak ESB signal buried
        under a +14 dB stronger co-channel directional interferer on both 80 Msps and 160 Msps."""
        addr = bytes.fromhex('9a8b7c6d5e')
        pay = b'nulled-cochan!'
        for fs_mhz, lo_hz in [(80, 2435e6), (160, 2462.5e6)]:
            with self.subTest(fs_mhz=fs_mhz):
                fs = fs_mhz * 1e6
                dur_s = 0.020
                n = ((int(round(dur_s * fs)) + 1023) // 1024) * 1024
                rng = np.random.default_rng(101 + fs_mhz)
                noise0 = (0.004 / np.sqrt(2.0)) * (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)
                noise1 = (0.004 / np.sqrt(2.0)) * (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)

                ch = 35
                # Build weak desired ESB bursts + strong (+15 dB) co-channel interferer on exact same channel!
                sig = np.zeros(n, dtype=np.complex64)
                interf = np.zeros(n, dtype=np.complex64)
                t_list = [0.003, 0.007, 0.011, 0.015]
                for idx, t_s in enumerate(t_list):
                    bits = esb_frame_bits(addr, pay, pid=idx & 3, crc_len=2, enhanced=True)
                    iq = gfsk_modulate(bits, fs, 2_000_000)
                    mix_into_scene(sig, iq, t_s, fs, ch, lo_hz, amp=0.055)
                    # Overlapping strong modulated co-channel interferer (+15 dB stronger!)
                    i_len = len(iq) + int(round(0.0001 * fs))
                    ph = 2.0 * np.pi * 120e3 / fs * np.arange(i_len, dtype=np.float64)
                    fm_int = np.exp(1j * (ph + 2.0 * np.sin(2.0 * np.pi * 90e3 / fs * np.arange(i_len)))).astype(np.complex64)
                    mix_into_scene(interf, fm_int, t_s - 0.00005, fs, ch, lo_hz, amp=0.30)

                # Different spatial steering vectors on antennas 0 & 1:
                # interferer at +0.6 rad phase shift, desired signal at +0.6 + pi rad (orthogonal!).
                a_int1 = np.exp(1j * 0.6).astype(np.complex64)
                a_sig1 = np.exp(1j * (0.6 + np.pi)).astype(np.complex64)
                p0 = noise0 + interf + sig
                p1 = noise1 + interf * a_int1 + sig * a_sig1

                iq_dual = self.tmp / f'ortho_dual_{fs_mhz}.iq'
                iq_dual.write_bytes(pack_raw14_dual(p0, p1))
                res_dual = run_esb('--replay', str(iq_dual), '--dual-rx', '--rate', str(fs_mhz), '--lo', str(int(lo_hz)))
                self.assertEqual(res_dual.returncode, 0, res_dual.stderr)
                sd = json.loads(res_dual.stdout)
                self.assertGreater(sd['ddc_ortho'], 0, f'expected Pass-2 w_perp fallback: {sd}')
                self.assertEqual(sd['packets'], 4, f'w_perp should recover all 4 buried packets: {sd}')
                self.assertEqual(sd['devices_confirmed'], 1, sd)

                # Sanity check: single-RX path 0 alone is completely jammed (0 packets!)
                iq_s0 = self.tmp / f'ortho_s0_{fs_mhz}.iq'
                iq_s0.write_bytes(pack_raw14(p0))
                res_s0 = run_esb('--replay', str(iq_s0), '--single-rx', '--rate', str(fs_mhz), '--lo', str(int(lo_hz)))
                self.assertEqual(res_s0.returncode, 0, res_s0.stderr)
                ss = json.loads(res_s0.stdout)
                self.assertEqual(ss['packets'], 0, f'single-RX should be jammed by +15 dB interferer: {ss}')

    def test_focused_continuous_max_looks_split_over_moderate_wifi(self):
        """A continuous 9 ms 2 Mbps video dwell (straddling 2x max_looks=3.2 ms splits)
        overlapping a 20 MHz Wi-Fi OFDM frame at ~+9 dB SIR must NEVER be assassinated on
        max_looks re-open (verifies esb_open.continued=1 preserves WIDE_OPEN_RATIO=4.0f)."""
        fs, lo = 80e6, 2435.5e6
        dur_s = 0.024
        scene = self.make_scene(dur_s=dur_s, fs=fs, noise_amp=0.006, seed=91)
        ch = 24  # Inside Wi-Fi ch 1/6 overlap (2424 MHz)
        addr = bytes.fromhex('a1b2c3d4e5')

        # 1. Start continuous 9 ms stream (50 back-to-back 31B 2 Mbps packets) at t = 4 ms
        #    (1 ms before Wi-Fi starts at t = 5 ms so burst opens cleanly and hits max_looks
        #    at t = 7.2 ms and t = 10.4 ms right inside the active 20 MHz Wi-Fi frame!).
        rng = np.random.default_rng(92)
        w0 = int(round(0.005 * fs))
        w1 = int(round(0.018 * fs))
        wn = w1 - w0
        raw_w = (rng.standard_normal(wn) + 1j * rng.standard_normal(wn)).astype(np.complex64)
        spec = np.fft.fft(raw_w)
        freqs = np.fft.fftfreq(wn, d=1.0 / fs)
        f_center = (2400e6 + ch * 1e6) - lo
        spec[np.abs(freqs - f_center) > 10e6] = 0
        # Normalize flat 20 MHz Wi-Fi to 0.088 per-1.875MHz RMS, then apply a realistic -14 dB
        # multipath fade on ch 24 (+-1.5 MHz) so in-channel 2M GFSK SIR is +21 dB while the FFT
        # detector sees ratio[ch]/med ~ 5.2x (strictly between WIDE_OPEN_RATIO=4.0x and
        # WIDE_SPIKE_RATIO_FOCUSED=6.3x — a fresh burst cannot open, so survival across max_looks
        # splits strictly requires esb_open.continued=1!).
        wifi_flat = np.fft.ifft(spec).astype(np.complex64)
        scale = (0.088 * np.sqrt(20.0 / 1.875)) / np.sqrt(np.mean(np.abs(wifi_flat) ** 2))
        spec[np.abs(freqs - f_center) <= 1.5e6] *= 0.20
        wifi_rf = (np.fft.ifft(spec) * scale).astype(np.complex64)
        scene[w0:w1] += wifi_rf

        n_stream = 50
        for k in range(n_stream):
            pay = bytes([k & 0xff]) + f'strm{k:03d}'.encode().ljust(30, b'V')
            bits = esb_frame_bits(addr, pay, pid=k & 3, crc_len=2, enhanced=True)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), 0.004 + k * 0.00018, fs, ch, lo, amp=0.20)

        iq_path = self.tmp / 'max_looks_wifi.iq'
        iq_path.write_bytes(pack_raw14(scene))
        res = run_esb('--replay', str(iq_path), '--rate', '80', '--lo', str(int(lo)), '--workers', '1')
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertGreaterEqual(s['bursts'], 3, f'expected >=3 max_looks-split bursts: {s}')
        self.assertGreaterEqual(s['packets'], 48, f'max_looks split over Wi-Fi lost packets: {s}')

    def test_short_burst_zero_yield_ble_throttle_preserves_vtx_and_hid(self):
        """Per-channel <600 us short-burst yield tracker must:
        (a) throttle zero-yield <600 us BLE/clutter bursts on a productive VTX channel even when q_hi < 6,
            while decoding 100% of >=1 ms VTX bursts on that exact same channel; and
        (b) keep 0% drops and 100% decode on a productive HID channel whose <600 us bursts carry ESB packets."""
        fs, lo = 80e6, 2435.5e6

        # (a) Productive VTX channel (ch 26) flooded with 96 short (320 us) non-ESB clutter bursts
        # (enough headroom past the 32-burst completion warmup for async 4-worker replay pipelines)
        scene_vtx = self.make_scene(dur_s=0.118, fs=fs, noise_amp=0.008, seed=93)
        ch_vtx = 26
        addr_vtx = bytes.fromhex('c1d2e3f405')
        pkt_idx = 0

        def inject_vtx_dwell(t0):
            nonlocal pkt_idx
            for k in range(8):
                pay = bytes([pkt_idx & 0xff]) + f'vtx{pkt_idx:03d}'.encode().ljust(30, b'D')
                bits = esb_frame_bits(addr_vtx, pay, pid=pkt_idx & 3, crc_len=2, enhanced=True)
                mix_into_scene(scene_vtx, gfsk_modulate(bits, fs, 2_000_000), t0 + k * 0.00018, fs, ch_vtx, lo, amp=0.18)
                pkt_idx += 1

        # Establish productive channel with initial 1.44 ms VTX dwell, then flood 96x 320 us non-ESB bursts
        inject_vtx_dwell(0.002)
        clut_len = int(round(0.00032 * fs))
        clut_iq = np.ones(clut_len, dtype=np.complex64)
        for i in range(96):
            mix_into_scene(scene_vtx, clut_iq, 0.006 + i * 0.0010, fs, ch_vtx, lo, amp=0.18)
        # Follow with two more >=1 ms VTX dwells after short-burst throttle has engaged
        inject_vtx_dwell(0.105)
        inject_vtx_dwell(0.111)

        iq_vtx = self.tmp / 'ble_vtx.iq'
        iq_vtx.write_bytes(pack_raw14(scene_vtx))
        res_vtx = run_esb('--replay', str(iq_vtx), '--rate', '80', '--lo', str(int(lo)),
                          '--drop-ms', '500', '--workers', '4', '--no-follow')
        self.assertEqual(res_vtx.returncode, 0, res_vtx.stderr)
        sv = json.loads(res_vtx.stdout)
        self.assertGreaterEqual(sv['bursts_dropped'], 30, f'expected short-burst BLE throttle drops: {sv}')
        self.assertEqual(sv['packets'], 24, f'VTX >=1 ms dwells must decode 100% under short-burst throttle: {sv}')

        # (b) Productive HID channel (ch 42) with 44 short (<200 us) valid 1-pkt ESB bursts -> 0% drops!
        scene_hid = self.make_scene(dur_s=0.115, fs=fs, noise_amp=0.008, seed=94)
        ch_hid = 42
        addr_hid = bytes.fromhex('a9b8c7d6e5')
        for k in range(44):
            pay = bytes([k & 0xff]) + b'hid-mv!'
            bits = esb_frame_bits(addr_hid, pay, pid=k & 3, crc_len=2, enhanced=True)
            mix_into_scene(scene_hid, gfsk_modulate(bits, fs, 2_000_000), 0.002 + k * 0.0024, fs, ch_hid, lo, amp=0.18)

        iq_hid = self.tmp / 'hid_short.iq'
        iq_hid.write_bytes(pack_raw14(scene_hid))
        res_hid = run_esb('--replay', str(iq_hid), '--rate', '80', '--lo', str(int(lo)),
                          '--drop-ms', '500', '--workers', '4', '--no-follow')
        self.assertEqual(res_hid.returncode, 0, res_hid.stderr)
        sh = json.loads(res_hid.stdout)
        self.assertEqual(sh['bursts_dropped'], 0, f'HID short ESB bursts must never be throttled: {sh}')
        self.assertEqual(sh['packets'], 44, f'expected all 44 HID packets: {sh}')

    def test_target_lock_fast_path_ghost_suppression_and_short_clutter_throttle(self):
        """Under live-mode Focus ON (--dual-rx --drop-ms 500 + /api/control focus_addr/channels):
        (a) Strong (+25 dB) target-locked VTX bursts on adjacent FHSS channels (8/9/10) use
            ddc_fast (not 0), decode 100% of packets, and do NOT spawn 2-3x ghost bursts; and
        (b) Zero-yield <600 us clutter bursts on a focused channel (ch 13) are throttled while
            >=1 ms VTX dwells decode cleanly."""
        fs, lo = 80e6, 2435.5e6
        dur_s = 0.125
        n = ((int(round(dur_s * fs)) + 1023) // 1024) * 1024
        rng = np.random.default_rng(109)
        p0 = (0.006 / np.sqrt(2.0)) * (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)
        p1 = (0.006 / np.sqrt(2.0)) * (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)

        addr = bytes.fromhex('a1b2c3d401')
        pkt_idx = 0

        def inject_vtx_dwell(ch, t0):
            nonlocal pkt_idx
            for k in range(6):
                pay = bytes([pkt_idx & 0xff]) + f'foc{pkt_idx:03d}'.encode().ljust(30, b'V')
                bits = esb_frame_bits(addr, pay, pid=pkt_idx & 3, crc_len=2, enhanced=True)
                iq = gfsk_modulate(bits, fs, 2_000_000)
                mix_into_scene(p0, iq, t0 + k * 0.00018, fs, ch, lo, amp=0.22)
                mix_into_scene(p1, iq * np.exp(1j * 0.9), t0 + k * 0.00018, fs, ch, lo, amp=0.22)
                pkt_idx += 1

        # 3 VTX dwells on ch 9 (with ch 8 and ch 10 also in focus mask -> must NOT open ghosts!)
        inject_vtx_dwell(9, 0.003)
        inject_vtx_dwell(9, 0.110)
        inject_vtx_dwell(9, 0.116)

        # Flood 96x short (320 us) zero-yield clutter bursts on focused ch 13
        clut_len = int(round(0.00032 * fs))
        clut_iq = np.ones(clut_len, dtype=np.complex64)
        for i in range(96):
            mix_into_scene(p0, clut_iq, 0.008 + i * 0.0010, fs, 13, lo, amp=0.20)
            mix_into_scene(p1, clut_iq, 0.008 + i * 0.0010, fs, 13, lo, amp=0.20)

        iq_path = self.tmp / 'focus_live.iq'
        iq_path.write_bytes(pack_raw14_dual(p0, p1))

        pcap_port = free_port()
        http_port = free_port()
        proc = subprocess.Popen(
            [str(ESB_BIN), '--replay', str(iq_path), '--dual-rx', '--rate', '80', '--lo', str(int(lo)),
             '--drop-ms', '500', '--workers', '4', '--listen', '127.0.0.1',
             '--port', str(pcap_port), '--http-port', str(http_port), '--serve-clients', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.time() + 10.0
            while time.time() < deadline:
                try:
                    c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=1)
                    c.request('GET', '/api/status')
                    r = c.getresponse()
                    st = json.loads(r.read())
                    c.close()
                    if r.status == 200 and st.get('http_listening'):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail('HTTP server did not start')

            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('POST', '/api/control',
                      body='{"focus_addr":"a1b2c3d4","focus_channels":"8,9,10,13"}',
                      headers={'Content-Type': 'application/json'})
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, 200)

            with socket.create_connection(('127.0.0.1', pcap_port), timeout=10) as s:
                while s.recv(4096):
                    pass
            out, err = proc.communicate(timeout=20)
            self.assertEqual(proc.returncode, 0, err)
            s = json.loads(out)
            self.assertEqual(s['packets'], 18, f'expected all 18 VTX packets under focus: {s}')
            self.assertGreater(s['ddc_fast'], 0, f'strong target-locked bursts must use ddc_fast: {s}')
            self.assertGreaterEqual(s['bursts_dropped'], 30,
                                    f'short zero-yield clutter on focused ch 13 must throttle: {s}')
            # Total bursts should be ~99 (3 on ch 9 + ~96 on ch 13), NOT inflated with ch 8/10 ghosts
            self.assertLessEqual(s['bursts'], 106, f'adjacent FHSS ch 8/10 spawned ghosts: {s}')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_pure_noise_zero_false_positives(self):
        scene = self.make_scene(dur_s=0.05, fs=160e6, noise_amp=0.01, seed=99)
        iq_path = self.tmp / 'noise.iq'
        iq_path.write_bytes(pack_raw14(scene))
        res = run_esb('--replay', str(iq_path), '--xn297', '--legacy', '--crc8')
        self.assertEqual(res.returncode, 0, res.stderr)
        s = json.loads(res.stdout)
        self.assertEqual(s['packets'], 0, s)
        self.assertEqual(s['devices_confirmed'], 0, s)

    def test_ci16_cf32_gps_and_gain_steps(self):
        """Replay works with --ci16 and --cf32 formats, attaches GPS fixes, and applies --gain-steps."""
        fs, lo = 160e6, 2462.5e6
        scene = self.make_scene(dur_s=0.02, fs=fs)
        addr = bytes.fromhex('4455667788')
        for i in range(2):
            bits = esb_frame_bits(addr, b'gps+gain', pid=i)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), 0.003 + i * 0.010, fs, 60, lo, 0.16)

        nmea = self.tmp / 'gps.nmea'
        nmea.write_text(
            '$GPRMC,120000.00,A,3746.5000,N,12225.1000,W,0.0,0.0,261126,,,A*7E\r\n'
            '$GPGGA,120000.00,3746.5000,N,12225.1000,W,1,08,0.9,12.5,M,0.0,M,,*5E\r\n'
        )
        # Recompute exact NMEA checksums so minmea accepts them
        def nmea_line(body):
            ck = 0
            for ch in body:
                ck ^= ord(ch)
            return f'${body}*{ck:02X}\r\n'

        nmea.write_text(
            nmea_line('GPRMC,120000.00,A,3746.5000,N,12225.1000,W,0.0,0.0,261126,,,A') +
            nmea_line('GPGGA,120000.00,3746.5000,N,12225.1000,W,1,08,0.9,12.5,M,0.0,M,,')
        )

        for flag, data in [('--ci16', pack_ci16(scene)), ('--cf32', pack_cf32(scene))]:
            with self.subTest(fmt=flag):
                path = self.tmp / f's{flag[2:]}.iq'
                jpath = self.tmp / f's{flag[2:]}.json'
                path.write_bytes(data)
                res = run_esb('--replay', str(path), flag, '--gps', str(nmea),
                              '--gain-steps', '0:0,0.008:11.4', '--write-json', str(jpath))
                self.assertEqual(res.returncode, 0, res.stderr)
                s = json.loads(res.stdout)
                self.assertEqual(s['packets'], 2, s)
                self.assertEqual(s['located'], 2, s)
                devs = json.loads(jpath.read_text())['devices']
                self.assertEqual(len(devs), 1)
                self.assertIn('rx_gps', devs[0])
                self.assertAlmostEqual(devs[0]['rx_gps']['lat'], 37.775, places=3)
                self.assertIn('rssi_dbm', devs[0])
                # 2nd packet fell after the 0.008s +11.4 dB gain step with constant ADC floor -> ~-83.6 dBm
                self.assertAlmostEqual(devs[0]['noise_dbm'], -83.6, places=0)

        # Front-end attenuation drops ambient noise by 11.4 dB -> noise_dbm stays ~-95 dBm (no false inflation)
        atten = self.make_scene(dur_s=0.028, fs=fs, noise_amp=0.004, seed=43)
        split = int(round(0.006 * fs))
        atten[split:] *= 10.0 ** (-11.4 / 20.0)
        mix_into_scene(atten, gfsk_modulate(esb_frame_bits(addr, b'gps+gain', pid=0), fs, 2_000_000),
                       0.003, fs, 60, lo, 0.16)
        mix_into_scene(atten, gfsk_modulate(esb_frame_bits(addr, b'gps+gain', pid=1), fs, 2_000_000),
                       0.022, fs, 60, lo, 0.16)
        apath = self.tmp / 'atten.iq'
        ajpath = self.tmp / 'atten.json'
        apath.write_bytes(pack_raw14(atten))
        res_a = run_esb('--replay', str(apath), '--gain-steps', '0:0,0.006:11.4', '--write-json', str(ajpath))
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        da = json.loads(ajpath.read_text())['devices'][0]
        self.assertLess(da['noise_dbm'], -93.0, f'front-end attenuated noise falsely inflated: {da}')


# ---- 3. Live Dual-Endpoint Server Tests (PCAP-over-IP 57014 + HTTP/SSE 57015) ---------------

@unittest.skipIf(np is None, 'needs numpy')
@unittest.skipUnless(ESB_BIN.is_file(), f'build {ESB_BIN} first (uv run services/esb/build.py host)')
class LiveServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-esb-srv-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_dual_pcap_over_ip_and_http_sse_and_control(self):
        fs, lo = 160e6, 2462.5e6
        rng = np.random.default_rng(7)
        n = ((int(round(0.02 * fs)) + 2047) // 2048) * 2048
        scene = (0.004 / np.sqrt(2.0)) * (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)
        addr = bytes.fromhex('babe001122')
        for i in range(3):
            bits = esb_frame_bits(addr, b'live-stream', pid=i)
            mix_into_scene(scene, gfsk_modulate(bits, fs, 2_000_000), 0.003 + i * 0.005, fs, 30 + i * 5, lo, 0.16)
        iq_path = self.tmp / 'live.iq'
        iq_path.write_bytes(pack_raw14(scene))

        pcap_port = free_port()
        http_port = free_port()
        pcap_unix = str(self.tmp / 'esb.sock')
        proc = subprocess.Popen(
            [str(ESB_BIN), '--replay', str(iq_path), '--serve-clients', '3',
             '--listen', '127.0.0.1', '--port', str(pcap_port), '--pcap-unix', pcap_unix,
             '--http-port', str(http_port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            # Wait for HTTP server to come up
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=1)
                    c.request('GET', '/')
                    r = c.getresponse()
                    html = r.read()
                    c.close()
                    if r.status == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail('HTTP server did not start')

            self.assertIn(b'w1700k-esbd', html)
            self.assertNotIn(b'Live Packet Stream', html)
            self.assertNotIn(b"EventSource('/events')", html)

            # Test /api/status, /api/devices, /api/control (GET, POST 200, POST 400, POST 413)
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('GET', '/api/status')
            r = c.getresponse()
            st = json.loads(r.read())
            self.assertEqual(r.status, 200)
            self.assertIn('pcap_listen', st)
            c.close()

            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('GET', '/api/devices')
            r = c.getresponse()
            dv = json.loads(r.read())
            self.assertEqual(r.status, 200)
            self.assertIn('devices', dv)
            c.close()

            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('POST', '/api/control', body='{"xn297":true,"payloads":true}',
                      headers={'Content-Type': 'application/json'})
            r = c.getresponse()
            ctrl = json.loads(r.read())
            self.assertEqual(r.status, 200)
            self.assertTrue(ctrl['xn297'] and ctrl['payloads'])
            c.close()

            for bad_body in (
                '{"gain":"invalid"}',
                '{"xn297":false,"gain":"invalid"}',
                '{"unknown":true}',
                '{"payloads":"yes"}',
                '{garbage',
                '{"xn297":true}extra',
            ):
                c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
                c.request('POST', '/api/control', body=bad_body,
                          headers={'Content-Type': 'application/json'})
                r = c.getresponse()
                r.read()
                self.assertEqual(r.status, 400, bad_body)
                c.close()

            # Verify atomic rejection left xn297 untouched at True
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('GET', '/api/control')
            r = c.getresponse()
            ctrl_after = json.loads(r.read())
            c.close()
            self.assertEqual(r.status, 200)
            self.assertTrue(ctrl_after['xn297'])

            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('POST', '/api/control', body='x' * 5000,
                      headers={'Content-Type': 'application/json'})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 413)
            c.close()

            for raw_req in (
                b'POST /api/control HTTP/1.1\r\nHost: localhost\r\nContent-Length: -5\r\n\r\n',
                b'POST /api/control HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}',
            ):
                with socket.create_connection(('127.0.0.1', http_port), timeout=2) as s:
                    s.sendall(raw_req)
                    self.assertIn(b'400 Bad Request', s.recv(512))

            # Now attach TCP PCAP, AF_UNIX PCAP, and SSE clients (satisfying --serve-clients 3)
            pcap_chunks = []
            unix_chunks = []
            sse_chunks = []

            def read_pcap():
                with socket.create_connection(('127.0.0.1', pcap_port), timeout=10) as s:
                    while True:
                        d = s.recv(4096)
                        if not d:
                            break
                        pcap_chunks.append(d)

            def read_unix():
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(10)
                    s.connect(pcap_unix)
                    while True:
                        d = s.recv(4096)
                        if not d:
                            break
                        unix_chunks.append(d)

            def read_sse():
                with socket.create_connection(('127.0.0.1', http_port), timeout=10) as s:
                    s.sendall(b'GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n')
                    while True:
                        d = s.recv(4096)
                        if not d:
                            break
                        sse_chunks.append(d)

            t1 = threading.Thread(target=read_pcap)
            t2 = threading.Thread(target=read_unix)
            t3 = threading.Thread(target=read_sse)
            t1.start()
            t2.start()
            t3.start()
            out, err = proc.communicate(timeout=30)
            t1.join(timeout=5)
            t2.join(timeout=5)
            t3.join(timeout=5)
            self.assertEqual(proc.returncode, 0, err)

            pcap_data = b''.join(pcap_chunks)
            recs = parse_pcap(pcap_data)
            self.assertEqual(len(recs), 3)
            # We toggled payloads=true via /api/control before streaming!
            self.assertEqual(recs[0]['payload'], b'live-stream'.hex())
            unix_recs = parse_pcap(b''.join(unix_chunks))
            self.assertEqual(len(unix_recs), 3)
            self.assertEqual(unix_recs[0]['payload'], b'live-stream'.hex())

            sse_text = b''.join(sse_chunks).decode('utf-8', errors='replace')
            events = [json.loads(line[6:]) for line in sse_text.splitlines() if line.startswith('data: ')]
            self.assertEqual(len(events), 3)
            self.assertEqual(events[0]['addr'], addr.hex())
            self.assertEqual(events[0]['payload'], b'live-stream'.hex())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_target_focus_control_api_400_validation_and_filter_narrowing(self):
        """Verify /api/control focus_addr + focus_channels lock/unlock, HTTP 400 validation,
        /api/status focus object, dynamic RF filter narrowing (20/40/80/160 MHz), clean restore on
        unlock, and Web UI Focus/Unlock elements."""
        fs, lo = 80e6, 2435e6
        rng = np.random.default_rng(303)
        scene = ((rng.standard_normal(int(fs * 0.008)) + 1j * rng.standard_normal(int(fs * 0.008))) * 0.004).astype(np.complex64)
        iq_path = self.tmp / 'focus.iq'
        iq_path.write_bytes(pack_raw14(scene))

        pcap_port = free_port()
        http_port = free_port()
        proc = subprocess.Popen(
            [str(ESB_BIN), '--replay', str(iq_path), '--rate', '80', '--lo', '2435e6', '--filter', '160',
             '--listen', '127.0.0.1', '--port', str(pcap_port), '--http-port', str(http_port),
             '--serve-clients', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.time() + 10.0
            while time.time() < deadline:
                try:
                    c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=1)
                    c.request('GET', '/api/status')
                    r = c.getresponse()
                    st = json.loads(r.read())
                    c.close()
                    if r.status == 200 and st.get('http_listening'):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail('HTTP server did not come up')

            # Initial focus inactive & filter = 160 MHz
            self.assertFalse(st['focus']['active'])
            self.assertEqual(st['focus']['addr'], '')
            self.assertEqual(st['focus']['channels'], [])
            self.assertEqual(st['focus']['filter_mhz'], 160)

            # UI contains Focus / Unlock elements
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('GET', '/')
            r = c.getresponse()
            html = r.read().decode('utf-8', errors='replace')
            c.close()
            self.assertEqual(r.status, 200)
            self.assertIn('id="st-focus"', html)
            self.assertIn('id="b-unfocus"', html)
            self.assertIn('focus_addr', html)

            def post_ctrl(body):
                cc = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
                cc.request('POST', '/api/control', body=body, headers={'Content-Type': 'application/json'})
                rr = cc.getresponse()
                txt = rr.read().decode('utf-8', errors='replace')
                cc.close()
                return rr.status, json.loads(txt)

            # Strict HTTP 400 validation on bad focus_addr / focus_channels
            for bad in (
                '{"focus_addr":"xyz"}',
                '{"focus_addr":"a1b2c3d"}',
                '{"focus_addr":"010203040506"}',
                '{"focus_addr":1234}',
                '{"focus_channels":"130"}',
                '{"focus_channels":"50-20"}',
                '{"focus_channels":"15,"}',
                '{"focus_channels":"all"}',
                '{"focus_channels":42}',
            ):
                code, j = post_ctrl(bad)
                self.assertEqual(code, 400, f'expected 400 for {bad}, got {code}: {j}')

            # Lock 4B prefix + tight channels around LO=2435 (max_off = 1 MHz <= 6) -> narrows 160 -> 20 MHz
            code, j = post_ctrl('{"focus_addr":"A1B2C3D4","focus_channels":"34-36"}')
            self.assertEqual(code, 200, j)
            self.assertTrue(j['focus']['active'])
            self.assertEqual(j['focus']['addr'], 'a1b2c3d4')
            self.assertEqual(j['focus']['channels'], [34, 35, 36])
            self.assertEqual(j['focus']['filter_mhz'], 20)
            self.assertEqual(j['filter_mhz'], 20)

            # Expand channels: max_off = 14 MHz (ch 21, 36, 49 vs 35) -> 40 MHz flat passband
            code, j = post_ctrl('{"focus_channels":"21,36,49"}')
            self.assertEqual(code, 200, j)
            self.assertEqual(j['focus']['channels'], [21, 36, 49])
            self.assertEqual(j['focus']['filter_mhz'], 40)

            # Expand channels: max_off = 18 MHz (ch 21, 36, 53 vs 35, > 14 MHz skirt) -> 80 MHz
            code, j = post_ctrl('{"focus_channels":"21,36,53"}')
            self.assertEqual(code, 200, j)
            self.assertEqual(j['focus']['filter_mhz'], 80)

            # Expand channels: max_off = 40 MHz (ch 0, 75 vs 35) -> 160 MHz (capped at saved 160)
            code, j = post_ctrl('{"focus_channels":"0,75"}')
            self.assertEqual(code, 200, j)
            self.assertEqual(j['focus']['filter_mhz'], 160)

            # Verify GET /api/status reflects active focus
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('GET', '/api/status')
            r = c.getresponse()
            st2 = json.loads(r.read())
            c.close()
            self.assertEqual(r.status, 200)
            self.assertTrue(st2['focus']['active'])
            self.assertEqual(st2['focus']['addr'], 'a1b2c3d4')

            # Narrow back to 20 MHz, then unlock with focus_addr="" -> restores saved 160 MHz!
            code, j = post_ctrl('{"focus_channels":"35"}')
            self.assertEqual(code, 200, j)
            self.assertEqual(j['filter_mhz'], 20)

            code, j = post_ctrl('{"focus_addr":""}')
            self.assertEqual(code, 200, j)
            self.assertFalse(j['focus']['active'])
            self.assertEqual(j['focus']['addr'], '')
            self.assertEqual(j['focus']['channels'], [])
            self.assertEqual(j['filter_mhz'], 160)

            # Satisfy --serve-clients 1 so process exits cleanly
            with socket.create_connection(('127.0.0.1', pcap_port), timeout=5) as s:
                while s.recv(4096):
                    pass
            out, err = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 0, err)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


# ---- 4. Source Hygiene, CLI Validation & Error Handling -------------------------------------

@unittest.skipUnless(ESB_BIN.is_file(), f'build {ESB_BIN} first (uv run services/esb/build.py host)')
class SourceAndCliTest(unittest.TestCase):
    def test_no_unsafe_snprintf_accumulation_in_esb_sources(self):
        for path in sorted(ESB_SRC.glob('*.c')):
            text = path.read_text()
            self.assertNotRegex(text, r'\+=\s*snprintf\s*\(', f'unsafe += snprintf in {path.name}')

    def test_strict_cli_validation(self):
        bad_invocations = [
            ['--rate', '100'],
            ['--lo', '2462.55e6'],
            ['--channels', '200'],
            ['--channels', '10-5'],
            ['--channels', '10,'],
            ['--rates', '500K'],
            ['--rates', '2M,'],
            ['--port', '57014', '--http-port', '57014'],
            ['--xn297-crc-init', 'zzzz'],
            ['--gain', '5,0'],
            ['--filter', '100'],
            ['--gps-baud', '9600'],
            ['--workers', '0'],
            ['--listen', 'not-an-ip'],
            ['--gain-steps', '0:0'],  # rejected without --replay
        ]
        for args in bad_invocations:
            with self.subTest(args=args):
                res = run_esb(*args)
                self.assertEqual(res.returncode, 2, f'{args}: got rc={res.returncode}, stderr={res.stderr}')

    @unittest.skipUnless(Path('/dev/full').exists(), 'needs /dev/full')
    def test_disk_full_write_error_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            iq = Path(tmp) / 'empty.iq'
            iq.write_bytes(b'\x00' * (2048 * 4 * 4))
            res = run_esb('--replay', str(iq), '--write', '/dev/full')
            self.assertEqual(res.returncode, 1, res.stderr)

    def test_wireshark_lua_dissector_present_and_valid(self):
        lua = ROOT / 'services/esb/tools/esb.lua'
        self.assertTrue(lua.is_file())
        text = lua.read_text()
        self.assertIn('wtap.USER0', text)
        self.assertIn('wtap_encap.USER0', text)
        self.assertIn('esb.rssi_is_dbm', text)
        # Wireshark ships with Lua 5.2 on many platforms, so Lua 5.3+ bitwise operators fail to parse.
        code_lines = [line.split('--', 1)[0] for line in text.splitlines()]
        code_no_strings = re.sub(r'"[^"]*"|\'[^\']*\'', '""', '\n'.join(code_lines))
        self.assertNotRegex(code_no_strings, r'(?:&|\||<<|>>|//)',
                            'esb.lua must stay Lua 5.2 compatible (no &, |, <<, >>, // operators)')
        tshark = shutil.which('tshark')
        if tshark:
            with tempfile.TemporaryDirectory() as tmp:
                pcap = Path(tmp) / 'esb_sample.pcap'
                # Global PCAP header (DLT_USER0=147) + 18-byte ESB pseudo-header + 4-byte payload:
                # ver(1) ch(1) alen(1) flags(1) pid(1) rssi(1) noise(1) rate(1) crc(2) plen(2) addr(5) pad(1)
                gh = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)
                esb_hdr = struct.pack('<BBBBBbbBHH5sB',
                                      1, 36, 5, 0x13, 2, -45, -95, 2,
                                      0x1234, 4, bytes.fromhex('a1b2c3d4e5'), 0)
                pkt = esb_hdr + b'\xde\xad\xbe\xef'
                rec = struct.pack('<IIII', 1700000000, 123456, len(pkt), len(pkt)) + pkt
                pcap.write_bytes(gh + rec)
                res = subprocess.run(
                    [tshark, '-X', f'lua_script:{lua}', '-r', str(pcap), '-V'],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(res.returncode, 0, f'tshark failed:\n{res.stderr}')
                self.assertNotIn('Lua:', res.stderr)
                self.assertIn('2436 MHz', res.stdout)
                self.assertIn('a1b2c3d4e5', res.stdout.lower())
                self.assertIn('deadbeef', res.stdout.lower())

    def test_lpf_first_gain_ladder_10hz_and_fixed_gain_fallback(self):
        """Verify LPF-first gain ladder order, phy.h-matched dB steps, 10 Hz poll constants,
        analytic fixed_gain_less_db() fallback, and full UI filter sync in index.html."""
        main_c = (ESB_SRC / 'main.c').read_text()
        m_lad = re.search(r'static\s+const\s+int\s+ladder\[\]\[2\]\s*=\s*\{(.*?)\};', main_c, re.S)
        m_db = re.search(r'static\s+const\s+float\s+ladder_less_db\[\]\s*=\s*\{(.*?)\};', main_c, re.S)
        self.assertIsNotNone(m_lad)
        self.assertIsNotNone(m_db)
        rungs = [(int(a), int(b)) for a, b in re.findall(r'\{\s*(\d+)\s*,\s*(\d+)\s*\}', m_lad.group(1))]
        expected_rungs = [(4, 9), (4, 7), (4, 5), (3, 7), (3, 5), (2, 7), (2, 5), (1, 5), (0, 5), (0, 0)]
        self.assertEqual(rungs, expected_rungs)

        # Verify 10 Hz polling and scaled thresholds
        self.assertRegex(main_c, r'#define\s+GAIN_POLL_US\s+100000\b')
        self.assertRegex(main_c, r'#define\s+STATUS_TICKS\s+10\b')
        self.assertRegex(main_c, r'#define\s+CLIP_LOOKS_STEP\s+100\b')
        self.assertRegex(main_c, r'#define\s+CLIP_LOOKS_UP\s+3\b')
        self.assertRegex(main_c, r'#define\s+HOT_LOOKS_UP\s+40\b')
        self.assertRegex(main_c, r'#define\s+QUIET_TICKS\s+30\b')

        # Compile and execute the exact ladder + fixed_gain_less_db() from main.c
        cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
        if cc:
            m_fn = re.search(r'static\s+float\s+fixed_gain_less_db\(int\s+lna,\s*int\s+lpf\)\s*\{.*?\n\}', main_c, re.S)
            self.assertIsNotNone(m_fn)
            harness = (
                '#include <assert.h>\n#include <math.h>\n#include <stdio.h>\n'
                '#include "esb.h"\n'
                f'{m_lad.group(0)}\n'
                '#define RUNGS ((int)(sizeof(ladder) / sizeof(ladder[0])))\n'
                f'{m_db.group(0)}\n'
                f'{m_fn.group(0)}\n'
                'static int approx(float a, float b) { return fabsf(a - b) < 1e-4f; }\n'
                'int main(void) {\n'
                '    /* Every ladder rung matches analytic LNA+LPF steps and is strictly monotonic */\n'
                '    for (int i = 0; i < RUNGS - 1; i++) {\n'
                '        assert(approx(fixed_gain_less_db(ladder[i][0], ladder[i][1]), ladder_less_db[i]));\n'
                '        if (i > 0) assert(ladder_less_db[i] > ladder_less_db[i - 1]);\n'
                '    }\n'
                '    assert(fixed_gain_less_db(0, 0) == ESB_GAIN_UNKNOWN);\n'
                '    /* Non-ladder pairs use analytic fallback */\n'
                '    assert(approx(fixed_gain_less_db(3, 9), 5.6f));\n'
                '    assert(approx(fixed_gain_less_db(2, 9), 11.4f));\n'
                '    assert(approx(fixed_gain_less_db(1, 9), 17.5f));\n'
                '    assert(approx(fixed_gain_less_db(0, 9), 24.3f));\n'
                '    assert(approx(fixed_gain_less_db(4, 1), 16.0f));\n'
                '    assert(approx(fixed_gain_less_db(0, 1), 40.3f));\n'
                '    assert(fixed_gain_less_db(4, 0) == ESB_GAIN_UNKNOWN);\n'
                '    assert(fixed_gain_less_db(-1, 9) == ESB_GAIN_UNKNOWN);\n'
                '    assert(fixed_gain_less_db(5, 9) == ESB_GAIN_UNKNOWN);\n'
                '    puts("OK");\n'
                '    return 0;\n'
                '}\n'
            )
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / 'gain.c'
                exe = Path(tmp) / 'gain'
                src.write_text(harness)
                res = subprocess.run([cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                                      f'-I{ESB_SRC}', f'-I{ROOT / "services/common/src"}',
                                      str(src), '-lm', '-o', str(exe)],
                                     capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                run = subprocess.run([str(exe)], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn('OK', run.stdout)

        # Verify UI exposes and syncs all valid filter_mhz values (20, 40, 80, 160, 320)
        html = (ROOT / 'services/esb/web/index.html').read_text()
        for bw in ('20', '40', '80', '160', '320'):
            self.assertIn(f'<option value="{bw}">', html)
        self.assertIn('[20,40,80,160,320].includes(s.filter_mhz)', html)

        # Verify hop-follow retention/rolling-discovery, ortho idle gate & wideband spike parameters
        pipe_c = (ESB_SRC / 'esb_pipe.c').read_text()
        det_c = (ESB_SRC / 'esb_detect.c').read_text()
        self.assertRegex(pipe_c, r'#define\s+Q_LO_LIVE_MAX\s+8\b')
        self.assertRegex(pipe_c, r'#define\s+FOLLOW_PROBE_SLICE_MAX\s+7\b')
        self.assertRegex(pipe_c, r'keep_samp\s*=\s*\(int64_t\)llround\(300\.0\s*\*\s*p->cfg\.fs\)')
        self.assertRegex(pipe_c, r'probe_period\s*=\s*\(int64_t\)llround\(0\.85\s*\*\s*p->cfg\.fs\)')
        self.assertRegex(pipe_c, r'probe_dur\s*=\s*\(int64_t\)llround\(0\.070\s*\*\s*p->cfg\.fs\)')
        self.assertRegex(pipe_c, r'chase_dur\s*=\s*\(int64_t\)llround\(0\.25\s*\*\s*p->cfg\.fs\)')
        self.assertRegex(pipe_c, r'chase_cool\s*=\s*\(int64_t\)llround\(2\.0\s*\*\s*p->cfg\.fs\)')
        self.assertIn('wb >= 32 && wp * 40u < wb', pipe_c)
        self.assertIn('wp >= 12 && (wb < 20 || wp * 10u >= wb)', pipe_c)
        self.assertIn('int ortho_q_lim = is_target_locked_ch(p, j->b.channel) ? 4 : 1;', pipe_c)
        self.assertIn('atomic_load_explicit(&p->q_depth, memory_order_relaxed) >= ortho_q_lim', pipe_c)
        self.assertRegex(det_c, r'#define\s+NARROW1_PENALTY\s+2\.2f\b')
        self.assertRegex(det_c, r'#define\s+WIDE_SPIKE_RATIO\s+25\.0f\b')
        self.assertRegex(det_c, r'#define\s+WIDE_SPIKE_RATIO_FOCUSED\s+12\.0f\b')
        self.assertRegex(det_c, r'#define\s+WIDE_OPEN_RATIO\s+4\.0f\b')


# ---- 5. Unit Scripts, Coexistence & Rootfs Integration --------------------------------------

class UnitCoexistenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-esb-unit-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run_sh(self, script, *args, env_extra=None):
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(['sh', str(script), *args], capture_output=True, text=True, env=env)

    def test_esb_args_and_config_flags(self):
        conf = self.tmp / 'esb.conf'
        net = self.tmp / 'network.conf'
        net.write_text('EXPORT_ADDRESS=10.77.0.1/24\n')
        conf.write_text('ESB_PAYLOADS=0\nESB_FILTER=320\nESB_XN297=1\nESB_XN297_CRC_INIT=0xB5D2\nESB_GPS=0\nESB_DUAL_RX=0\nESB_FOLLOW=0\n')
        res = self._run_sh(ESB_SCRIPT, 'args', env_extra={
            'W1700K_ESB_CONF': str(conf),
            'W1700K_NETWORK_CONF': str(net),
        })
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.splitlines()
        self.assertIn('57014', lines)
        self.assertIn('57015', lines)
        self.assertIn('2462.5e6', lines)
        self.assertIn('--filter', lines)
        self.assertIn('320', lines)
        self.assertIn('--no-payloads', lines)
        self.assertIn('--xn297', lines)
        self.assertIn('--xn297-crc-init', lines)
        self.assertIn('--single-rx', lines)
        self.assertIn('--no-follow', lines)

    def test_esb_mesh_slice_80msps_half_mhz_and_analog_filter(self):
        """Mesh slices with filter <= 80 auto-select --rate 80 (fast Q15 NEON CIC-2 /4 + 5:2 FIR),
        prefer half-MHz MESH_SLICE_LO_KHZ (with MESH_SLICE_LO_MHZ fallback), and respect overrides."""
        net = self.tmp / 'network.conf'
        net.write_text('EXPORT_ADDRESS=10.77.0.1/24\n')
        conf_default = self.tmp / 'esb_default.conf'
        conf_default.write_text('ESB_RATE=160\nESB_LO=2462.5e6\nESB_FILTER=320\nESB_CHANNELS=all\nESB_GPS=0\n')

        def run_with_slice(slice_text, conf_path=conf_default, exit_code=0, extra_env=None):
            ms = self.tmp / 'mock-mesh-slice'
            ms.write_text(f'#!/bin/sh\ncat <<\'EOF\'\n{slice_text}EOF\nexit {exit_code}\n')
            ms.chmod(0o755)
            env = {
                'W1700K_ESB_CONF': str(conf_path),
                'W1700K_NETWORK_CONF': str(net),
                'W1700K_MESH_SLICE': str(ms),
            }
            if extra_env:
                env.update(extra_env)
            res = self._run_sh(ESB_SCRIPT, 'args', env_extra=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = res.stdout.splitlines()
            kv = {}
            for i in range(len(lines) - 1):
                if lines[i].startswith('--'):
                    kv[lines[i]] = lines[i + 1]
            return kv

        # 1. 2-node slot 0: 2400-2470 MHz, LO=2435.5 MHz, filter=80 -> auto rate=80 + half-MHz LO
        kv0 = run_with_slice(
            'MESH_SLICE_LO_MHZ=2435\nMESH_SLICE_LO_KHZ=2435500\nMESH_SLICE_FILTER_MHZ=80\n'
            'MESH_SLICE_FREQ_START=2400\nMESH_SLICE_FREQ_END=2470\n'
            'MESH_SLICE_CHAN_START=0\nMESH_SLICE_CHAN_END=70\n'
        )
        self.assertEqual(kv0['--rate'], '80')
        self.assertEqual(kv0['--lo'], '2435500e3')
        self.assertEqual(kv0['--filter'], '80')
        self.assertEqual(kv0['--channels'], '0-70')

        # 2. Legacy slice without MESH_SLICE_LO_KHZ -> falls back to MESH_SLICE_LO_MHZ + auto rate=80
        kv1 = run_with_slice(
            'MESH_SLICE_LO_MHZ=2494\nMESH_SLICE_FILTER_MHZ=80\n'
            'MESH_SLICE_FREQ_START=2462\nMESH_SLICE_FREQ_END=2525\n'
            'MESH_SLICE_CHAN_START=62\nMESH_SLICE_CHAN_END=125\n'
        )
        self.assertEqual(kv1['--rate'], '80')
        self.assertEqual(kv1['--lo'], '2494e6')
        self.assertEqual(kv1['--filter'], '80')
        self.assertEqual(kv1['--channels'], '62-125')

        # 3. Standalone (no mesh partition) -> keeps 160 Msps / 320 MHz / 2462.5e6 / all
        kv_sa = run_with_slice('', exit_code=1)
        self.assertEqual(kv_sa['--rate'], '160')
        self.assertEqual(kv_sa['--lo'], '2462.5e6')
        self.assertEqual(kv_sa['--filter'], '320')
        self.assertEqual(kv_sa['--channels'], 'all')

        # 4. Explicit user override ESB_RATE=40 or ESB_MESH_AUTO_RATE=0 is respected
        conf_40 = self.tmp / 'esb_40.conf'
        conf_40.write_text('ESB_RATE=40\nESB_LO=2462.5e6\nESB_FILTER=320\nESB_CHANNELS=all\nESB_GPS=0\n')
        kv_40 = run_with_slice(
            'MESH_SLICE_LO_MHZ=2435\nMESH_SLICE_LO_KHZ=2435500\nMESH_SLICE_FILTER_MHZ=80\n'
            'MESH_SLICE_FREQ_START=2400\nMESH_SLICE_FREQ_END=2470\n'
            'MESH_SLICE_CHAN_START=0\nMESH_SLICE_CHAN_END=70\n',
            conf_path=conf_40,
        )
        self.assertEqual(kv_40['--rate'], '40')
        kv_no_auto = run_with_slice(
            'MESH_SLICE_LO_MHZ=2435\nMESH_SLICE_LO_KHZ=2435500\nMESH_SLICE_FILTER_MHZ=80\n'
            'MESH_SLICE_CHAN_START=0\nMESH_SLICE_CHAN_END=70\n',
            extra_env={'ESB_MESH_AUTO_RATE': '0'},
        )
        self.assertEqual(kv_no_auto['--rate'], '160')

    def test_three_way_mutual_exclusion(self):
        """Starting any of w1700k-esb, w1700k-elrs, or w1700k-sniffer stops the other two."""
        log = self.tmp / 'stops.log'
        stubs = {}
        for name in ('sniffer', 'elrs', 'esb'):
            p = self.tmp / f'stub-{name}'
            p.write_text(f'#!/bin/sh\necho "{name}:$*" >> "{log}"\n')
            p.chmod(0o755)
            stubs[name] = str(p)

        env = {
            'W1700K_SNIFFER': stubs['sniffer'],
            'W1700K_ELRS': stubs['elrs'],
            'W1700K_ESB': stubs['esb'],
            'W1700K_ESB_RUN': str(self.tmp / 'run-esb'),
            'W1700K_ELRS_RUN': str(self.tmp / 'run-elrs'),
            'W1700K_SNIFFER_RUN': str(self.tmp / 'run-sniffer'),
        }

        self.assertEqual(self._run_sh(ESB_SCRIPT, 'start', env_extra=env).returncode, 0)
        self.assertEqual(log.read_text().splitlines(), ['sniffer:stop', 'elrs:stop'])
        log.write_text('')

        self.assertEqual(self._run_sh(ELRS_SCRIPT, 'start', env_extra=env).returncode, 0)
        self.assertEqual(log.read_text().splitlines(), ['sniffer:stop', 'esb:stop'])
        log.write_text('')

        self.assertEqual(self._run_sh(SNIFFER_SCRIPT, 'start', env_extra=env).returncode, 0)
        self.assertEqual(log.read_text().splitlines(), ['elrs:stop', 'esb:stop'])

    def test_platform_integration_wiring(self):
        inittab = (ROOT / 'platform/rootfs/overlay/etc/inittab').read_text()
        self.assertIn('::respawn:/usr/sbin/w1700k-esb run', inittab)
        radio_py = (ROOT / 'host/w1700k/radio.py').read_text()
        self.assertIn("ESB = '/usr/sbin/w1700k-esb'", radio_py)
        self.assertIn('if [ -x {ESB} ]; then {ESB} stop; fi', radio_py)
        rootfs_py = (ROOT / 'platform/rootfs/build.py').read_text()
        self.assertIn("ESB = ROOT / 'services/esb/build/unit/w1700k-esbd'", rootfs_py)

    def test_static_aarch64_unit_binary_smoke(self):
        cross = shutil.which('aarch64-linux-gnu-gcc')
        qemu = shutil.which('qemu-aarch64')
        if not cross or not qemu:
            self.skipTest('needs aarch64-linux-gnu-gcc and qemu-aarch64 to verify unit binary')
        env = dict(os.environ, CROSS_COMPILE='aarch64-linux-gnu-')
        res = subprocess.run([sys.executable, str(ROOT / 'services/esb/build.py'), 'unit'],
                             capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        unit_bin = ROOT / 'services/esb/build/unit/w1700k-esbd'
        self.assertTrue(unit_bin.is_file())
        run = subprocess.run([qemu, str(unit_bin), '--rate', '999'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)


if __name__ == '__main__':
    unittest.main()
