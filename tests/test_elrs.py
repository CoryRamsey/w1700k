# SPDX-License-Identifier: MIT
"""ExpressLRS 2.4 GHz wideband passive sniffer tests (elrs/):
- Synthetic ELRS 3.x / 4.x reference generator (FHSS, CRC14, LoRa SF5..8, FLRC GMSK + K=7 conv,
  CRSF/MAVLink StubbornSender, 160 Msps wideband Scene at LO = 2437.9 MHz)
- Unit tests of C protocol primitives (FHSS LCG, CRC14 affine solver, 32k/128k seed lock)
- End-to-end --replay tests of w1700k-elrsd (3.x LoRa blind lock + CRSF, 4.x LoRa nonce +
  downlink + MAVLink, FLRC 32-bit sync word + Viterbi, --li-table pluggable permutations,
  --ci16, --mode tlm / --shed-ms shedding, -95 dBm noise-floor dBm levels)
- Live HTTP/1.1 + SSE server tests (/, /events, /api/status, /api/control)
- Platform coexistence & control script tests (w1700k-elrs, elrs.conf, radio.py, rootfs)
"""
import atexit
import importlib.util
import json
import os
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

ROOT = Path(__file__).resolve().parents[1]
ELRS = ROOT / 'services/elrs'
OVERLAY = ROOT / 'platform/rootfs/overlay'
ELRS_SCRIPT = OVERLAY / 'usr/sbin/w1700k-elrs'

sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                   # noqa: E402

try:
    import numpy as np
except ImportError:
    np = None

CC = cbuild.tool('CC', 'cc')
NEEDS_CC = unittest.skipUnless(cbuild.have(CC), 'needs a C compiler')
NEEDS_BOTH = unittest.skipUnless(np is not None and cbuild.have(CC), 'needs NumPy and a C compiler')
POSIX = unittest.skipUnless(os.name == 'posix' and shutil.which('sh'), 'needs POSIX shell')

LO_HZ = 2437.9e6
FS_HZ = 160e6
LORA_BW = 812500.0
LORA_FS = 1625000.0
FLRC_BR = 650000.0
FLRC_FS = 2600000.0
SLICE_SAMPLES = 2048

# ---- Synthetic ExpressLRS 3.x / 4.x reference transmitter -------------------------------------

RATES = {
    'F1000': dict(modem='flrc', sf=0, cr=0, pre=32, interval_us=1000, ota=8, hop=2, tlm=128),
    'L500':  dict(modem='lora', sf=5, cr=6, pre=12, interval_us=2000, ota=8, hop=4, tlm=128),
    'L333':  dict(modem='lora', sf=5, cr=8, pre=12, interval_us=3003, ota=13, hop=4, tlm=128),
    'L250':  dict(modem='lora', sf=6, cr=8, pre=14, interval_us=4000, ota=8, hop=4, tlm=64),
    'L150':  dict(modem='lora', sf=7, cr=8, pre=12, interval_us=6666, ota=8, hop=4, tlm=32),
    'L100':  dict(modem='lora', sf=7, cr=8, pre=12, interval_us=10000, ota=13, hop=4, tlm=32),
    'L50':   dict(modem='lora', sf=8, cr=8, pre=12, interval_us=20000, ota=8, hop=2, tlm=16),
}

LORA_WHITEN = [0xFF, 0xFE, 0xFC, 0xF8, 0xF0, 0xE1, 0xC2, 0x85, 0x0B, 0x17, 0x2F, 0x5E, 0xBC]


def elrs_channel_hz(ch):
    return 2400.4e6 + 1.0e6 * ch


def elrs_uid_seed(uid, version):
    """OtaGetUidSeed / uidMacSeedGet: (UID[2]<<24) | (UID[3]<<16) | (UID[4]<<8) | (UID[5] ^ OTA_VERSION_ID)."""
    return ((uid[2] << 24) | (uid[3] << 16) | (uid[4] << 8) | (uid[5] ^ version)) & 0x7FFFFFFF


def elrs_crc_init(uid, version, nonce=0, is_sync=False, ota=8):
    base = (uid[4] << 8) | uid[5]
    mask = 0xFFFF if ota == 13 else 0x3FFF
    if version == 3:
        return (base ^ 3) & mask
    init = (base ^ (4 << 8)) & 0xFFFF
    if not is_sync:
        init ^= (nonce & 0xFF)
    return init & mask


def elrs_fhss_generate(seed, version=3):
    """Exact ExpressLRS FHSSrandomiseFHSSsequence (3 blocks x 80 = 240 hops, rng() % 79).
    ELRS 3.x uses sync_channel = 41 ((80/2)+1); ELRS 4.x uses sync_channel = 40 (80/2)."""
    s = seed & 0x7FFFFFFF
    sync_ch = 41 if version == 3 else 40
    seq = [0] * 240
    for i in range(240):
        m = i % 80
        if m == 0:
            seq[i] = sync_ch
        elif m == sync_ch:
            seq[i] = 0
        else:
            seq[i] = m
    for i in range(240):
        if i % 80 == 0:
            continue
        offset = (i // 80) * 80
        s = (s * 214013 + 2531011) & 0x7FFFFFFF
        r = ((s >> 16) & 0x7FFF) % 79
        idx = offset + r + 1
        seq[i], seq[idx] = seq[idx], seq[i]
    return seq


def crc14_calc(data, init):
    crc = init & 0x3FFF
    for byte in data:
        crc ^= (byte << 6)
        for _ in range(8):
            if crc & 0x2000:
                crc = ((crc << 1) ^ 0x2E57) & 0x3FFF
            else:
                crc = (crc << 1) & 0x3FFF
    return crc & 0x3FFF


def crc16_calc(data, init):
    crc = init & 0xFFFF
    for byte in data:
        crc ^= (byte << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x3D65) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc & 0xFFFF


def pack_ota_crc(pkt_bytes, init):
    buf = bytearray(pkt_bytes)
    if len(buf) == 13:
        crc = crc16_calc(buf[:11], init)
        buf[11] = crc & 0xFF
        buf[12] = (crc >> 8) & 0xFF
        return bytes(buf)
    buf[0] &= 0x03
    crc = crc14_calc(buf[:-1], init)
    buf[0] |= ((crc >> 8) & 0x3F) << 2
    buf[-1] = crc & 0xFF
    return bytes(buf)


def crsf_crc8(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0xD5) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc


def crsf_frame(ftype, payload, addr=0xC8):
    body = bytes([ftype]) + bytes(payload)
    return bytes([addr, len(body) + 1]) + body + bytes([crsf_crc8(body)])


def crsf_battery(voltage_v, current_a, mah, pct):
    pl = struct.pack('>HH', round(voltage_v * 10), round(current_a * 10))
    pl += bytes([(mah >> 16) & 0xFF, (mah >> 8) & 0xFF, mah & 0xFF, pct & 0xFF])
    return crsf_frame(0x08, pl)


def crsf_gps(lat, lon, speed_kmh, heading_deg, alt_m, sats):
    pl = struct.pack('>iiHHHB', round(lat * 1e7), round(lon * 1e7),
                     round(speed_kmh * 10), round(heading_deg * 100), alt_m + 1000, sats)
    return crsf_frame(0x02, pl)


def crsf_flight_mode(mode_str):
    return crsf_frame(0x21, mode_str.encode('ascii') + b'\x00')


def pack_ch4x10(ch):
    v = (ch[0] & 0x3FF) | ((ch[1] & 0x3FF) << 10) | ((ch[2] & 0x3FF) << 20) | ((ch[3] & 0x3FF) << 30)
    return bytes((v >> (8 * i)) & 0xFF for i in range(5))


def make_rc_pkt(uid, version, nonce, ch=(512, 512, 172, 512), armed=True, ota=8):
    pkt = bytearray(ota)
    if ota == 13:
        pkt[0] = (0x80 if armed else 0x00)
        pkt[1:6] = pack_ch4x10(ch)
        pkt[6:11] = pack_ch4x10((512, 512, 512, 512))
    else:
        pkt[0] = 0x00
        pkt[1:6] = pack_ch4x10(ch)
        pkt[6] = 0x80 if armed else 0x00
    return pack_ota_crc(pkt, elrs_crc_init(uid, version, nonce=nonce, ota=ota))


def make_sync_pkt(uid, version, fhss_idx, nonce, tlm_idx=1, rate_idx=4, gemini=False, ota_proto=0, ota=8):
    pkt = bytearray(ota)
    pkt[0] = 0x02
    pkt[1] = fhss_idx & 0xFF
    pkt[2] = nonce & 0xFF
    if version == 3:
        pkt[3] = ((tlm_idx & 7) << 4) | (rate_idx & 0x0F)
        pkt[4] = uid[3]
        pkt[5] = uid[4]
        pkt[6] = uid[5]
    else:
        pkt[3] = rate_idx & 0xFF
        pkt[4] = ((tlm_idx & 7) << 4) | ((1 if gemini else 0) << 3) | ((ota_proto & 3) << 1)
        pkt[5] = uid[4]
        pkt[6] = uid[5]
    return pack_ota_crc(pkt, elrs_crc_init(uid, version, nonce=0, is_sync=True, ota=ota))


def make_tlm_linkstats(uid, version, nonce, rssi1=65, rssi2=72, snr=8, lq=100, ota=8, pkg_idx=0, folded=b''):
    pkt = bytearray(ota)
    if ota == 13:
        pkt[0] = ((pkg_idx & 0x1F) << 3) | (0x04 | 0x03 if version == 3 else 0x00)
        pkt[1] = rssi1 & 0x7F
        pkt[2] = rssi2 & 0x7F
        pkt[3] = lq & 0x7F
        pkt[4] = snr & 0xFF
        f = (bytes(folded) + bytes(6))[:6]
        pkt[5:11] = f
    elif version == 3:
        pkt[0] = 0x03
        pkt[1] = 0x01
        pkt[2] = rssi1 & 0x7F
        pkt[3] = rssi2 & 0x7F
        pkt[4] = lq & 0x7F
        pkt[5] = snr & 0xFF
    else:
        pkt[0] = 0x00
        pkt[1] = pkg_idx & 0x7F
        pkt[2] = rssi1 & 0x7F
        pkt[3] = rssi2 & 0x7F
        pkt[4] = lq & 0x7F
        pkt[5] = snr & 0xFF
        pkt[6] = folded[0] if folded else 0
    return pack_ota_crc(pkt, elrs_crc_init(uid, version, nonce=nonce, ota=ota))


def make_tlm_data(uid, version, nonce, pkg_idx, chunk, ota=8):
    pkt = bytearray(ota)
    dlen = 10 if ota == 13 else 5
    chunk = (bytes(chunk) + bytes(dlen))[:dlen]
    if ota == 13:
        pkt[0] = ((pkg_idx & 0x1F) << 3) | (0x03 if version == 3 else 0x01)
        pkt[1:11] = chunk
    elif version == 3:
        pkt[0] = 0x03
        pkt[1] = ((pkg_idx & 0x3F) << 2) | 0x02
        pkt[2:7] = chunk
    else:
        pkt[0] = 0x01
        pkt[1] = pkg_idx & 0x7F
        pkt[2:7] = chunk
    return pack_ota_crc(pkt, elrs_crc_init(uid, version, nonce=nonce, ota=ota))


def hamming_encode(nibble, cr):
    d0 = nibble & 1
    d1 = (nibble >> 1) & 1
    d2 = (nibble >> 2) & 1
    d3 = (nibble >> 3) & 1
    p0 = d0 ^ d1 ^ d2
    p1 = d1 ^ d2 ^ d3
    p2 = d0 ^ d1 ^ d3
    p3 = d0 ^ d2 ^ d3
    if cr == 8:
        return d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5) | (p2 << 6) | (p3 << 7)
    return d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5)


def gray_decode(g):
    """Inverse of binary->Gray (g = b ^ (b >> 1)): recovers b from Gray label g."""
    b = g
    shift = 1
    while shift < 16:
        b ^= (b >> shift)
        shift <<= 1
    return b


def lora_modulate(payload_bytes, rate_name, perm=None, whiten=None):
    """Synthesize an SX1280 CR_LI LoRa packet at 1.625 Msps (OSR = 2, BW = 812.5 kHz)."""
    ri = RATES[rate_name]
    sf, cr, pre, ota = ri['sf'], ri['cr'], ri['pre'], ri['ota']
    n = 1 << sf
    data = bytearray(payload_bytes)
    assert len(data) == ota
    if whiten is not None:
        for i in range(ota):
            data[i] ^= whiten[i]
    elif perm is None:
        for i in range(ota):
            data[i] ^= LORA_WHITEN[i]

    # Nibbles -> Hamming codewords -> coded bit vector
    code_bits = []
    for byte in data:
        for nib in (byte & 0x0F, (byte >> 4) & 0x0F):
            cw = hamming_encode(nib, cr)
            for b in range(cr):
                code_bits.append((cw >> b) & 1)

    nibbles = ota * 2
    syms = []

    if perm is not None:
        # Custom --li-table permutation: full SF bits/sym without +1 offset
        n_blocks = (nibbles + sf - 1) // sf
        n_sym = n_blocks * cr
        raw_bits = [0] * (n_sym * sf)
        for k, bit in enumerate(code_bits):
            raw_bits[perm[k]] = bit
        for s in range(n_sym):
            val = 0
            for b in range(sf):
                val |= raw_bits[s * sf + b] << b
            syms.append(gray_decode(val))
    else:
        # Native SX1280 LORA_CR_LI: rectangular transpose + reduced-rate first 8 syms (SF>=7) + 1-bin offset
        total_bits = nibbles * cr
        if sf >= 7:
            rem = max(0, total_bits - 8 * (sf - 2))
            n_sym = 8 + (rem + sf - 1) // sf
            cap_bits = 8 * (sf - 2) + (n_sym - 8) * sf
        else:
            n_sym = (total_bits + sf - 1) // sf
            cap_bits = n_sym * sf
        raw_bits = [0] * cap_bits
        for k in range(nibbles):
            for j in range(cr):
                raw_bits[k + j * nibbles] = code_bits[k * cr + j]
        pos = 0
        for s in range(n_sym):
            reduced = (sf >= 7 and s < 8)
            nb = (sf - 2) if reduced else sf
            g = 0
            for b in range(nb):
                g |= raw_bits[pos] << b
                pos += 1
            v = gray_decode(g)
            a = (v << 2) if reduced else v
            syms.append(((a + 1) & (n - 1)) if sf >= 7 else (a & (n - 1)))

    # Synthesize oversampled (OSR = 2) chirps
    def chirp(sym_val, down=False):
        t = np.arange(2 * n, dtype=np.float64) / 2.0
        if down:
            phase = -2.0 * np.pi * (t * t / (2.0 * n) - 0.5 * t)
        else:
            u = (t + sym_val) % n
            phase = 2.0 * np.pi * (u * u / (2.0 * n) - 0.5 * u)
        return np.exp(1j * phase).astype(np.complex64)

    parts = [chirp(0) for _ in range(pre)]
    parts += [chirp(8), chirp(16)]
    dn = chirp(0, down=True)
    parts += [dn, dn, dn[:n // 2]]
    if sf <= 6:
        parts += [chirp(0), chirp(0)]
    parts += [chirp(s) for s in syms]
    return np.concatenate(parts)


def flrc_crc16(data, seed):
    crc = seed & 0xFFFF
    for byte in data:
        crc ^= (byte << 8)
        for _ in range(8):
            crc = ((crc << 1) ^ 0x3D65) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def conv_encode_k7(bits, g0=0o133, g1=0o171):
    """K=7 rate-1/2 encoder matching sniffer/src/viterbi.c (bit 6 of octal poly = newest bit u)."""
    def rev7(g):
        r = 0
        for i in range(7):
            if (g >> i) & 1:
                r |= 1 << (6 - i)
        return r
    m0, m1 = rev7(g0), rev7(g1)
    state = 0
    out = []
    for u in bits:
        reg = (state << 1) | (u & 1)
        out.append(bin(reg & m0).count('1') & 1)
        out.append(bin(reg & m1).count('1') & 1)
        state = reg & 63
    return out


def flrc_modulate(payload_bytes, sync_word, crc_seed, perm=None, g0=0o133, g1=0o171):
    """Synthesize an SX1280 FLRC GMSK burst at 2.6 Msps (SPS = 4)."""
    assert len(payload_bytes) == 8
    crc = flrc_crc16(payload_bytes, crc_seed)
    frame = bytes(payload_bytes) + struct.pack('>H', crc)
    data_bits = []
    for byte in frame:
        for b in range(7, -1, -1):
            data_bits.append((byte >> b) & 1)
    data_bits += [0] * 6  # 6 zero tail bits (86 bits total)
    coded = conv_encode_k7(data_bits, g0=g0, g1=g1)
    assert len(coded) == 172

    air_coded = list(coded)
    if perm is not None:
        air_coded = [0] * 172
        for k, bit in enumerate(coded):
            air_coded[perm[k]] = bit

    preamble = [1 if (i % 2 == 0) else 0 for i in range(53)]
    sync_bits = [(sync_word >> (31 - i)) & 1 for i in range(32)]
    all_bits = preamble + sync_bits + air_coded

    # GMSK BT=1 at SPS=4 (h = 0.5 -> ±pi/2 phase change per bit)
    sps = 4
    nrz = np.repeat(np.array([1.0 if b else -1.0 for b in all_bits], dtype=np.float64), sps)
    # Gaussian pulse shaping (BT = 1.0)
    t = np.arange(-sps, sps + 1, dtype=np.float64) / sps
    alpha = np.sqrt(2.0 * np.pi / np.log(2.0)) * 1.0
    g = np.exp(-0.5 * (alpha * t) ** 2)
    g /= g.sum()
    shaped = np.convolve(nrz, g, mode='same')
    phase = np.cumsum(shaped * (np.pi / (2.0 * sps)))
    return np.exp(1j * phase).astype(np.complex64)


class WidebandScene:
    """160 Msps wideband ELRS 2.4 GHz capture at LO = 2437.9 MHz (W1700K packed 14-bit slices)."""

    def __init__(self, seconds, fs=FS_HZ, lo_hz=LO_HZ, noise_rms=16.0, seed=11):
        n_slices = int(np.ceil(seconds * fs / SLICE_SAMPLES))
        self.n_samples = n_slices * SLICE_SAMPLES
        self.fs = fs
        self.lo_hz = lo_hz
        self.noise_rms = noise_rms
        rng = np.random.default_rng(seed)
        sigma = noise_rms / np.sqrt(2.0)
        self.iq = (rng.normal(0.0, sigma, self.n_samples) +
                   1j * rng.normal(0.0, sigma, self.n_samples)).astype(np.complex64)

    def add(self, wave, wave_fs, channel, at_s, snr_db=20.0, cfo_hz=0.0):
        # Upsample wave from wave_fs to self.fs via linear interpolation (clean & fast for tests)
        n_out = int(round(len(wave) * self.fs / wave_fs))
        start = int(round(at_s * self.fs))
        if start < 0 or start + n_out > self.n_samples:
            raise ValueError(f'burst at {at_s}s exceeds scene length')
        src_pos = np.arange(n_out, dtype=np.float64) * (wave_fs / self.fs)
        idx = np.floor(src_pos).astype(np.int64)
        frac = (src_pos - idx).astype(np.float32)
        idx1 = np.minimum(idx + 1, len(wave) - 1)
        up = wave[idx] * (1.0 - frac) + wave[idx1] * frac

        # Scale amplitude to match target in-channel SNR (channel BW ≈ 937.5 kHz in 160 MHz)
        in_ch_noise_pwr = (self.noise_rms ** 2) * (937500.0 / self.fs)
        target_pwr = in_ch_noise_pwr * (10.0 ** (snr_db / 10.0))
        cur_pwr = float(np.mean(np.abs(up) ** 2))
        gain = np.sqrt(target_pwr / max(cur_pwr, 1e-12))

        off_hz = (elrs_channel_hz(channel) - self.lo_hz) + cfo_hz
        t = (start + np.arange(n_out, dtype=np.float64)) / self.fs
        carrier = np.exp(2j * np.pi * off_hz * t).astype(np.complex64)
        self.iq[start:start + n_out] += (up * np.float32(gain)) * carrier

    def write(self, path, dc=24.0 - 15.0j, ci16=False):
        x = self.iq + np.complex64(dc)
        vi = np.clip(np.round(x.real), -8192, 8191).astype(np.int32)
        vq = np.clip(np.round(x.imag), -8192, 8191).astype(np.int32)
        if ci16:
            out = np.empty(2 * len(x), dtype='<i2')
            out[0::2] = vi.astype('<i2')
            out[1::2] = vq.astype('<i2')
            out.tofile(path)
        else:
            words = (((vi & 0x3FFF) << 16) | (vq & 0x3FFF)).astype('<u4')
            words.tofile(path)
        return Path(path)


class DualWidebandScene:
    """160 Msps dual-RX wideband capture packed in MT7996 128-bit beats:
    [p0(2k), p0(2k+1), p1(2k), p1(2k+1)], 1024 time samples/slice per path (8192 B/slice)."""

    def __init__(self, seconds, fs=FS_HZ, lo_hz=LO_HZ, noise_rms0=16.0, noise_rms1=16.0, seed=29):
        slice_samp = SLICE_SAMPLES // 2
        n_slices = int(np.ceil(seconds * fs / slice_samp))
        self.n_samples = n_slices * slice_samp
        self.fs = fs
        self.lo_hz = lo_hz
        self.noise_rms0 = noise_rms0
        self.noise_rms1 = noise_rms1
        rng = np.random.default_rng(seed)
        s0 = noise_rms0 / np.sqrt(2.0)
        s1 = noise_rms1 / np.sqrt(2.0)
        self.iq0 = (rng.normal(0.0, s0, self.n_samples) +
                    1j * rng.normal(0.0, s0, self.n_samples)).astype(np.complex64)
        self.iq1 = (rng.normal(0.0, s1, self.n_samples) +
                    1j * rng.normal(0.0, s1, self.n_samples)).astype(np.complex64)

    def add(self, wave, wave_fs, channel, at_s, snr0_db=20.0, snr1_db=20.0,
            phase1_deg=0.0, cfo_hz=0.0):
        n_out = int(round(len(wave) * self.fs / wave_fs))
        start = int(round(at_s * self.fs))
        if start < 0 or start + n_out > self.n_samples:
            raise ValueError(f'burst at {at_s}s exceeds dual scene length')
        src_pos = np.arange(n_out, dtype=np.float64) * (wave_fs / self.fs)
        idx = np.floor(src_pos).astype(np.int64)
        frac = (src_pos - idx).astype(np.float32)
        idx1 = np.minimum(idx + 1, len(wave) - 1)
        up = wave[idx] * (1.0 - frac) + wave[idx1] * frac

        cur_pwr = float(np.mean(np.abs(up) ** 2))
        off_hz = (elrs_channel_hz(channel) - self.lo_hz) + cfo_hz
        t = (start + np.arange(n_out, dtype=np.float64)) / self.fs
        carrier = np.exp(2j * np.pi * off_hz * t).astype(np.complex64)
        sig = up * carrier

        if snr0_db is not None:
            in_ch0 = (self.noise_rms0 ** 2) * (937500.0 / self.fs)
            g0 = np.sqrt(in_ch0 * (10.0 ** (snr0_db / 10.0)) / max(cur_pwr, 1e-12))
            self.iq0[start:start + n_out] += sig * np.float32(g0)
        if snr1_db is not None:
            in_ch1 = (self.noise_rms1 ** 2) * (937500.0 / self.fs)
            g1 = np.sqrt(in_ch1 * (10.0 ** (snr1_db / 10.0)) / max(cur_pwr, 1e-12))
            rot = np.complex64(np.exp(1j * np.deg2rad(phase1_deg)))
            self.iq1[start:start + n_out] += sig * (np.float32(g1) * rot)

    def write(self, path, dc0=24.0 - 15.0j, dc1=-19.0 + 27.0j):
        x0 = self.iq0 + np.complex64(dc0)
        x1 = self.iq1 + np.complex64(dc1)
        vi0 = np.clip(np.round(x0.real), -8192, 8191).astype(np.int32)
        vq0 = np.clip(np.round(x0.imag), -8192, 8191).astype(np.int32)
        vi1 = np.clip(np.round(x1.real), -8192, 8191).astype(np.int32)
        vq1 = np.clip(np.round(x1.imag), -8192, 8191).astype(np.int32)
        w0 = (((vi0 & 0x3FFF) << 16) | (vq0 & 0x3FFF)).astype('<u4')
        w1 = (((vi1 & 0x3FFF) << 16) | (vq1 & 0x3FFF)).astype('<u4')
        n_beats = self.n_samples // 2
        beats = np.empty((n_beats, 4), dtype='<u4')
        beats[:, 0] = w0[0::2]
        beats[:, 1] = w0[1::2]
        beats[:, 2] = w1[0::2]
        beats[:, 3] = w1[1::2]
        beats.tofile(path)
        return Path(path)


# ---- C build helpers for tests ----------------------------------------------------------------

_tmp_dir = None
_built = {}


def _out_dir():
    global _tmp_dir
    if _tmp_dir is None:
        _tmp_dir = tempfile.mkdtemp(prefix='w1700k-elrs-test-')
        atexit.register(shutil.rmtree, _tmp_dir, True)
    return Path(_tmp_dir)


def build_elrsd():
    """Build w1700k-elrsd via elrs/build.py host."""
    if 'elrsd' not in _built:
        res = subprocess.run([sys.executable, str(ELRS / 'build.py'), 'host'], capture_output=True, text=True)
        if res.returncode:
            raise AssertionError(f'elrs/build.py host failed:\n{res.stderr}\n{res.stdout}')
        _built['elrsd'] = str(ELRS / 'build/host/w1700k-elrsd')
    return _built['elrsd']


def build_proto_harness():
    """Compile a small C test harness for proto.c primitives with ASan/UBSan."""
    if 'proto_check' in _built:
        return _built['proto_check']
    src = _out_dir() / 'proto_check.c'
    src.write_text(r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "elrs.h"

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "fhss")) {
        uint32_t seed = (uint32_t)strtoul(argv[2], NULL, 0);
        int ver = argc > 3 ? atoi(argv[3]) : 4;
        uint8_t seq[ELRS_FHSS_LEN];
        elrs_fhss_generate_ver(seed, ver, seq);
        for (int i = 0; i < ELRS_FHSS_LEN; i++)
            printf("%s%u", i ? "," : "", (unsigned)seq[i]);
        putchar('\n');
        return 0;
    }
    if (!strcmp(argv[1], "crc14")) {
        uint8_t pkt[13];
        int len = (int)strlen(argv[2]) / 2;
        for (int i = 0; i < len; i++) {
            unsigned v = 0;
            sscanf(argv[2] + 2 * i, "%2x", &v);
            pkt[i] = (uint8_t)v;
        }
        uint16_t init = elrs_crc14_recover_init(pkt, len);
        uint8_t work[13];
        memcpy(work, pkt, (size_t)len);
        work[0] &= 0x03u;
        uint16_t fwd = elrs_crc14_calc(work, (size_t)(len - 1), init);
        printf("%u %u\n", (unsigned)init, (unsigned)fwd);
        return 0;
    }
    if (!strcmp(argv[1], "crc16")) {
        uint8_t pkt[13];
        int len = (int)strlen(argv[2]) / 2;
        for (int i = 0; i < len; i++) {
            unsigned v = 0;
            sscanf(argv[2] + 2 * i, "%2x", &v);
            pkt[i] = (uint8_t)v;
        }
        uint16_t init = elrs_crc16_recover_init(pkt, len);
        uint16_t fwd = elrs_crc16_calc(pkt, (size_t)(len - 2), init);
        printf("%u %u\n", (unsigned)init, (unsigned)fwd);
        return 0;
    }
    if (!strcmp(argv[1], "search")) {
        uint8_t u4 = (uint8_t)strtoul(argv[2], NULL, 0);
        uint8_t u5 = (uint8_t)strtoul(argv[3], NULL, 0);
        int ver = atoi(argv[4]);
        int top2 = atoi(argv[5]);
        int has_u3 = atoi(argv[6]);
        uint8_t u3 = (uint8_t)strtoul(argv[7], NULL, 0);
        struct elrs_hop_obs obs[16];
        int n = 0;
        for (int i = 8; i + 1 < argc && n < 16; i += 2) {
            obs[n].hop_delta = atoi(argv[i]);
            obs[n].channel = (uint8_t)atoi(argv[i + 1]);
            n++;
        }
        uint32_t seed = 0;
        int phase = 0;
        int matches = elrs_seed_search(u4, u5, ver, top2, has_u3, u3, obs, n, &seed, &phase);
        printf("%d %08x %d\n", matches, seed, phase);
        return 0;
    }
    if (!strcmp(argv[1], "search_gem")) {
        uint8_t u4 = (uint8_t)strtoul(argv[2], NULL, 0);
        uint8_t u5 = (uint8_t)strtoul(argv[3], NULL, 0);
        int ver = atoi(argv[4]);
        struct elrs_hop_obs obs[16];
        int n = 0;
        for (int i = 5; i + 1 < argc && n < 16; i += 2) {
            obs[n].hop_delta = atoi(argv[i]);
            obs[n].channel = (uint8_t)atoi(argv[i + 1]);
            n++;
        }
        uint32_t seed = 0;
        int phase = 0;
        int matches = elrs_seed_search_ex(u4, u5, ver, 1, 0, 0, 1, obs, n, &seed, &phase);
        printf("%d %08x %d\n", matches, seed, phase);
        return 0;
    }
    return 2;
}
''')
    out = _out_dir() / 'proto_check'
    cmd = [*CC, '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
           '-fsanitize=undefined,address', '-fno-sanitize-recover=all',
           f'-I{ELRS / "src"}', f'-I{ROOT / "services/common/src"}',
           str(src), str(ELRS / 'src/proto.c'), '-lm', '-pthread', '-o', str(out)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode:
        raise AssertionError(f'proto_check compile failed:\n{res.stderr}')
    _built['proto_check'] = str(out)
    return _built['proto_check']


def build_lora_dual_harness():
    """Compile a small C test harness for elrs_lora_demod_dual_ex / elrs_lora_demod_ex with ASan/UBSan."""
    if 'lora_dual_check' in _built:
        return _built['lora_dual_check']
    src = _out_dir() / 'lora_dual_check.c'
    src.write_text(r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "elrs.h"

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    int dual = atoi(argv[1]);
    unsigned int mask = (unsigned int)strtoul(argv[2], NULL, 0);
    int iq_mode = atoi(argv[3]);
    FILE *f = fopen(argv[4], "rb");
    if (!f) return 3;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    int n_cf = (int)(sz / (long)sizeof(cf));
    cf *buf = malloc((size_t)sz);
    if (!buf || (long)fread(buf, 1, (size_t)sz, f) != sz) {
        fclose(f);
        free(buf);
        return 4;
    }
    fclose(f);
    struct elrs_lora_rx *rx = elrs_lora_new(NULL);
    struct elrs_lora_pkt pkts[8];
    int np;
    if (dual) {
        int half = n_cf / 2;
        np = elrs_lora_demod_dual_ex(rx, buf, buf + half, half, mask, iq_mode, pkts, 8);
    } else {
        np = elrs_lora_demod_ex(rx, buf, n_cf, mask, iq_mode, pkts, 8);
    }
    printf("%d", np);
    for (int i = 0; i < np; i++) {
        printf(" %d:%d:%d:%.2f:", pkts[i].rate_id, pkts[i].iq_invert, pkts[i].fec_uncorr, pkts[i].snr_db);
        for (int j = 0; j < pkts[i].len; j++)
            printf("%02x", pkts[i].bytes[j]);
    }
    putchar('\n');
    elrs_lora_free(rx);
    free(buf);
    return 0;
}
''')
    out = _out_dir() / 'lora_dual_check'
    cmd = [*CC, '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
           '-fsanitize=undefined,address', '-fno-sanitize-recover=all',
           f'-I{ELRS / "src"}', f'-I{ROOT / "services/common/src"}',
           str(src), str(ELRS / 'src/lora.c'), str(ELRS / 'src/proto.c'),
           '-lm', '-pthread', '-o', str(out)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode:
        raise AssertionError(f'lora_dual_check compile failed:\n{res.stderr}')
    _built['lora_dual_check'] = str(out)
    return _built['lora_dual_check']


# ---- Unit tests: FHSS, CRC14 affine solver, 32k/128k seed lock --------------------------------

@NEEDS_CC
class ProtocolUnitTest(unittest.TestCase):
    def run_proto(self, *args):
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0')
        res = subprocess.run([build_proto_harness(), *map(str, args)], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout.strip()

    def test_fhss_lcg_sequence_matches_reference_and_invariants(self):
        for ver, sync_ch in ((3, 41), (4, 40)):
            for seed in (0x00000003, 0x12345678, 0x7FABCDEF, 0x42198704):
                got = [int(x) for x in self.run_proto('fhss', hex(seed), ver).split(',')]
                want = elrs_fhss_generate(seed, version=ver)
                self.assertEqual(got, want, f'ver {ver} seed {seed:#x}')
                self.assertEqual(len(got), 240)
                for blk in range(3):
                    block = got[blk * 80:(blk + 1) * 80]
                    self.assertEqual(block[0], sync_ch, f'position 0 of every v{ver} block is sync ch {sync_ch}')
                    self.assertEqual(sorted(block), list(range(80)), 'every block is a permutation of 0..79')
        # Top bit of UID[2] (bit 31) is discarded mod 2^31
        a = self.run_proto('fhss', '0x12345678', 3)
        b = self.run_proto('fhss', '0x92345678', 3)
        self.assertEqual(a, b)

    def test_crc14_and_crc16_affine_initializer_recovery_ota4_and_ota8(self):
        for init in (0x0000, 0x0003, 0x1A2B, 0x2E57, 0x3FFF):
            raw = bytearray((i * 37 + init) & 0xFF for i in range(8))
            raw[0] = (raw[0] & 0x03)
            pkt = pack_ota_crc(raw, init)
            rec_s, fwd_s = self.run_proto('crc14', pkt.hex()).split()
            self.assertEqual(int(rec_s), init)
            want_crc = ((pkt[0] >> 2) << 8) | pkt[-1]
            self.assertEqual(int(fwd_s), want_crc)
        for init in (0x0000, 0xDC08, 0x3D65, 0xA55A, 0xFFFF):
            raw = bytearray((i * 53 + init) & 0xFF for i in range(13))
            pkt = pack_ota_crc(raw, init)
            rec_s, fwd_s = self.run_proto('crc16', pkt.hex()).split()
            self.assertEqual(int(rec_s), init)
            want_crc = pkt[11] | (pkt[12] << 8)
            self.assertEqual(int(fwd_s), want_crc)

    def test_32k_and_128k_seed_search_locks_uniquely(self):
        uid = [0xAA, 0xBB, 0x5A, 0x9C, 0xD3, 0x47]  # note: uid[4]=0xD3 has top 2 bits = 3!
        for ver in (3, 4):
            seed = elrs_uid_seed(uid, ver)
            seq = elrs_fhss_generate(seed, version=ver)
            phase = 113
            # 5 observed hops guarantee unique lock in both 32k (top2 known) and 128k (top2 unknown) searches
            obs5 = []
            for d in (0, 1, 2, 3, 4):
                obs5 += [str(d), str(seq[(phase + d) % 240])]
            # 32k search (top 2 bits known, e.g. from SYNC)
            m, found_seed, found_phase = self.run_proto(
                'search', hex(uid[4]), hex(uid[5]), ver, 1, 0, 0, *obs5).split()
            self.assertEqual((int(m), int(found_seed, 16), int(found_phase)), (1, seed, phase))
            # 128k search (top 2 bits unknown -> pure RC-only blind lock!)
            m, found_seed, found_phase = self.run_proto(
                'search', hex(uid[4] & 0x3F), hex(uid[5]), ver, 0, 0, 0, *obs5).split()
            self.assertEqual((int(m), int(found_seed, 16), int(found_phase)), (1, seed, phase))
            # Gemini mod-40 search (6 hops mixing primary ch and (ch+40)%80)
            obs6_gem = []
            for d in range(6):
                c = seq[(phase + d) % 240]
                if d % 2 == 1:
                    c = (c + 40) % 80
                obs6_gem += [str(d), str(c)]
            m, found_seed, found_phase = self.run_proto(
                'search_gem', hex(uid[4]), hex(uid[5]), ver, *obs6_gem).split()
            self.assertEqual((int(m), int(found_seed, 16), int(found_phase)), (1, seed, phase))

    @unittest.skipUnless(sys.platform == 'linux', 'Linux syscall/serial/socket APIs (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_non_final_pipe_drain_and_out_of_order_proto(self):
        """Regression test: elrs_pipe_drain(p, upto_seq) stops on a non-final ring and
        out-of-order blind ELRS 4.x packet arrivals still discover and lock cleanly."""
        harness = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "elrs.h"

static int lock_events = 0;
static void on_ev(void *ctx, const char *json, size_t len)
{
	(void)ctx;
	(void)len;
	if (strstr(json, "\"event\":\"lock\""))
		lock_events++;
}

int main(void)
{
	/* 1. Non-final ring drain must stop promptly at upto_seq. */
	const uint32_t n_slices = 128;
	uint64_t completed = 32;
	uint32_t *ctrl = calloc(n_slices, sizeof(uint32_t));
	uint8_t *slices = calloc(n_slices, ELRS_SLICE_BYTES);
	assert(ctrl && slices);
	for (uint32_t i = 0; i < n_slices; i++)
		ctrl[i] = (uint32_t)ELRS_SLICE_BYTES << 16;
	struct elrs_ring_view view = {
		.completed = &completed,
		.ctrl = ctrl,
		.slices = slices,
		.n_slices = n_slices,
		.slots = 16,
		.final = 0,
	};
	struct elrs_pipe_cfg cfg = {
		.fs = ELRS_DEFAULT_FS,
		.lo_hz = ELRS_DEFAULT_LO_HZ,
		.workers = 2,
		.mode = ELRS_MODE_ALL,
		.open_db = 7.0f,
		.strong_db = 12.0f,
		.shed_s = 1.0,
		.drop_s = 10.0,
	};
	struct elrs_pipe *pipe = elrs_pipe_new(&cfg, &view, NULL, NULL);
	assert(pipe);
	assert(elrs_pipe_start(pipe, 0, 1000000000ull) == 0);
	elrs_pipe_drain(pipe, 32);
	struct elrs_pipe_stats st;
	elrs_pipe_stats(pipe, &st);
	assert(st.slices == 32);
	assert(st.bursts_lapped == 0);
	elrs_pipe_free(pipe);
	free(ctrl);
	free(slices);

	/* 2. Out-of-order blind 3.x packets must still preserve monotonic last_sample & lock. */
	struct elrs_proto *pr = elrs_proto_new(ELRS_DEFAULT_FS, on_ev, NULL);
	assert(pr);
	uint32_t seed = (0x21u << 24) | (0x34u << 16) | (0x56u << 8) | (0x78u ^ 3u);
	uint8_t seq[ELRS_FHSS_LEN];
	elrs_fhss_generate_ver(seed, 3, seq);
	uint16_t init14 = (uint16_t)((((uint16_t)0x56u << 8) | 0x78u) ^ 3u) & 0x3FFFu;
	const int phase = 19;
	const int order[6] = { 1, 0, 3, 2, 5, 4 };	/* pairwise reversed worker completion */
	for (int idx = 0; idx < 6; idx++) {
		int hop = order[idx];
		struct elrs_lora_pkt pkt = { .len = 8, .rate_id = ELRS_RATE_L500, .sf = 5, .cr = 6 };
		pkt.bytes[0] = 0x00;	/* RCDATA */
		pkt.bytes[1] = (uint8_t)(hop + 1);
		uint16_t crc = elrs_crc14_calc(pkt.bytes, 7, init14);
		pkt.bytes[0] = (uint8_t)((pkt.bytes[0] & 0x03u) | ((crc >> 8) << 2));
		pkt.bytes[7] = (uint8_t)(crc & 0xFFu);
		int64_t samp = (int64_t)(hop * 8000ll) * 160ll + 100000ll;
		struct elrs_rx_meta m = {
			.t_ns = 1000000000ull + (uint64_t)hop * 8000000ull,
			.sample = samp,
			.end_sample = samp + 240000ll,
			.channel = seq[(phase + hop) % ELRS_FHSS_LEN],
			.rate_id = ELRS_RATE_L500,
			.rssi_dbfs = -25.0f,
			.snr_db = 12.0f,
		};
		elrs_proto_feed_lora(pr, &pkt, &m, NULL);
	}
	uint64_t pkts = 0, locked = 0;
	elrs_proto_counts(pr, &pkts, &locked, NULL, NULL, NULL, NULL);
	assert(locked == 1 && lock_events == 1);
	elrs_proto_free(pr);
	puts("OK");
	return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'drain_ooo.c'
            exe = Path(tmp) / 'drain_ooo'
            src.write_text(harness)
            cmd = [
                *CC, '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ELRS / "src"}', f'-I{ROOT / "services/common/src"}',
                f'-I{ROOT / "services/common/third_party/minmea"}',
                str(src),
                str(ELRS / 'src/elrs_pipe.c'), str(ELRS / 'src/detect.c'), str(ELRS / 'src/ddc.c'),
                str(ELRS / 'src/lora.c'), str(ELRS / 'src/flrc.c'), str(ELRS / 'src/proto.c'),
                str(ELRS / 'src/meshtastic.c'), str(ELRS / 'src/rc_classifier.c'),
                str(ROOT / 'services/common/src/viterbi.c'), str(ROOT / 'services/common/src/gps.c'),
                str(ROOT / 'services/common/src/aoa.c'),
                str(ROOT / 'services/common/third_party/minmea/minmea.c'),
                '-lm', '-pthread', '-o', str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('OK', run.stdout)

    def test_flrc_clutter_rejection_post_lock_demotion_and_filter_clamp(self):
        """ASAN+UBSAN C unit tests for FLRC false-positive filters (#18):
        1. Off-frequency -400 kHz BLE-like carrier & all-zero 0x52500000 payload rejected.
        2. Blind FLRC requires inner OTA CRC14 alongside hardware CRC16.
        3. Undecoded FLRC_DETECT never creates links, populates known_flrc_syncs, or locks.
        4. FLRC lock requires >= 4 distinct channels matching fhss_seq (3 hops do not lock).
        5. Post-lock FHSS verification preserves lock across fades and demotes sustained misses.
        6. detect.c filter_mhz clamps out-of-passband skirt channels (ch 65..74 @ lo=2421, filter=80)."""
        harness = r'''
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "elrs.h"

static int g_locks = 0;
static void on_ev(void *ctx, const char *json, size_t len)
{
	(void)ctx;
	(void)len;
	if (strstr(json, "\"event\":\"lock\""))
		g_locks++;
}

static void encode_flrc_iq(const uint8_t payload[8], uint32_t sw, uint16_t crc_seed,
			   float cfo_hz, cf *out, int *out_n)
{
	uint16_t crc = elrs_flrc_crc16(payload, 8, crc_seed);
	uint8_t frame[10];
	memcpy(frame, payload, 8);
	frame[8] = (uint8_t)(crc >> 8);
	frame[9] = (uint8_t)(crc & 0xFFu);

	uint8_t dbits[86] = {0};
	for (int i = 0; i < 80; i++)
		dbits[i] = (frame[i / 8] >> (7 - (i & 7))) & 1u;

	/* K=7 rate-1/2 (0133, 0171) matching viterbi.c */
	uint8_t coded[172];
	unsigned int state = 0;
	for (int i = 0; i < 86; i++) {
		unsigned int reg = (state << 1) | dbits[i];
		/* rev7(0133)=0155=0x6D, rev7(0171)=0117=0x4F */
		coded[2 * i]     = (uint8_t)__builtin_parity(reg & 0x6Du);
		coded[2 * i + 1] = (uint8_t)__builtin_parity(reg & 0x4Fu);
		state = reg & 63u;
	}

	uint8_t bits[53 + 32 + 172];
	for (int i = 0; i < 53; i++)
		bits[i] = (uint8_t)((i % 2) == 0 ? 1 : 0);
	for (int i = 0; i < 32; i++)
		bits[53 + i] = (uint8_t)((sw >> (31 - i)) & 1u);
	memcpy(bits + 53 + 32, coded, 172);

	const int sps = 4;
	int nb = 53 + 32 + 172;
	double ph = 0.0;
	double cfo_inc = 2.0 * 3.14159265358979323846 * (double)cfo_hz / ELRS_FLRC_FS_HZ;
	for (int b = 0; b < nb; b++) {
		double sgn = bits[b] ? 1.0 : -1.0;
		for (int k = 0; k < sps; k++) {
			ph += sgn * (3.14159265358979323846 / (2.0 * sps)) + cfo_inc;
			out[b * sps + k] = (float)cos(ph) + (float)sin(ph) * I;
		}
	}
	*out_n = nb * sps;
}

int main(void)
{
	struct elrs_flrc_rx *rx = elrs_flrc_new(NULL);
	assert(rx != NULL);
	cf iq[1200];
	struct elrs_flrc_pkt pkts[4];
	int n_iq = 0;

	/* 1a. Pure -400 kHz BLE-like off-frequency carrier must produce 0 decoded FLRC packets. */
	{
		double ph = 0.0;
		double inc = 2.0 * 3.14159265358979323846 * (-400000.0) / ELRS_FLRC_FS_HZ;
		for (int i = 0; i < 1100; i++) {
			ph += inc;
			iq[i] = (float)cos(ph) + (float)sin(ph) * I;
		}
		int n = elrs_flrc_demod(rx, iq, 1100, NULL, 0, pkts, 4);
		for (int i = 0; i < n; i++)
			assert(!pkts[i].decoded);
		uint32_t bad_sw = 0x52500000u;
		n = elrs_flrc_demod(rx, iq, 1100, &bad_sw, 1, pkts, 4);
		assert(n == 0);
	}

	/* 1b. Degenerate all-zero payload with 0x52500000 (CRC16(0,0)==0) must be rejected. */
	{
		uint8_t zeros[8] = {0};
		encode_flrc_iq(zeros, 0x52500000u, 0x0000u, 0.0f, iq, &n_iq);
		int n = elrs_flrc_demod(rx, iq, n_iq, NULL, 0, pkts, 4);
		for (int i = 0; i < n; i++)
			assert(!pkts[i].decoded);
	}

	/* 2. Blind FLRC with valid hardware CRC16 but INVALID inner OTA CRC14 must be rejected. */
	{
		uint32_t sw = 0x04010811u; /* popcount=5 (valid MD5-like low popcount) */
		uint8_t bad_ota[8] = {0x00, 0x55, 0xAA, 0x12, 0x34, 0x56, 0x78, 0x99};
		/* Deliberately corrupt inner CRC14 so ota3_ok == 0 and ota4_ok == 0. */
		uint16_t init14 = elrs_crc14_recover_init(bad_ota, 8);
		if (init14 == (sw & 0x3FFFu) || ((init14 ^ ((sw ^ 0x0404u) & 0x3FFFu)) < 256u))
			bad_ota[7] ^= 0xFFu;
		encode_flrc_iq(bad_ota, sw, (uint16_t)(sw & 0xFFFFu), 0.0f, iq, &n_iq);
		int n = elrs_flrc_demod(rx, iq, n_iq, NULL, 0, pkts, 4);
		for (int i = 0; i < n; i++)
			assert(!pkts[i].decoded);

		/* Now set valid inner OTA3 CRC14 on the SAME low-popcount (popcount=5) sync word: MUST decode! */
		uint8_t good_ota[8] = {0x00, 0x55, 0xAA, 0x12, 0x34, 0x56, 0x78, 0x00};
		uint16_t c14 = elrs_crc14_calc(good_ota, 7, (uint16_t)(sw & 0x3FFFu));
		good_ota[0] = (uint8_t)((good_ota[0] & 0x03u) | ((c14 >> 8) << 2));
		good_ota[7] = (uint8_t)(c14 & 0xFFu);
		encode_flrc_iq(good_ota, sw, (uint16_t)(sw & 0xFFFFu), 0.0f, iq, &n_iq);
		n = elrs_flrc_demod(rx, iq, n_iq, NULL, 0, pkts, 4);
		assert(n == 1 && pkts[0].decoded == 1 && pkts[0].crc_ok == 1);
		assert(memcmp(pkts[0].bytes, good_ota, 8) == 0);

		/* Same valid packet with -200 kHz CFO (|cfo_rad_bit| > 0.8) must be rejected. */
		encode_flrc_iq(good_ota, sw, (uint16_t)(sw & 0xFFFFu), -200000.0f, iq, &n_iq);
		n = elrs_flrc_demod(rx, iq, n_iq, NULL, 0, pkts, 4);
		for (int i = 0; i < n; i++)
			assert(!pkts[i].decoded);
	}
	elrs_flrc_free(rx);

	/* 3, 4, 5. Protocol tests: FLRC_DETECT ignored, >=4 distinct hops required, post-lock demotion. */
	{
		const double fs = 160000000.0;
		struct elrs_proto *p = elrs_proto_new(fs, on_ev, NULL);
		assert(p != NULL);
		uint32_t seed = 0x04010811u;
		uint8_t seq[ELRS_FHSS_LEN];
		elrs_fhss_generate_ver(seed, 3, seq);

		/* 3. Undecoded FLRC_DETECT must NOT create a link or populate known_flrc_syncs. */
		struct elrs_flrc_pkt det = {0};
		det.sync_word = 0x52500000u;
		det.decoded = 0;
		det.crc_ok = 0;
		struct elrs_rx_meta m = {0};
		m.channel = 26;
		m.sample = 100000;
		elrs_proto_feed_flrc(p, &det, &m, NULL);
		uint32_t known[8];
		assert(elrs_proto_known_flrc_syncs(p, known, 8) == 0);
		int active = 0;
		elrs_proto_counts(p, NULL, NULL, NULL, NULL, NULL, &active);
		assert(active == 0);

		/* 4. Valid decoded FLRC packets: 3 hops must NOT lock; 4th distinct hop MUST lock! */
		struct elrs_flrc_pkt gp = {0};
		gp.sync_word = seed;
		gp.decoded = 1;
		gp.crc_ok = 1;
		gp.bytes[0] = 0x00;
		gp.bytes[1] = 0x42;
		uint16_t c14 = elrs_crc14_calc(gp.bytes, 7, (uint16_t)(seed & 0x3FFFu));
		gp.bytes[0] = (uint8_t)((gp.bytes[0] & 0x03u) | ((c14 >> 8) << 2));
		gp.bytes[7] = (uint8_t)(c14 & 0xFFu);

		int phase = 10;
		int64_t hop_s = (int64_t)(0.002 * fs); /* F1000: 2 ms per hop */
		g_locks = 0;
		for (int h = 0; h < 3; h++) {
			m.channel = seq[(phase + h) % ELRS_FHSS_LEN];
			m.sample = 1000000 + (int64_t)h * hop_s;
			elrs_proto_feed_flrc(p, &gp, &m, NULL);
		}
		assert(g_locks == 0);
		/* 4th distinct hop locks! */
		m.channel = seq[(phase + 3) % ELRS_FHSS_LEN];
		m.sample = 1000000 + 3 * hop_s;
		elrs_proto_feed_flrc(p, &gp, &m, NULL);
		assert(g_locks == 1);

		/* 5a. Long RF fade (skip 50 hops = 100 ms) then valid FHSS packet: MUST stay locked! */
		m.channel = seq[(phase + 53) % ELRS_FHSS_LEN];
		m.sample = 1000000 + 53 * hop_s;
		elrs_proto_feed_flrc(p, &gp, &m, NULL);
		int any_locked = 0;
		elrs_proto_match_locked(p, m.channel, m.sample, NULL, NULL, NULL, &any_locked);
		assert(any_locked == 1);

		/* 5b. Sustained contradictory channels (8 consecutive wrong hops): MUST demote from LINK_LOCKED! */
		for (int k = 0; k < 8; k++) {
			int h = 54 + k;
			int exp_ch = seq[(phase + h) % ELRS_FHSS_LEN];
			int wrong_ch = (exp_ch + 17) % ELRS_CHANNELS;
			if (wrong_ch == seq[(phase + h - 1) % ELRS_FHSS_LEN] ||
			    wrong_ch == seq[(phase + h + 1) % ELRS_FHSS_LEN])
				wrong_ch = (wrong_ch + 5) % ELRS_CHANNELS;
			m.channel = wrong_ch;
			m.sample = 1000000 + (int64_t)h * hop_s;
			elrs_proto_feed_flrc(p, &gp, &m, NULL);
		}
		any_locked = 0;
		elrs_proto_match_locked(p, 0, m.sample, NULL, NULL, NULL, &any_locked);
		assert(any_locked == 0);
		elrs_proto_free(p);
	}

	/* 6. detect.c filter_mhz clamping: lo=2421 MHz, filter=80 MHz -> ch 0..64 usable, ch 65..79 excluded! */
	{
		struct elrs_detect_cfg dcfg = {
			.fs = 160000000.0,
			.lo_hz = 2421000000.0,
			.open_db = 9.0f,
			.strong_db = 14.0f,
			.filter_mhz = 80,
		};
		struct elrs_detect *d = elrs_detect_new(&dcfg, NULL, NULL);
		assert(d != NULL);
		assert(elrs_detect_channel_usable(d, 2) == 1);
		assert(elrs_detect_channel_usable(d, 26) == 1);
		assert(elrs_detect_channel_usable(d, 64) == 1);
		for (int ch = 65; ch < ELRS_CHANNELS; ch++)
			assert(elrs_detect_channel_usable(d, ch) == 0);
		/* Widening to 160 MHz restores upper channels once next slice applies filter update. */
		elrs_detect_set_filter(d, 160);
		elrs_detect_slice(d, 0, NULL);
		assert(elrs_detect_channel_usable(d, 70) == 1);
		elrs_detect_free(d);
	}

	puts("OK");
	return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'flrc_filter_check.c'
            exe = Path(tmp) / 'flrc_filter_check'
            src.write_text(harness)
            cmd = [
                *CC, '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ELRS / "src"}', f'-I{ROOT / "services/common/src"}',
                str(src),
                str(ELRS / 'src/flrc.c'), str(ELRS / 'src/proto.c'),
                str(ELRS / 'src/detect.c'), str(ROOT / 'services/common/src/viterbi.c'),
                '-lm', '-pthread', '-o', str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0')
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('OK', run.stdout)

    def test_out_of_order_and_slot_phase_lock_determinism(self):
        """ASAN+UBSAN C regression test for order-independent & slot-phase-exact hop tracking:
        A. FLRC F500 exact Run #93 out-of-order arrival (18ms before 16ms, slot-1 transitions).
        B. FLRC F500 weak 1-pkt/hop with 0 same-channel pairs & reversed arrival order.
        C. FLRC F1000 mixed slot-0/slot-1 scrambled arrival.
        D. LoRa v4 L150 out-of-order mixed slots with SYNC arriving last.
        E. Monotonic flrc_sync_gen across discovery, duplicate packets, and elrs_proto_clear()."""
        harness = r'''
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "elrs.h"

static int g_locks = 0;
static char g_last_lock[512];

static void on_ev(void *ctx, const char *json, size_t len)
{
	(void)ctx;
	if (strstr(json, "\"event\":\"lock\"")) {
		g_locks++;
		size_t n = len < sizeof(g_last_lock) - 1 ? len : sizeof(g_last_lock) - 1;
		memcpy(g_last_lock, json, n);
		g_last_lock[n] = '\0';
	}
}

static struct elrs_flrc_pkt make_flrc_rc_v3(uint32_t seed, uint8_t seq_byte)
{
	struct elrs_flrc_pkt p = { 0 };
	p.sync_word = seed;
	p.decoded = 1;
	p.crc_ok = 1;
	p.bytes[0] = 0x00;
	p.bytes[1] = seq_byte;
	uint16_t c14 = elrs_crc14_calc(p.bytes, 7, (uint16_t)(seed & 0x3FFFu));
	p.bytes[0] = (uint8_t)((p.bytes[0] & 0x03u) | ((c14 >> 8) << 2));
	p.bytes[7] = (uint8_t)(c14 & 0xFFu);
	return p;
}

static struct elrs_lora_pkt make_lora_v4(const uint8_t uid[6], int rate_id, uint8_t ptype,
					uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4,
					uint8_t b5, uint8_t b6, uint8_t nonce)
{
	struct elrs_lora_pkt p = { 0 };
	p.len = 8;
	p.rate_id = rate_id;
	p.sf = elrs_rates[rate_id].sf;
	p.cr = elrs_rates[rate_id].cr;
	p.bytes[0] = ptype & 0x03u;
	p.bytes[1] = b1;
	p.bytes[2] = b2;
	p.bytes[3] = b3;
	p.bytes[4] = b4;
	p.bytes[5] = b5;
	p.bytes[6] = b6;
	uint16_t base_init = (uint16_t)((((uint16_t)uid[4] << 8) | uid[5]) ^ (4u << 8)) & 0x3FFFu;
	uint16_t init = (ptype == 2) ? base_init : (uint16_t)(base_init ^ nonce);
	uint16_t c14 = elrs_crc14_calc(p.bytes, 7, init);
	p.bytes[0] = (uint8_t)((p.bytes[0] & 0x03u) | ((c14 >> 8) << 2));
	p.bytes[7] = (uint8_t)(c14 & 0xFFu);
	return p;
}

int main(void)
{
	const double fs = ELRS_DEFAULT_FS;
	const uint32_t seed_f = 0x030455a9u;
	uint8_t seq_f[ELRS_FHSS_LEN];
	elrs_fhss_generate_ver(seed_f, 3, seq_f);

	/* A. Exact Run #93 Attempt 1 out-of-order F500 arrival trace (18ms before 16ms, slot-1 transitions). */
	{
		struct elrs_proto *p = elrs_proto_new(fs, on_ev, NULL);
		assert(p != NULL);
		g_locks = 0;
		g_last_lock[0] = '\0';
		/* Packets at t = 4ms + i*2ms, hop = i/2: i in {4, 7, 6, 8, 9, 11, 12, 14}. */
		const int idxs[8] = { 4, 7, 6, 8, 9, 11, 12, 14 };
		for (int k = 0; k < 8; k++) {
			int i = idxs[k];
			struct elrs_flrc_pkt fp = make_flrc_rc_v3(seed_f, (uint8_t)i);
			int64_t samp = (int64_t)llround((0.004 + (double)i * 0.002) * fs);
			struct elrs_rx_meta m = {
				.sample = samp,
				.end_sample = samp + 64000,
				.channel = seq_f[(i / 2) % ELRS_FHSS_LEN],
				.rate_id = ELRS_RATE_F1000,
				.snr_db = 10.0f,
			};
			elrs_proto_feed_flrc(p, &fp, &m, NULL);
		}
		assert(g_locks == 1);
		assert(strstr(g_last_lock, "\"rate\":\"F500\"") != NULL);
		elrs_proto_free(p);
	}

	/* B. Weak 1-pkt/hop F500 with ZERO same-channel pairs, mixed slot-0/slot-1, reversed order. */
	{
		struct elrs_proto *p = elrs_proto_new(fs, on_ev, NULL);
		assert(p != NULL);
		g_locks = 0;
		g_last_lock[0] = '\0';
		/* i=14 (hop 7 s0), i=12 (hop 6 s0), i=11 (hop 5 s1), i=4 (hop 2 s0). */
		const int idxs[4] = { 14, 12, 11, 4 };
		for (int k = 0; k < 4; k++) {
			int i = idxs[k];
			struct elrs_flrc_pkt fp = make_flrc_rc_v3(seed_f, (uint8_t)i);
			int64_t samp = (int64_t)llround((0.004 + (double)i * 0.002) * fs);
			struct elrs_rx_meta m = {
				.sample = samp,
				.end_sample = samp + 64000,
				.channel = seq_f[(i / 2) % ELRS_FHSS_LEN],
				.rate_id = ELRS_RATE_F1000,
				.snr_db = 8.0f,
			};
			elrs_proto_feed_flrc(p, &fp, &m, NULL);
		}
		assert(g_locks == 1);
		assert(strstr(g_last_lock, "\"rate\":\"F500\"") != NULL);
		elrs_proto_free(p);
	}

	/* C. FLRC F1000 (1 ms interval, 2 ms/hop) with mixed slot-0/slot-1 & scrambled arrival order. */
	{
		struct elrs_proto *p = elrs_proto_new(fs, on_ev, NULL);
		assert(p != NULL);
		g_locks = 0;
		g_last_lock[0] = '\0';
		const int phase = 31;
		/* slots 1 (hop0 s1), 3 (hop1 s1), 4 (hop2 s0), 7 (hop3 s1) arrived in order 4, 1, 7, 3. */
		const int slots[4] = { 4, 1, 7, 3 };
		for (int k = 0; k < 4; k++) {
			int s = slots[k];
			struct elrs_flrc_pkt fp = make_flrc_rc_v3(seed_f, (uint8_t)s);
			int64_t samp = (int64_t)llround((0.010 + (double)s * 0.001) * fs);
			struct elrs_rx_meta m = {
				.sample = samp,
				.end_sample = samp + 64000,
				.channel = seq_f[(phase + s / 2) % ELRS_FHSS_LEN],
				.rate_id = ELRS_RATE_F1000,
				.snr_db = 12.0f,
			};
			elrs_proto_feed_flrc(p, &fp, &m, NULL);
		}
		assert(g_locks == 1);
		assert(strstr(g_last_lock, "\"rate\":\"F1000\"") != NULL);
		elrs_proto_free(p);
	}

	/* D1. LoRa v4 L150 (hop_interval=4) with scrambled mixed slot-3/slot-1/slot-0 arrivals. */
	{
		const uint8_t uid[6] = { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC };
		const uint32_t seed_l = ((uint32_t)(uid[2] & 0x7Fu) << 24) | ((uint32_t)uid[3] << 16) |
					((uint32_t)uid[4] << 8) | (uint32_t)(uid[5] ^ 4u);
		uint8_t seq_l[ELRS_FHSS_LEN];
		elrs_fhss_generate_ver(seed_l, 4, seq_l);
		struct elrs_proto *p = elrs_proto_new(fs, on_ev, NULL);
		assert(p != NULL);
		g_locks = 0;
		g_last_lock[0] = '\0';
		const double dt = (double)elrs_rates[ELRS_RATE_L150].interval_us * 1e-6;
		const uint8_t nonce0 = 16;
		/* SYNC at slot 0 (hop0 s0), then scrambled slot-3/slot-1/slot-0: 19(h4 s3), 7(h1 s3), 13(h3 s1), 8(h2 s0). */
		const int slots[5] = { 0, 19, 7, 13, 8 };
		for (int k = 0; k < 5; k++) {
			int s = slots[k];
			int hop = s / 4;
			int is_sync = (s == 0);
			struct elrs_lora_pkt lp = is_sync
				? make_lora_v4(uid, ELRS_RATE_L150, 2, 0, nonce0, 11, (4 << 4), uid[4], uid[5], 0)
				: make_lora_v4(uid, ELRS_RATE_L150, 0, (uint8_t)s, 0, 0, 0, 0, 0,
					       (uint8_t)((nonce0 + s) & 0xFF));
			int64_t samp = (int64_t)llround((0.008 + (double)s * dt) * fs);
			struct elrs_rx_meta m = {
				.sample = samp,
				.end_sample = samp + 900000,
				.channel = seq_l[hop % ELRS_FHSS_LEN],
				.rate_id = ELRS_RATE_L150,
				.snr_db = 5.0f,
			};
			elrs_proto_feed_lora(p, &lp, &m, NULL);
		}
		assert(g_locks == 1);
		char want_seed[32];
		snprintf(want_seed, sizeof(want_seed), "\"seed\":\"%08x\"", seed_l);
		assert(strstr(g_last_lock, want_seed) != NULL);
		assert(strstr(g_last_lock, "\"phase\":0,") != NULL);
		elrs_proto_free(p);
	}

	/* D2. LoRa v3 L500 (hop_interval=4) blind mixed slots with earlier SYNC arriving last. */
	{
		const uint8_t uid[6] = { 0x00, 0x00, 0x22, 0x44, 0x66, 0x88 };
		const uint32_t seed_l = ((uint32_t)(uid[2] & 0x7Fu) << 24) | ((uint32_t)uid[3] << 16) |
					((uint32_t)uid[4] << 8) | (uint32_t)(uid[5] ^ 3u);
		const uint16_t init14 = (uint16_t)((((uint16_t)uid[4] << 8) | uid[5]) ^ 3u) & 0x3FFFu;
		uint8_t seq_l[ELRS_FHSS_LEN];
		elrs_fhss_generate_ver(seed_l, 3, seq_l);
		struct elrs_proto *p = elrs_proto_new(fs, on_ev, NULL);
		assert(p != NULL);
		g_locks = 0;
		g_last_lock[0] = '\0';
		const double dt = (double)elrs_rates[ELRS_RATE_L500].interval_us * 1e-6;
		/* Feed slots 7(h1 s3), 11(h2 s3), 12(h3 s0), then earlier SYNC at slot 0(h0 s0, ch 41). */
		const int slots[4] = { 7, 11, 12, 0 };
		for (int k = 0; k < 4; k++) {
			int s = slots[k];
			int hop = s / 4;
			struct elrs_lora_pkt lp = { .len = 8, .rate_id = ELRS_RATE_L500, .sf = 5, .cr = 6 };
			if (s == 0) {
				lp.bytes[0] = 0x02; /* SYNC */
				lp.bytes[1] = 0;    /* fhss_idx = 0 */
				lp.bytes[2] = 0;    /* nonce */
				lp.bytes[3] = (4 << 4) | 4; /* tlm_idx=4, rate_idx=4 (L500) */
				lp.bytes[4] = uid[3];
				lp.bytes[5] = uid[4];
				lp.bytes[6] = uid[5];
			} else {
				lp.bytes[0] = 0x00; /* RCDATA */
				lp.bytes[1] = (uint8_t)s;
			}
			uint16_t c14 = elrs_crc14_calc(lp.bytes, 7, init14);
			lp.bytes[0] = (uint8_t)((lp.bytes[0] & 0x03u) | ((c14 >> 8) << 2));
			lp.bytes[7] = (uint8_t)(c14 & 0xFFu);
			int64_t samp = (int64_t)llround((0.010 + (double)s * dt) * fs);
			struct elrs_rx_meta m = {
				.sample = samp,
				.end_sample = samp + 240000,
				.channel = seq_l[hop % ELRS_FHSS_LEN],
				.rate_id = ELRS_RATE_L500,
				.snr_db = 10.0f,
			};
			elrs_proto_feed_lora(p, &lp, &m, NULL);
		}
		assert(g_locks == 1);
		char want_seed[32];
		snprintf(want_seed, sizeof(want_seed), "\"seed\":\"%08x\"", seed_l);
		assert(strstr(g_last_lock, want_seed) != NULL);
		assert(strstr(g_last_lock, "\"phase\":0,") != NULL);
		elrs_proto_free(p);
	}

	/* E. Monotonic flrc_sync_gen across discovery, duplicates, undecoded detects, and clear(). */
	{
		struct elrs_proto *p = elrs_proto_new(fs, on_ev, NULL);
		assert(p != NULL);
		uint32_t known[8], gen = 99;
		assert(elrs_proto_flrc_sync_gen(p) == 0);
		assert(elrs_proto_known_flrc_syncs_gen(p, known, 8, &gen) == 0 && gen == 0);

		struct elrs_flrc_pkt det = { .sync_word = seed_f, .decoded = 0, .crc_ok = 0 };
		struct elrs_rx_meta m = { .sample = 160000, .end_sample = 224000, .channel = seq_f[0] };
		elrs_proto_feed_flrc(p, &det, &m, NULL);
		assert(elrs_proto_flrc_sync_gen(p) == 0);

		struct elrs_flrc_pkt fp = make_flrc_rc_v3(seed_f, 1);
		elrs_proto_feed_flrc(p, &fp, &m, NULL);
		assert(elrs_proto_flrc_sync_gen(p) == 1);
		assert(elrs_proto_known_flrc_syncs_gen(p, known, 8, &gen) == 1 && gen == 1 && known[0] == seed_f);

		/* Duplicate packet on existing link must not bump gen. */
		m.sample += 320000;
		elrs_proto_feed_flrc(p, &fp, &m, NULL);
		assert(elrs_proto_flrc_sync_gen(p) == 1);

		/* Clear must preserve monotonic gen (no ABA) and re-discovery must bump to 2. */
		elrs_proto_clear(p);
		assert(elrs_proto_flrc_sync_gen(p) == 1);
		assert(elrs_proto_known_flrc_syncs_gen(p, known, 8, &gen) == 0 && gen == 1);
		m.sample += 320000;
		elrs_proto_feed_flrc(p, &fp, &m, NULL);
		assert(elrs_proto_flrc_sync_gen(p) == 2);
		elrs_proto_free(p);
	}

	puts("OK");
	return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'ooo_lock_check.c'
            exe = Path(tmp) / 'ooo_lock_check'
            src.write_text(harness)
            cmd = [
                *CC, '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ELRS / "src"}', f'-I{ROOT / "services/common/src"}',
                str(src), str(ELRS / 'src/proto.c'),
                '-lm', '-pthread', '-o', str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            env = dict(os.environ, ASAN_OPTIONS='detect_leaks=1:halt_on_error=1')
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('OK', run.stdout)


# ---- End-to-end wideband --replay tests -------------------------------------------------------

@NEEDS_BOTH
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class ReplayEndToEndTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-elrs-replay-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_replay(self, iq_path, *extra_args):
        out_jsonl = self.tmp / 'events.jsonl'
        cmd = [build_elrsd(), '--replay', str(iq_path), '--write', str(out_jsonl), '--workers', '1', *extra_args]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, f'w1700k-elrsd failed:\n{res.stderr}\n{res.stdout}')
        stats = json.loads(res.stdout.strip().splitlines()[-1])
        events = [json.loads(line) for line in out_jsonl.read_text().splitlines() if line.strip()]
        return stats, events

    def test_elrs_v3_lora_blind_lock_and_crsf_reassembly(self):
        """ELRS 3.x L500 (SF5 CR4/6): lock from RC packets alone (no SYNC), decode LINKSTATS and
        multi-chunk StubbornSender CRSF Battery + GPS frames with retransmission dedupe."""
        uid = [0x10, 0x20, 0x33, 0x44, 0x95, 0x62]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        phase = 17
        scene = WidebandScene(0.105, seed=101)

        # Build CRSF Battery + GPS frames to transmit over StubbornSender downlink (5 bytes/chunk)
        crsf_bat = crsf_battery(22.8, 18.5, 1250, 74)
        crsf_pos = crsf_gps(37.7749295, -122.4194155, 42.5, 180.25, 120, 14)

        # Schedule 20 L500 RC packets (5 hops x 4 pkts/hop at 2 ms interval), starting at t = 4 ms
        t0 = 0.004
        for pkt_i in range(20):
            hop = pkt_i // 4
            ch = seq[(phase + hop) % 240]
            pkt = make_rc_pkt(uid, 3, pkt_i, ch=(600, 400, 200, 800), armed=True)
            wave = lora_modulate(pkt, 'L500')
            scene.add(wave, LORA_FS, ch, t0 + pkt_i * 0.002, snr_db=22.0)

        # Schedule downlink LINKSTATS + StubbornSender CRSF chunks on hop 5 (starting at t = 48 ms)
        t_dl = 0.048
        dl_ch = seq[(phase + 5) % 240]
        # LINKSTATS
        scene.add(lora_modulate(make_tlm_linkstats(uid, 3, 0, rssi1=61, rssi2=68, snr=9, lq=98), 'L500'),
                  LORA_FS, dl_ch, t_dl, snr_db=20.0)
        t_dl += 0.003

        # Split crsf_bat into 5-byte chunks + insert a duplicate retransmission of pkg_idx=1
        chunks = [crsf_bat[i:i + 5] for i in range(0, len(crsf_bat), 5)]
        seq_chunks = [(1, chunks[0]), (1, chunks[0])] + [(idx + 1, c) for idx, c in enumerate(chunks[1:], start=1)]
        for pkg_idx, ch_bytes in seq_chunks:
            scene.add(lora_modulate(make_tlm_data(uid, 3, 0, pkg_idx, ch_bytes), 'L500'),
                      LORA_FS, dl_ch, t_dl, snr_db=20.0)
            t_dl += 0.003

        # Also send crsf_pos in fresh StubbornSender sequence starting at pkg_idx=1
        # (using real ELRS StubbornSender convention: final chunk of multi-chunk transfer uses pkg_idx=0,
        # plus a 1-chunk VARIO + BARO_ALTITUDE + ATTITUDE followed by blank pkg_idx=0 padding!)
        pos_chunks = [crsf_pos[i:i + 5] for i in range(0, len(crsf_pos), 5)]
        for idx, ch_bytes in enumerate(pos_chunks, start=1):
            pidx = 0 if (idx == len(pos_chunks) and idx > 1) else idx
            scene.add(lora_modulate(make_tlm_data(uid, 3, 0, pidx, ch_bytes), 'L500'),
                      LORA_FS, dl_ch, t_dl, snr_db=20.0)
            t_dl += 0.003
        # Add blank pkg_idx=0 padding (must NOT produce bogus 0x00 CRSF event!) + BARO_ALTITUDE (0x09)
        baro = crsf_frame(0x09, struct.pack('>Hh', 10255, 135))  # 25.5m, +1.35 m/s
        baro_chunks = [baro[i:i + 5] for i in range(0, len(baro), 5)]
        for idx, ch_bytes in enumerate(baro_chunks, start=1):
            pidx = 0 if (idx == len(baro_chunks) and idx > 1) else idx
            scene.add(lora_modulate(make_tlm_data(uid, 3, 0, pidx, ch_bytes), 'L500'),
                      LORA_FS, dl_ch, t_dl, snr_db=20.0)
            t_dl += 0.003
        scene.add(lora_modulate(make_tlm_data(uid, 3, 0, 0, b'\x00\x02\x00\x00\x00'), 'L500'),
                  LORA_FS, dl_ch, t_dl, snr_db=20.0)
        t_dl += 0.003

        iq = scene.write(self.tmp / 'v3.iq')
        stats, events = self.run_replay(iq, '--mode', 'all')

        # Verify blind lock (exact seed, version 3, phase)
        locks = [e for e in events if e['event'] == 'lock']
        self.assertEqual(len(locks), 1, f'expected 1 lock event, got {locks}')
        self.assertEqual(locks[0]['seed'], f'{seed:08x}')
        self.assertEqual(locks[0]['version'], 3)
        self.assertEqual(locks[0]['phase'], phase)
        self.assertEqual(locks[0]['uid'], f'{uid[4]:02x}{uid[5]:02x}')

        # Verify LINKSTATS decoded
        ls = [e for e in events if e['event'] == 'packet' and e['type'] == 'LINKSTATS']
        self.assertGreaterEqual(len(ls), 1)
        self.assertEqual(ls[0]['linkstats']['ul_rssi1'], -61)
        self.assertEqual(ls[0]['linkstats']['ul_lq'], 98)
        self.assertEqual(ls[0]['dir'], 'dl')

        # Verify CRSF Battery and GPS reassembled cleanly despite duplicate pkg_idx=1
        crsf = [e for e in events if e['event'] == 'crsf']
        names = [e.get('crsf_name') for e in crsf]
        self.assertIn('BATTERY', names)
        self.assertIn('GPS', names)
        self.assertIn('BARO_ALTITUDE', names)
        self.assertNotIn('0x00', [e.get('crsf_type') for e in crsf])
        baro_ev = next(e['baro'] for e in crsf if e.get('crsf_name') == 'BARO_ALTITUDE')
        self.assertAlmostEqual(baro_ev['alt_m'], 25.5, places=1)
        self.assertAlmostEqual(baro_ev['vertical_mps'], 1.35, places=2)
        bat = next(e['battery'] for e in crsf if e.get('crsf_name') == 'BATTERY')
        self.assertAlmostEqual(bat['voltage_v'], 22.8, places=1)
        self.assertEqual(bat['mah'], 1250)
        self.assertEqual(bat['remaining_pct'], 74)
        gps = next(e['gps'] for e in crsf if e.get('crsf_name') == 'GPS')
        self.assertAlmostEqual(gps['lat'], 37.7749295, places=5)
        self.assertEqual(gps['sats'], 14)

        # Verify -95 dBm noise-floor dBm estimation is present and plausible (~ -73 dBm at 22 dB SNR)
        rc_pkts = [e for e in events if e['event'] == 'packet' and e['type'] == 'RCDATA']
        self.assertGreaterEqual(len(rc_pkts), 12)
        self.assertIn('rssi_dbm', rc_pkts[0])
        self.assertTrue(-85.0 < rc_pkts[0]['rssi_dbm'] < -55.0, rc_pkts[0]['rssi_dbm'])

    def test_elrs_v4_lora_nonce_recovery_sync_and_downlink(self):
        """ELRS 4.x L250 (SF6 CR4/8): blind CRC14+nonce recovery, 4.x SYNC + Gemini/CRSF flags,
        and 4.x slot-timed downlink LINKSTATS + CRSF FlightMode reassembly."""
        uid = [0x01, 0x02, 0x2A, 0x77, 0x5E, 0x81]
        seed = elrs_uid_seed(uid, 4)
        seq = elrs_fhss_generate(seed, version=4)
        phase = 0  # starts right on sync channel (40)
        scene = WidebandScene(0.085, seed=202)

        t0 = 0.004
        # Packet 0: 4.x SYNC on sync channel 40 (nonce=0, gemini=True, tlm_idx=4 -> 1:16)
        nonce0 = 40
        sync_pkt = make_sync_pkt(uid, 4, fhss_idx=0, nonce=nonce0, tlm_idx=4, rate_idx=10, gemini=True, ota_proto=0)
        scene.add(lora_modulate(sync_pkt, 'L250'), LORA_FS, 40, t0, snr_db=22.0)

        # Packets 1..15: 4.x RCDATA across 4 hops (4 ms interval, hop every 4 pkts)
        for pkt_i in range(1, 16):
            hop = pkt_i // 4
            ch = seq[(phase + hop) % 240]
            nonce = (nonce0 + pkt_i) & 0xFF
            pkt = make_rc_pkt(uid, 4, nonce, armed=True)
            scene.add(lora_modulate(pkt, 'L250'), LORA_FS, ch, t0 + pkt_i * 0.004, snr_db=22.0)

        # Downlink 4.x DATA immediately after TX on channel of hop 3 (slot-timed downlink!)
        # Place TX at t = 0.068, followed 3.8 ms later (~500 us turnaround after 3.3 ms L250 TOA) by DL DATA
        dl_ch = seq[(phase + 3) % 240]
        fm_frame = crsf_flight_mode('ACRO')
        chunks = [fm_frame[i:i + 5] for i in range(0, len(fm_frame), 5)]
        t_cur = 0.068
        for idx, ch_bytes in enumerate(chunks, start=1):
            n_val = (nonce0 + 16 + idx) & 0xFF
            # TX packet then DL packet with same nonce immediately after on same channel
            scene.add(lora_modulate(make_rc_pkt(uid, 4, n_val), 'L250'), LORA_FS, dl_ch, t_cur, snr_db=22.0)
            scene.add(lora_modulate(make_tlm_data(uid, 4, n_val, idx, ch_bytes), 'L250'),
                      LORA_FS, dl_ch, t_cur + 0.0038, snr_db=19.0)
            t_cur += 0.008

        iq = scene.write(self.tmp / 'v4.ci16', ci16=True)
        stats, events = self.run_replay(iq, '--ci16')

        locks = [e for e in events if e['event'] == 'lock']
        self.assertEqual(len(locks), 1, f'expected 1 lock event, got {locks}')
        self.assertEqual(locks[0]['seed'], f'{seed:08x}')
        self.assertEqual(locks[0]['version'], 4)
        self.assertTrue(locks[0]['gemini'])

        crsf = [e for e in events if e['event'] == 'crsf' and e.get('crsf_name') == 'FLIGHT_MODE']
        self.assertEqual(len(crsf), 1, f'expected FLIGHT_MODE CRSF frame, got {events}')
        self.assertEqual(crsf[0]['flight_mode'], 'ACRO')

    def test_flrc_sync_word_instant_seed_and_viterbi_decode(self):
        """FLRC F1000: 32-bit sync word gives full 31-bit FHSS seed with zero brute force,
        and K=7 Viterbi (reusing sniffer/src/viterbi.c) decodes the 8-byte payload."""
        uid = [0xAA, 0xBB, 0x41, 0x22, 0x73, 0x19]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        phase = 5
        crc_seed = ((uid[4] << 8) | uid[5]) ^ 3
        scene = WidebandScene(0.030, seed=303)

        # Send 8 FLRC packets across 4 hops (hop every 2 pkts, 1 ms interval)
        for i in range(8):
            hop = i // 2
            ch = seq[(phase + hop) % 240]
            pkt = make_rc_pkt(uid, 3, i, ch=(700, 300, 500, 900), armed=True)
            wave = flrc_modulate(pkt, seed, crc_seed)
            scene.add(wave, FLRC_FS, ch, 0.004 + i * 0.001, snr_db=22.0)

        iq = scene.write(self.tmp / 'flrc.iq')
        stats, events = self.run_replay(iq, '--mode', 'all')

        self.assertGreaterEqual(stats['flrc_pkts'], 4)
        locks = [e for e in events if e['event'] == 'lock']
        self.assertEqual(len(locks), 1, f'expected FLRC lock, got {locks}')
        self.assertEqual(locks[0]['seed'], f'{seed:08x}')
        self.assertEqual(locks[0]['modem'], 'flrc')
        self.assertEqual(locks[0]['phase'], phase)

    def test_flrc_f500_rate_update_and_broadband_wifi_rejection(self):
        """FLRC F500 (2 ms interval, 4 ms/hop) updates rate from F1000 to F500 and locks phase;
        a broadband 20 MHz Wi-Fi OFDM burst generates 0 false narrowband ELRS bursts."""
        # Part A: FLRC F500 (interval=2 ms, hop_interval=2 -> 4 ms/hop)
        uid = [0xAA, 0xBB, 0x51, 0x33, 0x84, 0x2A]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        phase = 12
        crc_seed = ((uid[4] << 8) | uid[5]) ^ 3
        scene = WidebandScene(0.035, seed=304)

        for i in range(8):
            hop = i // 2
            ch = seq[(phase + hop) % 240]
            pkt = make_rc_pkt(uid, 3, i, ch=(600, 400, 500, 800), armed=True)
            wave = flrc_modulate(pkt, seed, crc_seed)
            scene.add(wave, FLRC_FS, ch, 0.004 + i * 0.002, snr_db=22.0)

        iq = scene.write(self.tmp / 'f500.iq')
        stats, events = self.run_replay(iq)
        locks = [e for e in events if e['event'] == 'lock']
        self.assertEqual(len(locks), 1, f'expected F500 FLRC lock, got {locks}')
        self.assertEqual(locks[0]['rate'], 'F500')
        self.assertEqual(locks[0]['phase'], phase)

        # Part B: 20 MHz broadband Wi-Fi-like OFDM burst in pure noise -> rejected by detector (0 bursts)
        wifi_scene = WidebandScene(0.015, seed=305)
        rng = np.random.default_rng(305)
        n_wifi = int(round(0.0012 * wifi_scene.fs))  # 1.2 ms 20 MHz OFDM burst
        X = np.zeros(n_wifi, dtype=np.complex128)
        bins = int(round(9.0e6 / (wifi_scene.fs / n_wifi)))
        X[1:bins] = rng.standard_normal(bins - 1) + 1j * rng.standard_normal(bins - 1)
        X[n_wifi - bins + 1:] = rng.standard_normal(bins - 1) + 1j * rng.standard_normal(bins - 1)
        w = np.fft.ifft(X)
        w = (w / np.sqrt(np.mean(np.abs(w) ** 2))).astype(np.complex64)
        t0 = int(round(0.005 * wifi_scene.fs))
        wifi_scene.iq[t0:t0 + n_wifi] += 0.16 * w
        iq_w = wifi_scene.write(self.tmp / 'wifi.iq')
        w_stats, _ = self.run_replay(iq_w)
        self.assertEqual(w_stats['bursts'], 0, f'broadband Wi-Fi burst should be rejected: {w_stats}')

    def test_pluggable_li_table_for_lora_and_flrc(self):
        """--li-table loads empirical SX1280 CR_LI and FLRC bit-interleaver permutations + whitening
        at runtime without recompiling."""
        uid = [0x12, 0x34, 0x22, 0x55, 0x66, 0x77]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)

        # Custom scrambled permutation for L500 (SF5 CR4/6, 8B -> 16 nibbles * 6 = 96 coded bits in 24*5 = 120 raw bits)
        rng = np.random.default_rng(777)
        lora_perm = rng.permutation(120)[:96].tolist()
        lora_whiten = [0xA5, 0x5A, 0x3C, 0xC3, 0x11, 0x22, 0x33, 0x44]
        flrc_perm = rng.permutation(172).tolist()

        li_path = self.tmp / 'empirical.li'
        li_path.write_text(
            '# Synthetic empirical SX1280 LI + FLRC permutation table\n'
            '[lora 5 6 8]\n'
            'symbols = 24\n'
            'perm = ' + ' '.join(map(str, lora_perm)) + '\n'
            'whiten = ' + ' '.join(f'{b:02x}' for b in lora_whiten) + '\n'
            '[flrc]\n'
            'poly = 171 133\n'
            'perm = ' + ' '.join(map(str, flrc_perm)) + '\n'
        )

        scene = WidebandScene(0.065, seed=404)
        # 20 LoRa L500 packets (5 hops) encoded with the custom permutation + whitening
        for i in range(20):
            ch = seq[(10 + i // 4) % 240]
            pkt = make_rc_pkt(uid, 3, i, armed=True)
            scene.add(lora_modulate(pkt, 'L500', perm=lora_perm, whiten=lora_whiten),
                      LORA_FS, ch, 0.004 + i * 0.002, snr_db=22.0)

        # 8 FLRC packets (4 hops) encoded with custom (171, 133) + scrambled 172-bit permutation
        uid_f = [0x99, 0x88, 0x11, 0x22, 0x33, 0x44]
        seed_f = elrs_uid_seed(uid_f, 3)
        seq_f = elrs_fhss_generate(seed_f)
        flrc_crc = ((uid_f[4] << 8) | uid_f[5]) ^ 3
        for i in range(8):
            ch = seq_f[(2 + i // 2) % 240]
            pkt = make_rc_pkt(uid_f, 3, i)
            scene.add(flrc_modulate(pkt, seed_f, flrc_crc, perm=flrc_perm, g0=0o171, g1=0o133),
                      FLRC_FS, ch, 0.048 + i * 0.001, snr_db=22.0)

        iq = scene.write(self.tmp / 'li_custom.iq')
        stats, events = self.run_replay(iq, '--li-table', str(li_path))

        locks = {e['seed']: e for e in events if e['event'] == 'lock'}
        self.assertIn(f'{seed:08x}', locks, f'LoRa custom LI lock missing: {locks}')
        self.assertIn(f'{seed_f:08x}', locks, f'FLRC custom perm lock missing: {locks}')

    def test_shedding_to_telemetry_only_on_locked_link(self):
        """With --mode tlm (or --shed-ms 0), RC bursts of a locked link are shed while sync channel
        and telemetry slots still decode."""
        uid = [0x05, 0x06, 0x19, 0x28, 0x37, 0x46]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        phase = 5
        scene = WidebandScene(0.065, seed=505)

        for i in range(28):
            ch = seq[(phase + i // 4) % 240]
            scene.add(lora_modulate(make_rc_pkt(uid, 3, i), 'L500'), LORA_FS, ch, 0.004 + i * 0.002, snr_db=22.0)

        iq = scene.write(self.tmp / 'shed.iq')
        stats_all, _ = self.run_replay(iq, '--mode', 'all')
        stats_tlm, _ = self.run_replay(iq, '--mode', 'tlm')
        self.assertEqual(stats_all['bursts_shed'], 0)
        self.assertGreater(stats_tlm['bursts_shed'], 0, 'expected locked-link RC bursts to be shed in tlm mode')
        self.assertLess(stats_tlm['converted'], stats_all['converted'], 'shedding must save DDC samples')

    def test_below_noise_floor_sync_scan_and_weak_link_tracking(self):
        """Below-noise-floor LoRa (-8 dB SNR L50 & -6 dB SNR L150) on sync ch 40 decodes with 0 FFT bursts
        via coherent sync_scans, and a locked LoRa link fading to -6 dB SNR stays tracked via scheduled hops."""
        uid = [0x01, 0x02, 0x2A, 0x77, 0x5E, 0x81]
        # Part A: -8 dB SNR L50 SYNC on ch 40 (completely invisible to FFT burst detector!)
        scene_a = WidebandScene(0.040, seed=500)
        sync_pkt = make_sync_pkt(uid, 4, fhss_idx=0, nonce=40, tlm_idx=4, rate_idx=12, gemini=False, ota_proto=0)
        scene_a.add(lora_modulate(sync_pkt, 'L50'), LORA_FS, 40, 0.008, snr_db=-8.0)
        iq_a = scene_a.write(self.tmp / 'weak_sync.iq')
        st_a, ev_a = self.run_replay(iq_a, '--mode', 'tlm')
        self.assertEqual(st_a['bursts'], 0, f'expected 0 FFT bursts at -8 dB SNR, got {st_a}')
        self.assertGreaterEqual(st_a['sync_scans'], 1, f'expected coherent sync scan: {st_a}')
        sync_evs = [e for e in ev_a if e.get('event') == 'packet' and e.get('type') == 'SYNC']
        self.assertEqual(len(sync_evs), 1, f'expected 1 SYNC decoded below noise floor, got {ev_a}')
        self.assertEqual(sync_evs[0]['uid'], f'{uid[4]:02x}{uid[5]:02x}')
        self.assertEqual(sync_evs[0]['channel'], 40)

        # Part B: Locked L150 link that fades to -6 dB SNR (below FFT burst floor) stays tracked!
        uid_b = [0x10, 0x20, 0x33, 0x44, 0x95, 0x62]
        seed_b = elrs_uid_seed(uid_b, 3)
        seq_b = elrs_fhss_generate(seed_b, version=3)
        # L150: hop_interval=4, interval=6.666 ms (hop = 26.664 ms).
        # Start on phase=0 (sync ch 41) with SYNC so uid3 locks in 3 hops (12 pkts = 80 ms), then fade to -6 dB!
        scene_b = WidebandScene(0.240, seed=501)
        slot_s = 0.006666
        t0_b = 0.004
        for pkt_i in range(32):
            hop = pkt_i // 4
            ch = seq_b[hop % 240]
            snr = 12.0 if hop < 3 else -6.0
            if pkt_i == 0:
                pkt = make_sync_pkt(uid_b, 3, fhss_idx=0, nonce=0, tlm_idx=4, rate_idx=7)
            else:
                pkt = make_rc_pkt(uid_b, 3, pkt_i, ch=(512, 512, 512, 512), armed=True)
            scene_b.add(lora_modulate(pkt, 'L150'), LORA_FS, ch, t0_b + pkt_i * slot_s, snr_db=snr)
        iq_b = scene_b.write(self.tmp / 'weak_track.iq')
        st_b, ev_b = self.run_replay(iq_b, '--mode', 'all')
        locks_b = [e for e in ev_b if e.get('event') == 'lock']
        self.assertEqual(len(locks_b), 1, f'expected L150 lock before fade, got {locks_b}')
        # Verify weak packets decoded AFTER fade (hop >= 3, snr_db < 0) via scheduled hop tracking
        rc_b = [e for e in ev_b if e.get('event') == 'packet' and e.get('type') == 'RCDATA']
        weak_pkts = [e for e in rc_b if e.get('snr_db', 99.0) < 0.0]
        self.assertGreaterEqual(len(weak_pkts), 4, f'expected weak scheduled hops after fade, got {len(weak_pkts)}/{len(rc_b)}')

    def test_back_to_back_lora_l500_tx_rx_not_misclassified_as_l333(self):
        """Merged L500 TX + short turnaround + L500 RX downlink in one burst must decode as two
        L500 packets (never misclassified as L333) with unbiased RSSI."""
        uid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        scene = WidebandScene(0.065, seed=707)

        # Establish link on 4 hops (16 packets)
        for i in range(16):
            ch = seq[(2 + i // 4) % 240]
            scene.add(lora_modulate(make_rc_pkt(uid, 3, i), 'L500'), LORA_FS, ch, 0.004 + i * 0.002, snr_db=22.0)

        # Back-to-back L500 TX + ~120 us turnaround + L500 RX LINKSTATS on same channel
        # L500 TOA is 38.25 * 32 / 812500 = 1.506 ms; place RX 1.63 ms after TX start
        ch_pair = seq[(2 + 4) % 240]
        t_tx = 0.044
        scene.add(lora_modulate(make_rc_pkt(uid, 3, 16, armed=True), 'L500'),
                  LORA_FS, ch_pair, t_tx, snr_db=22.0)
        scene.add(lora_modulate(make_tlm_linkstats(uid, 3, 16, rssi1=55, rssi2=60, snr=11, lq=99), 'L500'),
                  LORA_FS, ch_pair, t_tx + 0.00163, snr_db=22.0)

        iq = scene.write(self.tmp / 'l500_pair.iq')
        stats, events = self.run_replay(iq)
        ls = [e for e in events if e['event'] == 'packet' and e['type'] == 'LINKSTATS']
        self.assertEqual(len(ls), 1, f'expected back-to-back L500 LINKSTATS decoded, got {events}')
        self.assertEqual(ls[0]['rate'], 'L500')
        self.assertEqual(ls[0]['linkstats']['ul_rssi1'], -55)
        self.assertFalse(any(e.get('rate') == 'L333' for e in events), 'L500 pair misclassified as L333')

    def test_merged_flrc_tx_rx_both_packets_decoded(self):
        """Merged FLRC TX + short turnaround + FLRC RX LINKSTATS in one burst window must decode both."""
        uid = [0xAA, 0xBB, 0x31, 0x42, 0x53, 0x64]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        crc_seed = ((uid[4] << 8) | uid[5]) ^ 3
        scene = WidebandScene(0.030, seed=808)

        # Two initial hops so sync word is known
        for i in range(4):
            ch = seq[(4 + i // 2) % 240]
            scene.add(flrc_modulate(make_rc_pkt(uid, 3, i), seed, crc_seed),
                      FLRC_FS, ch, 0.004 + i * 0.001, snr_db=22.0)

        # Back-to-back FLRC TX (389 us) + 70 us gap + FLRC RX LINKSTATS (389 us) -> single merged burst!
        ch_pair = seq[(4 + 2) % 240]
        t_tx = 0.012
        scene.add(flrc_modulate(make_rc_pkt(uid, 3, 4), seed, crc_seed),
                  FLRC_FS, ch_pair, t_tx, snr_db=22.0)
        scene.add(flrc_modulate(make_tlm_linkstats(uid, 3, 4, rssi1=52, rssi2=58, snr=12, lq=100), seed, crc_seed),
                  FLRC_FS, ch_pair, t_tx + 0.00046, snr_db=22.0)

        iq = scene.write(self.tmp / 'flrc_pair.iq')
        stats, events = self.run_replay(iq)
        ls = [e for e in events if e['event'] == 'packet' and e['type'] == 'LINKSTATS']
        self.assertEqual(len(ls), 1, f'expected merged FLRC downlink LINKSTATS decoded, got {events}')
        self.assertEqual(ls[0]['linkstats']['ul_rssi1'], -52)
        self.assertEqual(ls[0]['linkstats']['ul_lq'], 100)

    def test_single_chunk_consecutive_crsf_frames_not_dropped(self):
        """Two consecutive 5-byte CRSF frames (both pkg_idx=1) with distinct payloads must both decode,
        while an exact duplicate retransmission is still deduplicated."""
        uid = [0x20, 0x21, 0x22, 0x23, 0x24, 0x25]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        scene = WidebandScene(0.050, seed=909)

        # Two RC packets to establish the v3 link
        for i in range(2):
            scene.add(lora_modulate(make_rc_pkt(uid, 3, i), 'L500'),
                      LORA_FS, seq[i], 0.004 + i * 0.0025, snr_db=22.0)

        # Two distinct 5-byte CRSF flight-mode frames: 'A' (5 bytes: [C8,03,21,'A',crc]) and 'B'
        fm_a = crsf_flight_mode('A')[:5]
        fm_b = crsf_flight_mode('B')[:5]
        # Construct exact 5-byte CRSF frames: [addr=0xC8][len=3][type=0x21][payload='A'][crc]
        def short_fm(ch_ascii):
            body = bytes([0x21, ord(ch_ascii)])
            return bytes([0xC8, len(body) + 1]) + body + bytes([crsf_crc8(body)])

        fa = short_fm('A')
        fb = short_fm('B')
        self.assertEqual(len(fa), 5)
        t_dl = 0.014
        # Send fa (pkg=1), duplicate retransmission of fa (pkg=1), then distinct fb (pkg=1)
        for chunk in (fa, fa, fb):
            scene.add(lora_modulate(make_tlm_data(uid, 3, 0, 1, chunk), 'L500'),
                      LORA_FS, seq[2], t_dl, snr_db=22.0)
            t_dl += 0.003

        iq = scene.write(self.tmp / 'single_chunk.iq')
        _, events = self.run_replay(iq)
        fms = [e['flight_mode'] for e in events if e['event'] == 'crsf' and e.get('crsf_name') == 'FLIGHT_MODE']
        self.assertEqual(fms, ['A', 'B'], f'expected deduplicated [A, B], got {fms}')

    def test_elrs_v4_mavlink_v2_reassembly_and_crsf_isolation(self):
        """ELRS 4.x with ota_protocol=1 (MAVLink) reassembles MAVLink v2 frames; stray 0xFD/0xFE
        bytes on a CRSF link (ota_protocol=0) must not emit spurious MAVLink events."""
        uid = [0x01, 0x02, 0x3A, 0x4B, 0x5C, 0x6D]
        seed = elrs_uid_seed(uid, 4)
        seq = elrs_fhss_generate(seed, version=4)
        scene = WidebandScene(0.060, seed=1010)

        # 4.x SYNC on ch 40 announcing ota_protocol=1 (MAVLink)
        nonce0 = 10
        sync_pkt = make_sync_pkt(uid, 4, fhss_idx=0, nonce=nonce0, tlm_idx=4, rate_idx=8, gemini=False, ota_proto=1)
        scene.add(lora_modulate(sync_pkt, 'L500'), LORA_FS, 40, 0.004, snr_db=22.0)

        # Build a 16-byte MAVLink v2 frame with valid X.25 CRC-16 (msgid=30 ATTITUDE, crc_extra=39)
        def mav2_x25(body, crc_extra):
            crc = 0xFFFF
            for b in body + bytes([crc_extra]):
                t = (b ^ (crc & 0xFF)) & 0xFF
                t = (t ^ ((t << 4) & 0xFF)) & 0xFF
                crc = ((crc >> 8) ^ (t << 8) ^ (t << 3) ^ (t >> 4)) & 0xFFFF
            return struct.pack('<H', crc)

        mav_body = bytes([4, 0, 0, 7, 42, 1, 30, 0, 0, 1, 2, 3, 4])
        mav_frame = b'\xFD' + mav_body + mav2_x25(mav_body, 39)
        chunks = [mav_frame[i:i + 5] for i in range(0, len(mav_frame), 5)]
        t_cur = 0.010
        for idx, ch_bytes in enumerate(chunks, start=1):
            nv = (nonce0 + idx) & 0xFF
            scene.add(lora_modulate(make_rc_pkt(uid, 4, nv), 'L500'), LORA_FS, seq[1], t_cur, snr_db=22.0)
            scene.add(lora_modulate(make_tlm_data(uid, 4, nv, idx, ch_bytes), 'L500'),
                      LORA_FS, seq[1], t_cur + 0.00175, snr_db=20.0)
            t_cur += 0.006

        iq = scene.write(self.tmp / 'mavlink.iq')
        _, events = self.run_replay(iq)
        mavs = [e for e in events if e['event'] == 'mavlink']
        self.assertEqual(len(mavs), 1, f'expected 1 MAVLink v2 frame, got {events}')
        self.assertEqual((mavs[0]['mavlink_ver'], mavs[0]['sysid'], mavs[0]['compid'], mavs[0]['msgid'], mavs[0]['len']),
                         (2, 42, 1, 30, 4))

    def test_elrs_v3_l100_full_gemini_and_mavlink_v2_reassembly(self):
        """ELRS 3.x 100Hz Full (L100: SF7 CR_LI 4/8, 13B OTA8 CRC-16) in Gemini dual-channel mode
        with folded LINKSTATS + StubbornSender [0x10, count] + pkg_idx=0 final chunk MAVLink v2 stream."""
        uid = [0x00, 0x01, 0x68, 0x1E, 0xDC, 0x0B]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed, version=3)
        phase = 144
        scene = WidebandScene(0.280, seed=1414)

        def mav2_frame(seq_no, sysid, compid, msgid, payload, crc_extra):
            body = struct.pack('<BBBBBBBB', len(payload), 0, 0, seq_no, sysid, compid,
                               msgid & 0xFF, (msgid >> 8) & 0xFF) + bytes([(msgid >> 16) & 0xFF]) + payload
            crc = 0xFFFF
            for b in body + bytes([crc_extra]):
                t = (b ^ (crc & 0xFF)) & 0xFF
                t = (t ^ ((t << 4) & 0xFF)) & 0xFF
                crc = ((crc >> 8) ^ (t << 8) ^ (t << 3) ^ (t >> 4)) & 0xFFFF
            return b'\xFD' + body + struct.pack('<H', crc)

        hb_pl = struct.pack('<IBBBBB', 5, 2, 3, 0x81, 4, 3)  # HEARTBEAT (armed=True, LOITER)
        att_pl = struct.pack('<Iffffff', 12345, 0.12, -0.34, 1.57, 0.0, 0.0, 0.0)  # ATTITUDE
        gps_pl = struct.pack('<QiiiHHHHBB', 99999, 377749295, -1224194155, 125000,
                             100, 100, 500, 18000, 3, 14)
        stream = (mav2_frame(10, 1, 1, 0, hb_pl, 50) +
                  mav2_frame(11, 1, 1, 30, att_pl, 39) +
                  mav2_frame(12, 1, 1, 24, gps_pl, 24))

        # Split MAVLink stream into two ELRS 3.x StubbornSender transfers wrapped with [0x10, count]
        t1_raw = bytes([0x10, 62]) + stream[:62]
        t2_rem = stream[62:]
        t2_raw = bytes([0x10, len(t2_rem)]) + t2_rem

        # Build downlink OTA8 packets (mix of 10B TLM_DATA, 6B folded LINKSTATS, and pkg_idx=0 final chunks)
        dl_pkts = []
        # Transfer 1: pkg 1 (6B folded LINKSTATS), pkg 2..6 (10B), pkg 0 (final 8B) -> 6+50+8 = 64B
        dl_pkts.append(make_tlm_linkstats(uid, 3, 0, rssi1=58, rssi2=62, snr=9, lq=99, ota=13, pkg_idx=1, folded=t1_raw[0:6]))
        off = 6
        for p in range(2, 7):
            dl_pkts.append(make_tlm_data(uid, 3, 0, p, t1_raw[off:off + 10], ota=13))
            off += 10
        dl_pkts.append(make_tlm_data(uid, 3, 0, 0, t1_raw[off:], ota=13))
        # Transfer 2: pkg 1..N (10B chunks), last chunk pkg_idx=0
        off = 0
        p = 1
        while off < len(t2_raw):
            nxt = off + 10
            idx = 0 if nxt >= len(t2_raw) else p
            dl_pkts.append(make_tlm_data(uid, 3, 0, idx, t2_raw[off:nxt], ota=13))
            off = nxt
            p += 1

        # 6 hops x 40 ms (100Hz Full, 1:2 TLM -> 2 UL + 2 DL per hop, Gemini dual-channel on UL)
        dl_i = 0
        t0 = 0.004
        for hop in range(6):
            ch1 = seq[(phase + hop) % 240]
            ch2 = (ch1 + 40) % 80
            for slot in range(2):
                t_ul = t0 + hop * 0.040 + slot * 0.020
                rc = make_rc_pkt(uid, 3, 0, ch=(500, 510, 180, 490), armed=True, ota=13)
                w = lora_modulate(rc, 'L100')
                scene.add(w, LORA_FS, ch1, t_ul, snr_db=22.0)
                scene.add(w, LORA_FS, ch2, t_ul + 0.000013, snr_db=20.0)
                if dl_i < len(dl_pkts):
                    w_dl = lora_modulate(dl_pkts[dl_i], 'L100')
                    scene.add(w_dl, LORA_FS, ch1, t_ul + 0.009, snr_db=20.0)
                    dl_i += 1

        iq = scene.write(self.tmp / 'l100_mavlink_gemini.iq')
        stats, events = self.run_replay(iq)

        locks = [e for e in events if e['event'] == 'lock']
        self.assertEqual(len(locks), 1, f'expected 1 L100 Gemini lock, got {locks}')
        self.assertEqual(locks[0]['seed'], f'{seed:08x}')
        self.assertEqual(locks[0]['rate'], 'L100')
        self.assertEqual(locks[0]['phase'], phase)
        self.assertTrue(locks[0]['gemini'])

        ls = [e for e in events if e['event'] == 'packet' and e['type'] == 'LINKSTATS']
        self.assertGreaterEqual(len(ls), 1)
        self.assertEqual((ls[0]['linkstats']['ul_rssi1'], ls[0]['linkstats']['ul_lq'], ls[0]['linkstats']['ul_snr']),
                         (-58, 99, 9))

        mavs = [e for e in events if e['event'] == 'mavlink']
        msgids = [e['msgid'] for e in mavs]
        self.assertEqual(msgids, [0, 30, 24], f'expected HEARTBEAT+ATTITUDE+GPS_RAW_INT, got {mavs}')
        self.assertTrue(mavs[0]['heartbeat']['armed'])
        self.assertAlmostEqual(mavs[1]['attitude']['pitch_rad'], -0.34, places=2)
        self.assertAlmostEqual(mavs[2]['gps']['lat'], 37.7749295, places=5)
        self.assertEqual(mavs[2]['gps']['sats'], 14)

    def test_gps_replay_and_gain_steps(self):
        """--gps tags emitted events with rx_gps and sets UTC timestamps; --gain-steps adjusts dBm levels."""
        uid = [0x09, 0x08, 0x17, 0x26, 0x35, 0x44]
        seq = elrs_fhss_generate(elrs_uid_seed(uid, 3))
        scene = WidebandScene(0.030, seed=1212)
        for i in range(6):
            scene.add(lora_modulate(make_rc_pkt(uid, 3, i), 'L500'),
                      LORA_FS, seq[i // 4], 0.004 + i * 0.0025, snr_db=22.0)
        iq = scene.write(self.tmp / 'gps_gain.iq')

        def nmea_line(body):
            cs = 0
            for c in body:
                cs ^= ord(c)
            return f'${body}*{cs:02X}\r\n'

        nmea = self.tmp / 'fixes.nmea'
        nmea.write_text(
            nmea_line('GNRMC,120000.00,A,3746.4958,N,12225.1649,W,0.0,0.0,150526,,,A') +
            nmea_line('GNGGA,120000.00,3746.4958,N,12225.1649,W,1,12,0.8,55.0,M,0.0,M,,')
        )
        stats, events = self.run_replay(iq, '--gps', str(nmea), '--gain-steps', '0.0:0.0,0.010:5.6')
        self.assertGreater(stats['located'], 0)
        pkts = [e for e in events if e['event'] == 'packet']
        self.assertTrue(any('rx_gps' in e for e in pkts), pkts)
        located = next(e for e in pkts if 'rx_gps' in e)
        self.assertAlmostEqual(located['rx_gps']['lat'], 37.77493, places=4)
        self.assertAlmostEqual(located['rx_gps']['lon'], -122.419415, places=4)
        self.assertGreater(located['t_ns'], 1700000000_000000000)

    def test_the_program_as_the_unit_runs_it(self):
        """Verify elrs/build.py unit (aarch64) binary executes identically under qemu-aarch64."""
        if not shutil.which('qemu-aarch64'):
            self.skipTest('needs qemu-aarch64')
        cross = os.environ.get('CROSS_COMPILE') or str(ROOT / 'platform/build/buildroot/host/bin/aarch64-buildroot-linux-musl-')
        if not shutil.which(cross + 'gcc'):
            cross = 'aarch64-linux-gnu-'
        if not shutil.which(cross + 'gcc'):
            self.skipTest('needs aarch64 cross-compiler')
        env = dict(os.environ, CROSS_COMPILE=cross)
        res = subprocess.run([sys.executable, str(ELRS / 'build.py'), 'unit'], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        uid = [0xAA, 0xBB, 0x41, 0x22, 0x73, 0x19]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        crc_seed = ((uid[4] << 8) | uid[5]) ^ 3
        scene = WidebandScene(0.025, seed=1313)
        for i in range(8):
            scene.add(flrc_modulate(make_rc_pkt(uid, 3, i), seed, crc_seed),
                      FLRC_FS, seq[(5 + i // 2) % 240], 0.004 + i * 0.001, snr_db=22.0)
        iq = scene.write(self.tmp / 'unit_flrc.iq')
        out_jsonl = self.tmp / 'unit_events.jsonl'
        run = subprocess.run(['qemu-aarch64', str(ELRS / 'build/unit/w1700k-elrsd'), '--replay', str(iq),
                              '--write', str(out_jsonl), '--workers', '1'],
                             capture_output=True, text=True, timeout=180)
        self.assertEqual(run.returncode, 0, run.stderr)
        events = [json.loads(line) for line in out_jsonl.read_text().splitlines() if line.strip()]
        self.assertTrue(any(e.get('event') == 'lock' and e.get('seed') == f'{seed:08x}' for e in events))

    def test_flrc_ble_clutter_rejected_low_popcount_valid_locks_and_filter_clamps(self):
        """End-to-end regression (#18): -400 kHz BLE-like bursts on ch 2/26 + all-zero 0x52500000
        + out-of-passband skirt bursts (ch 68/74 @ lo=2421, filter=80) produce 0 false locks/packets,
        while a valid low-popcount (popcount=5) ELRS FLRC link still decodes and locks cleanly."""
        # Part A: BLE clutter (-400 kHz offset on ch 2 & 26) + all-zero 0x52500000 + skirt ch 68/74
        clutter_scene = WidebandScene(0.030, lo_hz=2421e6, seed=1414)
        n_ble = int(round(0.0004 * FLRC_FS))
        t_ble = np.arange(n_ble, dtype=np.float64) / FLRC_FS
        ble_neg400 = np.exp(1j * 2.0 * np.pi * (-400e3) * t_ble).astype(np.complex64)
        all_zero_flrc = flrc_modulate(bytes(8), 0x52500000, 0x0000)
        for i in range(6):
            clutter_scene.add(ble_neg400, FLRC_FS, 2 if i % 2 == 0 else 26, 0.004 + i * 0.002, snr_db=20.0)
            clutter_scene.add(all_zero_flrc, FLRC_FS, 26 if i % 2 == 0 else 2, 0.005 + i * 0.002, snr_db=20.0)
        # Skirt channels outside 2421 +/- 44 MHz (filter=80 -> ch 65..79 clamped out)
        for idx, sk_ch in enumerate((68, 71, 74)):
            clutter_scene.add(ble_neg400, FLRC_FS, sk_ch, 0.018 + idx * 0.002, snr_db=22.0)

        iq_c = clutter_scene.write(self.tmp / 'ble_clutter.iq')
        stats_c, events_c = self.run_replay(iq_c, '--lo', '2421000000', '--filter', '80', '--mode', 'all')
        self.assertEqual(stats_c['flrc_pkts'], 0, f'BLE/zero clutter produced FLRC packets: {stats_c}')
        self.assertEqual(stats_c['links_locked'], 0, f'BLE/zero clutter locked: {events_c}')
        self.assertEqual([e for e in events_c if e.get('event') == 'lock'], [])

        # Verify pure skirt-channel scene at lo=2421, filter=80 produces 0 detector bursts
        skirt_scene = WidebandScene(0.020, lo_hz=2421e6, seed=1415)
        for idx, sk_ch in enumerate((66, 70, 74)):
            skirt_scene.add(ble_neg400, FLRC_FS, sk_ch, 0.005 + idx * 0.003, snr_db=25.0)
        iq_sk = skirt_scene.write(self.tmp / 'skirt.iq')
        stats_sk, _ = self.run_replay(iq_sk, '--lo', '2421000000', '--filter', '80')
        self.assertEqual(stats_sk['bursts'], 0, f'out-of-passband skirt channels not clamped: {stats_sk}')

        # Part B: Valid ELRS FLRC with low-popcount sync word (seed=0x04010811, popcount=5) MUST lock!
        uid = [0x00, 0x00, 0x04, 0x01, 0x08, 0x12]
        seed = elrs_uid_seed(uid, 3)
        self.assertEqual(bin(seed).count('1'), 5)
        seq = elrs_fhss_generate(seed)
        phase = 9
        crc_seed = ((uid[4] << 8) | uid[5]) ^ 3
        valid_scene = WidebandScene(0.030, seed=1416)
        for i in range(8):
            ch = seq[(phase + i // 2) % 240]
            pkt = make_rc_pkt(uid, 3, i, ch=(650, 350, 500, 850), armed=True)
            valid_scene.add(flrc_modulate(pkt, seed, crc_seed), FLRC_FS, ch, 0.004 + i * 0.001, snr_db=22.0)
        iq_v = valid_scene.write(self.tmp / 'valid_low_pop.iq')
        stats_v, events_v = self.run_replay(iq_v, '--mode', 'all')
        locks_v = [e for e in events_v if e['event'] == 'lock']
        self.assertEqual(len(locks_v), 1, f'valid low-popcount FLRC link failed to lock: {stats_v}, {events_v}')
        self.assertEqual(locks_v[0]['seed'], f'{seed:08x}')
        self.assertEqual(locks_v[0]['phase'], phase)

    def test_inverted_iq_lora_v3_and_v4_discovery_lock_and_downlink(self):
        """Real ExpressLRS transmitters invert LoRa IQ whenever (UID[5] & 1) == 1 (50% of all links).
        Verify independent complex-conjugated (np.conj) SX1280 LORA_IQ_INVERTED waveforms discover,
        FHSS-lock with iq_invert=True, and decode inverted-IQ telemetry downlink for both v3 & v4."""
        # Part A: ELRS 3.x L500 with odd UID[5] (0x47 -> LORA_IQ_INVERTED) + inverted CRSF downlink
        uid3 = [0xAA, 0xBB, 0x24, 0x68, 0x13, 0x47]
        self.assertEqual(uid3[5] & 1, 1)
        seed3 = elrs_uid_seed(uid3, 3)
        seq3 = elrs_fhss_generate(seed3, version=3)
        phase3 = 11
        scene3 = WidebandScene(0.085, seed=1501)

        for i in range(20):
            ch = seq3[(phase3 + i // 4) % 240]
            pkt = make_rc_pkt(uid3, 3, i, ch=(600, 420, 210, 790), armed=True)
            wave_inv = np.conj(lora_modulate(pkt, 'L500'))
            scene3.add(wave_inv, LORA_FS, ch, 0.004 + i * 0.002, snr_db=20.0)

        # Downlink CRSF FlightMode on hop 5 (inverted IQ as well!)
        dl_ch = seq3[(phase3 + 5) % 240]
        fm = crsf_flight_mode('STAB')
        chunks = [fm[i:i + 5] for i in range(0, len(fm), 5)]
        t_cur = 0.048
        for idx, ch_bytes in enumerate(chunks, start=1):
            scene3.add(np.conj(lora_modulate(make_rc_pkt(uid3, 3, 20 + idx), 'L500')),
                       LORA_FS, dl_ch, t_cur, snr_db=20.0)
            scene3.add(np.conj(lora_modulate(make_tlm_data(uid3, 3, 20 + idx, idx, ch_bytes), 'L500')),
                       LORA_FS, dl_ch, t_cur + 0.00175, snr_db=18.0)
            t_cur += 0.006

        iq3 = scene3.write(self.tmp / 'inv_v3.iq')
        st3, ev3 = self.run_replay(iq3, '--mode', 'all')
        locks3 = [e for e in ev3 if e.get('event') == 'lock']
        self.assertEqual(len(locks3), 1, f'expected 1 inverted-IQ v3 lock, got {locks3} (stats={st3})')
        self.assertEqual(locks3[0]['seed'], f'{seed3:08x}')
        self.assertEqual(locks3[0]['phase'], phase3)
        self.assertTrue(locks3[0].get('iq_invert'), f'expected iq_invert=True on lock: {locks3[0]}')
        crsf3 = [e for e in ev3 if e.get('event') == 'crsf' and e.get('crsf_name') == 'FLIGHT_MODE']
        self.assertEqual(len(crsf3), 1, f'expected inverted-IQ CRSF FlightMode, got {ev3}')
        self.assertEqual(crsf3[0]['flight_mode'], 'STAB')

        # Part B: ELRS 4.x L150 with odd UID[5] (0x81 -> LORA_IQ_INVERTED) + SYNC on ch 40
        uid4 = [0x01, 0x02, 0x3C, 0x55, 0x7A, 0x81]
        seed4 = elrs_uid_seed(uid4, 4)
        seq4 = elrs_fhss_generate(seed4, version=4)
        scene4 = WidebandScene(0.140, seed=1502)
        nonce0 = 15
        sync4 = make_sync_pkt(uid4, 4, fhss_idx=0, nonce=nonce0, tlm_idx=4, rate_idx=11, gemini=False, ota_proto=0)
        scene4.add(np.conj(lora_modulate(sync4, 'L150')), LORA_FS, 40, 0.004, snr_db=16.0)
        for pkt_i in range(1, 16):
            hop = pkt_i // 4
            ch = seq4[hop % 240]
            pkt = make_rc_pkt(uid4, 4, (nonce0 + pkt_i) & 0xFF, armed=True)
            scene4.add(np.conj(lora_modulate(pkt, 'L150')), LORA_FS, ch, 0.004 + pkt_i * 0.006666, snr_db=16.0)

        iq4 = scene4.write(self.tmp / 'inv_v4.iq')
        st4, ev4 = self.run_replay(iq4, '--mode', 'all')
        locks4 = [e for e in ev4 if e.get('event') == 'lock']
        self.assertEqual(len(locks4), 1, f'expected 1 inverted-IQ v4 lock, got {locks4} (stats={st4})')
        self.assertEqual(locks4[0]['seed'], f'{seed4:08x}')
        self.assertEqual(locks4[0]['version'], 4)
        self.assertTrue(locks4[0].get('iq_invert'), f'expected iq_invert=True on v4 lock: {locks4[0]}')

    def test_cold_start_negative_snr_discovery_to_lock(self):
        """True cold-start below-noise-floor (-7 dB SNR, bursts == 0 throughout!) ELRS v3 L150
        with inverted IQ discovers SYNC on ch 41 via periodic sync_scans, acquires hops 1..3 via
        post-SYNC weak-hop window probing, locks full FHSS seed, and tracks subsequent weak hops."""
        uid = [0x0A, 0x0B, 0x4E, 0x39, 0xA4, 0x5D]  # odd UID[5] -> inverted IQ too!
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed, version=3)
        # Periodic sync_scans hit ch 40 at [0..48 ms] and ch 41 at [173..221 ms].
        # Start L150 (26.664 ms/hop) at t0 = 0.180 s so periodic ch 41 scan catches SYNC,
        # followed by 7 hops (28 packets) through 0.370 s.
        scene = WidebandScene(0.380, seed=1601)
        slot_s = 0.006666
        t0 = 0.180
        for pkt_i in range(28):
            hop = pkt_i // 4
            ch = seq[hop % 240]
            if pkt_i == 0:
                pkt = make_sync_pkt(uid, 3, fhss_idx=0, nonce=0, tlm_idx=4, rate_idx=7)
            else:
                pkt = make_rc_pkt(uid, 3, pkt_i, ch=(512, 512, 512, 512), armed=True)
            wave = np.conj(lora_modulate(pkt, 'L150'))
            scene.add(wave, LORA_FS, ch, t0 + pkt_i * slot_s, snr_db=-7.0)

        iq = scene.write(self.tmp / 'cold_neg_snr.iq')
        st, ev = self.run_replay(iq, '--mode', 'all')
        self.assertEqual(st['bursts'], 0, f'expected 0 FFT bursts at -7 dB SNR, got {st}')
        self.assertGreaterEqual(st['sync_scans'], 2, f'expected periodic sync_scans >= 2, got {st}')
        locks = [e for e in ev if e.get('event') == 'lock']
        self.assertEqual(len(locks), 1, f'expected cold-start negative-SNR lock, got {locks} (stats={st})')
        self.assertEqual(locks[0]['seed'], f'{seed:08x}')
        self.assertEqual(locks[0]['phase'], 0)
        self.assertTrue(locks[0].get('iq_invert'))
        weak_rc = [e for e in ev if e.get('event') == 'packet' and e.get('type') == 'RCDATA'
                   and e.get('snr_db', 99.0) < 0.0]
        self.assertGreaterEqual(len(weak_rc), 8, f'expected >= 8 weak RCDATA packets, got {len(weak_rc)}')

    def test_filter_clamped_sync_scans_skipped(self):
        """When RF filter excludes sync channels 40 & 41 (e.g. lo=2415 MHz, filter=40 MHz),
        sync_scans must be skipped instead of wasting CPU on filtered-out sync channels."""
        scene = WidebandScene(0.060, lo_hz=2415e6, seed=1701)
        iq = scene.write(self.tmp / 'clamped_sync.iq')
        st, _ = self.run_replay(iq, '--lo', '2415000000', '--filter', '40')
        self.assertEqual(st['sync_scans'], 0, f'expected 0 sync_scans when ch 40/41 out of passband: {st}')

    def test_flrc_cfo_offset_and_bad_lora_flrc_fallback(self):
        """FLRC packets with +/-60 kHz crystal CFO decode and lock cleanly (while -400 kHz BLE
        remains rejected), and an ELRS_HINT_BOTH burst where LoRa produces a corrupt fec_uncorr > 0
        candidate still falls through to FLRC decode."""
        for tag, cfo_hz in (('pos60k', 60000.0), ('neg60k', -60000.0)):
            uid = [0xAA, 0xBB, 0x62, 0x19, 0x4C, 0x28]
            seed = elrs_uid_seed(uid, 3)
            seq = elrs_fhss_generate(seed)
            crc_seed = ((uid[4] << 8) | uid[5]) ^ 3
            phase = 7
            scene = WidebandScene(0.032, seed=1801 if cfo_hz > 0 else 1802)
            for i in range(8):
                ch = seq[(phase + i // 2) % 240]
                pkt = make_rc_pkt(uid, 3, i, ch=(610, 390, 500, 770), armed=True)
                scene.add(flrc_modulate(pkt, seed, crc_seed), FLRC_FS, ch, 0.004 + i * 0.001,
                          snr_db=20.0, cfo_hz=cfo_hz)
            iq = scene.write(self.tmp / f'flrc_{tag}.iq')
            st, ev = self.run_replay(iq, '--mode', 'all')
            locks = [e for e in ev if e.get('event') == 'lock']
            self.assertEqual(len(locks), 1, f'FLRC {tag} failed to lock: stats={st}, ev={ev}')
            self.assertEqual(locks[0]['seed'], f'{seed:08x}')
            self.assertEqual(locks[0]['phase'], phase)

        # Part B: Bad-LoRa (fec_uncorr == 1) + valid FLRC merged into one ELRS_HINT_BOTH burst (~2.0 ms)
        # must NOT block FLRC fallback when the LoRa candidate is uncorrectable!
        uid_b = [0xAA, 0xBB, 0x71, 0x24, 0x35, 0x46]
        seed_b = elrs_uid_seed(uid_b, 3)
        crc_b = ((uid_b[4] << 8) | uid_b[5]) ^ 3
        bad_lora = lora_modulate(make_rc_pkt(uid_b, 3, 0), 'L500').copy()
        # Shift 1 L500 payload symbol by +1 bin (2 OSR=2 samples -> 1 Gray bit flip -> 1 nibble parity error)
        # so Hamming(4,6) flags fec_uncorr == 1 (passes lora.c blind filter, must NOT block FLRC fallback!).
        sym4_off = int(round((18.25 + 4) * 64))
        bad_lora[sym4_off:sym4_off + 64] = np.roll(bad_lora[sym4_off:sym4_off + 64], 2)
        good_flrc = flrc_modulate(make_rc_pkt(uid_b, 3, 1, ch=(600, 400, 500, 700), armed=True), seed_b, crc_b)

        fb_scene = WidebandScene(0.015, seed=1803)
        fb_scene.add(bad_lora, LORA_FS, 18, 0.004, snr_db=22.0)
        # 1.506 ms L500 + 80 us gap + 0.389 ms FLRC = ~1.98 ms merged ELRS_HINT_BOTH burst
        fb_scene.add(good_flrc, FLRC_FS, 18, 0.004 + 0.00158, snr_db=22.0)
        iq_fb = fb_scene.write(self.tmp / 'bad_lora_flrc_fb.iq')
        st_fb, ev_fb = self.run_replay(iq_fb, '--mode', 'all')
        self.assertGreaterEqual(st_fb['lora_pkts'], 1, f'expected corrupt LoRa candidate: {st_fb}')
        self.assertGreaterEqual(st_fb['flrc_pkts'], 1, f'bad LoRa blocked FLRC fallback: {st_fb}')
        flrc_evs = [e for e in ev_fb if e.get('event') == 'packet' and e.get('modem') == 'flrc']
        self.assertGreaterEqual(len(flrc_evs), 1, f'expected FLRC packet decoded after bad LoRa: {ev_fb}')

    def test_live_discovery_clutter_shedding_keeps_sync_scans_alive(self):
        """Under heavy live (!view.final) narrowband 2.4 GHz clutter with 0 locked links,
        discovery-mode backlog shedding prevents queue overflow (bursts_dropped == 0),
        keeps sync_scans running via the priority queue, and emits 0 false ELRS locks/packets."""
        c_code = r'''
#include <assert.h>
#include <math.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "elrs.h"

static _Atomic int g_events = 0;
static void on_ev(void *ctx, const char *json, size_t len) {
	(void)ctx;
	(void)json;
	(void)len;
	atomic_fetch_add(&g_events, 1);
}

static inline uint32_t pack_iq14(int16_t i_val, int16_t q_val) {
	return ((uint32_t)(i_val & 0x3FFF)) | (((uint32_t)(q_val & 0x3FFF)) << 16);
}

int main(void) {
	const uint32_t n_slices = 16384;
	uint8_t *ring = calloc(n_slices, ELRS_SLICE_BYTES);
	uint32_t *ctrl = calloc(n_slices, sizeof(uint32_t));
	assert(ring != NULL && ctrl != NULL);
	uint64_t completed = 0;

	/* Pre-fill ring with dense narrowband non-ELRS CW/tone bursts across 20 channels so
	 * detect.c fires thousands of clutter bursts/sec while peak/hot stay well-behaved. */
	for (uint32_t s = 0; s < n_slices; s++) {
		ctrl[s] = (uint32_t)ELRS_SLICE_BYTES << 16;
		uint32_t *w = (uint32_t *)(ring + (size_t)s * ELRS_SLICE_BYTES);
		int active = ((s % 24) < 10);
		double freq = 2.0 * 3.14159265358979323846 * (double)((s / 24) % 19 + 5) * 1.0e6 / 160.0e6;
		for (int k = 0; k < ELRS_SLICE_SAMPLES; k++) {
			int16_t iv = 0, qv = 0;
			if (active) {
				double ph = freq * (double)((uint64_t)s * ELRS_SLICE_SAMPLES + (uint64_t)k);
				iv = (int16_t)(900.0 * cos(ph));
				qv = (int16_t)(900.0 * sin(ph));
			} else {
				/* deterministic pseudo-noise floor */
				uint32_t h = (s * 2654435761u) ^ ((uint32_t)k * 2246822519u);
				iv = (int16_t)(((int)(h & 31) - 16));
				qv = (int16_t)(((int)((h >> 8) & 31) - 16));
			}
			w[k] = pack_iq14(iv, qv);
		}
	}

	struct elrs_ring_view view = {
		.slices = ring,
		.ctrl = ctrl,
		.n_slices = n_slices,
		.slots = 64,
		.completed = &completed,
		.final = 0,
	};
	struct elrs_pipe_cfg cfg = {
		.fs = 160e6,
		.lo_hz = 2437.9e6,
		.filter_mhz = 160,
		.workers = 1,
		.mode = ELRS_MODE_TLM,
		.proto_mode = ELRS_PROTO_ELRS,
		.have_noise = 1,
		.noise_dbm = -95.0f,
		.open_db = 5.5f,
		.strong_db = 12.0f,
		.shed_s = 0.4,
		.drop_s = 1.0,
	};

	struct elrs_pipe *p = elrs_pipe_new(&cfg, &view, on_ev, NULL);
	assert(p != NULL);
	assert(elrs_pipe_look_rate_hz(p) > 15000);
	assert(elrs_pipe_start(p, 0, 1000000000ull) == 0);

	/* Stream ~600 ms of live slices (46875 slices at 160 Msps = 12.8 us/slice) in bursts
	 * fast enough to pressure the single worker and trigger discovery-mode shedding + sync_scans. */
	uint64_t produced = 0;
	for (int step = 0; step < 60; step++) {
		produced += 800; /* ~10.24 ms per step */
		__atomic_store_n(&completed, produced, __ATOMIC_RELEASE);
		usleep(4000);
	}
	/* Allow sync_scans to execute before stopping. */
	usleep(120000);
	elrs_pipe_stop(p);

	struct elrs_pipe_stats st;
	elrs_pipe_stats(p, &st);
	(void)elrs_pipe_take_hot(p);
	printf("STATS bursts=%llu shed=%llu dropped=%llu sync=%llu pkts=%llu locked=%llu ev=%d\n",
	       (unsigned long long)st.bursts, (unsigned long long)st.bursts_shed,
	       (unsigned long long)st.bursts_dropped, (unsigned long long)st.sync_scans,
	       (unsigned long long)st.packets, (unsigned long long)st.links_locked,
	       atomic_load(&g_events));

	assert(st.bursts > 50);
	assert(st.bursts_dropped == 0);
	assert(st.sync_scans >= 1);
	assert(st.packets == 0);
	assert(st.links_locked == 0);
	assert(atomic_load(&g_events) == 0);

	elrs_pipe_free(p);
	free(ctrl);
	free(ring);
	puts("LIVE_CLUTTER_SHED_OK");
	return 0;
}
'''
        src = self.tmp / 'live_clutter.c'
        exe = self.tmp / 'live_clutter'
        src.write_text(c_code)
        elrs_src = ELRS / 'src'
        common_src = ROOT / 'services/common/src'
        minmea_dir = ROOT / 'services/common/third_party/minmea'
        cmd = [
            *CC, '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
            '-I', str(elrs_src), '-I', str(common_src), '-I', str(minmea_dir), '-I', str(ROOT / 'include'),
            str(src),
            str(elrs_src / 'elrs_pipe.c'),
            str(elrs_src / 'detect.c'),
            str(elrs_src / 'ddc.c'),
            str(elrs_src / 'lora.c'),
            str(elrs_src / 'flrc.c'),
            str(elrs_src / 'proto.c'),
            str(elrs_src / 'meshtastic.c'),
            str(elrs_src / 'rc_classifier.c'),
            str(common_src / 'viterbi.c'),
            str(common_src / 'gps.c'),
            str(common_src / 'aoa.c'),
            str(minmea_dir / 'minmea.c'),
            '-lm', '-o', str(exe),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, f'compile failed:\n{r.stderr}')
        rr = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
        self.assertEqual(rr.returncode, 0, f'live clutter harness failed:\n{rr.stdout}\n{rr.stderr}')
        self.assertIn('LIVE_CLUTTER_SHED_OK', rr.stdout)


# ---- Source & CLI hardening tests (mirroring tests/test_sniffer_parts.py) ---------------------

class SourceAndCliTest(unittest.TestCase):
    def test_no_text_is_put_together_by_adding_up_what_snprintf_returns(self):
        """`n += snprintf(buf + n, size - n, ...)` overflows when snprintf truncates."""
        import re
        for path in sorted((ELRS / 'src').iterdir()):
            if path.suffix not in ('.c', '.h'):
                continue
            text = path.read_text()
            self.assertNotRegex(text, r'\+=\s*snprintf\b', f'unsafe += snprintf in {path.name}')
            self.assertNotRegex(text, r'\+=\s*vsnprintf\b', f'unsafe += vsnprintf in {path.name}')

    @NEEDS_CC
    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_invalid_cli_options_refused(self):
        elrsd = build_elrsd()
        bad_invocations = [
            ['--open-db', 'x'],
            ['--open-db', '0'],
            ['--open-db', 'nan'],
            ['--filter', '37'],
            ['--shed-ms', '-5'],
            ['--drop-ms', '-1'],
            ['--gain', '3,9x'],
            ['--gain', '5,0'],
            ['--listen', 'not-an-ip'],
            ['--port', '70000'],
            ['--workers', '0'],
            ['--cal', '0', '--gain', 'agc'],
            ['--gain-steps', '0:0'],
        ]
        for args in bad_invocations:
            res = subprocess.run([elrsd, *args], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 2, f'expected exit 2 for {args}, got {res.returncode}: {res.stderr}')

    @NEEDS_BOTH
    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    @unittest.skipUnless(Path('/dev/full').exists(), 'needs /dev/full')
    def test_write_to_full_disk_fails_cleanly(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-elrs-full-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        uid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60]
        seq = elrs_fhss_generate(elrs_uid_seed(uid, 3))
        scene = WidebandScene(0.020, seed=111)
        for i in range(4):
            scene.add(lora_modulate(make_rc_pkt(uid, 3, i), 'L500'), LORA_FS, seq[i], 0.004 + i * 0.0025, snr_db=22.0)
        iq = scene.write(tmp / 'full.iq')
        res = subprocess.run([build_elrsd(), '--replay', str(iq), '--write', '/dev/full', '--workers', '1'],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 1, f'expected exit 1 on /dev/full, got {res.returncode}')
        self.assertIn('No space left on device', res.stderr)


# ---- HTTP/1.1 + SSE server tests --------------------------------------------------------------

@NEEDS_BOTH
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class HttpSseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-elrs-http-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    @staticmethod
    def free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1', 0))
            return s.getsockname()[1]

    @staticmethod
    def http_request(port, method, path, body=''):
        with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
            req = (f'{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                   f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}')
            s.sendall(req.encode())
            chunks = []
            while True:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
        raw = b''.join(chunks)
        hdr, _, payload = raw.partition(b'\r\n\r\n')
        status_line = hdr.splitlines()[0].decode()
        code = int(status_line.split()[1])
        return code, hdr.decode(errors='replace'), payload.decode(errors='replace')

    def test_http_spa_status_control_and_sse_events(self):
        uid = [0xAA, 0xBB, 0x15, 0x26, 0x37, 0x48]
        seed = elrs_uid_seed(uid, 3)
        seq = elrs_fhss_generate(seed)
        scene = WidebandScene(0.055, seed=606)
        for i in range(20):
            ch = seq[(3 + i // 4) % 240]
            scene.add(lora_modulate(make_rc_pkt(uid, 3, i), 'L500'), LORA_FS, ch, 0.004 + i * 0.002, snr_db=22.0)
        iq = scene.write(self.tmp / 'sse.iq')

        port = self.free_port()
        with subprocess.Popen(
            [build_elrsd(), '--replay', str(iq), '--listen', '127.0.0.1', '--port', str(port),
             '--serve-clients', '1', '--workers', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                # Wait until HTTP server is accepting connections
                for _ in range(50):
                    try:
                        code, hdr, body = self.http_request(port, 'GET', '/')
                        break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail('HTTP server did not start')

                # 1. Verify embedded SPA on GET /
                self.assertEqual(code, 200)
                self.assertIn('text/html', hdr)
                self.assertIn("EventSource('./events')", body)

                # 2. Verify GET /api/status
                code, hdr, body = self.http_request(port, 'GET', '/api/status')
                self.assertEqual(code, 200)
                st = json.loads(body)
                self.assertEqual(st['rate_msps'], 160)
                self.assertEqual(st['lo_hz'], 2437900000)
                self.assertIn('sync_scans', st)

                # 3. Verify POST /api/control (valid + invalid rejections + 413 oversized)
                code, hdr, body = self.http_request(port, 'POST', '/api/control', '{"mode":"all","gain":"3,9"}')
                self.assertEqual(code, 200)
                ctl = json.loads(body)
                self.assertTrue(ctl['ok'])
                self.assertEqual(ctl['gain'], 'fixed')
                code, hdr, body = self.http_request(port, 'POST', '/api/control', '{"mode":"all","gain":"auto"}')
                self.assertEqual(code, 200)
                ctl = json.loads(body)
                self.assertTrue(ctl['ok'])
                self.assertEqual(ctl['mode'], 'all')

                code, _, _ = self.http_request(port, 'POST', '/api/control', '{"filter_mhz":37}')
                self.assertEqual(code, 400)
                code, _, _ = self.http_request(port, 'POST', '/api/control', '{"gain":"3,9x"}')
                self.assertEqual(code, 400)
                # Atomic validate-then-apply: invalid gain must NOT mutate mode
                code, _, _ = self.http_request(port, 'POST', '/api/control', '{"mode":"tlm","gain":"bad"}')
                self.assertEqual(code, 400)
                code, _, body = self.http_request(port, 'GET', '/api/control')
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)['mode'], 'all')
                for bad_ctl in ('{garbage', '{"unknown":1}', '{"filter_mhz":"160"}', '{"filter_mhz":160}x'):
                    code, _, _ = self.http_request(port, 'POST', '/api/control', bad_ctl)
                    self.assertEqual(code, 400, bad_ctl)
                code, _, _ = self.http_request(port, 'POST', '/api/meshtastic/psk', '{"bogus":"x"}')
                self.assertEqual(code, 400)
                code, _, _ = self.http_request(port, 'POST', '/api/control', '{"filter_mhz":160}')
                self.assertEqual(code, 200)
                with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
                    s.sendall(b'POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999\r\n\r\n')
                    resp413 = s.recv(4096).decode(errors='replace')
                self.assertTrue(resp413.startswith('HTTP/1.1 413 '), resp413)
                with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
                    s.sendall(b'POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}')
                    resp400 = s.recv(4096).decode(errors='replace')
                self.assertTrue(resp400.startswith('HTTP/1.1 400 '), resp400)

                # 4. Connect SSE client to /events (this unblocks --serve-clients 1 and streams replay events!)
                sse_data = []
                with socket.create_connection(('127.0.0.1', port), timeout=15) as s:
                    s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                    s.settimeout(10)
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        sse_data.append(chunk)
                raw_sse = b''.join(sse_data).decode(errors='replace')
                self.assertIn('Content-Type: text/event-stream', raw_sse)
                sse_events = [json.loads(line[6:]) for line in raw_sse.splitlines() if line.startswith('data: ')]
                self.assertGreater(len(sse_events), 0, 'no SSE JSON events received')
                self.assertTrue(any(e.get('event') == 'lock' and e.get('seed') == f'{seed:08x}' for e in sse_events),
                                f'expected lock event over SSE, got {sse_events[:5]}')

                stdout, stderr = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0, stderr)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


# ---- Platform coexistence & control script tests ----------------------------------------------

@POSIX
class UnitCoexistenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-elrs-unit-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / 'bin'
        self.run_dir = self.tmp / 'run'
        self.bin.mkdir()
        self.log = self.tmp / 'calls'
        self.log.write_text('')
        (self.tmp / 'elrs.conf').write_bytes((OVERLAY / 'etc/w1700k/elrs.conf').read_bytes())
        (self.tmp / 'network.conf').write_bytes((OVERLAY / 'etc/w1700k/network.conf').read_bytes())
        self.fake('w1700k-sniffer', 'exit 0')
        self.fake('w1700k-elrsd', 'exit 0')
        self.fake('sleep', 'exit 0')
        self.fake('pidof', 'exit 1')
        self.env = dict(os.environ, PATH=f'{self.bin}{os.pathsep}{os.environ["PATH"]}', UNIT=str(self.tmp),
                        W1700K_ELRS_CONF=str(self.tmp / 'elrs.conf'),
                        W1700K_NETWORK_CONF=str(self.tmp / 'network.conf'),
                        W1700K_ELRS_RUN=str(self.run_dir),
                        W1700K_SNIFFER=str(self.bin / 'w1700k-sniffer'),
                        W1700K_DEVICE='/dev/null',
                        W1700K_STATE=str(self.tmp / 'state.json'))

    def fake(self, name, body):
        path = self.bin / name
        path.write_text(f'#!/bin/sh\necho "{name} $*" >> "$UNIT/calls"\n{body}\n')
        path.chmod(0o755)

    def script(self, *args):
        return subprocess.run(['sh', str(ELRS_SCRIPT), *args], capture_output=True, text=True, env=self.env, timeout=30)

    def test_args_and_real_daemon_options(self):
        res = self.script('args')
        self.assertEqual(res.returncode, 0, res.stderr)
        args = res.stdout.splitlines()
        for flag, val in (('--port', '57013'), ('--rate', '160'), ('--lo', '2437.9e6'),
                          ('--filter', '160'), ('--workers', '3'),
                          ('--gain', 'auto'), ('--mode', 'tlm'), ('--noise-dbm', '-95')):
            self.assertEqual(args[args.index(flag) + 1], val, flag)
        self.assertIn('--dual-rx', args)
        main_src = (ELRS / 'src/main.c').read_text()
        for w in args:
            if w.startswith('--'):
                self.assertIn(f'"{w}"', main_src, w)
        # ELRS_DUAL_RX=0 switches cleanly to --single-rx
        conf = self.tmp / 'elrs.conf'
        conf.write_text(conf.read_text().replace('ELRS_DUAL_RX=1', 'ELRS_DUAL_RX=0'))
        res0 = self.script('args')
        self.assertEqual(res0.returncode, 0, res0.stderr)
        self.assertIn('--single-rx', res0.stdout.splitlines())
        self.assertNotIn('--dual-rx', res0.stdout.splitlines())

    def test_start_stops_wifi_sniffer_and_stop_clears_own_state_only(self):
        res = self.script('start')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('w1700k-sniffer stop', self.log.read_text().splitlines())
        self.assertTrue((self.run_dir / 'wanted').exists())

        # State owned by elrs is cleared by stop; state owned by sniffer is preserved
        state = self.tmp / 'state.json'
        state.write_text('{"session":"elrs","busy":"sniffing ELRS on the unit (w1700k-elrs stop frees the radio)"}')
        self.assertEqual(self.script('stop').returncode, 0)
        self.assertFalse(state.exists())

        state.write_text('{"session":"sniffer","busy":"sniffing 802.11"}')
        self.assertEqual(self.script('stop').returncode, 0)
        self.assertTrue(state.exists())

    def test_host_radio_and_rootfs_integration(self):
        radio_txt = (ROOT / 'host/w1700k/radio.py').read_text()
        self.assertIn("ELRS = '/usr/sbin/w1700k-elrs'", radio_txt)
        script_part = radio_txt[radio_txt.index("script = (f'set -e"):radio_txt.index("f'insmod {module}")]
        self.assertLess(script_part.index('{ELRS} stop'), script_part.index('pidof mt7996-stream'))

        inittab = (OVERLAY / 'etc/inittab').read_text().splitlines()
        self.assertIn('::respawn:/usr/sbin/w1700k-elrs run', inittab)

        rootfs_txt = (ROOT / 'platform/rootfs/build.py').read_text()
        self.assertIn("'services/elrs/build/unit/w1700k-elrsd'", rootfs_txt)
        sdr_txt = (ROOT / 'platform/linux/sdr.py').read_text()
        self.assertIn("'services/elrs/build.py'", sdr_txt)

    @unittest.skipUnless(shutil.which('busybox'), 'needs BusyBox')
    def test_busybox_reads_elrs_script(self):
        res = subprocess.run(['busybox', 'sh', '-n', str(ELRS_SCRIPT)], capture_output=True, text=True)
        self.assertEqual((res.returncode, res.stderr), (0, ''))

    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_default_mesh_preset_auto_and_manual_override(self):
        """w1700k-elrsd defaults to mesh_preset=AUTO and accepts AUTO or manual preset via CLI & HTTP."""
        res = subprocess.run([sys.executable, str(ELRS / 'build.py'), 'host'], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        elrsd = str(ELRS / 'build/host/w1700k-elrsd')
        empty_iq = self.tmp / 'tiny.iq'
        empty_iq.write_bytes(b'\x00' * (16384 * 4))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        with subprocess.Popen(
            [elrsd, '--replay', str(empty_iq), '--listen', '127.0.0.1', '--port', str(port),
             '--serve-clients', '1', '--workers', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as proc:
            try:
                def http(method, path, body=''):
                    with socket.create_connection(('127.0.0.1', port), timeout=5) as c:
                        req = (f'{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                               f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}')
                        c.sendall(req.encode())
                        raw = b''
                        while True:
                            d = c.recv(4096)
                            if not d:
                                break
                            raw += d
                    hdr, _, pay = raw.partition(b'\r\n\r\n')
                    return int(hdr.splitlines()[0].decode().split()[1]), pay.decode(errors='replace')

                for _ in range(60):
                    try:
                        code, body = http('GET', '/api/status')
                        if code == 200:
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail('w1700k-elrsd did not start')

                self.assertEqual(json.loads(body)['mesh_preset'], 'AUTO')
                code, mbody = http('GET', '/api/meshtastic')
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(mbody)['preset'], 'AUTO')

                # Manual pin and switch back to AUTO
                code, cbody = http('POST', '/api/control', '{"mesh_preset":"MEDIUM_FAST"}')
                self.assertEqual(code, 200, cbody)
                self.assertEqual(json.loads(cbody)['mesh_preset'], 'MEDIUM_FAST')
                code, cbody = http('POST', '/api/control', '{"mesh_preset":"AUTO"}')
                self.assertEqual(code, 200, cbody)
                self.assertEqual(json.loads(cbody)['mesh_preset'], 'AUTO')
            finally:
                proc.terminate()
                proc.wait(timeout=5)


@NEEDS_BOTH
class DualRxMrcTest(unittest.TestCase):
    """Dual-RX 128-bit beat unpack + post-dechirp coherent LoRa MRC (+3 dB down to -13 dB) + FLRC MRC."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-elrs-dual-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run_lora_harness(self, dual, mask, iq_mode, arr0, arr1=None):
        bin_path = build_lora_dual_harness()
        p = self.tmp / 'bb.cf32'
        if dual:
            np.concatenate([arr0.astype(np.complex64), arr1.astype(np.complex64)]).tofile(p)
        else:
            arr0.astype(np.complex64).tofile(p)
        res = subprocess.run([bin_path, '1' if dual else '0', str(mask), str(iq_mode), str(p)],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        toks = res.stdout.strip().split()
        npkts = int(toks[0])
        out = []
        for t in toks[1:1 + npkts]:
            rid, inv, uncorr, snr, hx = t.split(':')
            out.append((int(rid), int(inv), int(uncorr), float(snr), bytes.fromhex(hx)))
        return out

    def test_lora_post_dechirp_mrc_all_phases_inverted_and_dead_antenna(self):
        """Post-dechirp LoRa MRC delivers ~+3 dB at 0/90/135/180 deg, inverted IQ, and 0 dB loss on dead RX1."""
        uid = [0x11, 0x22, 0x33, 0x44, 0xA5, 0x5A]
        pkt = make_sync_pkt(uid, 4, fhss_idx=0, nonce=0, tlm_idx=4, rate_idx=13)
        wave = lora_modulate(pkt, 'L50')  # SF8 CR4/8
        pad = np.zeros(512 * 8, dtype=np.complex64)
        base = np.concatenate([pad, wave, pad])
        sig_pwr = float(np.mean(np.abs(wave) ** 2))

        # 1. Negative per-chip SNR (-13.0 dB per antenna) across 0, 90, 135, 180 deg:
        #    180 deg would CANCEL completely without phase alignment; MRC must decode cleanly + gain ~+2.5..3 dB!
        rng = np.random.default_rng(701)
        snr_db = -13.0
        noise_var = sig_pwr * (10.0 ** (-snr_db / 10.0))
        nsig = np.sqrt(noise_var / 2.0)
        n_trials = 10
        for phase_deg in (0.0, 90.0, 135.0, 180.0):
            rot = np.complex64(np.exp(1j * np.deg2rad(phase_deg)))
            s_ok, d_ok = 0, 0
            s_snrs, d_snrs = [], []
            for _ in range(n_trials):
                n0 = (rng.normal(0, nsig, len(base)) + 1j * rng.normal(0, nsig, len(base))).astype(np.complex64)
                n1 = (rng.normal(0, nsig, len(base)) + 1j * rng.normal(0, nsig, len(base))).astype(np.complex64)
                x0 = base + n0
                x1 = base * rot + n1
                r_s = self._run_lora_harness(False, 1 << 9, 1, x0)
                r_d = self._run_lora_harness(True, 1 << 9, 1, x0, x1)
                if any(u == 0 and b == pkt for _, _, u, _, b in r_s):
                    s_ok += 1
                    s_snrs.append(r_s[0][3])
                if any(u == 0 and b == pkt for _, _, u, _, b in r_d):
                    d_ok += 1
                    d_snrs.append(r_d[0][3])
            self.assertGreaterEqual(d_ok, 9, f'phase={phase_deg}: dual MRC decoded only {d_ok}/{n_trials} at {snr_db} dB')
            self.assertGreaterEqual(d_ok, s_ok, f'phase={phase_deg}: dual MRC ({d_ok}) < single-RX ({s_ok})')
            if s_snrs and d_snrs:
                gain_db = float(np.mean(d_snrs) - np.mean(s_snrs))
                self.assertGreater(gain_db, 2.5, f'phase={phase_deg}: expected >2.5 dB MRC gain, got {gain_db:.2f} dB')

        # 2. Inverted-IQ dual-RX at 135 deg & 180 deg (ELRS_IQ_AUTO = 0)
        inv_base = np.conj(base)
        for phase_deg in (135.0, 180.0):
            rot = np.complex64(np.exp(1j * np.deg2rad(phase_deg)))
            n0 = (rng.normal(0, nsig, len(inv_base)) + 1j * rng.normal(0, nsig, len(inv_base))).astype(np.complex64)
            n1 = (rng.normal(0, nsig, len(inv_base)) + 1j * rng.normal(0, nsig, len(inv_base))).astype(np.complex64)
            r_inv = self._run_lora_harness(True, 1 << 9, 0, inv_base + n0, inv_base * rot + n1)
            self.assertTrue(any(inv == 1 and u == 0 and b == pkt for _, inv, u, _, b in r_inv),
                            f'inv-IQ dual-RX phase={phase_deg} failed: {r_inv}')

        # 3. Dead/disconnected second antenna (RX0 = -10.5 dB, RX1 = pure AWGN): must lose <= 0.5 dB!
        nv_dead = sig_pwr * (10.0 ** (10.5 / 10.0))
        sd_dead = np.sqrt(nv_dead / 2.0)
        s_dead_ok, d_dead_ok = 0, 0
        s_dead_snrs, d_dead_snrs = [], []
        for _ in range(10):
            n0 = (rng.normal(0, sd_dead, len(base)) + 1j * rng.normal(0, sd_dead, len(base))).astype(np.complex64)
            n1 = (rng.normal(0, sd_dead, len(base)) + 1j * rng.normal(0, sd_dead, len(base))).astype(np.complex64)
            x0 = base + n0
            r_s = self._run_lora_harness(False, 1 << 9, 1, x0)
            r_d = self._run_lora_harness(True, 1 << 9, 1, x0, n1)
            if any(u == 0 and b == pkt for _, _, u, _, b in r_s):
                s_dead_ok += 1
                s_dead_snrs.append(r_s[0][3])
            if any(u == 0 and b == pkt for _, _, u, _, b in r_d):
                d_dead_ok += 1
                d_dead_snrs.append(r_d[0][3])
        self.assertGreaterEqual(d_dead_ok, s_dead_ok - 1)
        self.assertGreaterEqual(d_dead_ok, 9)
        loss_db = float(np.mean(s_dead_snrs) - np.mean(d_dead_snrs))
        self.assertLess(loss_db, 0.5, f'dead RX1 caused {loss_db:.2f} dB SNR loss (expected < 0.5 dB)')

        # 4. Pure AWGN: 0 false positives across all SFs
        z0 = (rng.normal(0, 1.0, 40000) + 1j * rng.normal(0, 1.0, 40000)).astype(np.complex64)
        z1 = (rng.normal(0, 1.0, 40000) + 1j * rng.normal(0, 1.0, 40000)).astype(np.complex64)
        self.assertEqual(self._run_lora_harness(True, 0, 0, z0, z1), [])

    def test_dual_rx_wideband_negative_snr_cold_start_and_flrc_mrc(self):
        """160 Msps --replay --dual-rx locks -10 dB cold-start inv-IQ L150 (135 deg), +7 dB FLRC (180 deg), and sheds strong bursts to fast path."""
        elrsd = build_elrsd()

        # A. Cold-start inverted-IQ L150 at -10 dB per antenna (below -8 dB single-RX floor!), phase=135 deg
        uid = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC]
        seed = elrs_uid_seed(uid, 4)
        seq = elrs_fhss_generate(seed, 4)
        scene = DualWidebandScene(0.24, seed=401)
        dt = RATES['L150']['interval_us'] * 1e-6
        nonce0 = 16  # aligned with L150 fhss_interval=4 (hops when nonce % 4 == 0)
        for i in range(30):
            hop = i // 4
            ch = seq[hop % 240]
            pkt = (make_sync_pkt(uid, 4, fhss_idx=0, nonce=nonce0, tlm_idx=4, rate_idx=11)
                   if i == 0 else make_rc_pkt(uid, 4, (nonce0 + i) & 0xFF))
            w = np.conj(lora_modulate(pkt, 'L150'))
            scene.add(w, LORA_FS, ch, 0.008 + i * dt, snr0_db=-10.0, snr1_db=-10.0, phase1_deg=135.0)
        iq_l150 = scene.write(self.tmp / 'dual_l150_neg10.iq')
        ev_l150 = self.tmp / 'dual_l150_neg10.jsonl'
        res = subprocess.run([elrsd, '--replay', str(iq_l150), '--dual-rx', '--mode', 'all',
                              '--workers', '2', '--write', str(ev_l150)],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = json.loads(res.stdout)
        self.assertTrue(summary['dual_rx'])
        self.assertGreater(summary['ddc_mrc'], 0)
        self.assertGreaterEqual(summary['links_locked'], 1, f'dual-RX -10 dB L150 did not lock: {summary}')
        evs = [json.loads(ln) for ln in ev_l150.read_text().splitlines() if ln.strip()]
        self.assertTrue(any(e.get('event') == 'lock' and e.get('seed') == f'{seed:08x}' for e in evs), evs[:5])

        # B. Weak FLRC F1000 at +7 dB per antenna (below +9 dB single-RX lock floor!), phase=180 deg
        uid_f = [0x01, 0x02, 0x03, 0x04, 0x55, 0xAA]
        seed_f = elrs_uid_seed(uid_f, 3)
        crc_seed_f = ((uid_f[4] << 8) | uid_f[5]) ^ 3
        seq_f = elrs_fhss_generate(seed_f, 3)
        scene_f = DualWidebandScene(0.06, seed=402)
        for i in range(16):
            ch = seq_f[(i // 2) % 240]
            pkt = make_rc_pkt(uid_f, 3, i)
            wf = flrc_modulate(pkt, seed_f, crc_seed_f)
            scene_f.add(wf, FLRC_FS, ch, 0.004 + i * 0.002, snr0_db=7.0, snr1_db=7.0, phase1_deg=180.0)
        iq_flrc = scene_f.write(self.tmp / 'dual_flrc_7db.iq')
        ev_flrc = self.tmp / 'dual_flrc_7db.jsonl'
        res_f = subprocess.run([elrsd, '--replay', str(iq_flrc), '--dual-rx', '--mode', 'all',
                                '--workers', '2', '--write', str(ev_flrc)],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(res_f.returncode, 0, res_f.stderr)
        sum_f = json.loads(res_f.stdout)
        self.assertTrue(sum_f['dual_rx'])
        self.assertGreater(sum_f['ddc_mrc'], 0)
        self.assertGreaterEqual(sum_f['links_locked'], 1, f'dual-RX +7 dB 180-deg FLRC did not lock: {sum_f}')

        # C. Strong FLRC burst (+24 dB) engages single-path fast DDC (`ddc_fast > 0`) + still locks
        scene_hi = DualWidebandScene(0.05, seed=403)
        for i in range(12):
            ch = seq_f[(i // 2) % 240]
            wf = flrc_modulate(make_rc_pkt(uid_f, 3, i), seed_f, crc_seed_f)
            scene_hi.add(wf, FLRC_FS, ch, 0.004 + i * 0.002, snr0_db=24.0, snr1_db=24.0, phase1_deg=90.0)
        iq_hi = scene_hi.write(self.tmp / 'dual_flrc_hi.iq')
        res_hi = subprocess.run([elrsd, '--replay', str(iq_hi), '--dual-rx', '--mode', 'all', '--workers', '2'],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(res_hi.returncode, 0, res_hi.stderr)
        sum_hi = json.loads(res_hi.stdout)
        self.assertGreater(sum_hi['ddc_fast'], 0, f'expected strong bursts to use ddc_fast: {sum_hi}')
        self.assertGreaterEqual(sum_hi['links_locked'], 1)

        # D. Pure AWGN dual-RX: 0 false positives; and --dual-rx --ci16 rejected explicitly
        iq_awgn = DualWidebandScene(0.15, seed=404).write(self.tmp / 'dual_awgn.iq')
        res_n = subprocess.run([elrsd, '--replay', str(iq_awgn), '--dual-rx', '--mode', 'all', '--workers', '2'],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(res_n.returncode, 0, res_n.stderr)
        sum_n = json.loads(res_n.stdout)
        self.assertEqual(sum_n['lora_pkts'], 0, sum_n)
        self.assertEqual(sum_n['flrc_pkts'], 0, sum_n)
        self.assertEqual(sum_n['packets'], 0, sum_n)
        self.assertEqual(sum_n['links_locked'], 0, sum_n)

        res_bad = subprocess.run([elrsd, '--replay', str(iq_awgn), '--dual-rx', '--ci16'],
                                 capture_output=True, text=True, timeout=15)
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn('--ci16', res_bad.stderr)

    def test_dual_rx_flrc_multi_worker_lock_determinism(self):
        """Multi-worker FLRC cold-start (+7 dB 180-deg dual-RX) locks 100% deterministically across
        --workers 2, 3, and 4 with zero known_flrc_syncs starvation or out-of-order F500 lock races."""
        elrsd = build_elrsd()
        uid_f = [0x01, 0x02, 0x03, 0x04, 0x55, 0xAA]
        seed_f = elrs_uid_seed(uid_f, 3)
        crc_seed_f = ((uid_f[4] << 8) | uid_f[5]) ^ 3
        seq_f = elrs_fhss_generate(seed_f, 3)
        scene_f = DualWidebandScene(0.06, seed=402)
        for i in range(16):
            ch = seq_f[(i // 2) % 240]
            pkt = make_rc_pkt(uid_f, 3, i)
            wf = flrc_modulate(pkt, seed_f, crc_seed_f)
            scene_f.add(wf, FLRC_FS, ch, 0.004 + i * 0.002, snr0_db=7.0, snr1_db=7.0, phase1_deg=180.0)
        iq_flrc = scene_f.write(self.tmp / 'dual_flrc_7db_mw.iq')

        for workers in (2, 3, 4):
            for rep in range(4):
                ev_path = self.tmp / f'dual_flrc_mw_w{workers}_{rep}.jsonl'
                res = subprocess.run(
                    [elrsd, '--replay', str(iq_flrc), '--dual-rx', '--mode', 'all',
                     '--workers', str(workers), '--write', str(ev_path)],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, res.stderr)
                summary = json.loads(res.stdout)
                self.assertGreaterEqual(summary['links_locked'], 1,
                                        f'w={workers} rep={rep} failed to lock: {summary}')
                self.assertGreaterEqual(summary['packets'], 8,
                                        f'w={workers} rep={rep} starved packets: {summary}')
                evs = [json.loads(ln) for ln in ev_path.read_text().splitlines() if ln.strip()]
                locks = [e for e in evs if e.get('event') == 'lock']
                self.assertEqual(len(locks), 1, f'w={workers} rep={rep} locks={locks}')
                self.assertEqual(locks[0].get('rate'), 'F500', locks[0])
                self.assertEqual(locks[0].get('seed'), f'{seed_f:08x}', locks[0])


@NEEDS_CC
@unittest.skipUnless(sys.platform == 'linux', 'Linux C hardening harnesses (ASan+UBSan)')
class ElrsHardeningAuditTests(unittest.TestCase):
    """Targeted ASan+UBSan regression tests for ELRS tracking, queue priority, MRC & clutter fixes."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix='w1700k-elrs-audit-')
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def _compile_and_run_c(self, name, c_code, extra_srcs, timeout=45):
        src = self.tmp / f'{name}.c'
        exe = self.tmp / name
        src.write_text(c_code, encoding='utf-8')
        elrs_src = ELRS / 'src'
        common_src = ROOT / 'services/common/src'
        minmea_dir = ROOT / 'services/common/third_party/minmea'
        cmd = [
            *CC, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-pthread',
            '-I', str(elrs_src), '-I', str(common_src), '-I', str(minmea_dir),
            '-I', str(ROOT / 'include'),
            str(src), *[str(s) for s in extra_srcs], '-lm', '-o', str(exe),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, f'{name} compile failed:\n{r.stderr}')
        env = os.environ.copy()
        env.setdefault('ASAN_OPTIONS', 'detect_leaks=0')
        rr = subprocess.run([str(exe)], capture_output=True, text=True, timeout=timeout, env=env)
        self.assertEqual(rr.returncode, 0, f'{name} failed:\nSTDOUT:\n{rr.stdout}\nSTDERR:\n{rr.stderr}')
        return rr.stdout

    def test_proto_audit_fixes_weak_hops_v3_nonce_disc_probe_and_flrc_rate_reset(self):
        """Covers:
        1. due_weak_hops() --mode tlm strong-link trickle immunity + TX power-off backoff/cap + decode reset.
        2. ELRS 3.x last_nonce_sample extrapolation (both sync_nonce=0 and sync_nonce=1) + duplicate DL suppression.
        3. LINK_DISCOVERING weak-hop probe cap (<=16) and >=100 ms spacing.
        4. Locked FLRC rate_id change cleanly re-anchors base_sample / fhss_phase.
        """
        c_code = r'''
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "elrs.h"

static void noop_emit(void *ctx, const char *json, size_t len)
{
	(void)ctx;
	(void)json;
	(void)len;
}

static void pack_v3_crc14(uint8_t pkt[8], uint16_t init)
{
	pkt[0] &= 0x03u;
	uint16_t crc = elrs_crc14_calc(pkt, 7, init);

	pkt[0] |= (uint8_t)(((crc >> 8) & 0x3Fu) << 2);
	pkt[7] = (uint8_t)(crc & 0xFFu);
}

static void make_v3_sync(uint8_t pkt[8], const uint8_t uid[6], uint8_t fhss_idx,
			 uint8_t nonce, int tlm_idx, int rate_idx)
{
	uint16_t init = (uint16_t)(((uint16_t)uid[4] << 8) | uid[5]) & 0x3FFFu;

	memset(pkt, 0, 8);
	pkt[0] = 0x02u;
	pkt[1] = fhss_idx;
	pkt[2] = nonce;
	pkt[3] = (uint8_t)(((tlm_idx & 7) << 4) | (rate_idx & 0x0F));
	pkt[4] = uid[3];
	pkt[5] = uid[4];
	pkt[6] = uid[5];
	pack_v3_crc14(pkt, init);
}

static void make_v3_rc(uint8_t pkt[8], const uint8_t uid[6])
{
	uint16_t init = (uint16_t)(((uint16_t)uid[4] << 8) | uid[5]) & 0x3FFFu;

	memset(pkt, 0, 8);
	pkt[0] = 0x00u;
	pkt[1] = 0x55u;
	pkt[6] = 0x80u;
	pack_v3_crc14(pkt, init);
}

static void make_v3_dl(uint8_t pkt[8], const uint8_t uid[6])
{
	uint16_t init = (uint16_t)(((uint16_t)uid[4] << 8) | uid[5]) & 0x3FFFu;

	memset(pkt, 0, 8);
	pkt[0] = 0x03u;
	pkt[1] = 0x01u;
	pkt[2] = 60u;
	pkt[3] = 65u;
	pkt[4] = 100u;
	pkt[5] = 10u;
	pack_v3_crc14(pkt, init);
}

int main(void)
{
	const double fs = 160e6;
	const int64_t slot_l500 = (int64_t)llround(0.002 * fs);

	/* 1 + 2: ELRS 3.x L500 link (sync_nonce = 0, tlm_idx = 4 -> 1:16):
	 * Lock via 3 hops, verify tlm_req fires ONLY on cur_nonce % 16 == 0 (not 100%),
	 * suppresses duplicate DL when strong DL is active, re-enables on weak/missing DL,
	 * does NOT trigger due_weak_hops during --mode tlm 333 ms trickle gap, and caps
	 * TX power-off weak hops <= 24 with reset on decode. */
	{
		struct elrs_proto *p = elrs_proto_new(fs, noop_emit, NULL);
		const uint8_t uid[6] = { 0x10, 0x20, 0x33, 0x44, 0x95, 0x62 };
		uint32_t seed = ((uint32_t)(uid[2] & 0x7Fu) << 24) | ((uint32_t)uid[3] << 16) |
				((uint32_t)uid[4] << 8) | (uint32_t)(uid[5] ^ 3u);
		uint8_t seq[ELRS_FHSS_LEN];

		elrs_fhss_generate_ver(seed, 3, seq);

		int tlm_hits = 0;
		int64_t t0 = (int64_t)llround(0.010 * fs);

		for (int i = 0; i < 32; i++) {
			struct elrs_lora_pkt lp = { 0 };
			struct elrs_rx_meta m = { 0 };
			struct elrs_tlm_req treq = { 0 };
			int ch = seq[(i / 4) % ELRS_FHSS_LEN];

			if (i == 0)
				make_v3_sync(lp.bytes, uid, 0, 0, 4, 4); /* L500 v3 enum = 4, tlm_denom = 16 */
			else
				make_v3_rc(lp.bytes, uid);
			lp.len = 8;
			lp.rate_id = ELRS_RATE_L500;
			lp.sf = 5;
			lp.cr = 6;
			lp.snr_db = 18.0f;
			m.sample = t0 + (int64_t)i * slot_l500;
			m.end_sample = m.sample + (int64_t)llround(0.0014 * fs);
			m.channel = ch;
			m.rate_id = ELRS_RATE_L500;
			m.snr_db = 18.0f;
			elrs_proto_feed_lora(p, &lp, &m, &treq);
			if (treq.valid) {
				assert((i % 16) == 0);
				tlm_hits++;
			}
		}
		assert(tlm_hits == 2); /* slots 0 and 16 ONLY (not 32/32!) */

		/* Feed strong DL (+18 dB) on slot 16 -> slot 32 must suppress duplicate tlm_req! */
		{
			struct elrs_lora_pkt dl = { 0 };
			struct elrs_rx_meta dm = { 0 };
			struct elrs_tlm_req treq = { 0 };

			make_v3_dl(dl.bytes, uid);
			dl.len = 8;
			dl.rate_id = ELRS_RATE_L500;
			dl.sf = 5;
			dl.cr = 6;
			dl.snr_db = 18.0f;
			dm.sample = t0 + 16 * slot_l500 + (int64_t)llround(0.0016 * fs);
			dm.end_sample = dm.sample + (int64_t)llround(0.0010 * fs);
			dm.channel = seq[4];
			dm.rate_id = ELRS_RATE_L500;
			dm.snr_db = 18.0f;
			elrs_proto_feed_lora(p, &dl, &dm, &treq);

			struct elrs_lora_pkt ul = { 0 };
			struct elrs_rx_meta um = { 0 };

			make_v3_rc(ul.bytes, uid);
			ul.len = 8;
			ul.rate_id = ELRS_RATE_L500;
			ul.sf = 5;
			ul.cr = 6;
			ul.snr_db = 18.0f;
			um.sample = t0 + 32 * slot_l500;
			um.end_sample = um.sample + (int64_t)llround(0.0014 * fs);
			um.channel = seq[8];
			um.rate_id = ELRS_RATE_L500;
			um.snr_db = 18.0f;
			elrs_proto_feed_lora(p, &ul, &um, &treq);
			assert(treq.valid == 0); /* duplicate DL suppressed on strong link! */

			/* Feed weak DL (+4 dB < 8 dB) -> slot 48 MUST re-enable tlm_req! */
			dm.sample = t0 + 32 * slot_l500 + (int64_t)llround(0.0016 * fs);
			dm.end_sample = dm.sample + (int64_t)llround(0.0010 * fs);
			dm.channel = seq[8];
			dm.snr_db = 4.0f;
			dl.snr_db = 4.0f;
			elrs_proto_feed_lora(p, &dl, &dm, &treq);

			um.sample = t0 + 48 * slot_l500;
			um.end_sample = um.sample + (int64_t)llround(0.0014 * fs);
			um.channel = seq[12];
			elrs_proto_feed_lora(p, &ul, &um, &treq);
			assert(treq.valid == 1); /* weak DL preserved! */
		}

		/* Check --mode tlm silence gate: 0.45 s after last_sample -> 0 weak hops! */
		int64_t last_s = t0 + 48 * slot_l500;
		struct elrs_tlm_req wreqs[4];

		for (int ms = 20; ms <= 450; ms += 10) {
			int nw = elrs_proto_due_weak_hops(p, last_s + (int64_t)llround((double)ms * 1e-3 * fs),
							  1, wreqs, 4);
			assert(nw == 0);
		}
		/* Simulate TX power-off over 3.0 s: total weak hops must be capped <= 24 (not 375!). */
		int total_weak = 0;

		for (int ms = 460; ms <= 3500; ms += 2) {
			int nw = elrs_proto_due_weak_hops(p, last_s + (int64_t)llround((double)ms * 1e-3 * fs),
							  1, wreqs, 4);
			total_weak += nw;
		}
		assert(total_weak >= 8 && total_weak <= 24);

		/* After decoding a fresh weak packet, misses reset and weak hops resume immediately. */
		{
			struct elrs_lora_pkt ul = { 0 };
			struct elrs_rx_meta um = { 0 };
			struct elrs_tlm_req treq = { 0 };
			int64_t rec_s = last_s + (int64_t)llround(4.0 * fs);

			make_v3_rc(ul.bytes, uid);
			ul.len = 8;
			ul.rate_id = ELRS_RATE_L500;
			ul.sf = 5;
			ul.cr = 6;
			ul.snr_db = 2.0f;
			um.sample = rec_s;
			um.end_sample = rec_s + (int64_t)llround(0.0014 * fs);
			um.channel = seq[0];
			um.rate_id = ELRS_RATE_L500;
			um.snr_db = 2.0f;
			elrs_proto_feed_lora(p, &ul, &um, &treq);

			int resumed = 0;

			for (int ms = 2; ms <= 80; ms += 2)
				resumed += elrs_proto_due_weak_hops(p, rec_s + (int64_t)llround((double)ms * 1e-3 * fs),
								    0, wreqs, 4);
			assert(resumed >= 1);
		}
		elrs_proto_free(p);
	}

	/* 2b: ELRS 3.x sync_nonce = 1, tlm_denom = 16 -> slot 15 (cur_nonce=16) MUST fire tlm_req,
	 * and stale last_nonce_sample (> 2.1 s) MUST NOT fire! */
	{
		struct elrs_proto *p = elrs_proto_new(fs, noop_emit, NULL);
		const uint8_t uid[6] = { 0x10, 0x20, 0x33, 0x44, 0xA1, 0x73 };
		uint32_t seed = ((uint32_t)(uid[2] & 0x7Fu) << 24) | ((uint32_t)uid[3] << 16) |
				((uint32_t)uid[4] << 8) | (uint32_t)(uid[5] ^ 3u);
		uint8_t seq[ELRS_FHSS_LEN];

		elrs_fhss_generate_ver(seed, 3, seq);
		int64_t t0 = (int64_t)llround(0.010 * fs);
		int hit_slot15 = 0;

		for (int i = 0; i < 20; i++) {
			struct elrs_lora_pkt lp = { 0 };
			struct elrs_rx_meta m = { 0 };
			struct elrs_tlm_req treq = { 0 };

			if (i == 0)
				make_v3_sync(lp.bytes, uid, 0, 1, 4, 4); /* sync_nonce = 1! */
			else
				make_v3_rc(lp.bytes, uid);
			lp.len = 8;
			lp.rate_id = ELRS_RATE_L500;
			lp.sf = 5;
			lp.cr = 6;
			lp.snr_db = 16.0f;
			m.sample = t0 + (int64_t)i * slot_l500;
			m.end_sample = m.sample + (int64_t)llround(0.0014 * fs);
			m.channel = seq[(i / 4) % ELRS_FHSS_LEN];
			m.rate_id = ELRS_RATE_L500;
			m.snr_db = 16.0f;
			elrs_proto_feed_lora(p, &lp, &m, &treq);
			if (i == 15 && treq.valid)
				hit_slot15 = 1;
			else
				assert(treq.valid == 0);
		}
		assert(hit_slot15 == 1);

		/* > 2.1 s later without SYNC -> stale nonce, tlm_req must be 0 */
		struct elrs_lora_pkt lp = { 0 };
		struct elrs_rx_meta m = { 0 };
		struct elrs_tlm_req treq = { 0 };

		make_v3_rc(lp.bytes, uid);
		lp.len = 8;
		lp.rate_id = ELRS_RATE_L500;
		lp.sf = 5;
		lp.cr = 6;
		lp.snr_db = 16.0f;
		m.sample = t0 + 1087 * slot_l500; /* 2.174 s later, (1 + 1087) % 16 == 0 */
		m.end_sample = m.sample + (int64_t)llround(0.0014 * fs);
		m.channel = seq[(1087 / 4) % ELRS_FHSS_LEN];
		m.rate_id = ELRS_RATE_L500;
		m.snr_db = 16.0f;
		elrs_proto_feed_lora(p, &lp, &m, &treq);
		assert(treq.valid == 0);
		elrs_proto_free(p);
	}

	/* 3: LINK_DISCOVERING weak-hop probe cap (<= 16) and >= 100 ms spacing. */
	{
		struct elrs_proto *p = elrs_proto_new(fs, noop_emit, NULL);
		const uint8_t uid[6] = { 0x10, 0x20, 0x33, 0x44, 0xB2, 0x55 };
		struct elrs_lora_pkt lp = { 0 };
		struct elrs_rx_meta m = { 0 };
		struct elrs_tlm_req treq = { 0 };
		int64_t t0 = (int64_t)llround(0.010 * fs);

		make_v3_sync(lp.bytes, uid, 0, 0, 4, 4);
		lp.len = 8;
		lp.rate_id = ELRS_RATE_L500;
		lp.sf = 5;
		lp.cr = 6;
		lp.snr_db = -5.0f;
		m.sample = t0;
		m.end_sample = t0 + (int64_t)llround(0.0014 * fs);
		m.channel = ELRS_SYNC_CH_V3;
		m.rate_id = ELRS_RATE_L500;
		m.snr_db = -5.0f;
		elrs_proto_feed_lora(p, &lp, &m, &treq);

		int n_probes = 0;
		int64_t prev_probe_s = -1;

		for (int ms = 2; ms <= 6000; ms += 2) {
			struct elrs_disc_probe_req dreq = { 0 };
			int64_t now_s = t0 + (int64_t)llround((double)ms * 1e-3 * fs);

			if (elrs_proto_next_disc_probe(p, now_s, 0, 1, &dreq)) {
				if (prev_probe_s >= 0) {
					double gap_s = (double)(now_s - prev_probe_s) / fs;

					assert(gap_s >= 0.098);
				}
				prev_probe_s = now_s;
				n_probes++;
			}
		}
		assert(n_probes == 16);
		elrs_proto_free(p);
	}

	/* 4: Locked FLRC rate_id change via SYNC cleanly re-anchors base_sample / fhss_phase. */
	{
		struct elrs_proto *p = elrs_proto_new(fs, noop_emit, NULL);
		const uint8_t uid[6] = { 0xAA, 0xBB, 0x41, 0x22, 0x73, 0x19 };
		uint32_t seed = ((uint32_t)(uid[2] & 0x7Fu) << 24) | ((uint32_t)uid[3] << 16) |
				((uint32_t)uid[4] << 8) | (uint32_t)(uid[5] ^ 3u);
		uint8_t seq[ELRS_FHSS_LEN];

		elrs_fhss_generate_ver(seed, 3, seq);
		int64_t t0 = (int64_t)llround(0.010 * fs);
		int64_t slot_f1000 = (int64_t)llround(0.001 * fs);

		/* Lock at F1000 (1 ms interval, 2 pkts/hop = 2 ms/hop) */
		for (int i = 0; i < 12; i++) {
			struct elrs_flrc_pkt fp = { 0 };
			struct elrs_rx_meta m = { 0 };
			struct elrs_tlm_req treq = { 0 };

			make_v3_rc(fp.bytes, uid);
			fp.sync_word = seed;
			fp.crc_ok = 1;
			fp.decoded = 1;
			fp.snr_db = 20.0f;
			m.sample = t0 + (int64_t)i * slot_f1000;
			m.end_sample = m.sample + (int64_t)llround(0.0004 * fs);
			m.channel = seq[(5 + i / 2) % ELRS_FHSS_LEN];
			m.rate_id = ELRS_RATE_F1000;
			m.snr_db = 20.0f;
			elrs_proto_feed_flrc(p, &fp, &m, &treq);
		}
		int any_locked = 0;

		assert(elrs_proto_match_locked(p, seq[5 + 6], t0 + 12 * slot_f1000,
					       NULL, NULL, NULL, &any_locked) == 1);
		assert(any_locked == 1);

		/* Feed FLRC SYNC switching rate to F500 (v3 rate_idx=1, 2 ms interval, 4 ms/hop) at fhss_idx=80 */
		int64_t t_sw = t0 + (int64_t)llround(0.050 * fs);
		{
			struct elrs_flrc_pkt fp = { 0 };
			struct elrs_rx_meta m = { 0 };
			struct elrs_tlm_req treq = { 0 };

			make_v3_sync(fp.bytes, uid, 80, 0, 4, 1); /* F500 v3 enum = 1 */
			fp.sync_word = seed;
			fp.crc_ok = 1;
			fp.decoded = 1;
			fp.snr_db = 20.0f;
			m.sample = t_sw;
			m.end_sample = t_sw + (int64_t)llround(0.0004 * fs);
			m.channel = seq[80];
			m.rate_id = ELRS_RATE_F1000;
			m.snr_db = 20.0f;
			elrs_proto_feed_flrc(p, &fp, &m, &treq);
		}
		/* 3 hops later at F500 (3 * 4 ms = 12 ms) must match seq[83]! */
		assert(elrs_proto_match_locked(p, seq[83], t_sw + (int64_t)llround(0.012 * fs),
					       NULL, NULL, NULL, NULL) == 1);
		elrs_proto_free(p);
	}

	/* 5: ELRS 4.x DL packet (+0.85 slot after UL) must NOT shift last_nonce_sample!
	 * Verify elrs_proto_should_decode_ex() still selects exact UL TLM slot 16 (and sheds slot 17)
	 * after a 4.x DL arrives at +0.85 * slot_s (before dl_grid_locked). */
	{
		struct elrs_proto *p = elrs_proto_new(fs, noop_emit, NULL);
		const uint8_t uid[6] = { 0x01, 0x02, 0x2A, 0x77, 0x5E, 0x81 };
		uint32_t seed = ((uint32_t)(uid[2] & 0x7Fu) << 24) | ((uint32_t)uid[3] << 16) |
				((uint32_t)uid[4] << 8) | (uint32_t)(uid[5] ^ 4u);
		uint16_t base_init = (uint16_t)((((uint16_t)uid[4] << 8) | uid[5]) ^ (4u << 8)) & 0x3FFFu;
		uint8_t seq[ELRS_FHSS_LEN];

		elrs_fhss_generate_ver(seed, 4, seq);
		int64_t t0 = (int64_t)llround(0.010 * fs);

		/* Lock 4.x L500 link (v4 rfRateEnum=10 for L500? Check elrs_rates[ELRS_RATE_L500].enum_v4) */
		for (int i = 0; i <= 16; i++) {
			struct elrs_lora_pkt lp = { 0 };
			struct elrs_rx_meta m = { 0 };
			struct elrs_tlm_req treq = { 0 };
			uint8_t nval = (uint8_t)i;
			int ch = seq[(i / 4) % ELRS_FHSS_LEN];

			if (i == 0) {
				lp.bytes[0] = 0x02u;
				lp.bytes[1] = 0u;
				lp.bytes[2] = nval;
				lp.bytes[3] = (uint8_t)elrs_rates[ELRS_RATE_L500].enum_v4;
				lp.bytes[4] = (uint8_t)(4u << 4); /* tlm_idx=4 -> 1:16, non-gemini */
				lp.bytes[5] = uid[4];
				lp.bytes[6] = uid[5];
				pack_v3_crc14(lp.bytes, base_init);
			} else {
				lp.bytes[0] = 0x00u;
				lp.bytes[1] = 0x33u;
				lp.bytes[6] = 0x80u;
				pack_v3_crc14(lp.bytes, (uint16_t)(base_init ^ nval));
			}
			lp.len = 8;
			lp.rate_id = ELRS_RATE_L500;
			lp.sf = 5;
			lp.cr = 6;
			lp.snr_db = 18.0f;
			m.sample = t0 + (int64_t)i * slot_l500;
			m.end_sample = m.sample + (int64_t)llround(0.0014 * fs);
			m.channel = ch;
			m.rate_id = ELRS_RATE_L500;
			m.snr_db = 18.0f;
			elrs_proto_feed_lora(p, &lp, &m, &treq);
		}
		/* Feed a single 4.x DL packet at +0.85 * slot_l500 after slot 16 (same nonce=16, same ch). */
		{
			struct elrs_lora_pkt dl = { 0 };
			struct elrs_rx_meta dm = { 0 };
			struct elrs_tlm_req treq = { 0 };

			dl.bytes[0] = 0x00u; /* LINKSTATS (ptype 0, same nonce as UL) */
			dl.bytes[1] = 0x00u;
			dl.bytes[2] = 60u;
			dl.bytes[3] = 65u;
			dl.bytes[4] = 100u;
			dl.bytes[5] = 10u;
			pack_v3_crc14(dl.bytes, (uint16_t)(base_init ^ 16u));
			dl.len = 8;
			dl.rate_id = ELRS_RATE_L500;
			dl.sf = 5;
			dl.cr = 6;
			dl.snr_db = 18.0f;
			dm.sample = t0 + 16 * slot_l500 + (int64_t)llround(0.0017 * fs); /* +0.85 slot! */
			dm.end_sample = dm.sample + (int64_t)llround(0.0010 * fs);
			dm.channel = seq[4];
			dm.rate_id = ELRS_RATE_L500;
			dm.snr_db = 18.0f;
			elrs_proto_feed_lora(p, &dl, &dm, &treq);
		}
		/* Advance past dl_probe_until (0.35 s = 175 slots) while staying < 0.333 s from last_rc_emit:
		 * Check at slot 208 (416 ms -> refresh last_rc_emit first at slot 192 so trickle doesn't fire,
		 * wait: easier — feed UL at slot 192, DL at +0.85 slot, wait 0.35s? Actually dl_probe_until
		 * is only set on the FIRST DL! So after t0 + 16*2ms + 350ms = t0 + 382ms: feed 1 UL at slot 192
		 * (sets last_rc_emit_sample = t0 + 384 ms and last_nonce_sample = t0 + 384 ms), then 1 DL at
		 * +0.85 slot (385.7 ms; has_dl already 1 so dl_probe_until unchanged!), then query slots 208
		 * (cur_nonce=208, 208%16==0 -> MUST decode=1) and 209 (209%16==1 -> MUST shed=0)! */
		{
			struct elrs_lora_pkt ul = { 0 };
			struct elrs_rx_meta um = { 0 };
			struct elrs_tlm_req treq = { 0 };
			uint8_t n192 = 192u;

			ul.bytes[0] = 0x00u;
			ul.bytes[1] = 0x33u;
			ul.bytes[6] = 0x80u;
			pack_v3_crc14(ul.bytes, (uint16_t)(base_init ^ n192));
			ul.len = 8;
			ul.rate_id = ELRS_RATE_L500;
			ul.sf = 5;
			ul.cr = 6;
			ul.snr_db = 18.0f;
			um.sample = t0 + 192 * slot_l500;
			um.end_sample = um.sample + (int64_t)llround(0.0014 * fs);
			um.channel = seq[192 / 4];
			um.rate_id = ELRS_RATE_L500;
			um.snr_db = 18.0f;
			elrs_proto_feed_lora(p, &ul, &um, &treq);

			struct elrs_lora_pkt dl = { 0 };
			struct elrs_rx_meta dm = { 0 };

			dl.bytes[0] = 0x00u;
			dl.bytes[2] = 60u;
			dl.bytes[3] = 65u;
			dl.bytes[4] = 100u;
			dl.bytes[5] = 10u;
			pack_v3_crc14(dl.bytes, (uint16_t)(base_init ^ n192));
			dl.len = 8;
			dl.rate_id = ELRS_RATE_L500;
			dl.sf = 5;
			dl.cr = 6;
			dl.snr_db = 18.0f;
			dm.sample = um.sample + (int64_t)llround(0.0017 * fs); /* +0.85 slot! */
			dm.end_sample = dm.sample + (int64_t)llround(0.0010 * fs);
			dm.channel = um.channel;
			dm.rate_id = ELRS_RATE_L500;
			dm.snr_db = 18.0f;
			elrs_proto_feed_lora(p, &dl, &dm, &treq);

			int locked = elrs_proto_match_locked(p, seq[208 / 4], t0 + 208 * slot_l500,
							     NULL, NULL, NULL, NULL);
			int s208 = elrs_proto_should_decode_ex(p, seq[208 / 4], t0 + 208 * slot_l500, 1, 0);
			int s209 = elrs_proto_should_decode_ex(p, seq[209 / 4], t0 + 209 * slot_l500, 1, 0);

			assert(locked == 1);
			assert(s208 == 1);
			assert(s209 == 0);
		}
		elrs_proto_free(p);
	}

	puts("PROTO_AUDIT_FIXES_OK");
	return 0;
}
'''
        elrs_src = ELRS / 'src'
        out = self._compile_and_run_c('proto_audit', c_code, [elrs_src / 'proto.c'])
        self.assertIn('PROTO_AUDIT_FIXES_OK', out)

    def test_dual_rx_dead_rx1_floor_and_noisy_rx1_baseband_mrc(self):
        """Covers Fix 6 (AGENTS.md §4 MRC gates):
        - detect.c dead-RX1 floor matches E[0.5*(p0+p1)] without -4.1 dB bias or noise false-probe bias.
        - ddc.c SNR-weighted baseband MRC delivers +2.5..+3.1 dB at 0/90/135/180 deg,
          0 dB regression on dead RX1 AND 3x-noisy RX1 (9x noise power), and finite output on pure AWGN.
        """
        c_code = r'''
#include <assert.h>
#include <complex.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "elrs.h"

static uint64_t g_rng = 0x9e3779b97f4a7c15ull;

static double urand(void)
{
	uint64_t x = g_rng;

	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	g_rng = x;
	return (double)(x >> 11) * (1.0 / 9007199254740992.0);
}

static double nrand(void)
{
	double u1 = urand();
	double u2 = urand();

	if (u1 < 1e-12)
		u1 = 1e-12;
	return sqrt(-2.0 * log(u1)) * cos(6.28318530717958647692 * u2);
}

static inline uint32_t pack_iq14(int32_t iv, int32_t qv)
{
	if (iv > 8191) iv = 8191;
	if (iv < -8192) iv = -8192;
	if (qv > 8191) qv = 8191;
	if (qv < -8192) qv = -8192;
	return (((uint32_t)iv & 0x3FFFu) << 16) | ((uint32_t)qv & 0x3FFFu);
}

static void noop_burst(void *ctx, const struct elrs_burst *b)
{
	(void)ctx;
	(void)b;
}

static double measure_ddc_tone_snr_db(uint64_t seed, double amp0, double amp1,
				      double n0_std, double n1_std,
				      double phase_deg, int rx_mode)
{
	g_rng = seed;
	const uint32_t n_slices = 1024;
	const int slice_samples = ELRS_SLICE_SAMPLES / 2; /* 1024 dual-RX samples/slice/path */
	const int64_t total_s = (int64_t)n_slices * slice_samples;
	uint8_t *ring = calloc(n_slices, ELRS_SLICE_BYTES);
	uint32_t *ctrl = calloc(n_slices, sizeof(uint32_t));
	uint64_t completed = n_slices;

	assert(ring && ctrl);
	/* Place a 120 kHz complex tone on ch 40 (+2.5 MHz from LO 2437.9 MHz) in [30%..70%] of ring
	 * so quiet lead-in and tail blocks exist just like real detector bursts. */
	const double fs = 160e6;
	const double ch_off = elrs_channel_hz(40) - 2437.9e6; /* +2.5 MHz */
	const double tone_off = 120e3;
	const double w_rf = 6.28318530717958647692 * (ch_off + tone_off) / fs;
	const double ph_rad = phase_deg * 3.14159265358979323846 / 180.0;
	const int64_t b0 = (total_s * 4) / 10;
	const int64_t b1 = (total_s * 6) / 10;

	for (uint32_t s = 0; s < n_slices; s++) {
		ctrl[s] = (uint32_t)ELRS_SLICE_BYTES << 16;
		uint32_t *w = (uint32_t *)(void *)(ring + (size_t)s * ELRS_SLICE_BYTES);

		for (int k = 0; k < slice_samples; k += 2) {
			uint32_t *beat = w + 2 * k;

			for (int j = 0; j < 2; j++) {
				int64_t idx = (int64_t)s * slice_samples + k + j;
				double s0i = 0.0, s0q = 0.0, s1i = 0.0, s1q = 0.0;

				if (idx >= b0 && idx < b1) {
					double a = w_rf * (double)idx;

					s0i = amp0 * cos(a);
					s0q = amp0 * sin(a);
					s1i = amp1 * cos(a + ph_rad);
					s1q = amp1 * sin(a + ph_rad);
				}
				double v0i = s0i + n0_std * 0.70710678 * nrand();
				double v0q = s0q + n0_std * 0.70710678 * nrand();
				double v1i = s1i + n1_std * 0.70710678 * nrand();
				double v1q = s1q + n1_std * 0.70710678 * nrand();

				beat[j] = pack_iq14((int32_t)llround(v0i), (int32_t)llround(v0q));
				beat[2 + j] = pack_iq14((int32_t)llround(v1i), (int32_t)llround(v1q));
			}
		}
	}

	struct elrs_ring_view view = {
		.completed = &completed, .ctrl = ctrl, .slices = ring,
		.n_slices = n_slices, .slots = 64, .final = 1, .dual_rx = 1,
	};
	struct elrs_ddc *ddc = elrs_ddc_new(&view, fs, 2437.9e6);
	cf *out = malloc(32768 * sizeof(cf));
	int64_t out_start = 0;

	assert(ddc && out);
	int n = elrs_ddc_extract_dual(ddc, 40, total_s / 5, (total_s * 4) / 5, rx_mode,
				      0.0f, 0.0f, 0.0f, 0.0f, ELRS_FLRC_FS_HZ, out, 32768, &out_start);
	assert(n > 1000);

	/* Correlate against tone_off during active interior, measure noise in quiet tail. */
	int s_act0 = (int)llround((double)(b0 - out_start) * (ELRS_FLRC_FS_HZ / fs)) + 128;
	int s_act1 = (int)llround((double)(b1 - out_start) * (ELRS_FLRC_FS_HZ / fs)) - 128;
	int s_q0 = (int)llround((double)(b1 - out_start) * (ELRS_FLRC_FS_HZ / fs)) + 256;
	int s_q1 = n - 64;

	assert(s_act1 > s_act0 + 256 && s_q1 > s_q0 + 256);
	double cr = 0.0, ci = 0.0;
	double wt = 6.28318530717958647692 * tone_off / ELRS_FLRC_FS_HZ;

	for (int k = s_act0; k < s_act1; k++) {
		double a = wt * (double)k;
		double xr = crealf(out[k]), xi = cimagf(out[k]);
		double c = cos(a), s = sin(a);

		cr += xr * c + xi * s;
		ci += xi * c - xr * s;
	}
	int na = s_act1 - s_act0;
	double sig_pwr = (cr * cr + ci * ci) / ((double)na * (double)na);
	double noi_pwr = 0.0;

	for (int k = s_q0; k < s_q1; k++) {
		double xr = crealf(out[k]), xi = cimagf(out[k]);

		assert(isfinite(xr) && isfinite(xi));
		noi_pwr += xr * xr + xi * xi;
	}
	noi_pwr /= (double)(s_q1 - s_q0);
	free(out);
	elrs_ddc_free(ddc);
	free(ctrl);
	free(ring);
	return 10.0 * log10((sig_pwr + 1e-18) / (noi_pwr + 1e-18));
}

int main(void)
{
	/* Part A: detect.c dead-RX1 floor accuracy (no -4.1 dB bias). */
	{
		const uint32_t n_slices = 4096;
		const int slice_samples = ELRS_SLICE_SAMPLES / 2;
		uint8_t *ring = calloc(n_slices, ELRS_SLICE_BYTES);
		const double sigma0 = 200.0; /* per-sample complex noise std -> E[|x|^2] = 40000 */

		assert(ring);
		for (uint32_t s = 0; s < n_slices; s++) {
			uint32_t *w = (uint32_t *)(void *)(ring + (size_t)s * ELRS_SLICE_BYTES);

			for (int k = 0; k < slice_samples; k += 2) {
				uint32_t *beat = w + 2 * k;

				for (int j = 0; j < 2; j++) {
					double vi = sigma0 * 0.70710678 * nrand();
					double vq = sigma0 * 0.70710678 * nrand();

					beat[j] = pack_iq14((int32_t)llround(vi), (int32_t)llround(vq));
					beat[2 + j] = 0u; /* dead RX1 */
				}
			}
		}
		struct elrs_detect_cfg dcfg = {
			.fs = 160e6, .lo_hz = 2437.9e6, .open_db = 5.5f, .strong_db = 10.0f,
			.filter_mhz = 160, .dual_rx = 1,
		};
		struct elrs_detect *det = elrs_detect_new(&dcfg, noop_burst, NULL);

		assert(det);
		for (uint32_t s = 0; s < n_slices; s++)
			elrs_detect_slice(det, s, (const uint32_t *)(const void *)(ring + (size_t)s * ELRS_SLICE_BYTES));

		/* Expected 3-bin mean-path power for dead RX1 (rho=0):
		 * 3 / 512 of total wideband noise power * 0.5 (mean of RX0 + dead RX1) */
		double exp_floor = 0.5 * (sigma0 * sigma0) * (3.0 / 512.0);
		double sum_f = 0.0;
		int cnt_f = 0;

		for (int ch = 10; ch < 70; ch++) {
			float f = elrs_detect_floor(det, ch);

			if (f > 0.0f) {
				sum_f += (double)f;
				cnt_f++;
			}
		}
		assert(cnt_f >= 50);
		double mean_f = sum_f / (double)cnt_f;
		double err_db = 10.0 * log10(mean_f / exp_floor);

		printf("DEAD_RX1_FLOOR mean=%.3f exp=%.3f err_db=%+.2f\n", mean_f, exp_floor, err_db);
		assert(fabs(err_db) < 1.0);
		elrs_detect_free(det);
		free(ring);
	}

	/* Part B: ddc.c baseband MRC gates (0/90/135/180 deg, dead RX1, 3x-noisy RX1). */
	{
		static const double phases[4] = { 0.0, 90.0, 135.0, 180.0 };

		for (int i = 0; i < 4; i++) {
			uint64_t sd = 0x100000001b3ull * (uint64_t)(i + 7);
			double snr_ref = measure_ddc_tone_snr_db(sd, 180.0, 180.0, 900.0, 900.0,
								 phases[i], ELRS_DDC_PATH0);
			double snr_mrc = measure_ddc_tone_snr_db(sd, 180.0, 180.0, 900.0, 900.0,
								 phases[i], ELRS_DDC_MRC);
			double gain = snr_mrc - snr_ref;

			printf("MRC_PHASE deg=%.0f ref=%.2f mrc=%.2f gain=%+.2f\n",
			       phases[i], snr_ref, snr_mrc, gain);
			assert(gain > 2.3 && gain < 3.6);
		}
		/* Dead RX1 with 3x louder noise (9x noise power!) -> must NOT select noisy RX1! */
		double snr_dead_ref = measure_ddc_tone_snr_db(0x5555555512345678ull, 320.0, 0.0,
							      600.0, 1800.0, 0.0, ELRS_DDC_PATH0);
		double snr_dead_mrc = measure_ddc_tone_snr_db(0x5555555512345678ull, 320.0, 0.0,
							      600.0, 1800.0, 0.0, ELRS_DDC_MRC);

		printf("DEAD_NOISY_RX1 ref=%.2f mrc=%.2f diff=%+.2f\n",
		       snr_dead_ref, snr_dead_mrc, snr_dead_mrc - snr_dead_ref);
		assert(fabs(snr_dead_mrc - snr_dead_ref) < 0.25);

		/* 3x-noisy RX1 WITH equal signal at 180 deg -> must match or beat RX0 (no -4.9 dB loss!) */
		double snr_n3_ref = measure_ddc_tone_snr_db(0x7777777787654321ull, 320.0, 320.0,
							    600.0, 1800.0, 180.0, ELRS_DDC_PATH0);
		double snr_n3_mrc = measure_ddc_tone_snr_db(0x7777777787654321ull, 320.0, 320.0,
							    600.0, 1800.0, 180.0, ELRS_DDC_MRC);

		printf("NOISY3X_SIG_RX1 ref=%.2f mrc=%.2f diff=%+.2f\n",
		       snr_n3_ref, snr_n3_mrc, snr_n3_mrc - snr_n3_ref);
		assert(snr_n3_mrc >= snr_n3_ref);

		/* Dead zero-noise RX0 with tiny 1-LSB crosstalk vs live noisy RX1 -> MUST select RX1! */
		double snr_xt_ref = measure_ddc_tone_snr_db(0x8888888811223344ull, 1.0, 320.0,
							    0.0, 600.0, 0.0, ELRS_DDC_PATH1);
		double snr_xt_mrc = measure_ddc_tone_snr_db(0x8888888811223344ull, 1.0, 320.0,
							    0.0, 600.0, 0.0, ELRS_DDC_MRC);

		printf("DEAD_ZERO_NOISE_CROSSTALK_RX0 ref=%.2f mrc=%.2f diff=%+.2f\n",
		       snr_xt_ref, snr_xt_mrc, snr_xt_mrc - snr_xt_ref);
		assert(fabs(snr_xt_mrc - snr_xt_ref) < 0.5);

		/* Pure AWGN: finite, no crash/NaN */
		double snr_awgn = measure_ddc_tone_snr_db(0x99999999abcdef01ull, 0.0, 0.0,
							  600.0, 1800.0, 0.0, ELRS_DDC_MRC);

		assert(isfinite(snr_awgn));
	}

	puts("DUAL_RX_FLOOR_AND_MRC_OK");
	return 0;
}
'''
        elrs_src = ELRS / 'src'
        out = self._compile_and_run_c('dual_rx_floor_mrc', c_code, [
            elrs_src / 'detect.c',
            elrs_src / 'ddc.c',
        ])
        self.assertIn('DUAL_RX_FLOOR_AND_MRC_OK', out)

    def test_live_mode_queue_priority_sync_scan_both_clutter_and_pump_cpu(self):
        """Covers Fixes 3, 4, 7, 9 under ASan+UBSan in live mode (view.final = 0):
        - --mode both actively sheds short Wi-Fi/BLE clutter with 0 drops and bounded lo_queued <= 32.
        - --mode meshtastic skips ELRS sync_scans completely (sync_scans == 0).
        - FFT burst covering sync ch 40 skips redundant sync_scan on ch 40.
        - hi_queued / lo_queued stats invariant and pump_cpu affinity exclusion safe.
        """
        c_code = r'''
#include <assert.h>
#include <math.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "elrs.h"
#include "meshtastic.h"

static void noop_ev(void *ctx, const char *json, size_t len)
{
	(void)ctx;
	(void)json;
	(void)len;
}

static inline uint32_t pack_iq14(int16_t i_val, int16_t q_val)
{
	return (((uint32_t)i_val & 0x3FFFu) << 16) | ((uint32_t)q_val & 0x3FFFu);
}

static void fill_clutter_ring(uint8_t *ring, uint32_t *ctrl, uint32_t n_slices, int include_sync40)
{
	for (uint32_t s = 0; s < n_slices; s++) {
		ctrl[s] = (uint32_t)ELRS_SLICE_BYTES << 16;
		uint32_t *w = (uint32_t *)(void *)(ring + (size_t)s * ELRS_SLICE_BYTES);
		int active = include_sync40 ? (s >= 256u && ((s % 80u) < 24u)) : ((s % 40u) < 20u);
		int ch = include_sync40 ? 40 : (int)((s / 40u) % 19u + 5u);
		double off_hz = elrs_channel_hz(ch) - 2437.9e6;
		double freq = 6.28318530717958647692 * off_hz / 160.0e6;

		for (int k = 0; k < ELRS_SLICE_SAMPLES; k++) {
			int16_t iv = 0, qv = 0;

			if (active) {
				double ph = freq * (double)((uint64_t)s * ELRS_SLICE_SAMPLES + (uint64_t)k);

				iv = (int16_t)(900.0 * cos(ph));
				qv = (int16_t)(900.0 * sin(ph));
			} else {
				uint32_t h = (s * 2654435761u) ^ ((uint32_t)k * 2246822519u);

				iv = (int16_t)((int)(h & 31u) - 16);
				qv = (int16_t)((int)((h >> 8) & 31u) - 16);
			}
			w[k] = pack_iq14(iv, qv);
		}
	}
}

int main(void)
{
	const uint32_t n_slices = 16384;
	uint8_t *ring = calloc(n_slices, ELRS_SLICE_BYTES);
	uint32_t *ctrl = calloc(n_slices, sizeof(uint32_t));

	assert(ring && ctrl);

	/* Part A: Live --mode both under heavy short clutter -> shedding active, 0 drops, lo_queued bounded. */
	fill_clutter_ring(ring, ctrl, n_slices, 0);
	{
		uint64_t completed = 0;
		struct elrs_ring_view view = {
			.slices = ring, .ctrl = ctrl, .n_slices = n_slices, .slots = 64,
			.completed = &completed, .final = 0,
		};
		struct elrs_pipe_cfg cfg = {
			.fs = 160e6, .lo_hz = 2437.9e6, .filter_mhz = 160,
			.workers = 1, .pump_cpu = 0, .mode = ELRS_MODE_TLM,
			.proto_mode = ELRS_PROTO_BOTH, .mesh_preset = MESH_PRESET_AUTO,
			.have_noise = 1, .noise_dbm = -95.0f, .open_db = 5.5f, .strong_db = 10.0f,
			.shed_s = 0.4, .drop_s = 1.0,
		};
		struct elrs_pipe *p = elrs_pipe_new(&cfg, &view, noop_ev, NULL);

		assert(p && elrs_pipe_start(p, 0, 1000000000ull) == 0);
		uint64_t produced = 0;
		int max_lo = 0;

		for (int step = 0; step < 50; step++) {
			struct elrs_pipe_stats st;

			produced += 800;
			__atomic_store_n(&completed, produced, __ATOMIC_RELEASE);
			usleep(3000);
			elrs_pipe_stats(p, &st);
			assert(st.queued == st.hi_queued + st.lo_queued);
			if (st.lo_queued > max_lo)
				max_lo = st.lo_queued;
		}
		usleep(80000);
		elrs_pipe_stop(p);
		struct elrs_pipe_stats st;

		elrs_pipe_stats(p, &st);
		printf("BOTH_CLUTTER bursts=%llu shed=%llu dropped=%llu max_lo=%d\n",
		       (unsigned long long)st.bursts, (unsigned long long)st.bursts_shed,
		       (unsigned long long)st.bursts_dropped, max_lo);
		assert(st.bursts > 40);
		assert(st.bursts_shed > 0);
		assert(st.bursts_dropped == 0);
		assert(max_lo <= 36); /* LO_QUEUE_LIVE_CAP (32) + sync_queue slack */
		elrs_pipe_free(p);
	}

	/* Part B: Live --mode meshtastic skips ELRS sync_scans completely (sync_scans == 0). */
	{
		uint64_t completed = 0;
		struct elrs_ring_view view = {
			.slices = ring, .ctrl = ctrl, .n_slices = n_slices, .slots = 64,
			.completed = &completed, .final = 0,
		};
		struct elrs_pipe_cfg cfg = {
			.fs = 160e6, .lo_hz = 2437.9e6, .filter_mhz = 160,
			.workers = 1, .pump_cpu = -1, .mode = ELRS_MODE_TLM,
			.proto_mode = ELRS_PROTO_MESHTASTIC, .mesh_preset = MESH_PRESET_AUTO,
			.have_noise = 1, .noise_dbm = -95.0f, .open_db = 5.5f, .strong_db = 10.0f,
			.shed_s = 0.4, .drop_s = 1.0,
		};
		struct elrs_pipe *p = elrs_pipe_new(&cfg, &view, noop_ev, NULL);

		assert(p && elrs_pipe_start(p, 0, 1000000000ull) == 0);
		for (int step = 0; step < 30; step++) {
			__atomic_store_n(&completed, (uint64_t)(step + 1) * 1000, __ATOMIC_RELEASE);
			usleep(2000);
		}
		usleep(40000);
		elrs_pipe_stop(p);
		struct elrs_pipe_stats st;

		elrs_pipe_stats(p, &st);
		assert(st.sync_scans == 0);
		elrs_pipe_free(p);
	}

	/* Part C: FFT bursts on sync ch 40 skip redundant sync_scan on ch 40. */
	fill_clutter_ring(ring, ctrl, n_slices, 1);
	{
		uint64_t completed = 0;
		struct elrs_ring_view view = {
			.slices = ring, .ctrl = ctrl, .n_slices = n_slices, .slots = 64,
			.completed = &completed, .final = 0,
		};
		struct elrs_pipe_cfg cfg = {
			.fs = 160e6, .lo_hz = 2437.9e6, .filter_mhz = 160,
			.workers = 1, .pump_cpu = -1, .mode = ELRS_MODE_TLM,
			.proto_mode = ELRS_PROTO_ELRS, .mesh_preset = MESH_PRESET_AUTO,
			.have_noise = 1, .noise_dbm = -95.0f, .open_db = 5.5f, .strong_db = 10.0f,
			.shed_s = 0.4, .drop_s = 1.0,
		};
		struct elrs_pipe *p = elrs_pipe_new(&cfg, &view, noop_ev, NULL);

		assert(p && elrs_pipe_start(p, 0, 1000000000ull) == 0);
		/* Advance ~120 ms: first sync_scan timer hits ch 40 at 48 ms (must be skipped because
		 * FFT bursts continuously cover ch 40), before second timer at 221 ms (ch 41). */
		for (int step = 0; step < 12; step++) {
			__atomic_store_n(&completed, (uint64_t)(step + 1) * 800, __ATOMIC_RELEASE);
			usleep(5000);
		}
		usleep(50000);
		elrs_pipe_stop(p);
		struct elrs_pipe_stats st;

		elrs_pipe_stats(p, &st);
		printf("SYNC40_COVERED bursts=%llu sync_scans=%llu\n",
		       (unsigned long long)st.bursts, (unsigned long long)st.sync_scans);
		assert(st.bursts > 10);
		assert(st.sync_scans == 0);
		elrs_pipe_free(p);
	}

	free(ctrl);
	free(ring);
	puts("LIVE_PIPE_HARDENING_OK");
	return 0;
}
'''
        elrs_src = ELRS / 'src'
        common_src = ROOT / 'services/common/src'
        minmea_dir = ROOT / 'services/common/third_party/minmea'
        out = self._compile_and_run_c('live_pipe_hardening', c_code, [
            elrs_src / 'elrs_pipe.c',
            elrs_src / 'detect.c',
            elrs_src / 'ddc.c',
            elrs_src / 'lora.c',
            elrs_src / 'flrc.c',
            elrs_src / 'proto.c',
            elrs_src / 'meshtastic.c',
            elrs_src / 'rc_classifier.c',
            common_src / 'viterbi.c',
            common_src / 'gps.c',
            common_src / 'aoa.c',
            minmea_dir / 'minmea.c',
        ], timeout=60)
        self.assertIn('LIVE_PIPE_HARDENING_OK', out)


if __name__ == '__main__':
    unittest.main()
