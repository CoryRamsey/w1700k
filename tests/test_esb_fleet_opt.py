#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive host verification suite for the 6-part Fleet ESB Optimization:

  #1 Batched ESB UDP (W17E v3) + legacy v1/v2 compat + malformed/bad-HMAC/replay rejection
  #2 Half-MHz Partition LOs (lo_khz, w1700k-mesh-slice, w1700k-esb args)
  #3 Fast Q15 80 Msps DDC path (single-RX & dual-RX MRC, full-scale saturation check,
     adjacent-channel rejection, extract2 equivalence, AArch64 NEON compile) + 3-node partition
  #4 Fleet-Wide Focus Sync (W17F, leader API + status.json watcher, no ping-pong,
     non-blocking follower HTTP even when local esbd is refused/stalled)
  #5 Tighter Cross-Node RF Timestamp Calibration (50 ms, 350 ms, zero/sub-ms, >5 s skew)
  #6 Follower Access to Leader Merged ESB Stream (leader TCP PCAP relay, slow-client eviction,
     state.json merged_tcp_endpoint, esb-video follower auto-promotion, fallback & SSRF guards)

Zero private data: uses synthetic 02:00:00:00:xx:yy MACs, synthetic node IDs, and 127.0.0.1 only.
"""
import hashlib
import hmac
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

try:
    import numpy as np
except ImportError:
    np = None

ROOT = Path(__file__).resolve().parents[1]
MESH_SRC = ROOT / 'services/mesh/src'
MESH_BIN = ROOT / 'services/mesh/build/host/w1700k-meshd'
ESB_SRC = ROOT / 'services/esb/src'
ESB_BIN = ROOT / 'services/esb/build/host/w1700k-esbd'
ESBV_BIN = ROOT / 'services/esb-video/build/host/w1700k-esb-videod'
SBIN_DIR = ROOT / 'platform/rootfs/overlay/usr/sbin'
SLICE_BIN = SBIN_DIR / 'w1700k-mesh-slice'
ESB_SCRIPT = SBIN_DIR / 'w1700k-esb'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')

# Import pure-Python/NumPy GFSK/ESB ground-truth oracle from test_esb.py
sys.path.insert(0, str(ROOT / 'tests'))
import test_esb as esb_oracle  # noqa: E402
import test_esb_video as esbv_oracle  # noqa: E402


def _free_tcp_port(bind_ip='127.0.0.1'):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind_ip, 0))
        return s.getsockname()[1]


def _free_udp_port(bind_ip='127.0.0.1'):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((bind_ip, 0))
        return s.getsockname()[1]


def _free_udp_ports(count, bind_ip='127.0.0.1'):
    """Allocate `count` guaranteed-distinct UDP ports (avoids SO_REUSEPORT collisions)."""
    socks = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            socks.append(s)
            s.bind((bind_ip, 0))
        return tuple(s.getsockname()[1] for s in socks)
    finally:
        for s in socks:
            s.close()


def _wait_for_port_file(path: Path, timeout=5.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if path.exists():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.02)
    raise TimeoutError(f'Timed out waiting for port file {path}')


def _wait_until(fn, timeout=6.0, step=0.03, msg='condition not met'):
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < timeout:
        last = fn()
        if last:
            return last
        time.sleep(step)
    raise AssertionError(f'Timed out ({timeout}s): {msg} (last={last!r})')


def _http_req(port, method, path, body=None, timeout=4.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode('utf-8') if isinstance(body, (dict, list)) else body
            headers['Content-Type'] = 'application/json'
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def _pcap_global_hdr():
    return struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)


def _pcap_esb_record(channel, addr_bytes, pid, crc, rssi_dbm, payload=b'\xaa\xbb\xcc\xdd',
                     flags=0x13, rate_code=2, ts_sec=None, ts_usec=1000):
    incl = 18 + len(payload)
    ts_s = int(time.time()) if ts_sec is None else int(ts_sec)
    rec_hdr = struct.pack('<IIII', ts_s, int(ts_usec), incl, incl)
    esb_hdr = bytearray(18)
    esb_hdr[0] = 1
    esb_hdr[1] = channel & 0xff
    esb_hdr[2] = len(addr_bytes) & 0xff
    esb_hdr[3] = flags & 0xff
    esb_hdr[4] = pid & 0x03
    esb_hdr[5] = rssi_dbm & 0xff
    esb_hdr[6] = (-95) & 0xff
    esb_hdr[7] = rate_code & 0xff
    struct.pack_into('<HH', esb_hdr, 8, crc & 0xffff, len(payload))
    esb_hdr[12:12 + len(addr_bytes)] = addr_bytes
    esb_hdr[17] = 1 if (flags & 0x20) else 0
    return rec_hdr + bytes(esb_hdr) + payload


def _parse_pcap_records(buf):
    """Parse as many complete PCAP DLT_USER0 ESB records as possible from `buf` (after 24B hdr)."""
    recs = []
    pos = 0
    while pos + 16 <= len(buf):
        ts_sec, ts_usec, incl, _ = struct.unpack_from('<IIII', buf, pos)
        if pos + 16 + incl > len(buf):
            break
        body = buf[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        ver, ch, alen, fl, pid, rssi, noise, rate, crc, plen = struct.unpack_from('<BBBBBbbBHH', body, 0)
        recs.append({
            'ts_sec': ts_sec, 'ts_usec': ts_usec, 'channel': ch, 'addr_len': alen,
            'flags': fl, 'pid': pid, 'rssi': rssi, 'rate': rate, 'crc': crc,
            'payload_len': plen, 'addr': body[12:12 + alen], 'payload': body[18:],
            'ext9': body[17],
        })
    return recs, buf[pos:]


def _recv_exact(sock, n, timeout=3.0):
    sock.settimeout(timeout)
    out = bytearray()
    deadline = time.monotonic() + timeout
    while len(out) < n and time.monotonic() < deadline:
        chunk = sock.recv(n - len(out))
        if not chunk:
            break
        out += chunk
    return bytes(out)


def _hmac_sha256(key_bytes, data):
    return hmac.new(key_bytes, data, hashlib.sha256).digest()


def _build_w17e_v1(node_id, key_bytes, seq, ch, addr, pid, crc, rssi, flags, rate, payload,
                   flags_wire=0x01):
    """Build 100B W17E v1 frame (68B authenticated + 32B HMAC)."""
    f = bytearray(100)
    f[0:4] = b'W17E'
    f[4] = 1
    f[5] = flags_wire
    f[6] = ch & 0xff
    f[7] = pid & 0x03
    nid = node_id.encode('ascii')[:8]
    f[8:8 + len(nid)] = nid
    f[16:16 + len(addr)] = addr[:5]
    f[21] = len(addr)
    f[22] = rssi & 0xff
    f[23] = flags & 0xff
    f[24] = rate & 0xff
    f[25] = len(payload) & 0xff
    struct.pack_into('<H', f, 26, crc & 0xffff)
    struct.pack_into('>Q', f, 28, seq)
    f[36:36 + len(payload)] = payload[:32]
    f[68:100] = _hmac_sha256(key_bytes, bytes(f[:68]))
    return bytes(f)


def _build_w17e_v2(node_id, key_bytes, seq, ch, addr, pid, crc, rssi, flags, rate, payload,
                   rf_ts_us, flags_wire=0x01):
    """Build 108B W17E v2 frame (76B authenticated + 32B HMAC)."""
    f = bytearray(108)
    f[0:4] = b'W17E'
    f[4] = 2
    f[5] = flags_wire
    f[6] = ch & 0xff
    f[7] = pid & 0x03
    nid = node_id.encode('ascii')[:8]
    f[8:8 + len(nid)] = nid
    f[16:16 + len(addr)] = addr[:5]
    f[21] = len(addr)
    f[22] = rssi & 0xff
    f[23] = flags & 0xff
    f[24] = rate & 0xff
    f[25] = len(payload) & 0xff
    struct.pack_into('<H', f, 26, crc & 0xffff)
    struct.pack_into('>Q', f, 28, seq)
    f[36:36 + len(payload)] = payload[:32]
    struct.pack_into('>Q', f, 68, rf_ts_us)
    f[76:108] = _hmac_sha256(key_bytes, bytes(f[:76]))
    return bytes(f)


def _pack_v3_entry(ch, pid, addr, rssi, flags, rate, crc, rf_ts_us, payload,
                   override_alen=None, override_plen=None):
    ent = bytearray(22 + len(payload))
    ent[0] = ch & 0xff
    ent[1] = pid & 0xff
    ent[2] = (len(addr) if override_alen is None else override_alen) & 0xff
    ent[3] = (len(payload) if override_plen is None else override_plen) & 0xff
    ent[4:4 + min(5, len(addr))] = addr[:5]
    ent[9] = rssi & 0xff
    ent[10] = flags & 0xff
    ent[11] = rate & 0xff
    struct.pack_into('<H', ent, 12, crc & 0xffff)
    struct.pack_into('>Q', ent, 14, rf_ts_us)
    ent[22:22 + len(payload)] = payload
    return bytes(ent)


def _build_w17e_v3(node_id, key_bytes, seq, entries_bytes, count, flags_wire=0x01,
                   override_body_len=None, corrupt_hmac=False):
    body = b''.join(entries_bytes) if isinstance(entries_bytes, (list, tuple)) else entries_bytes
    hdr = bytearray(28)
    hdr[0:4] = b'W17E'
    hdr[4] = 3
    hdr[5] = flags_wire
    hdr[6] = count & 0xff
    hdr[7] = 0
    nid = node_id.encode('ascii')[:8]
    hdr[8:8 + len(nid)] = nid
    struct.pack_into('>Q', hdr, 16, seq)
    blen = len(body) if override_body_len is None else override_body_len
    struct.pack_into('>H', hdr, 24, blen & 0xffff)
    auth_part = bytes(hdr) + body
    mac = bytearray(_hmac_sha256(key_bytes, auth_part))
    if corrupt_hmac:
        mac[0] ^= 0x01
    return auth_part + bytes(mac)


class _MeshClusterMixin:
    """Helper mixin for spawning clean loopback w1700k-meshd nodes in a temp dir."""

    def _init_cluster(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-esbopt-'))
        self.procs = []
        self.servers = []
        self.conns = []

    def _cleanup_cluster(self):
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass
        for s in self.servers:
            try:
                s.close()
            except OSError:
                pass
        for p in self.procs:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                    p.wait(timeout=2)
                except Exception:
                    pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _spawn_mesh_node(self, node_id, mac, udp_port, peer_ports, *,
                         active_svc='esb', key_file=None, trust='open',
                         esb_in_sock=None, esb_mesh_sock=None, esb_relay_port=None,
                         esb_http_port=None, esb_status_file=None):
        ndir = self.tmp / f'node-{node_id}'
        ndir.mkdir(parents=True, exist_ok=True)
        port_file = ndir / 'http.port'
        cmd = [
            str(MESH_BIN),
            '--node-id', node_id,
            '--mac', mac,
            '--alias', f'u-{node_id}',
            '--advertise-ip', '127.0.0.1',
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast', '--no-bcast',
            '--peers', ','.join(f'127.0.0.1:{p}' for p in peer_ports),
            '--run-dir', str(ndir),
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(port_file),
            '--net-state', str(ndir / 'no-net.json'),
            '--radio-state', str(ndir / 'no-radio.json'),
            '--gps-status', str(ndir / 'no-gps.json'),
            '--radar-status', str(ndir / 'no-radar.json'),
            '--active-svc', active_svc,
            '--beacon-ms', '120',
            '--lease-ms', '800',
            '--trust', trust,
        ]
        if trust == 'open':
            cmd.append('--allow-open-loopback')
        if key_file is not None:
            cmd += ['--key-file', str(key_file)]
        cmd += ['--esb-in-sock', str(esb_in_sock if esb_in_sock is not None else (ndir / 'no-esb.sock'))]
        if esb_mesh_sock is not None:
            cmd += ['--esb-mesh-sock', str(esb_mesh_sock)]
        if esb_relay_port is not None:
            cmd += ['--esb-relay-port', str(esb_relay_port)]
        if esb_http_port is not None:
            cmd += ['--esb-http-port', str(esb_http_port)]
        if esb_status_file is not None:
            cmd += ['--esb-status-file', str(esb_status_file)]

        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        http_port = _wait_for_port_file(port_file)
        return {
            'proc': p, 'dir': ndir, 'http_port': http_port,
            'udp_port': udp_port, 'state_file': ndir / 'state.json',
        }

    def _make_mock_esb_sock(self, sock_path: Path):
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(4)
        self.servers.append(srv)
        conns = []
        ev = threading.Event()

        def accept_loop():
            srv.settimeout(0.3)
            while True:
                try:
                    c, _ = srv.accept()
                    c.sendall(_pcap_global_hdr())
                    conns.append(c)
                    self.conns.append(c)
                    ev.set()
                except socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        return srv, conns, ev


# =============================================================================================
# #1 Batched ESB UDP (W17E v3)
# =============================================================================================

@unittest.skipUnless(sys.platform == 'linux', 'Linux AF_UNIX + poll test')
class TestOpt1BatchedEsbUdp(_MeshClusterMixin, unittest.TestCase):
    def setUp(self):
        self._init_cluster()

    def tearDown(self):
        self._cleanup_cluster()

    def test_v3_batching_ratio_partial_flush_and_legacy_v1_v2_and_malformed_rejection(self):
        p1, p2 = _free_udp_ports(2)
        key_bytes = bytes(range(0x10, 0x30))
        key_file = self.tmp / 'cluster.key'
        key_file.write_text(key_bytes.hex() + '\n', encoding='utf-8')
        os.chmod(key_file, 0o600)

        in1 = self.tmp / 'in1.sock'
        in2 = self.tmp / 'in2.sock'
        mesh_sock = self.tmp / 'merged.sock'
        _, conns1, ev1 = self._make_mock_esb_sock(in1)
        _, conns2, ev2 = self._make_mock_esb_sock(in2)

        n1 = self._spawn_mesh_node('aa01', '02:00:00:00:11:01', p1, [p2],
                                   key_file=key_file, trust='paired',
                                   esb_in_sock=in1, esb_mesh_sock=mesh_sock, esb_relay_port=0)
        n2 = self._spawn_mesh_node('aa02', '02:00:00:00:11:02', p2, [p1],
                                   key_file=key_file, trust='paired',
                                   esb_in_sock=in2, esb_relay_port=0)

        _wait_until(lambda: (json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2 and
                             json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('is_leader') is True and
                             json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('is_leader') is False),
                    msg='paired 2-node cluster did not converge')
        self.assertTrue(ev1.wait(timeout=4.0), 'leader did not connect to local esb_in_sock')
        self.assertTrue(ev2.wait(timeout=4.0), 'follower did not connect to local esb_in_sock')

        # Connect PCAP consumer to leader merged socket
        relay_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.conns.append(relay_cli)
        _wait_until(lambda: mesh_sock.exists(), timeout=3.0, msg='merged sock not created')
        relay_cli.connect(str(mesh_sock))
        gh = _recv_exact(relay_cli, 24, timeout=2.0)
        self.assertEqual(gh, _pcap_global_hdr())

        # --- A. Burst test: 120 unique 32B ESB packets from follower -> expect >= 10x batching! ---
        ts_base = int(time.time())
        burst_buf = bytearray()
        for i in range(120):
            payload = bytes([(i + j) & 0xff for j in range(32)])
            ch = 62 + (i % 60)
            burst_buf += _pcap_esb_record(
                ch, b'\xa1\xb2\xc3\xd4\xe5', i & 3, (0x1000 + i) & 0xffff, -58,
                payload=payload, flags=0x13, rate_code=2, ts_sec=ts_base, ts_usec=1000 + i * 250,
            )
        conns2[0].sendall(bytes(burst_buf))

        # Wait until leader receives all 120 peer packets
        def got_120():
            d = json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])
            return d if d.get('peer_rx', 0) >= 120 else None

        esb_l = _wait_until(got_120, timeout=4.0, msg='leader did not receive 120 burst packets')
        esb_f = json.loads(_http_req(n2['http_port'], 'GET', '/api/esb')[2])

        batches_tx = esb_f['esb_batches_tx']
        batches_rx = esb_l['esb_batches_rx']
        self.assertGreaterEqual(batches_tx, 5)
        self.assertLessEqual(batches_tx, 15, f'Expected strong batching (<=15 UDP frames for 120 pkts), got {batches_tx}')
        self.assertEqual(batches_rx, batches_tx)
        ratio = 120.0 / float(batches_tx)
        self.assertGreater(ratio, 8.0, f'Expected >8x syscall/HMAC reduction, got {ratio:.2f}x')

        # Drain all 120 records from merged PCAP relay and verify field preservation
        got_recs = []
        rem = b''
        deadline = time.monotonic() + 3.0
        relay_cli.settimeout(0.5)
        while len(got_recs) < 120 and time.monotonic() < deadline:
            chunk = relay_cli.recv(16384)
            if not chunk:
                break
            parsed, rem = _parse_pcap_records(rem + chunk)
            got_recs.extend(parsed)
        self.assertEqual(len(got_recs), 120)
        self.assertEqual(got_recs[0]['addr'], b'\xa1\xb2\xc3\xd4\xe5')
        self.assertEqual(got_recs[0]['crc'], 0x1000)
        self.assertEqual(got_recs[119]['crc'], 0x1000 + 119)
        self.assertEqual(got_recs[119]['payload'], bytes([(119 + j) & 0xff for j in range(32)]))

        # --- B. Partial-batch ~2 ms flush latency test (2 packets << batch capacity) ---
        t_send = time.monotonic()
        p_partial = (_pcap_esb_record(70, b'\x10\x20\x30\x40\x50', 1, 0x5501, -60,
                                      payload=b'PARTIAL1', ts_sec=ts_base + 1, ts_usec=5000) +
                     _pcap_esb_record(71, b'\x10\x20\x30\x40\x50', 2, 0x5502, -61,
                                      payload=b'PARTIAL2', ts_sec=ts_base + 1, ts_usec=5500))
        conns2[0].sendall(p_partial)
        partial_recs = []
        deadline = time.monotonic() + 2.0
        while len(partial_recs) < 2 and time.monotonic() < deadline:
            chunk = relay_cli.recv(4096)
            parsed, rem = _parse_pcap_records(rem + chunk)
            partial_recs.extend(parsed)
        flush_ms = (time.monotonic() - t_send) * 1000.0
        self.assertEqual(len(partial_recs), 2)
        self.assertLess(flush_ms, 80.0, f'Partial batch flush took {flush_ms:.1f} ms (expected ~2 ms, << 100 ms)')
        self.assertEqual(partial_recs[0]['payload'], b'PARTIAL1')
        self.assertEqual(partial_recs[1]['payload'], b'PARTIAL2')

        # --- C. Cross-node dedup over v3 batch ---
        conns1[0].sendall(_pcap_esb_record(66, b'\xde\xad\xbe\xef\x01', 3, 0x7777, -79,
                                           payload=b'DUP_TEST', ts_sec=ts_base + 2, ts_usec=10000))
        time.sleep(0.03)
        conns2[0].sendall(_pcap_esb_record(66, b'\xde\xad\xbe\xef\x01', 3, 0x7777, -51,
                                           payload=b'DUP_TEST', ts_sec=ts_base + 2, ts_usec=10050))
        esb_dup = _wait_until(
            lambda: (d if (d := json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])).get('dedup_dropped', 0) >= 1 else None),
            timeout=3.0, msg='cross-node dedup did not fire',
        )
        self.assertEqual(esb_dup['dedup_dropped'], 1)
        dup_track = [t for t in esb_dup['tracks'] if t['addr'] == 'DEADBEEF01']
        self.assertEqual(len(dup_track), 1)
        self.assertEqual(dup_track[0]['best_rssi_dbm'], -51)
        # Drain the 1 relayed record from merged socket
        dedup_recs = []
        while len(dedup_recs) < 1:
            parsed, rem = _parse_pcap_records(rem + relay_cli.recv(4096))
            dedup_recs.extend(parsed)

        # --- D. Malformed / truncated / bad-HMAC / replayed W17E v3 rejection + legacy v1/v2 acceptance ---
        before = json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])
        base_peer_rx = before['peer_rx']
        base_batches_rx = before['esb_batches_rx']

        inj = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.conns.append(inj)
        # Use a high monotonic seq well above meshd's ((time(NULL) << 16) | 1) seed
        seq_hi = ((int(time.time()) + 3600) << 16) + 1000

        good_ent = _pack_v3_entry(40, 1, b'\x55\x66\x77\x88\x99', -55, 0x13, 2, 0xaa01,
                                  (ts_base + 3) * 1_000_000, b'VALID_V3')

        bad_frames = [
            # Truncated v3 (< 82B)
            b'W17E\x03\x01\x01\x00aa02\x00\x00\x00\x00' + b'\x00' * 20,
            # Oversized v3 (> 1440B)
            _build_w17e_v3('aa02', key_bytes, seq_hi + 1, b'\x00' * 1400, count=1, override_body_len=1400),
            # count = 0
            _build_w17e_v3('aa02', key_bytes, seq_hi + 2, good_ent, count=0),
            # count = 25 (> 24 max)
            _build_w17e_v3('aa02', key_bytes, seq_hi + 3, good_ent, count=25),
            # body_len mismatch
            _build_w17e_v3('aa02', key_bytes, seq_hi + 4, good_ent, count=1, override_body_len=len(good_ent) - 2),
            # Bad HMAC (1 bit flipped) using seq_hi + 10 (must NOT advance replay window!)
            _build_w17e_v3('aa02', key_bytes, seq_hi + 10, good_ent, count=1, corrupt_hmac=True),
            # Valid HMAC but invalid channel (ch=126 > 125)
            _build_w17e_v3('aa02', key_bytes, seq_hi + 5,
                           _pack_v3_entry(126, 0, b'\x11\x22\x33\x44\x55', -60, 0x13, 2, 0x1111, 1000, b'BADCH'),
                           count=1),
            # Valid HMAC but invalid alen=1 (< 2)
            _build_w17e_v3('aa02', key_bytes, seq_hi + 6,
                           _pack_v3_entry(10, 0, b'\x11\x22\x33\x44\x55', -60, 0x13, 2, 0x1112, 1000, b'BADAL', override_alen=1),
                           count=1),
            # Valid HMAC but invalid plen=33 (> 32)
            _build_w17e_v3('aa02', key_bytes, seq_hi + 7,
                           _pack_v3_entry(10, 0, b'\x11\x22\x33\x44\x55', -60, 0x13, 2, 0x1113, 1000, b'A' * 33, override_plen=33),
                           count=1),
            # Valid HMAC but trailing garbage bytes (off != body_len)
            _build_w17e_v3('aa02', key_bytes, seq_hi + 8, good_ent + b'\xde\xad', count=1),
        ]
        for bf in bad_frames:
            inj.sendto(bf, ('127.0.0.1', p1))
        time.sleep(0.15)
        after_bad = json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])
        self.assertEqual(after_bad['peer_rx'], base_peer_rx, 'Malformed/bad-HMAC v3 frames were not rejected!')
        self.assertEqual(after_bad['esb_batches_rx'], base_batches_rx)

        # Now send VALID v3 using the EXACT seq (seq_hi + 10) from the earlier bad-HMAC frame:
        # proves bad HMAC did NOT poison/advance replay window!
        valid_v3 = _build_w17e_v3('aa02', key_bytes, seq_hi + 10, good_ent, count=1)
        inj.sendto(valid_v3, ('127.0.0.1', p1))
        _wait_until(
            lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])['peer_rx'] == base_peer_rx + 1,
            timeout=2.0, msg='valid v3 frame after bad-HMAC on same seq was not accepted',
        )

        # Replay that EXACT valid v3 frame -> MUST be rejected by esb_replay!
        inj.sendto(valid_v3, ('127.0.0.1', p1))
        time.sleep(0.12)
        after_replay = json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])
        self.assertEqual(after_replay['peer_rx'], base_peer_rx + 1, 'Replayed v3 frame was not rejected!')

        # Legacy W17E v1 (100B) and v2 (108B) single-packet frames -> MUST STILL BE ACCEPTED!
        v1_pkt = _build_w17e_v1('aa02', key_bytes, seq_hi + 11, 25, b'\x12\x34\x56\x78\x9a',
                                0, 0xbb01, -64, 0x13, 2, b'LEGACY_V1')
        v2_pkt = _build_w17e_v2('aa02', key_bytes, seq_hi + 12, 26, b'\x12\x34\x56\x78\x9b',
                                1, 0xbb02, -62, 0x13, 2, b'LEGACY_V2', (ts_base + 4) * 1_000_000 + 777)
        inj.sendto(v1_pkt, ('127.0.0.1', p1))
        inj.sendto(v2_pkt, ('127.0.0.1', p1))
        _wait_until(
            lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])['peer_rx'] == base_peer_rx + 3,
            timeout=2.0, msg='legacy W17E v1/v2 frames were not accepted',
        )
        # Verify all 3 (valid_v3, v1, v2) arrived on merged PCAP
        extra_recs = []
        deadline = time.monotonic() + 2.0
        while len(extra_recs) < 3 and time.monotonic() < deadline:
            parsed, rem = _parse_pcap_records(rem + relay_cli.recv(4096))
            extra_recs.extend(parsed)
        self.assertEqual([r['payload'] for r in extra_recs], [b'VALID_V3', b'LEGACY_V1', b'LEGACY_V2'])
        self.assertEqual(extra_recs[2]['ts_usec'], 777)


# =============================================================================================
# #2 Half-MHz Partition LOs + w1700k-mesh-slice + w1700k-esb args
# =============================================================================================

@unittest.skipUnless(sys.platform == 'linux', 'Linux test')
class TestOpt2HalfMhzLos(unittest.TestCase):
    @unittest.skipUnless(CC, 'no C compiler')
    def test_partition_half_mhz_los_1_to_5_nodes_and_diversity_under_asan(self):
        c_src = r'''
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "mesh.h"
#include "partition.h"

static void add_peer(struct mesh_cluster *c, int idx, const char *id, uint8_t mac_last)
{
	struct mesh_peer *p = &c->peers[idx];
	memset(p, 0, sizeof(*p));
	p->in_use = 1;
	p->paired = 1;
	p->online = 1;
	snprintf(p->node_id, sizeof(p->node_id), "%s", id);
	p->mac[0] = 0x02;
	p->mac[5] = mac_last;
	snprintf(p->active_svc, sizeof(p->active_svc), "esb");
	snprintf(p->assigned_role, sizeof(p->assigned_role), "esb");
}

int main(void)
{
	struct mesh_cluster c;
	struct mesh_partition_plan plan;
	uint8_t mac0[6] = { 0x02, 0, 0, 0, 0, 1 };

	for (int n = 1; n <= 5; n++) {
		mesh_cluster_init(&c, "n01", mac0, "w1700k");
		snprintf(c.active_svc, sizeof(c.active_svc), "esb");
		for (int p = 1; p < n; p++) {
			char nid[8];
			snprintf(nid, sizeof(nid), "n%02d", p + 1);
			add_peer(&c, p - 1, nid, (uint8_t)(p + 1));
		}
		int got = mesh_partition_compute_full(&c, 1, "esb", NULL, NULL, &plan);
		assert(got == n);
		for (int i = 0; i < n; i++) {
			const struct mesh_band_partition *bp = &plan.items[i];
			/* Every ESB LO MUST land on .5 MHz (never integer ESB channel!) */
			assert(bp->lo_khz > 2400000 && bp->lo_khz < 2525000);
			assert(bp->lo_khz % 1000 == 500);
			if (n >= 2) {
				double lo_mhz = (double)bp->lo_khz / 1000.0;
				double max_off = fmax(lo_mhz - (double)bp->freq_start_mhz,
						      (double)bp->freq_end_mhz - lo_mhz);
				/* At 80 Msps (0.45 * 80 = 36 MHz detector edge), every channel fits cleanly */
				assert(max_off <= 36.0);
				if (bp->filter_mhz == 40)
					assert(max_off <= 21.0);
			}
		}
		if (n == 2) {
			assert(plan.items[0].lo_khz == 2435500 && strcmp(plan.items[0].band_mode, "ism") == 0);
			assert(plan.items[1].lo_khz == 2493500 && strcmp(plan.items[1].band_mode, "oob") == 0);
		} else if (n == 3) {
			/* 3-node staggered smart split: ism-div (2433.5 ch 0-69 + 2435.5 ch 0-70) + oob (2493.5 ch 62-125) */
			assert(strcmp(plan.items[0].band_mode, "ism-div") == 0 && plan.items[0].lo_khz == 2433500 && plan.items[0].chan_end == 69);
			assert(strcmp(plan.items[1].band_mode, "ism-div") == 0 && plan.items[1].lo_khz == 2435500 && plan.items[1].chan_end == 70);
			assert(strcmp(plan.items[2].band_mode, "oob") == 0 && plan.items[2].lo_khz == 2493500);
		}
	}

	/* Diversity mode also emits half-MHz lo_khz (including boundary clamp at 2525 -> 2524500) */
	mesh_cluster_init(&c, "n01", mac0, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "esb");
	add_peer(&c, 0, "n02", 2);
	struct mesh_esb_diversity_cfg div = { .enabled = 1, .lo_mhz = 2462, .filter_mhz = 80, .chan_start = 22, .chan_end = 102 };
	assert(mesh_partition_compute_full(&c, 1, "esb", NULL, &div, &plan) == 2);
	assert(plan.items[0].lo_khz == 2462500 && plan.items[1].lo_khz == 2462500);
	div.lo_mhz = 2525;
	assert(mesh_partition_compute_full(&c, 1, "esb", NULL, &div, &plan) == 2);
	assert(plan.items[0].lo_khz == 2524500 && plan.items[0].lo_khz % 1000 == 500);
	printf("OK\n");
	return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='w1700k-opt2-') as td:
            src = Path(td) / 'opt2_check.c'
            exe = Path(td) / 'opt2_check'
            src.write_text(c_src, encoding='utf-8')
            r = subprocess.run(
                [CC, '-std=c11', '-D_GNU_SOURCE', '-Os', '-Wall', '-Wextra', '-Werror',
                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                 f'-I{MESH_SRC}', str(src), str(MESH_SRC / 'partition.c'),
                 str(MESH_SRC / 'cluster.c'), str(MESH_SRC / 'proto.c'),
                 str(MESH_SRC / 'crypto.c'),
                 '-o', str(exe), '-lm'],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, f'compile failed:\n{r.stderr}')
            rr = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(rr.returncode, 0, f'asan run failed:\n{rr.stderr}')
            self.assertIn('OK', rr.stdout)

    def test_mesh_slice_and_esb_wrapper_args_half_mhz_and_auto_rate_80(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-opt2-sh-') as td:
            td = Path(td)
            cases = [
                ('ism-div', 2435, 2435500, 80, 0, 70, 3, '2435500e3', '80', '80'),
                ('oob', 2493, 2493500, 80, 62, 125, 3, '2493500e3', '80', '80'),
                ('sub-4node', 2418, 2418500, 40, 0, 37, 4, '2418500e3', '80', '40'),
                ('wide-1node', 2460, 2462500, 320, 0, 125, 1, '2462.5e6', '160', '320'),
            ]
            for label, lo_mhz, lo_khz, flt, cs, ce, slots, exp_lo, exp_rate, exp_flt in cases:
                st = td / f'state-{label}.json'
                st.write_text(json.dumps({
                    'auto_partition': True,
                    'cluster_size': slots,
                    'self': {'node_id': 'aa01'},
                    'partitions': [{
                        'node_id': 'aa01', 'role': 'esb', 'slot': 0, 'slots': slots,
                        'band_mode': label, 'freq_start_mhz': 2400 + cs, 'freq_end_mhz': 2400 + ce,
                        'lo_mhz': lo_mhz, 'lo_khz': lo_khz, 'filter_mhz': flt,
                        'chan_start': cs, 'chan_end': ce,
                    }],
                }), encoding='utf-8')
                env = os.environ.copy()
                env['W1700K_MESH_STATE'] = str(st)
                env['W1700K_MESH_SLICE'] = str(SLICE_BIN)
                env['W1700K_NETWORK_CONF'] = str(td / 'no-net.conf')
                env['W1700K_ESB_CONF'] = str(td / 'no-esb.conf')
                env['W1700K_GPS'] = '/bin/false'

                sl = subprocess.run([str(SLICE_BIN), 'esb'], env=env, capture_output=True, text=True)
                if slots >= 2:
                    self.assertEqual(sl.returncode, 0, sl.stderr)
                    self.assertIn(f'MESH_SLICE_LO_KHZ={lo_khz}', sl.stdout)
                    self.assertIn(f'MESH_SLICE_LO_MHZ={lo_mhz}', sl.stdout)
                else:
                    self.assertEqual(sl.returncode, 1)

                ar = subprocess.run([str(ESB_SCRIPT), 'args'], env=env, capture_output=True, text=True, check=True)
                toks = ar.stdout.split()
                self.assertEqual(toks[toks.index('--lo') + 1], exp_lo, f'{label}: {toks}')
                self.assertEqual(toks[toks.index('--rate') + 1], exp_rate, f'{label}: {toks}')
                self.assertEqual(toks[toks.index('--filter') + 1], exp_flt, f'{label}: {toks}')

            # Verify ESB_MESH_AUTO_RATE=0 preserves --rate 160 even when filter=80
            env_no_auto = env.copy()
            env_no_auto['W1700K_MESH_STATE'] = str(td / 'state-ism-div.json')
            env_no_auto['ESB_MESH_AUTO_RATE'] = '0'
            ar2 = subprocess.run([str(ESB_SCRIPT), 'args'], env=env_no_auto, capture_output=True, text=True, check=True)
            toks2 = ar2.stdout.split()
            self.assertEqual(toks2[toks2.index('--rate') + 1], '160')
            self.assertEqual(toks2[toks2.index('--lo') + 1], '2435500e3')

            # Verify legacy state.json WITHOUT lo_khz falls back cleanly to ${lo_mhz}e6
            legacy_st = td / 'state-legacy.json'
            legacy_st.write_text(json.dumps({
                'auto_partition': True,
                'cluster_size': 2,
                'self': {'node_id': 'aa01'},
                'partitions': [{
                    'node_id': 'aa01', 'role': 'esb', 'slot': 0, 'slots': 2,
                    'band_mode': 'ism', 'freq_start_mhz': 2400, 'freq_end_mhz': 2470,
                    'lo_mhz': 2440, 'filter_mhz': 80, 'chan_start': 0, 'chan_end': 70,
                }],
            }), encoding='utf-8')
            env_leg = env.copy()
            env_leg['W1700K_MESH_STATE'] = str(legacy_st)
            ar3 = subprocess.run([str(ESB_SCRIPT), 'args'], env=env_leg, capture_output=True, text=True, check=True)
            toks3 = ar3.stdout.split()
            self.assertEqual(toks3[toks3.index('--lo') + 1], '2440e6')


# =============================================================================================
# #3 Q15 80 Msps DDC Fast Path + Smarter 3-Node Partition
# =============================================================================================

@unittest.skipUnless(sys.platform == 'linux', 'Linux test')
class TestOpt3Q15Ddc80MspsAnd3Node(_MeshClusterMixin, unittest.TestCase):
    def setUp(self):
        self._init_cluster()

    def tearDown(self):
        self._cleanup_cluster()

    @unittest.skipUnless(np is not None, 'numpy required for synthetic IQ generation')
    def test_q15_80msps_single_and_dual_mrc_edges_and_adjacent_rejection(self):
        fs = 80e6
        lo_hz = 2435.5e6  # Exact ISM slice half-MHz LO (covers ch 0..70 at -35.5..+34.5 MHz)
        dur_s = 0.015
        n_samp = int(round(dur_s * fs))
        # Ensure exact multiple of 2048 (and 1024 for dual-RX)
        n_samp = (n_samp // 2048) * 2048

        # Channels: near-DC (-0.5, +0.5), mid-band (-20.5, +19.5), +-34/35 MHz edges
        # Start at t=2.5 ms (past initial detector noise-floor warmup)
        test_specs = [
            # (ch, rate_bps, t_s, addr, payload)
            (0,  2_000_000, 0.0025, bytes.fromhex('A1B2C3D400'), b'CH00_EDGE_MINUS35P5'),
            (1,  1_000_000, 0.0036, bytes.fromhex('A1B2C3D401'), b'CH01_MINUS34P5_1M'),
            (15, 2_000_000, 0.0047, bytes.fromhex('A1B2C3D415'), b'CH15_MID_MINUS20P5'),
            (35, 2_000_000, 0.0058, bytes.fromhex('A1B2C3D435'), b'CH35_NEAR_DC_M0P5'),
            (36, 1_000_000, 0.0070, bytes.fromhex('A1B2C3D436'), b'CH36_NEAR_DC_P0P5'),
            (55, 2_000_000, 0.0082, bytes.fromhex('A1B2C3D455'), b'CH55_MID_PLUS19P5'),
            (69, 1_000_000, 0.0094, bytes.fromhex('A1B2C3D469'), b'CH69_PLUS33P5_1M'),
            (70, 2_000_000, 0.0106, bytes.fromhex('A1B2C3D470'), b'CH70_EDGE_PLUS34P5'),
        ]

        rng = np.random.default_rng(20261214)
        noise_sigma = 0.004
        scene0 = (noise_sigma * (rng.standard_normal(n_samp) + 1j * rng.standard_normal(n_samp))).astype(np.complex64)
        scene1 = (noise_sigma * (rng.standard_normal(n_samp) + 1j * rng.standard_normal(n_samp))).astype(np.complex64)

        for idx, (ch, rate, t_s, addr, payload) in enumerate(test_specs):
            bits = esb_oracle.esb_frame_bits(addr, payload, pid=idx & 3, crc_len=2, enhanced=True)
            iq = esb_oracle.gfsk_modulate(bits, fs, rate, esb_oracle.REAL_DEVIATION_HZ[rate])
            # Single-RX scene0
            esb_oracle.mix_into_scene(scene0, iq, t_s, fs, ch, lo_hz, amp=0.18)
            # Dual-RX path 1 with arbitrary phase rotation + stronger/weaker diversity gain
            phase_rot = np.exp(1j * (0.7 * idx + 1.1))
            esb_oracle.mix_into_scene(scene1, (iq * phase_rot).astype(np.complex64), t_s, fs, ch, lo_hz, amp=0.22)

        # Adjacent-channel rejection check:
        # 1) Strong (+6 dB) CW interferer on ch 18 (+3 MHz from ch 15) overlapping ch 15 (0.0047s)
        # 2) Strong (+2 dB) CW interferer on ch 37 (+2 MHz from near-DC ch 35) overlapping ch 35 (0.0058s)
        # 3) Strong (+2 dB) CW interferer on ch 57 (+2 MHz from ch 55) overlapping ch 55 (0.0082s)
        # All 8 target channels MUST decode cleanly in single-RX AND dual-RX MRC with 0 false hits!
        for t_mid, ach, amp in ((0.0045, 18, 0.35), (0.0056, 37, 0.22), (0.0080, 57, 0.22)):
            adj_start = int(round(t_mid * fs))
            adj_len = int(round(0.0008 * fs))
            idx_t = np.arange(adj_len, dtype=np.float64) + adj_start
            f_off = (2400e6 + ach * 1e6) - lo_hz
            tone = (amp * np.exp(1j * 2.0 * np.pi * (f_off / fs) * idx_t)).astype(np.complex64)
            scene0[adj_start:adj_start + adj_len] += tone
            scene1[adj_start:adj_start + adj_len] += tone * np.exp(1j * 0.5)

        # 1. Single-RX 80 Msps test
        raw1 = self.tmp / 'iq_80m_single.raw14'
        pcap1 = self.tmp / 'out_80m_single.pcap'
        raw1.write_bytes(esb_oracle.pack_raw14(scene0))
        r1 = esb_oracle.run_esb(
            '--replay', str(raw1), '--single-rx', '--rate', '80',
            '--lo', '2435.5e6', '--filter', '80', '--channels', '0-70',
            '--write', str(pcap1),
        )
        self.assertEqual(r1.returncode, 0, f'single-RX 80Msps failed:\n{r1.stderr}')
        recs1 = esb_oracle.parse_pcap(pcap1.read_bytes())
        got1 = {(r['channel'], bytes.fromhex(r['addr']), bytes.fromhex(r['payload'])) for r in recs1}
        for ch, _, _, addr, payload in test_specs:
            self.assertIn((ch, addr, payload), got1,
                          f'Single-RX 80Msps missed ch {ch} ({addr.hex()}); got channels {[r["channel"] for r in recs1]}')
        # Zero false hits on adjacent interferer channels 18, 37, 57
        self.assertFalse(any(r['channel'] in (18, 37, 57) for r in recs1),
                         f'Adjacent-channel interferer produced false decode: {recs1}')

        # 2. Dual-RX MRC 80 Msps test
        raw2 = self.tmp / 'iq_80m_dual.raw14'
        pcap2 = self.tmp / 'out_80m_dual.pcap'
        raw2.write_bytes(esb_oracle.pack_raw14_dual(scene0, scene1))
        r2 = esb_oracle.run_esb(
            '--replay', str(raw2), '--dual-rx', '--rate', '80',
            '--lo', '2435.5e6', '--filter', '80', '--channels', '0-70',
            '--write', str(pcap2),
        )
        self.assertEqual(r2.returncode, 0, f'dual-RX MRC 80Msps failed:\n{r2.stderr}')
        recs2 = esb_oracle.parse_pcap(pcap2.read_bytes())
        got2 = {(r['channel'], bytes.fromhex(r['addr']), bytes.fromhex(r['payload'])) for r in recs2}
        for ch, _, _, addr, payload in test_specs:
            self.assertIn((ch, addr, payload), got2,
                          f'Dual-RX MRC 80Msps missed ch {ch} ({addr.hex()}); got channels {[r["channel"] for r in recs2]}')
        self.assertFalse(any(r['channel'] in (18, 37, 57) for r in recs2))

    @unittest.skipUnless(CC, 'no C compiler')
    def test_q15_ddc_80msps_full_scale_zero_saturation_and_extract2_under_asan(self):
        c_src = r'''
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esb.h"

static uint32_t pack_raw14_word(int i14, int q14)
{
	return (((uint32_t)(i14 & 0x3fff)) << 16) | ((uint32_t)(q14 & 0x3fff));
}

int main(void)
{
	const uint32_t n_slices = 256;
	const uint64_t completed = n_slices;
	uint32_t *ctrl = calloc(n_slices, sizeof(uint32_t));
	uint8_t *slices_s = calloc(n_slices, ESB_SLICE_BYTES);
	uint8_t *slices_d = calloc(n_slices, ESB_SLICE_BYTES);
	assert(ctrl && slices_s && slices_d);

	for (uint32_t s = 0; s < n_slices; s++)
		ctrl[s] = ((uint32_t)ESB_SLICE_BYTES) << 16;

	/* Fill recent slices [80..255] (within ring keep = 256 - 64 = 192 slices):
	 * [80..127] = worst-case full-scale -8192/-8192 corners,
	 * [128..255] = full-scale complex tone on ch 70 (+34.5 MHz) / ch 0 (-35.5 MHz). */
	const double fs = 80e6;
	const double lo = 2435.5e6;
	const double f_ch70 = (2400e6 + 70e6) - lo; /* +34.5 MHz */
	const double f_ch0  = (2400e6 +  0e6) - lo; /* -35.5 MHz */
	const double pi2 = 6.28318530717958647692;

	for (uint32_t s = 0; s < n_slices; s++) {
		uint32_t *ws = (uint32_t *)(void *)(slices_s + (size_t)s * ESB_SLICE_BYTES);
		uint32_t *wd = (uint32_t *)(void *)(slices_d + (size_t)s * ESB_SLICE_BYTES);
		for (int k = 0; k < ESB_SLICE_SAMPLES; k++) {
			int64_t idx = (int64_t)s * ESB_SLICE_SAMPLES + k;
			int vi, vq;
			if (s < 128) {
				/* Exact full-scale corner (-8192, -8192) -> max possible raw14 amplitude 11585 */
				vi = -8192;
				vq = -8192;
			} else {
				/* Full-scale tone at +34.5 MHz (exact CIC-2 DC max gain = 1.0x after >>5) */
				double ph = pi2 * (f_ch70 / fs) * (double)idx;
				vi = (int)llround(8191.0 * cos(ph));
				vq = (int)llround(8191.0 * sin(ph));
			}
			ws[k] = pack_raw14_word(vi, vq);
		}
		/* Dual-RX beats: [p0[2k], p0[2k+1], p1[2k], p1[2k+1]] */
		for (int b = 0; b < ESB_SLICE_SAMPLES / 4; b++) {
			for (int j = 0; j < 2; j++) {
				int64_t idx = (int64_t)s * (ESB_SLICE_SAMPLES / 2) + 2 * b + j;
				double ph0 = pi2 * (f_ch70 / fs) * (double)idx;
				double ph1 = pi2 * (f_ch0  / fs) * (double)idx;
				int i0 = (s < 128) ? -8192 : (int)llround(8191.0 * cos(ph0));
				int q0 = (s < 128) ?  8191 : (int)llround(8191.0 * sin(ph0));
				int i1 = (s < 128) ?  8191 : (int)llround(8191.0 * cos(ph1 + 0.7));
				int q1 = (s < 128) ? -8192 : (int)llround(8191.0 * sin(ph1 + 0.7));
				wd[4 * b + j]     = pack_raw14_word(i0, q0);
				wd[4 * b + 2 + j] = pack_raw14_word(i1, q1);
			}
		}
	}

	/* 1. Single-RX 80 Msps: full-scale corner & full-scale tone, zero saturation, extract vs extract2 */
	struct esb_ring_view vs = { &completed, ctrl, slices_s, n_slices, 0, 1, 0 };
	struct esb_ddc *ds = esb_ddc_new(&vs, fs, lo);
	assert(ds != NULL);

	cf out_a[4096], out_b[4096], out2_a[4096], out2_b[4096];
	int64_t st_a = 0, st_b = 0, st2_a = 0, st2_b = 0;

	/* Corner section: ch 35 (-0.5 MHz), full-scale -8192/-8192 */
	int na = esb_ddc_extract(ds, 35, 90 * ESB_SLICE_SAMPLES, 98 * ESB_SLICE_SAMPLES,
				 0.0f, 0.0f, out_a, 4096, &st_a);
	assert(na > 100);
	for (int i = 0; i < na; i++) {
		assert(isfinite(crealf(out_a[i])) && isfinite(cimagf(out_a[i])));
		assert(fabsf(crealf(out_a[i])) < 16384.0f && fabsf(cimagf(out_a[i])) < 16384.0f);
	}

	/* Full-scale +34.5 MHz tone section: extract on ch 70 must preserve clean ~8191 amplitude (no wrap!) */
	int n_tone = esb_ddc_extract(ds, 70, 140 * ESB_SLICE_SAMPLES, 148 * ESB_SLICE_SAMPLES,
				     0.0f, 0.0f, out_a, 4096, &st_a);
	assert(n_tone > 500);
	double mean_mag = 0.0;
	int cnt = 0;
	for (int i = 100; i < n_tone - 100; i++) {
		float re = crealf(out_a[i]), im = cimagf(out_a[i]);
		assert(isfinite(re) && isfinite(im));
		double m = hypot((double)re, (double)im);
		/* Must NOT wrap/saturate or collapse */
		assert(m > 5000.0 && m < 10500.0);
		mean_mag += m;
		cnt++;
	}
	mean_mag /= (double)cnt;
	assert(mean_mag > 7000.0 && mean_mag < 9500.0);

	/* Shared 2-channel extract2 at 80 Msps must match individual extract bit-for-bit! */
	int nb = esb_ddc_extract(ds, 0, 140 * ESB_SLICE_SAMPLES, 148 * ESB_SLICE_SAMPLES,
				 0.0f, 0.0f, out_b, 4096, &st_b);
	int n2a = 0, n2b = 0;
	esb_ddc_extract2(ds,
			 70, 140 * ESB_SLICE_SAMPLES, 148 * ESB_SLICE_SAMPLES, out2_a, 4096, &st2_a, &n2a,
			 0,  140 * ESB_SLICE_SAMPLES, 148 * ESB_SLICE_SAMPLES, out2_b, 4096, &st2_b, &n2b,
			 0.0f, 0.0f);
	assert(n2a == n_tone && st2_a == st_a);
	assert(n2b == nb && st2_b == st_b);
	for (int i = 0; i < n_tone; i++) {
		assert(crealf(out2_a[i]) == crealf(out_a[i]) && cimagf(out2_a[i]) == cimagf(out_a[i]));
	}
	for (int i = 0; i < nb; i++) {
		assert(crealf(out2_b[i]) == crealf(out_b[i]) && cimagf(out2_b[i]) == cimagf(out_b[i]));
	}
	/* Out-of-band rejection: ch 0 (-35.5 MHz) seeing only ch 70 (+34.5 MHz) full-scale tone must be tiny */
	double oob_mag = 0.0;
	for (int i = 100; i < nb - 100; i++)
		oob_mag += hypot((double)crealf(out_b[i]), (double)cimagf(out_b[i]));
	oob_mag /= (double)(nb - 200);
	assert(oob_mag < 50.0); /* > 44 dB rejection */

	/* 2. Dual-RX 80 Msps: MRC, PATH0, PATH1, ORTHO, and extract2_dual */
	struct esb_ring_view vd = { &completed, ctrl, slices_d, n_slices, 0, 1, 1 };
	struct esb_ddc *dd = esb_ddc_new(&vd, fs, lo);
	assert(dd != NULL);
	const int64_t df0 = 140 * (ESB_SLICE_SAMPLES / 2);
	const int64_t df1 = 148 * (ESB_SLICE_SAMPLES / 2);
	int modes[4] = { ESB_DDC_MRC, ESB_DDC_PATH0, ESB_DDC_PATH1, ESB_DDC_ORTHO };
	for (int m = 0; m < 4; m++) {
		int nd = esb_ddc_extract_dual(dd, 70, df0, df1, modes[m], 0, 0, 0, 0, out_a, 4096, &st_a);
		assert(nd > 200);
		for (int i = 0; i < nd; i++)
			assert(isfinite(crealf(out_a[i])) && isfinite(cimagf(out_a[i])));
	}
	int nd0 = esb_ddc_extract_dual(dd, 70, df0, df1, ESB_DDC_MRC, 0, 0, 0, 0, out_a, 4096, &st_a);
	int nd1 = esb_ddc_extract_dual(dd, 0,  df0, df1, ESB_DDC_MRC, 0, 0, 0, 0, out_b, 4096, &st_b);
	int n2da = 0, n2db = 0;
	esb_ddc_extract2_dual(dd,
			      70, df0, df1, ESB_DDC_MRC, out2_a, 4096, &st2_a, &n2da,
			      0,  df0, df1, ESB_DDC_MRC, out2_b, 4096, &st2_b, &n2db,
			      0, 0, 0, 0);
	assert(n2da == nd0 && st2_a == st_a);
	assert(n2db == nd1 && st2_b == st_b);
	for (int i = 0; i < nd0; i++)
		assert(fabsf(crealf(out2_a[i]) - crealf(out_a[i])) < 1e-3f &&
		       fabsf(cimagf(out2_a[i]) - cimagf(out_a[i])) < 1e-3f);

	/* L1-streamed single-path extract_dual(PATH0/PATH1) must match buffered extract2_dual bit-for-bit! */
	int np0 = esb_ddc_extract_dual(dd, 70, df0, df1, ESB_DDC_PATH0, 0, 0, 0, 0, out_a, 4096, &st_a);
	int np1 = esb_ddc_extract_dual(dd, 0,  df0, df1, ESB_DDC_PATH1, 0, 0, 0, 0, out_b, 4096, &st_b);
	esb_ddc_extract2_dual(dd,
			      70, df0, df1, ESB_DDC_PATH0, out2_a, 4096, &st2_a, &n2da,
			      0,  df0, df1, ESB_DDC_PATH1, out2_b, 4096, &st2_b, &n2db,
			      0, 0, 0, 0);
	assert(n2da == np0 && st2_a == st_a);
	assert(n2db == np1 && st2_b == st_b);
	for (int i = 0; i < np0; i++)
		assert(crealf(out2_a[i]) == crealf(out_a[i]) && cimagf(out2_a[i]) == cimagf(out_a[i]));
	for (int i = 0; i < np1; i++)
		assert(crealf(out2_b[i]) == crealf(out_b[i]) && cimagf(out2_b[i]) == cimagf(out_b[i]));

	/* 3. Dual-RX near-LO ch 36 (+0.5 MHz from 2435.5 MHz LO) with strong asymmetric per-path
	 *    DC offsets (path 0 = +600/-400, path 1 = -700/+500): measure_burst_dc_dual() must
	 *    cancel each chain's own DC independently (verifies beat indexing + coprime stride). */
	{
		const double f_ch36 = (2400e6 + 36e6) - lo; /* +0.5 MHz */
		const int64_t nf0 = 140 * (ESB_SLICE_SAMPLES / 2);
		const int64_t nf1 = 220 * (ESB_SLICE_SAMPLES / 2); /* 81,920 samp = exact 1.024 ms */
		for (uint32_t s = 136; s < 228; s++) {
			uint32_t *wd = (uint32_t *)(void *)(slices_d + (size_t)s * ESB_SLICE_BYTES);
			for (int b = 0; b < ESB_SLICE_SAMPLES / 4; b++) {
				for (int j = 0; j < 2; j++) {
					int64_t idx = (int64_t)s * (ESB_SLICE_SAMPLES / 2) + 2 * b + j;
					double ph = pi2 * (f_ch36 / fs) * (double)idx;
					int i0 = 600 + (int)llround(200.0 * cos(ph));
					int q0 = -400 + (int)llround(200.0 * sin(ph));
					int i1 = -700 + (int)llround(200.0 * cos(ph));
					int q1 = 500 + (int)llround(200.0 * sin(ph));
					wd[4 * b + j]     = pack_raw14_word(i0, q0);
					wd[4 * b + 2 + j] = pack_raw14_word(i1, q1);
				}
			}
		}
		int n_p0 = esb_ddc_extract_dual(dd, 36, nf0, nf1, ESB_DDC_PATH0, 0, 0, 0, 0, out_a, 4096, &st_a);
		int n_p1 = esb_ddc_extract_dual(dd, 36, nf0, nf1, ESB_DDC_PATH1, 0, 0, 0, 0, out_b, 4096, &st_b);
		assert(n_p0 > 1000 && n_p1 > 1000);
		double m0_min = 1e9, m0_max = 0.0, m1_min = 1e9, m1_max = 0.0;
		for (int i = 200; i < n_p0 - 200; i++) {
			double m0 = hypot((double)crealf(out_a[i]), (double)cimagf(out_a[i]));
			double m1 = hypot((double)crealf(out_b[i]), (double)cimagf(out_b[i]));
			if (m0 < m0_min) m0_min = m0;
			if (m0 > m0_max) m0_max = m0;
			if (m1 < m1_min) m1_min = m1;
			if (m1 > m1_max) m1_max = m1;
		}
		/* Pure 200-LSB tone at +0.5 MHz must have flat envelope (~180..220); uncancelled 1300-LSB
		 * DC beat would swing wildly between 0 and >1000! */
		assert(m0_min > 150.0 && m0_max < 260.0);
		assert(m1_min > 150.0 && m1_max < 260.0);
	}

	esb_ddc_free(ds);
	esb_ddc_free(dd);
	free(ctrl);
	free(slices_s);
	free(slices_d);
	printf("OK mean_mag=%.1f oob_mag=%.2f\n", mean_mag, oob_mag);
	return 0;
}
'''
        src = self.tmp / 'ddc_80m_check.c'
        exe = self.tmp / 'ddc_80m_check'
        src.write_text(c_src, encoding='utf-8')
        r = subprocess.run(
            [CC, '-std=c11', '-D_GNU_SOURCE', '-Os', '-Wall', '-Wextra', '-Werror',
             '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             f'-I{ESB_SRC}', f'-I{ROOT / "services/common/src"}',
             str(src), str(ESB_SRC / 'esb_ddc.c'),
             '-o', str(exe), '-lm'],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, f'esb_ddc compile failed:\n{r.stderr}')
        rr = subprocess.run([str(exe)], capture_output=True, text=True)
        self.assertEqual(rr.returncode, 0, f'esb_ddc ASan/UBSan run failed:\n{rr.stderr}')
        self.assertIn('OK ', rr.stdout)

    def test_live_3node_esb_partition_2x_ism_div_plus_1x_oob(self):
        p1, p2, p3 = _free_udp_ports(3)
        n1 = self._spawn_mesh_node('aa01', '02:00:00:00:33:01', p1, [p2, p3], esb_relay_port=0)
        n2 = self._spawn_mesh_node('aa02', '02:00:00:00:33:02', p2, [p1, p3], esb_relay_port=0)
        n3 = self._spawn_mesh_node('aa03', '02:00:00:00:33:03', p3, [p1, p2], esb_relay_port=0)

        def three_converged():
            states = [json.loads(_http_req(n['http_port'], 'GET', '/api/state')[2]) for n in (n1, n2, n3)]
            if all(s.get('cluster_size') == 3 and len(s.get('partitions', [])) == 3 for s in states):
                return states
            return None

        states = _wait_until(three_converged, timeout=6.0, msg='3-node ESB cluster did not converge')
        for s in states:
            by_id = {p['node_id']: p for p in s['partitions']}
            self.assertEqual(by_id['aa01']['band_mode'], 'ism-div')
            self.assertEqual(by_id['aa01']['freq_start_mhz'], 2400)
            self.assertEqual(by_id['aa01']['freq_end_mhz'], 2469)
            self.assertEqual(by_id['aa01']['lo_khz'], 2433500)
            self.assertEqual(by_id['aa01']['filter_mhz'], 80)

            self.assertEqual(by_id['aa02']['band_mode'], 'ism-div')
            self.assertEqual(by_id['aa02']['freq_start_mhz'], 2400)
            self.assertEqual(by_id['aa02']['freq_end_mhz'], 2470)
            self.assertEqual(by_id['aa02']['lo_khz'], 2435500)
            self.assertEqual(by_id['aa02']['filter_mhz'], 80)

            self.assertEqual(by_id['aa03']['band_mode'], 'oob')
            self.assertEqual(by_id['aa03']['freq_start_mhz'], 2462)
            self.assertEqual(by_id['aa03']['freq_end_mhz'], 2525)
            self.assertEqual(by_id['aa03']['lo_khz'], 2493500)
            self.assertEqual(by_id['aa03']['filter_mhz'], 80)


# =============================================================================================
# #4 Fleet-Wide Focus Sync
# =============================================================================================

@unittest.skipUnless(sys.platform == 'linux', 'Linux test')
class TestOpt4FleetFocusSync(_MeshClusterMixin, unittest.TestCase):
    def setUp(self):
        self._init_cluster()
        self._http_servers = []

    def tearDown(self):
        # Stop meshd processes BEFORE shutting down mock HTTP servers so no in-flight
        # esb_ctrl retries race against server shutdown.
        self._cleanup_cluster()
        for srv in self._http_servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass

    def _start_mock_esbd_http(self):
        posts = []
        lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(length) if length > 0 else b''
                try:
                    body = json.loads(raw.decode('utf-8'))
                except Exception:
                    body = {'_raw': raw.decode('utf-8', 'replace')}
                with lock:
                    posts.append((self.path, body, time.monotonic()))
                resp = b'{"ok":true}\n'
                wire = (
                    b'HTTP/1.1 200 OK\r\n'
                    b'Content-Type: application/json\r\n'
                    b'Connection: close\r\n'
                    + f'Content-Length: {len(resp)}\r\n\r\n'.encode('ascii')
                    + resp
                )
                try:
                    self.wfile.write(wire)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, fmt, *args):
                pass

        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self._http_servers.append(srv)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, srv.server_address[1], posts, lock

    def test_leader_focus_unfocus_sync_no_pingpong_and_unreachable_esbd_nonblocking(self):
        p1, p2, p3 = _free_udp_ports(3)
        srv_l, port_l, posts_l, lock_l = self._start_mock_esbd_http()
        srv_f, port_f, posts_f, lock_f = self._start_mock_esbd_http()
        # Reserve dead_port with a bind()-only (non-listening) TCP socket held until tearDown:
        # on Linux, connect() to a bound-but-not-listening SOCK_STREAM port returns ECONNREFUSED
        # while preventing any other listener/ephemeral bind from stealing dead_port (zero TOCTOU).
        dead_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.servers.append(dead_sock)
        dead_sock.bind(('127.0.0.1', 0))
        dead_port = dead_sock.getsockname()[1]

        status_l = self.tmp / 'esb-status-leader.json'
        status_f = self.tmp / 'esb-status-follower.json'
        status_l.write_text(json.dumps({'focus': {'active': False, 'addr': '', 'channels': []}}), encoding='utf-8')
        status_f.write_text(json.dumps({'focus': {'active': False, 'addr': '', 'channels': []}}), encoding='utf-8')

        n1 = self._spawn_mesh_node('aa01', '02:00:00:00:44:01', p1, [p2, p3],
                                   esb_relay_port=0, esb_http_port=port_l, esb_status_file=status_l)
        n2 = self._spawn_mesh_node('aa02', '02:00:00:00:44:02', p2, [p1, p3],
                                   esb_relay_port=0, esb_http_port=port_f, esb_status_file=status_f)
        n3 = self._spawn_mesh_node('aa03', '02:00:00:00:44:03', p3, [p1, p2],
                                   esb_relay_port=0, esb_http_port=dead_port, esb_status_file=self.tmp / 'missing.json')

        def cluster_converged():
            try:
                s1 = json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])
                s2 = json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])
                s3 = json.loads(_http_req(n3['http_port'], 'GET', '/api/state')[2])
            except (OSError, http.client.HTTPException):
                return False
            return (s1.get('cluster_size') == 3 and s1.get('is_leader') is True and
                    s2.get('cluster_size') == 3 and s3.get('cluster_size') == 3)

        _wait_until(cluster_converged, msg='3-node focus cluster did not converge')

        # 1. Set focus on leader via POST /api/esb/focus
        st, _, raw = _http_req(n1['http_port'], 'POST', '/api/esb/focus', {
            'focus_addr': 'a1b2c3d4e5',
            'focus_channels': '20,21,22,70',
        })
        self.assertEqual(st, 200, raw)
        res = json.loads(raw)
        self.assertTrue(res['active'])
        self.assertEqual(res['target_addr'], 'a1b2c3d4e5')
        gen1 = res['gen']
        self.assertGreaterEqual(gen1, 1)

        # Verify BOTH leader and follower mock /api/control received exact POST
        _wait_until(lambda: len(posts_l) >= 1 and len(posts_f) >= 1, timeout=3.0,
                    msg='leader/follower /api/control did not receive focus POST')
        with lock_l:
            self.assertEqual(posts_l[0][0], '/api/control')
            self.assertEqual(posts_l[0][1]['focus_addr'], 'a1b2c3d4e5')
            self.assertEqual(posts_l[0][1]['focus_channels'], '20-22,70')
        with lock_f:
            self.assertEqual(posts_f[0][0], '/api/control')
            self.assertEqual(posts_f[0][1]['focus_addr'], 'a1b2c3d4e5')
            self.assertEqual(posts_f[0][1]['focus_channels'], '20-22,70')

        # 2. Wait > 2.2s across multiple 1s W17F rebroadcast ticks -> MUST NOT ping-pong!
        time.sleep(2.3)
        with lock_f:
            self.assertEqual(len(posts_f), 1, f'Ping-pong/duplicate POSTs detected on follower: {posts_f}')
        f_focus = json.loads(_http_req(n2['http_port'], 'GET', '/api/esb/focus')[2])
        self.assertEqual(f_focus['gen'], gen1)
        self.assertEqual(f_focus['target_addr'], 'a1b2c3d4e5')

        # 3. Verify follower 3 with unreachable esbd did NOT stall meshd!
        lat3 = []
        for _ in range(10):
            t0 = time.monotonic()
            st3, _, _ = _http_req(n3['http_port'], 'GET', '/api/state', timeout=3.0)
            lat3.append((time.monotonic() - t0) * 1000.0)
            self.assertEqual(st3, 200)
        lat3_sorted = sorted(lat3)
        self.assertLess(lat3_sorted[len(lat3_sorted) // 2], 150.0,
                        f'Unreachable local esbd stalled meshd (median={lat3_sorted[len(lat3_sorted)//2]:.1f} ms, all={lat3})')
        self.assertLess(lat3_sorted[-1], 1200.0,
                        f'Unreachable local esbd blocked meshd near ESB_CTRL_TIMEOUT_MS ({lat3_sorted[-1]:.1f} ms)')

        # 4. Leader status.json change (simulating user clicking Focus in leader's esb UI) propagates to follower!
        status_l.write_text(json.dumps({
            'focus': {
                'active': True,
                'addr': '1122334455',
                'channels': [5, 6, 7],
            },
        }), encoding='utf-8')
        _wait_until(lambda: len(posts_f) >= 2, timeout=3.0,
                    msg='leader status.json focus change did not propagate to follower')
        with lock_f:
            self.assertEqual(posts_f[1][1]['focus_addr'], '1122334455')
            self.assertEqual(posts_f[1][1]['focus_channels'], '5-7')

        # 5. Unfocus on leader -> propagates empty focus to follower to restore baseline!
        st_u, _, raw_u = _http_req(n1['http_port'], 'POST', '/api/esb/focus', {
            'focus_addr': '',
            'focus_channels': '',
        })
        self.assertEqual(st_u, 200)
        self.assertFalse(json.loads(raw_u)['active'])
        _wait_until(lambda: len(posts_f) >= 3, timeout=3.0,
                    msg='unfocus did not propagate to follower')
        with lock_f:
            self.assertEqual(posts_f[2][1]['focus_addr'], '')
            self.assertEqual(posts_f[2][1]['focus_channels'], '')

        # 6. Tarpit esbd check: replace follower 2's server with a blackhole TCP socket that accepts and never replies!
        srv_f.shutdown()
        srv_f.server_close()
        tarpit = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tarpit.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tarpit.bind(('127.0.0.1', port_f))
        tarpit.listen(4)
        self.servers.append(tarpit)
        accepted = []

        def accept_blackhole():
            tarpit.settimeout(0.3)
            while True:
                try:
                    c, _ = tarpit.accept()
                    accepted.append(c)
                    self.conns.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=accept_blackhole, daemon=True).start()
        _http_req(n1['http_port'], 'POST', '/api/esb/focus', {'focus_addr': 'AABBCCDDEE', 'focus_channels': '40'})
        _wait_until(lambda: len(accepted) >= 1, timeout=2.0, msg='follower did not attempt connect to tarpit')
        # While HTTP client is stuck waiting for reply on tarpit (1.5s timeout), meshd MUST stay 100% responsive!
        lat2 = []
        for _ in range(8):
            t0 = time.monotonic()
            st2, _, _ = _http_req(n2['http_port'], 'GET', '/api/state', timeout=3.0)
            lat2.append((time.monotonic() - t0) * 1000.0)
            self.assertEqual(st2, 200)
        lat2_sorted = sorted(lat2)
        self.assertLess(lat2_sorted[len(lat2_sorted) // 2], 150.0,
                        f'Tarpit esbd stalled follower meshd (median={lat2_sorted[len(lat2_sorted)//2]:.1f} ms, all={lat2})')
        self.assertLess(lat2_sorted[-1], 1200.0,
                        f'Tarpit esbd blocked follower meshd near ESB_CTRL_TIMEOUT_MS ({lat2_sorted[-1]:.1f} ms)')

    def test_leader_failover_gen1_focus_does_not_collide_on_follower(self):
        """Regression for #188/#189: Leader A focuses with gen=1, then fails over to Leader B
        which focuses a new target with gen=1; Follower C MUST still push Leader B's gen=1 focus."""
        p1, p2, p3 = _free_udp_ports(3)
        _, port_a, _, _ = self._start_mock_esbd_http()
        _, port_b, _, _ = self._start_mock_esbd_http()
        _, port_c, posts_c, lock_c = self._start_mock_esbd_http()

        n1 = self._spawn_mesh_node('aa01', '02:00:00:00:45:01', p1, [p2, p3],
                                   esb_relay_port=0, esb_http_port=port_a, esb_status_file=self.tmp / 'st_a.json')
        n2 = self._spawn_mesh_node('aa02', '02:00:00:00:45:02', p2, [p1, p3],
                                   esb_relay_port=0, esb_http_port=port_b, esb_status_file=self.tmp / 'st_b.json')
        n3 = self._spawn_mesh_node('aa03', '02:00:00:00:45:03', p3, [p1, p2],
                                   esb_relay_port=0, esb_http_port=port_c, esb_status_file=self.tmp / 'st_c.json')

        _wait_until(lambda: (json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('is_leader') is True and
                             json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 3 and
                             json.loads(_http_req(n3['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 3),
                    msg='3-node failover cluster did not converge')

        # First trigger local focus on follower C (applied ticket 1, raw gen=1),
        # then Leader A focuses with raw gen=1 (different target) -> proves no gen=1 collision!
        st0, _, _ = _http_req(n3['http_port'], 'POST', '/api/esb/focus', {'focus_addr': '9999888877', 'focus_channels': '5'})
        self.assertEqual(st0, 200)
        _wait_until(lambda: len(posts_c) >= 1, timeout=3.0, msg='follower C did not apply local gen=1')
        with lock_c:
            self.assertEqual(posts_c[0][1]['focus_addr'], '9999888877')

        # Leader A focuses with gen=1 (same raw gen=1 as follower C's local focus!)
        st, _, raw = _http_req(n1['http_port'], 'POST', '/api/esb/focus', {'focus_addr': '1111222233', 'focus_channels': '10'})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['gen'], 1)
        _wait_until(lambda: len(posts_c) >= 2, timeout=3.0, msg='follower C did not receive Leader A gen=1 after local gen=1')
        with lock_c:
            self.assertEqual(posts_c[1][1]['focus_addr'], '1111222233')

        # Kill Leader A -> aa02 becomes new Leader B!
        n1['proc'].terminate()
        n1['proc'].wait(timeout=3)
        _wait_until(lambda: (json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('is_leader') is True and
                             json.loads(_http_req(n3['http_port'], 'GET', '/api/state')[2]).get('leader', {}).get('node_id') == 'aa02'),
                    timeout=5.0, msg='aa02 did not take over leadership')

        # Leader B focuses a DIFFERENT target -> Follower C MUST receive it cleanly after failover!
        st2, _, _ = _http_req(n2['http_port'], 'POST', '/api/esb/focus', {'focus_addr': '4444555566', 'focus_channels': '65'})
        self.assertEqual(st2, 200)
        _wait_until(lambda: len(posts_c) >= 3, timeout=3.0, msg='follower C did not receive Leader B focus after failover')
        with lock_c:
            self.assertEqual(posts_c[2][1]['focus_addr'], '4444555566')
            self.assertEqual(posts_c[2][1]['focus_channels'], '65')


# =============================================================================================
# #5 Tighter Cross-Node RF Timestamp Calibration
# =============================================================================================

@unittest.skipUnless(sys.platform == 'linux', 'Linux test')
class TestOpt5TighterRfTimestampCal(unittest.TestCase):
    @unittest.skipUnless(CC, 'no C compiler')
    def test_rf_ts_calibration_50ms_350ms_zero_and_large_skew_under_asan(self):
        c_src = r'''
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "federate.h"

static struct mesh_esb_pkt mk_pkt(const char *nid, uint8_t ch, const char *addr,
				  uint8_t pid, uint16_t crc, int8_t rssi,
				  uint64_t ts_ms, uint64_t rf_ts_us, uint8_t seq_b)
{
	struct mesh_esb_pkt p;
	memset(&p, 0, sizeof(p));
	snprintf(p.node_id, sizeof(p.node_id), "%s", nid);
	snprintf(p.addr_hex, sizeof(p.addr_hex), "%s", addr);
	p.channel = ch;
	p.pid = pid;
	p.crc = crc;
	p.rssi_dbm = rssi;
	p.flags = 0x13;
	p.rate_code = 2;
	p.payload_len = 4;
	p.payload[0] = seq_b;
	p.payload[1] = 0xaa;
	p.payload[2] = 0xbb;
	p.payload[3] = 0xcc;
	p.ts_ms = ts_ms;
	p.rf_ts_us = rf_ts_us;
	return p;
}

static void check_skew_case(int64_t skew_us, const char *peer_id)
{
	struct mesh_federate *f = calloc(1, sizeof(*f));
	assert(f != NULL);
	mesh_fed_init(f);

	const uint64_t base_us = 1700000000000000ull; /* synthetic epoch us */
	const uint64_t wall_ms = 1000000ull;

	/* 1. Exact cross-node duplicate: leader at base_us, peer at base_us - skew_us */
	struct mesh_esb_pkt p_loc = mk_pkt("lead", 66, "AABBCCDDEE", 1, 0x1234, -65,
					   wall_ms, base_us, 1);
	struct mesh_esb_pkt p_peer = mk_pkt(peer_id, 66, "AABBCCDDEE", 1, 0x1234, -60,
					    wall_ms + 5, (uint64_t)((int64_t)base_us - skew_us), 1);
	struct mesh_esb_pkt out;

	assert(mesh_fed_ingest_esb_ex(f, &p_loc, 1, &out) == 1);
	/* Duplicate drops cleanly AND locks rf_off_us immediately to exact skew */
	assert(mesh_fed_ingest_esb_ex(f, &p_peer, 0, &out) == 0);

	/* 2. Next UNIQUE packet from peer (e.g. OOB ch 100) must align to < 1 ms (exact 0 us here!) */
	uint64_t true_rf2 = base_us + 250000ull;
	struct mesh_esb_pkt p_oob = mk_pkt(peer_id, 100, "1122334455", 2, 0x5678, -58,
					   wall_ms + 250, (uint64_t)((int64_t)true_rf2 - skew_us), 2);
	assert(mesh_fed_ingest_esb_ex(f, &p_oob, 0, &out) == 1);
	int64_t err_us = (int64_t)(out.rf_ts_us - true_rf2);
	assert(err_us >= -1000 && err_us <= 1000);
	assert(err_us == 0);

	/* 3. Small drift (+160 us) smoothed smoothly via rounded delta/8 without jump */
	uint64_t true_rf3 = base_us + 500000ull;
	struct mesh_esb_pkt p_loc3 = mk_pkt("lead", 66, "AABBCCDDEE", 3, 0x1235, -65,
					    wall_ms + 500, true_rf3, 3);
	struct mesh_esb_pkt p_peer3 = mk_pkt(peer_id, 66, "AABBCCDDEE", 3, 0x1235, -60,
					     wall_ms + 504, (uint64_t)((int64_t)true_rf3 - (skew_us + 160)), 3);
	assert(mesh_fed_ingest_esb_ex(f, &p_loc3, 1, &out) == 1);
	assert(mesh_fed_ingest_esb_ex(f, &p_peer3, 0, &out) == 0);

	uint64_t true_rf4 = base_us + 600000ull;
	struct mesh_esb_pkt p_oob4 = mk_pkt(peer_id, 101, "1122334455", 0, 0x5679, -58,
					    wall_ms + 600, (uint64_t)((int64_t)true_rf4 - (skew_us + 160)), 4);
	assert(mesh_fed_ingest_esb_ex(f, &p_oob4, 0, &out) == 1);
	/* Adjusted offset moved by (160+4)/8 = +20 us -> remaining err is -140 us (well < 1 ms) */
	int64_t err4 = (int64_t)(out.rf_ts_us - true_rf4);
	assert(err4 == -140);

	/* 4. Cross-node ARQ retransmits (25-65 ms later, inside 400 ms arrival window) MUST pass
	 * through (not deduped) AND NEVER poison locked rf_off_us! */
	for (int k = 0; k < 10; k++) {
		uint64_t t_orig = base_us + 1000000ull + (uint64_t)k * 100000ull;
		uint64_t arq_delay_us = 25000ull + (uint64_t)(k % 4) * 12000ull; /* 25..61 ms */
		uint16_t crc = (uint16_t)(0x4000u + k);
		struct mesh_esb_pkt pl = mk_pkt("lead", 23, "AABBCCDDEE", (uint8_t)(k & 3), crc, -68,
						wall_ms + 1000 + (uint64_t)k * 100, t_orig, (uint8_t)(20 + k));
		struct mesh_esb_pkt parq = mk_pkt(peer_id, 23, "AABBCCDDEE", (uint8_t)(k & 3), crc, -62,
						  wall_ms + 1000 + (uint64_t)k * 100 + arq_delay_us / 1000ull,
						  (uint64_t)((int64_t)(t_orig + arq_delay_us) - (skew_us + 160)),
						  (uint8_t)(20 + k));
		assert(mesh_fed_ingest_esb_ex(f, &pl, 1, &out) == 1);
		assert(mesh_fed_ingest_esb_ex(f, &parq, 0, &out) == 1); /* ARQ passes through! */
	}
	uint64_t true_rf5 = base_us + 2500000ull;
	struct mesh_esb_pkt p_chk = mk_pkt(peer_id, 102, "1122334455", 1, 0x567a, -58,
					   wall_ms + 2500, (uint64_t)((int64_t)true_rf5 - (skew_us + 160)), 99);
	assert(mesh_fed_ingest_esb_ex(f, &p_chk, 0, &out) == 1);
	assert((int64_t)(out.rf_ts_us - true_rf5) == -140); /* Exact unchanged locked offset! */

	/* 5. Lagging duplicate arriving 300 ms late (<= 400 ms window) with matching calibrated RF ts dedups cleanly */
	uint64_t true_rf6 = base_us + 3000000ull;
	struct mesh_esb_pkt pl6 = mk_pkt("lead", 26, "AABBCCDDEE", 2, 0x7777, -70,
					 wall_ms + 3000, true_rf6, 77);
	struct mesh_esb_pkt pp6 = mk_pkt(peer_id, 26, "AABBCCDDEE", 2, 0x7777, -64,
					 wall_ms + 3300, (uint64_t)((int64_t)true_rf6 - (skew_us + 160)), 77);
	assert(mesh_fed_ingest_esb_ex(f, &pl6, 1, &out) == 1);
	assert(mesh_fed_ingest_esb_ex(f, &pp6, 0, &out) == 0);

	free(f);
}

int main(void)
{
	/* Required skew cases: +-50 ms, +-350 ms, +-12.345 s (>5s), and RTC-less multi-year offset */
	check_skew_case(+50000ll, "p50p");
	check_skew_case(-50000ll, "p50n");
	check_skew_case(+350000ll, "p350p");
	check_skew_case(-350000ll, "p350n");
	check_skew_case(+12345000ll, "p12s");
	check_skew_case(-8000000ll, "p8sn");
	check_skew_case(+1699999900000000ll, "prtc");

	/* Zero-skew and sub-1ms GPS-synced skew (+-25 us, +-400 us): deadband preserves raw rf_ts_us! */
	{
		struct mesh_federate *f = calloc(1, sizeof(*f));
		assert(f != NULL);
		mesh_fed_init(f);
		const uint64_t base_us = 1700000000000000ull;
		struct mesh_esb_pkt out;
		struct mesh_esb_pkt pl = mk_pkt("lead", 66, "AABBCCDDEE", 0, 0xaaaa, -65, 2000000, base_us, 1);
		struct mesh_esb_pkt pp = mk_pkt("gps1", 66, "AABBCCDDEE", 0, 0xaaaa, -60, 2000002, base_us - 400ull, 1);
		assert(mesh_fed_ingest_esb_ex(f, &pl, 1, &out) == 1);
		assert(mesh_fed_ingest_esb_ex(f, &pp, 0, &out) == 0);
		/* Subsequent unique packet keeps exact raw timestamp (deadband didn't lock) */
		struct mesh_esb_pkt pu = mk_pkt("gps1", 100, "1122334455", 1, 0xbbbb, -60, 2000100, base_us + 99999ull, 2);
		assert(mesh_fed_ingest_esb_ex(f, &pu, 0, &out) == 1);
		assert(out.rf_ts_us == base_us + 99999ull);
		free(f);
	}
	printf("OK\n");
	return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='w1700k-opt5-') as td:
            src = Path(td) / 'opt5_check.c'
            exe = Path(td) / 'opt5_check'
            src.write_text(c_src, encoding='utf-8')
            r = subprocess.run(
                [CC, '-std=c11', '-D_GNU_SOURCE', '-Os', '-Wall', '-Wextra', '-Werror',
                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                 f'-I{MESH_SRC}', str(src), str(MESH_SRC / 'federate.c'),
                 str(MESH_SRC / 'proto.c'), str(MESH_SRC / 'crypto.c'),
                 str(MESH_SRC / 'trilat.c'),
                 '-o', str(exe), '-lm'],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, f'federate compile failed:\n{r.stderr}')
            rr = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(rr.returncode, 0, f'federate ASan/UBSan failed:\n{rr.stderr}')
            self.assertIn('OK', rr.stdout)


# =============================================================================================
# #6 Follower Access to Leader Merged ESB Stream (TCP relay + slow-client eviction + esb-video)
# =============================================================================================

@unittest.skipUnless(sys.platform == 'linux', 'Linux test')
class TestOpt6FollowerMergedStream(_MeshClusterMixin, unittest.TestCase):
    def setUp(self):
        self._init_cluster()

    def tearDown(self):
        self._cleanup_cluster()

    def test_leader_tcp_relay_slow_client_eviction_and_esb_video_follower_promote_fallback(self):
        p1, p2 = _free_udp_ports(2)
        relay_port = _free_tcp_port()
        in1 = self.tmp / 'in1.sock'
        in2 = self.tmp / 'in2.sock'
        loc_esbv_sock = self.tmp / 'follower-esb.sock'
        missing_mesh_sock = self.tmp / 'no-local-mesh.sock'

        _, conns1, ev1 = self._make_mock_esb_sock(in1)
        _, conns2, ev2 = self._make_mock_esb_sock(in2)
        _, loc_conns, loc_ev = self._make_mock_esb_sock(loc_esbv_sock)

        n1 = self._spawn_mesh_node('aa01', '02:00:00:00:66:01', p1, [p2],
                                   esb_in_sock=in1, esb_relay_port=relay_port)
        n2 = self._spawn_mesh_node('aa02', '02:00:00:00:66:02', p2, [p1],
                                   esb_in_sock=in2, esb_relay_port=relay_port)

        exp_ep = f'127.0.0.1:{relay_port}'

        def tcp_advertised():
            if not (n1['state_file'].exists() and n2['state_file'].exists()):
                return None
            try:
                s1 = json.loads(n1['state_file'].read_text(encoding='utf-8'))
                s2 = json.loads(n2['state_file'].read_text(encoding='utf-8'))
            except Exception:
                return None
            if (s1.get('cluster_size') == 2 and s1.get('is_leader') is True and
                    s2.get('is_leader') is False and
                    s1.get('merged_tcp_endpoint') == exp_ep and
                    s2.get('merged_tcp_endpoint') == exp_ep):
                return (s1, s2)
            return None

        _wait_until(tcp_advertised, timeout=6.0, msg='merged_tcp_endpoint not advertised in leader & follower state.json')
        self.assertTrue(ev1.wait(timeout=4.0))
        self.assertTrue(ev2.wait(timeout=4.0))

        # Check /api/esb and /api/esb/federation endpoints
        esb_l = json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])
        esb_f = json.loads(_http_req(n2['http_port'], 'GET', '/api/esb/federation')[2])
        self.assertTrue(esb_l['is_leader'])
        self.assertEqual(esb_l['merged_tcp_endpoint'], exp_ep)
        self.assertFalse(esb_f['is_leader'])
        self.assertEqual(esb_f['merged_tcp_endpoint'], exp_ep)

        # 1. Connect healthy TCP client to leader relay -> verify DLT_USER0 header & merged stream
        tcp_good = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conns.append(tcp_good)
        tcp_good.connect(('127.0.0.1', relay_port))
        self.assertEqual(_recv_exact(tcp_good, 24, timeout=2.0), _pcap_global_hdr())

        ts_base = int(time.time())
        conns1[0].sendall(_pcap_esb_record(10, b'\xaa\x00\x00\x00\x01', 0, 0x1111, -55, b'FROM_LEAD', ts_sec=ts_base, ts_usec=100))
        conns2[0].sendall(_pcap_esb_record(90, b'\xbb\x00\x00\x00\x02', 1, 0x2222, -57, b'FROM_FOLL', ts_sec=ts_base, ts_usec=200))
        got = []
        rem = b''
        tcp_good.settimeout(1.0)
        deadline = time.monotonic() + 3.0
        while len(got) < 2 and time.monotonic() < deadline:
            parsed, rem = _parse_pcap_records(rem + tcp_good.recv(4096))
            got.extend(parsed)
        self.assertEqual({r['payload'] for r in got}, {b'FROM_LEAD', b'FROM_FOLL'})

        # 2. Slow-client eviction: connect a non-reading TCP client with tiny SO_RCVBUF, pump burst -> evicted cleanly!
        tcp_slow = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conns.append(tcp_slow)
        tcp_slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        tcp_slow.connect(('127.0.0.1', relay_port))
        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2]).get('tcp_clients') == 2,
                    timeout=2.0, msg='slow tcp client not registered')

        # Drain tcp_good in background while pumping unique packets to overflow tcp_slow's send+outbuf
        good_rx_count = [0]
        stop_drain = threading.Event()

        def drain_good():
            rrem = b''
            tcp_good.settimeout(0.2)
            while not stop_drain.is_set():
                try:
                    ch = tcp_good.recv(32768)
                    if not ch:
                        break
                    recs, rrem = _parse_pcap_records(rrem + ch)
                    good_rx_count[0] += len(recs)
                except socket.timeout:
                    continue
                except OSError:
                    break

        tdrain = threading.Thread(target=drain_good, daemon=True)
        tdrain.start()
        try:
            # Each 32B ESB PCAP record is 66B; ESB_SOCK_BUF_BYTES is 2 MiB (kernel ~4 MiB + 64 KiB outbuf),
            # so pump up to ~12 MiB of unique packets until tcp_slow's send+outbuf overflows and evicts cleanly.
            evicted = False
            for batch in range(150):
                blk = bytearray()
                for j in range(1500):
                    idx = batch * 1500 + j
                    blk += _pcap_esb_record(
                        (idx % 60) + 1,
                        struct.pack('>I', idx) + b'\xee',
                        idx & 3, (idx + 1) & 0xffff, -60,
                        payload=bytes([idx & 0xff]) * 32,
                        ts_sec=ts_base + 10 + batch, ts_usec=j * 10,
                    )
                conns1[0].sendall(bytes(blk))
                time.sleep(0.02)
                tc = json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2]).get('tcp_clients')
                if tc == 1:
                    evicted = True
                    break
            self.assertTrue(evicted, 'Slow TCP relay client was not evicted after buffer overflow!')
            self.assertGreater(good_rx_count[0], 400, 'Healthy TCP client stopped receiving during slow-client eviction!')
        finally:
            stop_drain.set()
            tdrain.join(timeout=2.0)
            tcp_good.close()
            tcp_slow.close()

        # 3. Follower w1700k-esb-videod auto-promotion from local /tmp/esb.sock -> leader TCP relay,
        #    live ESB video decode over TCP relay, and clean fallback to local /tmp/esb.sock when leader drops!
        esbv_http = _free_tcp_port()
        esbv_status = self.tmp / 'esbv-status.json'
        env = os.environ.copy()
        env['W1700K_ESB_LOCAL_SOCK'] = str(loc_esbv_sock)
        env['W1700K_ESB_MESH_SOCK'] = str(missing_mesh_sock)
        env['W1700K_MESH_STATE'] = str(n2['state_file'])

        esbv = subprocess.Popen(
            [str(ESBV_BIN), '-listen', f'127.0.0.1:{esbv_http}',
             '-source', f'unix://{loc_esbv_sock}', '-status-file', str(esbv_status)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        )
        self.procs.append(esbv)

        def on_leader_tcp():
            try:
                st, _, raw = _http_req(esbv_http, 'GET', '/api/snapshot', timeout=1.0)
                if st != 200:
                    return None
                d = json.loads(raw)
                src = d.get('source', {})
                if (src.get('connected') and src.get('mode') == 'tcp' and
                        src.get('address') == f'tcp://{exp_ep}'):
                    return d
            except Exception:
                return None
            return None

        _wait_until(on_leader_tcp, timeout=6.0,
                    msg='follower esb-videod did not promote to leader merged_tcp_endpoint')

        # Inject a complete synthetic video JPEG frame + trailing +0.1s flush packet via follower's local ESB
        # -> W17E v3 -> leader TCP -> esb-videod (pushing EOI past the 35ms reorder window)!
        vid_frames = esbv_oracle.build_synthetic_video_frames()
        vid_pcap = bytearray(esbv_oracle.build_pcap_stream(vid_frames, base_ts=float(ts_base + 100), step_s=0.0005))
        tail_hdr = bytes([
            0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
        ])
        tail_frame = tail_hdr + bytes([200, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27)
        vid_pcap += struct.pack('<IIII', ts_base + 101, 0, len(tail_frame), len(tail_frame)) + tail_frame
        conns2[0].sendall(bytes(vid_pcap[24:]))  # skip 24B PCAP global hdr already sent on connect

        def decoded_video():
            d = json.loads(_http_req(esbv_http, 'GET', '/api/snapshot', timeout=1.0)[2])
            total_f = sum(v.get('frames_decoded', 0) for v in d.get('video', {}).values())
            if d.get('stats', {}).get('matched_packets', 0) >= 20 and total_f >= 1:
                return (d, total_f)
            return None

        _, total_f = _wait_until(decoded_video, timeout=5.0,
                                 msg='follower esb-videod did not decode video over leader TCP relay')
        self.assertGreaterEqual(total_f, 1)

        # Now kill leader meshd -> leader TCP relay drops -> esb-videod MUST fall back cleanly to local unix sock!
        n1['proc'].terminate()
        n1['proc'].wait(timeout=3)

        def back_on_local_unix():
            try:
                st, _, raw = _http_req(esbv_http, 'GET', '/api/snapshot', timeout=1.0)
                if st != 200:
                    return None
                d = json.loads(raw)
                src = d.get('source', {})
                if (src.get('connected') and src.get('mode') == 'unix' and
                        str(loc_esbv_sock) in src.get('address', '')):
                    return d
            except Exception:
                return None
            return None

        _wait_until(back_on_local_unix, timeout=5.0,
                    msg='follower esb-videod did not fall back to local unix socket after leader drop')

    def test_esbv_source_ssrf_and_nested_is_leader_guards(self):
        loc_sock = self.tmp / 'ssrf-loc.sock'
        _, _, loc_ev = self._make_mock_esb_sock(loc_sock)
        # Start a local TCP listener on 127.0.0.1 to verify nested-peers trick vs genuine follower
        tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_srv.bind(('127.0.0.1', 0))
        tcp_srv.listen(4)
        self.servers.append(tcp_srv)
        tcp_port = tcp_srv.getsockname()[1]
        tcp_hits = []

        def accept_tcp():
            tcp_srv.settimeout(0.2)
            while True:
                try:
                    c, _ = tcp_srv.accept()
                    c.sendall(_pcap_global_hdr())
                    tcp_hits.append(c)
                    self.conns.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=accept_tcp, daemon=True).start()

        state_f = self.tmp / 'ssrf-state.json'
        esbv_http = _free_tcp_port()
        env = os.environ.copy()
        env['W1700K_ESB_LOCAL_SOCK'] = str(loc_sock)
        env['W1700K_ESB_MESH_SOCK'] = str(self.tmp / 'no-mesh.sock')
        env['W1700K_MESH_STATE'] = str(state_f)

        # Bad/rejected cases: public IP, DNS hostname, privileged port, 0.0.0.0, and top-level is_leader=true
        # even when peers[0] has "is_leader": false!
        rejected_states = [
            {'is_leader': False, 'merged_tcp_endpoint': '8.8.8.8:57026'},
            {'is_leader': False, 'merged_tcp_endpoint': 'example.com:57026'},
            {'is_leader': False, 'merged_tcp_endpoint': '127.0.0.1:80'},
            {'is_leader': False, 'merged_tcp_endpoint': '0.0.0.0:57026'},
            {'peers': [{'node_id': 'aa02', 'is_leader': False}], 'is_leader': True,
             'merged_tcp_endpoint': f'127.0.0.1:{tcp_port}'},
        ]
        state_f.write_text(json.dumps(rejected_states[0]), encoding='utf-8')
        esbv = subprocess.Popen(
            [str(ESBV_BIN), '-listen', f'127.0.0.1:{esbv_http}',
             '-source', f'unix://{loc_sock}', '-status-file', str(self.tmp / 'ssrf-st.json')],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        )
        self.procs.append(esbv)
        self.assertTrue(loc_ev.wait(timeout=3.0))

        for bad in rejected_states:
            state_f.write_text(json.dumps(bad), encoding='utf-8')
            time.sleep(0.35)
            d = json.loads(_http_req(esbv_http, 'GET', '/api/snapshot')[2])
            self.assertEqual(d['source']['mode'], 'unix', f'Should NOT have promoted for {bad}: {d["source"]}')
        self.assertEqual(len(tcp_hits), 0, 'Leader TCP listener received unexpected hit from rejected state!')

        # Positive depth-aware JSON check: peers[0] has "is_leader": true BEFORE top-level "is_leader": false -> MUST promote!
        state_f.write_text(
            '{"peers":[{"node_id":"aa01","is_leader":true}],"is_leader":false,'
            f'"merged_tcp_endpoint":"127.0.0.1:{tcp_port}"}}\n',
            encoding='utf-8',
        )
        _wait_until(
            lambda: json.loads(_http_req(esbv_http, 'GET', '/api/snapshot')[2])['source']['mode'] == 'tcp',
            timeout=4.0, msg='Depth-aware JSON parser failed when peers[0].is_leader:true preceded top-level is_leader:false',
        )
        self.assertGreaterEqual(len(tcp_hits), 1)


if __name__ == '__main__':
    unittest.main()
