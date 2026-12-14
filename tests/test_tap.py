# SPDX-License-Identifier: MIT
"""End-to-end and unit tests for T2-21 Inline 1G/10G L2 Network Tap (w1700k-tapd)."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
TAP_BIN = ROOT / 'services/tap/build/host/w1700k-tapd'
TAP_HTML = ROOT / 'services/tap/web/index.html'
TAP_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-tap'


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _wait_for_port_file(path, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.02)
    raise RuntimeError(f'Timed out waiting for port file {path}')


def _wait_http(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1.0)
            conn.request('GET', '/api/status')
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            if resp.status == 200:
                return json.loads(body.decode('utf-8'))
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f'w1700k-tapd on :{port} did not become ready')


def _http_req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3.0)
    hdrs = dict(headers or {})
    if body is not None and isinstance(body, (dict, list)):
        body = json.dumps(body).encode('utf-8')
        hdrs.setdefault('Content-Type', 'application/json')
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    resp_hdrs = dict(resp.getheaders())
    status = resp.status
    conn.close()
    return status, resp_hdrs, raw


def _build_pcapng(frames):
    """Build a standard little-endian PCAPng byte stream from raw Ethernet frames."""
    out = bytearray()
    # SHB (28 bytes)
    out += struct.pack('<IIIHHII', 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, 0xffffffff, 0xffffffff)
    out += struct.pack('<I', 28)
    # IDB (20 bytes, Ethernet linktype=1)
    out += struct.pack('<IIHHII', 0x00000001, 20, 1, 0, 65535, 20)
    ts_us = 1700000000000000
    for fr in frames:
        padded = (len(fr) + 3) & ~3
        tot = 32 + padded
        out += struct.pack('<IIIIIII', 0x00000006, tot, 0, ts_us >> 32, ts_us & 0xffffffff, len(fr), len(fr))
        out += fr
        out += b'\x00' * (padded - len(fr))
        out += struct.pack('<I', tot)
        ts_us += 1000
    return bytes(out)


def _eth(dst, src, etype, payload, vlan=None):
    hdr = bytearray(dst + src)
    if vlan is not None:
        hdr += struct.pack('!HH', 0x8100, vlan)
    hdr += struct.pack('!H', etype)
    return bytes(hdr) + payload


def _make_replay_frames():
    """Create RFC-5737 / locally-administered synthetic frames covering all protocols."""
    frames = []
    sw_mac = bytes.fromhex('02aabb000101')
    cli_mac = bytes.fromhex('02aabb000210')
    spoof_mac = bytes.fromhex('02aabb0099fe')

    # 1. LLDP
    lldp = bytearray()
    lldp += bytes([1 << 1, 7, 4]) + sw_mac
    lldp += bytes([2 << 1, 9, 5]) + b'Gi1/0/48'
    lldp += bytes([3 << 1, 2, 0, 120])
    lldp += bytes([5 << 1, 13]) + b'replay-sw01' + b'.e'
    lldp += bytes([8 << 1, 12, 5, 1, 192, 0, 2, 1, 2, 0, 0, 0, 1, 0])
    lldp += bytes([0, 0])
    frames.append(_eth(bytes.fromhex('0180c200000e'), sw_mac, 0x88cc, bytes(lldp)))

    # 2. ARP normal + ARP spoof on VLAN 30
    arp1 = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 2, cli_mac, bytes([192, 0, 2, 42]),
                       bytes(6), bytes([192, 0, 2, 1]))
    arp2 = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 2, spoof_mac, bytes([192, 0, 2, 42]),
                       bytes(6), bytes([192, 0, 2, 1]))
    frames.append(_eth(b'\xff' * 6, cli_mac, 0x0806, arp1, vlan=30))
    frames.append(_eth(b'\xff' * 6, spoof_mac, 0x0806, arp2, vlan=30))

    # 3. TLS 1.3 ClientHello -> verify exact JA4
    sni = b'replay.example.com'
    sni_ext = struct.pack('!HHHBH', 0x0000, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
    alpn_ext = struct.pack('!HHHB', 0x0010, 5, 3, 2) + b'h2'
    sv_ext = struct.pack('!HHBHH', 0x002b, 5, 4, 0x0304, 0x0303)
    sa_ext = struct.pack('!HHHHH', 0x000d, 6, 4, 0x0403, 0x0804)
    exts = sni_ext + alpn_ext + sv_ext + sa_ext
    ciphers = struct.pack('!HHHH', 0x1a1a, 0x1301, 0x1302, 0xc02f)
    ch_body = (struct.pack('!H', 0x0303) + bytes(32) + b'\x00' +
               struct.pack('!H', len(ciphers)) + ciphers +
               b'\x01\x00' + struct.pack('!H', len(exts)) + exts)
    hs = bytes([0x01, (len(ch_body) >> 16) & 0xff, (len(ch_body) >> 8) & 0xff, len(ch_body) & 0xff]) + ch_body
    tls = struct.pack('!BHH', 0x16, 0x0301, len(hs)) + hs
    tcp = struct.pack('!HHIIBBHHH', 54321, 443, 1, 1, 0x50, 0x18, 65535, 0, 0) + tls
    ip_tot = 20 + len(tcp)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, ip_tot, 1, 0, 64, 6, 0,
                     bytes([192, 0, 2, 42]), bytes([198, 51, 100, 9])) + tcp
    frames.append(_eth(sw_mac, cli_mac, 0x0800, ip, vlan=30))

    ja4_b = hashlib.sha256(b'1301,1302,c02f').hexdigest()[:12]
    ja4_c = hashlib.sha256(b'000d,002b_0403,0804').hexdigest()[:12]
    expected_ja4 = f't13d0304h2_{ja4_b}_{ja4_c}'
    return frames, expected_ja4


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class TapUnitAndE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, str(ROOT / 'services/tap/build.py'), 'host'], check=True)
        assert TAP_BIN.is_file()

    def test_c_harness_asan_ubsan(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'tap_check'
            cmd = [
                'gcc', '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ROOT / "services/tap/src"}',
                str(ROOT / 'tests/tap_check.c'),
                str(ROOT / 'services/tap/src/tap_parse.c'),
                str(ROOT / 'services/tap/src/tap_capture.c'),
                '-o', str(exe),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            self.assertIn('ALL PASS', res.stdout)

    def test_spa_dom_only_and_js_syntax(self):
        html = TAP_HTML.read_text(encoding='utf-8')
        for forbidden in ('innerHTML', 'outerHTML', 'document.write', 'http://', 'https://'):
            self.assertNotIn(forbidden, html, f'forbidden token {forbidden} in SPA')
        self.assertIn('./api/status', html)
        self.assertIn('./api/inventory', html)
        self.assertIn('./api/capture', html)
        self.assertIn('./api/control', html)
        self.assertIn('./events', html)

        m = re.search(r'<script>(.*?)</script>', html, re.S)
        self.assertIsNotNone(m)
        if shutil.which('node'):
            with tempfile.NamedTemporaryFile(suffix='.js', mode='w', encoding='utf-8') as tf:
                tf.write(m.group(1))
                tf.flush()
                subprocess.run(['node', '--check', tf.name], check=True)

    def test_overlay_wrapper_syntax_and_args(self):
        subprocess.run(['sh', '-n', str(TAP_SCRIPT)], check=True)
        env = dict(os.environ, W1700K_TAP_CONF='/nonexistent', W1700K_NETWORK_CONF='/nonexistent')
        res = subprocess.run([str(TAP_SCRIPT), 'args'], env=env, capture_output=True, text=True, check=True)
        lines = res.stdout.splitlines()
        self.assertIn('--port', lines)
        self.assertIn('57033', lines)
        self.assertIn('--iface', lines)
        self.assertIn('eth2,lan4', lines)
        self.assertIn('--captures-dir', lines)
        self.assertIn('/work/captures/tap', lines)

    def test_replay_e2e_inventory_and_ja4(self):
        frames, expected_ja4 = _make_replay_frames()
        port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            pcap_path = Path(td) / 'sample.pcapng'
            pcap_path.write_bytes(_build_pcapng(frames))
            status_path = Path(td) / 'status.json'
            proc = subprocess.Popen(
                [str(TAP_BIN), '--listen', '127.0.0.1', '--port', str(port),
                 '--replay', str(pcap_path), '--captures-dir', str(Path(td) / 'caps'),
                 '--status', str(status_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                st = _wait_http(port)
                self.assertEqual(st['mode'], 'replay')
                self.assertFalse(st['radio_conflict'])
                self.assertIsInstance(st['bridge_supported'], bool)
                self.assertEqual(st['totals']['frames'], 4)
                self.assertEqual(st['totals']['lldp'], 1)
                self.assertEqual(st['totals']['arp_spoof_anomalies'], 1)
                self.assertEqual(st['totals']['tls_client_hello'], 1)

                code, _, raw = _http_req(port, 'GET', '/api/inventory')
                self.assertEqual(code, 200)
                inv = json.loads(raw.decode('utf-8'))
                self.assertEqual(len(inv['switches']), 1)
                self.assertEqual(inv['switches'][0]['port_id'], 'Gi1/0/48')
                self.assertEqual(len(inv['vlans']), 1)
                self.assertEqual(inv['vlans'][0]['vid'], 30)
                self.assertEqual(len(inv['hosts']), 1)
                self.assertEqual(inv['hosts'][0]['spoof_count'], 1)
                self.assertEqual(len(inv['ja4']), 1)
                self.assertEqual(inv['ja4'][0]['ja4'], expected_ja4)
                self.assertEqual(inv['ja4'][0]['sni'], 'replay.example.com')

                # Verify atomic status.json for Hub
                self.assertTrue(status_path.is_file())
                st_file = json.loads(status_path.read_text(encoding='utf-8'))
                self.assertEqual(st_file['state'], 'running')
                self.assertEqual(st_file['port'], port)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_demo_sse_capture_ring_download_delete_and_traversal_400(self):
        port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            cap_dir = Path(td) / 'capring'
            proc = subprocess.Popen(
                [str(TAP_BIN), '--listen', '127.0.0.1', '--port', str(port),
                 '--demo', '--captures-dir', str(cap_dir), '--captures-cap-mb', '4'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                st = _wait_http(port)
                self.assertEqual(st['mode'], 'demo')

                # Root SPA served
                code, hdrs, raw = _http_req(port, 'GET', '/')
                self.assertEqual(code, 200)
                self.assertIn('W1700K L2 Network Tap', raw.decode('utf-8'))

                # SSE stream emits status event
                with socket.create_connection(('127.0.0.1', port), timeout=3.0) as s:
                    s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                    s.settimeout(3.0)
                    buf = b''
                    while b'\n\n' not in buf and len(buf) < 16384:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    self.assertIn(b'text/event-stream', buf)
                    self.assertIn(b'event: status', buf)
                    self.assertIn(b'"radio_conflict":false', buf)

                # Start capture ring, wait for demo batch to write frames, stop capture
                code, _, raw = _http_req(port, 'POST', '/api/capture', {'action': 'start'})
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(raw.decode('utf-8'))['capture']['active'])
                time.sleep(1.3)
                code, _, raw = _http_req(port, 'POST', '/api/capture', {'action': 'stop'})
                self.assertEqual(code, 200)
                cap_state = json.loads(raw.decode('utf-8'))['capture']
                self.assertFalse(cap_state['active'])
                self.assertGreaterEqual(len(cap_state['files']), 1)
                fname = cap_state['files'][0]['name']
                self.assertTrue(fname.endswith('.pcapng'))

                # Download via GET /api/capture/<file> and verify PCAPng SHB magic
                code, _, dl_bytes = _http_req(port, 'GET', f'/api/capture/{fname}')
                self.assertEqual(code, 200)
                self.assertGreater(len(dl_bytes), 48)
                self.assertEqual(dl_bytes[:4], b'\x0a\x0d\x0d\x0a')

                # Download via POST /api/capture {"action":"download","file":...}
                code, _, dl2 = _http_req(port, 'POST', '/api/capture', {'action': 'download', 'file': fname})
                self.assertEqual(code, 200)
                self.assertEqual(dl2, dl_bytes)

                # Path traversal & symlink escape MUST return 400
                (cap_dir / 'sym.pcapng').symlink_to('/etc/hostname')
                for bad_path in (
                    '/api/capture/../../etc/passwd',
                    '/api/capture/%2e%2e%2fetc%2fpasswd',
                    '/api/capture/..%2ffoo.pcapng',
                    '/api/capture/sym.pcapng',
                    '/api/capture?file=../etc/passwd',
                ):
                    code, _, _ = _http_req(port, 'GET', bad_path)
                    self.assertEqual(code, 400, f'expected 400 for {bad_path}, got {code}')

                for bad_body in (
                    {'action': 'delete', 'file': '../etc/passwd'},
                    {'action': 'download', 'file': 'sub/file.pcapng'},
                    {'action': 'delete', 'file': 'not_pcap.txt'},
                ):
                    code, _, _ = _http_req(port, 'POST', '/api/capture', bad_body)
                    self.assertEqual(code, 400, f'expected 400 for {bad_body}, got {code}')

                # Delete valid capture file
                code, _, raw = _http_req(port, 'POST', '/api/capture', {'action': 'delete', 'file': fname})
                self.assertEqual(code, 200)
                self.assertFalse((cap_dir / fname).exists())

                # Regression: rapid same-second start/stop cycles must never fail with 500 EEXIST
                for _ in range(4):
                    c1, _, _ = _http_req(port, 'POST', '/api/capture', {'action': 'start'})
                    self.assertEqual(c1, 200)
                    c2, _, _ = _http_req(port, 'POST', '/api/capture', {'action': 'stop'})
                    self.assertEqual(c2, 200)

                # Control: select_iface (valid & invalid) and reset
                code, _, raw = _http_req(port, 'POST', '/api/control', {'action': 'select_iface', 'ifaces': 'eth2'})
                self.assertEqual(code, 200)
                self.assertEqual([i['name'] for i in json.loads(raw.decode('utf-8'))['ifaces']], ['eth2'])

                code, _, _ = _http_req(port, 'POST', '/api/control', {'action': 'select_iface', 'ifaces': '../bad;if'})
                self.assertEqual(code, 400)

                code, _, raw = _http_req(port, 'POST', '/api/control', {'action': 'reset'})
                self.assertEqual(code, 200)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_hub_svc_tap_proxy_and_visibility(self):
        """Verify Hub hides tap when wrapper is absent and proxies /svc/tap/ when installed."""
        subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'], check=True)
        hub_bin = ROOT / 'services/hub/build/host/w1700k-hubd'
        tap_port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            hub_pf = td_path / 'hub.port'
            hub_no_tap_pf = td_path / 'hub-no-tap.port'
            tap_proc = subprocess.Popen(
                [str(TAP_BIN), '--listen', '127.0.0.1', '--port', str(tap_port),
                 '--demo', '--captures-dir', str(td_path / 'caps')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            hub_proc = None
            hub_no_tap = None
            try:
                _wait_http(tap_port)
                hub_proc = subprocess.Popen(
                    [str(hub_bin), '--listen', '127.0.0.1', '--port', '0',
                     '--port-file', str(hub_pf),
                     '--tap-script', str(TAP_SCRIPT), '--tap-run', str(td_path / 'tap-run'),
                     '--tap-port', str(tap_port),
                     '--state', str(td_path / 'hub-state.json')],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                hub_no_tap = subprocess.Popen(
                    [str(hub_bin), '--listen', '127.0.0.1', '--port', '0',
                     '--port-file', str(hub_no_tap_pf),
                     '--tap-script', '/nonexistent/w1700k-tap',
                     '--state', str(td_path / 'hub-state2.json')],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                hub_port = _wait_for_port_file(hub_pf)
                hub_no_tap_port = _wait_for_port_file(hub_no_tap_pf)
                self.assertNotEqual(hub_no_tap_port, hub_port)
                self.assertIsNone(hub_proc.poll(), 'hub_proc exited unexpectedly')
                self.assertIsNone(hub_no_tap.poll(), 'hub_no_tap exited unexpectedly')
                raw = None
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        code, _, r = _http_req(hub_port, 'GET', '/api/services')
                        if code == 200:
                            raw = r
                            break
                    except OSError:
                        pass
                    time.sleep(0.05)
                self.assertIsNotNone(raw, 'hub did not become ready')
                svcs = json.loads(raw.decode('utf-8'))['services']
                tap_svcs = [s for s in svcs if s['id'] == 'tap']
                self.assertEqual(len(tap_svcs), 1)
                self.assertEqual(tap_svcs[0]['spa_port'], tap_port)

                # Hub reverse proxy /svc/tap/ -> 127.0.0.1:tap_port
                code, _, raw = _http_req(hub_port, 'GET', '/svc/tap/api/status')
                self.assertEqual(code, 200)
                st = json.loads(raw.decode('utf-8'))
                self.assertEqual(st['mode'], 'demo')
                self.assertFalse(st['radio_conflict'])

                # Hub hides tap when wrapper is absent
                raw2 = None
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        code, _, r = _http_req(hub_no_tap_port, 'GET', '/api/services')
                        if code == 200:
                            raw2 = r
                            break
                    except OSError:
                        pass
                    time.sleep(0.05)
                self.assertIsNotNone(raw2, 'hub_no_tap did not become ready')
                svcs2 = json.loads(raw2.decode('utf-8'))['services']
                self.assertEqual([s for s in svcs2 if s['id'] == 'tap'], [])
            finally:
                for p in (hub_no_tap, hub_proc, tap_proc):
                    if p is not None and p.poll() is None:
                        p.terminate()
                for p in (hub_no_tap, hub_proc, tap_proc):
                    if p is not None:
                        try:
                            p.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            p.kill()
                            p.wait(timeout=2)

    def test_full_table_inventory_valid_json_and_http_hardening(self):
        """Regression tests for full-table /api/inventory JSON and HTTP parser hardening."""
        frames = []
        sw_mac = bytes.fromhex('02aabb000101')
        # Fill 256 hosts (ARP), 128 DNS queries, 128 TLS JA4 flows, 64 VLANs, 32 switches
        for i in range(256):
            mac = bytes([0x02, 0xaa, 0xbb, 0x10, (i >> 8) & 0xff, i & 0xff])
            arp = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 2, mac,
                              bytes([192, 0, 2, (i % 250) + 1]) if i < 250 else bytes([198, 51, 100, (i - 249)]),
                              bytes(6), bytes([192, 0, 2, 1]))
            frames.append(_eth(b'\xff' * 6, mac, 0x0806, arp, vlan=(i % 64) + 1))
        for i in range(128):
            mac = bytes([0x02, 0xaa, 0xbb, 0x20, 0, i])
            label = f'host-{i:03d}-longname'.encode('ascii')
            dns = (bytes([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]) +
                   bytes([len(label)]) + label + b'\x07example\x03com\x00\x00\x01\x00\x01')
            udp = struct.pack('!HHHH', 50000 + i, 53, 8 + len(dns), 0) + dns
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                             bytes([192, 0, 2, (i % 250) + 1]), bytes([192, 0, 2, 1])) + udp
            frames.append(_eth(sw_mac, mac, 0x0800, ip))
        for i in range(128):
            mac = bytes([0x02, 0xaa, 0xbb, 0x30, 0, i])
            sni = f'svc-{i:03d}.sub.example.com'.encode('ascii')
            sni_ext = struct.pack('!HHHBH', 0x0000, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
            alpn_ext = struct.pack('!HHHB', 0x0010, 5, 3, 2) + b'h2'
            sv_ext = struct.pack('!HHBHH', 0x002b, 5, 4, 0x0304, 0x0303)
            exts = sni_ext + alpn_ext + sv_ext
            ciphers = struct.pack('!HHH', 0x1301, 0x1302, 0xc02f)
            ch_body = (struct.pack('!H', 0x0303) + bytes(32) + b'\x00' +
                       struct.pack('!H', len(ciphers)) + ciphers +
                       b'\x01\x00' + struct.pack('!H', len(exts)) + exts)
            hs = bytes([0x01, (len(ch_body) >> 16) & 0xff, (len(ch_body) >> 8) & 0xff, len(ch_body) & 0xff]) + ch_body
            tls = struct.pack('!BHH', 0x16, 0x0301, len(hs)) + hs
            tcp = struct.pack('!HHIIBBHHH', 40000 + i, 443, 1, 1, 0x50, 0x18, 65535, 0, 0) + tls
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                             bytes([192, 0, 2, (i % 250) + 1]), bytes([198, 51, 100, 9])) + tcp
            frames.append(_eth(sw_mac, mac, 0x0800, ip))

        port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            pcap_path = Path(td) / 'full.pcapng'
            pcap_path.write_bytes(_build_pcapng(frames))
            proc = subprocess.Popen(
                [str(TAP_BIN), '--listen', '127.0.0.1', '--port', str(port),
                 '--replay', str(pcap_path), '--captures-dir', str(Path(td) / 'caps')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                _wait_http(port)
                # 1. Full tables MUST return valid complete JSON
                code, _, raw = _http_req(port, 'GET', '/api/inventory')
                self.assertEqual(code, 200)
                inv = json.loads(raw.decode('utf-8'))
                self.assertEqual(len(inv['hosts']), 256)
                self.assertEqual(len(inv['vlans']), 64)
                self.assertEqual(len(inv['dns']), 128)
                self.assertEqual(len(inv['ja4']), 128)

                def _raw_http(payload, half_close=False):
                    with socket.create_connection(('127.0.0.1', port), timeout=3.0) as s:
                        s.sendall(payload)
                        if half_close:
                            s.shutdown(socket.SHUT_WR)
                        chunks = []
                        while True:
                            d = s.recv(4096)
                            if not d:
                                break
                            chunks.append(d)
                        return b''.join(chunks)

                # 2. Zero-header HTTP/1.1 request must succeed (200 OK)
                r0 = _raw_http(b'GET /api/status HTTP/1.1\r\n\r\n')
                self.assertTrue(r0.startswith(b'HTTP/1.1 200 OK\r\n'), r0[:80])
                json.loads(r0.split(b'\r\n\r\n', 1)[1].decode('utf-8'))

                # 3. Half-closed client (POLLIN+POLLHUP) must still receive full response
                rh = _raw_http(b'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n', half_close=True)
                self.assertTrue(rh.startswith(b'HTTP/1.1 200 OK\r\n'), rh[:80])
                json.loads(rh.split(b'\r\n\r\n', 1)[1].decode('utf-8'))

                # 4. Trailing garbage in Content-Length -> 400 Bad Request
                rb1 = _raw_http(b'POST /api/control HTTP/1.1\r\nContent-Length: 5 abc\r\n\r\nhello')
                self.assertTrue(rb1.startswith(b'HTTP/1.1 400 '), rb1[:80])

                # 5. Duplicate Content-Length headers -> 400 Bad Request
                rb2 = _raw_http(b'POST /api/control HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}')
                self.assertTrue(rb2.startswith(b'HTTP/1.1 400 '), rb2[:80])

                # 6. Empty Content-Length header -> 400 Bad Request
                rb3 = _raw_http(b'POST /api/control HTTP/1.1\r\nContent-Length:\r\n\r\n')
                self.assertTrue(rb3.startswith(b'HTTP/1.1 400 '), rb3[:80])

                # 7. Oversized headers+body (> req buf) -> immediate 413 Payload Too Large
                rb4 = _raw_http(
                    b'POST /api/control HTTP/1.1\r\nX-Pad: ' + (b'A' * 3000) +
                    b'\r\nContent-Length: 1800\r\n\r\n'
                )
                self.assertTrue(rb4.startswith(b'HTTP/1.1 413 '), rb4[:80])

                # 8. Enabling demo during replay mode -> 409 Conflict
                code_d, _, _ = _http_req(port, 'POST', '/api/control', {'action': 'demo', 'enable': True})
                self.assertEqual(code_d, 409)

                # 9. Slot reuse + 0-byte connect/EOF MUST NOT replay prior POST /api/control reset!
                # First confirm frames == 512 from replay
                _, _, st_before = _http_req(port, 'GET', '/api/status')
                self.assertEqual(json.loads(st_before)['totals']['frames'], 512)
                # Send a POST /api/capture stop (safe POST) then immediately open 0-byte EOF connections
                code_p, _, _ = _http_req(port, 'POST', '/api/control', {'action': 'reset'})
                self.assertEqual(code_p, 200)
                # Verify 0-byte connect+EOF receives empty response (not replayed HTTP 200 from stale c->req)
                for _ in range(4):
                    with socket.create_connection(('127.0.0.1', port), timeout=3.0) as s:
                        s.shutdown(socket.SHUT_WR)
                        got = s.recv(4096)
                        self.assertEqual(got, b'', f'stale request replayed on 0-byte EOF: {got[:80]!r}')
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_invalid_listen_addr_fails_fast(self):
        """Invalid --listen IPv4 address MUST fail fast instead of falling back to 0.0.0.0."""
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run(
                [str(TAP_BIN), '--listen', '999.999.999.999', '--port', str(_free_port()),
                 '--demo', '--captures-dir', str(Path(td) / 'caps')],
                capture_output=True, text=True, timeout=5,
            )
            self.assertNotEqual(res.returncode, 0, 'invalid --listen must fail fast')


if __name__ == '__main__':
    unittest.main()
