# SPDX-License-Identifier: MIT
"""Automated host tests for Automatic Mesh A-GNSS Time & Position Aiding
($PAIR590 + $PAIR600) in w1700k-gpsd.

All coordinates, timestamps, node IDs, and endpoints are strictly synthetic
(37.4220, -122.0841, 15.0 m, 127.0.0.1) — zero private data.
"""
import functools
import http.client
import http.server
import json
import os
import pty
import select
import shutil
import socket
import subprocess
import tempfile
import termios
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GPSD_BIN = Path(os.environ.get('W1700K_GPSD_BIN', str(ROOT / 'services/gps/build/host/w1700k-gpsd')))

SYNTH_LAT = 37.4220
SYNTH_LON = -122.0841
SYNTH_ALT_MSL = 15.0
SYNTH_GEOID_SEP = -30.0
SYNTH_ALT_ELLIP = SYNTH_ALT_MSL + SYNTH_GEOID_SEP  # -15.0


def nmea(body: str) -> bytes:
    cs = functools.reduce(lambda a, b: a ^ b, body.encode('ascii'), 0)
    return f'${body}*{cs:02X}\r\n'.encode('ascii')


def verify_nmea_checksum(sentence: str) -> bool:
    s = sentence.strip()
    if not s.startswith('$') or '*' not in s:
        return False
    star = s.rfind('*')
    body = s[1:star]
    cs_hex = s[star + 1:]
    if len(cs_hex) != 2:
        return False
    try:
        want = int(cs_hex, 16)
    except ValueError:
        return False
    got = functools.reduce(lambda a, b: a ^ b, body.encode('ascii'), 0)
    return got == want


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def open_raw_pty():
    master_fd, slave_fd = pty.openpty()
    for fd in (master_fd, slave_fd):
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[3] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return master_fd, slave_fd, os.ttyname(slave_fd)


def make_synth_fix(hh: int, mm: int, ss: int, ms: int = 0,
                   ddmmyy: str = '141226', valid: bool = True) -> bytes:
    """Build synthetic GNGGA + GNRMC at 37.4220 N, 122.0841 W (3725.3200 N, 12205.0460 W)."""
    tod = f'{hh:02d}{mm:02d}{ss:02d}.{ms:03d}'
    if valid:
        gga = nmea(
            f'GNGGA,{tod},3725.3200,N,12205.0460,W,1,10,0.90,{SYNTH_ALT_MSL:.1f},M,{SYNTH_GEOID_SEP:.1f},M,,'
        )
        rmc = nmea(f'GNRMC,{tod},A,3725.3200,N,12205.0460,W,0.10,90.0,{ddmmyy},,,A,V')
    else:
        gga = nmea(f'GNGGA,{tod},,,,,0,00,99.99,,M,,M,,')
        rmc = nmea(f'GNRMC,{tod},V,,,,,,,{ddmmyy},,,N,V')
    return gga + rmc


class MockAG3352Q:
    """PTY-backed mock AG3352Q GNSS receiver with configurable $PAIR590/$PAIR600 ACK policies."""

    def __init__(self, ack_590=0, ack_600=0):
        self.master_fd, self.slave_fd, self.slave_path = open_raw_pty()
        self.ack_590 = ack_590
        self.ack_600 = ack_600
        self.lock = threading.Lock()
        self.commands = []       # list of (monotonic_ts, raw_line)
        self.bad_checksums = []  # any malformed sentence received from daemon
        self._stop = threading.Event()
        self._buf = bytearray()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2.0)
        for fd in (self.master_fd, self.slave_fd):
            try:
                os.close(fd)
            except OSError:
                pass

    def send(self, data: bytes):
        with self.lock:
            try:
                os.write(self.master_fd, data)
            except OSError:
                pass

    def get_commands(self, prefix: str = None):
        with self.lock:
            if prefix is None:
                return [line for _, line in self.commands]
            return [line for _, line in self.commands if line.startswith(prefix)]

    def clear_commands(self):
        with self.lock:
            self.commands.clear()

    def wait_for_cmd(self, prefix: str, count: int = 1, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            matched = self.get_commands(prefix)
            if len(matched) >= count:
                return matched
            time.sleep(0.03)
        return self.get_commands(prefix)

    def _run(self):
        while not self._stop.is_set():
            try:
                r, _, _ = select.select([self.master_fd], [], [], 0.04)
            except (OSError, ValueError):
                break
            if not r:
                continue
            try:
                chunk = os.read(self.master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            self._buf.extend(chunk)
            while b'\n' in self._buf:
                idx = self._buf.index(b'\n')
                raw = bytes(self._buf[:idx + 1]).decode('ascii', errors='ignore').strip()
                del self._buf[:idx + 1]
                if not raw:
                    continue
                self._handle_line(raw)

    def _handle_line(self, line: str):
        now = time.monotonic()
        with self.lock:
            self.commands.append((now, line))
            if line.startswith('$') and not verify_nmea_checksum(line):
                self.bad_checksums.append(line)
            a590 = self.ack_590
            a600 = self.ack_600

        if not (line.startswith('$PAIR') and '*' in line):
            return
        body = line[1:line.index('*')]
        cmd_str = body[4:].split(',')[0]
        if not cmd_str.isdigit():
            return
        cmd_id = int(cmd_str)

        if cmd_id == 590:
            if a590 is not None:
                self.send(nmea(f'PAIR001,590,{a590}'))
                if a590 == 0:
                    self.send(nmea(body))
            return
        if cmd_id == 600:
            if a600 is not None:
                self.send(nmea(f'PAIR001,600,{a600}'))
            return

        # Standard AG3352Q startup/control command ACKs
        self.send(nmea(f'PAIR001,{cmd_id},0'))
        if cmd_id == 21:
            self.send(nmea('PAIR021,AG3352Q_V2.6.0.AG3352_20221230,S,N,0,0,0'))
        elif cmd_id == 411:
            self.send(nmea('PAIR411,1'))
        elif cmd_id == 401:
            self.send(nmea('PAIR401,2'))
        elif cmd_id == 433:
            self.send(nmea('PAIR433,-1'))
        elif cmd_id == 435:
            self.send(nmea('PAIR435,0'))
        elif cmd_id == 437:
            self.send(nmea('PAIR437,0'))
        elif cmd_id == 51:
            self.send(nmea('PAIR051,1000'))
        elif cmd_id == 75:
            self.send(nmea('PAIR075,1'))


class MockPeerServer:
    """Configurable HTTP mock peer serving /api/aiding and/or /api/status."""

    def __init__(self, handler_fn):
        self.handler_fn = handler_fn
        self.requests = []
        self.lock = threading.Lock()
        self.port = free_port()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.0'

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                with parent.lock:
                    parent.requests.append(self.path)
                code, ctype, payload = parent.handler_fn(self.path, self)
                if code is None:
                    # Handler explicitly chose to hang/close manually
                    return
                if isinstance(payload, str):
                    payload = payload.encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except OSError:
                    pass

        class _Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._srv = _Server(('127.0.0.1', self.port), _Handler)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def get_requests(self):
        with self.lock:
            return list(self.requests)

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)


class HangingTcpServer:
    """TCP server that accepts connections and never sends any bytes until closed."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        self._clients = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            r, _, _ = select.select([self.sock], [], [], 0.05)
            if not r:
                continue
            try:
                conn, _ = self.sock.accept()
                conn.setblocking(False)
                self._clients.append(conn)
                self.accepted += 1
            except OSError:
                break

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2.0)
        for c in self._clients:
            try:
                c.close()
            except OSError:
                pass
        try:
            self.sock.close()
        except OSError:
            pass


class GpsdHarness:
    """Manages one w1700k-gpsd process + MockAG3352Q PTY."""

    def __init__(self, extra_args=None, ack_590=0, ack_600=0):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-agnss-test-'))
        self.mock = MockAG3352Q(ack_590=ack_590, ack_600=ack_600)
        self.port_file = self.tmp / 'port'
        self.status_file = self.tmp / 'status.json'
        self.raw_port = free_port()
        self.nmea_port = free_port()
        cmd = [
            str(GPSD_BIN),
            '--listen', '127.0.0.1',
            '--port', '0',
            '--raw-port', str(self.raw_port),
            '--nmea-port', str(self.nmea_port),
            '--device', self.mock.slave_path,
            '--baud', '921600',
            '--mode', 'waas',
            '--rate-ms', '1000',
            '--status', str(self.status_file),
            '--port-file', str(self.port_file),
        ]
        if extra_args:
            cmd.extend(extra_args)
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.http_port = 0
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(f'w1700k-gpsd exited early ({self.proc.returncode}): {err}\n{out}')
            if self.port_file.is_file():
                txt = self.port_file.read_text().strip()
                if txt.isdigit() and int(txt) > 0:
                    self.http_port = int(txt)
                    break
            time.sleep(0.02)
        if not self.http_port:
            raise RuntimeError('w1700k-gpsd did not write bound port file')

    def http_req(self, method: str, path: str, body=None, headers=None, timeout: float = 5.0):
        c = http.client.HTTPConnection('127.0.0.1', self.http_port, timeout=timeout)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def get_json(self, path: str, timeout: float = 5.0):
        code, raw = self.http_req('GET', path, timeout=timeout)
        assert code == 200, f'GET {path} -> {code}: {raw!r}'
        return json.loads(raw)

    def post_control(self, payload: dict):
        return self.http_req(
            'POST', '/api/control',
            body=json.dumps(payload),
            headers={'Content-Type': 'application/json'},
        )

    def wait_startup_idle(self, timeout: float = 3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            st = self.get_json('/api/status')
            if st['control']['pending_cmds'] == 0 and st['control']['fw_version']:
                return st
            time.sleep(0.05)
        return self.get_json('/api/status')

    def open_fd_count(self) -> int:
        return len(os.listdir(f'/proc/{self.proc.pid}/fd'))

    def close(self) -> tuple[int, str]:
        rc = 0
        stderr_txt = ''
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    _, stderr_txt = self.proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    _, stderr_txt = self.proc.communicate()
                rc = self.proc.returncode
            else:
                _, stderr_txt = self.proc.communicate()
                rc = self.proc.returncode
        finally:
            self.mock.close()
            shutil.rmtree(self.tmp, ignore_errors=True)
        return rc, stderr_txt


@unittest.skipUnless(GPSD_BIN.is_file(), f'build {GPSD_BIN} first (uv run services/gps/build.py host)')
class GpsAgnssHostTest(unittest.TestCase):
    def _spawn(self, extra_args=None, ack_590=0, ack_600=0):
        h = GpsdHarness(extra_args=extra_args, ack_590=ack_590, ack_600=ack_600)

        def _cleanup():
            rc, err = h.close()
            self.assertEqual(rc, 0, f'w1700k-gpsd exited with rc={rc}, stderr={err}')
            self.assertNotIn('AddressSanitizer', err)
            self.assertNotIn('UndefinedBehaviorSanitizer', err)
            self.assertNotIn('LeakSanitizer', err)

        self.addCleanup(_cleanup)
        return h

    def test_api_aiding_provider_valid_smooth_rollover_and_stale(self):
        """GET /api/aiding returns valid:false when searching/stale, valid:true with smooth live
        UTC advancement (including midnight rollover) when fixed."""
        h = self._spawn(extra_args=['--no-mesh-aiding'])
        h.wait_startup_idle()

        # 1. Searching -> valid: false
        aid0 = h.get_json('/api/aiding')
        self.assertEqual(aid0, {'valid': False})

        # 2. Feed valid synthetic fix at 2026-11-29 23:59:59.600 UTC (tests midnight rollover!)
        h.mock.send(make_synth_fix(23, 59, 59, 600, ddmmyy='291126', valid=True))
        time.sleep(0.10)
        aid1 = h.get_json('/api/aiding')
        self.assertTrue(aid1['valid'], aid1)
        self.assertAlmostEqual(aid1['lat'], SYNTH_LAT, places=4)
        self.assertAlmostEqual(aid1['lon'], SYNTH_LON, places=4)
        self.assertAlmostEqual(aid1['alt_msl'], SYNTH_ALT_MSL, places=2)
        self.assertAlmostEqual(aid1['alt_ellip'], SYNTH_ALT_ELLIP, places=2)
        self.assertEqual(aid1['sats_used'], 10)
        self.assertAlmostEqual(aid1['hdop'], 0.90, places=2)
        base_ms = int(datetime(2026, 11, 29, 23, 59, 59, 600000, tzinfo=timezone.utc).timestamp() * 1000)
        self.assertGreaterEqual(aid1['utc_epoch_ms'], base_ms)
        self.assertLess(aid1['utc_epoch_ms'] - base_ms, 1000)

        # 3. Wait ~650 ms without new NMEA -> UTC advances smoothly across midnight into 2026-11-30!
        time.sleep(0.65)
        aid2 = h.get_json('/api/aiding')
        self.assertTrue(aid2['valid'], aid2)
        delta_ms = aid2['utc_epoch_ms'] - aid1['utc_epoch_ms']
        self.assertGreaterEqual(delta_ms, 500)
        self.assertLess(delta_ms, 1500)
        self.assertEqual(aid2['utc_date'], '2026-11-30')
        self.assertTrue(aid2['utc_time'].startswith('00:00:00.'), aid2['utc_time'])

        # 4. Wait past the 5 s freshness window -> valid: false
        time.sleep(4.6)
        aid3 = h.get_json('/api/aiding')
        self.assertEqual(aid3, {'valid': False})

        # 5. Re-acquire fix then lose fix -> valid: false immediately
        h.mock.send(make_synth_fix(12, 0, 0, 0, ddmmyy='141226', valid=True))
        time.sleep(0.10)
        self.assertTrue(h.get_json('/api/aiding')['valid'])
        h.mock.send(make_synth_fix(12, 0, 1, 0, ddmmyy='141226', valid=False))
        time.sleep(0.10)
        self.assertEqual(h.get_json('/api/aiding'), {'valid': False})
        self.assertEqual(h.mock.bad_checksums, [])

    def test_auto_mesh_aiding_end_to_end(self):
        """Rover with !have_fix + mesh_state.json automatically fetches /api/aiding, sends valid
        $PAIR590 + $PAIR600, processes ACKs, and updates /api/status aiding fields cleanly."""
        target_dt = datetime(2026, 12, 14, 10, 20, 30, 200000, tzinfo=timezone.utc)
        target_ms = int(target_dt.timestamp() * 1000)

        def peer_handler(path, _req):
            if path == '/api/aiding':
                return 200, 'application/json', json.dumps({
                    'valid': True,
                    'utc_epoch_ms': target_ms,
                    'utc_date': '2026-12-14',
                    'utc_time': '10:20:30.200',
                    'lat': SYNTH_LAT,
                    'lon': SYNTH_LON,
                    'alt_ellip': SYNTH_ALT_MSL,
                    'alt_msl': SYNTH_ALT_MSL,
                    'hdop': 0.85,
                    'sats_used': 14,
                })
            return 404, 'text/plain', 'not found'

        peer = MockPeerServer(peer_handler)
        self.addCleanup(peer.close)

        tmp_mesh = Path(tempfile.mkdtemp(prefix='w1700k-mesh-state-'))
        self.addCleanup(shutil.rmtree, tmp_mesh, True)
        mesh_file = tmp_mesh / 'state.json'
        mesh_file.write_text(json.dumps({
            'self': {'node_id': 'rover-self', 'ip': '127.0.0.1'},
            'peers': [
                # Self entry -> must be skipped
                {'node_id': 'rover-self', 'ip': '127.0.0.1', 'gps_port': peer.port, 'online': True, 'paired': True},
                # Offline peer -> must be skipped
                {'node_id': 'peer-off', 'ip': '127.0.0.1', 'gps_port': free_port(), 'online': False, 'paired': True},
                # Unpaired peer -> must be skipped
                {'node_id': 'peer-unp', 'ip': '127.0.0.1', 'gps_port': free_port(), 'online': True, 'paired': False},
                # Online paired fixed peer
                {
                    'node_id': 'peer-base1',
                    'ip': '127.0.0.1',
                    'gps_port': peer.port,
                    'online': True,
                    'paired': True,
                    'rtk_base_active': True,
                    'lat': SYNTH_LAT,
                    'lon': SYNTH_LON,
                },
            ],
        }))

        h = self._spawn(extra_args=['--mesh-state', str(mesh_file)])
        cmds590 = h.mock.wait_for_cmd('$PAIR590,', count=1, timeout=6.0)
        cmds600 = h.mock.wait_for_cmd('$PAIR600,', count=1, timeout=3.0)
        self.assertGreaterEqual(len(cmds590), 1, f'expected $PAIR590, saw {h.mock.get_commands()}')
        self.assertGreaterEqual(len(cmds600), 1, f'expected $PAIR600, saw {h.mock.get_commands()}')
        self.assertEqual(h.mock.bad_checksums, [])

        # Verify $PAIR590 date/time accuracy within +/-2 s
        body590 = cmds590[0][1:cmds590[0].index('*')]
        parts590 = body590.split(',')
        self.assertEqual(len(parts590), 7, body590)
        sent_dt = datetime(
            int(parts590[1]), int(parts590[2]), int(parts590[3]),
            int(parts590[4]), int(parts590[5]), int(parts590[6]),
            tzinfo=timezone.utc,
        )
        self.assertLessEqual(abs((sent_dt - target_dt).total_seconds()), 2.0, body590)

        # Verify $PAIR600 format & synthetic coordinates
        body600 = cmds600[0][1:cmds600[0].index('*')]
        self.assertEqual(body600, f'PAIR600,{SYNTH_LAT:.6f},{SYNTH_LON:.6f},{SYNTH_ALT_MSL:.1f},50.0,50.0,0.0,100.0')

        # Wait for ACKs to settle in /api/status
        deadline = time.monotonic() + 3.0
        st = None
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['state'] == 'acked' and st['aiding']['loc_ack'] == 0:
                break
            time.sleep(0.05)

        aid = st['aiding']
        self.assertTrue(aid['enabled'])
        self.assertEqual(aid['state'], 'acked', aid)
        self.assertEqual(aid['source_node'], 'peer-base1')
        self.assertEqual(aid['source_ip'], '127.0.0.1')
        self.assertEqual(aid['injected_count'], 1)
        self.assertEqual(aid['time_ack'], 0)
        self.assertEqual(aid['loc_ack'], 0)
        self.assertGreaterEqual(aid['last_inject_age_ms'], 0)
        self.assertEqual(aid['last_error'], '')
        self.assertEqual(st['control']['pending_cmds'], 0)
        self.assertEqual(peer.get_requests(), ['/api/aiding'])

    def test_fallback_to_api_status_on_404_including_large_payload(self):
        """Older peer returning 404 on /api/aiding falls back cleanly to /api/status, even when
        /api/status exceeds the 32 KiB buffer (fix object near front must still parse)."""
        big_padding = [[round(i * 0.1, 1), 0.01, -0.01, 0.02, 2, 0.9] for i in range(1200)]
        status_payload = json.dumps({
            'state': 'fix',
            'fix': {
                'valid': True,
                'age_ms': 250,
                'utc_date': '2026-12-14',
                'utc_time': '08:15:30.000',
                'lat': SYNTH_LAT,
                'lon': SYNTH_LON,
                'alt_msl': SYNTH_ALT_MSL,
                'alt_ellip': 25.5,
            },
            'rtk_scope': {'pts': big_padding},
        })
        self.assertGreater(len(status_payload), 36000)

        def peer_handler(path, _req):
            if path == '/api/aiding':
                return 404, 'text/plain', 'not found'
            if path == '/api/status':
                return 200, 'application/json', status_payload
            return 404, 'text/plain', 'not found'

        peer = MockPeerServer(peer_handler)
        self.addCleanup(peer.close)

        h = self._spawn(extra_args=['--aiding-peer', f'127.0.0.1:{peer.port}'])
        cmds590 = h.mock.wait_for_cmd('$PAIR590,', count=1, timeout=6.0)
        cmds600 = h.mock.wait_for_cmd('$PAIR600,', count=1, timeout=3.0)
        self.assertGreaterEqual(len(cmds590), 1)
        self.assertGreaterEqual(len(cmds600), 1)
        self.assertEqual(h.mock.bad_checksums, [])
        self.assertIn('PAIR590,2026,12,14,08,15,3', cmds590[0])
        self.assertIn(f'PAIR600,{SYNTH_LAT:.6f},{SYNTH_LON:.6f},25.5,50.0,50.0,0.0,100.0', cmds600[0])

        deadline = time.monotonic() + 3.0
        st = None
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['state'] == 'acked' and st['aiding']['loc_ack'] == 0:
                break
            time.sleep(0.05)

        self.assertEqual(st['aiding']['state'], 'acked', st['aiding'])
        self.assertEqual(st['aiding']['time_ack'], 0)
        self.assertEqual(st['aiding']['loc_ack'], 0)
        self.assertEqual(peer.get_requests(), ['/api/aiding', '/api/status'])

    def test_pair600_nack_never_wedges_queue_and_disables_loc_for_session(self):
        """Mock AG3352Q ACKs 590 (0) and NACKs 600 (2): PAIR queue does not wedge, subsequent
        mode/rate commands succeed immediately, and loc_supported=0 avoids retrying 600."""
        target_ms = int(datetime(2026, 12, 14, 11, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)

        def peer_handler(path, _req):
            if path == '/api/aiding':
                return 200, 'application/json', json.dumps({
                    'valid': True,
                    'utc_epoch_ms': target_ms,
                    'lat': SYNTH_LAT,
                    'lon': SYNTH_LON,
                    'alt_ellip': SYNTH_ALT_MSL,
                })
            return 404, 'text/plain', 'not found'

        peer = MockPeerServer(peer_handler)
        self.addCleanup(peer.close)

        h = self._spawn(extra_args=['--aiding-peer', f'127.0.0.1:{peer.port}'], ack_590=0, ack_600=2)
        self.assertTrue(h.mock.wait_for_cmd('$PAIR600,', count=1, timeout=6.0))

        deadline = time.monotonic() + 3.0
        st = None
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['loc_ack'] == 2 and st['control']['pending_cmds'] == 0:
                break
            time.sleep(0.05)

        self.assertEqual(st['aiding']['state'], 'acked', st['aiding'])
        self.assertEqual(st['aiding']['time_ack'], 0)
        self.assertEqual(st['aiding']['loc_ack'], 2)
        self.assertEqual(st['control']['pending_cmds'], 0)

        # Subsequent mode/rate PAIR commands must succeed immediately
        h.mock.clear_commands()
        code, resp = h.post_control({'mode': 'rtk_msm7', 'rate_ms': 500})
        self.assertEqual(code, 200, resp)
        self.assertTrue(h.mock.wait_for_cmd('$PAIR432,1', count=1, timeout=2.0))
        self.assertTrue(h.mock.wait_for_cmd('$PAIR050,500', count=1, timeout=2.0))

        # Manual re-trigger must send $PAIR590 only (loc_supported=0 for session)
        h.mock.clear_commands()
        code, resp = h.post_control({'action': 'agnss_aid'})
        self.assertEqual(code, 200, resp)
        self.assertTrue(h.mock.wait_for_cmd('$PAIR590,', count=1, timeout=3.0))
        time.sleep(0.3)
        self.assertEqual(h.mock.get_commands('$PAIR600,'), [], 'PAIR600 must not be retried once NACKed with 2')
        self.assertEqual(h.mock.bad_checksums, [])

    def test_pair600_timeout_never_wedges_queue(self):
        """Mock AG3352Q ACKs 590 (0) and silently drops 600 (no ACK): 600 times out cleanly
        (loc_ack == -2), PAIR queue advances, and subsequent mode/rate commands work."""
        target_ms = int(datetime(2026, 12, 14, 11, 30, 0, tzinfo=timezone.utc).timestamp() * 1000)

        def peer_handler(path, _req):
            if path == '/api/aiding':
                return 200, 'application/json', json.dumps({
                    'valid': True,
                    'utc_epoch_ms': target_ms,
                    'lat': SYNTH_LAT,
                    'lon': SYNTH_LON,
                    'alt_ellip': SYNTH_ALT_MSL,
                })
            return 404, 'text/plain', 'not found'

        peer = MockPeerServer(peer_handler)
        self.addCleanup(peer.close)

        h = self._spawn(extra_args=['--aiding-peer', f'127.0.0.1:{peer.port}'], ack_590=0, ack_600=None)
        self.assertTrue(h.mock.wait_for_cmd('$PAIR600,', count=1, timeout=6.0))

        # Wait for PAIR600 snappy timeout (~2.2 s)
        deadline = time.monotonic() + 5.0
        st = None
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['loc_ack'] == -2 and st['control']['pending_cmds'] == 0:
                break
            time.sleep(0.08)

        self.assertEqual(st['aiding']['state'], 'acked', st['aiding'])
        self.assertEqual(st['aiding']['time_ack'], 0)
        self.assertEqual(st['aiding']['loc_ack'], -2)
        self.assertEqual(st['control']['pending_cmds'], 0)

        # Immediately send a mode command and verify PAIR queue is completely unblocked
        h.mock.clear_commands()
        code, resp = h.post_control({'mode': 'standard', 'rate_ms': 1000})
        self.assertEqual(code, 200, resp)
        self.assertTrue(h.mock.wait_for_cmd('$PAIR410,0', count=1, timeout=2.0))
        self.assertEqual(h.mock.bad_checksums, [])

    def test_pair010_parsing_and_immediate_trigger(self):
        """$PAIR010,0,0,2449,105881*35 increments pair010_count and triggers aiding immediately
        when !have_fix (bypassing the 15 s no_peer retry timer after the 3 s debounce)."""
        peer_state = {'fixed': False}
        target_ms = int(datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)

        def peer_handler(path, _req):
            if path == '/api/aiding':
                if not peer_state['fixed']:
                    return 200, 'application/json', json.dumps({'valid': False})
                return 200, 'application/json', json.dumps({
                    'valid': True,
                    'utc_epoch_ms': target_ms,
                    'lat': SYNTH_LAT,
                    'lon': SYNTH_LON,
                    'alt_ellip': SYNTH_ALT_MSL,
                })
            return 404, 'text/plain', 'not found'

        peer = MockPeerServer(peer_handler)
        self.addCleanup(peer.close)

        h = self._spawn(extra_args=['--aiding-peer', f'127.0.0.1:{peer.port}'])

        # Wait for initial auto-sweep to complete with no_peer (15 s retry scheduled)
        deadline = time.monotonic() + 6.0
        st = None
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['state'] == 'no_peer':
                break
            time.sleep(0.08)
        self.assertEqual(st['aiding']['state'], 'no_peer', st['aiding'])
        self.assertEqual(st['aiding']['pair010_count'], 0)

        # Wait past 3 s PAIR010 debounce (still far below 15 s retry!), flip peer to fixed
        time.sleep(3.2)
        peer_state['fixed'] = True

        # Emit real-format $PAIR010 aiding-request sentence
        pkt010 = b'$PAIR010,0,0,2449,105881*35\r\n'
        self.assertTrue(verify_nmea_checksum(pkt010.decode('ascii')))
        h.mock.send(pkt010)

        cmds590 = h.mock.wait_for_cmd('$PAIR590,', count=1, timeout=2.5)
        self.assertGreaterEqual(len(cmds590), 1, '$PAIR010 did not trigger immediate aiding')

        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['state'] == 'acked' and st['aiding']['loc_ack'] == 0:
                break
            time.sleep(0.05)

        self.assertEqual(st['aiding']['pair010_count'], 1)
        self.assertEqual(st['aiding']['state'], 'acked', st['aiding'])
        self.assertEqual(st['aiding']['time_ack'], 0)
        self.assertEqual(st['aiding']['loc_ack'], 0)
        self.assertEqual(st['aiding']['injected_count'], 1)

    def test_no_disturb_guard_when_fixed_and_no_mesh_aiding_flag(self):
        """Once have_fix == true, auto-aiding (including $PAIR010) must NEVER inject $PAIR590/$PAIR600."""
        target_ms = int(datetime(2026, 12, 14, 13, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)

        def peer_handler(path, _req):
            return 200, 'application/json', json.dumps({
                'valid': True,
                'utc_epoch_ms': target_ms,
                'lat': SYNTH_LAT,
                'lon': SYNTH_LON,
                'alt_ellip': SYNTH_ALT_MSL,
            })

        peer = MockPeerServer(peer_handler)
        self.addCleanup(peer.close)

        h = self._spawn(extra_args=['--aiding-peer', f'127.0.0.1:{peer.port}'])
        # Feed valid fix immediately (well before 2 s UART init delay) and keep refreshing for 3.2 s
        for i in range(16):
            h.mock.send(make_synth_fix(13, 0, i % 60, 0, ddmmyy='141226', valid=True))
            if i == 8:
                h.mock.send(b'$PAIR010,0,0,2449,105881*35\r\n')
            time.sleep(0.2)

        st = h.get_json('/api/status')
        self.assertTrue(st['fix']['valid'])
        self.assertEqual(st['aiding']['pair010_count'], 1)
        self.assertEqual(st['aiding']['injected_count'], 0)
        self.assertEqual(h.mock.get_commands('$PAIR590,'), [])
        self.assertEqual(h.mock.get_commands('$PAIR600,'), [])
        self.assertEqual(peer.get_requests(), [])

        # Also verify --no-mesh-aiding disables auto-aiding even when !have_fix
        h_off = self._spawn(extra_args=['--aiding-peer', f'127.0.0.1:{peer.port}', '--no-mesh-aiding'])
        time.sleep(2.6)
        st_off = h_off.get_json('/api/status')
        self.assertFalse(st_off['aiding']['enabled'])
        self.assertEqual(st_off['aiding']['state'], 'disabled')
        self.assertEqual(st_off['aiding']['injected_count'], 0)
        self.assertEqual(h_off.mock.get_commands('$PAIR590,'), [])

    def test_hostile_peers_nonblocking_responsiveness_and_zero_fd_leaks(self):
        """Hanging, malformed, and unreachable peers must time out non-blockingly while HTTP,
        SSE, and UART->NMEA mirror stay responsive, with zero FD leaks."""
        hanger = HangingTcpServer()
        self.addCleanup(hanger.close)

        def bad_peer_handler(_path, _req):
            return 200, 'application/json', '<<<not-valid-json{{{garbage'

        bad_peer = MockPeerServer(bad_peer_handler)
        self.addCleanup(bad_peer.close)

        closed_port = free_port()

        tmp_mesh = Path(tempfile.mkdtemp(prefix='w1700k-hostile-mesh-'))
        self.addCleanup(shutil.rmtree, tmp_mesh, True)
        mesh_file = tmp_mesh / 'state.json'
        mesh_file.write_text(json.dumps({
            'self': {'node_id': 'rover-self', 'ip': '127.0.0.1'},
            'peers': [
                {'node_id': 'peer-hang', 'ip': '127.0.0.1', 'gps_port': hanger.port, 'online': True, 'paired': True, 'rtk_base_active': True},
                {'node_id': 'peer-garbage', 'ip': '127.0.0.1', 'gps_port': bad_peer.port, 'online': True, 'paired': True, 'rtk_base_active': True},
                {'node_id': 'peer-closed', 'ip': '127.0.0.1', 'gps_port': closed_port, 'online': True, 'paired': True, 'rtk_base_active': True},
            ],
        }))

        h = self._spawn(extra_args=['--mesh-state', str(mesh_file), '--no-mesh-aiding'])
        h.wait_startup_idle()
        fd_baseline = h.open_fd_count()

        # Connect NMEA mirror + SSE stream BEFORE triggering the hanging peer sweep
        nmea_sock = socket.create_connection(('127.0.0.1', h.nmea_port), timeout=2.0)
        self.addCleanup(nmea_sock.close)
        nmea_sock.settimeout(1.0)

        sse_sock = socket.create_connection(('127.0.0.1', h.http_port), timeout=2.0)
        self.addCleanup(sse_sock.close)
        sse_sock.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
        sse_sock.settimeout(1.5)
        sse_init = sse_sock.recv(4096)
        self.assertIn(b'text/event-stream', sse_init)

        # Trigger manual sweep over [hanger, bad_peer, closed_port]
        code, resp = h.post_control({'action': 'agnss_aid'})
        self.assertEqual(code, 200, resp)

        # Wait briefly until hanging peer actually accepted the connection
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and hanger.accepted == 0:
            time.sleep(0.03)
        self.assertGreaterEqual(hanger.accepted, 1, 'daemon did not connect to hanging peer')

        # While blocked on hanging peer's HTTP response:
        # 1) HTTP /api/status must respond in < 300 ms
        t0 = time.monotonic()
        st_during = h.get_json('/api/status', timeout=1.0)
        http_lat = time.monotonic() - t0
        self.assertLess(http_lat, 0.3, f'HTTP stalled during peer hang ({http_lat:.3f}s)')
        self.assertEqual(st_during['aiding']['state'], 'fetching', st_during['aiding'])

        # 2) UART -> NMEA mirror must continue forwarding without stalling
        test_nmea = nmea('GNGGA,120000.000,,,,,0,00,99.99,,M,,M,,')
        h.mock.send(test_nmea)
        rx = nmea_sock.recv(4096)
        self.assertIn(b'$GNGGA,120000.000', rx)

        # Wait for the hanging peer (3 s I/O timeout) + garbage peer + closed port to finish cleanly
        deadline = time.monotonic() + 6.0
        st_done = None
        while time.monotonic() < deadline:
            st_done = h.get_json('/api/status')
            if st_done['aiding']['state'] == 'no_peer':
                break
            time.sleep(0.1)

        self.assertEqual(st_done['aiding']['state'], 'no_peer', st_done['aiding'])
        self.assertGreaterEqual(len(bad_peer.get_requests()), 1)
        self.assertEqual(st_done['aiding']['injected_count'], 0)

        # Close test client sockets and verify zero FD leak across multiple hostile sweeps
        nmea_sock.close()
        sse_sock.close()
        time.sleep(0.15)
        fd_after_1 = h.open_fd_count()
        self.assertEqual(fd_after_1, fd_baseline, f'FD leak after sweep 1: {fd_baseline} -> {fd_after_1}')

        # Second hostile sweep directly against bad_peer -> still zero FD leak
        code, _ = h.post_control({'action': 'agnss_aid', 'peer': f'127.0.0.1:{bad_peer.port}'})
        self.assertEqual(code, 200)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if h.get_json('/api/status')['aiding']['state'] == 'no_peer':
                break
            time.sleep(0.05)
        fd_after_2 = h.open_fd_count()
        self.assertEqual(fd_after_2, fd_baseline, f'FD leak after sweep 2: {fd_baseline} -> {fd_after_2}')

    def test_manual_control_agnss_aid_direct_peer_and_validation(self):
        """Manual POST /api/control {"action":"agnss_aid"} supports direct UTC+coords, explicit
        peer override, and strictly rejects invalid timestamps/coords/SSRF endpoints."""
        target_ms = int(datetime(2026, 12, 14, 14, 15, 16, 100000, tzinfo=timezone.utc).timestamp() * 1000)

        def peer_handler(path, _req):
            if path == '/api/aiding':
                return 200, 'application/json', json.dumps({
                    'valid': True,
                    'utc_epoch_ms': target_ms,
                    'lat': SYNTH_LAT,
                    'lon': SYNTH_LON,
                    'alt_ellip': SYNTH_ALT_MSL,
                })
            return 404, 'text/plain', 'not found'

        peer = MockPeerServer(peer_handler)
        self.addCleanup(peer.close)

        h = self._spawn(extra_args=['--no-mesh-aiding'])
        h.wait_startup_idle()

        # 1. Invalid requests must return 400
        bad_payloads = [
            {'action': 'agnss_aid', 'utc_epoch_ms': 946684800000},  # year 2000 (< 2024)
            {'action': 'agnss_aid', 'utc_epoch_ms': target_ms, 'lat': 95.0, 'lon': 0.0},
            {'action': 'agnss_aid', 'utc_epoch_ms': target_ms, 'lat': SYNTH_LAT, 'lon': SYNTH_LON, 'alt': 50000.0},
            {'action': 'agnss_aid', 'peer': '0.0.0.0:57019'},
            {'action': 'agnss_aid', 'peer': '224.0.0.1:57019'},
            {'action': 'agnss_aid', 'peer': 'not-an-ip'},
        ]
        for bp in bad_payloads:
            code, body = h.post_control(bp)
            self.assertEqual(code, 400, f'expected 400 for {bp}, got {code}: {body}')

        # 2. Direct manual UTC + synthetic coords (works even if receiver already has fix!)
        h.mock.send(make_synth_fix(14, 0, 0, 0, ddmmyy='141226', valid=True))
        time.sleep(0.1)
        code, body = h.post_control({
            'action': 'agnss_aid',
            'utc_epoch_ms': target_ms,
            'lat': SYNTH_LAT,
            'lon': SYNTH_LON,
            'alt': SYNTH_ALT_MSL,
        })
        self.assertEqual(code, 200, body)
        self.assertTrue(json.loads(body)['ok'])
        self.assertTrue(h.mock.wait_for_cmd('$PAIR590,2026,12,14,14,15,1', count=1, timeout=2.5))
        self.assertTrue(h.mock.wait_for_cmd(f'$PAIR600,{SYNTH_LAT:.6f},{SYNTH_LON:.6f},{SYNTH_ALT_MSL:.1f}', count=1, timeout=2.5))

        deadline = time.monotonic() + 2.5
        st = None
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['state'] == 'acked' and st['aiding']['loc_ack'] == 0:
                break
            time.sleep(0.05)
        self.assertEqual(st['aiding']['source_node'], 'manual')
        self.assertEqual(st['aiding']['injected_count'], 1)
        self.assertEqual(st['aiding']['time_ack'], 0)
        self.assertEqual(st['aiding']['loc_ack'], 0)

        # 3. Manual peer override
        h.mock.clear_commands()
        code, body = h.post_control({'action': 'agnss_aid', 'peer': f'127.0.0.1:{peer.port}'})
        self.assertEqual(code, 200, body)
        self.assertTrue(h.mock.wait_for_cmd('$PAIR590,', count=1, timeout=3.0))
        self.assertTrue(h.mock.wait_for_cmd('$PAIR600,', count=1, timeout=3.0))
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            st = h.get_json('/api/status')
            if st['aiding']['injected_count'] == 2 and st['aiding']['state'] == 'acked':
                break
            time.sleep(0.05)
        self.assertEqual(st['aiding']['injected_count'], 2)
        self.assertEqual(st['aiding']['source_ip'], '127.0.0.1')
        self.assertEqual(st['aiding']['time_ack'], 0)
        self.assertEqual(st['aiding']['loc_ack'], 0)
        self.assertEqual(h.mock.bad_checksums, [])

    def test_ssrf_loopback_peer_rejected_on_non_loopback_listen(self):
        """When listening on 0.0.0.0 without --aiding-peer loopback, manual peer=127.0.0.1 is rejected."""
        h = self._spawn(extra_args=['--listen', '0.0.0.0', '--no-mesh-aiding'])
        h.wait_startup_idle()
        code, body = h.post_control({'action': 'agnss_aid', 'peer': '127.0.0.1:57019'})
        self.assertEqual(code, 400, f'expected 400 for loopback peer on 0.0.0.0 listen, got {code}: {body}')


if __name__ == '__main__':
    unittest.main()
