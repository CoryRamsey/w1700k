#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit and end-to-end integration tests for native C11 w1700k-esb-videod (services/esb-video/)."""
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / 'services/esb-video/build/host/w1700k-esb-videod'
SRC_DIR = ROOT / 'services/esb-video/src'
ESB_VIDEO_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-esb-video'


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_req(url, method='GET'):
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def build_pcap_stream(frames, base_ts=1000.0, step_s=0.000161):
    """Encode a list of raw 18B+ ESB frames as a classic LE PCAP DLT_USER0 stream."""
    out = bytearray(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147))
    for i, f in enumerate(frames):
        ts = base_ts + i * step_s
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        out += struct.pack('<IIII', sec, usec, len(f), len(f))
        out += f
    return bytes(out)


def build_synthetic_video_frames():
    """Build one complete valid 17-row 480x272 native-257b (flags=0x33) JPEG frame + HID frames."""
    # 30 neutral 4:2:0 MCUs (120 bytes per row)
    row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
    scan = bytearray([0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3])
    for r in range(17):
        if r > 0:
            scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
        scan += row
    scan += bytes([0xFF, 0xD9])

    frames = []
    # Split scan into 31-byte chunks with 18B ESB header (flags=0x33) rotating 4 pipes cc..cf
    total_pkts = (len(scan) + 30) // 31
    for i in range(total_pkts):
        chunk = bytearray(31)
        part = scan[i * 31:(i + 1) * 31]
        chunk[:len(part)] = part
        ch = 20 + (i % 5)
        pipe = 0xcc + (i & 3)
        hdr = bytes([
            0x01, ch, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00,
            0x56, 0x95, 0xa9, 0xa9, pipe, 0x00,
        ])
        frames.append(hdr + bytes([1 + (i % 254)]) + bytes(chunk))

    # Add an audio marker + second video start to ensure EOI frame flushes cleanly through reorder window
    aud_hdr = bytes([
        0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
        0x12, 0x34, 0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
    ])
    frames.append(aud_hdr + bytes([100, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27))

    # Mix in 10 Logitech Unifying HID packets on ch 79 (must be filtered out by default)
    hid1 = bytes.fromhex('014f051303c9a10260aa05004a579fff0800004000219f')
    hid2 = bytes.fromhex('014f051303caa10259f800004a579fff0800')
    for i in range(10):
        frames.append(hid1 if (i % 2 == 0) else hid2)
    return frames


def parse_jpeg_sof0(jpg):
    if len(jpg) < 20 or jpg[:2] != b'\xff\xd8' or jpg[-2:] != b'\xff\xd9':
        return None
    i = 2
    while i + 4 <= len(jpg):
        if jpg[i] != 0xff:
            return None
        while i < len(jpg) and jpg[i] == 0xff:
            i += 1
        marker = jpg[i]
        i += 1
        if marker in (0xd9, 0xda):
            break
        seg_len = (jpg[i] << 8) | jpg[i + 1]
        if marker == 0xc0 and seg_len >= 9:
            h = (jpg[i + 3] << 8) | jpg[i + 4]
            w = (jpg[i + 5] << 8) | jpg[i + 6]
            return (w, h)
        i += seg_len
    return None


@unittest.skipUnless(sys.platform == 'linux', 'Linux socket/syscall APIs (use `uv run build.py check` with Docker on macOS/Windows)')
class EsbVideoCUnitTest(unittest.TestCase):
    def test_c_unit_suite_strict_os_werror(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-c-') as td:
            out = Path(td) / 'esb_video_check'
            cc = os.environ.get('CC', 'gcc')
            cmd = [
                cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fno-strict-aliasing',
                f'-I{SRC_DIR}',
                str(ROOT / 'tests/esb_video_check.c'),
                str(SRC_DIR / 'esbv_pcap.c'),
                str(SRC_DIR / 'esbv_classifier.c'),
                str(SRC_DIR / 'esbv_jpeg.c'),
                str(SRC_DIR / 'esbv_video.c'),
                str(SRC_DIR / 'esbv_source.c'),
                str(SRC_DIR / 'esbv_http.c'),
                '-lm', '-lpthread', '-o', str(out),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'compile failed:\n{res.stderr}')
            run = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'C tests failed:\n{run.stderr}\n{run.stdout}')
            self.assertIn('12/12 test groups passed', run.stdout)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class EsbVideoDaemonTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.check_call([sys.executable, str(ROOT / 'services/esb-video/build.py'), 'host'])
        assert BIN.is_file()

    def test_shell_script_syntax(self):
        res = subprocess.run(['sh', '-n', str(ESB_VIDEO_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_unix_socket_api_sse_mjpeg_status_and_reset(self):
        port = free_port()
        frames = build_synthetic_video_frames()
        pcap_blob = build_pcap_stream(frames, base_ts=2000.0, step_s=0.0005)
        # Append a trailing dummy frame +0.1s later to push EOI past the 35ms reorder window
        tail_hdr = bytes([
            0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
        ])
        tail_rec = struct.pack('<IIII', 2001, 0, 50, 50) + tail_hdr + bytes([200, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27)
        pcap_blob += tail_rec

        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-') as td:
            sock_path = Path(td) / 'esb.sock'
            status_path = Path(td) / 'run' / 'status.json'
            stop_srv = threading.Event()

            ln = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ln.bind(str(sock_path))
            ln.listen(4)
            ln.settimeout(0.2)

            def feed_unix():
                while not stop_srv.is_set():
                    try:
                        conn, _ = ln.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        try:
                            conn.sendall(pcap_blob)
                            while not stop_srv.is_set():
                                time.sleep(0.05)
                        except OSError:
                            pass

            t = threading.Thread(target=feed_unix, daemon=True)
            t.start()

            proc = subprocess.Popen(
                [str(BIN),
                 '-source', f'unix://{sock_path}',
                 '-listen', f'127.0.0.1:{port}',
                 '-status-file', str(status_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                snap = None
                for _ in range(80):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            vmap = data.get('video', {})
                            if data.get('devices') and any(v.get('frames_decoded', 0) >= 1 for v in vmap.values()):
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)

                self.assertIsNotNone(snap, 'timed out waiting for decoded video frame')
                self.assertTrue(snap['source']['connected'])
                self.assertEqual(snap['source']['mode'], 'unix')
                self.assertEqual(snap['source']['link_type'], 147)
                self.assertEqual(len(snap['devices']), 1)
                dev = snap['devices'][0]
                self.assertEqual(dev['id'], '56:95:a9:a9:cc/38')
                self.assertEqual(dev['display_addr'], '56:95:a9:a9:cc..cf')
                self.assertTrue(dev['is_video_tx'])
                self.assertIn('arq_recovered_pkts', snap['video']['56:95:a9:a9:cc/38'])
                self.assertEqual(snap['video']['56:95:a9:a9:cc/38']['arq_recovered_pkts'], 0)
                self.assertEqual(snap['stats']['filtered_hid_devices'], 1)

                # /api/snapshot?all=true includes both video TX and HID
                code, _, body = http_req(base + '/api/snapshot?all=true')
                self.assertEqual(code, 200)
                snap_all = json.loads(body.decode())
                self.assertEqual(len(snap_all['devices']), 2)

                # /api/health & CORS OPTIONS
                code, hdrs, body = http_req(base + '/api/health')
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get('Access-Control-Allow-Origin'), '*')
                self.assertTrue(json.loads(body.decode())['ok'])
                code, _, _ = http_req(base + '/api/snapshot', method='OPTIONS')
                self.assertEqual(code, 204)

                # Embedded zero-CDN SPA
                code, hdrs, body = http_req(base + '/')
                self.assertEqual(code, 200)
                html = body.decode()
                self.assertIn('ESB 2.4 GHz Video TX Monitor', html)
                self.assertNotIn('https://', html)
                self.assertNotIn('http://', html)

                # /api/packets default filters HID out; device_id query works URL-encoded
                code, _, body = http_req(base + '/api/packets?limit=50')
                self.assertEqual(code, 200)
                pkts = json.loads(body.decode())
                self.assertGreater(len(pkts), 0)
                self.assertTrue(all(p['address'] != '4a:57:9f:ff:08' for p in pkts))

                qdev = urllib.parse.quote('56:95:a9:a9:cc/38', safe='')
                code, _, body = http_req(f'{base}/api/packets?device_id={qdev}&limit=10')
                self.assertEqual(code, 200)
                self.assertGreater(len(json.loads(body.decode())), 0)

                # /api/video/frame.jpg default 480x272 and custom 640x480
                code, hdrs, jpg = http_req(f'{base}/api/video/frame.jpg?device_id={qdev}')
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get('Content-Type'), 'image/jpeg')
                self.assertEqual(parse_jpeg_sof0(jpg), (480, 272))

                code, _, jpg_custom = http_req(
                    f'{base}/api/video/frame.jpg?device_id={qdev}&w=640&h=480&dri=40&q=75'
                )
                self.assertEqual(code, 200)
                self.assertEqual(parse_jpeg_sof0(jpg_custom), (640, 480))

                # Missing device_id -> 400; unknown device -> 404 (both snapshot and MJPEG)
                code, _, _ = http_req(f'{base}/api/video/frame.jpg')
                self.assertEqual(code, 400)
                code, _, _ = http_req(f'{base}/api/video/frame.jpg?device_id=unknown')
                self.assertEqual(code, 404)
                code, _, _ = http_req(f'{base}/api/video/mjpg?device_id=nonexistent_probe')
                self.assertEqual(code, 404)

                # Reject malformed / negative / duplicate Content-Length with 400
                for bad_cl in (
                    b'POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\n\r\n',
                    b'POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -5\r\n\r\n',
                    b'POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n',
                ):
                    with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
                        s.sendall(bad_cl)
                        self.assertIn(b'400 Bad Request', s.recv(512))

                # /api/video/mjpg returns valid multipart JPEG stream
                with urllib.request.urlopen(f'{base}/api/video/mjpg?device_id={qdev}', timeout=5) as r:
                    self.assertIn('multipart/x-mixed-replace', r.headers.get('Content-Type', ''))
                    bnd = r.readline()
                    self.assertEqual(bnd, b'--frame\r\n')
                    ctype = r.readline()
                    self.assertEqual(ctype, b'Content-Type: image/jpeg\r\n')
                    clen_line = r.readline().decode()
                    self.assertTrue(clen_line.startswith('Content-Length: '))
                    clen = int(clen_line.split(':', 1)[1].strip())
                    self.assertEqual(r.readline(), b'\r\n')
                    mjpg_frame = r.read(clen)
                    self.assertEqual(parse_jpeg_sof0(mjpg_frame), (480, 272))

                # /api/stream (SSE) emits snapshot + packets events
                with urllib.request.urlopen(f'{base}/api/stream', timeout=5) as r:
                    self.assertIn('text/event-stream', r.headers.get('Content-Type', ''))
                    seen_events = set()
                    deadline = time.monotonic() + 3.0
                    while len(seen_events) < 2 and time.monotonic() < deadline:
                        line = r.readline().decode(errors='replace').strip()
                        if line.startswith('event: '):
                            seen_events.add(line[7:])
                    self.assertEqual(seen_events, {'snapshot', 'packets'})

                # status.json updated atomically for Hub integration
                deadline = time.monotonic() + 2.5
                us = None
                while time.monotonic() < deadline:
                    if status_path.is_file():
                        cur = json.loads(status_path.read_text())
                        if cur.get('state') == 'running' and cur.get('frames_decoded', 0) >= 1:
                            us = cur
                            break
                    time.sleep(0.1)
                self.assertIsNotNone(us, 'status.json did not reach running with decoded frames')
                self.assertEqual(us['source_mode'], 'unix')
                self.assertTrue(us['source_connected'])
                self.assertEqual(us['video_tx_devices'], 1)

                # POST /api/reset clears counters
                code, _, body = http_req(base + '/api/reset', method='POST')
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(body.decode())['reset'])
                code, _, body = http_req(base + '/api/devices')
                self.assertEqual(json.loads(body.decode()), [])
            finally:
                stop_srv.set()
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
                ln.close()
                self.assertEqual(rc, 0)
                self.assertFalse(status_path.exists(), 'status.json should be removed on SIGTERM')

    def test_pcap_file_replay_and_web_dir(self):
        port = free_port()
        frames = build_synthetic_video_frames()
        pcap_blob = build_pcap_stream(frames, base_ts=100.0, step_s=0.0005)
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-replay-') as td:
            pcap_path = Path(td) / 'sample.pcap'
            pcap_path.write_bytes(pcap_blob)
            web_dir = Path(td) / 'web'
            web_dir.mkdir()
            (web_dir / 'index.html').write_text('<html>CUSTOM_WEB_DIR</html>')
            secret = Path(td) / 'outside_secret.txt'
            secret.write_text('OUTSIDE_SECRET_DO_NOT_SERVE')
            (web_dir / 'leak.txt').symlink_to(secret)

            proc = subprocess.Popen(
                [str(BIN),
                 '-pcap-file', str(pcap_path),
                 '-web-dir', str(web_dir),
                 '-listen', f'127.0.0.1:{port}'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                snap = None
                for _ in range(60):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            if data.get('devices'):
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)
                self.assertIsNotNone(snap)
                self.assertEqual(snap['source']['mode'], 'pcap_file')
                code, _, body = http_req(base + '/')
                self.assertEqual(code, 200)
                self.assertIn(b'CUSTOM_WEB_DIR', body)
                # Symlink escaping -web-dir must NOT leak outside file
                code, _, body = http_req(base + '/leak.txt')
                self.assertNotIn(b'OUTSIDE_SECRET_DO_NOT_SERVE', body)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_rejects_non_dlt_user0_pcap_and_invalid_cli_ints(self):
        # Invalid CLI integer arguments must fail cleanly
        for bad_args in (['-min-confidence', '150'], ['-min-payload', 'abc'], ['-min-packets', '0']):
            r = subprocess.run([str(BIN)] + bad_args, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(r.returncode, 0, bad_args)

        # Non-DLT_USER0 (e.g. Ethernet linktype=1) PCAP must be rejected
        port = free_port()
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-dlt-') as td:
            bad_pcap = Path(td) / 'eth.pcap'
            # Valid PCAP global header with linktype=1 (DLT_EN10MB) instead of 147 (DLT_USER0)
            hdr = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            rec = struct.pack('<IIII', 1, 0, 24, 24) + b'\x00' * 24
            bad_pcap.write_bytes(hdr + rec)
            proc = subprocess.Popen(
                [str(BIN), '-pcap-file', str(bad_pcap), '-listen', f'127.0.0.1:{port}'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                health = None
                for _ in range(40):
                    try:
                        code, _, body = http_req(base + '/api/health')
                        if code == 200:
                            health = json.loads(body.decode())
                            if health['source'].get('last_error'):
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)
                self.assertIsNotNone(health)
                self.assertIn('linktype', health['source'].get('last_error', '').lower())
                code, _, body = http_req(base + '/api/snapshot?all=true')
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body.decode())['devices'], [])
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_arq_recovery_and_weak_camera_snapshot_json(self):
        """E2E daemon test: mid-frame + post-EOI ARQ hole-filling populates arq_recovered_pkts
        in /api/snapshot JSON and stitches all 17 slices cleanly."""
        row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
        scan = bytearray([0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3])
        for r in range(17):
            if r > 0:
                scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
            scan += row
        scan += bytes([0xFF, 0xD9])

        total_pkts = (len(scan) + 30) // 31
        drop_mid = 10
        drop_post = 35
        records = []
        ts = 3000.0
        for i in range(total_pkts):
            chunk = bytearray(31)
            part = scan[i * 31:(i + 1) * 31]
            chunk[:len(part)] = part
            pipe = 0xcc + (i & 3)
            hdr = bytes([
                0x01, 20 + (i % 5), 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
                0x12, 0x34, 0x20, 0x00,
                0x56, 0x95, 0xa9, 0xa9, pipe, 0x00,
            ])
            frame = hdr + bytes([10 + i]) + bytes(chunk)
            if i not in (drop_mid, drop_post):
                records.append((ts, frame))
            ts += 0.000161
            if i == drop_mid + 4:
                # Mid-frame backward ARQ retransmit for drop_mid
                mchunk = bytearray(31)
                mpart = scan[drop_mid * 31:(drop_mid + 1) * 31]
                mchunk[:len(mpart)] = mpart
                mhdr = bytes([
                    0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
                    0x12, 0x34, 0x20, 0x00,
                    0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
                ])
                records.append((ts, mhdr + bytes([10 + drop_mid]) + bytes(mchunk)))
                ts += 0.000161
        # Post-EOI ARQ retransmit for drop_post within 45 ms holdoff
        pchunk = bytearray(31)
        ppart = scan[drop_post * 31:(drop_post + 1) * 31]
        pchunk[:len(ppart)] = ppart
        phdr = bytes([
            0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00,
            0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
        ])
        records.append((ts + 0.010, phdr + bytes([10 + drop_post]) + bytes(pchunk)))
        # Audio marker +0.1s later to flush reorder buffer
        records.append((ts + 0.100, phdr + bytes([200, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27)))

        out = bytearray(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147))
        for rts, f in records:
            sec = int(rts)
            usec = int((rts - sec) * 1_000_000)
            out += struct.pack('<IIII', sec, usec, len(f), len(f)) + f

        port = free_port()
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-arq-') as td:
            pcap_path = Path(td) / 'arq.pcap'
            pcap_path.write_bytes(bytes(out))
            proc = subprocess.Popen(
                [str(BIN), '-pcap-file', str(pcap_path), '-listen', f'127.0.0.1:{port}'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                snap = None
                for _ in range(60):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            v = data.get('video', {}).get('56:95:a9:a9:cc/38')
                            if v and v.get('frames_decoded', 0) >= 1:
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)
                self.assertIsNotNone(snap, 'timed out waiting for ARQ-repaired frame')
                vinfo = snap['video']['56:95:a9:a9:cc/38']
                self.assertEqual(vinfo['frames_decoded'], 1)
                self.assertEqual(vinfo['arq_recovered_pkts'], 2)
                self.assertEqual(vinfo['last_slices'], 17)
                qdev = urllib.parse.quote('56:95:a9:a9:cc/38', safe='')
                code, _, jpg = http_req(f'{base}/api/video/frame.jpg?device_id={qdev}')
                self.assertEqual(code, 200)
                self.assertEqual(parse_jpeg_sof0(jpg), (480, 272))
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_esb_and_esb_video_spas_prefix_focus_and_mesh_diversity(self):
        import re
        import shutil
        esbv_html = (ROOT / 'services/esb-video/web/index.html').read_text(encoding='utf-8')
        esb_html = (ROOT / 'services/esb/web/index.html').read_text(encoding='utf-8')

        # ESB-Video SPA has per-TX Focus TX (4-byte prefix), Audio toggle, and 4-Ant Diversity buttons
        for tok in ('vt-focus', 'vt-audio', 'vt-div', 'txPrefix8', 'diversityParamsForDev',
                    'api/audio/pcm', 'api/mesh/esb/diversity', 'svc/esb/api/control', 'btnMeshDiversity'):
            self.assertIn(tok, esbv_html, f'missing {tok} in esb-video SPA')

        # ESB SPA focuses 4-byte TX prefix (not single 5-byte pipe) + has mesh diversity toggle
        for tok in ('txPfx = normHex.length >= 10 ? normHex.slice(0, 8) : normHex',
                    'Focus TX', 'btn-mesh-diversity', 'api/mesh/esb/diversity'):
            self.assertIn(tok, esb_html, f'missing {tok} in esb SPA')

        node = shutil.which('node')
        if node:
            for name, html in (('esb-video', esbv_html), ('esb', esb_html)):
                scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
                self.assertTrue(scripts, name)
                with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
                    f.write('\n'.join(scripts))
                    js_path = Path(f.name)
                try:
                    r = subprocess.run([node, '--check', str(js_path)], capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, f'{name} node --check failed:\n{r.stderr}')
                finally:
                    js_path.unlink(missing_ok=True)

    def test_multistream_concurrent_tx_and_audio_pcm_endpoint(self):
        """E2E multi-stream test: 4 concurrent interleaved TXs + 100 noise devices + G.711 A-law
        /api/audio/pcm live streaming and clean 400/404 validation."""
        row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
        scan = bytearray([0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3])
        for r in range(17):
            if r > 0:
                scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
            scan += row
        scan += bytes([0xFF, 0xD9])
        total_pkts = (len(scan) + 30) // 31

        # Build 4 concurrent interleaved synthetic video TXs (a0..a3:11:22:33:00/38) + 100 noise
        tx_prefixes = [bytes([0xa0 + i, 0x11, 0x22, 0x33]) for i in range(4)]
        tx_ids = [f'{0xa0 + i:02x}:11:22:33:00/38' for i in range(4)]
        init_recs = []
        ts = 4000.0
        for p_idx in range(total_pkts):
            chunk = bytearray(31)
            part = scan[p_idx * 31:(p_idx + 1) * 31]
            chunk[:len(part)] = part
            for tx_i, pfx in enumerate(tx_prefixes):
                hdr = bytes([
                    0x01, 10 + tx_i * 8 + (p_idx % 4), 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
                    0x12, 0x34, 0x20, 0x00,
                ]) + pfx + bytes([p_idx & 3, 0x00])
                init_recs.append((ts, hdr + bytes([1 + (p_idx % 254)]) + bytes(chunk)))
            ts += 0.000161
        # Mix 100 distinct single-packet noise addresses
        for ni in range(100):
            nhdr = bytes([
                0x01, ni % 70, 0x05, 0x13, 0x00, 0xa8, 0xa1, 0x02,
                0x11, 0x22, 0x06, 0x00, 0x71, 0x00, ni, 0xaa, 0x01, 0x00,
            ]) + b'\x01\x02\x03\x04\x05\x06'
            init_recs.append((ts, nhdr))
        # Flush frames + seed audio_packets on TX0
        ts += 0.050
        for tx_i, pfx in enumerate(tx_prefixes):
            ahdr = bytes([
                0x01, 10 + tx_i * 8, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
                0x12, 0x34, 0x20, 0x00,
            ]) + pfx + bytes([0, 0x00])
            init_recs.append((ts, ahdr + bytes([100, 0xa5, 0xa5, 0xa5, 0xa5, 34, 255 - 34, 0x00, 0xff]) + bytes([0xD5] * 23)))
        init_recs.append((ts + 0.060, bytes([
            0x01, 10, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00,
        ]) + tx_prefixes[0] + bytes([0, 0x00, 200]) + bytes(31)))

        def encode_recs(recs):
            out = bytearray()
            for rts, f in recs:
                sec = int(rts)
                usec = int((rts - sec) * 1_000_000)
                out += struct.pack('<IIII', sec, usec, len(f), len(f)) + f
            return bytes(out)

        pcap_hdr = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)
        init_blob = pcap_hdr + encode_recs(init_recs)

        # Build a second live audio burst sent AFTER /api/audio/pcm connects
        live_audio_recs = []
        ats = ts + 0.200
        ahdr0 = bytes([
            0x01, 10, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00,
        ]) + tx_prefixes[0] + bytes([0, 0x00])
        live_audio_recs.append((ats, ahdr0 + bytes([10, 0xa5, 0xa5, 0xa5, 0xa5, 34, 255 - 34, 0x00, 0xff]) + bytes([0xAA] * 23)))
        for k in range(1, 34):
            ats += 0.000161
            live_audio_recs.append((ats, ahdr0 + bytes([10 + k]) + bytes([0xAA] * 31)))
        # Push past 35 ms reorder window
        live_audio_recs.append((ats + 0.060, ahdr0 + bytes([120, 0x5a, 0x5a, 0x5a, 0x5a]) + bytes(27)))
        audio_blob = encode_recs(live_audio_recs)

        port = free_port()
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-multi-') as td:
            sock_path = Path(td) / 'esb.sock'
            stop_srv = threading.Event()
            send_audio = threading.Event()

            ln = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ln.bind(str(sock_path))
            ln.listen(4)
            ln.settimeout(0.2)

            def feed_unix():
                while not stop_srv.is_set():
                    try:
                        conn, _ = ln.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        try:
                            conn.sendall(init_blob)
                            if send_audio.wait(timeout=5.0) and not stop_srv.is_set():
                                conn.sendall(audio_blob)
                            while not stop_srv.is_set():
                                time.sleep(0.05)
                        except OSError:
                            pass

            t = threading.Thread(target=feed_unix, daemon=True)
            t.start()

            proc = subprocess.Popen(
                [str(BIN), '-source', f'unix://{sock_path}', '-listen', f'127.0.0.1:{port}'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                snap = None
                for _ in range(80):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            vmap = data.get('video', {})
                            if all(vmap.get(tid, {}).get('frames_decoded', 0) >= 1 for tid in tx_ids):
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)
                self.assertIsNotNone(snap, 'timed out waiting for all 4 concurrent video TXs')
                self.assertEqual(snap['stats']['video_tx_devices'], 4)
                self.assertEqual(snap['stats']['filtered_noise_devices'], 100)
                for tid in tx_ids:
                    self.assertEqual(snap['video'][tid]['packet_loss_pct'], 0.0, tid)
                    self.assertEqual(snap['video'][tid]['last_slices'], 17, tid)

                # /api/audio/pcm validation (400 missing, 404 unknown)
                code, _, _ = http_req(f'{base}/api/audio/pcm')
                self.assertEqual(code, 400)
                code, _, _ = http_req(f'{base}/api/audio/pcm?device_id=nonexistent')
                self.assertEqual(code, 404)

                # Live /api/audio/pcm stream delivers exact decoded G.711 A-law (+32256 for 0xAA)
                qdev0 = urllib.parse.quote(tx_ids[0], safe='')
                with urllib.request.urlopen(f'{base}/api/audio/pcm?device_id={qdev0}', timeout=5) as r:
                    self.assertIn('audio/L16', r.headers.get('Content-Type', ''))
                    send_audio.set()
                    pcm_bytes = r.read(1046 * 2)
                    self.assertEqual(len(pcm_bytes), 1046 * 2)
                    samples = struct.unpack(f'<{1046}h', pcm_bytes)
                    self.assertEqual(samples[0], 32256)
                    self.assertEqual(samples[-1], 32256)
            finally:
                stop_srv.set()
                send_audio.set()
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
                ln.close()


if __name__ == '__main__':
    unittest.main()
