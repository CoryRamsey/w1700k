# SPDX-License-Identifier: MIT
"""Comprehensive host E2E tests for the w1700k-txd Benchtop RF Signal Generator
WebUI SPA, HTTP/TCP JSON control plane, RF safety interlocks, and Hub /svc/tx/
reverse-proxy integration.

Supports overriding binaries via environment variables:
  - W1700K_TXD_BIN  (defaults to services/tx/build/host/w1700k-txd)
  - W1700K_HUBD_BIN (defaults to services/hub/build/host/w1700k-hubd)
so the entire suite can also run directly under ASan/UBSan-instrumented builds.
"""
from __future__ import annotations

import http.client
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
TX_DIR = ROOT / 'services/tx'
HUB_DIR = ROOT / 'services/hub'
TX_HTML = TX_DIR / 'web/index.html'
HUB_HTML = HUB_DIR / 'web/index.html'


def _txd_bin() -> Path:
    return Path(os.environ.get('W1700K_TXD_BIN', str(TX_DIR / 'build/host/w1700k-txd')))


def _hubd_bin() -> Path:
    return Path(os.environ.get('W1700K_HUBD_BIN', str(HUB_DIR / 'build/host/w1700k-hubd')))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _wait_tcp(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f'TCP port {port} did not open within {timeout}s')


def _wait_file_nonempty(path: Path, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            txt = path.read_text().strip()
            if txt:
                return txt
        time.sleep(0.05)
    raise TimeoutError(f'{path} was not populated within {timeout}s')


def _http_raw(port: int, method: str, path: str, body: bytes | None = None,
              headers: dict[str, str] | None = None, timeout: float = 10.0) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        if body is not None and 'Content-Type' not in hdrs:
            hdrs['Content-Type'] = 'application/json'
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    finally:
        conn.close()


def _http_json(port: int, method: str, path: str, payload: dict | None = None,
               timeout: float = 10.0) -> tuple[int, dict]:
    body = json.dumps(payload).encode('utf-8') if payload is not None else None
    status, hdrs, data = _http_raw(port, method, path, body=body, timeout=timeout)
    try:
        doc = json.loads(data.decode('utf-8'))
    except Exception as exc:
        raise AssertionError(
            f'{method} {path} returned HTTP {status} with non-JSON body: {data!r}'
        ) from exc
    return status, doc


def _tcp_json_cmd(port: int, payload: dict, timeout: float = 5.0) -> dict:
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(payload) + '\n').encode('utf-8'))
        line = sock.makefile('r', encoding='utf-8').readline()
    return json.loads(line)


def _extract_scripts(html: str) -> list[str]:
    return re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>', html, flags=re.DOTALL | re.IGNORECASE)


def _check_js_syntax(html: str, label: str) -> None:
    scripts = _extract_scripts(html)
    assert scripts, f'{label}: expected at least one inline <script> block'
    node = shutil.which('node')
    if node:
        for idx, code in enumerate(scripts):
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as tf:
                tf.write(code)
                tf_path = tf.name
            try:
                res = subprocess.run([node, '--check', tf_path], capture_output=True, text=True, timeout=15)
                assert res.returncode == 0, f'{label} script[{idx}] JS syntax error:\n{res.stderr}'
            finally:
                os.unlink(tf_path)
    else:
        # Fallback basic balanced-brace check if node is unavailable
        joined = '\n'.join(scripts)
        assert joined.count('{') == joined.count('}'), f'{label}: unbalanced braces in JS'


def _ensure_host_binaries() -> None:
    txd = _txd_bin()
    if not txd.is_file():
        res = subprocess.run([sys.executable, str(TX_DIR / 'build.py'), 'host'],
                             cwd=ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f'failed building w1700k-txd:\n{res.stderr}\n{res.stdout}')
    hubd = _hubd_bin()
    if not hubd.is_file():
        res = subprocess.run([sys.executable, str(HUB_DIR / 'build.py'), 'host'],
                             cwd=ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f'failed building w1700k-hubd:\n{res.stderr}\n{res.stdout}')


def _bin_freq_khz(idx: int, bins: int, fs_msps: float) -> float:
    """Convert FFT-shifted bin index [0..bins-1] to baseband offset in kHz."""
    return ((idx + 0.5) / bins - 0.5) * fs_msps * 1000.0


def _local_peak_db_near(bins_db: list[float], fs_msps: float, target_khz: float,
                        tol_khz: float = 350.0) -> float:
    n = len(bins_db)
    vals = [
        bins_db[i]
        for i in range(n)
        if abs(_bin_freq_khz(i, n, fs_msps) - target_khz) <= tol_khz
    ]
    assert vals, f'no FFT bins within +/-{tol_khz} kHz of {target_khz} kHz'
    return max(vals)


class TxSpaStaticTests(unittest.TestCase):
    """Static verification of embedded TX and Hub SPA HTML/JS hygiene."""

    def test_tx_spa_html_has_no_cdn_and_valid_js(self) -> None:
        self.assertTrue(TX_HTML.is_file(), f'missing {TX_HTML}')
        html = TX_HTML.read_text(encoding='utf-8')
        self.assertTrue(html.lstrip().lower().startswith('<!doctype html>'))
        # Zero external CDN or remote asset fetches
        self.assertNotRegex(
            html,
            r'(?i)(https?://|//cdn\.|unpkg\.com|jsdelivr\.net|googleapis\.com|cloudflare\.com)',
            'TX SPA must not reference external URLs/CDNs',
        )
        # Relative API URLs so both direct :7702 and Hub /svc/tx/ (and /peer/<id>/svc/tx/) work
        self.assertIn('./api/status', html)
        self.assertIn('./api/ctl', html)
        self.assertNotRegex(html, r"""fetch\(\s*['"]/api/""", 'TX SPA must use relative ./api/... URLs')
        _check_js_syntax(html, 'services/tx/web/index.html')

    def test_hub_spa_tx_tile_and_valid_js(self) -> None:
        self.assertTrue(HUB_HTML.is_file(), f'missing {HUB_HTML}')
        html = HUB_HTML.read_text(encoding='utf-8')
        self.assertIn('./svc/tx/', html)
        self.assertIn('Open Signal Generator', html)
        self.assertIn('btn-tx-mute', html)
        self.assertIn('./svc/tx/api/ctl', html)
        self.assertIn('data-tx-field="mode"', html)
        self.assertIn('INTERLOCK:', html)
        _check_js_syntax(html, 'services/hub/web/index.html')


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon E2E tests')
class TxWebUiControlPlaneTests(unittest.TestCase):
    """End-to-end tests against live `w1700k-txd serve --synthetic`."""

    @classmethod
    def setUpClass(cls) -> None:
        _ensure_host_binaries()

    def _start_txd(self, extra_args: list[str] | None = None) -> tuple[subprocess.Popen, int, int, Path]:
        td = Path(tempfile.mkdtemp(prefix='w1700k-tx-webui-'))
        self.addCleanup(shutil.rmtree, td, True)
        iq_port = _free_port()
        ctl_port = _free_port()
        status_path = td / 'status.json'
        cmd = [
            str(_txd_bin()), 'serve',
            '--listen', '127.0.0.1',
            '--port', str(iq_port),
            '--ctl-port', str(ctl_port),
            '--status', str(status_path),
            '--synthetic',
            *(extra_args or ['-b', '0', '-m', 'loopback']),
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def _cleanup() -> None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        self.addCleanup(_cleanup)
        _wait_tcp(ctl_port)
        return proc, iq_port, ctl_port, status_path

    def test_01_spa_serving_headers_and_exact_body(self) -> None:
        _, _, ctl_port, _ = self._start_txd()
        expected = TX_HTML.read_bytes()

        for path in ('/', '/index.html', '/?foo=bar'):
            st, hdrs, body = _http_raw(ctl_port, 'GET', path)
            self.assertEqual(st, 200, f'GET {path} failed')
            self.assertIn('text/html', hdrs.get('content-type', ''))
            self.assertEqual(hdrs.get('x-content-type-options'), 'nosniff')
            self.assertEqual(hdrs.get('cache-control'), 'no-store')
            self.assertEqual(body, expected)

        st, hdrs, body = _http_raw(ctl_port, 'HEAD', '/')
        self.assertEqual(st, 200)
        self.assertIn('text/html', hdrs.get('content-type', ''))
        self.assertEqual(body, b'')
        self.assertEqual(int(hdrs.get('content-length', '0')), len(expected))

        st, doc = _http_json(ctl_port, 'POST', '/', {'cmd': 'status'})
        self.assertEqual(st, 405)
        self.assertFalse(doc['ok'])

    def test_02_all_generator_modes_and_rx_fft_verification(self) -> None:
        _, iq_port, ctl_port, status_path = self._start_txd()

        # Initial idle status
        st, s0 = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertTrue(s0['ok'])
        self.assertFalse(s0['rf_on'])
        self.assertEqual(s0['gen_mode'], 'idle')
        self.assertEqual(s0['mode'], 'loopback')
        self.assertFalse(s0['allow_antenna'])
        self.assertTrue(s0['lpbk_guard_verified'])
        self.assertTrue(s0['epa_off'])
        self.assertEqual(s0['band'], 0)
        self.assertAlmostEqual(s0['freq_mhz'], 2442.0, places=2)
        self.assertEqual(s0['iq_port'], iq_port)
        self.assertEqual(s0['ctl_port'], ctl_port)
        self.assertIn('cal', s0)
        self.assertIn('gen_params', s0)

        # Idle rx_fft should be at thermal noise floor
        st, fft_idle = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 256})
        self.assertEqual(st, 200)
        self.assertTrue(fft_idle['ok'])
        self.assertFalse(fft_idle['rf_on'])
        self.assertEqual(len(fft_idle['bins_db']), 256)
        self.assertTrue(all(math.isfinite(v) and -130.0 <= v <= 10.0 for v in fft_idle['bins_db']))
        self.assertLess(fft_idle['peak_db'], -50.0, f'idle spectrum too hot: {fft_idle["peak_db"]}')

        # 1. CW tone (+1250 kHz) -> verify peak_khz matches +1250 kHz
        st, r = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'tone', 'freq_khz': 1250.0, 'amp': 700})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertTrue(r['rf_on'])
        st, fft = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 256})
        self.assertEqual(st, 200)
        self.assertTrue(fft['ok'])
        self.assertTrue(fft['rf_on'])
        self.assertEqual(fft['gen_mode'], 'tone')
        self.assertAlmostEqual(fft['peak_khz'], 1250.0, delta=150.0)
        self.assertGreater(fft['peak_db'], -30.0)
        self.assertGreater(fft['imrr_db'], 25.0)
        st, st_doc = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertTrue(st_doc['rf_on'])
        self.assertEqual(st_doc['gen_mode'], 'tone')
        self.assertIsNotNone(st_doc['imrr_db'])
        self.assertIsNotNone(st_doc['lo_dbc'])

        # Wide-offset CW tone (-3125 kHz) -> fs_msps == 16.0
        st, r = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'tone', 'freq_khz': -3125.0, 'amp': 650})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertAlmostEqual(r['fs_msps'], 16.0, places=1)
        # Idle connect/close on IQ port :7701 must NOT mute an active WebUI generator
        with socket.create_connection(('127.0.0.1', iq_port), timeout=2.0):
            pass
        time.sleep(0.15)
        st, st_after_iq_probe = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertTrue(st_after_iq_probe['rf_on'], 'idle :7701 disconnect unexpectedly muted active tone')
        st, fft = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 512})
        self.assertEqual(st, 200)
        self.assertEqual(len(fft['bins_db']), 512)
        self.assertAlmostEqual(fft['peak_khz'], -3125.0, delta=150.0)

        # 2. Two-tone (+1000 kHz & +2500 kHz) -> both peaks present well above noise floor
        st, r = _http_json(ctl_port, 'POST', '/api/ctl',
                           {'cmd': 'twotone', 'f1_khz': 1000.0, 'f2_khz': 2500.0, 'amp': 700})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertTrue(r['rf_on'])
        st, fft2 = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 512})
        self.assertEqual(st, 200)
        self.assertEqual(fft2['gen_mode'], 'twotone')
        floor_db = statistics.median(fft2['bins_db'])
        p1 = _local_peak_db_near(fft2['bins_db'], fft2['fs_msps'], r['f1_khz'], tol_khz=250.0)
        p2 = _local_peak_db_near(fft2['bins_db'], fft2['fs_msps'], r['f2_khz'], tol_khz=250.0)
        self.assertGreater(p1 - floor_db, 25.0, f'tone1 weak: p1={p1} floor={floor_db}')
        self.assertGreater(p2 - floor_db, 25.0, f'tone2 weak: p2={p2} floor={floor_db}')
        # Peak frequency reported must match one of the two tones
        self.assertTrue(
            abs(fft2['peak_khz'] - r['f1_khz']) < 200.0 or abs(fft2['peak_khz'] - r['f2_khz']) < 200.0,
            f'twotone peak_khz={fft2["peak_khz"]} did not match {r["f1_khz"]} or {r["f2_khz"]}',
        )

        # 3. SIGGEN presets: bw20, bw40, bw80, bw160, bw320, then off
        for preset in ('bw20', 'bw40', 'bw80', 'bw160', 'bw320'):
            st, r = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'siggen', 'preset': preset})
            self.assertEqual(st, 200, f'siggen {preset} failed: {r}')
            self.assertTrue(r['ok'])
            self.assertTrue(r['rf_on'])
            self.assertEqual(r['preset'], preset)
            st, st_doc = _http_json(ctl_port, 'GET', '/api/status')
            self.assertEqual(st_doc['gen_mode'], 'siggen')
            self.assertEqual(st_doc['gen_params']['preset'], preset)
            st, ffts = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 256})
            self.assertEqual(st, 200)
            self.assertGreater(ffts['peak_db'], -35.0, f'siggen {preset} missing RF energy')

        st, r = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'siggen', 'preset': 'off'})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertFalse(r['rf_on'])
        st, st_doc = _http_json(ctl_port, 'GET', '/api/status')
        self.assertFalse(st_doc['rf_on'])
        self.assertEqual(st_doc['gen_mode'], 'idle')

        # 4. FMCW chirp
        st, r = _http_json(ctl_port, 'POST', '/api/ctl',
                           {'cmd': 'fmcw', 'f0_khz': -1500.0, 'f1_khz': 1500.0,
                            'sweep_us': 200.0, 'tri': True, 'amp': 700})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertTrue(r['rf_on'])
        self.assertTrue(r['tri'])
        st, fft_fmcw = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 256})
        self.assertEqual(st, 200)
        self.assertEqual(fft_fmcw['gen_mode'], 'fmcw')
        self.assertGreater(fft_fmcw['peak_db'], -40.0)
        self.assertLessEqual(abs(fft_fmcw['peak_khz']), 2000.0)

        # 5. GFSK with special JSON characters (verifies JSON escaping in status + status.json)
        tricky_text = 'W1700K "quote" \\slash\tOK'
        st, r = _http_json(ctl_port, 'POST', '/api/ctl',
                           {'cmd': 'gfsk', 'text': tricky_text, 'bitrate_kbps': 1000.0,
                            'dev_khz': 250.0, 'if_khz': 1200.0, 'amp': 700, 'loop': True})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertTrue(r['rf_on'])
        st, st_doc = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertEqual(st_doc['gen_mode'], 'gfsk')
        self.assertEqual(st_doc['gen_params']['text'], tricky_text)
        # Ensure status.json written on disk is also valid JSON
        disk_status = json.loads(status_path.read_text(encoding='utf-8'))
        self.assertEqual(disk_status['gen_mode'], 'gfsk')
        self.assertTrue(disk_status['rf_on'])
        st, fft_gfsk = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 256})
        self.assertEqual(st, 200)
        self.assertGreater(fft_gfsk['peak_db'], -40.0)

        # 6. LoRa
        st, r = _http_json(ctl_port, 'POST', '/api/ctl',
                           {'cmd': 'lora', 'sf': 7, 'bw_khz': 500.0, 'preamble': 8,
                            'sync_word': 0x12, 'if_khz': -1000.0, 'amp': 700, 'loop': True})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertTrue(r['rf_on'])
        self.assertEqual(r['sf'], 7)
        st, fft_lora = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 256})
        self.assertEqual(st, 200)
        self.assertEqual(fft_lora['gen_mode'], 'lora')
        self.assertGreater(fft_lora['peak_db'], -40.0)

        # 7. autocal (loopback only, disarms after)
        st, cal = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'autocal'})
        self.assertEqual(st, 200)
        self.assertTrue(cal['ok'])
        self.assertFalse(cal['rf_on'])
        self.assertTrue(cal['lpbk_guard_verified'])
        self.assertTrue(cal['epa_off'])
        self.assertGreater(cal['after']['imrr_db'], cal['before']['imrr_db'])
        self.assertLess(cal['after']['lo_dbc'], cal['before']['lo_dbc'])
        st, st_doc = _http_json(ctl_port, 'GET', '/api/status')
        self.assertFalse(st_doc['rf_on'])
        self.assertEqual(st_doc['cal'], cal['cal'])

        # 8. selftest via /api/ctl
        st, stest = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'selftest', 'band': 0})
        self.assertEqual(st, 200)
        self.assertTrue(stest['ok'])
        self.assertTrue(stest['pass'])
        self.assertTrue(stest['lpbk_guard_verified'])
        self.assertTrue(stest['epa_off'])

        # 9. Re-arm tone then stop/mute -> rf_on:false and rx_fft returns to noise floor
        st, _ = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'tone', 'freq_khz': 1500.0})
        self.assertEqual(st, 200)
        st, r = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'stop'})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        self.assertFalse(r['rf_on'])
        st, fft_muted = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'rx_fft', 'bins': 1024})
        self.assertEqual(st, 200)
        self.assertEqual(len(fft_muted['bins_db']), 1024)
        self.assertFalse(fft_muted['rf_on'])
        self.assertLess(fft_muted['peak_db'], -50.0)

        # 10. Config band/freq/gain/rate/format switching
        st, cfg = _http_json(ctl_port, 'POST', '/api/ctl',
                             {'cmd': 'config', 'band': 1, 'freq_mhz': 5200.0,
                              'gain_db': -3.5, 'amp': 500, 'rate_msps': 2.0, 'format': 'cs16'})
        self.assertEqual(st, 200)
        self.assertTrue(cfg['ok'])
        self.assertEqual(cfg['band'], 1)
        self.assertAlmostEqual(cfg['freq_mhz'], 5200.0, places=2)
        self.assertAlmostEqual(cfg['gain_db'], -3.5, places=2)
        self.assertEqual(cfg['format'], 'cs16')

    def test_03_rf_safety_fail_closed(self) -> None:
        # Part A: Loopback daemon without --allow-antenna rejects antenna mode (403)
        _, _, ctl_port, _ = self._start_txd(['-b', '0', '-m', 'loopback'])
        st, doc = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'config', 'mode': 'antenna'})
        self.assertEqual(st, 403)
        self.assertFalse(doc['ok'])
        st, status = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(status['mode'], 'loopback')

        # Switching to digital mode -> autocal & selftest MUST fail closed (403)
        st, doc = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'config', 'mode': 'digital'})
        self.assertEqual(st, 200)
        self.assertTrue(doc['ok'])

        st, doc = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'autocal'})
        self.assertEqual(st, 403)
        self.assertFalse(doc['ok'])
        self.assertFalse(doc['lpbk_guard_verified'])

        st, doc = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'selftest', 'band': 0})
        self.assertEqual(st, 403)
        self.assertFalse(doc['ok'])
        self.assertFalse(doc['lpbk_guard_verified'])

        st, doc = _http_json(ctl_port, 'POST', '/api/selftest', {'band': 0})
        self.assertEqual(st, 403)
        self.assertFalse(doc['ok'])

        # Part B: Daemon started with --allow-antenna in antenna mode rejects autocal/selftest (403)
        _, _, ant_port, _ = self._start_txd(['-b', '0', '-m', 'antenna', '--allow-antenna'])
        for path, payload in (
            ('/api/ctl', {'cmd': 'autocal'}),
            ('/api/ctl', {'cmd': 'selftest', 'band': 0}),
            ('/api/selftest', {'band': 0}),
        ):
            st, doc = _http_json(ant_port, 'POST', path, payload)
            self.assertEqual(st, 403, f'expected 403 for {path} {payload} in antenna mode')
            self.assertFalse(doc['ok'])

        # Part C: Starting serve -m antenna without --allow-antenna fails immediately
        res = subprocess.run(
            [str(_txd_bin()), 'serve', '--listen', '127.0.0.1',
             '--port', str(_free_port()), '--ctl-port', str(_free_port()),
             '-b', '0', '-m', 'antenna', '--synthetic'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('--allow-antenna', res.stderr)

    def test_04_invalid_params_and_http_hardening(self) -> None:
        _, _, ctl_port, _ = self._start_txd()

        bad_ctl_cases = [
            ({'cmd': 'config', 'band': 3}, 400),
            ({'cmd': 'config', 'band': -1}, 400),
            ({'cmd': 'config', 'band': 1.5}, 400),
            ({'cmd': 'config', 'band': 0, 'freq_mhz': 5500.0}, 400),
            ({'cmd': 'config', 'rate_msps': 99.0}, 400),
            ({'cmd': 'config', 'format': 'f64'}, 400),
            ({'cmd': 'config', 'mode': 'bogus'}, 400),
            ({'cmd': 'siggen'}, 400),
            ({'cmd': 'siggen', 'preset': 'bw999'}, 400),
            ({'cmd': 'tone', 'freq_khz': 9000.0}, 400),
            ({'cmd': 'twotone', 'f1_khz': 8000.0, 'f2_khz': 1000.0}, 400),
            ({'cmd': 'fmcw', 'f0_khz': -3000.0, 'f1_khz': 1000.0}, 400),
            ({'cmd': 'fmcw', 'sweep_us': 1.0}, 400),
            ({'cmd': 'gfsk', 'text': ''}, 400),
            ({'cmd': 'gfsk', 'text': 12345}, 400),
            ({'cmd': 'gfsk', 'bitrate_kbps': 9999.0}, 400),
            ({'cmd': 'lora', 'sf': 15}, 400),
            ({'cmd': 'rx_fft', 'bins': 100}, 400),
            ({'cmd': 'rx_fft', 'band': 9}, 400),
            ({'cmd': 'nonexistent'}, 400),
            ({}, 400),
        ]
        for payload, exp_status in bad_ctl_cases:
            st, doc = _http_json(ctl_port, 'POST', '/api/ctl', payload)
            self.assertEqual(st, exp_status, f'payload={payload} got {st}: {doc}')
            self.assertFalse(doc['ok'])

        # Malformed JSON body
        st, _, data = _http_raw(ctl_port, 'POST', '/api/ctl', body=b'not valid json')
        self.assertEqual(st, 400)
        self.assertFalse(json.loads(data)['ok'])

        # Wrong HTTP methods -> 405
        for method, path in (('GET', '/api/ctl'), ('POST', '/api/status'), ('DELETE', '/api/selftest')):
            st, doc = _http_json(ctl_port, method, path)
            self.assertEqual(st, 405, f'{method} {path} got {st}')
            self.assertFalse(doc['ok'])

        # Unknown route -> 404
        st, doc = _http_json(ctl_port, 'GET', '/api/does-not-exist')
        self.assertEqual(st, 404)
        self.assertFalse(doc['ok'])

        # Oversized body (>4096 B) -> 413
        big_body = b'{"cmd":"gfsk","text":"' + (b'A' * 5000) + b'"}'
        st, _, data = _http_raw(ctl_port, 'POST', '/api/ctl', body=big_body)
        self.assertEqual(st, 413)
        self.assertFalse(json.loads(data)['ok'])

        # Raw socket tests for duplicate Content-Length (400) and Transfer-Encoding (501)
        with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as sock:
            sock.sendall(
                b'POST /api/ctl HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                b'Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}'
            )
            raw_resp = sock.recv(4096).decode('utf-8', errors='replace')
        self.assertIn('400 Bad Request', raw_resp)

        with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as sock:
            sock.sendall(
                b'POST /api/ctl HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n'
            )
            raw_resp = sock.recv(4096).decode('utf-8', errors='replace')
        self.assertIn('501 Not Implemented', raw_resp)

        # Daemon remains completely healthy after all error injections
        st, status = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertTrue(status['ok'])

    def test_05_tcp_json_and_http_shared_state_reflection(self) -> None:
        _, _, ctl_port, _ = self._start_txd()

        # 1. Drive tone via raw TCP JSON -> verify HTTP /api/status reflects it
        r = _tcp_json_cmd(ctl_port, {'cmd': 'tone', 'freq_khz': 1750.0, 'amp': 555})
        self.assertTrue(r['ok'])
        st, http_st = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertTrue(http_st['rf_on'])
        self.assertEqual(http_st['gen_mode'], 'tone')
        self.assertAlmostEqual(http_st['gen_params']['freq_khz'], 1750.0, places=1)
        self.assertEqual(http_st['amp'], 555)

        # 2. Switch to siggen via HTTP POST /api/ctl -> verify raw TCP JSON status reflects it
        st, r = _http_json(ctl_port, 'POST', '/api/ctl', {'cmd': 'siggen', 'preset': 'bw80'})
        self.assertEqual(st, 200)
        self.assertTrue(r['ok'])
        tcp_st = _tcp_json_cmd(ctl_port, {'cmd': 'status'})
        self.assertTrue(tcp_st['ok'])
        self.assertTrue(tcp_st['rf_on'])
        self.assertEqual(tcp_st['gen_mode'], 'siggen')
        self.assertEqual(tcp_st['gen_params']['preset'], 'bw80')

        # 3. Persistent raw TCP socket with multiple sequential commands -> HTTP reflects final state
        with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as sock:
            sock.settimeout(5.0)
            f = sock.makefile('r', encoding='utf-8')
            sock.sendall(b'{"cmd":"fmcw","f0_khz":-1000,"f1_khz":1000,"sweep_us":100}\n')
            r1 = json.loads(f.readline())
            self.assertTrue(r1['ok'])
            sock.sendall(b'{"cmd":"stop"}\n')
            r2 = json.loads(f.readline())
            self.assertTrue(r2['ok'])
            self.assertFalse(r2['rf_on'])

        st, http_st = _http_json(ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertFalse(http_st['rf_on'])
        self.assertEqual(http_st['gen_mode'], 'idle')


@unittest.skipUnless(sys.platform == 'linux', 'Linux host Hub + TX proxy E2E tests')
class HubTxProxyIntegrationTests(unittest.TestCase):
    """Verify Hub TX card rendering and `/svc/tx/` reverse proxy against live w1700k-txd."""

    @classmethod
    def setUpClass(cls) -> None:
        _ensure_host_binaries()

    def test_hub_tx_tile_and_reverse_proxy_end_to_end(self) -> None:
        td = Path(tempfile.mkdtemp(prefix='w1700k-hub-tx-proxy-'))
        self.addCleanup(shutil.rmtree, td, True)

        # 1. Start live w1700k-txd --synthetic writing status.json into tx run_dir
        tx_run = td / 'run-tx'
        tx_run.mkdir()
        (tx_run / 'wanted').write_text('')
        tx_iq_port = _free_port()
        tx_ctl_port = _free_port()
        tx_status_path = tx_run / 'status.json'
        tx_proc = subprocess.Popen(
            [
                str(_txd_bin()), 'serve',
                '--listen', '127.0.0.1',
                '--port', str(tx_iq_port),
                '--ctl-port', str(tx_ctl_port),
                '--status', str(tx_status_path),
                '-b', '0', '-m', 'loopback', '--synthetic',
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        def _stop_proc(p: subprocess.Popen) -> None:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=5)

        self.addCleanup(_stop_proc, tx_proc)
        _wait_tcp(tx_ctl_port)
        _wait_file_nonempty(tx_status_path)

        # 2. Prepare fake wrapper scripts and start w1700k-hubd wired to tx_ctl_port
        tx_script = td / 'ctl-tx'
        tx_script.write_text('#!/bin/sh\nexit 0\n')
        tx_script.chmod(0o755)
        noop_script = td / 'ctl-noop'
        noop_script.write_text('#!/bin/sh\nexit 0\n')
        noop_script.chmod(0o755)
        gps_script = td / 'ctl-gps'
        gps_script.write_text('#!/bin/sh\necho "gps=off"\necho "start=off"\necho "port=off"\n')
        gps_script.chmod(0o755)
        efr_script = td / 'ctl-efr32'
        efr_script.write_text('#!/bin/sh\necho "efr32=off"\necho "start=off"\necho "port=off"\n')
        efr_script.chmod(0o755)

        state_file = td / 'state.json'
        state_file.write_text(json.dumps({'session': 'tx', 'pid': tx_proc.pid}) + '\n')
        hub_status = td / 'hub-status.json'
        hub_port_file = td / 'hub.port'

        hub_args = [
            str(_hubd_bin()),
            '--listen', '127.0.0.1', '--port', '0',
            '--state', str(state_file),
            '--status', str(hub_status),
            '--port-file', str(hub_port_file),
            '--gps-script', str(gps_script),
            '--efr32-script', str(efr_script),
            '--tx-script', str(tx_script),
            '--tx-run', str(tx_run),
            '--tx-iq-port', str(tx_iq_port),
            '--tx-ctl-port', str(tx_ctl_port),
        ]
        # Point other services to non-running temp dirs so hub doesn't probe real /run
        for svc in ('sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar', 'elrs',
                    'esb', 'esb-video', 'droneid', 'ddc', 'fpv', 'sdr'):
            rdir = td / f'run-{svc}'
            rdir.mkdir()
            (rdir / 'hold').write_text('')
            hub_args.extend([f'--{svc}-script', str(noop_script), f'--{svc}-run', str(rdir)])

        hub_proc = subprocess.Popen(hub_args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(_stop_proc, hub_proc)
        hub_port = int(_wait_file_nonempty(hub_port_file))
        _wait_tcp(hub_port)

        # 3. Hub GET / serves TX card with ./svc/tx/ link
        st, hdrs, body = _http_raw(hub_port, 'GET', '/')
        self.assertEqual(st, 200)
        self.assertIn('text/html', hdrs.get('content-type', ''))
        hub_html = body.decode('utf-8')
        self.assertIn('./svc/tx/', hub_html)
        self.assertIn('Open Signal Generator', hub_html)
        self.assertIn('btn-tx-mute', hub_html)

        # 4. Hub GET /api/services reports tx with spa_port == tx_ctl_port
        st, svcs = _http_json(hub_port, 'GET', '/api/services')
        self.assertEqual(st, 200)
        tx_entry = next((s for s in svcs['services'] if s['id'] == 'tx'), None)
        self.assertIsNotNone(tx_entry, 'tx service missing from /api/services')
        self.assertEqual(tx_entry['spa_port'], tx_ctl_port)
        self.assertEqual(tx_entry['pcap_port'], tx_iq_port)

        # 5. Hub reverse-proxies GET /svc/tx/ -> exact TX SPA HTML
        st, hdrs, proxied_html = _http_raw(hub_port, 'GET', '/svc/tx/')
        self.assertEqual(st, 200)
        self.assertIn('text/html', hdrs.get('content-type', ''))
        self.assertEqual(proxied_html, TX_HTML.read_bytes())

        # 6. Hub reverse-proxies GET /svc/tx/api/status and POST /svc/tx/api/ctl
        st, p_status = _http_json(hub_port, 'GET', '/svc/tx/api/status')
        self.assertEqual(st, 200)
        self.assertTrue(p_status['ok'])
        self.assertEqual(p_status['mode'], 'loopback')
        self.assertFalse(p_status['rf_on'])

        st, p_tone = _http_json(hub_port, 'POST', '/svc/tx/api/ctl',
                                {'cmd': 'tone', 'freq_khz': 1250.0, 'amp': 650})
        self.assertEqual(st, 200)
        self.assertTrue(p_tone['ok'])
        self.assertTrue(p_tone['rf_on'])

        st, p_fft = _http_json(hub_port, 'POST', '/svc/tx/api/ctl', {'cmd': 'rx_fft', 'bins': 256})
        self.assertEqual(st, 200)
        self.assertTrue(p_fft['ok'])
        self.assertAlmostEqual(p_fft['peak_khz'], 1250.0, delta=150.0)

        # Direct status on tx_ctl_port reflects the proxied command
        st, d_status = _http_json(tx_ctl_port, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertTrue(d_status['rf_on'])
        self.assertEqual(d_status['gen_mode'], 'tone')

        # Antenna rejection propagates cleanly as HTTP 403 through Hub proxy
        st, p_ant = _http_json(hub_port, 'POST', '/svc/tx/api/ctl',
                               {'cmd': 'config', 'mode': 'antenna'})
        self.assertEqual(st, 403)
        self.assertFalse(p_ant['ok'])

        # Quick Mute via proxy works cleanly
        st, p_stop = _http_json(hub_port, 'POST', '/svc/tx/api/ctl', {'cmd': 'stop'})
        self.assertEqual(st, 200)
        self.assertTrue(p_stop['ok'])
        self.assertFalse(p_stop['rf_on'])


if __name__ == '__main__':
    unittest.main()
