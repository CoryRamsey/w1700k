# SPDX-License-Identifier: MIT
"""Multi-node E2E & C ASAN/UBSAN tests for T3-02:
Same-Role Band Partitioning (esb, spectrum, sniffer, droneid), Leader ESB Stream
Merge/Dedup + DLT_USER0 Unix PCAP relay, Federated SigWatch/DroneID Track Dedup +
3+ Node RSSI Trilateration + SSE, Stitched Tri-Band Spectrum, Sentry->Tracker
Cue-and-Track, Thermal (>85 C) & Disconnect Failover, and Control Hub UI safety.
"""
import http.client
import json
import math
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
MESH_SRC = ROOT / 'services/mesh/src'
MESH_BUILD = ROOT / 'services/mesh/build.py'
MESH_BIN = ROOT / 'services/mesh/build/host/w1700k-meshd'
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HUB_HTML = ROOT / 'services/hub/web/index.html'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')
NODE = shutil.which('node')


def _free_udp_port(bind_ip='127.0.0.1'):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((bind_ip, 0))
        return s.getsockname()[1]


def _http_req(port, method, path, payload=None, timeout=5):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        hdrs = {'Content-Type': 'application/json'} if payload is not None else {}
        body = json.dumps(payload).encode('utf-8') if isinstance(payload, dict) else payload
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def _wait_for_port_file(path, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.02)
    raise AssertionError(f'Timed out waiting for port file {path}')


def _wait_until(pred, timeout=6.0, interval=0.05, msg='condition not met'):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = pred()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f'Timed out ({timeout}s): {msg} (last={last!r})')


class MeshCoordCTests(unittest.TestCase):
    """Compile and run tests/mesh_coord_check.c under strict -Os, -O3, and fatal ASAN+UBSAN."""

    @unittest.skipUnless(CC, 'no C compiler')
    def test_mesh_coord_c_strict_dual_opt_and_asan(self):
        sources = [
            ROOT / 'tests/mesh_coord_check.c',
            MESH_SRC / 'crypto.c',
            MESH_SRC / 'proto.c',
            MESH_SRC / 'cluster.c',
            MESH_SRC / 'partition.c',
            MESH_SRC / 'trilat.c',
            MESH_SRC / 'federate.c',
            MESH_SRC / 'coord.c',
        ]
        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([CC], [['-Wstack-usage=16384'], []])
        with tempfile.TemporaryDirectory(prefix='w1700k-mcoord-c-') as td:
            td = Path(td)
            for tag, flags in (
                ('os', ['-Os', '-Wall', '-Wextra', '-Werror', *stack_flags]),
                ('o3', ['-O3', '-Wall', '-Wextra', '-Werror']),
                ('asan', ['-O1', '-g', '-Wall', '-Wextra', '-Werror',
                          '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                          '-fno-omit-frame-pointer']),
            ):
                exe = td / f'mesh_coord_{tag}'
                cmd = [
                    CC, '-std=gnu11', *flags, f'-I{MESH_SRC}',
                    *[str(s) for s in sources], '-lm', '-o', str(exe),
                ]
                r = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'{tag} compile failed:\n{r.stderr}')
                env = dict(os.environ,
                           ASAN_OPTIONS='detect_leaks=1:halt_on_error=1' if sys.platform == 'linux' else 'halt_on_error=1',
                           UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1')
                run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30, env=env)
                self.assertEqual(run.returncode, 0, f'{tag} run failed:\n{run.stderr}\n{run.stdout}')
                self.assertIn('ALL mesh_coord_check C tests passed!', run.stdout)


@unittest.skipUnless(CC, 'no C compiler')
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class MeshCoordE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror -Wstack-usage=16384')
        subprocess.run([sys.executable, str(MESH_BUILD), 'host'], check=True, env=env)
        subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, env=env)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-mcoord-e2e-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.procs = []
        self.addCleanup(self._stop_all)

    def _stop_all(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            if p.stdout:
                p.stdout.close()
            if p.stderr:
                p.stderr.close()

    def _spawn_mesh(self, node_id, mac, udp_port, peer_ports, active_svc='idle',
                    temp_c=48, lat=None, lon=None, esb_sock=None,
                    thermal_sustain_ms=100, auto_failover=False):
        ndir = self.tmp / f'mesh-{node_id}'
        ndir.mkdir(exist_ok=True)
        role_log = ndir / 'roles.log'
        role_script = ndir / 'role-ctl'
        role_script.write_text(f'#!/bin/sh\necho "$*" >> "{role_log}"\nexit 0\n', encoding='utf-8')
        role_script.chmod(0o755)
        port_file = ndir / 'http.port'
        peers_csv = ','.join(f'127.0.0.1:{p}' for p in peer_ports)
        cmd = [
            str(MESH_BIN),
            '--conf', str(ndir / 'none.conf'),
            '--run-dir', str(ndir),
            '--node-id', node_id,
            '--mac', mac,
            '--advertise-ip', '127.0.0.1',
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast', '--no-bcast',
            '--peers', peers_csv,
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(port_file),
            '--role-script', str(role_script),
            '--active-svc', active_svc,
            '--temp-c', str(temp_c),
            '--beacon-ms', '150',
            '--lease-ms', '800',
            '--thermal-sustain-ms', str(thermal_sustain_ms),
            '--allow-open-loopback',
        ]
        if lat is not None and lon is not None:
            cmd += ['--lat', str(lat), '--lon', str(lon)]
        if esb_sock is not None:
            cmd += ['--esb-mesh-sock', str(esb_sock)]
        if auto_failover:
            cmd.append('--auto-failover')
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.procs.append(p)
        http_port = _wait_for_port_file(port_file)
        return {'proc': p, 'dir': ndir, 'http_port': http_port, 'role_log': role_log}

    def _spawn_hub(self, mesh_state_file, mesh_http_port):
        hdir = self.tmp / 'hub'
        hdir.mkdir(exist_ok=True)
        port_file = hdir / 'hub.port'
        cmd = [
            str(HUB_BIN),
            '--listen', '127.0.0.1',
            '--port', '0',
            '--port-file', str(port_file),
            '--mesh-state', str(mesh_state_file),
            '--mesh-host', '127.0.0.1',
            '--mesh-port', str(mesh_http_port),
            '--status', str(hdir / 'status.json'),
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.procs.append(p)
        return _wait_for_port_file(port_file)

    def test_e2e_partition_esb_trilat_spectrum_cue_failover(self):
        p1, p2, p3 = _free_udp_port(), _free_udp_port(), _free_udp_port()
        esb_sock = self.tmp / 'esb-mesh.sock'
        n1 = self._spawn_mesh('aa01', '02:00:00:00:00:01', p1, [p2, p3],
                              active_svc='esb', temp_c=48, esb_sock=esb_sock,
                              thermal_sustain_ms=100)
        n2 = self._spawn_mesh('aa02', '02:00:00:00:00:02', p2, [p1, p3],
                              active_svc='esb', temp_c=50)
        n3 = self._spawn_mesh('aa03', '02:00:00:00:00:03', p3, [p1, p2],
                              active_svc='idle', temp_c=45)

        hub_port = self._spawn_hub(n1['dir'] / 'state.json', n1['http_port'])

        # Wait until leader (aa01, lowest MAC) sees all 3 nodes online
        def cluster_ready():
            st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/state')
            if st != 200:
                return None
            d = json.loads(raw)
            return d if d.get('is_leader') and d.get('cluster_size') == 3 else None

        state = _wait_until(cluster_ready, msg='3-node cluster convergence')
        self.assertIn('esb_diversity', state)
        self.assertFalse(state['esb_diversity']['enabled'])
        parts = {pt['node_id']: pt for pt in state['partitions']}
        self.assertEqual(parts['aa01']['band_mode'], 'ism')
        self.assertEqual(parts['aa01']['freq_start_mhz'], 2400)
        self.assertEqual(parts['aa01']['freq_end_mhz'], 2470)
        self.assertEqual(parts['aa01']['lo_mhz'], 2435)
        self.assertEqual(parts['aa01']['lo_khz'], 2435500)
        self.assertLessEqual(max(parts['aa01']['lo_khz'] / 1000.0 - parts['aa01']['freq_start_mhz'],
                                 parts['aa01']['freq_end_mhz'] - parts['aa01']['lo_khz'] / 1000.0), 36.0)
        self.assertEqual(parts['aa02']['band_mode'], 'oob')
        self.assertEqual(parts['aa02']['freq_start_mhz'], 2462)
        self.assertEqual(parts['aa02']['freq_end_mhz'], 2525)
        self.assertEqual(parts['aa02']['lo_mhz'], 2493)
        self.assertEqual(parts['aa02']['lo_khz'], 2493500)
        self.assertLessEqual(max(parts['aa02']['lo_khz'] / 1000.0 - parts['aa02']['freq_start_mhz'],
                                 parts['aa02']['freq_end_mhz'] - parts['aa02']['lo_khz'] / 1000.0), 36.0)

        # Toggle auto-partition off -> reverts both to legacy wide; then back on
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/partition', {'enabled': False})
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertFalse(d['enabled'])
        self.assertTrue(all(pt['band_mode'] == 'wide' and pt['filter_mhz'] == 320 for pt in d['partitions']))

        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/partition', {'enabled': True, 'role': 'esb'})
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertTrue(d['enabled'])
        self.assertEqual(len(d['partitions']), 2)

        # GET /api/mesh/plan via Hub
        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/plan?role=esb')
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['count'], 2)

        # GET/POST /api/mesh/esb/diversity via Hub port 80 proxy
        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/esb/diversity')
        self.assertEqual(st, 200)
        self.assertFalse(json.loads(raw)['enabled'])
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/esb/diversity', {
            'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 80, 'chan_start': 13, 'chan_end': 62,
        })
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)['enabled'])
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/esb/diversity', {'enabled': False})
        self.assertEqual(st, 200)
        self.assertFalse(json.loads(raw)['enabled'])

        # Connect a mock esb-video client to esb-mesh.sock and verify PCAP relay + dedup
        relay_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        relay_cli.settimeout(2.0)
        relay_cli.connect(str(esb_sock))
        self.addCleanup(relay_cli.close)
        gh = relay_cli.recv(24)
        self.assertEqual(len(gh), 24)
        magic, _, _, _, _, _, linktype = struct.unpack('<IHHiIII', gh)
        self.assertEqual(magic, 0xa1b2c3d4)
        self.assertEqual(linktype, 147)

        # Ingest boundary-overlap ESB packets from aa01 and aa02 within 40 ms
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/esb', {
            'node_id': 'aa01', 'addr': '11:22:33:44:55', 'channel': 70,
            'pid': 1, 'crc': 0x4567, 'rssi_dbm': -74, 'payload_hex': '01020304', 'ts_ms': 20000,
        })
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)['unique'])

        # Relay client receives exact 16 + 18 + 4 byte PCAP record for the unique packet
        rec = relay_cli.recv(128)
        self.assertEqual(len(rec), 38)
        self.assertEqual(rec[17], 70)

        # Duplicate from aa02 with stronger RSSI (-56 dBm) within 40 ms -> deduped, strongest kept
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/esb', {
            'node_id': 'aa02', 'addr': '11:22:33:44:55', 'channel': 70,
            'pid': 1, 'crc': 0x4567, 'rssi_dbm': -56, 'payload_hex': '01020304', 'ts_ms': 20040,
        })
        self.assertEqual(st, 200)
        dr = json.loads(raw)
        self.assertTrue(dr['deduped'])
        self.assertEqual(dr['best_rssi_dbm'], -56)
        self.assertEqual(dr['best_node_id'], 'aa02')

        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/esb')
        self.assertEqual(st, 200)
        esb_d = json.loads(raw)
        self.assertEqual(esb_d['unique_packets'], 1)
        self.assertEqual(esb_d['dedup_dropped'], 1)

        # Open SSE stream on /api/mesh/events via Hub
        sse_sock = socket.create_connection(('127.0.0.1', hub_port), timeout=3.0)
        self.addCleanup(sse_sock.close)
        sse_sock.sendall(b'GET /api/mesh/events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n')
        sse_head = sse_sock.recv(512)
        self.assertIn(b'text/event-stream', sse_head)

        # Federated SigWatch/DroneID dedup + 3-node RSSI trilateration (synthetic geometry)
        base_lat, base_lon = 10.0, 20.0
        m_lat = 111194.9266
        m_lon = m_lat * math.cos(math.radians(base_lat))
        true_lat = base_lat + 40.0 / m_lat
        true_lon = base_lon + 30.0 / m_lon
        anchors = [('aa01', 0.0, 0.0), ('aa02', 100.0, 0.0), ('aa03', 0.0, 100.0)]
        for i, (nid, ex, ny) in enumerate(anchors):
            alat = base_lat + ny / m_lat
            alon = base_lon + ex / m_lon
            dist = math.hypot(30.0 - ex, 40.0 - ny)
            rssi = -40.0 - 25.0 * math.log10(dist)
            st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/tracks', {
                'category': 'sigwatch', 'key': 'SYNTH-TARGET-01', 'label': 'SyntheticBurst',
                'node_id': nid, 'freq_mhz': 2437, 'rssi_dbm': rssi, 'snr_db': 22.0,
                'lat': alat, 'lon': alon, 'ref_rssi_1m': -40.0, 'path_loss_n': 2.5,
                'ts_ms': 30000 + i * 50,
            })
            self.assertEqual(st, 200)

        sse_ev = sse_sock.recv(4096)
        self.assertIn(b'event: track', sse_ev)
        self.assertIn(b'SYNTH-TARGET-01', sse_ev)

        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/tracks')
        self.assertEqual(st, 200)
        td = json.loads(raw)
        self.assertEqual(td['dedup_coalesced'], 2)
        tr0 = td['tracks'][0]
        self.assertIsNotNone(tr0['trilat'])
        self.assertTrue(tr0['trilat']['valid'])
        err_m = math.hypot((tr0['trilat']['lon'] - true_lon) * m_lon,
                           (tr0['trilat']['lat'] - true_lat) * m_lat)
        self.assertLess(err_m, 2.0)

        # Stitched spectrum merge across 2.4G and 5G slices
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/spectrum', {
            'node_id': 'aa01', 'band': 0, 'freq_start_mhz': 2400, 'freq_end_mhz': 2500,
            'bins_dbm': [-95, -92, -60, -88, -94, -96],
        })
        self.assertEqual(st, 200)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/spectrum', {
            'node_id': 'aa02', 'band': 1, 'freq_start_mhz': 5150, 'freq_end_mhz': 5895,
            'bins_dbm': [-90, -89, -55, -85, -91, -93],
        })
        self.assertEqual(st, 200)
        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/spectrum')
        self.assertEqual(st, 200)
        spd = json.loads(raw)
        self.assertEqual(spd['bands']['2.4g']['contributors'], 1)
        self.assertEqual(spd['bands']['5g']['contributors'], 1)
        self.assertGreater(max(spd['bands']['2.4g']['bins_dbm']), -70)

        # Cue-and-Track dispatch: sentry aa01 cues fpv @ 5800 MHz -> selects idle follower aa03!
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/cue', {
            'kind': 'fpv', 'band': 1, 'freq_mhz': 5800, 'bw_mhz': 20,
            'rssi_dbm': -61.0, 'sentry_id': 'aa01',
        })
        self.assertEqual(st, 200)
        cue = json.loads(raw)['cue']
        self.assertEqual(cue['tracker_id'], 'aa03')
        self.assertEqual(cue['kind'], 'fpv')
        _wait_until(lambda: n3['role_log'].is_file() and 'apply-role fpv' in n3['role_log'].read_text(),
                    msg='follower aa03 received apply-role fpv from cue')

        # Thermal failover: enable auto_failover, reset aa03 to idle, and spike aa02 itself to 90 C
        # (so aa02 broadcasts temp_c=90 in live UDP beacons to the leader!)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/role', {'node_id': 'aa03', 'role': 'idle'})
        self.assertEqual(st, 200)
        st, _, _ = _http_req(n3['http_port'], 'POST', '/api/telemetry', {'active_service': 'idle', 'temp_c': 44})
        self.assertEqual(st, 200)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/policy', {'auto_failover': True, 'thermal_sustain_ms': 100})
        self.assertEqual(st, 200)
        st, _, _ = _http_req(n2['http_port'], 'POST', '/api/telemetry', {'temp_c': 90})
        self.assertEqual(st, 200)

        def thermal_failover_seen():
            _, _, r = _http_req(hub_port, 'GET', '/api/mesh/state')
            d = json.loads(r)
            fos = d.get('failover_events', [])
            return fos[0] if fos and fos[0]['reason'] == 'thermal' else None

        fo = _wait_until(thermal_failover_seen, msg='thermal failover event')
        self.assertEqual(fo['from_node'], 'aa02')
        self.assertEqual(fo['to_node'], 'aa03')
        self.assertEqual(fo['role'], 'esb')
        self.assertEqual(fo['status'], 'executed')

        # Hardening regressions:
        # 1) Invalid sentry_id (control chars / quote injection) rejected with 400
        for bad_sid in ('evil\n\revent:x', 'bad"id', 'bad id'):
            st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/cue', {
                'kind': 'fpv', 'band': 1, 'freq_mhz': 5800, 'bw_mhz': 20,
                'rssi_dbm': -60.0, 'sentry_id': bad_sid,
            })
            self.assertEqual(st, 400, f'expected 400 for sentry_id={bad_sid!r}')

        # 2) Non-finite float-overflow snr_db (1e40 -> float INF) & invalid GPS lat/lon rejected with 400
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/tracks', {
            'category': 'sigwatch', 'key': 'BAD-SNR-1', 'node_id': 'aa01',
            'rssi_dbm': -60.0, 'snr_db': 1e40,
        })
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/telemetry', {
            'node_id': 'aa01', 'lat': 95.0, 'lon': 200.0,
        })
        self.assertEqual(st, 400)
        r_cli = subprocess.run([str(MESH_BIN), '--lat', '999', '--dry-run'],
                               capture_output=True, text=True)
        self.assertEqual(r_cli.returncode, 2)

        # 3) SSE client cap (SSE_CLIENTS_MAX=4): 4 open SSE clients allowed (1 already open -> 3 more),
        #    5th gets 503 Service Unavailable while GET /api/mesh/state still returns 200!
        extra_sse = []
        try:
            for _ in range(3):
                s = socket.create_connection(('127.0.0.1', n1['http_port']), timeout=2.0)
                extra_sse.append(s)
                s.sendall(b'GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n')
                self.assertIn(b'200 OK', s.recv(256))
            st, _, _ = _http_req(n1['http_port'], 'GET', '/api/events')
            self.assertEqual(st, 503)
            st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/state')
            self.assertEqual(st, 200)
            self.assertIn('is_leader', json.loads(raw))
        finally:
            for s in extra_sse:
                s.close()

    @unittest.skipUnless(NODE, 'no node binary')
    def test_hub_spa_js_syntax_and_relative_urls(self):
        html = HUB_HTML.read_text(encoding='utf-8')
        m = re.search(r'<script[^>]*>(.*?)</script>', html, re.S)
        self.assertIsNotNone(m)
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
            tf.write(m.group(1))
            tpath = Path(tf.name)
        try:
            r = subprocess.run([NODE, '--check', str(tpath)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            tpath.unlink(missing_ok=True)
        for key in ('chk-mesh-autopart', 'chk-mesh-autofailover', 'mesh-tracks-list', 'mesh-spec-canvas', 'btn-mesh-cue'):
            self.assertIn(key, html)
        self.assertNotIn('https://cdn', html)
        self.assertNotIn('http://cdn', html)


if __name__ == '__main__':
    unittest.main()
