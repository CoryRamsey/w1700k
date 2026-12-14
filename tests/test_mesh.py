# SPDX-License-Identifier: MIT
"""Multi-node integration, security, and SSRF tests for T3-01:
w1700k-meshd (zero-config discovery, HMAC-SHA256 pairing, deterministic leader
election + failover, atomic leader.state for w1700k-netd, RF role partitioning)
and Federated Control Hub single-origin reverse proxy (/svc/<id>/, /peer/<id>/).
"""
import fcntl
import http.client
import http.server
import importlib.util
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
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'platform/rootfs/overlay'
MESH_SRC = ROOT / 'services/mesh/src'
MESH_BUILD = ROOT / 'services/mesh/build.py'
MESH_BIN = ROOT / 'services/mesh/build/host/w1700k-meshd'
NETD_SRC = ROOT / 'services/netd/src'
HUB_SRC = ROOT / 'services/hub/src'
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


def _host_lan_broadcast_addrs():
    """Return list of (ifname, ip, bcast) for non-loopback UP+BROADCAST AF_INET interfaces."""
    out = []
    net_dir = Path('/sys/class/net')
    if not net_dir.is_dir():
        return out
    SIOCGIFFLAGS = 0x8913
    SIOCGIFADDR = 0x8915
    SIOCGIFBRDADDR = 0x8919
    IFF_UP = 0x1
    IFF_BROADCAST = 0x2
    IFF_LOOPBACK = 0x8
    for p in sorted(net_dir.iterdir()):
        name = p.name
        if name == 'lo':
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                req = struct.pack('256s', name.encode('utf-8')[:15])
                flags = struct.unpack('H', fcntl.ioctl(s.fileno(), SIOCGIFFLAGS, req)[16:18])[0]
                if not (flags & IFF_UP) or (flags & IFF_LOOPBACK) or not (flags & IFF_BROADCAST):
                    continue
                ip = socket.inet_ntoa(fcntl.ioctl(s.fileno(), SIOCGIFADDR, req)[20:24])
                bcast = socket.inet_ntoa(fcntl.ioctl(s.fileno(), SIOCGIFBRDADDR, req)[20:24])
                if ip != '0.0.0.0' and not ip.startswith('127.'):
                    out.append((name, ip, bcast))
        except OSError:
            continue
    return out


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


def _wait_until(pred, timeout=5.0, interval=0.05, msg='condition not met'):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = pred()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f'Timed out ({timeout}s): {msg} (last={last!r})')


class MeshCoreCTests(unittest.TestCase):
    """Compile and run tests/mesh_check.c under strict GCC -Wstack-usage=16384 and ASAN+UBSAN."""

    @unittest.skipUnless(CC, 'no C compiler')
    def test_mesh_c_unit_strict_and_asan(self):
        sources = [
            ROOT / 'tests/mesh_check.c',
            MESH_SRC / 'crypto.c',
            MESH_SRC / 'proto.c',
            MESH_SRC / 'cluster.c',
            NETD_SRC / 'mdns.c',
        ]
        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([CC], [['-Wstack-usage=16384'], []])
        with tempfile.TemporaryDirectory(prefix='w1700k-mesh-c-') as td:
            td = Path(td)
            strict_exe = td / 'mesh_check_strict'
            cmd = [
                CC, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                *stack_flags,
                f'-I{MESH_SRC}', f'-I{NETD_SRC}',
                *[str(s) for s in sources], '-o', str(strict_exe),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'strict compile failed:\n{r.stderr}')
            run = subprocess.run([str(strict_exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'strict run failed:\n{run.stderr}\n{run.stdout}')
            self.assertIn('ALL mesh_check C tests passed!', run.stdout)

            # ASAN + UBSAN build & run
            asan_exe = td / 'mesh_check_asan'
            cmd_asan = [
                CC, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                f'-I{MESH_SRC}', f'-I{NETD_SRC}',
                *[str(s) for s in sources], '-o', str(asan_exe),
            ]
            ra = subprocess.run(cmd_asan, capture_output=True, text=True)
            if ra.returncode == 0:
                run_a = subprocess.run([str(asan_exe)], capture_output=True, text=True, timeout=30)
                self.assertEqual(run_a.returncode, 0, f'ASAN/UBSAN failed:\n{run_a.stderr}\n{run_a.stdout}')
                self.assertIn('ALL mesh_check C tests passed!', run_a.stdout)


@unittest.skipUnless(CC, 'no C compiler')
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class MultiNodeMeshAndHubProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror -Wstack-usage=16384')
        subprocess.run([sys.executable, str(MESH_BUILD), 'host'], check=True, env=env)
        subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, env=env)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-mesh-int-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.procs = []
        self.addCleanup(self._stop_all)

    def _stop_procs(self, procs):
        for p in procs:
            if p is not None and p.poll() is None:
                p.terminate()
        for p in procs:
            if p is not None and p.poll() is None:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            if p is not None:
                if p.stdout:
                    p.stdout.close()
                if p.stderr:
                    p.stderr.close()

    def _stop_all(self):
        self._stop_procs(self.procs)

    def _spawn_node(self, node_id, mac, udp_port, peer_ports, hub_port=80, prio=100,
                    trust=None, advertise_ip='127.0.0.1'):
        ndir = self.tmp / f'node-{node_id}'
        ndir.mkdir(exist_ok=True)
        role_log = ndir / 'roles.log'
        role_script = ndir / 'role-ctl'
        role_script.write_text(
            '#!/bin/sh\n'
            f'echo "$*" >> "{role_log}"\n'
            'exit 0\n',
            encoding='utf-8',
        )
        role_script.chmod(0o755)
        port_file = ndir / 'http.port'
        peers_csv = ','.join(f'127.0.0.1:{p}' for p in peer_ports)
        cmd = [
            str(MESH_BIN),
            '--conf', str(ndir / 'no-mesh.conf'),
            '--run-dir', str(ndir),
            '--node-id', node_id,
            '--mac', mac,
            '--advertise-ip', advertise_ip,
            '--hub-port', str(hub_port),
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast',
            '--peers', peers_csv,
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(port_file),
            '--role-script', str(role_script),
            '--net-state', str(ndir / 'no-net.json'),
            '--radio-state', str(ndir / 'no-radio.json'),
            '--gps-status', str(ndir / 'no-gps.json'),
            '--radar-status', str(ndir / 'no-radar.json'),
            '--esb-in-sock', str(ndir / 'no-esb.sock'),
            '--esb-relay-port', '0',
            '--prio', str(prio),
            '--beacon-ms', '150',
            '--lease-ms', '800',
            '--stepdown-ms', '3000',
        ]
        if trust is not None:
            cmd += ['--trust', trust]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        http_port = _wait_for_port_file(port_file)
        return {
            'id': node_id,
            'dir': ndir,
            'proc': p,
            'udp_port': udp_port,
            'http_port': http_port,
            'role_log': role_log,
            'leader_file': ndir / 'leader.state',
            'state_file': ndir / 'state.json',
            'override_file': ndir / 'override.conf',
        }

    def test_default_open_mode_auto_link_and_live_trust_switching(self):
        # 0. Verify w1700k-meshd --dry-run defaults to trust_mode=open
        dr = subprocess.run(
            [str(MESH_BIN), '--conf', str(self.tmp / 'missing.conf'), '--dry-run'],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(dr.stdout)['trust_mode'], 'open')

        # 1. Test default OPEN mode auto-linking with ZERO PSK on BOTH disconnected 10.77.0.x
        #    and private DHCP 192.168.50.x LAN subnets (plus live trust switching & /peer/ proxy)!
        for tag, ip_a, ip_b in (
            ('fb', '10.77.0.1', '10.77.0.2'),
            ('dhcp', '192.168.50.10', '192.168.50.11'),
            ('live', '127.0.0.1', '127.0.0.1'),
        ):
            with self.subTest(subnet=tag):
                proc_start = len(self.procs)
                try:
                    # Spawn a real peer Hub so we can also prove /peer/<id>/ works in default open mode
                    peer_pf = self.tmp / f'peer-hub-{tag}.port'
                    peer_hub = subprocess.Popen(
                        [
                            str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                            '--port-file', str(peer_pf),
                            '--state', str(self.tmp / f'p-radio-{tag}.json'),
                            '--net-state', str(self.tmp / f'p-net-{tag}.json'),
                            '--mesh-state', str(self.tmp / f'p-mesh-{tag}.json'),
                        ],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    self.procs.append(peer_hub)
                    peer_hub_port = _wait_for_port_file(peer_pf)

                    u1, u2 = _free_udp_ports(2)
                    na = self._spawn_node(
                        f'{tag}-a', '02:aa:00:00:00:01', u1, [u2],
                        hub_port=18101, advertise_ip=ip_a, trust=None,
                    )
                    nb = self._spawn_node(
                        f'{tag}-b', '02:aa:00:00:00:02', u2, [u1],
                        hub_port=peer_hub_port, advertise_ip=ip_b, trust=None,
                    )

                    def auto_linked():
                        try:
                            _, _, ra = _http_req(na['http_port'], 'GET', '/api/state')
                            _, _, rb = _http_req(nb['http_port'], 'GET', '/api/state')
                        except (OSError, http.client.HTTPException):
                            return None
                        sa, sb = json.loads(ra), json.loads(rb)
                        if (sa['trust_mode'] == 'open' and sb['trust_mode'] == 'open' and
                                sa['cluster_size'] == 2 and sb['cluster_size'] == 2 and
                                sa['unpaired_count'] == 0 and sb['unpaired_count'] == 0 and
                                sa['is_leader'] and sa['lease_valid'] and not sb['is_leader'] and
                                sb['leader']['node_id'] == f'{tag}-a'):
                            return sa, sb
                        return None

                    sa, sb = _wait_until(auto_linked, timeout=4.0, msg=f'{tag} default open auto-link')
                    self.assertEqual(sa['self']['ip'], ip_a)
                    self.assertEqual(sb['self']['ip'], ip_b)
                    self.assertEqual(sa['peers'][0]['auth_mode'], 'open')
                    self.assertTrue(sa['peers'][0]['paired'])
                    # In open mode, peer IP MUST bind strictly to real UDP src_ip (127.0.0.1), ignoring spoofable advertise_ip
                    self.assertEqual(sa['peers'][0]['ip'], '127.0.0.1')

                    # Verify leader.state files written automatically with zero PSK
                    la = na['leader_file'].read_text(encoding='utf-8')
                    lb = nb['leader_file'].read_text(encoding='utf-8')
                    self.assertIn('role=leader\n', la)
                    self.assertIn('lease_valid=1\n', la)
                    self.assertIn('role=follower\n', lb)
                    self.assertIn('lease_valid=0\n', lb)

                    # Wire Leader Hub to na's live mesh state & HTTP API
                    leader_pf = self.tmp / f'leader-hub-{tag}.port'
                    leader_hub = subprocess.Popen(
                        [
                            str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                            '--port-file', str(leader_pf),
                            '--state', str(self.tmp / f'l-radio-{tag}.json'),
                            '--net-state', str(self.tmp / f'l-net-{tag}.json'),
                            '--mesh-state', str(na['state_file']),
                            '--mesh-host', '127.0.0.1',
                            '--mesh-port', str(na['http_port']),
                        ],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    self.procs.append(leader_hub)
                    leader_hub_port = _wait_for_port_file(leader_pf)

                    # Federated /peer/<id>/ works out-of-the-box for auto-linked sibling in OPEN mode!
                    cp, _, rp = _http_req(leader_hub_port, 'GET', f'/peer/{tag}-b/api/services')
                    self.assertEqual(cp, 200, rp)
                    self.assertEqual(json.loads(rp)['listen'], f'127.0.0.1:{peer_hub_port}')

                    if tag == 'live':
                        # 2. Invalid trust values return HTTP 400
                        for bad_body in ({'trust': 'invalid'}, {'trust': ''}, {}):
                            c_bad, _, _ = _http_req(leader_hub_port, 'POST', '/api/mesh/trust', bad_body)
                            self.assertEqual(c_bad, 400, f'expected 400 for {bad_body}')

                        # 3. Live switch open -> paired via Hub POST /api/mesh/trust
                        c_sw, _, r_sw = _http_req(leader_hub_port, 'POST', '/api/mesh/trust', {'trust': 'paired'})
                        self.assertEqual(c_sw, 200, r_sw)
                        sw_json = json.loads(r_sw)
                        self.assertEqual(sw_json['trust'], 'paired')
                        self.assertEqual(sw_json['cluster_size'], 1)
                        self.assertIn('MESH_TRUST=paired\n', na['override_file'].read_text(encoding='utf-8'))

                        # Unauthenticated open peer MUST immediately be denied /peer/<id>/ (403)!
                        c_deny, _, _ = _http_req(leader_hub_port, 'GET', f'/peer/{tag}-b/api/services')
                        self.assertEqual(c_deny, 403)

                        # Switch peer B to paired as well, then pair with shared HMAC-SHA256 PSK
                        c_swb, _, _ = _http_req(nb['http_port'], 'POST', '/api/trust', {'trust': 'paired'})
                        self.assertEqual(c_swb, 200)
                        c_tok, _, r_tok = _http_req(leader_hub_port, 'POST', '/api/mesh/pair/token', {})
                        self.assertEqual(c_tok, 200)
                        tok = json.loads(r_tok)['token']
                        self.assertEqual(len(tok), 64)

                        c_join, _, _ = _http_req(nb['http_port'], 'POST', '/api/pair/join', {'token': tok})
                        self.assertEqual(c_join, 200)

                        def hmac_paired():
                            try:
                                _, _, r_st = _http_req(leader_hub_port, 'GET', '/api/mesh/state')
                            except (OSError, http.client.HTTPException):
                                return None
                            st = json.loads(r_st)
                            if (st['trust_mode'] == 'paired' and st['cluster_size'] == 2 and
                                    st['peers'] and st['peers'][0]['auth_mode'] == 'hmac'):
                                return r_st.decode('utf-8'), st
                            return None

                        raw_st, _ = _wait_until(hmac_paired, timeout=4.0, msg='HMAC pairing after live trust switch')
                        # Zero raw PSK leakage in /api/mesh/state!
                        self.assertNotIn(tok, raw_st)
                        self.assertNotIn(tok[:16], raw_st)

                        # Wait for state.json flush & confirm /peer/<id>/ succeeds again once HMAC-paired!
                        def peer_ok():
                            try:
                                c_p, _, _ = _http_req(leader_hub_port, 'GET', f'/peer/{tag}-b/api/services')
                            except (OSError, http.client.HTTPException):
                                return False
                            return c_p == 200

                        _wait_until(peer_ok, timeout=4.0, msg='peer proxy restored after HMAC pairing')

                        # Clear PSK -> isolates key & immediately drops peer
                        c_clr, _, r_clr = _http_req(leader_hub_port, 'POST', '/api/mesh/pair/clear', {})
                        self.assertEqual(c_clr, 200, r_clr)
                        c_deny2, _, _ = _http_req(leader_hub_port, 'GET', f'/peer/{tag}-b/api/services')
                        self.assertEqual(c_deny2, 403)

                        # Live switch paired -> open on both nodes -> auto-relinks without PSK!
                        self.assertEqual(_http_req(leader_hub_port, 'POST', '/api/mesh/trust', {'trust': 'open'})[0], 200)
                        self.assertEqual(_http_req(nb['http_port'], 'POST', '/api/trust', {'trust': 'open'})[0], 200)
                        self.assertIn('MESH_TRUST=open\n', na['override_file'].read_text(encoding='utf-8'))

                        def relinked_open():
                            try:
                                _, _, r_st = _http_req(leader_hub_port, 'GET', '/api/mesh/state')
                            except (OSError, http.client.HTTPException):
                                return None
                            st = json.loads(r_st)
                            return st if st['trust_mode'] == 'open' and st['cluster_size'] == 2 else None

                        _wait_until(relinked_open, timeout=4.0, msg='re-link after switching back to open')
                finally:
                    # Clean up each subtest's daemons (including any started before a timeout)
                    # so earlier subtests do not accumulate 11+ concurrent daemons on CI runners.
                    self._stop_procs(self.procs[proc_start:])

    def test_three_node_discovery_hmac_pairing_election_partition_and_failover(self):
        u1, u2, u3 = _free_udp_ports(3)
        na = self._spawn_node('node-a', '02:00:00:00:00:01', u1, [u2, u3], hub_port=18081, trust='paired')
        nb = self._spawn_node('node-b', '02:00:00:00:00:02', u2, [u1, u3], hub_port=18082, trust='paired')
        nc = self._spawn_node('node-c', '02:00:00:00:00:03', u3, [u1, u2], hub_port=18083, trust='paired')

        # 1. Before pairing: each node discovers others as UNPAIRED and stays standalone leader
        def seen_unpaired():
            _, _, raw = _http_req(na['http_port'], 'GET', '/api/state')
            st = json.loads(raw)
            return st if st['unpaired_count'] == 2 and st['cluster_size'] == 1 else None

        st_unpaired = _wait_until(seen_unpaired, timeout=4.0, msg='unpaired discovery')
        self.assertTrue(st_unpaired['is_leader'])
        # Unpaired peer role assignment MUST be rejected
        code, _, _ = _http_req(na['http_port'], 'POST', '/api/role', {'node_id': 'node-b', 'role': 'droneid'})
        self.assertEqual(code, 404)

        # 2. HMAC-SHA256 Pairing: fetch token from node-a and join node-b & node-c
        code, _, raw = _http_req(na['http_port'], 'POST', '/api/pair/token', {})
        self.assertEqual(code, 200)
        tok_resp = json.loads(raw)
        token = tok_resp['token']
        self.assertEqual(len(token), 64)

        for node in (nb, nc):
            code_j, _, raw_j = _http_req(node['http_port'], 'POST', '/api/pair/join', {'token': token})
            self.assertEqual(code_j, 200, raw_j)
            self.assertEqual(json.loads(raw_j)['fingerprint'], tok_resp['fingerprint'])

        # Invalid pairing token rejected with 400
        code_bad, _, _ = _http_req(nb['http_port'], 'POST', '/api/pair/join', {'token': 'not-hex'})
        self.assertEqual(code_bad, 400)

        # 3. Deterministic Leader Election: node-a (lowest MAC) wins across all 3 nodes
        def converged_on_a():
            states = []
            for n in (na, nb, nc):
                _, _, r = _http_req(n['http_port'], 'GET', '/api/state')
                states.append(json.loads(r))
            if all(s['cluster_size'] == 3 and s['leader']['node_id'] == 'node-a' for s in states):
                return states
            return None

        sa, sb, sc = _wait_until(converged_on_a, timeout=4.0, msg='3-node convergence on node-a')
        self.assertTrue(sa['is_leader'] and sa['lease_valid'])
        self.assertFalse(sb['is_leader'])
        self.assertFalse(sc['is_leader'])

        # Verify atomic leader.state files match w1700k-netd format
        la = na['leader_file'].read_text(encoding='utf-8')
        lb = nb['leader_file'].read_text(encoding='utf-8')
        self.assertIn('role=leader\n', la)
        self.assertIn('lease_valid=1\n', la)
        self.assertIn('alias=w1700k\n', la)
        self.assertIn('role=follower\n', lb)
        self.assertIn('lease_valid=0\n', lb)

        # 4. RF Role Partitioning: Counter-UAS preset dispatches distinct roles across A, B, C
        code_p, _, raw_p = _http_req(na['http_port'], 'POST', '/api/partition', {'preset': 'counter-uas'})
        self.assertEqual(code_p, 200, raw_p)
        self.assertEqual(json.loads(raw_p)['assigned'], 3)

        def all_roles_applied():
            a_log = na['role_log'].read_text(encoding='utf-8') if na['role_log'].is_file() else ''
            b_log = nb['role_log'].read_text(encoding='utf-8') if nb['role_log'].is_file() else ''
            c_log = nc['role_log'].read_text(encoding='utf-8') if nc['role_log'].is_file() else ''
            if ('apply-role sniffer+sigwatch' in a_log and
                    'apply-role droneid' in b_log and
                    'apply-role elrs' in c_log):
                return True
            return False

        _wait_until(all_roles_applied, timeout=4.0, msg='distinct roles applied across 3 nodes')

        # 4b. Regression (Blocker #2): remote assignment of 16-char "sniffer+sigwatch" over UDP
        code_r16, _, raw_r16 = _http_req(
            na['http_port'], 'POST', '/api/role', {'node_id': 'node-b', 'role': 'sniffer+sigwatch'},
        )
        self.assertEqual(code_r16, 200, raw_r16)
        _wait_until(
            lambda: nb['role_log'].is_file() and 'apply-role sniffer+sigwatch' in nb['role_log'].read_text(encoding='utf-8'),
            timeout=4.0,
            msg='remote peer applied 16-char sniffer+sigwatch role without truncation',
        )

        # 5. Graceful Leader Step-Down: node-a steps down -> node-b promotes immediately
        code_sd, _, _ = _http_req(na['http_port'], 'POST', '/api/stepdown', {})
        self.assertEqual(code_sd, 200)

        def converged_on_b():
            _, _, ra = _http_req(na['http_port'], 'GET', '/api/state')
            _, _, rb = _http_req(nb['http_port'], 'GET', '/api/state')
            _, _, rc = _http_req(nc['http_port'], 'GET', '/api/state')
            ja, jb, jc0 = json.loads(ra), json.loads(rb), json.loads(rc)
            if (not ja['is_leader'] and jb['is_leader'] and jb['lease_valid'] and
                    jc0['leader']['node_id'] == 'node-b' and jc0['epoch'] == jb['epoch']):
                return ja, jb
            return None

        ja, jb = _wait_until(converged_on_b, timeout=4.0, msg='graceful handover to node-b')
        self.assertIn('role=follower\n', na['leader_file'].read_text(encoding='utf-8'))
        self.assertIn('role=leader\n', nb['leader_file'].read_text(encoding='utf-8'))
        self.assertGreater(jb['epoch'], sa['epoch'])

        # 6. Hard Crash Failover: SIGKILL node-b -> node-c promotes after lease timeout!
        nb['proc'].kill()
        nb['proc'].wait(timeout=3)

        def failover_to_c():
            _, _, rc = _http_req(nc['http_port'], 'GET', '/api/state')
            jc = json.loads(rc)
            return jc if jc['is_leader'] and jc['lease_valid'] else None

        jc = _wait_until(failover_to_c, timeout=4.0, msg='crash failover to node-c')
        self.assertIn('role=leader\n', nc['leader_file'].read_text(encoding='utf-8'))
        self.assertGreater(jc['epoch'], jb['epoch'])

    def test_hub_single_origin_proxy_sse_and_ssrf_protection(self):
        # 1. Start mock local SPA (HTTP + streaming SSE) and an unlisted "secret" server
        secret_hits = []

        class SecretHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                secret_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'TOP_SECRET')

            def log_message(self, *_args):
                pass

        class MockSpaHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith('/events'):
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/event-stream')
                    self.send_header('Cache-Control', 'no-cache')
                    self.end_headers()
                    for idx in range(3):
                        self.wfile.write(f'data: tick-{idx}\n\n'.encode('utf-8'))
                        self.wfile.flush()
                        time.sleep(0.08)
                    return
                body = json.dumps({'spa': 'mock-spectrum', 'path': self.path}).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        secret_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), SecretHandler)
        spa_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), MockSpaHandler)
        secret_port = secret_srv.server_address[1]
        spa_port = spa_srv.server_address[1]
        t_sec = threading.Thread(target=secret_srv.serve_forever, daemon=True)
        t_spa = threading.Thread(target=spa_srv.serve_forever, daemon=True)
        t_sec.start()
        t_spa.start()
        self.addCleanup(secret_srv.shutdown)
        self.addCleanup(secret_srv.server_close)
        self.addCleanup(spa_srv.shutdown)
        self.addCleanup(spa_srv.server_close)

        # 2. Spawn Peer (Follower) Hub with mock SPA wired to spectrum port
        peer_pf = self.tmp / 'peer-hub.port'
        peer_mesh_state = self.tmp / 'peer-mesh-state.json'
        leader_pf = self.tmp / 'leader-hub.port'
        leader_mesh_state = self.tmp / 'leader-mesh-state.json'

        peer_hub = subprocess.Popen(
            [
                str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                '--port-file', str(peer_pf),
                '--state', str(self.tmp / 'p-radio.json'),
                '--net-state', str(self.tmp / 'p-net.json'),
                '--mesh-state', str(peer_mesh_state),
                '--spectrum-port', str(spa_port),
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.procs.append(peer_hub)
        peer_hub_port = _wait_for_port_file(peer_pf)

        # 3. Spawn live w1700k-meshd for Leader Hub's /api/mesh/* passthrough
        u_solo = _free_udp_port()
        mesh_node = self._spawn_node('node-a', '02:00:00:00:00:01', u_solo, [], hub_port=80)

        leader_hub = subprocess.Popen(
            [
                str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                '--port-file', str(leader_pf),
                '--state', str(self.tmp / 'l-radio.json'),
                '--net-state', str(self.tmp / 'l-net.json'),
                '--mesh-state', str(leader_mesh_state),
                '--mesh-host', '127.0.0.1',
                '--mesh-port', str(mesh_node['http_port']),
                '--spectrum-port', str(spa_port),
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.procs.append(leader_hub)
        leader_hub_port = _wait_for_port_file(leader_pf)

        # Populate Leader Hub's mesh state with one PAIRED+ONLINE peer and one UNPAIRED peer pointing at secret_port!
        leader_mesh_state.write_text(json.dumps({
            'version': 1,
            'trust_mode': 'paired',
            'key_fingerprint': '0123456789abcdef',
            'floating_host': 'w1700k.local',
            'is_leader': True,
            'lease_valid': True,
            'epoch': 2,
            'cluster_size': 2,
            'unpaired_count': 1,
            'leader': {'node_id': 'node-a', 'ip': '127.0.0.1', 'http_port': leader_hub_port, 'perm_host': 'w1700k-node-a.local'},
            'self': {'node_id': 'node-a', 'ip': '127.0.0.1', 'http_port': leader_hub_port, 'is_leader': True, 'active_service': 'sniffer', 'assigned_role': 'sniffer'},
            'peers': [
                {
                    'node_id': 'node-b', 'ip': '127.0.0.1', 'http_port': peer_hub_port,
                    'paired': True, 'online': True, 'is_leader': False,
                    'active_service': 'spectrum', 'assigned_role': 'spectrum',
                },
                {
                    'node_id': 'unpaired-x', 'ip': '127.0.0.1', 'http_port': secret_port,
                    'paired': False, 'online': True, 'is_leader': False,
                },
                {
                    'node_id': 'offline-y', 'ip': '127.0.0.1', 'http_port': secret_port,
                    'paired': True, 'online': False, 'is_leader': False,
                },
                {
                    'node_id': 'ssh-bad', 'ip': '127.0.0.1', 'http_port': 22,
                    'paired': True, 'online': True, 'is_leader': False,
                },
            ],
        }), encoding='utf-8')

        # Populate Follower Hub's mesh state pointing to Leader Hub for GET /cluster redirect check
        peer_mesh_state.write_text(json.dumps({
            'version': 1,
            'is_leader': False,
            'leader': {'node_id': 'node-a', 'ip': '127.0.0.1', 'http_port': leader_hub_port},
            'peers': [],
        }), encoding='utf-8')

        # A) /api/services embeds mesh topology; /api/mesh/state proxies to live w1700k-meshd
        c1, _, r1 = _http_req(leader_hub_port, 'GET', '/api/services')
        self.assertEqual(c1, 200)
        self.assertEqual(json.loads(r1)['mesh']['cluster_size'], 2)

        c2, _, r2 = _http_req(leader_hub_port, 'GET', '/api/mesh/state')
        self.assertEqual(c2, 200)
        self.assertEqual(json.loads(r2)['self']['node_id'], 'node-a')

        # B) Single-origin local SPA proxy (/svc/spectrum/...) preserves path + query string
        c3, hdr3, _ = _http_req(leader_hub_port, 'GET', '/svc/spectrum')
        self.assertEqual(c3, 302)
        self.assertEqual(hdr3.get('Location'), '/svc/spectrum/')

        c4, _, r4 = _http_req(leader_hub_port, 'GET', '/svc/spectrum/api/data?band=5g')
        self.assertEqual(c4, 200)
        self.assertEqual(json.loads(r4), {'spa': 'mock-spectrum', 'path': '/api/data?band=5g'})

        # C) Streaming SSE over /svc/spectrum/events does NOT block concurrent /api/services!
        sse_out = {}

        def fetch_sse():
            sse_out['res'] = _http_req(leader_hub_port, 'GET', '/svc/spectrum/events')

        t_sse = threading.Thread(target=fetch_sse)
        t_sse.start()
        time.sleep(0.05)
        t0 = time.monotonic()
        c_nb, _, _ = _http_req(leader_hub_port, 'GET', '/api/services')
        dt = time.monotonic() - t0
        self.assertEqual(c_nb, 200)
        self.assertLess(dt, 0.2, 'SSE proxy must not block Hub poll() loop')
        t_sse.join(timeout=5)
        self.assertEqual(sse_out['res'][0], 200)
        self.assertIn(b'data: tick-2', sse_out['res'][2])

        # C2) Regression (Blocker #3): extra/pipelined client bytes on an open proxied SSE stream
        # must be drained cleanly without spinning hubd CPU!
        def read_proc_ticks(pid):
            stat_txt = Path(f'/proc/{pid}/stat').read_text(encoding='utf-8')
            fields = stat_txt.rsplit(')', 1)[1].split()
            return int(fields[11]) + int(fields[12])

        with socket.create_connection(('127.0.0.1', leader_hub_port), timeout=5) as s:
            s.settimeout(3.0)
            s.sendall(b'GET /svc/spectrum/events HTTP/1.1\r\nHost: localhost\r\n\r\nEXTRA_BYTES_NO_SPIN')
            t_start = read_proc_ticks(leader_hub.pid)
            chunks = b''
            while b'tick-2' not in chunks:
                part = s.recv(4096)
                if not part:
                    break
                chunks += part
            t_delta = read_proc_ticks(leader_hub.pid) - t_start
            self.assertIn(b'data: tick-2', chunks)
            self.assertLess(t_delta, 15, f'hubd spun CPU ({t_delta} ticks) on extra SSE client bytes')

        # C3) Regression (Blocker #4): header injection (bare LF) rejected with 400;
        # unvalidated /svc/sdr (spa_port=0) and /svc/bogus return 404 directly (NOT 302 redirect!)
        with socket.create_connection(('127.0.0.1', leader_hub_port), timeout=5) as s:
            s.sendall(b'GET /svc/spectrum/api/data HTTP/1.1\r\nHost: localhost\r\nAccept: */*\nX-Injected: 1\r\n\r\n')
            resp_inj = s.recv(1024)
            self.assertIn(b'400 Bad Request', resp_inj)
        for bad_no_slash in ('/svc/sdr', '/svc/bogus'):
            cn, _, _ = _http_req(leader_hub_port, 'GET', bad_no_slash)
            self.assertEqual(cn, 404, f'{bad_no_slash} must return 404, not redirect')

        # D) Paired peer Hub & peer SPA proxy (/peer/node-b/... and /node/node-b/svc/spectrum/...)
        cp1, _, rp1 = _http_req(leader_hub_port, 'GET', '/peer/node-b/api/services')
        self.assertEqual(cp1, 200)
        self.assertEqual(json.loads(rp1)['listen'], f'127.0.0.1:{peer_hub_port}')

        cp2, _, rp2 = _http_req(leader_hub_port, 'GET', '/node/node-b/svc/spectrum/hello?via=fleet')
        self.assertEqual(cp2, 200)
        self.assertEqual(json.loads(rp2), {'spa': 'mock-spectrum', 'path': '/hello?via=fleet'})

        # E) GET /cluster on Follower Hub redirects 302 to Leader Hub IP:port
        cr, hr, _ = _http_req(peer_hub_port, 'GET', '/cluster')
        self.assertEqual(cr, 302)
        self.assertEqual(hr.get('Location'), f'http://127.0.0.1:{leader_hub_port}/')

        # F) STRICT SSRF & PATH TRAVERSAL PROTECTION
        ssrf_cases = [
            ('/peer/unpaired-x/secret', 403),
            ('/peer/offline-y/secret', 403),
            ('/peer/ssh-bad/secret', 403),
            ('/peer/unknown-id/secret', 403),
            (f'/peer/127.0.0.1:{secret_port}/secret', 400),
            ('/peer/node-b/../../etc/passwd', 400),
            ('/peer/node-b/%2e%2e/secret', 400),
            ('/peer/node-b/peer/node-a/', 403),
            ('/node/node-b/node/node-a/', 403),
            ('/svc/sdr/secret', 404),
            ('/svc/unknown/secret', 404),
            ('/api/mesh/nonexistent', 404),
            ('/api/mesh/../secret', 400),
        ]
        for bad_path, expected_code in ssrf_cases:
            with self.subTest(path=bad_path):
                cs, _, _ = _http_req(leader_hub_port, 'GET', bad_path)
                self.assertEqual(cs, expected_code, f'{bad_path} returned {cs}, expected {expected_code}')

        self.assertEqual(secret_hits, [], f'SSRF leak! Secret server was hit: {secret_hits}')

    def test_broadcast_only_zero_config_leader_negotiation(self):
        """BUG-MESH-DHCP-01 regression: 2 nodes on 0.0.0.0 with --no-mcast and ZERO --peers
        MUST transmit both subnet directed broadcast and 255.255.255.255 via IP_PKTINFO and
        converge deterministically to 1 leader + 1 follower even when kernel/switch drops multicast."""
        lan_ifaces = _host_lan_broadcast_addrs()
        if not lan_ifaces:
            self.skipTest('host has no non-loopback UP+BROADCAST AF_INET interface')
        expected_bcasts = {b for _, _, b in lan_ifaces if b and b != '0.0.0.0'}

        port = _free_udp_port('0.0.0.0')

        # Passive observer simulating CONFIG_IP_MULTICAST=n / IGMP-snooping drop (IP_MULTICAST_ALL=0)
        obs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(obs.close)
        obs.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, 'SO_REUSEPORT'):
            obs.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        obs.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        IP_PKTINFO = getattr(socket, 'IP_PKTINFO', 8)
        obs.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
        IP_MULTICAST_ALL = getattr(socket, 'IP_MULTICAST_ALL', 49)
        try:
            obs.setsockopt(socket.IPPROTO_IP, IP_MULTICAST_ALL, 0)
        except OSError:
            pass
        obs.bind(('0.0.0.0', port))
        obs.settimeout(0.2)

        def spawn_bcast_node(node_id, mac):
            ndir = self.tmp / f'bcast-{node_id}'
            ndir.mkdir(exist_ok=True)
            pf = ndir / 'http.port'
            cmd = [
                str(MESH_BIN),
                '--conf', str(ndir / 'no-mesh.conf'),
                '--run-dir', str(ndir),
                '--node-id', node_id,
                '--mac', mac,
                '--udp-bind', '0.0.0.0',
                '--udp-port', str(port),
                '--no-mcast',
                '--http-listen', '127.0.0.1',
                '--http-port', '0',
                '--http-port-file', str(pf),
                '--net-state', str(ndir / 'no-net.json'),
                '--radio-state', str(ndir / 'no-radio.json'),
                '--beacon-ms', '200',
                '--lease-ms', '1500',
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.procs.append(proc)
            return {
                'id': node_id,
                'proc': proc,
                'http_port': _wait_for_port_file(pf),
                'leader_file': ndir / 'leader.state',
            }

        na = spawn_bcast_node('bcast-a', '02:bc:00:00:00:01')
        nb = spawn_bcast_node('bcast-b', '02:bc:00:00:00:02')

        # 1. Capture live wire broadcasts with IP_PKTINFO & verify BOTH subnet and 255.255.255.255 TX
        seen_dsts = set()
        seen_senders = set()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                data, ancdata, _, _ = obs.recvmsg(512, 256)
            except socket.timeout:
                continue
            if len(data) in (160, 192) and data[:4] == b'W17M':
                sender_id = data[8:16].split(b'\x00', 1)[0].decode('ascii', errors='ignore')
                seen_senders.add(sender_id)
                for level, ctype, cdata in ancdata:
                    if level == socket.IPPROTO_IP and ctype == IP_PKTINFO and len(cdata) >= 12:
                        _, _, ipi_addr = struct.unpack('=i4s4s', cdata[:12])
                        seen_dsts.add(socket.inet_ntoa(ipi_addr))
            if '255.255.255.255' in seen_dsts and (seen_dsts & expected_bcasts) and {'bcast-a', 'bcast-b'} <= seen_senders:
                break

        self.assertIn('255.255.255.255', seen_dsts, f'missing limited broadcast in {seen_dsts}')
        if expected_bcasts:
            self.assertTrue(
                bool(seen_dsts & expected_bcasts),
                f'missing subnet broadcast {expected_bcasts} in {seen_dsts}',
            )
        self.assertTrue({'bcast-a', 'bcast-b'} <= seen_senders, f'senders={seen_senders}')

        # 2. Verify zero-config 2-node leader convergence with ZERO multicast and ZERO --peers!
        def bcast_converged():
            _, _, ra = _http_req(na['http_port'], 'GET', '/api/state')
            _, _, rb = _http_req(nb['http_port'], 'GET', '/api/state')
            sa, sb = json.loads(ra), json.loads(rb)
            if (sa['cluster_size'] == 2 and sb['cluster_size'] == 2 and
                    sa['is_leader'] and sa['lease_valid'] and
                    not sb['is_leader'] and not sb['lease_valid'] and
                    sb['leader']['node_id'] == 'bcast-a'):
                return sa, sb
            return None

        sa, sb = _wait_until(bcast_converged, timeout=5.0, msg='broadcast-only 2-node leader convergence')
        self.assertEqual(sa['leader']['node_id'], 'bcast-a')
        self.assertEqual(sb['leader']['node_id'], 'bcast-a')
        self.assertIn('role=leader\n', na['leader_file'].read_text(encoding='utf-8'))
        self.assertIn('role=follower\n', nb['leader_file'].read_text(encoding='utf-8'))

    def test_pre_dhcp_boot_order_multi_iface_and_lease_loss(self):
        """BUG-MESH-DHCP-01 regression: starting before DHCP (ip:null), preferring lan3 DHCP
        over eth1 fallback 10.77.0.1, and clearing self.ip/leader.ip cleanly on lease loss."""
        ndir = self.tmp / 'node-predhcp'
        ndir.mkdir(exist_ok=True)
        net_state = ndir / 'net-state.json'
        pf = ndir / 'http.port'

        def write_net_state(ifaces):
            tmp = ndir / 'net-state.json.tmp'
            tmp.write_text(
                json.dumps({'mode': 'auto', 'interfaces': ifaces}) + '\n',
                encoding='utf-8',
            )
            tmp.replace(net_state)

        # Phase 1: Boot before DHCP — all interfaces have ip:null
        write_net_state([
            {'name': 'eth1', 'role': 'export', 'state': 'probing', 'carrier': True, 'ip': None, 'prefix': 0},
            {'name': 'lan3', 'role': 'mgmt', 'state': 'probing', 'carrier': True, 'ip': None, 'prefix': 0},
        ])
        uport = _free_udp_port()
        proc = subprocess.Popen(
            [
                str(MESH_BIN),
                '--conf', str(ndir / 'no-mesh.conf'),
                '--run-dir', str(ndir),
                '--node-id', 'pre-1',
                '--mac', '02:dd:00:00:00:01',
                '--udp-bind', '127.0.0.1',
                '--udp-port', str(uport),
                '--no-mcast',
                '--no-bcast',
                '--http-listen', '127.0.0.1',
                '--http-port', '0',
                '--http-port-file', str(pf),
                '--net-state', str(net_state),
                '--radio-state', str(ndir / 'no-radio.json'),
                '--beacon-ms', '200',
                '--lease-ms', '1000',
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.procs.append(proc)
        http_port = _wait_for_port_file(pf)

        _, _, r0 = _http_req(http_port, 'GET', '/api/state')
        s0 = json.loads(r0)
        self.assertEqual(s0['self']['ip'], '')
        self.assertEqual(s0['leader']['ip'], '')

        # Phase 2: eth1 enters fallback (10.77.0.1) while lan3 is still probing
        write_net_state([
            {'name': 'eth1', 'role': 'export', 'state': 'fallback', 'carrier': True, 'ip': '10.77.0.1', 'prefix': 24},
            {'name': 'lan3', 'role': 'mgmt', 'state': 'probing', 'carrier': True, 'ip': None, 'prefix': 0},
        ])
        s1 = _wait_until(
            lambda: (lambda d: d if d['self']['ip'] == '10.77.0.1' and d['leader']['ip'] == '10.77.0.1' else None)(
                json.loads(_http_req(http_port, 'GET', '/api/state')[2])
            ),
            timeout=4.0,
            msg='fallback eth1 IP adoption',
        )
        self.assertEqual(s1['self']['ip'], '10.77.0.1')

        # Phase 3: lan3 acquires DHCP lease 192.168.50.10 while eth1 stays fallback 10.77.0.1
        write_net_state([
            {'name': 'eth1', 'role': 'export', 'state': 'fallback', 'carrier': True, 'ip': '10.77.0.1', 'prefix': 24},
            {'name': 'lan3', 'role': 'mgmt', 'state': 'dhcp', 'carrier': True, 'ip': '192.168.50.10', 'prefix': 24},
        ])
        s2 = _wait_until(
            lambda: (lambda d: d if d['self']['ip'] == '192.168.50.10' and d['leader']['ip'] == '192.168.50.10' else None)(
                json.loads(_http_req(http_port, 'GET', '/api/state')[2])
            ),
            timeout=4.0,
            msg='lan3 DHCP IP preferred over eth1 fallback',
        )
        self.assertEqual(s2['leader']['ip'], '192.168.50.10')

        # Phase 4: Lease loss on all interfaces -> self.ip & leader.ip clear cleanly to ""
        write_net_state([
            {'name': 'eth1', 'role': 'export', 'state': 'down', 'carrier': False, 'ip': None, 'prefix': 0},
            {'name': 'lan3', 'role': 'mgmt', 'state': 'down', 'carrier': False, 'ip': None, 'prefix': 0},
        ])
        s3 = _wait_until(
            lambda: (lambda d: d if d['self']['ip'] == '' and d['leader']['ip'] == '' else None)(
                json.loads(_http_req(http_port, 'GET', '/api/state')[2])
            ),
            timeout=4.0,
            msg='own_ip and leader_ip cleared on lease loss',
        )
        self.assertEqual(s3['self']['ip'], '')
        self.assertEqual(s3['leader']['ip'], '')

    def test_live_radio_state_clear_and_batch4_hardening(self):
        """Regression for live HW defect (#6/#47 TC-19): deleting or clearing radio-state.json
        (or a dead owner PID) MUST immediately reset active_service to 'idle' in /api/state
        and /api/plan. Also verifies atomic policy/tracks validation and opt-in ESB relay."""
        ndir = self.tmp / 'node-rstate'
        ndir.mkdir(exist_ok=True)
        radio_state = ndir / 'radio-state.json'
        pf = ndir / 'http.port'
        uport = _free_udp_port()
        proc = subprocess.Popen(
            [
                str(MESH_BIN),
                '--conf', str(ndir / 'no-mesh.conf'),
                '--run-dir', str(ndir),
                '--node-id', 'rst-live',
                '--mac', '02:ee:00:00:00:01',
                '--udp-bind', '127.0.0.1',
                '--udp-port', str(uport),
                '--no-mcast',
                '--no-bcast',
                '--http-listen', '127.0.0.1',
                '--http-port', '0',
                '--http-port-file', str(pf),
                '--net-state', str(ndir / 'no-net.json'),
                '--radio-state', str(radio_state),
                '--beacon-ms', '200',
                '--lease-ms', '1000',
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.procs.append(proc)
        http_port = _wait_for_port_file(pf)

        # 1. Active service with live PID -> /api/state & /api/plan report 'esb'
        radio_state.write_text(json.dumps({'session': 'esb', 'pid': os.getpid()}) + '\n', encoding='utf-8')
        _, _, r1 = _http_req(http_port, 'GET', '/api/state')
        s1 = json.loads(r1)
        self.assertEqual(s1['self']['active_service'], 'esb')
        _, _, p1 = _http_req(http_port, 'GET', '/api/plan')
        self.assertTrue(any(x.get('role') == 'esb' for x in json.loads(p1).get('partitions', [])))
        # Default /tmp/esb-mesh.sock MUST NOT be opened unless --esb-mesh-sock is passed
        self.assertFalse(Path('/tmp/esb-mesh.sock').exists())

        # 2. Delete radio-state.json -> MUST clear immediately to 'idle' (NOT stuck on 'esb'!)
        radio_state.unlink()
        _, _, r2 = _http_req(http_port, 'GET', '/api/state')
        s2 = json.loads(r2)
        self.assertEqual(s2['self']['active_service'], 'idle')
        _, _, p2 = _http_req(http_port, 'GET', '/api/plan')
        self.assertEqual(json.loads(p2).get('partitions', []), [])

        # 3. Empty session "" or dead PID -> MUST also report 'idle'
        radio_state.write_text('{"session":""}\n', encoding='utf-8')
        _, _, r3 = _http_req(http_port, 'GET', '/api/state')
        self.assertEqual(json.loads(r3)['self']['active_service'], 'idle')

        radio_state.write_text('{"session":"esb","pid":999999}\n', encoding='utf-8')
        _, _, r4 = _http_req(http_port, 'GET', '/api/state')
        self.assertEqual(json.loads(r4)['self']['active_service'], 'idle')

        # 4. Atomic POST /api/policy: invalid field MUST NOT partially apply thermal_limit_c
        c_pol0, _, r_pol0 = _http_req(http_port, 'GET', '/api/policy')
        self.assertEqual(c_pol0, 200)
        orig_lim = json.loads(r_pol0)['policy']['thermal_limit_c']
        c_bad, _, _ = _http_req(
            http_port, 'POST', '/api/policy',
            json.dumps({'thermal_limit_c': 72, 'auto_failover': 'not-a-bool'}).encode(),
        )
        self.assertEqual(c_bad, 400)
        _, _, r_pol1 = _http_req(http_port, 'GET', '/api/policy')
        self.assertEqual(json.loads(r_pol1)['policy']['thermal_limit_c'], orig_lim)

        # 5. w1700k-mesh wrapper includes ddc/auracast/ism/tx in idle stop list and start case
        mesh_sh = (OVERLAY / 'usr/sbin/w1700k-mesh').read_text(encoding='utf-8')
        m_idle = re.search(r'idle\)\s*\n\s*for s in ([^;]+);', mesh_sh)
        self.assertIsNotNone(m_idle)
        idle_svcs = set(m_idle.group(1).split())
        for svc in ('ddc', 'auracast', 'ism', 'tx'):
            self.assertIn(svc, idle_svcs)
        for svc in ('ddc', 'auracast', 'ism'):
            self.assertIn(f'|{svc}|', mesh_sh)


class MeshWiringAndHygieneTest(unittest.TestCase):
    def test_scripts_wiring_hygiene_and_zero_cdn(self):
        # 1. Shell script syntax & args check
        mesh_sh = OVERLAY / 'usr/sbin/w1700k-mesh'
        hub_sh = OVERLAY / 'usr/sbin/w1700k-hub'
        for sh in (mesh_sh, hub_sh):
            r = subprocess.run(['sh', '-n', str(sh)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'{sh.name}: {r.stderr}')

        # Verify shipped mesh.conf defaults to MESH_TRUST=open
        shipped_conf = (OVERLAY / 'etc/w1700k/mesh.conf').read_text(encoding='utf-8')
        self.assertRegex(shipped_conf, r'(?m)^MESH_TRUST=open$')

        with tempfile.TemporaryDirectory(prefix='w1700k-mesh-sh-') as td:
            td = Path(td)
            run_dir = td / 'run'
            run_dir.mkdir()
            # Default when MESH_TRUST omitted MUST be open
            mconf_def = td / 'mesh-default.conf'
            mconf_def.write_text('MESH_UDP_PORT=57030\n', encoding='utf-8')
            env_def = dict(os.environ, W1700K_MESH_CONF=str(mconf_def), W1700K_MESH_RUN=str(run_dir))
            res_def = subprocess.run(['sh', str(mesh_sh), 'args'], capture_output=True, text=True, env=env_def)
            self.assertEqual(res_def.returncode, 0, res_def.stderr)
            args_def = res_def.stdout.splitlines()
            self.assertEqual(args_def[args_def.index('--trust') + 1], 'open')

            # Runtime override.conf overrides mesh.conf cleanly
            (run_dir / 'override.conf').write_text('MESH_TRUST=paired\n', encoding='utf-8')
            res_ovr = subprocess.run(['sh', str(mesh_sh), 'args'], capture_output=True, text=True, env=env_def)
            self.assertEqual(res_ovr.returncode, 0, res_ovr.stderr)
            args_ovr = res_ovr.stdout.splitlines()
            self.assertEqual(args_ovr[args_ovr.index('--trust') + 1], 'paired')
            (run_dir / 'override.conf').unlink()

            mconf = td / 'mesh.conf'
            mconf.write_text('MESH_TRUST=paired\nMESH_UDP_PORT=57031\nMESH_HTTP_PORT=57025\nMESH_PRIO=150\n', encoding='utf-8')
            env = dict(os.environ, W1700K_MESH_CONF=str(mconf), W1700K_MESH_RUN=str(run_dir))
            res = subprocess.run(['sh', str(mesh_sh), 'args'], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            args = res.stdout.splitlines()
            self.assertEqual(args[args.index('--trust') + 1], 'paired')
            self.assertEqual(args[args.index('--udp-port') + 1], '57031')
            self.assertEqual(args[args.index('--http-port') + 1], '57025')
            self.assertEqual(args[args.index('--prio') + 1], '150')

            # Reject unknown role in apply-role
            bad_role = subprocess.run(['sh', str(mesh_sh), 'apply-role', 'sniffer;id'], capture_output=True, text=True, env=env)
            self.assertNotEqual(bad_role.returncode, 0)

        # 2. Source hygiene: no += snprintf, system(), popen() in mesh & hub C sources
        for src_dir in (MESH_SRC, HUB_SRC):
            for path in sorted(src_dir.glob('*.c')):
                txt = path.read_text(encoding='utf-8')
                self.assertNotRegex(txt, r'\+=\s*snprintf\s*\(', path.name)
                self.assertNotRegex(txt, r'\bsystem\s*\(', path.name)
                self.assertNotRegex(txt, r'\bpopen\s*\(', path.name)

        # 3. Zero external CDN URLs, zero innerHTML in Fleet Mesh code, crisp trust selector & relative fetches
        html = (ROOT / 'services/hub/web/index.html').read_text(encoding='utf-8')
        self.assertNotIn('https://', html)
        self.assertNotIn('cdn.', html)
        fleet_js_start = html.index('function renderFleet(')
        fleet_js_end = html.index('function fmtBytes(', fleet_js_start)
        self.assertNotIn('innerHTML', html[fleet_js_start:fleet_js_end])
        self.assertIn('Fleet Mesh', html)
        self.assertIn('./api/mesh/', html)
        self.assertIn('mesh-trust-sel', html)
        self.assertIn('Open — Auto-link LAN siblings (default)', html)
        self.assertIn('Paired — Require shared PSK', html)
        self.assertIn('Auto-linking sibling W1700K units on LAN', html)
        self.assertIn('mesh-psk-controls', html)
        for spa_html in sorted((ROOT / 'services').glob('*/web/index.html')):
            stxt = spa_html.read_text(encoding='utf-8')
            self.assertNotRegex(stxt, r"(?:fetch|EventSource)\(\s*['`]/", str(spa_html.relative_to(ROOT)))

        # 4. Inittab, build.py, sdr.py, rootfs/build.py, sandbox_deploy.py wiring + anti-brick
        inittab = (OVERLAY / 'etc/inittab').read_text(encoding='utf-8').splitlines()
        self.assertIn('::respawn:/usr/sbin/w1700k-mesh run', inittab)

        sd = _load('sd_mesh_test', 'tools/sandbox_deploy.py')
        self.assertIn('mesh', sd.RX_SERVICES)
        self.assertIn('w1700k-mesh', sd.OVERLAY_SCRIPTS)
        self.assertIn('mesh.conf', sd.OVERLAY_CONFS)
        self.assertNotIn('network.conf', sd.OVERLAY_CONFS)
        self.assertTrue(any(rel == 'etc/w1700k/network.conf' for rel, _, _ in sd.PROVISIONED_FILES))

        build_mod = _load('build_mesh_test', 'build.py')
        self.assertIn('mesh', build_mod.TARGETS)
        self.assertIn('mesh', build_mod.TARGETS['all'][0])

        sdr_mod = _load('sdr_mesh_test', 'platform/linux/sdr.py')
        self.assertIn('mesh', sdr_mod.RX_STEPS)

        rootfs_mod = _load('rootfs_mesh_test', 'platform/rootfs/build.py')
        self.assertEqual(rootfs_mod.MESH.name, 'w1700k-meshd')

        # 5. Kernel multicast & BusyBox brd + regression guards (BUG-MESH-DHCP-01)
        kcfg = (ROOT / 'platform/linux/receiver.config').read_text(encoding='utf-8').splitlines()
        self.assertIn('CONFIG_IP_MULTICAST=y', kcfg)
        bchk = _load('board_check_mesh_test', 'platform/linux/board_check.py')
        self.assertIn('ip_mc_join_group', bchk.LINKED)
        netlink_c = (NETD_SRC / 'netlink.c').read_text(encoding='utf-8')
        self.assertIn('"brd", "+"', netlink_c)


if __name__ == '__main__':
    unittest.main()
