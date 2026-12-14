# SPDX-License-Identifier: MIT
"""Comprehensive automated test suite for the W1700K unified SDR interface.

Covers:
  1. Shared state & SSH <-> WebUI mutual visibility:
     - Start via SSH (`w1700k-sdrctl` / `w1700k-hubd --sdrctl`) -> shared sdr-state.json
       AND Hub WebUI API (`/api/sdr/status`, `/api/status`, `/api/services`) immediately
       reflect owner='ssh', active tier, RF LO, rate, and DDC fields.
     - Start via Hub WebUI API (`POST /api/sdr/start`) -> on-unit `w1700k-sdrctl status`
       AND host `host/w1700k/{cli.py,controller.py}` immediately reflect owner='webui'
       and live params.
     - Conflict protection & Take Over:
       * SSH start/tune/stop while WebUI owns radio fails with rc=3 unless `--force`.
       * WebUI `/api/sdr/{start,tune,stop}` and `/api/action` while SSH owns radio return
         409 Conflict unless `force:true` or `takeover:true`.
       * Host `Controller.load()` / `Controller.start()` refuses active WebUI SDR session
         unless `force=True`.
       * Stale dead-PID and mismatched `boot_id` leases auto-recover cleanly to idle.
       * Active non-SDR radio service conflict (e.g. `sniffer`) detected cleanly by both
         SSH (`rc=3`) and WebUI (`409 Conflict`) until forced.
  2. All 3 SDR tiers (`libiio`, `soapyremote`, `wideband`) & legacy endpoint gating:
     - Clean switching across all 3 tiers (stopping competing tiers, writing validated
       `override.conf`, wideband bypassing DDC cleanly with `ddc.bypassed=true`).
     - Legacy endpoints (`rtl_tcp`, raw VFO TCP, `POST /api/vfo`) disabled by default
       (`DDC_LEGACY_ENDPOINTS=0` -> `--no-legacy`, `403` on `/api/vfo`) and opt-in only.
     - Hub SPA JS (`node --check`) & unified documentation wiring.
  3. Live interleaved DDC in `--mock` / `--synth-tone-hz` mode with FFT verification:
     - Tier 1 (`libiio` — `w1700k-ddcd`): auto-engaged DDC at narrowband rates (<= 20 Msps),
       explicit RF LO + DDC offset override, glitch-free live retune via `w1700k-sdrctl tune`
       and Hub `POST /api/sdr/tune`, radix-2 FFT verification of decimated tone shift,
       and Nyquist margin rejection.
     - Tier 2 (`soapyremote` — `w1700k-soapyremoted`): `0600` `AF_UNIX` `--ctl-sock`
       (unlinked on SIGTERM), `LIST_FREQUENCIES=["RF","BB"]`, auto-engaged DDC at <= 20 Msps,
       pre-DDC mock tone FFT verification in both CS16 and CS12 across `BB` & live `ctl.sock`
       glitch-free retune (full-chunk MTU accumulation, `daemon_pid` unchanged), high-rate
       (>= 40 Msps) DDC disengage, and takeover-safe SIGTERM lease release.
  4. Build, sanitizer, cross-compile & shell quality gates:
     - `sh -n` on all touched overlay scripts + `soapyremote` mutual exclusion audit.
     - `CC=gcc CFLAGS="-Os -Wall -Wextra -Werror"` host builds of `hub`, `ddc`, `soapyremote`.
     - ASan + UBSan builds & live smoke runs of `w1700k-hubd`, `w1700k-ddcd`, `w1700k-soapyremoted`.
     - Static aarch64 musl `zig cc -mcpu=cortex_a53` cross-compile ELF verification.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import host_fake
import test_ddc_iiod
import test_soapyremote
from w1700k import cli as host_cli
from w1700k.controller import Controller, Refused

ROOT = Path(__file__).resolve().parents[1]
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
SDRD_BIN = ROOT / 'services/hub/build/host/w1700k-sdrd'
DDC_BIN = ROOT / 'services/ddc/build/host/w1700k-ddcd'
SOAPY_BIN = ROOT / 'services/soapyremote/build/host/w1700k-soapyremoted'

OVERLAY_SBIN = ROOT / 'platform/rootfs/overlay/usr/sbin'
SDRCTL_SCRIPT = OVERLAY_SBIN / 'w1700k-sdrctl'
DDC_SCRIPT = OVERLAY_SBIN / 'w1700k-ddc'
SOAPY_SCRIPT = OVERLAY_SBIN / 'w1700k-soapyremote'
SDR_SCRIPT = OVERLAY_SBIN / 'w1700k-sdr'
HUB_SCRIPT = OVERLAY_SBIN / 'w1700k-hub'
DDC_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/ddc.conf'
HUB_HTML = ROOT / 'services/hub/web/index.html'

ALL_NON_SDR_SCRIPTS = (
    'w1700k-sniffer', 'w1700k-elrs', 'w1700k-esb', 'w1700k-droneid',
    'w1700k-spectrum', 'w1700k-radar', 'w1700k-fpv', 'w1700k-auracast',
    'w1700k-ism', 'w1700k-tx',
)


def _ensure_host_binaries() -> None:
    for svc in ('hub', 'ddc', 'soapyremote'):
        r = subprocess.run(
            [sys.executable, str(ROOT / 'services' / svc / 'build.py'), 'host'],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise AssertionError(f'{svc} host build failed:\n{r.stdout}\n{r.stderr}')


def _stop_proc(proc: subprocess.Popen | None) -> int:
    if proc is None:
        return 0
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    rc = proc.returncode if proc.returncode is not None else -1
    if proc.stdout:
        proc.stdout.close()
    if proc.stderr:
        proc.stderr.close()
    return rc


def _wait_port_file(port_file: Path, proc: subprocess.Popen, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ''
            if isinstance(err, bytes):
                err = err.decode('utf-8', 'replace')
            raise AssertionError(f'daemon exited early rc={proc.returncode}:\n{err}')
        if port_file.is_file():
            txt = port_file.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.02)
    raise AssertionError(f'timed out waiting for port file {port_file}')


class UnifiedSandbox:
    """Isolated temp sandbox running real w1700k-hubd + w1700k-sdrctl with stubbed tier wrappers."""

    def __init__(self, hub_bin: Path = HUB_BIN, extra_env: dict[str, str] | None = None):
        self.hub_bin = hub_bin
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-sdr-unified-'))
        self.log = self.tmp / 'actions.log'
        self.log.write_text('', encoding='utf-8')
        self.radio_state = self.tmp / 'w1700k-state.json'
        self.sdr_state = self.tmp / 'run-w1700k' / 'sdr-state.json'
        self.sdr_lock = self.tmp / 'run-w1700k' / 'sdr.lock'
        self.hub_status = self.tmp / 'hub-status.json'
        self.port_file = self.tmp / 'hub.port'
        self.extra_env = extra_env or {}

        self.run_dirs: dict[str, Path] = {}
        self.scripts: dict[str, Path] = {}
        for name in (
            'sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar',
            'elrs', 'esb', 'esb-video', 'droneid', 'ddc', 'soapyremote',
            'fpv', 'sdr', 'auracast', 'ism', 'tx',
        ):
            rdir = self.tmp / f'run-{name}'
            rdir.mkdir()
            (rdir / 'hold').write_text('', encoding='utf-8')
            self.run_dirs[name] = rdir

            sc = self.tmp / f'ctl-{name}'
            sc.write_text(
                '#!/bin/sh\n'
                f'echo "{name}:$*" >> "{self.log}"\n'
                'case "$1" in\n'
                f'  start) rm -f "{rdir}/hold"; : > "{rdir}/wanted"; echo "started {name}" ;;\n'
                f'  stop)  rm -f "{rdir}/wanted" "{rdir}/status.json"; : > "{rdir}/hold"; echo "stopped {name}" ;;\n'
                '  *)     echo "bad arg $1" >&2; exit 2 ;;\n'
                'esac\n',
                encoding='utf-8',
            )
            sc.chmod(0o755)
            self.scripts[name] = sc

        self.proc: subprocess.Popen | None = None
        self.port: int = 0

    def env(self, **overrides: str) -> dict[str, str]:
        e = dict(os.environ)
        e.update({
            'W1700K_HUBD': str(self.hub_bin),
            'W1700K_SDR_STATE': str(self.sdr_state),
            'W1700K_SDR_LOCK': str(self.sdr_lock),
            'W1700K_STATE': str(self.radio_state),
            'W1700K_DDC': str(self.scripts['ddc']),
            'W1700K_DDC_RUN': str(self.run_dirs['ddc']),
            'W1700K_SOAPYREMOTE': str(self.scripts['soapyremote']),
            'W1700K_SOAPYREMOTE_RUN': str(self.run_dirs['soapyremote']),
            'W1700K_SDR': str(self.scripts['sdr']),
            'W1700K_SDR_RUN': str(self.run_dirs['sdr']),
            'W1700K_SNIFFER': str(self.scripts['sniffer']),
            'W1700K_ELRS': str(self.scripts['elrs']),
            'W1700K_ESB': str(self.scripts['esb']),
            'W1700K_DRONEID': str(self.scripts['droneid']),
            'W1700K_SPECTRUM': str(self.scripts['spectrum']),
            'W1700K_RADAR': str(self.scripts['radar']),
            'W1700K_FPV': str(self.scripts['fpv']),
            'W1700K_AURACAST': str(self.scripts['auracast']),
            'W1700K_ISM': str(self.scripts['ism']),
            'W1700K_TX': str(self.scripts['tx']),
        })
        e.update(self.extra_env)
        e.update(overrides)
        return e

    def start_hub(self) -> int:
        cmd = [
            str(self.hub_bin),
            '--listen', '127.0.0.1', '--port', '0',
            '--state', str(self.radio_state),
            '--sdr-state', str(self.sdr_state),
            '--sdr-lock', str(self.sdr_lock),
            '--status', str(self.hub_status),
            '--port-file', str(self.port_file),
            '--sniffer-script', str(self.scripts['sniffer']),
            '--sniffer-run', str(self.run_dirs['sniffer']),
            '--elrs-script', str(self.scripts['elrs']),
            '--elrs-run', str(self.run_dirs['elrs']),
            '--esb-script', str(self.scripts['esb']),
            '--esb-run', str(self.run_dirs['esb']),
            '--droneid-script', str(self.scripts['droneid']),
            '--droneid-run', str(self.run_dirs['droneid']),
            '--spectrum-script', str(self.scripts['spectrum']),
            '--spectrum-run', str(self.run_dirs['spectrum']),
            '--radar-script', str(self.scripts['radar']),
            '--radar-run', str(self.run_dirs['radar']),
            '--ddc-script', str(self.scripts['ddc']),
            '--ddc-run', str(self.run_dirs['ddc']),
            '--ddc-port', '57025',
            '--soapyremote-script', str(self.scripts['soapyremote']),
            '--soapyremote-run', str(self.run_dirs['soapyremote']),
            '--soapyremote-port', '55132',
            '--fpv-script', str(self.scripts['fpv']),
            '--fpv-run', str(self.run_dirs['fpv']),
            '--sdr-script', str(self.scripts['sdr']),
            '--sdr-run', str(self.run_dirs['sdr']),
            '--sdr-port', '7700',
        ]
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.env(),
        )
        self.port = _wait_port_file(self.port_file, self.proc)
        return self.port

    def close(self) -> int:
        rc = _stop_proc(self.proc)
        self.proc = None
        shutil.rmtree(self.tmp, ignore_errors=True)
        return rc

    def http(self, method: str, path: str, payload: dict | None = None, timeout: float = 5.0) -> tuple[int, dict]:
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=timeout)
        try:
            body = json.dumps(payload).encode('utf-8') if payload is not None else None
            headers = {'Content-Type': 'application/json'} if body is not None else {}
            c.request(method, path, body=body, headers=headers)
            r = c.getresponse()
            raw = r.read()
            return r.status, json.loads(raw.decode('utf-8')) if raw else {}
        finally:
            c.close()

    def sdrctl(self, *args: str, env_overrides: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ['sh', str(SDRCTL_SCRIPT), *args],
            capture_output=True, text=True, timeout=15,
            env=self.env(**(env_overrides or {})),
        )


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SdrUnifiedSharedStateAndMutualRespectTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_host_binaries()

    def setUp(self):
        self.sb = UnifiedSandbox()
        self.sb.start_hub()
        self.addCleanup(self.sb.close)

    def test_ssh_to_webui_and_webui_to_ssh_mutual_visibility(self):
        # 1. Start via SSH (w1700k-sdrctl) -> verify sdr-state.json + Hub WebUI API reflect immediately
        r = self.sb.sdrctl(
            'start', 'libiio', '--band', '0', '--rf-lo', '2442M',
            '--ddc', '5M', '--rate', '5M', '--rf-lo-pin', '--json',
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        cli_st = json.loads(r.stdout)
        self.assertTrue(cli_st['active'])
        self.assertEqual(cli_st['owner'], 'ssh')
        self.assertEqual(cli_st['tier'], 'libiio')
        self.assertEqual(cli_st['daemon'], 'w1700k-ddcd')
        self.assertEqual(cli_st['band'], 0)
        self.assertEqual(cli_st['rf_lo_hz'], 2_442_000_000)
        self.assertTrue(cli_st['ddc']['engaged'])
        self.assertTrue(cli_st['ddc']['auto'])
        self.assertFalse(cli_st['ddc']['bypassed'])
        self.assertTrue(cli_st['ddc']['rf_lo_pinned'])
        self.assertEqual(cli_st['ddc']['offset_hz'], 5_000_000)
        self.assertEqual(cli_st['ddc']['center_hz'], 2_447_000_000)
        self.assertEqual(cli_st['ddc']['out_rate_hz'], 5_000_000)
        self.assertGreaterEqual(cli_st['ddc']['decim'], 2)
        self.assertFalse(cli_st['legacy_endpoints'])

        # Shared sdr-state.json matches
        disk_st = json.loads(self.sb.sdr_state.read_text(encoding='utf-8'))
        self.assertEqual(disk_st['owner'], 'ssh')
        self.assertEqual(disk_st['tier'], 'libiio')
        self.assertEqual(disk_st['ddc']['center_hz'], 2_447_000_000)

        # Hub WebUI APIs (/api/sdr/status, /api/status, /api/services) reflect SSH owner immediately
        for path in ('/api/sdr/status', '/api/status', '/api/services'):
            code, body = self.sb.http('GET', path)
            self.assertEqual(code, 200, path)
            st = body if path == '/api/sdr/status' else body['sdr']
            self.assertEqual(st['owner'], 'ssh', path)
            self.assertEqual(st['tier'], 'libiio', path)
            self.assertEqual(st['rf_lo_hz'], 2_442_000_000, path)
            self.assertEqual(st['ddc']['offset_hz'], 5_000_000, path)
            self.assertEqual(st['ddc']['center_hz'], 2_447_000_000, path)
            self.assertEqual(st['ddc']['out_rate_hz'], 5_000_000, path)

        # Stop via SSH -> WebUI sees idle
        rs = self.sb.sdrctl('stop', '--json')
        self.assertEqual(rs.returncode, 0, rs.stderr)
        code, st_idle = self.sb.http('GET', '/api/sdr/status')
        self.assertEqual(code, 200)
        self.assertFalse(st_idle['active'])
        self.assertEqual(st_idle['state'], 'idle')
        self.assertEqual(st_idle['owner'], 'none')

        # 2. Start via Hub WebUI API -> verify SSH status (JSON + human) reflects owner='webui'
        code, resp = self.sb.http('POST', '/api/sdr/start', {
            'tier': 'soapyremote',
            'band': 1,
            'rf_lo_hz': 5_250_000_000,
            'offset_hz': -3_000_000,
            'rate_hz': 5_000_000,
            'rf_lo_pinned': True,
        })
        self.assertEqual(code, 200, resp)
        self.assertTrue(resp['ok'])

        r_json = self.sb.sdrctl('status', '--json')
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        st_ssh = json.loads(r_json.stdout)
        self.assertTrue(st_ssh['active'])
        self.assertEqual(st_ssh['owner'], 'webui')
        self.assertEqual(st_ssh['tier'], 'soapyremote')
        self.assertEqual(st_ssh['daemon'], 'w1700k-soapyremoted')
        self.assertEqual(st_ssh['rf_lo_hz'], 5_250_000_000)
        self.assertEqual(st_ssh['ddc']['offset_hz'], -3_000_000)
        self.assertEqual(st_ssh['ddc']['center_hz'], 5_247_000_000)
        self.assertEqual(st_ssh['ddc']['out_rate_hz'], 5_000_000)
        self.assertTrue(st_ssh['ddc']['engaged'])
        self.assertTrue(st_ssh['ddc']['rf_lo_pinned'])

        # Human-readable status output includes owner, tier, and DDC summary (no broken newline before ')')
        r_human = self.sb.sdrctl('status')
        self.assertEqual(r_human.returncode, 0, r_human.stderr)
        self.assertIn('webui (webui)', r_human.stdout)
        self.assertIn('soapyremote', r_human.stdout)
        self.assertIn('engaged', r_human.stdout)

        # 3. Host CLI (`host/w1700k/cli.py` + `Controller`) reflects WebUI state & refuses hijack
        tmp_host = host_fake.temp_dir()
        self.addCleanup(tmp_host.cleanup)
        cfg = host_fake.make_config(tmp_host.name)
        unit = host_fake.FakeUnit()
        # Inject active streaming WebUI state with FakeUnit's boot_id (tests blocker #2 schema match)
        fake_sdr_st = json.loads(self.sb.sdr_state.read_text(encoding='utf-8'))
        fake_sdr_st['boot_id'] = unit.boot_id
        fake_sdr_st['state'] = 'streaming'
        fake_sdr_st['active'] = True
        unit.files['/run/w1700k/sdr-state.json'] = json.dumps(fake_sdr_st).encode('utf-8')

        # Host `Controller.state()` surfaces shared WebUI SDR state
        ctl = Controller(cfg, emit=lambda _: None, unit=unit)
        self.addCleanup(ctl.close)
        ctl.attach()
        cstate = ctl.state()
        self.assertEqual(cstate['sdr']['owner'], 'webui')
        self.assertEqual(cstate['sdr']['tier'], 'soapyremote')
        self.assertEqual(cstate['sdr']['ddc']['center_hz'], 5_247_000_000)

        # Host `Controller.load()` refuses to stomp on active WebUI 'streaming' SDR unless force=True
        with self.assertRaisesRegex(Refused, 'webui'):
            ctl.load(1)
        ctl.load(1, force=True)
        self.assertTrue(ctl.state()['radio']['loaded'])
        # Host `Controller.start()` publishes canonical sdr_state.h schema readable by C sdrctl
        ctl.start()
        pub_raw = unit.files.get('/run/w1700k/sdr-state.json')
        self.assertIsNotNone(pub_raw, 'host Controller.start() must publish /run/w1700k/sdr-state.json')
        pub = json.loads(pub_raw.decode('utf-8'))
        self.assertTrue(pub.get('active'), pub)
        self.assertEqual(pub.get('state'), 'streaming', pub)
        self.assertEqual(pub.get('owner'), 'host', pub)
        self.assertIn('endpoint', pub)
        self.assertIn('updated_at_ms', pub)
        self.assertIn('engaged', pub.get('ddc', {}))
        ctl.stop()
        pub_idle = json.loads(unit.files['/run/w1700k/sdr-state.json'].decode('utf-8'))
        self.assertFalse(pub_idle.get('active'), pub_idle)
        self.assertEqual(pub_idle.get('state'), 'idle', pub_idle)

        # Host `w1700k sdr status --json` delegates cleanly to on-unit w1700k-sdrctl over SSH
        recorded: list[str] = []

        class StubUnit:
            def run(self, cmd, timeout=60):
                recorded.append(cmd)
                # Execute against our real sandboxed w1700k-sdrctl
                real_cmd = cmd.replace('/usr/sbin/w1700k-sdrctl', f'sh {SDRCTL_SCRIPT}', 1)
                p = subprocess.run(
                    real_cmd, shell=True, capture_output=True, timeout=timeout, env=self.sb_env,
                )
                return p

            def close(self):
                pass

        su = StubUnit()
        su.sb_env = self.sb.env()
        out = io.StringIO()
        err = io.StringIO()
        args = host_cli.build_parser().parse_args(['sdr', 'status', '--json'])
        with redirect_stdout(out), redirect_stderr(err):
            rc = host_cli.sdr_command(cfg, args, unit=su)
        self.assertEqual(rc, 0, err.getvalue())
        host_st = json.loads(out.getvalue())
        self.assertEqual(host_st['owner'], 'webui')
        self.assertEqual(host_st['tier'], 'soapyremote')
        self.assertTrue(recorded[0].startswith('/usr/sbin/w1700k-sdrctl status'))

    def test_conflict_protection_and_takeover_both_directions(self):
        # 1. Start via WebUI
        code, resp = self.sb.http('POST', '/api/sdr/start', {'tier': 'libiio', 'rate_hz': 5_000_000})
        self.assertEqual(code, 200, resp)
        self.sb.log.write_text('', encoding='utf-8')

        # SSH start, tune, stop MUST fail with rc=3 without --force and NOT run any scripts
        for argv in (
            ('start', 'soapyremote', '--rate', '10M', '--json'),
            ('tune', '--ddc', '1M', '--json'),
            ('stop', '--json'),
        ):
            r = self.sb.sdrctl(*argv)
            self.assertEqual(r.returncode, 3, f'{argv}: rc={r.returncode} out={r.stdout} err={r.stderr}')
            self.assertIn('webui', (r.stderr + r.stdout).lower())
            jerr = json.loads(r.stdout)
            self.assertFalse(jerr['ok'], argv)
            self.assertTrue(jerr['conflict'], argv)
            self.assertEqual(jerr['owner'], 'webui', argv)
        self.assertEqual(self.sb.log.read_text(encoding='utf-8'), '', 'refused SSH commands must not run tier scripts')

        # Noisy stop script (>2 KB output) must NOT get killed by SIGPIPE when out_buf==NULL
        noisy_log = self.sb.tmp / 'noisy-stop-done'
        self.sb.scripts['ddc'].write_text(
            '#!/bin/sh\n'
            f'echo "ddc:$*" >> "{self.sb.log}"\n'
            'if [ "$1" = "stop" ]; then\n'
            '  i=0; while [ "$i" -lt 80 ]; do echo "stopping w1700k-ddcd line $i padding padding padding"; i=$((i+1)); done\n'
            f'  : > "{noisy_log}"\n'
            'fi\n'
            'exit 0\n',
            encoding='utf-8',
        )
        self.sb.scripts['ddc'].chmod(0o755)

        # SSH start WITH --force succeeds and takes ownership (and runs noisy ddc stop cleanly without SIGPIPE)
        r_force = self.sb.sdrctl('start', 'soapyremote', '--rate', '10M', '--force', '--json')
        self.assertEqual(r_force.returncode, 0, r_force.stderr)
        self.assertTrue(noisy_log.is_file(), 'noisy stop script was terminated early (SIGPIPE?)')
        st = json.loads(r_force.stdout)
        self.assertEqual(st['owner'], 'ssh')
        self.assertEqual(st['tier'], 'soapyremote')

        # 2. Now SSH owns radio: WebUI start/tune/stop AND legacy /api/action MUST return 409 Conflict
        self.sb.log.write_text('', encoding='utf-8')
        for path, payload in (
            ('/api/sdr/start', {'tier': 'libiio', 'rate_hz': 5_000_000}),
            ('/api/sdr/tune', {'offset_hz': 1_000_000}),
            ('/api/sdr/stop', {}),
            ('/api/action', {'service': 'sdr', 'action': 'start'}),
            ('/api/action', {'service': 'ddc', 'action': 'start'}),
        ):
            code, cbody = self.sb.http('POST', path, payload)
            self.assertEqual(code, 409, f'{path} {payload}: got {code} {cbody}')
            self.assertFalse(cbody['ok'])
            self.assertTrue(cbody.get('conflict'), cbody)
            self.assertEqual(cbody.get('owner'), 'ssh', cbody)
        self.assertEqual(self.sb.log.read_text(encoding='utf-8'), '', 'refused WebUI requests must not run scripts')

        # WebUI takeover=true succeeds and transfers ownership to webui
        code, tbody = self.sb.http('POST', '/api/sdr/start', {
            'tier': 'wideband', 'band': 1, 'rate_hz': 160_000_000, 'takeover': True,
        })
        self.assertEqual(code, 200, tbody)
        self.assertTrue(tbody['ok'])
        code, st_after = self.sb.http('GET', '/api/sdr/status')
        self.assertEqual(code, 200)
        self.assertEqual(st_after['owner'], 'webui')
        self.assertEqual(st_after['tier'], 'wideband')
        self.assertTrue(st_after['ddc']['bypassed'])

        # SSH force stop cleans up
        r_stop = self.sb.sdrctl('stop', '--force', '--json')
        self.assertEqual(r_stop.returncode, 0, r_stop.stderr)
        self.assertEqual(json.loads(r_stop.stdout)['state'], 'idle')

    def test_stale_dead_pid_boot_id_recovery_and_non_sdr_conflict(self):
        # 1. Stale dead-PID lease in sdr-state.json auto-recovers cleanly to idle
        self.sb.sdr_state.parent.mkdir(parents=True, exist_ok=True)
        boot_id = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='utf-8').strip()
        stale_dead = {
            'schema': 1,
            'boot_id': boot_id,
            'state': 'streaming',
            'active': True,
            'tier': 'libiio',
            'daemon': 'w1700k-ddcd',
            'owner': 'ssh',
            'owner_detail': 'ssh',
            'owner_pid': 999998,
            'daemon_pid': 999999,
            'band': 0,
            'rf_lo_hz': 2_442_000_000,
            'rf_rate_hz': 80_000_000,
            'started_at_ms': int(time.time() * 1000) - 60_000,
            'updated_at_ms': int(time.time() * 1000) - 60_000,
        }
        self.sb.sdr_state.write_text(json.dumps(stale_dead), encoding='utf-8')

        code, st = self.sb.http('GET', '/api/sdr/status')
        self.assertEqual(code, 200)
        self.assertFalse(st['active'], f'dead daemon_pid must auto-recover to idle: {st}')
        self.assertEqual(st['state'], 'idle')
        self.assertEqual(st['owner'], 'none')

        r_cli = self.sb.sdrctl('status', '--json')
        self.assertEqual(r_cli.returncode, 1)  # idle -> exit 1
        self.assertEqual(json.loads(r_cli.stdout)['state'], 'idle')

        # WebUI can immediately start WITHOUT force after dead-PID recovery
        code, start_ok = self.sb.http('POST', '/api/sdr/start', {'tier': 'libiio', 'rate_hz': 5_000_000})
        self.assertEqual(code, 200, start_ok)
        self.sb.http('POST', '/api/sdr/stop', {})

        # 2. Stale boot_id mismatch also auto-recovers cleanly (even with a live PID like our own)
        stale_boot = dict(stale_dead, boot_id='00000000-0000-0000-0000-000000000000', daemon_pid=os.getpid())
        self.sb.sdr_state.write_text(json.dumps(stale_boot), encoding='utf-8')
        code, st_boot = self.sb.http('GET', '/api/sdr/status')
        self.assertEqual(code, 200)
        self.assertFalse(st_boot['active'])
        self.assertEqual(st_boot['state'], 'idle')

        # 3. Non-SDR radio service conflict (e.g. active sniffer session) detected cleanly
        self.sb.radio_state.write_text(
            json.dumps({'session': 'sniffer', 'pid': os.getpid(), 'busy': 'sniffer'}),
            encoding='utf-8',
        )
        code, st_busy = self.sb.http('GET', '/api/sdr/status')
        self.assertEqual(code, 200)
        self.assertEqual(st_busy['state'], 'busy_other')
        self.assertEqual(st_busy['non_sdr_service'], 'sniffer')

        # Both SSH and WebUI refuse to start without force
        r_ssh = self.sb.sdrctl('start', 'libiio', '--rate', '5M')
        self.assertEqual(r_ssh.returncode, 3, r_ssh.stderr)
        self.assertIn('sniffer', r_ssh.stderr)

        code, c_web = self.sb.http('POST', '/api/sdr/start', {'tier': 'libiio', 'rate_hz': 5_000_000})
        self.assertEqual(code, 409, c_web)
        self.assertTrue(c_web['conflict'])
        self.assertEqual(c_web['non_sdr_service'], 'sniffer')

        # Force takeover succeeds cleanly
        code, ok_web = self.sb.http('POST', '/api/sdr/start', {
            'tier': 'libiio', 'rate_hz': 5_000_000, 'takeover': True,
        })
        self.assertEqual(code, 200, ok_web)

    def test_host_cli_sdr_unpin_flag_roundtrip(self):
        """Regression guard: host `w1700k sdr tune --unpin-rf-lo` must emit a flag accepted by w1700k-sdrctl."""
        tmp_host = host_fake.temp_dir()
        self.addCleanup(tmp_host.cleanup)
        cfg = host_fake.make_config(tmp_host.name)

        # Start wideband or libiio via SSH first so status is active; here test CLI arg parsing directly
        class RecordingUnit:
            def __init__(self, env):
                self.env = env
                self.cmds: list[str] = []

            def run(self, cmd, timeout=60):
                self.cmds.append(cmd)
                real_cmd = cmd.replace('/usr/sbin/w1700k-sdrctl', f'sh {SDRCTL_SCRIPT}', 1)
                return subprocess.run(real_cmd, shell=True, capture_output=True, timeout=timeout, env=self.env)

            def close(self):
                pass

        # Start via SSH
        self.assertEqual(self.sb.sdrctl('start', 'libiio', '--rate', '5M', '--rf-lo-pin').returncode, 0)
        ru = RecordingUnit(self.sb.env())
        args = host_cli.build_parser().parse_args(['sdr', 'tune', '--unpin-rf-lo', '--ddc', '2M'])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = host_cli.sdr_command(cfg, args, unit=ru)
        # Note: tune fails to connect to fake ddcd HTTP port (rc=1), NEVER rc=2 (unknown CLI option)!
        self.assertNotEqual(
            rc, 2,
            f'w1700k-sdrctl rejected flag generated by host/w1700k/cli.py: cmd={ru.cmds} stderr={err.getvalue()}',
        )


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SdrUnifiedThreeTiersAndLegacyGatingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_host_binaries()

    def test_three_tier_switching_and_wideband_ddc_bypass(self):
        sb = UnifiedSandbox()
        sb.start_hub()
        self.addCleanup(sb.close)

        # Tier 1: libiio (:30431)
        r1 = sb.sdrctl('start', 'libiio', '--band', '0', '--rf-lo', '2442M', '--ddc', '2M', '--rate', '5M', '--json')
        self.assertEqual(r1.returncode, 0, r1.stderr)
        st1 = json.loads(r1.stdout)
        self.assertEqual((st1['tier'], st1['endpoint']['protocol'], st1['endpoint']['port']), ('libiio', 'iiod', 30431))
        self.assertTrue(st1['ddc']['engaged'])
        self.assertFalse(st1['ddc']['bypassed'])
        ov_ddc = (sb.run_dirs['ddc'] / 'override.conf').read_text(encoding='utf-8')
        self.assertIn('DDC_LEGACY_ENDPOINTS=0', ov_ddc)

        # Tier 2: soapyremote (:55132) stops ddc cleanly
        sb.log.write_text('', encoding='utf-8')
        r2 = sb.sdrctl('start', 'soapyremote', '--band', '1', '--rf-lo', '5250M', '--rate', '10M', '--json')
        self.assertEqual(r2.returncode, 0, r2.stderr)
        st2 = json.loads(r2.stdout)
        self.assertEqual((st2['tier'], st2['endpoint']['protocol'], st2['endpoint']['port']),
                         ('soapyremote', 'soapyremote', 55132))
        self.assertTrue(st2['ddc']['engaged'])
        self.assertFalse(st2['ddc']['bypassed'])
        log_lines = sb.log.read_text(encoding='utf-8').splitlines()
        self.assertIn('ddc:stop', log_lines)
        self.assertIn('soapyremote:start', log_lines)

        # Tier 3: wideband (:7700) stops soapyremote cleanly and bypasses DDC
        sb.log.write_text('', encoding='utf-8')
        r3 = sb.sdrctl(
            'start', 'wideband', '--band', '2', '--rf-lo', '6105M', '--rate', '160',
            '--packing', 'auto', '--dst-ip', '10.77.0.20', '--json',
        )
        self.assertEqual(r3.returncode, 0, r3.stderr)
        st3 = json.loads(r3.stdout)
        self.assertEqual((st3['tier'], st3['endpoint']['protocol'], st3['endpoint']['port']),
                         ('wideband', 'wideband-udp', 7700))
        self.assertTrue(st3['ddc']['bypassed'])
        self.assertFalse(st3['ddc']['engaged'])
        self.assertEqual(st3['ddc']['decim'], 1)
        log_lines3 = sb.log.read_text(encoding='utf-8').splitlines()
        self.assertIn('soapyremote:stop', log_lines3)
        self.assertIn('sdr:start', log_lines3)

        # Wideband tune preserves existing dst_ip / packing / iface / link_mbps
        r3_tune = sb.sdrctl('tune', '--rf-lo', '6185M', '--json')
        self.assertEqual(r3_tune.returncode, 0, r3_tune.stderr)
        ov_wb = (sb.run_dirs['sdr'] / 'override.conf').read_text(encoding='utf-8')
        self.assertIn('SDR_DST_IP=10.77.0.20', ov_wb)
        self.assertIn('SDR_LO=6185000000', ov_wb)

        # w1700k-sdrd --dry-run publishes wideband state with ddc.bypassed=true
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sdrd-wb-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        nd = tmp / 'net' / 'eth1'
        nd.mkdir(parents=True)
        for k, v in (('speed', '10000'), ('mtu', '9216'), ('operstate', 'up'), ('carrier', '1')):
            (nd / k).write_text(f'{v}\n', encoding='utf-8')
        wb_state = tmp / 'sdr-state.json'
        wb_lock = tmp / 'sdr.lock'
        wb_status = tmp / 'status.json'
        rd = subprocess.run(
            [str(SDRD_BIN), '--net-dir', str(tmp / 'net'), '--iface', 'eth1',
             '--band', '1', '--rate', '160', '--status', str(wb_status),
             '--sdr-state', str(wb_state), '--sdr-lock', str(wb_lock), '--dry-run'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(rd.returncode, 0, rd.stderr)
        self.assertTrue(json.loads(wb_status.read_text(encoding='utf-8'))['ddc_bypassed'])
        wb_u = json.loads(wb_state.read_text(encoding='utf-8'))
        self.assertEqual(wb_u['tier'], 'wideband')
        self.assertTrue(wb_u['ddc']['bypassed'])
        self.assertFalse(wb_u['ddc']['engaged'])

    def test_legacy_endpoints_disabled_by_default_and_opt_in_only(self):
        # 1. Config & overlay script defaults
        conf_txt = DDC_CONF.read_text(encoding='utf-8')
        self.assertIn('DDC_LEGACY_ENDPOINTS=0', conf_txt)

        r_def = subprocess.run(
            ['sh', str(DDC_SCRIPT), 'args'], capture_output=True, text=True,
            env=dict(os.environ, W1700K_DDC_CONF=str(DDC_CONF)),
        )
        self.assertEqual(r_def.returncode, 0, r_def.stderr)
        def_args = r_def.stdout.splitlines()
        self.assertIn('--no-legacy', def_args)
        self.assertNotIn('--legacy', def_args)

        tmp = Path(tempfile.mkdtemp(prefix='w1700k-legacy-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        leg_conf = tmp / 'ddc-legacy.conf'
        leg_conf.write_text(conf_txt.replace('DDC_LEGACY_ENDPOINTS=0', 'DDC_LEGACY_ENDPOINTS=1'), encoding='utf-8')
        r_leg = subprocess.run(
            ['sh', str(DDC_SCRIPT), 'args'], capture_output=True, text=True,
            env=dict(os.environ, W1700K_DDC_CONF=str(leg_conf)),
        )
        self.assertEqual(r_leg.returncode, 0, r_leg.stderr)
        self.assertIn('--legacy', r_leg.stdout.splitlines())

        # 2. Live w1700k-ddcd with --no-legacy disables rtl_tcp, raw VFO TCP ports, and POST /api/vfo
        pf = tmp / 'http1.port'
        sf = tmp / 'status1.json'
        sdr_st = tmp / 'sdr-state1.json'
        sdr_lk = tmp / 'sdr1.lock'
        p1 = subprocess.Popen(
            [str(DDC_BIN), '--listen', '127.0.0.1', '--http-port', '0', '--iiod-port', '0',
             '--no-legacy', '--rate', '80', '--lo', '2442e6', '--out-rate', '5000000',
             '--synth-tone-hz', '5000000',
             '--port-file', str(pf), '--status', str(sf),
             '--sdr-state', str(sdr_st), '--sdr-lock', str(sdr_lk)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(_stop_proc, p1)
        hp1 = _wait_port_file(pf, p1)
        code, raw = test_ddc_iiod.http_req(hp1, 'GET', '/api/status')
        self.assertEqual(code, 200)
        st1 = json.loads(raw)
        self.assertFalse(st1['legacy_endpoints'])
        self.assertGreater(st1['iiod']['port'], 0)
        self.assertEqual(st1['rtltcp']['port'], 0)
        self.assertTrue(all(v['tcp_port'] == 0 for v in st1['vfos']))

        # POST /api/vfo rejected with 403 when legacy endpoints are disabled
        code_vfo, raw_vfo = test_ddc_iiod.http_req(
            hp1, 'POST', '/api/vfo',
            json.dumps({'vfo': 0, 'enabled': True, 'offset_hz': 0, 'decim': 16}).encode(),
        )
        self.assertEqual(code_vfo, 403, raw_vfo)
        _stop_proc(p1)

        # 3. Live w1700k-ddcd with --legacy enables rtl_tcp + raw VFO TCP + POST /api/vfo
        pf2 = tmp / 'http2.port'
        sf2 = tmp / 'status2.json'
        p2 = subprocess.Popen(
            [str(DDC_BIN), '--listen', '127.0.0.1', '--http-port', '0', '--iiod-port', '0',
             '--vfo-base-port', '0', '--rtltcp-port', '0', '--legacy',
             '--rate', '80', '--lo', '2442e6', '--synth-tone-hz', '5000000',
             '--port-file', str(pf2), '--status', str(sf2),
             '--sdr-state', str(tmp / 'sdr-state2.json'), '--sdr-lock', str(tmp / 'sdr2.lock')],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(_stop_proc, p2)
        hp2 = _wait_port_file(pf2, p2)
        code2, raw2 = test_ddc_iiod.http_req(hp2, 'GET', '/api/status')
        self.assertEqual(code2, 200)
        st2 = json.loads(raw2)
        self.assertTrue(st2['legacy_endpoints'])
        self.assertGreater(st2['rtltcp']['port'], 0)
        self.assertGreater(st2['vfos'][0]['tcp_port'], 0)
        code_vfo2, _ = test_ddc_iiod.http_req(
            hp2, 'POST', '/api/vfo',
            json.dumps({'vfo': 0, 'enabled': True, 'offset_hz': 5_000_000, 'decim': 16, 'format': 'cs16'}).encode(),
        )
        self.assertEqual(code_vfo2, 200)

    def test_webui_spa_and_docs_hygiene(self):
        html = HUB_HTML.read_text(encoding='utf-8')
        for token in ('/api/sdr/start', '/api/sdr/tune', '/api/sdr/stop',
                      'libiio', 'soapyremote', 'wideband', 'Take Over', 'In use by'):
            self.assertIn(token, html, f'Hub SPA missing unified SDR UI token: {token}')
        self.assertNotRegex(html, r'https?://[^"\'\s]*(cdn|unpkg|jsdelivr|googleapis|cloudflare)')

        if shutil.which('node'):
            scripts = re.findall(r'<script>([\s\S]*?)</script>', html)
            self.assertGreaterEqual(len(scripts), 1)
            tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-js-'))
            self.addCleanup(shutil.rmtree, tmp, True)
            for idx, body in enumerate(scripts):
                js = tmp / f'hub_{idx}.js'
                js.write_text(body, encoding='utf-8')
                rn = subprocess.run(['node', '--check', str(js)], capture_output=True, text=True)
                self.assertEqual(rn.returncode, 0, rn.stderr)

        guide = ROOT / 'docs/sdr-streaming.md'
        self.assertTrue(guide.is_file(), 'missing docs/sdr-streaming.md')
        gtxt = guide.read_text(encoding='utf-8')
        for kw in ('libiio', 'soapyremote', 'wideband', 'w1700k-sdrctl', 'DDC',
                   'updated_at_ms', 'daemon_pid', 'throughput_bps'):
            self.assertIn(kw, gtxt, kw)
        for doc in ('README.md', 'docs/soapyremote.md', 'docs/services.md', 'docs/host-tools.md'):
            self.assertIn('sdr-streaming.md', (ROOT / doc).read_text(encoding='utf-8'), doc)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SdrUnifiedInterleavedDdcLiveMockTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_host_binaries()

    def test_tier1_libiio_interleaved_ddc_fft_and_live_retune(self):
        sb = UnifiedSandbox()
        sb.start_hub()
        self.addCleanup(sb.close)

        # Pre-commit SSH libiio lease so ddcd preserves owner='ssh'
        r_start = sb.sdrctl('start', 'libiio', '--band', '0', '--rf-lo', '2442M', '--rate', '5M', '--json')
        self.assertEqual(r_start.returncode, 0, r_start.stderr)

        # Launch REAL w1700k-ddcd in synth mode (+5.0 MHz tone at 80 Msps RF rate, 5 Msps out -> decim 16)
        pf = sb.run_dirs['ddc'] / 'http.port'
        sf = sb.run_dirs['ddc'] / 'status.json'
        proc = subprocess.Popen(
            [str(DDC_BIN), '--listen', '127.0.0.1', '--http-port', '0', '--iiod-port', '0',
             '--no-legacy', '--band', '0', '--lo', '2442000000', '--rate', '80',
             '--out-rate', '5000000', '--offset-hz', '4000000', '--rf-lo-pinned',
             '--synth-tone-hz', '5000000',
             '--port-file', str(pf), '--status', str(sf),
             '--sdr-state', str(sb.sdr_state), '--sdr-lock', str(sb.sdr_lock)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(_stop_proc, proc)
        http_port = _wait_port_file(pf, proc)

        # Wait for unified state to publish daemon_pid
        deadline = time.monotonic() + 5.0
        st = {}
        while time.monotonic() < deadline:
            code, st = sb.http('GET', '/api/sdr/status')
            if code == 200 and st.get('daemon_pid') == proc.pid:
                break
            time.sleep(0.05)
        self.assertEqual(st.get('daemon_pid'), proc.pid, st)
        self.assertEqual(st['owner'], 'ssh', 'ddcd must preserve existing starting lease owner')
        self.assertEqual(st['tier'], 'libiio')
        self.assertTrue(st['ddc']['engaged'])
        self.assertEqual(st['ddc']['decim'], 16)
        self.assertEqual(st['ddc']['out_rate_hz'], 5_000_000)
        self.assertEqual(st['ddc']['offset_hz'], 4_000_000)
        self.assertEqual(st['ddc']['center_hz'], 2_446_000_000)

        _, raw_http = test_ddc_iiod.http_req(http_port, 'GET', '/api/status')
        iiod_port = json.loads(raw_http)['iiod']['port']
        self.assertGreater(iiod_port, 0)

        # Stream over real IIOD client and verify FFT peak: +5 MHz tone - +4 MHz DDC offset = +1.0 MHz
        with test_ddc_iiod.StrictIiodClient('127.0.0.1', iiod_port) as buf:
            self.assertEqual(buf.open_buf('iio:device1', 4096, 0x3), 0)
            rc1, _, raw_iq, _ = buf.readbuf('iio:device1', 4096 * 4)
            self.assertEqual(rc1, 4096 * 4)
            peak1, snr1 = test_ddc_iiod.estimate_complex_tone_hz(raw_iq, 5_000_000.0)
            self.assertAlmostEqual(peak1, 1_000_000.0, delta=60_000.0, msg=f'peak1={peak1} snr={snr1}')
            self.assertGreater(snr1, 25.0)

            # Live glitch-free retune via SSH w1700k-sdrctl tune (rf_lo pinned, offset -> +5.5 MHz -> peak = -0.5 MHz)
            rt = sb.sdrctl(
                'tune', '--rf-lo', '2442M', '--ddc', '5.5M', '--rate', '5M', '--json',
                env_overrides={'W1700K_DDC_HTTP_PORT': str(http_port)},
            )
            self.assertEqual(rt.returncode, 0, rt.stderr)
            self.assertEqual(proc.poll(), None, 'live retune must not restart daemon')

            # Drain 1 buffer for filter settling, then verify shifted tone at -0.5 MHz
            _ = buf.readbuf('iio:device1', 4096 * 4)
            rc2, _, raw_iq2, _ = buf.readbuf('iio:device1', 4096 * 4)
            self.assertEqual(rc2, 4096 * 4)
            peak2, snr2 = test_ddc_iiod.estimate_complex_tone_hz(raw_iq2, 5_000_000.0)
            self.assertAlmostEqual(peak2, -500_000.0, delta=60_000.0, msg=f'peak2={peak2} snr={snr2}')
            self.assertGreater(snr2, 25.0)

            # Live glitch-free retune via Hub WebUI API (with takeover=true since SSH owns it) to offset +4.5 MHz -> +0.5 MHz
            code_t, resp_t = sb.http('POST', '/api/sdr/tune', {
                'rf_lo_hz': 2_442_000_000, 'offset_hz': 4_500_000, 'rate_hz': 5_000_000, 'takeover': True,
            })
            self.assertEqual(code_t, 200, resp_t)
            self.assertEqual(resp_t['sdr']['owner'], 'webui')
            self.assertEqual(resp_t['sdr']['daemon_pid'], proc.pid)
            # ddcd flushes state_dirty on its main-loop tick (~50 ms); verify sdr-state reflects 4.5 MHz promptly
            t_dl = time.monotonic() + 2.0
            st_tuned = resp_t['sdr']
            while time.monotonic() < t_dl and st_tuned['ddc']['offset_hz'] != 4_500_000:
                time.sleep(0.05)
                _, st_tuned = sb.http('GET', '/api/sdr/status')
            self.assertEqual(st_tuned['ddc']['offset_hz'], 4_500_000, st_tuned)
            self.assertEqual(st_tuned['ddc']['center_hz'], 2_446_500_000, st_tuned)

            _ = buf.readbuf('iio:device1', 4096 * 4)
            rc3, _, raw_iq3, _ = buf.readbuf('iio:device1', 4096 * 4)
            self.assertEqual(rc3, 4096 * 4)
            peak3, snr3 = test_ddc_iiod.estimate_complex_tone_hz(raw_iq3, 5_000_000.0)
            self.assertAlmostEqual(peak3, 500_000.0, delta=60_000.0, msg=f'peak3={peak3} snr={snr3}')
            self.assertGreater(snr3, 25.0)
            buf.close_buf('iio:device1')

        # Out-of-Nyquist-margin offset rejected cleanly
        code_bad, _ = sb.http('POST', '/api/sdr/tune', {'offset_hz': 90_000_000})
        self.assertEqual(code_bad, 400)

        # Clean SIGTERM transitions shared state to idle
        rc = _stop_proc(proc)
        self.assertEqual(rc, 0)
        code, st_end = sb.http('GET', '/api/sdr/status')
        self.assertEqual(code, 200)
        self.assertFalse(st_end['active'])
        self.assertEqual(st_end['state'], 'idle')

    def test_tier2_soapyremote_interleaved_ddc_fft_ctl_sock_and_takeover_release(self):
        sb = UnifiedSandbox()
        sb.start_hub()
        self.addCleanup(sb.close)

        ctl_sock = sb.run_dirs['soapyremote'] / 'ctl.sock'
        sf = sb.run_dirs['soapyremote'] / 'status.json'
        pf = sb.run_dirs['soapyremote'] / 'rpc.port'

        # Pre-commit WebUI soapyremote lease
        code, r0 = sb.http('POST', '/api/sdr/start', {
            'tier': 'soapyremote', 'band': 0, 'rf_lo_hz': 2_442_000_000,
            'offset_hz': 4_000_000, 'rate_hz': 5_000_000, 'rf_lo_pinned': True,
        })
        self.assertEqual(code, 200, r0)

        # Launch REAL w1700k-soapyremoted in mock mode (+5.0 MHz pre-DDC wideband tone)
        proc = subprocess.Popen(
            [str(SOAPY_BIN), '--bind', '127.0.0.1', '--port', '0',
             '--port-file', str(pf), '--status', str(sf),
             '--ctl-sock', str(ctl_sock),
             '--sdr-state', str(sb.sdr_state), '--sdr-lock', str(sb.sdr_lock),
             '--band', '0', '--rf-lo', '2442000000', '--ddc-offset', '4000000',
             '--rate', '5000000', '--rf-lo-pinned',
             '--mock', '--mock-tone-hz', '5000000'],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(_stop_proc, proc)
        rpc_port = _wait_port_file(pf, proc)

        # Verify ctl.sock exists with strict 0600 permissions
        self.assertTrue(ctl_sock.exists(), 'ctl.sock must be created')
        self.assertEqual(stat.S_IMODE(ctl_sock.stat().st_mode), 0o600)

        # Wait for unified state to publish daemon_pid and preserve owner='webui'
        deadline = time.monotonic() + 5.0
        st = {}
        while time.monotonic() < deadline:
            code, st = sb.http('GET', '/api/sdr/status')
            if code == 200 and st.get('daemon_pid') == proc.pid:
                break
            time.sleep(0.05)
        self.assertEqual(st.get('daemon_pid'), proc.pid, st)
        self.assertEqual(st['owner'], 'webui')
        self.assertEqual(st['tier'], 'soapyremote')
        self.assertTrue(st['ddc']['engaged'])
        self.assertTrue(st['ddc']['auto'])
        self.assertEqual(st['ddc']['out_rate_hz'], 5_000_000)
        self.assertEqual(st['ddc']['offset_hz'], 4_000_000)
        self.assertEqual(st['ddc']['center_hz'], 2_446_000_000)
        self.assertGreaterEqual(st['ddc']['decim'], 8)

        with test_soapyremote.SoapyRemoteClient('127.0.0.1', rpc_port) as cli:
            cli.make({})
            # LIST_FREQUENCIES must expose ["RF", "BB"] with "RF" at index 0
            fnames = cli.list_frequencies(test_soapyremote.SOAPY_SDR_RX, 0)
            self.assertEqual(fnames[0], 'RF')
            self.assertIn('BB', fnames)
            self.assertAlmostEqual(cli.get_sample_rate(test_soapyremote.SOAPY_SDR_RX, 0), 5e6, delta=1.0)
            self.assertAlmostEqual(
                cli.get_frequency_component(test_soapyremote.SOAPY_SDR_RX, 0, 'BB'), 4e6, delta=100.0,
            )

            # 1. Stream decimated CS16 over UDP: verify full-chunk accumulation & +1.0 MHz tone peak
            sid, dsock, ssock, _ = cli.setup_udp_stream(test_soapyremote.SOAPY_SDR_RX, 'CS16', [0], mtu=1500)
            try:
                self.assertEqual(cli.activate_stream(sid), 0)
                dsock.settimeout(3.0)
                expected_elems = test_soapyremote.expected_stream_mtu_elems(1500, 'CS16')
                seq_state = [0]

                def grab_cs16(num_pkts: int = 24) -> tuple[bytes, list[int]]:
                    raw = bytearray()
                    sizes = []
                    for _ in range(num_pkts):
                        # Small in-flight window keeps UDP recv backlog tiny for prompt retune visibility
                        dsock.send(test_soapyremote.pack_flow_ack(seq_state[0], 4))
                        pkt = dsock.recv(4096)
                        nbytes, seq, _, _, _ = test_soapyremote.parse_stream_header(pkt)
                        seq_state[0] = seq
                        payload = pkt[test_soapyremote.STREAM_HEADER_SIZE:nbytes]
                        sizes.append(len(payload) // 4)
                        raw.extend(payload)
                    return bytes(raw), sizes

                raw1, sizes1 = grab_cs16(24)
                # Full-chunk MTU accumulation (not tiny 64-sample slices)
                self.assertGreaterEqual(max(sizes1), expected_elems // 2, sizes1)
                peak1, snr1 = test_ddc_iiod.estimate_complex_tone_hz(raw1, 5_000_000.0)
                self.assertAlmostEqual(peak1, 1_000_000.0, delta=60_000.0, msg=f'peak1={peak1} snr={snr1}')
                self.assertGreater(snr1, 25.0)

                # 2. Glitch-free live retune via Hub POST /api/sdr/tune (uses ctl.sock!) -> offset +5.5 MHz -> -0.5 MHz
                # Also send stale center_hz alongside offset_hz to verify offset_hz is NOT clobbered (blocker #5)
                code_t, resp_t = sb.http('POST', '/api/sdr/tune', {
                    'offset_hz': 5_500_000, 'center_hz': 2_446_000_000,
                })
                self.assertEqual(code_t, 200, resp_t)
                self.assertEqual(proc.poll(), None)
                self.assertEqual(resp_t['sdr']['ddc']['offset_hz'], 5_500_000)
                self.assertEqual(resp_t['sdr']['ddc']['center_hz'], 2_447_500_000)

                # Drain in-flight + filter settling packets then FFT-verify shifted tone at -0.5 MHz
                _, _ = grab_cs16(20)
                raw2, _ = grab_cs16(24)
                peak2, snr2 = test_ddc_iiod.estimate_complex_tone_hz(raw2, 5_000_000.0)
                self.assertAlmostEqual(peak2, -500_000.0, delta=60_000.0, msg=f'peak2={peak2} snr={snr2}')
                self.assertGreater(snr2, 25.0)

                # 3. Live retune via SSH w1700k-sdrctl tune --force (uses ctl.sock!) -> offset +4.25 MHz -> +0.75 MHz
                r_cli_t = sb.sdrctl(
                    'tune', '--ddc', '4.25M', '--force', '--json',
                    env_overrides={'W1700K_SOAPYREMOTE_CTL_SOCK': str(ctl_sock)},
                )
                self.assertEqual(r_cli_t.returncode, 0, r_cli_t.stderr)
                _, _ = grab_cs16(20)
                raw3, _ = grab_cs16(24)
                peak3, snr3 = test_ddc_iiod.estimate_complex_tone_hz(raw3, 5_000_000.0)
                self.assertAlmostEqual(peak3, 750_000.0, delta=60_000.0, msg=f'peak3={peak3} snr={snr3}')
                self.assertGreater(snr3, 25.0)

                self.assertEqual(cli.deactivate_stream(sid), 0)
                cli.close_stream(sid)
            finally:
                dsock.close()
                ssock.close()

            # 4. Also verify CS12 decimated stream works cleanly
            sid12, ds12, ss12, _ = cli.setup_udp_stream(test_soapyremote.SOAPY_SDR_RX, 'CS12', [0], mtu=1500)
            try:
                self.assertEqual(cli.activate_stream(sid12), 0)
                ds12.settimeout(3.0)
                iq12 = bytearray()
                seq_ack = 0
                for _ in range(20):
                    ds12.send(test_soapyremote.pack_flow_ack(seq_ack, 64))
                    pkt = ds12.recv(4096)
                    nbytes, seq, _, _, _ = test_soapyremote.parse_stream_header(pkt)
                    seq_ack = seq
                    pairs = test_soapyremote.unpack_cs12_to_cs16(pkt[test_soapyremote.STREAM_HEADER_SIZE:nbytes])
                    for si, sq in pairs:
                        iq12.extend(struct.pack('<2h', si, sq))
                peak12, snr12 = test_ddc_iiod.estimate_complex_tone_hz(bytes(iq12), 5_000_000.0)
                self.assertAlmostEqual(peak12, 750_000.0, delta=60_000.0, msg=f'CS12 peak={peak12} snr={snr12}')
                self.assertGreater(snr12, 20.0)
                self.assertEqual(cli.deactivate_stream(sid12), 0)
                cli.close_stream(sid12)
            finally:
                ds12.close()
                ss12.close()

            # 5. High-rate (>= 40 Msps) with BB=0 disengages DDC cleanly
            cli.set_frequency_component(test_soapyremote.SOAPY_SDR_RX, 0, 'BB', 0.0)
            cli.set_sample_rate(test_soapyremote.SOAPY_SDR_RX, 0, 40e6)
            self.assertAlmostEqual(cli.get_sample_rate(test_soapyremote.SOAPY_SDR_RX, 0), 40e6, delta=1.0)
            code, st_hi = sb.http('GET', '/api/sdr/status')
            self.assertEqual(code, 200)
            self.assertFalse(st_hi['ddc']['engaged'])
            self.assertEqual(st_hi['ddc']['decim'], 1)
            self.assertEqual(st_hi['rf_rate_hz'], 40_000_000)

            cli.unmake()
            cli.hangup()

        # 6. Takeover-safe exit: if a new tier committed a 'starting' lease (daemon_pid=0) before SIGTERM,
        # exiting old-tier daemon MUST NOT clobber it during its publish or release (blocker #4)
        takeover_state = json.loads(sb.sdr_state.read_text(encoding='utf-8'))
        takeover_state['tier'] = 'wideband'
        takeover_state['daemon'] = 'w1700k-sdrd'
        takeover_state['owner'] = 'ssh'
        takeover_state['daemon_pid'] = 0
        takeover_state['state'] = 'starting'
        takeover_state['active'] = True
        takeover_state['updated_at_ms'] = int(time.time() * 1000)
        sb.sdr_state.write_text(json.dumps(takeover_state), encoding='utf-8')
        time.sleep(0.25)  # allow daemon periodic publish tick to run before SIGTERM

        rc = _stop_proc(proc)
        self.assertEqual(rc, 0)
        self.assertFalse(ctl_sock.exists(), 'ctl.sock must be unlinked on clean SIGTERM exit')

        # Verify takeover 'starting' lease was NOT clobbered to idle or soapyremote
        after = json.loads(sb.sdr_state.read_text(encoding='utf-8'))
        self.assertTrue(after['active'])
        self.assertEqual(after['tier'], 'wideband')
        self.assertEqual(after['owner'], 'ssh')


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SdrUnifiedBuildAndShellQualityGatesTest(unittest.TestCase):
    def test_shell_syntax_and_soapyremote_mutual_exclusion(self):
        touched = [SDRCTL_SCRIPT, HUB_SCRIPT, DDC_SCRIPT, SOAPY_SCRIPT, SDR_SCRIPT] + [
            OVERLAY_SBIN / name for name in ALL_NON_SDR_SCRIPTS
        ]
        for script in touched:
            self.assertTrue(script.is_file(), f'missing {script}')
            r = subprocess.run(['sh', '-n', str(script)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'{script.name}: {r.stderr}')
            if shutil.which('busybox'):
                rb = subprocess.run(['busybox', 'sh', '-n', str(script)], capture_output=True, text=True)
                self.assertEqual(rb.returncode, 0, f'busybox {script.name}: {rb.stderr}')

        # Every non-SDR radio script must exclude w1700k-soapyremoted & "soapyremote" without broken '\"' escapes
        for name in ALL_NON_SDR_SCRIPTS:
            txt = (OVERLAY_SBIN / name).read_text(encoding='utf-8')
            self.assertIn('w1700k-soapyremoted', txt, f'{name} missing w1700k-soapyremoted exclusion')
            self.assertIn('"soapyremote"', txt, f'{name} missing unescaped "soapyremote" state exclusion')
            self.assertIn('"$SOAPYREMOTE"', txt, f'{name} missing unescaped "$SOAPYREMOTE" stop hook')
            self.assertNotIn(r'\"$SOAPYREMOTE\"', txt, f'{name} has broken literal backslash-quote escape')

    def test_gcc_strict_os_werror_all_touched_daemons(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        env = dict(os.environ, CC=gcc, CFLAGS='-Os -Wall -Wextra -Werror')
        for svc in ('hub', 'ddc', 'soapyremote'):
            r = subprocess.run(
                [sys.executable, str(ROOT / 'services' / svc / 'build.py'), 'host'],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r.returncode, 0, f'{svc} strict gcc failed:\n{r.stdout}\n{r.stderr}')

    def test_asan_ubsan_builds_and_live_smoke(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sdr-asan-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        _ensure_host_binaries()  # ensures web_assets.c generated

        san_flags = [
            gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
            '-fno-omit-frame-pointer', '-Wall', '-Wextra', '-Werror',
        ]
        san_env = dict(
            os.environ,
            ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',
            UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1',
        )

        # 1. Build & smoke ASan w1700k-hubd (--sdrctl + HTTP /api/sdr/status)
        hub_asan = tmp / 'w1700k-hubd-asan'
        hub_srcs = [
            ROOT / 'services/hub/src' / s
            for s in ('main.c', 'proxy.c', 'net_info.c', 'patrol.c', 'captures.c', 'ctld.c', 'sdrctl.c')
        ] + [ROOT / 'services/common/src/radio.c', ROOT / 'services/hub/build/host/web_assets.c']
        r_h = subprocess.run(
            [*san_flags, f'-I{ROOT / "services/hub/src"}', f'-I{ROOT / "services/common/src"}',
             f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "firmware"}',
             *[str(p) for p in hub_srcs], '-pthread', '-lm', '-o', str(hub_asan)],
            capture_output=True, text=True,
        )
        self.assertEqual(r_h.returncode, 0, r_h.stderr)

        sb = UnifiedSandbox(hub_bin=hub_asan, extra_env={
            'ASAN_OPTIONS': 'detect_leaks=1:halt_on_error=1',
            'UBSAN_OPTIONS': 'print_stacktrace=1:halt_on_error=1',
        })
        sb.start_hub()
        try:
            r_c = sb.sdrctl('start', 'libiio', '--rate', '5M', '--ddc', '2M', '--json')
            self.assertEqual(r_c.returncode, 0, r_c.stderr)
            code, st = sb.http('GET', '/api/sdr/status')
            self.assertEqual(code, 200)
            self.assertEqual(st['owner'], 'ssh')
            code409, _ = sb.http('POST', '/api/sdr/start', {'tier': 'soapyremote'})
            self.assertEqual(code409, 409)
            r_s = sb.sdrctl('stop', '--json')
            self.assertEqual(r_s.returncode, 0, r_s.stderr)
        finally:
            hub_rc = sb.close()
        self.assertEqual(hub_rc, 0)

        # 2. Build & smoke ASan w1700k-ddcd (--no-legacy + POST /api/ddc + SIGTERM)
        ddc_asan = tmp / 'w1700k-ddcd-asan'
        ddc_srcs = [
            ROOT / 'services/ddc/src' / s
            for s in ('main.c', 'ddc_dsp.c', 'rtltcp.c', 'ddc_http.c', 'iiod.c')
        ] + [ROOT / 'services/common/src/radio.c', ROOT / 'services/ddc/build/host/web_assets.c']
        r_d = subprocess.run(
            [*san_flags, f'-I{ROOT / "services/ddc/src"}', f'-I{ROOT / "services/common/src"}',
             f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "firmware"}',
             *[str(p) for p in ddc_srcs], '-pthread', '-lm', '-o', str(ddc_asan)],
            capture_output=True, text=True,
        )
        self.assertEqual(r_d.returncode, 0, r_d.stderr)
        dpf = tmp / 'ddc.port'
        dp = subprocess.Popen(
            [str(ddc_asan), '--listen', '127.0.0.1', '--http-port', '0', '--iiod-port', '0',
             '--no-legacy', '--rate', '80', '--lo', '2442e6', '--out-rate', '5000000',
             '--synth-tone-hz', '5000000', '--port-file', str(dpf),
             '--status', str(tmp / 'ddc-st.json'),
             '--sdr-state', str(tmp / 'ddc-sdr.json'), '--sdr-lock', str(tmp / 'ddc-sdr.lock')],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=san_env,
        )
        try:
            dhp = _wait_port_file(dpf, dp)
            c_t, _ = test_ddc_iiod.http_req(dhp, 'POST', '/api/ddc', json.dumps({'offset_hz': 3_000_000}).encode())
            self.assertEqual(c_t, 200)
        finally:
            dp.terminate()
            dp.wait(timeout=5)
            derr = dp.stderr.read().decode('utf-8', 'replace') if dp.stderr else ''
            if dp.stderr:
                dp.stderr.close()
        self.assertEqual(dp.returncode, 0, derr)
        self.assertNotIn('Sanitizer', derr)
        self.assertNotIn('runtime error:', derr)

        # 3. Build & smoke ASan w1700k-soapyremoted (--mock + DDC + --ctl-sock + SIGTERM)
        sr_asan = tmp / 'w1700k-soapyremoted-asan'
        sr_srcs = [
            ROOT / 'services/soapyremote/src' / s
            for s in ('main.c', 'soapy_rpc.c', 'soapy_conv.c', 'soapy_radio.c', 'soapy_stream.c', 'soapy_ssdp.c')
        ] + [ROOT / 'services/common/src/radio.c']
        r_s = subprocess.run(
            [*san_flags, f'-I{ROOT / "services/soapyremote/src"}', f'-I{ROOT / "services/common/src"}',
             f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "firmware"}',
             *[str(p) for p in sr_srcs], '-pthread', '-lm', '-o', str(sr_asan)],
            capture_output=True, text=True,
        )
        self.assertEqual(r_s.returncode, 0, r_s.stderr)
        spf = tmp / 'sr.port'
        sctl = tmp / 'sr-ctl.sock'
        sp = subprocess.Popen(
            [str(sr_asan), '--bind', '127.0.0.1', '--port', '0',
             '--port-file', str(spf), '--status', str(tmp / 'sr-st.json'),
             '--ctl-sock', str(sctl),
             '--sdr-state', str(tmp / 'sr-sdr.json'), '--sdr-lock', str(tmp / 'sr-sdr.lock'),
             '--rate', '5000000', '--ddc-offset', '2000000', '--mock', '--mock-tone-hz', '5000000'],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=san_env,
        )
        try:
            _wait_port_file(spf, sp)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as us:
                us.settimeout(3.0)
                us.connect(str(sctl))
                us.sendall(b'{"cmd":"tune","offset_hz":4000000}\n')
                reply = json.loads(us.recv(2048).decode('utf-8'))
                self.assertTrue(reply.get('ok'), reply)
        finally:
            sp.terminate()
            sp.wait(timeout=5)
            serr = sp.stderr.read().decode('utf-8', 'replace') if sp.stderr else ''
            if sp.stderr:
                sp.stderr.close()
        self.assertEqual(sp.returncode, 0, serr)
        self.assertNotIn('Sanitizer', serr)
        self.assertNotIn('runtime error:', serr)

    def test_static_aarch64_musl_zig_cross_compile_all_daemons(self):
        uv = shutil.which('uv')
        if not uv:
            self.skipTest('needs uv')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sdr-zig-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        _ensure_host_binaries()  # ensures web_assets.c exists

        zig_base = [
            uv, 'run', '--with', 'ziglang', 'python3', '-m', 'ziglang', 'cc',
            '-target', 'aarch64-linux-musl', '-mcpu=cortex_a53',
            '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-static',
        ]
        targets = [
            (
                'w1700k-hubd',
                [f'-I{ROOT / "services/hub/src"}', f'-I{ROOT / "services/common/src"}',
                 f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "firmware"}'],
                [str(ROOT / 'services/hub/src' / s) for s in (
                    'main.c', 'proxy.c', 'net_info.c', 'patrol.c', 'captures.c', 'ctld.c', 'sdrctl.c',
                )] + [str(ROOT / 'services/common/src/radio.c'), str(ROOT / 'services/hub/build/host/web_assets.c')],
            ),
            (
                'w1700k-sdrd',
                [f'-I{ROOT / "services/hub/src"}', f'-I{ROOT / "services/common/src"}',
                 f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "firmware"}'],
                [str(ROOT / 'services/hub/src/sdr_stream.c'), str(ROOT / 'services/common/src/radio.c')],
            ),
            (
                'w1700k-ddcd',
                [f'-I{ROOT / "services/ddc/src"}', f'-I{ROOT / "services/common/src"}',
                 f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "firmware"}'],
                [str(ROOT / 'services/ddc/src' / s) for s in (
                    'main.c', 'ddc_dsp.c', 'rtltcp.c', 'ddc_http.c', 'iiod.c',
                )] + [str(ROOT / 'services/common/src/radio.c'), str(ROOT / 'services/ddc/build/host/web_assets.c')],
            ),
            (
                'w1700k-soapyremoted',
                [f'-I{ROOT / "services/soapyremote/src"}', f'-I{ROOT / "services/common/src"}',
                 f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "firmware"}'],
                [str(ROOT / 'services/soapyremote/src' / s) for s in (
                    'main.c', 'soapy_rpc.c', 'soapy_conv.c', 'soapy_radio.c', 'soapy_stream.c', 'soapy_ssdp.c',
                )] + [str(ROOT / 'services/common/src/radio.c')],
            ),
        ]
        for name, incs, srcs in targets:
            with self.subTest(daemon=name):
                out_bin = tmp / name
                r = subprocess.run(
                    [*zig_base, *incs, *srcs, '-pthread', '-lm', '-o', str(out_bin)],
                    capture_output=True, text=True, timeout=180,
                )
                self.assertEqual(r.returncode, 0, f'{name}:\n{r.stdout}\n{r.stderr}')
                elf = out_bin.read_bytes()
                self.assertEqual(elf[:4], b'\x7fELF')
                self.assertEqual((elf[4], elf[5]), (2, 1))
                (e_machine,) = struct.unpack_from('<H', elf, 18)
                self.assertEqual(e_machine, 183, f'{name}: expected EM_AARCH64 (183), got {e_machine}')


if __name__ == '__main__':
    unittest.main()
