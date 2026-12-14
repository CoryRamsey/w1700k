# SPDX-License-Identifier: MIT
"""Zero boot-time NAND write invariant tests (BUG-NAND-BOOT-01).

/usr/sbin/verify-storage requires that Linux NEVER attaches `durable` (UBI 1) or
performs any NAND erase/program during boot (`erase_completed=0`,
`program_completed=0`, `durable` detached). Even opening `/durable` via
`durable-run` to read a file attaches MTD RW and mounts UBIFS RW, triggering
background PEB erasures that break `verify-storage` and OTA confirmation.

This test suite enforces the zero-boot-NAND invariant both statically (across
rcS, inittab, all boot-enabled scripts, and boot-enabled C daemons) and
dynamically (via failing/logging `durable-run` canary shims).
"""
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'platform/rootfs/overlay'
SBIN = OVERLAY / 'usr/sbin'
RCS = OVERLAY / 'etc/init.d/rcS'
INITTAB = OVERLAY / 'etc/inittab'
MESH_SCRIPT = SBIN / 'w1700k-mesh'
KEYSLOT_SCRIPT = SBIN / 'w1700k-keyslot'
WIREGUARD_SCRIPT = SBIN / 'w1700k-wireguard'

FORBIDDEN_BOOT_TOKENS = re.compile(
    r'(?:^|[^A-Za-z0-9_-])'
    r'(?:durable-run|durable-open|ubiattach|ubiformat|nandwrite|flash_erase|fw_setenv|system-update)'
    r'(?:$|[^A-Za-z0-9_-])'
)

# Scripts invoked at boot that legitimately support explicit post-boot operator
# subcommands touching /durable (audited per boot-path function/case branch).
SCRIPTS_WITH_EXPLICIT_DURABLE_OPS = {'w1700k-mesh', 'w1700k-keyslot', 'w1700k-wireguard'}


def _strip_sh_comments(text: str) -> list[tuple[int, str]]:
    """Return (lineno, line) pairs with whole-line and inline shell comments removed."""
    out = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith('#'):
            continue
        # Strip trailing comments outside quotes (conservative: only ` #...`).
        code = re.sub(r'\s+#.*$', '', raw)
        if code.strip():
            out.append((lineno, code))
    return out


def _extract_sh_function(text: str, name: str) -> str:
    """Extract a POSIX shell function body `name() { ... }` or `name()\n{ ... }`."""
    m = re.search(rf'(?m)^{re.escape(name)}\s*\(\)\s*\n?\{{(.*?)^\}}', text, re.DOTALL)
    if not m:
        raise AssertionError(f'Shell function {name}() not found')
    return m.group(1)


def _extract_case_branch(text: str, label: str) -> str:
    """Extract a top-level case branch `<label>) ... ;;`."""
    m = re.search(rf'(?m)^{re.escape(label)}\)\s*\n?(.*?)^\s*;;', text, re.DOTALL)
    if not m:
        raise AssertionError(f'Case branch {label}) not found')
    return m.group(1)


class StaticBootZeroNandAuditTest(unittest.TestCase):
    def test_rcs_has_zero_nand_writes_and_runs_verify_storage(self):
        text = RCS.read_text(encoding='utf-8')
        lines = _strip_sh_comments(text)
        joined = '\n'.join(code for _, code in lines)
        self.assertIn('/usr/sbin/verify-storage', joined)
        for lineno, code in lines:
            self.assertIsNone(
                FORBIDDEN_BOOT_TOKENS.search(code),
                f'rcS:{lineno} references forbidden boot NAND command: {code.strip()}',
            )
            # Only mkdir -p /durable (empty mountpoint) is allowed; never mount /durable.
            if '/durable' in code:
                self.assertNotIn('mount', code, f'rcS:{lineno} must never mount /durable')

    def test_inittab_and_boot_scripts_have_zero_boot_nand_calls(self):
        inittab_lines = _strip_sh_comments(INITTAB.read_text(encoding='utf-8'))
        boot_scripts = set()
        for lineno, line in inittab_lines:
            self.assertIsNone(
                FORBIDDEN_BOOT_TOKENS.search(line),
                f'inittab:{lineno} references forbidden boot NAND command: {line.strip()}',
            )
            parts = line.split(':', 3)
            if len(parts) < 4:
                continue
            action, cmd = parts[2].strip(), parts[3].strip()
            if action not in ('sysinit', 'respawn', 'wait', 'once'):
                continue
            exe = cmd.split()[0]
            if exe.startswith('/usr/sbin/w1700k-'):
                boot_scripts.add(Path(exe).name)

        # Also include scripts called directly by rcS.
        for _, code in _strip_sh_comments(RCS.read_text(encoding='utf-8')):
            for m in re.finditer(r'/usr/sbin/(w1700k-[a-z0-9-]+)', code):
                boot_scripts.add(m.group(1))

        self.assertIn('w1700k-mesh', boot_scripts)
        self.assertIn('w1700k-hub', boot_scripts)
        self.assertIn('w1700k-network', boot_scripts)
        self.assertIn('w1700k-keyslot', boot_scripts)

        for name in sorted(boot_scripts):
            script_path = SBIN / name
            if not script_path.is_file():
                # Compiled binary (e.g. w1700k-netd, w1700k-led) — audited in C daemon test below.
                continue
            text = script_path.read_text(encoding='utf-8')
            if name not in SCRIPTS_WITH_EXPLICIT_DURABLE_OPS:
                for lineno, code in _strip_sh_comments(text):
                    self.assertIsNone(
                        FORBIDDEN_BOOT_TOKENS.search(code),
                        f'{name}:{lineno} references forbidden boot NAND command: {code.strip()}',
                    )
                    self.assertNotIn(
                        '/durable',
                        code,
                        f'{name}:{lineno} must not touch /durable: {code.strip()}',
                    )

    def test_w1700k_mesh_boot_path_never_touches_durable(self):
        text = MESH_SCRIPT.read_text(encoding='utf-8')
        # Ensure legacy boot-time durable loader is gone.
        self.assertNotIn('load_durable_key', text)

        for fn in ('settings', 'arguments', 'seed_boot_key', 'run'):
            body = _extract_sh_function(text, fn)
            for lineno, code in _strip_sh_comments(body):
                self.assertIsNone(
                    FORBIDDEN_BOOT_TOKENS.search(code),
                    f'w1700k-mesh {fn}() line {lineno} calls forbidden NAND command: {code.strip()}',
                )
                self.assertNotIn('DURABLE_RUN', code, f'w1700k-mesh {fn}() must not call DURABLE_RUN')
                self.assertNotIn('DURABLE_KEY', code, f'w1700k-mesh {fn}() must not read DURABLE_KEY')
                self.assertNotIn('/durable', code, f'w1700k-mesh {fn}() must not access /durable')
                self.assertNotRegex(code, r'\b(?:load_key|save_key)\b', f'w1700k-mesh {fn}() must not invoke durable key ops')

        # Explicit operator subcommands remain wired.
        self.assertRegex(text, r'(?m)^save-key\)\s*save_key\s*;;$')
        self.assertRegex(text, r'(?m)^load-key\)\s*load_key\s*;;$')

    def test_w1700k_keyslot_boot_and_serve_never_touch_durable(self):
        text = KEYSLOT_SCRIPT.read_text(encoding='utf-8')
        for branch in ('boot', 'serve'):
            body = _extract_case_branch(text, branch)
            for lineno, code in _strip_sh_comments(body):
                self.assertIsNone(
                    FORBIDDEN_BOOT_TOKENS.search(code),
                    f'w1700k-keyslot {branch}) line {lineno} calls forbidden NAND command: {code.strip()}',
                )
                self.assertNotIn('in_durable', code)
                self.assertNotIn('DURABLE_RUN', code)
                self.assertNotIn('/durable', code)

    def test_w1700k_wireguard_boot_path_never_touches_durable(self):
        text = WIREGUARD_SCRIPT.read_text(encoding='utf-8')
        for fn in ('read_enabled', 'cmd_run'):
            body = _extract_sh_function(text, fn)
            for lineno, code in _strip_sh_comments(body):
                self.assertIsNone(
                    FORBIDDEN_BOOT_TOKENS.search(code),
                    f'w1700k-wireguard {fn}() line {lineno} calls forbidden NAND command: {code.strip()}',
                )
                self.assertNotIn('DURABLE_RUN', code, f'w1700k-wireguard {fn}() must not call DURABLE_RUN')
                self.assertNotIn('DURABLE_CONF', code, f'w1700k-wireguard {fn}() must not read DURABLE_CONF')
                self.assertNotIn('/durable', code, f'w1700k-wireguard {fn}() must not access /durable')
                self.assertNotRegex(
                    code, r'\b(?:persist_durable|load_durable)\b',
                    f'w1700k-wireguard {fn}() must not invoke durable ops',
                )
        # Explicit operator subcommands remain wired.
        self.assertRegex(text, r'(?m)^\s*save\)\s+cmd_save\s*;;$')
        self.assertRegex(text, r'(?m)^\s*load-durable\)\s+load_durable\s*;;$')

    def test_boot_enabled_c_daemons_never_invoke_durable_or_system_update(self):
        boot_daemon_dirs = [
            ROOT / 'services/mesh/src',
            ROOT / 'services/hub/src',
            ROOT / 'services/netd/src',
            ROOT / 'services/sniffer/src',
        ]
        for src_dir in boot_daemon_dirs:
            self.assertTrue(src_dir.is_dir(), f'missing {src_dir}')
            for path in sorted(src_dir.glob('*.[ch]')):
                text = path.read_text(encoding='utf-8')
                for lineno, line in enumerate(text.splitlines(), 1):
                    self.assertIsNone(
                        FORBIDDEN_BOOT_TOKENS.search(line),
                        f'{path.relative_to(ROOT)}:{lineno} references forbidden boot NAND command: {line.strip()}',
                    )


class DynamicBootZeroNandCanaryTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix='w1700k-zero-nand-')
        self.addCleanup(self.td.cleanup)
        self.tmp = Path(self.td.name)

    def _make_failing_durable_shim(self, log_path: Path) -> Path:
        shim = self.tmp / 'durable-run'
        shim.write_text(
            '#!/bin/sh\n'
            f'printf "CALLED: %s\\n" "$*" >> "{log_path}"\n'
            'echo "CANARY TRIPPED: durable-run called during boot!" >&2\n'
            'exit 99\n',
            encoding='utf-8',
        )
        shim.chmod(0o755)
        return shim

    def _make_passthrough_durable_shim(self, log_path: Path) -> Path:
        shim = self.tmp / 'durable-run-ok'
        shim.write_text(
            '#!/bin/sh\n'
            f'echo "CALLED" >> "{log_path}"\n'
            'exec "$@"\n',
            encoding='utf-8',
        )
        shim.chmod(0o755)
        return shim

    def _make_mock_meshd(self, args_log: Path, umask_log: Path) -> Path:
        mock = self.tmp / 'w1700k-meshd'
        mock.write_text(
            '#!/bin/sh\n'
            f'umask > "{umask_log}"\n'
            f'printf "%s\\n" "$@" > "{args_log}"\n'
            'exit 0\n',
            encoding='utf-8',
        )
        mock.chmod(0o755)
        return mock

    def test_w1700k_mesh_run_zero_durable_invocations_open_and_paired(self):
        for trust_mode in ('open', 'paired'):
            with self.subTest(trust=trust_mode):
                case_dir = self.tmp / f'case-{trust_mode}'
                run_dir = case_dir / 'run'
                case_dir.mkdir()
                conf = case_dir / 'mesh.conf'
                conf.write_text(f'MESH_ENABLE=1\nMESH_TRUST={trust_mode}\n', encoding='utf-8')
                canary_log = case_dir / 'durable-canary.log'
                args_log = case_dir / 'meshd-args.log'
                umask_log = case_dir / 'meshd-umask.log'
                canary_shim = self._make_failing_durable_shim(canary_log)
                mock_daemon = self._make_mock_meshd(args_log, umask_log)

                env = dict(
                    os.environ,
                    PATH=f'{self.tmp}:{os.environ.get("PATH", "")}',
                    W1700K_MESH_CONF=str(conf),
                    W1700K_MESH_RUN=str(run_dir),
                    W1700K_MESH_DURABLE_RUN=str(canary_shim),
                    W1700K_MESH_DURABLE_KEY=str(case_dir / 'durable' / 'mesh.key'),
                    W1700K_MESH_STATIC_KEY=str(case_dir / 'no-static-mesh.key'),
                    W1700K_MESH_DAEMON=str(mock_daemon),
                )
                r = subprocess.run(
                    ['sh', str(MESH_SCRIPT), 'run'],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 0, f'stderr={r.stderr}\nstdout={r.stdout}')
                self.assertFalse(
                    canary_log.exists(),
                    f'durable-run was invoked during w1700k-mesh run ({trust_mode})!',
                )
                argv = args_log.read_text(encoding='utf-8').splitlines()
                self.assertEqual(argv[argv.index('--trust') + 1], trust_mode)
                self.assertEqual(argv[argv.index('--run-dir') + 1], str(run_dir))

    def test_w1700k_mesh_run_seeds_readonly_static_key_without_durable_or_umask_leak(self):
        run_dir = self.tmp / 'static-run'
        conf = self.tmp / 'static-mesh.conf'
        conf.write_text('MESH_ENABLE=1\nMESH_TRUST=paired\n', encoding='utf-8')
        static_key = self.tmp / 'etc-mesh.key'
        sample_key = '0123456789abcdef' * 4 + '\n'
        static_key.write_text(sample_key, encoding='utf-8')

        canary_log = self.tmp / 'static-canary.log'
        args_log = self.tmp / 'static-args.log'
        umask_log = self.tmp / 'static-umask.log'
        canary_shim = self._make_failing_durable_shim(canary_log)
        mock_daemon = self._make_mock_meshd(args_log, umask_log)

        env = dict(
            os.environ,
            W1700K_MESH_CONF=str(conf),
            W1700K_MESH_RUN=str(run_dir),
            W1700K_MESH_DURABLE_RUN=str(canary_shim),
            W1700K_MESH_STATIC_KEY=str(static_key),
            W1700K_MESH_DAEMON=str(mock_daemon),
        )
        r = subprocess.run(
            ['sh', '-c', 'umask 022; exec sh "$1" run', '_', str(MESH_SCRIPT)],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(canary_log.exists(), 'durable-run must not be called when seeding static key')
        seeded = run_dir / 'mesh.key'
        self.assertTrue(seeded.is_file())
        self.assertEqual(seeded.read_text(encoding='utf-8'), sample_key)
        self.assertEqual(stat.S_IMODE(seeded.stat().st_mode), 0o600)
        # Ensure seed_boot_key() did not leak umask 077 into w1700k-meshd.
        self.assertEqual(umask_log.read_text(encoding='utf-8').strip(), '0022')

        # Existing $RUN/mesh.key takes precedence over static key without touching /durable.
        custom_key = 'aaaaaaaaaaaaaaaa' * 4 + '\n'
        seeded.write_text(custom_key, encoding='utf-8')
        r2 = subprocess.run(['sh', str(MESH_SCRIPT), 'run'], capture_output=True, text=True, env=env, timeout=10)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(seeded.read_text(encoding='utf-8'), custom_key)
        self.assertFalse(canary_log.exists())

    def test_w1700k_mesh_explicit_save_key_and_load_key(self):
        run_dir = self.tmp / 'op-run'
        run_dir.mkdir()
        durable_key = self.tmp / 'durable-vol' / 'w1700k' / 'mesh.key'
        op_log = self.tmp / 'durable-op.log'
        ok_shim = self._make_passthrough_durable_shim(op_log)

        sample_key = 'fedcba9876543210' * 4 + '\n'
        runtime_key = run_dir / 'mesh.key'
        runtime_key.write_text(sample_key, encoding='utf-8')
        runtime_key.chmod(0o600)

        env = dict(
            os.environ,
            W1700K_MESH_RUN=str(run_dir),
            W1700K_MESH_DURABLE_RUN=str(ok_shim),
            W1700K_MESH_DURABLE_KEY=str(durable_key),
        )

        # 1. Explicit save-key persists runtime key into durable volume with mode 0600.
        r_save = subprocess.run(['sh', str(MESH_SCRIPT), 'save-key'], capture_output=True, text=True, env=env)
        self.assertEqual(r_save.returncode, 0, r_save.stderr)
        self.assertEqual(durable_key.read_text(encoding='utf-8'), sample_key)
        self.assertEqual(stat.S_IMODE(durable_key.stat().st_mode), 0o600)
        self.assertEqual(len(op_log.read_text(encoding='utf-8').splitlines()), 1)

        # 2. Remove runtime key and explicitly restore via load-key.
        runtime_key.unlink()
        r_load = subprocess.run(['sh', str(MESH_SCRIPT), 'load-key'], capture_output=True, text=True, env=env)
        self.assertEqual(r_load.returncode, 0, r_load.stderr)
        self.assertEqual(runtime_key.read_text(encoding='utf-8'), sample_key)
        self.assertEqual(stat.S_IMODE(runtime_key.stat().st_mode), 0o600)
        self.assertEqual(len(op_log.read_text(encoding='utf-8').splitlines()), 2)

        # 3. Missing durable key causes load-key to exit non-zero cleanly.
        durable_key.unlink()
        r_miss = subprocess.run(['sh', str(MESH_SCRIPT), 'load-key'], capture_output=True, text=True, env=env)
        self.assertNotEqual(r_miss.returncode, 0)
        self.assertIn('no saved key', r_miss.stderr)

    def test_w1700k_keyslot_boot_zero_durable_invocations(self):
        canary_log = self.tmp / 'keyslot-canary.log'
        canary_shim = self._make_failing_durable_shim(canary_log)
        cmdline = self.tmp / 'cmdline'
        cmdline.write_text('console=ttyS0,115200 w1700k.keyslot=empty\n', encoding='utf-8')
        env = dict(
            os.environ,
            W1700K_KEYSLOT_RUN=str(self.tmp / 'keyslot.run'),
            W1700K_KEYSLOT_KEYS=str(self.tmp / 'authorized_keys'),
            W1700K_KEYSLOT_BUILT_IN=str(self.tmp / 'no-builtin-keys'),
            W1700K_KEYSLOT_CMDLINE=str(cmdline),
            W1700K_KEYSLOT_DURABLE_RUN=str(canary_shim),
        )
        r = subprocess.run(
            ['sh', str(KEYSLOT_SCRIPT), 'boot'],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(canary_log.exists(), 'w1700k-keyslot boot must never call durable-run')

    def test_w1700k_wireguard_run_zero_durable_invocations(self):
        fake_bin = self.tmp / 'wg-bin'
        fake_bin.mkdir()
        # Stub sleep so `exec sleep 15` in cmd_run exits immediately without waiting.
        fake_sleep = fake_bin / 'sleep'
        fake_sleep.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        fake_sleep.chmod(0o755)
        fake_wgd = fake_bin / 'w1700k-wgd'
        fake_wgd.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        fake_wgd.chmod(0o755)

        for enabled in ('0', '1'):
            with self.subTest(WIREGUARD_ENABLE=enabled):
                case_dir = self.tmp / f'wg-{enabled}'
                case_dir.mkdir()
                conf = case_dir / 'wireguard.conf'
                conf.write_text(f'WIREGUARD_ENABLE={enabled}\n', encoding='utf-8')
                canary_log = case_dir / 'durable-canary.log'
                canary_shim = self._make_failing_durable_shim(canary_log)
                env = dict(
                    os.environ,
                    PATH=f'{fake_bin}:{os.environ.get("PATH", "")}',
                    W1700K_WG_CONF=str(conf),
                    W1700K_WG_RUN=str(case_dir / 'run'),
                    W1700K_WGD=str(fake_wgd),
                    W1700K_WG_DURABLE_RUN=str(canary_shim),
                    W1700K_WG_DURABLE_CONF=str(case_dir / 'durable' / 'wireguard.conf'),
                )
                r = subprocess.run(
                    ['sh', str(WIREGUARD_SCRIPT), 'run'],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 0, f'stderr={r.stderr}\nstdout={r.stdout}')
                self.assertFalse(
                    canary_log.exists(),
                    f'w1700k-wireguard run (WIREGUARD_ENABLE={enabled}) must never call durable-run',
                )


if __name__ == '__main__':
    unittest.main()
