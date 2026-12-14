# SPDX-License-Identifier: MIT
"""The build, now that it is Python: the top-level build.py (its targets and their order, which
of them a host that is not Linux hands to a container and how, the copy into the container's
tree and the copy of what was built back out), the C and C++ compile helper (tools/cbuild.py:
what is compiled again and what is not), the host programs' build (host/build.py), and that
every Python entry point of the repository says what it runs on (PEP 723), so that `uv run`
runs it on any system. No container is started here; a stand-in for docker records how it
would have been."""
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                   # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load('top_build', ROOT / 'build.py')
host_build_script = load('host_build_script', ROOT / 'host/build.py')
sdr = load('sdr_build_script', ROOT / 'platform/linux/sdr.py')

def _iter_repo_files(filename=None, suffix=None, skip=()):
    """Walk ROOT pruning skipped directories in place so huge build/ trees are never traversed."""
    skip_set = set(skip)
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_set)
        for name in sorted(filenames):
            if filename is not None and name != filename:
                continue
            if suffix is not None and not name.endswith(suffix):
                continue
            yield Path(dirpath) / name


# Every file a person or another script starts with Python.
ENTRY_POINTS = sorted(
    [p for p in _iter_repo_files(suffix='.py', skip=('build', 'tests', 'third_party', '.git', '.gemini', 'node_modules'))
     if re.search(r"^if __name__ == '__main__':", p.read_text(encoding='utf-8'), re.M)]
    + [p for p in [ROOT / 'host/bin/w1700k', *(ROOT / 'init').iterdir()] if p.is_file() and p.read_bytes().startswith(b'#!/usr/bin/env python3')])
# The build's own: these are started through uv.
BUILD_SCRIPTS = {'build.py', 'host/build.py', 'services/sniffer/build.py', 'services/sigwatch/build.py', 'services/gps/build.py', 'services/elrs/build.py', 'services/esb/build.py', 'services/esb-video/build.py', 'services/droneid/build.py', 'services/spectrum/build.py', 'services/radar/build.py', 'services/ddc/build.py', 'services/fpv/build.py', 'services/wfb/build.py', 'services/auracast/build.py', 'services/tap/build.py', 'services/ism/build.py', 'services/soapyremote/build.py', 'services/hub/build.py', 'services/netd/build.py', 'services/mesh/build.py', 'services/tx/build.py', 'firmware/build.py', 'firmware/npu/build.py', 'platform/linux/sdr.py',
                 'platform/linux/build.py', 'platform/rootfs/build.py', 'platform/loader/build.py', 'platform/dumper/build.py',
                 'platform/restorer/build.py', 'platform/images.py', 'platform/lab-ap/build_lab_ap.py',
                 'tools/test_report.py', 'tools/check_hw_names.py', 'tools/dsp/build.py',
                 'tools/r8152-rtl8159/build.py', 'services/sniffer/tools/design_filters.py'}


def script_block(text):
    """The PEP 723 `script` block of a file as {key: value}, or None; raises on a malformed one."""
    found = re.findall(r'(?m)^# /// script$\n((?:^#(?: .*)?$\n)+?)^# ///$', text)
    if not found:
        return None
    if len(found) > 1:
        raise ValueError('more than one script block')
    body = '\n'.join(line[2:] if line.startswith('# ') else line[1:] for line in found[0].splitlines())
    try:
        import tomllib
        return tomllib.loads(body)
    except ImportError:                         # Python 3.10: the two keys, read by hand
        out = {'requires-python': re.search(r'^requires-python = "([^"]+)"$', body, re.M).group(1)}
        out['dependencies'] = re.findall(r'"([^"]+)"', re.search(r'^dependencies = \[(.*?)\]', body, re.M | re.S).group(1))
        return out


class MetadataTest(unittest.TestCase):
    def test_every_entry_point_says_what_it_runs_on(self):
        self.assertGreater(len(ENTRY_POINTS), 20)
        for path in ENTRY_POINTS:
            name = path.relative_to(ROOT).as_posix()
            if name in ('host/soapy/examples/gnuradio_capture.py', 'host/w1700k/cli.py'):
                # GNU Radio is a system's package, not PyPI's: nothing to declare. And cli.py is
                # the package's module that host/bin/w1700k starts, not a script of its own.
                continue
            with self.subTest(script=name):
                text = path.read_text(encoding='utf-8')
                block = script_block(text)
                self.assertIsNotNone(block, 'no PEP 723 block')
                self.assertIn(block['requires-python'], ('>=3.10', '>=3.11'))
                self.assertIsInstance(block['dependencies'], list)
                first = text.split('\n', 1)[0]
                self.assertIn(first, ('#!/usr/bin/env -S uv run --script', '#!/usr/bin/env python3'))
                if name in BUILD_SCRIPTS:
                    self.assertEqual(first, '#!/usr/bin/env -S uv run --script')

    def test_what_is_declared_is_what_is_imported(self):
        # third-party modules by the names their packages have on PyPI
        packages = {'numpy': 'numpy', 'scipy': 'scipy', 'serial': 'pyserial', 'paramiko': 'paramiko', 'ziglang': 'ziglang', 'textual': 'textual'}
        for path in ENTRY_POINTS:
            text = path.read_text(encoding='utf-8')
            block = script_block(text)
            if block is None:
                continue
            declared = {re.split(r'[<>=! ]', d, maxsplit=1)[0] for d in block['dependencies']}
            imported = {packages[m] for m in re.findall(r'(?m)^(?:import|from) (\w+)', text) if m in packages}
            self.assertLessEqual(imported, declared, path.relative_to(ROOT).as_posix())
            self.assertLessEqual(declared, set(packages.values()), 'a dependency nothing here is known to need')

    def test_the_build_scripts_are_there_and_the_makefiles_are_not(self):
        for name in BUILD_SCRIPTS:
            self.assertTrue((ROOT / name).is_file(), name)
        left = [p.relative_to(ROOT).as_posix()
                for p in _iter_repo_files(filename='Makefile', skip=('build', '.git', '.gemini', 'third_party', 'node_modules'))]
        # what stays is the kernel build system's own input for our module (Kbuild reads it)
        self.assertEqual(left, ['kernel/w1700k_sdr/Makefile'])
        self.assertTrue((ROOT / 'tools/r8152-rtl8159/Kbuild').is_file())
        self.assertFalse((ROOT / 'host/spectrum/embed.sh').exists())

    def test_text_files_are_checked_out_with_unix_line_ends(self):
        attributes = (ROOT / '.gitattributes').read_text(encoding='utf-8')
        self.assertRegex(attributes, r'(?m)^\* +text=auto +eol=lf$')
        for path in [ROOT / 'build.py', ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-sniffer', ROOT / 'platform/docker/Dockerfile']:
            self.assertNotIn(b'\r', path.read_bytes(), path.name)


class TargetsTest(unittest.TestCase):
    def test_each_target_comes_after_what_it_needs(self):
        for target in build.TARGETS:
            seen = []
            for name in build.order([target]):
                for needed in build.TARGETS[name][0]:
                    self.assertIn(needed, seen, f'{name} before {needed}')
                seen.append(name)
            self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual(build.order(['all']), ['toolchain', 'linux', 'sdr', 'firmware', 'rootfs', 'loader', 'images',
                                                'dumper', 'restorer', 'host', 'sniffer', 'sigwatch', 'gps', 'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'wireguard', 'ism', 'soapyremote', 'hub', 'netd', 'mesh', 'all'])
        self.assertEqual(build.order(['all'], with_tx=True), ['toolchain', 'linux', 'sdr', 'firmware', 'rootfs',
                                                              'loader', 'images', 'dumper', 'restorer', 'host',
                                                              'sniffer', 'sigwatch', 'gps', 'elrs', 'esb',
                                                              'esb-video', 'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'wireguard', 'ism', 'soapyremote', 'hub', 'netd', 'mesh', 'tx', 'all'])
        self.assertEqual(build.order(['rootfs', 'firmware']), ['toolchain', 'linux', 'sdr', 'firmware', 'rootfs'])

    def test_every_command_is_a_script_that_exists(self):
        for target, (needs, commands) in build.TARGETS.items():
            for needed in needs:
                self.assertIn(needed, build.TARGETS)
            for command in commands:
                self.assertTrue((ROOT / command[0]).is_file(), f'{target}: {command[0]}')
        self.assertLessEqual(build.LINUX_ONLY, set(build.TARGETS))

    def test_what_the_old_makefile_built_is_still_a_target(self):
        for name in ('all', 'toolchain', 'linux', 'sdr', 'rootfs', 'loader', 'images', 'dumper', 'restorer', 'firmware',
                     'host', 'check', 'sweep', 'bench', 'clean', 'distclean'):
            self.assertIn(name, build.TARGETS)

    def cli(self, *args, env=None):
        return subprocess.run([sys.executable, str(ROOT / 'build.py'), *args], capture_output=True, text=True,
                              env=env or os.environ, timeout=600)

    def test_the_command_line(self):
        listed = self.cli('--list')
        self.assertEqual(listed.returncode, 0)
        self.assertEqual([line.split()[0] for line in listed.stdout.splitlines()], list(build.TARGETS))
        self.assertNotIn(' tx', [l for l in listed.stdout.splitlines() if l.startswith('all ')][0])
        listed_tx = self.cli('--list', '--with-tx')
        self.assertEqual(listed_tx.returncode, 0)
        self.assertIn(' tx', [l for l in listed_tx.stdout.splitlines() if l.startswith('all ')][0])
        self.assertEqual(self.cli('nonsense').returncode, 2)
        self.assertEqual(self.cli('--jobs', '0', 'firmware').returncode, 2)
        self.assertEqual(self.cli('--docker', '--native', 'firmware').returncode, 2)
        self.assertEqual(self.cli('--with-tx', '--without-tx', 'firmware').returncode, 2)
        self.assertIn('uv run build.py check', self.cli('--help').stdout)

    def test_dual_tx_build_paths_in_sdr_and_rootfs(self):
        from unittest import mock
        self.assertNotIn('tx', sdr.RX_STEPS)
        self.assertIn('tx', sdr.STEPS)
        rootfs_mod = load('rootfs_build_script', ROOT / 'platform/rootfs/build.py')
        clean_env = {k: v for k, v in os.environ.items() if k not in ('W1700K_PACKAGES', 'W1700K_PROFILE', 'W1700K_TX')}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            rx_files = rootfs_mod.overlay_files(with_sdr=False, with_tx=False)
            tx_files = rootfs_mod.overlay_files(with_sdr=False, with_tx=True)
        for rel in ('usr/sbin/w1700k-tx', 'etc/w1700k/tx.conf'):
            self.assertNotIn(rel, rx_files)
            self.assertIn(rel, tx_files)
        self.assertNotIn('w1700k-tx', rx_files['etc/inittab'][0].decode())
        self.assertIn('::respawn:/usr/sbin/w1700k-tx run', tx_files['etc/inittab'][0].decode())
        self.assertIn('firmware', build.TX_AWARE_TARGETS)
        tx_cmd = build.container_command('docker', ['images'], 2, False, with_tx=True)
        self.assertIn('--with-tx', tx_cmd)
        rx_cmd = build.container_command('docker', ['images'], 2, False, with_tx=False)
        self.assertNotIn('--with-tx', rx_cmd)

    def test_a_failing_step_stops_the_build_and_says_which(self):
        with tempfile.TemporaryDirectory() as tmp:
            # a copy of the script beside a firmware build that fails: the next target is not run
            shutil.copy(ROOT / 'build.py', tmp)
            (Path(tmp) / 'firmware').mkdir()
            (Path(tmp) / 'firmware/build.py').write_text('import sys\nsys.exit(3)\n')
            (Path(tmp) / 'services/sniffer').mkdir(parents=True)
            (Path(tmp) / 'services/sniffer/build.py').write_text('open("ran", "w")\n')
            result = subprocess.run([sys.executable, str(Path(tmp) / 'build.py'), '--native', 'firmware', 'sniffer'],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn('firmware/build.py --out firmware/build --without-tx failed (3)', result.stderr)
            self.assertFalse((Path(tmp) / 'ran').exists())


class ContainerTest(unittest.TestCase):
    """What a host that is not Linux does, with a stand-in for docker."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-build-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_the_command_that_runs_the_container(self):
        command = build.container_command('docker', ['images', 'host'], 4, True, '1000:1000')
        self.assertEqual(command[:3], ['docker', 'run', '--rm'])
        at = command.index(build.image_tag())
        self.assertEqual(command[at:], [build.image_tag(), 'python3', '/src/build.py', '--inside', '--jobs', '4', 'images', 'host'])
        options = command[3:at]
        self.assertIn(f'{ROOT}:/src', options)
        self.assertIn(f'{build.VOLUME}:/work', options)
        self.assertEqual(options[options.index('--user') + 1], '1000:1000')
        self.assertIn('-t', options)
        plain = build.container_command('podman', ['host'], None, False)
        self.assertNotIn('--user', plain)
        self.assertNotIn('-t', plain)
        self.assertNotIn('--jobs', plain)

    def test_the_image_is_named_by_its_recipe(self):
        tag = build.image_tag()
        self.assertRegex(tag, r'^w1700k-sdr-build:[0-9a-f]{12}$')
        text = build.DOCKERFILE.read_text(encoding='utf-8')
        self.assertRegex(text, r'(?m)^FROM debian:\S+$')
        for package in ('build-essential', 'clang', 'lld', 'pkg-config', 'libfftw3-dev', 'libsoapysdr-dev',
                        'libssl-dev', 'python3', 'rsync', 'cpio', 'unzip', 'bc', 'file', 'wget', 'git',
                        'squashfs-tools', 'ziglang'):
            self.assertRegex(text, rf'(?m)^.*(?:\b|[\'"]){re.escape(package)}\b', package)
        self.assertRegex(text, r'(?m)^USER build$', 'Buildroot is not built as root')
        # The firmware needs clang 17 or newer (firmware/build.py), which the `clang` of Debian 12
        # is not: one of its later ones by number, with the linker and the tools of the same,
        # and their directory first on PATH, which is what makes them `clang` and `ld.lld`.
        numbered = re.search(r'\bclang-(\d+)\b', text)
        self.assertIsNotNone(numbered, 'a clang by its version')
        version = numbered.group(1)
        self.assertGreaterEqual(int(version), 17)
        for package in (f'lld-{version}', f'llvm-{version}'):
            self.assertRegex(text, rf'(?m)^\s+.*\b{package}\b', package)
        self.assertNotRegex(text, r'(?m)^\s+.*\bclang (lld|llvm)\b', 'not the release\'s default clang as well')
        self.assertRegex(text, rf'(?m)^ENV PATH=/usr/lib/llvm-{version}/bin:\$PATH$')

    def stand_in(self, name='docker', image_there=True, volume_there=True):
        """A program on PATH that records its arguments, a call a line."""
        bin_dir = self.tmp / 'bin'
        bin_dir.mkdir(exist_ok=True)
        log = self.tmp / 'calls'
        script = bin_dir / name
        script.write_text('#!/bin/sh\n'
                          f'echo "$*" >> "{log}"\n'
                          f'case "$1 $2" in "image inspect") exit {0 if image_there else 1} ;; '
                          f'"volume inspect") exit {0 if volume_there else 1} ;; esac\nexit 0\n')
        script.chmod(0o755)
        return log, dict(os.environ, PATH=f'{bin_dir}{os.pathsep}{os.environ["PATH"]}', W1700K_CONTAINER_ENGINE=name)

    @unittest.skipUnless(os.name == 'posix', 'the stand-in is a shell script')
    def test_asked_for_a_container_everything_runs_in_it(self):
        log, env = self.stand_in(image_there=False)
        result = subprocess.run([sys.executable, str(ROOT / 'build.py'), '--docker', '--jobs', '3', 'firmware', 'host'],
                                capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = log.read_text().splitlines()
        self.assertEqual(calls[0], f'image inspect {build.image_tag()}')
        self.assertEqual(calls[1], f'build -t {build.image_tag()} -f {build.DOCKERFILE} {build.DOCKERFILE.parent}')
        self.assertTrue(calls[2].startswith('run --rm --init '))
        self.assertTrue(calls[2].endswith(f'{build.image_tag()} python3 /src/build.py --inside --jobs 3 firmware host'))
        self.assertEqual(len(calls), 3, 'nothing was built here as well')

    @unittest.skipUnless(os.name == 'posix', 'the stand-in is a shell script')
    def test_an_image_that_is_there_is_not_made_again(self):
        log, env = self.stand_in()
        subprocess.run([sys.executable, str(ROOT / 'build.py'), '--docker', 'firmware'], capture_output=True, env=env, check=True)
        self.assertEqual([call.split()[0] for call in log.read_text().splitlines()], ['image', 'run'])

    @unittest.skipUnless(os.name == 'posix', 'the stand-in is a shell script')
    def test_a_container_that_fails_fails_the_build(self):
        log, env = self.stand_in()
        (self.tmp / 'bin/docker').write_text('#!/bin/sh\n[ "$1" = run ] && exit 7\nexit 0\n')
        result = subprocess.run([sys.executable, str(ROOT / 'build.py'), '--docker', 'host'], capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn('the build in the container failed', result.stderr)

    def test_which_targets_a_host_that_is_not_linux_hands_over(self):
        # as main() decides it: every compiled target (including firmware and dsp) and check
        # go to the container on non-Linux unless --native is explicitly passed.
        handed = {t for t in build.TARGETS if set(build.order([t])) & build.LINUX_ONLY}
        self.assertEqual(handed, {'toolchain', 'linux', 'sdr', 'firmware', 'dsp', 'rootfs', 'loader', 'images', 'dumper', 'restorer', 'host', 'sniffer', 'sigwatch', 'gps', 'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'wireguard', 'ism', 'soapyremote', 'hub', 'netd', 'mesh', 'tx', 'all', 'check'})
        self.assertEqual(set(build.TARGETS) - handed, {'sweep', 'bench', 'clean', 'distclean'})

    def test_no_container_program_is_said_plainly(self):
        env = dict(os.environ, PATH=str(self.tmp), W1700K_CONTAINER_ENGINE='',
                   DOCKER_CONFIG=str(self.tmp / 'no-docker'))
        result = subprocess.run([sys.executable, str(ROOT / 'build.py'), '--docker', 'host'], capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn('neither docker nor podman is here', result.stderr)

    def tree(self, files):
        base = Path(tempfile.mkdtemp(dir=self.tmp))
        for name, data in files.items():
            (base / name).parent.mkdir(parents=True, exist_ok=True)
            (base / name).write_bytes(data)
        return base

    def listing(self, base):
        return {p.relative_to(base).as_posix(): p.read_bytes() for p in base.rglob('*') if p.is_file()}

    def test_the_checkout_is_copied_in_without_what_is_built(self):
        source = self.tree({'build.py': b'top', 'host/stream/src/main.cpp': b'int main(){}', 'platform/build/downloads/big': b'x' * 10,
                            'host/stream/build/main.o': b'object', '.git/config': b'git', 'tests/__pycache__/a.pyc': b'c',
                            'out/old': b'o', 'docs/a b.md': b'spaces'})
        target = Path(tempfile.mkdtemp(dir=self.tmp))
        self.assertEqual(build.mirror(source, target), (3, 0))
        self.assertEqual(self.listing(target), {'build.py': b'top', 'host/stream/src/main.cpp': b'int main(){}', 'docs/a b.md': b'spaces'})
        # a second time nothing is copied; what the build made in the tree stays; what left the checkout goes
        (target / 'host/stream/build').mkdir()
        (target / 'host/stream/build/main.o').write_bytes(b'built in the container')
        (target / 'platform/build/buildroot').mkdir(parents=True)
        (target / 'platform/build/buildroot/stamp').write_bytes(b's')
        self.assertEqual(build.mirror(source, target), (0, 0))
        (source / 'docs/a b.md').unlink()
        (source / 'docs').rmdir()
        time.sleep(0.01)
        (source / 'build.py').write_bytes(b'changed')
        os.utime(source / 'build.py', (time.time() + 10, time.time() + 10))
        self.assertEqual(build.mirror(source, target), (1, 1))
        self.assertEqual(self.listing(target), {'build.py': b'changed', 'host/stream/src/main.cpp': b'int main(){}',
                                                'host/stream/build/main.o': b'built in the container',
                                                'platform/build/buildroot/stamp': b's'})
        self.assertFalse((target / 'docs').exists())

    def test_times_are_kept_so_that_nothing_is_built_twice(self):
        source = self.tree({'a.c': b'int a;'})
        os.utime(source / 'a.c', (1_600_000_000, 1_600_000_000))
        target = Path(tempfile.mkdtemp(dir=self.tmp))
        build.mirror(source, target)
        self.assertEqual(int((target / 'a.c').stat().st_mtime), 1_600_000_000)
        # same-size edit with the same mtime must still be mirrored
        (source / 'a.c').write_bytes(b'int b;')
        os.utime(source / 'a.c', (1_600_000_000, 1_600_000_000))
        self.assertEqual(build.mirror(source, target), (1, 0))
        self.assertEqual((target / 'a.c').read_bytes(), b'int b;')

    @unittest.skipUnless(os.name == 'posix', 'file modes are a POSIX matter')
    def test_programs_stay_programs(self):
        source = self.tree({'init/install': b'#!/usr/bin/env python3\n', 'README.md': b'text'})
        (source / 'init/install').chmod(0o755)
        (source / 'README.md').chmod(0o644)
        target = Path(tempfile.mkdtemp(dir=self.tmp))
        build.mirror(source, target)
        self.assertEqual([(target / name).stat().st_mode & 0o777 for name in ('init/install', 'README.md')], [0o755, 0o644])
        (source / 'README.md').chmod(0o755)             # a mode alone that changed is carried over too
        self.assertEqual(build.mirror(source, target), (0, 0))
        self.assertEqual((target / 'README.md').stat().st_mode & 0o777, 0o755)

    def test_what_was_built_comes_back_to_where_a_build_here_leaves_it(self):
        built = self.tree({'platform/build/images/system.fit': b'fit', 'platform/build/images/sub/root.img': b'root',
                           'platform/build/downloads/linux.tar': b'not wanted', 'firmware/build/w1700k_wm.bin': b'wm',
                           'host/stream/build/w1700k-stream': b'elf', 'host/stream/build/main.o': b'object',
                           'kernel/w1700k_sdr/build/w1700k_sdr.ko': b'ko', 'tests/build/report.html': b'<html>',
                           'tests/build/harness': b'not wanted'})
        (built / 'host/stream/build/w1700k-stream').chmod(0o755)
        checkout = Path(tempfile.mkdtemp(dir=self.tmp))
        files = build.export(built, checkout)
        self.assertEqual(self.listing(checkout), {'platform/build/images/system.fit': b'fit', 'platform/build/images/sub/root.img': b'root',
                                                  'firmware/build/w1700k_wm.bin': b'wm', 'host/stream/build/w1700k-stream': b'elf',
                                                  'kernel/w1700k_sdr/build/w1700k_sdr.ko': b'ko', 'tests/build/report.html': b'<html>'})
        self.assertEqual(len(files), 6)
        if os.name == 'posix':
            self.assertTrue(os.access(checkout / 'host/stream/build/w1700k-stream', os.X_OK))


@unittest.skipUnless(cbuild.have(cbuild.tool('CC', 'cc')), 'needs a C compiler')
class FirmwareCompilerTest(unittest.TestCase):
    """firmware/build.py with a clang that is too old to build the firmware, as Debian 12's own
    is: it says so, and what is needed, before anything is compiled."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def clang(self, body):
        """A stand-in `clang`, first on PATH."""
        (self.tmp / 'bin').mkdir(exist_ok=True)
        path = self.tmp / 'bin/clang'
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o755)
        return dict(os.environ, PATH=f'{self.tmp / "bin"}{os.pathsep}{os.environ["PATH"]}')

    def run_build(self, env):
        return subprocess.run([sys.executable, str(ROOT / 'firmware/build.py'), '--out', str(self.tmp / 'out')],
                              capture_output=True, text=True, env=env)

    @unittest.skipIf(sys.platform == 'win32', 'the stand-in compiler is a shell script')
    def test_a_clang_that_does_not_know_the_architecture_is_named_with_what_is_needed(self):
        # as clang 14 to 16 answer
        old = self.clang('case "$*" in *--version*) echo "Debian clang version 14.0.6"; exit 0;; esac\n'
                         'echo "clang: error: invalid arch name \'rv32ima_zicsr\', unsupported standard user-level '
                         'extension \'zicsr\'" >&2\nexit 1\n')
        old['W1700K_NO_ZIG'] = '1'
        result = self.run_build(old)
        self.assertEqual(result.returncode, 1)
        self.assertIn('the firmware needs clang 17 or newer, with its RISC-V target', result.stderr)
        self.assertIn('(Debian clang version 14.0.6) does not compile for rv32ima_zicsr', result.stderr)
        self.assertIn("unsupported standard user-level extension 'zicsr'", result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertEqual(list((self.tmp / 'out').glob('*.bin')), [], 'nothing was built')

    @unittest.skipUnless(shutil.which('clang'), 'needs clang')
    def test_the_clang_that_is_here_is_asked_what_the_builds_will_ask_of_it(self):
        targets_probe = subprocess.run(['clang', '--print-targets'], capture_output=True, text=True)
        if 'riscv32' not in (targets_probe.stdout + targets_probe.stderr).lower():
            self.skipTest('host clang lacks riscv32 target (use `uv run build.py check` with Docker on macOS/Windows)')
        firmware_build = load('firmware_build_script', ROOT / 'firmware/build.py')
        self.assertEqual({march for march, _ in firmware_build.ARCHITECTURES},
                         {flag.split('=')[1] for flags in (firmware_build.own.blob.CFLAGS, firmware_build.own.DSP_CFLAGS)
                          for flag in flags if flag.startswith('-march=')})
        firmware_build.check_clang()        # the one the tests' own firmware is built with: nothing to say


class CompileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-cbuild-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / 'a.c').write_text('#include "a.h"\nint main(void) { return VALUE; }\n')
        (self.tmp / 'a.h').write_text('#define VALUE 3\n')
        self.cc = cbuild.tool('CC', 'cc')

    def make(self, flags=()):
        return cbuild.program(self.cc, [f'-I{self.tmp}', *flags], [self.tmp / 'a.c'], self.tmp / 'out/a')

    def test_only_what_changed_is_built_again(self):
        self.assertTrue(self.make())
        self.assertEqual(subprocess.run([str(self.tmp / 'out/a')]).returncode, 3)
        self.assertFalse(self.make(), 'nothing changed')
        # (what was built is made ten seconds older, whatever the filesystem's clock counts in)
        for path in (self.tmp / 'out').rglob('*'):
            if path.is_file():
                os.utime(path, (time.time() - 10, time.time() - 10))
        (self.tmp / 'a.h').write_text('#define VALUE 4\n')
        self.assertTrue(self.make(), 'a header it includes changed')
        self.assertEqual(subprocess.run([str(self.tmp / 'out/a')]).returncode, 4)
        self.assertFalse(self.make())
        self.assertTrue(self.make(['-DOTHER']), 'its options changed')
        self.assertFalse(self.make(['-DOTHER']))

    def test_what_the_compiler_says_is_passed_on(self):
        (self.tmp / 'a.c').write_text('int main(void) { return undeclared; }\n')
        with self.assertRaisesRegex(cbuild.BuildFailed, 'undeclared'):
            self.make()
        self.assertFalse((self.tmp / 'out/a').exists())

    def test_options_a_compiler_does_not_have_are_passed_over(self):
        picked = cbuild.first_accepted(self.cc, [['--no-such-option-anywhere'], ['-O1'], []])
        self.assertEqual(picked, ['-O1'])
        self.assertEqual(cbuild.first_accepted(self.cc, [['--no-such-option-anywhere'], []]), [])

    def test_dependency_files(self):
        dep = self.tmp / 'x.d'
        dep.write_text('out/a.o: src/a.c \\\n include/b.h with\\ space.h\n\ninclude/b.h:\n')
        self.assertEqual(cbuild._dependencies(dep), ['src/a.c', 'include/b.h', 'with space.h'])
        dep.write_text('C:\\out\\a.o: C:\\src\\a.c D:\\inc\\b.h\n')
        self.assertEqual(cbuild._dependencies(dep), ['C:\\src\\a.c', 'D:\\inc\\b.h'])
        self.assertIsNone(cbuild._dependencies(self.tmp / 'absent.d'))

    def test_jobs(self):
        saved = os.environ.get('JOBS')
        try:
            os.environ['JOBS'] = '3'
            self.assertEqual(cbuild.jobs(), 3)
            os.environ['JOBS'] = 'many'
            self.assertGreaterEqual(cbuild.jobs(), 1)
        finally:
            os.environ.pop('JOBS', None) if saved is None else os.environ.__setitem__('JOBS', saved)


class HostBuildTest(unittest.TestCase):
    def test_the_page_is_compiled_in_as_it_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'index.html').write_bytes(b'<p>\x00\xff</p>' * 5)
            (Path(tmp) / 'app.js').write_bytes(b'')
            (Path(tmp) / 'sub').mkdir()
            text = host_build_script.web_assets(tmp)
        self.assertIn('#include "web.h"', text)
        self.assertIn('{"/app.js", file0, 0},', text)
        self.assertIn('{"/index.html", file1, 45},', text)
        self.assertIn('const size_t kWebFileCount = 2;', text)
        octets = re.search(r'file1\[\] = \{\n(.*?)\n0\};', text, re.S).group(1)
        self.assertEqual(bytes(int(v, 16) for v in re.findall(r'0x([0-9a-f]{2}),', octets)), b'<p>\x00\xff</p>' * 5)

    def test_the_real_page_is_what_the_server_was_built_with(self):
        generated = ROOT / 'host/spectrum/build/web_assets.cpp'
        if not generated.is_file():
            self.skipTest('the spectrum server is not built (uv run host/build.py spectrum)')
        self.assertEqual(generated.read_text(encoding='utf-8'), host_build_script.web_assets(ROOT / 'host/spectrum/web'))

    def test_what_it_builds_and_what_it_leaves_out(self):
        self.assertEqual(host_build_script.PROGRAMS, ('stream', 'spectrum', 'recv', 'soapy'))
        result = subprocess.run([sys.executable, str(ROOT / 'host/build.py'), 'nothing'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)

    def test_the_units_programs_are_the_ones_its_root_installs(self):
        rootfs = (ROOT / 'platform/rootfs/build.py').read_text(encoding='utf-8')
        for name in [*sdr.SDR_CLIENTS.values(), *sdr.UNIT_PROGRAMS.values()]:
            self.assertIn(f"'{name}'", rootfs, name)
        for source in [*sdr.SDR_CLIENTS, *sdr.UNIT_PROGRAMS]:
            self.assertTrue((ROOT / 'kernel/w1700k_sdr' / f'{source}.c').is_file(), source)
        self.assertIn("'services/sniffer/build/unit/w1700k-sniffd'", rootfs)
        self.assertIn("'services/elrs/build/unit/w1700k-elrsd'", rootfs)
        self.assertIn("'services/esb/build/unit/w1700k-esbd'", rootfs)
        self.assertIn("'services/esb-video/build/unit/w1700k-esb-videod'", rootfs)
        self.assertIn("'services/droneid/build/unit/w1700k-droneidd'", rootfs)
        self.assertIn("'services/hub/build/unit/w1700k-hubd'", rootfs)
        self.assertIn("'services/hub/build/unit/w1700k-sdrd'", rootfs)

    def test_host_build_delegates_to_docker_on_non_linux_and_respects_native(self):
        from unittest import mock

        # Non-Linux hosts automatically delegate to Docker, forwarding args.programs verbatim.
        for host_os in ('Darwin', 'Windows'):
            for argv, expected in ((['soapy'], ['soapy']), ([], [])):
                with mock.patch.object(host_build_script.platform, 'system', return_value=host_os), \
                     mock.patch.object(host_build_script, '_in_container', return_value=0) as m_cont, \
                     mock.patch.dict(host_build_script.BUILDERS, {'soapy': mock.MagicMock()}, clear=False):
                    rc = host_build_script.main(argv)
                self.assertEqual(rc, 0, f'{host_os} {argv}')
                m_cont.assert_called_once_with(expected)

        # --docker forces delegation on Linux too.
        with mock.patch.object(host_build_script.platform, 'system', return_value='Linux'), \
             mock.patch.object(host_build_script, '_in_container', return_value=0) as m_cont:
            rc = host_build_script.main(['--docker', 'soapy'])
        self.assertEqual(rc, 0)
        m_cont.assert_called_once_with(['soapy'])

        # --native bypasses Docker on macOS and runs the requested builder locally.
        fake_soapy = mock.MagicMock(return_value=ROOT / 'host/soapy/build/libw1700kSupport.so')
        with mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'), \
             mock.patch.object(host_build_script, '_in_container') as m_cont, \
             mock.patch.dict(host_build_script.BUILDERS, {'soapy': fake_soapy}, clear=False):
            rc = host_build_script.main(['--native', 'soapy'])
        self.assertEqual(rc, 0)
        m_cont.assert_not_called()
        fake_soapy.assert_called_once_with(install=False)

        # _rt_libs() omits -lrt on Darwin and includes it on Linux.
        with mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'):
            self.assertEqual(host_build_script._rt_libs(), [])
        with mock.patch.object(host_build_script.platform, 'system', return_value='Linux'):
            self.assertEqual(host_build_script._rt_libs(), ['-lrt'])

        # --docker and --native are mutually exclusive.
        result = subprocess.run([sys.executable, str(ROOT / 'host/build.py'), '--docker', '--native', 'soapy'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)

        # Missing container engine fails closed on Darwin without falling back to a local build.
        fake_bmod = mock.MagicMock()
        fake_bmod.Failed = build.Failed
        fake_bmod.engine.side_effect = build.Failed('neither docker nor podman is here')
        fake_soapy.reset_mock()
        with mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'), \
             mock.patch.object(host_build_script, '_load_build_mod', return_value=fake_bmod), \
             mock.patch.dict(host_build_script.BUILDERS, {'soapy': fake_soapy}, clear=False):
            rc = host_build_script.main(['soapy'])
        self.assertEqual(rc, 1)
        fake_soapy.assert_not_called()

    def test_host_build_install_refused_in_docker_and_allowed_with_native(self):
        import io
        from unittest import mock

        for host_os, argv in (('Darwin', ['--install', 'soapy']),
                              ('Windows', ['--install']),
                              ('Linux', ['--docker', '--install', 'soapy'])):
            stderr = io.StringIO()
            with mock.patch.object(host_build_script.platform, 'system', return_value=host_os), \
                 mock.patch.object(host_build_script, '_in_container') as m_cont, \
                 mock.patch.object(sys, 'stderr', stderr):
                rc = host_build_script.main(argv)
            self.assertEqual(rc, 1, f'{host_os} {argv}')
            self.assertIn('--install', stderr.getvalue())
            self.assertIn('--native --install', stderr.getvalue())
            m_cont.assert_not_called()

        # --native --install runs locally even on Darwin.
        fake_soapy = mock.MagicMock(return_value=ROOT / 'host/soapy/build/libw1700kSupport.so')
        with mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'), \
             mock.patch.object(host_build_script, '_in_container') as m_cont, \
             mock.patch.dict(host_build_script.BUILDERS, {'soapy': fake_soapy}, clear=False):
            rc = host_build_script.main(['--native', '--install', 'soapy'])
        self.assertEqual(rc, 0)
        m_cont.assert_not_called()
        fake_soapy.assert_called_once_with(install=True)

        # --inside --install is rejected by CLI parser.
        result = subprocess.run([sys.executable, str(ROOT / 'host/build.py'), '--inside', '--install', 'soapy'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)

    def test_host_build_clean_delegates_when_volume_exists_and_skips_mirror_inside(self):
        from unittest import mock

        # On Darwin with engine + existing volume: clean container first, then host checkout.
        events = []
        fake_bmod = mock.MagicMock()
        fake_bmod.Failed = build.Failed
        fake_bmod._find_engine.return_value = 'docker'
        fake_bmod.volume_exists.return_value = True
        with mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'), \
             mock.patch.object(host_build_script, '_load_build_mod', return_value=fake_bmod), \
             mock.patch.object(host_build_script, '_in_container',
                               side_effect=lambda progs, clean_only=False, tool=None: events.append(('container', list(progs), clean_only, tool)) or 0), \
             mock.patch.object(host_build_script, 'clean',
                               side_effect=lambda names: events.append(('host', list(names)))):
            rc = host_build_script.main(['--clean', 'soapy'])
        self.assertEqual(rc, 0)
        self.assertEqual(events, [
            ('container', ['soapy'], True, 'docker'),
            ('host', ['soapy']),
        ])

        # On Darwin with no Docker installed: clean host checkout gracefully without failing.
        events.clear()
        fake_bmod._find_engine.return_value = None
        with mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'), \
             mock.patch.object(host_build_script, '_load_build_mod', return_value=fake_bmod), \
             mock.patch.object(host_build_script, '_in_container') as m_cont, \
             mock.patch.object(host_build_script, 'clean',
                               side_effect=lambda names: events.append(('host', list(names)))):
            rc = host_build_script.main(['--clean', 'soapy'])
        self.assertEqual(rc, 0)
        m_cont.assert_not_called()
        self.assertEqual(events, [('host', ['soapy'])])

        # With explicit --docker --clean and no engine: fail closed.
        fake_bmod.engine.side_effect = build.Failed('neither docker nor podman is here')
        with mock.patch.object(host_build_script.platform, 'system', return_value='Linux'), \
             mock.patch.object(host_build_script, '_load_build_mod', return_value=fake_bmod), \
             mock.patch.object(host_build_script, 'clean') as m_clean:
            rc = host_build_script.main(['--docker', '--clean', 'soapy'])
        self.assertEqual(rc, 1)
        m_clean.assert_not_called()

        # --native --clean on Darwin skips container lookup completely.
        events.clear()
        with mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'), \
             mock.patch.object(host_build_script, '_load_build_mod') as m_load, \
             mock.patch.object(host_build_script, 'clean',
                               side_effect=lambda names: events.append(('host', list(names)))):
            rc = host_build_script.main(['--native', '--clean', 'recv'])
        self.assertEqual(rc, 0)
        m_load.assert_not_called()
        self.assertEqual(events, [('host', ['recv'])])

        # _inside(..., clean_only=True) removes only the requested build dir and never calls mirror/export.
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / 'work'
            soapy_dir = work / 'src/host/soapy/build'
            recv_dir = work / 'src/host/recv/build'
            soapy_dir.mkdir(parents=True)
            recv_dir.mkdir(parents=True)
            (soapy_dir / 'libw1700kSupport.so').write_bytes(b'so')
            (recv_dir / 'sdr-recv').write_bytes(b'bin')
            fake_inside_bmod = mock.MagicMock()
            fake_inside_bmod.INSIDE_WORK = str(work)
            with mock.patch.object(host_build_script, '_load_build_mod', return_value=fake_inside_bmod):
                rc = host_build_script._inside(['soapy'], clean_only=True)
            self.assertEqual(rc, 0)
            self.assertFalse(soapy_dir.exists())
            self.assertTrue(recv_dir.exists())
            fake_inside_bmod.mirror.assert_not_called()
            fake_inside_bmod.export.assert_not_called()

    def test_host_build_container_command_inside_export_and_soapy_handling(self):
        from unittest import mock

        # container_command env forwarding: omits CC/CXX on Darwin, forwards bare CC/CXX on Linux.
        env = {'JOBS': '4', 'CXXFLAGS': '-O2', 'WARNINGS': '-Wall',
               'CC': '/opt/homebrew/bin/clang', 'CXX': '/opt/homebrew/bin/clang++'}
        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(host_build_script.platform, 'system', return_value='Darwin'):
            cmd_mac = host_build_script.container_command(build, 'docker', 'img:1', ['soapy'], False)
        self.assertIn(f'{ROOT}:/src', cmd_mac)
        self.assertIn(f'{build.VOLUME}:/work', cmd_mac)
        self.assertIn('JOBS', cmd_mac)
        self.assertIn('CXXFLAGS', cmd_mac)
        self.assertNotIn('CC', cmd_mac)
        self.assertNotIn('CXX', cmd_mac)
        self.assertEqual(cmd_mac[-4:], ['python3', '/src/host/build.py', '--inside', 'soapy'])

        with mock.patch.dict(os.environ, {'CC': 'gcc', 'CXX': 'g++'}, clear=False), \
             mock.patch.object(host_build_script.platform, 'system', return_value='Linux'):
            cmd_linux = host_build_script.container_command(build, 'docker', 'img:1', [], True, clean_only=True)
        self.assertIn('-t', cmd_linux)
        self.assertIn('CC', cmd_linux)
        self.assertIn('CXX', cmd_linux)
        self.assertEqual(cmd_linux[-4:], ['python3', '/src/host/build.py', '--inside', '--clean'])

        # _inside exports only requested program artifacts (e.g. soapy only vs all).
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / 'work'
            src = Path(tmp) / 'src'
            fake_bmod = mock.MagicMock()
            fake_bmod.INSIDE_WORK = str(work)
            fake_bmod.INSIDE_SOURCE = str(src)
            fake_bmod.mirror.return_value = (1, 0)
            fake_bmod.export.return_value = [Path('host/soapy/build/libw1700kSupport.so')]
            with mock.patch.object(host_build_script, '_load_build_mod', return_value=fake_bmod), \
                 mock.patch.object(host_build_script.subprocess, 'run',
                                   return_value=subprocess.CompletedProcess(['python3'], 0)) as m_run:
                rc = host_build_script._inside(['soapy'])
            self.assertEqual(rc, 0)
            self.assertEqual(m_run.call_args[0][0][-2:], ['--native', 'soapy'])
            fake_bmod.export.assert_called_once_with(
                work / 'src', str(src), artifacts=(host_build_script.HOST_ARTIFACTS['soapy'],)
            )

        # Implicit soapy is skipped when headers are absent; explicit soapy still runs its builder.
        calls = []
        fake_builders = {
            name: (lambda n: lambda install=False: (calls.append((n, install)), ROOT / f'host/{n}/build/{n}')[1])(name)
            for name in host_build_script.PROGRAMS
        }
        with mock.patch.object(host_build_script.platform, 'system', return_value='Linux'), \
             mock.patch.object(host_build_script, 'soapy_available', return_value=False), \
             mock.patch.dict(host_build_script.BUILDERS, fake_builders, clear=True):
            self.assertEqual(host_build_script.main(['--native']), 0)
            self.assertEqual([n for n, _ in calls], ['stream', 'spectrum', 'recv'])
            calls.clear()
            self.assertEqual(host_build_script.main(['--native', 'soapy']), 0)
            self.assertEqual([n for n, _ in calls], ['soapy'])

        # Stand-in docker binary end-to-end check for `host/build.py --docker soapy`.
        if os.name == 'posix':
            with tempfile.TemporaryDirectory() as tmp:
                bin_dir = Path(tmp) / 'bin'
                bin_dir.mkdir()
                log = Path(tmp) / 'calls'
                script = bin_dir / 'docker'
                script.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\nexit 0\n', encoding='utf-8')
                script.chmod(0o755)
                sub_env = dict(os.environ, PATH=f'{bin_dir}{os.pathsep}{os.environ["PATH"]}',
                               W1700K_CONTAINER_ENGINE='docker')
                res = subprocess.run([sys.executable, str(ROOT / 'host/build.py'), '--docker', 'soapy'],
                                     capture_output=True, text=True, env=sub_env)
                self.assertEqual(res.returncode, 0, res.stderr)
                logged = log.read_text(encoding='utf-8').splitlines()
                self.assertEqual(logged[0], f'image inspect {build.image_tag()}')
                self.assertTrue(logged[1].startswith('run --rm --init '))
                self.assertTrue(logged[1].endswith(f'{build.image_tag()} python3 /src/host/build.py --inside soapy'))


class CrossPlatformBuildFixesTest(unittest.TestCase):
    """Cross-platform regressions fixed across build.py, cbuild.py, firmware/, services/, host/, platform/."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-xplat-'))
        self.addCleanup(cbuild.rmtree, self.tmp)

    def test_mirror_handles_file_directory_type_switches(self):
        src = self.tmp / 'src'
        dst = self.tmp / 'dst'
        (src / 'item').mkdir(parents=True)
        (src / 'item/a.txt').write_bytes(b'hello')
        (dst / 'item').parent.mkdir(parents=True, exist_ok=True)
        (dst / 'item').write_bytes(b'was-a-file')
        build.mirror(src, dst)
        self.assertTrue((dst / 'item/a.txt').is_file())
        self.assertEqual((dst / 'item/a.txt').read_bytes(), b'hello')

        # Switch back: directory in dst becomes a regular file in src.
        cbuild.rmtree(src / 'item')
        (src / 'item').write_bytes(b'now-a-file')
        build.mirror(src, dst)
        self.assertTrue((dst / 'item').is_file())
        self.assertEqual((dst / 'item').read_bytes(), b'now-a-file')

    def test_rmtree_removes_readonly_files_and_dirs(self):
        sys.path.insert(0, str(ROOT / 'platform'))
        import buildlib
        for idx, fn in enumerate((build._rmtree, cbuild.rmtree, buildlib.rmtree)):
            d = self.tmp / f'ro_{idx}'
            sub = d / 'locked_dir'
            sub.mkdir(parents=True)
            f = sub / 'pack.idx'
            f.write_bytes(b'readonly')
            f.chmod(0o444)
            sub.chmod(0o555)
            fn(d)
            self.assertFalse(d.exists(), f'{fn} failed on 0o555 parent dir')

    def test_export_tolerates_copymode_eperm(self):
        from unittest import mock
        built = self.tmp / 'built'
        checkout = self.tmp / 'checkout'
        (built / 'firmware/build').mkdir(parents=True)
        (built / 'firmware/build/a.bin').write_bytes(b'abc')
        with mock.patch.object(build.shutil, 'copymode', side_effect=PermissionError(1, 'EPERM')):
            copied = build.export(built, checkout)
        self.assertEqual(len(copied), 1)
        self.assertEqual((checkout / 'firmware/build/a.bin').read_bytes(), b'abc')

    def test_container_command_env_and_rootless_podman(self):
        from unittest import mock
        env = {'LDFLAGS': '-Wl,-s', 'LDLIBS': '-lm', 'W1700K_OPENWRT_GIT': 'file:///mirror',
               'CC': 'C:\\LLVM\\bin\\clang.exe', 'CXX': 'C:\\LLVM\\bin\\clang++.exe'}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(build.platform, 'system', return_value='Windows'):
            cmd = build.container_command('podman', ['host'], None, False, posix_user='1001:1001', userns='keep-id')
        self.assertIn('--userns=keep-id', cmd)
        self.assertEqual(cmd[cmd.index('--user') + 1], '1001:1001')
        self.assertIn('LDFLAGS', cmd)
        self.assertIn('LDLIBS', cmd)
        self.assertIn('W1700K_OPENWRT_GIT', cmd)
        self.assertNotIn('CC', cmd)
        self.assertNotIn('CXX', cmd)

        # On Linux: omit host-only absolute CC and whitespace-only CXX, forward bare compiler names
        with mock.patch.dict(os.environ, {'CC': '/opt/custom/bin/gcc', 'CXX': '   '}, clear=False), \
                mock.patch.object(build.platform, 'system', return_value='Linux'):
            cmd_abs = build.container_command('docker', ['host'], None, False)
        self.assertNotIn('CC', cmd_abs)
        self.assertNotIn('CXX', cmd_abs)
        with mock.patch.dict(os.environ, {'CC': 'gcc', 'CXX': 'g++'}, clear=False), \
                mock.patch.object(build.platform, 'system', return_value='Linux'):
            cmd_bare = build.container_command('docker', ['host'], None, False)
        self.assertIn('CC', cmd_bare)
        self.assertIn('CXX', cmd_bare)

    def test_cbuild_windows_split_words_exe_and_darwin_gc_sections(self):
        from unittest import mock
        with mock.patch.object(cbuild.os, 'name', 'nt'):
            parts = cbuild._split_words(r'"C:\Program Files\LLVM\bin\clang.exe" -O2 -DNAME="x"')
            self.assertEqual(parts, [r'C:\Program Files\LLVM\bin\clang.exe', '-O2', '-DNAME="x"'])
        with mock.patch.object(cbuild.sys, 'platform', 'win32'):
            self.assertEqual(cbuild.exe_name('w1700k-sniffd', 'host'), 'w1700k-sniffd.exe')
            self.assertEqual(cbuild.exe_name('w1700k-sniffd', 'unit'), 'w1700k-sniffd')
            self.assertTrue(cbuild._is_windows_native_exe(['clang'], ['-O2'], Path('out/a')))
            self.assertFalse(cbuild._is_windows_native_exe(['zig', 'cc', '-target', 'aarch64-linux-musl'], [], Path('out/a')))
            self.assertFalse(cbuild._is_windows_native_exe(['clang'], ['-shared'], Path('out/libx')))
        with mock.patch.object(cbuild.sys, 'platform', 'darwin'):
            self.assertEqual(cbuild.gc_sections_ldflags('host'), ['-Wl,-dead_strip'])
            self.assertEqual(cbuild.gc_sections_ldflags('unit'), ['-Wl,--gc-sections'])

    def test_radar_o2_flag_ordering_consistent_for_gcc_and_zig(self):
        from unittest import mock
        radar_build = load('radar_build_script', ROOT / 'services/radar/build.py')
        with mock.patch.object(cbuild, 'have', return_value=False), \
                mock.patch.object(cbuild.shutil, 'which', return_value='/usr/bin/zig'):
            comp, extra = cbuild.cross_compiler(radar_build.CROSS_DEFAULT, radar_build.UNIT_CFLAGS,
                                                extra_unit_cflags=radar_build.UNIT_EXTRA_CFLAGS)
        self.assertIn('-mcpu=cortex_a53', comp)
        self.assertNotIn('-O2', comp)
        self.assertEqual(extra, ['-O2'])
        flags = [*radar_build.CFLAGS, *extra]
        self.assertGreater(flags.index('-O2'), flags.index('-Os'))

    def test_host_destdir_prefix_without_leading_slash(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {'DESTDIR': '/stage', 'PREFIX': 'usr/local', 'MODULE_DIR': 'opt/soapy'}, clear=False):
            self.assertEqual(host_build_script._prefix(), Path('/stage/usr/local'))
            self.assertEqual(host_build_script.soapy_module_dir(), Path('/stage/opt/soapy'))

    def test_esb_video_c11_web_assets_and_flags(self):
        esb_video = load('esb_video_build_script', ROOT / 'services/esb-video/build.py')
        html = self.tmp / 'index.html'
        html.write_text('<!doctype html><html>ok</html>\n', encoding='utf-8')
        generated = esb_video.web_assets(html)
        self.assertIn('const unsigned char esbv_web_index_html[]', generated)
        self.assertIn(f'const size_t esbv_web_index_html_len = {len(html.read_bytes())};', generated)
        self.assertIn('-Os', esb_video.CFLAGS)
        self.assertIn('-Werror', esb_video.CFLAGS)
        self.assertEqual(esb_video.UNIT_CFLAGS, ('-mcpu=cortex-a53',))

    def test_toolchain_falls_back_to_zig_when_system_clang_cannot_compile_rv32(self):
        from unittest import mock
        sys.path.insert(0, str(ROOT / 'firmware'))
        import toolchain
        with mock.patch.object(toolchain.shutil, 'which', side_effect=lambda name: f'/fake/{name}'), \
                mock.patch.object(toolchain, 'probe_clang', return_value=('rv32ima_zicsr', 'Apple clang 15', 'unsupported')), \
                mock.patch.object(toolchain, '_zig_prefix', return_value=['/fake/zig']):
            tools = toolchain.find_tools(('clang', 'ld.lld', 'llvm-objcopy'))
        self.assertTrue(tools['zig'])
        self.assertEqual(tools['clang'], ['/fake/zig', 'cc'])

    def test_platform_buildlib_jobs_and_posix_dts_paths(self):
        from unittest import mock
        sys.path.insert(0, str(ROOT / 'platform'))
        import buildlib
        import uboot
        import images
        with mock.patch.dict(os.environ, {'JOBS': ''}, clear=False):
            self.assertGreaterEqual(int(buildlib.jobs()), 1)
        with mock.patch.dict(os.environ, {'JOBS': 'invalid'}, clear=False):
            self.assertGreaterEqual(int(buildlib.jobs()), 1)
        fit_its = uboot.stock_fit('desc', 'node', Path('a/b/c.bin'), 'none', Path('d/e.dtb'))
        self.assertIn('/incbin/("a/b/c.bin")', fit_its)
        linux_its = images.linux_fit('desc', Path('k/Image'), Path('k/b.dtb'), Path('k/initrd'))
        self.assertIn('/incbin/("k/Image")', linux_its)

    def test_ci_report_writes_utf8_summary(self):
        ci_report = load('ci_report_script', ROOT / 'tools/ci_report.py')
        report_json = self.tmp / 'report.json'
        report_json.write_text('{"total":1,"seconds":1.0,"counts":{"passed":1},"modules":[{"name":"m","counts":{"passed":1},"tests":[{"group":"G","name":"t","outcome":"passed"}],"seconds":0.1,"about":"ok"}]}', encoding='utf-8')
        log_file = self.tmp / 'run.log'
        log_file.write_text('ok\n', encoding='utf-8')
        summary_file = self.tmp / 'summary.md'
        from unittest import mock
        with mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary_file)}, clear=False), \
                mock.patch('builtins.print'):
            rc = ci_report.main(['ci_report.py', str(log_file), str(report_json)])
        self.assertEqual(rc, 0)
        raw = summary_file.read_bytes()
        self.assertIn('✅'.encode('utf-8'), raw)
        self.assertNotIn(b'\r\n', raw)

    def test_windows_and_macos_docker_forwarding_profile_packages_tx(self):
        from unittest import mock

        # 1. container_command forwards --profile, --packages, --exclude-packages, --with-tx, --jobs
        cmd = build.container_command(
            'docker', ['sdr', 'rootfs', 'images'], 6, False,
            with_tx=True, profile='full', packages=['base,hub'], exclude_packages=['radar'],
        )
        at = cmd.index(build.image_tag())
        self.assertEqual(
            cmd[at + 1:],
            [
                'python3', '/src/build.py', '--inside',
                '--jobs', '6', '--with-tx',
                '--profile', 'full',
                '--packages', 'base,hub',
                '--exclude-packages', 'radar',
                'sdr', 'rootfs', 'images',
            ],
        )

        # 2. All 21 packages/profiles resolve cleanly in build.py and SERVICE_TARGETS covers 'ism'
        self.assertIn('ism', build.SERVICE_TARGETS)
        minimal_order = build.order(['all'], selected_service_targets=('hub', 'netd'))
        self.assertNotIn('ism', minimal_order)
        self.assertNotIn('sniffer', minimal_order)
        self.assertIn('hub', minimal_order)
        self.assertIn('netd', minimal_order)

        # 3. ARTIFACTS covers every built unit artifact declared in services/manifest.json
        pm = build._load_pkg_manager()
        mf = pm.load_manifest()
        exported = {
            f'{d}/{n}' for d, names in build.ARTIFACTS if names is not None for n in names
        }
        for pkg in mf.packages.values():
            for art in pkg.built_artifacts:
                self.assertIn(art, exported, f'build.py ARTIFACTS missing {art} for package {pkg.id}')

        # 4. On mocked Windows & macOS, build.main forwards profile/packages/with_tx to in_container
        for host_os in ('Windows', 'Darwin'):
            with mock.patch.object(build.platform, 'system', return_value=host_os), \
                 mock.patch.object(build, 'in_container') as m_cont, \
                 mock.patch.object(build, 'build') as m_local:
                rc = build.main(['--profile', 'counter-uas', '--without-tx', '--jobs', '4', 'images'])
            self.assertEqual(rc, 0)
            m_local.assert_not_called()
            m_cont.assert_called_once_with(
                ['images'], 4, with_tx=False,
                packages=None, exclude_packages=None, profile='counter-uas',
                without_tx=True,
            )

            with mock.patch.object(build.platform, 'system', return_value=host_os), \
                 mock.patch.object(build, 'in_container') as m_cont, \
                 mock.patch.object(build, 'build') as m_local:
                rc = build.main(['--packages', 'base,hub,ism', '--without-tx', 'all'])
            self.assertEqual(rc, 0)
            m_local.assert_not_called()
            m_cont.assert_called_once_with(
                ['all'], None, with_tx=False,
                packages=['base,hub,ism'], exclude_packages=None, profile=None,
                without_tx=True,
            )

        # 5. Regression: --profile full --without-tx forwards --without-tx into container and resolves cleanly inside --inside
        cmd_no_tx = build.container_command(
            'docker', ['images'], None, False,
            with_tx=False, without_tx=True, profile='full',
        )
        at_nt = cmd_no_tx.index(build.image_tag())
        self.assertEqual(
            cmd_no_tx[at_nt + 1:],
            ['python3', '/src/build.py', '--inside', '--without-tx', '--profile', 'full', 'images'],
        )
        with mock.patch.object(build.platform, 'system', return_value='Windows'), \
             mock.patch.object(build, 'in_container') as m_cont, \
             mock.patch.object(build, 'build') as m_local:
            rc = build.main(['--without-tx', '--profile', 'full', 'images'])
        self.assertEqual(rc, 0)
        m_local.assert_not_called()
        m_cont.assert_called_once_with(
            ['images'], None, with_tx=False,
            packages=None, exclude_packages=None, profile='full',
            without_tx=True,
        )
        # Inside container: receiving --inside --without-tx --profile full images must NOT fail on tx!
        with mock.patch.object(build, 'inside') as m_inside:
            rc_inside = build.main(['--inside', '--without-tx', '--profile', 'full', 'images'])
        self.assertEqual(rc_inside, 0)
        m_inside.assert_called_once_with(
            ['images'], None, with_tx=False,
            packages=None, exclude_packages=None, profile='full',
        )

    def test_non_linux_firmware_dsp_and_check_delegate_to_docker_and_fail_closed(self):
        from unittest import mock

        # On macOS/Windows, firmware, dsp, and check unconditionally route into Docker
        # (never bypassing via host clang/zig or silently falling back when Docker is absent).
        for host_os in ('Darwin', 'Windows'):
            for target in ('firmware', 'dsp', 'check'):
                with mock.patch.object(build.platform, 'system', return_value=host_os), \
                     mock.patch.object(build, 'in_container') as m_cont, \
                     mock.patch.object(build, 'build') as m_local:
                    rc = build.main([target])
                self.assertEqual(rc, 0, f'{host_os} {target}')
                m_local.assert_not_called()
                m_cont.assert_called_once_with(
                    [target], None, with_tx=False,
                    packages=None, exclude_packages=None, profile=None,
                    without_tx=False,
                )

        # Without a container engine on non-Linux, check/firmware/dsp fail closed via engine()
        for target in ('check', 'firmware', 'dsp'):
            with mock.patch.object(build.platform, 'system', return_value='Darwin'), \
                 mock.patch.object(build, '_find_engine', return_value=None), \
                 mock.patch.object(build, 'build') as m_local:
                rc = build.main([target])
            self.assertEqual(rc, 1, f'expected fail-closed rc=1 for {target}')
            m_local.assert_not_called()

        # Stopped Docker daemon fails closed with clear message before trying `docker build`
        stopped = subprocess.CompletedProcess(
            ['docker', 'image', 'inspect'], 1, stdout='',
            stderr='Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?',
        )
        with mock.patch.object(build.subprocess, 'run', return_value=stopped) as m_run:
            with self.assertRaisesRegex(build.Failed, 'daemon is not running'):
                build.ensure_image('docker')
        self.assertEqual(m_run.call_count, 1)

        # --native is explicit opt-in to run locally without Docker
        for target in ('firmware', 'dsp', 'check'):
            with mock.patch.object(build.platform, 'system', return_value='Darwin'), \
                 mock.patch.object(build, 'in_container') as m_cont, \
                 mock.patch.object(build, 'build') as m_local:
                rc = build.main(['--native', target])
            self.assertEqual(rc, 0)
            m_cont.assert_not_called()
            m_local.assert_called_once()

    @unittest.skipUnless(os.name == 'posix', 'symlink test requires POSIX')
    def test_container_env_resolves_symlink_sibling_dir_without_hardcoded_app_paths(self):
        # No hardcoded Docker Desktop / OrbStack paths in build.py
        build_src = (ROOT / 'build.py').read_text(encoding='utf-8')
        self.assertNotIn('/Applications/Docker.app', build_src)
        self.assertNotIn('.orbstack', build_src)

        real_dir = self.tmp / 'docker-app-bin'
        link_dir = self.tmp / 'usr-local-bin'
        real_dir.mkdir()
        link_dir.mkdir()
        real_docker = real_dir / 'docker'
        real_docker.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        real_docker.chmod(0o755)
        (real_dir / 'docker-credential-desktop').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        (real_dir / 'docker-credential-desktop').chmod(0o755)
        link_docker = link_dir / 'docker'
        link_docker.symlink_to(real_docker)

        cenv = build.container_env(str(link_docker), env={'PATH': str(link_dir), 'DOCKER_CONFIG': str(self.tmp / 'no-cfg')})
        path_parts = cenv['PATH'].split(os.pathsep)
        self.assertEqual(path_parts[0], str(real_dir.resolve()))
        self.assertIn(str(link_dir), path_parts)
        self.assertIsNotNone(shutil.which('docker-credential-desktop', path=cenv['PATH']))

        # Also prepends $DOCKER_CONFIG/bin (~/.docker/bin) when Homebrew docker CLI shadows Docker Desktop
        cfg_dir = self.tmp / 'docker-cfg'
        cfg_bin = cfg_dir / 'bin'
        cfg_bin.mkdir(parents=True)
        (cfg_bin / 'docker-credential-desktop').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        (cfg_bin / 'docker-credential-desktop').chmod(0o755)
        brew_dir = self.tmp / 'homebrew-bin'
        brew_dir.mkdir()
        brew_docker = brew_dir / 'docker'
        brew_docker.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        brew_docker.chmod(0o755)
        cenv2 = build.container_env(str(brew_docker), env={'PATH': str(brew_dir), 'DOCKER_CONFIG': str(cfg_dir)})
        self.assertIn(str(cfg_bin), cenv2['PATH'].split(os.pathsep))
        self.assertIsNotNone(shutil.which('docker-credential-desktop', path=cenv2['PATH']))

    def test_bench_fails_cleanly_on_non_linux_and_dsp_build_delegates_to_docker(self):
        from unittest import mock

        for host_os in ('Darwin', 'Windows'):
            with mock.patch.object(build.platform, 'system', return_value=host_os), \
                 mock.patch.object(build, 'in_container') as m_cont, \
                 mock.patch.object(build, 'build') as m_local:
                rc = build.main(['bench'])
            self.assertEqual(rc, 1)
            m_cont.assert_not_called()
            m_local.assert_not_called()

        host_bench = load('host_bench_script', ROOT / 'tools/host_bench.py')
        with mock.patch.object(host_bench.sys, 'platform', 'darwin'):
            self.assertEqual(host_bench.main([]), 1)

        dsp_build = load('dsp_build_script', ROOT / 'tools/dsp/build.py')
        out_dir = self.tmp / 'dsp-out'
        fake_bmod = mock.MagicMock()
        fake_bmod.engine.return_value = '/fake/docker'
        fake_bmod.ensure_image.return_value = 'w1700k-sdr-build:deadbeef1234'
        fake_bmod.container_user_args.return_value = []
        fake_bmod.container_env.return_value = {'PATH': '/fake'}
        fake_bmod.Failed = build.Failed
        fake_res = subprocess.CompletedProcess(
            ['/fake/docker'], 0,
            stdout='{"image": "/out/dsp.bin", "bytes": 128, "container": "/out/w1700k_dma_test.bin", "hardware_validated": false}\n',
            stderr='',
        )
        printed = []
        with mock.patch.object(dsp_build.platform, 'system', return_value='Darwin'), \
             mock.patch.object(dsp_build, '_load_build_mod', return_value=fake_bmod), \
             mock.patch.object(dsp_build.subprocess, 'run', return_value=fake_res) as m_run, \
             mock.patch('builtins.print', side_effect=lambda *a, **k: printed.append(' '.join(map(str, a)))):
            dsp_build.main(['--out', str(out_dir)])
        cmd = m_run.call_args[0][0]
        self.assertEqual(cmd[0], '/fake/docker')
        self.assertIn(f'{out_dir.resolve()}:/out', cmd)
        self.assertEqual(cmd[-4:], ['/src/tools/dsp/build.py', '--native', '--out', '/out'])
        import json as _json
        doc = _json.loads(printed[-1])
        self.assertEqual(doc['image'], str(out_dir / 'dsp.bin'))
        self.assertEqual(doc['container'], str(out_dir / 'w1700k_dma_test.bin'))

    def test_docker_clean_runs_before_contained_build_and_covers_npu_build(self):
        from unittest import mock

        self.assertIn('firmware/npu/build', build.CLEAN)
        self.assertIn('firmware/npu/build', build.DISTCLEAN)

        events = []

        def fake_in_container(targets, *args, **kwargs):
            events.append(('container', list(targets)))

        def fake_build(targets, *args, **kwargs):
            events.append(('host', list(targets)))

        with mock.patch.object(build, 'engine', return_value='docker'), \
             mock.patch.object(build, 'volume_exists', return_value=True), \
             mock.patch.object(build, 'in_container', side_effect=fake_in_container), \
             mock.patch.object(build, 'build', side_effect=fake_build):
            rc = build.main(['--docker', 'clean', 'images'])
        self.assertEqual(rc, 0)
        self.assertEqual(events, [
            ('container', ['clean']),
            ('host', ['clean']),
            ('container', ['images']),
        ])

        events.clear()
        with mock.patch.object(build, 'engine', return_value='docker'), \
             mock.patch.object(build, 'volume_exists', return_value=False), \
             mock.patch.object(build, 'in_container', side_effect=fake_in_container), \
             mock.patch.object(build, 'build', side_effect=fake_build):
            rc = build.main(['--docker', 'distclean', 'images'])
        self.assertEqual(rc, 0)
        self.assertEqual(events, [
            ('host', ['distclean']),
            ('container', ['images']),
        ])

        # Verify ARTIFACTS includes static kernel client binaries and CI builds all host services.
        exported = {
            f'{d}/{n}' for d, names in build.ARTIFACTS if names is not None for n in names
        }
        for cli_bin in ('mt7996-probe', 'mt7996-download', 'mt7996-stream', 'mt7996-ctl',
                        'w1700k-led', 'w1700k-key', 'w1700k-gps-line', 'w1700k-efr32-line',
                        'w1700k-port-link'):
            self.assertIn(f'kernel/w1700k_sdr/build/{cli_bin}', exported)
        ci_yml = (ROOT / '.github/workflows/tests.yml').read_text(encoding='utf-8')
        for svc in build.SERVICE_TARGETS:
            self.assertRegex(ci_yml, rf'\b{re.escape(svc)}\b', f'tests.yml missing service target {svc}')

    def test_all_services_wired_across_build_scripts(self):
        import importlib.util
        sys.path.insert(0, str(ROOT / 'tools'))
        import pkg_manager

        def _load(rel, name):
            spec = importlib.util.spec_from_file_location(name, ROOT / rel)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        sdr_mod = _load('platform/linux/sdr.py', 'test_linux_sdr')
        sandbox_mod = _load('tools/sandbox_deploy.py', 'test_sandbox_deploy_parity')
        rootfs_src = (ROOT / 'platform/rootfs/build.py').read_text(encoding='utf-8')
        mf = pkg_manager.load_manifest()

        service_dirs = sorted(
            p.name for p in (ROOT / 'services').iterdir()
            if p.is_dir() and (p / 'build.py').is_file()
        )
        art_dirs = {d for d, _ in build.ARTIFACTS}
        for svc in service_dirs:
            self.assertIn(svc, build.TARGETS, f'build.py TARGETS missing {svc}')
            self.assertIn(svc, build.LINUX_ONLY, f'build.py LINUX_ONLY missing {svc}')
            self.assertIn(svc, build.SERVICE_TARGETS, f'build.py SERVICE_TARGETS missing {svc}')
            if svc != 'tx':
                self.assertIn(svc, build.TARGETS['all'][0], f'build.py TARGETS["all"] missing {svc}')
            self.assertIn(f'services/{svc}/build', build.CLEAN, f'build.py CLEAN missing {svc}')
            self.assertIn(f'services/{svc}/build', build.DISTCLEAN, f'build.py DISTCLEAN missing {svc}')
            self.assertIn(f'services/{svc}/build/host', art_dirs, f'build.py ARTIFACTS host missing {svc}')
            self.assertIn(f'services/{svc}/build/unit', art_dirs, f'build.py ARTIFACTS unit missing {svc}')
            step = sdr_mod.TARGET_TO_STEP.get(svc, svc)
            self.assertIn(step, sdr_mod.STEPS, f'platform/linux/sdr.py STEPS missing {svc} (step={step})')
            self.assertIn(svc, sandbox_mod.SERVICES, f'tools/sandbox_deploy.py SERVICES missing {svc}')

        # Every manifest profile (including full --with-tx) resolves cleanly to sdr.py STEPS & rootfs artifacts.
        for prof in mf.profiles:
            with_tx = (prof == 'full')
            sel = pkg_manager.resolve_selection(profile=prof, with_tx=(True if with_tx else False), manifest=mf)
            self.assertTrue(sel.ok, f'profile {prof} conflicts: {sel.conflicts}')
            for tgt in pkg_manager.selected_build_targets(sel.resolved, mf):
                step = sdr_mod.TARGET_TO_STEP.get(tgt, tgt)
                self.assertIn(step, sdr_mod.STEPS, f'profile {prof}: target {tgt} missing in sdr.py STEPS')
                self.assertIn(tgt, build.TARGETS, f'profile {prof}: target {tgt} missing in build.py TARGETS')
        for pid, pkg in mf.packages.items():
            if not pkg.is_implemented:
                continue
            for art in pkg.built_artifacts:
                self.assertIn(art, rootfs_src, f'platform/rootfs/build.py missing artifact {art} for {pid}')

    def test_buildroot_path_sanitizer_strips_wsl_spaces_and_empty_entries(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('test_rootfs_build', ROOT / 'platform/rootfs/build.py')
        rb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rb)
        raw = '/usr/local/bin:/mnt/c/Program Files/Git/cmd::.:/usr/bin:/mnt/c/Windows/System32:/tmp/a\tb'
        self.assertEqual(
            rb.clean_buildroot_path(raw),
            '/usr/local/bin:/usr/bin:/mnt/c/Windows/System32',
        )


if __name__ == '__main__':
    unittest.main()
