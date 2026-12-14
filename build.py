#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "numpy>=1.26",      # DSP tools and tests (tests skip without it)
#     "pyserial>=3.5",    # init/'s serial console, and its tests
# ]
# ///
"""Build this repository: what `make` did, on any system with uv.

    uv run build.py                 build the receive-only image & tools (default, no TX)
    uv run build.py --with-tx       build everything including the opt-in 3-band TX SDR service
    uv run build.py --profile counter-uas
                                    build a named service profile from services/manifest.json
    uv run build.py --packages sniffer,sigwatch --exclude-packages esb-video
                                    select or exclude optional on-unit services
    uv run build.py --list-packages list declarative packages, profiles, and SquashFS estimates
    uv run build.py check           run the test suite; its report is tests/build/report.html
    uv run build.py firmware host   only these (and what they need)
    uv run build.py --list          the targets

  toolchain   Buildroot cross toolchain, target packages and the host tools later steps use
  linux       the Linux Image and device tree
  sdr         the w1700k_sdr module and the unit's programs
  firmware    our MT7996 ROM patch, WM/WA firmware and stream programs
  dsp         the MEM_DMA helper and idle DSP test image (tools/dsp/build.py)
  rootfs      the read-only root filesystem, with the module and clients installed
  loader      our U-Boot, which stock U-Boot loads from NAND; also mkimage
  images      the system and recovery FITs, the root and the durable images
  dumper      the write-free NAND dumper used for the backup before installation
  restorer    the restorer, which writes a backup back
  host        the stream service, the spectrum server, the IQ recorder, the SoapySDR module
  tx          the opt-in 3-band TX SDR CLI/daemon (included in unit images with --with-tx)
  all         images, dumper, restorer, firmware, host, and RX services (+tx with --with-tx)
  check       every test (none needs a unit)
  sweep       each stream mode on a unit that is reachable, briefly, added to the report
  bench       watch the stream this host is taking in, until Ctrl-C
  clean       remove build outputs but keep downloads and prepared sources
  distclean   remove everything the build created, downloads included

Unit images land in platform/build/images/, MT7996 firmware in firmware/build/, host programs
under host/. The first build downloads about 500 MB of sources and compiles a cross toolchain:
about ten minutes on a 20-core machine plus downloads; later builds are incremental.
--jobs N (or JOBS=N) limits parallel compile jobs (default: all CPUs).

Where it runs. Buildroot, the kernel, U-Boot, the RISC-V firmware/DSP images, the host programs,
and the test suite build and run on Linux. On Linux (WSL included) every target runs here.
Anywhere else (macOS, Windows), all compiled targets (`firmware`, `dsp`, `host`, services,
platform images) and `check` run in a container (Docker or Podman, platform/docker/Dockerfile):
the checkout is copied into a volume, built there, and what was built is copied back to where a
Linux build leaves it. `bench` requires a Linux host (live NIC `/proc`/`/sys`/`ethtool`).
--docker runs every target in the container, also on Linux; --native never uses one.
"""
import argparse
import errno
import filecmp
import hashlib
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent

# target: (the targets it needs first, the commands it runs)
TARGETS = {
    'toolchain': ((), [['platform/rootfs/build.py', 'toolchain']]),
    'linux': (('toolchain',), [['platform/linux/build.py']]),
    'sdr': (('linux',), [['platform/linux/sdr.py']]),
    'firmware': ((), [['firmware/build.py', '--out', 'firmware/build']]),
    'dsp': ((), [['tools/dsp/build.py']]),
    'rootfs': (('sdr', 'firmware'), [['platform/rootfs/build.py', 'image']]),
    'loader': (('toolchain',), [['platform/loader/build.py']]),
    'images': (('rootfs', 'loader'), [['platform/images.py']]),
    'dumper': (('toolchain',), [['platform/dumper/build.py']]),
    'restorer': (('toolchain',), [['platform/restorer/build.py']]),
    'host': ((), [['host/build.py']]),
    'sniffer': ((), [['services/sniffer/build.py', 'host']]),
    'sigwatch': ((), [['services/sigwatch/build.py', 'host']]),
    'gps': ((), [['services/gps/build.py', 'host']]),
    'elrs': ((), [['services/elrs/build.py', 'host']]),
    'esb': ((), [['services/esb/build.py', 'host']]),
    'esb-video': ((), [['services/esb-video/build.py', 'host']]),
    'droneid': ((), [['services/droneid/build.py', 'host']]),
    'spectrum': ((), [['services/spectrum/build.py', 'host']]),
    'radar': ((), [['services/radar/build.py', 'host']]),
    'hub': ((), [['services/hub/build.py', 'host']]),
    'netd': ((), [['services/netd/build.py', 'host']]),
    'mesh': ((), [['services/mesh/build.py', 'host']]),
    'ddc': ((), [['services/ddc/build.py', 'host']]),
    'fpv': ((), [['services/fpv/build.py', 'host']]),
    'wfb': ((), [['services/wfb/build.py', 'host']]),
    'auracast': ((), [['services/auracast/build.py', 'host']]),
    'tap': ((), [['services/tap/build.py', 'host']]),
    'wireguard': ((), [['services/wireguard/build.py', 'host']]),
    'ism': ((), [['services/ism/build.py', 'host']]),
    'soapyremote': ((), [['services/soapyremote/build.py', 'host']]),
    'tx': ((), [['services/tx/build.py', 'host']]),
    'all': (('images', 'dumper', 'restorer', 'firmware', 'host', 'sniffer', 'sigwatch', 'gps', 'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'wireguard', 'ism', 'soapyremote', 'hub', 'netd', 'mesh'), []),
    'check': ((), [['tools/check_hw_names.py'], ['tools/test_report.py']]),
    'sweep': ((), [['tools/unit_sweep.py']]),
    'bench': ((), [['tools/host_bench.py']]),
    'clean': ((), []),
    'distclean': ((), []),
}
TX_AWARE_TARGETS = {'firmware', 'sdr', 'rootfs'}
# Targets that build/run in the Linux container on non-Linux hosts unless --native is passed.
LINUX_ONLY = {'toolchain', 'linux', 'sdr', 'firmware', 'dsp', 'rootfs', 'loader', 'images', 'dumper', 'restorer', 'host',
              'sniffer', 'sigwatch', 'gps', 'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'wireguard', 'ism', 'soapyremote', 'hub', 'netd', 'mesh', 'tx', 'check'}
CLEAN = ('platform/build/buildroot', 'platform/build/linux', 'platform/build/loader', 'platform/build/dumper',
         'platform/build/restorer', 'platform/build/mkimage', 'platform/build/bootstrap', 'platform/build/images',
         'platform/build/rootfs-overlay', 'platform/build/logs', 'firmware/build', 'firmware/npu/build', 'kernel/w1700k_sdr/build',
         'host/stream/build', 'host/spectrum/build', 'host/recv/build', 'host/soapy/build',
         'services/sniffer/build', 'services/sigwatch/build', 'services/gps/build', 'services/elrs/build', 'services/esb/build', 'services/esb-video/build', 'services/droneid/build', 'services/spectrum/build', 'services/radar/build', 'services/ddc/build', 'services/fpv/build', 'services/wfb/build', 'services/auracast/build', 'services/tap/build', 'services/wireguard/build', 'services/ism/build', 'services/soapyremote/build', 'services/hub/build', 'services/netd/build', 'services/mesh/build', 'services/tx/build',
         'tools/dsp/build', 'tests/build')
DISTCLEAN = ('platform/build', 'firmware/build', 'firmware/npu/build', 'kernel/w1700k_sdr/build',
             'host/stream/build', 'host/spectrum/build', 'host/recv/build', 'host/soapy/build',
             'services/sniffer/build', 'services/sigwatch/build', 'services/gps/build', 'services/elrs/build', 'services/esb/build', 'services/esb-video/build', 'services/droneid/build', 'services/spectrum/build', 'services/radar/build', 'services/ddc/build', 'services/fpv/build', 'services/wfb/build', 'services/auracast/build', 'services/tap/build', 'services/wireguard/build', 'services/ism/build', 'services/soapyremote/build', 'services/hub/build', 'services/netd/build', 'services/mesh/build', 'services/tx/build',
             'tools/dsp/build', 'tests/build')

# ---- the container ---------------------------------------------------------------------------
DOCKERFILE = ROOT / 'platform/docker/Dockerfile'
IMAGE = 'w1700k-sdr-build'
VOLUME = 'w1700k-sdr-build'
INSIDE_SOURCE, INSIDE_WORK = '/src', '/work'
# What is not source: never copied into the container's tree, never deleted from it.
OUTPUT_DIRS = {'build', '__pycache__', '.git', '.gemini', 'out', 'node_modules', '.angular'}
# What a build leaves that is wanted back in the checkout: (directory, the names in it, or all).
ARTIFACTS = (('platform/build/images', None), ('firmware/build', None), ('tools/dsp/build', None), ('tests/build', ('report.html', 'report.json')),
             ('host/stream/build', ('w1700k-stream',)), ('host/spectrum/build', ('w1700k-spectrum',)),
             ('host/recv/build', ('sdr-recv',)), ('host/soapy/build', ('libw1700kSupport.so',)),
             ('services/sniffer/build/host', ('w1700k-sniffd',)), ('services/sniffer/build/unit', ('w1700k-sniffd',)),
             ('services/sigwatch/build/host', ('w1700k-sigwatchd',)), ('services/sigwatch/build/unit', ('w1700k-sigwatchd',)),
             ('services/gps/build/host', ('w1700k-gpsd',)), ('services/gps/build/unit', ('w1700k-gpsd',)),
             ('services/elrs/build/host', ('w1700k-elrsd',)), ('services/elrs/build/unit', ('w1700k-elrsd',)),
             ('services/esb/build/host', ('w1700k-esbd',)), ('services/esb/build/unit', ('w1700k-esbd',)),
             ('services/esb-video/build/host', ('w1700k-esb-videod',)), ('services/esb-video/build/unit', ('w1700k-esb-videod',)),
             ('services/droneid/build/host', ('w1700k-droneidd',)), ('services/droneid/build/unit', ('w1700k-droneidd',)),
             ('services/spectrum/build/host', ('w1700k-specd',)), ('services/spectrum/build/unit', ('w1700k-specd',)),
             ('services/radar/build/host', ('w1700k-radard',)), ('services/radar/build/unit', ('w1700k-radard',)),
             ('services/ddc/build/host', ('w1700k-ddcd',)), ('services/ddc/build/unit', ('w1700k-ddcd',)),
             ('services/fpv/build/host', ('w1700k-fpvd',)), ('services/fpv/build/unit', ('w1700k-fpvd',)),
             ('services/wfb/build/host', ('w1700k-wfbd',)), ('services/wfb/build/unit', ('w1700k-wfbd',)),
             ('services/auracast/build/host', ('w1700k-auracastd',)), ('services/auracast/build/unit', ('w1700k-auracastd',)),
             ('services/tap/build/host', ('w1700k-tapd',)), ('services/tap/build/unit', ('w1700k-tapd',)),
             ('services/wireguard/build/host', ('w1700k-wgd',)), ('services/wireguard/build/unit', ('w1700k-wgd',)),
             ('services/ism/build/host', ('w1700k-ismd',)), ('services/ism/build/unit', ('w1700k-ismd',)),
             ('services/soapyremote/build/host', ('w1700k-soapyremoted',)), ('services/soapyremote/build/unit', ('w1700k-soapyremoted',)),
             ('services/hub/build/host', ('w1700k-hubd', 'w1700k-sdrd')), ('services/hub/build/unit', ('w1700k-hubd', 'w1700k-sdrd')),
             ('services/netd/build/host', ('w1700k-netd',)), ('services/netd/build/unit', ('w1700k-netd',)),
             ('services/mesh/build/host', ('w1700k-meshd',)), ('services/mesh/build/unit', ('w1700k-meshd',)),
             ('services/tx/build/host', ('w1700k-txd',)), ('services/tx/build/unit', ('w1700k-txd',)),
             ('kernel/w1700k_sdr/build', ('w1700k_sdr.ko', 'mt7996-probe', 'mt7996-download',
                                          'mt7996-stream', 'mt7996-ctl', 'w1700k-led', 'w1700k-key',
                                          'w1700k-gps-line', 'w1700k-efr32-line', 'w1700k-port-link')),
             ('platform/build/logs', None))


class Failed(RuntimeError):
    pass


SERVICE_TARGETS = ('sniffer', 'sigwatch', 'gps', 'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'wireguard', 'ism', 'soapyremote', 'hub', 'netd', 'mesh', 'tx')


def _load_pkg_manager():
    """Lazy-load tools/pkg_manager.py so standalone copies of build.py still run without tools/."""
    tools_dir = str(ROOT / 'tools')
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    try:
        import pkg_manager
    except ImportError as exc:
        raise Failed(f'package management requires tools/pkg_manager.py: {exc}') from exc
    return pkg_manager


def _resolve_package_selection(packages=None, exclude_packages=None, profile=None, with_tx=False,
                               explicit_with_tx=False, explicit_without_tx=False):
    """Resolve package selection flags, defaulting to the manifest's `default` profile when available."""
    explicit_pkg_flags = bool(packages or exclude_packages or profile)
    if not explicit_pkg_flags:
        if os.environ.get('W1700K_PACKAGES', '').strip():
            return None, None, None
        if not (ROOT / 'services/manifest.json').is_file() or not (ROOT / 'tools/pkg_manager.py').is_file():
            return None, None, None
        profile = 'default'
    pm = _load_pkg_manager()
    if explicit_pkg_flags:
        tx_arg = True if explicit_with_tx else (False if explicit_without_tx else None)
    else:
        tx_arg = True if with_tx else False
    try:
        selection = pm.resolve_selection(
            selected_ids=packages,
            profile=profile,
            exclude_ids=exclude_packages,
            with_tx=tx_arg,
        )
        budget = pm.estimate_squashfs_budget(selection.resolved, built_dir=ROOT)
    except pm.PackageError as exc:
        raise Failed(str(exc)) from exc
    if not selection.ok:
        raise Failed('package selection conflicts: ' + '; '.join(selection.conflicts))
    if selection.requires_tx and not with_tx:
        raise Failed('package "tx" requires --with-tx (default builds are receive-only)')
    mf = pm.load_manifest()
    unimplemented = [pid for pid in selection.resolved if not mf.packages[pid].is_implemented]
    if unimplemented:
        raise Failed(
            'cannot build planned (not yet implemented) package(s): ' + ', '.join(unimplemented)
        )
    if not budget.within_cap:
        raise Failed(
            f'projected SquashFS {budget.projected_bytes:,} B exceeds {budget.hard_limit_bytes:,} B hard cap'
        )
    if budget.status == 'rollback_warn':
        print(
            f'build.py: warning: projected SquashFS {budget.projected_bytes:,} B exceeds '
            f'{budget.rollback_safe_bytes:,} B rollback-safe threshold',
            file=sys.stderr,
        )
    for warning in selection.warnings:
        print(f'build.py: warning: {warning}', file=sys.stderr)
    service_targets = tuple(t for t in pm.selected_build_targets(selection.resolved, mf) if t in TARGETS)
    return selection, budget, service_targets


def order(targets, with_tx=False, selected_service_targets=None):
    """`targets` and everything they need, each once, what is needed first."""
    out = []

    def visit(name):
        needs = TARGETS[name][0]
        if name == 'all':
            if selected_service_targets is not None:
                base_needs = tuple(n for n in needs if n not in SERVICE_TARGETS)
                needs = (*base_needs, *selected_service_targets)
            elif with_tx:
                needs = (*needs, 'tx')
        for needed in needs:
            visit(needed)
        if name not in out:
            out.append(name)
    for target in targets:
        visit(target)
    return out


def run(command, env=None):
    """A build script of this repository, by this interpreter (uv made it; its packages are the
    ones the script block above names)."""
    script, *args = command
    result = subprocess.run([sys.executable, str(ROOT / script), *args], cwd=ROOT, env=env)
    if result.returncode:
        raise Failed(f'{script} {" ".join(args)}'.strip() + f' failed ({result.returncode})')


def _rmtree(path):
    """Remove a directory tree (or file/symlink), clearing read-only bits on Windows."""
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        path.unlink()
        return

    def _on_error(func, target, _exc):
        for p in (Path(target).parent, Path(target)):
            try:
                os.chmod(p, stat.S_IRWXU)
            except OSError:
                pass
        func(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_on_error)
    else:
        shutil.rmtree(path, onerror=_on_error)


def remove(paths):
    for path in paths:
        _rmtree(ROOT / path)


def build(targets, env, with_tx=False, selected_service_targets=None):
    tx_flag = '--with-tx' if with_tx else '--without-tx'
    for target in order(targets, with_tx=with_tx, selected_service_targets=selected_service_targets):
        if target == 'clean':
            remove(CLEAN)
        elif target == 'distclean':
            remove(DISTCLEAN)
        for command in TARGETS[target][1]:
            cmd = [*command, tx_flag] if target in TX_AWARE_TARGETS else command
            run(cmd, env)


# ---- copying between the checkout and the container's tree -----------------------------------

def mirror(source, target, skip=OUTPUT_DIRS):
    """Make `target` hold the files of `source`: copies what differs in size, time, or content,
    removes what is gone; directories named in `skip` are left alone on both sides. Returns how
    many files were copied and removed."""
    source, target = Path(source), Path(target)
    copied = removed = 0
    wanted = set()
    for folder, folders, files in os.walk(source):
        folders[:] = sorted(name for name in folders if name not in skip)
        relative = Path(folder).relative_to(source)
        dest_dir = target / relative
        if dest_dir.is_symlink() or (dest_dir.exists() and not dest_dir.is_dir()):
            dest_dir.unlink()
        dest_dir.mkdir(parents=True, exist_ok=True)
        for name in files:
            here, there = Path(folder) / name, dest_dir / name
            wanted.add(relative / name)
            if here.is_symlink():
                link = os.readlink(here)
                if not there.is_symlink() or os.readlink(there) != link:
                    if there.is_dir() and not there.is_symlink():
                        _rmtree(there)
                    else:
                        there.unlink(missing_ok=True)
                    os.symlink(link, there)
                    copied += 1
                continue
            if there.is_dir() and not there.is_symlink():
                _rmtree(there)
            before, after = here.stat(), there.stat() if there.is_file() and not there.is_symlink() else None
            # times to two seconds: what a FAT or a network share keeps; when size and
            # mtime both match, fall back to content comparison so same-size edits (e.g.
            # changing "16" to "32") cannot be missed in a persistent container volume.
            if (after is None or before.st_size != after.st_size or
                    abs(before.st_mtime - after.st_mtime) > 2 or
                    not filecmp.cmp(here, there, shallow=False)):
                if there.is_symlink():
                    there.unlink()
                shutil.copyfile(here, there)
                os.utime(there, (before.st_atime, before.st_mtime))
                copied += 1
            # which files are programs: as the checkout has it (a Windows checkout, seen
            # through a container's mount, has every file one, which is enough to run them)
            if after is None or (before.st_mode ^ there.stat().st_mode) & 0o777:
                os.chmod(there, before.st_mode & 0o777)
    for folder, folders, files in os.walk(target, topdown=False):
        relative = Path(folder).relative_to(target)
        if any(part in skip for part in relative.parts):
            continue
        for name in folders:
            candidate = Path(folder) / name
            if candidate.is_symlink() and (relative / name) not in wanted:
                candidate.unlink()
                removed += 1
        for name in files:
            if relative / name not in wanted:
                (Path(folder) / name).unlink()
                removed += 1
        if relative.parts and not (source / relative).is_dir() and not any(Path(folder).iterdir()):
            Path(folder).rmdir()
    return copied, removed


def export(built, checkout, artifacts=ARTIFACTS):
    """Copy what a build left in `built` back into `checkout`, to where a build there leaves
    it. Returns the files copied."""
    built, checkout = Path(built), Path(checkout)
    out = []
    for directory, names in artifacts:
        folder = built / directory
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob('*') if names is None else (folder / name for name in names)):
            if path.is_file():
                there = checkout / path.relative_to(built)
                there.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, there)
                try:
                    shutil.copymode(path, there)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.EACCES, getattr(errno, 'ENOTSUP', errno.EPERM)):
                        raise
                out.append(path.relative_to(built))
    return out


# ---- outside: start the container ------------------------------------------------------------

def _docker_config_bin_dir(env=None):
    """Standard Docker user bin dir (`$DOCKER_CONFIG/bin` or `~/.docker/bin`), if present."""
    src_env = os.environ if env is None else env
    cfg = src_env.get('DOCKER_CONFIG')
    base = Path(cfg).expanduser() if cfg else (Path.home() / '.docker')
    bin_dir = base / 'bin'
    return str(bin_dir) if bin_dir.is_dir() else None


def container_env(tool=None, env=None):
    """Environment for invoking `tool` (docker/podman): prepends the resolved engine binary's
    sibling bin directory (`Path(resolved).resolve().parent`) and `$DOCKER_CONFIG/bin`
    (`~/.docker/bin`, when present) to `PATH` so credential helpers (`docker-credential-*`)
    are always found even when a Homebrew CLI shadows Docker Desktop or in minimal shells."""
    base = dict(os.environ if env is None else env)
    prepend = []
    if tool:
        found = tool if os.path.isabs(tool) else shutil.which(tool, path=base.get('PATH'))
        if found:
            try:
                real_dir = str(Path(found).resolve().parent)
            except OSError:
                real_dir = None
            if real_dir and os.path.isdir(real_dir):
                prepend.append(real_dir)
    docker_bin = _docker_config_bin_dir(base)
    if docker_bin and docker_bin not in prepend:
        prepend.append(docker_bin)
    if prepend:
        existing = [p for p in base.get('PATH', '').split(os.pathsep) if p]
        missing = [d for d in prepend if d not in existing]
        if missing:
            base['PATH'] = os.pathsep.join([*missing, *existing])
    return base


def _find_engine():
    for name in filter(None, (os.environ.get('W1700K_CONTAINER_ENGINE'), 'docker', 'podman')):
        found = shutil.which(name)
        if found:
            return found
    docker_bin = _docker_config_bin_dir()
    if docker_bin:
        for name in filter(None, (os.environ.get('W1700K_CONTAINER_ENGINE'), 'docker', 'podman')):
            found = shutil.which(name, path=docker_bin)
            if found:
                return found
    return None


def engine():
    """The container program: W1700K_CONTAINER_ENGINE, else docker, else podman."""
    found = _find_engine()
    if found:
        return found
    raise Failed('these targets run in the Linux build container on non-Linux hosts, and neither docker nor podman is here: '
                 'install Docker Desktop, OrbStack, or Podman (or pass --native for host-only execution)')


def _is_podman(tool):
    return 'podman' in Path(tool).name.lower()


def container_user_args(tool=None):
    """Host UID/GID mapping flags for Linux containers (rootless Podman uses --userns=keep-id)."""
    if hasattr(os, 'getuid') and platform.system() == 'Linux':
        args = ['--user', f'{os.getuid()}:{os.getgid()}']
        if tool and _is_podman(tool) and os.getuid() != 0:
            return ['--userns=keep-id', *args]
        return args
    return []


def image_tag():
    """The image's name: its recipe's hash, so a changed Dockerfile is a new image."""
    return f'{IMAGE}:{hashlib.sha256(DOCKERFILE.read_bytes()).hexdigest()[:12]}'


def _daemon_unavailable(stderr_text):
    low = (stderr_text or '').lower()
    if any(needle in low for needle in (
        'cannot connect to the docker daemon',
        'is the docker daemon running',
        'failed to connect to the docker api',
        'cannot connect to podman',
        'connection refused',
    )):
        return True
    return 'no such file or directory' in low and ('docker.sock' in low or 'podman.sock' in low)


def ensure_image(tool, *, stream=None):
    """Ensure the `w1700k-sdr-build` image exists locally, building it once per Dockerfile."""
    cenv = container_env(tool)
    tag = image_tag()
    probe = subprocess.run([tool, 'image', 'inspect', tag], capture_output=True, text=True,
                           encoding='utf-8', errors='replace', env=cenv)
    if probe.returncode:
        err = (probe.stderr or probe.stdout or '').strip()
        if _daemon_unavailable(err):
            raise Failed(
                f'container engine ({tool}) is installed but its daemon is not running: {err}\n'
                'Start Docker Desktop, OrbStack, or Podman (or pass --native for host-only execution).'
            )
        out_stream = sys.stdout if stream is None else stream
        print(f'build.py: making the build image {tag} (once per Dockerfile)', file=out_stream, flush=True)
        run_kwargs = {'env': cenv}
        if stream is not None:
            run_kwargs['stdout'] = stream
        if subprocess.run([tool, 'build', '-t', tag, '-f', str(DOCKERFILE), str(DOCKERFILE.parent)],
                          **run_kwargs).returncode:
            raise Failed('the build image could not be made')
    return tag


def container_command(tool, targets, jobs, interactive, posix_user=None, with_tx=False, userns=None,
                      packages=None, exclude_packages=None, profile=None, without_tx=False):
    """The command that runs `targets` in the container."""
    command = [tool, 'run', '--rm', '--init', '-v', f'{ROOT}:{INSIDE_SOURCE}', '-v', f'{VOLUME}:{INSIDE_WORK}',
               '-e', f'HOME={INSIDE_WORK}/home']
    if interactive:
        command.append('-t')
    if userns:
        command += [f'--userns={userns}']
    if posix_user is not None:                  # what it writes back is then the user's, not root's
        command += ['--user', posix_user]
    forward = ['JOBS', 'CFLAGS', 'CXXFLAGS', 'LDFLAGS', 'LDLIBS', 'WARNINGS',
               'W1700K_UNIT', 'W1700K_OPENWRT_GIT', 'SOURCE_DATE_EPOCH',
               'W1700K_PACKAGES', 'W1700K_PROFILE']
    for name in forward:
        if name in os.environ:
            command += ['-e', name]
    if platform.system() == 'Linux':
        for name in ('CC', 'CXX'):
            parts = os.environ.get(name, '').split()
            if parts and not os.path.isabs(parts[0]):
                command += ['-e', name]
    command += [image_tag(), 'python3', f'{INSIDE_SOURCE}/build.py', '--inside']
    if jobs:
        command += ['--jobs', str(jobs)]
    if with_tx:
        command.append('--with-tx')
    elif without_tx:
        command.append('--without-tx')
    if profile:
        command += ['--profile', profile]
    for pkg in (packages or ()):
        command += ['--packages', pkg]
    for pkg in (exclude_packages or ()):
        command += ['--exclude-packages', pkg]
    return command + list(targets)


def volume_exists(tool):
    return subprocess.run([tool, 'volume', 'inspect', VOLUME], capture_output=True, env=container_env(tool)).returncode == 0


def in_container(targets, jobs, with_tx=False, packages=None, exclude_packages=None, profile=None,
                 without_tx=False):
    tool = engine()
    ensure_image(tool)
    user = None
    userns = None
    if hasattr(os, 'getuid') and platform.system() == 'Linux':
        user = f'{os.getuid()}:{os.getgid()}'
        if _is_podman(tool) and os.getuid() != 0:
            userns = 'keep-id'
    command = container_command(tool, targets, jobs, sys.stdout.isatty(), user, with_tx=with_tx, userns=userns,
                                packages=packages, exclude_packages=exclude_packages, profile=profile,
                                without_tx=without_tx)
    if subprocess.run(command, env=container_env(tool)).returncode:
        raise Failed('the build in the container failed')


# ---- inside: copy in, build, copy out --------------------------------------------------------

def inside(targets, jobs, with_tx=False, packages=None, exclude_packages=None, profile=None):
    """In the container: the checkout (mounted at /src) is copied into the volume, built there
    (a Linux filesystem, with the modes and the letter cases the build needs), and what was
    built is copied back."""
    tree = Path(INSIDE_WORK) / 'src'
    Path(INSIDE_WORK, 'home').mkdir(parents=True, exist_ok=True)
    copied, removed = mirror(INSIDE_SOURCE, tree)
    print(f'build.py: {copied} files into the build tree, {removed} removed', flush=True)
    tx_arg = ['--with-tx'] if with_tx else ['--without-tx']
    pkg_args = []
    if profile:
        pkg_args += ['--profile', profile]
    for pkg in (packages or ()):
        pkg_args += ['--packages', pkg]
    for pkg in (exclude_packages or ()):
        pkg_args += ['--exclude-packages', pkg]
    command = [sys.executable, str(tree / 'build.py'), '--native', *tx_arg, *pkg_args,
               *(['--jobs', str(jobs)] if jobs else []), *targets]
    status = subprocess.run(command, cwd=tree).returncode
    files = export(tree, INSIDE_SOURCE)
    print(f'build.py: {len(files)} built files back into the checkout', flush=True)
    if status:
        raise Failed('the build failed')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('targets', nargs='*', metavar='TARGET', help='what to build (default: all)')
    parser.add_argument('--jobs', '-j', type=int, help='parallel compile jobs (default: JOBS, or all CPUs)')
    parser.add_argument('--list', action='store_true', help='print the targets and what each needs')
    parser.add_argument('--list-packages', action='store_true',
                        help='print the declarative package catalog, built-in profiles, and SquashFS estimates')
    parser.add_argument('--packages', action='append', nargs='?', const='', default=None,
                        metavar='PKG[,PKG...]',
                        help='select specific service packages (comma-separated or repeatable; omit value to list)')
    parser.add_argument('--exclude-packages', action='append', default=None, metavar='PKG[,PKG...]',
                        help='exclude optional service packages from the selected set')
    parser.add_argument('--profile', default=None, metavar='PROFILE',
                        help='select a named package profile from services/manifest.json')
    parser.add_argument('--tui', action='store_true',
                        help='launch the interactive Textual TUI manager (tools/w1700k_tui.py)')
    tx_mode = parser.add_mutually_exclusive_group()
    tx_mode.add_argument('--with-tx', action='store_true',
                         help='include the 3-band TX SDR service (services/tx) in sdr, rootfs, images, and all')
    tx_mode.add_argument('--without-tx', action='store_true',
                         help='build the receive-only image without services/tx (default; overrides W1700K_TX=1)')
    where = parser.add_mutually_exclusive_group()
    where.add_argument('--docker', action='store_true', help='run every target in the container')
    where.add_argument('--native', action='store_true', help='run every target here, whatever the system')
    where.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.packages is not None and any(p == '' for p in args.packages):
        non_empty = [p for p in args.packages if p]
        if not non_empty and not args.targets and not args.profile and not args.exclude_packages:
            args.list_packages = True
        else:
            parser.error('--packages requires a package name or comma-separated list '
                         '(e.g. --profile default --packages wireguard)')
    with_tx = True if args.with_tx else (False if args.without_tx else os.environ.get('W1700K_TX') == '1')
    if args.tui:
        tui_script = str(ROOT / 'tools/w1700k_tui.py')
        tui_args = ['--tab', 'build']
        if with_tx:
            tui_args.append('--with-tx')
        if args.profile:
            tui_args += ['--profile', args.profile]
        for pkg in (args.packages or ()):
            tui_args += ['--packages', pkg]
        if args.targets and 'host' in args.targets:
            tui_args += ['--mode', 'host']
        elif args.targets:
            tui_args += ['--mode', 'full']
        cmd = ['uv', 'run', tui_script, *tui_args] if shutil.which('uv') else [sys.executable, tui_script, *tui_args]
        return subprocess.run(cmd, cwd=ROOT).returncode
    if args.list_packages:
        try:
            pm = _load_pkg_manager()
            print(pm.format_packages_table(include_planned=True))
            return 0
        except Failed as failure:
            print(f'build.py: {failure}', file=sys.stderr)
            return 1
    if args.list:
        for name, (needs, _) in TARGETS.items():
            if name == 'all' and with_tx:
                needs = (*needs, 'tx')
            print(f'{name:<10} {" ".join(needs)}')
        return 0
    targets = args.targets or ['all']
    unknown = [target for target in targets if target not in TARGETS]
    if unknown:
        parser.error('unknown target: ' + ', '.join(unknown) + ' (see --list)')
    if args.jobs is not None and args.jobs < 1:
        parser.error('--jobs: at least 1')
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', W1700K_TX='1' if with_tx else '0')
    if args.jobs:
        env['JOBS'] = str(args.jobs)
    try:
        selection, _budget, selected_service_targets = _resolve_package_selection(
            packages=args.packages,
            exclude_packages=args.exclude_packages,
            profile=args.profile,
            with_tx=with_tx,
            explicit_with_tx=args.with_tx,
            explicit_without_tx=args.without_tx,
        )
        effective_with_tx = with_tx
        explicit_pkg_flags = bool(args.packages or args.exclude_packages or args.profile)
        non_build_only = all(t in ('check', 'sweep', 'bench', 'clean', 'distclean') for t in targets)
        if selection is not None and (explicit_pkg_flags or not non_build_only):
            effective_with_tx = 'tx' in selection.resolved
            env['W1700K_TX'] = '1' if effective_with_tx else '0'
            env['W1700K_PACKAGES'] = ','.join(selection.resolved)
            if selection.profile:
                env['W1700K_PROFILE'] = selection.profile
            else:
                env.pop('W1700K_PROFILE', None)
        if args.inside:
            inside(targets, args.jobs, with_tx=effective_with_tx,
                   packages=args.packages, exclude_packages=args.exclude_packages, profile=args.profile)
            return 0
        if 'bench' in targets and platform.system() != 'Linux':
            raise Failed(
                'target "bench" requires a Linux host (uses /proc, /sys, ethtool, and native w1700k-stream); '
                'run on Linux or WSL'
            )
        # Where each target given runs: in the container when asked to, or when this is not
        # Linux and the target or something it needs is in LINUX_ONLY (all compiled targets,
        # firmware, dsp, and check). Pass --native to force local execution without a container.
        elsewhere = not args.native and (args.docker or platform.system() != 'Linux')
        contained = [t for t in targets if elsewhere and (
            args.docker
            or set(order([t], with_tx=effective_with_tx, selected_service_targets=selected_service_targets)) & LINUX_ONLY
        )]
        cleaning = [t for t in targets if t in ('clean', 'distclean')]
        if elsewhere and cleaning:
            # the container's tree is build output too; clean both container and host before
            # running contained build targets so freshly exported artifacts are not wiped.
            tool = engine() if args.docker else _find_engine()
            if tool and volume_exists(tool):
                if 'distclean' in cleaning:
                    rm = subprocess.run([tool, 'volume', 'rm', '-f', VOLUME], capture_output=True, text=True,
                                        encoding='utf-8', errors='replace', env=container_env(tool))
                    if rm.returncode:
                        raise Failed(f'could not remove container volume {VOLUME}: {(rm.stderr or rm.stdout).strip()}')
                else:
                    in_container(['clean'], args.jobs, with_tx=effective_with_tx)
            build(cleaning, env, with_tx=effective_with_tx, selected_service_targets=selected_service_targets)
            contained = [t for t in contained if t not in cleaning]
        if contained:
            in_container(contained, args.jobs, with_tx=effective_with_tx,
                         packages=args.packages, exclude_packages=args.exclude_packages, profile=args.profile,
                         without_tx=args.without_tx)
        here = [t for t in targets if t not in contained and not (elsewhere and t in cleaning)]
        if here:
            build(here, env, with_tx=effective_with_tx, selected_service_targets=selected_service_targets)
    except Failed as failure:
        print(f'build.py: {failure}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == '__main__':
    sys.exit(main())
