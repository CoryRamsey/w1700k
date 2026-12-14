#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the cross toolchain and the unit's root filesystem with Buildroot.

    uv run platform/rootfs/build.py toolchain   # configure Buildroot, build toolchain and packages
    uv run platform/rootfs/build.py image       # add the driver, the programs and the radio's
                                                # firmware set, build rootfs.squashfs

Buildroot is only the cross-build tool: the unit runs musl, BusyBox init,
Dropbear and the SDR programs from a read-only SquashFS. `toolchain` also builds
the host tools the kernel and U-Boot builds use (bison, flex, mtd-utils).
`image` stages the overlay with the kernel module and the programs built by
`platform/linux/sdr.py` and the firmware set built by `firmware/build.py` (the
sniffer loads it onto the radio itself), then lets Buildroot repack the image.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

UNIT = Path(__file__).resolve().parent
sys.path.insert(0, str(UNIT.parent))
from buildlib import (BUILD, BUILDROOT_OUT, DOWNLOADS, HOST_BIN, LOGS, PLATFORM, ROOT,
                      ROOTFS_IMAGE, REPRODUCIBLE_ENV, BuildError, kconfig, main_guard,
                      require, rmtree, run, write_if_changed)
import fetch
import partitions

OVERLAY = BUILD / 'rootfs-overlay'
DEFCONFIG = BUILDROOT_OUT / 'w1700k_defconfig'
MODULE = ROOT / 'kernel/w1700k_sdr/build/w1700k_sdr.ko'
CLIENT_DIR = ROOT / 'kernel/w1700k_sdr/build'
CLIENTS = ('mt7996-probe', 'mt7996-download', 'mt7996-stream', 'mt7996-ctl', 'w1700k-led',
           'w1700k-key', 'w1700k-gps-line', 'w1700k-efr32-line', 'w1700k-port-link')
LICENSE = ROOT / 'kernel/w1700k_sdr/LICENSE.mt76'
# On-unit services under services/, shared vendored libraries (minmea under its author's MIT
# grant), and the radio firmware they load (docs/services.md).
SNIFFER = ROOT / 'services/sniffer/build/unit/w1700k-sniffd'
SIGWATCH = ROOT / 'services/sigwatch/build/unit/w1700k-sigwatchd'
GPSD = ROOT / 'services/gps/build/unit/w1700k-gpsd'
SPECTRUM = ROOT / 'services/spectrum/build/unit/w1700k-specd'
RADAR = ROOT / 'services/radar/build/unit/w1700k-radard'
ELRS = ROOT / 'services/elrs/build/unit/w1700k-elrsd'
ESB = ROOT / 'services/esb/build/unit/w1700k-esbd'
ESB_VIDEO = ROOT / 'services/esb-video/build/unit/w1700k-esb-videod'
DRONEID = ROOT / 'services/droneid/build/unit/w1700k-droneidd'
HUB = ROOT / 'services/hub/build/unit/w1700k-hubd'
SDRD = ROOT / 'services/hub/build/unit/w1700k-sdrd'
NETD = ROOT / 'services/netd/build/unit/w1700k-netd'
MESH = ROOT / 'services/mesh/build/unit/w1700k-meshd'
DDC = ROOT / 'services/ddc/build/unit/w1700k-ddcd'
FPV = ROOT / 'services/fpv/build/unit/w1700k-fpvd'
WFB = ROOT / 'services/wfb/build/unit/w1700k-wfbd'
AURACAST = ROOT / 'services/auracast/build/unit/w1700k-auracastd'
TAP = ROOT / 'services/tap/build/unit/w1700k-tapd'
WIREGUARD = ROOT / 'services/wireguard/build/unit/w1700k-wgd'
ISM = ROOT / 'services/ism/build/unit/w1700k-ismd'
SOAPYREMOTE = ROOT / 'services/soapyremote/build/unit/w1700k-soapyremoted'
TX = ROOT / 'services/tx/build/unit/w1700k-txd'
# Overlay files and inittab lines omitted from the hardcoded fallback image when no manifest is available.
OPTIONAL_DEFAULT_OFF_OVERLAY = {
    'usr/sbin/w1700k-wfb', 'etc/w1700k/wfb.conf',
    'usr/sbin/w1700k-auracast', 'etc/w1700k/auracast.conf',
    'usr/sbin/w1700k-tap', 'etc/w1700k/tap.conf',
    'usr/sbin/w1700k-wireguard', 'etc/w1700k/wireguard.conf',
    'usr/sbin/w1700k-ism', 'etc/w1700k/ism.conf',
}
OPTIONAL_DEFAULT_OFF_INITTAB = {
    '::respawn:/usr/sbin/w1700k-wfb run',
    '::respawn:/usr/sbin/w1700k-auracast run',
    '::respawn:/usr/sbin/w1700k-tap run',
    '::respawn:/usr/sbin/w1700k-wireguard run',
    '::respawn:/usr/sbin/w1700k-ism run',
}
# Overlay files and inittab line included only when building the --with-tx path.
TX_OVERLAY_FILES = {'usr/sbin/w1700k-tx', 'etc/w1700k/tx.conf'}
TX_INITTAB_LINE = '::respawn:/usr/sbin/w1700k-tx run'
SNIFFER_LICENSES = {'kissfft/COPYING': ROOT / 'services/common/third_party/kissfft/COPYING',
                    'minmea/LICENSE.MIT': ROOT / 'services/common/third_party/minmea/LICENSE.MIT',
                    'minmea/LICENSE.grants': ROOT / 'services/common/third_party/minmea/LICENSE.grants'}
FIRMWARE = ROOT / 'firmware/build'
FIRMWARE_DIR = 'usr/share/w1700k/firmware'
FIRMWARE_SCHEMA = 4
FIRMWARE_ROLES = ('patch', 'wm', 'dsp', 'wa')
# Overlay files that are programs; everything else is data. The modes are said here and not
# read from the checkout: a checkout on a filesystem without them (Windows) builds the same root.
EXECUTABLE_DIRS = ('usr/sbin/', 'etc/init.d/')
# Host tools that the kernel and U-Boot builds take from Buildroot.
HOST_PACKAGES = ('host-bison', 'host-flex')
REQUIRED = ('BR2_aarch64=y', 'BR2_REPRODUCIBLE=y', 'BR2_TOOLCHAIN_BUILDROOT_MUSL=y',
            'BR2_INIT_BUSYBOX=y', 'BR2_TARGET_ROOTFS_SQUASHFS=y',
            'BR2_TARGET_ROOTFS_SQUASHFS4_ZSTD=y', 'BR2_PACKAGE_DROPBEAR=y',
            'BR2_PACKAGE_HOST_MTD=y')
LOG = LOGS / 'rootfs.log'


def install_shim():
    """A directory holding a GNU `install`, for hosts whose default is uutils.

    Buildroot rejects the uutils implementation; this selects GNU coreutils for
    the Buildroot build only, without touching system alternatives.
    """
    for name in ('gnuinstall', 'ginstall', 'install'):
        found = shutil.which(name)
        if found and 'GNU coreutils' in subprocess.run(
                [found, '--version'], capture_output=True, text=True).stdout:
            break
    else:
        raise BuildError('Buildroot needs GNU coreutils `install` '
                         '(install, ginstall or gnuinstall)')
    shim = BUILD / 'host-shim'
    shim.mkdir(parents=True, exist_ok=True)
    link = shim / 'install'
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(Path(found).resolve())
    return shim


def clean_buildroot_path(raw_path):
    """Strip PATH entries Buildroot rejects (whitespace such as WSL /mnt/c/Program Files, empty, or '.')."""
    entries = []
    for entry in (raw_path or '').split(os.pathsep):
        if not entry or entry == '.' or any(ch.isspace() for ch in entry):
            continue
        entries.append(entry)
    return os.pathsep.join(entries)


def check_case_sensitive(directory):
    """Fail fast on case-insensitive filesystems (e.g. WSL /mnt/c drvfs) before Buildroot/Linux break."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    probe_lo = directory / '.w1700k_case_probe'
    probe_hi = directory / '.W1700K_CASE_PROBE'
    try:
        probe_lo.write_bytes(b'1')
        case_sensitive = not probe_hi.exists()
    finally:
        probe_lo.unlink(missing_ok=True)
    require(
        case_sensitive,
        f'{directory} is on a case-insensitive filesystem (such as WSL /mnt/c); '
        'Buildroot and the Linux kernel require case-sensitive paths. '
        'Clone/build under WSL native ext4 (e.g. ~/w1700k) or run `uv run build.py --docker ...`.'
    )


def buildroot_make(*targets):
    env = os.environ.copy()
    env.update(REPRODUCIBLE_ENV)
    cleaned = clean_buildroot_path(env.get('PATH', ''))
    shim = str(install_shim())
    env['PATH'] = (shim + os.pathsep + cleaned) if cleaned else shim
    # Buildroot refuses to run with these set in the environment.
    for name in ('PERL_MM_OPT', 'CROSS_COMPILE', 'ARCH'):
        env.pop(name, None)
    run(['make', '-C', BUILDROOT_OUT, *targets], env=env, log=LOG)


def fw_env_config():
    """/etc/fw_env.config, derived from the loader's environment location.

    A file that disagrees with U-Boot would corrupt the redundant pair, so it is
    generated from the loader defconfig rather than maintained beside it.
    """
    config = kconfig(PLATFORM / 'loader/an7581_w1700k_sdr_defconfig')
    require(config.get('CONFIG_ENV_IS_IN_UBI') == 'y' and
            config.get('CONFIG_ENV_REDUNDANT') == 'y',
            'the loader environment is not a redundant UBI pair')
    size = int(config['CONFIG_ENV_SIZE'], 0)
    primary = config['CONFIG_ENV_UBI_VOLUME'].strip('"')
    secondary = config['CONFIG_ENV_UBI_VOLUME_REDUND'].strip('"')
    return ('# Generated from the loader defconfig; must match U-Boot.\n'
            '# <device> <offset> <size>\n'
            f'/dev/ubi0:{primary} 0x0 {size:#x}\n'
            f'/dev/ubi0:{secondary} 0x0 {size:#x}\n')


def overlay_mode(name):
    """The mode of the overlay file `name` (a path relative to the overlay, with slashes)."""
    return 0o755 if name.startswith(EXECUTABLE_DIRS) else 0o644


def firmware_files(directory=FIRMWARE):
    """The radio's firmware set as the unit keeps it, {path in the root: (bytes, mode)}: the
    containers, firmware.json, and `manifest`, the same in a form a shell reads (w1700k-sniffer
    load). Every container is held to firmware.json here, and again on the unit before it is
    downloaded."""
    directory = Path(directory)
    try:
        described = json.loads((directory / 'firmware.json').read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise BuildError(f'{directory}/firmware.json: {error}; run uv run build.py firmware')
    require(isinstance(described, dict) and described.get('schema') == FIRMWARE_SCHEMA,
            f'firmware.json is not schema {FIRMWARE_SCHEMA}; run uv run build.py firmware')
    rom, containers = described.get('rom'), described.get('containers')
    require(isinstance(rom, dict) and isinstance(rom.get('base'), int) and isinstance(rom.get('size'), int)
            and rom['size'] > 0 and rom['size'] % 4096 == 0 and isinstance(rom.get('sha256'), list) and rom['sha256']
            and all(isinstance(d, str) and re.fullmatch(r'[0-9a-f]{64}', d) for d in rom['sha256']),
            'firmware.json: malformed rom')
    require(isinstance(containers, list) and [c.get('role') for c in containers] == list(FIRMWARE_ROLES),
            'firmware.json: containers must be ' + ', '.join(FIRMWARE_ROLES) + ' in that order')
    files, lines = {}, []
    for entry in containers:
        name, flags = entry.get('file'), entry.get('flags', [])
        # the manifest is read by a shell: nothing in it may be more than a word
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', name) and isinstance(flags, list)
                and all(isinstance(flag, str) and re.fullmatch(r'--[a-z][a-z-]*', flag) for flag in flags),
                f'firmware.json: malformed entry for {entry.get("role")}')
        try:
            data = (directory / name).read_bytes()
        except OSError as error:
            raise BuildError(f'{error}; run uv run build.py firmware')
        require(len(data) == entry.get('size') and hashlib.sha256(data).hexdigest() == entry.get('sha256'),
                f'{directory / name} does not match firmware.json; run uv run build.py firmware')
        files[f'{FIRMWARE_DIR}/{name}'] = (data, 0o644)
        lines.append(' '.join([entry['role'], name, entry['sha256'], *flags]))
    manifest = ('# Generated from firmware.json by platform/rootfs/build.py; read by w1700k-sniffer load.\n'
                f'SCHEMA={described["schema"]}\n'
                f'ROM_BASE={rom["base"]:#010x}\n'
                f'ROM_SIZE={rom["size"]}\n'
                f"ROM_SHA256='{' '.join(rom['sha256'])}'\n"
                "IMAGES='" + '\n'.join(lines) + "'\n")
    files[f'{FIRMWARE_DIR}/manifest'] = (manifest.encode(), 0o644)
    files[f'{FIRMWARE_DIR}/firmware.json'] = ((directory / 'firmware.json').read_bytes(), 0o644)
    return files


def _pkg_filter(with_tx=False, selected_packages=None):
    """Return `(pkg_manager, manifest, selection)` from explicit selection or the manifest's
    `default` profile when available; return `None` only when no manifest is present so callers
    can fall back to the hardcoded default lists."""
    pkg_list = selected_packages
    use_default_profile = False
    if pkg_list is None:
        env_val = os.environ.get('W1700K_PACKAGES', '').strip()
        if env_val:
            pkg_list = env_val.split(',')
        else:
            if not (ROOT / 'services/manifest.json').is_file() or not (ROOT / 'tools/pkg_manager.py').is_file():
                return None
            use_default_profile = True
    tools_dir = str(ROOT / 'tools')
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import pkg_manager
    mf = pkg_manager.load_manifest()
    if use_default_profile:
        selection = pkg_manager.resolve_selection(
            profile='default',
            with_tx=(True if with_tx else False),
            manifest=mf,
        )
    else:
        selection = pkg_manager.resolve_selection(
            selected_ids=pkg_list,
            with_tx=(None if with_tx else False),
            manifest=mf,
        )
    require(selection.ok, 'package selection conflicts: ' + '; '.join(selection.conflicts))
    return pkg_manager, mf, selection


def overlay_files(with_sdr, with_tx=False, selected_packages=None):
    """Every overlay file as {relative path: (bytes, mode)}.

    When `with_tx` is False (the default RX-only build path), the TX wrapper,
    TX config, TX daemon, and the w1700k-tx line in /etc/inittab are omitted.
    When `selected_packages` (or `W1700K_PACKAGES`) is set, unselected optional
    service binaries, wrappers, configs, and inittab lines are omitted and
    `/etc/w1700k/packages.json` is written.
    """
    pkg_ctx = _pkg_filter(with_tx=with_tx, selected_packages=selected_packages)
    omit_overlay = set()
    omit_inittab = set()
    installed_set = None
    if pkg_ctx is not None:
        pm, mf, selection = pkg_ctx
        installed_set = set(selection.resolved)
        claimed = set()
        protected_inittab = set()
        for pid in installed_set:
            pkg = mf.packages[pid]
            claimed.update(pkg.binaries)
            claimed.update(pkg.overlay_files)
            protected_inittab.update(ln.strip() for ln in pkg.inittab_entries)
        for pkg in mf.packages.values():
            if pkg.required or pkg.id in installed_set:
                continue
            for rel in (*pkg.binaries, *pkg.overlay_files):
                if not pm._is_protected_path(rel, claimed):
                    omit_overlay.add(rel)
            for ln in pkg.inittab_entries:
                stripped = ln.strip()
                if stripped and not pm._is_protected_inittab_line(stripped, protected_inittab):
                    omit_inittab.add(stripped)

    files = {}
    templates = UNIT / 'overlay'
    for path in sorted(templates.rglob('*')):
        if path.is_file():
            name = path.relative_to(templates).as_posix()
            if not with_tx and name in TX_OVERLAY_FILES:
                continue
            if installed_set is None and name in OPTIONAL_DEFAULT_OFF_OVERLAY:
                continue
            if name in omit_overlay:
                continue
            data = path.read_bytes()
            if name == 'etc/inittab' and (not with_tx or omit_inittab or installed_set is None):
                lines = [
                    line for line in data.decode().splitlines(keepends=True)
                    if (with_tx or line.strip() != TX_INITTAB_LINE)
                    and (installed_set is not None or line.strip() not in OPTIONAL_DEFAULT_OFF_INITTAB)
                    and line.strip() not in omit_inittab
                ]
                data = ''.join(lines).encode()
            files[name] = (data, overlay_mode(name))
    files['etc/fw_env.config'] = (fw_env_config().encode(), 0o644)
    if pkg_ctx is not None:
        pm, mf, selection = pkg_ctx
        budget = pm.estimate_squashfs_budget(selection.resolved, built_dir=ROOT, manifest=mf)
        stamp = {
            'schema': 1,
            'profile': os.environ.get('W1700K_PROFILE') or selection.profile,
            'packages': list(selection.resolved),
            'pruned_packages': [
                pkg.id for pkg in mf.packages.values()
                if not pkg.required and pkg.id not in installed_set
            ],
            'with_tx': 'tx' in installed_set,
            'budget': {
                'projected_bytes': budget.projected_bytes,
                'hard_limit_bytes': budget.hard_limit_bytes,
                'rollback_safe_bytes': budget.rollback_safe_bytes,
                'status': budget.status,
            },
        }
        files[pm.PACKAGES_STAMP_PATH] = ((json.dumps(stamp, indent=2) + '\n').encode('utf-8'), 0o644)
    if with_sdr:
        service_bins = [
            ('sniffer', SNIFFER),
            ('sigwatch', SIGWATCH),
            ('gps', GPSD),
            ('spectrum', SPECTRUM),
            ('radar', RADAR),
            ('elrs', ELRS),
            ('esb', ESB),
            ('esb-video', ESB_VIDEO),
            ('droneid', DRONEID),
            ('hub', HUB),
            ('sdr', SDRD),
            ('netd', NETD),
            ('mesh', MESH),
            ('ddcd', DDC),
            ('soapyremote', SOAPYREMOTE),
            ('fpvd', FPV),
        ]
        if installed_set is not None and 'wfb' in installed_set:
            service_bins.append(('wfb', WFB))
        if installed_set is not None and 'auracast' in installed_set:
            service_bins.append(('auracast', AURACAST))
        if installed_set is not None and 'tap' in installed_set:
            service_bins.append(('tap', TAP))
        if installed_set is not None and 'wireguard' in installed_set:
            service_bins.append(('wireguard', WIREGUARD))
        if installed_set is not None and 'ism' in installed_set:
            service_bins.append(('ism', ISM))
        if with_tx:
            service_bins.append(('tx', TX))
        if installed_set is not None:
            service_bins = [(pkg_id, path) for pkg_id, path in service_bins if pkg_id in installed_set]
        needed = [MODULE, *(CLIENT_DIR / name for name in CLIENTS), *(path for _, path in service_bins)]
        missing = [path for path in needed if not path.is_file()]
        hint = '; run uv run platform/linux/sdr.py' + (' --with-tx' if with_tx else '')
        require(not missing, 'missing ' + ', '.join(str(p.relative_to(ROOT)) for p in missing) + hint)
        files['lib/modules/w1700k_sdr.ko'] = (MODULE.read_bytes(), 0o644)
        for name in CLIENTS:
            files[f'usr/sbin/{name}'] = ((CLIENT_DIR / name).read_bytes(), 0o755)
        files['usr/share/licenses/w1700k_sdr/LICENSE.mt76'] = (LICENSE.read_bytes(), 0o644)
        for _, bin_path in service_bins:
            files[f'usr/sbin/{bin_path.name}'] = (bin_path.read_bytes(), 0o755)
        for name, path in SNIFFER_LICENSES.items():
            files[f'usr/share/licenses/{name}'] = (path.read_bytes(), 0o644)
        files.update(firmware_files())
    return files


def stage_overlay(files):
    """Replace the staged overlay, and drop from target/ what the old one installed.

    Buildroot copies the overlay into target/ but never removes a file an earlier
    overlay put there, so a file dropped from the overlay would otherwise stay in
    every later image.
    """
    previous = ({p.relative_to(OVERLAY).as_posix() for p in OVERLAY.rglob('*') if p.is_file()}
                if OVERLAY.is_dir() else set())
    if OVERLAY.exists():
        rmtree(OVERLAY)
    for name, (data, mode) in files.items():
        target = OVERLAY / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
    for name in sorted(previous - set(files)):
        stale = BUILDROOT_OUT / 'target' / name
        if stale.is_file() or stale.is_symlink():
            stale.unlink()


def configure():
    """Generate the Buildroot defconfig and apply it when it changed."""
    check_case_sensitive(BUILD)
    source = fetch.buildroot()
    seed = (UNIT / 'config.seed').read_text(encoding='utf-8')
    seed += (f'BR2_ROOTFS_OVERLAY="{OVERLAY.as_posix()}"\n'
             f'BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES="{(UNIT / "busybox.fragment").as_posix()}"\n'
             f'BR2_DL_DIR="{(DOWNLOADS / "buildroot").as_posix()}"\n')
    changed = write_if_changed(DEFCONFIG, seed)
    if changed or not (BUILDROOT_OUT / '.config').is_file():
        run(['make', '-C', source, f'O={BUILDROOT_OUT}', f'BR2_DEFCONFIG={DEFCONFIG}',
             'defconfig'], log=LOG)
    config = (BUILDROOT_OUT / '.config').read_text(encoding='utf-8').splitlines()
    dropped = [line for line in REQUIRED if line not in config]
    require(not dropped, 'Buildroot dropped required options: ' + ', '.join(dropped))


def check_image():
    data = ROOTFS_IMAGE.read_bytes()
    require(data[:4] == b'hsqs', f'{ROOTFS_IMAGE} is not a SquashFS image')
    require(struct.unpack_from('<I', data, 12)[0] == 131072 and
            struct.unpack_from('<H', data, 20)[0] == 6,
            'the root is not a 128 KiB-block zstd SquashFS')
    require(len(data) <= partitions.ROOTFS_VOLUME_BYTES,
            f'the root is {len(data)} bytes, over the {partitions.ROOTFS_VOLUME_BYTES}-byte '
            'rootfs volume')
    return len(data)


def current(path, *parts):
    """True when the marker file `path` records the digest of exactly these inputs."""
    return path.is_file() and path.read_text(encoding='utf-8') == digest(*parts)


def digest(*parts):
    hasher = hashlib.sha256()
    for part in parts:
        hasher.update(part if isinstance(part, bytes) else part.encode('utf-8'))
        hasher.update(b'\0')
    return hasher.hexdigest()


def toolchain():
    configure()
    inputs = (DEFCONFIG.read_text(encoding='utf-8'), (UNIT / 'busybox.fragment').read_text(encoding='utf-8'))
    marker = BUILDROOT_OUT / '.w1700k-toolchain'
    if current(marker, *inputs) and (HOST_BIN / 'bison').is_file():
        print('rootfs: toolchain is current')
        return
    if not OVERLAY.is_dir():
        stage_overlay(overlay_files(with_sdr=False))
    buildroot_make()
    buildroot_make(*HOST_PACKAGES)
    marker.write_text(digest(*inputs), encoding='utf-8', newline='\n')
    print(f'rootfs: toolchain and packages built in {BUILDROOT_OUT}')


def image(with_tx=False):
    configure()
    files = overlay_files(with_sdr=True, with_tx=with_tx)
    inputs = [DEFCONFIG.read_text(encoding='utf-8')] + [name.encode('utf-8') + mode.to_bytes(2, 'little') + data
                                                        for name, (data, mode) in sorted(files.items())]
    marker = BUILDROOT_OUT / '.w1700k-image'
    if not (current(marker, *inputs) and ROOTFS_IMAGE.is_file()):
        stage_overlay(files)
        buildroot_make()
        marker.write_text(digest(*inputs), encoding='utf-8', newline='\n')
    size = check_image()
    variant = 'with TX' if with_tx else 'RX-only (no TX)'
    print(f'rootfs: {ROOTFS_IMAGE} ({size} bytes, {variant})')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('step', choices=('toolchain', 'image'))
    tx_mode = parser.add_mutually_exclusive_group()
    tx_mode.add_argument('--with-tx', action='store_true',
                         help='include w1700k-txd, w1700k-tx, tx.conf, and its inittab entry')
    tx_mode.add_argument('--without-tx', action='store_true',
                         help='omit TX files from the rootfs (default RX-only path)')
    args = parser.parse_args(argv)
    os.umask(0o022)
    with_tx = True if args.with_tx else (False if args.without_tx else os.environ.get('W1700K_TX') == '1')
    if args.step == 'toolchain':
        toolchain()
    else:
        image(with_tx=with_tx)
    return 0


if __name__ == '__main__':
    main_guard(main)
