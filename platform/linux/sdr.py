#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build what is compiled against the unit's kernel and for the unit: the w1700k_sdr module, the
static unit-side programs, and all on-unit services under services/.

    uv run platform/linux/sdr.py              # RX-only (default: without tx)
    uv run platform/linux/sdr.py --with-tx    # include services/tx (w1700k-txd)
    uv run platform/linux/sdr.py module       # kernel/w1700k_sdr/build/w1700k_sdr.ko
    uv run platform/linux/sdr.py clients      # kernel/w1700k_sdr/build/<program>
    uv run platform/linux/sdr.py sniffer      # services/sniffer/build/unit/w1700k-sniffd
    uv run platform/linux/sdr.py tx           # services/tx/build/unit/w1700k-txd

The kernel itself is built by build.py beside this file. KDIR is a configured, built kernel
tree (default: platform/build/linux); CROSS_COMPILE the cross toolchain's prefix (default: the
one Buildroot built). The module is the kernel's own build system at work (Kbuild, through
make); everything else is compiled from here.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                  # noqa: E402

SDR = ROOT / 'kernel/w1700k_sdr'
HOST_BIN = ROOT / 'platform/build/buildroot/host/bin'
# source (kernel/w1700k_sdr/<name>.c): the program it becomes
SDR_CLIENTS = {'probe': 'mt7996-probe', 'download': 'mt7996-download', 'stream': 'mt7996-stream',
               'ctl': 'mt7996-ctl', 'ledd': 'w1700k-led'}
# Built the same way, but not clients of the driver: the reset button's service, the GPS
# receiver's power line, the low-power radio's reset line, and the link that hands either's
# serial port to a host.
UNIT_PROGRAMS = {'keyd': 'w1700k-key', 'gps': 'w1700k-gps-line', 'efr32': 'w1700k-efr32-line',
                 'port_link': 'w1700k-port-link'}
CFLAGS = ('-std=c11', '-O2', '-Wall', '-Wextra', '-Werror')


def cross():
    return os.environ.get('CROSS_COMPILE') or str(HOST_BIN / 'aarch64-buildroot-linux-musl-')


def environment():
    env = dict(os.environ)
    env['PATH'] = str(HOST_BIN) + os.pathsep + env.get('PATH', '')
    return env


def module():
    kdir = os.environ.get('KDIR') or str(ROOT / 'platform/build/linux')
    (SDR / 'build').mkdir(parents=True, exist_ok=True)
    command = ['make', '-C', kdir, 'ARCH=arm64', f'CROSS_COMPILE={cross()}', f'M={SDR}', f'MO={SDR / "build"}',
               f'-j{cbuild.jobs()}', 'modules']
    if subprocess.run(command, env=environment()).returncode:
        raise cbuild.BuildFailed('the module did not build')
    return SDR / 'build/w1700k_sdr.ko'


def clients():
    compiler, extra = cbuild.cross_compiler(HOST_BIN / 'aarch64-buildroot-linux-musl-', unit_cflags=('-mcpu=cortex-a53',))
    flags = [*CFLAGS, *extra, '-ffunction-sections', '-fdata-sections',
             f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "include"}']
    led_flags = ['-std=c11', '-Os', *extra, '-ffunction-sections', '-fdata-sections',
                 '-Wall', '-Wextra', '-Werror', f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "include"}']
    built = []
    for source, name in {**SDR_CLIENTS, **UNIT_PROGRAMS}.items():
        cbuild.program(compiler, led_flags if source == 'ledd' else flags,
                       [SDR / f'{source}.c'], SDR / 'build' / name, libs=['-lpthread', '-lm'],
                       ldflags=['-static', '-Wl,--gc-sections', '-s'], objdir=SDR / 'build/obj')
        built.append(SDR / 'build' / name)
    return built


def sniffer():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/sniffer/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the sniffer did not build')
    return ROOT / 'services/sniffer/build/unit/w1700k-sniffd'


def sigwatch():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/sigwatch/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('sigwatch did not build')
    return ROOT / 'services/sigwatch/build/unit/w1700k-sigwatchd'


def gps():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/gps/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the GPS viewer did not build')
    return ROOT / 'services/gps/build/unit/w1700k-gpsd'


def spectrum():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/spectrum/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the spectrum analyzer did not build')
    return ROOT / 'services/spectrum/build/unit/w1700k-specd'


def radar():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/radar/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the micro-Doppler radar did not build')
    return ROOT / 'services/radar/build/unit/w1700k-radard'


def elrs():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/elrs/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the ELRS sniffer did not build')
    return ROOT / 'services/elrs/build/unit/w1700k-elrsd'


def esb():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/esb/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the ESB sniffer did not build')
    return ROOT / 'services/esb/build/unit/w1700k-esbd'


def esb_video():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/esb-video/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the ESB video monitor did not build')
    return ROOT / 'services/esb-video/build/unit/w1700k-esb-videod'


def droneid():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/droneid/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the DroneID tracker did not build')
    return ROOT / 'services/droneid/build/unit/w1700k-droneidd'


def hub():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the control hub did not build')
    return ROOT / 'services/hub/build/unit/w1700k-hubd'


def netd():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/netd/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the network supervisor did not build')
    return ROOT / 'services/netd/build/unit/w1700k-netd'


def mesh():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/mesh/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the mesh daemon did not build')
    return ROOT / 'services/mesh/build/unit/w1700k-meshd'


def ddc():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/ddc/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the DDC exporter daemon did not build')
    return ROOT / 'services/ddc/build/unit/w1700k-ddcd'


def fpv():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/fpv/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the analog FPV video daemon did not build')
    return ROOT / 'services/fpv/build/unit/w1700k-fpvd'


def wfb():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/wfb/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the WFB-ng digital HD FPV daemon did not build')
    return ROOT / 'services/wfb/build/unit/w1700k-wfbd'


def auracast():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/auracast/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the Auracast LE Audio daemon did not build')
    return ROOT / 'services/auracast/build/unit/w1700k-auracastd'


def tap():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/tap/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the L2 network tap daemon did not build')
    return ROOT / 'services/tap/build/unit/w1700k-tapd'


def wireguard():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/wireguard/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the WireGuard VPN control tool did not build')
    return ROOT / 'services/wireguard/build/unit/w1700k-wgd'


def ism():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/ism/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the 2.4 GHz ISM sniffer daemon did not build')
    return ROOT / 'services/ism/build/unit/w1700k-ismd'


def soapyremote():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/soapyremote/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the SoapyRemote daemon did not build')
    return ROOT / 'services/soapyremote/build/unit/w1700k-soapyremoted'


def tx():
    env = environment()
    env['CROSS_COMPILE'] = cross()
    if subprocess.run([sys.executable, str(ROOT / 'services/tx/build.py'), 'unit'], env=env).returncode:
        raise cbuild.BuildFailed('the TX SDR service did not build')
    return ROOT / 'services/tx/build/unit/w1700k-txd'


RX_STEPS = {'module': module, 'clients': clients, 'sniffer': sniffer, 'sigwatch': sigwatch, 'gps': gps, 'spectrum': spectrum, 'radar': radar, 'ddc': ddc, 'fpv': fpv, 'wfb': wfb, 'auracast': auracast, 'tap': tap, 'wireguard': wireguard, 'ism': ism, 'soapyremote': soapyremote, 'elrs': elrs, 'esb': esb, 'esb_video': esb_video, 'droneid': droneid, 'hub': hub, 'netd': netd, 'mesh': mesh}
TX_STEPS = {'tx': tx}
STEPS = {**RX_STEPS, **TX_STEPS}
TARGET_TO_STEP = {'esb-video': 'esb_video', 'ddcd': 'ddc', 'fpvd': 'fpv'}


def _selected_default_steps(with_tx=False):
    pkg_env = os.environ.get('W1700K_PACKAGES', '').strip()
    if not pkg_env:
        if not (ROOT / 'services/manifest.json').is_file() or not (ROOT / 'tools/pkg_manager.py').is_file():
            return list(STEPS) if with_tx else list(RX_STEPS)
        import pkg_manager
        selection = pkg_manager.resolve_selection(
            profile='default',
            with_tx=(True if with_tx else False),
        )
    else:
        import pkg_manager
        selection = pkg_manager.resolve_selection(
            selected_ids=pkg_env.split(','),
            with_tx=(None if with_tx else False),
        )
    if not selection.ok:
        raise cbuild.BuildFailed('package selection conflicts: ' + '; '.join(selection.conflicts))
    steps = ['module', 'clients']
    for target in pkg_manager.selected_build_targets(selection.resolved):
        step = TARGET_TO_STEP.get(target, target)
        if step in STEPS and step not in steps:
            steps.append(step)
    return steps


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('steps', nargs='*', metavar='STEP', help=', '.join(STEPS) + ' (default: RX-only; add --with-tx for tx)')
    tx_mode = parser.add_mutually_exclusive_group()
    tx_mode.add_argument('--with-tx', action='store_true', help='include the TX SDR service (services/tx) in default steps')
    tx_mode.add_argument('--without-tx', action='store_true', help='exclude the TX SDR service from default steps (default)')
    args = parser.parse_args(argv)
    unknown = [step for step in args.steps if step not in STEPS]
    if unknown:
        parser.error('unknown step: ' + ', '.join(unknown))
    with_tx = True if args.with_tx else (False if args.without_tx else os.environ.get('W1700K_TX') == '1')
    try:
        default_steps = _selected_default_steps(with_tx=with_tx)
        for step in args.steps or default_steps:
            STEPS[step]()
    except (cbuild.BuildFailed, ValueError) as error:
        print(f'platform/linux/sdr.py: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
