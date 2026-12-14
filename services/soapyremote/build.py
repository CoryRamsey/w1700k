#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the pure-C11 SoapyRemote RPC & IQ streaming daemon (w1700k-soapyremote).

    uv run services/soapyremote/build.py host     # for this machine (build/host/)
    uv run services/soapyremote/build.py unit     # for the unit: static, aarch64 musl (build/unit/)
    uv run services/soapyremote/build.py clean

Zero external runtime dependencies (no C++ or libSoapySDR).
"""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                  # noqa: E402

NAME = 'w1700k-soapyremoted'
SOURCES = ('main.c', 'soapy_rpc.c', 'soapy_conv.c', 'soapy_radio.c', 'soapy_stream.c', 'soapy_ssdp.c')
SHARED_COMMON = ('services/common/src/radio.c',)
INCLUDES = ('services/soapyremote/src', 'services/common/src', 'include', 'include/uapi', 'firmware')
CFLAGS = ('-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-fno-strict-aliasing',
          '-fno-math-errno', '-fno-trapping-math', '-ffunction-sections', '-fdata-sections', '-pthread')
UNIT_CFLAGS = ('-mcpu=cortex-a53',)
CROSS_DEFAULT = ROOT / 'platform/build/buildroot/host/bin/aarch64-buildroot-linux-musl-'


def build(kind):
    """Build w1700k-soapyremote for 'host' or 'unit'; returns its path."""
    out = HERE / 'build' / kind
    if kind == 'unit':
        compiler, extra = cbuild.cross_compiler(CROSS_DEFAULT, UNIT_CFLAGS)
        ldflags = ['-static', *cbuild.gc_sections_ldflags(kind), '-s']
    else:
        compiler, extra, ldflags = cbuild.tool('CC', 'cc'), [], []
    includes = [f'-I{ROOT / path}' for path in INCLUDES]
    flags = [*CFLAGS, *extra, *cbuild.words('CFLAGS'), *includes]
    hot_flags = [*CFLAGS, '-O3', *extra, *cbuild.words('CFLAGS'), *includes]
    hot_names = {'soapy_stream.c', 'soapy_conv.c'}
    cold_sources = [HERE / 'src' / name for name in SOURCES if name not in hot_names] + [ROOT / path for path in SHARED_COMMON]
    hot_sources = [HERE / 'src' / name for name in SOURCES if name in hot_names]
    objects = (cbuild.compile_all(compiler, flags, cold_sources, out / 'obj') +
               cbuild.compile_all(compiler, hot_flags, hot_sources, out / 'obj'))
    target = out / cbuild.exe_name(NAME, kind)
    cbuild.link(compiler, ['-pthread', *ldflags, *cbuild.words('LDFLAGS')], objects, ['-lm'], target)
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('what', nargs='*', metavar='WHAT', help='host (the default), unit, clean')
    args = parser.parse_args(argv)
    for what in args.what:
        if what not in ('host', 'unit', 'clean'):
            parser.error(f'{what}: host, unit or clean')
    try:
        for what in args.what or ['host']:
            if what == 'clean':
                cbuild.rmtree(HERE / 'build')
            else:
                print(f'soapyremote: {build(what).relative_to(ROOT)}')
    except cbuild.BuildFailed as error:
        print(f'soapyremote: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
