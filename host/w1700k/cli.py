# SPDX-License-Identifier: MIT
"""w1700k: control a W1700K SDR from the host.

    w1700k load [--band B]          load our firmware and bring the radio up, every band at its
                                    LO and sample rate (a few seconds)
    w1700k band B [--rate 40|80|160|320|640/2] [--lo FREQ]
                                    capture band B (at another sample rate, Msps, or LO); 640/2:
                                    band 2 captured at 640 Msps, every other sample streamed
    w1700k start [--packing P] [--channels 2]
                                    stream IQ: 14-bit raw where the link carries it, else packed, else fewer bits;
                                    --channels 2: chains 0 and 1 of the band together, as two channels
                                    to 28 bits (lossless): every chunk, or every other at 320 Msps
    w1700k stop
    w1700k status [--rf]            receiver state (--rf: read the active band's RF registers)
    w1700k tune FREQ                LO of the active band, e.g. 5250M, 5.25G or 2441.000123M
                                    (any Hz in the band's range, on the synthesizer's grid)
    w1700k gain (--agc | --lna 0..4 --lpf 0..9)
    w1700k filter 20|40|80|160|320|auto
                                    analog filter of the active band, MHz, set by hand; auto:
                                    every band's filter follows its sample rate again (the default)
    w1700k trim 0..31               filter RC trim of the active band
    w1700k occupancy [--seconds S] [--per-second N] [--threshold DB] [--keep]
                                    what is in the air around the LO, from the radio's own DSP
                                    core beside the stream that runs: per bin and per Wi-Fi
                                    channel, how strong and what share of the time (occupancy.py)
    w1700k sdr status|start|tune|stop ...
                                    unified 3-tier SDR control (libiio / soapyremote / wideband)
                                    with shared WebUI <-> SSH state and interleaved DDC
    w1700k serve [--packing P]      JSON requests on stdin, replies and events on stdout
    w1700k push [--from DIR] [--to DIR]
                                    development: copy a fresh driver and clients to the unit
    w1700k fw                       development: our WM's and WA's status blocks

The configuration is ~/.config/w1700k/config.json (see config.py).
"""
import argparse
import json
from dataclasses import replace
import re
import shlex
import signal
import sys
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from pathlib import Path

from . import config as config_mod
from . import efr32
from . import gps
from . import occupancy
from .config import REPO
from .controller import PACKINGS, Controller, serve
from .radio import RATE_CODE
from .rf import FILTER_CODE
from .unit import Unit

CLIENTS = ('mt7996-probe', 'mt7996-download', 'mt7996-stream', 'mt7996-ctl', 'w1700k-led')
MODULE = 'w1700k_sdr.ko'
DEV_DIR = '/tmp/w1700k'
# --rate: '40'..'320' (captured at the sample rate) and '640/2' (radio.RATE_CODE)
RATE_CHOICES = {(f'{sr // 1_000_000}' if sr == cr else f'{cr // 1_000_000}/{cr // sr}'): (sr, cr)
                for sr, cr in RATE_CODE}


def frequency(text):
    """Hz from '5250000000', '5250M', '5.25G' or '5250e6'."""
    match = re.fullmatch(r'\s*([0-9.]+(?:e[0-9]+)?)\s*([kKmMgG]?)(?:[hH][zZ])?\s*', text)
    if not match:
        raise argparse.ArgumentTypeError(f'not a frequency: {text}')
    scale = {'': 1, 'k': 10 ** 3, 'm': 10 ** 6, 'g': 10 ** 9}[match.group(2).lower()]
    try:
        return int((Decimal(match.group(1)) * scale).to_integral_value(ROUND_HALF_EVEN))
    except InvalidOperation:
        raise argparse.ArgumentTypeError(f'not a frequency: {text}')


def signed_frequency(text):
    """Signed Hz from '-5M', '+2.5M', '0', '-1500000'."""
    match = re.fullmatch(r'\s*([+-]?[0-9.]+(?:e[0-9]+)?)\s*([kKmMgG]?)(?:[hH][zZ])?\s*', text)
    if not match:
        raise argparse.ArgumentTypeError(f'not a signed frequency: {text}')
    scale = {'': 1, 'k': 10 ** 3, 'm': 10 ** 6, 'g': 10 ** 9}[match.group(2).lower()]
    try:
        return int((Decimal(match.group(1)) * scale).to_integral_value(ROUND_HALF_EVEN))
    except InvalidOperation:
        raise argparse.ArgumentTypeError(f'not a signed frequency: {text}')


def sdr_command(config, args, unit=None):
    """`w1700k sdr ...`: unified 3-tier SDR control delegated over SSH to on-unit `w1700k-sdrctl`."""
    own_unit = unit is None
    if unit is None:
        unit = Unit(config.unit)
    try:
        argv = ['/usr/sbin/w1700k-sdrctl', args.sdr_cmd]
        if args.sdr_cmd == 'start':
            argv.append(args.tier)
        argv += ['--owner', 'ssh']
        if getattr(args, 'json', False):
            argv.append('--json')
        if getattr(args, 'force', False):
            argv.append('--force')
        if args.sdr_cmd in ('start', 'tune'):
            if args.band is not None:
                argv += ['--band', str(args.band)]
            if args.freq is not None:
                argv += ['--freq', str(args.freq)]
            if args.rf_lo is not None:
                argv += ['--rf-lo', str(args.rf_lo)]
            if args.ddc is not None:
                argv += ['--ddc', str(args.ddc)]
            if args.rate is not None:
                argv += ['--rate', str(args.rate)]
            if getattr(args, 'rf_lo_pin', False):
                argv.append('--rf-lo-pin')
            if getattr(args, 'no_rf_lo_pin', False):
                argv.append('--no-rf-lo-pin')
        if args.sdr_cmd == 'start':
            if args.packing:
                argv += ['--packing', args.packing]
            if args.dst_ip:
                argv += ['--dst-ip', args.dst_ip]
            if args.link_mbps is not None:
                argv += ['--link-mbps', str(args.link_mbps)]
            if args.iface:
                argv += ['--iface', args.iface]
            if args.legacy:
                argv.append('--legacy')
        cmd = ' '.join(shlex.quote(a) for a in argv)
        res = unit.run(cmd, timeout=60)
        if res.stdout:
            sys.stdout.write(res.stdout.decode(errors='replace'))
            sys.stdout.flush()
        if res.stderr:
            sys.stderr.write(res.stderr.decode(errors='replace'))
            sys.stderr.flush()
        return int(res.returncode)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f'w1700k sdr {args.sdr_cmd}: {exc}', file=sys.stderr)
        return 1
    finally:
        if own_unit:
            unit.close()


def _print_event(event):
    kind = event.get('event')
    if kind == 'progress':
        print(f'[{event["fraction"] * 100:3.0f}%] {event["text"]}', file=sys.stderr, flush=True)
    elif kind == 'log':
        print(f'{event["level"]}: {event["text"]}', file=sys.stderr, flush=True)


def push(config, source, target):
    """Copy the driver and the clients to the unit (development builds)."""
    unit = Unit(config.unit)
    names = (MODULE,) + CLIENTS
    missing = [n for n in names if not (source / n).is_file()]
    if missing:
        raise SystemExit(f'{source}: missing {", ".join(missing)}; build kernel/w1700k_sdr first')
    for name in names:
        unit.push((source / name).read_bytes(), f'{target}/{name}', mode=None if name == MODULE else '755')
    print(f'pushed {len(names)} files to {unit.target}:{target}. Use them with\n'
          f'  "unit": {{"bin_dir": "{target}", "module": "{target}/{MODULE}"}}\n'
          'in the configuration; the next `w1700k load` loads this driver.', file=sys.stderr)


def radio_command(config, args):
    """`w1700k efr32 ...`: the low-power radio. No receiver state is involved, so no controller."""
    unit = Unit(config.unit)
    try:
        if args.radio == 'status':
            result = efr32.status(unit)
        elif args.radio in ('on', 'off'):
            result = dict(efr32.switch(unit, args.radio == 'on', args.keep), port=efr32.status(unit).get('port'))
        elif args.radio == 'identify':
            link = efr32.open_link(unit)
            try:
                result = efr32.identify(link)
            finally:
                link.close()
        else:
            # Ended by an interrupt or by being told to end (a service's way), either way cleanly.
            signal.signal(signal.SIGINT, signal.default_int_handler)
            signal.signal(signal.SIGTERM, signal.default_int_handler)
            efr32.pty(unit, args.baud, announce=lambda path: print(path, flush=True), name=args.name)
            return 0
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, ValueError, OSError) as exc:
        print(f'w1700k efr32 {args.radio}: {exc}', file=sys.stderr)
        return 1
    finally:
        unit.close()
    print(json.dumps(result))
    return 0


def gps_command(config, args):
    """`w1700k gps ...`: the GPS receiver. No receiver state of ours is involved, so no controller."""
    unit = Unit(config.unit)
    try:
        if args.gps == 'status':
            result = gps.status(unit)
        elif args.gps in ('on', 'off'):
            result = dict(gps.switch(unit, args.gps == 'on', args.keep), port=gps.status(unit).get('port'))
        elif args.gps == 'check':
            link = gps.open_link(unit, args.baud)
            try:
                result = gps.check(link, args.seconds)
            finally:
                link.close()
        else:
            signal.signal(signal.SIGINT, signal.default_int_handler)
            signal.signal(signal.SIGTERM, signal.default_int_handler)
            gps.pty(unit, args.baud, announce=lambda path: print(path, flush=True), name=args.name)
            return 0
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, ValueError, OSError) as exc:
        print(f'w1700k gps {args.gps}: {exc}', file=sys.stderr)
        return 1
    finally:
        unit.close()
    print(json.dumps(result, indent=1))
    return 0


def build_parser():
    ap = argparse.ArgumentParser(prog='w1700k', description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--config', type=Path, help='configuration file')
    sub = ap.add_subparsers(dest='command', required=True)
    p = sub.add_parser('load', help='load our firmware and bring the radio up')
    p.add_argument('--band', type=int, choices=(0, 1, 2), help='band to capture afterwards')
    p.add_argument('--force', action='store_true', help='take over even if WebUI/SSH holds an active SDR session')
    p = sub.add_parser('band', help='capture another band, sample rate or LO')
    p.add_argument('band', type=int, choices=(0, 1, 2))
    p.add_argument('--rate', choices=RATE_CHOICES, help='Msps; 640/2: band 2 at 640 Msps, every other sample')
    p.add_argument('--lo', type=frequency)
    p = sub.add_parser('start', help='start streaming')
    p.add_argument('--packing', choices=PACKINGS,
                   help='set the packing by hand, instead of the one the sample rate and the link give')
    p.add_argument('--channels', type=int, choices=(1, 2), default=1,
                   help='2: two receive chains of the band (0 and 1), sampled together, each at the sample rate')
    p.add_argument('--force', action='store_true', help='take over even if WebUI/SSH holds an active SDR session')
    sub.add_parser('stop', help='stop streaming')
    p = sub.add_parser('status', help='print the receiver state')
    p.add_argument('--rf', action='store_true', help="also read the active band's RF registers")
    p = sub.add_parser('tune', help='retune the active band')
    p.add_argument('frequency', type=frequency)
    g = p.add_mutually_exclusive_group()
    g.add_argument('--keep-phase', dest='phase', action='store_const', const='keep',
                   help='move the LO with the synthesizer\'s lock kept, so the phase between the chains stays; '
                        'refused where the lock does not reach (16 MHz from where it locked, 12 at 2.4 GHz). The rule while '
                        'two channels are streamed, where it reaches')
    g.add_argument('--relock', dest='phase', action='store_const', const='relock',
                   help='lock the synthesizer again (the rule otherwise): the chains\' phase lands at random in '
                        'one of two states half a turn apart')
    p = sub.add_parser('rephase', help='start one chain\'s LO path again: its phase against the other chains lands '
                                       'anew in one of its two states (two_channel.py align uses it)')
    p.add_argument('--chain', type=int, default=1)
    p = sub.add_parser('gain', help='gain of the active band')
    p.add_argument('--agc', action='store_true')
    p.add_argument('--lna', type=int, choices=range(5))
    p.add_argument('--lpf', type=int, choices=range(10))
    p = sub.add_parser('filter', help='analog filter of the active band')
    p.add_argument('mhz', choices=[str(w) for w in sorted(FILTER_CODE)] + ['auto'],
                   help='MHz, set by hand; auto: follow the sample rate')
    p = sub.add_parser('trim', help='filter RC trim of the active band')
    p.add_argument('code', type=int, choices=range(32))
    p = sub.add_parser('occupancy', help="spectrum occupancy around the LO, measured by the radio's DSP core "
                                         'beside the running stream')
    p.add_argument('--seconds', type=float, default=occupancy.SECONDS, help='how long a report covers')
    p.add_argument('--per-second', type=int, default=occupancy.PER_SECOND, help='snapshots a second, about')
    p.add_argument('--threshold', type=float, default=occupancy.THRESHOLD_DB,
                   help='dB above the noise floor from which a bin is busy')
    p.add_argument('--keep', action='store_true', help='leave it running afterwards')
    p = sub.add_parser('sdr', help='unified 3-tier SDR control (libiio / soapyremote / wideband) with interleaved DDC')
    sdr_sub = p.add_subparsers(dest='sdr_cmd', required=True)
    q = sdr_sub.add_parser('status', help='show live unified SDR state (shared with WebUI)')
    q.add_argument('--json', action='store_true', help='emit raw JSON')
    q = sdr_sub.add_parser('start', help='start one of the 3 SDR streaming tiers')
    q.add_argument('tier', choices=('libiio', 'soapyremote', 'wideband'))
    q.add_argument('--band', type=int, choices=(0, 1, 2))
    q.add_argument('--freq', '--center', dest='freq', type=frequency, help='effective center frequency (Hz, M, G)')
    q.add_argument('--rf-lo', dest='rf_lo', type=frequency, help='pin wideband RF LO (Hz, M, G)')
    q.add_argument('--ddc', '--offset', dest='ddc', type=signed_frequency, help='signed DDC offset from RF LO (Hz, M)')
    q.add_argument('--rate', type=frequency, help='requested sample rate (<=20M auto-engages DDC on libiio/soapyremote)')
    q.add_argument('--rf-lo-pin', dest='rf_lo_pin', action='store_true', help='keep RF LO pinned while retuning DDC')
    q.add_argument('--packing', choices=PACKINGS, help='wideband packing schedule (wideband tier only)')
    q.add_argument('--dst-ip', dest='dst_ip', help='wideband UDP destination IP (wideband tier only)')
    q.add_argument('--link-mbps', dest='link_mbps', type=int, help='wideband link speed Mbps')
    q.add_argument('--iface', help='wideband export interface (e.g. eth1)')
    q.add_argument('--legacy', action='store_true', help='opt-in legacy rtl_tcp/raw VFO ports on libiio tier')
    q.add_argument('--force', action='store_true', help='take over even if WebUI or another radio service holds the radio')
    q.add_argument('--json', action='store_true', help='emit raw JSON')
    q = sdr_sub.add_parser('tune', help='live tune active SDR tier (glitch-free DDC offset when inside span)')
    q.add_argument('--band', type=int, choices=(0, 1, 2))
    q.add_argument('--freq', '--center', dest='freq', type=frequency, help='effective center frequency (Hz, M, G)')
    q.add_argument('--rf-lo', dest='rf_lo', type=frequency, help='wideband RF LO (Hz, M, G)')
    q.add_argument('--ddc', '--offset', dest='ddc', type=signed_frequency, help='signed DDC offset from RF LO (Hz, M)')
    q.add_argument('--rate', type=frequency, help='requested sample rate')
    q.add_argument('--rf-lo-pin', dest='rf_lo_pin', action='store_true')
    q.add_argument('--no-rf-lo-pin', '--unpin-rf-lo', dest='no_rf_lo_pin', action='store_true')
    q.add_argument('--force', action='store_true')
    q.add_argument('--json', action='store_true', help='emit raw JSON')
    q = sdr_sub.add_parser('stop', help='stop active SDR tier')
    q.add_argument('--force', action='store_true', help='stop even if owned by WebUI')
    q.add_argument('--json', action='store_true', help='emit raw JSON')
    p = sub.add_parser('serve', help='JSON control protocol on stdin/stdout')
    p.add_argument('--packing', choices=PACKINGS,
                   help="set every stream's packing by hand (as export.packing in the configuration)")
    p = sub.add_parser('push', help='copy a development driver and clients to the unit')
    p.add_argument('--from', dest='source', type=Path, default=REPO / 'kernel' / 'w1700k_sdr' / 'build')
    p.add_argument('--to', dest='target', default=DEV_DIR)
    sub.add_parser('fw', help="our WM's and WA's status blocks (development)")
    p = sub.add_parser('efr32', help='the low-power radio (Bluetooth LE, Zigbee/Thread): its state, and its '
                                     'serial port on this host')
    radio = p.add_subparsers(dest='radio', required=True)
    radio.add_parser('status', help='whether it runs, what start-up does, whether its port is there')
    for name in ('on', 'off'):
        q = radio.add_parser(name, help='let it run' if name == 'on' else 'hold it in reset')
        q.add_argument('--keep', action='store_true', help='at every start-up from now on too')
    radio.add_parser('identify', help='ask the radio what firmware it runs (it transmits nothing for this)')
    q = radio.add_parser('pty', help="the radio's serial port as a terminal device here, until stopped; what a "
                                     'host sends through it may make the unit transmit')
    q.add_argument('--baud', type=int, default=efr32.BAUD, choices=efr32.BAUDS)
    q.add_argument('--name', type=Path, help='a path to make a link to the device at, for as long as this runs')
    p = sub.add_parser('gps', help='the GPS receiver: its state, and its serial port on this host')
    receiver = p.add_subparsers(dest='gps', required=True)
    receiver.add_parser('status', help='whether it runs, what start-up does, whether its port is there')
    for name in ('on', 'off'):
        q = receiver.add_parser(name, help='let it run' if name == 'on' else 'switch it off')
        q.add_argument('--keep', action='store_true', help='at every start-up from now on too')
    q = receiver.add_parser('check', help='listen for a few seconds: does it talk, has it a fix (never where)')
    q.add_argument('--seconds', type=float, default=3.0)
    q.add_argument('--baud', type=int, default=gps.BAUD, choices=gps.BAUDS)
    q = receiver.add_parser('pty', help="the receiver's serial port as a terminal device here, until stopped: "
                                        'for gpsd, pygpsclient or any program that reads a serial GPS')
    q.add_argument('--baud', type=int, default=gps.BAUD, choices=gps.BAUDS)
    q.add_argument('--name', type=Path, help='a path to make a link to the device at, for as long as this runs')
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        config = config_mod.load(args.config)
    except config_mod.ConfigError as exc:
        raise SystemExit(f'configuration: {exc}')
    if args.command == 'push':
        push(config, args.source, args.target)
        return 0
    if args.command == 'efr32':
        return radio_command(config, args)
    if args.command == 'gps':
        return gps_command(config, args)
    if args.command == 'sdr':
        return sdr_command(config, args)
    if args.command == 'serve':
        if args.packing:
            config = replace(config, export=replace(config.export, packing=args.packing))
        serve(Controller(config))
        return 0
    controller = Controller(config, emit=_print_event)
    try:
        controller.attach()
        result = run_command(controller, args)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f'w1700k {args.command}: {exc}', file=sys.stderr)
        return 1
    finally:
        controller.close()
    print(json.dumps(result if result is not None else controller.state(), indent=1))
    return 0


def run_command(controller, args):
    command = args.command
    if command == 'load':
        controller.load(args.band, force=getattr(args, 'force', False))
    elif command == 'band':
        rate, capture = RATE_CHOICES.get(args.rate, (None, None))
        controller.configure(args.band, rate, args.lo, capture)
    elif command == 'start':
        controller.start(args.packing, args.channels, force=getattr(args, 'force', False))
    elif command == 'stop':
        controller.stop()
    elif command == 'status':
        if args.rf:
            return dict(controller.state(), rf_registers=controller.rf_status())
    elif command == 'tune':
        controller.tune(args.frequency, args.phase)
    elif command == 'rephase':
        controller.rephase(args.chain)
    elif command == 'gain':
        if not args.agc and (args.lna is None or args.lpf is None):
            raise ValueError('gain: --agc, or both --lna and --lpf')
        controller.gain(args.agc, args.lna, args.lpf)
    elif command == 'filter':
        if args.mhz == 'auto':
            controller.filter_follow(True)
        else:
            controller.filter(int(args.mhz))
    elif command == 'trim':
        controller.trim(args.code)
    elif command == 'occupancy':
        return controller.occupancy(args.seconds, args.per_second, args.threshold, args.keep)
    elif command == 'fw':
        w = controller._wm()
        show = lambda st, plain: {k: v if k in plain else f'{v:#010x}' for k, v in st.items()}
        return {'wm': show(w.status(), ('beats', 'traps', 'state', 'version', 'calls')),
                'wa': show(w.wa_status(), ('beats', 'calls'))}
    return None


if __name__ == '__main__':
    sys.exit(main())
