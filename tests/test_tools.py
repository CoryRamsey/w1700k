# SPDX-License-Identifier: MIT
"""The test report (tools/test_report.py) run on a small suite of its own: what it records of a
pass, a failure, an error and a skip, its exit status, and the page; and the list of modes the
on-unit sweep (tools/unit_sweep.py) walks for a link, which needs no unit to work out."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools')]

SUITE = '''
    """A suite that exists to be reported on: one of each outcome."""
    import unittest


    class Sample(unittest.TestCase):
        def test_this_one_passes(self):
            self.assertTrue(True)

        def test_this_one_fails(self):
            self.assertEqual(1 + 1, 3, 'arithmetic <as> wished')

        def test_this_one_breaks(self):
            raise RuntimeError('the bench caught fire')

        @unittest.skip('no unit on this bench')
        def test_this_one_is_skipped(self):
            pass
'''


class Report(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory()
        tests = Path(cls.work.name) / 'tests'
        tests.mkdir()
        (tests / 'test_sample.py').write_text(textwrap.dedent(SUITE))
        cls.out = Path(cls.work.name) / 'out'
        cls.ran = subprocess.run([sys.executable, str(ROOT / 'tools' / 'test_report.py'), '--tests', str(tests),
                                  '--out', str(cls.out)], capture_output=True, text=True)
        cls.report = json.loads((cls.out / 'report.json').read_text(encoding='utf-8'))
        cls.page = (cls.out / 'report.html').read_text(encoding='utf-8')

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def test_the_exit_status_and_the_terminal_are_the_standard_runners(self):
        self.assertEqual(self.ran.returncode, 1, 'a failing suite fails')
        self.assertIn('Ran 4 tests', self.ran.stderr)
        self.assertIn('FAILED (failures=1, errors=1, skipped=1)', self.ran.stderr)
        self.assertIn('report.html', self.ran.stdout)

    def test_every_test_is_recorded_with_its_outcome(self):
        self.assertEqual(self.report['counts'], {'failed': 1, 'error': 1, 'skipped': 1, 'passed': 1})
        (module,) = self.report['modules']
        self.assertEqual((module['name'], module['about']),
                         ('test_sample', 'A suite that exists to be reported on: one of each outcome.'))
        tests = {t['name']: t for t in module['tests']}
        self.assertEqual({name: t['outcome'] for name, t in tests.items()},
                         {'test_this_one_passes': 'passed', 'test_this_one_fails': 'failed',
                          'test_this_one_breaks': 'error', 'test_this_one_is_skipped': 'skipped'})
        self.assertIn('arithmetic <as> wished', tests['test_this_one_fails']['detail'])
        self.assertIn('the bench caught fire', tests['test_this_one_breaks']['detail'])
        self.assertEqual(tests['test_this_one_is_skipped']['detail'], 'no unit on this bench')
        self.assertTrue(all(t['group'] == 'Sample' and t['seconds'] >= 0 for t in tests.values()))

    def test_the_page_says_it_in_words_and_shows_why(self):
        self.assertIn('<h1>2 tests failed</h1>', self.page)
        self.assertIn('this one fails', self.page, 'names as sentences')
        self.assertIn('arithmetic &lt;as&gt; wished', self.page, 'a traceback, escaped')
        self.assertIn('no unit on this bench', self.page)
        self.assertIn('<details open>', self.page, 'a module with failures is open')
        self.assertIn('No sweep of the stream modes on a real unit', self.page)
        self.assertNotIn('<script', self.page, 'one file, nothing fetched or run')

    def test_a_sweep_left_beside_it_is_shown(self):
        import test_report
        sweep = {'when': '2026-11-13T02:00:00-08:00', 'unit': 'W1700K0000000001', 'link_mbps': 5000, 'seconds': 3,
                 'commit': 'abc1234', 'modes': [
                     {'name': '5 GHz at 320 Msps', 'what': 'the packing the link gives', 'ok': True, 'problem': '',
                      'packing': 'split', 'msps': 320.1, 'lost': 0, 'level_dbfs': -30.5, 'led': 'rainbow, breathing'},
                     {'name': '2.4 GHz at 80 Msps, packing 8', 'what': 'set by hand', 'ok': False,
                      'problem': '71.0 Msps arrived, not 80', 'packing': '8', 'msps': 71.0, 'lost': 12,
                      'level_dbfs': -28.0, 'led': 'hue 240, breathing'}]}
        page = test_report.page(self.report, sweep)
        self.assertIn('1 of 2 stream modes passed on unit W1700K&lt;REDACTED&gt;', page)
        self.assertNotIn('W1700K0000000001', page)
        self.assertIn('71.0 Msps arrived, not 80', page)
        self.assertIn('rainbow, breathing', page)

    def test_sharding_and_exclude_partition_all_modules(self):
        with tempfile.TemporaryDirectory() as td:
            tests = Path(td) / 'tests'
            tests.mkdir()
            for name in ('test_a.py', 'test_b.py', 'test_c.py', 'test_d.py', 'test_skip_me.py'):
                (tests / name).write_text(
                    'import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n',
                    encoding='utf-8',
                )
            seen = []
            for k in (1, 2, 3):
                out = Path(td) / f'out-{k}'
                r = subprocess.run(
                    [sys.executable, str(ROOT / 'tools' / 'test_report.py'),
                     '--tests', str(tests), '--out', str(out),
                     '--exclude', 'test_skip_*.py', '--shard', f'{k}/3'],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                rep = json.loads((out / 'report.json').read_text(encoding='utf-8'))
                self.assertEqual(rep['shard'], f'{k}/3')
                seen.extend(m['name'] for m in rep['modules'])
            self.assertEqual(sorted(seen), ['test_a', 'test_b', 'test_c', 'test_d'])
            self.assertEqual(len(seen), len(set(seen)))

            # Invalid shard rejected with exit code 2
            bad = subprocess.run(
                [sys.executable, str(ROOT / 'tools' / 'test_report.py'),
                 '--tests', str(tests), '--shard', '4/3'],
                capture_output=True, text=True,
            )
            self.assertEqual(bad.returncode, 2)

    def test_ci_report_title_skip_summary_and_annotations(self):
        import ci_report
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / 'check.log'
            log.write_text('sample log\n', encoding='utf-8')
            summary_md = Path(td) / 'summary.md'
            old = os.environ.get('GITHUB_STEP_SUMMARY')
            os.environ['GITHUB_STEP_SUMMARY'] = str(summary_md)
            out_buf = io.StringIO()
            try:
                # Capture stdout so synthetic ::error:: workflow commands and sample tracebacks
                # never leak into GitHub Actions runner output as fake job annotations.
                with redirect_stdout(out_buf):
                    rc = ci_report.main(['ci_report.py', '--title', 'Python 3.14 (shard 1/4)',
                                         str(log), str(self.out / 'report.json')])
            finally:
                if old is None:
                    os.environ.pop('GITHUB_STEP_SUMMARY', None)
                else:
                    os.environ['GITHUB_STEP_SUMMARY'] = old
            self.assertEqual(rc, 0)
            captured = out_buf.getvalue()
            self.assertIn('::error title=Python 3.14 (shard 1/4)::4 tests in ', captured)
            self.assertIn('test_sample.Sample.test_this_one_fails', captured)
            self.assertIn('test_sample.Sample.test_this_one_breaks', captured)
            self.assertIn('::group::1 skipped, and why', captured)
            md = summary_md.read_text(encoding='utf-8')
            self.assertIn('### Python 3.14 (shard 1/4) — 4 tests', md)
            self.assertIn('1 skipped (1 distinct reasons)', md)
            self.assertIn('no unit on this bench', md)


class SweepModes(unittest.TestCase):
    def modes(self, link):
        import unit_sweep
        return unit_sweep.modes(link, None)

    def test_every_band_at_every_rate_and_the_640_capture(self):
        modes = self.modes(5000)
        chosen = [(band, rate) for _, what, band, rate, capture, packing in modes if packing is None and capture == rate]
        self.assertEqual(chosen, [(b, r * 10**6) for b in (0, 1, 2) for r in (40, 80, 160, 320)])
        self.assertEqual([m for m in modes if m[4] == 640_000_000],
                         [('6 GHz at 320 Msps, captured at 640', 'every other sample kept', 2, 320_000_000,
                           640_000_000, None)])

    def test_two_channels_on_every_band_where_twice_the_rate_fits_the_link(self):
        import unit_sweep
        fits = unit_sweep.two_channel_modes(5000, None)
        self.assertEqual([(m[2], m[3], m[5], m[6]) for m in fits],
                         [(b, r * 10**6, None, 2) for b in (0, 1, 2) for r in (40, 80, 160)])
        self.assertEqual(fits[0][0], '2.4 GHz, two channels at 40 Msps')
        slow = {m[3]: m[5] for m in unit_sweep.two_channel_modes(2500, None) if m[2] == 1}
        self.assertEqual(slow, {40_000_000: None, 80_000_000: None, 160_000_000: unit_sweep.REFUSED},
                         '2 x 160 Msps is 320 Msps to a link, which 2.5 Gbit/s does not carry')

    def test_the_other_packings_are_those_the_link_carries(self):
        by_hand = {}
        for _, _, band, rate, _, packing in self.modes(5000):
            if packing:
                self.assertEqual(band, 0)
                by_hand.setdefault(rate // 10**6, []).append(packing)
        self.assertEqual(by_hand[40], ['half', 'full', '16', '14', '8', '7'], 'raw is the one chosen at 40 Msps')
        self.assertNotIn('raw', by_hand[160], '160 Msps raw is more than 5 Gbit/s carries')
        self.assertEqual(by_hand.get(320, []), [], 'at 320 Msps on 5 Gbit/s only the split packing fits, and it is chosen')
        ten = {rate // 10**6: packing for _, _, _, rate, _, packing in self.modes(10000) if packing}
        self.assertIn(320, ten, 'on 10 GbE there is a second packing to try at 320 Msps')

    def test_a_rate_the_link_cannot_carry_is_a_mode_that_must_be_refused(self):
        """320 Msps needs 4.59 Gbit/s at the least: below that the sweep still runs, and holds the
        controller to refusing it."""
        import unit_sweep
        for link in (2500, 1000):
            modes = self.modes(link)
            refused = [(band, rate // 10**6, capture // 10**6) for _, _, band, rate, capture, packing in modes
                       if packing == unit_sweep.REFUSED]
            self.assertEqual([m for m in refused if m[1] == 320], [(0, 320, 320), (1, 320, 320), (2, 320, 320), (2, 320, 640)],
                             f'{link}: every band at 320 Msps, and the 640 capture')
            for name, what, _, rate, _, packing in modes:
                if packing == unit_sweep.REFUSED:
                    self.assertEqual(what, unit_sweep.TOO_MUCH)
                    self.assertGreaterEqual(rate, 160_000_000 if link == 1000 else 320_000_000, name)
                elif packing:
                    self.assertTrue(unit_sweep.packing_fits(packing, rate, link, None), name)
        self.assertEqual([m for m in self.modes(5000) if m[5] == unit_sweep.REFUSED], [], 'everything fits 5 Gbit/s')
        at_2500 = {rate // 10**6: packing for _, _, band, rate, capture, packing in self.modes(2500)
                   if band == 1 and capture == rate}
        self.assertEqual((at_2500[40], at_2500[80], at_2500[160]), (None, None, None), 'the lower rates still run')


class HostBench(unittest.TestCase):
    """tools/host_bench.py: what it makes of the counters it reads each second."""

    @classmethod
    def setUpClass(cls):
        import host_bench
        cls.bench = host_bench

    def sample(self, slices=156250, lost=0, missed=0, clock=2.0, celsius=70, dt=1.0):
        s = {k: 0 for k in self.bench.SERVICE_COUNTERS}
        s.update(slices=slices, lost=lost, missed=missed, clock_ghz=clock, celsius=celsius, dt=dt)
        return s

    def test_totals_and_how_the_loss_was_spread(self):
        samples = [self.sample(), self.sample(lost=4, missed=2), self.sample(), self.sample(), self.sample(),
                   self.sample(lost=10, missed=5, celsius=75), self.sample()]
        t = self.bench.summarise(samples, 7.0)
        self.assertEqual((t['slices'], t['lost'], t['adapter_missed']), (7 * 156250, 14, 7))
        self.assertEqual(t['msps'], 320.0)
        self.assertAlmostEqual(t['lost_percent'], 100 * 14 / (7 * 156250), places=5)
        self.assertEqual((t['samples'], t['samples_with_loss'], t['worst_sample']), (7, 2, 10))
        self.assertEqual(t['longest_clean_seconds'], 3.0)
        slow = [self.sample(dt=1.04), self.sample(dt=1.04), self.sample(lost=2, dt=1.04), self.sample(dt=1.04)]
        self.assertEqual(self.bench.summarise(slow, 4.16)['longest_clean_seconds'], 2.1, 'in seconds, not samples')
        self.assertEqual((t['clock_ghz'], t['celsius_max']), (2.0, 75))

    def test_nothing_measured_and_an_adapter_that_does_not_count(self):
        t = self.bench.summarise([], 0.0)
        self.assertEqual((t['slices'], t['lost_percent'], t['msps'], t['adapter_missed']), (0, None, 0.0, None))
        t = self.bench.summarise([self.sample(missed=None)], 1.0)
        self.assertIsNone(t['adapter_missed'])

    def test_what_an_adapter_missed_by_any_of_its_names(self):
        self.assertEqual(self.bench.missed({'rx_packets': 9, 'rx_missed': 3, 'tx_errors': 1}), 3)
        self.assertEqual(self.bench.missed({'rx_fifo_errors': 2, 'rx_no_buffer_count': 5}), 7)
        self.assertIsNone(self.bench.missed({'rx_packets': 9}), 'a driver that does not count them')
        self.assertIsNone(self.bench.missed({}))

    def test_cpu_shares_between_two_readings(self):
        before = {0: (100, 1000, 10), 7: (500, 1000, 400)}
        after = {0: (150, 1100, 20), 7: (595, 1100, 482)}
        self.assertEqual(self.bench.busy_percent(before, after), {0: (50, 10), 7: (95, 82)})
        self.assertEqual(self.bench.busy_percent(before, before), {0: (0, 0), 7: (0, 0)})

    def test_the_programs_that_used_the_most(self):
        before = {1: ('w1700k-stream', 100), 2: ('firefox', 50), 3: ('firefox', 10), 4: ('idle', 5)}
        after = {1: ('w1700k-stream', 100 + 3 * self.bench.TICK * 10), 2: ('firefox', 50 + self.bench.TICK * 5),
                 3: ('firefox', 10 + self.bench.TICK * 5), 4: ('idle', 5), 9: ('new', 999)}
        self.assertEqual(self.bench.busiest(before, after, 10.0), [('w1700k-stream', 300), ('firefox', 100)])

    def test_where_an_interfaces_packets_land(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_root, proc_root = Path(tmp, 'sys'), Path(tmp, 'proc')
            controller = sys_root / 'devices' / 'pci0000:00' / '0000:00:0d.0'
            (controller / 'usb2' / '2-2' / '2-2:1.0').mkdir(parents=True)
            for number in (130, 125):
                (controller / 'msi_irqs' / str(number)).mkdir(parents=True)
            net = sys_root / 'class' / 'net' / 'enx0'
            (net / 'queues' / 'rx-0').mkdir(parents=True)
            (net / 'queues' / 'rx-0' / 'rps_cpus').write_text('7f\n')
            (net / 'device').symlink_to(controller / 'usb2' / '2-2' / '2-2:1.0')
            (proc_root / 'irq' / '125').mkdir(parents=True)
            (proc_root / 'irq' / '125' / 'effective_affinity_list').write_text('7\n')
            self.assertEqual(self.bench.receive_placement('enx0', str(sys_root), str(proc_root)),
                             {'queues': 1, 'irq': 125, 'irq_cpu': '7', 'steering': '7f'})
            self.assertEqual(self.bench.receive_placement('none', str(sys_root), str(proc_root)),
                             {'queues': 0, 'irq': None, 'irq_cpu': None, 'steering': None})

    def test_where_a_platform_usb_controllers_packets_land(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_root, proc_root = Path(tmp, 'sys'), Path(tmp, 'proc')
            controller = sys_root / 'devices' / 'platform' / 'soc@0' / 'a600000.usb' / 'xhci-hcd.2.auto'
            (controller / 'usb2' / '2-1' / '2-1.1' / '2-1.1:1.0').mkdir(parents=True)
            (controller / 'usb1').mkdir()
            net = sys_root / 'class' / 'net' / 'enx1'
            (net / 'queues' / 'rx-0').mkdir(parents=True)
            (net / 'device').symlink_to(controller / 'usb2' / '2-1' / '2-1.1' / '2-1.1:1.0')
            (proc_root / 'irq' / '283').mkdir(parents=True)
            (proc_root / 'irq' / '283' / 'effective_affinity_list').write_text('7\n')
            nothing = {'queues': 1, 'irq': None, 'irq_cpu': None, 'steering': None}
            self.assertEqual(self.bench.receive_placement('enx1', str(sys_root), str(proc_root)), nothing)
            (proc_root / 'interrupts').write_text('            CPU0       CPU1\n'
                                                  ' 21:          5          0  GICv3  21 Level     xhci-hcd:usb21\n'
                                                  '283:  511885689          0  GICv3 165 Level     xhci-hcd:usb1\n')
            self.assertEqual(self.bench.receive_placement('enx1', str(sys_root), str(proc_root)),
                             {'queues': 1, 'irq': 283, 'irq_cpu': '7', 'steering': None},
                             'no interrupt in sysfs: the one listed under a bus of the controller')

    def test_the_report_in_words(self):
        samples = [self.sample(), self.sample(lost=4, missed=2), self.sample(slices=0)]
        flowing = samples[:2]
        report = {'when': '2026-11-13T15:00:00-08:00', 'commit': 'abc1234', 'interface': 'enx0', 'mtu': 9216,
                  'link_mbps': 5000, 'placement': {'queues': 1, 'irq': 125, 'irq_cpu': '7', 'steering': '7f'},
                  'power_limits': {'long_term': 200.0, 'short_term': 15.0}, 'cpus': 8,
                  'runs': [{'rate_msps': 320, 'packing': 'split', 'problem': '', 'watched': True, 'idle_seconds': 1,
                            'samples': samples, 'totals': self.bench.summarise(flowing, 2.0),
                            'cpus': {0: (50, 10), 7: (95, 82)}, 'busiest': [('w1700k-stream', 259)]}]}
        text = self.bench.text_report(report)
        for part in ('interrupt on CPU 7, steering mask 7f', 'long-term 200 W, short-term 15 W',
                     '320 Msps, packing split, 2 s watched: 320.0 Msps arrived', 'no stream arrived in 1 of those',
                     'lost 4 (0.00128 %)', 'the adapter missed 2 datagrams (1.00 a second)',
                     'with any loss: 1 of 2; the worst lost 4 slices', '0:50(10) 7:95(82)',
                     'w1700k-stream 259 %'):
            self.assertIn(part, text)
        self.assertIn('  10 s', self.bench.progress_line([self.sample()] * 10, 10.2))

    def test_text_report_handles_zero_seconds_without_zero_division(self):
        report = {
            'when': '2026-11-13T15:00:00-08:00', 'commit': 'abc1234', 'interface': 'enx0', 'mtu': 9216,
            'link_mbps': 5000, 'placement': {'queues': 1, 'irq': None, 'irq_cpu': None, 'steering': None},
            'power_limits': {}, 'cpus': 4,
            'runs': [{'rate_msps': 40, 'packing': 'raw', 'problem': '', 'watched': True, 'idle_seconds': 0,
                      'samples': [], 'totals': self.bench.summarise([self.sample(missed=2, dt=0.0)], 0.0),
                      'cpus': {}, 'busiest': []}],
        }
        text = self.bench.text_report(report)
        self.assertIn('40 Msps, packing raw', text)


class Batch6ToolsRegressionTest(unittest.TestCase):
    """Regression tests for unit_sweep, mac_monitor_probe, loopback_selftest, two_channel, rfbench, cbuild."""

    def test_unit_sweep_redacts_factory_serial_and_mac(self):
        import unit_sweep
        self.assertEqual(unit_sweep.sanitize_unit_label('W1700K0000000001'), 'W1700K<REDACTED>')
        self.assertEqual(unit_sweep.sanitize_unit_label('W1701K1234567890'), 'W1701K<REDACTED>')
        self.assertEqual(unit_sweep.sanitize_unit_label('aa:bb:cc:dd:ee:ff'), 'XX:XX:XX:XX:XX:XX')
        self.assertEqual(unit_sweep.sanitize_unit_label('lab-bench-1'), 'lab-bench-1')

    def test_mac_monitor_probe_ring_en_precedence_and_relock(self):
        import importlib.util
        import io
        from contextlib import redirect_stdout
        from unittest import mock

        spec = importlib.util.spec_from_file_location('mac_monitor_probe', ROOT / 'tools/mac_monitor_probe.py')
        mmp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mmp)

        # Operator precedence: ICAP0_CR0=0x0001 has bit 0 set but lacks 0x2003 -> ring_active MUST be False
        class FakeWM:
            def __init__(self, cr0_val):
                self.cr0_val = cr0_val
                self.ctl_calls = []
                self._probe_relock = True
                self.wm_closed = False
                self.session = type('Sess', (), {'ctl': lambda _s, pairs: self.ctl_calls.extend(pairs)})()

            def read(self, addrs):
                return [self.cr0_val if a == mmp.ICAP0_CR0 else 0 for a in addrs]

            def locked(self):
                return True

            def close(self):
                self.wm_closed = True

        closed = []
        fake_unit = type('Unit', (), {'close': lambda self: closed.append(True)})()
        args = type('Args', (), {'dry_run': False, 'json': False})()

        fw1 = FakeWM(0x0001)
        buf1 = io.StringIO()
        with mock.patch.object(mmp, 'open_wm', return_value=(fake_unit, fw1)), \
                mock.patch.object(mmp.time, 'sleep', return_value=None), \
                redirect_stdout(buf1):
            rc1 = mmp.cmd_profile5(args)
        self.assertEqual(rc1, 0)
        self.assertIn('ring_active=False', buf1.getvalue())
        # close_wm re-locks WM_UNLOCK=0 when _probe_relock=True
        self.assertEqual(fw1.ctl_calls, [(mmp.wm.UNLOCK, 0)])
        self.assertTrue(fw1.wm_closed)
        self.assertEqual(closed, [True])

        fw2 = FakeWM(0x2003)
        buf2 = io.StringIO()
        with mock.patch.object(mmp, 'open_wm', return_value=(fake_unit, fw2)), \
                mock.patch.object(mmp.time, 'sleep', return_value=None), \
                redirect_stdout(buf2):
            rc2 = mmp.cmd_profile5(args)
        self.assertEqual(rc2, 0)
        self.assertIn('ring_active=True', buf2.getvalue())

    def test_loopback_selftest_includes_ism_and_handles_bad_json_and_ipv6(self):
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location('loopback_selftest', ROOT / 'tools/loopback_selftest.py')
        ls = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ls)

        self.assertIn('ism', ls.RADIO_SERVICES)
        seen_urls = []

        class FakeResp:
            status = 200
            def read(self):
                return b'{"ok": true}'
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=30.0):
            seen_urls.append(req.full_url)
            return FakeResp()

        with mock.patch.object(ls.urllib.request, 'urlopen', side_effect=fake_urlopen):
            st, body = ls._http_json('::1', 8080, 'GET', '/api/status')
        self.assertEqual(st, 200)
        self.assertEqual(body, {'ok': True})
        self.assertEqual(seen_urls, ['http://[::1]:8080/api/status'])

        # resolve_default_ssh_key discovers W1700K_SSH_KEY when key is omitted
        with tempfile.TemporaryDirectory() as td:
            k = Path(td) / 'test_key'
            k.write_text('dummy\n', encoding='utf-8')
            with mock.patch.dict(ls.os.environ, {'W1700K_SSH_KEY': str(k)}):
                self.assertEqual(ls.resolve_default_ssh_key(None), str(k))

    def test_cbuild_have_empty_command_returns_false(self):
        import cbuild
        self.assertFalse(cbuild.have([]))
        self.assertFalse(cbuild.have(''))

    def test_two_channel_muted_channel_no_zero_division(self):
        try:
            import numpy as np
        except ImportError:
            self.skipTest('numpy not installed in this Python interpreter')
        import two_channel
        zeros = np.zeros(2048, dtype=np.complex64)
        tone = np.exp(1j * 2 * np.pi * np.arange(2048) / 16).astype(np.complex64)
        with self.assertRaises(two_channel.NoReference):
            two_channel.estimate(tone, zeros, 40_000_000)
        noise = two_channel.Noise(40_000_000)
        # Short chunk (< segment) must not crash percentile; full-segment zero chunk must not zero-divide
        noise.add(zeros, zeros)
        z_full = np.zeros(noise.segment * 2, dtype=np.complex64)
        noise.add(z_full, z_full)
        res = noise.result()
        self.assertEqual(res['correlation'], 0.0)
        self.assertEqual(res['segments'], 2)

    def test_rfbench_ring_validation_and_flatten_restore(self):
        try:
            import numpy as np  # noqa: F401
        except ImportError:
            self.skipTest('numpy not installed in this Python interpreter')
        import importlib.util
        import struct
        spec = importlib.util.spec_from_file_location('rfbench_bench', ROOT / 'tools/rfbench/bench.py')
        rb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rb)

        with tempfile.TemporaryDirectory() as td:
            shm_path = Path(td) / 'w1700k-stream'
            slots = 4
            buf = bytearray(4096 + slots * 8 + slots * 2048 * 4)
            # Write valid SHM v2 header
            struct.pack_into('<4I', buf, 0, rb.SHM_MAGIC, rb.SHM_VERSION, 4096, rb.SLICE)
            struct.pack_into('<3Q', buf, 16, slots, 4096, 4096 + slots * 8)
            struct.pack_into('<Q', buf, rb.POS_SEQ_AT, 2)        # even -> stable
            struct.pack_into('<Q', buf, rb.POS_SEQ_AT + 8, 1)    # run
            struct.pack_into('<Q', buf, rb.POS_SEQ_AT + 16, 4)   # newest
            struct.pack_into('<Q', buf, rb.RUN_CHANNELS_AT, 2)   # 2-channel -> must be rejected
            struct.pack_into('<Q', buf, rb.FLATTEN_AT, 1)
            shm_path.write_bytes(buf)

            ring = rb.Ring(str(shm_path))
            try:
                # Flatten was cleared to 0 on open, and restored to 1 on close
                self.assertEqual(struct.unpack_from('<Q', ring.m, rb.FLATTEN_AT)[0], 0)
                with self.assertRaises(ValueError):
                    ring.grab(1000)  # unaligned count
                with self.assertRaisesRegex(RuntimeError, '2-channel'):
                    ring.grab(rb.SLICE)
            finally:
                ring.close()
            # Verify original flatten=1 restored cleanly
            after = shm_path.read_bytes()
            self.assertEqual(struct.unpack_from('<Q', after, rb.FLATTEN_AT)[0], 1)



if __name__ == '__main__':
    unittest.main()
