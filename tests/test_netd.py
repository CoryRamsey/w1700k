# SPDX-License-Identifier: MIT
"""Unit tests for T0-09: w1700k-netd, DHCP-client-first + fallback state machine,
Rogue-DHCP Sentinel, mDNS/LLMNR/NetBIOS-NS, 0.0.0.0 wildcard binds, and anti-brick
network.conf backward compatibility."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'platform/rootfs/overlay'
NETD_SRC = ROOT / 'services/netd/src'
NETD_BUILD = ROOT / 'services/netd/build.py'
NETD_BIN = ROOT / 'services/netd/build/host/w1700k-netd'
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(sys.platform == 'linux', 'Linux netlink/packet socket APIs (use `uv run build.py check` with Docker on macOS/Windows)')
class NetdCoreCTests(unittest.TestCase):
    """Compile and execute tests/netd_check.c under strict -Os -Wall -Wextra -Werror."""

    @unittest.skipUnless(CC, 'no C compiler')
    def test_c_state_machine_wire_and_mdns(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-netd-c-') as td:
            exe = Path(td) / 'netd_check'
            sources = [
                ROOT / 'tests/netd_check.c',
                NETD_SRC / 'conf.c',
                NETD_SRC / 'fsm.c',
                NETD_SRC / 'dhcp_wire.c',
                NETD_SRC / 'mdns.c',
                NETD_SRC / 'netlink.c',
            ]
            cmd = [
                CC, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                f'-I{NETD_SRC}', *[str(s) for s in sources], '-o', str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'compile failed:\n{res.stderr}')
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'netd_check failed:\n{run.stderr}\n{run.stdout}')
            self.assertIn('ALL netd_check C tests passed!', run.stdout)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class NetdCliAndDryRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if CC:
            env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror')
            subprocess.run([sys.executable, str(NETD_BUILD), 'host'], check=True, env=env)

    @unittest.skipUnless(CC, 'no C compiler')
    def test_dry_run_legacy_and_static_network_conf(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-netd-cli-') as td:
            td = Path(td)
            # Legacy provisioned network.conf (no NET_MODE) -> auto default, exact 10.77.0.1/24 MTU 9216
            legacy = td / 'legacy.conf'
            legacy.write_text(
                'MGMT_IF=lan3\nMGMT_ADDRESS=192.168.1.1/24\nMGMT_DHCP=1\n'
                'EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\nEXPORT_MTU=9216\nEXPORT_DHCP=1\n',
                encoding='utf-8',
            )
            r = subprocess.run([str(NETD_BIN), '--conf', str(legacy), '--dry-run'],
                               capture_output=True, text=True, check=True)
            d = json.loads(r.stdout)
            self.assertEqual(d['mode'], 'auto')
            self.assertEqual(d['resolv_path'], '/run/resolv.conf')
            self.assertTrue(d['mdns'] and d['llmnr'] and not d['netbios'])
            by_name = {i['name']: i for i in d['interfaces']}
            self.assertEqual(by_name['eth1']['static_cidr'], '10.77.0.1/24')
            self.assertEqual(by_name['eth1']['fallback_mtu'], 9216)
            self.assertEqual(by_name['lan3']['static_cidr'], '192.168.1.1/24')
            self.assertEqual(by_name['eth2']['static_cidr'], '10.77.1.1/24')
            self.assertEqual(by_name['lan4']['static_cidr'], '192.168.77.1/24')

            # Explicit NET_MODE=static
            stat = td / 'static.conf'
            stat.write_text('NET_MODE=static\nEXPORT_ADDRESS=10.77.0.1/24\n', encoding='utf-8')
            r2 = subprocess.run([str(NETD_BIN), '--conf', str(stat), '--dry-run'],
                                capture_output=True, text=True, check=True)
            d2 = json.loads(r2.stdout)
            self.assertEqual(d2['mode'], 'static')
            self.assertTrue(all(i['mode'] == 'static' for i in d2['interfaces']))

            # Missing conf -> safe built-in defaults (never bricks)
            r3 = subprocess.run([str(NETD_BIN), '--conf', str(td / 'nonexistent.conf'), '--dry-run'],
                                capture_output=True, text=True, check=True)
            d3 = json.loads(r3.stdout)
            self.assertEqual(d3['interfaces'][0]['static_cidr'], '10.77.0.1/24')
            self.assertEqual(d3['interfaces'][0]['config_mode'], 'auto')
            self.assertIn('bridge_supported', d3)

    @unittest.skipUnless(CC, 'no C compiler')
    def test_dry_run_t2_17_flexible_port_roles_and_bridge_fallback(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-netd-roles-') as td:
            td = Path(td)
            conf = td / 'roles.conf'

            # EXPORT2_ROLE=off, mgmt, export, tap_passive and LAN4_ROLE=off, aux, mgmt, tap_passive
            cases = [
                ('EXPORT2_ROLE=off\nLAN4_ROLE=off\n',
                 ('off', 'off', 'off', False), ('off', 'off', 'off', False)),
                ('EXPORT2_MTU=9216\nEXPORT2_ROLE=mgmt\nLAN4_ROLE=aux\n',
                 ('mgmt', 'auto', 'mgmt', True), ('aux', 'auto', 'aux', True)),
                ('EXPORT2_ROLE=export\nLAN4_ROLE=mgmt\n',
                 ('export', 'auto', 'export', True), ('mgmt', 'auto', 'mgmt', True)),
                ('EXPORT2_ROLE=tap_passive\nLAN4_ROLE=tap_passive\n',
                 ('tap_passive', 'tap_passive', 'tap_passive', False),
                 ('tap_passive', 'tap_passive', 'tap_passive', False)),
            ]
            for text, exp_e2, exp_l4 in cases:
                conf.write_text(text, encoding='utf-8')
                r = subprocess.run([str(NETD_BIN), '--conf', str(conf), '--dry-run'],
                                   capture_output=True, text=True, check=True)
                d = json.loads(r.stdout)
                by_name = {i['name']: i for i in d['interfaces']}
                # Anti-brick: eth1 always stays 10.77.0.1/24 export MTU 9216
                self.assertEqual(by_name['eth1']['static_cidr'], '10.77.0.1/24')
                self.assertEqual(by_name['eth1']['fallback_mtu'], 9216)
                self.assertEqual(by_name['eth1']['role'], 'export')
                self.assertEqual(
                    (by_name['eth2']['role'], by_name['eth2']['mode'],
                     by_name['eth2']['config_mode'], by_name['eth2']['dhcp_server']),
                    exp_e2, text,
                )
                self.assertEqual(
                    (by_name['lan4']['role'], by_name['lan4']['mode'],
                     by_name['lan4']['config_mode'], by_name['lan4']['dhcp_server']),
                    exp_l4, text,
                )
                if exp_e2[0] == 'mgmt':
                    self.assertEqual(by_name['eth2']['fallback_mtu'], 1500)
                    self.assertLess(by_name['eth2']['metric'], by_name['eth1']['metric'])
                if exp_e2[0] == 'export':
                    self.assertEqual(by_name['eth2']['fallback_mtu'], 9216)

            # Graceful bridge fallback when kernel lacks CONFIG_BRIDGE (W1700K_NETD_BRIDGE_SUPPORTED=0)
            conf.write_text('LAN4_ROLE=bridge\nEXPORT2_MODE=bridge\n', encoding='utf-8')
            r_nobr = subprocess.run(
                [str(NETD_BIN), '--conf', str(conf), '--dry-run'],
                capture_output=True, text=True, check=True,
                env=dict(os.environ, W1700K_NETD_BRIDGE_SUPPORTED='0'),
            )
            d_nobr = json.loads(r_nobr.stdout)
            self.assertFalse(d_nobr['bridge_supported'])
            self.assertIn('bridge_unsupported', d_nobr['warnings'])
            by_nobr = {i['name']: i for i in d_nobr['interfaces']}
            self.assertEqual(by_nobr['lan4']['role'], 'aux')
            self.assertEqual(by_nobr['lan4']['config_mode'], 'bridge')
            self.assertEqual(by_nobr['lan4']['warning'], 'bridge_unsupported')
            self.assertEqual(by_nobr['eth2']['role'], 'export2')
            self.assertEqual(by_nobr['eth2']['config_mode'], 'bridge')
            self.assertEqual(by_nobr['eth2']['warning'], 'bridge_unsupported')
            # eth1 and lan3 must NEVER be broken when bridge is unsupported
            self.assertEqual(by_nobr['eth1']['static_cidr'], '10.77.0.1/24')
            self.assertEqual(by_nobr['lan3']['static_cidr'], '192.168.1.1/24')
            self.assertEqual(by_nobr['lan3']['role'], 'mgmt')

            # Bridge active when kernel has CONFIG_BRIDGE (W1700K_NETD_BRIDGE_SUPPORTED=1)
            conf.write_text('LAN4_ROLE=bridge\n', encoding='utf-8')
            r_br = subprocess.run(
                [str(NETD_BIN), '--conf', str(conf), '--dry-run'],
                capture_output=True, text=True, check=True,
                env=dict(os.environ, W1700K_NETD_BRIDGE_SUPPORTED='1'),
            )
            d_br = json.loads(r_br.stdout)
            self.assertTrue(d_br['bridge_supported'])
            self.assertEqual(d_br['warnings'], [])
            by_br = {i['name']: i for i in d_br['interfaces']}
            self.assertIn('br-lan', by_br)
            self.assertEqual(by_br['br-lan']['role'], 'bridge')
            self.assertEqual(by_br['br-lan']['static_cidr'], '192.168.1.1/24')
            self.assertEqual(by_br['lan3']['mode'], 'bridge')
            self.assertEqual(by_br['lan4']['mode'], 'bridge')
            self.assertEqual(by_br['eth1']['static_cidr'], '10.77.0.1/24')


class OverlayScriptsAndWildcardBindsTest(unittest.TestCase):
    def test_all_overlay_scripts_pass_sh_n(self):
        scripts = sorted((OVERLAY / 'usr/sbin').iterdir()) + sorted((OVERLAY / 'etc/init.d').iterdir())
        self.assertGreater(len(scripts), 10)
        for script in scripts:
            if not script.is_file():
                continue
            res = subprocess.run(['sh', '-n', str(script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'sh -n failed on {script.name}: {res.stderr}')

    def test_w1700k_network_anti_brick_static_fallback(self):
        """w1700k-network sets static 10.77.0.1/24 + MTU 9216 when NET_MODE=static OR when w1700k-netd is absent."""
        with tempfile.TemporaryDirectory(prefix='w1700k-net-sh-') as td:
            td = Path(td)
            log = td / 'ip.log'
            fakebin = td / 'bin'
            fakebin.mkdir()
            ip_fake = fakebin / 'ip'
            ip_fake.write_text(f'#!/bin/sh\necho "ip $*" >> "{log}"\nexit 0\n', encoding='utf-8')
            ip_fake.chmod(0o755)
            net_conf = td / 'network.conf'
            net_conf.write_text(
                'NET_MODE=static\nMGMT_IF=lan3\nMGMT_ADDRESS=192.168.1.1/24\n'
                'EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\nEXPORT_MTU=9216\n',
                encoding='utf-8',
            )
            env = dict(os.environ, PATH=f'{fakebin}:{os.environ.get("PATH", "")}',
                       W1700K_NETWORK_CONF=str(net_conf), W1700K_NETD=str(td / 'no-netd'))
            res = subprocess.run(['sh', str(OVERLAY / 'usr/sbin/w1700k-network')],
                                 capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = log.read_text(encoding='utf-8').splitlines()
            self.assertIn('ip link set eth1 mtu 9216', calls)
            self.assertIn('ip address replace 10.77.0.1/24 brd + dev eth1', calls)
            self.assertIn('ip address replace 192.168.1.1/24 brd + dev lan3', calls)

            # Even in NET_MODE=auto, if w1700k-netd binary is missing, anti-brick fallback configures static!
            log.unlink()
            net_conf.write_text(
                'NET_MODE=auto\nMGMT_IF=lan3\nMGMT_ADDRESS=192.168.1.1/24\n'
                'EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\nEXPORT_MTU=9216\n',
                encoding='utf-8',
            )
            res2 = subprocess.run(['sh', str(OVERLAY / 'usr/sbin/w1700k-network')],
                                  capture_output=True, text=True, env=env)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn('ip address replace 10.77.0.1/24 brd + dev eth1', log.read_text(encoding='utf-8').splitlines())

            # In NET_MODE=auto with netd present, w1700k-network leaves off & tap_passive secondary ports to netd
            if Path('/sys/class/net/lo').is_dir():
                log.unlink()
                fake_netd = td / 'fake-netd'
                fake_netd.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                fake_netd.chmod(0o755)
                net_conf.write_text(
                    'NET_MODE=auto\nMGMT_IF=lo\nEXPORT_IF=lo\n'
                    'EXPORT2_IF=lo\nEXPORT2_ROLE=off\n'
                    'AUX_IF=lo\nLAN4_ROLE=tap_passive\n',
                    encoding='utf-8',
                )
                env3 = dict(env, W1700K_NETD=str(fake_netd))
                res3 = subprocess.run(['sh', str(OVERLAY / 'usr/sbin/w1700k-network')],
                                      capture_output=True, text=True, env=env3)
                self.assertEqual(res3.returncode, 0, res3.stderr)
                calls3 = log.read_text(encoding='utf-8').splitlines()
                # Only MGMT_IF + EXPORT_IF brought up (2x `ip link set lo up`), NOT EXPORT2_IF (off) or AUX_IF (tap_passive)
                self.assertEqual(calls3.count('ip link set lo up'), 2, calls3)

    def test_service_wrappers_default_to_wildcard_0_0_0_0_and_respect_overrides(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-binds-') as td:
            td = Path(td)
            net = td / 'network.conf'
            net.write_text('EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\n', encoding='utf-8')
            base_env = dict(os.environ, W1700K_NETWORK_CONF=str(net))

            checks = [
                ('w1700k-hub', 'W1700K_HUB_CONF', 'HUB_LISTEN', '--listen'),
                ('w1700k-sniffer', 'W1700K_SNIFFER_CONF', 'SNIFFER_LISTEN', '--listen'),
                ('w1700k-sigwatch', 'W1700K_SIGWATCH_CONF', 'SIGWATCH_LISTEN', '--listen'),
                ('w1700k-gpsview', 'W1700K_GPSVIEW_CONF', 'GPSVIEW_LISTEN', '--listen'),
                ('w1700k-elrs', 'W1700K_ELRS_CONF', 'ELRS_LISTEN', '--listen'),
                ('w1700k-esb', 'W1700K_ESB_CONF', 'ESB_LISTEN', '--listen'),
                ('w1700k-droneid', 'W1700K_DRONEID_CONF', 'DRONEID_LISTEN', '--listen'),
                ('w1700k-spectrum', 'W1700K_SPECTRUM_CONF', 'SPECTRUM_LISTEN', '--listen'),
                ('w1700k-radar', 'W1700K_RADAR_CONF', 'RADAR_LISTEN', '--listen'),
                ('w1700k-tx', 'W1700K_TX_CONF', 'TX_LISTEN', '--listen'),
            ]
            for script_name, conf_env, listen_key, flag in checks:
                conf = td / f'{script_name}.conf'
                conf.write_text(f'{listen_key}=\n', encoding='utf-8')
                env = dict(base_env, **{conf_env: str(conf), 'W1700K_GPS': '/bin/false'})
                r = subprocess.run(['sh', str(OVERLAY / 'usr/sbin' / script_name), 'args'],
                                   capture_output=True, text=True, env=env)
                self.assertEqual(r.returncode, 0, f'{script_name}: {r.stderr}')
                args = r.stdout.splitlines()
                self.assertEqual(args[args.index(flag) + 1], '0.0.0.0', script_name)

                # Explicit override still honored
                conf.write_text(f'{listen_key}=10.77.0.1\n', encoding='utf-8')
                r2 = subprocess.run(['sh', str(OVERLAY / 'usr/sbin' / script_name), 'args'],
                                    capture_output=True, text=True, env=env)
                args2 = r2.stdout.splitlines()
                self.assertEqual(args2[args2.index(flag) + 1], '10.77.0.1', script_name)

            # w1700k-sigwatch connects to 127.0.0.1 when sniffer binds 0.0.0.0
            sw_conf = td / 'sw.conf'
            sw_conf.write_text('SIGWATCH_LISTEN=\n', encoding='utf-8')
            sn_conf = td / 'sn.conf'
            sn_conf.write_text('SNIFFER_LISTEN=\nSNIFFER_PORT=57012\n', encoding='utf-8')
            r_sw = subprocess.run(
                ['sh', str(OVERLAY / 'usr/sbin/w1700k-sigwatch'), 'args'],
                capture_output=True, text=True,
                env=dict(base_env, W1700K_SIGWATCH_CONF=str(sw_conf), W1700K_SNIFFER_CONF=str(sn_conf)),
            )
            sw_args = r_sw.stdout.splitlines()
            self.assertEqual(sw_args[sw_args.index('--wifi-host') + 1], '127.0.0.1')

            # w1700k-esb-video binds 0.0.0.0:57017 and TCP fallback uses 127.0.0.1:57014
            ev_conf = td / 'ev.conf'
            ev_conf.write_text('ESB_VIDEO_LISTEN=\nESB_VIDEO_PORT=57017\n', encoding='utf-8')
            esb_conf = td / 'esb_tcp.conf'
            esb_conf.write_text('ESB_LISTEN=\nESB_PORT=57014\nESB_PCAP_UNIX=\n', encoding='utf-8')
            r_ev = subprocess.run(
                ['sh', str(OVERLAY / 'usr/sbin/w1700k-esb-video'), 'args'],
                capture_output=True, text=True,
                env=dict(base_env, W1700K_ESB_VIDEO_CONF=str(ev_conf), W1700K_ESB_CONF=str(esb_conf)),
            )
            ev_args = r_ev.stdout.splitlines()
            self.assertEqual(ev_args[ev_args.index('-listen') + 1], '0.0.0.0:57017')
            self.assertEqual(ev_args[ev_args.index('-source') + 1], '127.0.0.1:57014')

            # w1700k-sdr resolves live IPv4 from /run/w1700k-net/<iface>.env
            # Stub `ip` on PATH so host routing tables (e.g. non-eth0 CI runners) cannot
            # override EXPORT_IF=eth1 via resolve_egress_iface() or leak a runner IP.
            fake_bin = td / 'bin'
            fake_bin.mkdir()
            fake_ip = fake_bin / 'ip'
            fake_ip.write_text('#!/bin/sh\nexit 1\n', encoding='utf-8')
            fake_ip.chmod(0o755)
            sdr_env = dict(base_env, PATH=f'{fake_bin}:{os.environ.get("PATH", "")}')

            net_run = td / 'net-run'
            net_run.mkdir()
            (net_run / 'eth1.env').write_text('IFACE=eth1\nROLE=export\nCONFIG_MODE=auto\nSTATE=dhcp\nIP=192.168.50.42\n', encoding='utf-8')
            sdr_conf = td / 'sdr.conf'
            sdr_conf.write_text('SDR_PORT=7700\n', encoding='utf-8')
            r_sdr = subprocess.run(
                ['sh', str(OVERLAY / 'usr/sbin/w1700k-sdr'), 'args'],
                capture_output=True, text=True,
                env=dict(sdr_env, W1700K_SDR_CONF=str(sdr_conf), W1700K_NET_RUN=str(net_run),
                         W1700K_SDR_RUN=str(td / 'sdr-run')),
            )
            sdr_args = r_sdr.stdout.splitlines()
            self.assertEqual(sdr_args[sdr_args.index('--iface') + 1], 'eth1')
            self.assertEqual(sdr_args[sdr_args.index('--src-ip') + 1], '192.168.50.42')

            # w1700k-sdr with SDR_IFACE=eth2 uses eth2.env or EXPORT2_ADDRESS fallback
            net.write_text('EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\n'
                           'EXPORT2_IF=eth2\nEXPORT2_ADDRESS=10.77.1.1/24\n', encoding='utf-8')
            sdr_conf.write_text('SDR_IFACE=eth2\nSDR_PORT=7700\n', encoding='utf-8')
            r_sdr2 = subprocess.run(
                ['sh', str(OVERLAY / 'usr/sbin/w1700k-sdr'), 'args'],
                capture_output=True, text=True,
                env=dict(sdr_env, W1700K_SDR_CONF=str(sdr_conf), W1700K_NET_RUN=str(net_run),
                         W1700K_SDR_RUN=str(td / 'sdr-run')),
            )
            sdr2_args = r_sdr2.stdout.splitlines()
            self.assertEqual(sdr2_args[sdr2_args.index('--iface') + 1], 'eth2')
            self.assertEqual(sdr2_args[sdr2_args.index('--src-ip') + 1], '10.77.1.1')

            # w1700k-sdr without SDR_IFACE follows `ip -4 route get` when a non-eth0 egress exists
            fake_ip.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = "-4" ] && [ "$2" = "route" ] && [ "$3" = "get" ]; then\n'
                '  echo "10.77.1.10 dev eth2 src 10.77.1.1 uid 0"\n'
                '  exit 0\n'
                'fi\n'
                'exit 1\n',
                encoding='utf-8',
            )
            sdr_conf.write_text('SDR_PORT=7700\nSDR_DST_IP=10.77.1.10\n', encoding='utf-8')
            r_sdr3 = subprocess.run(
                ['sh', str(OVERLAY / 'usr/sbin/w1700k-sdr'), 'args'],
                capture_output=True, text=True,
                env=dict(sdr_env, W1700K_SDR_CONF=str(sdr_conf), W1700K_NET_RUN=str(net_run),
                         W1700K_SDR_RUN=str(td / 'sdr-run')),
            )
            sdr3_args = r_sdr3.stdout.splitlines()
            self.assertEqual(sdr3_args[sdr3_args.index('--iface') + 1], 'eth2')
            self.assertEqual(sdr3_args[sdr3_args.index('--src-ip') + 1], '10.77.1.1')


class WiringAndProvisioningSafetyTest(unittest.TestCase):
    def test_inittab_busybox_build_and_sandbox_deploy_wiring(self):
        inittab = (OVERLAY / 'etc/inittab').read_text(encoding='utf-8').splitlines()
        self.assertIn('::respawn:/usr/sbin/w1700k-netd', inittab)
        self.assertNotIn('::respawn:/usr/sbin/w1700k-dhcp', inittab)

        frag = (ROOT / 'platform/rootfs/busybox.fragment').read_text(encoding='utf-8').splitlines()
        self.assertIn('CONFIG_UDHCPC=y', frag)
        self.assertIn('CONFIG_FEATURE_UDHCPC_ARPING=y', frag)
        self.assertIn('CONFIG_UDHCPD=y', frag)

        sd = _load('sd_netd_test', 'tools/sandbox_deploy.py')
        self.assertIn('netd', sd.RX_SERVICES)
        # Critical anti-brick safety: network.conf must NEVER be overwritten by OVERLAY_CONFS
        self.assertNotIn('network.conf', sd.OVERLAY_CONFS)
        self.assertTrue(any(rel == 'etc/w1700k/network.conf' for rel, _, _ in sd.PROVISIONED_FILES))

        build_mod = _load('build_netd_test', 'build.py')
        self.assertIn('netd', build_mod.TARGETS)
        self.assertIn('netd', build_mod.TARGETS['all'][0])

        sdr_mod = _load('sdr_netd_test', 'platform/linux/sdr.py')
        self.assertIn('netd', sdr_mod.RX_STEPS)

        rootfs_mod = _load('rootfs_netd_test', 'platform/rootfs/build.py')
        self.assertEqual(rootfs_mod.NETD.name, 'w1700k-netd')

        # Ensure BusyBox ip sets IFA_BROADCAST (brd +) and kernel enables CONFIG_IP_MULTICAST=y
        netlink_src = (NETD_SRC / 'netlink.c').read_text(encoding='utf-8')
        self.assertIn('"brd", "+"', netlink_src)
        kcfg = (ROOT / 'platform/linux/receiver.config').read_text(encoding='utf-8').splitlines()
        self.assertIn('CONFIG_IP_MULTICAST=y', kcfg)

    @unittest.skipUnless(CC, 'no C compiler')
    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_hubd_exposes_netd_state_json_on_wildcard_bind(self):
        import time
        import urllib.request

        env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror')
        subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, env=env)
        with tempfile.TemporaryDirectory(prefix='w1700k-hub-net-') as td:
            td = Path(td)
            pfile = td / 'port'
            nfile = td / 'net-state.json'
            nfile.write_text(
                json.dumps({
                    'mode': 'auto',
                    'hostname': 'w1700k.local',
                    'perm_hostname': 'w1700k-abcd.local',
                    'leader': True,
                    'interfaces': [
                        {'name': 'eth1', 'state': 'fallback', 'ip': '10.77.0.1', 'mtu': 9216, 'speed_mbps': 5000},
                    ],
                }) + '\n',
                encoding='utf-8',
            )
            proc = subprocess.Popen(
                [str(HUB_BIN), '--listen', '0.0.0.0', '--port', '0',
                 '--port-file', str(pfile), '--net-state', str(nfile),
                 '--state', str(td / 'radio-state.json')],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            try:
                for _ in range(50):
                    if pfile.is_file() and pfile.read_text().strip():
                        break
                    time.sleep(0.05)
                port = int(pfile.read_text().strip())
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/api/services', timeout=5) as resp:
                    data = json.loads(resp.read().decode('utf-8'))
                self.assertEqual(data['listen'], f'0.0.0.0:{port}')
                self.assertIsNotNone(data['network'])
                self.assertEqual(data['network']['hostname'], 'w1700k.local')
                self.assertEqual(data['network']['interfaces'][0]['ip'], '10.77.0.1')

                # Truncated/malformed net-state.json must fall back safely to null without breaking JSON
                nfile.write_text('{"mode":"auto",', encoding='utf-8')
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/api/services', timeout=5) as resp:
                    data2 = json.loads(resp.read().decode('utf-8'))
                self.assertIsNone(data2['network'])
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stderr:
                    proc.stderr.close()

    @unittest.skipUnless(NETD_BIN.is_file(), 'w1700k-netd host binary not built (uv run build.py netd)')
    def test_dry_run_escapes_json_paths(self):
        """Batch 5 regression: --dry-run JSON-escapes quotes and backslashes in paths."""
        res = subprocess.run(
            [str(NETD_BIN), '--conf', '/nonexistent',
             '--resolv', '/tmp/a"b\\c/resolv.conf',
             '--leader-file', '/tmp/x"y\\z/leader.state',
             '--dry-run'],
            capture_output=True, text=True, check=True,
        )
        doc = json.loads(res.stdout)
        self.assertEqual(doc['resolv_path'], '/tmp/a"b\\c/resolv.conf')
        self.assertEqual(doc['leader_file'], '/tmp/x"y\\z/leader.state')


if __name__ == '__main__':
    unittest.main()
