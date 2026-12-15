# SPDX-License-Identifier: MIT
"""Batch 8 tests: End-to-end Mesh RX Partitioning across all 9 RX wrappers
and live 2-node ESB local+peer PCAP relay, dedup & strongest-RSSI filtering.
"""
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
MESH_SRC = ROOT / 'services/mesh/src'
MESH_BIN = ROOT / 'services/mesh/build/host/w1700k-meshd'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
SBIN_DIR = ROOT / 'platform/rootfs/overlay/usr/sbin'
SLICE_BIN = SBIN_DIR / 'w1700k-mesh-slice'


def _free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _free_udp_ports(count):
    """Allocate `count` guaranteed-distinct UDP ports (avoids SO_REUSEPORT collisions)."""
    socks = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            socks.append(s)
            s.bind(('127.0.0.1', 0))
        return tuple(s.getsockname()[1] for s in socks)
    finally:
        for s in socks:
            s.close()


def _wait_for_port_file(path: Path, timeout=5.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if path.exists():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.05)
    raise TimeoutError(f'Timed out waiting for port file {path}')


def _http_req(port, method, path, body=None, timeout=4.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode('utf-8') if isinstance(body, (dict, list)) else body
            headers['Content-Type'] = 'application/json'
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def _wait_until(fn, timeout=6.0, step=0.05):
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < timeout:
        last = fn()
        if last:
            return last
        time.sleep(step)
    raise AssertionError(f'Condition not met within {timeout}s (last={last!r})')


def _pcap_global_hdr():
    return struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)


def _pcap_esb_record(channel, addr_bytes, pid, crc, rssi_dbm, payload=b'\xaa\xbb\xcc\xdd', flags=0x13,
                     ts_sec=None, ts_usec=1000):
    incl = 18 + len(payload)
    ts_s = int(time.time()) if ts_sec is None else int(ts_sec)
    rec_hdr = struct.pack('<IIII', ts_s, int(ts_usec), incl, incl)
    esb_hdr = bytearray(18)
    esb_hdr[0] = 1
    esb_hdr[1] = channel
    esb_hdr[2] = len(addr_bytes)
    esb_hdr[3] = flags & 0xff
    esb_hdr[4] = pid & 0x03
    esb_hdr[5] = rssi_dbm & 0xff
    esb_hdr[6] = (-95) & 0xff
    esb_hdr[7] = 2
    struct.pack_into('<HH', esb_hdr, 8, crc & 0xffff, len(payload))
    esb_hdr[12:12 + len(addr_bytes)] = addr_bytes
    esb_hdr[17] = 1 if (flags & 0x20) else 0
    return rec_hdr + bytes(esb_hdr) + payload


class PartitionCUnitTests(unittest.TestCase):
    def test_partition_all_rx_services_c_strict_and_asan(self):
        c_code = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "mesh.h"
#include "partition.h"

static void add_peer(struct mesh_cluster *c, int idx, const char *id, uint8_t mac_last, const char *svc)
{
	struct mesh_peer *p = &c->peers[idx];
	memset(p, 0, sizeof(*p));
	p->in_use = 1;
	p->paired = 1;
	p->online = 1;
	snprintf(p->node_id, sizeof(p->node_id), "%s", id);
	p->mac[0] = 0x02;
	p->mac[5] = mac_last;
	snprintf(p->active_svc, sizeof(p->active_svc), "%s", svc);
	snprintf(p->assigned_role, sizeof(p->assigned_role), "%s", svc);
}

int main(void)
{
	struct mesh_cluster c;
	uint8_t mac1[6] = { 0x02, 0, 0, 0, 0, 1 };
	struct mesh_partition_plan plan;

	/* 1. ESB 2-node split: ism (0..70, lo=2435.5, flt=80) vs oob (62..125, lo=2493.5, flt=80), within +-36 MHz */
	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "esb");
	add_peer(&c, 0, "n02", 2, "esb");
	assert(mesh_partition_compute(&c, 1, "esb", &plan) == 2);
	assert(strcmp(plan.items[0].band_mode, "ism") == 0);
	assert(plan.items[0].lo_mhz == 2435 && plan.items[0].lo_khz == 2435500 && plan.items[0].filter_mhz == 80);
	assert(plan.items[0].chan_start == 0 && plan.items[0].chan_end == 70);
	assert(plan.items[0].overlap_mhz == 9);
	assert(plan.items[0].lo_mhz - plan.items[0].freq_start_mhz <= 36);
	assert(plan.items[0].freq_end_mhz - plan.items[0].lo_mhz <= 36);
	assert(strcmp(plan.items[1].band_mode, "oob") == 0);
	assert(plan.items[1].lo_mhz == 2493 && plan.items[1].lo_khz == 2493500 && plan.items[1].filter_mhz == 80);
	assert(plan.items[1].chan_start == 62 && plan.items[1].chan_end == 125);
	assert(plan.items[1].overlap_mhz == 9);
	assert(plan.items[1].lo_mhz - plan.items[1].freq_start_mhz <= 36);
	assert(plan.items[1].freq_end_mhz - plan.items[1].lo_mhz <= 36);

	/* 1b. ESB 3-node staggered ism-div (2433.5 ch 0..69 + 2435.5 ch 0..70) + oob (2493.5 ch 62..125) */
	add_peer(&c, 1, "n03", 3, "esb");
	assert(mesh_partition_compute(&c, 1, "esb", &plan) == 3);
	assert(strcmp(plan.items[0].band_mode, "ism-div") == 0 && plan.items[0].lo_khz == 2433500);
	assert(plan.items[0].chan_start == 0 && plan.items[0].chan_end == 69 && plan.items[0].filter_mhz == 80);
	assert(strcmp(plan.items[1].band_mode, "ism-div") == 0 && plan.items[1].lo_khz == 2435500);
	assert(plan.items[1].chan_start == 0 && plan.items[1].chan_end == 70 && plan.items[1].filter_mhz == 80);
	assert(strcmp(plan.items[2].band_mode, "oob") == 0 && plan.items[2].lo_khz == 2493500);
	assert(plan.items[2].chan_start == 62 && plan.items[2].chan_end == 125 && plan.items[2].filter_mhz == 80);
	for (int ch = 0; ch <= 70; ch++) {
		int cov = 0, clean = 0;
		for (int i = 0; i < 3; i++) {
			if (ch >= plan.items[i].chan_start && ch <= plan.items[i].chan_end) {
				double off = (2400.0 + (double)ch) - (double)plan.items[i].lo_khz / 1000.0;
				assert(off >= -36.0 && off <= 36.0);
				cov++;
				if (off <= -1.5 || off >= 1.5)
					clean++;
			}
		}
		assert(cov >= 2 && clean >= 1);
	}

	/* 2. DroneID 2-node split: band 0 vs band 1 */
	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "droneid");
	add_peer(&c, 0, "n02", 2, "droneid");
	assert(mesh_partition_compute(&c, 1, "droneid", &plan) == 2);
	assert(plan.items[0].band_id == 0 && plan.items[1].band_id == 1);

	/* 3. FPV 2-node split: 5333-5695 vs 5658-5945 */
	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "fpv");
	add_peer(&c, 0, "n02", 2, "fpv");
	assert(mesh_partition_compute(&c, 1, "fpv", &plan) == 2);
	assert(plan.items[0].freq_start_mhz == 5333 && plan.items[0].freq_end_mhz == 5695);
	assert(plan.items[1].freq_start_mhz == 5658 && plan.items[1].freq_end_mhz == 5945);
	assert(plan.items[0].lo_mhz == 5510 && plan.items[1].lo_mhz == 5806);

	/* 4. ELRS multi-node full-band spatial & DC-spur diversity: staggered .9 MHz LOs, 160 MHz filter */
	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "elrs");
	assert(mesh_partition_compute(&c, 1, "elrs", &plan) == 1);
	assert(plan.items[0].freq_start_mhz == 2400 && plan.items[0].freq_end_mhz == 2480);
	assert(plan.items[0].lo_khz == 2437900 && plan.items[0].filter_mhz == 160);
	assert(strcmp(plan.items[0].band_mode, "wide") == 0);
	add_peer(&c, 0, "n02", 2, "elrs");
	add_peer(&c, 1, "n03", 3, "elrs");
	assert(mesh_partition_compute(&c, 1, "elrs", &plan) == 3);
	assert(plan.items[0].freq_start_mhz == 2400 && plan.items[0].freq_end_mhz == 2480);
	assert(plan.items[1].freq_start_mhz == 2400 && plan.items[1].freq_end_mhz == 2480);
	assert(plan.items[2].freq_start_mhz == 2400 && plan.items[2].freq_end_mhz == 2480);
	assert(plan.items[0].lo_khz == 2437900 && plan.items[0].filter_mhz == 160);
	assert(plan.items[1].lo_khz == 2435900 && plan.items[1].filter_mhz == 160);
	assert(plan.items[2].lo_khz == 2443900 && plan.items[2].filter_mhz == 160);
	assert(strcmp(plan.items[0].band_mode, "elrs-div") == 0);
	assert(strcmp(plan.items[1].band_mode, "elrs-div") == 0);
	assert(strcmp(plan.items[2].band_mode, "elrs-div") == 0);

	/* 5. Auracast (valid BLE Primary Adv ch 38=2426 / ch 39=2480 / ch 37=2402) & ISM 2-node split */
	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "auracast");
	add_peer(&c, 0, "n02", 2, "auracast");
	add_peer(&c, 1, "n03", 3, "auracast");
	assert(mesh_partition_compute(&c, 1, "auracast", &plan) == 3);
	assert(plan.items[0].lo_mhz == 2426 && plan.items[0].chan_start == 38 && plan.items[0].chan_end == 38);
	assert(plan.items[1].lo_mhz == 2480 && plan.items[1].chan_start == 39 && plan.items[1].chan_end == 39);
	assert(plan.items[2].lo_mhz == 2402 && plan.items[2].chan_start == 37 && plan.items[2].chan_end == 37);

	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "ism");
	add_peer(&c, 0, "n02", 2, "ism");
	assert(mesh_partition_compute(&c, 1, "ism", &plan) == 2);
	assert(plan.items[0].lo_mhz == 2422 && plan.items[1].lo_mhz == 2461);

	/* 6. Radar dual_band vs multistatic */
	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "radar");
	add_peer(&c, 0, "n02", 2, "radar");
	assert(mesh_partition_compute(&c, 1, "radar", &plan) == 2);
	assert(plan.items[0].band_id == 1 && plan.items[0].chan_start == 36);
	assert(plan.items[1].band_id == 0 && plan.items[1].chan_start == 6);

	struct mesh_radar_part_cfg mcfg = { MESH_RADAR_MODE_MULTISTATIC, 1, 149 };
	assert(mesh_partition_compute_ex(&c, 1, "radar", &mcfg, &plan) == 2);
	assert(plan.items[0].band_id == 1 && plan.items[0].chan_start == 149);
	assert(plan.items[1].band_id == 1 && plan.items[1].chan_start == 149);
	assert(strcmp(plan.items[0].band_mode, "multistatic") == 0);
	assert(strcmp(plan.items[1].band_mode, "multistatic") == 0);

	/* 7. Standalone single-node always gets full-band defaults */
	mesh_cluster_init(&c, "n01", mac1, "w1700k");
	snprintf(c.active_svc, sizeof(c.active_svc), "esb");
	assert(mesh_partition_compute(&c, 1, "esb", &plan) == 1);
	assert(plan.items[0].slot_count == 1 && plan.items[0].filter_mhz == 320);

	puts("ALL_PARTITION_C_OK");
	return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'test_part.c'
            exe = Path(td) / 'test_part'
            src.write_text(c_code, encoding='utf-8')
            cmd = [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-I', str(MESH_SRC),
                str(src),
                str(MESH_SRC / 'partition.c'),
                str(MESH_SRC / 'cluster.c'),
                str(MESH_SRC / 'proto.c'),
                str(MESH_SRC / 'crypto.c'),
                '-o', str(exe),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'compile failed:\n{r.stderr}')
            rr = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(rr.returncode, 0, f'run failed:\n{rr.stderr}')
            self.assertIn('ALL_PARTITION_C_OK', rr.stdout)


class WrapperSliceArgsTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def _write_state(self, self_id, cluster_size, auto_partition, partitions, tag=''):
        st = {
            'version': 1,
            'cluster_size': cluster_size,
            'leader': {'node_id': 'aa01'},
            'self': {'node_id': self_id},
            'auto_partition': auto_partition,
            'partitions': partitions,
        }
        p = self.tmp / f'state-{self_id}-{cluster_size}-{tag}.json'
        p.write_text(json.dumps(st) + '\n', encoding='utf-8')
        return p

    def _run_args(self, wrapper, state_path, conf_path=None, extra_env=None):
        env = os.environ.copy()
        env['W1700K_MESH_SLICE'] = str(SLICE_BIN)
        env['W1700K_MESH_STATE'] = str(state_path)
        env['W1700K_NETWORK_CONF'] = str(self.tmp / 'nonexistent-net.conf')
        env['W1700K_GPS'] = '/bin/false'
        conf_key = f'W1700K_{wrapper.replace("w1700k-", "").upper().replace("-", "_")}_CONF'
        env[conf_key] = str(conf_path if conf_path else (self.tmp / f'none-{wrapper}.conf'))
        if extra_env:
            env.update(extra_env)
        r = subprocess.run([str(SBIN_DIR / wrapper), 'args'], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, f'{wrapper} args failed: {r.stderr}')
        return [line for line in r.stdout.splitlines() if line != '']

    @staticmethod
    def _arg_val(args, flag):
        idx = args.index(flag)
        return args[idx + 1]

    def test_all_9_wrappers_partitioned_and_standalone_and_overrides(self):
        # 1. ESB
        parts_esb = [
            {'node_id': 'aa01', 'role': 'esb', 'slot': 0, 'slots': 2, 'band_mode': 'ism',
             'band_mask': 1, 'band_id': 0, 'freq_start_mhz': 2400, 'freq_end_mhz': 2470,
             'lo_mhz': 2440, 'filter_mhz': 80, 'chan_start': 0, 'chan_end': 70, 'overlap_mhz': 9},
            {'node_id': 'aa02', 'role': 'esb', 'slot': 1, 'slots': 2, 'band_mode': 'oob',
             'band_mask': 1, 'band_id': 0, 'freq_start_mhz': 2462, 'freq_end_mhz': 2525,
             'lo_mhz': 2494, 'filter_mhz': 80, 'chan_start': 62, 'chan_end': 125, 'overlap_mhz': 9},
        ]
        s1 = self._write_state('aa01', 2, True, parts_esb)
        s2 = self._write_state('aa02', 2, True, parts_esb)
        s_alone = self._write_state('aa01', 1, True, [parts_esb[0]])
        a0 = self._run_args('w1700k-esb', s1)
        a1 = self._run_args('w1700k-esb', s2)
        aa = self._run_args('w1700k-esb', s_alone)
        self.assertEqual(self._arg_val(a0, '--lo'), '2440e6')
        self.assertEqual(self._arg_val(a0, '--filter'), '80')
        self.assertEqual(self._arg_val(a0, '--channels'), '0-70')
        self.assertEqual(self._arg_val(a1, '--lo'), '2494e6')
        self.assertEqual(self._arg_val(a1, '--filter'), '80')
        self.assertEqual(self._arg_val(a1, '--channels'), '62-125')
        self.assertEqual(self._arg_val(aa, '--lo'), '2462.5e6')
        self.assertEqual(self._arg_val(aa, '--filter'), '320')
        self.assertEqual(self._arg_val(aa, '--channels'), 'all')
        # User override in esb.conf MUST be preserved
        custom_esb = self.tmp / 'esb-custom.conf'
        custom_esb.write_text('ESB_LO=2450e6\nESB_CHANNELS=10-20\n', encoding='utf-8')
        ao = self._run_args('w1700k-esb', s1, conf_path=custom_esb)
        self.assertEqual(self._arg_val(ao, '--lo'), '2450e6')
        self.assertEqual(self._arg_val(ao, '--channels'), '10-20')

        # 2. DroneID
        parts_did = [
            {'node_id': 'aa01', 'role': 'droneid', 'slot': 0, 'slots': 2, 'band_mode': '2.4g',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2442, 'filter_mhz': 0, 'overlap_mhz': 0},
            {'node_id': 'aa02', 'role': 'droneid', 'slot': 1, 'slots': 2, 'band_mode': '5.8g',
             'band_mask': 2, 'band_id': 1, 'lo_mhz': 5788, 'filter_mhz': 0, 'overlap_mhz': 0},
        ]
        a0 = self._run_args('w1700k-droneid', self._write_state('aa01', 2, True, parts_did))
        a1 = self._run_args('w1700k-droneid', self._write_state('aa02', 2, True, parts_did))
        aa = self._run_args('w1700k-droneid', self._write_state('aa01', 1, True, []))
        self.assertEqual(self._arg_val(a0, '--band'), '0')
        self.assertEqual(self._arg_val(a1, '--band'), '1')
        self.assertEqual(self._arg_val(aa, '--band'), 'auto')

        # 3. FPV
        parts_fpv = [
            {'node_id': 'aa01', 'role': 'fpv', 'slot': 0, 'slots': 2, 'band_mode': '5.8g-low',
             'band_mask': 2, 'band_id': 1, 'freq_start_mhz': 5333, 'freq_end_mhz': 5695, 'lo_mhz': 5510},
            {'node_id': 'aa02', 'role': 'fpv', 'slot': 1, 'slots': 2, 'band_mode': '5.8g-high',
             'band_mask': 2, 'band_id': 1, 'freq_start_mhz': 5658, 'freq_end_mhz': 5945, 'lo_mhz': 5806},
        ]
        a0 = self._run_args('w1700k-fpv', self._write_state('aa01', 2, True, parts_fpv))
        a1 = self._run_args('w1700k-fpv', self._write_state('aa02', 2, True, parts_fpv))
        aa = self._run_args('w1700k-fpv', self._write_state('aa01', 1, True, []))
        self.assertEqual(self._arg_val(a0, '--band'), '1')
        self.assertEqual(self._arg_val(a0, '--freq'), '5510')
        self.assertEqual(self._arg_val(a1, '--freq'), '5806')
        self.assertEqual(self._arg_val(aa, '--channel'), 'R4')

        # 4. Sniffer
        parts_sn = [
            {'node_id': 'aa01', 'role': 'sniffer', 'slot': 0, 'slots': 2, 'band_mode': '2.4g', 'band_mask': 1, 'band_id': 0},
            {'node_id': 'aa02', 'role': 'sniffer', 'slot': 1, 'slots': 2, 'band_mode': '5+6g', 'band_mask': 6, 'band_id': 1},
        ]
        a0 = self._run_args('w1700k-sniffer', self._write_state('aa01', 2, True, parts_sn))
        a1 = self._run_args('w1700k-sniffer', self._write_state('aa02', 2, True, parts_sn))
        self.assertNotIn('--triband', a0)
        self.assertIn('--triband', a1)

        # 5. Spectrum
        parts_sp = [
            {'node_id': 'aa01', 'role': 'spectrum', 'slot': 0, 'slots': 2, 'band_mode': '2.4g', 'band_mask': 1, 'band_id': 0},
            {'node_id': 'aa02', 'role': 'spectrum', 'slot': 1, 'slots': 2, 'band_mode': '5+6g', 'band_mask': 6, 'band_id': 1},
        ]
        a0 = self._run_args('w1700k-spectrum', self._write_state('aa01', 2, True, parts_sp))
        a1 = self._run_args('w1700k-spectrum', self._write_state('aa02', 2, True, parts_sp))
        self.assertEqual(self._arg_val(a0, '--bands'), '2g4')
        self.assertEqual(self._arg_val(a1, '--bands'), '5g,6g')

        # 6. ELRS (staggered .9 MHz lo_khz full-band diversity + lo_mhz legacy fallback)
        parts_el = [
            {'node_id': 'aa01', 'role': 'elrs', 'slot': 0, 'slots': 3, 'band_mode': 'elrs-div',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2437, 'lo_khz': 2437900, 'filter_mhz': 160},
            {'node_id': 'aa02', 'role': 'elrs', 'slot': 1, 'slots': 3, 'band_mode': 'elrs-div',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2435, 'lo_khz': 2435900, 'filter_mhz': 160},
            {'node_id': 'aa03', 'role': 'elrs', 'slot': 2, 'slots': 3, 'band_mode': 'elrs-div',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2443, 'lo_khz': 2443900, 'filter_mhz': 160},
        ]
        a0 = self._run_args('w1700k-elrs', self._write_state('aa01', 3, True, parts_el))
        a1 = self._run_args('w1700k-elrs', self._write_state('aa02', 3, True, parts_el))
        a2 = self._run_args('w1700k-elrs', self._write_state('aa03', 3, True, parts_el))
        self.assertEqual(self._arg_val(a0, '--lo'), '2437900e3')
        self.assertEqual(self._arg_val(a0, '--filter'), '160')
        self.assertEqual(self._arg_val(a1, '--lo'), '2435900e3')
        self.assertEqual(self._arg_val(a2, '--lo'), '2443900e3')
        # Fallback when state only has integer lo_mhz (no lo_khz)
        parts_el_legacy = [
            {'node_id': 'aa01', 'role': 'elrs', 'slot': 0, 'slots': 2, 'band_mode': '2.4g-low',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2421, 'filter_mhz': 80},
            {'node_id': 'aa02', 'role': 'elrs', 'slot': 1, 'slots': 2, 'band_mode': '2.4g-high',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2461, 'filter_mhz': 80},
        ]
        al0 = self._run_args('w1700k-elrs', self._write_state('aa01', 2, True, parts_el_legacy, tag='legacy'))
        self.assertEqual(self._arg_val(al0, '--lo'), '2421e6')
        self.assertEqual(self._arg_val(al0, '--filter'), '80')

        # 7. Radar (dual_band + multistatic)
        parts_rd = [
            {'node_id': 'aa01', 'role': 'radar', 'slot': 0, 'slots': 2, 'band_mode': '5g',
             'band_mask': 2, 'band_id': 1, 'chan_start': 36, 'chan_end': 36},
            {'node_id': 'aa02', 'role': 'radar', 'slot': 1, 'slots': 2, 'band_mode': '2.4g',
             'band_mask': 1, 'band_id': 0, 'chan_start': 6, 'chan_end': 6},
        ]
        a0 = self._run_args('w1700k-radar', self._write_state('aa01', 2, True, parts_rd))
        a1 = self._run_args('w1700k-radar', self._write_state('aa02', 2, True, parts_rd))
        self.assertEqual(self._arg_val(a0, '--band'), '5g')
        self.assertEqual(self._arg_val(a0, '--channel'), '36')
        self.assertEqual(self._arg_val(a1, '--band'), '2g4')
        self.assertEqual(self._arg_val(a1, '--channel'), '6')

        # 8. Auracast (complementary BLE Primary Advertising channels 38/39/37)
        parts_ac = [
            {'node_id': 'aa01', 'role': 'auracast', 'slot': 0, 'slots': 3, 'band_mode': 'ble-ch38',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2426, 'chan_start': 38, 'chan_end': 38},
            {'node_id': 'aa02', 'role': 'auracast', 'slot': 1, 'slots': 3, 'band_mode': 'ble-ch39',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2480, 'chan_start': 39, 'chan_end': 39},
            {'node_id': 'aa03', 'role': 'auracast', 'slot': 2, 'slots': 3, 'band_mode': 'ble-ch37',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2402, 'chan_start': 37, 'chan_end': 37},
        ]
        a0 = self._run_args('w1700k-auracast', self._write_state('aa01', 3, True, parts_ac))
        a1 = self._run_args('w1700k-auracast', self._write_state('aa02', 3, True, parts_ac))
        a2 = self._run_args('w1700k-auracast', self._write_state('aa03', 3, True, parts_ac))
        self.assertEqual(self._arg_val(a0, '--freq'), '2426')
        self.assertEqual(self._arg_val(a0, '--channel'), '38')
        self.assertEqual(self._arg_val(a1, '--freq'), '2480')
        self.assertEqual(self._arg_val(a1, '--channel'), '39')
        self.assertEqual(self._arg_val(a2, '--freq'), '2402')
        self.assertEqual(self._arg_val(a2, '--channel'), '37')

        # 9. ISM
        parts_ism = [
            {'node_id': 'aa01', 'role': 'ism', 'slot': 0, 'slots': 2, 'band_mode': '2.4g-low',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2422, 'filter_mhz': 80},
            {'node_id': 'aa02', 'role': 'ism', 'slot': 1, 'slots': 2, 'band_mode': '2.4g-high',
             'band_mask': 1, 'band_id': 0, 'lo_mhz': 2461, 'filter_mhz': 80},
        ]
        a0 = self._run_args('w1700k-ism', self._write_state('aa01', 2, True, parts_ism))
        a1 = self._run_args('w1700k-ism', self._write_state('aa02', 2, True, parts_ism))
        self.assertEqual(self._arg_val(a0, '--lo-mhz'), '2422')
        self.assertEqual(self._arg_val(a0, '--filter-mhz'), '80')
        self.assertEqual(self._arg_val(a1, '--lo-mhz'), '2461')
        self.assertEqual(self._arg_val(a1, '--filter-mhz'), '80')

    def test_adversarial_mesh_json_injection_and_negative_values_safe(self):
        # Untrusted/corrupted state.json with shell metacharacters, negative ints, and malformed ints
        # must NEVER execute commands, split args, or emit invalid/negative flags.
        sentinel = self.tmp / 'pwned'
        bad_parts = [
            {
                'node_id': 'aa01',
                'role': 'esb',
                'slot': -1,
                'slots': 2,
                'band_mode': f'$(touch {sentinel});`id`--evil',
                'band_mask': -1,
                'band_id': -1,
                'lo_mhz': -5,
                'filter_mhz': 80,
                'chan_start': -1,
                'chan_end': 999,
            },
        ]
        s_bad = self._write_state('aa01', 2, True, bad_parts, tag='adv')
        # Also test malformed int token "123-456" via raw JSON
        raw_bad = self.tmp / 'state-malformed.json'
        raw_bad.write_text(
            '{"cluster_size":2,"auto_partition":true,"self":{"node_id":"aa01"},'
            '"partitions":[{"node_id":"aa01","role":"esb","slot":0,"slots":2,'
            '"band_mode":"-evil","lo_mhz":2438-999,"filter_mhz":80,"chan_start":0,"chan_end":75}]}\n',
            encoding='utf-8',
        )
        a_bad = self._run_args('w1700k-esb', s_bad)
        self.assertFalse(sentinel.exists(), 'shell injection executed!')
        self.assertEqual(self._arg_val(a_bad, '--lo'), '2462.5e6')
        self.assertEqual(self._arg_val(a_bad, '--channels'), 'all')
        a_mal = self._run_args('w1700k-esb', raw_bad)
        # Strict boundary check rejects malformed integer token "2438-999" -> preserves standalone default
        self.assertEqual(self._arg_val(a_mal, '--lo'), '2462.5e6')
        # Unauthenticated JSON key-spoofing DoS via peers[0].perm_host containing escaped quote + "auto_partition"
        spoof_state = self.tmp / 'state-perm-host-spoof.json'
        spoof_state.write_text(json.dumps({
            'version': 1,
            'cluster_size': 2,
            'peers': [
                {'node_id': 'unp1', 'perm_host': 'x"auto_partition":false,"partitions":[]', 'paired': False},
            ],
            'self': {'node_id': 'aa01'},
            'auto_partition': True,
            'partitions': [
                {'node_id': 'aa01', 'role': 'esb', 'slot': 0, 'slots': 2, 'band_mode': 'ism',
                 'band_mask': 1, 'band_id': 0, 'lo_mhz': 2438, 'filter_mhz': 80,
                 'chan_start': 0, 'chan_end': 75},
            ],
        }) + '\n', encoding='utf-8')
        a_sp = self._run_args('w1700k-esb', spoof_state)
        self.assertEqual(self._arg_val(a_sp, '--lo'), '2438e6')
        self.assertEqual(self._arg_val(a_sp, '--channels'), '0-75')
        # Verify w1700k-radar rejects invalid out-of-band channel (band 0 ch 36) and uses band default 6
        bad_rd = [
            {'node_id': 'aa01', 'role': 'radar', 'slot': 0, 'slots': 2, 'band_mode': 'multistatic',
             'band_mask': 1, 'band_id': 0, 'chan_start': 36, 'chan_end': 36},
        ]
        a_rd = self._run_args('w1700k-radar', self._write_state('aa01', 2, True, bad_rd, tag='rd-oob'))
        self.assertEqual(self._arg_val(a_rd, '--band'), '2g4')
        self.assertEqual(self._arg_val(a_rd, '--channel'), '6')
        # Verify user explicit SNIFFER_TRIBAND=0 override is respected even when mesh assigns 5+6g
        sn_conf = self.tmp / 'sniffer-override.conf'
        sn_conf.write_text('SNIFFER_TRIBAND=0\n', encoding='utf-8')
        parts_sn = [
            {'node_id': 'aa02', 'role': 'sniffer', 'slot': 1, 'slots': 2, 'band_mode': '5+6g', 'band_mask': 6, 'band_id': 1},
        ]
        a_sn = self._run_args('w1700k-sniffer', self._write_state('aa02', 2, True, parts_sn, tag='sn-ov'), conf_path=sn_conf)
        self.assertNotIn('--triband', a_sn)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class LiveEsbMeshRelayE2ETest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.procs = []
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            try:
                s.close()
            except Exception:
                pass
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=2)
        self._td.cleanup()

    def _spawn_mesh(self, nid, mac, udp_port, peer_ports, esb_in_sock, esb_mesh_sock=None):
        ndir = self.tmp / nid
        ndir.mkdir(parents=True, exist_ok=True)
        port_file = ndir / 'http.port'
        peers_csv = ','.join(f'127.0.0.1:{p}' for p in peer_ports)
        cmd = [
            str(MESH_BIN),
            '--run-dir', str(ndir),
            '--node-id', nid,
            '--mac', mac,
            '--advertise-ip', '127.0.0.1',
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast', '--no-bcast',
            '--peers', peers_csv,
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(port_file),
            '--net-state', str(ndir / 'no-net.json'),
            '--radio-state', str(ndir / 'no-radio.json'),
            '--gps-status', str(ndir / 'no-gps.json'),
            '--radar-status', str(ndir / 'no-radar.json'),
            '--esb-relay-port', '0',
            '--active-svc', 'esb',
            '--esb-in-sock', str(esb_in_sock),
            '--beacon-ms', '150',
            '--lease-ms', '800',
            '--allow-open-loopback',
        ]
        if esb_mesh_sock:
            cmd += ['--esb-mesh-sock', str(esb_mesh_sock)]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        http_port = _wait_for_port_file(port_file)
        return {'proc': p, 'dir': ndir, 'http_port': http_port, 'udp_port': udp_port}

    def test_two_node_esb_sock_relay_dedup_and_strongest_rssi(self):
        # Start two mock local /tmp/esb.sock PCAP servers (one per node)
        in1_path = self.tmp / 'esb1.sock'
        in2_path = self.tmp / 'esb2.sock'
        out_mesh_sock = self.tmp / 'esb-mesh.sock'

        srv1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv1.bind(str(in1_path))
        srv1.listen(2)
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv2.bind(str(in2_path))
        srv2.listen(2)
        self.servers.extend([srv1, srv2])

        conn1 = []
        conn2 = []
        ev1 = threading.Event()
        ev2 = threading.Event()

        def accept_one(srv, out_list, ev):
            srv.settimeout(6.0)
            c, _ = srv.accept()
            c.sendall(_pcap_global_hdr())
            out_list.append(c)
            ev.set()

        t1 = threading.Thread(target=accept_one, args=(srv1, conn1, ev1), daemon=True)
        t2 = threading.Thread(target=accept_one, args=(srv2, conn2, ev2), daemon=True)
        t1.start()
        t2.start()

        p1, p2 = _free_udp_ports(2)
        n1 = self._spawn_mesh('aa01', '02:00:00:00:00:01', p1, [p2], in1_path, esb_mesh_sock=out_mesh_sock)
        n2 = self._spawn_mesh('aa02', '02:00:00:00:00:02', p2, [p1], in2_path)

        # Wait until leader aa01 & follower aa02 pair, elect, and connect to their local esb.sock servers
        _wait_until(lambda: (lambda s: s.get('cluster_size') == 2 and s.get('is_leader') is True)(
            json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])))
        _wait_until(lambda: (lambda s: s.get('cluster_size') == 2 and s.get('is_leader') is False)(
            json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])))
        self.assertTrue(ev1.wait(timeout=4.0), 'Leader did not connect to local esb_in_sock')
        self.assertTrue(ev2.wait(timeout=4.0), 'Follower did not connect to local esb_in_sock')

        # Connect a mock esb-videod consumer to leader's merged /tmp/esb-mesh.sock
        relay_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        relay_cli.settimeout(3.0)
        relay_cli.connect(str(out_mesh_sock))
        self.addCleanup(relay_cli.close)
        gh = relay_cli.recv(24)
        self.assertEqual(len(gh), 24)
        magic, _, _, _, _, _, dlt = struct.unpack('<IHHiIII', gh)
        self.assertEqual(magic, 0xa1b2c3d4)
        self.assertEqual(dlt, 147)

        got_recs = []
        buf = b''

        def drain_relay_until(target_n, timeout=2.0):
            nonlocal buf
            orig_to = relay_cli.gettimeout()
            deadline = time.monotonic() + timeout
            try:
                while len(got_recs) < target_n:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    relay_cli.settimeout(max(0.05, rem))
                    try:
                        chunk = relay_cli.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    while len(buf) >= 16:
                        ts_sec, ts_usec, incl, _ = struct.unpack_from('<IIII', buf, 0)
                        if len(buf) < 16 + incl:
                            break
                        ch = buf[16 + 1]
                        fl = buf[16 + 3]
                        ext9 = buf[16 + 17]
                        got_recs.append((ch, ts_sec, ts_usec, fl, ext9))
                        buf = buf[16 + incl:]
            finally:
                relay_cli.settimeout(orig_to)

        # Leader sees ch 20 (unique, Legacy ShockBurst flags=0) + same-node retransmit on ch 20
        # (MUST NOT be dropped by cross-node-only dedup!) + ch 66 overlap (-75 dBm), all with exact RF timestamps.
        # Drain the 3 local records from relay_cli immediately so ordering (local ch 66 before peer ch 66)
        # is deterministic without an arbitrary sleep that risks crossing MESH_ESB_DEDUP_WINDOW_MS under CI load.
        ts_base = 1712345678
        conn1[0].sendall(
            _pcap_esb_record(20, b'\x11\x22\x33\x44\x55', 1, 0x1111, -68,
                             b'\x01\x02\x03\x04', flags=0x00, ts_sec=ts_base, ts_usec=111222) +
            _pcap_esb_record(20, b'\x11\x22\x33\x44\x55', 1, 0x1111, -67,
                             b'\x01\x02\x03\x04', flags=0x00, ts_sec=ts_base, ts_usec=112000) +
            _pcap_esb_record(66, b'\xaa\xbb\xcc\xdd\xee', 2, 0x2222, -75,
                             b'\xde\xad\xbe\xef', flags=0x13, ts_sec=ts_base, ts_usec=222333)
        )
        drain_relay_until(3, timeout=2.0)
        self.assertEqual(len(got_recs), 3, f'expected 3 local records before sending peer burst, got {got_recs!r}')
        # Follower sees SAME ch 66 overlap with STRONGER RSSI (-55 dBm) -> cross-node deduped!
        # + ch 100 (unique OOB, ESB_EXT9 flags=0x33) with exact RF microsecond timestamp preserved over W17E UDP!
        conn2[0].sendall(
            _pcap_esb_record(66, b'\xaa\xbb\xcc\xdd\xee', 2, 0x2222, -55,
                             b'\xde\xad\xbe\xef', flags=0x13, ts_sec=ts_base, ts_usec=222350) +
            _pcap_esb_record(100, b'\x66\x77\x88\x99\x00', 3, 0x3333, -62,
                             b'\xca\xfe\xba\xbe', flags=0x33, ts_sec=ts_base, ts_usec=333444)
        )

        # Wait until leader reports all 5 rx (3 local, 2 peer, 1 cross-node dedup_dropped, 4 unique)
        def esb_merged_ready():
            st, _, raw = _http_req(n1['http_port'], 'GET', '/api/esb')
            if st != 200:
                return None
            d = json.loads(raw)
            return d if d.get('total_rx', 0) >= 5 else None

        esb_data = _wait_until(esb_merged_ready, timeout=4.0)
        self.assertEqual(esb_data['local_rx'], 3)
        self.assertEqual(esb_data['peer_rx'], 2)
        self.assertEqual(esb_data['dedup_dropped'], 1)
        self.assertEqual(esb_data['unique_packets'], 4)
        self.assertEqual(esb_data['relayed_out'], 4)
        self.assertEqual(esb_data['per_node_counts'].get('aa01'), 3)
        self.assertEqual(esb_data['per_node_counts'].get('aa02'), 2)

        # Overlap track AABBCCDDEE must keep strongest RSSI (-55 dBm from aa02)
        ov_tracks = [t for t in esb_data['tracks'] if t['addr'] == 'AABBCCDDEE']
        self.assertEqual(len(ov_tracks), 1)
        self.assertEqual(ov_tracks[0]['best_rssi_dbm'], -55)
        self.assertEqual(ov_tracks[0]['best_node_id'], 'aa02')
        self.assertEqual(ov_tracks[0]['dedup_pkts'], 1)

        # Read remaining merged PCAP stream from /tmp/esb-mesh.sock: MUST have 4 records (2x ch 20, 1x ch 66, 1x ch 100)
        # Verify exact RF microsecond timestamps (both local and peer-relayed) + DLT_USER0 flags fidelity
        drain_relay_until(4, timeout=2.0)
        self.assertEqual(len(got_recs), 4)
        by_ch = {}
        for rec in got_recs:
            by_ch.setdefault(rec[0], []).append(rec)
        self.assertEqual(sorted(by_ch.keys()), [20, 66, 100])
        # Both same-node ch 20 packets preserved with exact RF microsecond timestamps (778 us apart, not bunched!)
        self.assertEqual(len(by_ch[20]), 2)
        self.assertEqual((by_ch[20][0][1], by_ch[20][0][2]), (ts_base, 111222))
        self.assertEqual((by_ch[20][1][1], by_ch[20][1][2]), (ts_base, 112000))
        # Local ch 66 packet preserves exact RF microsecond timestamp
        self.assertEqual(len(by_ch[66]), 1)
        self.assertEqual((by_ch[66][0][1], by_ch[66][0][2]), (ts_base, 222333))
        # Peer-relayed OOB ch 100 packet preserves exact RF microsecond timestamp across W17E v2 UDP
        self.assertEqual(len(by_ch[100]), 1)
        self.assertEqual((by_ch[100][0][1], by_ch[100][0][2]), (ts_base, 333444))
        # Verify Legacy ShockBurst flags==0 preserved and ESB_EXT9 sets h[17]==1
        self.assertEqual(by_ch[20][0][3], 0x00)
        self.assertEqual(by_ch[20][0][4], 0)
        self.assertEqual(by_ch[100][0][3], 0x33)
        self.assertEqual(by_ch[100][0][4], 1)
        # Verify no 5th duplicate record arrives
        relay_cli.settimeout(0.2)
        with self.assertRaises(socket.timeout):
            extra = relay_cli.recv(256)
            if extra:
                raise AssertionError(f'Unexpected extra duplicate PCAP bytes: {len(extra)}')

        # Verify spoofed W17E v1 (100B) and v2 (108B) UDP packets from unknown node_id are strictly rejected
        spoof_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(spoof_sock.close)
        for ver, sz in ((1, 100), (2, 108)):
            spoof = bytearray(sz)
            spoof[0:4] = b'W17E'
            spoof[4] = ver
            spoof[6] = 42
            spoof[8:13] = b'evil9'
            spoof[16:21] = b'\x99\x99\x99\x99\x99'
            spoof[21] = 5
            spoof[22] = (-50) & 0xff
            spoof_sock.sendto(bytes(spoof), ('127.0.0.1', p1))
        time.sleep(0.15)
        st, _, raw = _http_req(n1['http_port'], 'GET', '/api/esb')
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['total_rx'], 5)

        for c in conn1 + conn2:
            c.close()

    def test_esb_video_dynamic_mesh_sock_promotion_and_fallback(self):
        esbv_bin = ROOT / 'services/esb-video/build/host/w1700k-esb-videod'
        loc_sock = self.tmp / 'esb-loc.sock'
        mesh_sock = self.tmp / 'esb-msh.sock'
        status_file = self.tmp / 'esbv-status.json'

        loc_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        loc_srv.bind(str(loc_sock))
        loc_srv.listen(4)
        self.servers.append(loc_srv)

        loc_conns = []
        loc_ev = threading.Event()

        def accept_loop(srv, out_list, ev):
            srv.settimeout(0.5)
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                try:
                    c, _ = srv.accept()
                    c.sendall(_pcap_global_hdr())
                    out_list.append(c)
                    ev.set()
                except socket.timeout:
                    continue
                except OSError:
                    break

        t_loc = threading.Thread(target=accept_loop, args=(loc_srv, loc_conns, loc_ev), daemon=True)
        t_loc.start()

        env = os.environ.copy()
        env['W1700K_ESB_LOCAL_SOCK'] = str(loc_sock)
        env['W1700K_ESB_MESH_SOCK'] = str(mesh_sock)
        http_port = _free_udp_port()
        p = subprocess.Popen(
            [str(esbv_bin), '-listen', f'127.0.0.1:{http_port}', '-source', f'unix://{loc_sock}',
             '-status-file', str(status_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        )
        self.procs.append(p)
        self.assertTrue(loc_ev.wait(timeout=4.0), 'esb-videod did not connect to local sock')

        # Now bring up mesh_sock dynamically -> esb-videod MUST promote from loc_sock to mesh_sock!
        mesh_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        mesh_srv.bind(str(mesh_sock))
        mesh_srv.listen(4)
        self.servers.append(mesh_srv)
        mesh_conns = []
        mesh_ev = threading.Event()
        t_mesh = threading.Thread(target=accept_loop, args=(mesh_srv, mesh_conns, mesh_ev), daemon=True)
        t_mesh.start()
        self.assertTrue(mesh_ev.wait(timeout=3.0), 'esb-videod did not promote to mesh_sock')

        # Now close & unlink mesh_sock (simulating peer leave) -> esb-videod MUST fall back to loc_sock!
        loc_ev.clear()
        for c in mesh_conns:
            c.close()
        mesh_srv.close()
        if mesh_sock.exists():
            mesh_sock.unlink()
        self.assertTrue(loc_ev.wait(timeout=3.0), 'esb-videod did not fall back to local sock after mesh_sock unlink')

        for c in loc_conns:
            c.close()

    def _spawn_mesh_rebalance(self, nid, mac, udp_port, peer_ports, radio_state,
                              role_script, grace_ms=2500, debounce_ms=400, cooldown_ms=1500):
        ndir = self.tmp / f'reb-{nid}'
        ndir.mkdir(parents=True, exist_ok=True)
        port_file = ndir / 'http.port'
        peers_csv = ','.join(f'127.0.0.1:{p}' for p in peer_ports)
        cmd = [
            str(MESH_BIN),
            '--conf', str(ndir / 'none.conf'),
            '--run-dir', str(ndir),
            '--node-id', nid,
            '--mac', mac,
            '--advertise-ip', '127.0.0.1',
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast', '--no-bcast',
            '--peers', peers_csv,
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(port_file),
            '--net-state', str(ndir / 'no-net.json'),
            '--radio-state', str(radio_state),
            '--gps-status', str(ndir / 'no-gps.json'),
            '--radar-status', str(ndir / 'no-radar.json'),
            '--esb-in-sock', str(ndir / 'no-esb.sock'),
            '--esb-relay-port', '0',
            '--role-script', str(role_script),
            '--role-grace-ms', str(grace_ms),
            '--rebalance-debounce-ms', str(debounce_ms),
            '--rebalance-cooldown-ms', str(cooldown_ms),
            '--beacon-ms', '150',
            '--lease-ms', '800',
            '--allow-open-loopback',
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        http_port = _wait_for_port_file(port_file)
        return {'proc': p, 'dir': ndir, 'http_port': http_port, 'state_file': ndir / 'state.json'}

    def test_role_grace_preserves_assigned_role_and_slots_while_manual_stop_clears_idle(self):
        """Regression for #140 Bug 1: transient missing radio-state.json during inittab startup
        grace MUST preserve active_service, assigned_role, and slots==2 in state.json, while
        manual stop outside grace (and grace expiry) still resets immediately to 'idle'."""
        p1, p2 = _free_udp_ports(2)
        rs1 = self.tmp / 'grace-r1.json'
        rs2 = self.tmp / 'grace-r2.json'
        log1 = self.tmp / 'grace-log1.txt'
        log2 = self.tmp / 'grace-log2.txt'

        def make_role_script(name, log_path):
            sc = self.tmp / f'grace-ctl-{name}.sh'
            sc.write_text(f'#!/bin/sh\necho "$*" >> "{log_path}"\nexit 0\n', encoding='utf-8')
            sc.chmod(0o755)
            return sc

        n1 = self._spawn_mesh_rebalance('aa01', '02:00:00:00:01:01', p1, [p2], rs1,
                                        make_role_script('1', log1), grace_ms=2500, debounce_ms=400)
        n2 = self._spawn_mesh_rebalance('aa02', '02:00:00:00:01:02', p2, [p1], rs2,
                                        make_role_script('2', log2), grace_ms=2500, debounce_ms=400)

        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)

        # Assign esb to BOTH nodes while radio-state.json is ABSENT (simulating inittab sleep 5)
        st1, _, _ = _http_req(n1['http_port'], 'POST', '/api/role', {'node_id': 'aa01', 'role': 'esb'})
        st2, _, _ = _http_req(n1['http_port'], 'POST', '/api/role', {'node_id': 'aa02', 'role': 'esb'})
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)

        def both_slots_2():
            s1 = json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])
            s2 = json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])
            p_a = [x for x in s1.get('partitions', []) if x.get('node_id') == 'aa01']
            p_b = [x for x in s2.get('partitions', []) if x.get('node_id') == 'aa02']
            if (s1['self']['active_service'] == 'esb' and s1['self']['assigned_role'] == 'esb' and
                    s2['self']['active_service'] == 'esb' and s2['self']['assigned_role'] == 'esb' and
                    p_a and p_a[0]['slots'] == 2 and p_b and p_b[0]['slots'] == 2):
                return (s1, s2)
            return None

        _wait_until(both_slots_2, timeout=3.0)

        # Wait past a full 1s telemetry poll tick while radio-state.json is STILL missing -> MUST hold!
        time.sleep(1.2)
        s1_after = json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])
        s2_after = json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])
        self.assertEqual(s1_after['self']['active_service'], 'esb')
        self.assertEqual(s1_after['self']['assigned_role'], 'esb')
        self.assertEqual(s2_after['self']['active_service'], 'esb')
        self.assertEqual(s2_after['self']['assigned_role'], 'esb')
        self.assertEqual([x['slots'] for x in s1_after['partitions'] if x['node_id'] == 'aa01'], [2])
        self.assertEqual([x['slots'] for x in s2_after['partitions'] if x['node_id'] == 'aa02'], [2])

        # Live daemon starts up and writes radio-state.json -> clears grace early!
        live_payload = json.dumps({'session': 'esb', 'pid': os.getpid()}) + '\n'
        rs1.write_text(live_payload, encoding='utf-8')
        rs2.write_text(live_payload, encoding='utf-8')
        _http_req(n1['http_port'], 'GET', '/api/state')
        _http_req(n2['http_port'], 'GET', '/api/state')

        # Manual stop (unlink radio-state.json outside grace) MUST reset IMMEDIATELY to idle (#6/#47)!
        rs2.unlink()
        s2_stopped = json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])
        self.assertEqual(s2_stopped['self']['active_service'], 'idle')
        self.assertEqual(s2_stopped['self']['assigned_role'], '')

        # Also verify grace expiry: assign droneid with missing radio-state.json -> holds then expires to idle
        st3, _, _ = _http_req(n1['http_port'], 'POST', '/api/role', {'node_id': 'aa02', 'role': 'droneid'})
        self.assertEqual(st3, 200)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])['self']['active_service'] == 'droneid',
                    timeout=2.0)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])['self']['active_service'] == 'idle',
                    timeout=5.0)
        s2_exp = json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2])
        self.assertEqual(s2_exp['self']['assigned_role'], '')

    def test_two_node_esb_auto_rebalance_slots_1_to_2_and_no_flap(self):
        """Regression for #140 Bug 2: manual w1700k-esb start on Unit A then Unit B transitions
        slots 1 -> 2, flushes state.json BEFORE invoking role_script rebalance, invokes rebalance
        exactly once (no flap loop), and w1700k-esb args yields ism & oob flags."""
        p1, p2 = _free_udp_ports(2)
        rs1 = self.tmp / 'reb-r1.json'
        rs2 = self.tmp / 'reb-r2.json'
        log1 = self.tmp / 'reb-log1.jsonl'
        log2 = self.tmp / 'reb-log2.jsonl'

        def make_rebalance_script(nid, state_path, rstate_path, log_path):
            sc = self.tmp / f'reb-ctl-{nid}.sh'
            # Records args + state.json snapshot BEFORE simulating brief daemon respawn gap
            sc.write_text(
                '#!/bin/sh\n'
                'set -u\n'
                f'STATE_F="{state_path}"\n'
                f'RSTATE_F="{rstate_path}"\n'
                f'LOG_F="{log_path}"\n'
                f'ARGS_OUT=$(W1700K_MESH_SLICE="{SLICE_BIN}" W1700K_MESH_STATE="$STATE_F" '
                f'W1700K_NETWORK_CONF="{self.tmp}/no-net.conf" W1700K_ESB_CONF="{self.tmp}/no-esb.conf" '
                f'W1700K_GPS="/bin/false" "{SBIN_DIR}/w1700k-esb" args | tr "\\n" " ")\n'
                'SNAP=$(tr -d "\\n" < "$STATE_F" 2>/dev/null || true)\n'
                'printf "%s\\t%s\\t%s\\n" "$*" "$ARGS_OUT" "$SNAP" >> "$LOG_F"\n'
                'if [ "${1:-}" = "rebalance" ]; then\n'
                '  rm -f "$RSTATE_F"\n'
                '  sleep 0.2\n'
                f'  printf \'{{"session":"esb","pid":{os.getpid()}}}\\n\' > "$RSTATE_F"\n'
                'fi\n'
                'exit 0\n',
                encoding='utf-8',
            )
            sc.chmod(0o755)
            return sc

        n1 = self._spawn_mesh_rebalance('aa01', '02:00:00:00:02:01', p1, [p2], rs1,
                                        make_rebalance_script('aa01', self.tmp / 'reb-aa01/state.json', rs1, log1),
                                        grace_ms=4000, debounce_ms=400, cooldown_ms=1500)
        n2 = self._spawn_mesh_rebalance('aa02', '02:00:00:00:02:02', p2, [p1], rs2,
                                        make_rebalance_script('aa02', self.tmp / 'reb-aa02/state.json', rs2, log2),
                                        grace_ms=4000, debounce_ms=400, cooldown_ms=1500)

        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)

        # 1. Start ESB on Unit A alone -> slots == 1, MUST NOT rebalance
        rs1.write_text(json.dumps({'session': 'esb', 'pid': os.getpid()}) + '\n', encoding='utf-8')
        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])['self']['active_service'] == 'esb')
        time.sleep(1.0)
        self.assertFalse(log1.exists(), 'Standalone 1-node ESB must not trigger spurious rebalance')

        # 2. Start ESB on Unit B -> BOTH units transition slots 1 -> 2 and rebalance ONCE!
        rs2.write_text(json.dumps({'session': 'esb', 'pid': os.getpid()}) + '\n', encoding='utf-8')

        def both_rebalanced():
            if not (log1.exists() and log2.exists()):
                return None
            l1 = [ln for ln in log1.read_text(encoding='utf-8').splitlines() if ln.startswith('rebalance esb\t')]
            l2 = [ln for ln in log2.read_text(encoding='utf-8').splitlines() if ln.startswith('rebalance esb\t')]
            return (l1, l2) if (l1 and l2) else None

        l1, l2 = _wait_until(both_rebalanced, timeout=6.0)
        cmd1, args1, snap1 = l1[0].split('\t', 2)
        cmd2, args2, snap2 = l2[0].split('\t', 2)
        self.assertEqual(cmd1, 'rebalance esb')
        self.assertEqual(cmd2, 'rebalance esb')

        # state.json MUST already have slots == 2 BEFORE role_script rebalance ran!
        j1 = json.loads(snap1)
        j2 = json.loads(snap2)
        p1_self = [x for x in j1['partitions'] if x['node_id'] == 'aa01'][0]
        p2_self = [x for x in j2['partitions'] if x['node_id'] == 'aa02'][0]
        self.assertEqual(p1_self['slots'], 2)
        self.assertEqual(p1_self['band_mode'], 'ism')
        self.assertEqual(p2_self['slots'], 2)
        self.assertEqual(p2_self['band_mode'], 'oob')

        # w1700k-esb args computed from that state.json MUST produce exact ism / oob half-MHz LOs & 80 Msps!
        self.assertIn('--rate 80', args1)
        self.assertIn('--lo 2435500e3', args1)
        self.assertIn('--filter 80', args1)
        self.assertIn('--channels 0-70', args1)
        self.assertIn('--rate 80', args2)
        self.assertIn('--lo 2493500e3', args2)
        self.assertIn('--filter 80', args2)
        self.assertIn('--channels 62-125', args2)

        # Wait > debounce + cooldown -> MUST NOT flap (exact count == 1 on both nodes!)
        time.sleep(2.0)
        l1_final = [ln for ln in log1.read_text(encoding='utf-8').splitlines() if ln.startswith('rebalance ')]
        l2_final = [ln for ln in log2.read_text(encoding='utf-8').splitlines() if ln.startswith('rebalance ')]
        self.assertEqual(len(l1_final), 1, f'aa01 flapped: {l1_final}')
        self.assertEqual(len(l2_final), 1, f'aa02 flapped: {l2_final}')

        # 3. Verify w1700k-mesh rebalance shell script guards (rejects invalid role, no-ops on idle/disabled/hold)
        mesh_sh = SBIN_DIR / 'w1700k-mesh'
        env = os.environ.copy()
        sh_run = self.tmp / 'mesh-sh-run'
        sh_run.mkdir(exist_ok=True)
        env['W1700K_MESH_RUN'] = str(sh_run)
        env['W1700K_ESB_RUN'] = str(self.tmp / 'esb-sh-run')
        env['W1700K_STATE'] = str(self.tmp / 'no-radio-sh.json')

        bad = subprocess.run(['sh', str(mesh_sh), 'rebalance', 'esb;id'], capture_output=True, text=True, env=env)
        self.assertNotEqual(bad.returncode, 0)
        bad_opt = subprocess.run(['sh', str(mesh_sh), 'apply-role', 'esb', '--evil'], capture_output=True, text=True, env=env)
        self.assertNotEqual(bad_opt.returncode, 0)

        # auto_partition: false -> clean no-op (exit 0)
        (sh_run / 'state.json').write_text('{"auto_partition":false,"self":{"active_service":"esb"}}\n', encoding='utf-8')
        r_off = subprocess.run(['sh', str(mesh_sh), 'rebalance', 'esb'], capture_output=True, text=True, env=env)
        self.assertEqual(r_off.returncode, 0)

        # self.active_service: "idle" -> clean no-op (exit 0)
        (sh_run / 'state.json').write_text('{"auto_partition":true,"self":{"active_service":"idle"}}\n', encoding='utf-8')
        r_idle = subprocess.run(['sh', str(mesh_sh), 'apply-role', 'esb', '--rebalance'], capture_output=True, text=True, env=env)
        self.assertEqual(r_idle.returncode, 0)

    def test_elrs_div_auto_rebalance_no_unnecessary_restart_on_unchanged_rf(self):
        """Regression for Fix 8 (part_sig_equal): joining a 2nd/3rd ELRS node must NOT restart
        slot 0 (2437.9 MHz / 160 MHz unchanged despite slots 1->2 and wide->elrs-div), while
        slot 1 (2435.9 MHz) DOES rebalance once to apply its staggered LO."""
        p1, p2 = _free_udp_ports(2)
        rs1 = self.tmp / 'elrs-reb-r1.json'
        rs2 = self.tmp / 'elrs-reb-r2.json'
        log1 = self.tmp / 'elrs-reb-log1.jsonl'
        log2 = self.tmp / 'elrs-reb-log2.jsonl'

        def make_elrs_rebalance_script(nid, state_path, rstate_path, log_path):
            sc = self.tmp / f'elrs-reb-ctl-{nid}.sh'
            sc.write_text(
                '#!/bin/sh\n'
                'set -u\n'
                f'STATE_F="{state_path}"\n'
                f'RSTATE_F="{rstate_path}"\n'
                f'LOG_F="{log_path}"\n'
                f'ARGS_OUT=$(W1700K_MESH_SLICE="{SLICE_BIN}" W1700K_MESH_STATE="$STATE_F" '
                f'W1700K_NETWORK_CONF="{self.tmp}/no-net.conf" W1700K_ELRS_CONF="{self.tmp}/no-elrs.conf" '
                f'W1700K_GPS="/bin/false" "{SBIN_DIR}/w1700k-elrs" args | tr "\\n" " ")\n'
                'printf "%s\\t%s\\n" "$*" "$ARGS_OUT" >> "$LOG_F"\n'
                'if [ "${1:-}" = "rebalance" ]; then\n'
                '  rm -f "$RSTATE_F"\n'
                '  sleep 0.15\n'
                f'  printf \'{{"session":"elrs","pid":{os.getpid()}}}\\n\' > "$RSTATE_F"\n'
                'fi\n'
                'exit 0\n',
                encoding='utf-8',
            )
            sc.chmod(0o755)
            return sc

        n1 = self._spawn_mesh_rebalance('aa01', '02:00:00:00:04:01', p1, [p2], rs1,
                                        make_elrs_rebalance_script('aa01', self.tmp / 'reb-aa01/state.json', rs1, log1),
                                        grace_ms=4000, debounce_ms=400, cooldown_ms=1200)
        n2 = self._spawn_mesh_rebalance('aa02', '02:00:00:00:04:02', p2, [p1], rs2,
                                        make_elrs_rebalance_script('aa02', self.tmp / 'reb-aa02/state.json', rs2, log2),
                                        grace_ms=4000, debounce_ms=400, cooldown_ms=1200)

        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)

        # 1. Start ELRS on aa01 alone (slot 0 -> 2437.9 MHz / 160 MHz wide)
        rs1.write_text(json.dumps({'session': 'elrs', 'pid': os.getpid()}) + '\n', encoding='utf-8')
        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])['self']['active_service'] == 'elrs')
        time.sleep(0.8)
        self.assertFalse(log1.exists(), 'Standalone ELRS must not rebalance')

        # 2. Start ELRS on aa02 -> slots 1 -> 2 (elrs-div):
        #    aa02 (slot 1 -> 2435.9 MHz) MUST rebalance once;
        #    aa01 (slot 0 -> STILL 2437.9 MHz / 160 MHz) MUST NOT restart!
        rs2.write_text(json.dumps({'session': 'elrs', 'pid': os.getpid()}) + '\n', encoding='utf-8')

        def aa02_rebalanced():
            if not log2.exists():
                return None
            lines = [ln for ln in log2.read_text(encoding='utf-8').splitlines() if ln.startswith('rebalance elrs\t')]
            return lines if lines else None

        l2 = _wait_until(aa02_rebalanced, timeout=6.0)
        self.assertIn('--lo 2435900e3', l2[0])
        self.assertIn('--filter 160', l2[0])

        # Wait past debounce + cooldown and confirm aa01 had ZERO restarts and aa02 did not flap!
        time.sleep(1.5)
        self.assertFalse(log1.exists(), f'aa01 (slot 0, unchanged 2437.9 MHz) restarted unnecessarily: {log1.read_text() if log1.exists() else ""}')
        l2_final = [ln for ln in log2.read_text(encoding='utf-8').splitlines() if ln.startswith('rebalance ')]
        self.assertEqual(len(l2_final), 1, f'aa02 flapped: {l2_final}')

    def test_two_node_esb_macro_diversity_sync_dedup_and_restore(self):
        """Phase 3 E2E: ESB macro-diversity HTTP validation, authenticated W17D leader->follower
        propagation, spoofed W17D rejection, 4-antenna cross-node dedup merge, and clean restore."""
        in1_path = self.tmp / 'div-esb1.sock'
        in2_path = self.tmp / 'div-esb2.sock'
        out_mesh_sock = self.tmp / 'div-esb-mesh.sock'

        srv1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv1.bind(str(in1_path))
        srv1.listen(2)
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv2.bind(str(in2_path))
        srv2.listen(2)
        self.servers.extend([srv1, srv2])

        conn1, conn2 = [], []
        ev1, ev2 = threading.Event(), threading.Event()

        def accept_one(srv, out_list, ev):
            srv.settimeout(6.0)
            c, _ = srv.accept()
            c.sendall(_pcap_global_hdr())
            out_list.append(c)
            ev.set()

        threading.Thread(target=accept_one, args=(srv1, conn1, ev1), daemon=True).start()
        threading.Thread(target=accept_one, args=(srv2, conn2, ev2), daemon=True).start()

        p1, p2 = _free_udp_ports(2)
        n1 = self._spawn_mesh('aa01', '02:00:00:00:03:01', p1, [p2], in1_path, esb_mesh_sock=out_mesh_sock)
        n2 = self._spawn_mesh('aa02', '02:00:00:00:03:02', p2, [p1], in2_path)

        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)
        self.assertTrue(ev1.wait(timeout=4.0))
        self.assertTrue(ev2.wait(timeout=4.0))

        # 1. Default state: diversity disabled, standard ism/oob split
        st, _, raw = _http_req(n1['http_port'], 'GET', '/api/mesh/esb/diversity')
        self.assertEqual(st, 200)
        d0 = json.loads(raw)
        self.assertFalse(d0['enabled'])
        self.assertEqual({x['node_id']: x['band_mode'] for x in d0['partitions']}, {'aa01': 'ism', 'aa02': 'oob'})

        # 2. Strict HTTP 400 validation
        bad_payloads = [
            {},
            {'enabled': 'yes'},
            {'enabled': True, 'lo_mhz': 2399, 'filter_mhz': 80, 'chan_start': 10, 'chan_end': 50},
            {'enabled': True, 'lo_mhz': 2526, 'filter_mhz': 80, 'chan_start': 10, 'chan_end': 50},
            {'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 60, 'chan_start': 10, 'chan_end': 50},
            {'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 80, 'chan_start': -1, 'chan_end': 50},
            {'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 80, 'chan_start': 10, 'chan_end': 126},
            {'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 80, 'chan_start': 50, 'chan_end': 20},
            {'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 80, 'chan_start': 10, 'chan_end': 50, 'target_addr': 'aabbccddee00'},
            {'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 80, 'chan_start': 10, 'chan_end': 50, 'target_addr': 'aa:bb:cc:dd'},
        ]
        for bp in bad_payloads:
            st_b, _, _ = _http_req(n1['http_port'], 'POST', '/api/mesh/esb/diversity', bp)
            self.assertEqual(st_b, 400, f'expected 400 for {bp!r}, got {st_b}')

        # 3. Enable macro-diversity on leader -> propagates via authenticated W17D UDP to follower
        st, _, raw = _http_req(n1['http_port'], 'POST', '/api/mesh/esb/diversity', {
            'enabled': True, 'lo_mhz': 2438, 'filter_mhz': 80,
            'chan_start': 13, 'chan_end': 62, 'target_addr': 'AABBCCDD',
        })
        self.assertEqual(st, 200)
        d_on = json.loads(raw)
        self.assertTrue(d_on['enabled'])
        self.assertEqual(d_on['target_addr'], 'aabbccdd')
        for pt in d_on['partitions']:
            self.assertEqual(pt['band_mode'], 'diversity')
            self.assertEqual(pt['lo_mhz'], 2438)
            self.assertEqual(pt['filter_mhz'], 80)
            self.assertEqual(pt['chan_start'], 13)
            self.assertEqual(pt['chan_end'], 62)
            self.assertEqual(pt['overlap_mhz'], 50)
            self.assertEqual(pt['label'], 'diversity 2438 MHz ch 13-62')

        # Wait until follower aa02 converges via W17D UDP
        def follower_div_synced():
            s = json.loads(_http_req(n2['http_port'], 'GET', '/api/status')[2])
            dv = s.get('esb_diversity', {})
            pts = {x['node_id']: x for x in s.get('partitions', [])}
            if dv.get('enabled') and pts.get('aa02', {}).get('band_mode') == 'diversity':
                return s
            return None

        f_state = _wait_until(follower_div_synced, timeout=4.0)
        self.assertEqual(f_state['esb_diversity']['lo_mhz'], 2438)
        self.assertEqual(f_state['esb_diversity']['target_addr'], 'aabbccdd')
        self.assertEqual(f_state['esb_diversity']['chan_start'], 13)
        self.assertEqual(f_state['esb_diversity']['chan_end'], 62)

        # 4. Spoofed W17D UDP packet to follower MUST be strictly rejected
        spoof_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(spoof_sock.close)
        spoof = bytearray(80)
        spoof[0:4] = b'W17D'
        spoof[4] = 1
        spoof[5] = 0x04  # MESH_FLAG_OPEN_TRUST
        spoof[6] = 0     # try to disable
        spoof[8:13] = b'evil9'
        spoof_sock.sendto(bytes(spoof), ('127.0.0.1', p2))
        time.sleep(0.15)
        f_after_spoof = json.loads(_http_req(n2['http_port'], 'GET', '/api/status')[2])
        self.assertTrue(f_after_spoof['esb_diversity']['enabled'])

        # 5. Macro-diversity packet merge: both nodes hear ch 24 (strongest RSSI kept, deduped),
        #    and follower-only ch 36 packet is seamlessly relayed with exact RF timestamp!
        relay_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        relay_cli.settimeout(3.0)
        relay_cli.connect(str(out_mesh_sock))
        self.addCleanup(relay_cli.close)
        self.assertEqual(len(relay_cli.recv(24)), 24)

        recs = []
        buf = b''

        def drain_div_until(target_n, timeout=2.0):
            nonlocal buf
            orig_to = relay_cli.gettimeout()
            deadline = time.monotonic() + timeout
            try:
                while len(recs) < target_n:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    relay_cli.settimeout(max(0.05, rem))
                    try:
                        chunk = relay_cli.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    while len(buf) >= 16:
                        ts_s, ts_u, incl, _ = struct.unpack_from('<IIII', buf, 0)
                        if len(buf) < 16 + incl:
                            break
                        recs.append((buf[16 + 1], ts_s, ts_u))
                        buf = buf[16 + incl:]
            finally:
                relay_cli.settimeout(orig_to)

        ts_base = 1712349999
        conn1[0].sendall(_pcap_esb_record(24, b'\xaa\xbb\xcc\xdd\xee', 1, 0x4444, -84,
                                          b'\x11\x22\x33\x44', flags=0x33, ts_sec=ts_base, ts_usec=400100))
        drain_div_until(1, timeout=2.0)
        self.assertEqual(len(recs), 1, f'expected 1 local record before sending peer burst, got {recs!r}')
        conn2[0].sendall(
            _pcap_esb_record(24, b'\xaa\xbb\xcc\xdd\xee', 1, 0x4444, -71,
                             b'\x11\x22\x33\x44', flags=0x33, ts_sec=ts_base, ts_usec=400105) +
            _pcap_esb_record(36, b'\xaa\xbb\xcc\xdd\xef', 2, 0x5555, -73,
                             b'\x55\x66\x77\x88', flags=0x33, ts_sec=ts_base, ts_usec=400500)
        )

        esb_d = _wait_until(
            lambda: (lambda d: d if d.get('total_rx', 0) >= 3 else None)(
                json.loads(_http_req(n1['http_port'], 'GET', '/api/esb')[2])
            ),
            timeout=4.0,
        )
        self.assertEqual(esb_d['unique_packets'], 2)
        self.assertEqual(esb_d['dedup_dropped'], 1)
        tr_cc = [t for t in esb_d['tracks'] if t['addr'] == 'AABBCCDDEE'][0]
        self.assertEqual(tr_cc['best_rssi_dbm'], -71)
        self.assertEqual(tr_cc['best_node_id'], 'aa02')

        drain_div_until(2, timeout=2.0)
        self.assertEqual(recs, [(24, ts_base, 400100), (36, ts_base, 400500)])

        # 6. Disable diversity -> BOTH leader & follower cleanly restore ism/oob split
        st, _, raw = _http_req(n1['http_port'], 'POST', '/api/esb/diversity', {'enabled': False})
        self.assertEqual(st, 200)
        d_off = json.loads(raw)
        self.assertFalse(d_off['enabled'])
        self.assertEqual({x['node_id']: x['band_mode'] for x in d_off['partitions']}, {'aa01': 'ism', 'aa02': 'oob'})

        def follower_restored():
            s = json.loads(_http_req(n2['http_port'], 'GET', '/api/status')[2])
            pts = {x['node_id']: x['band_mode'] for x in s.get('partitions', [])}
            if not s.get('esb_diversity', {}).get('enabled', True) and pts == {'aa01': 'ism', 'aa02': 'oob'}:
                return s
            return None

        _wait_until(follower_restored, timeout=4.0)

        # 7. High-rate burst relay test: 600 back-to-back 32B-payload PCAP records from follower
        #    MUST arrive intact at /tmp/esb-mesh.sock with 0 drops and 0 framing desyncs!
        burst_n = 600
        burst_blob = bytearray()
        for bi in range(burst_n):
            pay = bytes([bi & 0xff, (bi >> 8) & 0xff]) + b'\x5a' * 30
            burst_blob += _pcap_esb_record(
                112, b'\x10\x20\x30\x40\x50', bi & 3, (0x1000 + bi) & 0xffff, -60,
                pay, flags=0x33, ts_sec=ts_base + 1, ts_usec=bi * 161,
            )
        conn2[0].sendall(bytes(burst_blob))

        got_burst = []
        deadline = time.monotonic() + 5.0
        while len(got_burst) < burst_n and time.monotonic() < deadline:
            chunk = relay_cli.recv(65536)
            if not chunk:
                break
            buf += chunk
            while len(buf) >= 16:
                ts_s, ts_u, incl, _ = struct.unpack_from('<IIII', buf, 0)
                if len(buf) < 16 + incl:
                    break
                ch = buf[16 + 1]
                plen = struct.unpack_from('<H', buf, 16 + 10)[0]
                self.assertEqual(ch, 112)
                self.assertEqual(plen, 32)
                idx_b = buf[16 + 18] | (buf[16 + 19] << 8)
                got_burst.append((idx_b, ts_s, ts_u))
                buf = buf[16 + incl:]
        self.assertEqual(len(got_burst), burst_n, f'expected {burst_n} burst records, got {len(got_burst)}')
        self.assertEqual(got_burst[0], (0, ts_base + 1, 0))
        self.assertEqual(got_burst[-1], (burst_n - 1, ts_base + 1, (burst_n - 1) * 161))

        for c in conn1 + conn2:
            c.close()

    def test_w17e_stream_refreshes_peer_liveness_and_rejects_replay_or_unauth(self):
        """Regression: authenticated W17E ESB relay packets from an online peer MUST
        refresh peer->last_seen_ms so beacon starvation under high-rate ESB traffic
        never causes false peer expiry / cluster_size flapping, while replayed or
        unauthenticated W17E frames MUST NOT extend peer liveness."""
        in1_path = self.tmp / 'live-esb1.sock'
        in2_path = self.tmp / 'live-esb2.sock'
        p1, p2 = _free_udp_ports(2)
        n1 = self._spawn_mesh('aa01', '02:00:00:00:04:01', p1, [p2], in1_path)
        n2 = self._spawn_mesh('aa02', '02:00:00:00:04:02', p2, [p1], in2_path)

        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)

        def make_w17e(seq, flags=0x04):
            fr = bytearray(108)
            fr[0:4] = b'W17E'
            fr[4] = 2           # v2
            fr[5] = flags       # MESH_FLAG_OPEN_TRUST (0x04)
            fr[6] = 36          # channel
            fr[7] = 1           # pid
            fr[8:12] = b'aa02'  # peer node_id
            fr[16:21] = b'\xa1\xb2\xc3\xd4\xe5'
            fr[21] = 5          # alen
            fr[22] = (-62) & 0xff
            fr[23] = 0x33
            fr[24] = 2
            fr[25] = 4          # plen
            struct.pack_into('<H', fr, 26, 0x1234)
            struct.pack_into('>II', fr, 28, (seq >> 32) & 0xffffffff, seq & 0xffffffff)
            fr[36:40] = b'\xde\xad\xbe\xef'
            return bytes(fr)

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)

        # Freeze follower n2 so ZERO beacons are sent (simulating beacon starvation)
        n2['proc'].send_signal(signal.SIGSTOP)
        try:
            # 1. Valid monotonically increasing W17E stream for 1.4s (> lease_ms=800ms) keeps aa02 online
            seq = 10000
            t_end = time.monotonic() + 1.4
            while time.monotonic() < t_end:
                seq += 1
                udp.sendto(make_w17e(seq, flags=0x04), ('127.0.0.1', p1))
                time.sleep(0.12)

            st_alive = json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])
            self.assertEqual(st_alive['cluster_size'], 2)
            aa02 = [p for p in st_alive['peers'] if p['node_id'] == 'aa02'][0]
            self.assertTrue(aa02['online'], f'expected aa02 to remain online via W17E, got {aa02!r}')

            # 2. Replayed seq and unauthenticated (flags=0) W17E MUST NOT extend lease past 800ms
            replayed = make_w17e(seq, flags=0x04)
            unauth = make_w17e(seq + 1, flags=0x00)
            t_exp = time.monotonic() + 1.25
            while time.monotonic() < t_exp:
                udp.sendto(replayed, ('127.0.0.1', p1))
                udp.sendto(unauth, ('127.0.0.1', p1))
                time.sleep(0.12)

            st_dead = json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])
            self.assertEqual(st_dead['cluster_size'], 1, f'replayed/unauth W17E must not keep peer alive: {st_dead!r}')
        finally:
            if n2['proc'].poll() is None:
                n2['proc'].send_signal(signal.SIGCONT)


if __name__ == '__main__':
    unittest.main()
