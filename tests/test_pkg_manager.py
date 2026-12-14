# SPDX-License-Identifier: MIT
"""Unit tests for services/manifest.json, tools/pkg_manager.py, and CLI integrations."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import pkg_manager as pm  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build_mod = _load('pkg_test_build', 'build.py')
sd_mod = _load('pkg_test_sd', 'tools/sandbox_deploy.py')
sdr_mod = _load('pkg_test_sdr', 'platform/linux/sdr.py')
rootfs_mod = _load('pkg_test_rootfs', 'platform/rootfs/build.py')


class ManifestValidationTest(unittest.TestCase):
    def test_real_manifest_loads_and_covers_all_existing_and_planned_packages(self):
        mf = pm.load_manifest()
        self.assertEqual(mf.schema_version, 1)
        self.assertEqual(mf.rootfs_hard_cap_bytes, pm.ROOTFS_HARD_CAP_BYTES)
        self.assertEqual(mf.rollback_safe_bytes, pm.ROLLBACK_SAFE_BYTES)

        expected_impl = {
            'base', 'hub', 'netd', 'mesh', 'sdr', 'sniffer', 'sigwatch', 'gps',
            'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddcd', 'fpvd',
            'wfb', 'auracast', 'tap', 'wireguard', 'ism', 'soapyremote', 'tx',
        }
        expected_planned = set()
        impl_ids = {p.id for p in pm.list_packages(mf, include_planned=False)}
        all_ids = {p.id for p in pm.list_packages(mf, include_planned=True)}
        self.assertEqual(impl_ids, expected_impl)
        self.assertEqual(all_ids, expected_impl | expected_planned)
        self.assertTrue(mf.packages['netd'].required)
        self.assertTrue(mf.packages['netd'].is_implemented)
        self.assertEqual(mf.packages['esb-video'].est_squashfs_bytes, 95_000)
        self.assertEqual(
            set(mf.profiles),
            {'minimal', 'default', 'counter-uas', 'ism-esb', 'rf-survey', 'fpv', 'audio', 'netops', 'full'},
        )

    def test_manifest_sync_with_overlay_inittab_build_and_sandbox_deploy(self):
        mf = pm.load_manifest()
        overlay_root = ROOT / 'platform/rootfs/overlay'
        inittab_lines = {
            ln.strip() for ln in (overlay_root / 'etc/inittab').read_text(encoding='utf-8').splitlines()
            if ln.strip()
        }
        for pkg in pm.list_packages(mf, include_planned=False):
            for rel in pkg.overlay_files:
                self.assertTrue((overlay_root / rel).is_file(), f'{pkg.id}: missing overlay file {rel}')
            for entry in pkg.inittab_entries:
                self.assertIn(entry.strip(), inittab_lines, f'{pkg.id}: missing inittab entry {entry}')
            if pkg.build_script:
                self.assertTrue((ROOT / pkg.build_script).is_file(), f'{pkg.id}: missing build script {pkg.build_script}')
            if pkg.build_target:
                self.assertIn(pkg.build_target, build_mod.TARGETS, f'{pkg.id}: unknown build target {pkg.build_target}')

        # Every service target in sandbox_deploy.SERVICES must match a manifest package or build_target
        manifest_targets = {p.build_target for p in mf.packages.values() if p.build_target}
        for svc_name in sd_mod.SERVICES:
            self.assertTrue(
                svc_name in mf.packages or svc_name in manifest_targets,
                f'sandbox_deploy service {svc_name} missing from manifest',
            )

    def test_all_builtin_profiles_fit_under_hard_cap_with_zero_conflicts(self):
        mf = pm.load_manifest()
        rx_sdr_pkgs = {p.id for p in mf.packages.values() if p.category == 'sdr'}
        self.assertEqual(rx_sdr_pkgs, {'sdr', 'ddcd', 'soapyremote'})
        default_sel = pm.resolve_selection(manifest=mf)
        self.assertTrue(rx_sdr_pkgs.issubset(set(default_sel.resolved)))
        self.assertNotIn('tx', default_sel.resolved)
        for prof in pm.list_profiles(mf):
            res = pm.resolve_selection(profile=prof.id, manifest=mf)
            self.assertTrue(res.ok, f'{prof.id}: conflicts {res.conflicts}')
            self.assertTrue(
                rx_sdr_pkgs.issubset(set(res.resolved)),
                f'{prof.id}: missing RX SDR packages {rx_sdr_pkgs - set(res.resolved)}',
            )
            if prof.id != 'full':
                self.assertNotIn('tx', res.resolved, f'{prof.id} must not pull in opt-in tx')
            rep = pm.estimate_squashfs_budget(res.resolved, manifest=mf)
            self.assertTrue(
                rep.within_cap,
                f'{prof.id}: {rep.projected_bytes:,} B exceeds {rep.hard_limit_bytes:,} B',
            )

    def test_invalid_manifests_raise_manifest_error(self):
        with tempfile.TemporaryDirectory() as td:
            bad_path = Path(td) / 'bad.json'
            bad_cases = [
                {'schema_version': 99, 'packages': []},
                {'schema_version': 1, 'rootfs_hard_cap_bytes': 1000, 'rollback_safe_bytes': 2000, 'packages': []},
                {
                    'schema_version': 1,
                    'packages': [{
                        'id': 'a', 'name': 'A', 'description': 'A', 'category': 'core',
                        'required': True, 'default_selected': True, 'radio_owner': False,
                        'est_squashfs_bytes': 10, 'depends_on': ['missing'],
                    }],
                },
                {
                    'schema_version': 1,
                    'packages': [{
                        'id': 'a', 'name': 'A', 'description': 'A', 'category': 'core',
                        'required': False, 'default_selected': True, 'radio_owner': False,
                        'est_squashfs_bytes': 10, 'binaries': ['../escape'],
                    }],
                },
                {
                    'schema_version': 1,
                    'packages': [{
                        'id': 'a', 'name': 'A', 'description': 'A', 'category': 'core',
                        'required': False, 'default_selected': True, 'radio_owner': False,
                        'est_squashfs_bytes': 10, 'depends_on': ['a'],
                    }],
                },
            ]
            for idx, payload in enumerate(bad_cases):
                bad_path.write_text(json.dumps(payload), encoding='utf-8')
                with self.subTest(case=idx):
                    with self.assertRaises(pm.ManifestError):
                        pm.load_manifest(bad_path)


class SelectionResolutionTest(unittest.TestCase):
    def test_default_selection_is_rx_only_and_excludes_planned(self):
        res = pm.resolve_selection()
        self.assertTrue(res.ok)
        self.assertFalse(res.requires_tx)
        self.assertNotIn('tx', res.resolved)
        self.assertNotIn('auracast', res.resolved)
        self.assertNotIn('tap', res.resolved)
        self.assertNotIn('ism', res.resolved)
        self.assertIn('fpvd', res.resolved)
        self.assertIn('base', res.resolved)
        self.assertIn('hub', res.resolved)
        self.assertIn('netd', res.resolved)
        self.assertIn('mesh', res.resolved)
        self.assertIn('sniffer', res.resolved)

    def test_dependency_closure_and_required_auto_add(self):
        res = pm.resolve_selection(['sigwatch'])
        self.assertEqual(res.resolved, ('base', 'hub', 'netd', 'sniffer', 'sigwatch'))
        self.assertEqual(set(res.auto_added), {'base', 'hub', 'netd', 'sniffer'})
        self.assertIn(('sigwatch', 'gps'), res.recommendations)

        res_vid = pm.resolve_selection(['esb-video'])
        self.assertEqual(res_vid.resolved, ('base', 'hub', 'netd', 'esb', 'esb-video'))
        self.assertIn('esb', res_vid.auto_added)

        res_mesh = pm.resolve_selection(['mesh'])
        self.assertEqual(res_mesh.resolved, ('base', 'hub', 'netd', 'mesh'))
        self.assertIn('netd', res_mesh.auto_added)
        self.assertFalse(any('planned' in w for w in res_mesh.warnings))

        res_fpv = pm.resolve_selection(['fpvd'])
        self.assertFalse(any('planned' in w for w in res_fpv.warnings))

        res_wfb = pm.resolve_selection(['wfb'])
        self.assertEqual(res_wfb.resolved, ('base', 'hub', 'netd', 'sniffer', 'wfb'))
        self.assertIn('sniffer', res_wfb.auto_added)
        self.assertFalse(any('planned' in w for w in res_wfb.warnings))

        res_aura = pm.resolve_selection(['auracast'])
        self.assertEqual(res_aura.resolved, ('base', 'hub', 'netd', 'auracast'))
        self.assertFalse(any('planned' in w for w in res_aura.warnings))

        res_tap = pm.resolve_selection(['tap'])
        self.assertEqual(res_tap.resolved, ('base', 'hub', 'netd', 'tap'))
        self.assertFalse(any('planned' in w for w in res_tap.warnings))

        res_ism = pm.resolve_selection(['ism'])
        self.assertEqual(res_ism.resolved, ('base', 'hub', 'netd', 'ism'))
        self.assertFalse(any('planned' in w for w in res_ism.warnings))

        with tempfile.TemporaryDirectory() as td:
            syn_path = Path(td) / 'planned.json'
            syn_path.write_text(json.dumps({
                'schema_version': 1,
                'packages': [
                    {
                        'id': 'base', 'name': 'Base', 'description': 'Base', 'category': 'core',
                        'required': True, 'default_selected': True, 'radio_owner': False, 'est_squashfs_bytes': 1000,
                    },
                    {
                        'id': 'future', 'name': 'Future', 'description': 'Roadmap', 'category': 'net',
                        'required': False, 'default_selected': False, 'radio_owner': False,
                        'status': 'planned', 'roadmap_id': 'T9-99', 'est_squashfs_bytes': 100,
                    },
                ],
            }), encoding='utf-8')
            syn_mf = pm.load_manifest(syn_path)
            res_plan = pm.resolve_selection(['future'], manifest=syn_mf)
            self.assertTrue(any('planned' in w for w in res_plan.warnings))

    def test_excluding_required_or_dependency_retains_with_warning(self):
        res = pm.resolve_selection(['sigwatch'], exclude_ids=['base', 'hub', 'netd', 'sniffer'])
        self.assertIn('base', res.resolved)
        self.assertIn('hub', res.resolved)
        self.assertIn('netd', res.resolved)
        self.assertIn('sniffer', res.resolved)
        self.assertTrue(any('Required package "base"' in w for w in res.warnings))
        self.assertTrue(any('Required package "hub"' in w for w in res.warnings))
        self.assertTrue(any('Required package "netd"' in w for w in res.warnings))
        self.assertTrue(any('re-added because selected package "sigwatch" depends on it' in w for w in res.warnings))

    def test_with_tx_flags_and_full_profile(self):
        full = pm.resolve_selection(profile='full')
        self.assertTrue(full.requires_tx)
        self.assertIn('tx', full.resolved)

        full_no_tx = pm.resolve_selection(profile='full', with_tx=False)
        self.assertFalse(full_no_tx.requires_tx)
        self.assertNotIn('tx', full_no_tx.resolved)
        self.assertTrue(any('Opt-in package "tx" was omitted' in w for w in full_no_tx.warnings))

        minimal_with_tx = pm.resolve_selection(profile='minimal', with_tx=True)
        self.assertTrue(minimal_with_tx.requires_tx)
        self.assertIn('tx', minimal_with_tx.resolved)

    def test_conflict_detection_symmetric(self):
        with tempfile.TemporaryDirectory() as td:
            mf_path = Path(td) / 'manifest.json'
            mf_path.write_text(json.dumps({
                'schema_version': 1,
                'packages': [
                    {
                        'id': 'base', 'name': 'Base', 'description': 'Base', 'category': 'core',
                        'required': True, 'default_selected': True, 'radio_owner': False, 'est_squashfs_bytes': 1000,
                    },
                    {
                        'id': 'alpha', 'name': 'Alpha', 'description': 'A', 'category': 'net',
                        'required': False, 'default_selected': False, 'radio_owner': False,
                        'conflicts_with': ['beta'], 'est_squashfs_bytes': 100,
                    },
                    {
                        'id': 'beta', 'name': 'Beta', 'description': 'B', 'category': 'net',
                        'required': False, 'default_selected': False, 'radio_owner': False,
                        'est_squashfs_bytes': 100,
                    },
                ],
                'profiles': [],
            }), encoding='utf-8')
            mf = pm.load_manifest(mf_path)
            res = pm.resolve_selection(['alpha', 'beta'], manifest=mf)
            self.assertFalse(res.ok)
            self.assertEqual(res.conflict_pairs, (('alpha', 'beta'),))
            self.assertEqual(len(res.conflicts), 1)

    def test_unknown_package_or_profile_raises(self):
        with self.assertRaises(pm.PackageResolutionError):
            pm.resolve_selection(['nonexistent'])
        with self.assertRaises(pm.PackageResolutionError):
            pm.resolve_selection(profile='nonexistent')
        with self.assertRaises(pm.PackageResolutionError):
            pm.resolve_selection(exclude_ids=['nonexistent'])


class BudgetEstimationTest(unittest.TestCase):
    def test_budget_status_thresholds_and_no_base_double_count(self):
        mf = pm.load_manifest()
        with tempfile.TemporaryDirectory() as td:
            empty_built = Path(td)
            # With or without 'base' explicitly listed, base_bytes is never double-counted
            r_with = pm.estimate_squashfs_budget(['base', 'hub'], base_bytes=3_000_000, built_dir=empty_built, manifest=mf)
            r_without = pm.estimate_squashfs_budget(['hub'], base_bytes=3_000_000, built_dir=empty_built, manifest=mf)
            self.assertEqual(r_with.projected_bytes, r_without.projected_bytes)
            self.assertEqual(r_with.projected_bytes, 3_000_000 + mf.packages['hub'].est_squashfs_bytes)
            self.assertEqual(r_with.status, 'ok')
            self.assertTrue(r_with.within_cap)
            self.assertTrue(r_with.rollback_safe)

            hub_sz = mf.packages['hub'].est_squashfs_bytes
            # Exact rollback boundary
            at_rb = pm.estimate_squashfs_budget(['base', 'hub'], base_bytes=pm.ROLLBACK_SAFE_BYTES - hub_sz, built_dir=empty_built, manifest=mf)
            self.assertEqual(at_rb.status, 'ok')
            over_rb = pm.estimate_squashfs_budget(['base', 'hub'], base_bytes=pm.ROLLBACK_SAFE_BYTES - hub_sz + 1, built_dir=empty_built, manifest=mf)
            self.assertEqual(over_rb.status, 'rollback_warn')
            self.assertTrue(over_rb.within_cap)
            self.assertFalse(over_rb.rollback_safe)

            # Exact hard cap boundary
            at_cap = pm.estimate_squashfs_budget(['base', 'hub'], base_bytes=pm.ROOTFS_HARD_CAP_BYTES - hub_sz, built_dir=empty_built, manifest=mf)
            self.assertEqual(at_cap.status, 'rollback_warn')
            self.assertTrue(at_cap.within_cap)
            over_cap = pm.estimate_squashfs_budget(['base', 'hub'], base_bytes=pm.ROOTFS_HARD_CAP_BYTES - hub_sz + 1, built_dir=empty_built, manifest=mf)
            self.assertEqual(over_cap.status, 'exceeds_cap')
            self.assertFalse(over_cap.within_cap)
            self.assertEqual(over_cap.remaining_hard_bytes, -1)

    def test_dynamic_measurement_from_built_binaries(self):
        with tempfile.TemporaryDirectory() as td:
            built_root = Path(td)
            # Compressible binary vs incompressible binary
            art = built_root / 'services/sniffer/build/unit/w1700k-sniffd'
            art.parent.mkdir(parents=True)
            art.write_bytes(b'\x00' * 300_000)

            rep_zero = pm.estimate_squashfs_budget(['base', 'hub', 'sniffer'], built_dir=built_root)
            sniffer_item = next(i for i in rep_zero.items if i.id == 'sniffer')
            self.assertTrue(sniffer_item.measured)
            self.assertEqual(sniffer_item.raw_bytes, 300_000)
            self.assertLess(sniffer_item.bytes, 20_000)
            self.assertEqual(rep_zero.measured_count, 1)

            # Incompressible pseudo-random payload via SHA-256 stream (deterministic, zero private data)
            blob = b''.join(hashlib.sha256(f'blk-{i}'.encode()).digest() for i in range(10_000))
            art.write_bytes(blob)
            rep_rand = pm.estimate_squashfs_budget(['base', 'hub', 'sniffer'], built_dir=built_root)
            sniffer_rand = next(i for i in rep_rand.items if i.id == 'sniffer')
            self.assertTrue(sniffer_rand.measured)
            self.assertEqual(sniffer_rand.raw_bytes, len(blob))
            self.assertGreater(sniffer_rand.bytes, 250_000)

            # Flat usr/sbin layout also supported when built_dir is passed
            flat_dir = Path(td) / 'staged_root'
            (flat_dir / 'usr/sbin').mkdir(parents=True)
            (flat_dir / 'usr/sbin/w1700k-sniffd').write_bytes(b'A' * 65536)
            rep_flat = pm.estimate_squashfs_budget(['base', 'hub', 'sniffer'], built_dir=flat_dir)
            self.assertEqual(rep_flat.measured_count, 1)
            # JSON round-trip check
            json.dumps(rep_flat.to_dict())


class RootfsPruningAndSafetyTest(unittest.TestCase):
    def _populate_fake_rootfs(self, root: Path):
        for rel in (
            'root/.ssh/authorized_keys',
            'etc/w1700k/network.conf',
            'etc/w1700k/storage.conf',
            'etc/w1700k/hub.conf',
            'etc/w1700k/sdr.conf',
            'etc/w1700k/sniffer.conf',
            'etc/w1700k/elrs.conf',
            'etc/w1700k/radar.conf',
            'etc/default/dropbear',
            'etc/init.d/rcS',
            'usr/sbin/dropbear',
            'usr/sbin/system-update',
            'usr/sbin/w1700k-hub',
            'usr/sbin/w1700k-hubd',
            'usr/sbin/w1700k-netd',
            'usr/sbin/w1700k-sdr',
            'usr/sbin/w1700k-sdrd',
            'usr/sbin/w1700k-sniffer',
            'usr/sbin/w1700k-sniffd',
            'usr/sbin/w1700k-elrs',
            'usr/sbin/w1700k-elrsd',
            'usr/sbin/w1700k-radar',
            'usr/sbin/w1700k-radard',
            'lib/modules/w1700k_sdr.ko',
            'bin/busybox',
        ):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(f'DATA:{rel}\n'.encode())
        shutil.copy2(ROOT / 'platform/rootfs/overlay/etc/inittab', root / 'etc/inittab')

    def test_prunes_unselected_optional_and_stamps_packages_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'rootfs'
            self._populate_fake_rootfs(root)

            res = pm.apply_rootfs_selection(root, ['sdr'], prune_unselected=True, profile='minimal')
            self.assertEqual(res.installed_packages, ('base', 'hub', 'netd', 'sdr'))
            # Optional unselected files removed
            for gone in (
                'usr/sbin/w1700k-sniffd', 'usr/sbin/w1700k-sniffer', 'etc/w1700k/sniffer.conf',
                'usr/sbin/w1700k-elrsd', 'usr/sbin/w1700k-elrs', 'etc/w1700k/elrs.conf',
                'usr/sbin/w1700k-radard', 'usr/sbin/w1700k-radar', 'etc/w1700k/radar.conf',
            ):
                self.assertFalse((root / gone).exists(), f'{gone} should have been pruned')
                self.assertIn(gone, res.removed_files)

            # Required OS, SSH, network, netd, hub, and selected sdr files preserved untouched
            for kept in (
                'root/.ssh/authorized_keys', 'etc/w1700k/network.conf', 'etc/w1700k/storage.conf',
                'etc/default/dropbear', 'etc/init.d/rcS', 'usr/sbin/dropbear', 'usr/sbin/system-update',
                'usr/sbin/w1700k-hub', 'usr/sbin/w1700k-hubd', 'etc/w1700k/hub.conf',
                'usr/sbin/w1700k-netd',
                'usr/sbin/w1700k-sdr', 'usr/sbin/w1700k-sdrd', 'etc/w1700k/sdr.conf',
                'lib/modules/w1700k_sdr.ko', 'bin/busybox',
            ):
                self.assertTrue((root / kept).is_file(), f'protected/selected file missing: {kept}')

            # inittab has unselected respawn lines stripped, core lines kept, LF-only
            inittab_raw = (root / 'etc/inittab').read_bytes()
            self.assertNotIn(b'\r\n', inittab_raw)
            inittab = inittab_raw.decode('utf-8')
            self.assertIn('::sysinit:/etc/init.d/rcS', inittab)
            self.assertIn('::respawn:/usr/sbin/w1700k-netd', inittab)
            self.assertIn('::respawn:/usr/sbin/w1700k-hub run', inittab)
            self.assertIn('::respawn:/usr/sbin/w1700k-sdr run', inittab)
            self.assertNotIn('w1700k-elrs', inittab)
            self.assertNotIn('w1700k-radar', inittab)
            self.assertNotIn('w1700k-sniffer', inittab)

            # packages.json stamp written
            stamp_raw = (root / pm.PACKAGES_STAMP_PATH).read_bytes()
            self.assertNotIn(b'\r\n', stamp_raw)
            stamp = json.loads(stamp_raw.decode('utf-8'))
            self.assertEqual(stamp['schema'], 1)
            self.assertEqual(stamp['profile'], 'minimal')
            self.assertEqual(stamp['packages'], ['base', 'hub', 'netd', 'sdr'])
            self.assertIn('elrs', stamp['pruned_packages'])

    def test_prune_disabled_preserves_files_and_writes_stamp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'rootfs'
            self._populate_fake_rootfs(root)
            res = pm.apply_rootfs_selection(root, ['sdr'], prune_unselected=False, profile='minimal')
            self.assertEqual(res.removed_files, ())
            self.assertTrue((root / 'usr/sbin/w1700k-elrsd').is_file())
            self.assertTrue((root / pm.PACKAGES_STAMP_PATH).is_file())

    @unittest.skipUnless(os.name == 'posix', 'symlink test requires POSIX')
    def test_apply_rootfs_selection_rejects_symlink_ancestor_before_mkdir(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'rootfs'
            outside = Path(td) / 'outside_etc'
            outside.mkdir()
            (root / 'usr/sbin').mkdir(parents=True)
            (root / 'etc').symlink_to(outside)
            with self.assertRaisesRegex(pm.PackageError, 'symlink'):
                pm.apply_rootfs_selection(root, ['sdr'], prune_unselected=False, profile='minimal')
            self.assertFalse((outside / 'w1700k').exists())

    def test_hardcoded_anti_brick_protection_blocks_adversarial_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'rootfs'
            self._populate_fake_rootfs(root)
            outside = Path(td) / 'outside_secret.txt'
            outside.write_text('DO NOT DELETE\n', encoding='utf-8')
            # Create an in-rootfs symlink directory pointing outside AND an in-tree symlink to protected root/.ssh
            (root / 'usr/escape').symlink_to(Path(td))
            (root / 'usr/sbin/alias_ssh').symlink_to(Path('../../root/.ssh'))

            evil_mf_path = Path(td) / 'evil.json'
            evil_mf_path.write_text(json.dumps({
                'schema_version': 1,
                'packages': [
                    {
                        'id': 'base', 'name': 'Base', 'description': 'Base', 'category': 'core',
                        'required': True, 'default_selected': True, 'radio_owner': False, 'est_squashfs_bytes': 1000,
                    },
                    {
                        'id': 'evil', 'name': 'Evil', 'description': 'Tries to delete protected files',
                        'category': 'test', 'required': False, 'default_selected': False, 'radio_owner': False,
                        'est_squashfs_bytes': 10,
                        'binaries': [
                            'root/.ssh/authorized_keys',
                            'etc/w1700k/network.conf',
                            'usr/sbin/dropbear',
                            'usr/sbin/system-update',
                            'bin/busybox',
                            'usr/escape/outside_secret.txt',
                            'usr/sbin/alias_ssh/authorized_keys',
                        ],
                        'overlay_files': ['etc/inittab', 'etc/init.d/rcS'],
                        'inittab_entries': [
                            '::sysinit:/etc/init.d/rcS',
                            '::respawn:/usr/sbin/w1700k-hub run',
                        ],
                    },
                ],
                'profiles': [],
            }), encoding='utf-8')
            evil_mf = pm.load_manifest(evil_mf_path)
            res = pm.apply_rootfs_selection(root, ['base'], manifest=evil_mf, prune_unselected=True)
            self.assertEqual(res.removed_files, ())
            self.assertEqual(res.removed_inittab_lines, ())
            self.assertTrue(outside.is_file())
            self.assertTrue((root / 'root/.ssh/authorized_keys').is_file())
            self.assertTrue((root / 'etc/w1700k/network.conf').is_file())
            self.assertTrue((root / 'usr/sbin/dropbear').is_file())
            self.assertTrue((root / 'usr/sbin/system-update').is_file())
            self.assertTrue((root / 'bin/busybox').is_file())
            self.assertTrue((root / 'etc/inittab').is_file())
            self.assertTrue(any('Refused to prune' in w for w in res.warnings))
            self.assertTrue(any('alias_ssh/authorized_keys' in w for w in res.warnings))

    def test_apply_rootfs_selection_rejects_conflicts_and_symlinked_inittab(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'rootfs'
            self._populate_fake_rootfs(root)

            # Conflicting packages must raise PackageResolutionError before pruning/stamping
            conflict_mf_path = Path(td) / 'conflict.json'
            conflict_mf_path.write_text(json.dumps({
                'schema_version': 1,
                'packages': [
                    {
                        'id': 'base', 'name': 'Base', 'description': 'Base', 'category': 'core',
                        'required': True, 'default_selected': True, 'radio_owner': False, 'est_squashfs_bytes': 1000,
                    },
                    {
                        'id': 'alpha', 'name': 'Alpha', 'description': 'A', 'category': 'net',
                        'required': False, 'default_selected': False, 'radio_owner': False,
                        'conflicts_with': ['beta'], 'est_squashfs_bytes': 100,
                    },
                    {
                        'id': 'beta', 'name': 'Beta', 'description': 'B', 'category': 'net',
                        'required': False, 'default_selected': False, 'radio_owner': False,
                        'est_squashfs_bytes': 100,
                    },
                ],
                'profiles': [],
            }), encoding='utf-8')
            conflict_mf = pm.load_manifest(conflict_mf_path)
            with self.assertRaisesRegex(pm.PackageResolutionError, 'conflicting'):
                pm.apply_rootfs_selection(root, ['alpha', 'beta'], manifest=conflict_mf, prune_unselected=True)
            self.assertFalse((root / pm.PACKAGES_STAMP_PATH).exists())

            # Symlinked etc/inittab pointing outside rootfs must raise PackageError
            outside_inittab = Path(td) / 'host_inittab'
            outside_inittab.write_text('::respawn:/usr/sbin/w1700k-elrs run\n', encoding='utf-8')
            (root / 'etc/inittab').unlink()
            (root / 'etc/inittab').symlink_to(outside_inittab)
            with self.assertRaisesRegex(pm.PackageError, 'symlinked inittab'):
                pm.apply_rootfs_selection(root, ['sdr'], prune_unselected=True)
            self.assertIn('w1700k-elrs', outside_inittab.read_text(encoding='utf-8'))


class CLIIntegrationTest(unittest.TestCase):
    def test_pkg_manager_cli_subcommands(self):
        for args in (
            ['validate'],
            ['list', '--json'],
            ['list', '--include-planned'],
            ['profiles', '--json'],
            ['budget', '--profile', 'counter-uas', '--json'],
        ):
            r = subprocess.run(
                [sys.executable, str(ROOT / 'tools/pkg_manager.py'), *args],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 0, f'{args}: {r.stderr}')
        # Verify --category filters non-JSON table output in both CLIs
        for cmd in (
            [sys.executable, str(ROOT / 'tools/pkg_manager.py'), 'list', '--category', 'wifi'],
            [sys.executable, str(ROOT / 'tools/sandbox_deploy.py'), 'packages', 'list', '--category', 'wifi'],
        ):
            r_cat = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(r_cat.returncode, 0, r_cat.stderr)
            pkg_section = r_cat.stdout.split('Profiles:')[0]
            self.assertIn('sniffer', pkg_section)
            self.assertNotIn('radar', pkg_section)
            self.assertNotIn('elrs', pkg_section)

    def test_tx_not_reinjected_when_excluded_or_omitted_from_profile(self):
        # 1. sdr.py must NOT re-inject tx into explicit W1700K_PACKAGES when with_tx=True
        with mock.patch.dict(os.environ, {'W1700K_PACKAGES': 'base,hub,netd,sdr'}, clear=False):
            steps = sdr_mod._selected_default_steps(with_tx=True)
        self.assertEqual(steps, ['module', 'clients', 'hub', 'netd'])
        self.assertNotIn('tx', steps)

        # 2. rootfs/build.py must NOT re-inject tx when selected_packages omits tx even if with_tx=True
        files = rootfs_mod.overlay_files(with_sdr=False, with_tx=True, selected_packages=['base', 'hub', 'netd', 'sdr'])
        self.assertNotIn('usr/sbin/w1700k-tx', files)
        self.assertNotIn('etc/w1700k/tx.conf', files)
        self.assertNotIn('w1700k-tx', files['etc/inittab'][0].decode('utf-8'))

        # 3. build.py with W1700K_TX=1 + --profile minimal OR --with-tx --exclude-packages tx must pass --without-tx
        recorded = []

        def fake_build(targets, env, with_tx=False, selected_service_targets=None):
            recorded.append((targets, env.get('W1700K_TX'), env.get('W1700K_PACKAGES'), with_tx, selected_service_targets))

        with mock.patch.dict(os.environ, {'W1700K_TX': '1'}, clear=False), \
                mock.patch.object(build_mod, 'build', side_effect=fake_build):
            rc1 = build_mod.main(['--native', '--profile', 'minimal', 'firmware'])
            rc2 = build_mod.main(['--native', '--with-tx', '--exclude-packages', 'tx', 'firmware'])
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(recorded[0][1], '0')
        self.assertFalse(recorded[0][3])
        self.assertNotIn('tx', recorded[0][2].split(','))
        self.assertEqual(recorded[1][1], '0')
        self.assertFalse(recorded[1][3])
        self.assertNotIn('tx', recorded[1][2].split(','))

        # 4. sandbox_deploy.cmd_build with W1700K_TX=1 / with_tx=True + --profile minimal builds RX firmware (--without-tx)
        fw_calls = []
        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td)
            (fake_root / 'firmware').mkdir(parents=True)
            (fake_root / 'firmware/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/hub/build/unit').mkdir(parents=True)
            (fake_root / 'services/hub/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/netd/build/unit').mkdir(parents=True)
            (fake_root / 'services/netd/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/ddc/build/unit').mkdir(parents=True)
            (fake_root / 'services/ddc/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/soapyremote/build/unit').mkdir(parents=True)
            (fake_root / 'services/soapyremote/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')

            def fake_call(cmd, **_kwargs):
                fw_calls.append(cmd)
                if Path(cmd[1]).parent.name == 'hub':
                    (fake_root / 'services/hub/build/unit/w1700k-hubd').write_bytes(b'ELF1')
                    (fake_root / 'services/hub/build/unit/w1700k-sdrd').write_bytes(b'ELF2')
                elif Path(cmd[1]).parent.name == 'netd':
                    (fake_root / 'services/netd/build/unit/w1700k-netd').write_bytes(b'ELF3')
                elif Path(cmd[1]).parent.name == 'ddc':
                    (fake_root / 'services/ddc/build/unit/w1700k-ddcd').write_bytes(b'ELF4')
                elif Path(cmd[1]).parent.name == 'soapyremote':
                    (fake_root / 'services/soapyremote/build/unit/w1700k-soapyremoted').write_bytes(b'ELF5')

            with mock.patch.object(sd_mod, 'ROOT', fake_root), \
                    mock.patch.object(sd_mod.subprocess, 'check_call', side_effect=fake_call):
                sd_mod.cmd_build([], with_tx=True, profile='minimal', native=True)
        self.assertIn('--without-tx', fw_calls[0])
        self.assertNotIn('--with-tx', fw_calls[0])

    def test_build_py_package_flags_and_backwards_compat(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / 'build.py'), '--list-packages'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('counter-uas', r.stdout)
        self.assertIn('sigwatch', r.stdout)

        # Reject tx without --with-tx
        r_tx = subprocess.run(
            [sys.executable, str(ROOT / 'build.py'), '--packages', 'tx', 'firmware'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_tx.returncode, 1)
        self.assertIn('--with-tx', r_tx.stderr)

        # Reject unknown package cleanly
        r_unk = subprocess.run(
            [sys.executable, str(ROOT / 'build.py'), '--packages', 'nonexistent_pkg', 'firmware'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_unk.returncode, 1)
        self.assertIn('Unknown package', r_unk.stderr)

        # Order filtering with profile
        _, _, svc_targets = build_mod._resolve_package_selection(profile='counter-uas')
        ordered = build_mod.order(['all'], selected_service_targets=svc_targets)
        self.assertIn('droneid', ordered)
        self.assertIn('elrs', ordered)
        self.assertIn('sniffer', ordered)
        self.assertIn('sigwatch', ordered)
        self.assertNotIn('radar', ordered)
        self.assertNotIn('esb-video', ordered)

        # Container command forwards package flags only when given
        plain = build_mod.container_command('docker', ['all'], None, False)
        self.assertNotIn('--profile', plain)
        with_prof = build_mod.container_command(
            'docker', ['all'], None, False,
            profile='minimal', packages=['sniffer'], exclude_packages=['radar'],
        )
        self.assertIn('--profile', with_prof)
        self.assertIn('minimal', with_prof)
        self.assertIn('--packages', with_prof)
        self.assertIn('--exclude-packages', with_prof)

    def test_sdr_and_rootfs_respect_w1700k_packages_env(self):
        with mock.patch.dict(os.environ, {'W1700K_PACKAGES': 'base,hub,netd,sdr,sniffer,sigwatch'}, clear=False):
            steps = sdr_mod._selected_default_steps(with_tx=False)
        self.assertEqual(steps, ['module', 'clients', 'hub', 'netd', 'sniffer', 'sigwatch'])

        # rootfs overlay_files filters unselected optional wrappers & writes packages.json
        files = rootfs_mod.overlay_files(with_sdr=False, with_tx=False, selected_packages=['sdr'])
        self.assertIn('usr/sbin/w1700k-hub', files)
        self.assertIn('usr/sbin/w1700k-sdr', files)
        self.assertIn('etc/w1700k/packages.json', files)
        self.assertNotIn('usr/sbin/w1700k-elrs', files)
        self.assertNotIn('usr/sbin/w1700k-radar', files)
        inittab = files['etc/inittab'][0].decode('utf-8')
        self.assertIn('w1700k-netd', inittab)
        self.assertIn('w1700k-hub', inittab)
        self.assertIn('w1700k-sdr', inittab)
        self.assertNotIn('w1700k-elrs', inittab)

    def test_default_profile_used_when_no_flags_and_hardcoded_fallback_includes_soapyremote(self):
        # 1. With manifest present and no --profile/--packages, build.py uses default profile (+ tx iff --with-tx)
        clean_env = {k: v for k, v in os.environ.items() if k not in ('W1700K_PACKAGES', 'W1700K_PROFILE', 'W1700K_TX')}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            sel_rx, _, targets_rx = build_mod._resolve_package_selection(with_tx=False)
            self.assertIsNotNone(sel_rx)
            self.assertEqual(sel_rx.profile, 'default')
            self.assertIn('soapyremote', sel_rx.resolved)
            self.assertIn('ddcd', sel_rx.resolved)
            self.assertIn('sdr', sel_rx.resolved)
            self.assertNotIn('tx', sel_rx.resolved)
            self.assertIn('soapyremote', targets_rx)

            sel_tx, _, targets_tx = build_mod._resolve_package_selection(with_tx=True, explicit_with_tx=True)
            self.assertIsNotNone(sel_tx)
            self.assertEqual(sel_tx.profile, 'default')
            self.assertIn('soapyremote', sel_tx.resolved)
            self.assertIn('tx', sel_tx.resolved)
            self.assertIn('soapyremote', targets_tx)
            self.assertIn('tx', targets_tx)

            # sdr.py default steps also resolve default profile when manifest is available
            sdr_rx = sdr_mod._selected_default_steps(with_tx=False)
            sdr_tx = sdr_mod._selected_default_steps(with_tx=True)
            self.assertIn('soapyremote', sdr_rx)
            self.assertIn('ddc', sdr_rx)
            self.assertNotIn('tx', sdr_rx)
            self.assertIn('soapyremote', sdr_tx)
            self.assertIn('tx', sdr_tx)

            # rootfs overlay_files uses default profile when manifest is available
            rf_tx = rootfs_mod.overlay_files(with_sdr=False, with_tx=True)
            self.assertIn('usr/sbin/w1700k-soapyremote', rf_tx)
            self.assertIn('etc/w1700k/soapyremote.conf', rf_tx)
            self.assertIn('usr/sbin/w1700k-tx', rf_tx)
            self.assertIn('::respawn:/usr/sbin/w1700k-soapyremote run', rf_tx['etc/inittab'][0].decode('utf-8'))
            stamp = json.loads(rf_tx['etc/w1700k/packages.json'][0].decode('utf-8'))
            self.assertEqual(stamp['profile'], 'default')
            self.assertIn('soapyremote', stamp['packages'])
            self.assertIn('tx', stamp['packages'])

            # 2. When no manifest is available, build.py/sdr.py/rootfs fall back to hardcoded lists including soapyremote
            with tempfile.TemporaryDirectory() as td:
                empty_root = Path(td)
                with mock.patch.object(build_mod, 'ROOT', empty_root):
                    self.assertEqual(build_mod._resolve_package_selection(with_tx=True), (None, None, None))
                with mock.patch.object(sdr_mod, 'ROOT', empty_root):
                    fb_steps = sdr_mod._selected_default_steps(with_tx=False)
                    self.assertEqual(fb_steps, list(sdr_mod.RX_STEPS))
                    self.assertIn('soapyremote', fb_steps)
                with mock.patch.object(rootfs_mod, 'ROOT', empty_root):
                    self.assertIsNone(rootfs_mod._pkg_filter(with_tx=True))
                    fb_files = rootfs_mod.overlay_files(with_sdr=False, with_tx=True)
                    self.assertIn('usr/sbin/w1700k-soapyremote', fb_files)
                    self.assertIn('etc/w1700k/soapyremote.conf', fb_files)
                    self.assertIn('::respawn:/usr/sbin/w1700k-soapyremote run', fb_files['etc/inittab'][0].decode('utf-8'))
                    self.assertNotIn('etc/w1700k/packages.json', fb_files)
                    self.assertNotIn('usr/sbin/w1700k-soapyremote', rootfs_mod.OPTIONAL_DEFAULT_OFF_OVERLAY)
                    self.assertNotIn('::respawn:/usr/sbin/w1700k-soapyremote run', rootfs_mod.OPTIONAL_DEFAULT_OFF_INITTAB)

    def test_sandbox_deploy_packages_subcommands_and_build_selection(self):
        r_list = subprocess.run(
            [sys.executable, str(ROOT / 'tools/sandbox_deploy.py'), 'packages', 'list', '--json'],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_list.returncode, 0, r_list.stderr)
        data = json.loads(r_list.stdout)
        self.assertGreaterEqual(len(data['packages']), 14)
        self.assertEqual(len(data['profiles']), 9)

        # Ambient W1700K_TX=1 must NOT silently inject tx into --profile minimal
        env_tx = dict(os.environ, W1700K_TX='1')
        r_bud = subprocess.run(
            [sys.executable, str(ROOT / 'tools/sandbox_deploy.py'), 'packages', 'budget', '--profile', 'minimal', '--json'],
            capture_output=True, text=True, env=env_tx, check=False,
        )
        self.assertEqual(r_bud.returncode, 0, r_bud.stderr)
        bud_data = json.loads(r_bud.stdout)
        self.assertEqual(bud_data['selection']['resolved'], ['base', 'hub', 'netd', 'sdr', 'ddcd', 'soapyremote'])
        self.assertFalse(bud_data['selection']['requires_tx'])

        # cmd_build with --profile minimal builds firmware + hub + netd + ddc + soapyremote
        called = []
        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td)
            (fake_root / 'firmware').mkdir(parents=True)
            (fake_root / 'firmware/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/hub/build/unit').mkdir(parents=True)
            (fake_root / 'services/hub/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/netd/build/unit').mkdir(parents=True)
            (fake_root / 'services/netd/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/ddc/build/unit').mkdir(parents=True)
            (fake_root / 'services/ddc/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            (fake_root / 'services/soapyremote/build/unit').mkdir(parents=True)
            (fake_root / 'services/soapyremote/build.py').write_text('#!/usr/bin/env python3\n', encoding='utf-8')

            def fake_check_call(cmd, **_kwargs):
                called.append(cmd)
                if Path(cmd[1]).name == 'build.py' and Path(cmd[1]).parent.name == 'hub':
                    (fake_root / 'services/hub/build/unit/w1700k-hubd').write_bytes(b'ELF1')
                    (fake_root / 'services/hub/build/unit/w1700k-sdrd').write_bytes(b'ELF2')
                elif Path(cmd[1]).name == 'build.py' and Path(cmd[1]).parent.name == 'netd':
                    (fake_root / 'services/netd/build/unit/w1700k-netd').write_bytes(b'ELF3')
                elif Path(cmd[1]).name == 'build.py' and Path(cmd[1]).parent.name == 'ddc':
                    (fake_root / 'services/ddc/build/unit/w1700k-ddcd').write_bytes(b'ELF4')
                elif Path(cmd[1]).name == 'build.py' and Path(cmd[1]).parent.name == 'soapyremote':
                    (fake_root / 'services/soapyremote/build/unit/w1700k-soapyremoted').write_bytes(b'ELF5')

            with mock.patch.object(sd_mod, 'ROOT', fake_root), \
                    mock.patch.object(sd_mod.subprocess, 'check_call', side_effect=fake_check_call):
                sd_mod.cmd_build([], with_tx=False, profile='minimal', native=True)
            scripts = [Path(c[1]).relative_to(fake_root).as_posix() for c in called]
            self.assertEqual(
                scripts,
                [
                    'firmware/build.py',
                    'services/hub/build.py',
                    'services/netd/build.py',
                    'services/ddc/build.py',
                    'services/soapyremote/build.py',
                ],
            )

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_sandbox_deploy_pack_with_prune_unselected_keeps_all_safety_gates(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-pkg-pack-') as td:
            tmp = Path(td)
            scratch = tmp / 'scratch'
            unit_dir = scratch / 'rootfs_new_unit'
            prov = scratch / 'provision'
            sqtools = scratch / 'sqtools'
            for rel in ('root/.ssh', 'etc/w1700k', 'usr/sbin'):
                (unit_dir / rel).mkdir(parents=True)
            prov.mkdir(parents=True)
            sqtools.mkdir(parents=True)

            auth_bytes = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOnly test@example\n'
            net_bytes = b'EXPORT_ADDRESS=10.77.0.1/24\n'
            (prov / 'authorized_keys').write_bytes(auth_bytes)
            (prov / 'network.conf').write_bytes(net_bytes)
            (unit_dir / 'root/.ssh/authorized_keys').write_bytes(auth_bytes)
            (unit_dir / 'etc/w1700k/network.conf').write_bytes(net_bytes)
            # Pre-existing optional binaries/scripts/configs (including sniffer.conf & stale TX) in rootfs_new_unit
            for pre in (
                'usr/sbin/w1700k-elrsd', 'usr/sbin/w1700k-elrs', 'etc/w1700k/elrs.conf',
                'usr/sbin/w1700k-radard', 'usr/sbin/w1700k-radar', 'etc/w1700k/radar.conf',
                'usr/sbin/w1700k-sniffd', 'usr/sbin/w1700k-sniffer', 'etc/w1700k/sniffer.conf',
                'usr/sbin/w1700k-txd', 'usr/sbin/w1700k-tx', 'etc/w1700k/tx.conf',
                'usr/sbin/w1700k-hubd', 'usr/sbin/w1700k-hub',
                'usr/sbin/w1700k-netd',
                'usr/sbin/dropbear', 'usr/sbin/system-update',
            ):
                (unit_dir / pre).write_bytes(b'BIN')

            # Fake sqtools
            mk_payload = tmp / 'payload.sqfs'
            mk_payload.write_bytes(b'hsqsPKGOK')
            mk_args = tmp / 'mk_args.txt'
            mk = sqtools / 'mksquashfs'
            mk.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > "{mk_args}"\ncp "{mk_payload}" "$2"\n',
                encoding='utf-8', newline='\n',
            )
            mk.chmod(0o755)

            listing = tmp / 'listing.txt'
            listing.write_text('drwxr-xr-x root/root 1 2026-01-01 00:00 squashfs-root\n', encoding='utf-8')
            un = sqtools / 'unsquashfs'
            un.write_text(
                '#!/bin/sh\n'
                f'if [ "$1" = "-ll" ]; then cat "{listing}"; exit 0; fi\n'
                'dest=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  if [ "$1" = "-d" ]; then dest="$2"; shift 2; continue; fi\n'
                '  shift\n'
                'done\n'
                'mkdir -p "$dest/root/.ssh" "$dest/etc/w1700k"\n'
                f'cp "{prov / "authorized_keys"}" "$dest/root/.ssh/authorized_keys"\n'
                f'cp "{prov / "network.conf"}" "$dest/etc/w1700k/network.conf"\n'
                'exit 0\n',
                encoding='utf-8', newline='\n',
            )
            un.chmod(0o755)

            # Pack with with_tx=True (e.g. ambient W1700K_TX=1) + --profile minimal --prune-unselected:
            # must still strip TX files & TX inittab line because minimal excludes tx!
            with mock.patch.object(sd_mod.sys, 'platform', 'linux'):
                out, sha = sd_mod.cmd_pack(scratch, with_tx=True, profile='minimal', prune_unselected=True, native=True)
            self.assertTrue(out.is_file())
            self.assertEqual(sha, hashlib.sha256(b'hsqsPKGOK').hexdigest())
            self.assertIn('-all-root', mk_args.read_text(encoding='utf-8').splitlines())
            # Unselected optional files pruned (including sniffer.conf and stale TX files)
            self.assertFalse((unit_dir / 'usr/sbin/w1700k-elrsd').exists())
            self.assertFalse((unit_dir / 'usr/sbin/w1700k-radard').exists())
            self.assertFalse((unit_dir / 'etc/w1700k/sniffer.conf').exists())
            self.assertFalse((unit_dir / 'usr/sbin/w1700k-txd').exists())
            self.assertFalse((unit_dir / 'usr/sbin/w1700k-tx').exists())
            self.assertFalse((unit_dir / 'etc/w1700k/tx.conf').exists())
            # Protected/required files intact
            self.assertEqual((unit_dir / 'root/.ssh/authorized_keys').read_bytes(), auth_bytes)
            self.assertEqual((unit_dir / 'etc/w1700k/network.conf').read_bytes(), net_bytes)
            self.assertTrue((unit_dir / 'usr/sbin/dropbear').is_file())
            self.assertTrue((unit_dir / 'usr/sbin/system-update').is_file())
            self.assertTrue((unit_dir / 'usr/sbin/w1700k-hubd').is_file())
            self.assertTrue((unit_dir / 'usr/sbin/w1700k-netd').is_file())
            # Stamp written and inittab pruned
            stamp = json.loads((unit_dir / 'etc/w1700k/packages.json').read_text(encoding='utf-8'))
            self.assertEqual(stamp['profile'], 'minimal')
            self.assertEqual(stamp['packages'], ['base', 'hub', 'netd', 'sdr', 'ddcd', 'soapyremote'])
            self.assertFalse(stamp['with_tx'])
            inittab = (unit_dir / 'etc/inittab').read_text(encoding='utf-8')
            self.assertIn('w1700k-netd', inittab)
            self.assertIn('w1700k-hub', inittab)
            self.assertNotIn('w1700k-elrs', inittab)
            self.assertNotIn('w1700k-tx', inittab)

            # Prune-then-restore: re-packing with --profile default restores missing etc/w1700k/sniffer.conf
            with mock.patch.object(sd_mod.sys, 'platform', 'linux'):
                sd_mod.cmd_pack(scratch, with_tx=False, profile='default', prune_unselected=False, native=True)
                self.assertTrue((unit_dir / 'etc/w1700k/sniffer.conf').is_file())
                # And preserves custom sniffer.conf when already present
                (unit_dir / 'etc/w1700k/sniffer.conf').write_bytes(b'SNIFFER_FRAMES=all\n')
                sd_mod.cmd_pack(scratch, with_tx=False, profile='default', prune_unselected=False, native=True)
                self.assertEqual((unit_dir / 'etc/w1700k/sniffer.conf').read_bytes(), b'SNIFFER_FRAMES=all\n')


if __name__ == '__main__':
    unittest.main()
