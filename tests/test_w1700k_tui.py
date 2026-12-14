# SPDX-License-Identifier: MIT
"""Unit and headless Textual Pilot tests for tools/w1700k_tui.py and CLI preservation."""
from __future__ import annotations

import ast
from dataclasses import dataclass
import hashlib
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.tui.catalog import (  # noqa: E402
    CatalogAdapter,
    ROLLBACK_SAFE_THRESHOLD,
    ROOTFS_HARD_CAP,
)
from tools.tui.commands import (  # noqa: E402
    CommandSpec,
    build_command,
    default_serial_placeholder,
    default_stock_transport,
    discover_serial_ports,
    inspect_flash_ota_gates,
    inspect_ota_safety_gates,
    normalize_serial_port_name,
    ota_command,
    ota_flash_command,
    ota_verify_command,
    serial_command,
    serial_port_sort_key,
    validate_host,
    validate_serial_port,
    validate_unit_serial,
)
from tools.tui.clipboard import (  # noqa: E402
    copy_to_clipboard,
    detect_copy_commands,
    detect_paste_commands,
    read_from_clipboard,
    sanitize_single_line_paste,
)
from tools.tui.runner import AsyncCommandRunner, RunResult  # noqa: E402

try:
    import textual  # noqa: F401
    from textual.containers import VerticalScroll
    from textual.widgets import Button, Checkbox, Footer, Input, Label, ProgressBar, Select, SelectionList, Static, TabbedContent, Tabs
    from textual.widgets._progress_bar import Bar as ProgressBarInner
    from tools.tui.app import W1700KTuiApp
    from tools.tui.clipboard import (
        copy_to_clipboard,
        detect_copy_commands,
        detect_paste_commands,
        read_from_clipboard,
        sanitize_single_line_paste,
    )
    from tools.tui.commands import SafetyGateStatus
    from tools.tui.widgets import (
        BudgetBar,
        ClipboardInput,
        ConfirmCommandModal,
        CopyableLog,
        FlagCheckbox,
        HelpModal,
        PackageSelectionList,
        SafetyGateList,
        StatusBanner,
    )
    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False


def _load_script(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_fake_pkg_manager():
    """Build a mock tools/pkg_manager.py matching the exact PKG-01 dataclass contract."""
    mod = types.ModuleType('fake_pkg_manager')
    mod.ROOTFS_HARD_CAP_BYTES = 7_618_560
    mod.ROLLBACK_SAFE_BYTES = 5_500_000
    mod.DEFAULT_BASE_BYTES = 3_550_000

    @dataclass(frozen=True)
    class PackageSpec:
        id: str
        name: str
        description: str
        category: str
        required: bool
        default_selected: bool
        radio_owner: bool
        ports: tuple[int, ...]
        binaries: tuple[str, ...]
        overlay_files: tuple[str, ...]
        inittab_entries: tuple[str, ...]
        built_artifacts: tuple[str, ...]
        build_target: str | None
        build_script: str | None
        depends_on: tuple[str, ...]
        recommends: tuple[str, ...]
        conflicts_with: tuple[str, ...]
        est_squashfs_bytes: int
        opt_in: bool = False
        status: str = 'implemented'
        roadmap_id: str | None = None

    @dataclass(frozen=True)
    class ProfileSpec:
        id: str
        name: str
        description: str
        packages: tuple[str, ...]

    @dataclass(frozen=True)
    class PackageManifest:
        schema_version: int
        rootfs_hard_cap_bytes: int
        rollback_safe_bytes: int
        packages: dict[str, PackageSpec]
        profiles: dict[str, ProfileSpec]

    @dataclass(frozen=True)
    class SelectionResult:
        resolved: tuple[str, ...]
        requested: tuple[str, ...]
        auto_added: tuple[str, ...]
        excluded: tuple[str, ...]
        conflicts: tuple[str, ...]
        conflict_pairs: tuple[tuple[str, str], ...]
        warnings: tuple[str, ...]
        recommendations: tuple[tuple[str, str], ...]
        radio_owners: tuple[str, ...]
        profile: str | None
        requires_tx: bool

    @dataclass(frozen=True)
    class PackageBudgetItem:
        id: str
        bytes: int
        measured: bool
        raw_bytes: int | None

    @dataclass(frozen=True)
    class BudgetReport:
        resolved: tuple[str, ...]
        projected_bytes: int
        base_bytes: int
        packages_bytes: int
        hard_limit_bytes: int
        rollback_safe_bytes: int
        remaining_hard_bytes: int
        remaining_rollback_bytes: int
        utilization_pct: float
        status: str
        items: tuple[PackageBudgetItem, ...]
        measured_count: int

    pkgs = {
        'base': PackageSpec(
            'base', 'Base OS', 'Core system', 'core', True, True, False, (22,),
            (), (), (), (), 'firmware', None, (), (), (), 0,
        ),
        'hub': PackageSpec(
            'hub', 'Control Hub', 'Launcher', 'core', True, True, False, (80,),
            ('usr/sbin/w1700k-hubd',), (), (), ('services/hub/build/unit/w1700k-hubd',),
            'hub', None, ('base',), (), (), 100_000,
        ),
        'sniffer': PackageSpec(
            'sniffer', 'Wi-Fi Sniffer', 'Tri-band', 'wifi', False, True, True, (57012,),
            ('usr/sbin/w1700k-sniffd',), (), (), ('services/sniffer/build/unit/w1700k-sniffd',),
            'sniffer', None, ('base',), (), (), 250_000,
        ),
        'sigwatch': PackageSpec(
            'sigwatch', 'SigWatch', 'Counter-surveillance', 'security', False, True, False, (57018,),
            ('usr/sbin/w1700k-sigwatchd',), (), (), ('services/sigwatch/build/unit/w1700k-sigwatchd',),
            'sigwatch', None, ('sniffer',), (), (), 150_000,
        ),
        'tx': PackageSpec(
            'tx', 'TX SDR', 'Opt-in TX', 'tx', False, False, True, (7701, 7702),
            ('usr/sbin/w1700k-txd',), (), (), ('services/tx/build/unit/w1700k-txd',),
            'tx', None, ('base',), (), (), 160_000, opt_in=True,
        ),
        'netd': PackageSpec(
            'netd', 'Netd', 'Planned', 'net', False, False, False, (),
            (), (), (), (), None, None, ('base',), (), (), 50_000, status='planned', roadmap_id='T0-09',
        ),
    }
    profiles = {
        'minimal': ProfileSpec('minimal', 'Minimal', 'Base + Hub', ('base', 'hub')),
        'default': ProfileSpec('default', 'Default', 'RX', ('base', 'hub', 'sniffer', 'sigwatch')),
        'full': ProfileSpec('full', 'Full', 'All + TX', ('base', 'hub', 'sniffer', 'sigwatch', 'tx')),
    }
    manifest = PackageManifest(1, 7_618_560, 5_500_000, pkgs, profiles)

    mod.load_manifest = lambda path=None: manifest
    mod.list_packages = lambda m=None, *, include_planned=False, category=None: [
        p for p in (m or manifest).packages.values()
        if (include_planned or p.status == 'implemented') and (category is None or p.category == category)
    ]
    mod.list_profiles = lambda m=None: list((m or manifest).profiles.values())

    def _resolve(selected_ids=None, profile=None, exclude_ids=None, *, manifest=manifest, with_tx=None):
        if profile:
            req = list(manifest.profiles[profile].packages)
        elif selected_ids is None:
            req = list(manifest.profiles['default'].packages)
        else:
            req = list(selected_ids)
        working = set(req) | {'base', 'hub'}
        auto_added = []
        if 'sigwatch' in working and 'sniffer' not in working:
            working.add('sniffer')
            auto_added.append('sniffer')
        ordered = tuple(k for k in manifest.packages if k in working)
        return SelectionResult(
            resolved=ordered,
            requested=tuple(req),
            auto_added=tuple(auto_added),
            excluded=tuple(exclude_ids or ()),
            conflicts=(),
            conflict_pairs=(),
            warnings=(),
            recommendations=(),
            radio_owners=tuple(k for k in ordered if manifest.packages[k].radio_owner),
            profile=profile,
            requires_tx='tx' in working,
        )

    def _budget(resolved_ids, base_bytes=None, built_dir=None, *, manifest=manifest):
        base = 3_550_000 if base_bytes is None else base_bytes
        items = tuple(
            PackageBudgetItem(pid, manifest.packages[pid].est_squashfs_bytes, False, None)
            for pid in resolved_ids if pid in manifest.packages
        )
        pkg_total = sum(i.bytes for i in items)
        proj = base + pkg_total
        status = 'exceeds_cap' if proj > 7_618_560 else ('rollback_warn' if proj > 5_500_000 else 'ok')
        return BudgetReport(
            resolved=tuple(resolved_ids),
            projected_bytes=proj,
            base_bytes=base,
            packages_bytes=pkg_total,
            hard_limit_bytes=7_618_560,
            rollback_safe_bytes=5_500_000,
            remaining_hard_bytes=7_618_560 - proj,
            remaining_rollback_bytes=5_500_000 - proj,
            utilization_pct=100.0 * proj / 7_618_560,
            status=status,
            items=items,
            measured_count=0,
        )

    mod.resolve_selection = _resolve
    mod.estimate_squashfs_budget = _budget
    mod.selected_build_targets = lambda ids, manifest=manifest: list(dict.fromkeys(
        manifest.packages[i].build_target for i in ids if i in manifest.packages and manifest.packages[i].build_target
    ))
    return mod


class TuiCoreLogicTest(unittest.TestCase):
    """Pure-Python tests for catalog, budget math, command builders, security, and CLI compatibility."""

    def test_fallback_catalog_profiles_dependencies_and_budget(self):
        cat = CatalogAdapter(root=ROOT, pkg_manager_module=None, manifest_override=None)
        profiles = {p.id for p in cat.list_profiles()}
        self.assertTrue({'minimal', 'default', 'counter-uas', 'ism-esb', 'rf-survey', 'full'}.issubset(profiles))

        # Auto-dependency resolution: sigwatch pulls in sniffer, esb-video pulls in esb, base+hub always kept
        res = cat.resolve_selection(['sigwatch', 'esb-video'])
        self.assertIn('base', res.resolved_ids)
        self.assertIn('hub', res.resolved_ids)
        self.assertIn('sniffer', res.resolved_ids)
        self.assertIn('esb', res.resolved_ids)
        self.assertIn('sniffer', res.auto_added)
        self.assertIn('esb', res.auto_added)
        self.assertFalse(res.requires_tx)

        # Required package cannot be excluded
        res_req = cat.resolve_selection(['hub', 'sdr'], exclude_ids=['hub'])
        self.assertIn('hub', res_req.resolved_ids)
        self.assertTrue(any('hub' in w for w in res_req.warnings))

        # Every built-in profile fits well under hard cap
        for prof in cat.list_profiles():
            r = cat.resolve_selection(profile=prof.id)
            b = cat.estimate_squashfs_budget(r.resolved_ids)
            self.assertFalse(b.exceeds_cap, f'Profile {prof.id} exceeded cap: {b.projected_bytes}')

        # Threshold checks: ok, rollback_warn, exceeds_cap
        b_ok = cat.estimate_squashfs_budget(['base', 'hub'], base_bytes=3_550_000)
        self.assertEqual(b_ok.status, 'ok')
        self.assertFalse(b_ok.rollback_warn)
        self.assertFalse(b_ok.exceeds_cap)

        b_warn = cat.estimate_squashfs_budget(['base', 'hub'], base_bytes=ROLLBACK_SAFE_THRESHOLD + 10_000)
        self.assertEqual(b_warn.status, 'rollback_warn')
        self.assertTrue(b_warn.rollback_warn)
        self.assertFalse(b_warn.exceeds_cap)

        b_fail = cat.estimate_squashfs_budget(['base', 'hub'], base_bytes=ROOTFS_HARD_CAP + 1)
        self.assertEqual(b_fail.status, 'exceeds_cap')
        self.assertTrue(b_fail.exceeds_cap)

    def test_pkg_manager_contract_integration(self):
        fake_pm = _make_fake_pkg_manager()
        cat = CatalogAdapter(root=ROOT, pkg_manager_module=fake_pm)
        self.assertTrue(cat.has_pkg_manager)
        self.assertEqual(cat.source, 'pkg_manager')
        ids = [p.id for p in cat.list_packages()]
        self.assertEqual(ids, ['base', 'hub', 'sniffer', 'sigwatch', 'tx'])  # planned 'netd' filtered by default

        res = cat.resolve_selection(['sigwatch'])
        self.assertEqual(res.resolved_ids, ('base', 'hub', 'sniffer', 'sigwatch'))
        self.assertEqual(res.auto_added, ('sniffer',))

        # Regression: empty [] must NOT be coerced to None (which would pull default profile)
        res_empty = cat.resolve_selection([])
        self.assertEqual(res_empty.resolved_ids, ('base', 'hub'))

        budget = cat.estimate_squashfs_budget(res.resolved_ids)
        self.assertEqual(budget.projected_bytes, 3_550_000 + 100_000 + 250_000 + 150_000)
        self.assertEqual(budget.status, 'ok')
        self.assertEqual(cat.build_targets_for(res.resolved_ids), ['firmware', 'hub', 'sniffer', 'sigwatch'])

    def test_dynamic_pkg_manager_load_python312_dataclass_and_manifest_no_double_count(self):
        import json as _json

        tmp = Path(tempfile.mkdtemp(prefix='w1700k-tui-pm-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / 'tools').mkdir()
        (tmp / 'services').mkdir()

        # 1. Regression for Blocker #2: manifest.json storing base size on base.est_squashfs_bytes
        manifest_data = {
            'schema_version': 1,
            'rootfs_hard_cap_bytes': 7_618_560,
            'rollback_safe_bytes': 5_500_000,
            'packages': [
                {
                    'id': 'base', 'name': 'Base', 'description': 'Base OS', 'category': 'core',
                    'required': True, 'default_selected': True, 'est_squashfs_bytes': 3_550_000,
                },
                {
                    'id': 'hub', 'name': 'Hub', 'description': 'Hub', 'category': 'core',
                    'required': True, 'default_selected': True, 'est_squashfs_bytes': 110_000,
                },
                {
                    'id': 'sdr', 'name': 'SDR', 'description': 'SDR', 'category': 'sdr',
                    'required': False, 'default_selected': True, 'est_squashfs_bytes': 50_000,
                },
            ],
            'profiles': {
                'minimal': {'name': 'Minimal', 'description': 'Min', 'packages': ['base', 'hub', 'sdr']},
                'default': {'name': 'Default', 'description': 'Def', 'packages': ['base', 'hub', 'sdr']},
            },
        }
        (tmp / 'services/manifest.json').write_text(_json.dumps(manifest_data), encoding='utf-8')
        cat_json = CatalogAdapter(root=tmp)
        self.assertEqual(cat_json.source, 'manifest.json')
        self.assertEqual(cat_json.base_bytes, 3_550_000)
        b_min = cat_json.estimate_squashfs_budget(['base', 'hub', 'sdr'])
        # Must NOT double-count base (3,550,000 + 110,000 + 50,000 = 3,710,000; NOT 7,260,000)
        self.assertEqual(b_min.projected_bytes, 3_710_000)
        self.assertEqual(b_min.packages_bytes, 160_000)
        self.assertEqual(b_min.status, 'ok')

        # 2. Regression for Blocker #1: loading real tools/pkg_manager.py with future annotations + @dataclass
        (tmp / 'tools/pkg_manager.py').write_text(
            'from __future__ import annotations\n'
            'from dataclasses import dataclass\n'
            'ROOTFS_HARD_CAP_BYTES = 7_618_560\n'
            'ROLLBACK_SAFE_BYTES = 5_500_000\n'
            'DEFAULT_BASE_BYTES = 3_550_000\n'
            '@dataclass(frozen=True)\n'
            'class PackageSpec:\n'
            '    id: str\n'
            '    name: str\n'
            '    description: str = ""\n'
            '    category: str = "core"\n'
            '    required: bool = True\n'
            '    default_selected: bool = True\n'
            '    radio_owner: bool = False\n'
            '    ports: tuple[int, ...] = ()\n'
            '    binaries: tuple[str, ...] = ()\n'
            '    overlay_files: tuple[str, ...] = ()\n'
            '    built_artifacts: tuple[str, ...] = ()\n'
            '    build_target: str | None = None\n'
            '    depends_on: tuple[str, ...] = ()\n'
            '    recommends: tuple[str, ...] = ()\n'
            '    conflicts_with: tuple[str, ...] = ()\n'
            '    est_squashfs_bytes: int = 0\n'
            '    opt_in: bool = False\n'
            '    status: str = "implemented"\n'
            '@dataclass(frozen=True)\n'
            'class ProfileSpec:\n'
            '    id: str\n'
            '    name: str\n'
            '    description: str\n'
            '    packages: tuple[str, ...]\n'
            '@dataclass(frozen=True)\n'
            'class PackageManifest:\n'
            '    schema_version: int\n'
            '    rootfs_hard_cap_bytes: int\n'
            '    rollback_safe_bytes: int\n'
            '    packages: dict[str, PackageSpec]\n'
            '    profiles: dict[str, ProfileSpec]\n'
            'def load_manifest(path=None):\n'
            '    pkgs = {"base": PackageSpec("base", "Base"), "hub": PackageSpec("hub", "Hub", est_squashfs_bytes=95000)}\n'
            '    profs = {"default": ProfileSpec("default", "Default", "Def", ("base", "hub"))}\n'
            '    return PackageManifest(1, 7_618_560, 5_500_000, pkgs, profs)\n'
            'def list_packages(manifest=None, *, include_planned=False, category=None):\n'
            '    return list((manifest or load_manifest()).packages.values())\n'
            'def list_profiles(manifest=None):\n'
            '    return list((manifest or load_manifest()).profiles.values())\n',
            encoding='utf-8',
        )
        cat_pm = CatalogAdapter(root=tmp)
        self.assertTrue(cat_pm.has_pkg_manager)
        self.assertEqual(cat_pm.source, 'pkg_manager')
        self.assertEqual([p.id for p in cat_pm.list_packages()], ['base', 'hub'])

    def test_command_construction_build_ota_serial(self):
        # Unit cross-build (legacy target list vs pkg_manager flags)
        c_unit = build_command(
            'unit',
            selected_targets=['firmware', 'hub', 'spectrum'],
            with_tx=False,
            supports_pkg_flags=False,
        )
        self.assertEqual(
            c_unit.argv,
            ('uv', 'run', 'tools/sandbox_deploy.py', '--without-tx', 'build', 'firmware', 'hub', 'spectrum'),
        )

        c_unit_pkg = build_command(
            'unit',
            selected_packages=['base', 'hub', 'spectrum'],
            profile='rf-survey',
            with_tx=False,
            supports_pkg_flags=True,
        )
        self.assertEqual(
            c_unit_pkg.argv,
            ('uv', 'run', 'tools/sandbox_deploy.py', '--without-tx', 'build', '--profile', 'rf-survey'),
        )

        # Host build with jobs & docker & clean
        c_host = build_command(
            'host',
            selected_targets=['hub', 'spectrum', 'tx'],
            with_tx=True,
            jobs=8,
            container_mode='docker',
            clean_first=True,
        )
        self.assertEqual(
            c_host.argv,
            ('uv', 'run', 'build.py', '--jobs', '8', '--with-tx', '--docker', 'clean', 'host', 'hub', 'spectrum', 'tx'),
        )

        # Full build with custom packages (auto container mode lets build.py pick native Linux vs Docker/Podman)
        c_full = build_command(
            'full',
            selected_packages=['base', 'hub', 'sdr'],
            profile='custom',
            full_targets=('sdr rootfs images',),
            with_tx=False,
            supports_pkg_flags=True,
        )
        self.assertEqual(
            c_full.argv,
            ('uv', 'run', 'build.py', '--without-tx', '--packages', 'base,hub,sdr', 'sdr', 'rootfs', 'images'),
        )
        self.assertNotIn('--native', c_full.argv)
        self.assertNotIn('--docker', c_full.argv)

        # User-facing Standard SSH OTA via init/flash.py (rootfs, bundle, joint)
        c_flash_ota = ota_flash_command(
            'rootfs',
            device_ip='10.77.0.1',
            unit='SN0042',
            authorized_key='/tmp/id_ed25519.pub',
            no_rollback=True,
        )
        self.assertEqual(
            c_flash_ota.argv,
            (
                'uv', 'run', 'init/flash.py', '--rootfs', '--ssh',
                '--device-ip', '10.77.0.1',
                '--unit', 'SN0042',
                '--authorized-key', '/tmp/id_ed25519.pub',
                '--no-rollback',
            ),
        )
        self.assertTrue(c_flash_ota.dangerous)

        c_bundle_ota = ota_flash_command(
            'bundle',
            device_ip='10.77.0.1',
            bundle_path='platform/build/images/w1700k-update.tar',
        )
        self.assertEqual(
            c_bundle_ota.argv,
            (
                'uv', 'run', 'init/flash.py',
                '--bundle', 'platform/build/images/w1700k-update.tar',
                '--device-ip', '10.77.0.1',
            ),
        )

        c_joint_ota = ota_flash_command('joint', device_ip='10.77.0.1')
        self.assertEqual(
            c_joint_ota.argv,
            ('uv', 'run', 'init/flash.py', '--ssh', '--device-ip', '10.77.0.1'),
        )

        # OTA pack & push strictly delegate to tools/sandbox_deploy.py
        c_pack = ota_command(
            'pack',
            target_ip='10.77.0.1',
            key_path='/tmp/test.key',
            scratch='/tmp/scratch',
            with_tx=False,
            prune_unselected=True,
            profile='counter-uas',
            supports_pkg_flags=True,
        )
        self.assertEqual(c_pack.argv[:3], ('uv', 'run', 'tools/sandbox_deploy.py'))
        self.assertIn('pack', c_pack.argv)
        self.assertIn('--profile', c_pack.argv)
        self.assertIn('--prune-unselected', c_pack.argv)
        self.assertFalse(c_pack.dangerous)

        c_push = ota_command(
            'push',
            target_ip='10.77.0.1',
            key_path='/tmp/test.key',
            scratch='/tmp/scratch',
            no_reboot=True,
        )
        self.assertEqual(c_push.argv[:3], ('uv', 'run', 'tools/sandbox_deploy.py'))
        self.assertIn('push', c_push.argv)
        self.assertIn('--no-reboot', c_push.argv)
        self.assertTrue(c_push.dangerous)

        c_verify = ota_verify_command(target_ip='10.77.0.1', key_path='/tmp/test.key', confirm=True)
        self.assertIn('--ota-verify', c_verify.argv)
        self.assertIn('--ota-confirm', c_verify.argv)
        self.assertTrue(c_verify.dangerous)
        self.assertNotIn('sandbox_deploy', c_verify.summary)

        # --ota-verify works on normal user checkouts when <repo>/.ssh/id_ed25519 does not exist
        tui_mod = _load_script('tui_ota_verify_test', 'tools/w1700k_tui.py')
        missing_repo_key = Path(tempfile.gettempdir()) / 'w1700k-nonexistent-repo-key-ed25519'
        fake_ssh_proc = subprocess.CompletedProcess(
            ['ssh'], 0, stdout='running=abc123\nboot=installed\n', stderr='',
        )
        with mock.patch.object(tui_mod, 'default_ssh_key_path', return_value=missing_repo_key), \
             mock.patch.object(tui_mod.shutil, 'which', return_value='/usr/bin/ssh'), \
             mock.patch.object(tui_mod.subprocess, 'run', return_value=fake_ssh_proc) as m_ssh:
            rc = tui_mod.main(['--ota-verify', '--ip', '10.77.0.1'])
        self.assertEqual(rc, 0)
        self.assertEqual(
            m_ssh.call_args[0][0],
            ['/usr/bin/ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', 'root@10.77.0.1', 'system-update status'],
        )
        self.assertFalse(m_ssh.call_args[1].get('shell', False))

        # When system `ssh` is absent, falls back cleanly to Paramiko look_for_keys=True, allow_agent=True
        fake_stdout = mock.MagicMock()
        fake_stdout.channel.recv_exit_status.return_value = 0
        fake_stdout.read.return_value = b'confirmed=1\n'
        fake_stderr = mock.MagicMock()
        fake_stderr.read.return_value = b''
        fake_client = mock.MagicMock()
        fake_client.exec_command.return_value = (None, fake_stdout, fake_stderr)
        fake_paramiko = types.ModuleType('paramiko')
        fake_paramiko.SSHClient = mock.MagicMock(return_value=fake_client)
        fake_paramiko.AutoAddPolicy = mock.MagicMock()
        with mock.patch.object(tui_mod, 'default_ssh_key_path', return_value=missing_repo_key), \
             mock.patch.object(tui_mod.shutil, 'which', return_value=None), \
             mock.patch.dict(sys.modules, {'paramiko': fake_paramiko}):
            rc_pm = tui_mod.main(['--ota-verify', '--ota-confirm', '--ip', '10.77.0.1'])
        self.assertEqual(rc_pm, 0)
        fake_client.connect.assert_called_once_with(
            '10.77.0.1', username='root', look_for_keys=True, allow_agent=True, timeout=10,
        )
        fake_client.exec_command.assert_called_once_with(
            'system-update confirm && system-update status', timeout=30,
        )

        # Serial flash / install / provision
        c_flash = serial_command(
            'flash',
            uart='/dev/ttyUSB0',
            host_ip='192.168.1.10',
            device_ip='192.168.1.1',
            stock_transport='serial',
            flash_action='rootfs',
            flash_ssh=True,
            no_rollback=True,
        )
        self.assertEqual(c_flash.argv[:3], ('uv', 'run', 'init/flash.py'))
        self.assertIn('--uart', c_flash.argv)
        self.assertIn('/dev/ttyUSB0', c_flash.argv)
        self.assertIn('--rootfs', c_flash.argv)
        self.assertIn('--ssh', c_flash.argv)
        self.assertIn('--no-rollback', c_flash.argv)
        self.assertTrue(c_flash.dangerous)

        c_install = serial_command(
            'install',
            uart='auto',
            backup_only=True,
            accept_untested=True,
            enable_ble=True,
            enable_gps=True,
        )
        self.assertEqual(c_install.argv[:3], ('uv', 'run', 'init/install.py'))
        self.assertIn('--backup-only', c_install.argv)
        self.assertIn('--i-dont-care-about-nand-corruption', c_install.argv)
        self.assertIn('--enable-ble', c_install.argv)
        self.assertIn('--enable-gps', c_install.argv)
        self.assertFalse(c_install.dangerous)

        # Verify flag matches init/initkit/nand.py UNTESTED_FLAG verbatim
        init_dir = str(ROOT / 'init')
        if init_dir not in sys.path:
            sys.path.insert(0, init_dir)
        from initkit import nand as init_nand
        self.assertIn(init_nand.UNTESTED_FLAG, c_install.argv)

        c_prov = serial_command('provision', unit='UNIT1234', no_login_key=True)
        self.assertEqual(c_prov.argv, ('uv', 'run', 'init/provision', '--unit', 'UNIT1234', '--no-login-key'))

    def test_input_validation_and_zero_shell_true(self):
        for bad in ('10.77.0.1; rm -rf /', '$(whoami)', '-oProxyCommand=bad', 'a b'):
            with self.assertRaises(ValueError):
                validate_host(bad)
        for bad in ('/dev/ttyUSB0; id', '--inject', '/dev/ttyUSB0 | cat'):
            with self.assertRaises(ValueError):
                validate_serial_port(bad)
        for bad in ('SER;id', '../etc', '-flag'):
            with self.assertRaises(ValueError):
                validate_unit_serial(bad)

        # Leading '-' and control-char argument injection must be rejected on paths & scratch
        for bad_path in ('-evil', '--with-tx', '/tmp/a\nb', '/tmp/a\x00b'):
            with self.assertRaises(ValueError):
                build_command('unit', scratch=bad_path)
            with self.assertRaises(ValueError):
                ota_command('pack', scratch=bad_path)
            with self.assertRaises(ValueError):
                ota_command('push', key_path=bad_path)
            with self.assertRaises(ValueError):
                ota_flash_command('rootfs', authorized_key=bad_path)
            with self.assertRaises(ValueError):
                ota_flash_command('bundle', bundle_path=bad_path)
            with self.assertRaises(ValueError):
                serial_command('flash', flash_action='bundle', bundle_path=bad_path)

        # Static AST audit: ensure ZERO shell=True or os.system calls across all TUI code
        tui_files = [ROOT / 'tools/w1700k_tui.py', *sorted((ROOT / 'tools/tui').glob('*.py'))]
        for path in tui_files:
            tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f'Forbidden shell=True found in {path}:{node.lineno}')
                    if isinstance(node.func, ast.Attribute) and node.func.attr in ('system', 'popen', 'create_subprocess_shell'):
                        self.fail(f'Forbidden shell execution {node.func.attr} in {path}:{node.lineno}')

    def test_ota_safety_gates_inspector(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-tui-gates-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        unit_dir = tmp / 'rootfs_new_unit'
        prov = tmp / 'provision'
        (unit_dir / 'root/.ssh').mkdir(parents=True)
        (unit_dir / 'etc/w1700k').mkdir(parents=True)
        prov.mkdir(parents=True)
        (prov / 'authorized_keys').write_bytes(b'ssh-ed25519 AAAA test@example\n')
        (prov / 'network.conf').write_bytes(b'EXPORT_ADDRESS=10.77.0.1/24\n')
        (unit_dir / 'root/.ssh/authorized_keys').write_bytes(b'ssh-ed25519 AAAA test@example\n')
        (unit_dir / 'etc/w1700k/network.conf').write_bytes(b'EXPORT_ADDRESS=10.77.0.1/24\n')
        img = prov / 'rootfs-10.77.0.1.squashfs'
        img.write_bytes(b'hsqsTEST')

        gates = {g.id: g for g in inspect_ota_safety_gates(tmp, 4_500_000)}
        self.assertEqual(gates['ownership'].status, 'pass')
        self.assertEqual(gates['provisioned'].status, 'pass')
        self.assertEqual(gates['size'].status, 'pass')
        self.assertEqual(gates['sha256'].status, 'pass')
        self.assertIn(hashlib.sha256(b'hsqsTEST').hexdigest()[:16], gates['sha256'].detail)

        # Tamper provisioned network.conf -> gate fails
        (unit_dir / 'etc/w1700k/network.conf').write_bytes(b'WRONG=1\n')
        gates_bad = {g.id: g for g in inspect_ota_safety_gates(tmp, ROOTFS_HARD_CAP + 50)}
        self.assertEqual(gates_bad['provisioned'].status, 'fail')
        self.assertEqual(gates_bad['size'].status, 'fail')

        # Standard SSH OTA (init/flash.py) pre-flight gates
        fake_root = Path(tempfile.mkdtemp(prefix='w1700k-flash-gates-'))
        self.addCleanup(shutil.rmtree, fake_root, True)
        f_pending = {g.id: g for g in inspect_flash_ota_gates(fake_root, 4_500_000)}
        self.assertEqual(f_pending['image'].status, 'pending')
        self.assertEqual(f_pending['size'].status, 'pass')
        self.assertEqual(f_pending['rollback'].status, 'pass')

        img_dir = fake_root / 'platform/build/images'
        img_dir.mkdir(parents=True)
        (img_dir / 'rootfs.squashfs').write_bytes(b'hsqsBUILT')
        auth_pub = fake_root / 'id_ed25519.pub'
        auth_pub.write_text('ssh-ed25519 AAAA test@example\n', encoding='utf-8')
        f_ready = {
            g.id: g for g in inspect_flash_ota_gates(
                fake_root, 4_500_000, authorized_key=str(auth_pub), no_rollback=True,
            )
        }
        self.assertEqual(f_ready['image'].status, 'pass')
        self.assertIn(hashlib.sha256(b'hsqsBUILT').hexdigest()[:16], f_ready['image'].detail)
        self.assertEqual(f_ready['provisioning'].status, 'pass')
        self.assertEqual(f_ready['rollback'].status, 'warn')

    def test_live_repo_pkg_manager_integration(self):
        cat = CatalogAdapter(root=ROOT)
        self.assertTrue(cat.has_pkg_manager)
        self.assertEqual(cat.source, 'pkg_manager')
        netd = cat.get_package('netd')
        self.assertIsNotNone(netd)
        self.assertTrue(netd.required)
        self.assertTrue(netd.is_implemented)
        esbv = cat.get_package('esb-video')
        self.assertIsNotNone(esbv)
        self.assertEqual(esbv.est_squashfs_bytes, 95_000)
        self.assertEqual(cat.resolve_selection([]).resolved_ids, ('base', 'hub', 'netd'))

    def test_existing_cli_switches_and_tui_hooks_intact(self):
        # build.py --help & --list remain intact
        res_help = subprocess.run([sys.executable, str(ROOT / 'build.py'), '--help'], capture_output=True, text=True)
        self.assertEqual(res_help.returncode, 0)
        for flag in ('--with-tx', '--without-tx', '--jobs', '--list', '--docker', '--native', '--tui'):
            self.assertIn(flag, res_help.stdout)

        res_list = subprocess.run([sys.executable, str(ROOT / 'build.py'), '--list'], capture_output=True, text=True)
        self.assertEqual(res_list.returncode, 0)
        self.assertIn('rootfs', res_list.stdout)

        # build.py --tui dispatches cleanly to tools/w1700k_tui.py
        build_mod = _load_script('build_cli_test', 'build.py')
        with mock.patch.object(build_mod.subprocess, 'run', return_value=mock.MagicMock(returncode=0)) as mrun:
            rc = build_mod.main(['--tui', '--with-tx', 'host'])
        self.assertEqual(rc, 0)
        called_argv = mrun.call_args[0][0]
        self.assertIn(str(ROOT / 'tools/w1700k_tui.py'), called_argv)
        self.assertIn('--with-tx', called_argv)
        self.assertIn('--mode', called_argv)
        self.assertIn('host', called_argv)

        # sandbox_deploy.py --help remains intact and still requires subcommand when --tui omitted
        sd_help = subprocess.run(
            [sys.executable, str(ROOT / 'tools/sandbox_deploy.py'), '--help'],
            capture_output=True,
            text=True,
        )
        self.assertEqual(sd_help.returncode, 0)
        for flag in ('--scratch', '--ip', '--key', '--with-tx', '--without-tx', '--tui'):
            self.assertIn(flag, sd_help.stdout)

        sd_nocmd = subprocess.run(
            [sys.executable, str(ROOT / 'tools/sandbox_deploy.py')],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(sd_nocmd.returncode, 0)

        # sandbox_deploy.py --tui dispatches cleanly without requiring subcommand
        sd_mod = _load_script('sandbox_cli_test', 'tools/sandbox_deploy.py')
        with mock.patch.object(sd_mod.subprocess, 'run', return_value=mock.MagicMock(returncode=0)) as mrun:
            sd_mod.main(['--tui', '--ip', '10.77.0.99', '--with-tx'])
        called_argv = mrun.call_args[0][0]
        self.assertIn(str(ROOT / 'tools/w1700k_tui.py'), called_argv)
        self.assertIn('--tab', called_argv)
        self.assertIn('ota', called_argv)
        self.assertIn('--ota-method', called_argv)
        self.assertIn('sandbox', called_argv)
        self.assertIn('10.77.0.99', called_argv)
        self.assertIn('--with-tx', called_argv)

        # w1700k_tui.py parser defaults to user-facing full build + flash SSH OTA, keeps --mode/--build-mode unit
        tui_mod = _load_script('tui_cli_test', 'tools/w1700k_tui.py')
        parsed_def = tui_mod.build_parser().parse_args([])
        self.assertEqual(parsed_def.mode, 'full')
        self.assertEqual(parsed_def.ota_method, 'flash')
        parsed_dev = tui_mod.build_parser().parse_args(['--build-mode', 'unit', '--ota-method', 'sandbox'])
        self.assertEqual(parsed_dev.mode, 'unit')
        self.assertEqual(parsed_dev.ota_method, 'sandbox')

    def test_cross_platform_clipboard_backends_copy_and_paste(self):
        """Verify cross-platform clipboard detection, OSC 52 + OS copy, paste, and single-line sanitization (zero shell=True)."""
        class FakeApp:
            def __init__(self):
                self.clipboard = ''
                self.osc52_calls = []

            def copy_to_clipboard(self, text: str) -> None:
                self.clipboard = text
                self.osc52_calls.append(text)

        # 1. Backend detection across macOS, Wayland, X11 (xclip & xsel), Windows, and WSL
        mac_copy = detect_copy_commands(platform='darwin', env={}, which=lambda b: '/usr/bin/pbcopy' if b == 'pbcopy' else None, is_wsl=False)
        self.assertEqual(mac_copy, [('pbcopy', ('/usr/bin/pbcopy',))])
        mac_paste = detect_paste_commands(platform='darwin', env={}, which=lambda b: '/usr/bin/pbpaste' if b == 'pbpaste' else None, is_wsl=False)
        self.assertEqual(mac_paste, [('pbpaste', ('/usr/bin/pbpaste',))])

        wl_copy = detect_copy_commands(
            platform='linux',
            env={'WAYLAND_DISPLAY': 'wayland-0'},
            which=lambda b: f'/usr/bin/{b}' if b in ('wl-copy', 'xclip') else None,
            is_wsl=False,
        )
        self.assertEqual(wl_copy[0], ('wl-copy', ('/usr/bin/wl-copy',)))
        wl_paste = detect_paste_commands(
            platform='linux',
            env={'WAYLAND_DISPLAY': 'wayland-0'},
            which=lambda b: f'/usr/bin/{b}' if b in ('wl-paste', 'xclip') else None,
            is_wsl=False,
        )
        self.assertEqual(wl_paste[0], ('wl-paste', ('/usr/bin/wl-paste', '--no-newline')))

        x11_copy = detect_copy_commands(platform='linux', env={'DISPLAY': ':0'}, which=lambda b: '/usr/bin/xsel' if b == 'xsel' else None, is_wsl=False)
        self.assertEqual(x11_copy, [('xsel', ('/usr/bin/xsel', '--clipboard', '--input'))])
        x11_paste = detect_paste_commands(platform='linux', env={'DISPLAY': ':0'}, which=lambda b: '/usr/bin/xclip' if b == 'xclip' else None, is_wsl=False)
        self.assertEqual(x11_paste, [('xclip', ('/usr/bin/xclip', '-selection', 'clipboard', '-o'))])

        win_copy = detect_copy_commands(platform='win32', env={}, which=lambda b: 'C:\\Windows\\System32\\clip.exe' if b == 'clip' else None, is_wsl=False)
        self.assertEqual(win_copy[0][0], 'clip')
        win_paste = detect_paste_commands(platform='win32', env={}, which=lambda b: 'powershell.exe' if b == 'powershell' else None, is_wsl=False)
        self.assertEqual(win_paste[0][0], 'powershell')

        wsl_copy = detect_copy_commands(platform='linux', env={'WSL_DISTRO_NAME': 'Ubuntu'}, which=lambda b: '/mnt/c/Windows/System32/clip.exe' if b == 'clip.exe' else None, is_wsl=True)
        self.assertEqual(wsl_copy[0][0], 'clip.exe')
        wsl_paste = detect_paste_commands(platform='linux', env={'WSL_DISTRO_NAME': 'Ubuntu'}, which=lambda b: '/mnt/c/Windows/System32/powershell.exe' if b == 'powershell.exe' else None, is_wsl=True)
        self.assertEqual(wsl_paste[0][0], 'powershell.exe')

        # 2. Copy with OSC 52 + mocked OS utility (wl-copy)
        seen_cmds = []

        def fake_copy_runner(argv, **kwargs):
            seen_cmds.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        fake_app = FakeApp()
        res = copy_to_clipboard(
            fake_app,
            'line one\nline two',
            platform='linux',
            env={'WAYLAND_DISPLAY': 'wayland-0'},
            which=lambda b: '/usr/bin/wl-copy' if b == 'wl-copy' else None,
            is_wsl=False,
            runner=fake_copy_runner,
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.backends, ('OSC 52', 'wl-copy'))
        self.assertEqual(res.line_count, 2)
        self.assertIn('OSC 52 + wl-copy', res.detail)
        self.assertEqual(fake_app.osc52_calls, ['line one\nline two'])
        self.assertEqual(seen_cmds[0][0], ['/usr/bin/wl-copy'])
        self.assertEqual(seen_cmds[0][1]['input'], b'line one\nline two')
        self.assertNotIn('shell', seen_cmds[0][1])

        # 3. Copy with OSC 52 only (headless SSH / no OS utility)
        res_osc = copy_to_clipboard(fake_app, 'ssh log line', which=lambda _b: None, is_wsl=False)
        self.assertTrue(res_osc.ok)
        self.assertEqual(res_osc.backends, ('OSC 52',))
        self.assertIn('terminal OSC 52', res_osc.detail)

        # 4. Empty copy returns ok=False
        res_empty = copy_to_clipboard(fake_app, '', which=lambda _b: None, is_wsl=False)
        self.assertFalse(res_empty.ok)

        # 5. Native OS paste + fallback to app.clipboard + Windows CRLF trimming
        def fake_win_paste(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, b'10.77.0.42\r\n', b'')

        read_win = read_from_clipboard(
            fake_app,
            platform='win32',
            env={},
            which=lambda b: 'powershell.exe' if b == 'powershell' else None,
            is_wsl=False,
            runner=fake_win_paste,
        )
        self.assertTrue(read_win.ok)
        self.assertEqual(read_win.backend, 'powershell')
        self.assertEqual(read_win.text, '10.77.0.42')

        read_fallback = read_from_clipboard(fake_app, which=lambda _b: None, is_wsl=False)
        self.assertTrue(read_fallback.ok)
        self.assertEqual(read_fallback.backend, 'app-clipboard')
        self.assertEqual(read_fallback.text, 'ssh log line')

        self.assertEqual(sanitize_single_line_paste('  /dev/ttyUSB1\r\n'), '  /dev/ttyUSB1')
        self.assertEqual(sanitize_single_line_paste('a\r\nb\nc\n'), 'a b c')


@unittest.skipUnless(HAS_TEXTUAL, 'textual not installed in current interpreter')
class W1700KTuiPilotTest(unittest.IsolatedAsyncioTestCase):
    """Headless Textual Pilot integration tests (never runs real flashes or touches 10.77.0.1)."""

    async def test_mount_and_tab_switching(self):
        app = W1700KTuiApp(
            root=ROOT,
            serial_ports_override=[('/dev/ttyUSB0', 'FT232R USB UART', True)],
        )
        async with app.run_test(size=(140, 45)) as pilot:
            tabs = app.query_one('#main-tabs', TabbedContent)
            self.assertEqual(tabs.active, 'tab-packages')

            await pilot.press('2')
            self.assertEqual(tabs.active, 'tab-build')

            await pilot.press('3')
            self.assertEqual(tabs.active, 'tab-ota')

            await pilot.press('4')
            self.assertEqual(tabs.active, 'tab-serial')

            await pilot.press('1')
            self.assertEqual(tabs.active, 'tab-packages')

    async def test_package_toggle_dependencies_and_profiles(self):
        app = W1700KTuiApp(
            root=ROOT,
            serial_ports_override=[],
        )
        async with app.run_test(size=(140, 45)) as pilot:
            # Default profile has all RX services, no TX
            self.assertIn('sniffer', app.selected_ids)
            self.assertIn('sigwatch', app.selected_ids)
            self.assertNotIn('tx', app.selected_ids)

            # Required package cannot be deselected
            app.toggle_package('hub')
            await pilot.pause()
            self.assertIn('hub', app.selected_ids)
            self.assertIn('Required package cannot be deselected', app._feedback_message)

            # Deselecting sniffer cascades to dependent sigwatch
            app.toggle_package('sniffer')
            await pilot.pause()
            self.assertNotIn('sniffer', app.selected_ids)
            self.assertNotIn('sigwatch', app.selected_ids)
            self.assertIn('sigwatch', app._feedback_message)

            # Re-selecting sigwatch auto-adds sniffer
            app.toggle_package('sigwatch')
            await pilot.pause()
            self.assertIn('sigwatch', app.selected_ids)
            self.assertIn('sniffer', app.selected_ids)
            self.assertIn('Auto-added dependency: sniffer', app._feedback_message)

            # Profile switching: minimal -> full (auto-enables --with-tx)
            app.apply_profile('minimal')
            await pilot.pause()
            self.assertEqual(app.selected_ids, {'base', 'hub', 'netd', 'sdr', 'ddcd', 'soapyremote'})
            self.assertFalse(app.query_one('#build-with-tx', Checkbox).value)
            self.assertFalse(app.query_one('#ota-with-tx', Checkbox).value)

            app.apply_profile('full')
            await pilot.pause()
            self.assertIn('tx', app.selected_ids)
            self.assertEqual(app.query_one('#pkg-profile-select', Select).value, 'full')
            self.assertTrue(app.query_one('#build-with-tx', Checkbox).value)
            self.assertTrue(app.query_one('#ota-with-tx', Checkbox).value)

            # Clicking Reset Default must sync both selection AND #pkg-profile-select dropdown
            await pilot.click('#btn-pkg-reset')
            await pilot.pause()
            self.assertEqual(app.active_profile, 'default')
            self.assertEqual(app.query_one('#pkg-profile-select', Select).value, 'default')
            self.assertNotIn('tx', app.selected_ids)

            # Native PackageSelectionList reflects every catalog package and current selection
            pkg_list = app.query_one('#pkg-list', PackageSelectionList)
            self.assertIsInstance(pkg_list, SelectionList)
            self.assertEqual(pkg_list.option_count, len(app.catalog.list_packages()))
            self.assertEqual(set(pkg_list.selected), app.selected_ids)

    async def test_conflict_blocks_ota_trigger(self):
        executed: list[CommandSpec] = []

        async def fake_runner(spec: CommandSpec, on_line):
            executed.append(spec)
            return RunResult(returncode=0, command=spec.argv)

        conflict_manifest = {
            'schema_version': 1,
            'rootfs_hard_cap_bytes': ROOTFS_HARD_CAP,
            'rollback_safe_bytes': ROLLBACK_SAFE_THRESHOLD,
            'packages': [
                {'id': 'base', 'name': 'Base', 'description': 'Base', 'required': True, 'est_squashfs_bytes': 3_550_000},
                {'id': 'hub', 'name': 'Hub', 'description': 'Hub', 'required': True, 'est_squashfs_bytes': 100_000},
                {'id': 'alpha', 'name': 'Alpha', 'description': 'A', 'conflicts_with': ['beta'], 'est_squashfs_bytes': 50_000},
                {'id': 'beta', 'name': 'Beta', 'description': 'B', 'conflicts_with': ['alpha'], 'est_squashfs_bytes': 50_000},
            ],
            'profiles': {
                'default': {'name': 'Conflict', 'description': 'C', 'packages': ['base', 'hub', 'alpha', 'beta']},
            },
        }
        cat = CatalogAdapter(root=ROOT, manifest_override=conflict_manifest)
        app = W1700KTuiApp(root=ROOT, catalog=cat, runner_override=fake_runner, serial_ports_override=[])
        async with app.run_test(size=(140, 45)) as pilot:
            self.assertTrue(app.selection_result.conflicts)
            self.assertTrue(app.query_one('#btn-ota-flash', Button).disabled)
            self.assertTrue(app.query_one('#btn-ota-pack', Button).disabled)
            await app._trigger_ota('flash')
            await pilot.pause()
            self.assertEqual(executed, [])
            self.assertTrue(app.query_one('#ota-banner', StatusBanner).has_class('status-fail'))

    async def test_squashfs_budget_bar_rollback_warn_and_over_cap_blocking(self):
        # Custom manifest with a huge optional package to test rollback_warn and >7,618,560 B blocking
        custom_manifest = {
            'schema_version': 1,
            'rootfs_hard_cap_bytes': ROOTFS_HARD_CAP,
            'rollback_safe_bytes': ROLLBACK_SAFE_THRESHOLD,
            'base_squashfs_bytes': 4_000_000,
            'packages': [
                {
                    'id': 'base', 'name': 'Base', 'description': 'Base', 'category': 'core',
                    'required': True, 'default_selected': True, 'est_squashfs_bytes': 0,
                },
                {
                    'id': 'hub', 'name': 'Hub', 'description': 'Hub', 'category': 'core',
                    'required': True, 'default_selected': True, 'est_squashfs_bytes': 100_000,
                },
                {
                    'id': 'medium', 'name': 'Medium Service', 'description': 'Crosses 5.5 MiB', 'category': 'rf',
                    'required': False, 'default_selected': False, 'est_squashfs_bytes': 1_800_000,
                },
                {
                    'id': 'giant', 'name': 'Giant Service', 'description': 'Crosses 7.61 MiB cap', 'category': 'rf',
                    'required': False, 'default_selected': False, 'est_squashfs_bytes': 3_700_000,
                },
            ],
            'profiles': {
                'default': {'name': 'Default', 'description': 'Base + Hub', 'packages': ['base', 'hub']},
            },
        }
        cat = CatalogAdapter(root=ROOT, manifest_override=custom_manifest)
        app = W1700KTuiApp(root=ROOT, catalog=cat, serial_ports_override=[])
        async with app.run_test(size=(140, 45)) as pilot:
            bar = app.query_one('#pkg-budget-bar', BudgetBar)
            self.assertTrue(bar.has_class('budget-ok'))
            self.assertFalse(app.query_one('#btn-ota-flash', Button).disabled)
            self.assertFalse(app.query_one('#btn-ota-pack', Button).disabled)
            self.assertFalse(app.query_one('#btn-ota-push', Button).disabled)
            self.assertFalse(app.query_one('#btn-ota-all', Button).disabled)

            # Toggle 'medium' -> 5,900,000 B (amber rollback_warn, Flash/Pack/OTA still enabled)
            app.toggle_package('medium')
            await pilot.pause()
            self.assertEqual(app.budget_report.status, 'rollback_warn')
            self.assertTrue(bar.has_class('budget-warn'))
            self.assertFalse(app.query_one('#btn-ota-flash', Button).disabled)
            self.assertFalse(app.query_one('#btn-ota-pack', Button).disabled)

            # Toggle 'giant' -> 9,600,000 B (red exceeds_cap, Flash/Pack/OTA MUST be disabled!)
            app.toggle_package('giant')
            await pilot.pause()
            self.assertTrue(app.budget_report.exceeds_cap)
            self.assertTrue(bar.has_class('budget-fail'))
            self.assertTrue(app.query_one('#btn-ota-flash', Button).disabled)
            self.assertTrue(app.query_one('#btn-ota-pack', Button).disabled)
            self.assertTrue(app.query_one('#btn-ota-push', Button).disabled)
            self.assertTrue(app.query_one('#btn-ota-all', Button).disabled)

            # Deselecting 'giant' restores under-cap state and re-enables Flash/Pack/OTA
            app.toggle_package('giant')
            await pilot.pause()
            self.assertFalse(app.budget_report.exceeds_cap)
            self.assertFalse(app.query_one('#btn-ota-flash', Button).disabled)
            self.assertFalse(app.query_one('#btn-ota-pack', Button).disabled)
            self.assertFalse(app.query_one('#btn-ota-push', Button).disabled)

    async def test_build_ota_serial_mocked_execution_and_confirmation_modals(self):
        executed: list[CommandSpec] = []

        async def fake_runner(spec: CommandSpec, on_line):
            executed.append(spec)
            on_line(f'MOCK OK: {spec.display}')
            return RunResult(returncode=0, command=spec.argv)

        app = W1700KTuiApp(
            root=ROOT,
            runner_override=fake_runner,
            supports_pkg_flags_override=True,
            serial_ports_override=[('/dev/ttyUSB0', 'FT232R USB UART', True)],
        )
        async with app.run_test(size=(140, 45)) as pilot:
            # 1. Build tab: DEFAULT mode is 'full' calling uv run build.py (NOT sandbox_deploy.py!)
            await pilot.press('2')
            await pilot.pause()
            self.assertEqual(app.query_one('#build-mode-select', Select).value, 'full')
            await app._trigger_build()
            await app.workers.wait_for_complete()
            self.assertEqual(len(executed), 1)
            self.assertEqual(executed[0].argv[:3], ('uv', 'run', 'build.py'))
            self.assertNotIn('tools/sandbox_deploy.py', executed[0].argv)
            self.assertIn('--profile', executed[0].argv)
            self.assertIn('all', executed[0].argv)
            self.assertTrue(app.query_one('#build-banner', StatusBanner).has_class('status-ok'))

            # Explicit Dev Sandbox ('unit') mode still calls tools/sandbox_deploy.py build
            app.query_one('#build-mode-select', Select).value = 'unit'
            await pilot.pause()
            await app._trigger_build()
            await app.workers.wait_for_complete()
            self.assertEqual(len(executed), 2)
            self.assertEqual(executed[1].argv[:3], ('uv', 'run', 'tools/sandbox_deploy.py'))
            self.assertIn('build', executed[1].argv)

            # 2. OTA tab: DEFAULT method is 'flash' (init/flash.py --rootfs --ssh), NOT sandbox_deploy.py!
            await pilot.press('3')
            await pilot.pause()
            self.assertEqual(app.query_one('#ota-method-select', Select).value, 'flash')
            app.query_one('#ota-dry-run', Checkbox).value = False
            await app._trigger_ota('flash')
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmCommandModal)
            self.assertEqual(len(executed), 2)  # NOT executed before confirmation

            # Cancel modal -> still not executed
            await pilot.click('#btn-modal-cancel')
            await pilot.pause()
            self.assertNotIsInstance(app.screen, ConfirmCommandModal)
            self.assertEqual(len(executed), 2)
            self.assertTrue(app.query_one('#ota-banner', StatusBanner).has_class('status-warn'))

            # Re-open Flash OTA modal and Confirm -> executes init/flash.py --rootfs --ssh
            await app._trigger_ota('flash')
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmCommandModal)
            await pilot.click('#btn-modal-confirm')
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertEqual(len(executed), 3)
            self.assertEqual(executed[2].argv[:5], ('uv', 'run', 'init/flash.py', '--rootfs', '--ssh'))
            self.assertIn('--device-ip', executed[2].argv)
            self.assertNotIn('tools/sandbox_deploy.py', executed[2].argv)

            # Switching OTA method to 'sandbox' still invokes sandbox_deploy.py push with modal guard
            app.query_one('#ota-method-select', Select).value = 'sandbox'
            await pilot.pause()
            await app._trigger_ota('push')
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmCommandModal)
            await pilot.click('#btn-modal-confirm')
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertEqual(len(executed), 4)
            self.assertEqual(executed[3].argv[:3], ('uv', 'run', 'tools/sandbox_deploy.py'))
            self.assertIn('push', executed[3].argv)
            self.assertIn('--no-reboot', executed[3].argv)

            # 3. Serial tab: Dry-run runs without modal and does NOT invoke runner_override
            await pilot.press('4')
            await pilot.pause()
            port_sel = app.query_one('#serial-port-select', Select)
            port_sel.value = '/dev/ttyUSB0'
            await pilot.pause()
            self.assertTrue(app.query_one('#serial-dry-run', Checkbox).value)
            await app._trigger_serial()
            await app.workers.wait_for_complete()
            self.assertEqual(len(executed), 4)  # dry-run did not call fake_runner
            self.assertTrue(app.query_one('#serial-banner', StatusBanner).has_class('status-warn'))

            # Turn off Dry-run -> MUST show ConfirmCommandModal before running init/flash.py
            app.query_one('#serial-dry-run', Checkbox).value = False
            await app._trigger_serial()
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmCommandModal)
            await pilot.click('#btn-modal-confirm')
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertEqual(len(executed), 5)
            self.assertEqual(executed[4].argv[:3], ('uv', 'run', 'init/flash.py'))
            self.assertIn('/dev/ttyUSB0', executed[4].argv)
            self.assertIn('--system', executed[4].argv)

    async def test_build_and_serial_mode_previews_and_error_banner(self):
        async def failing_runner(spec: CommandSpec, on_line):
            on_line('simulated failure')
            return RunResult(returncode=2, command=spec.argv)

        app = W1700KTuiApp(
            root=ROOT,
            runner_override=failing_runner,
            serial_ports_override=[('/dev/ttyACM0', 'USB ACM', True)],
        )
        async with app.run_test(size=(140, 45)) as pilot:
            # Build tab: switch modes and verify command previews + non-zero exit banner
            await pilot.press('2')
            app.query_one('#build-mode-select', Select).value = 'full'
            app.query_one('#build-container-select', Select).value = 'docker'
            app.query_one('#build-jobs', Input).value = '4'
            await pilot.pause()
            spec = app.current_build_spec()
            self.assertEqual(spec.argv[:5], ('uv', 'run', 'build.py', '--jobs', '4'))
            self.assertIn('--docker', spec.argv)

            await app._trigger_build()
            await app.workers.wait_for_complete()
            self.assertTrue(app.query_one('#build-banner', StatusBanner).has_class('status-fail'))

            # Serial tab: switch between install & provision and check exact command construction
            await pilot.press('4')
            app.query_one('#serial-tool-select', Select).value = 'install'
            app.query_one('#serial-backup-only', Checkbox).value = True
            await pilot.pause()
            inst_spec = app.current_serial_spec()
            self.assertEqual(inst_spec.argv[:3], ('uv', 'run', 'init/install.py'))
            self.assertIn('--backup-only', inst_spec.argv)

            app.query_one('#serial-tool-select', Select).value = 'provision'
            app.query_one('#serial-unit', Input).value = 'SN0001'
            await pilot.pause()
            prov_spec = app.current_serial_spec()
            self.assertEqual(prov_spec.argv[:5], ('uv', 'run', 'init/provision', '--unit', 'SN0001'))

    async def test_native_checkbox_visibility_contrast_and_interaction(self):
        """Regression for TUI-FIX-01 Bug 1: native SelectionList checkboxes stay visible in checked, unchecked, and required states."""
        import html

        for theme in ('textual-dark', 'textual-light'):
            app = W1700KTuiApp(root=ROOT, serial_ports_override=[])
            app.theme = theme
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                pkg_list = app.query_one('#pkg-list', PackageSelectionList)
                self.assertIsInstance(pkg_list, SelectionList)

                pkgs = app.catalog.list_packages()
                idx_by_id = {pkg.id: idx for idx, pkg in enumerate(pkgs)}
                req_idx = idx_by_id['base']
                sel_idx = idx_by_id['sdr']
                unsel_idx = idx_by_id['tx']

                # Required row: locked in required_ids, visibly checked '[✓]' with '(req)' badge
                self.assertIn('base', pkg_list.required_ids)
                req_strip = pkg_list.render_line(req_idx)
                self.assertTrue(req_strip.text.startswith('[✓] base'))
                self.assertIn('(req)', req_strip.text)
                req_seg = list(req_strip)[0]
                self.assertEqual(req_seg.text, '[✓]')
                self.assertIsNotNone(req_seg.style)
                self.assertNotEqual(req_seg.style.color, req_seg.style.bgcolor)

                # Selected toggleable row: visibly checked '[✓]' (never disappears!)
                sel_strip = pkg_list.render_line(sel_idx)
                self.assertTrue(sel_strip.text.startswith('[✓] sdr'))
                sel_seg = list(sel_strip)[0]
                self.assertEqual(sel_seg.text, '[✓]')
                self.assertIsNotNone(sel_seg.style)
                self.assertNotEqual(sel_seg.style.color, sel_seg.style.bgcolor)
                # Required checkbox color must be visually distinct from optional checked checkbox
                self.assertNotEqual(req_seg.style.color, sel_seg.style.color)

                # Unselected toggleable row: visibly unchecked '[ ]'
                unsel_strip = pkg_list.render_line(unsel_idx)
                self.assertTrue(unsel_strip.text.startswith('[ ] tx'))
                unsel_seg = list(unsel_strip)[0]
                self.assertEqual(unsel_seg.text, '[ ]')
                self.assertIsNotNone(unsel_seg.style)
                self.assertNotEqual(unsel_seg.style.color, unsel_seg.style.bgcolor)

                # Exported SVG proves all three states appear cleanly in rendered screen
                svg_text = html.unescape(app.export_screenshot()).replace('\xa0', ' ')
                self.assertIn('[✓]', svg_text)
                self.assertIn('[ ]', svg_text)
                self.assertIn('(req)', svg_text)

                # Native keyboard Space toggles highlighted option ('sdr') checked -> unchecked -> checked
                pkg_list.focus()
                await pilot.pause()
                self.assertEqual(pkg_list.highlighted_package_id, 'sdr')
                await pilot.press('space')
                await pilot.pause()
                self.assertNotIn('sdr', app.selected_ids)
                self.assertTrue(pkg_list.render_line(sel_idx).text.startswith('[ ] sdr'))

                # Toggle Selected button re-enables highlighted option
                await pilot.click('#btn-pkg-toggle')
                await pilot.pause()
                self.assertIn('sdr', app.selected_ids)
                self.assertTrue(pkg_list.render_line(sel_idx).text.startswith('[✓] sdr'))

                # Clicking required row ('base') must NOT deselect it and must show guard feedback
                await pilot.click('#pkg-list', offset=(2, 1))
                await pilot.pause()
                self.assertIn('base', app.selected_ids)
                self.assertTrue(pkg_list.render_line(req_idx).text.startswith('[✓] base'))
                self.assertIn('Required package cannot be deselected: base', app._feedback_message)

                # Clicking a toggleable row's checkbox directly toggles it and cascades dependencies
                sniffer_idx = idx_by_id['sniffer']
                sigwatch_idx = idx_by_id['sigwatch']
                await pilot.click('#pkg-list', offset=(2, sniffer_idx + 1))
                await pilot.pause()
                self.assertNotIn('sniffer', app.selected_ids)
                self.assertNotIn('sigwatch', app.selected_ids)
                self.assertTrue(pkg_list.render_line(sniffer_idx).text.startswith('[ ] sniffer'))
                self.assertTrue(pkg_list.render_line(sigwatch_idx).text.startswith('[ ] sigwatch'))

        # Verify :ansi mode (16-color / non-truecolor SSH) & ANSI themes never render invisible fg==bg checkboxes
        for theme, ansi_flag in (
            ('textual-dark', True),
            ('textual-light', True),
            ('ansi-dark', True),
            ('ansi-light', True),
        ):
            app = W1700KTuiApp(root=ROOT, serial_ports_override=[])
            app.theme = theme
            app.ansi_color = ansi_flag
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                pkg_list = app.query_one('#pkg-list', PackageSelectionList)
                idx_by_id = {pkg.id: idx for idx, pkg in enumerate(app.catalog.list_packages())}
                req_seg = list(pkg_list.render_line(idx_by_id['base']))[0]
                sel_seg = list(pkg_list.render_line(idx_by_id['sdr']))[0]
                unsel_seg = list(pkg_list.render_line(idx_by_id['tx']))[0]
                pkg_list.highlighted = idx_by_id['tx']
                await pilot.pause()
                unsel_hi_seg = list(pkg_list.render_line(idx_by_id['tx']))[0]

                self.assertEqual(req_seg.text, '[✓]')
                self.assertEqual(sel_seg.text, '[✓]')
                self.assertEqual(unsel_seg.text, '[ ]')
                self.assertEqual(unsel_hi_seg.text, '[ ]')
                self.assertNotEqual(req_seg.style.color, sel_seg.style.color)
                for seg in (req_seg, sel_seg, unsel_seg, unsel_hi_seg):
                    self.assertIsNotNone(seg.style)
                    fg, bg = seg.style.color, seg.style.bgcolor
                    # On non-default colors (e.g. textual-dark/light with ansi_color=True), fg MUST != bg
                    if fg is not None and not fg.is_default:
                        self.assertNotEqual(fg, bg, f'Invisible checkbox on {theme} ansi={ansi_flag}: {seg}')

    async def test_spacebar_toggle_packages_required_guard_and_select_lists(self):
        """Regression for TUI-FIX-01 #3: Spacebar toggles optional items, guards required packages, preserves cursor/focus, and selects in dropdown lists."""
        app = W1700KTuiApp(root=ROOT, serial_ports_override=[])
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            pkg_list = app.query_one('#pkg-list', PackageSelectionList)
            pkgs = app.catalog.list_packages()
            idx_by_id = {pkg.id: idx for idx, pkg in enumerate(pkgs)}
            sdr_idx = idx_by_id['sdr']
            hub_idx = idx_by_id['hub']

            # Packages list gets initial focus on Packages tab, starting on first optional package ('sdr')
            self.assertIs(app.focused, pkg_list)
            self.assertEqual(pkg_list.highlighted, sdr_idx)
            self.assertEqual(pkg_list.highlighted_package_id, 'sdr')
            scroll_before = pkg_list.scroll_y

            # Space toggles 'sdr' OFF without losing cursor, scroll, or focus
            await pilot.press('space')
            await pilot.pause()
            self.assertNotIn('sdr', app.selected_ids)
            self.assertNotIn('sdr', pkg_list.selected)
            self.assertEqual(pkg_list.highlighted, sdr_idx)
            self.assertEqual(pkg_list.scroll_y, scroll_before)
            self.assertIs(app.focused, pkg_list)
            self.assertTrue(pkg_list.render_line(sdr_idx).text.startswith('[ ] sdr'))

            # Space toggles 'sdr' back ON without losing cursor or focus
            await pilot.press('space')
            await pilot.pause()
            self.assertIn('sdr', app.selected_ids)
            self.assertIn('sdr', pkg_list.selected)
            self.assertEqual(pkg_list.highlighted, sdr_idx)
            self.assertIs(app.focused, pkg_list)
            self.assertTrue(pkg_list.render_line(sdr_idx).text.startswith('[✓] sdr'))

            # Arrow up to required 'hub' and press Space -> stays selected with clear guard feedback
            steps_up = sdr_idx - hub_idx
            for _ in range(steps_up):
                await pilot.press('up')
            await pilot.pause()
            self.assertEqual(pkg_list.highlighted, hub_idx)
            self.assertEqual(pkg_list.highlighted_package_id, 'hub')

            await pilot.press('space')
            await pilot.pause()
            self.assertIn('hub', app.selected_ids)
            self.assertIn('hub', pkg_list.selected)
            self.assertEqual(pkg_list.highlighted, hub_idx)
            self.assertIs(app.focused, pkg_list)
            self.assertTrue(pkg_list.render_line(hub_idx).text.startswith('[✓] hub'))
            self.assertIn('Required package cannot be deselected: hub', app._feedback_message)

            # Enter on required 'hub' also enforces the same guard
            app._feedback_message = ''
            await pilot.press('enter')
            await pilot.pause()
            self.assertIn('hub', app.selected_ids)
            self.assertIn('Required package cannot be deselected: hub', app._feedback_message)

            # Spacebar also selects highlighted option inside open Select dropdown overlays
            prof_sel = app.query_one('#pkg-profile-select', Select)
            prof_sel.focus()
            await pilot.pause()
            await pilot.press('space')  # opens SelectOverlay
            await pilot.pause()
            await pilot.press('home', 'space')  # selects first profile ('minimal') with Space
            await pilot.pause()
            self.assertEqual(prof_sel.value, 'minimal')
            self.assertEqual(app.active_profile, 'minimal')

    async def test_budget_progress_bar_full_width_70pct_proportion_endpoints_and_colors(self):
        """Regression for TUI-FIX-01 Bug 2: full-width native ProgressBar with 0%/100% bounds, 70% proportion, contrasting unfilled track, and ok/warn/fail colors."""
        import html

        custom_manifest = {
            'schema_version': 1,
            'rootfs_hard_cap_bytes': ROOTFS_HARD_CAP,
            'rollback_safe_bytes': ROLLBACK_SAFE_THRESHOLD,
            'base_squashfs_bytes': 5_332_992,  # exactly 70.0% of 7,618,560 B
            'packages': [
                {
                    'id': 'base', 'name': 'Base', 'description': 'Base', 'category': 'core',
                    'required': True, 'default_selected': True, 'est_squashfs_bytes': 0,
                },
                {
                    'id': 'warn_pkg', 'name': 'Warn Service', 'description': 'Crosses 5.5M rollback threshold', 'category': 'rf',
                    'required': False, 'default_selected': False, 'est_squashfs_bytes': 600_000,
                },
                {
                    'id': 'fail_pkg', 'name': 'Over Cap Service', 'description': 'Exceeds 7.27 MiB NAND cap', 'category': 'rf',
                    'required': False, 'default_selected': False, 'est_squashfs_bytes': 2_500_000,
                },
            ],
            'profiles': {
                'default': {'name': 'Default', 'description': '70% baseline', 'packages': ['base']},
            },
        }

        def _segment_runs(bar_widget: ProgressBarInner) -> list[tuple[object, object, int]]:
            runs: list[tuple[object, object, int]] = []
            for seg in bar_widget.render_line(0):
                fg = seg.style.color if seg.style else None
                bg = seg.style.bgcolor if seg.style else None
                if runs and runs[-1][0] == fg and runs[-1][1] == bg:
                    runs[-1] = (fg, bg, runs[-1][2] + len(seg.text))
                else:
                    runs.append((fg, bg, len(seg.text)))
            return runs

        for theme in ('textual-dark', 'textual-light'):
            cat = CatalogAdapter(root=ROOT, manifest_override=custom_manifest)
            app = W1700KTuiApp(root=ROOT, catalog=cat, serial_ports_override=[])
            app.theme = theme
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()
                budget_bar = app.query_one('#pkg-budget-bar', BudgetBar)
                pb = budget_bar.query_one(ProgressBar)
                inner_bar = pb.query_one(ProgressBarInner)

                # Full-width native Bar (NOT stuck at Textual's default 32-column width)
                self.assertGreaterEqual(inner_bar.size.width, 80)
                self.assertEqual(inner_bar.size.width, pb.size.width)

                # Explicit 0% and 100% (7.27 MiB cap) endpoints rendered on screen and in SVG
                start_txt = budget_bar.query_one('.budget-bound-start', Static).render_line(0).text
                end_txt = budget_bar.query_one('.budget-bound-end', Static).render_line(0).text
                self.assertIn('0% (0 B)', start_txt)
                self.assertIn('100% (7.27 MiB cap)', end_txt)
                svg_text = html.unescape(app.export_screenshot()).replace('\xa0', ' ')
                self.assertIn('0% (0 B)', svg_text)
                self.assertIn('100% (7.27 MiB cap)', svg_text)

                # 70.0% OK state: ~70% green filled + ~30% visibly contrasting unfilled track
                self.assertTrue(budget_bar.has_class('budget-ok'))
                ok_runs = _segment_runs(inner_bar)
                self.assertEqual(len(ok_runs), 2, f'Expected filled + unfilled track segments, got {ok_runs}')
                ok_fg, ok_bg, ok_filled_w = ok_runs[0]
                unfilled_fg, unfilled_bg, unfilled_w = ok_runs[1]
                self.assertEqual(ok_filled_w + unfilled_w, inner_bar.size.width)
                fill_ratio = ok_filled_w / inner_bar.size.width
                self.assertGreaterEqual(fill_ratio, 0.68)
                self.assertLessEqual(fill_ratio, 0.72)
                # Unfilled track MUST contrast with surface background AND differ from filled color
                self.assertNotEqual(unfilled_fg, unfilled_bg)
                self.assertNotEqual(unfilled_fg, ok_fg)

                # Amber rollback_warn (~77.9%): switches to distinct amber fill color, unfilled track stays visible
                app.toggle_package('warn_pkg')
                await pilot.pause()
                self.assertTrue(budget_bar.has_class('budget-warn'))
                warn_runs = _segment_runs(inner_bar)
                self.assertEqual(len(warn_runs), 2)
                warn_fg, _, warn_filled_w = warn_runs[0]
                self.assertNotEqual(warn_fg, ok_fg)
                self.assertGreater(warn_filled_w, ok_filled_w)

                # Red exceeds_cap (>100%): fills 100% of track in red (bar--complete must NOT revert to green!)
                app.toggle_package('fail_pkg')
                await pilot.pause()
                self.assertTrue(budget_bar.has_class('budget-fail'))
                fail_runs = _segment_runs(inner_bar)
                self.assertEqual(len(fail_runs), 1)
                fail_fg, _, fail_filled_w = fail_runs[0]
                self.assertEqual(fail_filled_w, inner_bar.size.width)
                self.assertNotEqual(fail_fg, ok_fg)
                self.assertNotEqual(fail_fg, warn_fg)

                # Also verify OTA tab's BudgetBar renders full-width with matching state
                await pilot.press('3')
                await pilot.pause()
                ota_bar = app.query_one('#ota-budget-bar', BudgetBar)
                ota_inner = ota_bar.query_one(ProgressBar).query_one(ProgressBarInner)
                self.assertGreaterEqual(ota_inner.size.width, 80)
                self.assertTrue(ota_bar.has_class('budget-fail'))

    async def test_p0_1_safety_gate_literal_badges_and_distinct_styles_across_themes(self):
        """Regression for TUI-UX-01 P0-1: SafetyGateList renders literal [PASS]/[WARN]/[FAIL]/[INFO] with distinct colors."""
        sample_gates = [
            SafetyGateStatus('ownership', '1. Ownership', 'pass', 'Staging tree ready'),
            SafetyGateStatus('provisioned', '2. Provisioned', 'warn', 'Backups found; staging missing files'),
            SafetyGateStatus('size', '3. Size <= 7.27 MiB', 'fail', 'Over NAND cap'),
            SafetyGateStatus('sha256', '4. SHA-256', 'pending', 'Run Pack first'),
        ]
        for theme in ('textual-dark', 'textual-light', 'ansi-dark', 'ansi-light'):
            app = W1700KTuiApp(root=ROOT, initial_tab='ota', serial_ports_override=[])
            app.theme = theme
            if theme.startswith('ansi'):
                app.ansi_color = True
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.pause()
                gate_list = app.query_one('#ota-gates', SafetyGateList)
                gate_list.update_gates(sample_gates)
                await pilot.pause()

                badge_colors = set()
                for line_idx, badge in enumerate(('[PASS]', '[WARN]', '[FAIL]', '[INFO]'), start=1):
                    strip = gate_list.render_line(line_idx)
                    self.assertIn(badge, strip.text, f'{theme} line {line_idx} missing {badge}: {strip.text!r}')
                    matched_seg = next((s for s in strip if badge in s.text), None)
                    self.assertIsNotNone(matched_seg)
                    self.assertIsNotNone(matched_seg.style)
                    self.assertIsNotNone(matched_seg.style.color)
                    self.assertFalse(matched_seg.style.color.is_default, f'{theme} {badge} used default fg')
                    badge_colors.add(matched_seg.style.color)
                self.assertEqual(len(badge_colors), 4, f'{theme} expected 4 distinct badge styles, got {badge_colors}')

    async def test_p0_2_and_p0_5_responsive_zero_clipping_pinned_tabs_focus_and_live_output(self):
        """Regression for TUI-UX-01 P0-2 & P0-5: zero horizontal clipping, pinned tab bar, active focus, and on-screen logs across 80x24..160x45."""
        async def quick_runner(spec: CommandSpec, on_line):
            on_line(f'OK: {spec.label}')
            return RunResult(returncode=0, command=spec.argv)

        for size in ((80, 24), (100, 30), (120, 36), (160, 45)):
            app = W1700KTuiApp(
                root=ROOT,
                runner_override=quick_runner,
                serial_ports_override=[('/dev/ttyUSB0', 'FT232R USB UART', True)],
            )
            async with app.run_test(size=size) as pilot:
                await pilot.pause()
                tabs = app.query_one('#main-tabs', TabbedContent)
                tab_bar = tabs.query_one(Tabs)

                for key, tab_id in (('2', 'tab-build'), ('3', 'tab-ota'), ('4', 'tab-serial'), ('1', 'tab-packages')):
                    await pilot.press(key)
                    await pilot.pause()
                    self.assertEqual(tabs.active, tab_id)
                    self.assertEqual(app.screen.scroll_y, 0, f'{size} {tab_id} scrolled screen')
                    self.assertEqual(tab_bar.region.y, 1, f'{size} {tab_id} tab bar not pinned at y=1')

                    # Active-tab focus must land inside the active TabPane (never None, never inactive pane)
                    pane = app.query_one(f'#{tab_id}')
                    self.assertIsNotNone(app.focused, f'{size} {tab_id} lost focus')
                    self.assertIn(pane, app.focused.ancestors_with_self, f'{size} {tab_id} focused outside active pane')

                    # Zero visible interactive widgets may clip past right edge
                    for widget in pane.query('Button, Input, Select, Checkbox'):
                        if not widget.display or not widget.visible:
                            continue
                        if any(not anc.display for anc in widget.ancestors):
                            continue
                        self.assertLessEqual(
                            widget.region.right,
                            size[0],
                            f'{size} {tab_id}: {widget.__class__.__name__}#{widget.id} clipped right ({widget.region.right} > {size[0]})',
                        )

                # Explicitly verify previously-clipped critical controls at 80x24
                if size == (80, 24):
                    await pilot.press('3')
                    await pilot.pause()
                    self.assertLessEqual(app.query_one('#btn-ota-cancel', Button).region.right, 80)
                    await pilot.press('4')
                    await pilot.pause()
                    self.assertLessEqual(app.query_one('#serial-dry-run', Checkbox).region.right, 80)

                    # Trigger Build, OTA (dry-run), and Serial (dry-run) at 80x24 -> StatusBanner & CopyableLog visibly on screen
                    await pilot.press('2')
                    await pilot.pause()
                    await app._trigger_build()
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    self.assertLess(app.query_one('#build-banner', StatusBanner).region.y, 23)
                    self.assertLess(app.query_one('#build-log', CopyableLog).region.y, 23)

                    await pilot.press('3')
                    await pilot.pause()
                    app.query_one('#ota-dry-run', Checkbox).value = True
                    await app._trigger_ota('flash')
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    self.assertLess(app.query_one('#ota-banner', StatusBanner).region.y, 23)
                    self.assertLess(app.query_one('#ota-log', CopyableLog).region.y, 23)

                    await pilot.press('4')
                    await pilot.pause()
                    await app._trigger_serial()
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    self.assertLess(app.query_one('#serial-banner', StatusBanner).region.y, 23)
                    self.assertLess(app.query_one('#serial-log', CopyableLog).region.y, 23)

    async def test_p0_3_and_p1_6_responsive_package_sizes_inspector_and_required_lock(self):
        """Regression for TUI-UX-01 P0-3 & P1-6: sizes always visible at 80x24..120x36 + live #pkg-detail inspector & required lock."""
        for size in ((80, 24), (100, 30), (120, 36)):
            app = W1700KTuiApp(root=ROOT, serial_ports_override=[])
            async with app.run_test(size=size) as pilot:
                await pilot.pause()
                pkg_list = app.query_one('#pkg-list', PackageSelectionList)
                line0 = pkg_list.render_line(0).text
                self.assertTrue('MiB' in line0 or 'KiB' in line0, f'{size} missing size in row 0: {line0!r}')

                # Highlight droneid -> #pkg-detail shows manifest description, ports, and radio_owner note
                pkgs = app.catalog.list_packages()
                idx_by_id = {p.id: i for i, p in enumerate(pkgs)}
                drone_pkg = app.catalog.get_package('droneid')
                self.assertIsNotNone(drone_pkg)
                pkg_list.highlighted = idx_by_id['droneid']
                await pilot.pause()
                detail = app.query_one('#pkg-detail', Static)
                detail_text = '\n'.join(detail.render_line(i).text for i in range(3))
                self.assertIn('droneid', detail_text)
                self.assertIn('57016', detail_text)
                self.assertIn('/dev/w1700k-sdr', detail_text)
                self.assertIn(drone_pkg.description[:28], detail_text)

                # Highlight required base -> #pkg-detail explains lock; [✓] and (req) remain visible
                pkg_list.highlighted = idx_by_id['base']
                await pilot.pause()
                base_detail = '\n'.join(detail.render_line(i).text for i in range(3))
                self.assertIn('Locked required core package', base_detail)
                base_row = pkg_list.render_line(idx_by_id['base']).text
                self.assertTrue(base_row.startswith('[✓] base'))
                self.assertIn('(req)', base_row)

    async def test_p0_4_progressive_disclosure_build_and_serial_modes(self):
        """Regression for TUI-UX-01 P0-4: dead controls hidden per mode; friendly amber hint on missing required fields & Windows sandbox hint."""
        app = W1700KTuiApp(root=ROOT, serial_ports_override=[])
        async with app.run_test(size=(100, 30)) as pilot:
            # Build tab: default 'full' mode shows target, container, jobs, clean with build.py note
            await pilot.press('2')
            await pilot.pause()
            self.assertEqual(app.query_one('#build-mode-select', Select).value, 'full')
            self.assertTrue(app.query_one('#build-target-select', Select).display)
            self.assertTrue(app.query_one('#build-container-select', Select).display)
            self.assertTrue(app.query_one('#build-jobs', Input).display)
            self.assertTrue(app.query_one('#build-clean', Checkbox).display)
            self.assertIn('build.py', app.query_one('#build-mode-note', Static).render_line(0).text)

            # Host mode reveals container/jobs/clean, hides full target
            app.query_one('#build-mode-select', Select).value = 'host'
            await pilot.pause()
            self.assertFalse(app.query_one('#build-target-select', Select).display)
            self.assertTrue(app.query_one('#build-container-select', Select).display)
            self.assertTrue(app.query_one('#build-jobs', Input).display)
            self.assertTrue(app.query_one('#build-clean', Checkbox).display)

            # Dev Sandbox ('unit') mode hides target, container, jobs, clean
            app.query_one('#build-mode-select', Select).value = 'unit'
            await pilot.pause()
            self.assertFalse(app.query_one('#build-target-select', Select).display)
            self.assertFalse(app.query_one('#build-container-select', Select).display)
            self.assertFalse(app.query_one('#build-jobs', Input).display)
            self.assertFalse(app.query_one('#build-clean', Checkbox).display)
            self.assertIn('sandbox_deploy.py', app.query_one('#build-mode-note', Static).render_line(0).text)

            # OTA tab: default 'flash' mode hides sandbox-only Scratch/Key/Pack controls
            await pilot.press('3')
            await pilot.pause()
            self.assertEqual(app.query_one('#ota-method-select', Select).value, 'flash')
            self.assertTrue(app.query_one('#ota-flash-action-select', Select).display)
            self.assertTrue(app.query_one('#ota-unit', Input).display)
            self.assertTrue(app.query_one('#ota-auth-key', Input).display)
            self.assertTrue(app.query_one('#ota-no-rollback', Checkbox).display)
            self.assertTrue(app.query_one('#btn-ota-flash', Button).display)
            self.assertFalse(app.query_one('#ota-scratch', Input).display)
            self.assertFalse(app.query_one('#ota-key', Input).display)
            self.assertFalse(app.query_one('#ota-prune', Checkbox).display)
            self.assertFalse(app.query_one('#ota-no-reboot', Checkbox).display)
            self.assertFalse(app.query_one('#ota-with-tx', Checkbox).display)
            self.assertFalse(app.query_one('#btn-ota-pack', Button).display)
            self.assertFalse(app.query_one('#ota-bundle', Input).display)

            # Switching Flash OTA action to 'bundle' shows #ota-bundle and validates non-empty
            app.query_one('#ota-flash-action-select', Select).value = 'bundle'
            await pilot.pause()
            self.assertTrue(app.query_one('#ota-bundle', Input).display)
            app.query_one('#ota-bundle', Input).value = ''
            await pilot.pause()
            self.assertTrue(app.query_one('#ota-bundle', Input).has_class('field-required-missing'))
            self.assertIn('Enter Bundle path', app.query_one('#ota-cmd-preview', Static).render_line(0).text)

            # Switching OTA method to 'sandbox' reveals sandbox controls and hides flash controls
            app.query_one('#ota-method-select', Select).value = 'sandbox'
            await pilot.pause()
            self.assertFalse(app.query_one('#ota-flash-action-select', Select).display)
            self.assertFalse(app.query_one('#btn-ota-flash', Button).display)
            self.assertTrue(app.query_one('#ota-scratch', Input).display)
            self.assertTrue(app.query_one('#ota-key', Input).display)
            self.assertTrue(app.query_one('#ota-prune', Checkbox).display)
            self.assertTrue(app.query_one('#btn-ota-pack', Button).display)

            # On mocked Windows, switching to Dev Sandbox Repack displays non-fatal mksquashfs hint
            with mock.patch.object(sys, 'platform', 'win32'):
                app._update_ota_disclosure()
                await pilot.pause()
                plat_hint = app.query_one('#ota-platform-hint', Static)
                self.assertTrue(plat_hint.display)
                hint_txt = ' '.join(plat_hint.render_line(i).text for i in range(max(1, plat_hint.size.height)))
                self.assertIn('mksquashfs', hint_txt)
                self.assertIn('init/flash.py', hint_txt)

            # Serial tab: provision hides flash/network/install controls & highlights required #serial-unit
            await pilot.press('4')
            await pilot.pause()
            app.query_one('#serial-tool-select', Select).value = 'provision'
            await pilot.pause()
            self.assertFalse(app.query_one('#serial-flash-action', Select).display)
            self.assertFalse(app.query_one('#serial-host-ip', Input).display)
            self.assertFalse(app.query_one('#serial-backup-only', Checkbox).display)
            self.assertTrue(app.query_one('#serial-unit', Input).has_class('field-required-missing'))
            prov_preview = app.query_one('#serial-cmd-preview', Static).render_line(0).text
            self.assertIn('Enter Unit Serial', prov_preview)
            self.assertNotIn('Invalid serial option', prov_preview)

            # Entering unit clears highlight and renders valid provision preview
            app.query_one('#serial-unit', Input).value = 'UNIT99'
            await pilot.pause()
            self.assertFalse(app.query_one('#serial-unit', Input).has_class('field-required-missing'))
            self.assertIn('init/provision', app.query_one('#serial-cmd-preview', Static).render_line(0).text)

            # Install mode hides flash-only flags and reveals install flags
            app.query_one('#serial-tool-select', Select).value = 'install'
            await pilot.pause()
            self.assertFalse(app.query_one('#serial-flash-action', Select).display)
            self.assertFalse(app.query_one('#serial-ssh', Checkbox).display)
            self.assertTrue(app.query_one('#serial-backup-only', Checkbox).display)
            self.assertTrue(app.query_one('#serial-enable-ble', Checkbox).display)
            self.assertTrue(app.query_one('#serial-enable-gps', Checkbox).display)

            # Flash bundle mode reveals bundle input & --no-rollback with friendly amber hint when empty
            app.query_one('#serial-tool-select', Select).value = 'flash'
            app.query_one('#serial-flash-action', Select).value = 'bundle'
            await pilot.pause()
            self.assertTrue(app.query_one('#serial-bundle', Input).display)
            self.assertTrue(app.query_one('#serial-no-rollback', Checkbox).display)
            self.assertTrue(app.query_one('#serial-bundle', Input).has_class('field-required-missing'))
            self.assertIn('Enter Bundle/Image', app.query_one('#serial-cmd-preview', Static).render_line(0).text)

    async def test_p0_6_with_tx_single_source_of_truth_and_prune_unselected_coherence(self):
        """Regression for TUI-UX-01 P0-6: bidirectional --with-tx sync and --prune-unselected auto-enable/warning."""
        app = W1700KTuiApp(root=ROOT, serial_ports_override=[])
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            base_projected = app.budget_report.projected_bytes
            self.assertNotIn('tx', app.selected_ids)
            self.assertFalse(app.query_one('#build-with-tx', Checkbox).value)
            self.assertFalse(app.query_one('#ota-with-tx', Checkbox).value)

            # Flipping #build-with-tx ON adds 'tx', syncs #ota-with-tx, and updates BudgetBar
            app.query_one('#build-with-tx', Checkbox).value = True
            await pilot.pause()
            self.assertIn('tx', app.selected_ids)
            self.assertTrue(app.query_one('#ota-with-tx', Checkbox).value)
            self.assertGreater(app.budget_report.projected_bytes, base_projected)

            # Flipping #ota-with-tx OFF removes 'tx' and syncs #build-with-tx
            app.query_one('#ota-with-tx', Checkbox).value = False
            await pilot.pause()
            self.assertNotIn('tx', app.selected_ids)
            self.assertFalse(app.query_one('#build-with-tx', Checkbox).value)
            self.assertEqual(app.budget_report.projected_bytes, base_projected)

            # Switching to minimal profile auto-enables #ota-prune; in sandbox mode turning it off displays #ota-prune-warn
            app.apply_profile('minimal')
            await pilot.press('3')
            await pilot.pause()
            # In default flash mode, sandbox prune warning stays hidden
            self.assertFalse(app.query_one('#ota-prune-warn', Static).display)

            app.query_one('#ota-method-select', Select).value = 'sandbox'
            await pilot.pause()
            self.assertTrue(app.query_one('#ota-prune', Checkbox).value)
            self.assertFalse(app.query_one('#ota-prune-warn', Static).display)

            app.query_one('#ota-prune', Checkbox).value = False
            await pilot.pause()
            prune_warn = app.query_one('#ota-prune-warn', Static)
            self.assertTrue(prune_warn.display)
            warn_text = '\n'.join(prune_warn.render_line(i).text for i in range(max(1, prune_warn.size.height)))
            self.assertIn('Prune OFF', warn_text)

    async def test_p0_7_and_p1_1_bounded_confirm_modal_ansi_budget_bar_and_rollback_units(self):
        """Regression for TUI-UX-01 P0-7 & P1-1: bounded ConfirmCommandModal at 80x24, visible ANSI track, consistent rollback units & marker."""
        custom_manifest = {
            'schema_version': 1,
            'rootfs_hard_cap_bytes': ROOTFS_HARD_CAP,
            'rollback_safe_bytes': ROLLBACK_SAFE_THRESHOLD,
            'base_squashfs_bytes': 5_332_992,  # 70.0% of 7,618,560 B
            'packages': [
                {'id': 'base', 'name': 'Base', 'description': 'Base', 'required': True, 'est_squashfs_bytes': 0},
                {'id': 'warn_pkg', 'name': 'Warn', 'description': 'Warn', 'est_squashfs_bytes': 600_000},
            ],
            'profiles': {'default': {'name': 'Default', 'description': 'Def', 'packages': ['base']}},
        }

        # 1. ANSI themes render visibly distinct filled + unfilled ProgressBar track (never blank spaces!)
        for theme in ('ansi-dark', 'ansi-light'):
            cat = CatalogAdapter(root=ROOT, manifest_override=custom_manifest)
            app = W1700KTuiApp(root=ROOT, catalog=cat, serial_ports_override=[])
            app.theme = theme
            app.ansi_color = True
            async with app.run_test(size=(100, 30)) as pilot:
                await pilot.pause()
                budget_bar = app.query_one('#pkg-budget-bar', BudgetBar)
                inner_bar = budget_bar.query_one(ProgressBar).query_one(ProgressBarInner)
                runs = []
                for seg in inner_bar.render_line(0):
                    fg = seg.style.color if seg.style else None
                    if runs and runs[-1][0] == fg:
                        runs[-1] = (fg, runs[-1][1] + seg.text)
                    else:
                        runs.append((fg, seg.text))
                self.assertEqual(len(runs), 2, f'{theme} expected 2 bar segments, got {runs}')
                self.assertTrue(runs[0][1].strip(), f'{theme} filled segment blank')
                self.assertTrue(runs[1][1].strip(), f'{theme} unfilled track blank!')
                self.assertNotEqual(runs[0][0], runs[1][0])

                # P1-1: consistent 5.25 MiB / 5.50 MB rollback units + 72.2% visual marker (no contradictory '5.5 MiB')
                scale_text = budget_bar.query_one('.budget-scale', Static).render_line(0).text
                self.assertIn('72.2%', scale_text)
                self.assertIn('5.25 MiB', scale_text)
                self.assertIn('5.50 MB', scale_text)
                self.assertIn('│', scale_text)

                app.toggle_package('warn_pkg')
                await pilot.pause()
                hdr_text = budget_bar.query_one('.budget-header', Static).render_line(0).text
                meta_text = budget_bar.query_one('.budget-meta', Static).render_line(0).text
                self.assertNotIn('5.5 MiB', hdr_text)
                self.assertNotIn('5.5 MiB', meta_text)
                self.assertIn('5.25 MiB', hdr_text)

        # 2. ConfirmCommandModal fits 100% inside 80x24 even with long custom --packages command
        app = W1700KTuiApp(root=ROOT, supports_pkg_flags_override=True, serial_ports_override=[])
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press('3')
            await pilot.pause()
            app.active_profile = 'custom'
            app.query_one('#ota-dry-run', Checkbox).value = False
            await app._trigger_ota('all')
            await pilot.pause()
            self.assertIsInstance(app.screen, ConfirmCommandModal)
            for wid in ('#confirm-title', '#btn-modal-cancel', '#btn-modal-confirm'):
                reg = app.screen.query_one(wid).region
                self.assertGreaterEqual(reg.y, 0, f'Modal {wid} clipped top: {reg}')
                self.assertLessEqual(reg.bottom, 24, f'Modal {wid} clipped bottom: {reg}')
                self.assertLessEqual(reg.right, 80, f'Modal {wid} clipped right: {reg}')
            await pilot.press('escape')
            await pilot.pause()
            self.assertNotIsInstance(app.screen, ConfirmCommandModal)

    async def test_p1_2_p1_3_p1_4_p1_5_ergonomics_preflight_hints_context_preview_and_timer(self):
        """Regression for TUI-UX-01 P1-2..P1-5: guided CTAs, j/k, / filter, ? help, unclipped Footer, pre-flight hints, context OTA preview & running timer."""
        import asyncio
        import html

        release = asyncio.Event()
        started = asyncio.Event()

        async def blocking_runner(spec: CommandSpec, on_line):
            started.set()
            await release.wait()
            on_line('done')
            return RunResult(returncode=0, command=spec.argv)

        missing_key = Path('/nonexistent/w1700k_missing_id_ed25519')
        missing_scratch = Path('/nonexistent/w1700k_missing_scratch')
        app = W1700KTuiApp(
            root=ROOT,
            initial_ssh_key=missing_key,
            initial_scratch=missing_scratch,
            runner_override=blocking_runner,
            serial_ports_override=[],
        )
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()

            # P1-3: Footer at 80x24 shows untruncated 'Quit'
            svg_text = html.unescape(app.export_screenshot()).replace('\xa0', ' ')
            self.assertIn('Quit', svg_text)

            # P1-3: j/k Vim cursor navigation on #pkg-list
            pkg_list = app.query_one('#pkg-list', PackageSelectionList)
            start_idx = pkg_list.highlighted
            await pilot.press('j')
            await pilot.pause()
            self.assertEqual(pkg_list.highlighted, start_idx + 1)
            await pilot.press('k')
            await pilot.pause()
            self.assertEqual(pkg_list.highlighted, start_idx)

            # P1-3: / quick-filter narrows list and Esc clears & refocuses #pkg-list
            full_count = pkg_list.option_count
            await pilot.press('/')
            await pilot.pause()
            self.assertIs(app.focused, app.query_one('#pkg-filter', Input))
            await pilot.press('d', 'r', 'o', 'n', 'e')
            await pilot.pause()
            self.assertLess(pkg_list.option_count, full_count)
            self.assertEqual(pkg_list.highlighted_package_id, 'droneid')
            await pilot.press('escape')
            await pilot.pause()
            self.assertEqual(pkg_list.option_count, full_count)
            self.assertIs(app.focused, pkg_list)

            # P1-3: ? opens HelpModal and Esc closes it
            await pilot.press('?')
            await pilot.pause()
            self.assertIsInstance(app.screen, HelpModal)
            await pilot.press('escape')
            await pilot.pause()
            self.assertNotIsInstance(app.screen, HelpModal)

            # P1-2: Next: Build -> CTA switches to tab-build & focuses primary widget
            await pilot.click('#btn-pkg-next-build')
            await pilot.pause()
            self.assertEqual(app.query_one('#main-tabs', TabbedContent).active, 'tab-build')
            self.assertIs(app.focused, app.query_one('#build-mode-select', Select))

            # P1-5: Running command shows running banner with elapsed timer and cleans up timer on exit
            await app._trigger_build()
            await asyncio.wait_for(started.wait(), timeout=2.0)
            await pilot.pause()
            banner = app.query_one('#build-banner', StatusBanner)
            self.assertTrue(banner.has_class('status-running'))
            self.assertIn('0s', banner.render_line(0).text)
            self.assertIn('build', app._channel_timers)
            release.set()
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertNotIn('build', app._channel_timers)
            self.assertTrue(banner.has_class('status-ok'))

            # P1-2: Next: OTA Deploy -> CTA switches to tab-ota
            await pilot.click('#btn-build-next-ota')
            await pilot.pause()
            self.assertEqual(app.query_one('#main-tabs', TabbedContent).active, 'tab-ota')

            # P1-4 & P1-5: Default Flash OTA preview & preflight hint, plus sandbox preflight & Push/Verify previews
            prev_w = app.query_one('#ota-cmd-preview', Static)
            flash_prev = ' '.join(prev_w.render_line(i).text for i in range(max(1, prev_w.size.height)))
            self.assertIn('Flash OTA preview:', flash_prev)
            self.assertIn('init/flash.py', flash_prev)
            app.query_one('#btn-ota-verify', Button).focus()
            await pilot.pause()
            verify_prev = ' '.join(prev_w.render_line(i).text for i in range(max(1, prev_w.size.height)))
            self.assertIn('--ota-verify', verify_prev)

            # Switch to Dev Sandbox Repack -> missing SSH key & missing scratch bootstrap hints + Push preview
            app.query_one('#ota-method-select', Select).value = 'sandbox'
            await pilot.pause()
            ota_hint_w = app.query_one('#ota-preflight-hint', Static)
            ota_hint = ' '.join(ota_hint_w.render_line(i).text for i in range(max(1, ota_hint_w.size.height)))
            self.assertIn('SSH key missing', ota_hint)
            self.assertIn('bootstrap', ota_hint)

            app.query_one('#btn-ota-push', Button).focus()
            await pilot.pause()
            push_prev = ' '.join(prev_w.render_line(i).text for i in range(max(1, prev_w.size.height)))
            self.assertIn('Push preview:', push_prev)
            self.assertIn('push', push_prev)

            # P1-4: Zero USB UARTs hint on Tab 4
            await pilot.press('4')
            await pilot.pause()
            self.assertIn('0 USB UARTs', app.query_one('#serial-port-hint', Static).render_line(0).text)

    async def test_pinned_action_buttons_single_row_banner_and_110col_switch_labels(self):
        """Regression for reviewer-24 #475: pinned on-screen action buttons, height-1 StatusBanner, and unclipped 110-col switch labels."""
        def _assert_onscreen(widget, screen_w: int, screen_h: int, ctx: str) -> None:
            reg = widget.region
            self.assertGreaterEqual(reg.y, 0, f'{ctx}: clipped top {reg}')
            self.assertLessEqual(reg.bottom, screen_h - 1, f'{ctx}: clipped bottom {reg} vs h={screen_h}')
            self.assertGreaterEqual(reg.x, 0, f'{ctx}: clipped left {reg}')
            self.assertLessEqual(reg.right, screen_w, f'{ctx}: clipped right {reg} vs w={screen_w}')
            for anc in widget.ancestors:
                if isinstance(anc, VerticalScroll):
                    areg = anc.region
                    self.assertGreaterEqual(reg.y, areg.y, f'{ctx}: clipped above {anc.id} {areg}')
                    self.assertLessEqual(reg.bottom, areg.bottom, f'{ctx}: clipped below {anc.id} {areg}')

        for size in ((80, 24), (100, 30), (120, 36), (160, 45)):
            app = W1700KTuiApp(root=ROOT, serial_ports_override=[('/dev/ttyUSB0', 'FT232R', True)])
            async with app.run_test(size=size) as pilot:
                await pilot.pause()

                # Build: pinned actions & 1-row StatusBanner
                await pilot.press('2')
                await pilot.pause()
                for bid in ('#btn-build-run', '#btn-build-cancel', '#btn-build-next-ota'):
                    _assert_onscreen(app.query_one(bid, Button), *size, f'{size} build {bid}')
                self.assertEqual(app.query_one('#build-banner', StatusBanner).region.height, 1)

                # OTA: focused #btn-ota-flash + all visible Flash OTA buttons on-screen, and sandbox buttons on-screen
                await pilot.press('3')
                await pilot.pause()
                flash_btn = app.query_one('#btn-ota-flash', Button)
                self.assertIs(app.focused, flash_btn)
                for bid in (
                    '#btn-ota-flash', '#btn-ota-cancel',
                    '#btn-ota-verify', '#btn-ota-confirm', '#btn-ota-refresh',
                ):
                    _assert_onscreen(app.query_one(bid, Button), *size, f'{size} ota/flash {bid}')
                self.assertEqual(app.query_one('#ota-banner', StatusBanner).region.height, 1)

                app.query_one('#ota-method-select', Select).value = 'sandbox'
                await pilot.pause()
                for bid in (
                    '#btn-ota-pack', '#btn-ota-push', '#btn-ota-all', '#btn-ota-cancel',
                    '#btn-ota-verify', '#btn-ota-confirm', '#btn-ota-refresh',
                ):
                    _assert_onscreen(app.query_one(bid, Button), *size, f'{size} ota/sandbox {bid}')
                self.assertEqual(app.query_one('#ota-banner', StatusBanner).region.height, 1)

                # Serial (flash & install): pinned action buttons & 1-row StatusBanner
                await pilot.press('4')
                await pilot.pause()
                for mode in ('flash', 'install'):
                    app.query_one('#serial-tool-select', Select).value = mode
                    await pilot.pause()
                    for bid in ('#btn-serial-run', '#btn-serial-cancel'):
                        _assert_onscreen(app.query_one(bid, Button), *size, f'{size} serial/{mode} {bid}')
                    self.assertEqual(app.query_one('#serial-banner', StatusBanner).region.height, 1)

        # Zero flag label wrapping/clipping at breakpoint widths 110 & 118 (Serial install & OTA)
        for size in ((110, 32), (118, 32)):
            app = W1700KTuiApp(root=ROOT, serial_ports_override=[])
            async with app.run_test(size=size) as pilot:
                await pilot.press('3')
                await pilot.pause()
                for cb in app.query('#tab-ota FlagCheckbox'):
                    if cb.display:
                        self.assertIn(str(cb.label), cb.render_line(0).text)

                await pilot.press('4')
                app.query_one('#serial-tool-select', Select).value = 'install'
                await pilot.pause()
                for cb in app.query('#tab-serial FlagCheckbox'):
                    if cb.display:
                        self.assertIn(str(cb.label), cb.render_line(0).text)

    async def test_tui_ux_02_flag_checkboxes_zero_overlap_click_keyboard_themes_and_select_overlays(self):
        """Regression for TUI-UX-02 Part 1: zero overlap/clipping on Tabs 2-4 flag checkboxes & Select overlays across 80x24..160x45, full Space/Enter/click toggle, and 4-theme contrast."""
        # 1. Geometry & zero overlap across all 5 viewport sizes and all tab modes
        for size in ((80, 24), (100, 30), (110, 32), (120, 36), (160, 45)):
            app = W1700KTuiApp(root=ROOT, serial_ports_override=[('/dev/ttyUSB0', 'FT232R USB UART', True)])
            async with app.run_test(size=size) as pilot:
                await pilot.pause()
                for key, tab_id, modes in (
                    ('2', 'tab-build', ('full', 'host', 'unit')),
                    ('3', 'tab-ota', ('flash', 'sandbox')),
                    ('4', 'tab-serial', ('flash:system', 'flash:rootfs', 'flash:bundle', 'install', 'provision')),
                ):
                    await pilot.press(key)
                    await pilot.pause()
                    pane = app.query_one(f'#{tab_id}')
                    ctrl = pane.query_one('.tab-controls')

                    for mode in modes:
                        if tab_id == 'tab-build':
                            app.query_one('#build-mode-select', Select).value = mode
                        elif tab_id == 'tab-ota':
                            app.query_one('#ota-method-select', Select).value = mode
                        elif tab_id == 'tab-serial':
                            if mode.startswith('flash:'):
                                app.query_one('#serial-tool-select', Select).value = 'flash'
                                app.query_one('#serial-flash-action', Select).value = mode.split(':', 1)[1]
                            else:
                                app.query_one('#serial-tool-select', Select).value = mode
                        await pilot.pause()

                        vis_cbs = [
                            cb for cb in pane.query(FlagCheckbox)
                            if cb.display and not any(not anc.display for anc in cb.ancestors)
                        ]
                        self.assertGreaterEqual(len(vis_cbs), 2, f'{size} {tab_id}/{mode}: expected visible flags')

                        for cb in vis_cbs:
                            reg = cb.region
                            self.assertEqual(reg.height, 1, f'{size} {tab_id}/{mode} {cb.id}: height != 1 ({reg})')
                            self.assertGreaterEqual(reg.y, ctrl.region.y, f'{size} {tab_id}/{mode} {cb.id}: clipped above ctrl')
                            self.assertLessEqual(reg.bottom, ctrl.region.bottom, f'{size} {tab_id}/{mode} {cb.id}: hidden below ctrl {reg} vs {ctrl.region}')
                            self.assertGreaterEqual(reg.x, 0, f'{size} {tab_id}/{mode} {cb.id}: clipped left')
                            self.assertLessEqual(reg.right, size[0], f'{size} {tab_id}/{mode} {cb.id}: clipped right')
                            line0 = cb.render_line(0).text
                            glyph = '[✓]' if cb.value else '[ ]'
                            self.assertIn(glyph, line0, f'{size} {tab_id}/{mode} {cb.id}: missing {glyph} in {line0!r}')
                            self.assertIn(str(cb.label), line0, f'{size} {tab_id}/{mode} {cb.id}: truncated label in {line0!r}')

                        # Pairwise zero overlap among checkboxes
                        for i in range(len(vis_cbs)):
                            for j in range(i + 1, len(vis_cbs)):
                                self.assertFalse(
                                    vis_cbs[i].region.overlaps(vis_cbs[j].region),
                                    f'{size} {tab_id}/{mode}: {vis_cbs[i].id} overlaps {vis_cbs[j].id}',
                                )

                        # Zero vertical overlap between direct siblings in controls container
                        vis_children = [c for c in ctrl.children if c.display]
                        for i in range(len(vis_children) - 1):
                            self.assertLessEqual(
                                vis_children[i].region.bottom,
                                vis_children[i + 1].region.y,
                                f'{size} {tab_id}/{mode}: sibling overlap {vis_children[i].id} vs {vis_children[i + 1].id}',
                            )

                    # Verify every visible Select on Tabs 2-4 opens a visible unclipped SelectOverlay
                    if tab_id == 'tab-build':
                        app.query_one('#build-mode-select', Select).value = 'full'
                        await pilot.pause()
                    elif tab_id == 'tab-serial':
                        app.query_one('#serial-tool-select', Select).value = 'flash'
                        app.query_one('#serial-flash-action', Select).value = 'system'
                        await pilot.pause()

                    for sel in pane.query(Select):
                        if not sel.display or any(not anc.display for anc in sel.ancestors):
                            continue
                        sel.focus()
                        await pilot.press('space')
                        await pilot.pause()
                        ov = sel.query_one('SelectOverlay')
                        self.assertTrue(ov.display, f'{size} {tab_id} {sel.id}: overlay failed to open')
                        self.assertGreaterEqual(ov.region.height, 2, f'{size} {tab_id} {sel.id}: overlay too short {ov.region}')
                        self.assertGreaterEqual(ov.region.y, 0)
                        self.assertLessEqual(ov.region.bottom, size[1], f'{size} {tab_id} {sel.id}: overlay clipped bottom {ov.region}')
                        self.assertLessEqual(ov.region.right, size[0], f'{size} {tab_id} {sel.id}: overlay clipped right {ov.region}')
                        await pilot.press('escape')
                        await pilot.pause()

        # 2. Full keyboard (Space & Enter) AND mouse click (box AND label) toggleability on Tabs 2, 3, and 4
        app = W1700KTuiApp(root=ROOT, serial_ports_override=[('/dev/ttyUSB0', 'FT232R', True)])
        async with app.run_test(size=(100, 30)) as pilot:
            # Tab 2: Build (#build-dry-run via Space, Enter, box click, label click)
            await pilot.press('2')
            await pilot.pause()
            cb_build = app.query_one('#build-dry-run', FlagCheckbox)
            self.assertFalse(cb_build.value)
            cb_build.focus()
            await pilot.press('space')
            await pilot.pause()
            self.assertTrue(cb_build.value)
            await pilot.press('enter')
            await pilot.pause()
            self.assertFalse(cb_build.value)
            await pilot.click('#build-dry-run', offset=(1, 0))  # click on [ ] box
            await pilot.pause()
            self.assertTrue(cb_build.value)
            await pilot.click('#build-dry-run', offset=(12, 0))  # click on label text
            await pilot.pause()
            self.assertFalse(cb_build.value)

            # Tab 3: OTA (#ota-no-rollback in default flash mode, plus #ota-no-reboot in sandbox mode)
            await pilot.press('3')
            await pilot.pause()
            cb_rb = app.query_one('#ota-no-rollback', FlagCheckbox)
            self.assertFalse(cb_rb.value)
            await pilot.click('#ota-no-rollback', offset=(12, 0))
            await pilot.pause()
            self.assertTrue(cb_rb.value)
            cb_rb.focus()
            await pilot.press('space')
            await pilot.pause()
            self.assertFalse(cb_rb.value)

            app.query_one('#ota-method-select', Select).value = 'sandbox'
            await pilot.pause()
            cb_ota = app.query_one('#ota-no-reboot', FlagCheckbox)
            self.assertTrue(cb_ota.value)
            await pilot.click('#ota-no-reboot', offset=(12, 0))
            await pilot.pause()
            self.assertFalse(cb_ota.value)
            cb_ota.focus()
            await pilot.press('space')
            await pilot.pause()
            self.assertTrue(cb_ota.value)

            # Tab 4: Serial (#serial-dry-run click on label & Space)
            await pilot.press('4')
            await pilot.pause()
            cb_serial = app.query_one('#serial-dry-run', FlagCheckbox)
            self.assertTrue(cb_serial.value)
            await pilot.click('#serial-dry-run', offset=(12, 0))
            await pilot.pause()
            self.assertFalse(cb_serial.value)
            cb_serial.focus()
            await pilot.press('space')
            await pilot.pause()
            self.assertTrue(cb_serial.value)

        # 3. Contrast verification across textual-dark, textual-light, ansi-dark, ansi-light
        for theme in ('textual-dark', 'textual-light', 'ansi-dark', 'ansi-light'):
            app = W1700KTuiApp(root=ROOT, initial_tab='ota', initial_ota_method='sandbox', serial_ports_override=[])
            app.theme = theme
            if theme.startswith('ansi'):
                app.ansi_color = True
            async with app.run_test(size=(100, 30)) as pilot:
                await pilot.pause()
                cb_on = app.query_one('#ota-no-reboot', FlagCheckbox)
                cb_off = app.query_one('#ota-dry-run', FlagCheckbox)
                self.assertTrue(cb_on.value)
                self.assertFalse(cb_off.value)
                seg_on = list(cb_on.render_line(0))[0]
                seg_off = list(cb_off.render_line(0))[0]
                self.assertEqual(seg_on.text, '[✓]')
                self.assertEqual(seg_off.text, '[ ]')
                self.assertIsNotNone(seg_on.style)
                self.assertIsNotNone(seg_off.style)
                if seg_on.style.color is not None and not seg_on.style.color.is_default:
                    self.assertNotEqual(seg_on.style.color, seg_on.style.bgcolor, f'{theme} checked invisible')
                if seg_off.style.color is not None and not seg_off.style.color.is_default:
                    self.assertNotEqual(seg_off.style.color, seg_off.style.bgcolor, f'{theme} unchecked invisible')
                self.assertNotEqual(seg_on.style.color, seg_off.style.color, f'{theme} checked/unchecked same color')

    async def test_tui_ux_02_log_copy_selection_clear_and_input_paste(self):
        """Regression for TUI-UX-02 Part 2: Copy Log button, Ctrl+C selection/full copy, y shortcut, Clear, Ctrl+V paste into Input, and HelpModal docs."""
        os_clipboard_store = {'data': ''}

        def fake_which(cmd: str) -> str | None:
            if cmd in ('wl-copy', 'wl-paste', 'xclip', 'pbcopy', 'pbpaste'):
                return f'/usr/bin/{cmd}'
            return None

        def fake_subprocess_run(argv, **kwargs):
            prog = Path(argv[0]).name
            if prog in ('wl-copy', 'pbcopy', 'xclip') and '-o' not in argv:
                os_clipboard_store['data'] = kwargs.get('input', b'').decode('utf-8')
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            if prog in ('wl-paste', 'pbpaste', 'xclip'):
                return subprocess.CompletedProcess(argv, 0, os_clipboard_store['data'].encode('utf-8'), b'')
            return subprocess.CompletedProcess(argv, 1, b'', b'')

        async def mock_runner(spec: CommandSpec, on_line):
            on_line('BUILD STEP 1: compiling w1700k-hubd')
            on_line('BUILD STEP 2: sha256=deadbeef12345678')
            return RunResult(returncode=0, command=spec.argv)

        with (
            mock.patch('tools.tui.clipboard.shutil.which', side_effect=fake_which),
            mock.patch('tools.tui.clipboard.subprocess.run', side_effect=fake_subprocess_run),
        ):
            app = W1700KTuiApp(
                root=ROOT,
                initial_tab='build',
                runner_override=mock_runner,
                serial_ports_override=[('/dev/ttyUSB0', 'FT232R', True)],
            )
            async with app.run_test(size=(100, 30)) as pilot:
                await pilot.pause()

                # Run build to populate #build-log
                await app._trigger_build()
                await app.workers.wait_for_complete()
                await pilot.pause()

                build_log = app.query_one('#build-log', CopyableLog)
                self.assertIn('BUILD STEP 1', build_log.get_plain_text())
                self.assertIn('deadbeef12345678', build_log.get_plain_text())

                # 1. Click Copy Log button -> copies full log via OSC 52 + mocked OS clipboard and updates StatusBanner
                await pilot.click('#btn-build-copy-log')
                await pilot.pause()
                self.assertIn('BUILD STEP 1', app.clipboard)
                self.assertIn('deadbeef12345678', app.clipboard)
                self.assertEqual(os_clipboard_store['data'], build_log.get_plain_text())
                banner_txt = app.query_one('#build-banner', StatusBanner).render_line(0).text
                self.assertIn('Copied', banner_txt)
                self.assertIn('OSC 52', banner_txt)

                # 2. Select specific substring inside CopyableLog and press Ctrl+C -> copies ONLY the selection
                build_log.focus()
                build_log.selection = ((2, 14), (2, 37))  # 'sha256=deadbeef12345678'
                await pilot.pause()
                self.assertEqual(build_log.selected_text, 'sha256=deadbeef12345678')
                await pilot.press('ctrl+c')
                await pilot.pause()
                self.assertEqual(app.clipboard, 'sha256=deadbeef12345678')
                self.assertEqual(os_clipboard_store['data'], 'sha256=deadbeef12345678')
                self.assertIn('Copied selection', app.query_one('#build-banner', StatusBanner).render_line(0).text)

                # 3. Clear selection and press Ctrl+C -> copies full log
                build_log.selection = ((0, 0), (0, 0))
                await pilot.pause()
                await pilot.press('ctrl+c')
                await pilot.pause()
                self.assertEqual(app.clipboard, build_log.get_plain_text())

                # 4. Paste from OS clipboard into a ClipboardInput via Ctrl+V (on Tab 4 #serial-unit)
                os_clipboard_store['data'] = 'SN9942\r\n'
                await pilot.press('4')
                await pilot.pause()
                unit_in = app.query_one('#serial-unit', ClipboardInput)
                self.assertIsInstance(unit_in, Input)
                unit_in.focus()
                await pilot.pause()
                await pilot.press('ctrl+v')
                await pilot.pause()
                self.assertEqual(unit_in.value, 'SN9942')

                # Pressing 'y' while focused inside an Input MUST type 'y' (NOT trigger copy_active_log)
                await pilot.press('y')
                await pilot.pause()
                self.assertEqual(unit_in.value, 'SN9942y')

                # 5. Serial log copy via 'y' shortcut when focused outside Input + OTA Copy Log button
                serial_log = app.query_one('#serial-log', CopyableLog)
                serial_log.write('SERIAL_TEST_LINE_OK')
                app.query_one('#btn-serial-run', Button).focus()
                await pilot.pause()
                await pilot.press('y')
                await pilot.pause()
                self.assertEqual(app.clipboard, 'SERIAL_TEST_LINE_OK')
                self.assertEqual(os_clipboard_store['data'], 'SERIAL_TEST_LINE_OK')

                await pilot.press('3')
                await pilot.pause()
                ota_log = app.query_one('#ota-log', CopyableLog)
                ota_log.write('OTA_GATE_OK')
                await pilot.click('#btn-ota-copy-log')
                await pilot.pause()
                self.assertEqual(app.clipboard, 'OTA_GATE_OK')

                # 6. Clear button empties log cleanly
                await pilot.click('#btn-ota-clear-log')
                await pilot.pause()
                self.assertEqual(ota_log.get_plain_text(), '')
                self.assertIn('Log cleared', app.query_one('#ota-banner', StatusBanner).render_line(0).text)

                # 7. HelpModal documents new copy/paste shortcuts
                await pilot.press('?')
                await pilot.pause()
                self.assertIsInstance(app.screen, HelpModal)
                help_body = str(app.screen.query_one('#help-body', Static).render())
                self.assertIn('Ctrl+C', help_body)
                self.assertIn('Copy Log', help_body)
                self.assertIn('Ctrl+V', help_body)
                await pilot.press('escape')
                await pilot.pause()


class WindowsSerialDiscoveryTest(unittest.TestCase):
    """Regression tests for Windows COM port discovery, sorting, winreg/CIM fallbacks, and flash.py paths."""

    @staticmethod
    def _make_fake_winreg(entries: list[tuple[str, str, int]]):
        mod = types.ModuleType('winreg')
        mod.HKEY_LOCAL_MACHINE = 0x80000002

        class _FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        def _open_key(root, subkey):
            if root != mod.HKEY_LOCAL_MACHINE or subkey != r'HARDWARE\DEVICEMAP\SERIALCOMM':
                raise FileNotFoundError(subkey)
            return _FakeKey()

        def _enum_value(_key, idx):
            if idx < len(entries):
                return entries[idx]
            raise OSError('No more data is available')

        mod.OpenKey = _open_key
        mod.EnumValue = _enum_value
        return mod

    @staticmethod
    def _make_fake_serial_modules(port_objs):
        serial_mod = types.ModuleType('serial')
        tools_mod = types.ModuleType('serial.tools')
        lp_mod = types.ModuleType('serial.tools.list_ports')
        lp_mod.comports = lambda: list(port_objs)
        tools_mod.list_ports = lp_mod
        serial_mod.tools = tools_mod
        return {
            'serial': serial_mod,
            'serial.tools': tools_mod,
            'serial.tools.list_ports': lp_mod,
        }

    def test_tui_script_declares_pyserial_dependency(self):
        text = (ROOT / 'tools/w1700k_tui.py').read_text(encoding='utf-8')
        header = text.split('# ///', 2)[1]
        self.assertIn('textual>=0.80.0', header)
        self.assertIn('pyserial>=3.5', header)

    def test_windows_pyserial_and_numeric_com_sorting(self):
        p12 = types.SimpleNamespace(device='COM12', description='USB-SERIAL CH340 (COM12)', hwid='USB VID:PID=1A86:7523', vid=0x1A86)
        p3 = types.SimpleNamespace(device='COM3', description='Silicon Labs CP210x USB to UART Bridge (COM3)', hwid='USB VID:PID=10C4:EA60', vid=0x10C4)
        p5 = types.SimpleNamespace(device='COM5', description='USB-Enhanced-SERIAL CH343 (COM5)', hwid='USB\\VID_1A86', vid=None)
        p1 = types.SimpleNamespace(device='COM1', description='Communications Port (COM1)', hwid='ACPI\\PNP0501\\1', vid=None)
        fake_serial = self._make_fake_serial_modules([p12, p1, p5, p3])
        fake_winreg = self._make_fake_winreg([
            (r'\Device\Serial0', 'COM1', 1),
            (r'\Device\VCP0', 'com12', 1),
            (r'\Device\Silabser0', 'COM3', 1),
            (r'\Device\CH341SER0', 'COM5', 1),
        ])

        with mock.patch.object(sys, 'platform', 'win32'), \
             mock.patch.dict(sys.modules, {**fake_serial, 'winreg': fake_winreg}):
            ports = discover_serial_ports(ROOT)

        self.assertEqual([p[0] for p in ports], ['COM3', 'COM5', 'COM12', 'COM1'])
        self.assertTrue(all(p[2] for p in ports[:3]))
        self.assertFalse(ports[3][2])
        # Rich pyserial descriptions are preserved over generic winreg fallback strings
        self.assertIn('CP210x', ports[0][1])
        self.assertIn('CH340', ports[2][1])

    def test_windows_winreg_fallback_without_pyserial(self):
        fake_winreg = self._make_fake_winreg([
            (r'\Device\VCP0', 'COM12', 1),
            (r'\Device\Silabser0', 'COM3', 1),
            (r'\Device\USBSER000', 'COM7', 1),
            (r'\Device\Serial0', 'COM1', 1),
        ])

        with mock.patch.object(sys, 'platform', 'win32'), \
             mock.patch.dict(sys.modules, {'serial': None, 'serial.tools': None, 'serial.tools.list_ports': None, 'winreg': fake_winreg}):
            ports = discover_serial_ports(ROOT)
            init_dir = str(ROOT / 'init')
            if init_dir not in sys.path:
                sys.path.insert(0, init_dir)
            from initkit import session as init_session
            sess_ports = init_session.available_ports()

        self.assertEqual([p[0] for p in ports], ['COM3', 'COM7', 'COM12', 'COM1'])
        self.assertEqual([p[0] for p in sess_ports], ['COM3', 'COM7', 'COM12', 'COM1'])
        self.assertTrue(ports[0][2])
        self.assertIn('Silicon Labs', ports[0][1])
        self.assertTrue(ports[2][2])
        self.assertIn('FTDI', ports[2][1])
        self.assertFalse(ports[3][2])

    def test_windows_cim_fallback_when_pyserial_and_winreg_unavailable(self):
        ps_stdout = (
            'USB-SERIAL CH340 (COM10)|USB\\VID_1A86&PID_7523\\5&1234\n'
            'USB Serial Port (COM4)|FTDIBUS\\VID_0403+PID_6001\n'
        )
        fake_res = mock.MagicMock(returncode=0, stdout=ps_stdout, stderr='')
        with mock.patch.object(sys, 'platform', 'win32'), \
             mock.patch.dict(sys.modules, {'serial': None, 'serial.tools': None, 'serial.tools.list_ports': None, 'winreg': None}), \
             mock.patch('tools.tui.commands.shutil.which', return_value=r'C:\Windows\System32\powershell.exe'), \
             mock.patch('tools.tui.commands.subprocess.run', return_value=fake_res) as mrun:
            ports = discover_serial_ports(ROOT)

        self.assertEqual([p[0] for p in ports], ['COM4', 'COM10'])
        self.assertTrue(all(p[2] for p in ports))
        # Verify safe argv list (no shell=True)
        self.assertIsInstance(mrun.call_args[0][0], list)
        self.assertFalse(mrun.call_args[1].get('shell', False))

    def test_windows_com_validation_normalization_and_flash_command(self):
        self.assertEqual(validate_serial_port('com3'), 'COM3')
        self.assertEqual(validate_serial_port('COM12'), 'COM12')
        self.assertEqual(validate_serial_port(r'\\.\com12'), r'\\.\COM12')
        self.assertEqual(normalize_serial_port_name('com9'), 'COM9')
        self.assertLess(serial_port_sort_key('COM3'), serial_port_sort_key('COM10'))
        self.assertLess(serial_port_sort_key('COM9'), serial_port_sort_key(r'\\.\COM12'))

        with mock.patch.object(sys, 'platform', 'win32'):
            self.assertEqual(default_stock_transport(), 'serial')
            self.assertIn('COM3', default_serial_placeholder())

        spec_std = serial_command('flash', uart='com12', stock_transport='serial', flash_action='system')
        self.assertEqual(spec_std.argv[:5], ('uv', 'run', 'init/flash.py', '--uart', 'COM12'))
        spec_unc = serial_command('flash', uart=r'\\.\com12', stock_transport='serial', flash_action='detect-only')
        self.assertIn(r'\\.\COM12', spec_unc.argv)
        self.assertIn('--detect-only', spec_unc.argv)

        # Verify initkit.session.resolve_uart & flash.py --list-ports on mocked Windows
        init_dir = str(ROOT / 'init')
        if init_dir not in sys.path:
            sys.path.insert(0, init_dir)
        from initkit import session as init_session

        self.assertEqual(init_session.resolve_uart('com12'), ('COM12', None))
        resolved, err = init_session.resolve_uart('auto', ports=[('COM5', 'CH340', True), ('COM1', 'Serial0', False)])
        self.assertEqual((resolved, err), ('COM5', None))
        resolved_multi, err_multi = init_session.resolve_uart('auto', ports=[('COM3', 'CP210x', True), ('COM5', 'CH340', True)])
        self.assertIsNone(resolved_multi)
        self.assertIn('COM3', err_multi)
        self.assertIn('COM5', err_multi)

        fake_winreg = self._make_fake_winreg([(r'\Device\VCP0', 'COM12', 1), (r'\Device\Silabser0', 'COM3', 1)])
        flash_mod = _load_script('flash_win_test', 'init/flash.py')
        import io
        buf = io.StringIO()
        with mock.patch.object(sys, 'platform', 'win32'), \
             mock.patch.dict(sys.modules, {'serial': None, 'serial.tools': None, 'serial.tools.list_ports': None, 'winreg': fake_winreg}), \
             mock.patch.object(sys, 'stdout', buf):
            rc = flash_mod.main(['--list-ports'])
        self.assertEqual(rc, 0)
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith('COM3\t'))
        self.assertTrue(lines[1].startswith('COM12\t'))


@unittest.skipUnless(HAS_TEXTUAL, 'textual not installed in this Python interpreter')
class WindowsSerialPilotTest(unittest.IsolatedAsyncioTestCase):
    """Headless Textual Pilot tests for Windows serial port rescan, multi-port selection, and COMx manual override."""

    async def test_windows_serial_empty_rescan_multi_port_and_manual_override(self):
        attached_ports: list[tuple[str, str, bool]] = []

        def fake_discover(_root=ROOT):
            return list(attached_ports)

        with mock.patch.object(sys, 'platform', 'win32'), \
             mock.patch('tools.tui.app.discover_serial_ports', side_effect=fake_discover):
            app = W1700KTuiApp(root=ROOT, initial_tab='serial')
            async with app.run_test(size=(140, 45)) as pilot:
                await pilot.pause()

                # Windows defaults: serial transport (Kermit) & COM3 placeholder
                self.assertEqual(str(app.query_one('#serial-transport', Select).value), 'serial')
                self.assertIn('COM3', app.query_one('#serial-port-manual', Input).placeholder)
                hint0 = app.query_one('#serial-port-hint', Static).render_line(0).text
                self.assertIn('0 USB UARTs', hint0)

                # User plugs in 2 Windows USB-UARTs and clicks Scan
                attached_ports[:] = [
                    ('COM3', 'Silicon Labs CP210x USB to UART Bridge (COM3)', True),
                    ('COM12', 'USB-SERIAL CH340 (COM12)', True),
                ]
                await pilot.click('#btn-serial-refresh')
                await pilot.pause()

                port_sel = app.query_one('#serial-port-select', Select)
                hint1 = app.query_one('#serial-port-hint', Static).render_line(0).text
                self.assertIn('2 USB UART', hint1)
                self.assertIn('COM3', hint1)
                self.assertIn('COM12', hint1)
                self.assertIn('pick target port above', hint1)

                # Select second device (COM12) -> command preview & spec use COM12
                port_sel.value = 'COM12'
                await pilot.pause()
                spec = app.current_serial_spec()
                self.assertEqual(spec.argv[:5], ('uv', 'run', 'init/flash.py', '--uart', 'COM12'))
                self.assertIn('--stock-transport', spec.argv)
                self.assertIn('serial', spec.argv)

                # Manual override with \\.\com15 normalizes cleanly to \\.\COM15
                manual_in = app.query_one('#serial-port-manual', Input)
                manual_in.value = r'\\.\com15'
                await pilot.pause()
                spec_manual = app.current_serial_spec()
                self.assertIn(r'\\.\COM15', spec_manual.argv)

                # Switching away and back to Tab 4 auto-rescans newly plugged device
                await pilot.press('1')
                await pilot.pause()
                attached_ports.append(('COM14', 'FTDI USB Serial Port (COM14)', True))
                await pilot.press('4')
                await pilot.pause()
                hint2 = app.query_one('#serial-port-hint', Static).render_line(0).text
                self.assertIn('3 USB UART', hint2)
                self.assertIn('COM14', hint2)


class AsyncRunnerCancellationTest(unittest.IsolatedAsyncioTestCase):
    """Verify real async subprocess streaming and clean cancellation (zero shell=True)."""

    async def test_streaming_and_clean_cancellation(self):
        import asyncio

        runner = AsyncCommandRunner()
        lines: list[str] = []
        ready = asyncio.Event()

        def on_line(line: str) -> None:
            lines.append(line)
            if line == 'READY':
                ready.set()

        spec = CommandSpec(
            argv=(sys.executable, '-u', '-c', 'import time; print("READY", flush=True); time.sleep(30)'),
            cwd=ROOT,
            label='sleep-test',
        )
        task = asyncio.create_task(runner.run(spec, on_line))
        await asyncio.wait_for(ready.wait(), timeout=5.0)
        self.assertTrue(runner.running)
        cancelled = await runner.cancel()
        self.assertTrue(cancelled)
        result = await asyncio.wait_for(task, timeout=5.0)
        self.assertTrue(result.cancelled)
        self.assertFalse(runner.running)
        self.assertIn('READY', lines)

    @unittest.skipUnless(sys.platform != 'win32', 'POSIX process-group kill test')
    async def test_cancel_terminates_grandchild_process_group(self):
        import asyncio
        import os

        runner = AsyncCommandRunner()
        child_pid_box: list[int] = []
        ready = asyncio.Event()

        def on_line(line: str) -> None:
            if line.startswith('CHILD_PID='):
                child_pid_box.append(int(line.split('=', 1)[1]))
                ready.set()

        code = (
            'import subprocess, sys, time; '
            'p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"]); '
            'print(f"CHILD_PID={p.pid}", flush=True); '
            'p.wait()'
        )
        spec = CommandSpec(argv=(sys.executable, '-u', '-c', code), cwd=ROOT, label='pgroup-test')
        task = asyncio.create_task(runner.run(spec, on_line))
        await asyncio.wait_for(ready.wait(), timeout=5.0)
        child_pid = child_pid_box[0]
        await runner.cancel()
        result = await asyncio.wait_for(task, timeout=5.0)
        self.assertTrue(result.cancelled)
        # Wait briefly for kernel to reap grandchild in terminated process group
        alive = True
        for _ in range(20):
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            await asyncio.sleep(0.05)
        self.assertFalse(alive, f'grandchild PID {child_pid} was orphaned after cancel()')


class TuiBatch6RegressionTest(unittest.TestCase):
    """Regression tests for Batch 6 TUI fixes: led target, symlink gate, fallback catalog, CLI validation."""

    def test_sandbox_unit_targets_includes_led_and_fallback_catalog_synced(self):
        from tools.tui.commands import SANDBOX_UNIT_TARGETS
        from tools.tui.catalog import FALLBACK_MANIFEST

        self.assertIn('led', SANDBOX_UNIT_TARGETS)
        pkg_ids = {p['id'] for p in FALLBACK_MANIFEST['packages']}
        for required_id in ('netd', 'mesh', 'ddcd', 'fpvd', 'wfb', 'auracast', 'tap', 'ism'):
            self.assertIn(required_id, pkg_ids)
        for prof_id in ('fpv', 'audio', 'netops'):
            self.assertIn(prof_id, FALLBACK_MANIFEST['profiles'])

    @unittest.skipUnless(sys.platform != 'win32', 'POSIX symlink test')
    def test_inspect_ota_safety_gates_rejects_symlink_in_unit_dir(self):
        with tempfile.TemporaryDirectory() as td:
            sc = Path(td) / 'scratch'
            prov = sc / 'provision'
            unit = sc / 'rootfs_new_unit'
            prov.mkdir(parents=True)
            (unit / 'root/.ssh').mkdir(parents=True)
            (unit / 'etc/w1700k').mkdir(parents=True)
            auth = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOnly test@example\n'
            net = b'EXPORT_ADDRESS=10.77.0.1/24\n'
            (prov / 'authorized_keys').write_bytes(auth)
            (prov / 'network.conf').write_bytes(net)
            (prov / 'rootfs-10.77.0.1.squashfs').write_bytes(b'hsqs')
            outside = Path(td) / 'outside_auth'
            outside.write_bytes(auth)
            (unit / 'root/.ssh/authorized_keys').symlink_to(outside)
            (unit / 'etc/w1700k/network.conf').write_bytes(net)

            gates = inspect_ota_safety_gates(sc, 4_000_000)
            gate2 = next(g for g in gates if g.id == 'provisioned')
            self.assertEqual(gate2.status, 'fail')
            self.assertIn('symlink', gate2.detail.lower())

    def test_w1700k_tui_cli_rejects_unknown_profile(self):
        tui_mod = _load_script('w1700k_tui_cli_test', 'tools/w1700k_tui.py')
        with mock.patch('sys.stderr'), self.assertRaises(SystemExit) as cm:
            tui_mod.main(['--profile', 'does-not-exist-profile'])
        self.assertEqual(cm.exception.code, 2)

    @unittest.skipUnless(HAS_TEXTUAL, 'textual not installed in this Python interpreter')
    def test_tui_app_resets_invalid_profile_and_rematches_with_tx(self):
        app_bad = W1700KTuiApp(root=ROOT, initial_profile='nonexistent_profile')
        self.assertEqual(app_bad.active_profile, 'custom')

        # Selecting default + --with-tx should not stay labeled 'default' (which excludes tx)
        app_tx = W1700KTuiApp(root=ROOT, initial_profile='default', initial_with_tx=True)
        self.assertIn('tx', app_tx.selected_ids)
        self.assertNotEqual(app_tx.active_profile, 'default')


if __name__ == '__main__':
    unittest.main()
