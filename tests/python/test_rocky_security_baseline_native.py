"""Native RPM tests, also runnable with unittest on preloaded Rocky (no pytest)."""
from __future__ import annotations

import copy
import importlib.util
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "security_plan", ROOT / "roles/rocky_security_baseline/files/plan.py"
)
planner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(planner)


def row(name, *, required=True, floor="0:1.0-10", target="0:1.0-11"):
    return dict(name=name, arch="x86_64", required=required, floor=floor,
                target=target, advisories=["RLSA-2026:12345"])


def baseline():
    return dict(id="example-10.2", assessed_on="2026-10-24", releasever="10.2",
                packages=[row("kernel-core"), row("kernel-modules-core"),
                          row("podman", floor="7:5.8.2-11.el10_2", target="7:5.8.2-11.el10_2"),
                          row("optional", required=False)])


@unittest.skipUnless(importlib.util.find_spec("rpm"), "requires native RPM Python bindings")
class NativePlannerTests(unittest.TestCase):
    def setUp(self):
        self.baseline = baseline()
        self.rows = self.baseline["packages"]
        self.pin = planner.spec(self.rows[2])
        self.installed = {(r["name"], r["arch"]): [r["target"]] for r in self.rows}
        self.available = copy.deepcopy(self.installed)

    def validate(self):
        return planner.validate(self.baseline, [], self.pin)

    def plan(self, running="1.0-11.x86_64"):
        return planner.plan(self.rows, self.installed, self.available, running)

    def test_native_epoch_numeric_tilde_and_caret(self):
        for older, newer in [("0:1.0-9", "0:1.0-10"), ("0:99-1", "1:1-1"),
                             ("0:1.0~rc1-1", "0:1.0-1"), ("0:1.0-1", "0:1.0^git1-1")]:
            with self.subTest(older=older):
                self.assertLess(planner.compare(older, newer), 0)

    def test_valid_schema(self):
        self.assertEqual(self.validate(), self.rows)

    def test_invalid_schema_matrix(self):
        mutations = [lambda b: b.update(releasever="10.1"),
                     lambda b: b["packages"].append(copy.deepcopy(b["packages"][0])),
                     lambda b: b["packages"][0].update(target="0:1.0-9"),
                     lambda b: b["packages"][0].update(target="1.0-11"),
                     lambda b: b["packages"][0].update(name="kernel*"),
                     lambda b: b["packages"][0].update(required="true"),
                     lambda b: b["packages"][0].update(arch="aarch64"),
                     lambda b: b["packages"][2].update(arch="noarch"),
                     lambda b: b["packages"][0].update(required=False),
                     lambda b: b["packages"][1].update(target="0:1.0-12"),
                     lambda b: b["packages"].append(row("kernel-debug-core")),
                     lambda b: b.update(extra="reboot"),
                     lambda b: b.update(assessed_on="not-a-date")]
        for mutate in mutations:
            self.baseline = baseline()
            mutate(self.baseline)
            with self.subTest(baseline=self.baseline), self.assertRaises(planner.BaselineError):
                self.validate()

    def test_persisted_pin_must_match(self):
        self.pin = "podman-7:5.8.2-5.el10_2.x86_64"
        with self.assertRaisesRegex(planner.BaselineError, "persisted Podman"):
            self.validate()

    def test_required_role_packages_cannot_be_omitted(self):
        with self.assertRaisesRegex(planner.BaselineError, "missing required"):
            planner.validate(self.baseline, ["curl"], self.pin)

    def test_optional_absent_is_not_installed(self):
        del self.installed[("optional", "x86_64")]
        del self.available[("optional", "x86_64")]
        self.assertEqual(self.plan()["optional_absent"], ["optional"])
        self.assertEqual(self.plan()["packages"], [])

    def test_required_absent_installs_fixed_target(self):
        del self.installed[("kernel-core", "x86_64")]
        self.assertEqual(self.plan()["packages"], ["kernel-core-0:1.0-11.x86_64"])

    def test_installed_below_floor_remediates_to_target(self):
        self.installed[("optional", "x86_64")] = ["0:1.0-9"]
        self.assertEqual(self.plan()["packages"], ["optional-0:1.0-11.x86_64"])

    def test_podman_prefixed_package_is_not_swallowed_by_exact_owner(self):
        self.rows.append(row("podman-remote", required=False))
        self.installed[("podman-remote", "x86_64")] = ["0:1.0-9"]
        self.available[("podman-remote", "x86_64")] = ["0:1.0-11"]
        self.assertEqual(self.plan()["packages"], ["podman-remote-0:1.0-11.x86_64"])

    def test_floor_and_newer_installed_do_not_downgrade(self):
        for version in ("0:1.0-10", "0:1.0-12", "1:0.1-1"):
            self.installed[("optional", "x86_64")] = [version]
            self.assertEqual(self.plan()["packages"], [])

    def test_newer_podman_rejects_rather_than_downgrades_or_relocks(self):
        self.installed[("podman", "x86_64")] = ["7:5.8.2-12.el10_2"]
        with self.assertRaisesRegex(planner.BaselineError, "newer Podman"):
            self.plan()

    def test_duplicate_installed_podman_fails(self):
        self.installed[("podman", "x86_64")].append("7:5.8.2-5.el10_2")
        with self.assertRaisesRegex(planner.BaselineError, "ambiguous installed"):
            self.plan()

    def test_unavailable_target_fails(self):
        self.installed[("optional", "x86_64")] = ["0:1.0-9"]
        self.available[("optional", "x86_64")] = ["0:1.0-12"]
        with self.assertRaisesRegex(planner.BaselineError, "target unavailable"):
            self.plan()

    def test_unexpected_installed_arch_fails(self):
        self.installed[("optional", "i686")] = ["0:1.0-9"]
        with self.assertRaisesRegex(planner.BaselineError, "architecture"):
            self.plan()

    def test_debug_does_not_satisfy_normal_kernel(self):
        self.installed[("kernel-core", "x86_64")] = ["0:1.0-9"]
        self.installed[("kernel-debug-core", "x86_64")] = ["0:1.0-11"]
        result = self.plan("1.0-11.x86_64+debug")
        self.assertIn("kernel-core-0:1.0-11.x86_64", result["packages"])
        self.assertTrue(result["kernel_activation_pending"])

    def test_installed_fixed_is_not_running_fixed(self):
        self.installed[("kernel-core", "x86_64")].append("0:1.0-9")
        result = self.plan("1.0-9.x86_64")
        self.assertEqual(result["packages"], [])
        self.assertTrue(result["kernel_activation_pending"])
        self.assertFalse(self.plan()["kernel_activation_pending"])

    def test_bad_selected_default_is_reported_even_when_running_fixed_and_no_actions(self):
        result = planner.plan(self.rows, self.installed, self.available, '1.0-11.x86_64',
                              '/boot/vmlinuz-1.0-9.x86_64')
        self.assertEqual(result['packages'], [])
        self.assertTrue(result['running_normal_kernel_meets_floor'])
        self.assertFalse(result['selected_boot_kernel_meets_floor'])
        self.assertFalse(result['selected_boot_kernel_matches_desired'])
        self.assertEqual(result['desired_boot_kernel'], '/boot/vmlinuz-1.0-11.x86_64')

    def test_normal_boot_choice_requires_matching_fixed_core_and_modules(self):
        self.installed[('kernel-modules-core', 'x86_64')] = ['0:1.0-10']
        result = self.plan()
        self.assertEqual(result['packages'], ['kernel-modules-core-0:1.0-11.x86_64'])
        self.assertFalse(result['desired_normal_kernel_installed'])
        self.assertFalse(result['running_normal_kernel_meets_floor'])
        self.installed[('kernel-core', 'x86_64')] = ['0:1.0-12']
        with self.assertRaisesRegex(planner.BaselineError, 'unmatched newer normal'):
            self.plan()

    def test_newer_complete_normal_pair_is_preserved_and_selected_natively(self):
        for name in ('kernel-core', 'kernel-modules-core'):
            self.installed[(name, 'x86_64')] += ['0:1.0-12', '0:1.0-9']
        self.installed[('kernel-debug-core', 'x86_64')] = ['0:1.0-99']
        result = self.plan()
        self.assertEqual(result['packages'], [])
        self.assertEqual(result['desired_kernel_evr'], '0:1.0-12')
        self.assertTrue(result['running_normal_kernel_meets_floor'])
        self.assertTrue(result['kernel_activation_pending'])

    def test_fresh_and_existing_converge_to_zero_change_model(self):
        for fresh in (True, False):
            self.installed = {} if fresh else {
                (r["name"], r["arch"]): ["0:0.1-1"] for r in self.rows
            }
            first = self.plan()
            self.assertTrue(first["packages"])
            self.assertTrue(first["podman_change"])
            for r in self.rows:
                if r["required"] or (r["name"], r["arch"]) in self.installed:
                    self.installed.setdefault((r["name"], r["arch"]), []).insert(0, r["target"])
            # Non-installonly Podman replaces its prior EVR.
            self.installed[("podman", "x86_64")] = [self.rows[2]["target"]]
            second = self.plan()
            self.assertEqual(second["packages"], [])
            self.assertFalse(second["podman_change"])

    def test_native_reader_uses_cache_only_and_rejects_unsafe_sources_before_sack(self):
        calls = []

        class Query:
            def installed(inner):
                return inner

            def available(inner):
                return inner

            def filter(inner, name):
                return [SimpleNamespace(name=r['name'], arch=r['arch'], epoch=planner.evr(r['target'])[0],
                        version=planner.evr(r['target'])[1], release=planner.evr(r['target'])[2])
                        for r in self.rows if r['name'] in name]

        class Base:
            def __enter__(inner):
                return inner

            def __exit__(inner, *args):
                calls.append('close')

            def read_all_repos(inner):
                calls.append('repos')

            def fill_sack(inner, load_system_repo):
                assert load_system_repo is True and inner.conf.cacheonly is True
                calls.append('sack')

        base = Base()
        base.conf = SimpleNamespace(read=lambda: calls.append('read'), installroot='/', varsdir=[],
                                    releasever='10.2', installonly_limit=3, substitutions=SimpleNamespace(
                                        update_from_etc=lambda *args: calls.append('vars')))
        repo = SimpleNamespace(sslverify=True, gpgcheck=True, skip_if_unavailable=False)
        base.repos = SimpleNamespace(iter_enabled=lambda: [repo])
        base.sack = SimpleNamespace(query=Query)
        with (patch.dict(sys.modules, dnf=SimpleNamespace(Base=lambda: base)),
              patch.object(planner.subprocess, 'run', return_value=SimpleNamespace(stdout='/boot/vmlinuz-1.0-11.x86_64')),
              patch.object(planner, 'protected_text', side_effect=lambda path: '[main]\n' if path.endswith('dnf.conf') else None),
              patch.object(planner, 'preview', return_value={})):
            self.assertEqual(planner.observe(self.rows)['packages'], [])
            self.assertEqual(calls, ['read', 'vars', 'repos', 'sack', 'close'])
            for field, value in [('sslverify', False), ('gpgcheck', False), ('skip_if_unavailable', True)]:
                calls.clear()
                original = getattr(repo, field)
                setattr(repo, field, value)
                with self.subTest(field=field), self.assertRaises(planner.BaselineError):
                    planner.observe(self.rows)
                self.assertNotIn('sack', calls)
                setattr(repo, field, original)
            calls.clear()
            base.conf.releasever = '10'
            with self.assertRaisesRegex(planner.BaselineError, 'releasever'):
                planner.observe(self.rows)
            self.assertNotIn('repos', calls)


class KernelPolicyTests(unittest.TestCase):
    def test_ordinary_and_missing_policy_are_admitted_for_convergence(self):
        self.assertEqual(planner.kernel_policy(None), {})
        for value in ('yes', 'no'):
            self.assertEqual(planner.kernel_policy(f'UPDATEDEFAULT="{value}"\nDEFAULTKERNEL=kernel-core\n'),
                             {'UPDATEDEFAULT': value, 'DEFAULTKERNEL': 'kernel-core'})

    def test_custom_shell_and_duplicate_policy_are_rejected(self):
        for config in ('UPDATEDEFAULT=no\nUPDATEDEFAULT=yes', 'export UPDATEDEFAULT=yes',
                       'UNKNOWN=value', 'UPDATEDEFAULT=$(reboot)'):
            with self.subTest(config=config), self.assertRaises(planner.BaselineError):
                planner.kernel_policy(config)


if __name__ == "__main__":
    unittest.main()
