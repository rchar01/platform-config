"""Real DNF/libsolv resolution over disposable, unsigned metadata-only RPMs.

The cached test image lacks the vendor versionlock plugin. Its plugin I/O adapter
below uses native DNF filtering and config parsing; it is not vendor-plugin or
Rocky 10.2 scriptlet/boot qualification. No package transaction is executed by
the production preview. Fixture setup touches only a temporary RPM database.
"""
from __future__ import annotations

import importlib.util
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_rocky_security_baseline_native import planner, row


PLUGIN = '''
import dnf
import dnf.subject
import hawkey
from pathlib import Path

class VersionLock(dnf.Plugin):
    name = 'versionlock'

    def config(self):
        self.path = self.read_config(self.base.conf).get('main', 'locklist')

    def sack(self):
        for line in Path(self.path).read_text().splitlines():
            if not line.strip() or line.startswith('#'):
                continue
            subject = dnf.subject.Subject(line)
            nevra, = subject.get_nevra_possibilities(forms=[hawkey.FORM_NEVRA])
            allowed = subject.get_best_query(self.base.sack, with_provides=False)
            excluded = self.base.sack.query().available().filter(name=nevra.name).difference(allowed)
            self.base.sack.add_excludes(excluded)
'''


@unittest.skipUnless(importlib.util.find_spec('dnf'), 'requires native DNF/RPM bindings')
class NativeSolverTests(unittest.TestCase):
    def setUp(self):
        import dnf
        import rpm

        self.rpm = rpm
        self.real_base = dnf.Base
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        rpm.addMacro('_dbpath', str(self.root / 'rpmdb'))
        self.addCleanup(rpm.delMacro, '_dbpath')
        self.ts = rpm.TransactionSet()
        self.ts.initDB()
        self.ts.setVSFlags(rpm._RPMVSF_NOSIGNATURES | rpm._RPMVSF_NODIGESTS)
        self.ts.setVfyFlags(rpm._RPMVSF_NOSIGNATURES | rpm._RPMVSF_NODIGESTS)
        self.ts.setVfyLevel(0)
        self.ts.setFlags(rpm.RPMTRANS_FLAG_JUSTDB | rpm.RPMTRANS_FLAG_NOSCRIPTS)
        self.plugin_dir = self.root / 'plugins'
        self.plugin_dir.mkdir()
        (self.plugin_dir / 'versionlock.py').write_text(PLUGIN)
        self.empty_plugins = self.root / 'no-plugins'
        self.empty_plugins.mkdir()
        self.config_dir = self.root / 'config'
        self.config_dir.mkdir()
        (self.config_dir / 'versionlock.conf').write_text(
            '[main]\nenabled=1\nlocklist=/etc/dnf/plugins/versionlock.list\n')
        self.use_plugin = True
        self.active_lock = self.root / 'active.list'
        self.active_lock.write_text('# unrelated rule\nfixture-lib-0:2-1.x86_64\npodman-7:1-1.x86_64\n')
        self.available = []
        self.preview_roots = []

    def rpm_file(self, name, version, *, epoch=0, requires=(), obsoletes=(), kernel=False):
        rpm = self.rpm
        header = rpm.hdr()
        values = dict(name=name, version=version, release='1', epoch=epoch,
                      arch='x86_64', os='linux', summary='solver fixture',
                      description='metadata only', license='MIT', buildtime=1, size=0,
                      providename=[name], provideversion=[f'{epoch}:{version}-1'],
                      provideflags=[rpm.RPMSENSE_EQUAL])
        if kernel:
            values['providename'].append('installonlypkg(kernel)')
            values['provideversion'].append('')
            values['provideflags'].append(0)
        for prefix, requirements in [('require', requires), ('obsolete', obsoletes)]:
            if requirements:
                values[prefix + 'name'] = [r[0] for r in requirements]
                values[prefix + 'version'] = [r[1] for r in requirements]
                values[prefix + 'flags'] = [r[2] for r in requirements]
        for key, value in values.items():
            header[key] = value
        magic = bytes.fromhex('8eade80100000000')
        lead = struct.pack('>4sBBHH66sHH16s', bytes.fromhex('edabeedb'), 3, 0, 0, 1, b'fixture', 1, 5, b'')
        signature = magic + struct.pack('>7I', 1, 4, 1000, 4, 0, 1, len(header.unload()) + 8)
        path = self.root / f'{name}-{epoch}-{version}.rpm'
        path.write_bytes(lead + signature + bytes((-len(signature)) % 8) + magic + header.unload())
        return path

    def install_fixture(self, *args, **kwargs):
        upgrade = kwargs.pop('_upgrade', False)
        path = self.rpm_file(*args, **kwargs)
        with path.open('rb') as stream:
            header = self.ts.hdrFromFdno(stream.fileno())
        self.ts.addInstall(header, str(path), 'u' if upgrade else 'i')
        fds = []

        def callback(reason, amount, total, key, data):
            if reason == self.rpm.RPMCALLBACK_INST_OPEN_FILE:
                fds.append(os.open(key, os.O_RDONLY))
                return fds[-1]
            if reason == self.rpm.RPMCALLBACK_INST_CLOSE_FILE:
                os.close(fds.pop())
            return 0

        self.assertIsNone(self.ts.run(callback, None))
        self.ts.clear()
        self.ts.closeDB()

    def available_fixture(self, *args, **kwargs):
        self.available.append(str(self.rpm_file(*args, **kwargs)))

    def factory(self):
        base = self.real_base()
        base.conf.cachedir = str(self.root / 'cache')
        base.conf.persistdir = str(self.root / 'persist')
        base.conf.pluginpath = [str(self.plugin_dir if self.use_plugin else self.empty_plugins)]
        base.conf.pluginconfpath = [str(self.config_dir)]
        base.conf.installonlypkgs = ['installonlypkg(kernel)']
        base.conf.substitutions['releasever'] = '10.2'
        fill = base.fill_sack

        def local_sack(**kwargs):
            self.preview_roots.append(Path(base.conf.persistdir))
            self.assertFalse(base.conf.install_weak_deps)
            self.assertEqual(base.conf.installonly_limit, 0)
            fill(load_system_repo=True, load_available_repos=False)
            base.add_remote_rpms(self.available)
            base._plugins.run_sack()

        base.fill_sack = local_sack
        # No live transaction/download is permitted in a solver preview.
        base.do_transaction = lambda *a, **k: self.fail('preview executed transaction')
        base.download_packages = lambda *a, **k: self.fail('preview downloaded packages')
        return base

    def setup_packages(self, *, provider=True):
        self.install_fixture('podman', '1', epoch=7)
        self.install_fixture('fixture-lib', '1')
        if provider:
            self.install_fixture('python3-dnf-plugin-versionlock', '1')
        self.available_fixture('podman', '1', epoch=7)
        self.available_fixture('podman', '2', epoch=7,
                               requires=[('fixture-lib', '2-1', self.rpm.RPMSENSE_GREATER | self.rpm.RPMSENSE_EQUAL)])
        self.available_fixture('fixture-lib', '1')
        self.available_fixture('fixture-lib', '2')
        self.available_fixture('python3-dnf-plugin-versionlock', '1')

    def test_proposed_lock_really_resolves_target_and_dependencies_without_changing_old_lock(self):
        import dnf

        self.setup_packages()
        original = self.active_lock.read_bytes()
        with patch('dnf.Base', self.factory):
            with planner.solver_base(original.decode(), provider_installed=True) as base:
                with self.assertRaises((dnf.exceptions.MarkingError, dnf.exceptions.DepsolveError)):
                    planner.resolve_specs(base, ['podman-7:2-1.x86_64'])
            proposed = planner.proposed_lock(original.decode(), 'podman-7:2-1.x86_64')
            self.assertIn('fixture-lib-0:2-1.x86_64\n', proposed)
            with planner.solver_base(proposed, provider_installed=True) as base:
                result = planner.resolve_specs(base, ['podman-7:2-1.x86_64'])
                self.assertEqual(result['install'], ['fixture-lib-0:2-1.x86_64', 'podman-7:2-1.x86_64'])
        self.assertEqual(self.active_lock.read_bytes(), original)
        self.assertTrue(all(not p.exists() for p in self.preview_roots))
        self.install_fixture('fixture-lib', '2', _upgrade=True)
        self.install_fixture('podman', '2', epoch=7, _upgrade=True)
        with patch('dnf.Base', self.factory), planner.solver_base(proposed, provider_installed=True) as base:
            self.assertEqual(planner.resolve_specs(base, ['podman-7:2-1.x86_64']), {'install': [], 'replace': []})

    def test_unrelated_lock_conflict_is_not_bypassed(self):
        import dnf

        self.setup_packages()
        self.active_lock.write_text('fixture-lib-0:1-1.x86_64\npodman-7:1-1.x86_64\n')
        original = self.active_lock.read_bytes()
        with patch('dnf.Base', self.factory), planner.solver_base(
                planner.proposed_lock(original.decode(), 'podman-7:2-1.x86_64'), provider_installed=True) as base:
            with self.assertRaises(dnf.exceptions.DepsolveError):
                planner.resolve_specs(base, ['podman-7:2-1.x86_64'])
        self.assertEqual(self.active_lock.read_bytes(), original)
        self.assertTrue(all(not p.exists() for p in self.preview_roots))

    def test_native_downgrade_and_obsoleting_erasure_are_rejected(self):
        self.install_fixture('fixture-lib', '2')
        self.available_fixture('fixture-lib', '1')
        self.available_fixture('replacement', '1', obsoletes=[('fixture-lib', '', 0)])
        for value, message in [('fixture-lib-0:1-1.x86_64', 'downgrade'),
                               ('replacement-0:1-1.x86_64', 'erase')]:
            with self.subTest(value=value), patch('dnf.Base', self.factory), planner.solver_base(
                    '', provider_installed=True) as base:
                with self.assertRaisesRegex(planner.BaselineError, message):
                    planner.resolve_specs(base, [value])

    def test_native_solver_retains_fallback_kernels(self):
        for version in ('1', '2', '3'):
            self.install_fixture('kernel-core', version, kernel=True)
        self.available_fixture('kernel-core', '4', kernel=True)
        with patch('dnf.Base', self.factory), planner.solver_base('', provider_installed=True) as base:
            result = planner.resolve_specs(base, ['kernel-core-0:4-1.x86_64'])
            self.assertEqual(result, {'install': ['kernel-core-0:4-1.x86_64'], 'replace': []})

    def test_fresh_provider_bootstrap_is_resolved_without_ignoring_retained_locks(self):
        self.use_plugin = False
        self.setup_packages(provider=False)
        rows = [row('podman', floor='7:2-1', target='7:2-1'),
                row('python3-dnf-plugin-versionlock', floor='0:1-1', target='0:1-1')]
        result = {'packages': ['python3-dnf-plugin-versionlock-0:1-1.x86_64']}
        with patch('dnf.Base', self.factory):
            preview = planner.preview(rows, result, {}, '')
            self.assertEqual(preview['provider']['install'], ['python3-dnf-plugin-versionlock-0:1-1.x86_64'])
            self.assertIn('fixture-lib-0:2-1.x86_64', preview['batch']['install'])
            self.assertEqual(preview['versionlock_plugin'], 'after-provider-bootstrap')
            with self.assertRaisesRegex(planner.BaselineError, 'without its installed provider'):
                planner.preview(rows, result, {}, 'unrelated-0:1-1.x86_64\n')
        self.install_fixture('python3-dnf-plugin-versionlock', '1')
        self.use_plugin = True
        with patch('dnf.Base', self.factory):
            preview = planner.preview(rows, result, {('python3-dnf-plugin-versionlock', 'x86_64'): ['0:1-1']}, '')
            self.assertEqual(preview['versionlock_plugin'], 'installed')
            self.assertEqual(preview['provider']['install'], [])
            self.assertIn('podman-7:2-1.x86_64', preview['batch']['install'])

    def test_disabled_plugin_and_custom_lock_path_fail_before_resolution(self):
        for content in ('[main]\nenabled=0\n', '[main]\nlocklist=/custom.list\n'):
            (self.config_dir / 'versionlock.conf').write_text(content)
            with patch('dnf.Base', self.factory), self.assertRaisesRegex(planner.BaselineError, 'enabled versionlock'):
                with planner.solver_base('', provider_installed=True):
                    self.fail('unsafe plugin reached resolver')
        self.assertEqual(self.preview_roots, [])


if __name__ == '__main__':
    unittest.main()
