"""Exercise the shipped collector against the DNF/RPM API boundary, offline."""
import configparser
import importlib.util
import json
from pathlib import Path
import stat
import sys
import time
from types import SimpleNamespace

import pytest
import yaml


PIN = 'podman-0:5.8.2-1.el10.x86_64'
POLICY = {'baseos': dict(baseurl=['https://packages.example.test/10/baseos'],
    gpgkey=['file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10'], gpgcheck=True,
    repo_gpgcheck=False, metalink=None, mirrorlist=None)}


@pytest.fixture
def helper(repo_root):
    spec = importlib.util.spec_from_file_location('host_qualify',
        repo_root / 'roles/monitoring_etcd/files/host-qualify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def inputs(repo_root):
    return dict(operation='qualify', policy=POLICY, releasever='10.2', podman_nevra=PIN,
        kernel_packages=['kmod'], policy_source=(repo_root /
            'roles/rocky_repository_policy/files/platform-rocky-repository-policy').read_text())


def package(name, version='1', release='1', arch='x86_64'):
    return SimpleNamespace(name=name, epoch='0', version=version, release=release, arch=arch)


class Query(list):
    def installed(self):
        return Query(p for p in self if getattr(p, 'installed', False))

    def available(self):
        return Query(p for p in self if not getattr(p, 'installed', False))


@pytest.fixture
def native(helper, inputs, tmp_path, monkeypatch):
    state = SimpleNamespace(events=[], bases=[], installed=[], missing=None, omit=None,
        failure=None, policy_drift=False, release='10.2', loaded=True, disabled=False,
        lockpath=helper.LOCK, lock='', extra_added=[], extra_removed=[], weak=True,
        installonly_limit=3, skip=False, repository_cache_escape=False)

    class Conf:
        def __init__(self):
            self.installroot = '/'
            self.arch = 'x86_64'
            self.plugins = True
            self.cacheonly = False
            self.debug_solver = False
            self.destdir = None
            self.downloadonly = False
            self.reposdir = ['/etc/yum.repos.d']
            self.pluginconfpath = ['/etc/dnf/plugins']
            self.pluginpath = [str(tmp_path / 'plugins')]
            self.varsdir = ['/etc/dnf/vars', '/etc/yum/vars']
            self.releasever = state.release
            self.substitutions = SimpleNamespace(update_from_etc=lambda *args: None)
            self.install_weak_deps = state.weak
            self.installonly_limit = state.installonly_limit
            self.installonlypkgs = ['kernel']
            self.excludepkgs = ['unrelated-package']
            self.disable_excludes = []
            self.sslverify = self.gpgcheck = True
            self.skip_broken = self.gpgkey_dns_verification = False
            self.tsflags = []

        def read(self, path):
            assert path == '/etc/dnf/dnf.conf'
            for key in ('cachedir', 'system_cachedir', 'persistdir', 'logdir'):
                assert Path(getattr(self, key)).is_relative_to(tmp_path)

    class Plugin:
        @classmethod
        def read_config(cls, conf):
            result = configparser.ConfigParser()
            result.read_dict({'main': {'enabled': str(not state.disabled), 'locklist': state.lockpath}})
            for directory in conf.pluginconfpath[1:]:
                result.read(str(Path(directory) / 'versionlock.conf'))
            return result

    class Base:
        def __init__(self, conf):
            self.conf = conf
            self._plugins = SimpleNamespace(plugins=[])
            self.repos = SimpleNamespace(iter_enabled=lambda: iter(self.repo_list))
            self.repo_list = []
            self.goals = []
            state.bases.append(self)
            state.events.append('base')
            available = [package(name) for name in [helper.PROVIDER] + helper.TOOLING + ['kmod']]
            available.append(package('podman', '5.8.2', '1.el10'))
            self.available = [p for p in available if p.name != state.missing]
            for p in state.installed:
                p.installed = True
            self.sack = SimpleNamespace(query=lambda: Query(state.installed + self.available))

        def init_plugins(self):
            state.events.append('plugins')
            if any(p.name == helper.PROVIDER for p in state.installed) and state.loaded:
                self._plugins.plugins = [SimpleNamespace(name='versionlock', locking_enabled=lambda: True,
                    read_config=Plugin.read_config)]

        def pre_configure_plugins(self):
            state.events.append('pre-configure')

        def read_all_repos(self):
            state.events.append('repos')
            record = dict(POLICY['baseos'])
            if state.policy_drift:
                record['baseurl'] = ['https://unexpected.example.test/']
            computed_cache = ('/var/cache/dnf/baseos-test' if state.repository_cache_escape
                else str(Path(self.conf.cachedir) / 'baseos-test'))
            # DNF 4.20 RepoConf exposes basecachedir, not cachedir; the actual
            # per-repository path belongs to its native libdnf Repo object.
            self.repo_list = [SimpleNamespace(id='baseos', **record, sslverify=True,
                skip_if_unavailable=state.skip, proxy_sslverify=True, basecachedir=self.conf.cachedir,
                _repo=SimpleNamespace(getCachedir=lambda: computed_cache))]

        def configure_plugins(self):
            state.events.append('configure')

        def fill_sack(self, *, load_system_repo):
            assert load_system_repo is True
            state.events.append('metadata')
            assert self.conf.install_weak_deps is True
            assert self.conf.installonly_limit == state.installonly_limit
            assert self.conf.excludepkgs == ['unrelated-package']
            if state.failure == 'metadata':
                raise RuntimeError('PRIVATE_NATIVE_REPOSITORY_URL')

        def install(self, goal, *, strict):
            assert strict is True
            state.events.append('install:' + goal)
            self.goals.append(goal)

        def resolve(self, *, allow_erasing):
            assert allow_erasing is False
            state.events.append('resolve')
            if state.failure == 'solver':
                raise RuntimeError('PRIVATE_NATIVE_SOLVER_DIAGNOSTICS')
            added = []
            for goal in self.goals:
                name = 'podman' if goal == PIN else goal
                if name == state.omit:
                    continue
                matches = [p for p in self.available if p.name == name]
                if not matches:
                    raise RuntimeError('PRIVATE_UNAVAILABLE')
                if not any(p.name == name for p in state.installed):
                    added.extend(matches)
            self.transaction = SimpleNamespace(install_set=added + state.extra_added,
                remove_set=state.extra_removed)

        def close(self):
            state.events.append('close')

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    class TransactionSet:
        def __init__(self, root):
            assert root == '/'

        def dbMatch(self, tag, name):
            assert tag == 'name'
            return [p for p in state.installed if p.name == name]

        def closeDB(self):
            pass

    dnf = SimpleNamespace(VERSION='4.20.0', conf=SimpleNamespace(Conf=Conf), Base=Base,
        Plugin=Plugin, const=SimpleNamespace(PLUGINPATH=str(tmp_path / 'plugins')),
        rpm=SimpleNamespace(detect_releasever=lambda root: state.release))
    monkeypatch.setitem(sys.modules, 'dnf', dnf)
    comparisons = []
    def label_compare(left, right):
        comparisons.append((left, right))
        # Test sentinel ordering deliberately differs from lexical ordering.
        def key(evr):
            return tuple(int(x) for x in evr[1].split('.'))
        return (key(left) > key(right)) - (key(left) < key(right))
    monkeypatch.setitem(sys.modules, 'rpm', SimpleNamespace(TransactionSet=TransactionSet,
        labelCompare=label_compare))
    monkeypatch.setattr(helper, 'configuration_files', lambda: state.lock)
    monkeypatch.setattr(helper, 'protected', lambda path, **kwargs: Path(path))
    return state, comparisons


def test_missing_provider_resolves_separate_provider_then_complete_exact_batch(helper, inputs, native, tmp_path):
    state, _ = native
    result = helper.qualify(inputs, tmp_path)
    assert result['versionlock_plugin'] == 'provisional_missing_provider'
    assert result['host_preparation_authorized'] is False
    assert state.bases[0].goals == [helper.PROVIDER]
    assert set(state.bases[1].goals) == {helper.PROVIDER, PIN, 'kmod', *helper.TOOLING}
    assert state.events.count('metadata') == state.events.count('resolve') == 2
    for base in state.bases:
        assert base.conf.install_weak_deps is True
        assert base.conf.installonly_limit == 3


def test_installed_plugin_uses_proposed_lock_and_preserves_unrelated_locks(helper, inputs, native, tmp_path):
    state, _ = native
    state.installed = [package(helper.PROVIDER)]
    state.lock = '# reviewed\nother-0:2-1.*\n!podman-0:5.7.0-1.*\n'
    result = helper.qualify(inputs, tmp_path)
    assert result['versionlock_plugin'] == 'installed'
    assert len(state.bases) == 1 and helper.PROVIDER not in state.bases[0].goals
    lock = tmp_path / 'batch/plugin-config/versionlock.list'
    assert lock.read_text() == '# reviewed\nother-0:2-1.*\n' + PIN + '\n'
    assert lock.stat().st_mode & 0o777 == 0o600


def test_installed_exact_goals_are_retained_with_zero_package_predictions(helper, inputs, native, tmp_path):
    state, _ = native
    state.installed = [package(name) for name in [helper.PROVIDER] + helper.TOOLING + ['kmod']]
    state.installed.append(package('podman', '5.8.2', '1.el10'))
    result = helper.qualify(inputs, tmp_path)
    assert result['batch_install_count'] == result['batch_replace_count'] == result['provider_install_count'] == 0
    assert state.bases[0].goals == [PIN]


@pytest.mark.parametrize('field,value', [('lock', 'other-0:1-1.*\n'), ('disabled', True),
    ('lockpath', '/etc/elsewhere'), ('policy_drift', True), ('release', '10.1'), ('skip', True)])
def test_policy_lock_and_configuration_fail_before_any_metadata(helper, inputs, native, tmp_path, field, value):
    state, _ = native
    setattr(state, field, value)
    with pytest.raises(Exception):
        helper.qualify(inputs, tmp_path)
    assert 'metadata' not in state.events


def test_installed_provider_requires_loaded_plugin(helper, inputs, native, tmp_path):
    state, _ = native
    state.installed = [package(helper.PROVIDER)]
    state.loaded = False
    with pytest.raises(ValueError):
        helper.qualify(inputs, tmp_path)
    assert 'metadata' not in state.events


def test_admission_loads_native_plugins_and_policy_without_metadata(helper, inputs, native, tmp_path):
    inputs['operation'] = 'admit'
    state, _ = native
    assert helper.qualify(inputs, tmp_path) == dict(schema=1, qualification='admitted', stage='complete')
    assert 'configure' in state.events and 'metadata' not in state.events


def test_dnf420_repository_api_uses_computed_cache_without_cachedir_attribute(helper, inputs, native, tmp_path):
    inputs['operation'] = 'admit'
    state, _ = native
    assert helper.qualify(inputs, tmp_path)['qualification'] == 'admitted'
    repo = state.bases[0].repo_list[0]
    assert not hasattr(repo, 'cachedir')
    assert Path(repo._repo.getCachedir()).parent == Path(repo.basecachedir)


def test_computed_repository_cache_must_remain_inside_workspace(helper, inputs, native, tmp_path):
    state, _ = native
    state.repository_cache_escape = True
    with pytest.raises(ValueError):
        helper.qualify(inputs, tmp_path)
    assert 'metadata' not in state.events


@pytest.mark.parametrize('field,value', [('missing', 'podman'), ('missing', 'python3-dnf-plugin-versionlock'),
    ('omit', 'firewalld'), ('omit', 'podman'), ('failure', 'solver'), ('failure', 'metadata')])
def test_unavailable_pin_missing_projected_goal_and_native_failures(helper, inputs, native, tmp_path, field, value):
    state, _ = native
    setattr(state, field, value)
    with pytest.raises(Exception):
        helper.qualify(inputs, tmp_path)


@pytest.mark.parametrize('scenario', ['downgrade', 'erase', 'kernel'])
def test_projected_transaction_rejects_downgrades_erasures_and_fallback_removal(helper, inputs, native, tmp_path, scenario):
    state, comparisons = native
    state.installed = [package(helper.PROVIDER)]
    old = package('kernel-core' if scenario == 'kernel' else 'dependency', '10')
    state.installed.append(old)
    state.extra_removed = [old]
    if scenario != 'erase':
        state.extra_added = [package(old.name, '9' if scenario == 'downgrade' else '11')]
    with pytest.raises(ValueError):
        helper.qualify(inputs, tmp_path)
    if scenario != 'erase':
        assert comparisons  # The target RPM boundary, not string comparisons.


def test_bounded_native_failure_suppresses_diagnostics(helper, inputs, native, tmp_path, capfd):
    native[0].failure = 'metadata'
    result = helper.bounded(inputs, tmp_path, seconds=2)
    assert result == dict(schema=1, qualification='failed', stage='metadata')
    assert 'PRIVATE' not in ''.join(capfd.readouterr())


def test_native_wall_timeout_reaps_worker_before_cleanup(helper, inputs, tmp_path, monkeypatch):
    marker = tmp_path / 'late-write'
    def hung(*args):
        time.sleep(0.3)
        marker.write_text('not allowed after timeout')
    monkeypatch.setattr(helper, 'qualify', hung)
    assert helper.bounded(inputs, tmp_path, seconds=0.03)['stage'] == 'timeout'
    time.sleep(0.35)
    assert not marker.exists()


@pytest.mark.parametrize('outcome', ['complete', 'timeout', 'worker'])
def test_main_cleans_only_its_workspace_on_handled_exit(helper, inputs, tmp_path, monkeypatch, capsys, outcome):
    workspace = tmp_path / 'owned'
    retained = tmp_path / 'retained'
    retained.mkdir()
    monkeypatch.setattr(helper.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(helper.os, 'getegid', lambda: 0)
    monkeypatch.setattr(helper.signal, 'signal', lambda *args: None)
    def create(**kwargs):
        workspace.mkdir(mode=0o700)
        (workspace / 'cache').write_text('metadata')
        return str(workspace)
    monkeypatch.setattr(helper.tempfile, 'mkdtemp', create)
    monkeypatch.setattr(helper, 'bounded', lambda *args: helper.failure(outcome)
        if outcome != 'complete' else dict(schema=1, qualification='complete', stage='complete'))
    import io
    monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs)))
    assert helper.main() == (0 if outcome == 'complete' else 1)
    assert not workspace.exists() and retained.is_dir()
    assert json.loads(capsys.readouterr().out)['stage'] == outcome


def test_source_pin_and_fixed_package_goals_track_actual_preparation(helper, inputs, repo_root):
    helper.validate(inputs)
    tasks = yaml.safe_load((repo_root / 'roles/monitoring_etcd/tasks/host_prepare.yml').read_text())
    actual = next(t['ansible.builtin.package']['name'] for t in tasks if 'ansible.builtin.package' in t)
    assert actual == helper.TOOLING
    kernel = yaml.safe_load((repo_root / 'roles/container_runtime_kernel/defaults/main.yml').read_text())
    assert kernel['container_runtime_kernel_packages'] == inputs['kernel_packages']
    inputs['policy_source'] += '\n'
    with pytest.raises(ValueError):
        helper.validate(inputs)


@pytest.mark.parametrize('unsafe', ['symlink', 'writable', 'owner', 'hardlink', 'parent'])
def test_policy_and_lock_paths_reject_unsafe_metadata(helper, monkeypatch, unsafe):
    target = Path('/etc/dnf/plugins/versionlock.list')
    def metadata(path):
        info = dict(st_uid=0, st_gid=0, st_nlink=1,
            st_mode=(stat.S_IFREG | 0o644) if path == target else (stat.S_IFDIR | 0o755))
        if path == target:
            if unsafe == 'symlink':
                info['st_mode'] = stat.S_IFLNK | 0o777
            elif unsafe == 'writable':
                info['st_mode'] |= 0o020
            elif unsafe == 'owner':
                info['st_uid'] = 1000
            elif unsafe == 'hardlink':
                info['st_nlink'] = 2
        if unsafe == 'parent' and path == target.parent:
            info['st_mode'] = stat.S_IFLNK | 0o777
        return SimpleNamespace(**info)
    monkeypatch.setattr(Path, 'lstat', metadata)
    with pytest.raises(ValueError):
        helper.protected(target)


def test_configuration_scan_binds_stock_yum_aliases(helper, monkeypatch):
    yum, dnf = Path('/etc/yum'), Path('/etc/dnf')
    names = ('vars', 'protected.d')
    link = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0, st_gid=0, st_nlink=1)
    directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0, st_nlink=2)
    metadata = {path: directory for path in (Path('/'), Path('/etc'), yum, dnf, *(dnf / n for n in names))}
    targets = {yum / n: '../dnf/' + n for n in names}
    metadata.update(dict.fromkeys(targets, link))

    def lstat(path):
        if path not in metadata:
            raise FileNotFoundError
        return metadata[path]

    visited = []
    monkeypatch.setattr(Path, 'lstat', lstat)
    monkeypatch.setattr(helper.os, 'readlink', targets.__getitem__)
    monkeypatch.setattr(Path, 'iterdir', lambda path: visited.append(path) or [])
    monkeypatch.setattr(helper, 'text', lambda path, **kwargs: '[main]\n' if path == '/etc/dnf/dnf.conf' else '')
    assert helper.configuration_files() == ''
    assert set(visited) == {dnf / n for n in names}

    # Direct YUM directories and missing optional entries still use their own paths.
    del metadata[yum / 'vars']
    metadata[yum / 'protected.d'] = directory
    visited.clear()
    helper.configuration_files()
    assert set(visited) == {dnf / n for n in names} | {yum / 'protected.d'}

    # No resolution by equivalent spelling and no adoption of untrusted links or targets.
    alias, canonical = yum / 'vars', dnf / 'vars'
    for target, attrs, bad_path, bad_info in (
            ('/etc/dnf/vars', {}, None, None),
            ('../dnf/protected.d', {}, None, None),
            ('../dnf/vars', {'st_uid': 1000}, None, None),
            ('../dnf/vars', {'st_nlink': 2}, None, None),
            ('../dnf/vars', {}, canonical, None),
            ('../dnf/vars', {}, canonical, link),
            ('../dnf/vars', {}, yum, SimpleNamespace(**(vars(directory) | {'st_mode': stat.S_IFDIR | 0o777})))):
        with monkeypatch.context() as patch:
            patch.setitem(metadata, alias, SimpleNamespace(**(vars(link) | attrs)))
            patch.setitem(targets, alias, target)
            if bad_path is not None:
                if bad_info is None:
                    patch.delitem(metadata, bad_path)
                else:
                    patch.setitem(metadata, bad_path, bad_info)
            with pytest.raises(ValueError):
                helper.configuration_files()


def test_native_swallowed_plugin_diagnostics_are_fatal(helper):
    import logging
    record = logging.LogRecord('dnf', logging.ERROR, '', 0, 'PRIVATE_NATIVE', (), None)
    with pytest.raises(ValueError, match='native-diagnostic'):
        helper.NativeErrors().emit(record)
