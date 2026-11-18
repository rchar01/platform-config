"""Config-only DNF boundary. API shape checked against cached Rocky DNF 4.20.0.

In particular Repo has no cachedir; libdnf Repo.getCachedir owns that value.
Substitutions update releasever from first-line vars in configured directory order.
No fake metadata/plugin/solver method can silently succeed.
"""
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import time
from types import SimpleNamespace

import pytest


# Upstream dnf-plugins-core 4.7.0, etc/dnf/plugins/{copr,debuginfo-install}.conf.
# Copr bytes also match the published Rocky RPM and the rejected host digest.
COPR_CONFIG = '''[fedora]
hostname = copr.fedorainfracloud.org
protocol = https
port = 443

# To add another Copr hub, make a new section with its hostname, protocol and port.
# (protocol and port are optional and their default values are `https` and `443` respectively).
# [name-of-hub]
# hostname = hub-hostname
# protocol = https (optional)
# port = 443 (optional)
'''
DEBUGINFO_CONFIG = '[main]\nenabled=1\nautoupdate=0\n'


def report():
    return dict(schema=1, inspection='complete', stage='complete', dnf_version='4.20.0',
        scope='native_config_without_plugins', releasever='10.2', rpm_releasever='10',
        varsdir=['/etc/yum/vars', '/etc/dnf/vars'],
        releasever_variables=[dict(path=directory + '/' + name,
            present=directory == '/etc/dnf/vars' and name == 'releasever',
            value='10.2' if directory == '/etc/dnf/vars' and name == 'releasever' else None)
            for directory in ('/etc/yum/vars', '/etc/dnf/vars')
            for name in ('releasever', 'releasever_major', 'releasever_minor')],
        repositories={'baseos': dict(baseurl=[],
            mirrorlist='https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-10.2',
            metalink=None, gpgkey=['file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10'],
            gpgcheck=True, repo_gpgcheck=False, sslverify=True, proxy_sslverify=True,
            skip_if_unavailable=False, filters_present=False, filters_sha256='a' * 64)},
        settings=dict(gpgcheck=True, repo_gpgcheck=False, sslverify=True, proxy_sslverify=True,
            skip_if_unavailable=False, plugins_enabled=True, filters_present=False, filters_sha256='b' * 64),
        plugins=[dict(name='versionlock', config_sha256='c' * 64, code_sha256='d' * 64, configured_enabled=True)],
        versionlock=dict(present=True, nonempty=True, sha256='e' * 64), config_sha256=['f' * 64],
        host_preparation_authorized=False, plugin_execution='not_assessed', post_plugin_sources='not_assessed',
        fresh_metadata='not_assessed', package_solver='not_assessed', pinned_rpm_availability='not_assessed')


@pytest.fixture
def helper(repo_root):
    spec = importlib.util.spec_from_file_location('host_source_inspect',
        repo_root / 'roles/monitoring_etcd/files/host-source-inspect.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def inputs(repo_root):
    return dict(policy_source=(repo_root /
        'roles/rocky_repository_policy/files/platform-rocky-repository-policy').read_text())


@pytest.fixture
def native(helper, inputs, tmp_path, monkeypatch):
    state = SimpleNamespace(events=[], configs=[], bases=[], release='10', version='4.20.0',
        environment=helper.environment, configuration_files=helper.configuration_files,
        cache_escape=False, config_escape=False, fail=False, weak=False, drift=False,
        variables={'/etc/yum/vars': {'releasever': '10.1'}, '/etc/dnf/vars': {'releasever': '10.2'}},
        dirs=['/etc/yum/vars', '/etc/dnf/vars'])

    class Substitutions(dict):
        def update_from_etc(self, root, directories):
            assert root == '/'
            state.events.append('vars')
            for directory in directories:
                self.update(state.variables[directory])

    class Conf:
        def __init__(self):
            state.configs.append(self)
            self.substitutions = Substitutions()
            self.installroot = '/'
            self.arch = 'x86_64'
            self.config_file_path = '/etc/dnf/dnf.conf'
            self.plugins = True
            self.reposdir = ['/etc/yum.repos.d']
            self.varsdir = state.dirs
            self.pluginconfpath = ['/etc/dnf/plugins']
            self.pluginpath = ['/usr/lib/python3.12/site-packages/dnf-plugins']
            self.destdir = None
            self.downloadonly = self.debug_solver = self.cacheonly = False
            self.excludepkgs, self.includepkgs, self.disable_excludes = ['retained-filter'], [], []
            for key in helper.BOOLS:
                setattr(self, key, key in ('gpgcheck', 'sslverify', 'proxy_sslverify'))
            for key in ('proxy', 'proxy_username', 'proxy_password', 'username', 'password',
                        'sslclientcert', 'sslclientkey', 'sslcacert', 'proxy_sslcacert',
                        'proxy_sslclientcert', 'proxy_sslclientkey'):
                setattr(self, key, '')

        @property
        def releasever(self):
            return self.substitutions.get('releasever')

        @releasever.setter
        def releasever(self, value):
            self.substitutions['releasever'] = value

        def read(self, path):
            state.events.append('read')
            assert path == '/etc/dnf/dnf.conf'
            for key in helper.WRITE_PATHS:
                assert Path(getattr(self, key)) == tmp_path / key
            if state.config_escape:
                self.cachedir = '/var/cache/dnf'

    class Base:
        def __init__(self, conf):
            state.events.append('base')
            state.bases.append(self)
            self.conf = conf
            self.repos = {}

        def read_all_repos(self):
            state.events.append('repos')
            if state.fail:
                raise RuntimeError('PRIVATE_NATIVE')
            record = report()['repositories']['baseos'].copy()
            record.pop('filters_present')
            record.pop('filters_sha256')
            if state.weak:
                record.update(gpgcheck=False, sslverify=False, skip_if_unavailable=True)
            record['mirrorlist'] = record['mirrorlist'].replace('10.2', self.conf.releasever)
            cachedir = '/var/cache/dnf/escape' if state.cache_escape else str(tmp_path / 'cachedir/baseos-123')
            self.repos = {'baseos': SimpleNamespace(id='baseos', enabled=True, **record,
                excludepkgs=['native-filter'], includepkgs=[], basecachedir=self.conf.cachedir,
                _repo=SimpleNamespace(getCachedir=lambda: cachedir))}

        def close(self):
            state.events.append('close')

        def __getattr__(self, name):
            raise AssertionError('Forbidden native API: ' + name)

    def detect(root):
        assert root == '/'
        state.events.append('rpm-release')
        return state.release

    dnf = SimpleNamespace(VERSION=state.version, conf=SimpleNamespace(Conf=Conf), Base=Base,
        const=SimpleNamespace(PLUGINPATH='/usr/lib/python3.12/site-packages/dnf-plugins'),
        rpm=SimpleNamespace(detect_releasever=detect))
    monkeypatch.setitem(sys.modules, 'dnf', dnf)
    def configuration(pluginpath):
        assert pluginpath == dnf.const.PLUGINPATH
        helper.STAGE = 'configuration-files'
        state.events.append('snapshot')
        return dict(files={'/etc/dnf/dnf.conf': 'a' * 64}, ids=['baseos'],
            variables=copy.deepcopy(state.variables), plugins=report()['plugins'],
            versionlock=report()['versionlock'],
            **({'unexpected': True} if state.drift and state.events.count('snapshot') > 1 else {}))
    monkeypatch.setattr(helper, 'configuration_files', configuration)
    monkeypatch.setattr(helper, 'environment', lambda: None)
    monkeypatch.setattr(helper, 'text', lambda path, **kwargs: 'protected key')
    return state


def test_native_order_release_precedence_and_no_plugin_or_metadata_api(helper, inputs, native, tmp_path):
    result = helper.observe(inputs, tmp_path)
    assert native.events == ['snapshot', 'read', 'rpm-release', 'vars', 'base', 'repos', 'snapshot', 'close']
    assert result['rpm_releasever'] == '10' and result['releasever'] == '10.2'
    assert [item['value'] for item in result['releasever_variables'] if item['present']] == ['10.1', '10.2']
    assert result['plugin_execution'] == result['post_plugin_sources'] == 'not_assessed'
    assert result['settings']['filters_present'] is True
    assert result['repositories']['baseos']['filters_present'] is True
    assert not hasattr(native.bases[0].repos['baseos'], 'cachedir')


def test_reversed_native_vars_order_is_observed_not_guessed(helper, inputs, native, tmp_path):
    native.dirs.reverse()
    assert helper.observe(inputs, tmp_path)['releasever'] == '10.1'


def test_no_releasever_override_reports_rpm_major_not_os_minor(helper, inputs, native, tmp_path):
    native.variables = {directory: {} for directory in native.dirs}
    result = helper.observe(inputs, tmp_path)
    assert result['releasever'] == result['rpm_releasever'] == '10'
    assert all(item['present'] is False and item['value'] is None for item in result['releasever_variables'])


def test_weak_observed_booleans_are_reported_without_policy_agreement(helper, inputs, native, tmp_path):
    native.weak = True
    result = helper.observe(inputs, tmp_path)
    assert result['repositories']['baseos']['gpgcheck'] is False
    assert result['repositories']['baseos']['sslverify'] is False
    assert result['repositories']['baseos']['skip_if_unavailable'] is True
    assert result['host_preparation_authorized'] is False


@pytest.mark.parametrize('field', ['cache_escape', 'config_escape', 'drift', 'fail'])
def test_isolation_native_failures_and_configuration_drift_reject(helper, inputs, native, tmp_path, field):
    setattr(native, field, True)
    with pytest.raises(Exception):
        helper.observe(inputs, tmp_path)
    if field == 'config_escape':
        assert native.bases == []
    else:
        assert native.events[-1] == 'close'


def test_native_error_is_sanitized_and_worker_reaped(helper, inputs, native, tmp_path, capfd):
    native.fail = True
    assert helper.bounded(inputs, tmp_path) == helper.failure('native')
    assert 'PRIVATE_NATIVE' not in ''.join(capfd.readouterr())


def test_post_scan_drift_restores_observation_failure_stage(helper, inputs, native, tmp_path):
    native.drift = True
    assert helper.bounded(inputs, tmp_path) == dict(schema=1, inspection='failed', stage='observation')


def test_configuration_failure_stages_through_real_worker(helper, inputs, native,
        config_files, tmp_path, monkeypatch, capfd):
    # Restore real admission functions; only target filesystem/native APIs are doubled.
    monkeypatch.setattr(helper, 'environment', native.environment)
    monkeypatch.setattr(helper, 'configuration_files', native.configuration_files)
    original = copy.deepcopy(config_files)
    cases = [
        ('environment', None, None, {'PYTHONPATH': 'PRIVATE_NATIVE'}, None),
        ('environment', None, None, {'PYTHONPATH': ''}, None),
        ('environment', None, None, {'PYTHONDONTWRITEBYTECODE': '1'}, None),
        ('configuration-files', '/etc/dnf/dnf.conf', '[main]\ninclude=PRIVATE_NATIVE\n', {}, 'option-name'),
        ('configuration-files', '/etc/yum.repos.d/empty.repo', '', {}, 'ini-sections'),
        ('configuration-files', '/etc/yum.repos.d/comment.repo', '# PRIVATE_NATIVE\n', {}, 'ini-sections'),
        ('configuration-files', '/etc/yum.repos.d/bad.repo', '[PRIVATE_NATIVE\n', {}, 'ini-syntax'),
        ('plugin-layout', '/etc/dnf/plugins/unknown.d', None, {}, 'plugin-name'),
        ('plugin-config', '/etc/dnf/plugins/copr.conf', '[DEFAULT]\nenabled=1\n[fedora]\n', {}, 'plugin-sections'),
        ('plugin-config', '/etc/dnf/plugins/copr.conf', '[fedora]\n[fedora]\n', {}, 'ini-syntax'),
        ('plugin-config', '/etc/dnf/plugins/versionlock.conf', '[main]\n[extra]\n', {}, 'plugin-sections'),
        ('plugin-options', '/etc/dnf/plugins/versionlock.conf', '[main]\nenabled=1\nautoupdate=0\n', {}, 'plugin-options'),
        ('plugin-options', '/etc/dnf/plugins/versionlock.conf', '[main]\nfollow_obsoletes=maybe\n', {}, 'plugin-boolean'),
        ('plugin-options', '/etc/dnf/plugins/copr.conf', '[main]\nenabled=maybe\n[fedora]\n', {}, 'plugin-boolean'),
    ]
    for stage, path, content, environment, reason in cases:
        config_files.clear()
        config_files.update(original)
        if path:
            config_files[path] = content
        monkeypatch.setattr(os, 'environ', {'HOME': '/root'} | environment)
        result = helper.bounded(inputs, tmp_path)
        expected = dict(schema=1, inspection='failed', stage=stage)
        if reason:
            expected['diagnostic'] = dict(check=reason, scan='initial', path_sha256=helper.digest(path),
                file_sha256=helper.digest(content) if content is not None else None)
        assert result == expected
        # Exercise the actual pure controller entry for every new failure record.
        monkeypatch.setattr(sys, 'argv', ['observer', '--validate-output'])
        monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': result})))
        assert helper.main() == 1
        assert json.loads(capfd.readouterr().out) == expected
        assert 'PRIVATE_NATIVE' not in ''.join(capfd.readouterr())
        with pytest.raises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)


def test_dnf_and_native_configuration_stages(helper, inputs, native, tmp_path, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setitem(sys.modules, 'dnf', None)
        assert helper.bounded(inputs, tmp_path) == dict(schema=1, inspection='failed', stage='dnf')
    with monkeypatch.context() as patch:
        patch.setattr(sys.modules['dnf'], 'VERSION', 'unknown')
        assert helper.bounded(inputs, tmp_path) == dict(schema=1, inspection='failed', stage='dnf')
    native.config_escape = True
    assert helper.bounded(inputs, tmp_path) == dict(schema=1, inspection='failed', stage='native-configuration')


def test_failure_stage_disclosure_allowlist(helper, inputs, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['observer', '--validate-output'])
    for stage in sorted(helper.STAGES - {'complete'}):
        result = dict(schema=1, inspection='failed', stage=stage)
        monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': result})))
        assert helper.main() == 1
        assert json.loads(capsys.readouterr().out) == result
    for result in (dict(schema=1, inspection='failed', stage='PRIVATE_NATIVE'),
                   dict(schema=1, inspection='failed', stage='environment', raw='PRIVATE_NATIVE')):
        monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': result})))
        assert helper.main() == 1
        assert json.loads(capsys.readouterr().out) == helper.failure('input')


def test_final_scan_diagnostic_and_invalid_detail_rejection(helper, inputs, native, tmp_path, monkeypatch, capsys):
    snapshot = helper.configuration_files
    def configuration(path):
        value = snapshot(path)
        if native.events.count('snapshot') == 2:
            raise helper.FileRejection('ini-sections', '/etc/yum.repos.d/changed.repo', 'a' * 64)
        return value
    monkeypatch.setattr(helper, 'configuration_files', configuration)
    result = helper.bounded(inputs, tmp_path)
    assert result['diagnostic'] == dict(check='ini-sections', scan='final',
        path_sha256=helper.digest('/etc/yum.repos.d/changed.repo'), file_sha256='a' * 64)
    invalid = []
    for key, value in [('check', 'PRIVATE_NATIVE'), ('scan', 'PRIVATE_NATIVE'),
                       ('path_sha256', '/PRIVATE_NATIVE'), ('file_sha256', 'PRIVATE_NATIVE'),
                       ('raw', 'PRIVATE_NATIVE'), ('check', []), ('scan', True)]:
        record = copy.deepcopy(result)
        record['diagnostic'][key] = value
        invalid.append(record)
    record = copy.deepcopy(result)
    del record['diagnostic']['file_sha256']
    invalid.append(record)
    invalid.append(result | {'stage': 'native'})
    for record in invalid:
        monkeypatch.setattr(helper, 'observe', lambda *args: record)
        assert helper.bounded(inputs, tmp_path) == helper.failure('worker')
        monkeypatch.setattr(sys, 'argv', ['observer', '--validate-output'])
        monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': record})))
        assert helper.main() == 1
        assert json.loads(capsys.readouterr().out) == helper.failure('input')


def test_file_digest_uses_bytes_while_parser_keeps_universal_newlines(helper, tmp_path, monkeypatch):
    path = tmp_path / 'comment.repo'
    # Admission metadata is covered separately; this exercises real bounded I/O.
    monkeypatch.setattr(helper, 'protected', lambda value, **kwargs: value)
    monkeypatch.setattr(os, 'fstat', lambda fd: SimpleNamespace(
        st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_uid=0, st_gid=0))
    for raw in ('# PRIVATE_NATIVE\r\n', '\r\n' * (1024 * 1024)):
        path.write_bytes(raw.encode())
        hashes = {}
        assert helper.text(path, hashes=hashes) == raw.replace('\r\n', '\n')
        assert hashes[str(path)] == helper.digest(raw)
    path.write_bytes(b'\r\n' * (1024 * 1024 + 1))
    hashes = {}
    with pytest.raises(helper.FileRejection) as error:
        helper.text(path, hashes=hashes)
    assert error.value.detail['check'] == 'file-size'
    assert error.value.detail['file_sha256'] is None and hashes == {}


def test_timeout_stops_owned_worker_before_any_late_write(helper, inputs, tmp_path, monkeypatch):
    marker = tmp_path / 'late-write'
    def hung(*args):
        time.sleep(0.2)
        marker.write_text('unexpected')
    monkeypatch.setattr(helper, 'observe', hung)
    assert helper.bounded(inputs, tmp_path, seconds=0.02) == helper.failure('timeout')
    time.sleep(0.25)
    assert not marker.exists()
    with pytest.raises(ChildProcessError):
        os.waitpid(-1, os.WNOHANG)


def corruptions():
    cases = []
    for key, value in [('schema', True), ('host_preparation_authorized', 0), ('stage', 'PRIVATE_NATIVE'),
        ('fresh_metadata', True), ('plugin_execution', 'complete'), ('rpm_releasever', 'PRIVATE_NATIVE'),
        ('releasever', 10), ('repositories', []), ('plugins', {}), ('config_sha256', ['PRIVATE_NATIVE']),
        ('provider_install_count', 0)]:
        item = report()
        item[key] = value
        cases.append(item)
    for key, value in [('gpgcheck', 1), ('baseurl', 'https://example.test/'), ('skip_if_unavailable', 'false'),
        ('raw', 'PRIVATE_NATIVE'), ('filters_sha256', False), ('gpgkey', ['file:///tmp/PRIVATE_NATIVE']),
        ('mirrorlist', 'https://user:PRIVATE_NATIVE@example.test/path'),
        ('mirrorlist', 'https://example.test/path?token=PRIVATE_NATIVE'),
        ('mirrorlist', 'https://example.test/path?other=PRIVATE_NATIVE'),
        ('mirrorlist', 'https://example.test/path?repo=a%26token=PRIVATE_NATIVE'),
        ('mirrorlist', 'https://example.test/path?repo=x&repo=PRIVATE_NATIVE'),
        ('mirrorlist', 'https://example.test/path#PRIVATE_NATIVE'),
        ('mirrorlist', 'https://example.test/path\n'),
        ('mirrorlist', 'http://example.test/path'),
        ('mirrorlist', 'https://example.test/path?arch=' + 'a' * 129),
        ('mirrorlist', 'https://example.test:99999/path'),
        ('mirrorlist', 'https://example.test/../PRIVATE_NATIVE')]:
        item = report()
        item['repositories']['baseos'][key] = value
        cases.append(item)
    for key, value in [('configured_enabled', 1), ('code_sha256', 'PRIVATE_NATIVE'), ('name', 'bad/name')]:
        item = report()
        item['plugins'][0][key] = value
        cases.append(item)
    for key, value in [('present', 'true'), ('value', 'PRIVATE_NATIVE'), ('path', '/tmp/PRIVATE_NATIVE')]:
        item = report()
        item['releasever_variables'][0][key] = value
        cases.append(item)
    item = report()
    item['repositories'] = {str(index): item['repositories']['baseos'] for index in range(65)}
    cases.append(item)
    return cases


def test_complete_output_validation_matrix_at_native_parent_boundary(helper, inputs, tmp_path, monkeypatch):
    policy = helper.validate_input(inputs)
    assert helper.validate_output(report(), policy) == report()
    for item in corruptions():
        with pytest.raises(Exception):
            helper.validate_output(item, policy)
        monkeypatch.setattr(helper, 'observe', lambda *args: item)
        assert helper.bounded(inputs, tmp_path) == helper.failure('worker')


def test_pure_disclosure_cli_rejects_bad_output_without_native_calls(helper, inputs, monkeypatch, capsys):
    def forbidden(*args):
        raise AssertionError('native called in disclosure validator')
    monkeypatch.setattr(helper, 'bounded', forbidden)
    monkeypatch.setattr(sys, 'argv', ['observer', '--validate-output'])
    monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': report()})))
    assert helper.main() == 0
    assert json.loads(capsys.readouterr().out) == report()
    for item in corruptions():
        monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': item})))
        assert helper.main() == 1
        assert json.loads(capsys.readouterr().out) == helper.failure('input')


@pytest.mark.parametrize('outcome', ['complete', 'timeout', 'worker', 'cleanup'])
def test_main_cleans_only_owned_workspace(helper, inputs, tmp_path, monkeypatch, capsys, outcome):
    workspace, retained = tmp_path / 'owned', tmp_path / 'retained'
    retained.mkdir()
    monkeypatch.setattr(helper.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(helper.os, 'getegid', lambda: 0)
    monkeypatch.setattr(sys, 'argv', ['observer'])
    monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs)))
    def create(**kwargs):
        assert kwargs == dict(prefix='monitoring-etcd-source-inspect.', dir='/var/tmp')
        workspace.mkdir(mode=0o700)
        (workspace / 'cache').write_text('private')
        return str(workspace)
    monkeypatch.setattr(helper.tempfile, 'mkdtemp', create)
    monkeypatch.setattr(helper, 'bounded', lambda *args: report() if outcome in ('complete', 'cleanup')
        else helper.failure(outcome))
    if outcome == 'cleanup':
        def failed(path):
            raise OSError('PRIVATE_NATIVE')
        monkeypatch.setattr(helper.shutil, 'rmtree', failed)
    assert helper.main() == (0 if outcome == 'complete' else 1)
    assert workspace.exists() is (outcome == 'cleanup') and retained.is_dir()
    assert json.loads(capsys.readouterr().out) == (report() if outcome == 'complete' else helper.failure(outcome))


@pytest.mark.parametrize('unsafe', ['symlink', 'writable', 'owner', 'group', 'hardlink', 'parent'])
def test_protected_paths_reject_unsafe_metadata(helper, monkeypatch, unsafe):
    target = Path('/etc/dnf/dnf.conf')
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
            elif unsafe == 'group':
                info['st_gid'] = 1000
            elif unsafe == 'hardlink':
                info['st_nlink'] = 2
        if unsafe == 'parent' and path == target.parent:
            info['st_mode'] = stat.S_IFLNK | 0o777
        return SimpleNamespace(**info)
    monkeypatch.setattr(Path, 'lstat', metadata)
    def forbidden(*args, **kwargs):
        raise AssertionError('unsafe file must not be opened or hashed')
    monkeypatch.setattr(os, 'open', forbidden)
    monkeypatch.setattr(os, 'readlink', forbidden)
    with pytest.raises(helper.FileRejection) as error:
        helper.text(target)
    expected_path = target.parent if unsafe == 'parent' else target
    expected = dict(check='path-type' if unsafe == 'hardlink'
        else 'path-metadata', path_sha256=helper.digest(str(expected_path)), file_sha256=None)
    if unsafe != 'hardlink':
        expected['metadata'] = dict(type='symlink' if unsafe in ('symlink', 'parent') else 'regular',
            uid=1000 if unsafe == 'owner' else 0, gid=1000 if unsafe == 'group' else 0,
            mode='0777' if unsafe in ('symlink', 'parent') else '0664' if unsafe == 'writable' else '0644')
    assert error.value.detail == expected


def test_metadata_diagnostic_worker_and_disclosure(helper, inputs, native, tmp_path, monkeypatch, capsys):
    def configuration(path):
        helper.STAGE = 'configuration-files'
        helper.protected('/etc/dnf/vars/infra')
    monkeypatch.setattr(helper, 'configuration_files', configuration)
    monkeypatch.setattr(Path, 'lstat', lambda path: SimpleNamespace(st_uid=0, st_gid=1000 if path.name == 'infra' else 0,
        st_nlink=1, st_mode=(stat.S_IFREG | 0o664) if path.name == 'infra' else (stat.S_IFDIR | 0o755)))
    result = helper.bounded(inputs, tmp_path)
    metadata = dict(type='regular', uid=0, gid=1000, mode='0664')
    assert result == dict(schema=1, inspection='failed', stage='configuration-files',
        diagnostic=dict(check='path-metadata', scan='initial',
            path_sha256=helper.digest('/etc/dnf/vars/infra'), file_sha256=None, metadata=metadata))
    monkeypatch.setattr(sys, 'argv', ['observer', '--validate-output'])
    monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': result})))
    assert helper.main() == 1
    assert json.loads(capsys.readouterr().out) == result

    invalid = []
    for key, value in [('type', 'PRIVATE_NATIVE'), ('type', []), ('uid', True), ('uid', -1),
                       ('uid', 2**32), ('gid', '0'), ('gid', -1), ('gid', 2**32),
                       ('mode', 0o664), ('mode', '8888'), ('mode', '664'),
                       ('target', '/PRIVATE_NATIVE')]:
        record = copy.deepcopy(result)
        record['diagnostic']['metadata'][key] = value
        invalid.append(record)
    for key, value in [('metadata', None), ('metadata', metadata | {'gid': 0, 'mode': '0644'}),
                       ('metadata', {k: v for k, v in metadata.items() if k != 'uid'}),
                       ('check', 'ini-sections'), ('file_sha256', 'a' * 64)]:
        record = copy.deepcopy(result)
        record['diagnostic'][key] = value
        invalid.append(record)
    for record in invalid:
        monkeypatch.setattr(helper, 'observe', lambda *args: record)
        assert helper.bounded(inputs, tmp_path) == helper.failure('worker')
        monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': record})))
        assert helper.main() == 1
        assert json.loads(capsys.readouterr().out) == helper.failure('input')


@pytest.fixture
def config_files(helper, monkeypatch):
    files = {'/etc/dnf/dnf.conf': '[main]\ngpgcheck=1\n',
        '/etc/yum.repos.d/rocky.repo': '[baseos]\nname=Rocky\nmirrorlist=https://example.test/path\n',
        '/etc/dnf/vars/releasever': '10.2\n',
        '/etc/dnf/plugins/versionlock.conf': '[main]\nenabled=1\nlocklist=/etc/dnf/plugins/versionlock.list\n',
        '/etc/dnf/plugins/versionlock.list': 'PRIVATE_PACKAGE_FILTER\n',
        '/usr/lib/python3.12/site-packages/dnf-plugins/versionlock.py': 'raise RuntimeError("NEVER_EXECUTE")\n'}
    def text(path, hashes=None, **kwargs):
        assert not Path(path).is_relative_to('/etc/dnf/plugins/copr.d'), 'Copr drop-ins must not be read'
        value = files.get(str(path))
        if hashes is not None and value is not None:
            hashes[str(path)] = helper.digest(value)
        return value
    monkeypatch.setattr(helper, 'text', text)
    def entries(directory):
        assert str(directory) != '/etc/dnf/plugins/copr.d', 'Copr drop-ins must not be enumerated'
        return sorted(Path(path) for path in files if str(Path(path).parent) == str(directory))
    monkeypatch.setattr(helper, 'entries', entries)
    monkeypatch.setattr(helper, 'standard_directory', lambda path: path)
    return files


def test_configuration_records_plugins_locks_and_vars_without_executing(helper, config_files):
    result = helper.configuration_files('/usr/lib/python3.12/site-packages/dnf-plugins')
    assert result['variables']['/etc/dnf/vars']['releasever'] == '10.2'
    assert result['versionlock']['nonempty'] is True
    assert result['plugins'][0]['configured_enabled'] is True
    assert 'PRIVATE_PACKAGE_FILTER' not in json.dumps(result) and 'NEVER_EXECUTE' not in json.dumps(result)


@pytest.fixture
def rocky_core_plugin_layout(config_files, monkeypatch):
    # Complete /etc/dnf/plugins entries in python3-dnf-plugins-core-4.7.0-10.el10.
    directory = Path('/etc/dnf/plugins/copr.d')
    config_files.update({
        '/etc/dnf/plugins/copr.conf': COPR_CONFIG,
        str(directory): None,
        '/etc/dnf/plugins/debuginfo-install.conf': DEBUGINFO_CONFIG,
    })
    stats = {path: SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o755)
             for path in (*directory.parents, directory)}
    original = Path.lstat
    monkeypatch.setattr(Path, 'lstat', lambda path: stats[path] if path in stats else original(path))
    return stats[directory]


def test_generic_plugin_configs_are_observed_without_plugin_specific_schemas(
        helper, inputs, native, config_files, rocky_core_plugin_layout, tmp_path, monkeypatch, capsys):
    assert helper.digest(COPR_CONFIG) == '37e657939cf24783ab4ead7e58718173f4370d25af1e292413afe38c2536b669'
    config_files.update({
        '/etc/dnf/plugins/custom.conf': '[main]\nenabled=0\nlocklist=/PRIVATE_NATIVE\n'
            'follow_obsoletes=PRIVATE_NATIVE\n[custom]\nvalue=PRIVATE_NATIVE\n',
        '/etc/dnf/plugins/comment.conf': '# No explicit enabled setting\n',
        '/usr/lib/python3.12/site-packages/dnf-plugins/copr.py': 'raise RuntimeError("NEVER_EXECUTE")\n',
    })
    monkeypatch.setattr(helper, 'configuration_files', native.configuration_files)
    result = helper.bounded(inputs, tmp_path)
    assert result['inspection'] == 'complete', result
    plugins = {item['name']: item for item in result['plugins']}
    assert plugins['copr']['configured_enabled'] is True  # Native default without [main].
    assert plugins['debuginfo-install']['configured_enabled'] is True
    assert plugins['custom']['configured_enabled'] is False
    assert plugins['comment']['configured_enabled'] is True
    assert plugins['copr']['config_sha256'] == helper.digest(COPR_CONFIG)
    assert plugins['debuginfo-install']['config_sha256'] == helper.digest(DEBUGINFO_CONFIG)
    assert plugins['copr']['code_sha256'] == helper.digest(config_files[
        '/usr/lib/python3.12/site-packages/dnf-plugins/copr.py'])
    assert result['plugin_execution'] == 'not_assessed'
    assert result['host_preparation_authorized'] is False
    monkeypatch.setattr(sys, 'argv', ['observer', '--validate-output'])
    monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(inputs | {'result': result})))
    assert helper.main() == 0
    disclosed = capsys.readouterr().out
    assert json.loads(disclosed) == result
    assert all(value not in disclosed for value in ('PRIVATE_NATIVE', 'NEVER_EXECUTE', 'copr.fedorainfracloud.org'))


def test_copr_directory_requires_protected_metadata(helper, rocky_core_plugin_layout):
    path = '/etc/dnf/plugins/copr.d'
    info = rocky_core_plugin_layout
    for mode, uid, gid, reason in (
            (stat.S_IFLNK | 0o777, 0, 0, 'path-metadata'),
            (stat.S_IFDIR | 0o775, 0, 0, 'path-metadata'),
            (stat.S_IFDIR | 0o755, 1000, 0, 'path-metadata'),
            (stat.S_IFDIR | 0o755, 0, 1000, 'path-metadata'),
            (stat.S_IFREG | 0o644, 0, 0, 'path-type')):
        info.st_mode, info.st_uid, info.st_gid = mode, uid, gid
        with pytest.raises(helper.FileRejection) as error:
            helper.configuration_files('/usr/lib/python3.12/site-packages/dnf-plugins')
        assert helper.STAGE == 'plugin-layout'
        assert error.value.detail['check'] == reason
        assert error.value.detail['path_sha256'] == helper.digest(path)
        assert error.value.detail['file_sha256'] is None


@pytest.mark.parametrize('change', ['appears', 'disappears', 'becomes-writable'])
def test_copr_directory_drift_between_scans_rejects(
        helper, inputs, native, config_files, rocky_core_plugin_layout, tmp_path, monkeypatch, change):
    path = '/etc/dnf/plugins/copr.d'
    if change == 'appears':
        del config_files[path]

    def scan(pluginpath):
        if helper.SCAN == 'final':
            if change == 'appears':
                config_files[path] = None
            elif change == 'disappears':
                del config_files[path]
            else:
                rocky_core_plugin_layout.st_mode |= stat.S_IWGRP
        return native.configuration_files(pluginpath)
    monkeypatch.setattr(helper, 'configuration_files', scan)
    result = helper.bounded(inputs, tmp_path)
    if change == 'becomes-writable':
        assert result == helper.failure('plugin-layout') | {'diagnostic': dict(check='path-metadata',
            scan='final', path_sha256=helper.digest(path), file_sha256=None,
            metadata=dict(type='directory', uid=0, gid=0, mode='0775'))}
    else:
        assert result == helper.failure('observation')


def test_unknown_config_include_credentials_and_plugin_paths_fail_closed(helper, config_files):
    original = copy.deepcopy(config_files)
    cases = [('/etc/dnf/dnf.conf', '[main]\ninclude=/tmp/file\n'),
        ('/etc/dnf/dnf.conf', '[main]\nproxy=https://user:password@example.test/\n'),
        ('/etc/dnf/dnf.conf', '[DEFAULT]\nfoo=bar\n[main]\n'),
        ('/etc/yum.repos.d/rocky.repo', '[baseos]\nname=one\n[baseos]\nname=two\n'),
        ('/etc/yum.repos.d/extra.repo', '[baseos]\nname=duplicate\n'),
        ('/etc/dnf/plugins/versionlock.conf', '[main]\nlocklist=/tmp/unknown\n'),
        ('/etc/dnf/plugins/versionlock.conf', '[main]\nenabled=maybe\n'),
        ('/etc/dnf/dnf.conf', '[main]\ncachedir=/tmp/unknown\n'),
        ('/etc/dnf/vars/releasever', '10.2 secret\n'),
        ('/etc/dnf/dnf.conf', '[main]\nprotected_packages=glob:/tmp/*.conf\n')]
    for path, content in cases:
        config_files.clear()
        config_files.update(original)
        config_files[path] = content
        with pytest.raises(Exception):
            helper.configuration_files('/usr/lib/python3.12/site-packages/dnf-plugins')


def test_environment_overrides_fail_before_importing_dnf(helper, monkeypatch):
    monkeypatch.setattr(os, 'environ', {'HOME': '/root'})
    helper.environment()
    for name in ('DNF_VAR_releasever', 'DNF0', 'DNF_VAR_test', 'YUM0', 'PYTHONPATH', 'LD_PRELOAD',
                 'HTTP_PROXY', 'https_proxy', 'ALL_PROXY', 'no_proxy', 'XDG_CONFIG_HOME'):
        monkeypatch.setattr(os, 'environ', {'HOME': '/root', name: 'PRIVATE_NATIVE'})
        with pytest.raises(ValueError):
            helper.environment()


def test_only_exact_stock_yum_directory_aliases_are_admitted(helper, monkeypatch):
    checked = []
    monkeypatch.setattr(helper, 'protected', lambda path, **kwargs: checked.append(path))
    monkeypatch.setattr(Path, 'is_symlink', lambda path: True)
    monkeypatch.setattr(Path, 'lstat', lambda path: SimpleNamespace(st_uid=0, st_gid=0, st_nlink=1))
    monkeypatch.setattr(os, 'readlink', lambda path: '../dnf/' + path.name)
    for name in ('vars', 'protected.d'):
        assert helper.standard_directory('/etc/yum/' + name) == '/etc/dnf/' + name
        assert checked[-2:] == ['/etc/yum', '/etc/dnf/' + name]
    monkeypatch.setattr(os, 'readlink', lambda path: '/tmp/foreign')
    with pytest.raises(ValueError):
        helper.standard_directory('/etc/yum/vars')
    monkeypatch.setattr(os, 'readlink', lambda path: '../dnf/vars')
    monkeypatch.setattr(Path, 'lstat', lambda path: SimpleNamespace(st_uid=1000, st_gid=0, st_nlink=1))
    with pytest.raises(ValueError):
        helper.standard_directory('/etc/yum/vars')


def test_source_pin_rejects_changed_pure_helper_and_input_selectors(helper, inputs):
    helper.validate_input(inputs)
    for values in (inputs | {'policy': {}}, inputs | {'releasever': '10.2'},
                   {'policy_source': inputs['policy_source'] + '\n'}):
        with pytest.raises(ValueError):
            helper.validate_input(values)
