"""Real signed Step-3 PKI and filesystem handoff, with read-only native doubles.

Only fixture paths, inherited namespace ancestors and unmapped GID 10001 are
adapted. The installed helper really authenticates signatures and certificates.
No image, systemd, mount, networking, SELinux or live transfer is qualified here.
"""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import jinja2
import pytest
import yaml

from test_monitoring_etcd_pki_helper import EtcdCase, FROZEN, etcd_case
from test_pki_host_local_request_helper import request_scenario
from test_pki_host_local_lifecycle_helper import private_file, tree_snapshot
from test_monitoring_etcd_pki_boundary import ABSENT_UNIT, boundary_inputs, populate_boundary_target


pytestmark = pytest.mark.pki
SOURCE = 'roles/monitoring_etcd/files/stopped-stage.py'
BOUNDARY = 'roles/monitoring_etcd/files/pki-preflight.py'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rendered(repo, case):
    role = repo / 'roles/monitoring_etcd'
    variables = yaml.safe_load((role / 'defaults/main.yml').read_text())
    variables.update(yaml.safe_load((role / 'vars/main.yml').read_text()))
    boundary = boundary_inputs()
    members = deepcopy(boundary['cohort'][0]['members'])
    members[0].update(dns='member.test', address='192.0.2.61')
    for index, node in enumerate(boundary['cohort']):
        node['members'] = deepcopy(members)
        node.update(members[index])
    boundary['cohort'][0]['service'] = 'monitoring-etcd-member'
    boundary['pki_roots'] = [str(case.base.state), str(case.pending_root), str(case.versions_root)]
    variables.update(monitoring_etcd_cluster_members=members, monitoring_etcd_node_name=members[0]['name'],
                     monitoring_etcd_node_dns=members[0]['dns'], monitoring_etcd_node_address=members[0]['address'],
                     monitoring_etcd_initial_cluster_token='synthetic-initial-cluster')
    environment = jinja2.Environment(loader=jinja2.FileSystemLoader(role / 'templates'),
                                    trim_blocks=True, keep_trailing_newline=True, undefined=jinja2.StrictUndefined)
    environment.filters.update(to_json=json.dumps, bool=bool)
    for _ in range(5):
        for name, value in variables.items():
            if isinstance(value, str) and '{{' in value:
                variables[name] = environment.from_string(value).render(variables)
    version = case.versions_root / case.request_id
    contract = {
        'image': {'reference': variables['monitoring_etcd_image'], 'manifest_digest': variables['monitoring_etcd_image_manifest_digest'],
                  'architecture': 'amd64', 'runtime_uid': '10001', 'runtime_gid': '10001'},
        'member': members[0], 'cluster': {'members': members, 'token': variables['monitoring_etcd_initial_cluster_token'], 'state': 'new'},
        'ports': {'client': 2379, 'peer': 2380}, 'logging': {'logger': 'zap', 'level': 'warn'},
        'pki_checksums': [sha((version / name).read_bytes()) for name in ('ca-chain.crt', 'fullchain.crt', 'tls.key')],
        'template_checksums': [sha((role / 'templates' / name).read_bytes()) for name in
                               ('etcd.yml.j2', 'monitoring-etcd.container.j2', 'validate-config.sh.j2')],
    }
    helpers = {name: (case.helper.parent / filename).read_bytes() for name, filename in
               (('etcd', 'platform-monitoring-etcd-pki'), ('certificate', 'platform_pki_certificate.py'),
                ('trust', 'platform-pki-host-local-trust'))}
    trust = {path.name: path.read_bytes() for path in (case.base.state / 'trust/reviewed-v1').iterdir()}
    encoded = lambda data: base64.b64encode(data).decode('ascii')
    contract_text = json.dumps(contract)
    return dict(pki_arguments=case.args()[1:], boundary=boundary, boundary_source=(repo / BOUNDARY).read_text(),
                public=dict(helper_content={name: encoded(data) for name, data in helpers.items()},
                            helper_sha256={name: sha(data) for name, data in helpers.items()},
                            trust_content={name: encoded(data) for name, data in trust.items()},
                            trust_sha256={name: sha(data) for name, data in trust.items()},
                            ca_content=encoded(case.ca.read_bytes()), ca_sha256=sha(case.ca.read_bytes()),
                            requester_principal='test-target', response_principal='test-response', validity_days=2192),
                contract=contract_text, revision=sha(contract_text.encode()),
                config=environment.get_template('etcd.yml.j2').render(variables),
                quadlet=environment.get_template('monitoring-etcd.container.j2').render(variables), version_path=str(version))


def native_run(source, target, values, command, scenario, group_file):
    """Subprocess-side syscall fixture. No production environment/test switches."""
    native: dict[str, Any] = {'__name__': '_stopped_stage_test'}
    exec(compile(source, '<shipped-stopped-stage>', 'exec'), native)
    target = Path(target)
    group_file = Path(group_file)
    groups = json.loads(group_file.read_text()) if group_file.exists() else {}
    original_groups = groups.copy()
    events = []
    real_run, real_fstat, real_stat, real_lstat = subprocess.run, os.fstat, os.stat, os.lstat
    real_open = os.open
    real_fchown, real_chown, real_scandir = os.fchown, os.chown, os.scandir
    native['CONFIG'] = target / 'etc/monitoring/etcd'
    native['QUADLET'] = target / 'etc/containers/systemd/monitoring-etcd.container'
    native['CA'] = values['pki_arguments'][values['pki_arguments'].index('--validation-ca') + 1]
    helper_parent = Path(native['CA']).parent / 'libexec'
    native['HELPERS'] = {key: (str(helper_parent / Path(path).name), mode) for key, (path, mode) in native['HELPERS'].items()}
    native['SCAN_ROOTS'] = tuple(str(target / path.lstrip('/')) for path in native['SCAN_ROOTS'])

    def mapped_path(value):
        path = Path(value)
        return target / str(path).lstrip('/') if path.is_absolute() and not path.is_relative_to(target) else path

    # Real source paths stay outside the mapped service tree. Only fixed service
    # paths and /proc/os-release used by the boundary are redirected.
    def action_path(value):
        path = Path(value)
        return mapped_path(path) if str(path) in ('/etc/os-release', '/proc') else path

    native['Path'] = action_path
    real_exec = exec

    def load(code, namespace):
        real_exec(code, namespace)
        if namespace.get('__name__') == '_stopped_etcd_boundary':
            namespace['Path'] = mapped_path
            for name in ('DATA', 'CONFIG', 'MARKER'):
                namespace[name] = mapped_path(namespace[name])
        if namespace.get('__name__') == '_stopped_etcd_certificate':
            rename = namespace['rename_noreplace']
            write = namespace['write_new_at']

            def publish(parent, src, dst):
                events.append(['rename', dst])
                if scenario.get('race') == 'bundle' and len(dst) == 64:
                    os.mkdir(dst, 0o700, dir_fd=parent.fd)
                if scenario.get('race') == 'quadlet' and dst == 'monitoring-etcd.container':
                    namespace['write_new_at'](parent, dst, b'foreign racer\n', mode=0o644, gid=0)
                if scenario.get('interrupt') == 'bundle' and len(dst) == 64:
                    raise OSError('synthetic publication interruption')
                rename(parent, src, dst)
                if scenario.get('mutate_published') and dst == 'monitoring-etcd.container':
                    key = native['CONFIG'] / 'bundles' / values['revision'] / 'pki/tls.key'
                    original = key.read_bytes()
                    key.rename(target / 'retained-published-key')
                    # Same bytes and mode, different inode: publication must not
                    # silently repin the replacement at the final barrier.
                    descriptor = os.open(key.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        write(SimpleNamespace(fd=descriptor), key.name, original, mode=0o640, gid=10001)
                    finally:
                        os.close(descriptor)

            def writing(directory, name, data, **kwargs):
                write(directory, name, data, **kwargs)
                if name == 'bundle-contract.json' and scenario.get('mutate_source'):
                    key = Path(values['version_path']) / 'tls.key'
                    if scenario['mutate_source'] == 'replace':
                        saved = key.read_bytes()
                        key.rename(key.with_name('retained-key'))
                        private_file(key, saved)
                    else:
                        key.write_bytes(b'TEST_PRIVATE_KEY_MUST_NOT_LEAK\n')
                if name == 'tls.key' and scenario.get('interrupt') == 'key':
                    raise OSError('synthetic key-copy interruption')

            namespace['rename_noreplace'], namespace['write_new_at'] = publish, writing

    native['exec'] = load
    ancestor_paths = set(target.parents) | set(helper_parent.parents)

    def path_for(value, dir_fd=None):
        if isinstance(value, int):
            return Path(os.readlink('/proc/self/fd/' + str(value)))
        path = Path(value)
        if not path.is_absolute():
            path = Path(os.readlink('/proc/self/fd/' + str(dir_fd))) / path if dir_fd is not None else Path.cwd() / path
        return path

    def alias_path(value, dir_fd=None):
        logical = path_for(value, dir_fd)
        if scenario.get('config_parent_alias') and logical.is_relative_to(native['CONFIG'].parent):
            return Path(scenario['config_parent_alias']) / logical.relative_to(native['CONFIG'].parent)
        return value

    def open_path(path, flags, *args, **kwargs):
        # Model a pre-existing bind mount by opening the actual protected tree.
        # fstat/dir_fd operations use real inodes, and buggy writes really land
        # in that synthetic PKI tree; no metadata identity is fabricated here.
        descriptor = real_open(alias_path(path, kwargs.get('dir_fd')), flags, *args, **kwargs)
        if scenario.get('config_parent_alias') and path_for(path, kwargs.get('dir_fd')) == native['CONFIG'].parent:
            info = real_fstat(descriptor)
            events.append(['config-parent-alias', info.st_dev, info.st_ino])
        return descriptor

    def metadata(info, path):
        fields = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
        if path in ancestor_paths:
            fields.update(st_uid=0, st_gid=0, st_mode=info.st_mode & ~0o022)
        # unshare -Ur has only GID 0. Preserve actual modes, UIDs, inodes, bytes,
        # links and timestamps, mapping only successful intended group syscalls.
        key = f'{info.st_dev}:{info.st_ino}'
        if key in groups:
            assert info.st_gid == 0
            fields['st_gid'] = groups[key]
        return SimpleNamespace(**fields)

    def fstat(fd):
        return metadata(real_fstat(fd), path_for(fd))

    def stat_path(path, *args, **kwargs):
        actual = alias_path(path, kwargs.get('dir_fd'))
        return metadata(real_stat(actual, *args, **kwargs), path_for(actual, kwargs.get('dir_fd')))

    def lstat_path(path, *args, **kwargs):
        actual = path_for(path, kwargs.get('dir_fd'))
        failure = scenario.get('lstat_error')
        if failure and actual == target / failure['path']:
            events.append(['lstat-error', failure['path'], failure['errno']])
            raise OSError(failure['errno'], 'synthetic lstat failure')
        redirected = alias_path(path, kwargs.get('dir_fd'))
        return metadata(real_lstat(redirected, *args, **kwargs), path_for(redirected, kwargs.get('dir_fd')))

    def set_group(info, gid):
        key = f'{info.st_dev}:{info.st_ino}'
        if gid == 10001:
            groups[key] = gid
        else:
            groups.pop(key, None)

    def fchown(fd, uid, gid):
        assert uid == 0 and gid in (0, 10001)
        real_fchown(fd, uid, 0)
        set_group(real_fstat(fd), gid)

    def chown(path, uid, gid, **kwargs):
        assert uid == 0 and gid in (0, 10001)
        real_chown(path, uid, 0, **kwargs)
        set_group(real_stat(path, **kwargs), gid)

    class Entry:
        def __init__(self, entry):
            self.entry, self.name, self.path = entry, entry.name, entry.path

        def stat(self, **kwargs):
            return metadata(self.entry.stat(**kwargs), Path(str(self.path)))

        def is_dir(self, **kwargs):
            return self.entry.is_dir(**kwargs)

        def is_symlink(self):
            return self.entry.is_symlink()

    class Scan:
        def __init__(self, path):
            actual = target / 'proc' if path == '/proc' else path
            if scenario.get('scan_failure') and path_for(actual) == target / scenario['scan_failure']:
                raise PermissionError('synthetic scan failure')
            self.scan = real_scandir(actual)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.scan.close()

        def __iter__(self):
            return self

        def __next__(self):
            return Entry(next(self.scan))

    status_calls = 0

    def observe(argv, **kwargs):
        nonlocal status_calls
        events.append([str(value) for value in argv[:3]])
        assert kwargs['check'] is False and kwargs['timeout'] == 30 and kwargs['env']['LC_ALL'] == 'C'
        if argv == [native['HELPERS']['etcd'][0], 'status', *values['pki_arguments']]:
            status_calls += 1
            # Run the shipped helper in a real child, adapting only the transfer
            # UID after its production argument validation (same Step-3 fixture).
            script = '''import sys
from pathlib import Path
sys.argv = sys.argv[1:]
scope = {'__name__': '_native_etcd_status', '__file__': sys.argv[0]}
exec(compile(Path(sys.argv[0]).read_bytes(), sys.argv[0], 'exec'), scope)
validate = scope['validate_arguments']
def mapped(args):
    validate(args)
    args.owner_uid = 0
scope['validate_arguments'] = mapped
raise SystemExit(scope['main']())
'''
            output = real_run([sys.executable, '-c', script, *argv], **kwargs)
            if scenario.get('status_failure'):
                return SimpleNamespace(returncode=1, stdout=b'TEST_PRIVATE_KEY_MUST_NOT_LEAK', stderr=b'TEST_PRIVATE_KEY_MUST_NOT_LEAK')
            if scenario.get('status_override') and output.returncode == 0:
                output.stdout = json.dumps({**json.loads(output.stdout), **scenario['status_override']}).encode()
            return output
        if argv == ['/usr/sbin/ip', '-j', '-4', 'address', 'show']:
            value = [{'addr_info': [{'family': 'inet', 'scope': 'global', 'local': scenario.get('address', '192.0.2.61')}]}]
        elif argv == ['/usr/bin/findmnt', '--json', '--mountpoint', str(target / 'srv/monitoring/etcd'), '--output', 'TARGET,SOURCE,FSTYPE,OPTIONS']:
            value = {'filesystems': [dict(target=str(target / 'srv/monitoring/etcd'), source='/dev/mapper/etcd-test',
                                         fstype=scenario.get('fstype', 'xfs'), options='rw,nosuid,nodev')]}
        elif (len(argv) == 5 and argv[:2] == ['/usr/bin/systemctl', 'show'] and argv[2] in ('etcd.service', 'monitoring-etcd.service')
              and argv[3:] == ['--no-pager', '--property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath,SourcePath,DropInPaths']):
            value = '\n'.join(f'{key}={value}' for key, value in {**ABSENT_UNIT, **scenario.get('unit', {})}.items()) + '\n'
        elif argv == ['/usr/bin/podman', 'ps', '--all', '--format', 'json']:
            value = [{'Id': 'a' * 64}] if scenario.get('container') else []
        elif argv == ['/usr/bin/podman', 'container', 'inspect', 'a' * 64]:
            value = [scenario['container']]
        elif argv == ['/usr/sbin/ss', '-H', '-ltn', 'sport = :2379 or sport = :2380']:
            value = scenario.get('listener', '')
        elif argv == ['/usr/bin/podman', 'image', 'inspect', native['IMAGE']]:
            value = [{**dict(Digest=native['IMAGE_DIGEST'], Os='linux', Architecture='amd64', Config={'User': '0'},
                            RepoDigests=[native['IMAGE']]), **scenario.get('image', {})}]
        else:
            raise AssertionError('Command outside the read-only allowlist: ' + repr(argv))
        if scenario.get('command_failure') == Path(argv[0]).name:
            return SimpleNamespace(returncode=1, stdout=b'', stderr=b'TEST_PRIVATE_KEY_MUST_NOT_LEAK')
        return SimpleNamespace(returncode=0, stdout=(value if isinstance(value, str) else json.dumps(value)).encode(), stderr=b'')

    stdout, stderr = io.StringIO(), io.StringIO()
    # Diagnostic reasons are fixed source labels only; main's public output is
    # separately asserted, including suppression of hostile child output.
    rejected = []
    execute = native['execute']

    def diagnostic(*args):
        try:
            return execute(*args)
        except Exception as error:
            rejected.append(str(error))
            raise

    native['execute'] = diagnostic
    locks = []
    try:
        for path, mode in scenario.get('locks', []):
            fd = os.open(path, os.O_RDONLY)
            locks.append(fd)
            fcntl.flock(fd, (fcntl.LOCK_EX if mode == 'exclusive' else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        payload = json.dumps(values).encode()
        with patch.object(os, 'open', open_path), patch.object(os, 'fstat', fstat), \
                patch.object(os, 'stat', stat_path), patch.object(os, 'lstat', lstat_path), \
                patch.object(os, 'fchown', fchown), patch.object(os, 'chown', chown), patch.object(os, 'scandir', Scan), \
                patch.object(subprocess, 'run', observe), patch.object(sys, 'argv', ['stopped-stage', command]), \
                patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(payload))), redirect_stdout(stdout), redirect_stderr(stderr):
            rc = native['main']()
    finally:
        for fd in locks:
            os.close(fd)
        if groups != original_groups:
            group_file.write_text(json.dumps(groups))
    return dict(rc=rc, stdout=stdout.getvalue(), stderr=stderr.getvalue(), reasons=rejected, events=events, status_calls=status_calls)


@pytest.fixture
def stage_case(etcd_case: EtcdCase, repo_root):
    case = etcd_case
    for name, expected in FROZEN.items():
        assert sha((repo_root / 'roles/pki_host_local_certificate/files' / name).read_bytes()) == expected
    private_file(case.helper.with_name('platform-pki-host-local-trust'),
                 (repo_root / 'roles/pki_host_local_certificate/files/platform-pki-host-local-trust').read_bytes(), 0o755)
    case.helper.parent.chmod(0o755)
    case.result('request')
    case.issue()
    case.result('install')
    target = case.base.work / 'target'
    populate_boundary_target(target)
    values = rendered(repo_root, case)
    payload = case.base.work.parent / 'stage-input.json'
    group_file = case.base.work.parent / 'stage-groups.json'
    script = '''import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_monitoring_etcd_stopped_stage_native import native_run
print(json.dumps(native_run(Path(sys.argv[2]).read_text(), sys.argv[3], json.loads(Path(sys.argv[4]).read_text()),
                            sys.argv[5], json.loads(sys.argv[6]), sys.argv[7])))
'''

    def run(command='check', *, inputs=None, scenario=None, success=True, unchanged=False):
        private_file(payload, json.dumps(values if inputs is None else inputs).encode())
        before = tree_snapshot(case.base.work)
        result = case.base.runner.run([sys.executable, '-c', script, repo_root / 'tests/python', repo_root / SOURCE,
                                       target, payload, command, json.dumps(scenario or {}), group_file], timeout=25).assert_success()
        observed = json.loads(result.stdout)
        assert 'TEST_PRIVATE_KEY_MUST_NOT_LEAK' not in observed['stdout'] + observed['stderr']
        assert 'PRIVATE KEY' not in observed['stdout'] + observed['stderr']
        if success is True:
            assert observed['rc'] == 0, observed
            assert not observed['stderr'], observed
            observed['result'] = json.loads(observed['stdout'])
            assert set(observed['result']) == {'schema', 'state', 'changed', 'revision'}
            assert observed['result']['schema'] == 1 and type(observed['result']['changed']) is bool
        elif success is False:
            assert observed['rc'] == 1 and not observed['stdout'], observed
            assert observed['stderr'] == 'Stopped etcd staging rejected unsafe, incomplete or unauthenticated state\n'
        if unchanged:
            assert tree_snapshot(case.base.work) == before
        return observed

    return SimpleNamespace(case=case, target=target, values=values, run=run, group_file=group_file)


def test_fresh_check_apply_and_exact_stopped_source_replay(stage_case):
    stage = stage_case
    expected = dict(schema=1, state='fresh', changed=False, revision=stage.values['revision'])
    source_before = tree_snapshot(stage.case.versions_root), tree_snapshot(stage.case.pending_root), tree_snapshot(stage.case.base.state)
    assert stage.run(unchanged=True)['result'] == expected
    assert not (stage.target / 'etc/monitoring/etcd').exists()
    applied = stage.run('apply')
    assert applied['result'] == {**expected, 'state': 'staged', 'changed': True}
    assert applied['status_calls'] >= 4  # includes real post-publication authentication
    config = stage.target / 'etc/monitoring/etcd'
    final = config / 'bundles' / expected['revision']
    version = Path(stage.values['version_path'])
    assert set(path.relative_to(final).as_posix() for path in final.rglob('*')) == {
        'etcd.yml', 'bundle-contract.json', 'pki', 'pki/ca.crt', 'pki/tls.crt', 'pki/tls.key'}
    for src, dst in (('ca-chain.crt', 'ca.crt'), ('fullchain.crt', 'tls.crt'), ('tls.key', 'tls.key')):
        assert (final / 'pki' / dst).read_bytes() == (version / src).read_bytes()
    assert (final / 'etcd.yml').read_text() == stage.values['config']
    assert (final / 'bundle-contract.json').read_text() == stage.values['contract']
    assert os.readlink(config / 'current') == str(final)
    assert (stage.target / 'etc/containers/systemd/monitoring-etcd.container').read_text() == stage.values['quadlet']
    group_map = json.loads(stage.group_file.read_text())
    for path in (config, config / 'bundles', final, final / 'pki', final / 'pki/tls.key', final / 'etcd.yml', final / 'bundle-contract.json', config / 'current'):
        info = path.lstat()
        assert info.st_uid == os.geteuid() and group_map[f'{info.st_dev}:{info.st_ino}'] == 10001
        assert stat.S_IMODE(info.st_mode) == (0o777 if path.is_symlink() else 0o750 if path.is_dir() else 0o640)
    for path in (final / 'pki/ca.crt', final / 'pki/tls.crt', stage.target / 'etc/containers/systemd/monitoring-etcd.container'):
        info = path.stat()
        assert info.st_uid == os.geteuid() and info.st_gid == os.getegid() and stat.S_IMODE(info.st_mode) == 0o644 and info.st_nlink == 1
    for command in ('check', 'apply'):
        assert stage.run(command, unchanged=True)['result'] == {**expected, 'state': 'staged'}
    assert (tree_snapshot(stage.case.versions_root), tree_snapshot(stage.case.pending_root), tree_snapshot(stage.case.base.state)) == source_before
    assert not list((stage.target / 'srv/monitoring/etcd').iterdir())


def test_safe_empty_config_is_preserved_and_never_upgraded(stage_case):
    stage = stage_case
    config = stage.target / 'etc/monitoring/etcd'
    config.mkdir(mode=0o755)
    stage.run('apply', success=False, unchanged=True)
    config.chmod(0o750)
    info = config.stat()
    stage.group_file.write_text(json.dumps({f'{info.st_dev}:{info.st_ino}': 10001}))
    assert stage.run(unchanged=True)['result']['state'] == 'fresh'
    assert stage.run('apply')['result']['changed']
    assert (config.stat().st_dev, config.stat().st_ino) == (info.st_dev, info.st_ino)


def test_closed_input_and_content_matrix_before_native_io(stage_case):
    stage = stage_case
    cases = []
    for name, value in [('revision', '0' * 64), ('version_path', stage.values['version_path'] + '/tls.key'),
                        ('config', stage.values['config'] + 'auto-compaction-mode: periodic\n'),
                        ('quadlet', stage.values['quadlet'] + '[Install]\nWantedBy=multi-user.target\n'),
                        ('config', stage.values['config'].replace('client-cert-auth: true', 'client-cert-auth: false')),
                        ('quadlet', stage.values['quadlet'].replace('User=10001:10001', 'User=0:0')),
                        ('config', 'x' * 131073), ('destination', '/tmp/foreign')]:
        cases.append({**deepcopy(stage.values), name: value})
    for extra in (['--check'], ['--operation', 'renew'], ['--request-id', 'a' * 32], ['--state-root', '/foreign'],
                  ['--validation', 'anything'], ['install', '--help']):
        cases.append({**deepcopy(stage.values), 'pki_arguments': stage.values['pki_arguments'] + extra})
    for field, value in [('image', {}), ('ports', {'client': '2379', 'peer': 2380}), ('member', {}),
                         ('pki_checksums', ['a' * 64]), ('logging', {'logger': 'zap', 'level': 'debug'})]:
        data = deepcopy(stage.values)
        contract = json.loads(data['contract'])
        contract[field] = value
        data['contract'] = json.dumps(contract)
        data['revision'] = sha(data['contract'].encode())
        cases.append(data)
    for field, value in [('service_enabled', True), ('bootstrap_ready', True), ('operation', 'renew')]:
        data = deepcopy(stage.values)
        data['boundary']['cohort'][2][field] = value
        cases.append(data)
    extra = deepcopy(stage.values)
    extra['boundary']['cohort'][1]['unrecognized'] = True
    cases.append(extra)
    bad = deepcopy(stage.values)
    bad['public']['helper_content']['certificate'] = base64.b64encode(b'raise Exception("untrusted code")').decode()
    bad['public']['helper_sha256']['certificate'] = sha(b'raise Exception("untrusted code")')
    cases.append(bad)
    for inputs in cases:
        result = stage.run('apply', inputs=inputs, success=False, unchanged=True)
        assert not result['events'], result
    for command in ('install', '--check', 'status'):
        assert not stage.run(command, success=False, unchanged=True)['events']


def test_missing_and_tampered_pki_or_helper_rejected_before_copy(stage_case):
    stage = stage_case
    version = Path(stage.values['version_path'])
    paths = [version / name for name in ('tls.crt', 'fullchain.crt', 'ca-chain.crt', 'tls.key', 'response.sig')]
    paths += [stage.case.helper, stage.case.helper.with_name('platform_pki_certificate.py'),
              stage.case.helper.with_name('platform-pki-host-local-trust'), stage.case.ca,
              stage.case.base.state / 'trust/reviewed-v1/policy']
    for path in paths:
        original, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        for defect in ('missing', 'bytes', 'mode', 'symlink', 'hardlink'):
            saved = stage.case.base.work / 'retained-input'
            if defect in ('missing', 'symlink'):
                path.rename(saved)
                if defect == 'symlink':
                    path.symlink_to(saved)
            elif defect == 'bytes':
                path.write_bytes(b'TEST_PRIVATE_KEY_MUST_NOT_LEAK\n')
            elif defect == 'mode':
                path.chmod(0o666)
            else:
                os.link(path, saved)
            stage.run(success=False, unchanged=True)
            if path.is_symlink():
                path.unlink()
            if defect in ('missing', 'symlink'):
                saved.rename(path)
            elif defect == 'hardlink':
                saved.unlink()
            else:
                path.write_bytes(original)
                path.chmod(mode)
            assert not (stage.target / 'etc/monitoring/etcd').exists()
    stage.run(scenario={'status_failure': True}, success=False, unchanged=True)
    for changed in ({'status': 'response-ready'}, {'changed': True}, {'schema': True}, {'version_path': '/foreign'}, {'extra': True}):
        stage.run('apply', scenario={'status_override': changed}, success=False, unchanged=True)
    data = deepcopy(stage.values)
    contract = json.loads(data['contract'])
    contract['pki_checksums'][2] = 'f' * 64
    data['contract'] = json.dumps(contract)
    data['revision'] = sha(data['contract'].encode())
    stage.run('apply', inputs=data, success=False, unchanged=True)


def test_native_boundary_matrix_and_scan_errors_are_read_only(stage_case):
    stage = stage_case
    cases = [{'unit': {key: value}} for key, value in
             [('LoadState', 'loaded'), ('UnitFileState', 'enabled'), ('UnitFileState', 'generated'), ('UnitFileState', 'masked'),
              ('ActiveState', 'active'), ('SubState', 'running'), ('DropInPaths', '/foreign'), ('LoadState', 'unknown')]]
    cases += [{'image': {key: value}} for key, value in
              [('Digest', 'sha256:' + 'f' * 64), ('RepoDigests', []), ('Os', 'freebsd'), ('Architecture', 'arm64'), ('Config', {'User': '10001'})]]
    cases += [{'address': '192.0.2.62'}, {'fstype': 'ext4'}, {'listener': 'LISTEN 0 100 0.0.0.0:2379 0.0.0.0:*\n'},
              {'command_failure': 'podman'}, {'command_failure': 'ss'}, {'scan_failure': 'proc'},
              {'container': dict(Name='etcd', ImageName='example.invalid/image:v1', Mounts=[])},
              {'container': dict(Name='foreign', ImageName='example.invalid/image:v1', Mounts=[{'Source': str(stage.target / 'etc/monitoring/etcd')}])}]
    for scenario in cases:
        stage.run('apply', scenario=scenario, success=False, unchanged=True)
    for relative in ('etc/systemd/system/etcd.service', 'run/systemd/generator/monitoring-etcd.service',
                     'etc/containers/systemd/etcd.container', 'usr/share/containers/systemd/monitoring-etcd.container.d',
                     'etc/containers/systemd/container.d', 'etc/containers/systemd/monitoring-.container.d',
                     'etc/systemd/system/service.d', 'etc/systemd/system/monitoring-.service.d',
                     'etc/containers/systemd/.monitoring-etcd.container.stage-unknown',
                     'var/lib/platform-config/monitoring-etcd-bootstrap.json', 'srv/monitoring/etcd/member'):
        path = stage.target / relative
        private_file(path, b'retained\n')
        stage.run('apply', success=False, unchanged=True)
        path.unlink()
    unreadable = stage.target / 'etc/systemd/system/unreadable'
    unreadable.mkdir()
    stage.run('apply', scenario={'scan_failure': 'etc/systemd/system/unreadable'}, success=False, unchanged=True)
    unreadable.rmdir()
    root = stage.target / 'run/containers/systemd'
    root.rmdir()
    root.symlink_to(stage.target / 'etc/containers/systemd')
    stage.run('apply', success=False, unchanged=True)
    root.unlink()
    root.mkdir()
    process = stage.target / 'proc/123'
    process.mkdir()
    private_file(process / 'comm', b'etcd\n')
    private_file(process / 'cmdline', b'/usr/local/bin/etcd\0')
    stage.run('apply', success=False, unchanged=True)
    (process / 'comm').write_text('unrelated\n')
    (process / 'cmdline').write_bytes(b'/usr/bin/unrelated\0--input=' + str(stage.case.versions_root).encode() + b'/file\0')
    stage.run('apply', success=False, unchanged=True)


def test_artifact_lstat_errors_cannot_be_treated_as_absence(stage_case):
    stage = stage_case
    # Exercise the optional-root branch as well as a present root. The inherited
    # /usr/share ancestor must be observed even when containers/systemd is absent.
    optional = stage.target / 'usr/share/containers'
    (optional / 'systemd').rmdir()
    optional.rmdir()
    rejected = []
    for relative in ('run/systemd/generator', 'usr/share',
                     'var/lib/platform-config/monitoring-etcd-bootstrap.json', 'var'):
        for error in (errno.EACCES, errno.EIO):
            for command in ('check', 'apply'):
                before = tree_snapshot(stage.case.base.work)
                result = stage.run(command, scenario={'lstat_error': {'path': relative, 'errno': error}}, success=None)
                assert ['lstat-error', relative, error] in result['events'], result
                observation = dict(path=relative, errno=error, command=command, rc=result['rc'],
                                   unchanged=tree_snapshot(stage.case.base.work) == before,
                                   published=any(event[0] == 'rename' for event in result['events']))
                if result['rc'] != 1 or result['stdout'] or not observation['unchanged'] or observation['published']:
                    rejected.append(observation)
    assert not rejected, f'lstat errors were concealed instead of rejecting before publication: {rejected}'
    assert stage.run(unchanged=True)['result']['state'] == 'fresh'

    # A missing descendant is not absence evidence through a dangling or live
    # symlink ancestor, for either the optional scan root or bootstrap marker.
    marker_parent = stage.target / 'var/lib/platform-config'
    marker_parent.rmdir()
    for parent in (optional, marker_parent):
        for destination in (stage.target / 'nonexistent', stage.target / 'proc'):
            parent.symlink_to(destination)
            for command in ('check', 'apply'):
                stage.run(command, success=False, unchanged=True)
            parent.unlink()
    assert stage.run(unchanged=True)['result']['state'] == 'fresh'


def test_complete_replay_rejects_entire_bundle_and_partial_tuple_without_repair(stage_case):
    stage = stage_case
    stage.run('apply')
    config = stage.target / 'etc/monitoring/etcd'
    final = config / 'bundles' / stage.values['revision']
    for relative in ('etcd.yml', 'bundle-contract.json', 'pki/tls.key', 'pki/ca.crt', 'pki/tls.crt'):
        path = final / relative
        original = path.read_bytes()
        path.write_bytes(original + b'foreign\n')
        for command in ('check', 'apply'):
            stage.run(command, success=False, unchanged=True)
        path.write_bytes(original)
    for path in (final / 'pki/tls.key', final / 'etcd.yml'):
        mode = stat.S_IMODE(path.stat().st_mode)
        path.chmod(0o644)
        stage.run(success=False, unchanged=True)
        path.chmod(mode)
    quadlet = stage.target / 'etc/containers/systemd/monitoring-etcd.container'
    quadlet.write_text(stage.values['quadlet'] + '[Install]\nWantedBy=multi-user.target\n')
    stage.run('apply', success=False, unchanged=True)
    quadlet.write_text(stage.values['quadlet'])
    linked = stage.target / 'outside-bundle'
    os.link(final / 'pki/tls.key', linked)
    stage.run('apply', success=False, unchanged=True)
    linked.unlink()
    certificate = final / 'pki/tls.crt'
    certificate.rename(linked)
    certificate.symlink_to(linked)
    stage.run('apply', success=False, unchanged=True)
    certificate.unlink()
    linked.rename(certificate)
    (final / 'pki').chmod(0o755)
    stage.run('apply', success=False, unchanged=True)
    (final / 'pki').chmod(0o750)
    for path in (config / 'current.next', final / 'unknown', config / 'capture', config / 'bundles/.candidate-unknown'):
        private_file(path, b'retained\n')
        stage.run('apply', success=False, unchanged=True)
        path.unlink()
    pointer = config / 'current'
    alternate = deepcopy(stage.values)
    contract = json.loads(alternate['contract'])
    contract['cluster']['token'] = 'different-reviewed-cluster'
    alternate['contract'] = json.dumps(contract)
    alternate['revision'] = sha(alternate['contract'].encode())
    alternate['config'] = alternate['config'].replace('synthetic-initial-cluster', 'different-reviewed-cluster')
    stage.run('apply', inputs=alternate, success=False, unchanged=True)
    pointer.unlink()
    stage.run('apply', success=False, unchanged=True)
    assert not pointer.exists()  # never repairs a partial tuple or adopts a bundle


@pytest.mark.parametrize('scenario', [{'interrupt': 'key'}, {'interrupt': 'bundle'}, {'race': 'bundle'},
                                    {'race': 'quadlet'}, {'mutate_source': 'bytes'}, {'mutate_source': 'replace'},
                                    {'mutate_published': True}])
def test_interruption_and_source_races_retain_evidence(stage_case, scenario):
    stage = stage_case
    result = stage.run('apply', scenario=scenario, success=False)
    config = stage.target / 'etc/monitoring/etcd'
    assert list((config / 'bundles').iterdir())
    if scenario.get('race') == 'quadlet':
        assert (stage.target / 'etc/containers/systemd/monitoring-etcd.container').read_bytes() == b'foreign racer\n'
        assert list((stage.target / 'etc/containers/systemd').glob('.monitoring-etcd.container.stage-*'))
    elif not scenario.get('mutate_published'):
        assert not os.path.lexists(config / 'current')
    if scenario.get('mutate_published'):
        # No retained journal records an exact-file replacement. The interrupted
        # invocation fails; the subsequent complete byte-exact tuple is replayable.
        stage.run(unchanged=True)
    else:
        stage.run('apply', success=False, unchanged=True)
    assert 'PRIVATE KEY' not in result['stdout'] + result['stderr']


def test_existing_pki_and_directory_locks_exclude_writers(stage_case):
    stage = stage_case
    paths = [stage.case.base.state / 'lock', stage.case.pending_root.parent,
             stage.target / 'etc/monitoring', stage.target / 'etc/containers/systemd']
    for path in paths:
        for command in ('check', 'apply'):
            stage.run(command, scenario={'locks': [(str(path), 'exclusive')]}, success=False, unchanged=True)
    for path in paths:
        stage.run(scenario={'locks': [(str(path), 'shared')]}, unchanged=True)
    for path in paths[-2:]:
        stage.run('apply', scenario={'locks': [(str(path), 'shared')]}, success=False, unchanged=True)
    assert stage.run('apply', scenario={'locks': [(str(paths[0]), 'shared'), (str(paths[1]), 'shared')]})['result']['changed']


@pytest.mark.parametrize('source', ['versions-root', 'selected-version', 'exchange-root', 'exchange-service',
                                  'exchange-requests', 'exchange-responses'])
def test_destination_parent_aliases_reject_before_writes(stage_case, source):
    stage = stage_case
    case = stage.case
    service = case.exchange / 'monitoring-etcd-member'
    aliased = {'versions-root': case.versions_root, 'selected-version': Path(stage.values['version_path']),
               'exchange-root': case.exchange, 'exchange-service': service,
               'exchange-requests': service / 'requests', 'exchange-responses': service / 'responses'}[source]
    identity = aliased.stat()
    observations = []
    for command in ('check', 'apply'):
        roots = (case.base.state, case.pending_root, case.versions_root, case.exchange)
        before = tuple(tree_snapshot(root) for root in roots), tree_snapshot(stage.target)
        result = stage.run(command, scenario={'config_parent_alias': str(aliased)}, success=None)
        assert ['config-parent-alias', identity.st_dev, identity.st_ino] in result['events'], result
        observations.append(dict(command=command, rc=result['rc'], reasons=result['reasons'],
                                 source_unchanged=tuple(tree_snapshot(root) for root in roots) == before[0],
                                 destination_unchanged=tree_snapshot(stage.target) == before[1],
                                 key_copied=any((aliased / 'etcd').rglob('tls.key'))))
    assert all(item['rc'] == 1 and item['reasons'] == ['destination-pki-alias']
               and item['source_unchanged'] and item['destination_unchanged'] and not item['key_copied']
               for item in observations), observations
