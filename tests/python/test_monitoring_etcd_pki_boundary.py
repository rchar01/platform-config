"""Execute the shipped custody boundary with real sandbox paths and native observations.

The fixture owns actual empty directories and files. Mount, unit, container and
interface observations are controlled doubles; they do not qualify a live host.
"""
from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from test_pki_host_local_trust_helper import tree_snapshot


SOURCE = 'roles/monitoring_etcd/files/pki-preflight.py'
HOSTS = ('test-target', 'test-second', 'test-third')
MEMBERS = [dict(name=f'node-{number}', dns=f'node-{number}.test.invalid', address=f'192.0.2.{10 + number}')
           for number in range(1, 4)]
ABSENT_UNIT = dict(LoadState='not-found', ActiveState='inactive', SubState='dead', UnitFileState='',
                   FragmentPath='', SourcePath='', DropInPaths='')


def boundary_inputs() -> dict[str, Any]:
    return dict(host=HOSTS[0], mount_source='/dev/mapper/etcd-test',
                pki_roots=['/var/lib/pki/state', '/var/lib/pki/tls-pending', '/var/lib/pki/tls-versions'],
                cohort=[dict(host=host, members=deepcopy(MEMBERS), **member, enabled=True, contract_ready=True,
                             service_enabled=False, service_state='stopped', bootstrap_ready=False, activation_ready=False,
                             service='etcd-node' if index == 0 else f'etcd-node-{index + 1}', target=host,
                             profile='etcd-node-p384-sha384-v1', transport='filesystem', operation='issue')
                        for index, (host, member) in enumerate(zip(HOSTS, MEMBERS))])


def populate_boundary_target(target):
    for name in ('srv/monitoring/etcd', 'etc/monitoring', 'var/lib/platform-config', 'proc',
                 'etc/containers/systemd', 'run/containers/systemd', 'usr/share/containers/systemd',
                 'etc/systemd/system', 'run/systemd/system', 'usr/lib/systemd/system',
                 'run/systemd/generator', 'run/systemd/generator.early', 'run/systemd/generator.late'):
        (target / name).mkdir(parents=True, exist_ok=True)
    for path in (target, *[p for p in target.rglob('*') if p.is_dir()]):
        path.chmod(0o755)
    (target / 'etc/os-release').write_text('ID="rocky"\nVERSION_ID="10.1"\n')
    (target / 'etc/os-release').chmod(0o644)


def observe_boundary(source, target, inputs, scenario=None, events=None):
    """Run production preflight; adapt paths/ancestor observations, never its decisions."""
    scenario = scenario or {}
    events = events if events is not None else []
    native: dict[str, Any] = {'__name__': '_fixture_monitoring_etcd_custody'}
    exec(compile(source, '<shipped-etcd-custody>', 'exec'), native)

    def mapped_path(value):
        path = Path(value)
        if path.is_absolute() and not path.is_relative_to(target):
            return target / str(path).lstrip('/')
        return path

    native['Path'] = mapped_path
    for name in ('DATA', 'CONFIG', 'MARKER'):
        native[name] = mapped_path(native[name])
    original_lstat = Path.lstat
    ancestors = set(target.parents)

    def metadata(path, *args, **kwargs):
        info = original_lstat(path, *args, **kwargs)
        if path in ancestors:
            # Only inherited namespace ancestors are adapted. Target metadata,
            # including the actual protected empty data directory, is untouched.
            values = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
            values.update(st_uid=0, st_gid=0, st_mode=info.st_mode & ~0o022)
            return SimpleNamespace(**values)
        return info

    def native_command(argv, **kwargs):
        events.append(list(argv))
        assert kwargs['timeout'] == 30 and kwargs['check'] is False
        assert kwargs['env']['LC_ALL'] == 'C'
        rc, stderr = 0, b''
        if argv == ['/usr/sbin/ip', '-j', '-4', 'address', 'show']:
            value = scenario.get('interfaces', [{'addr_info': [{'family': 'inet', 'scope': 'global', 'local': '192.0.2.11'}]}])
        elif argv == ['/usr/bin/findmnt', '--json', '--mountpoint', str(native['DATA']), '--output', 'TARGET,SOURCE,FSTYPE,OPTIONS']:
            mount = dict(target=str(native['DATA']), source='/dev/mapper/etcd-test', fstype='xfs', options='rw,nosuid,nodev')
            mount.update(scenario.get('mount', {}))
            value = scenario.get('mounts', {'filesystems': [mount]})
        elif (len(argv) == 5 and argv[:2] == ['/usr/bin/systemctl', 'show']
              and argv[2] in ('monitoring-etcd.service', 'etcd.service') and argv[3] == '--no-pager'
              and argv[4] == '--property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath,SourcePath,DropInPaths'):
            state = {**ABSENT_UNIT, **scenario.get('units', {}).get(argv[2], {})}
            value = scenario.get('unit_output', {}).get(argv[2], '\n'.join(f'{key}={value}' for key, value in state.items()) + '\n')
        elif argv == ['/usr/bin/podman', 'ps', '--all', '--format', 'json']:
            value = scenario.get('containers', [])
        elif len(argv) == 4 and argv[:3] == ['/usr/bin/podman', 'container', 'inspect']:
            assert argv[3] in {entry['Id'] for entry in scenario.get('containers', [])}
            value = scenario.get('inspected', [dict(Name='unrelated', ImageName='registry.test/busybox:v1', Mounts=[])])
        else:
            raise AssertionError(f'Unexpected native command, including any service/package mutation: {argv}')
        if scenario.get('command_failure') == Path(argv[0]).name:
            rc, stderr = 1, b'synthetic native failure'
        if scenario.get('command_stderr') == Path(argv[0]).name:
            stderr = b'synthetic warning'
        stdout = value if isinstance(value, str) else json.dumps(value)
        if scenario.get('malformed_json') == Path(argv[0]).name:
            stdout = '{invalid'
        return SimpleNamespace(returncode=rc, stdout=stdout.encode(), stderr=stderr)

    original_scandir = os.scandir

    def scan_directory(path):
        if scenario.get('walk_failure') and str(path) == str(target / 'etc/systemd/system/unreadable'):
            raise PermissionError('synthetic inaccessible service subtree')
        return original_scandir(path)

    with patch.object(Path, 'lstat', metadata), patch.object(native['subprocess'], 'run', native_command), \
            patch.object(os, 'scandir', scan_directory):
        native['preflight'](inputs)


@pytest.fixture
def boundary_case(repo_root, isolated_test_dir, namespace_root_runner):
    target = isolated_test_dir / 'target'
    populate_boundary_target(target)
    script = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_monitoring_etcd_pki_boundary import observe_boundary
events = []
try:
    observe_boundary(Path(sys.argv[2]).read_text(), Path(sys.argv[3]), json.loads(sys.argv[4]), json.loads(sys.argv[5]), events)
except Exception as error:
    print(json.dumps({'ready': False, 'reason': str(error), 'kind': type(error).__name__, 'events': events}))
else:
    print(json.dumps({'ready': True, 'events': events}))
"""

    def run(*, inputs=None, scenario=None):
        before = tree_snapshot(target)
        result = namespace_root_runner.run(['python3', '-c', script, repo_root / 'tests/python', repo_root / SOURCE,
                                            target, json.dumps(inputs or boundary_inputs()), json.dumps(scenario or {})]).assert_success()
        assert tree_snapshot(target) == before
        return json.loads(result.stdout)

    return target, run


def test_boundary_native_contract_invalid_matrix(repo_root):
    native: dict[str, Any] = {'__name__': '_boundary_contract'}
    exec(compile((repo_root / SOURCE).read_text(), SOURCE, 'exec'), native)
    good = boundary_inputs()
    assert native['contract'](good) == good['cohort'][0]
    cases = []
    for field, value in [('enabled', False), ('enabled', 1), ('contract_ready', 'true'), ('service_enabled', 'false'),
                         ('service_enabled', True), ('service_state', 'started'), ('bootstrap_ready', True),
                         ('activation_ready', True), ('host', 'UPPER'), ('target', 'other'), ('service', 'bad/name'),
                         ('service', 'etcd-node'), ('profile', 'server-p384-sha384-v1'), ('transport', 'gitlab'),
                         ('operation', 'renew'), ('name', 'unknown'), ('dns', 'other.test.invalid'), ('address', '192.0.2.99')]:
        case = deepcopy(good)
        case['cohort'][1][field] = value
        cases.append((f'node-{field}-{value}', case))
    for field, value in [('name', 'bad/name'), ('dns', 'UPPER.test.invalid'), ('dns', 'nodot'), ('address', '127.0.0.1'),
                         ('address', '0.0.0.0'), ('address', '224.0.0.1'), ('address', '192.0.2.011')]:
        case = deepcopy(good)
        for node in case['cohort']:
            node['members'][0][field] = value
        cases.append((f'member-{field}-{value}', case))
    for field in ('name', 'dns', 'address'):
        case = deepcopy(good)
        for node in case['cohort']:
            node['members'][1][field] = node['members'][0][field]
        cases.append((f'duplicate-member-{field}', case))
    for field, value in [('cohort', good['cohort'][:2]), ('host', 'absent'), ('mount_source', 'device'),
                         ('pki_roots', ['/one', '/two']), ('pki_roots', ['/one', '/two', '/bad/../root'])]:
        cases.append((field, {**deepcopy(good), field: value}))
    case = deepcopy(good)
    case['cohort'][1]['members'].reverse()
    cases.append(('cohort-disagreement', case))
    case = deepcopy(good)
    case['cohort'][2] = deepcopy(case['cohort'][1])
    cases.append(('duplicate-node', case))
    for name, case in cases:
        with pytest.raises((ValueError, TypeError, KeyError), match='.') as rejected:
            native['contract'](case)
        assert rejected.value, name


def test_native_boundary_accepts_actual_empty_protected_fixture(boundary_case):
    target, run = boundary_case
    result = run()
    assert result['ready'], result
    assert (target / 'srv/monitoring/etcd').stat().st_mode & 0o777 == 0o755
    assert len(result['events']) == 5
    assert [argv[2] for argv in result['events'] if argv[:2] == ['/usr/bin/systemctl', 'show']] == ['monitoring-etcd.service', 'etcd.service']
    (target / 'srv/monitoring/etcd').chmod(0o700)
    assert run()['ready']


def test_native_boundary_rejects_mount_and_local_address_observations(boundary_case):
    _, run = boundary_case
    cases = [
        {'mount': {'target': '/other'}}, {'mount': {'source': '/dev/other'}}, {'mount': {'fstype': 'ext4'}},
        {'mount': {'options': 'ro,nosuid,nodev'}}, {'mount': {'options': 'rw,nodev'}},
        {'mounts': {'filesystems': []}}, {'mounts': {'filesystems': [{}, {}]}},
        {'interfaces': []}, {'interfaces': [{'addr_info': [{'family': 'inet', 'scope': 'global', 'local': '192.0.2.12'}]}]},
        {'command_failure': 'findmnt'}, {'command_stderr': 'systemctl'}, {'malformed_json': 'podman'},
    ]
    for scenario in cases:
        result = run(scenario=scenario)
        assert not result['ready'], scenario


def test_native_boundary_rejects_loaded_generated_enabled_unknown_units(boundary_case):
    _, run = boundary_case
    for service in ('monitoring-etcd.service', 'etcd.service'):
        for change in ({'LoadState': 'loaded'}, {'UnitFileState': 'enabled'}, {'UnitFileState': 'generated'},
                       {'UnitFileState': 'masked'}, {'ActiveState': 'active'}, {'SubState': 'running'},
                       {'FragmentPath': '/run/systemd/generator/etcd.service'}, {'SourcePath': '/etc/containers/systemd/etcd.container'},
                       {'DropInPaths': '/etc/systemd/system/etcd.service.d/override.conf'}):
            result = run(scenario={'units': {service: change}})
            assert not result['ready'] and result['reason'] == 'unit-absent', (service, change, result)
        for output in ('', 'LoadState=not-found\n', '\n'.join(f'{key}={value}' for key, value in ABSENT_UNIT.items()) + '\nLoadState=not-found\n'):
            result = run(scenario={'unit_output': {service: output}})
            assert not result['ready'] and result['reason'] == 'unit-observation', result
    assert run(scenario={'command_failure': 'systemctl'})['reason'] == 'native-observation'


def test_native_boundary_rejects_retained_containers_mounts_and_processes(boundary_case):
    target, run = boundary_case
    base = {'containers': [{'Id': 'a' * 64}]}
    clean = dict(Name='unrelated', ImageName='registry.test/busybox:v1', Mounts=[])
    assert run(scenario=base)['ready']
    for key, value in [('Name', '/etcd'), ('Name', 'monitoring-etcd'), ('ImageName', 'registry.test/etcd:v3')]:
        result = run(scenario={**base, 'inspected': [{**clean, key: value}]})
        assert not result['ready'] and result['reason'] == 'retained-container', result
    for source in ('/srv/monitoring/etcd', '/srv/monitoring', '/srv/monitoring/etcd/member', '/etc/monitoring/etcd',
                   '/var/lib/pki/state', '/var/lib/pki/tls-pending/retained', '/var/lib/pki/tls-versions'):
        result = run(scenario={**base, 'inspected': [{**clean, 'Mounts': [{'Source': source}]}]})
        assert not result['ready'] and result['reason'] == 'container-mount', (source, result)
    process = target / 'proc/123'
    process.mkdir()
    for name, executable in [('etcd', b'/bin/other'), ('renamed', b'/usr/local/bin/etcd')]:
        (process / 'comm').write_text(name + '\n')
        (process / 'cmdline').write_bytes(executable + b'\0--fixture\0')
        result = run()
        assert not result['ready'] and result['reason'] == 'retained-process', result


def test_native_boundary_rejects_retained_data_config_bootstrap_and_units(boundary_case):
    target, run = boundary_case
    for relative, reason in [('srv/monitoring/etcd/member', 'retained-data'),
                             ('var/lib/platform-config/monitoring-etcd-bootstrap.json', 'retained-bootstrap'),
                             ('etc/monitoring/etcd/etcd.yml', 'retained-config'),
                             ('etc/containers/systemd/monitoring-etcd.container', 'retained-service-artifact'),
                             ('run/systemd/generator/monitoring-etcd.service', 'retained-service-artifact'),
                             ('usr/lib/systemd/system/etcd.service', 'retained-service-artifact'),
                             ('etc/systemd/system/etcd.service.d', 'retained-service-artifact')]:
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('retained fixture\n')
        result = run()
        assert not result['ready'] and result['reason'] == reason, (relative, result)
        path.unlink()
    data = target / 'srv/monitoring/etcd'
    data.chmod(0o777)
    assert run()['reason'] == 'data-metadata'
    data.chmod(0o755)
    parent = target / 'srv/monitoring'
    parent.chmod(0o777)
    assert run()['reason'] == 'protected-parent'
    parent.chmod(0o755)
    data.rmdir()
    data.symlink_to(target / 'proc', target_is_directory=True)
    assert run()['reason'] == 'data-metadata'


def test_native_boundary_rejects_unreadable_service_subtree(boundary_case):
    target, run = boundary_case
    (target / 'etc/systemd/system/unreadable').mkdir()
    result = run(scenario={'walk_failure': True})
    assert not result['ready'] and result['kind'] == 'PermissionError', result
