"""Execute both shipped observers in a disposable root tree with native I/O doubles."""
import json
from contextlib import closing
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from test_monitoring_etcd_host_prepare import NEVRA, PARENTS
from test_monitoring_etcd_pki_boundary import ABSENT_UNIT, populate_boundary_target
from test_pki_host_local_trust_helper import tree_snapshot


ROOT = '/var/lib/platform-config/monitoring-etcd-pki'
TABLES = ('IDNamespace', 'ContainerConfig', 'ContainerState', 'ContainerExecSession',
          'ContainerDependency', 'ContainerVolume', 'ContainerExitCode',
          'PodConfig', 'PodState', 'VolumeConfig', 'VolumeState')


def initialize_store(target):
    """Real SQLite snapshot with the pinned schema's owner tables and DBConfig.

    Owner-table payload columns are irrelevant to this empty-only admission test;
    this is not a Podman-produced store or native runtime qualification.
    """
    graph = target / 'var/lib/containers/storage'
    graph.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(graph / 'db.sql')) as db, db:
        db.execute('CREATE TABLE DBConfig(ID INTEGER PRIMARY KEY NOT NULL, SchemaVersion INTEGER NOT NULL, '
                   'OS TEXT NOT NULL, StaticDir TEXT NOT NULL, TmpDir TEXT NOT NULL, GraphRoot TEXT NOT NULL, '
                   'RunRoot TEXT NOT NULL, GraphDriver TEXT NOT NULL, VolumeDir TEXT NOT NULL)')
        db.execute('INSERT INTO DBConfig VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', (
            1, 1, 'linux', '/var/lib/containers/storage/libpod', '/run/libpod', '/var/lib/containers/storage',
            '/run/containers/storage', 'overlay', '/var/lib/containers/storage/volumes'))
        for name in TABLES:
            db.execute('CREATE TABLE ' + name + '(ID TEXT PRIMARY KEY NOT NULL)')
    for path in PARENTS:
        (target / path.lstrip('/')).mkdir(parents=True, exist_ok=True, mode=0o755)
    for name in ('openssl', 'ssh-keygen'):
        path = target / 'usr/bin' / name
        path.write_text('synthetic binary metadata\n')
        path.chmod(0o755)


def observe(source, boundary, target, scenarios):
    native = {'__name__': '_host_prepare_native'}
    exec(compile(source, '<host-preflight>', 'exec'), native)
    os.chroot(target)
    os.chdir('/')
    values = dict(source=boundary, address='192.0.2.11', mount_source='/dev/etcd', podman_nevra=NEVRA,
                  pki_roots=[ROOT + suffix for suffix in ('/state', '/tls-pending', '/tls-versions')],
                  prepared=False, parents=[])
    outcomes = []
    for scenario in scenarios:
        events = []

        def command(argv, **kwargs):
            events.append(argv)
            assert kwargs['timeout'] == 30 and kwargs['check'] is False
            assert kwargs['env'] == {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}
            if not scenario.get('inputs', {}).get('prepared', False):
                assert Path(argv[0]).name != 'podman', 'pre-barrier observer must not invoke Podman'
            rc, error = 0, b''
            if argv[:2] == ['/usr/bin/rpm', '-q']:
                if argv[-1] == 'podman':
                    present = Path('/usr/bin/podman').exists()
                    rc = scenario.get('rpm_rc', 0 if present else 1)
                    value = scenario.get('nevra', NEVRA) if present else 'package podman is not installed\n'
                else:
                    value = '\n'.join(native['PACKAGES'][:-1] if scenario.get('missing_tool') else native['PACKAGES'])
            elif argv[:2] == ['/usr/sbin/ip', '-j']:
                value = [{'addr_info': [{'family': 'inet', 'scope': 'global', 'local': scenario.get('address', '192.0.2.11')}]}]
            elif argv[0] == '/usr/bin/findmnt':
                storage = '--evaluate' in argv
                mount = dict(target='/var/lib/containers' if storage else '/srv/monitoring/etcd',
                             source='/dev/containers' if storage else '/dev/etcd', fstype='xfs',
                             options='rw,nosuid,nodev', fsroot='/')
                mount.update(scenario.get('containers_mount' if storage else 'data_mount', {}))
                value = {'filesystems': [mount]}
                if '--target' in argv:
                    value = {'filesystems': [{'target': scenario.get('graphroot_mount', '/var/lib/containers')}]}
            elif argv[0] == '/usr/sbin/xfs_info':
                value = scenario.get('geometry', 'ftype=1')
            elif argv[:2] == ['/usr/bin/systemctl', 'show']:
                state = dict(ABSENT_UNIT) if argv[2] in ('etcd.service', 'monitoring-etcd.service') else dict(
                    LoadState='loaded', ActiveState='inactive', SubState='dead', UnitFileState='disabled')
                state.update(scenario.get('units', {}).get(argv[2], {}))
                value = '\n'.join(f'{key}={value}' for key, value in state.items())
            elif argv[:2] == ['/usr/bin/podman', 'info']:
                store = dict(graphRoot='/var/lib/containers/storage', graphDriverName='overlay',
                             graphStatus={'Backing Filesystem': 'xfs', 'Supports d_type': 'true'})
                store.update(scenario.get('store', {}))
                value = dict(host={'security': {'rootless': False}}, store=store)
            elif argv[:2] == ['/usr/bin/podman', 'ps']:
                value = [{'Id': 'a' * 64}] if scenario.get('container') else []
            elif argv[:3] == ['/usr/bin/podman', 'container', 'inspect']:
                value = [dict(Name='monitoring-etcd', ImageName='gcr.io/etcd-development/etcd', Mounts=[])]
            else:
                raise AssertionError('Unexpected command: ' + repr(argv))
            if scenario.get('failure') == Path(argv[0]).name:
                rc, error = 1, b'native error'
            text = value if isinstance(value, str) else json.dumps(value)
            return SimpleNamespace(returncode=rc, stdout=text.encode(), stderr=error)

        with patch.object(native['subprocess'], 'run', command):
            try:
                result = native['preflight']({**values, **scenario.get('inputs', {})})
            except Exception as error:
                outcomes.append(dict(ready=False, reason=str(error), events=events))
            else:
                outcomes.append(dict(**result, events=events))
    return outcomes


@pytest.fixture
def native_case(repo_root, isolated_test_dir, namespace_root_runner):
    target = isolated_test_dir / 'target'
    populate_boundary_target(target)
    for name in ('var/lib/containers', 'usr/bin', 'usr/local/libexec', 'var/lib/pki'):
        (target / name).mkdir(parents=True, mode=0o755, exist_ok=True)
    script = '''
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_monitoring_etcd_host_prepare_native import observe
source = Path(sys.argv[2]).read_text()
boundary = Path(sys.argv[3]).read_text()
print(json.dumps(observe(source, boundary, sys.argv[4], json.loads(sys.argv[5]))))
'''

    def run(scenarios=None):
        before = tree_snapshot(target)
        result = namespace_root_runner.run(['python3', '-c', script, repo_root / 'tests/python',
            repo_root / 'roles/monitoring_etcd/files/host-prepare-preflight.py',
            repo_root / 'roles/monitoring_etcd/files/pki-preflight.py', target,
            json.dumps(scenarios or [{}])], environment={'HOME': '/root', 'XDG_CONFIG_HOME': ''}).assert_success()
        assert tree_snapshot(target) == before
        return json.loads(result.stdout)

    return target, run


def test_native_absent_runtime_is_readonly_and_does_not_call_podman(native_case):
    _, run = native_case
    result, = run()
    assert result['ready'] and not result['podman_present'], result
    assert not any(argv[0] == '/usr/bin/podman' for argv in result['events'])
    cases = [{'rpm_rc': 2}, {'geometry': 'ftype=0'}, {'containers_mount': {'fsroot': '/subtree'}},
             {'containers_mount': {'options': 'rw,noexec'}}, {'containers_mount': {'fstype': 'ext4'}},
             {'data_mount': {'options': 'rw,nodev'}}, {'address': '192.0.2.99'}, {'failure': 'findmnt'},
             {'units': {'firewalld.service': {'ActiveState': 'active'}}},
              {'units': {'firewalld.service': {'UnitFileState': 'enabled'}}},
              {'units': {'firewalld.service': {'LoadState': 'not-found', 'UnitFileState': ''}}},
             {'units': {'monitoring-etcd.service': {'LoadState': 'loaded'}}},
             {'inputs': {'pki_roots': ['/var/lib/pki/state', '/var/lib/pki/state/child', '/other']}},
             {'inputs': {'prepared': True}}, {'inputs': {'mount_source': ''}},
             {'inputs': {'mount_source': '/dev/../etcd'}}, {'inputs': {'mount_source': '/dev/other'}}]
    for scenario, result in zip(cases, run(cases)):
        assert not result['ready'], (scenario, result)


def test_native_exact_runtime_replay_and_refusal_matrix(native_case):
    target, run = native_case
    executable = target / 'usr/bin/podman'
    executable.write_text('synthetic executable metadata only\n')
    executable.chmod(0o755)
    # Installed but uninitialized: no Podman calls and no store initialization.
    fresh, = run()
    assert fresh['ready'] and fresh['podman_present'] and not fresh['initialized'], fresh
    initialize_store(target)
    replay, = run()
    assert replay['ready'] and replay['initialized'], replay
    assert not any(argv[0] == '/usr/bin/podman' for argv in replay['events'])
    good, = run([{'inputs': {'prepared': True}}])
    assert good['ready'] and good['podman_present'], good
    cases = [{'nevra': NEVRA.replace('5.8.2', '5.9.0')}, {'rpm_rc': 125},
             {'inputs': {'prepared': True}, 'container': True},
             {'inputs': {'prepared': True}, 'store': {'graphRoot': '/elsewhere'}},
             {'inputs': {'prepared': True}, 'failure': 'podman'},
             {'graphroot_mount': '/var/lib/containers/storage'},
             {'inputs': {'prepared': True}, 'missing_tool': True}]
    for scenario, result in zip(cases, run(cases)):
        assert not result['ready'], (scenario, result)
        if 'nevra' in scenario:
            assert result['reason'] == 'installed-podman-drift'
            assert not any(argv[0] == '/usr/bin/podman' for argv in result['events'])


def test_native_retained_artifacts_symlinks_and_owner_modes(native_case):
    target, run = native_case
    (target / ROOT.lstrip('/')).mkdir()
    for relative in (ROOT.lstrip('/') + '/state', ROOT.lstrip('/') + '/tls-pending', ROOT.lstrip('/') + '/tls-versions',
                     'etc/monitoring/etcd', 'srv/monitoring/etcd/member',
                     'run/systemd/generator/monitoring-etcd.service',
                     'usr/local/libexec/platform-monitoring-etcd-pki'):
        path = target / relative
        path.write_text('retained\n')
        result, = run()
        assert not result['ready'], (relative, result)
        path.unlink()
    data = target / 'srv/monitoring/etcd'
    data.chmod(0o700)
    result, = run()
    assert result['reason'] == 'fresh-data-owner'
    data.chmod(0o755)
    graphroot = target / 'var/lib/containers/storage'
    graphroot.symlink_to('/srv/monitoring/etcd', target_is_directory=True)
    result, = run()
    assert not result['ready']
    graphroot.unlink()
    config = target / 'etc/containers/storage.conf'
    config.write_text('[storage]\ngraphroot="/elsewhere"\n')
    result, = run()
    assert result['reason'] == 'storage-config'
    config.unlink()
    process = target / 'proc/123'
    process.mkdir()
    (process / 'comm').write_text('renamed\n')
    (process / 'cmdline').write_bytes(b'/usr/local/bin/etcd\0')
    result, = run()
    assert result['reason'] == 'retained-process'


def test_native_parents_tools_and_offline_owner_refusals(native_case):
    target, run = native_case
    initial, = run()
    assert initial['ready'] and set(PARENTS) <= set(initial['parents'])
    assert not (target / 'etc/platform-config').exists()
    executable = target / 'usr/bin/podman'
    executable.write_text('synthetic executable metadata\n')
    executable.chmod(0o755)
    initialize_store(target)
    assert run([{'inputs': {'prepared': True, 'parents': initial['parents']}}])[0]['ready']
    for parent in PARENTS:
        path = target / parent.lstrip('/')
        path.chmod(0o700)
        assert run()[0]['reason'] == 'parent-metadata'
        path.chmod(0o755)
    parent = target / 'etc/platform-config'
    parent.rmdir()
    assert run()[0]['ready']
    assert run([{'inputs': {'prepared': True}}])[0]['reason'] == 'missing-parent'
    parent.symlink_to('/etc/monitoring')
    assert not run()[0]['ready']
    parent.unlink()
    parent.write_text('not a directory')
    assert not run()[0]['ready']
    parent.unlink()
    parent.mkdir(mode=0o755)
    for name in ('openssl', 'ssh-keygen'):
        path = target / 'usr/bin' / name
        path.chmod(0o644)
        assert run([{'inputs': {'prepared': True}}])[0]['reason'] == 'missing-pki-binary'
        path.chmod(0o755)
    graph = target / 'var/lib/containers/storage'
    for table in ('ContainerConfig', 'ContainerState', 'PodConfig', 'VolumeConfig'):
        with closing(sqlite3.connect(graph / 'db.sql')) as db, db:
            db.execute('INSERT INTO ' + table + ' VALUES (?)', ('retained-owner',))
        assert run()[0]['reason'] == 'retained-owner'
        with closing(sqlite3.connect(graph / 'db.sql')) as db, db:
            db.execute('DELETE FROM ' + table)
    for suffix in ('-wal', '-journal'):
        journal = graph / ('db.sql' + suffix)
        journal.write_text('uncertain transaction')
        assert not run()[0]['ready']
        journal.unlink()
    inventory = graph / 'overlay-containers'
    inventory.mkdir(mode=0o700)
    (inventory / 'containers.json').write_text('[]')
    assert run()[0]['ready']
    (inventory / 'containers.json').write_text('[{"id":"retained"}]')
    assert run()[0]['reason'] == 'retained-container'
    (inventory / 'containers.json').write_text('[]')
    (inventory / ('a' * 64)).mkdir()
    assert run()[0]['reason'] == 'retained-container'
    (inventory / ('a' * 64)).rmdir()
    images = graph / 'overlay-images'
    images.mkdir(mode=0o700)
    (images / 'images.json').write_text(json.dumps([{'names': [
        'gcr.io/etcd-development/etcd@sha256:a491baeaa0cb0c9cd89c0062ac44ece53886e3e5bddad18d2daf36678ce665b6']}]))
    result, = run()
    assert result['ready'] and result['image_named']
    assert not any(argv[0] == '/usr/bin/podman' for argv in result['events'])
    with closing(sqlite3.connect(graph / 'db.sql')) as db, db:
        db.execute('UPDATE DBConfig SET SchemaVersion = 2')
    assert run()[0]['reason'] == 'database-config'
    (graph / 'db.sql').write_bytes(b'corrupt SQLite')
    assert not run()[0]['ready']
