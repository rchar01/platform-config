"""Run the shipped full host chain with target-I/O doubles, never managed hosts."""
import json
from pathlib import Path
import shutil

import pytest
import yaml

from test_monitoring_etcd_pki_boundary import HOSTS, MEMBERS


PLAY = 'monitoring-etcd-host-prepare.yml'
NEVRA = 'podman-5:5.8.2-11.el10_2.x86_64'
PARENTS = ['/etc/monitoring', '/etc/platform-config', '/usr/local/libexec',
           '/var/lib/platform-config', '/var/lib/platform-config/monitoring-etcd-pki']
TARGET_IO = r'''
import base64
import json
from pathlib import Path
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        v = task_vars or {}
        args = dict(self._task.args)
        module = v['fixture_module'].split('.')[-1]
        root = Path(v['fixture_root'])
        path = root / (v['inventory_hostname'] + '.json')
        state = json.loads(path.read_text()) if path.exists() else {'packages': [], 'files': {}, 'units': {}, 'image': False, 'initialized': False}
        argv = args.get('argv', [])
        inspect = argv[:2] == ['/usr/bin/python3', '-c']
        event = dict(host=v['inventory_hostname'], module=module, argv=argv[:2] if inspect else argv,
                     inspect=inspect, check=bool(self._task.check_mode), name=self._task.get_name())
        with (root / 'calls').open('a') as stream:
            stream.write(json.dumps(event) + '\n')
        result = dict(changed=False, rc=0, stderr='', stdout='')
        changed = False
        scenario = v.get('fixture_scenario', {})
        if inspect:
            assert argv[2] == Path(v['fixture_helper']).read_text().rstrip()
            payload = json.loads(args['stdin'])
            assert set(payload) == {'source', 'address', 'mount_source', 'podman_nevra', 'pki_roots', 'prepared', 'parents'}
            assert payload['source'] == Path(v['fixture_boundary']).read_text().rstrip()
            present = v['podman_host_package_nevra'] in state['packages']
            parents = ['/etc/monitoring', '/etc/platform-config', '/usr/local/libexec',
                       '/var/lib/platform-config', '/var/lib/platform-config/monitoring-etcd-pki']
            assert not v['ansible_check_mode'] or not payload['prepared']
            if scenario.get('admission') or (payload['prepared'] and not present):
                return dict(failed=True, rc=1, stderr='native refusal', stdout='')
            if payload['prepared']:
                assert state['initialized'] and all(parent in state['files'] for parent in parents)
            result['stdout'] = json.dumps(dict(schema=1, ready=True, podman_present=present,
                initialized=state['initialized'], image_named=state['image'], parents=parents))
        elif module in ('dnf', 'package'):
            names = args['name'] if isinstance(args['name'], list) else [args['name']]
            changed = any(name not in state['packages'] for name in names)
            state['packages'] = sorted(set(state['packages'] + names))
        elif module == 'stat':
            name = args['path']
            exists = True
            if name == '/sys/module/overlay':
                exists = state['units'].get('platform-container-runtime-overlayfs-exception.service', {}).get('state') == 'started'
            elif name == '/etc/systemd/system/platform-container-runtime-overlayfs-exception.service' or name.endswith('versionlock.list'):
                exists = name in state['files']
            result['stat'] = dict(exists=exists, isreg=True, isdir=exists, islnk=False, executable=True,
                                  pw_name='root', gr_name='root', mode='0644')
        elif module in ('copy', 'file', 'template'):
            name = args.get('dest', args.get('path'))
            if args.get('state') == 'absent':
                changed = name in state['files']
                state['files'].pop(name, None)
            elif not (args.get('force') is False and name in state['files']):
                value = args.get('content', args)
                changed = state['files'].get(name) != value
                state['files'][name] = value
        elif module == 'slurp':
            result['content'] = base64.b64encode(state['files'][args['src']].encode()).decode()
        elif module in ('systemd_service', 'service'):
            assert args['name'] in ('podman.socket', 'platform-container-runtime-overlayfs-exception.service')
            if args['name'] == 'podman.socket':
                assert args['state'] == 'stopped' and args['enabled'] is False
            value = {key: args[key] for key in ('enabled', 'state')}
            changed = state['units'].get(args['name']) != value
            state['units'][args['name']] = value
        elif module == 'command':
            if Path(argv[0]).name == 'podman':
                assert not v['ansible_check_mode'], 'host check mode must never invoke Podman'
            if argv[0] == 'rpm':
                result['stdout'] = v['podman_host_package_nevra']
            elif argv[:3] == ['dnf', '-q', 'versionlock']:
                result['stdout'] = state['files']['/etc/dnf/plugins/versionlock.list']
                result['stdout_lines'] = result['stdout'].splitlines()
            elif argv[0] == 'findmnt':
                result['stdout'] = json.dumps({'filesystems': [dict(target='/var/lib/containers', source='/dev/test',
                    fstype='xfs', fsroot='/', options='rw,nosuid,nodev')]})
            elif argv[0] == 'xfs_info':
                result['stdout'] = 'ftype=1'
            elif argv[:2] == ['podman', 'info']:
                changed = not state['initialized']
                state['initialized'] = True
                result['stdout'] = json.dumps({'host': {'security': {'rootless': False}}, 'store': {
                    'graphRoot': '/var/lib/containers/storage', 'graphDriverName': 'overlay',
                    'graphStatus': {'Backing Filesystem': 'xfs', 'Supports d_type': 'true'}}})
            elif argv[:3] == ['/usr/bin/podman', 'image', 'exists']:
                result['rc'] = scenario.get('image_rc', 0 if state['image'] else 1)
            elif argv[:2] == ['/usr/bin/podman', 'pull']:
                assert not self._task.check_mode
                state['image'] = True
                changed = True
            elif argv[:3] == ['/usr/bin/podman', 'image', 'inspect']:
                result['stdout'] = json.dumps([dict(Digest=scenario.get('digest', v['monitoring_etcd_image_digest']),
                    Os='linux', Architecture='amd64', Config={'User': '0'})])
            elif argv[0] in ('/usr/sbin/modinfo', '/usr/sbin/modprobe'):
                result['stdout'] = 'synthetic module information'
            elif argv[:2] in (['systemctl', 'is-active'], ['systemctl', 'is-enabled']):
                unit = state['units'].get(argv[2], {})
                result['stdout'] = ('active' if unit.get('state') == 'started' else 'inactive') if argv[1] == 'is-active' else ('enabled' if unit.get('enabled') else 'disabled')
            else:
                raise AssertionError('Unexpected command, including any etcd execution: ' + repr(argv))
        else:
            raise AssertionError('Unexpected module: ' + module)
        result['changed'] = changed
        if not self._task.check_mode and changed:
            path.write_text(json.dumps(state, sort_keys=True))
        return result
'''


def all_tasks(tasks):
    for task in tasks:
        yield task
        for key in ('block', 'rescue', 'always'):
            yield from all_tasks(task.get(key, []))


@pytest.fixture
def host_case(repo_root, isolated_test_dir, command_runner):
    project = isolated_test_dir / 'project'
    (project / 'playbooks').mkdir(parents=True)
    (project / 'plugins/action').mkdir(parents=True)
    shutil.copy(repo_root / 'playbooks' / PLAY, project / 'playbooks' / PLAY)
    for role in ('monitoring_etcd', 'podman_host', 'podman_registry_remaps', 'rocky_repository_policy', 'container_runtime_kernel'):
        shutil.copytree(repo_root / 'roles' / role, project / 'roles' / role)
        for path in (project / 'roles' / role).glob('*/**/*.yml'):
            if path.parent.name not in ('tasks', 'handlers'):
                continue
            tasks = yaml.safe_load(path.read_text())
            for task in all_tasks(tasks or []):
                for key in list(task):
                    if key in {f'ansible.builtin.{name}' for name in ('command', 'stat', 'dnf', 'package', 'copy',
                               'file', 'template', 'slurp', 'service', 'systemd_service')}:
                        task['host_target_io'] = task.pop(key)
                        task.setdefault('vars', {})['fixture_module'] = key
            path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    (project / 'plugins/action/host_target_io.py').write_text(TARGET_IO)
    (project / 'ansible.cfg').write_text('[defaults]\nroles_path=roles\naction_plugins=plugins/action\nretry_files_enabled=False\n')
    root = project / 'target-double'
    root.mkdir()
    values = dict(monitoring_etcd_enabled=True, monitoring_etcd_contract_ready=True,
                  monitoring_etcd_cluster_members=MEMBERS, podman_host_package_nevra=NEVRA,
                  monitoring_etcd_data_mount_source='/dev/mapper/etcd-test',
                  podman_host_storage_contract_enabled=True, firewalld_service_enabled=False,
                  firewalld_service_state='stopped', rocky_repository_policy_enabled=False,
                  pki_host_local_certificate_state_root='/var/lib/platform-config/monitoring-etcd-pki/state',
                  pki_host_local_certificate_pending_root='/var/lib/platform-config/monitoring-etcd-pki/tls-pending',
                  pki_host_local_certificate_versions_root='/var/lib/platform-config/monitoring-etcd-pki/tls-versions',
                  fixture_root=str(root), fixture_helper=str(repo_root / 'roles/monitoring_etcd/files/host-prepare-preflight.py'),
                  fixture_boundary=str(repo_root / 'roles/monitoring_etcd/files/pki-preflight.py'))

    def run(check=False, limit=','.join(HOSTS), overrides=None):
        hosts = {host: dict(ansible_connection='local', ansible_python_interpreter=shutil.which('python3'),
                           ansible_become=False, monitoring_etcd_node_name=member['name'],
                           monitoring_etcd_node_dns=member['dns'], monitoring_etcd_node_address=member['address'],
                           **(overrides or {}).get(host, {})) for host, member in zip(HOSTS, MEMBERS)}
        inventory = project / 'inventory.yml'
        inventory.write_text(yaml.safe_dump({'all': {'vars': values, 'children': {'monitoring': {'hosts': hosts}}}}))
        argv = ['ansible-playbook', '-i', str(inventory), str(project / 'playbooks' / PLAY)]
        if limit is not None:
            argv += ['--limit', limit]
        if check:
            argv += ['--check']
        return command_runner.run(argv, cwd=project, environment={'ANSIBLE_CONFIG': str(project / 'ansible.cfg')}, timeout=120)

    def calls():
        return [json.loads(line) for line in (root / 'calls').read_text().splitlines()] if (root / 'calls').exists() else []

    return run, calls, root


def test_shipped_full_role_fresh_check_apply_real_second_apply_postcheck(host_case):
    run, calls, root = host_case
    run(check=True).assert_success()
    assert not list(root.glob('*.json'))
    assert not any(e['argv'][:1] == ['/usr/bin/podman'] for e in calls())
    (root / 'calls').unlink()
    run().assert_success()
    events = calls()
    assert len(events[:3]) == 3 and all(event['inspect'] for event in events[:3])
    assert {event['host'] for event in events[:3]} == set(HOSTS)
    assert any('podman_registry_remaps' in event['name'] for event in events)
    assert any('container_runtime_kernel' in event['name'] for event in events)
    assert sum(event['argv'][:2] == ['/usr/bin/podman', 'pull'] for event in events) == 3
    assert sum(event['inspect'] for event in events) == 9
    for host in HOSTS:
        state = json.loads((root / (host + '.json')).read_text())
        assert all(state['files'][parent] == dict(path=parent, state='directory', owner='root', group='root', mode='0755')
                   for parent in PARENTS)
        assert not any(path.endswith(('/state', '/tls-pending', '/tls-versions', '/etcd')) for path in state['files'])
    (root / 'calls').unlink()
    for check in (False, True):
        result = run(check=check).assert_success()
        assert result.stdout.count('changed=0') == 3, result.diagnostics()
    assert not any(event['argv'][:2] == ['/usr/bin/podman', 'pull'] for event in calls())


def test_one_native_refusal_blocks_every_dependency(host_case):
    run, calls, _ = host_case
    run(overrides={HOSTS[2]: {'fixture_scenario': {'admission': True}}}).assert_failure()
    assert len(calls()) == 3 and all(event['inspect'] for event in calls())


@pytest.mark.parametrize('limit,override', [(HOSTS[0], {}), (None, {}),
    (','.join(HOSTS), {'firewalld_service_enabled': True}),
    (','.join(HOSTS), {'monitoring_etcd_enabled': False}),
    (','.join(HOSTS), {'monitoring_etcd_contract_ready': False}),
    (','.join(HOSTS), {'monitoring_etcd_data_mount_source': ''}),
    (','.join(HOSTS), {'monitoring_etcd_data_mount_source': '/dev/mapper/../other'}),
    (','.join(HOSTS), {'monitoring_etcd_cluster_members': list(reversed(MEMBERS))})])
def test_scope_and_cohort_fail_before_target_io(host_case, limit, override):
    run, calls, _ = host_case
    run(limit=limit, overrides={HOSTS[2]: override}).assert_failure()
    assert not calls()


@pytest.mark.parametrize('scenario', [{'image_rc': 125}, {'digest': 'sha256:' + '0' * 64}])
def test_image_errors_fail_closed(host_case, scenario):
    run, calls, _ = host_case
    run(overrides={host: {'fixture_scenario': scenario} for host in HOSTS}).assert_failure()
    if 'image_rc' in scenario:
        assert not any(event['argv'][:2] == ['/usr/bin/podman', 'pull'] for event in calls())


def test_convergence_uses_same_image_block_before_runtime_execution(repo_root):
    tasks = yaml.safe_load((repo_root / 'roles/monitoring_etcd/tasks/converge.yml').read_text())
    image = next(index for index, task in enumerate(tasks) if task.get('ansible.builtin.import_tasks') == 'image.yml')
    assert tasks[image + 1]['ansible.builtin.command']['argv'][:2] == ['/usr/bin/podman', 'run']


def test_exact_installed_uninitialized_check_never_invokes_podman(host_case):
    run, calls, root = host_case
    for host in HOSTS:
        (root / (host + '.json')).write_text(json.dumps(dict(
            packages=[NEVRA], files={}, units={}, initialized=False, image=False)))
    before = {path.name: path.read_bytes() for path in root.glob('*.json')}
    run(check=True).assert_success()
    assert {path.name: path.read_bytes() for path in root.glob('*.json')} == before
    assert not any(Path(event['argv'][0]).name == 'podman' for event in calls() if event['argv'])
