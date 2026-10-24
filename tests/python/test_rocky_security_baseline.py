"""Execute shipped routes/includes with synthetic target I/O, never SSH or DNF."""
from __future__ import annotations

import json
import shutil

import pytest
import yaml

from test_alloy_fresh_install import no_connection_environment


IO = r'''
import base64
import json
from pathlib import Path
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        args = dict(self._task.args)
        kind = args.pop('_kind')
        path = Path(task_vars['fixture_state'])
        state = json.loads(path.read_text())
        event = dict(kind=kind, args=args, check=self._task.check_mode)
        with Path(task_vars['fixture_events']).open('a') as stream:
            stream.write(json.dumps(event) + '\n')
        result = dict(changed=False)
        if kind == 'setup':
            result['ansible_facts'] = dict(ansible_distribution='Rocky',
                ansible_distribution_version=task_vars.get('fixture_os', '10.2'),
                ansible_architecture='x86_64')
        elif kind == 'command':
            argv = args['argv']
            result.update(rc=0, stdout='', stderr='', stdout_lines=[])
            if argv[0] == '/usr/bin/python3':
                if 'platform-rocky-repository-policy:' in argv[2]:
                    if task_vars.get('fixture_source_mismatch', False):
                        result.update(failed=True, rc=1, stderr='effective DNF releasever differs')
                else:
                    request = json.loads(args['stdin'])
                    assert request['baseline']['id'] == 'example-baseline'
                    assert 'curl' in request['required_names']
                    assert task_vars.get('id') is None, 'baseline leaked out of namespace'
                    changes = ['curl-0:1.0-10.x86_64']
                    if task_vars.get('fixture_kernel', False):
                        changes.append('kernel-core-0:1.0-10.x86_64')
                    if state['packages_done']:
                        changes = []
                    target = task_vars['podman_host_package_nevra']
                    podman_change = state['podman'] != target
                    desired = '/boot/vmlinuz-1.0-10.x86_64'
                    result['stdout'] = json.dumps(dict(
                        packages=changes, podman_change=podman_change,
                        desired_kernel_evr='0:1.0-10', desired_boot_kernel=desired,
                        desired_normal_kernel_installed=state['packages_done'] and not task_vars.get('fixture_unmatched_kernel', False),
                        selected_boot_kernel=state['boot'], selected_boot_kernel_meets_floor=state['boot'] == desired,
                        selected_boot_kernel_matches_desired=state['boot'] == desired,
                        kernel_policy_matches=state['retention'] and state['kernel_assignments'] == {'UPDATEDEFAULT': 'yes', 'DEFAULTKERNEL': 'kernel-core'},
                        running_kernel='1.0-9.x86_64', running_normal_kernel_meets_floor=False,
                        kernel_activation_pending=True,
                        solver=dict(provider_spec='python3-dnf-plugin-versionlock' if state['provider'] else 'python3-dnf-plugin-versionlock-0:1-1.x86_64',
                                    provider=dict(install=[] if state['provider'] else ['python3-dnf-plugin-versionlock-0:1-1.x86_64'], replace=[]),
                                    batch=dict(install=changes + ([target] if podman_change else []), replace=[]))))
                    if task_vars.get('fixture_solver_fail', False):
                        result.update(failed=True, rc=1, stderr='native resolution rejected transaction')
            elif argv[0] == 'rpm':
                if argv[1] == '-qf':
                    result['stdout'] = ('kernel-debug-core' if task_vars.get('fixture_wrong_image', False) else 'kernel-core') + '-0:1.0-10.x86_64'
                else:
                    result['stdout'] = state['podman']
            elif argv[:4] == ['dnf', '-q', 'versionlock', 'list']:
                result['stdout_lines'] = state['lock'].splitlines()
            elif argv[0] == 'podman':
                result['stdout'] = '{}'
            elif argv[0] == '/usr/sbin/grubby':
                assert argv[2] == '/boot/vmlinuz-1.0-10.x86_64'
                if argv[1] == '--info':
                    result['stdout'] = 'kernel="' + argv[2] + '"'
                elif argv[1] == '--set-default':
                    assert not self._task.check_mode
                    if not task_vars.get('fixture_boot_failure', False):
                        state['boot'] = argv[2]
                else:
                    raise AssertionError(argv)
            else:
                raise AssertionError(argv)
        elif kind == 'dnf':
            name = args['name']
            assert args['install_weak_deps'] is task_vars.get('fixture_ordinary', False)
            if isinstance(name, list):
                assert args['allow_downgrade'] is False
                assert task_vars['podman_host_package_nevra'] in state['lock'].splitlines()
                assert state['provider'] and state['retention']
                result['changed'] = not state['packages_done'] or state['podman'] != task_vars['podman_host_package_nevra']
                if not self._task.check_mode:
                    state['packages_done'] = True
                    state['podman'] = task_vars['podman_host_package_nevra']
            elif name.startswith('podman-'):
                assert args['allow_downgrade'] is task_vars.get('fixture_ordinary', False)
                result['changed'] = state['podman'] != name
                if not self._task.check_mode:
                    state['podman'] = name
            else:
                assert name == 'python3-dnf-plugin-versionlock' or name == 'python3-dnf-plugin-versionlock-0:1-1.x86_64'
                result['changed'] = not state['provider']
                if not self._task.check_mode:
                    state['provider'] = True
        elif kind == 'stat':
            if args['path'] == '/etc/dnf/plugins/versionlock.list':
                result['stat'] = dict(exists=True, isreg=True, islnk=False, pw_name='root',
                                      gr_name='root', mode='0644')
            elif args['path'].startswith('/boot/vmlinuz-'):
                result['stat'] = dict(exists=True, isreg=True, islnk=False, uid=0)
            else:
                result['stat'] = dict(exists=task_vars.get('fixture_existing', False))
        elif kind == 'find':
            result.update(matched=int(task_vars.get('fixture_units', False)), skipped_paths={})
        elif kind == 'slurp':
            assert args['src'] == '/etc/dnf/plugins/versionlock.list'
            result['content'] = base64.b64encode(state['lock'].encode()).decode()
        elif kind == 'copy':
            assert args['dest'] == '/etc/dnf/plugins/versionlock.list'
            result['changed'] = state['lock'] != args['content']
            if not self._task.check_mode:
                state['lock'] = args['content']
        elif kind == 'lineinfile':
            assert args['path'] == '/etc/sysconfig/kernel'
            key, value = args['line'].split('=')
            result['changed'] = state['kernel_assignments'].get(key) != value
            if not self._task.check_mode:
                state['kernel_assignments'][key] = value
        elif kind == 'ini_file':
            assert args['path'] == '/etc/dnf/dnf.conf' and args['option'] == 'installonly_limit' and args['value'] == '0'
            result['changed'] = not state['retention']
            if not self._task.check_mode:
                state['retention'] = True
        elif kind == 'pause':
            result['user_input'] = task_vars.get('fixture_approval', '')
        elif kind == 'dependency':
            if args['owner'] != 'rocky_repository_policy':
                assert task_vars.get('fixture_ordinary', False), 'forbidden dependency'
        elif kind in ('service', 'file'):
            assert task_vars.get('fixture_ordinary', False), 'forbidden runtime mutation'
        elif kind == 'host_setup':
            assert state['packages_done'] or self._task.check_mode
        else:
            raise AssertionError(kind)
        path.write_text(json.dumps(state))
        return result
'''


@pytest.fixture
def baseline_case(tmp_path, repo_root, command_runner):
    root = tmp_path
    roles = root / 'roles'
    for name in ('rocky_security_baseline', 'podman_host', 'bastion_host', 'k8s_bastion_access',
                 'rocky_repository_policy'):
        shutil.copytree(repo_root / 'roles' / name, roles / name)
    # Keep real includes, guards, Jinja, defaults and Podman metadata. Substitute
    # only target I/O; the connection plugin refuses any escaped native operation.
    for owner in ('rocky_security_baseline', 'podman_host'):
        for path in (roles / owner / 'tasks').glob('*.yml'):
            content = path.read_text()
            for kind in ('setup', 'command', 'dnf', 'stat', 'find', 'slurp', 'copy', 'pause', 'file', 'service', 'lineinfile'):
                content = content.replace(f'ansible.builtin.{kind}:', f'fixture_io:\n    _kind: {kind}')
            content = content.replace('community.general.ini_file:', 'fixture_io:\n    _kind: ini_file')
            path.write_text(content)
    for name in ('podman_registry_remaps', 'rocky_repository_policy', 'container_runtime_kernel'):
        taskdir = roles / name / 'tasks'
        taskdir.mkdir(parents=True, exist_ok=True)
        (taskdir / 'main.yml').write_text(yaml.safe_dump([{
            'name': 'Observe dependency', 'fixture_io': {'_kind': 'dependency', 'owner': name},
        }]))
    (roles / 'bastion_host/tasks/main.yml').write_text(yaml.safe_dump([{
        'name': 'Observe existing host setup', 'fixture_io': {'_kind': 'host_setup'},
    }]))
    plays = root / 'playbooks'
    plays.mkdir()
    for name in ('k8s-bastion-fresh', 'k8s-bastion-security-maintenance', 'k8s-bastion-podman'):
        shutil.copyfile(repo_root / 'playbooks' / f'{name}.yml', plays / f'{name}.yml')
    ordinary = plays / 'k8s-bastion-podman.yml'
    content = yaml.safe_load(ordinary.read_text())
    content[0]['gather_facts'] = False
    ordinary.write_text(yaml.safe_dump(content))
    invdir = root / 'config/inventories/example'
    invdir.mkdir(parents=True)
    inventory = invdir / 'hosts.yml'
    candidate = root / 'config/files/k8s-bastion/example/security-baseline.yml'
    candidate.parent.mkdir(parents=True)
    candidate.write_text(yaml.safe_dump(dict(id='example-baseline', packages=[])))
    plugins = root / 'action_plugins'
    plugins.mkdir()
    (plugins / 'fixture_io.py').write_text(IO)
    state = root / 'state.json'
    state.write_text(json.dumps(dict(packages_done=False, podman='podman-7:1.0-1.x86_64',
        provider=True, retention=False, kernel_assignments={'UPDATEDEFAULT': 'yes', 'DEFAULTKERNEL': 'kernel-core'},
        boot='/boot/vmlinuz-1.0-9.x86_64',
        lock='# Keep comment\nunrelated-0:2.0-3.*\n  !podman-7:1.0-1.*\n')))
    events = root / 'events.jsonl'
    env = {**no_connection_environment(root), 'ANSIBLE_ROLES_PATH': str(roles),
           'ANSIBLE_ACTION_PLUGINS': str(plugins)}

    class Case:
        def run(self, route='security-maintenance', *, check=False, limit='bastion-example', values=None):
            variables = dict(ansible_connection='fixture_no_connection',
                fixture_state=str(state), fixture_events=str(events),
                rocky_repository_policy_enabled=True, rocky_repository_policy_releasever='10.2',
                rocky_repository_policy={'baseos': {}},
                podman_host_package_nevra='podman-7:1.0-10.x86_64',
                fixture_approval='apply bastion-example example-baseline')
            variables.update(values or {})
            children = {
                'rocky': {'hosts': {'bastion-example': {}}},
                'k8s_bastion': {'hosts': {'bastion-example': {}}},
            }
            if variables.get('fixture_forbidden_group'):
                children[variables['fixture_forbidden_group']] = {'hosts': {'bastion-example': {}}}
            if variables.get('fixture_missing_rocky'):
                del children['rocky']
            inventory.write_text(yaml.safe_dump({'all': {'vars': variables, 'children': children}}))
            events.unlink(missing_ok=True)
            result = command_runner.run(['ansible-playbook', '-i', inventory,
                plays / f'k8s-bastion-{route}.yml', *(['--limit', limit] if limit else []),
                *(['--check'] if check else [])], environment=env, timeout=60)
            calls = [json.loads(line) for line in events.read_text().splitlines()] if events.exists() else []
            return result, calls

        def state(self):
            return json.loads(state.read_text())

        def update(self, **values):
            state.write_text(json.dumps({**self.state(), **values}))

    return Case()


@pytest.mark.parametrize('values,limit,message', [
    ({}, None, 'one literal'), ({}, 'k8s_bastion', 'one literal'),
    ({'fixture_forbidden_group': 'registry'}, 'bastion-example', 'one literal'),
    ({'fixture_missing_rocky': True}, 'bastion-example', 'one literal'),
    ({'fixture_os': '10.1'}, 'bastion-example', 'already prepared'),
    ({'rocky_repository_policy_releasever': '10'}, 'bastion-example', 'already prepared'),
    ({'fixture_source_mismatch': True}, 'bastion-example', 'releasever differs'),
    ({'platform_podman_package_nevra': 'podman-7:1.0-1.x86_64'}, 'bastion-example', 'matching host-scoped'),
    ({'fixture_approval': 'yes'}, 'bastion-example', 'exact interactive'),
    ({'fixture_solver_fail': True}, 'bastion-example', 'native resolution rejected'),
])
def test_rejection_before_package_or_config_writes(baseline_case, values, limit, message):
    before = baseline_case.state()
    result, calls = baseline_case.run(values=values, limit=limit)
    result.assert_failure()
    assert message in result.stdout
    assert not any(c['kind'] in ('dnf', 'copy', 'file', 'service', 'dependency', 'lineinfile', 'ini_file') for c in calls)
    assert baseline_case.state() == before


@pytest.mark.parametrize('existing', ['fixture_existing', 'fixture_units'])
def test_fresh_rejects_existing_deployment(baseline_case, existing):
    result, calls = baseline_case.run('fresh', values={existing: True})
    result.assert_failure()
    assert 'Existing bastion deployment' in result.stdout
    assert not any(c['kind'] in ('dnf', 'copy', 'host_setup') for c in calls)


@pytest.mark.parametrize('route', ['fresh', 'security-maintenance'])
def test_check_apply_and_zero_change_replay_with_shared_lock(baseline_case, route):
    before = baseline_case.state()
    result, calls = baseline_case.run(route, check=True)
    result.assert_success()
    assert not any(c['kind'] == 'pause' for c in calls)
    assert baseline_case.state() == before
    result, calls = baseline_case.run(route)
    result.assert_success()
    assert not any(c['kind'] in ('service', 'file') for c in calls)
    assert all(c['args']['owner'] == 'rocky_repository_policy' for c in calls if c['kind'] == 'dependency')
    state = baseline_case.state()
    assert state['packages_done'] and state['podman'] == 'podman-7:1.0-10.x86_64'
    assert state['lock'] == '# Keep comment\nunrelated-0:2.0-3.*\npodman-7:1.0-10.x86_64\n'
    assert state['boot'] == '/boot/vmlinuz-1.0-10.x86_64'
    assert state['retention'] and state['kernel_assignments'] == {'UPDATEDEFAULT': 'yes', 'DEFAULTKERNEL': 'kernel-core'}
    for check in (False, True):
        result, calls = baseline_case.run(route, check=check)
        result.assert_success()
        assert 'changed=0' in result.stdout
        assert 'kernel_activation_pending' in result.stdout


def test_ordinary_podman_keeps_dependencies_and_downgrade_contract(baseline_case):
    result, calls = baseline_case.run('podman', values={'fixture_ordinary': True})
    result.assert_success()
    assert [c['args']['owner'] for c in calls if c['kind'] == 'dependency'] == [
        'podman_registry_remaps', 'rocky_repository_policy', 'container_runtime_kernel']
    assert any(c['kind'] == 'service' for c in calls)
    assert all(c['args']['allow_downgrade'] is True for c in calls
               if c['kind'] == 'dnf' and c['args']['name'].startswith('podman-'))


@pytest.mark.parametrize('values,message', [
    ({'fixture_boot_failure': True}, 'boot default or kernel policy'),
    ({'fixture_wrong_image': True}, 'not owned by the matched normal'),
    ({'fixture_unmatched_kernel': True}, 'matching normal core/modules'),
])
def test_boot_selection_requires_verified_normal_pair_and_postcondition(baseline_case, values, message):
    result, calls = baseline_case.run(values=values)
    result.assert_failure()
    assert message in result.stdout
    if not values.get('fixture_boot_failure'):
        assert not any(c['kind'] == 'command' and '--set-default' in c['args']['argv'] for c in calls)


def test_fresh_defaults_and_missing_provider_converge_without_manual_kernel_preparation(baseline_case):
    baseline_case.update(provider=False, lock='', kernel_assignments={})
    before = baseline_case.state()
    result, calls = baseline_case.run('fresh', check=True)
    result.assert_success()
    assert baseline_case.state() == before
    assert 'podman-7:1.0-10.x86_64' in result.stdout
    assert not any(c['kind'] == 'command' and '--set-default' in c['args']['argv'] for c in calls)
    result, calls = baseline_case.run('fresh')
    result.assert_success()
    provider = next(i for i, c in enumerate(calls) if c['kind'] == 'dnf')
    lock = next(i for i, c in enumerate(calls) if c['kind'] == 'copy')
    batch = next(i for i, c in enumerate(calls) if c['kind'] == 'dnf' and isinstance(c['args']['name'], list))
    assert provider < lock < batch
    assert any(c['kind'] == 'command' and c['args']['argv'][0] == '/usr/bin/python3'
               for c in calls[provider + 1:lock])
    assert baseline_case.state()['boot'] == '/boot/vmlinuz-1.0-10.x86_64'


def test_boot_default_drift_is_corrected_without_package_actions(baseline_case):
    baseline_case.run()[0].assert_success()
    baseline_case.update(boot='/boot/vmlinuz-1.0-9.x86_64')
    result, calls = baseline_case.run()
    result.assert_success()
    assert baseline_case.state()['boot'] == '/boot/vmlinuz-1.0-10.x86_64'
    assert 'selected_boot_kernel_meets_floor' in result.stdout
    assert any(c['kind'] == 'command' and '--set-default' in c['args']['argv'] for c in calls)


def test_ordinary_routes_never_load_baseline(repo_root):
    for path in (repo_root / 'playbooks').rglob('*.yml'):
        if path.name in ('k8s-bastion-fresh.yml', 'k8s-bastion-security-maintenance.yml'):
            continue
        assert 'rocky_security_baseline' not in path.read_text()
    for role in ('podman_host', 'bastion_host', 'k8s_bastion_access'):
        assert all('security-baseline.yml' not in p.read_text()
                   for p in (repo_root / 'roles' / role).rglob('*.yml'))
