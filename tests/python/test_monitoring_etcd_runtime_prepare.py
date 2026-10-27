"""Fixed preparation task chain; native security tools are separate unit doubles."""

import json
import os
import shutil

import pytest
import yaml

from test_monitoring_etcd_stopped_stage import (
    HOSTS, all_tasks, etcd_case, snapshot, stage_case, trust_case,  # noqa: F401
)


PLAY = 'monitoring-etcd-runtime-prepare.yml'

TARGET_IO = r'''
import json
from pathlib import Path
import time

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        v = task_vars or {}
        args = dict(self._task.args)
        module = v['fixture_native_module']
        root = Path(v['fixture_target'])
        log = Path(v['fixture_stage_calls'])
        previous = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        events = [e for e in previous if e['kind'] == 'runtime']
        state_path = root / 'security-double.json'
        state = json.loads(state_path.read_text()) if state_path.exists() else {'maps': [], 'rules': [], 'labels': False, 'owner': False}
        argv = args.get('argv', [])
        inspect = module == 'ansible.builtin.command' and argv[:3] == ['/usr/bin/env', 'python3', '-c']
        phase = 'inspect' if inspect else 'write'
        count = sum(e['phase'] == 'inspect' for e in events)
        record = dict(host=v['inventory_hostname'], kind='runtime', module=module, phase=phase,
                      time=time.monotonic_ns(), args=args, check_mode=bool(self._task.check_mode), count=count)
        with log.open('a') as stream:
            stream.write(json.dumps(record) + '\n')
        scenario = v.get('fixture_runtime_scenario', {})
        if inspect:
            assert not self._task.check_mode
            assert len(argv) == 5 and argv[-1] == 'check'
            assert argv[3] == Path(v['fixture_core']).with_name('runtime-prepare-preflight.py').read_text().rstrip()
            payload = json.loads(args['stdin'])
            assert payload['staging'] == v['monitoring_etcd_stopped_stage_inputs']
            assert payload['staging_source'] == Path(v['fixture_core']).read_text().rstrip()
            assert payload['security']['rules'] == sorted(set(v['monitoring_etcd_current_firewalld_rules']))
            manifest = root / 'var/lib/platform-config/monitoring-etcd-firewalld.yml'
            data = (root / 'srv/monitoring/etcd').stat()
            prepared = (state['owner'] and data.st_mode & 0o777 == 0o700
                        and len(state['maps']) == 2 and state['labels']
                        and state['rules'] == payload['security']['rules']
                        and manifest.is_file() and manifest.read_text() == payload['security']['manifest'])
            value = dict(schema=1, state='prepared' if prepared else 'fresh', changed=False,
                         revision=payload['staging']['revision'])
            result = dict(changed=False, rc=0, stdout=json.dumps(value), stderr='')
            if scenario.get('inspect') == count:
                value.update(scenario.get('public', {}))
                result['stdout'] = json.dumps(value)
                result.update(scenario.get('result', {}))
            return result
        assert not self._task.check_mode, 'check mode must not call preparation modules'
        if module in ('ansible.builtin.file', 'ansible.builtin.copy'):
            key = 'path' if module.endswith('.file') else 'dest'
            expected = '/srv/monitoring/etcd' if key == 'path' else '/var/lib/platform-config/monitoring-etcd-firewalld.yml'
            assert args[key] == expected
            args[key] = str(root / expected.lstrip('/'))
            if module.endswith('.file'):
                assert args == dict(path=str(root / expected.lstrip('/')), state='directory', owner='10001', group='10001', mode='0700')
                # The PKI fixture's unshare -Ur maps only root. Model ownership,
                # retaining the real file module for mode/idempotency checks.
                args.update(owner='0', group='0')
            self._task.args = args
            if module.endswith('.copy'):
                action = self._shared_loader_obj.action_loader.get(
                    module, task=self._task, connection=self._connection,
                    play_context=self._play_context, loader=self._loader,
                    templar=self._templar, shared_loader_obj=self._shared_loader_obj)
                result = action.run(tmp=tmp, task_vars=v)
            else:
                result = self._execute_module(module_name=module, module_args=args, task_vars=v)
                result['changed'] = result.get('changed', False) or not state['owner']
                state['owner'] = True
        elif module == 'community.general.sefcontext':
            assert args['target'] in ('/etc/monitoring/etcd(/.*)?', '/srv/monitoring/etcd(/.*)?')
            assert args['setype'] == 'container_file_t' and args['state'] == 'present'
            changed = args['target'] not in state['maps']
            state['maps'] = sorted(set(state['maps'] + [args['target']]))
            result = dict(changed=changed)
        elif module == 'ansible.posix.firewalld':
            assert args['permanent'] is True and args['immediate'] is True and args['state'] == 'enabled'
            changed = args['rich_rule'] not in state['rules']
            state['rules'] = sorted(set(state['rules'] + [args['rich_rule']]))
            result = dict(changed=changed)
        else:
            assert module == 'ansible.builtin.command'
            assert argv == ['restorecon', '-RFv', '/etc/monitoring/etcd', '/srv/monitoring/etcd']
            result = dict(changed=False, rc=0, stdout='' if state['labels'] else 'Relabeled admitted fixture', stderr='')
            state['labels'] = True
        state_path.write_text(json.dumps(state))
        if scenario.get('changed_replay') and count == 3 and module == 'ansible.builtin.file':
            result['changed'] = True
        return result
'''


@pytest.fixture
def runtime_case(stage_case):
    c, project, targets, values, run_stage, calls, clear = stage_case
    play = project / 'playbooks' / PLAY
    shutil.copy(c.repo_root / 'playbooks' / PLAY, play)
    (project / 'plugins/action/runtime_target_io.py').write_text(TARGET_IO)
    values.update(firewalld_service_enabled=True, firewalld_service_state='started',
                  podman_host_package_nevra='podman-5:5.8.2-11.el10_2.x86_64')
    for target in targets.values():
        data = target / 'srv/monitoring/etcd'
        data.mkdir(parents=True, mode=0o700, exist_ok=True)
        (target / 'var/lib/platform-config').mkdir(mode=0o755, exist_ok=True)
    for name in ('runtime_prepare_inspect.yml', 'data_ownership.yml', 'selinux_contexts.yml', 'firewalld_publish.yml'):
        path = project / 'roles/monitoring_etcd/tasks' / name
        tasks = yaml.safe_load(path.read_text())
        for task in all_tasks(tasks):
            for module in ('stage_target_io', 'ansible.builtin.file', 'ansible.builtin.copy',
                           'community.general.sefcontext', 'ansible.posix.firewalld'):
                if module in task:
                    task['runtime_target_io'] = task.pop(module)
                    if module != 'stage_target_io':
                        task.setdefault('vars', {})['fixture_native_module'] = module
        path.write_text(yaml.safe_dump(tasks, sort_keys=False))

    def run(**kwargs):
        return run_stage(play=play, **kwargs)

    return targets, run, calls, clear


def events(calls):
    return [call for call in calls if call['kind'] == 'runtime']


def test_fixed_route_check_prepare_real_replay_postcheck(runtime_case, repo_root):
    # A task-only source walk also excludes implicit package and lifecycle work.
    visited = set()
    def inspect(path):
        if path in visited:
            return
        visited.add(path)
        tasks = yaml.safe_load(path.read_text())
        if tasks and 'hosts' in tasks[0]:
            tasks = tasks[0]['tasks']
        for task in all_tasks(tasks):
            assert not set(task) & {'ansible.builtin.include_role', 'ansible.builtin.import_role',
                                   'ansible.builtin.dnf', 'ansible.builtin.service', 'ansible.builtin.systemd_service'}
            for key in ('ansible.builtin.import_tasks', 'ansible.builtin.include_tasks'):
                if key in task:
                    assert '{{' not in task[key]
                    inspect((path.parent / task[key]).resolve())
    play = repo_root / 'playbooks' / PLAY
    definition, = yaml.safe_load(play.read_text())
    assert definition['strategy'] == 'linear' and definition['any_errors_fatal'] is True
    assert not set(definition) & {'roles', 'handlers', 'serial'}
    inspect(play)
    assert not {p.name for p in visited} & {'converge.yml', 'quiesce.yml', 'selinux.yml', 'firewalld.yml'}
    targets, run, calls, clear = runtime_case
    before = snapshot(targets)
    result = run(check=True).assert_success()
    assert snapshot(targets) == before and 'preparation-required' in result.stdout
    assert len(events(calls())) == 3 and all(e['phase'] == 'inspect' for e in events(calls()))
    clear()
    run().assert_success()
    observed = events(calls())
    assert [e['phase'] for e in observed[:6]] == ['inspect'] * 6
    for host in HOSTS:
        checks = [e for e in observed if e['host'] == host and e['phase'] == 'inspect']
        assert len(checks) == 4
        assert sum(e['module'] == 'ansible.builtin.file' and e['host'] == host for e in observed) == 2
        data = (targets[host] / 'srv/monitoring/etcd').stat()
        assert (data.st_uid, data.st_gid) == (os.geteuid(), os.getegid())
        assert data.st_mode & 0o777 == 0o700
        assert json.loads((targets[host] / 'security-double.json').read_text())['owner'] is True
    clear()
    after = snapshot(targets)
    result = run(check=True).assert_success()
    assert snapshot(targets) == after and 'preparation-required' not in result.stdout
    assert 'changed=0' in result.stdout


@pytest.mark.parametrize('scenario,expected_checks', [
    ({'inspect': 0, 'result': {'failed': True, 'rc': 1, 'stderr': 'rejected'}}, 3),
    ({'changed_replay': True}, 9),
    ({'inspect': 3, 'public': {'state': 'fresh'}}, 12),
])
def test_bad_host_or_replay_or_postcheck_never_reports_success(runtime_case, scenario, expected_checks):
    _, run, calls, _ = runtime_case
    result = run(host_overrides={HOSTS[2]: {'fixture_runtime_scenario': scenario}}).assert_failure()
    observed = events(calls())
    assert sum(e['phase'] == 'inspect' for e in observed) == expected_checks
    if expected_checks == 3:
        assert all(e['phase'] == 'inspect' for e in observed)
    assert 'Report stopped etcd runtime preparation' not in result.stdout
