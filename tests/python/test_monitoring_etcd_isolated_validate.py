"""Shipped isolated-validation route with the existing stopped-stage sandbox.

Only the new native action is adapted here. Existing source/trust/CA admission
and template rendering execute through stage_case; the isolated command double
proves orchestration and evidence gates, not native Podman or TLS readiness.
"""
from __future__ import annotations

import shutil

import pytest
import yaml

from test_monitoring_etcd_stopped_stage import (
    HOSTS, INPUTS, all_tasks, etcd_case, snapshot, stage_case, trust_case,  # noqa: F401
)


PLAY = 'monitoring-etcd-validate.yml'
CORE = 'roles/monitoring_etcd/files/isolated-validate.py'


ISOLATED_IO = r'''
import json
from pathlib import Path
import time

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        variables = task_vars or {}
        args = dict(self._task.args)
        argv = args['argv']
        assert variables['fixture_native_module'] == 'ansible.builtin.command'
        assert len(argv) == 5 and argv[:3] == ['/usr/bin/env', 'python3', '-c']
        stage_source = Path(variables['fixture_core'])
        assert argv[3] == stage_source.with_name('isolated-validate.py').read_text().rstrip()
        command = argv[4]
        assert command in ('check', 'test')
        assert self._task.check_mode is False
        inputs = json.loads(args['stdin'])
        assert set(inputs) == {'staging_source', 'staging'}
        assert inputs['staging_source'] == stage_source.read_text().rstrip()
        assert inputs['staging'] == variables['monitoring_etcd_stopped_stage_inputs']
        log = Path(variables['fixture_stage_calls'])
        previous = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        count = sum(call['kind'] == 'isolated' and call['command'] == command for call in previous)
        phase = 'test' if command == 'test' else 'precheck' if count == 0 else 'postcheck'
        record = dict(host=variables['inventory_hostname'], task=self._task.get_name(), kind='isolated',
                      module='ansible.builtin.command', command=command, phase=phase, inputs=inputs,
                      time=time.monotonic_ns(), check_mode=bool(self._task.check_mode))
        with log.open('a') as stream:
            stream.write(json.dumps(record) + '\n')
        value = dict(schema=1, state='ready' if command == 'check' else 'validated',
                     changed=command == 'test', revision=inputs['staging']['revision'])
        result = dict(changed=False, rc=0, stdout=json.dumps(value), stderr='')
        scenario = variables.get('fixture_isolated_scenario', {})
        if scenario.get('phase') == phase:
            value.update(scenario.get('public', {}))
            result['stdout'] = json.dumps(value)
            result.update(scenario.get('result', {}))
            for key in scenario.get('omit', []):
                result.pop(key, None)
        return result
'''


@pytest.fixture
def isolated_case(stage_case):
    c, project, targets, values, run_stage, calls, clear = stage_case
    assert (project / CORE).is_file(), 'Native isolated-validate.py must be supplied before qualification'
    play = project / 'playbooks' / PLAY
    shutil.copy(c.repo_root / 'playbooks' / PLAY, play)
    (project / 'plugins/action/isolated_target_io.py').write_text(ISOLATED_IO)
    # stage_case already instruments the shared source/PKI/task chain. Replace
    # only the new helper commands, retaining the actual shipped task ordering.
    for path in (project / 'roles/monitoring_etcd/tasks').glob('isolated_validate*.yml'):
        tasks = yaml.safe_load(path.read_text())
        for task in all_tasks(tasks):
            if 'stage_target_io' in task:
                task['isolated_target_io'] = task.pop('stage_target_io')
        path.write_text(yaml.safe_dump(tasks, sort_keys=False))

    def run(**kwargs):
        return run_stage(play=play, **kwargs)

    return targets, run, calls, clear


def isolated_calls(calls):
    return [call for call in calls if call['kind'] == 'isolated']


def test_shipped_route_is_fixed_task_only_and_shares_stopped_preflight(repo_root):
    path = repo_root / 'playbooks' / PLAY
    play, = yaml.safe_load(path.read_text())
    assert play['hosts'] == 'all' and play['become'] is True and play['gather_facts'] is False
    assert play['strategy'] == 'linear' and play['any_errors_fatal'] is True
    assert not {'roles', 'pre_tasks', 'handlers', 'serial'} & play.keys()
    visited = set()
    allowed = {'ansible.builtin.assert', 'ansible.builtin.include_tasks', 'ansible.builtin.import_tasks',
               'ansible.builtin.include_vars', 'ansible.builtin.set_fact', 'ansible.builtin.command',
               'ansible.builtin.stat', 'ansible.builtin.debug', 'monitoring_etcd_pki_sources'}
    keys = {'name', 'vars', 'when', 'loop', 'loop_control', 'register', 'changed_when', 'check_mode',
            'no_log', 'diff', 'delegate_to', 'become'}

    def inspect(tasks, source):
        for task in tasks:
            assert set(task) - keys <= allowed, (source, task)
            for key in ('ansible.builtin.include_tasks', 'ansible.builtin.import_tasks'):
                if key in task:
                    assert isinstance(task[key], str) and '{{' not in task[key]
                    child = (source.parent / task[key]).resolve()
                    if child not in visited:
                        visited.add(child)
                        inspect(yaml.safe_load(child.read_text()), child)
            if 'ansible.builtin.command' in task and source.name.startswith('isolated_validate'):
                assert task['no_log'] is True and task['diff'] is False
                argv = task['ansible.builtin.command']['argv']
                assert argv[:3] == ['/usr/bin/env', 'python3', '-c'] and len(argv) == 5
                assert argv[-1] in ('check', 'test')
                if argv[-1] == 'check':
                    assert task['changed_when'] is False and task['check_mode'] is False

    inspect(play['tasks'], path)
    names = {path.name for path in visited}
    assert {'stopped_stage_preflight.yml', 'stopped_stage_result.yml', 'stopped_stage_inputs.yml',
            'stopped_stage_pki.yml', 'bundle_contract.yml'} <= names
    assert not {'stopped_stage_apply.yml', 'converge.yml', 'bundle.yml', 'quiesce.yml',
                'filesystem_prepare.yml', 'trust_install.yml', 'pki_boundary.yml'} & names
    stage = yaml.safe_load((repo_root / 'roles/monitoring_etcd/tasks/stopped_stage.yml').read_text())
    assert stage[0]['ansible.builtin.import_tasks'] == 'stopped_stage_preflight.yml'
    assert PLAY not in (repo_root / 'playbooks/site.yml').read_text()


def test_check_is_readonly_and_normal_run_tests_once_then_postchecks(isolated_case):
    targets, run, calls, clear = isolated_case
    before = snapshot(targets)
    result = run(check=True).assert_success()
    checks = isolated_calls(calls())
    assert [call['command'] for call in checks] == ['check'] * 3
    assert {call['host'] for call in checks} == set(HOSTS)
    assert 'changed=0' in result.stdout and 'prerequisites-only' in result.stdout
    assert 'validated-this-invocation' not in result.stdout
    assert snapshot(targets) == before
    clear()
    result = run().assert_success()
    events = isolated_calls(calls())
    assert [call['command'] for call in events] == ['check'] * 3 + ['test'] * 3 + ['check'] * 3
    for batch in (events[:3], events[3:6], events[6:]):
        assert {call['host'] for call in batch} == set(HOSTS)
    for call in events:
        assert set(call['inputs']['staging']) == INPUTS
        assert call['check_mode'] is False
        assert call['inputs'] == next(event['inputs'] for event in events if event['host'] == call['host'])
    assert 'validated-this-invocation' in result.stdout and 'prerequisites-only' not in result.stdout
    assert 'changed=1' in result.stdout
    # The action double creates no synthetic runtime or persistent readiness.
    assert snapshot(targets) == before


def test_late_host_failed_or_fresh_precheck_blocks_every_test(isolated_case):
    targets, run, calls, clear = isolated_case
    before = snapshot(targets)
    for scenario in ({'result': {'failed': True, 'rc': 1, 'stderr': 'native rejection'}},
                     {'public': {'state': 'fresh'}}):
        clear()
        run(host_overrides={HOSTS[2]: {'fixture_isolated_scenario': {
            'phase': 'precheck', **scenario}}}).assert_failure()
        events = isolated_calls(calls())
        assert {call['host'] for call in events} == set(HOSTS)
        assert all(call['command'] == 'check' for call in events)
    assert snapshot(targets) == before


def test_malformed_test_evidence_blocks_postcheck_and_success_summary(isolated_case):
    targets, run, calls, _ = isolated_case
    before = snapshot(targets)
    result = run(host_overrides={HOSTS[2]: {'fixture_isolated_scenario': {
        'phase': 'test', 'public': {'schema': True}}}}).assert_failure()
    assert [call['command'] for call in isolated_calls(calls())] == ['check'] * 3 + ['test'] * 3
    assert 'validated-this-invocation' not in result.stdout
    assert snapshot(targets) == before


def test_scope_and_serial_batches_rejected_before_target_io(isolated_case):
    targets, run, calls, _ = isolated_case
    before = snapshot(targets)
    for limit in (None, HOSTS[0], ','.join(HOSTS[:2]), 'outsider', 'monitoring,outsider'):
        result = run(limit=limit).assert_failure()
        assert 'explicit limit selecting all three monitoring hosts in one batch' in result.stdout
    run(serial=1).assert_failure()
    assert calls() == [] and snapshot(targets) == before
