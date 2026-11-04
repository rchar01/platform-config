"""Execute the complete shipped play; only target command transport is doubled.

The controller disclosure validator really executes the shipped Python source.
"""
import json

import pytest
import yaml

import test_monitoring_etcd_host_inspect as inspection
from test_monitoring_etcd_host_inspect import inspect_play  # noqa: F401
from test_monitoring_etcd_host_source_inspect_native import report
from test_monitoring_etcd_pki_boundary import HOSTS


ACTION = '''
import json
from pathlib import Path
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        v = task_vars or {}
        args = self._task.args
        assert self._task.check_mode is False
        assert args['argv'][:2] == ['/usr/bin/python3', '-c']
        assert args['argv'][2] == Path(v['fixture_source_helper']).read_text().rstrip()
        payload = json.loads(args['stdin'])
        assert set(payload) == {'policy_source'}
        assert payload['policy_source'] == Path(v['fixture_policy_source']).read_text()
        assert v['monitoring_etcd_enabled'] is False
        assert v['monitoring_etcd_contract_ready'] is False
        assert v.get('rocky_repository_policy', {}) == {}
        with Path(v['fixture_source_calls']).open('a') as stream:
            stream.write(v['inventory_hostname'] + '\\n')
        report = json.loads(Path(v['fixture_source_report']).read_text())
        scenario = v.get('fixture_source_scenario', '')
        if scenario == 'failure':
            result = dict(schema=1, inspection='failed', stage=v.get('fixture_failure_stage', 'configuration'))
            if 'fixture_failure_diagnostic' in v:
                result['diagnostic'] = v['fixture_failure_diagnostic']
            return dict(changed=False, rc=1, stderr='', stdout=json.dumps(result))
        if scenario == 'extra':
            report['raw'] = 'PRIVATE_NATIVE'
        if scenario == 'counter':
            report['batch_install_count'] = 0
        if scenario == 'credential':
            report['repositories']['baseos']['mirrorlist'] = 'https://user:PRIVATE_NATIVE@example.test/path'
        if scenario == 'query':
            report['repositories']['baseos']['mirrorlist'] = 'https://example.test/path?arbitrary=PRIVATE_NATIVE'
        if scenario == 'type':
            report['repositories']['baseos']['gpgcheck'] = 1
        if scenario == 'bounds':
            report['plugins'] = report['plugins'] * 65
        if scenario == 'different':
            report['repositories']['baseos']['mirrorlist'] = 'https://different.example.test/path'
            report['releasever'] = '10'
        if scenario == 'stderr':
            return dict(changed=False, rc=1, stderr='PRIVATE_NATIVE', stdout='PRIVATE_NATIVE')
        return dict(changed=False, rc=0, stderr='', stdout=json.dumps(report))
'''


@pytest.fixture
def source_play(monkeypatch, request, repo_root, isolated_test_dir):
    original_report = inspection.report
    def observed_report():
        result = original_report()
        result['custody'] = 'observed'
        result['tools'] = {key: 'present' for key in result['tools']}
        result['source_releasever_declared'] = ''
        return result
    monkeypatch.setattr(inspection, 'report', observed_report)
    monkeypatch.setattr(inspection, 'PLAY', 'monitoring-etcd-host-source-inspect.yml')
    base_run, inspection_calls = request.getfixturevalue('inspect_play')
    project = isolated_test_dir / 'project'
    tasks = project / 'roles/monitoring_etcd/tasks/host_source_inspect.yml'
    entries = yaml.safe_load(tasks.read_text())
    for task in entries:
        if 'ansible.builtin.command' in task and 'delegate_to' not in task:
            task['source_transport'] = task.pop('ansible.builtin.command')
    tasks.write_text(yaml.safe_dump(entries, sort_keys=False))
    (project / 'plugins/action/source_transport.py').write_text(ACTION)
    calls_file = project / 'source-calls'
    report_file = project / 'source-report.json'
    report_file.write_text(json.dumps(report()))
    values = dict(fixture_source_helper=str(repo_root / 'roles/monitoring_etcd/files/host-source-inspect.py'),
        fixture_source_calls=str(calls_file), fixture_source_report=str(report_file))
    def run(override=None, **kwargs):
        overrides = {host: values | (override or {}).get(host, {}) for host in HOSTS}
        return base_run(override=overrides, **kwargs)
    def calls():
        return calls_file.read_text().splitlines() if calls_file.exists() else []
    return run, calls, inspection_calls, project


def test_normal_and_check_accept_false_readiness_absent_policy_and_different_observations(source_play):
    run, calls, _, _ = source_play
    for check in (False, True):
        result = run(check=check, override={HOSTS[-1]: {'fixture_source_scenario': 'different'}}).assert_success()
        assert result.stdout.count('changed=0') == 3, result.diagnostics()
        assert 'native_config_without_plugins' in result.stdout
        assert 'different.example.test' in result.stdout
        assert 'post_plugin_sources' in result.stdout
    assert len(calls()) == 6


@pytest.mark.parametrize('field', ['tools', 'custody'])
def test_one_host_incomplete_static_admission_blocks_all_native_source_calls(source_play, field):
    run, calls, _, project = source_play
    value = json.loads((project / 'report.json').read_text())
    if field == 'tools':
        value['tools']['openssl'] = 'missing'
    else:
        value['custody'] = 'not_assessed'
    invalid = project / 'incomplete.json'
    invalid.write_text(json.dumps(value))
    run(override={HOSTS[-1]: {'fixture_report': str(invalid)}}).assert_failure()
    assert calls() == []


@pytest.mark.parametrize('override', [{'monitoring_etcd_orchestration_ready': True},
    {'monitoring_etcd_service_enabled': True}])
def test_inactive_intent_barrier_precedes_any_target_io(source_play, override):
    run, calls, inspect_calls, _ = source_play
    run(override={HOSTS[-1]: override}).assert_failure()
    assert calls() == inspect_calls() == []


@pytest.mark.parametrize('scenario', ['extra', 'counter', 'credential', 'query', 'type', 'bounds', 'stderr'])
def test_entire_output_is_revalidated_before_any_source_disclosure(source_play, scenario):
    run, calls, _, _ = source_play
    result = run(override={HOSTS[-1]: {'fixture_source_scenario': scenario}}).assert_failure()
    assert len(calls()) == 3
    assert 'PRIVATE_NATIVE' not in result.stdout + result.stderr
    assert 'native_config_without_plugins' not in result.stdout


def test_sanitized_native_failure_remains_failure(source_play):
    run, calls, _, _ = source_play
    stages = ['configuration-files', 'plugin-options']
    result = run(override={host: {'fixture_source_scenario': 'failure', 'fixture_failure_stage': stage}
        | {'fixture_failure_diagnostic': dict(scan='initial', path_sha256='a' * 64,
            **(dict(check='path-metadata', file_sha256=None,
                    metadata=dict(type='symlink', uid=0, gid=0, mode='0777')) if host == HOSTS[0]
               else dict(check='ini-sections', file_sha256='b' * 64)))}
        for host, stage in zip(HOSTS, stages)}).assert_failure()
    assert len(calls()) == 3
    for stage in stages:
        assert stage in result.stdout
    assert 'native_config_without_plugins' in result.stdout
    assert 'ini-sections' in result.stdout
    assert 'path-metadata' in result.stdout and 'symlink' in result.stdout and '0777' in result.stdout
    assert 'no package preparation was authorized' in result.stdout


def test_partial_scope_never_reaches_any_target_io(source_play):
    run, calls, inspect_calls, _ = source_play
    run(limit=HOSTS[0]).assert_failure()
    assert calls() == inspect_calls() == []


def test_task_only_play_and_inline_disclosure_boundary(repo_root):
    play = yaml.safe_load((repo_root / 'playbooks/monitoring-etcd-host-source-inspect.yml').read_text())[0]
    assert play['strategy'] == 'linear' and play['any_errors_fatal'] is True
    assert play['gather_facts'] is False and 'roles' not in play
    tasks = yaml.safe_load((repo_root / 'roles/monitoring_etcd/tasks/host_source_inspect.yml').read_text())
    assert tasks[0]['ansible.builtin.import_tasks'] == 'host_inspect.yml'
    commands = [task for task in tasks if 'ansible.builtin.command' in task]
    assert len(commands) == 2 and commands[1]['delegate_to'] == 'localhost'
    assert commands[1]['become'] is False
    for task in tasks:
        assert not set(task) & {'ansible.builtin.include_role', 'ansible.builtin.import_role',
            'ansible.builtin.package', 'ansible.builtin.dnf', 'ansible.builtin.file', 'ansible.builtin.copy',
            'ansible.builtin.service', 'ansible.builtin.systemd_service'}
    for task in commands:
        assert task['changed_when'] is False and task['check_mode'] is False and task['no_log'] is True
