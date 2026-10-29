"""Run the shipped all-cohort entry; double only target command transport."""
import json

import pytest
import yaml

import test_monitoring_etcd_host_inspect as inspection
from test_monitoring_etcd_host_inspect import inspect_play  # noqa: F401
from test_monitoring_etcd_host_qualify_native import POLICY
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
        assert args['argv'][2] == Path(v['fixture_qualify_helper']).read_text().rstrip()
        payload = json.loads(args['stdin'])
        assert set(payload) == {'operation', 'policy_source', 'policy', 'releasever', 'podman_nevra', 'kernel_packages'}
        assert payload['policy_source'] == Path(v['fixture_policy_source']).read_text()
        assert v['monitoring_etcd_enabled'] is False
        assert v['monitoring_etcd_contract_ready'] is False
        assert v.get('monitoring_etcd_orchestration_ready', False) is False
        with Path(v['fixture_qualify_calls']).open('a') as stream:
            stream.write(json.dumps({'host': v['inventory_hostname'], 'operation': payload['operation']}) + '\\n')
        scenario = v.get('fixture_qualify_scenario', '')
        if payload['operation'] == 'admit':
            if scenario == 'admission_failure':
                return dict(changed=False, rc=1, stderr='', stdout=json.dumps(
                    dict(schema=1, qualification='failed', stage='policy')))
            report = dict(schema=1, qualification='admitted', stage='complete')
        else:
            report = dict(schema=1, qualification='complete', stage='complete', fresh_metadata=True,
                versionlock_plugin='provisional_missing_provider', provider_install_count=1,
                batch_install_count=15, batch_replace_count=0, host_preparation_authorized=False)
            if scenario == 'native_failure':
                return dict(changed=False, rc=1, stderr='', stdout=json.dumps(
                    dict(schema=1, qualification='failed', stage='metadata')))
            if scenario == 'extra_key':
                report['raw'] = 'PRIVATE_NATIVE'
            if scenario == 'bad_enum':
                report['versionlock_plugin'] = 'PRIVATE_NATIVE'
            if scenario == 'bad_count':
                report['batch_install_count'] = 'PRIVATE_NATIVE'
        return dict(changed=False, rc=0, stderr='', stdout=json.dumps(report))
'''


@pytest.fixture
def qualify_play(monkeypatch, request, repo_root, isolated_test_dir):
    original_report = inspection.report
    def observed_report():
        result = original_report()
        result['custody'] = 'observed'
        result['tools'] = {key: 'present' for key in result['tools']}
        return result
    monkeypatch.setattr(inspection, 'report', observed_report)
    monkeypatch.setattr(inspection, 'PLAY', 'monitoring-etcd-host-qualify.yml')
    base_run, inspection_calls = request.getfixturevalue('inspect_play')
    project = isolated_test_dir / 'project'
    tasks = project / 'roles/monitoring_etcd/tasks/host_qualify.yml'
    entries = yaml.safe_load(tasks.read_text())
    for task in entries:
        if 'ansible.builtin.command' in task:
            task['qualify_transport'] = task.pop('ansible.builtin.command')
    tasks.write_text(yaml.safe_dump(entries, sort_keys=False))
    (project / 'plugins/action/qualify_transport.py').write_text(ACTION)
    calls_file = project / 'qualify-calls'
    values = dict(rocky_repository_policy_enabled=True, rocky_repository_policy=POLICY,
        rocky_repository_policy_releasever='10.2', rocky_repository_policy_allow_http=False,
        fixture_qualify_helper=str(repo_root / 'roles/monitoring_etcd/files/host-qualify.py'),
        fixture_qualify_calls=str(calls_file))
    def run(override=None, **kwargs):
        overrides = {host: values | (override or {}).get(host, {}) for host in HOSTS}
        return base_run(override=overrides, **kwargs)
    def calls():
        return [json.loads(line) for line in calls_file.read_text().splitlines()] if calls_file.exists() else []
    return run, calls, inspection_calls, project


def test_normal_and_check_use_same_qualification_with_false_readiness(qualify_play):
    run, calls, _, _ = qualify_play
    for check in (False, True):
        result = run(check=check).assert_success()
        assert result.stdout.count('changed=0') == 3, result.diagnostics()
        assert 'provisional_missing_provider' in result.stdout
        assert '"host_preparation_authorized": false' in result.stdout
    assert [r['operation'] for r in calls()] == ['admit'] * 3 + ['qualify'] * 3 + ['admit'] * 3 + ['qualify'] * 3


@pytest.mark.parametrize('override', [
    {'rocky_repository_policy_enabled': False}, {'rocky_repository_policy': {}},
    {'rocky_repository_policy_allow_http': True}, {'rocky_repository_policy_releasever': '10.1'},
    {'container_runtime_kernel_packages': ['alternative']}, {'container_runtime_kernel_packages': 'kmod'},
    {'monitoring_etcd_orchestration_ready': True}])
def test_incoherent_or_absent_policy_stops_cohort_before_native_configuration(qualify_play, override):
    run, calls, _, _ = qualify_play
    run(override={HOSTS[-1]: override}).assert_failure()
    assert calls() == []


@pytest.mark.parametrize('field', ['tools', 'custody'])
def test_incomplete_static_observation_cannot_reach_metadata(qualify_play, field):
    run, calls, _, project = qualify_play
    report = json.loads((project / 'report.json').read_text())
    if field == 'tools':
        report['tools']['openssl'] = 'missing'
    else:
        report['custody'] = 'not_assessed'
    invalid = project / 'incomplete.json'
    invalid.write_text(json.dumps(report))
    run(override={HOSTS[-1]: {'fixture_report': str(invalid)}}).assert_failure()
    assert calls() == []


def test_one_native_admission_failure_blocks_all_metadata(qualify_play):
    run, calls, _, _ = qualify_play
    run(override={HOSTS[-1]: {'fixture_qualify_scenario': 'admission_failure'}}).assert_failure()
    assert len(calls()) == 3
    assert {r['operation'] for r in calls()} == {'admit'}


@pytest.mark.parametrize('scenario', ['native_failure', 'extra_key', 'bad_enum', 'bad_count'])
def test_native_failure_and_untrusted_reports_never_disclose_raw_data(qualify_play, scenario):
    run, calls, _, _ = qualify_play
    result = run(override={HOSTS[-1]: {'fixture_qualify_scenario': scenario}}).assert_failure()
    assert len(calls()) == 6
    assert 'PRIVATE_NATIVE' not in result.stdout + result.stderr


def test_partial_scope_stops_before_any_inspection(qualify_play):
    run, calls, inspection_calls, _ = qualify_play
    run(limit=HOSTS[0]).assert_failure()
    assert calls() == inspection_calls() == []


def test_task_entry_contains_no_role_dependencies_or_persistent_mutators(repo_root):
    play = yaml.safe_load((repo_root / 'playbooks/monitoring-etcd-host-qualify.yml').read_text())[0]
    assert play['strategy'] == 'linear' and play['any_errors_fatal'] is True
    assert play['gather_facts'] is False and 'roles' not in play
    tasks = yaml.safe_load((repo_root / 'roles/monitoring_etcd/tasks/host_qualify.yml').read_text())
    assert tasks[0]['ansible.builtin.import_tasks'] == 'host_inspect.yml'
    for task in tasks:
        assert not set(task) & {'ansible.builtin.include_role', 'ansible.builtin.import_role',
            'ansible.builtin.package', 'ansible.builtin.dnf', 'ansible.builtin.file', 'ansible.builtin.copy',
            'ansible.builtin.service', 'ansible.builtin.systemd_service'}
        if 'ansible.builtin.command' in task:
            assert task['changed_when'] is False and task['check_mode'] is False and task['no_log'] is True
