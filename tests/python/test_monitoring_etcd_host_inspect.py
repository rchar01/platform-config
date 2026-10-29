"""Execute the actual task-only play with only its target transport doubled."""
import json
from pathlib import Path
import shutil

import pytest
import yaml

from test_monitoring_etcd_host_prepare import NEVRA
from test_monitoring_etcd_host_inspect_native import PACKAGES, TOOLS
from test_monitoring_etcd_pki_boundary import HOSTS, MEMBERS


PLAY = 'monitoring-etcd-host-inspect.yml'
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
        assert args['argv'][2] == Path(v['fixture_helper']).read_text().rstrip()
        payload = json.loads(args['stdin'])
        assert set(payload) == {'host_source', 'pki_source', 'policy_source', 'address', 'mount_source',
            'podman_nevra', 'pki_roots', 'policy', 'policy_enabled', 'allow_http', 'releasever', 'pki_declared'}
        assert payload['host_source'] == Path(v['fixture_host_source']).read_text().rstrip()
        assert payload['pki_source'] == Path(v['fixture_pki_source']).read_text().rstrip()
        assert payload['policy_source'] == Path(v['fixture_policy_source']).read_text().rstrip()
        assert v['monitoring_etcd_enabled'] is False and v['monitoring_etcd_contract_ready'] is False
        with Path(v['fixture_calls']).open('a') as stream:
            stream.write(json.dumps({'host': v['inventory_hostname'], 'check': self._task.check_mode}) + '\\n')
        scenario = v.get('fixture_scenario', '')
        if scenario == 'native_failure':
            return dict(failed=True, rc=1, stdout='PRIVATE_NATIVE', stderr='PRIVATE_NATIVE')
        report = json.loads(Path(v['fixture_report']).read_text())
        if scenario == 'extra_key':
            report['private_raw'] = 'PRIVATE_NATIVE'
        if scenario == 'bad_enum':
            report['packages']['podman'] = 'PRIVATE_NATIVE'
        if scenario == 'bad_source':
            report['source_repository_ids'] = ['https://PRIVATE_NATIVE/?token=secret']
        if scenario == 'untyped_source':
            report['source_repository_ids'] = [123]
        if scenario == 'authorized':
            report['host_preparation_authorized'] = True
        return dict(changed=False, rc=0, stderr='', stdout=json.dumps(report))
'''


def report():
    return dict(schema=1, inspection='complete', host_preparation_authorized=False,
        custody='not_assessed', tools={key: 'missing' for key in TOOLS},
        packages={key: 'not_assessed' for key in PACKAGES},
        blockers=['effective_dnf_settings_unverified', 'pinned_rpm_availability_unverified',
            'package_solver_unverified', 'fresh_metadata_unverified', 'pki_not_qualified',
            'missing_tools', 'packages_not_assessed', 'static_admission_incomplete', 'pki_inputs_incomplete'],
        podman='not_assessed', store='uninitialized', image_name='absent',
        pki_inputs=dict(issuer='absent', trust='absent', transfer='absent', requester='absent'),
        pki_qualification='not_assessed', source_policy='absent', source_policy_enabled=False,
        source_declared_repository_ids=[], source_repository_ids=['baseos'], source_config_sha256=['a' * 64],
        source_dnf_config_sha256='b' * 64, source_releasever_declared='10.2', source_releasever_file='10.2',
        effective_dnf_settings='not_assessed', pinned_rpm_availability='not_assessed',
        package_solver='not_assessed', fresh_metadata='not_assessed')


@pytest.fixture
def inspect_play(repo_root, isolated_test_dir, command_runner):
    project = isolated_test_dir / 'project'
    (project / 'playbooks').mkdir(parents=True)
    (project / 'plugins/action').mkdir(parents=True)
    shutil.copy(repo_root / 'playbooks' / PLAY, project / 'playbooks' / PLAY)
    for role in ('monitoring_etcd', 'rocky_repository_policy'):
        shutil.copytree(repo_root / 'roles' / role, project / 'roles' / role)
    tasks = project / 'roles/monitoring_etcd/tasks/host_inspect.yml'
    entries = yaml.safe_load(tasks.read_text())
    for task in entries:
        if 'ansible.builtin.command' in task:
            task['inspect_transport'] = task.pop('ansible.builtin.command')
    tasks.write_text(yaml.safe_dump(entries, sort_keys=False))
    (project / 'plugins/action/inspect_transport.py').write_text(ACTION)
    (project / 'ansible.cfg').write_text('[defaults]\nroles_path=roles\naction_plugins=plugins/action\nretry_files_enabled=False\n')
    report_file = project / 'report.json'
    report_file.write_text(json.dumps(report()))
    calls_file = project / 'calls'
    values = dict(monitoring_etcd_enabled=False, monitoring_etcd_contract_ready=False,
        monitoring_etcd_cluster_members=MEMBERS, podman_host_package_nevra=NEVRA,
        monitoring_etcd_data_mount_source='/dev/mapper/etcd-test', podman_host_storage_contract_enabled=True,
        podman_host_storage_mountpoint='/var/lib/containers', podman_host_graphroot='/var/lib/containers/storage',
        firewalld_service_enabled=False, firewalld_service_state='stopped',
        pki_host_local_certificate_state_root='/var/lib/pki/state',
        pki_host_local_certificate_pending_root='/var/lib/pki/tls-pending',
        pki_host_local_certificate_versions_root='/var/lib/pki/tls-versions',
        fixture_helper=str(repo_root / 'roles/monitoring_etcd/files/host-inspect.py'),
        fixture_host_source=str(repo_root / 'roles/monitoring_etcd/files/host-prepare-preflight.py'),
        fixture_pki_source=str(repo_root / 'roles/monitoring_etcd/files/pki-preflight.py'),
        fixture_policy_source=str(repo_root / 'roles/rocky_repository_policy/files/platform-rocky-repository-policy'),
        fixture_calls=str(calls_file), fixture_report=str(report_file))

    def run(check=False, limit=','.join(HOSTS), override=None, overlap=None, rocky=True):
        hosts = {host: dict(ansible_connection='local', ansible_python_interpreter=shutil.which('python3'),
            ansible_become=False, monitoring_etcd_node_name=member['name'], monitoring_etcd_node_dns=member['dns'],
            monitoring_etcd_node_address=member['address']) | (override or {}).get(host, {})
            for host, member in zip(HOSTS, MEMBERS)}
        children = {'monitoring': {'hosts': hosts}}
        if rocky:
            children['rocky'] = {'hosts': {host: {} for host in HOSTS}}
        if overlap:
            children[overlap] = {'hosts': {HOSTS[-1]: {}}}
        inventory = project / 'inventory.yml'
        inventory.write_text(yaml.safe_dump({'all': {'vars': values, 'children': children}}))
        argv = ['ansible-playbook', '-i', str(inventory), str(project / 'playbooks' / PLAY)]
        if limit is not None:
            argv += ['--limit', limit]
        if check:
            argv += ['--check']
        return command_runner.run(argv, cwd=project, environment={'ANSIBLE_CONFIG': str(project / 'ansible.cfg')}, timeout=120)

    def calls():
        return [json.loads(line) for line in calls_file.read_text().splitlines()] if calls_file.exists() else []

    return run, calls


def test_actual_play_check_and_normal_keep_false_readiness_and_zero_changes(inspect_play):
    run, calls = inspect_play
    for check in (False, True):
        result = run(check=check).assert_success()
        assert result.stdout.count('changed=0') == 3, result.diagnostics()
        assert 'host_preparation_authorized' in result.stdout
        assert 'missing_tools' in result.stdout
    assert len(calls()) == 6
    assert {item['host'] for item in calls()} == set(HOSTS)
    assert all(item['check'] is False for item in calls())


@pytest.mark.parametrize('override', [
    {'monitoring_etcd_node_address': '999.2.3.4'}, {'monitoring_etcd_node_address': '127.0.0.1'},
    {'monitoring_etcd_cluster_members': list(reversed(MEMBERS))},
    {'monitoring_etcd_node_name': MEMBERS[0]['name']},
    {'monitoring_etcd_contract_ready': 'false'}, {'monitoring_etcd_converge': True},
    {'monitoring_etcd_orchestration_ready': True}, {'firewalld_service_enabled': 'false'},
    {'firewalld_service_state': 'started'}, {'podman_host_storage_contract_enabled': 'true'},
    {'podman_host_graphroot': '/elsewhere'}, {'podman_host_package_nevra': NEVRA.replace('5.8.2', '5.9.0')},
    {'monitoring_etcd_data_mount_source': '/dev/mapper/../wrong'},
    {'monitoring_etcd_data_mount_source': ''}, {'pki_host_local_certificate_state_root': ''}])
def test_one_invalid_host_blocks_all_target_io(inspect_play, override):
    run, calls = inspect_play
    run(override={HOSTS[-1]: override}).assert_failure()
    assert calls() == []


@pytest.mark.parametrize('limit,overlap', [(HOSTS[0], None), (None, None),
    (','.join(HOSTS), 'openbao'), (','.join(HOSTS), 'rke2_agents'), (','.join(HOSTS), 'registry_clients')])
def test_selection_and_other_service_overlap_refuse_before_io(inspect_play, limit, overlap):
    run, calls = inspect_play
    run(limit=limit, overlap=overlap).assert_failure()
    assert calls() == []


def test_cohort_must_be_within_rocky_before_target_io(inspect_play):
    run, calls = inspect_play
    run(rocky=False).assert_failure()
    assert calls() == []


@pytest.mark.parametrize('scenario', ['native_failure', 'extra_key', 'bad_enum', 'bad_source', 'untyped_source', 'authorized'])
def test_failed_or_unexpected_report_is_fatal_and_never_disclosed(inspect_play, scenario):
    run, calls = inspect_play
    result = run(override={HOSTS[-1]: {'fixture_scenario': scenario}}).assert_failure()
    assert len(calls()) == 3
    assert 'PRIVATE_NATIVE' not in result.stdout + result.stderr
    assert '"inspection": "complete"' not in result.stdout


def test_only_inline_command_can_touch_target_and_no_role_dependencies(repo_root):
    play = yaml.safe_load((repo_root / 'playbooks' / PLAY).read_text())[0]
    assert 'roles' not in play and play['gather_facts'] is False
    tasks = yaml.safe_load((repo_root / 'roles/monitoring_etcd/tasks/host_inspect.yml').read_text())
    native = [task for task in tasks if 'ansible.builtin.command' in task]
    assert len(native) == 1
    assert native[0]['check_mode'] is False and native[0]['changed_when'] is False and native[0]['no_log'] is True
    entries = tasks + [child for task in tasks for child in task.get('block', [])]
    for task in entries:
        assert not set(task) & {'ansible.builtin.include_role', 'ansible.builtin.import_role',
            'ansible.builtin.copy', 'ansible.builtin.package', 'ansible.builtin.file',
            'ansible.builtin.setup', 'ansible.builtin.service'}
