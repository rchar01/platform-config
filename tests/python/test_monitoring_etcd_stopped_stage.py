"""Shipped task-chain tests for the source-only etcd handoff.

Source/trust/CA/requester preflight and target stats execute shipped code against
three independent target trees. The shipped core's pure content validator receives
the untouched Ansible-rendered payload. Installed-status and publisher command
doubles exercise CLI binding, barriers and result validation, not certificate
signatures, native publication, image identity or service qualification.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
from typing import Any

import pytest
import yaml

from test_monitoring_etcd_pki import (
    CA, HELPER, PREFIX, all_tasks, etcd_case, trust_case, tree_snapshot, write_ca,  # noqa: F401
)
from test_monitoring_etcd_pki_boundary import HOSTS, MEMBERS


PLAY = 'monitoring-etcd-stopped-stage.yml'
CORE = 'roles/monitoring_etcd/files/stopped-stage.py'
INPUTS = {'pki_arguments', 'public', 'boundary_source', 'boundary', 'contract',
          'config', 'quadlet', 'revision', 'version_path'}


TARGET_IO = r'''
import hashlib
import json
from pathlib import Path
import time

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        variables = task_vars or {}
        args = dict(self._task.args)
        module = variables['fixture_native_module']
        argv = args.get('argv', [])
        host = variables['inventory_hostname']
        scenario = variables.get('fixture_scenario', {})
        log = Path(variables['fixture_stage_calls'])
        kind = 'core' if argv[:3] == ['/usr/bin/env', 'python3', '-c'] and len(argv) == 5 else 'io'
        previous = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        record = dict(host=host, task=self._task.get_name(), kind=kind, module=module,
                      time=time.monotonic_ns(), check_mode=bool(self._task.check_mode))
        if kind == 'core':
            assert module == 'ansible.builtin.command'
            assert argv[3] == Path(variables['fixture_core']).read_text().rstrip()
            command = argv[4]
            assert command in ('check', 'apply')
            inputs = json.loads(args['stdin'])
            assert set(inputs) == {'pki_arguments', 'public', 'boundary_source', 'boundary', 'contract',
                                   'config', 'quadlet', 'revision', 'version_path'}
            assert inputs['pki_arguments'] == variables['pki_etcd_arguments']
            assert inputs['public'] == variables['pki_etcd_sources']['public']
            assert inputs['version_path'] == variables['pki_host_local_certificate_versions_root'] + '/' + 'a' * 32
            assert isinstance(inputs['contract'], str)
            assert hashlib.sha256(inputs['contract'].encode()).hexdigest() == inputs['revision']
            # Exercise the frozen cohort parser and shipped closed content
            # validator on the untouched task-built payload, without publication.
            boundary = {'__name__': '_fixture_boundary_contract'}
            exec(inputs['boundary_source'], boundary)
            local = boundary['contract'](inputs['boundary'])
            native = {'__name__': '_fixture_stopped_stage_content'}
            exec(argv[3], native)
            native['content'](inputs, local)
            count = sum(call['kind'] == 'core' and call['command'] == command for call in previous)
            record.update(command=command, occurrence=count, inputs=inputs)
            with log.open('a') as stream:
                stream.write(json.dumps(record) + '\n')
            # Publication is only a protocol double: no synthetic target receipt,
            # service artifact, bundle or mutation stands in for native evidence.
            staged = scenario.get('initial_state', 'fresh') == 'staged' or any(
                call['kind'] == 'core' and call['command'] == 'apply' for call in previous)
            value = dict(schema=1, state='staged' if command == 'apply' or staged else 'fresh',
                         changed=command == 'apply' and not staged, revision=inputs['revision'])
            result = dict(changed=False, rc=0, stdout=json.dumps(value), stderr='')
            phase = 'precheck' if command == 'check' and count == 0 else 'postcheck' if command == 'check' else 'apply' if count == 0 else 'replay'
            if scenario.get('phase') == phase:
                value.update(scenario.get('public', {}))
                result['stdout'] = json.dumps(value)
                result.update(scenario.get('result', {}))
                for key in scenario.get('omit', []):
                    result.pop(key, None)
            return result
        record.update(argv=argv if '-c' not in argv else argv[:3], path=args.get('path'))
        with log.open('a') as stream:
            stream.write(json.dumps(record) + '\n')
        self._task.args = args
        action = self._shared_loader_obj.action_loader.get(
            'etcd_target_io', task=self._task, connection=self._connection,
            play_context=self._play_context, loader=self._loader,
            templar=self._templar, shared_loader_obj=self._shared_loader_obj)
        return action.run(tmp=tmp, task_vars=variables)
'''


@pytest.fixture
def stage_case(etcd_case):
    c, project, first_target, values, _, _ = etcd_case
    # The source script must actually ship; missing concurrent-agent work is a
    # hard failure, never a skipped or substituted native implementation.
    assert (project / CORE).is_file(), 'Native stopped-stage.py must be supplied before qualification'
    shutil.copy(c.repo_root / 'playbooks' / PLAY, project / 'playbooks' / PLAY)
    (project / 'plugins/action/stage_target_io.py').write_text(TARGET_IO)
    for owner in ('monitoring_etcd', 'pki_host_local_certificate'):
        for path in (project / 'roles' / owner / 'tasks').glob('*.yml'):
            tasks = yaml.safe_load(path.read_text())
            for task in all_tasks(tasks):
                if task.get('delegate_to') == 'localhost':
                    continue  # Template hashes remain actual controller stats.
                for module in ('ansible.builtin.command', 'ansible.builtin.stat', 'etcd_target_io'):
                    if module in task:
                        task['stage_target_io'] = task.pop(module)
                        if module != 'etcd_target_io':
                            task.setdefault('vars', {})['fixture_native_module'] = module
            path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    requesters = c.source / 'requesters.allowed_signers'
    requesters.write_text(''.join(f'{host} {c.key_algorithm} {c.key_payload}\n' for host in HOSTS))
    c.digests[requesters.name] = hashlib.sha256(requesters.read_bytes()).hexdigest()
    values[PREFIX + 'trust_sha256'] = c.digests
    values.update(monitoring_etcd_orchestration_ready=True, monitoring_etcd_converge=True,
                  monitoring_etcd_initial_cluster_token='synthetic-stopped-etcd', monitoring_etcd_log_level='info')
    state = first_target / 'var/lib/pki/state'
    c.prepare(state)
    for name in c.digests:
        shutil.copy(c.source / name, state / 'trust/.ingress-reviewed-v1' / name)
    c.install(state).assert_success()
    for name, mode in [('platform-monitoring-etcd-pki', 0o755), ('platform_pki_certificate.py', 0o644),
                       ('platform-pki-host-local-trust', 0o755)]:
        path = first_target / 'usr/local/libexec' / name
        shutil.copy(project / 'roles/pki_host_local_certificate/files' / name, path)
        path.chmod(mode)
    ca = first_target / CA.lstrip('/')
    shutil.copy(values[PREFIX + 'reviewed_ca_source'], ca)
    ca.chmod(0o644)
    targets, hosts = {}, {}
    for index, host in enumerate(HOSTS):
        target = first_target if index == 0 else c.work / host
        if index:
            shutil.copytree(first_target, target)
        targets[host] = target
        service = f'etcd-node-{index + 1}'
        exchange = target / 'srv/exchange-parent/exchange' / service
        for path in (exchange.parent, exchange, exchange / 'requests', exchange / 'responses'):
            path.mkdir(mode=0o755, exist_ok=True)
        version = target / 'var/lib/pki/tls-versions' / ('a' * 32)
        version.mkdir(mode=0o700, parents=True, exist_ok=True)
        version.parent.chmod(0o700)
        for name in ('ca-chain.crt', 'fullchain.crt', 'tls.key'):
            path = version / name
            if name == 'ca-chain.crt':
                path.write_bytes(ca.read_bytes())
            else:
                path.write_text(f'Synthetic CLI-double input: {host} {name}\n')
            path.chmod(0o600)
        hosts[host] = {
            PREFIX + 'target': host, PREFIX + 'requester_principal': host, PREFIX + 'service': service,
            PREFIX + 'common_name': MEMBERS[index]['dns'], PREFIX + 'dns_sans': [MEMBERS[index]['dns']],
            PREFIX + 'ip_sans': [MEMBERS[index]['address']],
            'monitoring_etcd_node_name': MEMBERS[index]['name'], 'monitoring_etcd_node_dns': MEMBERS[index]['dns'],
            'monitoring_etcd_node_address': MEMBERS[index]['address'], 'fixture_target': str(target),
            'fixture_calls': str(c.work / (host + '-pki.jsonl')),
            'fixture_stage_calls': str(c.work / (host + '-stage.jsonl')), 'fixture_core': str(project / CORE),
        }

    def calls():
        result = []
        for host in HOSTS:
            path = c.work / (host + '-stage.jsonl')
            if path.exists():
                result.extend(json.loads(line) for line in path.read_text().splitlines())
        return sorted(result, key=lambda call: call['time'])

    def clear_calls():
        for host in HOSTS:
            path = c.work / (host + '-stage.jsonl')
            path.unlink(missing_ok=True)

    def run(*, check=False, limit='monitoring', overrides=None, host_overrides=None, serial=None, play=None):
        selected_hosts = {host: {**inputs, **(host_overrides or {}).get(host, {})} for host, inputs in hosts.items()}
        inventory = c.work / 'stage-inventory.yml'
        inventory.write_text(yaml.safe_dump({'all': {'vars': {**values, **(overrides or {})}, 'children': {
            'monitoring': {'hosts': selected_hosts}, 'unrelated': {'hosts': {'outsider': {}}}}}}))
        play = play or project / 'playbooks' / PLAY
        if serial is not None:
            content = yaml.safe_load(play.read_text())
            content[0]['serial'] = serial
            play = project / 'playbooks/serial.yml'
            play.write_text(yaml.safe_dump(content, sort_keys=False))
        return c.runner.run(['ansible-playbook', '-i', inventory, play,
                             *(['--limit', limit] if limit is not None else []), *(['--check', '--diff'] if check else [])],
                            environment={'ANSIBLE_ACTION_PLUGINS': str(project / 'plugins/action'),
                                         'ANSIBLE_ROLES_PATH': str(project / 'roles')}, timeout=120)

    return c, project, targets, values, run, calls, clear_calls


def snapshot(targets):
    return {host: tree_snapshot(path) for host, path in targets.items()}


def core_calls(calls):
    return [call for call in calls if call['kind'] == 'core']


def test_shipped_route_is_task_only_and_fixed(repo_root):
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
            actions = set(task) - keys
            assert len(actions) == 1 and actions <= allowed, (source, actions)
            for key in ('ansible.builtin.include_tasks', 'ansible.builtin.import_tasks'):
                if key in task:
                    assert isinstance(task[key], str) and '{{' not in task[key]
                    child = (source.parent / task[key]).resolve()
                    if child not in visited:
                        visited.add(child)
                        inspect(yaml.safe_load(child.read_text()), child)
            if 'ansible.builtin.command' in task and 'stopped_stage' in source.name:
                argv = task['ansible.builtin.command']['argv']
                assert task['no_log'] is True and task['diff'] is False
                if isinstance(argv, list):
                    assert argv[:3] == ['/usr/bin/env', 'python3', '-c']
                    assert argv[-1] in ('check', 'apply') and len(argv) == 5
                    if argv[-1] == 'check':
                        assert task['check_mode'] is False and task['changed_when'] is False

    inspect(play['tasks'], path)
    names = {path.name for path in visited}
    assert {'etcd_validate_identity.yml', 'etcd_sources_common.yml', 'etcd_inspect.yml', 'etcd_result.yml',
            'bundle_contract.yml', 'validate_service.yml', 'validate_cluster.yml'} <= names
    assert not {'etcd_sources.yml', 'validate_etcd_inputs.yml', 'pki_boundary.yml', 'converge.yml', 'bundle.yml',
                'quiesce.yml', 'trust_install.yml', 'filesystem_prepare.yml'} & names
    assert PLAY not in (repo_root / 'playbooks/site.yml').read_text()
    old = yaml.safe_load((repo_root / 'roles/monitoring_etcd/tasks/validate.yml').read_text())
    assert old[0]['ansible.builtin.import_tasks'] == 'validate_service.yml'
    assert old[1]['name'] == 'Assert monitoring etcd controller TLS source contract'
    assert old[2]['ansible.builtin.import_tasks'] == 'validate_cluster.yml'
    wrapper = yaml.safe_load((repo_root / 'roles/pki_host_local_certificate/tasks/validate_etcd_inputs.yml').read_text())
    assert wrapper[0]['ansible.builtin.assert']['that'] == [
        'ansible_play_hosts_all == [inventory_hostname]', "ansible_limit | default('') == inventory_hostname",
        "inventory_hostname in groups.get('monitoring', [])"]


def test_full_chain_readonly_then_apply_second_apply_postcheck_and_replay(stage_case):
    _, project, targets, values, run, calls, clear = stage_case
    before = snapshot(targets)
    result = run(check=True).assert_success()
    assert 'changed=0' in result.stdout and snapshot(targets) == before
    checks = core_calls(calls())
    assert len(checks) == 3 and {call['host'] for call in checks} == set(HOSTS)
    assert all(call['command'] == 'check' and call['check_mode'] is False for call in checks)
    for call in checks:
        inputs = call['inputs']
        assert set(inputs) == INPUTS
        host = call['host']
        version = targets[host] / inputs['version_path'].lstrip('/')
        contract = json.loads(inputs['contract'])
        assert list(contract) == ['image', 'member', 'cluster', 'ports', 'logging', 'pki_checksums', 'template_checksums']
        assert contract['pki_checksums'] == [hashlib.sha256((version / name).read_bytes()).hexdigest()
                                              for name in ('ca-chain.crt', 'fullchain.crt', 'tls.key')]
        assert contract['template_checksums'] == [hashlib.sha256((project / 'roles/monitoring_etcd/templates' / name).read_bytes()).hexdigest()
                                                   for name in ('etcd.yml.j2', 'monitoring-etcd.container.j2', 'validate-config.sh.j2')]
        config = yaml.safe_load(inputs['config'])
        assert config['name'] == contract['member']['name']
        assert config['log-level'] == values['monitoring_etcd_log_level'] == 'info'
        assert config['listen-client-urls'] == f"https://{contract['member']['address']}:2379"
        assert '[Install]' not in inputs['quadlet'] and inputs['quadlet'].endswith('\n')
        assert inputs['config'].endswith('\n')
        assert inputs['pki_arguments'][inputs['pki_arguments'].index('--request-ttl-seconds') + 1] == '47'
        assert inputs['pki_arguments'][inputs['pki_arguments'].index('--target') + 1] == host
    clear()
    exact_overrides = {host: {
        'monitoring_etcd_template_node_name': MEMBERS[index]['name'],
        'monitoring_etcd_template_node_address': MEMBERS[index]['address'],
        'monitoring_etcd_template_node_dns': MEMBERS[index]['dns'],
        'monitoring_etcd_template_log_level': 'info', 'monitoring_etcd_quadlet_install_enabled': False,
    } for index, host in enumerate(HOSTS)}
    run(host_overrides=exact_overrides).assert_success()
    events = calls()
    stages = core_calls(events)
    assert [call['command'] for call in stages] == ['check'] * 3 + ['apply'] * 6 + ['check'] * 3
    assert {call['host'] for call in stages[3:6]} == {call['host'] for call in stages[6:9]} == set(HOSTS)
    assert all(not call['check_mode'] for call in stages)
    assert len([call for call in events if call.get('argv', [])[:2] == [HELPER, 'status']]) == 3
    assert max(call['time'] for call in events if call.get('argv', [])[:2] == [HELPER, 'status']) < stages[0]['time']
    assert not any(call['module'] not in ('ansible.builtin.stat', 'ansible.builtin.command') for call in events)
    # The double never claims actual bundle verification or creates fake files.
    assert snapshot(targets) == before
    assert 'changed=0' in run().assert_success().stdout
    assert 'changed=0' in run(check=True).assert_success().stdout


def test_scope_and_serial_batches_rejected_before_target_io(stage_case):
    _, _, targets, _, run, calls, _ = stage_case
    before = snapshot(targets)
    for limit in (None, HOSTS[0], ','.join(HOSTS[:2]), 'outsider', 'monitoring,outsider'):
        result = run(limit=limit).assert_failure()
        assert 'explicit limit selecting all three monitoring hosts in one batch' in result.stdout
    run(serial=1).assert_failure()
    result = run(overrides={'monitoring_etcd_image': 'unapproved:latest'}).assert_failure()
    assert 'monitoring_etcd_image' in result.stdout
    assert calls() == [] and snapshot(targets) == before


@pytest.mark.parametrize('check', [False, True])
def test_bad_third_host_native_preflight_blocks_all_writes(stage_case, check):
    _, _, targets, _, run, calls, _ = stage_case
    before = snapshot(targets)
    run(check=check, host_overrides={HOSTS[2]: {'fixture_scenario': {
        'phase': 'precheck', 'result': {'failed': True, 'rc': 1, 'stderr': 'native rejection'}}}}).assert_failure()
    assert all(call['command'] == 'check' for call in core_calls(calls()))
    assert snapshot(targets) == before


def test_mixed_cohort_and_incomplete_observation_never_publish(stage_case):
    _, _, targets, _, run, calls, clear = stage_case
    before = snapshot(targets)
    for scenario in ({'initial_state': 'staged'}, {'phase': 'precheck', 'omit': ['stderr']},
                     {'phase': 'precheck', 'result': {'unreachable': True}},
                     {'phase': 'precheck', 'public': {'revision': '0' * 64}}):
        clear()
        run(host_overrides={HOSTS[2]: {'fixture_scenario': scenario}}).assert_failure()
        assert all(call['command'] == 'check' for call in core_calls(calls()))
    assert snapshot(targets) == before


def test_source_and_target_drift_fail_before_installed_helper_or_publication(stage_case):
    c, project, targets, values, run, calls, clear = stage_case
    sources = [Path(values[PREFIX + 'reviewed_ca_source']), c.source / 'policy',
               project / 'roles/pki_host_local_certificate/files/platform_pki_certificate.py']
    target = targets[HOSTS[2]]
    targets_to_drift = [target / HELPER.lstrip('/'), target / 'var/lib/pki/state/trust/reviewed-v1/policy',
                        target / CA.lstrip('/'), target / 'etc/ssh/requester']
    for path in sources + targets_to_drift:
        clear()
        original, mode = path.read_bytes(), path.stat().st_mode & 0o777
        if path in sources[:2]:
            path.write_bytes(original + b'changed\n')
        elif path == sources[2]:
            path.chmod(0o666)
        else:
            path.write_bytes(b'changed invalid target\n')
        before = snapshot(targets)
        run(check=True).assert_failure()
        assert not core_calls(calls())
        assert not any(call.get('argv', [])[:2] == [HELPER, 'status'] for call in calls())
        assert snapshot(targets) == before
        path.write_bytes(original)
        path.chmod(mode)


@pytest.mark.parametrize('check', [False, True])
def test_alternative_valid_third_host_ca_rejected_before_publication(stage_case, check):
    c, _, targets, values, run, calls, _ = stage_case
    alternative = c.source / 'alternative-ca.pem'
    write_ca(alternative)
    alternative_digest = hashlib.sha256(alternative.read_bytes()).hexdigest()
    assert alternative_digest != values[PREFIX + 'reviewed_ca_sha256']
    target = targets[HOSTS[2]]
    installed_ca = target / CA.lstrip('/')
    installed_ca.write_bytes(alternative.read_bytes())
    installed_ca.chmod(0o644)
    version_ca = target / 'var/lib/pki/tls-versions' / ('a' * 32) / 'ca-chain.crt'
    version_ca.write_bytes(alternative.read_bytes())
    version_ca.chmod(0o600)
    before = snapshot(targets)
    result = run(check=check, host_overrides={HOSTS[2]: {
        PREFIX + 'reviewed_ca_source': str(alternative),
        PREFIX + 'reviewed_ca_sha256': alternative_digest,
    }})
    # All three real source/target CA validators must accept their current chain
    # before the status double: rejection must be cohort agreement, not bad PKI.
    assert {call['host'] for call in calls() if call.get('argv', [])[:2] == [HELPER, 'status']} == set(HOSTS)
    assert snapshot(targets) == before
    assert result.returncode != 0, (
        'Distinct valid third-host CA unexpectedly accepted; publisher double commands: '
        + str([call['command'] for call in core_calls(calls())]))
    assert 'Require one authenticated CA chain across the stopped etcd cohort' in result.stdout
    assert not core_calls(calls())


def test_installed_status_and_protected_stats_are_mandatory(stage_case):
    _, _, targets, _, run, calls, clear = stage_case
    for scenario in ({'status_changes': True}, {'bad_result': {'status': 'response-ready', 'version_path': None}},
                     {'bad_result': {'version_path': '/outside/version'}}):
        clear()
        run(host_overrides={HOSTS[2]: {'fixture_scenario': scenario}}).assert_failure()
        assert not core_calls(calls())
    clear()
    key = targets[HOSTS[2]] / 'var/lib/pki/tls-versions' / ('a' * 32) / 'tls.key'
    key.chmod(0o640)
    before = snapshot(targets)
    run().assert_failure()
    assert not core_calls(calls()) and snapshot(targets) == before


def test_changed_second_apply_and_failed_postcheck_are_failures(stage_case):
    _, _, _, _, run, calls, clear = stage_case
    run(host_overrides={HOSTS[2]: {'fixture_scenario': {'phase': 'replay', 'public': {'changed': True}}}}).assert_failure()
    stages = core_calls(calls())
    assert [call['command'] for call in stages] == ['check'] * 3 + ['apply'] * 6
    clear()
    run(host_overrides={HOSTS[2]: {'fixture_scenario': {'phase': 'postcheck', 'public': {'state': 'fresh'}}}}).assert_failure()
    assert [call['command'] for call in core_calls(calls())] == ['check'] * 3 + ['apply'] * 6 + ['check'] * 3


def test_unapproved_configuration_rejected_in_one_shipped_validator_batch(stage_case):
    c, project, targets, values, run, calls, _ = stage_case
    cases = [
        {'monitoring_etcd_template_node_name': 'other'}, {'monitoring_etcd_template_node_address': '0.0.0.0'},
        {'monitoring_etcd_template_node_dns': 'other.test.invalid'}, {'monitoring_etcd_template_log_level': 'error'},
        {'monitoring_etcd_quadlet_install_enabled': 'false'}, {'monitoring_etcd_quadlet_install_enabled': True},
        {'monitoring_etcd_orchestration_ready': False}, {'monitoring_etcd_converge': False},
        {'monitoring_etcd_bootstrap_ready': True}, {'monitoring_etcd_activation_ready': True},
        {'monitoring_etcd_tls_key_src': '/controller/key'}, {'monitoring_etcd_image': 'mutable:latest'},
        {'monitoring_etcd_initial_cluster_token': 'another-token'}, {'monitoring_etcd_log_level': 'warn'},
        {'monitoring_etcd_client_allowed_sources': ['192.0.2.0/24']},
        {PREFIX + 'service': 'etcd-node-1'}, {'monitoring_etcd_node_name': MEMBERS[0]['name']},
        {PREFIX + 'validity_days': 2191}, {PREFIX + 'validity_days': '2192'},
    ]
    # Batch pure validation; no lifecycle/transport reruns for each input variant.
    tasks = [
        {'ansible.builtin.include_tasks': '../roles/pki_host_local_certificate/tasks/etcd_defaults.yml'},
        {'ansible.builtin.include_vars': {'file': '../roles/monitoring_etcd/vars/main.yml', 'name': 'monitoring_etcd_stopped_stage_immutable'}},
        {'ansible.builtin.set_fact': {'{{ item }}': '{{ monitoring_etcd_stopped_stage_immutable[item] }}'},
         'loop': '{{ monitoring_etcd_stopped_stage_immutable.keys() | list }}', 'when': 'item not in vars'},
    ]
    defaults = yaml.safe_load((project / 'roles/monitoring_etcd/defaults/main.yml').read_text())
    immutable = yaml.safe_load((project / 'roles/monitoring_etcd/vars/main.yml').read_text())
    baseline = {key: values.get(key, immutable.get(key, defaults.get(key))) for case in cases for key in case}
    baseline.update(monitoring_etcd_template_node_name=MEMBERS[2]['name'],
                    monitoring_etcd_template_node_address=MEMBERS[2]['address'],
                    monitoring_etcd_template_node_dns=MEMBERS[2]['dns'],
                    monitoring_etcd_template_log_level='info', monitoring_etcd_quadlet_install_enabled=False,
                    monitoring_etcd_node_name=MEMBERS[2]['name'])
    baseline[PREFIX + 'service'] = 'etcd-node-3'
    for number, case in enumerate(cases):
        tasks.extend([
            {'ansible.builtin.set_fact': {**baseline, **case}, 'when': "inventory_hostname == 'test-third'"},
            {'ansible.builtin.set_fact': {'fixture_rejected': False}},
            {'block': [{'ansible.builtin.include_tasks': '../roles/monitoring_etcd/tasks/stopped_stage_validate.yml'}],
             'rescue': [{'ansible.builtin.set_fact': {'fixture_rejected': True}}]},
            {'name': f'Require third-host rejection {number}', 'ansible.builtin.assert': {'that': ["hostvars['test-third'].fixture_rejected"]}},
        ])
    play = project / 'playbooks/validate-matrix.yml'
    play.write_text(yaml.safe_dump([{'hosts': 'all', 'gather_facts': False, 'strategy': 'linear', 'tasks': tasks}], sort_keys=False))
    before = snapshot(targets)
    run(play=play).assert_success()
    assert calls() == [] and snapshot(targets) == before


def test_native_result_schema_rejects_incomplete_or_malformed_cohort_evidence_in_one_batch(stage_case):
    _, project, targets, _, run, calls, _ = stage_case
    public = dict(schema=1, state='fresh', changed=False, revision='a' * 64)
    result = dict(rc=0, stdout=json.dumps(public), stderr='', changed=False)
    cases = [
        {**result, 'stdout': json.dumps({**public, **override})}
        for override in ({'schema': True}, {'schema': 2}, {'changed': 0}, {'changed': 'false'},
                         {'changed': True}, {'state': 'staged'}, {'state': 'unknown'},
                         {'revision': 'b' * 64}, {'extra': 'unknown'})
    ]
    cases.extend({**result, **override} for override in (
        {'rc': False}, {'rc': 1}, {'stdout': 'not-json'}, {'stdout': '[]'},
        {'stderr': 'native warning'}, {'failed': True}, {'unreachable': True}, {'skipped': True},
    ))
    cases.extend({key: value for key, value in result.items() if key != missing} for missing in ('rc', 'stdout', 'stderr'))
    tasks: list[dict[str, Any]] = [{'ansible.builtin.set_fact': {'monitoring_etcd_bundle_revision': 'a' * 64}}]
    for number, bad in enumerate(cases):
        tasks.extend([
            {'ansible.builtin.set_fact': {'fixture_result': result, 'fixture_rejected': False}},
            {'ansible.builtin.set_fact': {'fixture_result': bad}, 'when': "inventory_hostname == 'test-third'"},
            {'block': [{'ansible.builtin.include_tasks': '../roles/monitoring_etcd/tasks/stopped_stage_result.yml',
                        'vars': {'monitoring_etcd_stopped_stage_result_key': 'fixture_result',
                                 'monitoring_etcd_stopped_stage_expected_states': ['fresh', 'staged'],
                                 'monitoring_etcd_stopped_stage_expected_changes': [False]}}],
             'rescue': [{'ansible.builtin.set_fact': {'fixture_rejected': True}}]},
            {'name': f'Require evidence rejection on every host {number}',
             'ansible.builtin.assert': {'that': ['fixture_rejected']}},
        ])
    play = project / 'playbooks/result-matrix.yml'
    play.write_text(yaml.safe_dump([{'hosts': 'all', 'gather_facts': False, 'strategy': 'linear', 'tasks': tasks}], sort_keys=False))
    before = snapshot(targets)
    run(play=play).assert_success()
    assert calls() == [] and snapshot(targets) == before
