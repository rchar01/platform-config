"""Task-only etcd PKI orchestration with a sandbox target and command doubles.

Trust installation, source pinning, CA/signer authentication and target preflight
execute real shipped code. The etcd CLI result double tests orchestration, not
issuance, service state, transfer permissions or live endpoint qualification.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path
import shutil
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest
import yaml

from test_pki_host_local_lifecycle_helper import ca_usage
from test_pki_host_local_trust_helper import tree_snapshot, trust_case  # noqa: F401
from test_monitoring_etcd_pki_boundary import HOSTS, MEMBERS, populate_boundary_target


PREFIX = 'pki_host_local_certificate_'
COMMANDS = ('prepare', 'request', 'install', 'status')
HELPER = '/usr/local/libexec/platform-monitoring-etcd-pki'
CA = '/etc/platform-config/monitoring-etcd-ca.crt'


TARGET_IO = r'''
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        variables = task_vars or {}
        args = dict(self._task.args)
        target = Path(variables['fixture_target'])
        scenario = variables.get('fixture_scenario', {})
        module = variables['fixture_native_module']
        log = Path(variables['fixture_calls'])
        record = {'module': module, 'check': bool(self._task.check_mode), 'task': self._task.get_name()}
        argv = args.get('argv', [])
        record.update({'argv': argv} if argv and '-c' not in argv else {'path': args.get('dest', args.get('path'))})
        with log.open('a') as stream:
            stream.write(json.dumps(record) + '\n')

        def mapped(path):
            return str(target / path.lstrip('/'))

        if module in ('ansible.builtin.copy', 'platform_pki_reviewed_ca', 'platform_pki_trust_ingress'):
            key = 'ingress_root' if module == 'platform_pki_trust_ingress' else 'dest'
            args[key] = mapped(args[key])
            self._task.args = args
            action = self._shared_loader_obj.action_loader.get(
                module, task=self._task, connection=self._connection,
                play_context=self._play_context, loader=self._loader,
                templar=self._templar, shared_loader_obj=self._shared_loader_obj)
            result = action.run(tmp=tmp, task_vars=variables)
            if module == 'platform_pki_reviewed_ca' and scenario.get('preparation_replay_changes'):
                result['changed'] = True
            return result
        if module in ('ansible.builtin.stat', 'ansible.builtin.file'):
            args['path'] = mapped(args['path'])
            return self._execute_module(module_name=module, module_args=args, task_vars=variables)
        assert module == 'ansible.builtin.command', (module, args)
        if argv[:3] == ['/usr/bin/env', 'python3', '-c']:
            inputs = json.loads(args['stdin'])
            if set(inputs) == {'host', 'cohort', 'mount_source', 'pki_roots'}:
                sys.path.insert(0, variables['fixture_test_python'])
                from test_monitoring_etcd_pki_boundary import observe_boundary
                events = []
                try:
                    observe_boundary(argv[3], target, inputs, scenario.get('boundary', {}), events)
                except Exception as error:
                    return dict(failed=True, changed=False, rc=1, stdout='', stderr=str(error))
                finally:
                    with log.open('a') as stream:
                        stream.write(json.dumps({'boundary_commands': events}) + '\n')
                return dict(changed=False, rc=0, stdout='ready', stderr='')
            for name in ('state', 'pending', 'versions', 'signing_key', 'exchange'):
                inputs[name] = mapped(inputs[name])
            native = {'__name__': '_fixture_etcd_preflight'}
            exec(argv[3], native)
            native['HELPERS'] = {key: (mapped(path), mode) for key, (path, mode) in native['HELPERS'].items()}
            native['CA_PATH'] = mapped(native['CA_PATH'])
            original = native['TargetPins'].safe_directory
            ancestors = {(p.stat().st_dev, p.stat().st_ino) for p in target.parents}

            def safe_directory(info):
                if (info.st_dev, info.st_ino) in ancestors:
                    data = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                    data.update(st_uid=0, st_gid=0, st_mode=info.st_mode & ~0o022)
                    info = SimpleNamespace(**data)
                original(info)

            native['TargetPins'].safe_directory = staticmethod(safe_directory)
            account = SimpleNamespace(pw_name='fixture', pw_uid=1234, pw_gid=1234)
            try:
                with patch('pwd.getpwuid', side_effect=KeyError() if scenario.get('missing_uid') else None,
                           return_value=account), patch('os.initgroups'), patch('os.setgid'), patch('os.setuid'):
                    if scenario.get('no_traversal'):
                        with patch('os.access', return_value=False):
                            observation = native['inspect'](inputs)
                    else:
                        observation = native['inspect'](inputs)
                return dict(changed=False, rc=0, stdout=json.dumps(observation), stderr='')
            except Exception as error:
                return dict(failed=True, changed=False, rc=1, stdout='', stderr=str(error))
        if argv[0] == '/usr/bin/realpath':
            assert str(Path(mapped(argv[-1])).resolve()) == mapped(argv[-1])
            return dict(changed=False, rc=0, stdout=argv[-1], stderr='')
        if argv[0] == '/usr/local/libexec/platform-pki-host-local-trust':
            argv = [mapped(value) if value.startswith('/') else value for value in argv]
            result = self._execute_module(module_name=module, module_args={'argv': argv}, task_vars=variables)
            result['stdout'] = str(result.get('stdout', '')).replace(str(target), '')
            return result
        assert argv[0] == '/usr/local/libexec/platform-monitoring-etcd-pki', argv
        command = argv[1]
        assert command in ('request', 'install', 'status'), argv
        flags = argv[2:]
        selected = {}
        while flags:
            flag = flags.pop(0)
            if flag == '--check':
                assert command != 'status' and flag not in selected
                selected[flag] = True
            else:
                value = flags.pop(0)
                selected.setdefault(flag, []).append(value)
        required = {'--state-root', '--pending-root', '--versions-root', '--service', '--target', '--trust-id',
                    '--inventory-sha256', '--common-name', '--dns-san', '--validity-days',
                    '--minimum-remaining-lifetime-seconds', '--validation-ca', '--validation-ca-sha256',
                    '--exchange-root', '--owner-uid', '--request-signing-key', '--request-ttl-seconds', '--response-principal'}
        assert set(selected) - {'--check', '--ip-san'} == required, selected
        assert all(len(value) == 1 for key, value in selected.items() if key not in ('--check', '--dns-san'))
        assert selected['--validation-ca'] == ['/etc/platform-config/monitoring-etcd-ca.crt']
        assert selected['--request-ttl-seconds'] == [str(variables['pki_host_local_certificate_request_ttl_seconds'])]
        pending = Path(mapped(selected['--pending-root'][0]))
        versions = Path(mapped(selected['--versions-root'][0]))
        installed = versions / ('a' * 32)
        check = selected.get('--check', False)
        status = 'installed' if installed.exists() else 'request-pending' if pending.exists() else 'not-requested'
        changed = False
        if command == 'request' and not pending.exists():
            status = 'would-create' if check else 'request-pending'
            if not check:
                pending.mkdir(mode=0o700)
                changed = True
        elif command == 'install' and not installed.exists():
            assert pending.exists()
            status = 'response-ready' if check else 'installed'
            if not check:
                versions.mkdir(mode=0o700, exist_ok=True)
                installed.mkdir(mode=0o700)
                changed = True
        if scenario.get('replay_changes') and command == 'install' and not check:
            changed = True
        if scenario.get('status_changes') and command == 'status':
            changed = True
        value = dict(schema=1, status=status, changed=changed,
                     request_id=None if status in ('would-create', 'not-requested') else 'a' * 32,
                     version_path=selected['--versions-root'][0] + '/' + 'a' * 32 if installed.exists() else None)
        if scenario.get('bad_result'):
            value.update(scenario['bad_result'])
        return dict(changed=False, rc=0, stdout=json.dumps(value), stderr='')
'''


def all_tasks(tasks):
    for task in tasks:
        for key in ('block', 'rescue', 'always'):
            if key in task:
                yield from all_tasks(task[key])
        yield task


def write_ca(path, *, issuer_ski=True):
    now = datetime.now(UTC)
    root_key = ec.generate_private_key(ec.SECP384R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic etcd root')])
    certificates = []
    for length in (0, 1):
        key = root_key if length else ec.generate_private_key(ec.SECP384R1())
        subject = issuer if length else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic etcd intermediate')])
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                   .public_key(key.public_key()).serial_number(length + 1)
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=4000))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=length), critical=True)
                   .add_extension(ca_usage(), critical=True))
        if length or issuer_ski:
            builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        certificate = builder.sign(root_key, hashes.SHA384())
        certificates.append(certificate.public_bytes(serialization.Encoding.PEM))
    path.write_bytes(b''.join(certificates))
    path.chmod(0o600)


@pytest.fixture
def etcd_case(trust_case):
    c = trust_case
    project = c.work / 'project'
    plays = project / 'playbooks'
    plays.mkdir(parents=True)
    for command in COMMANDS:
        shutil.copy(c.repo_root / f'playbooks/monitoring-etcd-pki-{command}.yml', plays)
    for role in ('pki_host_local_certificate', 'monitoring_etcd'):
        shutil.copytree(c.repo_root / 'roles' / role, project / 'roles' / role)
    boundary = project / 'roles/monitoring_etcd/tasks/pki_boundary.yml'
    tasks = yaml.safe_load(boundary.read_text())
    for task in tasks:
        if 'ansible.builtin.command' in task:
            task['etcd_target_io'] = task.pop('ansible.builtin.command')
            task.setdefault('vars', {})['fixture_native_module'] = 'ansible.builtin.command'
    boundary.write_text(yaml.safe_dump(tasks, sort_keys=False))
    for directory in (project, *[path for path in project.rglob('*') if path.is_dir()]):
        directory.chmod(0o755)
    actions = project / 'plugins/action'
    actions.mkdir(parents=True)
    for name in ('monitoring_etcd_pki_sources.py', 'platform_pki_reviewed_ca.py', 'platform_pki_trust_ingress.py'):
        shutil.copy(c.repo_root / 'plugins/action' / name, actions)
    utils = project / 'plugins/module_utils'
    utils.mkdir()
    shutil.copy(c.repo_root / 'plugins/module_utils/platform_pki_secure_source.py', utils)
    (actions / 'etcd_target_io.py').write_text(TARGET_IO)
    role = project / 'roles/pki_host_local_certificate'
    for path in (role / 'tasks').glob('*.yml'):
        if not (path.name.startswith('etcd_') or path.name in ('filesystem_preflight.yml', 'filesystem_prepare.yml', 'trust_install.yml')):
            continue
        tasks = yaml.safe_load(path.read_text())
        for task in all_tasks(tasks):
            for module in ('ansible.builtin.stat', 'ansible.builtin.command', 'ansible.builtin.file',
                           'ansible.builtin.copy', 'platform_pki_reviewed_ca', 'platform_pki_trust_ingress'):
                if module in task:
                    task['etcd_target_io'] = task.pop(module)
                    task.setdefault('vars', {})['fixture_native_module'] = module
        path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    target = c.work / 'target'
    populate_boundary_target(target)
    for name in ('usr/local/libexec', 'etc/platform-config', 'etc/ssh', 'var/lib/pki', 'srv/exchange-parent'):
        (target / name).mkdir(parents=True, exist_ok=True)
    for directory in (target, *[path for path in target.rglob('*') if path.is_dir()]):
        directory.chmod(0o755)
    shutil.copy(c.key, target / 'etc/ssh/requester')
    (target / 'etc/ssh/requester').chmod(0o600)
    ca = c.source / 'validation-ca.pem'
    write_ca(ca)
    values = {PREFIX + key: value for key, value in {
        'service': 'etcd-node', 'target': 'test-target', 'requester_principal': 'test-target',
        'response_principal': 'test-response', 'operation': 'issue', 'profile': 'etcd-node-p384-sha384-v1',
        'service_adapter': 'etcd-file-v1', 'transport': 'filesystem', 'current_cert_sha256': 'none',
        'inventory_sha256': 'a' * 64, 'common_name': 'node-1.test.invalid',
        'dns_sans': ['node-1.test.invalid'], 'ip_sans': ['192.0.2.11'],
        'validity_days': 2192, 'minimum_remaining_lifetime_seconds': 86400,
        'request_ttl_seconds': 47, 'request_signing_key_path': '/etc/ssh/requester',
        'trust_id': 'reviewed-v1', 'trust_sources': {name: str(c.source / name) for name in c.digests},
        'trust_paths': {name: '/var/lib/pki/state/trust/reviewed-v1/' + name for name in c.digests},
        'trust_sha256': c.digests, 'state_root': '/var/lib/pki/state',
        'pending_root': '/var/lib/pki/tls-pending', 'versions_root': '/var/lib/pki/tls-versions',
        'filesystem_exchange_root': '/srv/exchange-parent/exchange', 'filesystem_owner_uid': 1234,
        'reviewed_ca_source': str(ca), 'reviewed_ca_sha256': hashlib.sha256(ca.read_bytes()).hexdigest(),
        'reviewed_ca_target_path': CA, 'reviewed_ca_mode': '0644',
    }.items()}
    values.update(ansible_connection='local', ansible_become=False, fixture_target=str(target),
                  fixture_calls=str(c.work / 'calls.jsonl'), fixture_scenario={},
                  fixture_test_python=str(c.repo_root / 'tests/python'),
                  monitoring_etcd_node_dns='node-1.test.invalid', monitoring_etcd_node_address='192.0.2.11',
                  monitoring_etcd_node_name='node-1', monitoring_etcd_enabled=True, monitoring_etcd_contract_ready=True,
                  monitoring_etcd_service_enabled=False, monitoring_etcd_service_state='stopped',
                  monitoring_etcd_bootstrap_ready=False, monitoring_etcd_activation_ready=False,
                  monitoring_etcd_cluster_members=MEMBERS, monitoring_etcd_data_mount_source='/dev/mapper/etcd-test')
    # Read-only harnesses exercise source/target admission and batch validation
    # independently; they never substitute for the required production boundary.
    for name, owner, entry in [('inspect', 'pki_host_local_certificate', 'etcd_prepare_preflight.yml'),
                               ('validate', 'pki_host_local_certificate', 'validate_etcd_inputs.yml'),
                               ('boundary', 'monitoring_etcd', 'pki_boundary.yml')]:
        (plays / (name + '.yml')).write_text(yaml.safe_dump([{
            'name': 'Read-only component validation', 'hosts': 'all', 'gather_facts': False,
            'tasks': [
                {'name': 'Resolve optional defaults', 'ansible.builtin.include_tasks': '../roles/pki_host_local_certificate/tasks/etcd_defaults.yml'},
                {'name': 'Validate shipped component', 'ansible.builtin.include_tasks': f'../roles/{owner}/tasks/' + entry,
                 'vars': {'role_path': '{{ playbook_dir }}/../roles/' + owner}},
            ],
        }], sort_keys=False))

    def run(command='prepare', *, check=False, overrides=None, scenario=None, limit='test-target', host_overrides=None):
        selected = {**values, **(overrides or {}), 'fixture_scenario': scenario or {}}
        inventory = c.work / 'inventory.yml'
        hosts = {HOSTS[0]: {}}
        for index, host in enumerate(HOSTS[1:], 1):
            hosts[host] = {PREFIX + 'target': host, PREFIX + 'requester_principal': host,
                           PREFIX + 'service': f'etcd-node-{index + 1}',
                           'monitoring_etcd_node_name': MEMBERS[index]['name'],
                           'monitoring_etcd_node_dns': MEMBERS[index]['dns'],
                           'monitoring_etcd_node_address': MEMBERS[index]['address']}
        for host, additions in (host_overrides or {}).items():
            hosts[host].update(additions)
        inventory.write_text(yaml.safe_dump({'all': {'vars': selected, 'children': {'monitoring': {'hosts': hosts},
                                                                                 'unrelated': {'hosts': {'outsider': {}}}}}}))
        play = plays / (command + '.yml' if command in ('inspect', 'validate', 'boundary') else f'monitoring-etcd-pki-{command}.yml')
        return c.runner.run(['ansible-playbook', '-i', inventory, play,
                             *(['--limit', limit] if limit is not None else []), *(['--check'] if check else [])],
                            environment={'ANSIBLE_ACTION_PLUGINS': str(actions), 'ANSIBLE_ROLES_PATH': str(project / 'roles')}, timeout=90)

    def calls():
        path = c.work / 'calls.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    return c, project, target, values, run, calls


def test_fixed_playbooks_keep_task_only_boundary_and_literal_scope(repo_root):
    allowed = {'ansible.builtin.assert', 'ansible.builtin.include_tasks', 'ansible.builtin.import_tasks',
               'ansible.builtin.include_vars', 'ansible.builtin.set_fact', 'ansible.builtin.debug',
               'ansible.builtin.command', 'ansible.builtin.stat', 'ansible.builtin.copy', 'ansible.builtin.file',
               'monitoring_etcd_pki_sources', 'platform_pki_reviewed_ca', 'platform_pki_trust_ingress'}
    task_keys = {'name', 'vars', 'when', 'loop', 'loop_control', 'register', 'changed_when', 'check_mode', 'no_log', 'diff'}
    visited = set()

    def inspect_tasks(tasks, source):
        for task in all_tasks(tasks):
            if 'block' in task:
                assert set(task) <= task_keys | {'block'}
                continue
            actions = set(task) - task_keys
            assert len(actions) == 1 and actions <= allowed, (source, actions)
            for key in ('ansible.builtin.include_tasks', 'ansible.builtin.import_tasks'):
                if key in task:
                    assert isinstance(task[key], str) and '{{' not in task[key]
                    path = (source.parent / task[key]).resolve()
                    if path not in visited:
                        visited.add(path)
                        inspect_tasks(yaml.safe_load(path.read_text()), path)

    for command in COMMANDS:
        source = repo_root / f'playbooks/monitoring-etcd-pki-{command}.yml'
        play, = yaml.safe_load(source.read_text())
        assert play['hosts'] == 'all' and play['gather_facts'] is False and play['strategy'] == 'linear'
        assert play['any_errors_fatal'] is True
        assert 'ansible_play_hosts_all == [inventory_hostname]' in play['tasks'][0]['ansible.builtin.assert']['that']
        includes = [task['ansible.builtin.include_tasks'] for task in play['tasks'] if 'ansible.builtin.include_tasks' in task]
        assert includes == ['../roles/pki_host_local_certificate/tasks/etcd_defaults.yml',
                            '../roles/monitoring_etcd/tasks/pki_boundary.yml',
                            f'../roles/pki_host_local_certificate/tasks/etcd_{command}.yml']
        assert 'include_role' not in source.read_text() and 'roles:' not in source.read_text()
        inspect_tasks(play['tasks'], source)
    assert repo_root / 'roles/monitoring_etcd/tasks/pki_boundary.yml' in visited
    assert repo_root / 'roles/pki_host_local_certificate/tasks/trust_install.yml' in visited
    assert repo_root / 'roles/pki_host_local_certificate/tasks/filesystem_prepare.yml' in visited


def test_shipped_boundary_normal_check_parity_and_full_cohort_rejection(etcd_case):
    _, _, target, _, run, calls = etcd_case
    observations = []
    for check in (False, True):
        before = tree_snapshot(target)
        start = len(calls())
        assert 'changed=0' in run('boundary', check=check).assert_success().stdout
        phase = calls()[start:]
        commands = [call['boundary_commands'] for call in phase if 'boundary_commands' in call]
        assert len(commands) == 1 and len(commands[0]) == 5
        assert all(call['check'] is False for call in phase if call.get('module') == 'ansible.builtin.command')
        observations.append(commands)
        assert tree_snapshot(target) == before
        result = run(check=check, host_overrides={'test-third': {'monitoring_etcd_service_enabled': True}}).assert_failure()
        assert 'Inspect selected-host pristine etcd custody' in result.stdout
        assert tree_snapshot(target) == before
        result = run(check=check, scenario={'boundary': {'command_failure': 'systemctl'}}).assert_failure()
        assert 'Inspect selected-host pristine etcd custody' in result.stdout
        assert tree_snapshot(target) == before
    assert observations[0] == observations[1]
    assert all(call.get('module') not in ('ansible.builtin.copy', 'ansible.builtin.file',
                                         'platform_pki_reviewed_ca', 'platform_pki_trust_ingress') for call in calls())


def test_literal_limit_rejection_precedes_target_io(etcd_case):
    _, _, target, _, run, calls = etcd_case
    before = tree_snapshot(target)
    for limit in (None, 'monitoring', 'test-*', 'test-target,test-second', 'outsider'):
        result = run(limit=limit).assert_failure()
        assert 'Etcd PKI requires an explicit limit naming one monitoring inventory host' in result.stdout
    assert calls() == [] and tree_snapshot(target) == before


def test_fresh_readonly_preflight_preserves_inventory_and_authenticates_sources(etcd_case):
    c, _, target, values, run, _ = etcd_case
    c.runner.run(['ssh-keygen', '-c', '-P', '', '-C', 'synthetic requester comment',
                  '-f', target / 'etc/ssh/requester']).assert_success()
    before = tree_snapshot(target)
    result = run('inspect', check=True).assert_success()
    assert 'changed=0' in result.stdout and tree_snapshot(target) == before
    assert values[PREFIX + 'request_ttl_seconds'] == 47
    # Explicit inventory wins over server-profile, gitlab and empty defaults.
    run('validate', overrides={PREFIX + 'request_ttl_seconds': 1}).assert_success()
    run('validate', overrides={PREFIX + 'request_ttl_seconds': 604800}).assert_success()
    assert tree_snapshot(target) == before


def test_reject_invalid_inventory_in_one_real_validator_batch(etcd_case):
    c, project, target, values, _, calls = etcd_case
    baseline = {**yaml.safe_load((project / 'roles/pki_host_local_certificate/defaults/main.yml').read_text()), **values}
    cases = [
        {'operation': 'renew'}, {'profile': 'server-p384-sha384-v1'}, {'service_adapter': 'client-stage-v1'},
        {'transport': 'gitlab'}, {'target': 'test-second'}, {'requester_principal': 'test-second'},
        {'subject_cn': 'client'}, {'current_cert_path': '/old.crt'}, {'current_cert_sha256': 'b' * 64},
        {'common_name': 'other.test.invalid'}, {'dns_sans': []}, {'dns_sans': 'node-1.test.invalid'},
        {'dns_sans': ['node-1.test.invalid', 'node-1.test.invalid']}, {'ip_sans': ['192.0.2.12']},
        {'validity_days': False}, {'validity_days': '2192'}, {'validity_days': 0}, {'validity_days': 365001},
        {'minimum_remaining_lifetime_seconds': 0}, {'minimum_remaining_lifetime_seconds': True},
        {'request_ttl_seconds': False}, {'request_ttl_seconds': '47'}, {'request_ttl_seconds': 0}, {'request_ttl_seconds': 604801},
        {'filesystem_owner_uid': 0}, {'filesystem_owner_uid': '1234'},
        {'reviewed_ca_target_path': '/etc/other.crt'}, {'reviewed_ca_mode': '0600'},
        {'pending_root': '/var/lib/pki/not-pending'}, {'state_root': '/var/lib/pki'},
        {'versions_root': '/etc/monitoring/etcd/tls-versions'}, {'request_signing_key_path': CA},
        {'filesystem_exchange_root': '/var/lib/pki/state/exchange'}, {'request_signing_key_path': '/etc/../key'},
    ]
    tasks: list[dict[str, Any]] = [{'name': 'Resolve defaults', 'ansible.builtin.include_tasks': '../roles/pki_host_local_certificate/tasks/etcd_defaults.yml'}]
    for number, overrides in enumerate(cases):
        tasks.extend([
            {'name': 'Reset case inputs', 'ansible.builtin.set_fact': {**baseline, **{PREFIX + k: v for k, v in overrides.items()}, 'rejected': False}},
            {'name': f'Validate rejection {number}', 'block': [
                {'ansible.builtin.include_tasks': '../roles/pki_host_local_certificate/tasks/validate_etcd_inputs.yml'},
            ], 'rescue': [{'ansible.builtin.set_fact': {'rejected': True}}]},
            {'name': f'Require rejection {number}', 'ansible.builtin.assert': {'that': ['rejected']}},
        ])
    play = project / 'playbooks/matrix.yml'
    play.write_text(yaml.safe_dump([{'hosts': 'all', 'gather_facts': False, 'tasks': tasks}], sort_keys=False))
    inventory = c.work / 'matrix-inventory.yml'
    inventory.write_text(yaml.safe_dump({'all': {'vars': values, 'children': {'monitoring': {'hosts': {'test-target': {}}}}}}))
    before = tree_snapshot(target)
    c.runner.run(['ansible-playbook', '-i', inventory, play, '--limit', 'test-target'],
                 environment={'ANSIBLE_ACTION_PLUGINS': str(project / 'plugins/action')}, timeout=90).assert_success()
    assert not calls() and tree_snapshot(target) == before


def test_bad_trust_ca_and_requester_fail_before_any_copy(etcd_case):
    c, _, target, values, run, calls = etcd_case
    before = tree_snapshot(target)
    for name in ('policy', 'requesters.allowed_signers', 'approvers.allowed_signers', 'responses.allowed_signers'):
        source = c.source / name
        original = source.read_bytes()
        source.write_bytes(b'malformed but explicitly pinned\n')
        digests = {**c.digests, name: hashlib.sha256(source.read_bytes()).hexdigest()}
        run('inspect', check=True, overrides={PREFIX + 'trust_sha256': digests}).assert_failure()
        source.write_bytes(original)
    ca = Path(values[PREFIX + 'reviewed_ca_source'])
    original = ca.read_bytes()
    ca.write_bytes(b'malformed but explicitly pinned CA\n')
    run('inspect', check=True, overrides={PREFIX + 'reviewed_ca_sha256': hashlib.sha256(ca.read_bytes()).hexdigest()}).assert_failure()
    ca.write_bytes(original)
    c.runner.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', c.work / 'wrong-key']).assert_success()
    key = target / 'etc/ssh/requester'
    original_key = key.read_bytes()
    key.write_bytes((c.work / 'wrong-key').read_bytes())
    wrong = tree_snapshot(target)
    run('inspect', check=True).assert_failure()
    assert tree_snapshot(target) == wrong
    key.write_bytes(original_key)
    assert tree_snapshot(target) == before
    assert all(call['module'] not in ('ansible.builtin.copy', 'platform_pki_reviewed_ca', 'platform_pki_trust_ingress', 'ansible.builtin.file')
               for call in calls() if 'module' in call)


def test_ca_without_issuer_identifier_is_rejected_before_writes(etcd_case):
    _, _, target, values, run, calls = etcd_case
    ca = Path(values[PREFIX + 'reviewed_ca_source'])
    write_ca(ca, issuer_ski=False)
    before = tree_snapshot(target)
    run('inspect', check=True, overrides={PREFIX + 'reviewed_ca_sha256': hashlib.sha256(ca.read_bytes()).hexdigest()}).assert_failure()
    assert tree_snapshot(target) == before and calls() == []


def test_shipped_source_metadata_and_target_retained_state_fail_closed(etcd_case):
    c, project, target, _, run, _ = etcd_case
    source = project / 'roles/pki_host_local_certificate/files/platform_pki_certificate.py'
    source.chmod(0o666)
    before = tree_snapshot(target)
    run('inspect', check=True).assert_failure()
    assert tree_snapshot(target) == before
    source.chmod(0o644)
    (c.source / '.git').mkdir()
    run('inspect', check=True).assert_failure()
    assert tree_snapshot(target) == before
    (c.source / '.git').rmdir()
    for relative in ('var/lib/pki/tls-pending', 'var/lib/pki/tls-versions', 'var/lib/pki/state'):
        path = target / relative
        path.mkdir(mode=0o700)
        before = tree_snapshot(target)
        run('inspect', check=True).assert_failure()
        assert tree_snapshot(target) == before
        path.rmdir()
    for scenario in ({'missing_uid': True}, {'no_traversal': True}):
        before = tree_snapshot(target)
        run('inspect', scenario=scenario).assert_failure()
        assert tree_snapshot(target) == before


def test_exact_readonly_preflight_authenticates_real_trust_and_rejects_drift(etcd_case):
    c, _, target, values, run, _ = etcd_case
    state = target / 'var/lib/pki/state'
    c.prepare(state)
    for name in c.digests:
        shutil.copy(c.source / name, state / 'trust/.ingress-reviewed-v1' / name)
    c.install(state).assert_success()
    for name, mode in [('platform-monitoring-etcd-pki', 0o755), ('platform_pki_certificate.py', 0o644),
                       ('platform-pki-host-local-trust', 0o755)]:
        path = target / 'usr/local/libexec' / name
        shutil.copy(c.repo_root / 'roles/pki_host_local_certificate/files' / name, path)
        path.chmod(mode)
    ca = target / CA.lstrip('/')
    shutil.copy(values[PREFIX + 'reviewed_ca_source'], ca)
    ca.chmod(0o644)
    exchange = target / 'srv/exchange-parent/exchange/etcd-node'
    for path in (exchange.parent, exchange, exchange / 'requests', exchange / 'responses'):
        path.mkdir(mode=0o755)
    before = tree_snapshot(target)
    assert 'changed=0' in run('inspect', check=True).assert_success().stdout
    assert tree_snapshot(target) == before
    for path in (ca, target / HELPER.lstrip('/'), state / 'trust/reviewed-v1/policy'):
        original = path.read_bytes()
        path.write_bytes(original + b'\n')
        drift = tree_snapshot(target)
        run('inspect', check=True).assert_failure()
        assert tree_snapshot(target) == drift
        path.write_bytes(original)
    for path in (state / 'trust/foreign', exchange / 'responses/retained'):
        path.mkdir(mode=0o700)
        drift = tree_snapshot(target)
        run('inspect', check=True).assert_failure()
        assert tree_snapshot(target) == drift
        path.rmdir()
    for path in (ca, target / HELPER.lstrip('/')):
        original, mode = path.read_bytes(), path.stat().st_mode & 0o777
        path.unlink()
        partial = tree_snapshot(target)
        run('inspect', check=True).assert_failure()
        assert tree_snapshot(target) == partial
        path.write_bytes(original)
        path.chmod(mode)
    (exchange / 'responses').rmdir()
    partial = tree_snapshot(target)
    run('inspect', check=True).assert_failure()
    assert tree_snapshot(target) == partial


def test_full_prepare_normal_replay_and_check(etcd_case):
    c, _, target, _, run, calls = etcd_case
    before = tree_snapshot(target)
    assert 'changed=0' in run(check=True).assert_success().stdout
    assert tree_snapshot(target) == before
    start = len(calls())
    result = run().assert_success()
    assert 'Require zero changes from the real second preparation' in result.stdout
    assert 'Repeat read-only preparation post-check' in result.stdout
    phase = calls()[start:]
    assert len([call for call in phase if call.get('module') == 'ansible.builtin.copy']) == 6
    assert len([call for call in phase if call.get('module') == 'platform_pki_reviewed_ca']) == 2
    assert len([call for call in phase if call.get('task') == 'Authenticate etcd preparation metadata and public inputs in memory']) == 3
    trust_calls = [call['argv'] for call in phase
                   if call.get('argv', [''])[0] == '/usr/local/libexec/platform-pki-host-local-trust']
    assert [argv[1] for argv in trust_calls] == ['prepare', 'install', 'install']
    assert '--check' not in trust_calls[1] and '--check' in trust_calls[2]
    assert all(call.get('check', False) is False for call in phase)
    for name, mode in [('platform-monitoring-etcd-pki', 0o755), ('platform_pki_certificate.py', 0o644),
                       ('platform-pki-host-local-trust', 0o755)]:
        path = target / 'usr/local/libexec' / name
        assert path.read_bytes() == (c.repo_root / 'roles/pki_host_local_certificate/files' / name).read_bytes()
        assert path.stat().st_mode & 0o777 == mode
    assert {p.name for p in (target / 'var/lib/pki/state').iterdir()} == {'lock', 'trust'}
    assert not (target / 'var/lib/pki/tls-pending').exists()
    assert not (target / 'var/lib/pki/tls-versions').exists()
    exact = tree_snapshot(target)
    for check in (False, True):
        assert 'changed=0' in run(check=check).assert_success().stdout
        assert tree_snapshot(target) == exact
    assert all(call['argv'][1] == 'request' and '--check' in call['argv']
               for call in calls() if call.get('argv', [''])[0] == HELPER)
    result = run(scenario={'preparation_replay_changes': True}).assert_failure()
    assert 'The real second etcd preparation changed state' in result.stdout
    assert tree_snapshot(target) == exact


def test_request_install_second_normal_and_status_checks(etcd_case):
    _, _, target, _, run, calls = etcd_case
    run().assert_success()
    before = tree_snapshot(target)
    run('request', check=True).assert_success()
    assert tree_snapshot(target) == before
    run('request').assert_success()
    requested = tree_snapshot(target)
    run('install', check=True).assert_success()
    assert tree_snapshot(target) == requested
    run('install').assert_success()
    helper_calls = [call['argv'] for call in calls() if call.get('argv', [''])[0] == HELPER]
    assert [argv[1] for argv in helper_calls[-3:]] == ['install', 'install', 'status']
    assert all('--check' not in argv for argv in helper_calls[-3:])
    exact = tree_snapshot(target)
    for command, check in [('install', False), ('install', True), ('status', False), ('status', True)]:
        assert 'changed=0' in run(command, check=check).assert_success().stdout
        assert tree_snapshot(target) == exact
    run('install', scenario={'replay_changes': True}).assert_failure()
    run('status', scenario={'status_changes': True}).assert_failure()
    run('status', scenario={'bad_result': {'request_id': '../../unsafe'}}).assert_failure()
