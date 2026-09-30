"""Real shared Ansible prerequisite chain; only remote OS/SSH observations are doubled."""

import hashlib
import os
import shutil

import pytest
import yaml


TASKS = 'playbooks/tasks/openbao-edge-probe.yml'
HOSTS = ['bao-1', 'bao-2', 'bao-3']

# Execute shipped target Python against real bounded files. Translate only fixture
# ownership and native tool/SSH observations; reject every target write by audit hook.
ACTION = r'''
import json, os, subprocess, sys
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        assert self._task.delegate_to == 'worker-a'
        assert self._play_context.connection == 'ansible.builtin.ssh'
        assert not self._play_context.become
        fault = task_vars.get('edge_test_fault', '')
        if fault == 'execution':
            return dict(changed=False, rc=1, stdout='PRIVATE-STDOUT-MARKER',
                        stderr='PRIVATE-STDERR-MARKER', failed=True)
        prelude = r"""
import json, os, shutil, subprocess, sys, types
fault = FAULT
system_root = SYSTEM_ROOT
fstat, lstat = os.fstat, os.lstat
def owned(info):
    values = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
    values['st_uid'] = 123 if fault == 'owner' else 0
    return types.SimpleNamespace(**values)
os.fstat = lambda fd: owned(fstat(fd))
os.lstat = lambda path: owned(lstat(path))
native_which = shutil.which
def which(name, path=None):
    if fault == 'short-path':
        # Translate only system directories; use real executable discovery.
        search = path if path is not None else os.environ['PATH']
        return native_which(name, path=':'.join(system_root + part for part in search.split(':')))
    return None if fault == 'tool' and name == 'curl' else '/usr/bin/' + name
shutil.which = which
def native(argv, **kwargs):
    if os.path.basename(argv[0]) == 'curl' and argv[1:] == ['--disable', '--version']:
        assert kwargs['timeout'] == 60
        if fault == 'curl-timeout':
            raise subprocess.TimeoutExpired(argv, 60, output='PRIVATE-STDOUT-MARKER', stderr='PRIVATE-STDERR-MARKER')
        if fault == 'curl-execution':
            raise subprocess.CalledProcessError(1, argv, stderr='PRIVATE-STDERR-MARKER')
        output = ('curl fixture\nProtocols: http\nFeatures: SSL\n' if fault == 'curl-capability'
                  else 'curl fixture\nProtocols: http https\nFeatures: SSL\n')
    elif os.path.basename(argv[0]) == 'ip' and argv[1:] == ['-j', '-4', 'address', 'show']:
        assert kwargs['timeout'] == 5
        output = json.dumps([{'ifname': 'eth0', 'addr_info': [
            {'family': 'inet', 'local': '192.0.2.90' if fault == 'address' else '192.0.2.40'}]}])
    else:
        raise AssertionError(argv)
    return types.SimpleNamespace(stdout=output)
subprocess.run = native
def readonly(event, args):
    if event == 'open':
        assert not args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC), args
    assert event not in ('os.chmod', 'os.chown', 'os.remove', 'os.rename', 'os.mkdir'), event
sys.addaudithook(readonly)
""".replace('FAULT', repr(fault)).replace('SYSTEM_ROOT', repr(task_vars.get('edge_test_system_root', '')))
        environment = dict(os.environ, SSH_CONNECTION='198.51.100.65 45678 192.0.2.41 2222')
        if fault == 'peer':
            environment['SSH_CONNECTION'] = '203.0.113.1 45678 192.0.2.41 2222'
        elif fault == 'ssh-context':
            environment.pop('SSH_CONNECTION', None)
        elif fault == 'short-path':
            environment['PATH'] = '/usr/bin:/bin'
        result = subprocess.run([sys.executable, '-c', prelude + self._task.args['argv'][2]],
                                input=self._task.args['stdin'], text=True, capture_output=True,
                                timeout=10, env=environment)
        return dict(changed=False, rc=result.returncode, stdout=result.stdout,
                    stdout_lines=result.stdout.splitlines(), stderr=result.stderr,
                    failed=result.returncode != 0)
'''


def stage_probe(repo_root, root):
    tasks = root / 'playbooks/tasks'
    tasks.mkdir(parents=True, exist_ok=True)
    text = (repo_root / TASKS).read_text().replace('ansible.builtin.command:', 'ansible.legacy.edge_probe:')
    (root / TASKS).write_text(text)
    plugins = root / 'action_plugins'
    plugins.mkdir(exist_ok=True)
    (plugins / 'edge_probe.py').write_text(ACTION)


def probe_vars(root):
    ca = root / 'ca.crt'
    ca.write_text('synthetic reviewed CA bytes\n')
    ca.chmod(0o644)
    return dict(
        openbao_active_status_via_ssh=True, openbao_edge_probe_host='worker-a',
        openbao_edge_probe_ca_path=str(ca), openbao_tls_ca_src=str(ca),
        openbao_tls_ca_sha256=hashlib.sha256(ca.read_bytes()).hexdigest(),
        openbao_haproxy_client_allowed_sources=['192.0.2.40/32'],
        openbao_edge_management_allowed_sources=['198.51.100.0/24'],
        openbao_cluster_members=[dict(name=host, address=f'192.0.2.{n}') for n, host in enumerate(HOSTS, 11)],
        openbao_service_dns='bao.example.invalid', openbao_service_vip='192.0.2.200', openbao_client_port=8200,
    )


def worker_inventory(data):
    data['all']['children']['rke2_cluster'] = {'children': {'rke2_agents': {'hosts': {
        'worker-a': dict(ansible_connection='ssh', ansible_host='192.0.2.41', ansible_port=2222,
                         rke2_node_ip='192.0.2.40'),
    }}}}


def test_probe_facts_reach_every_host_and_survive_the_next_play(repo_root, tmp_path, command_runner):
    stage_probe(repo_root, tmp_path)
    variables = probe_vars(tmp_path)
    system = tmp_path / 'system'
    for tool, directory in (('curl', 'usr/bin'), ('getent', 'usr/bin'), ('ip', 'usr/sbin')):
        path = system / directory / tool
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('#!/bin/sh\nexit 0\n')
        path.chmod(0o755)
    variables.update(edge_test_fault='short-path', edge_test_system_root=str(system))
    data = {'all': {'vars': {'ansible_connection': 'local'}, 'children': {
        'openbao': {'vars': variables, 'hosts': dict.fromkeys(HOSTS, {})},
    }}}
    worker_inventory(data)
    inventory = tmp_path / 'inventory.yml'
    inventory.write_text(yaml.safe_dump(data))
    # Match the full linear batch used by HAProxy preflight and its later plays.
    # Only the remote command is doubled; include/block/run_once/set_fact are real.
    per_host_checks = [
        {'name': 'Verify probe facts independently on every host', 'ansible.builtin.assert': {'that': [
            'ansible_play_batch | sort == groups["openbao"] | sort',
            "_openbao_edge_probe_delegate == 'worker-a'",
            '_openbao_edge_probe_ca == openbao_edge_probe_ca_path',
            "_openbao_edge_probe_interface == ['--interface', '192.0.2.40']",
            "openbao_edge_probe_observation.host == 'worker-a'",
            "openbao_edge_probe_observation.transport == 'ssh'",
            "openbao_edge_probe_observation.source == '192.0.2.40'",
            "openbao_edge_probe_observation.ssh_destination == '192.0.2.41'",
            'openbao_edge_probe_observation.ssh_port == 2222',
            'openbao_edge_probe_observation.ca_sha256 == openbao_tls_ca_sha256',
            'openbao_edge_probe_observation.ca_metadata.st_uid == 0',
            "openbao_edge_probe_observation.tools.ip == edge_test_system_root ~ '/usr/sbin/ip'",
            'openbao_edge_probe_observation.topology.members == openbao_cluster_members',
            'openbao_edge_probe_observation == hostvars[groups["openbao"][0]].openbao_edge_probe_observation',
        ]}},
        {'ansible.builtin.set_fact': {'edge_probe_checked_play': '{{ ansible_play_name }}'}},
        {'name': 'Require every host actually passed in this play', 'ansible.builtin.assert': {'that': [
            "groups['openbao'] | map('extract', hostvars, 'edge_probe_checked_play') | list == [ansible_play_name] * 3",
        ]}, 'run_once': True},
    ]
    plays = [dict(name=name, hosts='openbao', gather_facts=False, strategy='linear', any_errors_fatal=True,
                  tasks=prefix + per_host_checks) for name, prefix in (
        ('Read probe prerequisites', [{'ansible.builtin.include_tasks': str(tmp_path / TASKS)}]),
        ('Consume retained probe facts without rerunning prerequisites', []),
    )]
    playbook = tmp_path / 'three-host-probe.yml'
    playbook.write_text(yaml.safe_dump(plays))
    command_runner.run(['ansible-playbook', '-i', inventory, playbook, '--limit', 'openbao'], environment={
        'ANSIBLE_ACTION_PLUGINS': str(tmp_path / 'action_plugins'),
    }).assert_success()


def test_rolling_and_active_check_keep_the_controller_status_entry(repo_root):
    for filename, expected_status_calls in (('openbao-rolling-restart.yml', 4), ('openbao-active-check.yml', 1)):
        plays = yaml.safe_load((repo_root / 'playbooks/maintenance' / filename).read_text())
        tasks = [task for play in plays for task in play.get('tasks', [])]
        # These fixed playbooks call roles directly, not the shared smoke/probe tasks.
        assert all('ansible.builtin.import_playbook' not in play for play in plays)
        assert all(not set(task) & {'ansible.builtin.include_tasks', 'ansible.builtin.import_tasks'} for task in tasks)
        status_calls = [task['ansible.builtin.include_role'] for task in tasks
                        if task.get('ansible.builtin.include_role', {}).get('name') == 'openbao_status']
        assert len(status_calls) == expected_status_calls
        assert all(call.get('tasks_from', 'main.yml') == 'main.yml' for call in status_calls)
        baseline = next(index for index, task in enumerate(tasks)
                        if task.get('ansible.builtin.include_role', {}).get('name') == 'openbao_status')
        convergence = next(index for index, task in enumerate(tasks)
                           if task.get('ansible.builtin.include_role', {}).get('name') == 'openbao'
                           and task['ansible.builtin.include_role'].get('tasks_from', 'main.yml')
                           in ('main.yml', 'rolling_transaction_create.yml'))
        assert baseline < convergence
    main = yaml.safe_load((repo_root / 'roles/openbao_status/tasks/main.yml').read_text())
    assert len(main) == 1
    assert main[0]['ansible.builtin.include_tasks'] == 'status.yml'
    assert main[0]['vars']['_openbao_status_via_ssh'] is False


@pytest.mark.parametrize(('fault', 'reason'), [
    ('ssh-context', 'ssh-context'), ('tool', 'tools'), ('execution', 'execution'),
    ('curl-execution', 'curl-execution'), ('curl-capability', 'curl-capability'),
    ('curl-timeout', 'curl-timeout'),
])
def test_probe_failure_reports_only_allowlisted_reason(repo_root, tmp_path, command_runner, fault, reason):
    stage_probe(repo_root, tmp_path)
    variables = dict(probe_vars(tmp_path), edge_test_fault=fault, ansible_connection='local')
    data = {'all': {'children': {'openbao': {'vars': variables, 'hosts': dict.fromkeys(HOSTS, {})}}}}
    worker_inventory(data)
    inventory = tmp_path / 'inventory.yml'
    inventory.write_text(yaml.safe_dump(data))
    playbook = tmp_path / 'failure.yml'
    playbook.write_text(yaml.safe_dump([dict(hosts='bao-1', gather_facts=False, tasks=[
        {'ansible.builtin.include_tasks': str(tmp_path / TASKS)},
        {'ansible.builtin.fail': {'msg': 'UNREACHABLE-SUCCESS-MARKER'}},
    ])]))
    result = command_runner.run(['ansible-playbook', '-i', inventory, playbook, '--check'], environment={
        'ANSIBLE_ACTION_PLUGINS': str(tmp_path / 'action_plugins'),
    })
    result.assert_failure()
    assert f'reason: {reason}' in result.stdout, result.diagnostics()
    for hidden in ('PRIVATE-STDOUT-MARKER', 'PRIVATE-STDERR-MARKER',
                   'UNREACHABLE-SUCCESS-MARKER', '198.51.100.65', 'ca_metadata'):
        assert hidden not in result.stdout


@pytest.mark.parametrize('check', [False, True])
def test_real_probe_batched_prerequisites_are_read_only(repo_root, tmp_path, command_runner, check):
    stage_probe(repo_root, tmp_path)
    variables = probe_vars(tmp_path)
    bad = tmp_path / 'writable.crt'
    shutil.copyfile(tmp_path / 'ca.crt', bad)
    bad.chmod(0o666)
    link = tmp_path / 'link.crt'
    link.symlink_to(tmp_path / 'ca.crt')
    hard = tmp_path / 'hard.crt'
    shutil.copyfile(tmp_path / 'ca.crt', hard)
    os.link(hard, tmp_path / 'hard2.crt')
    large = tmp_path / 'large.crt'
    large.write_bytes(b'x' * 1048577)
    cases = [
        {}, {'edge_test_fault': 'tool'}, {'edge_test_fault': 'address'},
        {'edge_test_fault': 'owner'}, {'edge_test_fault': 'peer'},
        {'openbao_haproxy_client_allowed_sources': ['192.0.2.41/32']},
        {'openbao_haproxy_client_allowed_sources': ['192.0.2.40']},
        {'openbao_edge_management_allowed_sources': []},
        {'openbao_edge_probe_host': 'rke2_agents'}, {'openbao_edge_probe_host': 'bao-1'},
        {'openbao_active_status_via_ssh': 'true'}, {'openbao_failover_mode': 'plan'},
        {'openbao_tls_ca_sha256': 'a' * 64},
        *[{'openbao_edge_probe_ca_path': str(path)} for path in (bad, link, hard, large, tmp_path / 'missing')],
        {'edge_test_source': '999.0.2.40'}, {'edge_test_source': 123}, {},
    ]
    data = {'all': {'vars': dict(variables, ansible_connection='local'),
                    'children': {'openbao': {'hosts': dict.fromkeys(HOSTS, {})}}}}
    worker_inventory(data)
    inventory = tmp_path / 'inventory.yml'
    inventory.write_text(yaml.safe_dump(data))
    # Each case runs the real complete chain. Rescue verifies expected rejection;
    # no successful fake play substitutes for prerequisite validation.
    plays = []
    for index, case in enumerate(cases):
        expected = not case
        declarations = dict(variables, **{key: value for key, value in case.items() if key in variables})
        plays.append(dict(hosts='bao-1', gather_facts=False, vars=case, pre_tasks=[
            {'ansible.builtin.add_host': dict(name='{{ item }}', **declarations),
             'loop': HOSTS, 'changed_when': False},
            {'ansible.builtin.add_host': dict(name='worker-a', rke2_node_ip=case.get('edge_test_source', '192.0.2.40')),
             'changed_when': False},
        ], tasks=[
            {'ansible.builtin.set_fact': {'probe_passed': False}},
            {'block': [
                {'ansible.builtin.include_tasks': str(tmp_path / TASKS)},
                {'ansible.builtin.set_fact': {'probe_passed': True}},
            ], 'rescue': [{'ansible.builtin.assert': {'that': not expected}}]},
            {'ansible.builtin.assert': {'that': f'probe_passed is sameas {str(expected).lower()}'}},
            *([{'ansible.builtin.assert': {'that': [
                "_openbao_edge_probe_delegate == 'worker-a'",
                "_openbao_edge_probe_interface == ['--interface', '192.0.2.40']",
                "openbao_edge_probe_observation.ssh_destination == '192.0.2.41'",
                'openbao_edge_probe_observation.ssh_port == 2222',
                'openbao_edge_probe_observation.ca_sha256 == openbao_tls_ca_sha256',
            ]}}] if expected else []),
            *([{'ansible.builtin.set_fact': {'first_probe': '{{ openbao_edge_probe_observation }}'}}]
              if index == 0 else []),
            *([{'ansible.builtin.assert': {'that': 'openbao_edge_probe_observation == first_probe'}}]
              if index == len(cases) - 1 else []),
        ]))
    playbook = tmp_path / 'matrix.yml'
    playbook.write_text(yaml.safe_dump(plays))
    before = {p: (p.lstat().st_mode, p.lstat().st_mtime_ns) for p in tmp_path.glob('*.crt')}
    command_runner.run(['ansible-playbook', '-i', inventory, playbook, '--limit', 'openbao',
                        *(['--check'] if check else [])], environment={
                            'ANSIBLE_ACTION_PLUGINS': str(tmp_path / 'action_plugins'),
                        }).assert_success()
    assert before == {p: (p.lstat().st_mode, p.lstat().st_mtime_ns) for p in before}
