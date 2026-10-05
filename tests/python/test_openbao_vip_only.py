"""Fixed local probes with real includes/parsers and isolated native I/O doubles."""

import json
import os
import shutil
import subprocess
import sys

import pytest
import yaml

from test_openbao_edge_probe import HOSTS, probe_vars, stage_probe, worker_inventory
from test_openbao_haproxy_rollback import rollback_target  # noqa: F401
from test_openbao_vip_smoke import vip_smoke  # noqa: F401


LOCAL_FILES = ('openbao-local-probe.yml', 'openbao-local-health.yml')

# Execute production Python, translating only fixed target paths and OS observations.
# No real /etc, /proc, systemd, SSH or network access is used by these probes.
PRELUDE = r'''
import builtins, io, json, os, pwd, shutil, subprocess, sys, types
root, fault = ROOT, FAULT
native_open, native_lstat, native_fstat = os.open, os.lstat, os.fstat
native_realpath, native_file = os.path.realpath, builtins.open
def target(path):
    return root + '/ca.crt' if path == '/etc/haproxy/openbao-ca.crt' else path
def owned(info, path=''):
    values = {key: getattr(info, key) for key in dir(info) if key.startswith('st_')}
    values.update(st_uid=123 if fault == 'owner' else 0, st_gid=0)
    if fault == 'mode' and path not in ('/', '/etc', '/etc/haproxy'):
        values['st_mode'] = (values['st_mode'] & ~0o777) | 0o640
    if fault == 'links':
        values['st_nlink'] = 2
    if fault == 'parent' and path == '/etc/haproxy':
        values['st_mode'] |= 0o002
    return types.SimpleNamespace(**values)
os.lstat = lambda path: owned(native_lstat(root if path in ('/', '/etc', '/etc/haproxy') else target(path)), path)
os.fstat = lambda fd: owned(native_fstat(fd))
os.open = lambda path, flags: native_open(target(path), flags)
os.path.realpath = lambda path: '/elsewhere' if fault == 'symlink' else path
os.getuid = os.geteuid = lambda: 0 if fault == 'root-caller' else 1000
os.getgid = os.getegid = lambda: 1001 if fault == 'drift' else 1000
pwd.getpwuid = lambda uid: types.SimpleNamespace(pw_name='rocky')
shutil.which = lambda name, path: (None if fault == 'tool' else '/usr/bin/' + name)
def systemctl():
    return ('Id=haproxy.service\nLoadState=loaded\nActiveState=active\nSubState=running\n'
            'MainPID=41\nControlGroup=/system.slice/haproxy.service\n')
def native(argv, **kwargs):
    if argv == ['/usr/bin/curl', '--disable', '--version']:
        assert kwargs['timeout'] == 60
        if fault == 'curl-timeout':
            raise subprocess.TimeoutExpired(argv, 60)
        output = 'curl fixture\nProtocols: http https\nFeatures: SSL\n'
    elif argv[:2] == ['/usr/bin/systemctl', 'show']:
        assert kwargs['timeout'] == 5
        output = systemctl()
        if fault == 'inactive':
            output = output.replace('ActiveState=active', 'ActiveState=inactive')
    elif argv == ['/usr/bin/ss', '-H', '-ltnp4', 'sport = :8200']:
        assert kwargs['timeout'] == 5
        output = 'LISTEN 0 4096 0.0.0.0:8200 0.0.0.0:* users:(("haproxy",pid=42,fd=7),("haproxy",pid=41,fd=7))\n'
        if fault == 'no-loopback':
            output = output.replace('0.0.0.0:8200', '192.0.2.11:8200')
        if fault == 'foreign-listener':
            output = output.replace('"haproxy",pid=42', '"openbao",pid=42')
        if fault == 'empty-listener':
            output = ''
    else:
        raise AssertionError(argv)
    return types.SimpleNamespace(stdout=output)
subprocess.run = native
def file(path, *args, **kwargs):
    if path in ('/proc/41/cgroup', '/proc/42/cgroup'):
        group = 'foreign.service' if fault == 'foreign-worker' and '/42/' in path else 'haproxy.service'
        return io.StringIO('0::/system.slice/' + group + '\n')
    raise AssertionError(path)
builtins.open = file
os.path.samefile = lambda a, b: a in ('/proc/41/exe', '/proc/42/exe') and b == '/usr/sbin/haproxy' and fault != 'foreign-exe'
def readonly(event, args):
    if event == 'open':
        assert not args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC), args
    assert event not in ('os.chmod', 'os.chown', 'os.remove', 'os.rename', 'os.mkdir'), event
sys.addaudithook(readonly)
'''

ACTION = r'''
import json, os, subprocess, sys
from pathlib import Path
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        root = Path(task_vars['fixture_root'])
        host = task_vars['inventory_hostname']
        args = self._task.args
        register = self._task.register
        fault = task_vars.get('local_fault', '') if host == 'bao-3' else ''
        if self._task.action.endswith('local_setup'):
            return dict(changed=False)
        if self._task.action.endswith('local_services'):
            state = json.loads((root / (host + '.json')).read_text())
            return dict(changed=False, ansible_facts={'services': {
                'haproxy.service': {'state': 'running' if state['active'] == 'active' else 'inactive',
                                    'status': state['enabled']},
                'keepalived.service': {'state': 'inactive', 'status': 'disabled'},
            }})
        assert self._task.delegate_to is None
        assert self._play_context.connection == 'ansible.builtin.ssh'
        assert self._play_context.become == (register == '_openbao_local_listener')
        event = dict(host=host, register=register, args=args, become=self._play_context.become)
        log = root / (host + '-local.jsonl')
        previous = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        count = sum(e['register'] == '_openbao_local_probe' for e in previous) + 1
        with log.open('a') as stream:
            stream.write(json.dumps(event) + '\n')
        if register == '_openbao_local_health':
            argv = args['argv']
            assert argv[0:2] == ['/usr/bin/curl', '--disable']
            assert argv[argv.index('--interface') + 1] == '127.0.0.1'
            assert argv[argv.index('--resolve') + 1] == 'bao.example.invalid:8200:127.0.0.1'
            assert argv[argv.index('--cacert') + 1] == '/etc/haproxy/openbao-ca.crt'
            assert argv[-1] == 'https://bao.example.invalid:8200/v1/sys/health'
            assert argv[argv.index('--noproxy') + 1] == '*'
            assert not set(argv) & {'-k', '--insecure', '-L', '--location', '--header'}
            body = dict(initialized=True, sealed=False, standby=False, cluster_id='test-cluster')
            if fault == 'identity':
                body['cluster_id'] = 'wrong-cluster'
            if fault == 'typed':
                body['initialized'] = 1
            stdout = json.dumps(body) + '\n200 127.0.0.1 ' + ('192.0.2.13' if fault == 'source' else '127.0.0.1')
            return dict(changed=False, rc=0, stdout=stdout, stdout_lines=stdout.splitlines())
        if fault.startswith('drift-'):
            fault = 'drift' if count >= {'drift-final': 3, 'drift-immediate': 4}[fault] else ''
        prelude = PRELUDE.replace('ROOT', repr(str(root))).replace('FAULT', repr(fault))
        if register == '_openbao_local_listener':
            prelude += '\nos.geteuid = lambda: 0\n'
        environment = dict(os.environ, SSH_CONNECTION='198.51.100.65 45678 192.0.2.1 22')
        result = subprocess.run([sys.executable, '-c', prelude + args['argv'][2]],
                                input=args['stdin'], text=True, capture_output=True,
                                timeout=10, env=environment)
        return dict(changed=False, rc=result.returncode, stdout=result.stdout,
                    stdout_lines=result.stdout.splitlines(), stderr=result.stderr)
'''


def stage_local(repo_root, root):
    tasks = root / 'playbooks/tasks'
    tasks.mkdir(parents=True, exist_ok=True)
    for name in LOCAL_FILES:
        text = (repo_root / 'playbooks/tasks' / name).read_text()
        text = text.replace('ansible.builtin.command:', 'ansible.legacy.local_io:').replace('delay: 1', 'delay: 0')
        (tasks / name).write_text(text)
    plugins = root / 'action_plugins'
    plugins.mkdir(exist_ok=True)
    for name in ('local_io', 'local_setup', 'local_services'):
        (plugins / (name + '.py')).write_text('PRELUDE = ' + repr(PRELUDE) + '\n' + ACTION)


def local_inventory(root, variables):
    data = {'all': {'children': {'openbao': {'vars': variables, 'hosts': {
        host: dict(ansible_connection='ssh', ansible_user='rocky') for host in HOSTS
    }}}}}
    worker_inventory(data)
    inventory = root / 'inventory.yml'
    inventory.write_text(yaml.safe_dump(data))
    return inventory


def local_vars(root) -> dict:
    return dict(probe_vars(root), fixture_root=str(root), openbao_edge_vip_only=True,
                openbao_haproxy_client_allowed_sources=['192.0.2.40/32', '127.0.0.1/32'])


def events(root):
    return [json.loads(line) for path in sorted(root.glob('*-local.jsonl')) for line in path.read_text().splitlines()]


def test_flag_matrix_uses_real_cohort_validator_and_omitted_default(repo_root, tmp_path, command_runner):
    assert yaml.safe_load((repo_root / 'roles/openbao/defaults/main.yml').read_text())['openbao_edge_vip_only'] is False
    guard = yaml.safe_load((repo_root / 'playbooks/tasks/openbao-edge-probe.yml').read_text())[0]
    cases = [({}, {}, True), ({'openbao_edge_vip_only': False}, {}, True),
             ({'openbao_edge_vip_only': True, 'openbao_active_status_via_ssh': True}, {}, True),
             ({'openbao_edge_vip_only': True}, {}, False),
             ({'openbao_edge_vip_only': True, 'openbao_active_status_via_ssh': True,
               'openbao_failover_mode': 'plan'}, {}, False),
             ({'openbao_edge_vip_only': True, 'openbao_active_status_via_ssh': True},
              {'openbao_edge_vip_only': False}, False),
             *[({'openbao_edge_vip_only': value}, {}, False) for value in ('true', 'false', 0, 1, None, [], {})]]
    inventory = local_inventory(tmp_path, {})
    plays = []
    for index, (values, third, expected) in enumerate(cases):
        base = dict(openbao_active_status_via_ssh=False)
        if index:
            base['openbao_edge_vip_only'] = False
        base.update({key: value for key, value in values.items() if key != 'openbao_failover_mode'})
        plays.append(dict(hosts='bao-1', gather_facts=False,
                          vars={key: value for key, value in values.items() if key == 'openbao_failover_mode'}, tasks=[
            {'ansible.builtin.add_host': dict(name='{{ item }}', **base), 'loop': HOSTS, 'changed_when': False},
            {'ansible.builtin.add_host': dict(name='bao-3', **third), 'changed_when': False},
            {'ansible.builtin.set_fact': {'accepted': False}},
            {'block': [guard, {'ansible.builtin.set_fact': {'accepted': True}}],
             'rescue': [{'ansible.builtin.assert': {'that': not expected}}]},
            {'ansible.builtin.assert': {'that': f'accepted is sameas {str(expected).lower()}'}, 'run_once': True},
        ]))
    play = tmp_path / 'flags.yml'
    play.write_text(yaml.safe_dump(plays))
    command_runner.run(['ansible-playbook', '-i', inventory, play]).assert_success()


def test_native_prerequisite_and_listener_matrices_are_read_only(repo_root, tmp_path):
    variables = local_vars(tmp_path)
    probe = yaml.safe_load((repo_root / 'playbooks/tasks' / LOCAL_FILES[0]).read_text())[1]['ansible.builtin.command']['argv'][2]
    listener = yaml.safe_load((repo_root / 'playbooks/tasks' / LOCAL_FILES[1]).read_text())[2]['ansible.builtin.command']['argv'][2]
    data = dict(inventory_host='bao-3', ssh_host='192.0.2.1', ssh_port=22, ssh_user='rocky',
                dns='bao.example.invalid', port=8200, ca_sha256=variables['openbao_tls_ca_sha256'],
                client_sources=variables['openbao_haproxy_client_allowed_sources'], management_sources=['198.51.100.0/24'])
    before = (tmp_path / 'ca.crt').stat()

    def run(code, data, fault='', peer_port=45678, root=False):
        prelude = PRELUDE.replace('ROOT', repr(str(tmp_path))).replace('FAULT', repr(fault))
        if root:
            prelude += '\nos.geteuid = lambda: 0\n'
        return subprocess.run([sys.executable, '-c', prelude + code], input=json.dumps(data),
                              env=dict(os.environ, SSH_CONNECTION=f'198.51.100.65 {peer_port} 192.0.2.1 22'),
                              text=True, capture_output=True, timeout=10)

    good = run(probe, data)
    assert good.returncode == 0, good.stderr
    observation = json.loads(good.stdout)
    assert observation == json.loads(run(probe, data, peer_port=65535).stdout)
    assert observation['uid'] == observation['gid'] == 1000
    assert observation['source'] == observation['destination'] == '127.0.0.1'
    assert observation['inventory_host'] == 'bao-3'
    for fault in ('owner', 'mode', 'links', 'parent', 'symlink', 'root-caller', 'tool', 'curl-timeout'):
        result = run(probe, data, fault)
        assert result.returncode != 0 and not result.stdout, fault
    for changes in ({'ca_sha256': 'a' * 64}, {'client_sources': ['127.0.0.0/8']},
                    {'management_sources': []}, {'management_sources': ['203.0.113.0/24']},
                    {'ssh_port': 2222}, {'ssh_user': 'root'}, {'dns': 'bad/path'}, {'port': '8200'}):
        result = run(probe, dict(data, **changes))
        assert result.returncode != 0 and not result.stdout, changes
    for fault in ('', 'inactive', 'no-loopback', 'foreign-listener', 'empty-listener', 'foreign-worker', 'foreign-exe'):
        result = run(listener, observation['tools'], fault, root=True)
        assert (result.returncode == 0) == (not fault), (fault, result.stderr)
    after = (tmp_path / 'ca.crt').stat()
    assert (before.st_mode, before.st_mtime_ns, before.st_size) == (after.st_mode, after.st_mtime_ns, after.st_size)


@pytest.mark.parametrize('fault', ['', 'identity', 'drift-final', 'drift-immediate'])
def test_real_haproxy_activation_local_includes_and_all_host_rollback(
    fault, rollback_target, repo_root, tmp_path, command_runner,
):
    from test_openbao_edge_guard import shadow_edge_tasks

    root = tmp_path
    play = shadow_edge_tasks(repo_root, root, 'haproxy')
    stage_probe(repo_root, root)
    stage_local(repo_root, root)
    fixture = repo_root / 'tests/fixtures/openbao-keepalived-activation/roles'
    for role in ('openbao', 'openbao_status'):
        shutil.copytree(fixture / role, root / 'roles' / role)
    shutil.copyfile(fixture / 'openbao_haproxy/tasks/activation_preflight.yml',
                    root / 'roles/openbao_haproxy/tasks/activation_preflight.yml')
    preflight = root / 'playbooks/maintenance/tasks/openbao-haproxy-preflight.yml'
    text = (repo_root / 'playbooks/maintenance/tasks/openbao-haproxy-preflight.yml').read_text()
    preflight.write_text(text.replace('ansible.builtin.setup:', 'ansible.legacy.local_setup:')
                        .replace('ansible.builtin.service_facts:', 'ansible.legacy.local_services:'))
    play.write_text(play.read_text().replace('ansible.builtin.command:', 'ansible.legacy.fixture_io:'))
    variables = local_vars(root)
    variables.update(openbao_test_root=str(root), local_fault=fault,
                     openbao_haproxy_enabled=True, openbao_haproxy_activation_ready=True,
                     openbao_haproxy_service_name='haproxy.service',
                     openbao_haproxy_service_enabled=False, openbao_haproxy_service_state='stopped')
    inventory = local_inventory(root, variables)
    for host in HOSTS:
        (root / f'{host}.json').write_text(json.dumps(dict(active='inactive', enabled='disabled')))
    plan = root / 'plan.json'
    result = None
    for mode in ('plan', 'ci'):
        result = command_runner.run(['ansible-playbook', '-i', inventory, play, '--limit', 'openbao',
                                     '-e', json.dumps(dict(openbao_activation_mode=mode, openbao_activation_plan_path=str(plan)))],
                                    environment={'ANSIBLE_ROLES_PATH': str(root / 'roles')}, timeout=90)
        if mode == 'plan' or not fault:
            result.assert_success()
        else:
            result.assert_failure()
    assert result is not None
    evidence = json.loads(plan.read_text())['evidence']
    assert evidence['vip_only'] is True
    assert [o['inventory_host'] for o in evidence['local_probes']] == HOSTS
    assert evidence['probe']['host'] == 'worker-a'
    observed = events(root)
    if fault == 'drift-final':
        assert 'evidence changed after approval' in result.stdout
        assert not any(e['register'] == '_openbao_local_health' for e in observed)
        assert len(list(root.glob('*-edge-lock'))) == 3
    else:
        assert not list(root.glob('*-edge-lock')), result.diagnostics()
    if fault not in ('drift-final', 'drift-immediate'):
        assert {e['host'] for e in observed if e['register'] == '_openbao_local_health'} == set(HOSTS)
        assert 'Qualify the fixed local HAProxy path' in result.stdout
    for host in HOSTS:
        io = [json.loads(line) for line in (root / f'{host}.events').read_text().splitlines()] if (root / f'{host}.events').exists() else []
        assert not any(e['args'].get('argv', [None])[0] == 'curl' for e in io), 'worker frontend request is forbidden'
        stops = [e for e in io if e['args'].get('state') == 'stopped']
        assert len(stops) == int(bool(fault) and fault != 'drift-final')
    assert len(list(root.glob('*-consumed-*'))) == 3


def test_local_health_batched_rejections_use_real_includes(repo_root, tmp_path, command_runner):
    stage_local(repo_root, tmp_path)
    variables = local_vars(tmp_path)
    variables['openbao_active_observation'] = {'cluster_id': 'test-cluster'}
    inventory = local_inventory(tmp_path, variables)
    plays = []
    for fault in ('', 'typed', 'source', 'owner', 'foreign-worker', 'port'):
        plays.append(dict(hosts='openbao', gather_facts=False, vars={
            'local_fault': fault,
            'openbao_haproxy_client_port': "{{ 8201 if inventory_hostname == 'bao-3' and local_fault == 'port' else 8200 }}",
        }, tasks=[
            {'block': [{'ansible.builtin.include_tasks': str(tmp_path / 'playbooks/tasks/openbao-local-health.yml')}],
             'rescue': [{'ansible.builtin.assert': {'that': "inventory_hostname == 'bao-3' and local_fault != ''"}}]},
            {'ansible.builtin.assert': {'that': "openbao_local_health_qualified == (inventory_hostname != 'bao-3' or local_fault == '')"}},
        ]))
    play = tmp_path / 'health-matrix.yml'
    play.write_text(yaml.safe_dump(plays))
    command_runner.run(['ansible-playbook', '-i', inventory, play, '--check'], environment={
        'ANSIBLE_ACTION_PLUGINS': str(tmp_path / 'action_plugins'),
    }).assert_success()
    third = [event for event in events(tmp_path) if event['host'] == 'bao-3']
    # Good, typed-invalid, then ten source-invalid attempts. Unsafe CA and foreign
    # unit ownership must reject before a request; check mode runs the same reads.
    assert sum(e['register'] == '_openbao_local_health' for e in third) == 12


def test_keepalived_plan_qualifies_local_health_and_binds_all_three(repo_root, tmp_path, command_runner):
    from test_openbao_edge_guard import shadow_edge_tasks
    from test_openbao_haproxy_caller_source import stage_caller_source

    fixture = repo_root / 'tests/fixtures/openbao-keepalived-activation'
    play = shadow_edge_tasks(repo_root, tmp_path, 'keepalived')
    # Exercise the two production planning entries, without loading activation doubles.
    planning = yaml.safe_load(play.read_text())[0]
    planning['tasks'] = planning['tasks'][:2]
    play.write_text(yaml.safe_dump([planning]))
    stage_probe(repo_root, tmp_path)
    stage_local(repo_root, tmp_path)
    tasks = tmp_path / 'playbooks/maintenance/tasks'
    stage_caller_source(repo_root, tasks, tmp_path / 'action_plugins')
    preflight = tasks / 'openbao-keepalived-preflight.yml'
    preflight.write_text(preflight.read_text().replace('ansible.legacy.setup:', 'ansible.legacy.local_setup:')
                        .replace('ansible.legacy.service_facts:', 'ansible.legacy.local_services:'))
    data = yaml.safe_load((fixture / 'inventory.yml').read_text())
    data['all']['vars'].update(local_vars(tmp_path), openbao_test_root=str(tmp_path))
    for host in HOSTS:
        data['all']['children']['openbao']['hosts'][host].update(ansible_connection='ssh', ansible_user='rocky')
        (tmp_path / f'{host}.json').write_text(json.dumps(dict(active='active', enabled='enabled')))
    worker_inventory(data)
    inventory = tmp_path / 'inventory.yml'
    inventory.write_text(yaml.safe_dump(data))
    plan = tmp_path / 'plan.json'
    result = command_runner.run(['ansible-playbook', '-i', inventory, play, '--limit', 'openbao', '-e', json.dumps({
        'openbao_activation_mode': 'plan', 'openbao_activation_plan_path': str(plan),
    })], environment={'ANSIBLE_ACTION_PLUGINS': str(tmp_path / 'action_plugins'),
                      'ANSIBLE_ROLES_PATH': str(fixture / 'roles')})
    result.assert_success()
    evidence = json.loads(plan.read_text())['evidence']
    assert evidence['vip_only'] is True
    assert [o['inventory_host'] for o in evidence['local_probes']] == HOSTS
    assert {e['host'] for e in events(tmp_path) if e['register'] == '_openbao_local_health'} == set(HOSTS)
    assert not list(tmp_path.glob('*-edge-lock'))


def test_vip_smoke_real_import_keeps_external_worker_vip_and_dns(repo_root, vip_smoke, command_runner):
    from test_openbao_vip_smoke import _events, _run

    root, _, inventory, _ = vip_smoke
    stage_probe(repo_root, root)
    stage_local(repo_root, root)
    data = yaml.safe_load(inventory.read_text())
    data['all']['vars'].update(local_vars(root))
    for host in HOSTS:
        data['all']['children']['openbao']['hosts'][host] = dict(ansible_connection='ssh', ansible_user='rocky')
    worker_inventory(data)
    inventory.write_text(yaml.safe_dump(data))
    result = _run(command_runner, vip_smoke).assert_success()
    assert 'Supply offline direct-node and Raft status' in result.stdout
    assert 'All three local HAProxy loopback paths passed' in result.stdout
    assert {e['host'] for e in events(root) if e['register'] == '_openbao_local_health'} == set(HOSTS)
    remote = [e for e in _events(root) if e['args'].get('argv', [None])[0] == 'curl']
    assert len(remote) == 6
    for event in remote:
        argv = event['args']['argv']
        assert event['delegate'] == 'worker-a' and event['become'] is False
        assert argv[argv.index('--interface') + 1] == '192.0.2.40'
        if '--resolve' in argv:
            assert argv[argv.index('--resolve') + 1] == 'bao.example.invalid:8200:192.0.2.200'
    assert len([e for e in _events(root) if e['args'].get('argv', [None])[0] == 'getent']) == 3
    # The external VIP path must still fail independently after all local paths pass.
    _run(command_runner, vip_smoke, {'vip_test_body': {'cluster_id': 'wrong-cluster'}}).assert_failure()
