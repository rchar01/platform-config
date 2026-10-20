"""Small offline API-contract checks for the fixed Kubernetes onboarding path."""
import copy
import importlib.util
from importlib.machinery import SourceFileLoader
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess

import yaml

import pytest


@pytest.fixture
def implementation(repo_root):
    path = repo_root / 'roles/openbao_kubernetes_auth/library/openbao_kubernetes_auth.py'
    spec = importlib.util.spec_from_file_location('onboarding', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def declaration():
    return {'api_url': 'https://192.0.2.10:6443', 'api_ca': Path(ssl.get_default_verify_paths().cafile).read_text(),
            'auth_mount': 'test-cluster', 'kv_mount': 'kv', 'role': 'database-read', 'policy': 'database-read',
            'secret_path': 'test/database/system', 'service_account': 'database-login',
            'namespace': 'database', 'audience': 'database'}


def memory_api(module):
    class Memory(module.API):
        def __init__(self):
            self.cluster_id = 'cluster-fixture'
            self.state = {}
            self.writes = []
            self.policies = ['onboarding-configure']

        def request(self, method, path, body=None):
            if path == 'sys/health':
                return 200, {'initialized': True, 'sealed': False, 'standby': False,
                             'version': '2.6.1', 'cluster_id': self.cluster_id}
            if path == 'auth/token/lookup-self':
                return 200, {'data': {'policies': self.policies}}
            assert path.startswith(('sys/auth/', 'sys/mounts/', 'sys/policies/acl/', 'auth/test-cluster/'))
            assert '/data/' not in path  # Never read or write database credentials.
            if method == 'GET':
                if path in self.state:
                    return 200, {'data': copy.deepcopy(self.state[path])}
                if path.startswith(('sys/auth/', 'sys/mounts/')):
                    prefix = 'No auth engine at ' if path.startswith('sys/auth/') else 'No secret engine mount at '
                    return 400, {'errors': [prefix + path.rsplit('/', 1)[1] + '/']}
                return 404, {'errors': []}
            assert method == 'POST'
            self.writes.append((path, copy.deepcopy(body)))
            value = copy.deepcopy(body)
            if path.startswith('sys/auth/'):
                value['running_plugin_version'] = 'v2.6.1+builtin.bao'
            if path.endswith('/config'):
                value['token_reviewer_jwt_set'] = bool(value.pop('token_reviewer_jwt'))
            self.state[path] = value
            return 204, {}

    return Memory()


def test_check_apply_readback_and_zero_change(implementation, declaration):
    api = memory_api(implementation)
    assert len(implementation.reconcile(api, declaration, check=True)) == 5
    assert not api.writes and not api.state
    assert len(implementation.reconcile(api, declaration)) == 5
    assert len(api.writes) == 5
    assert implementation.reconcile(api, declaration) == []
    assert len(api.writes) == 5
    assert api.state['auth/test-cluster/role/database-read']['token_policies'] == ['database-read']


def test_config_drift_clears_reviewer_and_preserves_issuer_settings(implementation, declaration):
    api = memory_api(implementation)
    implementation.reconcile(api, declaration)
    api.writes.clear()
    config = api.state['auth/test-cluster/config']
    config.update(token_reviewer_jwt_set=True, issuer='https://issuer.example.test',
                  disable_iss_validation=False, pem_keys=[])
    assert implementation.reconcile(api, declaration) == ['auth/test-cluster/config']
    assert api.writes[0][1]['token_reviewer_jwt'] == ''
    assert api.state['auth/test-cluster/config']['issuer'] == 'https://issuer.example.test'
    assert api.state['auth/test-cluster/config']['disable_iss_validation'] is False


@pytest.mark.parametrize('defect', ['kv-v1', 'wrong-plugin', 'missing-reviewer-indicator', 'role-selector', 'root-token'])
def test_conflicting_state_fails_before_writes(implementation, declaration, defect):
    api = memory_api(implementation)
    implementation.reconcile(api, declaration)
    api.writes.clear()
    if defect == 'kv-v1':
        api.state['sys/mounts/kv']['options']['version'] = '1'
    elif defect == 'wrong-plugin':
        api.state['sys/auth/test-cluster']['running_plugin_version'] = 'v99.0.0+external'
    elif defect == 'missing-reviewer-indicator':
        del api.state['auth/test-cluster/config']['token_reviewer_jwt_set']
    elif defect == 'role-selector':
        api.state['auth/test-cluster/role/database-read']['bound_service_account_namespace_selector'] = '*'
    else:
        api.policies = ['root']
    with pytest.raises(implementation.ConfigurationError):
        implementation.reconcile(api, declaration)
    assert api.writes == []


@pytest.mark.parametrize('status,value', [(403, {'errors': ['denied']}), (307, {}), (400, {'errors': ['other error']})])
def test_api_errors_are_not_absence(implementation, status, value):
    api = memory_api(implementation)
    api.request = lambda *_args: (status, value)
    with pytest.raises(implementation.ConfigurationError, match='API read failed'):
        api.read('sys/auth/test-cluster', 'auth', 'test-cluster')


def test_real_role_check_apply_and_replay(repo_root, tmp_path, declaration):
    """Keep Ansible templating/control flow; substitute only bounded target I/O."""
    role = tmp_path / 'roles/openbao_kubernetes_auth'
    shutil.copytree(repo_root / 'roles/openbao_kubernetes_auth', role)
    for path in (role / 'tasks').glob('*.yml'):
        text = path.read_text().replace('ansible.builtin.command:', 'ansible.legacy.fixture_command:')
        text = text.replace('ansible.builtin.stat:', 'ansible.legacy.fixture_stat:')
        text = text.replace('      openbao_kubernetes_auth:', '      ansible.legacy.fixture_configure:')
        path.write_text(text)
    plugins = tmp_path / 'action_plugins'
    plugins.mkdir()
    boundary = '''
import json
from pathlib import Path
import subprocess
from ansible.plugins.action import ActionBase
class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        args, kind = self._task.args, self._task.action.rsplit('_', 1)[-1]
        state_path = Path(task_vars['fixture_state'])
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        if kind == 'stat':
            return dict(stat=dict(isreg=True, islnk=False, uid=0, mode='0600', nlink=1))
        if kind == 'configure':
            assert args['token'] == 'configure-fixture'
            assert args['declaration']['service_account'] == 'database-login'
            assert args['endpoint'] == 'https://vault-a.example.test:18200'
            changed = not state.get('configured')
            if changed and not task_vars['ansible_check_mode']:
                state['configured'] = True
                state_path.write_text(json.dumps(state))
            return dict(changed=changed)
        argv = args['argv']
        if argv[0] == 'python3':
            if 'O_NOFOLLOW' in argv[2]:
                run = subprocess.run(argv, text=True, capture_output=True)
                return dict(rc=run.returncode, stdout=run.stdout, stderr=run.stderr)
            assert 'ca' in json.loads(args['stdin'])
            return dict(rc=0, stdout='TLS fixture passed')
        if 'kube-root-ca.crt' in argv:
            assert '-o=jsonpath={.data.ca\\.crt}' in argv
            return dict(rc=0, stdout=task_vars['fixture_ca'].rstrip('\\n'))
        if 'namespace' in argv:
            return dict(rc=0, stdout='namespace/database')
        if 'get' in argv:
            return dict(rc=0, stdout=json.dumps(state['configmap']) if 'configmap' in state else '')
        assert 'create' in argv or 'replace' in argv
        state['configmap'] = json.loads(args['stdin'])
        state_path.write_text(json.dumps(state))
        return dict(rc=0, stdout='configmap/openbao-ca')
'''
    for name in ('command', 'stat', 'configure'):
        (plugins / ('fixture_' + name + '.py')).write_text(boundary)
    ca = tmp_path / 'ca.pem'
    ca.write_text(declaration['api_ca'])
    token = tmp_path / 'openbao/test/kubernetes-configure.token'
    token.parent.mkdir(parents=True)
    token.write_text('configure-fixture\n')
    token.chmod(0o600)
    desired = {key: value for key, value in declaration.items() if key != 'api_ca'} | {'ca_configmap': 'openbao-ca'}
    state = tmp_path / 'state.json'
    variables = {'ansible_connection': 'ssh', 'ansible_become': True,
                 'platform_environment': 'test',
                 'openbao_kubernetes_auth_enabled': True, 'openbao_kubernetes_auth': desired,
                 'openbao_kubernetes_configure_token_src': str(token),
                 'openbao_tls_ca_src': str(ca), 'openbao_tls_ca_sha256': __import__('hashlib').sha256(ca.read_bytes()).hexdigest(),
                 'openbao_status_active_member': {'name': 'vault-a', 'dns': 'vault-a.example.test'},
                 'openbao_active_observation': {'cluster_id': 'cluster-fixture'},
                 'openbao_service_dns': 'bao.example.test', 'fixture_state': str(state), 'fixture_ca': ca.read_text()}
    inventory = tmp_path / 'hosts.yml'
    inventory.write_text(yaml.safe_dump({'all': {'vars': variables, 'children': {
        'openbao': {'hosts': dict.fromkeys(['vault-a', 'vault-b', 'vault-c'], {})},
        'rke2_servers': {'hosts': dict.fromkeys(['server-a', 'server-b', 'server-c'], {})},
    }}}))
    play = tmp_path / 'role.yml'
    play.write_text(yaml.safe_dump([{'hosts': 'openbao', 'gather_facts': False, 'tasks': [
        {'include_role': {'name': 'openbao_kubernetes_auth'}, 'run_once': True}]}]))
    env = os.environ | {'CI': 'true', 'PLATFORM_CONFIG_ENV': 'test', 'PLATFORM_INFRASTRUCTURE_CONFIG_DIR': str(tmp_path),
                        'ANSIBLE_ACTION_PLUGINS': str(plugins),
                        'ANSIBLE_ROLES_PATH': str(tmp_path / 'roles'), 'ANSIBLE_SSH_EXECUTABLE': '/bin/false'}
    for check, changed in ((True, 2), (False, 2), (False, 0), (True, 0)):
        command = ['ansible-playbook', '-i', str(inventory), str(play), *(['--check'] if check else [])]
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=30)
        assert result.returncode == 0, result.stdout + result.stderr
        assert 'configure-fixture' not in result.stdout + result.stderr
        assert f'changed={changed}' in result.stdout
        if check and changed:
            assert not state.exists()
    assert json.loads(state.read_text())['configmap']['data']['ca.crt'] == ca.read_text()
    foreign = json.loads(state.read_text())
    foreign['configured'] = False
    foreign['configmap']['metadata'].pop('labels')
    foreign['configmap']['data']['ca.crt'] = 'conflicting foreign trust'
    state.write_text(json.dumps(foreign))
    result = subprocess.run(['ansible-playbook', '-i', str(inventory), str(play), '--check'],
                            env=env, text=True, capture_output=True, timeout=30)
    assert result.returncode != 0
    assert 'conflicts with its declared owner or trust' in result.stdout
    assert json.loads(state.read_text()) == foreign
    assert 'configure-fixture' not in result.stdout + result.stderr


def test_summary_transport_requires_the_exact_delegated_server(repo_root, monkeypatch):
    spec = importlib.util.spec_from_loader('onboarding_summary', SourceFileLoader(
        'onboarding_summary', str(repo_root / 'scripts/platform-config-operation-summary')))
    summary = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(summary)
    members, servers = ['vault-a', 'vault-b', 'vault-c'], ['server-a', 'server-b', 'server-c']
    hosts = {name: {'ansible_host': f'192.0.2.{number + 1}'} for number, name in enumerate(members + servers)}
    for name in members:
        hosts[name].update(openbao_active_status_via_ssh=True, openbao_kubernetes_auth_enabled=True,
                           openbao_kubernetes_auth={'fixture': True})
    inventory = {'_meta': {'hostvars': hosts}, 'openbao': {'hosts': members},
                 'rke2_servers': {'hosts': servers}, 'rke2_cluster': {'hosts': servers}}
    selected = members + ['server-a']
    variables = {'platform_ci_ssh_private_key_files': {name: '/key-' + name for name in selected},
                 'platform_ci_ssh_private_key_files_by_target': {
                     hosts[name]['ansible_host']: {'22': '/key-' + name} for name in selected}}
    monkeypatch.setattr(summary, 'transport_controller_vars', lambda _path: variables)
    summary.validate_openbao_kubernetes_transport(inventory, None)
    del variables['platform_ci_ssh_private_key_files']['server-a']
    with pytest.raises(summary.SummaryError):
        summary.validate_openbao_kubernetes_transport(inventory, None)
