"""Run the complete standalone smoke with local stat and strict CLI fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest
import yaml


CLI = r'''
import json, os, sys, time
from pathlib import Path
root = Path(os.environ['SMOKE_FIXTURE'])
case = json.loads((root / 'case.json').read_text())
args = sys.argv[1:]
tool = Path(sys.argv[0]).name
with (root / 'calls.jsonl').open('a') as stream:
    stream.write(json.dumps([tool, args]) + '\n')
fault = case.get('fault', '')
if tool == 'timeout':
    assert args[:2] == ['--kill-after=5s', '45s' if args[2] == 'kubectl' else '15s'], args
    # Use the real timeout executable, including its child-process bound.
    if fault == 'timer-timeout' and 'bastion-refresh-issuer-credential.timer' in args:
        args[1] = '0.2s'
    if fault == 'identity-timeout' and 'whoami' in args:
        args[1] = '0.2s'
    os.execv('/usr/bin/timeout', ['timeout', *args])
elif tool == 'kubectl':
    if args == ['version', '--client=true']:
        print('fixture-client')
        sys.exit(0)
    assert '--request-timeout=30s' in args, args
    scoped = '--kubeconfig=/run/bastion-issuer/issuer.kubeconfig' in args
    context = [arg for arg in args if arg.startswith('--context=')]
    assert context == (['--context=bastion-issuer'] if scoped else
                       ['--context=fixture-admin'] if case['native'] else []), args
    assert '--kubeconfig=' + ('/run/bastion-issuer/issuer.kubeconfig' if scoped else case['admin']) in args
    args = [arg for arg in args if not arg.startswith(('--kubeconfig=', '--context=', '--request-timeout='))]
    if scoped:
        assert case['scoped']
        if args == ['auth', 'whoami', '-o', 'json']:
            if fault == 'identity-timeout': time.sleep(60)
            if fault == 'identity-error':
                print('SENSITIVE-FIXTURE-ERROR', file=sys.stderr)
                sys.exit(1)
            user = 'system:serviceaccount:bastion-system:bastion-bootstrap-client'
            print('SENSITIVE-FIXTURE-JSON' if fault == 'identity-malformed' else json.dumps({
                'status': {'userInfo': {'username': 'admin' if fault == 'identity' else user}}}))
        else:
            assert args == ['get', '--raw=/api/v1/namespaces/bastion-system/services/bastion-token-issuer:http/proxy/readyz'], args
            if fault == 'readiness-error':
                print('SENSITIVE-FIXTURE-ERROR', file=sys.stderr)
                sys.exit(1)
            print(json.dumps({'status': 'not ready' if fault == 'readiness' else 'ready'}))
    elif args == ['get', '--raw=/readyz']:
        print('ok')
    else:
        assert args == ['get', 'nodes', '--no-headers'], args
        print('fixture-node Ready')
elif tool == 'systemctl':
    assert args[0] in ('is-enabled', 'is-active', 'show', 'list-timers'), args
    unit = args[1]
    if unit.startswith('bastion-refresh-issuer-credential'):
        assert case['scoped'] and args[0] == 'show'
        state = {'LoadState': 'loaded'}
        if unit.endswith('.timer'):
            if fault == 'timer-timeout': time.sleep(60)
            state.update(UnitFileState='enabled', ActiveState='active')
            if fault == 'timer-disabled': state['UnitFileState'] = 'disabled'
            if fault == 'timer-inactive': state['ActiveState'] = 'inactive'
        else:
            state.update(ActiveState='inactive', Result='success', ExecMainCode='1', ExecMainStatus='0',
                         ExecMainExitTimestampMonotonic='12345')
            if fault == 'service-failed': state['Result'] = 'exit-code'
            if fault == 'service-status': state['ExecMainStatus'] = '1'
            if fault == 'service-running': state['ActiveState'] = 'activating'
            if fault == 'service-never-ran': state['ExecMainExitTimestampMonotonic'] = '0'
        if fault == 'unit-missing': state['LoadState'] = 'not-found'
        print('\n'.join(k + '=' + v for k, v in state.items()))
    elif args[0] == 'show':
        assert unit in ['bastion-csr-' + kind + '.' + suffix for kind in ('approver', 'cleanup') for suffix in ('timer', 'service')]
        print('ActiveState=inactive\nUnitFileState=disabled')
    elif args[0] == 'list-timers':
        print('fixture timers')
    else:
        enabled = unit != 'podman.socket' and (unit != 'bastion-bootstrapd.service' or case['automatic'])
        print(('enabled' if enabled else 'disabled') if args[0] == 'is-enabled' else ('active' if enabled else 'inactive'))
        sys.exit(0 if enabled else 3)
elif tool in ('podman', 'helm', 'bastion-version'):
    print('fixture-version')
else:
    raise AssertionError((tool, args))
'''


# Redirect only target filesystem I/O into scratch. The real stat module supplies
# permissions/types/owners; all production task predicates and loops are retained.
STAT = '''
from pathlib import Path
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        args = dict(self._task.args)
        path = Path(args['path'])
        assert path.is_absolute() and '..' not in path.parts
        args['path'] = str(Path(task_vars['smoke_fixture']) / 'host' / str(path).lstrip('/'))
        return self._execute_module(module_name='ansible.builtin.stat', module_args=args, task_vars=task_vars, tmp=tmp)
'''


@pytest.fixture
def smoke(tmp_path, repo_root, namespace_root_runner):
    runner = namespace_root_runner
    defaults = yaml.safe_load((repo_root / 'roles/k8s_bastion_access/defaults/main.yml').read_text())
    host = tmp_path / 'host'
    for path in ('/sys/module/overlay', '/run/bastion-issuer'):
        (host / path.lstrip('/')).mkdir(parents=True, mode=0o700)
    for path, mode in [
        (defaults['k8s_bastion_policy_path'], 0o644),
        (defaults['k8s_bastion_admin_kubeconfig_path'], 0o600),
        (defaults['k8s_bastion_ca_path'], 0o644),
        (defaults['k8s_bastion_client_ca_path'], 0o644),
        (defaults['k8s_bastion_profile_path'], 0o644),
        ('/run/bastion-issuer/issuer.kubeconfig', 0o600),
        ('/etc/systemd/system/platform-container-runtime-overlayfs-exception.service', 0o644),
    ]:
        target = host / path.lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('SENSITIVE-FIXTURE-CONTENT\n')
        target.chmod(mode)
    plugins = tmp_path / 'action_plugins'
    plugins.mkdir()
    (plugins / 'smoke_stat.py').write_text(STAT)
    for tool in ('timeout', 'kubectl', 'systemctl', 'podman', 'helm', 'bastion-version'):
        target = tmp_path / tool
        target.write_text(f'#!{sys.executable}\n' + CLI)
        target.chmod(0o700)

    class Fixture:
        def run(self, variables=None, fault='', check=False, root=True):
            variables = variables or {}
            def enabled(name):
                return str(variables.get('k8s_bastion_enable_' + name, False)).lower() in ('true', 'yes', '1', 'on')
            native = any(enabled(name) for name in ('issuer_convergence', 'controller_convergence', 'controller_cutover'))
            case = {'automatic': enabled('automatic_user_bootstrap'), 'native': native,
                    'scoped': enabled('automatic_user_bootstrap') and enabled('issuer_convergence'), 'fault': fault,
                    'admin': variables.get('k8s_bastion_admin_kubeconfig_path', defaults['k8s_bastion_admin_kubeconfig_path'])}
            (tmp_path / 'case.json').write_text(json.dumps(case))
            source = (repo_root / 'playbooks/k8s-bastion-smoke.yml').read_text()
            play = yaml.safe_load(source.replace('ansible.builtin.stat:', 'ansible.legacy.smoke_stat:'))[0]
            play.update(hosts='localhost', connection='local', gather_facts=False, become=False)
            play.setdefault('vars', {}).update(smoke_fixture=str(tmp_path), ansible_become=False, **variables)
            play['environment'] = {'PATH': f"{tmp_path}:{runner.command_runner.environment['PATH']}",
                                   'SMOKE_FIXTURE': str(tmp_path)}
            path = tmp_path / 'smoke.yml'
            path.write_text(yaml.safe_dump([play], sort_keys=False))
            # Deliberately no role/default loading: this is the standalone entry.
            run = runner.run if root else runner.command_runner.run
            return run(['ansible-playbook', '-i', 'localhost,', path, *(['--check'] if check else [])],
                       environment={'ANSIBLE_ACTION_PLUGINS': str(plugins)}, timeout=90)

        def target(self, path):
            return host / path.lstrip('/')

        def calls(self):
            path = tmp_path / 'calls.jsonl'
            return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

        def snapshot(self):
            return {str(p): (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                    for p in host.rglob('*') if p.is_file()}

    return Fixture()


NATIVE = {'k8s_bastion_enable_automatic_user_bootstrap': True,
          'k8s_bastion_enable_issuer_convergence': True,
          'k8s_bastion_cluster_context': 'fixture-admin', 'k8s_bastion_enable_csr_timers': False,
          'k8s_bastion_client_ca_src': '/unused-controller-public-ca.pem'}


@pytest.mark.parametrize('check', [False, True])
def test_standalone_native_smoke_checks_existing_scoped_credential_without_mutation(smoke, check):
    before = smoke.snapshot()
    result = smoke.run(NATIVE, check=check).assert_success()
    calls = smoke.calls()
    assert any('whoami' in args for tool, args in calls if tool == 'kubectl')
    assert any(arg.endswith('/proxy/readyz') for tool, args in calls for arg in args if tool == 'kubectl')
    assert smoke.snapshot() == before
    assert 'changed=0' in result.stdout
    assert 'SENSITIVE-FIXTURE' not in result.stdout + result.stderr


@pytest.mark.parametrize('variables', [{}, {'k8s_bastion_enable_automatic_user_bootstrap': 'false',
                                         'k8s_bastion_enable_issuer_convergence': 'false'},
                                      {'k8s_bastion_enable_automatic_user_bootstrap': True},
                                      {**NATIVE, 'k8s_bastion_enable_automatic_user_bootstrap': 'false',
                                       'k8s_bastion_client_ca_src': ''}])
def test_standalone_defaults_and_legacy_modes_skip_scoped_checks(smoke, variables):
    smoke.target('/run/bastion-issuer/issuer.kubeconfig').unlink()
    smoke.target('/etc/bastion/client-ca.crt').unlink()
    smoke.run(variables).assert_success()
    assert not any('bastion-issuer' in arg or 'refresh-issuer' in arg for _, args in smoke.calls() for arg in args)


def test_smoke_honors_inventory_paths_and_truthy_automatic_bootstrap(smoke):
    variables = {**NATIVE, 'k8s_bastion_enable_automatic_user_bootstrap': 'true'}
    for name, old, new in [('admin_kubeconfig', '/etc/bastion/admin.kubeconfig', '/etc/bastion/selected admin.kubeconfig'),
                           ('client_ca', '/etc/bastion/client-ca.crt', '/etc/bastion/selected client-ca.crt')]:
        smoke.target(old).rename(smoke.target(new))
        variables['k8s_bastion_' + name + '_path'] = new
    smoke.run(variables).assert_success()
    assert any('whoami' in args for tool, args in smoke.calls() if tool == 'kubectl')


@pytest.mark.parametrize('fault', ['timer-disabled', 'timer-inactive', 'unit-missing', 'service-failed',
                                 'service-status', 'service-never-ran', 'service-running', 'timer-timeout',
                                 'identity', 'identity-error', 'identity-timeout', 'identity-malformed',
                                 'readiness', 'readiness-error'])
def test_smoke_rejects_unready_refresh_or_scoped_access(smoke, fault):
    before = smoke.snapshot()
    result = smoke.run(NATIVE, fault=fault).assert_failure()
    assert smoke.snapshot() == before
    assert 'SENSITIVE-FIXTURE' not in result.stdout + result.stderr


@pytest.mark.parametrize('path,mode', [('/etc/bastion/admin.kubeconfig', 0o644),
                                     ('/etc/bastion/client-ca.crt', None),
                                     ('/run/bastion-issuer', 0o755),
                                     ('/run/bastion-issuer/issuer.kubeconfig', 0o644),
                                     ('/run/bastion-issuer/issuer.kubeconfig', None)])
def test_smoke_rejects_missing_or_nonprivate_installed_inputs(smoke, path, mode):
    if mode is None:
        smoke.target(path).unlink()
    else:
        smoke.target(path).chmod(mode)
    smoke.run(NATIVE).assert_failure()
    assert not any('whoami' in args for tool, args in smoke.calls() if tool == 'kubectl')
    if path == '/etc/bastion/admin.kubeconfig':
        assert not any('--request-timeout=30s' in args for tool, args in smoke.calls() if tool == 'kubectl')


@pytest.mark.parametrize('path,kind', [('/etc/bastion/client-ca.crt', 'symlink'),
                                     ('/run/bastion-issuer', 'symlink'),
                                     ('/run/bastion-issuer/issuer.kubeconfig', 'symlink'),
                                     ('/run/bastion-issuer/issuer.kubeconfig', 'hardlink')])
def test_smoke_rejects_indirect_credential_and_ca_paths(smoke, path, kind):
    target = smoke.target(path)
    retained = target.with_name(target.name + '-retained')
    if kind == 'hardlink':
        retained.hardlink_to(target)
    else:
        target.rename(retained)
        target.symlink_to(retained)
    smoke.run(NATIVE).assert_failure()
    assert not any('whoami' in args for tool, args in smoke.calls() if tool == 'kubectl')


def test_smoke_requires_root_ownership_before_using_admin_credentials(smoke):
    # The fixture files belong to the unprivileged test UID outside its root
    # namespace, so the same real stat module now reports a non-root owner.
    import os
    if os.geteuid() == 0:
        pytest.skip('ownership rejection requires the normal unprivileged test profile')
    smoke.run(NATIVE, root=False).assert_failure()
    assert not any('--request-timeout=30s' in args for tool, args in smoke.calls() if tool == 'kubectl')


def test_native_smoke_requires_explicit_context_before_api_calls(smoke):
    smoke.run({**NATIVE, 'k8s_bastion_cluster_context': ''}).assert_failure()
    assert not any('--request-timeout=30s' in args for tool, args in smoke.calls() if tool == 'kubectl')
