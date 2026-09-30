"""Shipped CA play/include flow, real pinned-source action and file/copy modules.

Only target transport, fixed-root paths, SSH environment and native tool/address
observations are doubled. A user namespace supplies actual root file ownership;
the inline production Python runs with a read-only audit hook. No SSH or service
commands run. This is orchestration coverage, not live worker qualification.
"""

import hashlib
import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest
import yaml

from test_openbao_edge_probe import HOSTS, probe_vars, worker_inventory


PLAYBOOK = 'playbooks/openbao-probe-ca.yml'
INCLUDES = (
    'playbooks/maintenance/tasks/openbao-haproxy-caller-source.yml',
    'playbooks/tasks/openbao-edge-probe.yml',
)
DEST = '/etc/platform-config/openbao-validation-ca.crt'

# All production Python stays intact. Translate only the target /etc subtree;
# the real lstat/open/fstat and digest checks still see real files and symlinks.
PRELUDE = r'''
import os, shutil, subprocess, sys, types
root = ROOT
def mapped(path):
    return root + path if isinstance(path, str) and (path == '/etc' or path.startswith('/etc/')) else path
lstat, native_open, realpath = os.lstat, os.open, os.path.realpath
os.lstat = lambda path, *a, **kw: lstat(mapped(path), *a, **kw)
os.open = lambda path, *a, **kw: native_open(mapped(path), *a, **kw)
def virtual_realpath(path, *a, **kw):
    result = realpath(mapped(path), *a, **kw)
    return result[len(root):] if result.startswith(root + '/etc') else result
os.path.realpath = virtual_realpath
shutil.which = lambda name, path=None: '/usr/bin/' + name
def native(argv, **kwargs):
    if argv == ['/usr/bin/curl', '--disable', '--version']:
        output = 'curl fixture\nProtocols: http https\nFeatures: SSL\n'
    elif argv == ['/usr/bin/ip', '-j', '-4', 'address', 'show']:
        output = '[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.40"}]}]'
    else:
        raise AssertionError(argv)
    return types.SimpleNamespace(stdout=output)
subprocess.run = native
def readonly(event, args):
    if event == 'open':
        assert not args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC), args
    assert event not in ('os.chmod', 'os.chown', 'os.remove', 'os.rename', 'os.mkdir'), event
sys.addaudithook(readonly)
'''


BOUNDARY = r'''
import importlib.util, json, os, sys
from pathlib import Path
from ansible.plugins.action import ActionBase
from ansible.plugins.loader import connection_loader

spec = importlib.util.spec_from_file_location('shipped_ca', os.environ['PROBE_REPO'] + '/plugins/action/platform_pki_reviewed_ca.py')
production = importlib.util.module_from_spec(spec)
spec.loader.exec_module(production)

def record(event):
    with open(os.environ['PROBE_LOG'], 'a') as stream:
        stream.write(json.dumps(event, default=str) + '\n')

def local(action):
    assert action._play_context.connection in ('ssh', 'ansible.builtin.ssh')
    action._play_context.become = False
    action._connection = connection_loader.get('local', action._play_context, None)

class ActionModule(production.ActionModule):
    def run(self, tmp=None, task_vars=None):
        kind = self._task.action.rsplit('.', 1)[-1]
        privileged = kind in ('probe_file', 'probe_reviewed_ca')
        assert bool(self._play_context.become) == privileged
        local(self)
        if kind == 'probe_reviewed_ca':
            assert self._task.args['dest'] == '/etc/platform-config/openbao-validation-ca.crt'
            result = super().run(tmp=tmp, task_vars=task_vars)
        else:
            args = dict(self._task.args)
            module = kind.removeprefix('probe_')
            assert module in ('command', 'file', 'setup')
            if module == 'command':
                argv = list(args['argv'])
                assert argv[1] == '-c'
                argv[0] = sys.executable
                argv[2] = Path(os.environ['PROBE_PRELUDE']).read_text().replace('ROOT', repr(os.environ['PROBE_ROOT'])) + argv[2]
                args['argv'] = argv
                # Use the real command module, including its check-mode skip behavior.
            elif module == 'file':
                assert args == dict(path='/etc/platform-config', state='directory', owner='root', group='root', mode='0755')
                args['path'] = os.environ['PROBE_ROOT'] + args['path']
            result = self._execute_module(module_name='ansible.legacy.' + module,
                                          module_args=args, task_vars=task_vars)
        record(dict(kind=kind, check=self._task.check_mode, result=result))
        return result

    def _execute_module(self, module_name=None, module_args=None, **kwargs):
        args = dict(module_args or {})
        if module_name == 'ansible.legacy.copy':
            assert args['owner'] == args['group'] == 'root'
            assert args['mode'] == '0644' and args['remote_src'] is True
            assert args['follow'] is False
            assert args['dest'] == '/etc/platform-config/openbao-validation-ca.crt'
            record(dict(kind='copy', check=self._task.check_mode, dest=args['dest']))
        for key in ('path', 'dest'):
            if args.get(key) == '/etc/platform-config/openbao-validation-ca.crt':
                args[key] = os.environ['PROBE_ROOT'] + args[key]
        return ActionBase._execute_module(self, module_name=module_name, module_args=args, **kwargs)
'''


def snapshot(root):
    """Ignore read atime, retain content, links, ownership and mutation timestamps."""
    result = {}
    for path in [root, *root.rglob('*')]:
        info = path.lstat()
        result[str(path.relative_to(root))] = (
            info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_mtime_ns, info.st_ctime_ns,
            os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None,
        )
    return result


@pytest.fixture
def probe_ca(repo_root, tmp_path, namespace_root_runner):
    target = tmp_path / 'target'
    (target / 'etc').mkdir(parents=True, mode=0o755)
    source = tmp_path / 'pki/export/ansible/ca/root-ca.crt'
    source.parent.mkdir(parents=True)
    variables = probe_vars(tmp_path)
    source.write_bytes((tmp_path / 'ca.crt').read_bytes())
    source.chmod(0o600)
    variables.update(openbao_tls_ca_src=str(source), openbao_edge_probe_ca_path=DEST)
    # Exercise the playbook's documented default through its real shared include.
    variables.pop('openbao_client_port')
    inventory_data = {'all': {'vars': {'ansible_python_interpreter': sys.executable}, 'children': {
        'openbao': {'vars': variables, 'hosts': dict.fromkeys(HOSTS, {})},
    }}}
    worker_inventory(inventory_data)
    inventory = tmp_path / 'inventory.yml'
    plugins = tmp_path / 'action_plugins'
    plugins.mkdir()
    for name in ('command', 'setup', 'file', 'reviewed_ca'):
        (plugins / f'probe_{name}.py').write_text(BOUNDARY)
    prelude = tmp_path / 'prelude.py'
    prelude.write_text(PRELUDE)
    # Keep every play, guard and include; substitute only explicitly bounded I/O.
    for relative in (PLAYBOOK, *INCLUDES):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        text = (repo_root / relative).read_text()
        for name in ('command', 'setup', 'file'):
            text = text.replace(f'ansible.builtin.{name}:', f'ansible.legacy.probe_{name}:')
        text = text.replace('platform_pki_reviewed_ca:', 'ansible.legacy.probe_reviewed_ca:')
        path.write_text(text)
    defaults = tmp_path / 'roles/openbao/defaults/main.yml'
    defaults.parent.mkdir(parents=True)
    defaults.write_text((repo_root / 'roles/openbao/defaults/main.yml').read_text())
    log = tmp_path / 'events.jsonl'

    def run(check=False, peer='198.51.100.65'):
        inventory.write_text(yaml.safe_dump(inventory_data))
        log.write_text('')
        result = namespace_root_runner.run([
            'ansible-playbook', '-i', inventory, tmp_path / PLAYBOOK, '--limit', 'worker-a',
            *(['--check'] if check else []),
        ], timeout=45, environment={
            'ANSIBLE_ACTION_PLUGINS': str(plugins),
            'ANSIBLE_SSH_EXECUTABLE': '/bin/false',
            'PLATFORM_INFRASTRUCTURE_CONFIG_DIR': str(tmp_path / 'config'),
            'PROBE_ROOT': str(target), 'PROBE_REPO': str(repo_root),
            'PROBE_PRELUDE': str(prelude), 'PROBE_LOG': str(log),
            'SSH_CONNECTION': f'{peer} 45678 192.0.2.41 2222',
        })
        return result, [json.loads(line) for line in log.read_text().splitlines()]

    return SimpleNamespace(root=target, source=source, dest=target / DEST.lstrip('/'),
                           variables=variables, run=run)


def test_fresh_check_predicts_without_writes(probe_ca):
    case = probe_ca
    before, source_before = snapshot(case.root), snapshot(case.source.parent)
    result, events = case.run(check=True)
    result.assert_success()
    assert snapshot(case.root) == before
    assert not any(event['kind'] == 'copy' for event in events)
    assert 'changed=2' in result.stdout
    assert snapshot(case.source.parent) == source_before


def test_apply_copies_only_public_ca_and_exact_replay_is_zero_change(probe_ca):
    case = probe_ca
    source_before = snapshot(case.source.parent)
    result, events = case.run()
    result.assert_success()
    assert case.dest.read_bytes() == case.source.read_bytes()
    assert set(snapshot(case.root)) == {'.', 'etc', 'etc/platform-config', DEST.lstrip('/')}
    assert stat.S_IMODE(case.dest.stat().st_mode) == 0o644
    assert stat.S_IMODE(case.dest.parent.stat().st_mode) == 0o755
    assert [event['dest'] for event in events if event['kind'] == 'copy'] == [DEST]
    installed = snapshot(case.root)
    for check in (False, True):
        result, events = case.run(check=check)
        result.assert_success()
        assert 'changed=0' in result.stdout
        assert snapshot(case.root) == installed
        # This is emitted only by the actual native Python in the final include.
        observations = [json.loads(event['result']['stdout']) for event in events
                        if event['kind'] == 'probe_command'
                        and 'ca_metadata' in event['result'].get('stdout', '')]
        assert len(observations) == 1
        assert observations[0]['ca_sha256'] == hashlib.sha256(case.source.read_bytes()).hexdigest()
        assert observations[0]['ca_metadata']['st_uid'] == observations[0]['ca_metadata']['st_gid'] == 0
        assert observations[0]['topology']['port'] == 8200
    assert snapshot(case.source.parent) == source_before


@pytest.mark.parametrize('fault', [
    'digest', 'source-mode', 'parent-link', 'dest-link', 'existing-drift',
    'parent-mode', 'dest-mode', 'peer',
])
def test_rejects_before_any_target_mutation(probe_ca, fault):
    case = probe_ca
    if fault == 'digest':
        case.variables['openbao_tls_ca_sha256'] = 'a' * 64
    elif fault == 'source-mode':
        case.source.chmod(0o644)
    elif fault == 'parent-link':
        other = case.root / 'other'
        other.mkdir(mode=0o755)
        case.dest.parent.symlink_to(other, target_is_directory=True)
    elif fault in ('dest-link', 'existing-drift', 'parent-mode', 'dest-mode'):
        case.dest.parent.mkdir(mode=0o755)
        if fault == 'dest-link':
            case.dest.symlink_to(case.source)
        elif fault in ('existing-drift', 'dest-mode'):
            case.dest.write_bytes(b'foreign retained bytes\n' if fault == 'existing-drift' else case.source.read_bytes())
            case.dest.chmod(0o644)
        if fault.endswith('-mode'):
            path = case.dest.parent if fault == 'parent-mode' else case.dest
            path.chmod(0o777)
    before, source_before = snapshot(case.root), snapshot(case.source.parent)
    result, events = case.run(peer='203.0.113.1' if fault == 'peer' else '198.51.100.65')
    result.assert_failure()
    expected = ('digest mismatch' if fault == 'digest' else 'metadata is unsafe' if fault == 'source-mode'
                else 'caller source could not be qualified' if fault == 'peer'
                else 'Probe CA path is unsafe or conflicts')
    assert expected in result.stdout, result.diagnostics()
    assert not any(event['kind'] in ('probe_file', 'copy') for event in events)
    assert snapshot(case.root) == before
    assert snapshot(case.source.parent) == source_before
