"""Run the bastion role and native systemd module with synthetic systemctl I/O."""

from __future__ import annotations

import json
import sys

import pytest
import yaml

from ansible_test_helpers import assert_failed_with


SYSTEMCTL = r'''
import json, os, sys
from pathlib import Path
root = Path(os.environ['COCKPIT_FIXTURE'])
args = sys.argv[1:]
with (root / 'calls.jsonl').open('a') as stream:
    stream.write(json.dumps(args) + '\n')
state_file = root / 'state.json'
state = json.loads(state_file.read_text())
action, unit, *options = args
assert unit in ('cockpit.socket', 'cockpit.service'), args
current = state[unit]
if action == 'show':
    if options:
        assert options == ['--property=UnitFileState', '--value'], args
        print(current['UnitFileState'])
    else:
        print('LoadState=loaded')
        print('\n'.join(key + '=' + value for key, value in current.items()))
elif action == 'is-enabled':
    assert options == ['-l'], args
    print(current['UnitFileState'])
    sys.exit(1 if current['UnitFileState'] == 'disabled' else 0)
else:
    assert not options and action in ('disable', 'stop'), args
    if action == 'disable':
        # A static unit has no install links; systemctl disable cannot make its
        # UnitFileState become disabled. Model this to catch repeated changes.
        if current['UnitFileState'] != 'static':
            current['UnitFileState'] = 'disabled'
    else:
        current['ActiveState'] = 'inactive'
    state_file.write_text(json.dumps(state))
'''


@pytest.fixture
def cockpit(tmp_path, repo_root, namespace_root_runner):
    state_file = tmp_path / 'state.json'
    state_file.write_text(json.dumps({
        'cockpit.socket': {'UnitFileState': 'enabled', 'ActiveState': 'active'},
        'cockpit.service': {'UnitFileState': 'static', 'ActiveState': 'inactive'},
    }))
    cli = tmp_path / 'systemctl'
    cli.write_text(f'#!{sys.executable}\n' + SYSTEMCTL)
    cli.chmod(0o755)
    variables = {'ansible_become': False, 'ansible_python_interpreter': sys.executable,
                 'bastion_host_base_packages': [], 'rocky_repository_policy_enabled': False}
    # Keep native directory tasks too, but point them at already-converged scratch.
    for name in ('platform', 'bin', 'etc', 'lib', 'runtime'):
        directory = tmp_path / name
        directory.mkdir(mode=0o755)
        variables[f'bastion_host_{name}_dir'] = str(directory)
    play = [{'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
             'vars': variables, 'roles': [str(repo_root / 'roles/bastion_host')]}]
    playbook = tmp_path / 'play.yml'
    playbook.write_text(yaml.safe_dump(play))

    class Fixture:
        def run(self, *, flags=None, check=False):
            return namespace_root_runner.run([
                'ansible-playbook', '-i', 'localhost,', playbook,
                '-e', json.dumps(flags or {}), *(['--check'] if check else []),
            ], environment={
                'PATH': f"{tmp_path}:{namespace_root_runner.command_runner.environment['PATH']}",
                'COCKPIT_FIXTURE': str(tmp_path),
            }, timeout=45)

        def state(self):
            return json.loads(state_file.read_text())

        def write(self, state):
            state_file.write_text(json.dumps(state))

        def calls(self):
            path = tmp_path / 'calls.jsonl'
            return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    return Fixture()


@pytest.mark.parametrize('flags', [{}, {'bastion_host_disable_cockpit': False}])
@pytest.mark.parametrize('check', [False, True])
def test_cockpit_is_unmanaged_by_default_or_explicit_false(cockpit, flags, check):
    before = cockpit.state()
    result = cockpit.run(flags=flags, check=check).assert_success()
    assert 'changed=0' in result.stdout
    assert cockpit.state() == before
    assert cockpit.calls() == []


@pytest.mark.parametrize('value', ['true', 'false', 1, 0, None, [], {}])
@pytest.mark.parametrize('check', [False, True])
def test_cockpit_selector_rejects_non_booleans_before_service_actions(cockpit, value, check):
    before = cockpit.state()
    result = cockpit.run(flags={'bastion_host_disable_cockpit': value}, check=check)
    assert_failed_with(result, 'bastion_host_disable_cockpit must be a boolean')
    assert cockpit.state() == before
    assert cockpit.calls() == []


@pytest.mark.parametrize('service_state,service_active', [
    ('static', 'inactive'), ('static', 'active'), ('enabled', 'active'),
])
def test_cockpit_check_apply_and_zero_change_replay(cockpit, service_state, service_active):
    before = cockpit.state()
    before['cockpit.service'] = {'UnitFileState': service_state, 'ActiveState': service_active}
    cockpit.write(before)
    flags = {'bastion_host_disable_cockpit': True}
    result = cockpit.run(flags=flags, check=True).assert_success()
    assert f"changed={1 if service_active == 'inactive' else 2}" in result.stdout
    assert cockpit.state() == before
    assert all(args[0] in ('show', 'is-enabled') for args in cockpit.calls())

    cockpit.run(flags=flags).assert_success()
    expected = {
        'cockpit.socket': {'UnitFileState': 'disabled', 'ActiveState': 'inactive'},
        'cockpit.service': {'UnitFileState': 'static' if service_state == 'static' else 'disabled',
                            'ActiveState': 'inactive'},
    }
    assert cockpit.state() == expected
    mutations = [args for args in cockpit.calls() if args[0] not in ('show', 'is-enabled')]
    assert mutations == [
        ['disable', 'cockpit.socket'], ['stop', 'cockpit.socket'],
        *([['disable', 'cockpit.service']] if service_state == 'enabled' else []),
        *([['stop', 'cockpit.service']] if service_active == 'active' else []),
    ]
    start = len(cockpit.calls())
    for check in (False, True):
        result = cockpit.run(flags=flags, check=check).assert_success()
        assert 'changed=0' in result.stdout
        assert cockpit.state() == expected
    assert all(args[0] in ('show', 'is-enabled') for args in cockpit.calls()[start:])
