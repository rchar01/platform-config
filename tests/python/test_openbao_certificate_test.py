from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment

from test_openbao_initial_preflight import initial_preflight, snapshot  # noqa: F401


@pytest.fixture
def certificate_test(initial_preflight, repo_root, namespace_root_runner):
    initial_run, target, group, root, project = initial_preflight
    actions = root / 'actions'
    (actions / 'target_io.py').rename(actions / 'initial_io.py')
    shutil.copy(repo_root / 'tests/fixtures/openbao-certificate-test/target_io.py', actions / 'target_io.py')
    shutil.copy(repo_root / 'playbooks/openbao-pki-test.yml', project / 'playbooks/openbao-pki-test.yml')
    # Preserve every shipped include, assertion and controller source operation.
    # Only target I/O and the container runtime are sandboxed.
    paths = list((project / 'roles/openbao/tasks').glob('certificate_test*.yml'))
    paths.append(project / 'roles/openbao/tasks/bootstrap_preflight.yml')
    for path in paths:
        tasks = yaml.safe_load(path.read_text())

        def map_tasks(tasks):
            for task in tasks:
                for key in ('block', 'rescue', 'always'):
                    if key in task:
                        map_tasks(task[key])
                if task.get('delegate_to') == 'localhost':
                    continue
                for module in ('stat', 'command', 'systemd_service', 'service_facts', 'copy', 'file'):
                    if 'ansible.builtin.' + module in task:
                        task['target_io'] = task.pop('ansible.builtin.' + module)
                        task.setdefault('vars', {})['certificate_fixture_module'] = module
        map_tasks(tasks)
        path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    # Custody was already mapped by the reused initial fixture.
    path = project / 'roles/openbao/tasks/custody.yml'
    tasks = yaml.safe_load(path.read_text())
    for task in tasks:
        if 'path' in (task.get('target_io') or {}):
            task.setdefault('vars', {})['certificate_fixture_module'] = 'stat'
    path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    host = yaml.safe_load((repo_root / 'inventories/dev/host_vars/openbao-example-01.yml.example').read_text())
    listener = target / 'etc/openbao/listener.hcl'
    defaults = yaml.safe_load((repo_root / 'roles/openbao/defaults/main.yml').read_text())
    listener.write_text(Environment(keep_trailing_newline=True).from_string(
        (repo_root / 'roles/openbao/templates/listener.hcl.j2').read_text()).render({**defaults, **group, **host}))
    raft = target / 'var/lib/openbao'
    raft.mkdir(mode=0o750)
    version = target / 'etc/openbao/tls-versions' / ('a' * 32)
    version.mkdir(parents=True, mode=0o750)
    version.parent.chmod(0o750)
    for name in ('artifact', 'tls.crt', 'ca-chain.crt', 'fullchain.crt', 'tls.key'):
        path = version / name
        path.write_text('synthetic ' + name + '\n')
        path.chmod(0o640 if name == 'tls.key' else 0o600 if name == 'artifact' else 0o644)
    def run(action='pki-test', overrides=None, scenario=None, install=False):
        if not install:
            return initial_run(action, overrides=overrides, scenario=scenario)
        values = {**group, **(overrides or {}), 'fixture_scenario': scenario or {}}
        hosts = {f'openbao-example-0{i}': yaml.safe_load(
            (repo_root / f'inventories/dev/host_vars/openbao-example-0{i}.yml.example').read_text()) for i in range(1, 4)}
        inventory = root / 'hosts.yml'
        inventory.write_text(yaml.safe_dump({'all': {'vars': values, 'children': {
            'openbao': {'hosts': hosts}, 'rocky': {'hosts': dict.fromkeys(hosts, {})}}}}))
        return namespace_root_runner.run([
            'ansible-playbook', '-i', inventory, project / 'playbooks/openbao-pki-test.yml',
            '--limit', 'openbao-example-01', '--extra-vars', json.dumps({'openbao_initial_action': action}),
        ], environment={'CI': 'true', 'ANSIBLE_ROLES_PATH': str(project / 'roles'),
                        'ANSIBLE_ACTION_PLUGINS': f'{actions}:{repo_root / "plugins/action"}',
                        'PLATFORM_INFRASTRUCTURE_CONFIG_DIR': str(root / 'config')}, timeout=120)
    return run, target, group, root, project


def calls(root):
    return [json.loads(line) for line in (root / 'calls.jsonl').read_text().splitlines()]


def runtime_commands(root):
    return [call['argv'][4] for call in calls(root)
            if call.get('argv', [])[:1] == ['/usr/bin/timeout'] and call['argv'][3] == '/usr/bin/podman']


def test_real_play_plan_action_and_exact_noop_replay(certificate_test):
    run, target, _, root, _ = certificate_test
    before = snapshot(target)
    run('pki-test').assert_success()
    assert snapshot(target) == before
    assert 'create' not in runtime_commands(root)
    result = run('pki-test', install=True).assert_success()
    receipt = target / 'var/lib/platform-config/openbao-pki-readiness.json'
    parsed = json.loads(receipt.read_text())
    assert parsed['schema'] == 1 and parsed['request_id'] == 'a' * 32
    assert parsed['source_sha256'] and parsed['package_sha256']
    assert parsed['listener_sha256'] == hashlib.sha256((target / 'etc/openbao/listener.hcl').read_bytes()).hexdigest()
    assert receipt.stat().st_mode & 0o777 == 0o600
    assert runtime_commands(root).count('create') == 1
    assert runtime_commands(root).count('start') == 1
    assert runtime_commands(root).count('stop') == 1
    assert runtime_commands(root).count('rm') == 1
    assert not list((target / 'var/lib/openbao').iterdir())
    assert all(call == {'name': 'openbao.service', '_fixture_check_mode': False}
               for call in calls(root) if 'name' in call)
    installed = snapshot(target)
    (root / 'calls.jsonl').unlink()
    result = run('pki-test', install=True).assert_success()
    assert 'changed=0' in result.stdout
    assert snapshot(target) == installed
    assert not set(runtime_commands(root)) & {'create', 'start', 'stop', 'rm'}


@pytest.mark.parametrize('scenario,retained', [
    ({'tls_fail': True}, False), ({'exit_code': -1}, True),
    ({'stop_fail': True}, True), ({'rm_fail': True}, True),
    ({'drift_after_cleanup': True}, False), ({'timeout_after_tls': True}, True),
])
def test_failure_never_selects_or_publishes_and_preserves_cleanup_evidence(certificate_test, scenario, retained):
    run, target, _, root, _ = certificate_test
    listener = (target / 'etc/openbao/listener.hcl').read_bytes()
    run('pki-test', install=True, scenario=scenario).assert_failure()
    assert not (target / 'var/lib/platform-config/openbao-pki-readiness.json').exists()
    assert (target / 'etc/openbao/listener.hcl').read_bytes() == listener
    assert (target / 'var/lib/platform-config/openbao-pki-test').exists() == retained
    assert (target / 'runtime.json').exists() == retained
    assert runtime_commands(root).count('start') == 1


def test_selected_listener_without_receipt_reruns_proof(certificate_test, repo_root):
    run, target, group, root, _ = certificate_test
    host = yaml.safe_load((repo_root / 'inventories/dev/host_vars/openbao-example-01.yml.example').read_text())
    defaults = yaml.safe_load((repo_root / 'roles/openbao/defaults/main.yml').read_text())
    (target / 'etc/openbao/listener.hcl').write_text(Environment(keep_trailing_newline=True).from_string(
        (repo_root / 'roles/openbao/templates/certificate-test-listener.hcl.j2').read_text()).render(
            {**defaults, **group, **host, 'openbao_certificate_status': {'request_id': 'a' * 32}}))
    run('pki-test', install=True).assert_success()
    assert runtime_commands(root).count('start') == 1
    assert (target / 'var/lib/platform-config/openbao-pki-readiness.json').exists()


@pytest.mark.parametrize('case', ['unknown-listener', 'malformed-receipt', 'retained-workspace', 'raft', 'active', 'source-symlink'])
def test_unsafe_preflight_never_starts(certificate_test, case):
    run, target, _, root, project = certificate_test
    scenario = {}
    if case == 'unknown-listener':
        (target / 'etc/openbao/listener.hcl').write_text('unknown\n')
    if case == 'malformed-receipt':
        path = target / 'var/lib/platform-config/openbao-pki-readiness.json'
        path.write_text('{}\n')
        path.chmod(0o600)
    if case == 'retained-workspace':
        (target / 'var/lib/platform-config/openbao-pki-test').mkdir()
    if case == 'raft':
        (target / 'var/lib/openbao/retained').touch()
    if case == 'active':
        scenario['active'] = 'active'
    if case == 'source-symlink':
        source = project / 'roles/openbao/files/certificate-test-probe.py'
        source.rename(source.with_suffix('.other'))
        source.symlink_to(source.with_suffix('.other'))
    before = snapshot(target)
    run('pki-test', install=True, scenario=scenario).assert_failure()
    assert snapshot(target) == before
    assert 'create' not in runtime_commands(root)


def test_new_custody_bootstrap_active_consumer_and_stale_rejection(certificate_test, repo_root):
    run, target, group, root, project = certificate_test
    run('pki-test').assert_success()
    expected = [json.loads(call['argv'][4])['expected'] for call in calls(root)
                if call.get('argv', [])[:2] == ['python3', '-c'] and len(call['argv']) == 5
                and call['argv'][3] == 'observe'][-1]
    receipt = target / 'var/lib/platform-config/openbao-pki-readiness.json'
    receipt.write_text(json.dumps({**expected, 'tested_at_epoch': int(time.time())}, sort_keys=True, separators=(',', ':')) + '\n')
    receipt.chmod(0o600)
    host = yaml.safe_load((repo_root / 'inventories/dev/host_vars/openbao-example-01.yml.example').read_text())
    defaults = yaml.safe_load((repo_root / 'roles/openbao/defaults/main.yml').read_text())
    values = {**defaults, **group, **host, 'inventory_hostname': 'openbao-example-01',
              'openbao_certificate_status': {'request_id': 'a' * 32}}
    env = Environment(trim_blocks=True, keep_trailing_newline=True)
    env.filters['bool'] = bool
    env.filters['dirname'] = lambda value: str(Path(value).parent)
    for _ in range(3):
        for key, value in list(values.items()):
            if key in defaults and key.startswith('openbao_') and isinstance(value, str) and '{{' in value:
                values[key] = env.from_string(value).render(values)
    for template, destination in [
        ('certificate-test-listener.hcl.j2', 'etc/openbao/listener.hcl'),
        ('audit.hcl.j2', 'etc/openbao/audit.hcl'),
        ('openbao.hcl.j2', 'etc/openbao/openbao.hcl'),
        ('openbao.container.j2', 'etc/containers/systemd/openbao.container'),
    ]:
        path = target / destination
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(env.from_string((repo_root / 'roles/openbao/templates' / template).read_text()).render(values))
        path.chmod(0o640)
    play = project / 'playbooks/openbao-pki-test.yml'

    def consumer(tasks_from, overrides=None):
        play.write_text(yaml.safe_dump([dict(name='Read real consumer task chain', hosts='openbao', gather_facts=True,
                                            tasks=[{'name': 'Read consumer', 'ansible.builtin.include_role': {
                                                'name': 'openbao', 'tasks_from': tasks_from}}])]))
        return run('pki-test', install=True, overrides=overrides)

    (root / 'calls.jsonl').unlink()
    consumer('bootstrap_preflight.yml', {'openbao_bootstrap_ready': True}).assert_success()
    assert not any(call.get('argv', ['', ''])[1] == 'openbao-custody' for call in calls(root))
    assert not set(runtime_commands(root)) & {'create', 'start', 'stop', 'rm'}
    # Active post-bootstrap custody validates receipt and certificate only;
    # bootstrap retains its own stopped/pristine gates.
    (target / 'var/lib/openbao/retained').touch()
    consumer('custody.yml', {'openbao_service_enabled': True, 'openbao_service_state': 'started'}).assert_success()
    consumer('bootstrap_preflight.yml', {'openbao_bootstrap_ready': True}).assert_failure()
    (target / 'var/lib/openbao/retained').unlink()
    original = receipt.read_bytes()
    stale = json.loads(original)
    stale['ca_sha256'] = 'f' * 64
    receipt.write_text(json.dumps(stale, sort_keys=True, separators=(',', ':')) + '\n')
    consumer('bootstrap_preflight.yml', {'openbao_bootstrap_ready': True}).assert_failure()
    receipt.write_bytes(original)
    source = project / 'roles/openbao/files/certificate-test-probe.py'
    source.write_bytes(source.read_bytes() + b'\n# changed proof source\n')
    consumer('custody.yml').assert_failure()
    assert receipt.read_bytes() == original
