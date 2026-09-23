from __future__ import annotations

import hashlib
import json
import shutil

import pytest
import yaml

from test_pki_host_local_trust_helper import tree_snapshot, trust_case  # noqa: F401


@pytest.fixture
def initial_preflight(repo_root, isolated_test_dir, command_runner, namespace_root_runner):
    root = isolated_test_dir
    project = root / 'project'
    plays = project / 'playbooks'
    plays.mkdir(parents=True)
    shutil.copy(repo_root / 'playbooks/openbao-initial-preflight.yml', plays)
    shutil.copy(repo_root / 'playbooks/openbao-pki-prepare.yml', plays)
    shutil.copy(repo_root / 'playbooks/openbao-pki-install.yml', plays)
    shutil.copy(repo_root / 'playbooks/openbao-initial-pki-request.yml', plays)
    shutil.copy(repo_root / 'playbooks/openbao-pki-request.yml', plays)
    for role in ('openbao', 'pki_host_local_certificate'):
        shutil.copytree(repo_root / 'roles' / role, project / 'roles' / role)
    for directory in (project / 'roles').rglob('*'):
        if directory.is_dir():
            directory.chmod(0o755)
    actions = root / 'actions'
    actions.mkdir()
    shutil.copy(repo_root / 'tests/fixtures/openbao-initial/target_io.py', actions)
    # Map only remote observations into the sandbox; retain controller source
    # pinning, all assertions, real includes, and default/inventory resolution.
    for role, names in {
        'openbao': ['initial_pki_common.yml', 'initial_pki_preflight.yml', 'initial_pki_prepare_preflight.yml', 'custody.yml',
                    'certificate_package.yml', 'certificate_status.yml', 'certificate_install_preflight.yml', 'certificate_install.yml'],
        'pki_host_local_certificate': ['filesystem_preflight.yml', 'response_preflight.yml', 'trust.yml', 'trust_install.yml',
                                     'lifecycle_helper.yml', 'lifecycle_helper_install.yml', 'request_helper.yml'],
    }.items():
        for name in names:
            path = project / 'roles' / role / 'tasks' / name
            tasks = yaml.safe_load(path.read_text())
            def map_tasks(tasks):
                for task in tasks:
                    for key in ('block', 'rescue', 'always'):
                        if key in task:
                            yield from map_tasks(task[key])
                    yield task
            for task in map_tasks(tasks):
                if task.get('delegate_to') == 'localhost':
                    continue
                for module in ('stat', 'command', 'systemd_service', 'service_facts'):
                    if f'ansible.builtin.{module}' in task:
                        task['target_io'] = task.pop(f'ansible.builtin.{module}')
                for module in ('ansible.builtin.copy', 'platform_pki_trust_ingress', 'platform_pki_reviewed_ca'):
                    if module in task:
                        task['target_io'] = task.pop(module)
                        task.setdefault('vars', {})['fixture_native_module'] = module
            path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    path = plays / 'openbao-pki-prepare.yml'
    tasks = yaml.safe_load(path.read_text())
    for play in tasks:
        for task in play.get('tasks', []):
            for module in ('ansible.builtin.copy', 'platform_pki_reviewed_ca'):
                if module in task:
                    task['target_io'] = task.pop(module)
                    task.setdefault('vars', {})['fixture_native_module'] = module
    path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    target = root / 'target'
    source = repo_root / 'roles/pki_host_local_certificate/files/platform-pki-host-local-lifecycle'
    helper = target / 'usr/local/libexec/platform-pki-host-local-lifecycle'
    helper.parent.mkdir(parents=True)
    shutil.copy(source, helper)
    helper.chmod(0o755)
    for name, mode in [('platform-openbao-certificate', 0o755), ('platform_pki_certificate.py', 0o644)]:
        shutil.copy(repo_root / 'roles/pki_host_local_certificate/files' / name, helper.parent / name)
        (helper.parent / name).chmod(mode)
    listener = target / 'etc/openbao/listener.hcl'
    listener.parent.mkdir(parents=True)
    listener.write_text('synthetic adapter-authenticated listener\n')
    listener.chmod(0o640)
    (target / 'var/lib/platform-config').mkdir(parents=True)
    ca = root / 'config/openbao/validation-ca.pem'
    ca.parent.mkdir(parents=True)
    ca.write_text('public reviewed fixture CA\n')
    ca.chmod(0o600)
    installed_ca = target / 'etc/openbao/tls/ca.crt'
    installed_ca.parent.mkdir(mode=0o750)
    shutil.copy(ca, installed_ca)
    installed_ca.chmod(0o644)
    names = ['policy', 'requesters.allowed_signers', 'approvers.allowed_signers', 'responses.allowed_signers']
    sources, paths, digests = {}, {}, {}
    for name in names:
        file = root / 'config/pki-source/pki/csr-trust' / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f'reviewed public fixture {name}\n')
        file.chmod(0o600)
        sources[name] = str(file)
        paths[name] = f'/var/lib/platform-config/pki/openbao/trust/fixture-v1/{name}'
        dest = target / paths[name].lstrip('/')
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(file, dest)
        digests[name] = hashlib.sha256(file.read_bytes()).hexdigest()
    group = yaml.safe_load((repo_root / 'inventories/dev/group_vars/openbao.yml.example').read_text())
    group.update(dict(
        openbao_orchestration_ready=True, openbao_enabled=True,
        openbao_tls_ca_src=str(ca), openbao_tls_ca_sha256=hashlib.sha256(ca.read_bytes()).hexdigest(),
        platform_environment='dev', openbao_status_token_src=str(ca.parent / 'dev/status.token'),
        pki_host_local_certificate_transport='filesystem', pki_host_local_certificate_inventory_sha256='a' * 64,
        pki_host_local_certificate_response_principal='signer.test', pki_host_local_certificate_trust_id='fixture-v1',
        pki_host_local_certificate_trust_sources=sources, pki_host_local_certificate_trust_paths=paths,
        pki_host_local_certificate_trust_sha256=digests, pki_host_local_certificate_filesystem_owner_uid=1234,
        pki_host_local_certificate_filesystem_exchange_root='/var/lib/platform-config/exchange',
        pki_host_local_certificate_reviewed_ca_source=str(ca),
        pki_host_local_certificate_reviewed_ca_sha256=hashlib.sha256(ca.read_bytes()).hexdigest(),
        pki_host_local_certificate_reviewed_ca_mode='0644', pki_host_local_certificate_minimum_remaining_lifetime_seconds=1,
        pki_host_local_certificate_rollback_seconds=1209600,
        ansible_connection='local', ansible_become=False, fixture_target=str(target),
        fixture_calls=str(root / 'calls.jsonl'), fixture_scenario={},
    ))
    hosts = {f'openbao-example-0{i}': yaml.safe_load(
        (repo_root / f'inventories/dev/host_vars/openbao-example-0{i}.yml.example').read_text()) for i in range(1, 4)}
    inv = root / 'hosts.yml'

    def run(action='pki-request', overrides=None, scenario=None, check=False, host_overrides=None,
            prepare=False, install=False, request=False):
        values = {**group, **(overrides or {}), 'fixture_scenario': scenario or {}}
        inv.write_text(yaml.safe_dump({'all': {'vars': values, 'children': {
            'openbao': {'hosts': {host: {**values, **(host_overrides or {}).get(host, {})} for host, values in hosts.items()}},
            'rocky': {'hosts': dict.fromkeys(hosts, {})},
        }}}))
        runner = namespace_root_runner
        play = 'openbao-pki-install.yml' if install else 'openbao-pki-prepare.yml' if prepare else 'openbao-initial-preflight.yml'
        if request:
            play = 'openbao-initial-pki-request.yml'
        return runner.run([
            'ansible-playbook', '-i', inv, plays / play,
            '--limit', 'openbao-example-01' if action.startswith('pki-') else 'openbao',
            '--extra-vars', json.dumps({'openbao_initial_action': action}), *( ['--check'] if check else []),
        ], environment={'CI': 'true', 'ANSIBLE_ROLES_PATH': str(project / 'roles'),
                        'ANSIBLE_ACTION_PLUGINS': f'{actions}:{repo_root / "plugins/action"}',
                        'PLATFORM_INFRASTRUCTURE_CONFIG_DIR': str(root / 'config')}, timeout=90)
    return run, target, group, root, project


def snapshot(path):
    return {str(file.relative_to(path)): (file.read_bytes(), file.stat().st_mode)
            for file in path.rglob('*') if file.is_file()}


@pytest.mark.parametrize('action', ['pki-request', 'pki-activate', 'bootstrap-start', 'bootstrap-complete'])
def test_shipped_initial_preflight_is_readonly(initial_preflight, action):
    run, target, _, root, _ = initial_preflight
    before = snapshot(target)
    result = run(action)
    result.assert_success()
    assert 'changed=0' in result.stdout
    assert snapshot(target) == before
    # No status token exists: binding here does not read it. Only the completion
    # play's existing status role reads token bytes under no_log.
    assert not (root / 'config/openbao/dev/status.token').exists()


@pytest.mark.parametrize('scenario', [{'active': 'active'}, {'unit': 'enabled'}, {'authentication_failed': True},
                                       {'status': ['invalid', 'none']}])
def test_shipped_activation_preflight_rejects_unsafe_observations(initial_preflight, scenario):
    run, target, *_ = initial_preflight
    before = snapshot(target)
    run('pki-activate', scenario=scenario).assert_failure()
    assert snapshot(target) == before


@pytest.mark.parametrize('status', [['complete', 'none'], ['recovery-required', 'recover'],
                                  ['not-activated', 'recover'], ['rolled-back', 'recover'],
                                  ['activating', 'complete-local-validation']])
def test_existing_response_replay_recovery_contract_is_admitted(initial_preflight, status):
    run, target, *_ = initial_preflight
    before = snapshot(target)
    result = run('pki-activate', scenario={'status': status})
    result.assert_success()
    assert 'changed=0' in result.stdout
    assert snapshot(target) == before


@pytest.mark.parametrize('case', ['helper-drift', 'helper-symlink', 'missing-trust', 'trust-drift', 'controller-trust-drift',
                                 'leaf-present', 'exchange-mode', 'ca-drift'])
def test_real_artifact_failures_are_retained(initial_preflight, case):
    run, target, group, root, _ = initial_preflight
    helper = target / 'usr/local/libexec/platform-pki-host-local-lifecycle'
    trust = target / group['pki_host_local_certificate_trust_paths']['policy'].lstrip('/')
    if case == 'helper-drift': helper.write_text('drift\n')
    if case == 'helper-symlink':
        helper.rename(helper.with_name('other'))
        helper.symlink_to(helper.with_name('other'))
    if case == 'missing-trust': trust.unlink()
    if case == 'trust-drift': trust.write_text('drift\n')
    if case == 'controller-trust-drift': (root / 'config/pki-source/pki/csr-trust/policy').write_text('drift\n')
    if case == 'leaf-present':
        leaf = target / 'etc/openbao/tls/tls.key'
        leaf.parent.mkdir(exist_ok=True)
        leaf.write_text('retained synthetic leaf\n')
    if case == 'exchange-mode':
        exchange = target / 'var/lib/platform-config/exchange'
        exchange.mkdir(mode=0o777)
        exchange.chmod(0o777)
    if case == 'ca-drift': (root / 'config/openbao/validation-ca.pem').write_text('drift\n')
    before = snapshot(target)
    run().assert_failure()
    assert snapshot(target) == before


@pytest.mark.parametrize('overrides', [
    {'pki_host_local_certificate_transport': 'gitlab'}, {'pki_host_local_certificate_operation': 'renew'},
    {'openbao_pki_request_ttl_seconds': '7200'}, {'openbao_pki_request_ttl_seconds': True},
    {'openbao_pki_request_ttl_seconds': 0}, {'openbao_pki_request_ttl_seconds': 604801},
    {'openbao_tls_ca_src': '/tmp/other-ca'}, {'pki_host_local_certificate_reviewed_ca_sha256': 'b' * 64},
])
def test_real_initial_input_rejections(initial_preflight, overrides):
    run, target, *_ = initial_preflight
    before = snapshot(target)
    run(overrides=overrides).assert_failure()
    assert snapshot(target) == before


def test_completion_token_binding_and_preflight_check_rejection(initial_preflight):
    run, *_ = initial_preflight
    run('bootstrap-complete', overrides={'openbao_status_token_src': '/tmp/other-token'}).assert_failure()
    run(check=True).assert_failure()


def test_unselected_member_identity_must_be_canonical(initial_preflight):
    run, target, *_ = initial_preflight
    before = snapshot(target)
    result = run(host_overrides={'openbao-example-03': {'openbao_node_dns': 'foreign.test'}})
    result.assert_failure()
    assert 'Validate initial deployment pinned CA bytes' not in result.stdout
    assert snapshot(target) == before


def test_explicit_inventory_ttl_admitted_by_real_preflight(initial_preflight):
    run, target, *_ = initial_preflight
    before = snapshot(target)
    result = run(overrides={'openbao_pki_request_ttl_seconds': 7200})
    result.assert_success()
    assert 'changed=0' in result.stdout
    assert snapshot(target) == before


def test_trust_source_cannot_select_other_identical_public_file(initial_preflight):
    run, target, group, root, _ = initial_preflight
    alternate = root / 'other/policy'
    alternate.parent.mkdir()
    shutil.copy(root / 'config/pki-source/pki/csr-trust/policy', alternate)
    sources = {**group['pki_host_local_certificate_trust_sources'], 'policy': str(alternate)}
    before = snapshot(target)
    result = run(overrides={'pki_host_local_certificate_trust_sources': sources})
    result.assert_failure()
    assert 'Inspect public controller trust bytes' not in result.stdout
    assert snapshot(target) == before


@pytest.fixture
def preparation(initial_preflight, trust_case, repo_root):
    run, target, group, root, project = initial_preflight
    # copytree retains development-checkout directory modes. Model the protected
    # CI source tree required by descriptor-pinned controller validation.
    role = project / 'roles/pki_host_local_certificate'
    for directory in [role, *(path for path in role.rglob('*') if path.is_dir())]:
        directory.chmod(0o755)
    for name in ('platform-openbao-certificate', 'platform_pki_certificate.py'):
        (target / 'usr/local/libexec' / name).unlink()
    # Real signed-trust syntax and key parsing are exercised by the native
    # installer. Only target service/UID observations are synthetic.
    for name, source in group['pki_host_local_certificate_trust_sources'].items():
        text = (trust_case.source / name).read_text().replace('test-target', 'openbao-example-01')
        text = text.replace('test-response', 'signer.test')
        file = root / 'config/pki-source/pki/csr-trust' / name
        file.write_text(text)
        group['pki_host_local_certificate_trust_sha256'][name] = hashlib.sha256(file.read_bytes()).hexdigest()
    shutil.rmtree(target / 'var/lib/platform-config/pki/openbao')
    listener = target / 'etc/openbao/listener.hcl'
    text = (repo_root / 'roles/openbao/templates/listener.hcl.j2').read_text()
    for key, value in {'openbao_node_address': '192.0.2.63', 'openbao_backend_port': '18200',
                       'openbao_cluster_port': '8201'}.items():
        text = text.replace('{{ ' + key + ' }}', value)
    listener.write_text(text)
    raft = target / 'var/lib/openbao'
    raft.mkdir(mode=0o750)
    key = target / 'etc/ssh/ssh_host_ed25519_key'
    key.parent.mkdir()
    shutil.copy(trust_case.key, key)
    key.chmod(0o600)
    return initial_preflight


def preparation_calls(root):
    log = root / 'calls.jsonl'
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def assert_no_preparation_actions(root):
    calls = preparation_calls(root)
    assert not any(('dest' in call or 'ingress_root' in call) and not call['_fixture_check_mode'] for call in calls)
    assert not any(call.get('argv', ['', ''])[1] in ('prepare', 'request', 'target-activate') for call in calls)


def test_fresh_preparation_plan_is_observational_and_request_still_rejects(preparation):
    run, target, _, root, _ = preparation
    (target / 'etc/openbao/tls/ca.crt').unlink()
    before = tree_snapshot(target)
    result = run('pki-prepare').assert_success()
    assert 'changed=0' in result.stdout
    assert 'Install host-local certificate' not in result.stdout
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)
    run().assert_failure()
    assert tree_snapshot(target) == before


def test_preparation_accepts_native_git_checkout_under_private_umask(preparation, command_runner):
    run, target, _, root, project = preparation
    # Build only a disposable local fixture commit, then use CI's init/fetch/
    # detached-checkout sequence. No source chmod after checkout and no network.
    origin = root / 'source-repository'
    project.rename(origin)
    git = ['git', '-c', 'credential.helper=', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null']
    environment = {'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                   'GIT_TERMINAL_PROMPT': '0', 'GIT_ALLOW_PROTOCOL': 'file'}
    command_runner.run([*git, 'init', '-q', origin], environment=environment).assert_success()
    command_runner.run([*git, '-C', origin, 'add', '.'], environment=environment).assert_success()
    command_runner.run([*git, '-C', origin, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                        'commit', '-q', '-m', 'Disposable preparation fixture'], environment=environment).assert_success()
    revision = command_runner.run([*git, '-C', origin, 'rev-parse', 'HEAD'], environment=environment).assert_success().stdout.strip()
    result = command_runner.run([
        'bash', '-c', '''set -eu
umask 077
safe_git() {
  env -i HOME=/tmp PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
    GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=file \
    git -c credential.helper= -c core.fsmonitor=false -c core.hooksPath=/dev/null "$@"
}
safe_git --version
safe_git init -q "$1"
safe_git -C "$1" fetch -q --depth=1 "$2" "$3"
safe_git -C "$1" checkout -q --detach FETCH_HEAD
test "$(safe_git -C "$1" rev-parse HEAD)" = "$3"
''', 'checkout-fixture', project, origin, revision,
    ], environment=environment).assert_success()
    print(result.stdout.strip())
    sources = project / 'roles/pki_host_local_certificate/files'
    modes = {name: (sources / ('platform-pki-host-local-' + name)).stat().st_mode & 0o7777
             for name in ('lifecycle', 'request', 'trust')}
    print('Native Git checkout source modes:', {name: oct(mode) for name, mode in modes.items()})
    assert modes == dict.fromkeys(('lifecycle', 'request', 'trust'), 0o700)
    assert (sources / 'platform-openbao-certificate').stat().st_mode & 0o7777 == 0o700
    assert (sources / 'platform_pki_certificate.py').stat().st_mode & 0o7777 == 0o600
    before = tree_snapshot(sources)
    run('pki-prepare', prepare=True).assert_success()
    assert tree_snapshot(sources) == before
    for name in modes:
        helper = target / 'usr/local/libexec' / ('platform-pki-host-local-' + name)
        assert helper.stat().st_mode & 0o7777 == 0o755
        assert helper.read_bytes() == (sources / helper.name).read_bytes()


def test_preparation_rejects_owner_only_target_helper(preparation):
    run, target, _, root, _ = preparation
    (target / 'usr/local/libexec/platform-pki-host-local-lifecycle').chmod(0o700)
    before = tree_snapshot(target)
    result = run('pki-prepare', prepare=True).assert_failure()
    assert 'Require the exact protected staged lifecycle helper' in result.stdout
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)


@pytest.mark.parametrize('name', ['policy', 'requesters.allowed_signers',
                                  'approvers.allowed_signers', 'responses.allowed_signers'])
def test_preparation_rejects_correctly_pinned_malformed_sources_before_mutation(preparation, name):
    run, target, group, root, _ = preparation
    source = root / 'config/pki-source/pki/csr-trust' / name
    source.write_text('malformed but correctly pinned public trust\n')
    group['pki_host_local_certificate_trust_sha256'][name] = hashlib.sha256(source.read_bytes()).hexdigest()
    before = tree_snapshot(target)
    result = run('pki-prepare', prepare=True).assert_failure()
    assert 'OpenBao preparation trust sources are invalid' in result.stdout
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)
    assert not (target / 'var/lib/platform-config/pki/openbao').exists()


@pytest.mark.parametrize('name,principal', [
    ('requesters.allowed_signers', 'openbao-example-01'),
    ('approvers.allowed_signers', 'test-approver'),
    ('responses.allowed_signers', 'signer.test'),
])
def test_preparation_rejects_correctly_pinned_source_principal_mismatch(preparation, name, principal):
    run, target, group, root, _ = preparation
    source = root / 'config/pki-source/pki/csr-trust' / name
    source.write_text(source.read_text().replace(principal, 'foreign.test'))
    group['pki_host_local_certificate_trust_sha256'][name] = hashlib.sha256(source.read_bytes()).hexdigest()
    before = tree_snapshot(target)
    result = run('pki-prepare', prepare=True).assert_failure()
    assert 'trust source principals do not match the native contract' in result.stdout
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)


@pytest.mark.parametrize('helper,unsafe', [
    ('lifecycle', 'symlink'), ('request', 'hardlink'), ('trust', 'mode'),
    ('lifecycle', 'empty'), ('request', 'oversize'), ('trust', 'directory'),
    ('request', 'fifo'), ('trust', 'ancestor'),
    ('lifecycle', 'group-writable'), ('request', 'non-executable'),
    ('certificate', 'symlink'), ('certificate', 'non-executable'),
    ('certificate_module', 'hardlink'), ('certificate_module', 'mode'),
])
def test_preparation_rejects_unsafe_shipped_helpers_before_read_or_execution(preparation, helper, unsafe):
    run, target, _, root, project = preparation
    filename = {'certificate': 'platform-openbao-certificate', 'certificate_module': 'platform_pki_certificate.py'}.get(
        helper, 'platform-pki-host-local-' + helper)
    source = project / 'roles/pki_host_local_certificate/files' / filename
    if unsafe == 'symlink':
        original = source.with_suffix('.original')
        source.rename(original)
        source.symlink_to(original)
    if unsafe == 'hardlink': source.with_suffix('.alias').hardlink_to(source)
    if unsafe == 'mode':
        # If the controller executes these unsafe bytes, the snapshot catches it.
        source.write_text(f"from pathlib import Path\nPath({str(target / 'unsafe-execution')!r}).touch()\n")
        source.chmod(0o777)
    if unsafe == 'empty': source.write_bytes(b'')
    if unsafe == 'oversize': source.write_bytes(b'x' * (1024 * 1024 + 1))
    if unsafe == 'group-writable': source.chmod(0o770)
    if unsafe == 'non-executable': source.chmod(0o600)
    if unsafe == 'ancestor': source.parent.chmod(0o777)
    if unsafe in ('directory', 'fifo'):
        source.unlink()
        if unsafe == 'directory': source.mkdir()
        else:
            import os
            os.mkfifo(source)
    before = tree_snapshot(target)
    result = run('pki-prepare', prepare=True).assert_failure()
    assert 'Inspect staged lifecycle helper bytes' not in result.stdout
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)


def test_preparation_real_install_replay_and_request_postcheck(preparation):
    run, target, _, root, _ = preparation
    (target / 'etc/openbao/tls/ca.crt').unlink()
    run('pki-prepare', prepare=True).assert_success()
    assert (target / 'etc/openbao/tls/ca.crt').read_bytes() == (root / 'config/openbao/validation-ca.pem').read_bytes()
    for name, mode in [('platform-openbao-certificate', 0o755), ('platform_pki_certificate.py', 0o644)]:
        assert (target / 'usr/local/libexec' / name).stat().st_mode & 0o7777 == mode
    installed = tree_snapshot(target)
    result = run('pki-prepare', prepare=True).assert_success()
    assert 'changed=0' in result.stdout
    assert tree_snapshot(target) == installed
    (root / 'calls.jsonl').unlink()
    run('pki-prepare').assert_success()
    assert_no_preparation_actions(root)
    assert all('--check' in call['argv'] for call in preparation_calls(root)
               if call.get('argv', ['', ''])[1] == 'install')
    run().assert_success()
    assert tree_snapshot(target) == installed
    assert not (target / 'var/lib/platform-config/exchange').exists()
    calls = preparation_calls(root)
    assert any(call.get('argv', ['', ''])[1] == 'install' for call in calls)
    assert not any(call.get('argv', ['', ''])[1] in ('request', 'target-activate') for call in calls)


@pytest.mark.parametrize('case', ['request-only', 'trust-only', 'empty-state', 'helper-drift', 'symlink',
                                  'pending', 'versions', 'bootstrap', 'raft', 'listener', 'signing-key',
                                   'source-drift', 'missing-uid', 'no-traversal', 'active', 'retained-exchange',
                                   'certificate-only', 'module-only', 'package-drift', 'package-mode',
                                   'ca-drift', 'ca-symlink', 'readiness'])
def test_preparation_action_repeats_all_guards_before_copy(preparation, repo_root, case):
    run, target, group, root, _ = preparation
    helpers = target / 'usr/local/libexec'
    scenario = {}
    if case in ('request-only', 'trust-only'):
        name = 'platform-pki-host-local-' + case.removesuffix('-only')
        shutil.copy(repo_root / 'roles/pki_host_local_certificate/files' / name, helpers / name)
    if case == 'empty-state': (target / 'var/lib/platform-config/pki/openbao').mkdir(mode=0o700)
    if case == 'helper-drift': (helpers / 'platform-pki-host-local-lifecycle').write_text('drift')
    if case == 'symlink': (helpers / 'platform-pki-host-local-request').symlink_to('/missing')
    retained = {'pending': 'etc/openbao/tls-pending',
                'versions': 'etc/openbao/tls-versions', 'bootstrap': 'var/lib/platform-config/openbao-bootstrap.json',
                'raft': 'var/lib/openbao/retained'}
    if case in retained: (target / retained[case]).touch()
    if case == 'listener': (target / 'etc/openbao/listener.hcl').write_text('drift')
    if case == 'signing-key': (target / 'etc/ssh/ssh_host_ed25519_key').chmod(0o644)
    if case == 'source-drift': (root / 'config/pki-source/pki/csr-trust/policy').write_text('drift')
    if case == 'retained-exchange':
        requests = target / 'var/lib/platform-config/exchange/openbao-openbao-example-01/requests'
        requests.mkdir(parents=True)
        (requests / 'retained').touch()
    if case == 'missing-uid': scenario['missing_uid'] = True
    if case == 'no-traversal': scenario['no_traversal'] = True
    if case == 'active': scenario['active'] = 'active'
    package = {'certificate-only': ['platform-openbao-certificate'], 'module-only': ['platform_pki_certificate.py'],
               'package-drift': ['platform-openbao-certificate', 'platform_pki_certificate.py'],
               'package-mode': ['platform-openbao-certificate', 'platform_pki_certificate.py']}
    for name in package.get(case, []):
        shutil.copy(repo_root / 'roles/pki_host_local_certificate/files' / name, helpers / name)
    if case == 'package-drift': (helpers / 'platform_pki_certificate.py').write_text('drift\n')
    if case == 'package-mode': (helpers / 'platform_pki_certificate.py').chmod(0o600)
    if case == 'ca-drift': (target / 'etc/openbao/tls/ca.crt').write_text('foreign CA\n')
    if case == 'ca-symlink':
        ca = target / 'etc/openbao/tls/ca.crt'
        ca.rename(ca.with_name('foreign-ca'))
        ca.symlink_to(ca.with_name('foreign-ca'))
    if case == 'readiness': (target / 'var/lib/platform-config/openbao-pki-readiness.json').touch()
    before = tree_snapshot(target)
    run('pki-prepare', prepare=True, scenario=scenario).assert_failure()
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)


def test_exact_trust_partial_and_principal_mismatch_are_not_recovered(preparation):
    run, target, group, root, _ = preparation
    run('pki-prepare', prepare=True).assert_success()
    state = target / 'var/lib/platform-config/pki/openbao'
    for partial in (state / 'trust-install.journal', state / 'trust/.ingress-fixture-v1', state / 'active'):
        partial.touch(mode=0o600)
        before = tree_snapshot(target)
        (root / 'calls.jsonl').unlink()
        run('pki-prepare', prepare=True).assert_failure()
        assert tree_snapshot(target) == before
        assert_no_preparation_actions(root)
        assert not any(call.get('argv', ['', ''])[1] == 'install' for call in preparation_calls(root))
        partial.unlink()
    for name in ('request', 'trust'):
        helper = target / 'usr/local/libexec' / ('platform-pki-host-local-' + name)
        reviewed = helper.read_bytes()
        helper.write_bytes(b'drift\n')
        before = tree_snapshot(target)
        (root / 'calls.jsonl').unlink()
        run('pki-prepare', prepare=True).assert_failure()
        assert tree_snapshot(target) == before
        assert_no_preparation_actions(root)
        helper.write_bytes(reviewed)
    # Exact hashes alone cannot authenticate a different principal. Bind both
    # source and target to those bytes so native source semantics reject first.
    name = 'requesters.allowed_signers'
    source = root / 'config/pki-source/pki/csr-trust' / name
    source.write_text(source.read_text().replace('openbao-example-01', 'foreign-target'))
    shutil.copy(source, state / 'trust/fixture-v1' / name)
    group['pki_host_local_certificate_trust_sha256'][name] = hashlib.sha256(source.read_bytes()).hexdigest()
    before = tree_snapshot(target)
    (root / 'calls.jsonl').unlink()
    result = run('pki-prepare', prepare=True).assert_failure()
    assert 'trust source principals do not match the native contract' in result.stdout
    assert 'Install or validate complete host-local certificate trust tree' not in result.stdout
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)


def test_file_only_install_real_includes_plan_import_replay_and_postcheck(preparation):
    run, target, _, root, _ = preparation
    run('pki-prepare', prepare=True).assert_success()
    (root / 'calls.jsonl').unlink()
    before = tree_snapshot(target)
    run('pki-install', scenario={'certificate_status': 'request-pending'}).assert_success()
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)
    run('pki-install', install=True, scenario={'certificate_status': 'request-pending'}).assert_success()
    commands = [call.get('argv', ['', ''])[1] for call in preparation_calls(root)]
    assert commands.count('target-response-prepare') == 1
    assert commands.count('target-response-import') == 1
    assert not set(commands) & {'target-response-install', 'target-status', 'target-activate-start', 'target-activate-complete'}
    (root / 'calls.jsonl').unlink()
    installed = tree_snapshot(target)
    result = run('pki-install', install=True).assert_success()
    assert 'changed=0' in result.stdout
    assert tree_snapshot(target) == installed
    commands = [call.get('argv', ['', ''])[1] for call in preparation_calls(root)]
    assert not set(commands) & {'target-response-prepare', 'target-response-import'}
    run('pki-install', overrides={'openbao_certificate_install_require_installed': True}).assert_success()
    # Completed publication with authenticated matching ingress still needs the
    # explicit new install command, even when the request has since expired.
    (target / 'certificate-fixture-ingress').touch()
    (root / 'calls.jsonl').unlink()
    result = run('pki-install', install=True, scenario={'request_expired': True}).assert_success()
    assert 'changed=1' in result.stdout
    assert not (target / 'certificate-fixture-ingress').exists()
    commands = [call.get('argv', ['', ''])[1] for call in preparation_calls(root)]
    assert not set(commands) & {'target-response-prepare', 'target-response-import'}


@pytest.mark.parametrize('case', ['module-missing', 'package-drift', 'ca-drift', 'listener', 'raft', 'bootstrap', 'active', 'enabled',
                                  'expired', 'not-requested', 'postcheck-before-install'])
def test_install_preflight_rejects_unsafe_state_before_mutation(preparation, repo_root, case):
    run, target, _, root, _ = preparation
    for name in ('platform-openbao-certificate', 'platform_pki_certificate.py'):
        shutil.copy(repo_root / 'roles/pki_host_local_certificate/files' / name, target / 'usr/local/libexec' / name)
    scenario, overrides = {}, {}
    if case == 'module-missing': (target / 'usr/local/libexec/platform_pki_certificate.py').unlink()
    if case == 'package-drift': (target / 'usr/local/libexec/platform_pki_certificate.py').write_text('drift\n')
    if case == 'ca-drift': (target / 'etc/openbao/tls/ca.crt').write_text('drift\n')
    if case == 'listener': (target / 'etc/openbao/listener.hcl').write_text('selected listener\n')
    if case == 'raft': (target / 'var/lib/openbao/retained').touch()
    if case == 'bootstrap': (target / 'var/lib/platform-config/openbao-bootstrap.json').touch()
    if case == 'active': scenario['active'] = 'active'
    if case == 'enabled': scenario['unit'] = 'enabled'
    if case == 'expired': scenario['certificate_status'] = 'request-expired'
    if case == 'not-requested': scenario['certificate_status'] = 'not-requested'
    if case == 'postcheck-before-install': overrides['openbao_certificate_install_require_installed'] = True
    before = tree_snapshot(target)
    run('pki-install', install=True, scenario=scenario, overrides=overrides).assert_failure()
    assert tree_snapshot(target) == before
    commands = [call.get('argv', ['', ''])[1] for call in preparation_calls(root)]
    assert not set(commands) & {'target-response-prepare', 'target-response-import', 'install'}


def test_production_request_action_repeats_package_barrier_before_csr(initial_preflight):
    run, target, _, root, _ = initial_preflight
    (target / 'usr/local/libexec/platform_pki_certificate.py').unlink()
    before = tree_snapshot(target)
    result = run(request=True).assert_failure()
    assert 'Run structurally fixed target-local request publication' not in result.stdout
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)


def test_existing_exact_trust_can_receive_the_wholly_absent_certificate_package(preparation):
    run, target, _, root, _ = preparation
    run('pki-prepare', prepare=True).assert_success()
    old_helpers = {name: (target / 'usr/local/libexec' / ('platform-pki-host-local-' + name)).read_bytes()
                   for name in ('lifecycle', 'request', 'trust')}
    trust = tree_snapshot(target / 'var/lib/platform-config/pki/openbao')
    for name in ('platform-openbao-certificate', 'platform_pki_certificate.py'):
        (target / 'usr/local/libexec' / name).unlink()
    (target / 'etc/openbao/tls/ca.crt').unlink()
    (root / 'calls.jsonl').unlink()
    before = tree_snapshot(target)
    run('pki-prepare').assert_success()
    assert tree_snapshot(target) == before
    assert_no_preparation_actions(root)
    run('pki-prepare', prepare=True).assert_success()
    for name, content in old_helpers.items():
        assert (target / 'usr/local/libexec' / ('platform-pki-host-local-' + name)).read_bytes() == content
    assert tree_snapshot(target / 'var/lib/platform-config/pki/openbao') == trust
    (root / 'calls.jsonl').unlink()
    run().assert_success()
    assert_no_preparation_actions(root)


def test_certificate_sources_resolve_for_fixed_maintenance_consumers(initial_preflight, repo_root, namespace_root_runner):
    _, _, _, _, project = initial_preflight
    maintenance = project / 'playbooks/maintenance'
    maintenance.mkdir()
    play = maintenance / 'source-check.yml'
    play.write_text(yaml.safe_dump([dict(
        name='Inspect fixed maintenance certificate sources', hosts='localhost', gather_facts=False,
        tasks=[dict(name='Pin normal certificate package sources', openbao_pki_prepare_sources={'package_only': True},
                    register='package'),
               {'name': 'Require both exact source digests', 'ansible.builtin.assert': {'that': [
                   "package.helper_sha256.certificate == '" + hashlib.sha256(
                       (project / 'roles/pki_host_local_certificate/files/platform-openbao-certificate').read_bytes()).hexdigest() + "'",
                   "package.helper_sha256.certificate_module == '" + hashlib.sha256(
                       (project / 'roles/pki_host_local_certificate/files/platform_pki_certificate.py').read_bytes()).hexdigest() + "'",
               ]}}],
    )]))
    result = namespace_root_runner.run([
        'ansible-playbook', '-i', 'localhost,', '-c', 'local', play,
    ], environment={'ANSIBLE_ACTION_PLUGINS': str(repo_root / 'plugins/action')}, timeout=30).assert_success()
    assert 'changed=0' in result.stdout
