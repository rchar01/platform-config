from __future__ import annotations

import hashlib
import json
import shutil
import tomllib
from pathlib import Path

import pytest
import yaml

ROLE = 'rke2_gitlab_deployment_runners'
PREFIX = 'rke2_gitlab_deployment_runner_'
EXTRA_IMAGES = ['registry.example.test/extra-tools@sha256:' + 'b' * 64,
                'registry.example.test/other-tools@sha256:' + 'c' * 64]
APPS_EXTRA_IMAGES = ['registry.example.test/app-tools@sha256:' + 'd' * 64]


def image_allowlists(dr):
    return {'apps': [dr['job_image']] + dr.get('apps_additional_job_images', []),
            'platform': [dr['job_image']] + dr.get('platform_additional_job_images', [])}


def variables(root):
    ca = root / 'ca.pem'
    ca.write_text('-----BEGIN CERTIFICATE-----\nsynthetic-offline-fixture\n-----END CERTIFICATE-----\n')
    instances = []
    for profile in ('apps', 'platform'):
        token = root / (profile + '.token')
        token.write_text('glrt-synthetic-' + profile)
        token.chmod(0o600)
        instances.append(dict(profile=profile, name=profile + '-runner',
                              manager_namespace=profile + '-managers', job_namespace=profile + '-jobs',
                              token_src=str(token)))
    return {
        ROLE: instances,
        PREFIX + 'gitlab_url': 'https://gitlab.example.test',
        PREFIX + 'tls_ca_cert_src': str(ca),
        PREFIX + 'tls_ca_cert_sha256': hashlib.sha256(ca.read_bytes()).hexdigest(),
        PREFIX + 'job_image': 'registry.example.test/tools:v1@sha256:' + 'a' * 64,
        PREFIX + 'acceptance_namespace': 'apps-acceptance',
        PREFIX + 'platform_acceptance_namespace': 'platform-canary',
        PREFIX + 'egress': [{'address': '192.0.2.10', 'ports': [443, 6443]}],
    }


@pytest.fixture
def harness(repo_root, isolated_test_dir, command_runner, namespace_root_runner):
    root = isolated_test_dir
    fixture = root / 'fixture'
    fixture.mkdir()
    (fixture / 'manifests').mkdir()
    roles = root / 'roles'
    target = roles / ROLE
    shutil.copytree(repo_root / 'roles' / ROLE, target)
    # Shadow only fixed target filesystem/transport boundaries. Task chains,
    # conditions, templates and validators remain the production code.
    for path in (target / 'tasks').glob('*.yml'):
        text = path.read_text().replace('/var/lib/rancher/rke2/server/manifests', str(fixture / 'manifests'))
        text = text.replace('/var/lib/rancher/rke2/bin/kubectl', str(fixture / 'kubectl'))
        if path.name == 'paths.yml':
            for parent in ('/var/lib/rancher/rke2/server', '/var/lib/rancher/rke2', '/var/lib/rancher', '/var/lib', '/var', '/'):
                text = text.replace('    - ' + parent + '\n', '    - ' + str(fixture) + '\n')
        path.write_text(text)
    shutil.copy(repo_root / 'tests/python/fixtures/deployment_runner_kubectl.py', fixture / 'kubectl')
    (fixture / 'kubectl').chmod(0o755)
    inventory = root / 'inventory.yml'
    inventory.write_text(yaml.safe_dump({'all': {'children': {
        'rke2_cluster': {'children': {'rke2_servers': {}, 'rke2_agents': {}}},
        'rke2_servers': {'hosts': {'server': {'ansible_connection': 'local'}}},
        'rke2_agents': {'hosts': {'worker': {}}},
    }}}))
    config = variables(root)

    def run(*, smoke=False, check=False, settings=None, limit=None, timeout=240, tasks_from=None):
        play = yaml.safe_load((repo_root / 'playbooks' / (ROLE.replace('_', '-') + ('-smoke' if smoke else '') + '.yml')).read_text())
        play[0]['become'] = False
        if tasks_from:
            play[0].pop('roles', None)
            play[0]['tasks'] = [{'ansible.builtin.include_role': {
                'name': ROLE, 'tasks_from': tasks_from, 'defaults_from': 'unused',
            }}]
        playbook = root / 'playbook.yml'
        playbook.write_text(yaml.safe_dump(play))
        args = ['ansible-playbook', '-i', inventory, playbook, '-e', json.dumps(config if settings is None else settings)]
        if check:
            args.append('--check')
        if limit:
            args += ['--limit', limit]
        return namespace_root_runner.run(args, environment={
            'ANSIBLE_ROLES_PATH': str(roles), 'DEPLOYMENT_RUNNER_FIXTURE': str(fixture),
        }, timeout=timeout)

    return root, fixture, config, run


def test_empty_defaults_both_entry_points_are_noops(harness):
    _, fixture, _, run = harness
    for smoke in (False, True):
        result = run(smoke=smoke, settings={}).assert_success()
        assert 'changed=0' in result.stdout
    assert not (fixture / 'calls.jsonl').exists()
    assert not list((fixture / 'manifests').iterdir())


@pytest.mark.parametrize('pull_policy,additional_profile,additional_images', [
    (None, 'platform', None), ('if-not-present', 'platform', []),
    ('if-not-present', 'platform', EXTRA_IMAGES), ('if-not-present', 'apps', APPS_EXTRA_IMAGES),
], ids=['default', 'preload', 'platform-extra', 'apps-extra'])
def test_real_convergence_check_idempotence_render_and_read_only_smoke(
    harness, pull_policy, additional_profile, additional_images,
):
    _, fixture, config, run = harness
    additional_key = PREFIX + additional_profile + '_additional_job_images'
    if pull_policy is not None:
        config[PREFIX + 'pull_policy'] = pull_policy
    if additional_images is not None:
        config[additional_key] = additional_images
    expected_policy = pull_policy or 'always'
    run(check=True).assert_success()
    assert not (fixture / 'state.json').exists()
    assert not list((fixture / 'manifests').iterdir())
    assert all('get' in json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines())
    applied = run().assert_success()
    assert 'glrt-synthetic' not in applied.stdout + applied.stderr
    state = json.loads((fixture / 'state.json').read_text())
    assert len([v for v in state.values() if v['kind'] == 'Namespace']) == 5
    assert not any(v['kind'] == 'CustomResourceDefinition' for v in state.values())
    assert not any('platform-canary' == v['metadata']['name'] for v in state.values() if v['kind'] == 'Namespace')
    assert len([v for v in state.values() if v['kind'] == 'ValidatingAdmissionPolicy']) == 2
    assert len([v for v in state.values() if v['kind'] == 'ValidatingAdmissionPolicyBinding']) == 2
    for obj in state.values():
        if obj['kind'] in ('Role', 'ClusterRole'):
            for rule in obj['rules'] if obj['rules'] is not None else []:
                assert '*' not in rule['verbs'] + rule['resources'] + rule['apiGroups']
        if obj['kind'] == 'ServiceAccount':
            assert obj['automountServiceAccountToken'] is True
    policies = [v for v in state.values() if v['kind'] == 'NetworkPolicy']
    assert len(policies) == 4
    for policy in policies:
        assert 'ingress' not in policy['spec']
        assert policy['spec']['policyTypes'] == ['Ingress', 'Egress']
        assert policy['spec']['egress'][1]['to'] == [{'ipBlock': {'cidr': '192.0.2.10/32'}}]
        assert policy['spec']['egress'][0]['to'][0]['namespaceSelector']['matchLabels'] == {'kubernetes.io/metadata.name': 'kube-system'}
    for profile in ('apps', 'platform'):
        release = 'rke2-gitlab-' + profile
        chart = yaml.safe_load((fixture / 'manifests' / (release + '.yaml')).read_text())
        values = yaml.safe_load(chart['spec']['valuesContent'])
        runner = tomllib.loads(values['runners']['config'])['runners'][0]
        executor = runner['kubernetes']
        assert values['rbac']['create'] is False and values['serviceAccount']['create'] is False
        assert values['serviceAccount']['name'] == release
        assert executor['automount_service_account_token'] is True
        assert executor['namespace'] == profile + '-jobs'
        assert executor['service_account'] == release + '-job'
        assert 'services_limit' not in executor  # Docker-only, ignored by Kubernetes.
        assert executor['allowed_services'] == ['!']
        assert executor['image'] == config[PREFIX + 'job_image']
        assert executor['allowed_images'] == [config[PREFIX + 'job_image']] + (
            additional_images or [] if profile == additional_profile else [])
        assert executor['pull_policy'] == executor['allowed_pull_policies'] == [expected_policy]
        assert values['imagePullPolicy'] == 'Always'
        assert executor['namespace_overwrite_allowed'] == executor['service_account_overwrite_allowed'] == ''
        assert executor['cap_drop'] == ['ALL'] and executor['privileged'] is False
        assert 'glrt-synthetic' not in json.dumps(chart)
    # Admission is not retroactive. An independently shaped, already-existing
    # job exercises fresh Pod inspection and UID-bound ephemeral dry-run UPDATE.
    defaults = yaml.safe_load((fixture.parent / 'roles' / ROLE / 'defaults/main.yml').read_text())
    job_profile = additional_profile if additional_images else 'apps'
    job_namespace = job_profile + '-jobs'
    state['pod/' + job_namespace + '/existing-job'] = {
        'apiVersion': 'v1', 'kind': 'Pod',
        'metadata': {'name': 'existing-job', 'namespace': job_namespace, 'uid': 'existing-job-uid', 'resourceVersion': '7'},
        'spec': {'serviceAccountName': 'rke2-gitlab-' + job_profile + '-job', 'containers': [
            {'name': 'helper', 'image': defaults[PREFIX + 'helper_image']},
            {'name': 'build', 'image': additional_images[0] if additional_images else config[PREFIX + 'job_image']},
        ], 'initContainers': [{'name': 'init-permissions', 'image': defaults[PREFIX + 'helper_image']}]},
        'status': {'phase': 'Succeeded'},
    }
    (fixture / 'state.json').write_text(json.dumps(state))
    for check in (False, True):
        result = run(check=check).assert_success()
        assert 'changed=0' in result.stdout
    before = (fixture / 'state.json').read_bytes()
    calls_before = len((fixture / 'calls.jsonl').read_text().splitlines())
    result = run(smoke=True, check=True).assert_success()
    assert 'changed=0' in result.stdout
    assert (fixture / 'state.json').read_bytes() == before
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()[calls_before:]]
    assert all('get' in call or 'auth' in call or 'status' in call or '--dry-run=server' in call for call in calls)
    assert any('--subresource=ephemeralcontainers' in call for call in calls)
    assert all('-o=jsonpath={.metadata}' in call for call in calls if 'Secret' in call)
    token_reads = [call for call in calls if 'secret' in call]
    assert len(token_reads) == 3
    assert all(any(arg.startswith('-o=go-template=') for arg in call) for call in token_reads)
    assert any('customresourcedefinitions.apiextensions.k8s.io/runnerchecks.acceptance.platform.example' in call for call in calls)
    if additional_images:
        manifests = {p: p.read_bytes() for p in (fixture / 'manifests').iterdir()}
        calls_before = len((fixture / 'calls.jsonl').read_text().splitlines())
        rejected = run(check=True, settings=config | {additional_key: []}).assert_failure()
        assert 'Require existing job pods to satisfy the fixed admission shape' in rejected.stdout
        assert (fixture / 'state.json').read_bytes() == before
        assert all(p.read_bytes() == content for p, content in manifests.items())
        assert all('get' in json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()[calls_before:])
    # A stale selected policy must fail standalone smoke without repairing it.
    path = fixture / 'manifests/rke2-gitlab-apps.yaml'
    original = path.read_bytes()
    stale_policy = 'always' if expected_policy == 'if-not-present' else 'if-not-present'
    chart = yaml.safe_load(original)
    chart['spec']['valuesContent'] = chart['spec']['valuesContent'].replace(
        f'pull_policy = ["{expected_policy}"]', f'pull_policy = ["{stale_policy}"]')
    values = yaml.safe_load(chart['spec']['valuesContent'])
    assert tomllib.loads(values['runners']['config'])['runners'][0]['kubernetes']['pull_policy'] == [stale_policy]
    path.write_text(yaml.safe_dump(chart))
    drifted = path.read_bytes()
    rejected = run(smoke=True, check=True).assert_failure()
    assert 'Require the exact Helm source values and selected repository CA' in rejected.stdout
    assert path.read_bytes() == drifted
    assert (fixture / 'state.json').read_bytes() == before
    path.write_bytes(original)
    if additional_images:
        path = fixture / f'manifests/rke2-gitlab-{additional_profile}.yaml'
        original = path.read_bytes()
        chart = yaml.safe_load(original)
        expected_images = [config[PREFIX + 'job_image']] + additional_images
        chart['spec']['valuesContent'] = chart['spec']['valuesContent'].replace(
            'allowed_images = ' + json.dumps(expected_images),
            'allowed_images = ' + json.dumps([config[PREFIX + 'job_image']]))
        executor = tomllib.loads(yaml.safe_load(chart['spec']['valuesContent'])['runners']['config'])['runners'][0]['kubernetes']
        assert executor['allowed_images'] == [config[PREFIX + 'job_image']]
        path.write_text(yaml.safe_dump(chart))
        drifted = path.read_bytes()
        rejected = run(smoke=True, check=True).assert_failure()
        assert 'Require the exact Helm source values and selected repository CA' in rejected.stdout
        assert path.read_bytes() == drifted
        assert (fixture / 'state.json').read_bytes() == before
        path.write_bytes(original)
    (fixture / 'leak-auth').touch()
    run(smoke=True).assert_failure()


def test_helm_chart_api_defaults_and_live_drift(harness, command_runner):
    root, fixture, config, _ = harness
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    selected = defaults | config | {
        PREFIX + 'chart_repo_ca_src': config[PREFIX + 'tls_ca_cert_src'],
        PREFIX + 'chart_repo_ca_sha256': config[PREFIX + 'tls_ca_cert_sha256'],
    }
    dr = {key.removeprefix(PREFIX): value for key, value in selected.items() if key.startswith(PREFIX)}
    play_vars = {'_dr': dr, '_dr_job_images': image_allowlists(dr), '_dr_kubectl': [str(fixture / 'kubectl')],
                 '_dr_repo_ca': Path(dr['chart_repo_ca_src']).read_text()}
    render_tasks = []
    for instance in config[ROLE]:
        release = 'rke2-gitlab-' + instance['profile']
        render_tasks.append({'ansible.builtin.template': {
            'src': str(role / 'templates/helmchart.yaml.j2'),
            'dest': str(fixture / 'manifests' / (release + '.yaml')), 'mode': '0644',
        }, 'vars': {'_dr_runner': instance, '_dr_release': release}})
    path = root / 'helm-chart-api.yml'
    play = {'hosts': 'rke2_servers', 'connection': 'local', 'gather_facts': False,
            'vars': play_vars, 'tasks': render_tasks}
    path.write_text(yaml.safe_dump([play]))
    environment = {'ANSIBLE_ROLES_PATH': str(root / 'roles'), 'DEPLOYMENT_RUNNER_FIXTURE': str(fixture)}
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', path], environment=environment).assert_success()
    sources = {p: p.read_bytes() for p in (fixture / 'manifests').iterdir()}

    def verify(instance):
        return {'ansible.builtin.include_role': {
            'name': ROLE, 'tasks_from': 'verify_runner', 'defaults_from': 'unused',
        }, 'vars': {'_dr_runner': instance, '_dr_release': 'rke2-gitlab-' + instance['profile']}}

    tasks = []
    for instance in config[ROLE]:
        release = 'rke2-gitlab-' + instance['profile']
        # Confirm the fixture models the actual API discrepancy, not the source.
        observed = command_runner.run([fixture / 'kubectl', 'get', 'helmchart', release,
                                       '-n', 'kube-system', '-o=json'], environment=environment).assert_success()
        spec = json.loads(observed.stdout)['spec']
        assert 'createNamespace' not in spec
        assert spec['driver'] == 'secret' and spec['failurePolicy'] == 'reinstall'
        tasks.append(verify(instance))

    overrides = fixture / 'helmchart-live-spec-overrides.json'
    instance = config[ROLE][0]

    def override(patch):
        return {'ansible.builtin.copy': {'dest': str(overrides), 'mode': '0600',
                                        'content': json.dumps({'rke2-gitlab-apps': patch})}}

    # Explicit false is equivalent too; retain the existing spec.set exception.
    tasks += [override({'createNamespace': False, 'set': {'global.clusterCIDR': '10.42.0.0/16'}}), verify(instance)]
    invalid = [
        {'createNamespace': True}, {'createNamespace': 0},
        {'createNamespace': 'false'}, {'createNamespace': None},
        {'driver': 'configmap'}, {'driver': None},
        {'failurePolicy': 'abort'}, {'failurePolicy': None},
        {'repo': 'https://unreviewed.example.test'}, {'valuesContent': 'changed'},
        {'repoCA': play_vars['_dr_repo_ca'] + '\n'}, {'unexpectedField': 'unreviewed'},
    ]
    for patch in invalid:
        tasks += [override(patch), {'block': [verify(instance), {
            'name': 'Reject unexpected smoke acceptance',
            'ansible.builtin.fail': {'msg': 'Live HelmChart drift was accepted'},
        }], 'rescue': [{'ansible.builtin.assert': {
            'that': "ansible_failed_task.name == 'Require the exact Helm source values and selected repository CA'",
        }}]}]
    play['tasks'] = tasks
    path.write_text(yaml.safe_dump([play]))
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', path],
                       environment=environment, timeout=180).assert_success()
    assert all(p.read_bytes() == content for p, content in sources.items())
    assert not (fixture / 'state.json').exists()
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()]
    assert all('get' in call or 'status' in call for call in calls)


def test_optional_dns_ndots_render_and_smoke_drift(harness, command_runner):
    root, fixture, config, _ = harness
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    selected = defaults | config
    tasks = []
    cases = [('omitted', None), ('empty', ''), ('zero', 0), ('one', 1), ('maximum', 15)]
    for label, value in cases:
        settings = selected if label == 'omitted' else selected | {PREFIX + 'dns_ndots': value}
        dr = {key.removeprefix(PREFIX): val for key, val in settings.items() if key.startswith(PREFIX)}
        tasks += [
            {'ansible.builtin.set_fact': {'_deployment_runner_config': settings}},
            {'ansible.builtin.include_tasks': str(role / 'tasks/validate.yml'), 'vars': {
                '_dr': dr, '_dr_instances': settings[ROLE], '_dr_leader': 'server',
            }},
        ]
        for instance in settings[ROLE]:
            tasks.append({'ansible.builtin.template': {
                'src': str(role / 'templates/helmchart.yaml.j2'),
                'dest': str(root / f'{label}-{instance["profile"]}.yml'), 'mode': '0600',
            }, 'vars': {'_dr': dr, '_dr_job_images': image_allowlists(dr), '_dr_runner': instance,
                        '_dr_release': 'rke2-gitlab-' + instance['profile']}})
    playbook = root / 'dns-ndots.yml'
    play = {'hosts': 'rke2_servers', 'connection': 'local', 'gather_facts': False, 'tasks': tasks}
    playbook.write_text(yaml.safe_dump([play]))
    environment = {'ANSIBLE_ROLES_PATH': str(root / 'roles'), 'DEPLOYMENT_RUNNER_FIXTURE': str(fixture)}
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook],
                       environment=environment, timeout=120).assert_success()
    for instance in config[ROLE]:
        baseline = None
        for label, value in cases:
            chart = yaml.safe_load((root / f'{label}-{instance["profile"]}.yml').read_text())
            values = yaml.safe_load(chart['spec']['valuesContent'])
            runner = tomllib.loads(values['runners'].pop('config'))
            executor = runner['runners'][0]['kubernetes']
            assert 'dns_policy' not in executor
            assert 'dnsConfig' not in values and 'dnsPolicy' not in values
            if label in ('omitted', 'empty'):
                assert 'dns_config' not in executor
            else:
                assert executor.pop('dns_config') == {'options': [{'name': 'ndots', 'value': str(value)}]}
            if baseline is None:
                baseline = values, runner
            assert (values, runner) == baseline
        shutil.copy(root / f'one-{instance["profile"]}.yml',
                    fixture / 'manifests' / ('rke2-gitlab-' + instance['profile'] + '.yaml'))
    assert not (fixture / 'calls.jsonl').exists()

    # Smoke must bind the selected option, not just accept any valid DNS config.
    play['vars'] = {'_dr': {key.removeprefix(PREFIX): value for key, value in selected.items()
                          if key.startswith(PREFIX)} | {'dns_ndots': 1},
                    '_dr_kubectl': [str(fixture / 'kubectl')]}
    play['vars']['_dr_job_images'] = image_allowlists(play['vars']['_dr'])
    play['tasks'] = [{'ansible.builtin.include_role': {
        'name': ROLE, 'tasks_from': 'verify_runner', 'defaults_from': 'unused',
    }, 'vars': {'_dr_runner': instance, '_dr_release': 'rke2-gitlab-' + instance['profile']}}
        for instance in config[ROLE]]
    playbook.write_text(yaml.safe_dump([play]))
    args = ['ansible-playbook', '-i', root / 'inventory.yml', playbook, '--check']
    command_runner.run(args, environment=environment).assert_success()
    source = fixture / 'manifests/rke2-gitlab-apps.yaml'
    chart = yaml.safe_load(source.read_text())
    chart['spec']['valuesContent'] = chart['spec']['valuesContent'].replace('value = "1"', 'value = "2"')
    source.write_text(yaml.safe_dump(chart))
    drifted = source.read_bytes()
    result = command_runner.run(args, environment=environment).assert_failure()
    assert 'Require the exact Helm source values and selected repository CA' in result.stdout
    assert source.read_bytes() == drifted
    assert not (fixture / 'state.json').exists()


def test_invalid_inputs_fail_before_api_or_credentials(harness, command_runner):
    root, fixture, config, run = harness
    cases = [
        {ROLE: {}}, {ROLE: config[ROLE][:1]},
        {ROLE: [config[ROLE][0] | {'extra': True}, config[ROLE][1]]},
        {ROLE: [config[ROLE][0], config[ROLE][1] | {'profile': 'apps'}]},
        {ROLE: [config[ROLE][0] | {'job_namespace': 'kube-owned'}, config[ROLE][1]]},
        {ROLE: [config[ROLE][0] | {'job_namespace': 'gitlab-runner'}, config[ROLE][1]]},
        {PREFIX + 'acceptance_namespace': 'apps-jobs'},
        {PREFIX + 'job_image': 'https://registry.example.test/tools@sha256:' + 'a' * 64},
        {PREFIX + 'egress': []},
        {PREFIX + 'egress': [], PREFIX + 'apps_job_ip_egress': config[PREFIX + 'egress']},
        {PREFIX + 'clone_url': 'https://user:password@gitlab.example.test'},
        {PREFIX + 'chart_repo_ca_src': '/synthetic/not-read.pem'},
    ]
    for field in ('egress', 'apps_job_ip_egress'):
        cases += [{PREFIX + field: value} for value in (
            None, {}, [{'address': '192.0.2.0/24', 'ports': [443]}],
            [{'address': '256.0.2.1', 'ports': [443]}],
            [{'address': '192.0.2.1', 'ports': [443], 'cidr': '0.0.0.0/0'}],
        )]
        cases += [{PREFIX + field: [{'address': '192.0.2.1', 'ports': ports}]}
                  for ports in ([], [True], [0], [65536], [443, 443])]
    cases += [{PREFIX + 'pull_policy': value}
              for value in ('never', 'Always', 'always ', '', True, ['always'], {}, None)]
    cases += [{PREFIX + 'dns_ndots': value}
              for value in (True, False, '1', ' ', 1.0, -1, 16, [], {}, None)]
    for profile in ('apps', 'platform'):
        cases += [{PREFIX + profile + '_additional_job_images': value} for value in (
            None, False, '', EXTRA_IMAGES[0], {}, [None], [False], [{}], [[]],
            ['registry.example.test/extra-tools:latest'], ['registry.example.test/extra-tools@sha256:bad'],
            ['https://' + EXTRA_IMAGES[0]], ['registry.example.test/*@sha256:' + 'b' * 64],
            [config[PREFIX + 'job_image']], [EXTRA_IMAGES[0], EXTRA_IMAGES[0]],
        )]
    # Batch through the real validator task file in one Ansible process, with
    # independent expected-failure blocks; no task-position extraction.
    defaults = yaml.safe_load((root / 'roles' / ROLE / 'defaults/main.yml').read_text())
    tasks = []
    for index, patch in enumerate(cases[1:], 1):
        selected = defaults | config | patch
        resolved = {k.removeprefix(PREFIX): v for k, v in selected.items() if k.startswith(PREFIX)}
        tasks.append({'name': 'Invalid case ' + str(index), 'block': [
            {'ansible.builtin.set_fact': {'_deployment_runner_config': selected}},
            {'ansible.builtin.include_tasks': str(root / 'roles' / ROLE / 'tasks/validate.yml'), 'vars': {
                '_dr': resolved, '_dr_instances': selected[ROLE], '_dr_leader': 'server',
            }},
            {'ansible.builtin.set_fact': {'unexpected_pass': True}},
        ], 'rescue': [{'ansible.builtin.debug': {'msg': 'expected rejection'}}]})
    tasks.append({'ansible.builtin.assert': {'that': 'not unexpected_pass | default(false)'}})
    # The complete entry point separately covers the list type gate.
    run(settings=config | cases[0]).assert_failure()
    playbook = root / 'invalid.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False, 'tasks': tasks}]))
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook], timeout=120).assert_success()
    assert not (fixture / 'calls.jsonl').exists()


@pytest.mark.parametrize('foreign', ['namespace', 'role', 'secret', 'helmchart', 'static', 'symlink',
                                   'validatingadmissionpolicy', 'validatingadmissionpolicybinding'])
def test_foreign_ownership_fails_before_writes(harness, foreign):
    _, fixture, _, run = harness
    if foreign in ('static', 'symlink'):
        path = fixture / 'manifests/rke2-gitlab-apps.yaml'
        if foreign == 'symlink':
            path.symlink_to(fixture / 'outside')
        else:
            path.write_text('kind: HelmChart\nmetadata: {}\n')
            path.chmod(0o644)
    else:
        kinds = {
            'namespace': ('Namespace', 'apps-managers', ''),
            'role': ('Role', 'rke2-gitlab-platform', 'platform-jobs'),
            'secret': ('Secret', 'rke2-gitlab-platform-token', 'platform-managers'),
            'helmchart': ('HelmChart', 'rke2-gitlab-platform', 'kube-system'),
            'validatingadmissionpolicy': ('ValidatingAdmissionPolicy', 'rke2-gitlab-platform-job-pods', ''),
            'validatingadmissionpolicybinding': ('ValidatingAdmissionPolicyBinding', 'rke2-gitlab-platform-job-pods', ''),
        }
        kind, name, ns = kinds[foreign]
        (fixture / 'state.json').write_text(json.dumps({foreign + '/' + ns + '/' + name: {
            'kind': kind, 'metadata': {'name': name, 'namespace': ns, 'labels': {}},
        }}))
    run(check=True).assert_failure()
    if (fixture / 'calls.jsonl').exists():
        assert all('get' in json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines())


def test_complete_server_scope_and_coherence_precede_all_io(harness):
    root, fixture, config, run = harness
    inventory = yaml.safe_load((root / 'inventory.yml').read_text())
    hosts = inventory['all']['children']['rke2_servers']['hosts']
    hosts['second'] = {'ansible_connection': 'local'}
    (root / 'inventory.yml').write_text(yaml.safe_dump(inventory, sort_keys=False))
    run(limit='server', check=True).assert_failure()
    assert not (fixture / 'calls.jsonl').exists()
    hosts['second']['rke2_bootstrap_host'] = 'second'
    (root / 'inventory.yml').write_text(yaml.safe_dump(inventory, sort_keys=False))
    run(check=True).assert_failure()
    assert not (fixture / 'calls.jsonl').exists()
    del hosts['second']['rke2_bootstrap_host']
    inventory['all']['vars'] = config
    hosts['second'][PREFIX + 'acceptance_namespace'] = 'different-acceptance'
    (root / 'inventory.yml').write_text(yaml.safe_dump(inventory, sort_keys=False))
    run(settings={}, check=True).assert_failure()
    assert not (fixture / 'calls.jsonl').exists()
    del hosts['second'][PREFIX + 'acceptance_namespace']
    for profile in ('apps', 'platform'):
        key = PREFIX + profile + '_additional_job_images'
        hosts['second'][key] = EXTRA_IMAGES
        (root / 'inventory.yml').write_text(yaml.safe_dump(inventory, sort_keys=False))
        rejected = run(settings={}, check=True).assert_failure()
        assert 'Require identical deployment Runner declarations on every server' in rejected.stdout
        assert not (fixture / 'calls.jsonl').exists()
        del hosts['second'][key]
    (root / 'inventory.yml').write_text(yaml.safe_dump(inventory, sort_keys=False))
    # A safe, role-owned source is still forbidden on a secondary server.
    path = fixture / 'manifests/rke2-gitlab-apps.yaml'
    path.write_text(yaml.safe_dump({
        'apiVersion': 'helm.cattle.io/v1', 'kind': 'HelmChart',
        'metadata': {'name': 'rke2-gitlab-apps', 'namespace': 'kube-system', 'labels': {
            'app.kubernetes.io/managed-by': 'platform-config',
            'app.kubernetes.io/part-of': 'rke2-gitlab-deployment-runners',
            'app.kubernetes.io/component': 'apps',
        }},
    }))
    path.chmod(0o644)
    run(check=True).assert_failure()
    assert not (fixture / 'calls.jsonl').exists()


@pytest.mark.parametrize('smoke', [False, True])
def test_overlapping_server_agent_topology_rejected_before_target_io(harness, smoke):
    root, fixture, _, run = harness
    inventory = yaml.safe_load((root / 'inventory.yml').read_text())
    inventory['all']['children']['rke2_agents']['hosts']['server'] = {}
    (root / 'inventory.yml').write_text(yaml.safe_dump(inventory))
    # Poison the later path boundary so a missing topology check cannot advance
    # to credential/API reads. The rejection must come from topology validation.
    (fixture / 'manifests').rmdir()
    result = run(smoke=smoke, check=True).assert_failure()
    assert 'disjoint' in result.stdout
    assert "groups['rke2_servers'] | intersect(groups['rke2_agents'])" in result.stdout
    assert 'Inspect fixed RKE2 manifest ancestors' not in result.stdout
    assert 'Inspect bounded controller source' not in result.stdout
    assert not (fixture / 'calls.jsonl').exists()


@pytest.mark.parametrize('topology', ['coherent', 'missing-agent', 'missing-server', 'unroled-extra', 'empty', 'absent'])
def test_declared_cluster_equals_complete_role_union_validation_only(harness, topology):
    root, fixture, config, run = harness
    inventory = yaml.safe_load((root / 'inventory.yml').read_text())
    children = inventory['all']['children']
    if topology == 'missing-agent':
        children['rke2_cluster'] = {'hosts': {'server': {}}}
    elif topology == 'missing-server':
        children['rke2_cluster'] = {'hosts': {'worker': {}}}
    elif topology == 'unroled-extra':
        children['rke2_cluster']['hosts'] = {'unroled': {}}
    elif topology == 'empty':
        children['rke2_cluster'] = {'hosts': {}}
    elif topology == 'absent':
        del children['rke2_cluster']
    (root / 'inventory.yml').write_text(yaml.safe_dump(inventory))
    defaults = yaml.safe_load((root / 'roles' / ROLE / 'defaults/main.yml').read_text())
    selected = defaults | config
    result = run(tasks_from='validate', check=True, settings=selected | {
        '_deployment_runner_config': selected,
        '_dr': {key.removeprefix(PREFIX): value for key, value in selected.items() if key.startswith(PREFIX)},
        '_dr_instances': selected[ROLE], '_dr_leader': 'server',
    })
    if topology == 'coherent':
        result.assert_success()
        assert 'changed=0' in result.stdout
    else:
        result.assert_failure()
        assert 'rke2_cluster' in result.stdout
    assert 'Inspect fixed RKE2 manifest ancestors' not in result.stdout
    assert 'Inspect bounded controller source' not in result.stdout
    assert not (fixture / 'calls.jsonl').exists()


def test_network_policy_api_roundtrip_preserves_semantic_empty_rules(harness, command_runner):
    root, fixture, _, _ = harness
    objects = [
        {'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
         'metadata': {'name': name, 'namespace': 'apps-jobs'},
         'spec': {'podSelector': {}, 'ingress': ingress, 'egress': [
             {'to': [{'ipBlock': {'cidr': '192.0.2.10/32'}}], 'ports': [{'port': 443}]},
         ]}}
        for name, ingress in [('deny-ingress', []), ('allow-ingress', [{}])]
    ]
    play = [{'hosts': 'localhost', 'connection': 'local', 'gather_facts': False, 'tasks': [
        {'ansible.builtin.command': {
            'argv': [str(fixture / 'kubectl'), 'create', '-f', '-'],
            'stdin': '{{ item | to_json }}',
        }, 'loop': objects},
    ]}]
    path = root / 'network-policy-roundtrip.yml'
    path.write_text(yaml.safe_dump(play))
    command_runner.run(['ansible-playbook', '-i', 'localhost,', path],
                       environment={'DEPLOYMENT_RUNNER_FIXTURE': str(fixture)}).assert_success()
    state = json.loads((fixture / 'state.json').read_text())
    denied = state['networkpolicy/apps-jobs/deny-ingress']['spec']
    allowed = state['networkpolicy/apps-jobs/allow-ingress']['spec']
    assert 'ingress' not in denied
    assert allowed['ingress'] == [{}]
    for spec in (denied, allowed):
        assert spec['policyTypes'] == ['Ingress', 'Egress']
        assert spec['podSelector'] == {}
        assert spec['egress'][0]['ports'] == [{'port': 443, 'protocol': 'TCP'}]


def test_reviewed_repo_ca_exact_bytes_clone_override_and_bad_digest(harness, command_runner):
    root, fixture, config, _ = harness
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    selected = defaults | config
    dr = {k.removeprefix(PREFIX): v for k, v in selected.items() if k.startswith(PREFIX)}
    pem = root / 'repo-ca.pem'
    content = b'-----BEGIN CERTIFICATE-----\r\nsynthetic-repo-fixture\r\n-----END CERTIFICATE-----\r\n'
    pem.write_bytes(content)
    dr.update(chart_repo_ca_src=str(pem), chart_repo_ca_sha256=hashlib.sha256(content).hexdigest(),
              chart_repo='https://charts.example.test:8443/repository/runner/',
              clone_url='https://clone.example.test:8443/')
    play = [{'hosts': 'localhost', 'gather_facts': False, 'connection': 'local', 'vars': {
        '_dr': dr, '_dr_job_images': image_allowlists(dr), '_dr_runner': config[ROLE][0], '_dr_release': 'rke2-gitlab-apps',
        '_dr_material': {}, '_dr_repo_ca': '{{ _dr_material.repo_ca }}',
        '_dr_source': {'key': 'repo_ca', 'src': str(pem), 'sha': dr['chart_repo_ca_sha256'], 'token': False},
    }, 'tasks': [
        {'ansible.builtin.include_tasks': str(role / 'tasks/source.yml')},
        {'ansible.builtin.copy': {
            'content': '{{ lookup("ansible.builtin.template", ' + json.dumps(str(role / 'templates/helmchart.yaml.j2')) + ') }}',
            'dest': str(root / 'rendered.yml'), 'mode': '0600',
        }},
    ]}]
    path = root / 'ca-render.yml'
    path.write_text(yaml.safe_dump(play))
    command_runner.run(['ansible-playbook', '-i', 'localhost,', path]).assert_success()
    chart = yaml.safe_load((root / 'rendered.yml').read_text())
    assert chart['spec']['repoCA'].encode() == content
    assert chart['spec']['repo'] == dr['chart_repo']
    values = yaml.safe_load(chart['spec']['valuesContent'])
    assert tomllib.loads(values['runners']['config'])['runners'][0]['clone_url'] == dr['clone_url']
    play[0]['vars']['_dr_source']['sha'] = '0' * 64
    path.write_text(yaml.safe_dump(play))
    command_runner.run(['ansible-playbook', '-i', 'localhost,', path]).assert_failure()
    assert not (fixture / 'calls.jsonl').exists()
