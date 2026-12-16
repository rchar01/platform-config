"""Opt-in Apps RBAC uses the production convergence/smoke lifecycle."""
import copy
import json

import pytest
import yaml

from test_rke2_gitlab_deployment_runners import PREFIX, ROLE, harness  # noqa: F401


POLICY = PREFIX + 'apps_policy'
IP_EGRESS = PREFIX + 'apps_job_ip_egress'
POD_EGRESS = PREFIX + 'apps_job_pod_egress'
PEER = {'namespace': 'example-workloads', 'port': 8080,
        'pod_labels': {'app.kubernetes.io/name': 'gateway', 'tier': 'frontend'}}
LABELS = {'app.kubernetes.io/managed-by': 'example-private-policy',
          'app.kubernetes.io/part-of': 'apps-deployment'}
SUBJECT = {'kind': 'ServiceAccount', 'name': 'rke2-gitlab-apps-job', 'namespace': 'apps-jobs'}


def policy():
    objects = []
    for kind, name, namespace, rules in (
        ('Role', 'example-deployer', 'example-workloads', [
            {'apiGroups': [''], 'resources': ['configmaps'], 'verbs': ['get', 'patch']},
            {'apiGroups': [''], 'resources': ['pods/log'], 'verbs': ['get']}]),
        ('Role', 'example-key-reader', 'default', [
            {'apiGroups': [''], 'resources': ['secrets'], 'resourceNames': ['example-key'], 'verbs': ['get']}]),
        ('ClusterRole', 'example-namespace-reader', '', [
            {'apiGroups': [''], 'resources': ['namespaces'], 'resourceNames': ['example-workloads'], 'verbs': ['get']}]),
    ):
        metadata = {'name': name, 'labels': dict(LABELS)}
        if namespace:
            metadata['namespace'] = namespace
        objects += [
            {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': kind, 'metadata': metadata, 'rules': rules},
            {'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': kind + 'Binding',
             'metadata': copy.deepcopy(metadata), 'subjects': [dict(SUBJECT)],
             'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': kind, 'name': name}},
        ]
    return {'objects': objects, 'checks': [
        {'verb': 'patch', 'resource': 'configmaps/example-settings', 'namespace': 'example-workloads', 'allowed': True},
        {'verb': 'get', 'resource': 'pods/example-pod', 'subresource': 'log', 'namespace': 'example-workloads', 'allowed': True},
        {'verb': 'get', 'resource': 'secrets', 'namespace': 'example-workloads', 'allowed': False},
        {'verb': 'get', 'resource': 'secrets/example-key', 'namespace': 'default', 'allowed': True},
        {'verb': 'get', 'resource': 'secrets/other-key', 'namespace': 'default', 'allowed': False},
        {'verb': 'get', 'resource': 'namespaces/example-workloads', 'namespace': '', 'allowed': True},
    ]}


def key(obj):
    return '/'.join((obj['kind'].lower(), obj['metadata'].get('namespace', ''), obj['metadata']['name']))


def seed_namespaces(fixture):
    state = {f'namespace//{name}': {'apiVersion': 'v1', 'kind': 'Namespace',
                                 'metadata': {'name': name, 'uid': name, 'resourceVersion': '1'},
                                 'status': {'phase': 'Active'}} for name in ('example-workloads', 'default')}
    (fixture / 'state.json').write_text(json.dumps(state))
    return state


def test_apps_job_egress_is_scoped_and_reversible(harness):
    _, fixture, config, run = harness
    selected = config | {IP_EGRESS: [{'address': '192.0.2.42', 'ports': [8082]}], POD_EGRESS: [PEER]}
    rejected = run(settings=selected, check=True).assert_failure()
    assert 'Require active application namespaces' in rejected.stdout
    assert not (fixture / 'state.json').exists()

    def policies():
        state = json.loads((fixture / 'state.json').read_text())
        return {obj['metadata']['namespace']: obj['spec'] for obj in state.values() if obj['kind'] == 'NetworkPolicy'}

    seed_namespaces(fixture)
    run(settings=selected).assert_success()
    granted = policies()
    assert set(granted) == {'apps-jobs', 'apps-managers', 'platform-jobs', 'platform-managers'}
    # These selectors must be on the same peer (AND), not separate peers (OR).
    assert granted['apps-jobs']['egress'].pop() == {
        'to': [{'namespaceSelector': {'matchLabels': {'kubernetes.io/metadata.name': 'example-workloads'}},
                'podSelector': {'matchLabels': PEER['pod_labels']}}],
        'ports': [{'protocol': 'TCP', 'port': 8080}],
    }
    assert granted['apps-jobs']['egress'].pop() == {
        'to': [{'ipBlock': {'cidr': '192.0.2.42/32'}}],
        'ports': [{'protocol': 'TCP', 'port': 8082}],
    }
    assert len(granted['apps-jobs']['egress']) == 2  # DNS and the shared /32
    assert all(spec == granted['apps-jobs'] for spec in granted.values())
    assert 'changed=0' in run(settings=selected, smoke=True, check=True).assert_success().stdout

    # Withdrawing both grants should reconcile only the Apps job policy.
    assert 'changed=1' in run(settings=config | {IP_EGRESS: [], POD_EGRESS: []}).assert_success().stdout
    assert policies() == granted
    assert 'changed=0' in run(check=True).assert_success().stdout


@pytest.mark.parametrize('create_default', [False, True])
def test_apps_policy_converges_and_smoke_checks_real_bound_identity(harness, create_default):
    root, fixture, config, run = harness
    selected = policy()
    config[PREFIX + 'apps_default_secret_create'] = create_default
    if create_default:
        selected['objects'][2]['rules'].append({'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['create']})
    selected['checks'] += [
        {'verb': 'create', 'resource': 'secrets', 'namespace': 'default', 'allowed': create_default},
        {'verb': 'update', 'resource': 'secrets/example-key', 'namespace': 'default', 'allowed': False},
        {'verb': 'patch', 'resource': 'secrets/example-key', 'namespace': 'default', 'allowed': False},
        {'verb': 'delete', 'resource': 'secrets/example-key', 'namespace': 'default', 'allowed': False},
        {'verb': 'list', 'resource': 'secrets', 'namespace': 'default', 'allowed': False},
    ]
    config[POLICY] = selected
    before = seed_namespaces(fixture)
    before['secret/default/example-key'] = {'apiVersion': 'v1', 'kind': 'Secret',
                                          'metadata': {'name': 'example-key', 'namespace': 'default'},
                                          'data': {'retained': 'c3ludGhldGlj'}}
    # The private admin helper may already have applied these exact objects.
    for desired in selected['objects'][2:4]:
        obj = copy.deepcopy(desired)
        obj['metadata'].update(uid='retained-object', resourceVersion='7',
                               annotations={'example.test/manual': 'retained'})
        before[key(obj)] = obj
    (fixture / 'state.json').write_text(json.dumps(before))
    run(check=True).assert_success()
    assert json.loads((fixture / 'state.json').read_text()) == before
    assert not list((fixture / 'manifests').iterdir())
    run().assert_success()
    state = json.loads((fixture / 'state.json').read_text())
    for desired in selected['objects']:
        live = state[key(desired)]
        assert live['metadata']['labels'] == LABELS
        assert {field: live[field] for field in desired if field != 'metadata'} == {
            field: value for field, value in desired.items() if field != 'metadata'}
    # Neither application namespace ownership nor shared key bytes are reconciled.
    for name in ('example-workloads', 'default'):
        assert state[f'namespace//{name}'] == before[f'namespace//{name}']
    assert state['secret/default/example-key'] == before['secret/default/example-key']
    for desired in selected['objects'][2:4]:
        assert state[key(desired)]['metadata']['uid'] == 'retained-object'
        assert state[key(desired)]['metadata']['annotations'] == {'example.test/manual': 'retained'}
    assert 'changed=0' in run().assert_success().stdout
    saved = (fixture / 'state.json').read_bytes()
    start = len((fixture / 'calls.jsonl').read_text().splitlines())
    assert 'changed=0' in run(smoke=True, check=True).assert_success().stdout
    assert (fixture / 'state.json').read_bytes() == saved
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()[start:]]
    probes = [call for call in calls if 'auth' in call and '--as=system:serviceaccount:apps-jobs:rke2-gitlab-apps-job' in call]
    for check in selected['checks']:
        assert any(call[call.index('can-i') + 1:call.index('can-i') + 3] == [check['verb'], check['resource']]
                   and (call[call.index('-n') + 1] if '-n' in call else '') == check['namespace']
                   and (not check.get('subresource') or '--subresource=' + check['subresource'] in call)
                   for call in probes)
    assert all('--as-group=system:serviceaccounts:apps-jobs' in call and '--as-group=system:authenticated' in call for call in probes)
    assert not any('auth' not in call and call[call.index('-n') + 1] == 'default'
                   and any(kind in call for kind in ('secret', 'Secret')) for call in calls if '-n' in call)
    # Drift must fail read-only smoke, not silently repair the private grant.
    drifted = copy.deepcopy(state)
    drifted['role/example-workloads/example-deployer']['rules'][0]['verbs'].append('delete')
    (fixture / 'state.json').write_text(json.dumps(drifted))
    run(smoke=True, check=True).assert_failure()
    assert json.loads((fixture / 'state.json').read_text()) == drifted
    (fixture / 'state.json').write_bytes(saved)
    # An explicit Apps assertion must actually run, not just the baseline probes.
    (fixture / 'apps-auth-fail').touch()
    run(smoke=True, check=True).assert_failure()
    assert (fixture / 'state.json').read_bytes() == saved


def test_apps_policy_rejects_invalid_scope_and_identity_before_io(harness, command_runner):
    root, fixture, config, _ = harness
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    assert defaults[POLICY] == {'objects': [], 'checks': []}
    assert defaults[PREFIX + 'apps_default_secret_create'] is False
    dr = {name.removeprefix(PREFIX): value for name, value in (defaults | config).items() if name.startswith(PREFIX)}
    selected = policy()
    schema = 'Validate Apps policy schema'
    object_schema = 'Validate Apps policy object identity and ownership schema'
    scope = 'Validate Apps Role and ClusterRole scope'
    reference = 'Require one matching binding per declared Apps role'
    subjects = 'Require every binding to target only the fixed Apps job'
    cases = [(value, schema) for value in (None, False, [], {}, {'objects': []}, {'checks': []},
                                          {'objects': [], 'checks': selected['checks']},
                                          {'objects': selected['objects'], 'checks': []},
                                          selected | {'extra': []})]

    def changed(index, patch, task):
        candidate = copy.deepcopy(selected)
        candidate['objects'][index].update(patch)
        cases.append((candidate, task))

    for patch in ({'kind': 'Secret', 'data': {'password': 'synthetic-sensitive-marker'}},
                  {'apiVersion': 'v1'}, {'metadata': {'name': 'bad'}}, {'extra': 'invalid'}):
        changed(0, patch, object_schema)
    protected_namespaces = ('kube-system', 'gitlab-runner', 'apps-managers', 'apps-jobs',
                            'platform-managers', 'platform-jobs', 'apps-acceptance', 'platform-canary')
    for namespace in protected_namespaces:
        changed(0, {'metadata': selected['objects'][0]['metadata'] | {'namespace': namespace}}, object_schema)
    changed(0, {'metadata': selected['objects'][0]['metadata'] | {'annotations': {}}}, object_schema)
    changed(0, {'metadata': selected['objects'][0]['metadata'] | {'labels': LABELS | {'extra': 'bad'}}}, object_schema)
    changed(0, {'rules': []}, scope)
    changed(2, {'rules': [{'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['get']}]}, scope)
    changed(2, {'rules': [{'apiGroups': [''], 'resources': ['secrets'], 'resourceNames': ['example-key'], 'verbs': ['get', 'patch']}]}, scope)
    changed(4, {'rules': [{'apiGroups': [''], 'resources': ['nodes'], 'resourceNames': ['example'], 'verbs': ['get']}]}, scope)
    for patch in ({'subjects': [SUBJECT | {'namespace': 'platform-jobs'}]},
                  {'subjects': [SUBJECT | {'name': 'rke2-gitlab-apps'}]},
                  {'subjects': [{'kind': 'Group', 'name': 'system:authenticated'}]},
                  {'roleRef': selected['objects'][1]['roleRef'] | {'kind': 'ClusterRole'}}):
        changed(1, patch, subjects)
    changed(1, {'roleRef': selected['objects'][1]['roleRef'] | {'name': 'foreign-role'}}, reference)
    cases.append((selected | {'objects': selected['objects'][:-1]}, reference))
    for patch in ({'resources': ['*']}, {'apiGroups': ['*']}, {'verbs': ['bind']}, {'verbs': ['escalate']},
                  {'nonResourceURLs': ['/healthz']}):
        changed(0, {'rules': [selected['objects'][0]['rules'][0] | patch]}, 'Validate deployment resource PolicyRules')
    for patch in ({'verbs': ['impersonate']}, {'resourceNames': ['*']}):
        changed(0, {'rules': [selected['objects'][0]['rules'][0] | patch]}, 'Restrict Apps resource verbs and literal names')
    cases.append((selected | {'checks': [selected['checks'][0]]}, 'Require positive and negative deployment policy assertions'))
    cases.append((selected | {'checks': selected['checks'] + [selected['checks'][0]]}, 'Require unambiguous deployment policy assertions'))
    cases.append((selected | {'checks': [selected['checks'][0] | {'identity_namespace': 'other'}]}, 'Validate deployment authorization check schema'))

    settings = [({'apps_policy': candidate}, task) for candidate, task in cases]
    settings += [({'acceptance_namespace': value}, 'Validate distinct Runner namespaces')
                 for value in (None, 'default', 'bad.name', 'apps-jobs')]
    settings += [({'apps_job_pod_egress': value}, 'Validate Apps job Pod egress list')
                 for value in (None, {}, [PEER, PEER])]
    invalid_peers = [[None], [PEER | {'protocol': 'UDP'}]]
    invalid_peers += [[PEER | {'namespace': value}] for value in (
        '', '*', 'bad.name', 'a' * 64, 'default', *protected_namespaces)]
    invalid_peers += [[PEER | {'port': value}] for value in (True, '8080', 0, 65536)]
    invalid_peers += [[PEER | {'pod_labels': value}] for value in (
        {}, [], {'app': ''}, {'app': True}, {'app': '*'}, {'app': 'a' * 64}, {'a..b/name': 'gateway'},
        {'bad/key/name': 'gateway'}, {'app': 'gateway\n'}, {'matchExpressions': []})]
    settings += [({'apps_job_pod_egress': value}, 'Validate Apps job Pod egress destination') for value in invalid_peers]

    tasks = []
    for index, (patch, failed_task) in enumerate(settings):
        tasks.append({'name': f'Reject Apps policy case {index}', 'block': [
            {'ansible.builtin.include_tasks': str(role / 'tasks/validate_apps_policy.yml'),
             'vars': {'_dr': dr | patch, '_dr_instances': config[ROLE]}},
            {'ansible.builtin.fail': {'msg': 'Unexpected Apps policy acceptance'}},
        ], 'rescue': [{'ansible.builtin.assert': {'that': 'ansible_failed_task.name == ' + json.dumps(failed_task)}}]})
    playbook = root / 'apps-policy-validation.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False, 'tasks': tasks}]))
    result = command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook], timeout=90).assert_success()
    assert 'synthetic-sensitive-marker' not in result.stdout + result.stderr
    assert not (fixture / 'calls.jsonl').exists()


def test_default_secret_create_requires_boolean_opt_in_and_exact_rule(harness, command_runner):
    root, fixture, config, _ = harness
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    dr = {name.removeprefix(PREFIX): value for name, value in (defaults | config).items() if name.startswith(PREFIX)}
    create_rule = {'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['create']}
    cases = [(False, create_rule, 'Validate Apps Role and ClusterRole scope')]
    cases += [(flag, create_rule, 'Validate Apps policy schema') for flag in ('true', 1, None)]
    cases += [(True, create_rule | change, 'Validate Apps Role and ClusterRole scope') for change in (
        {'verbs': ['create', 'update']}, {'verbs': ['patch']}, {'verbs': ['delete']},
        {'verbs': ['list']}, {'verbs': ['watch']}, {'resources': ['configmaps']},
        {'resourceNames': ['example-key']}, {'apiGroups': ['other']})]
    tasks = []
    for index, (enabled, rule, failed_task) in enumerate(cases):
        selected = policy()
        selected['objects'][2]['rules'].append(rule)
        tasks.append({'name': f'Reject unsafe default create rule {index}', 'block': [
            {'ansible.builtin.include_tasks': str(role / 'tasks/validate_apps_policy.yml'),
             'vars': {'_dr': dr | {'apps_policy': selected, 'apps_default_secret_create': enabled},
                      '_dr_instances': config[ROLE]}},
            {'ansible.builtin.fail': {'msg': 'Unexpected default create rule acceptance'}},
        ], 'rescue': [{'ansible.builtin.assert': {'that': 'ansible_failed_task.name == ' + json.dumps(failed_task)}}]})
    playbook = root / 'default-secret-create-validation.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False, 'tasks': tasks}]))
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook], timeout=90).assert_success()
    assert not (fixture / 'calls.jsonl').exists()


@pytest.mark.parametrize('case', ['missing-namespace', 'foreign-owner', 'helm-owner', 'identity-collision'])
def test_apps_policy_prewrite_guards(harness, case):
    _, fixture, config, run = harness
    selected = policy()
    state = seed_namespaces(fixture)
    if case == 'missing-namespace':
        del state['namespace//example-workloads']
    elif case in ('foreign-owner', 'helm-owner'):
        desired = copy.deepcopy(selected['objects'][0])
        if case == 'foreign-owner':
            desired['metadata']['labels']['app.kubernetes.io/managed-by'] = 'another-owner'
        else:
            desired['metadata']['annotations'] = {'meta.helm.sh/release-name': 'example-helm'}
        state[key(desired)] = desired
    else:
        selected['objects'][4]['metadata']['name'] = 'rke2-gitlab-platform-deployment'
        selected['objects'][5]['roleRef']['name'] = 'rke2-gitlab-platform-deployment'
    (fixture / 'state.json').write_text(json.dumps(state))
    run(check=True, settings=config | {POLICY: selected}).assert_failure()
    assert json.loads((fixture / 'state.json').read_text()) == state
    assert not list((fixture / 'manifests').iterdir())
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()] if (fixture / 'calls.jsonl').exists() else []
    assert all('get' in call for call in calls)


def test_apps_policy_write_boundary_and_resource_version_updates(harness, command_runner):
    root, fixture, _, _ = harness
    desired = policy()['objects'][0]
    current = copy.deepcopy(desired)
    current['rules'][0]['verbs'] = ['get']
    current['metadata'].update(uid='existing-apps-role', resourceVersion='7',
                               annotations={'example.test/preserve': 'yes'})
    object_key = key(desired)
    task = {'ansible.builtin.include_tasks': str(root / 'roles' / ROLE / 'tasks/reconcile.yml'),
            'vars': {'_dr_desired': desired, '_dr_kubectl': [str(fixture / 'kubectl')]}}
    playbook = root / 'apps-policy-write.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False, 'tasks': [task]}]))
    environment = {'DEPLOYMENT_RUNNER_FIXTURE': str(fixture)}
    for bad in ('foreign-owner', 'helm-owner', 'conflict'):
        live = copy.deepcopy(current)
        if bad == 'foreign-owner':
            live['metadata']['labels']['app.kubernetes.io/part-of'] = 'foreign'
        elif bad == 'helm-owner':
            live['metadata']['annotations']['meta.helm.sh/release-name'] = 'foreign'
        else:
            (fixture / 'replace-conflict').touch()
        (fixture / 'state.json').write_text(json.dumps({object_key: live}))
        command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook], environment=environment).assert_failure()
        assert json.loads((fixture / 'state.json').read_text()) == {object_key: live}
        (fixture / 'replace-conflict').unlink(missing_ok=True)
    (fixture / 'state.json').write_text(json.dumps({object_key: current}))
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook], environment=environment).assert_success()
    final = json.loads((fixture / 'state.json').read_text())[object_key]
    assert final['rules'] == desired['rules']
    assert final['metadata']['uid'] == 'existing-apps-role'
    assert final['metadata']['annotations'] == {'example.test/preserve': 'yes'}
    assert final['metadata']['labels'] == LABELS
    assert final['metadata']['resourceVersion'] == '7'
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()]
    assert sum('replace' in call for call in calls) == 2
    assert not any('patch' in call or 'delete' in call or '--force' in call for call in calls)
