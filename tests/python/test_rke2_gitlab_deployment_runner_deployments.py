"""Synthetic policy contracts; the API double does not qualify live authority."""
import copy
import json

import yaml

from test_rke2_gitlab_deployment_runners import (  # noqa: F401
    PREFIX, ROLE, harness, image_allowlists,
)

POLICY = PREFIX + 'platform_policy'
PLATFORM_JOB = 'rke2-gitlab-platform-job'
ACCEPTANCE_ROLE = 'clusterrole//rke2-gitlab-platform-acceptance'
DEPLOYMENT_ROLE = 'clusterrole//rke2-gitlab-platform-deployment'
DEPLOYMENT_BINDING = 'clusterrolebinding//rke2-gitlab-platform-deployment'
EMPTY_POLICY = {'rules': [], 'checks': []}
POLICY_RULE = {'apiGroups': [''], 'resources': ['configmaps'],
               'resourceNames': ['example-settings'], 'verbs': ['get', 'patch']}
ALLOW = {'verb': 'patch', 'resource': 'configmaps/example-settings',
         'namespace': 'example-workloads', 'allowed': True}
DENY = ALLOW | {'resource': 'configmaps/other-settings', 'allowed': False}
EXAMPLE_POLICY = {
    'rules': [POLICY_RULE, {'apiGroups': [''], 'resources': ['configmaps'], 'verbs': ['create']}],
    'checks': [ALLOW, DENY, ALLOW | {'verb': 'get', 'namespace': 'example-other'},
               ALLOW | {'verb': 'create', 'resource': 'configmaps'},
               DENY | {'verb': 'get', 'resource': 'secrets'}],
}
SUBRESOURCE_POLICY = {
    'rules': EXAMPLE_POLICY['rules'] + [
        {'apiGroups': [''], 'resources': ['pods/log'], 'resourceNames': ['example-job'], 'verbs': ['get']}],
    'checks': EXAMPLE_POLICY['checks'] + [
        ALLOW | {'verb': 'get', 'resource': 'pods/example-job', 'subresource': 'log'},
        DENY | {'verb': 'get', 'resource': 'pods/example-job', 'subresource': 'status'}],
}


def probe(profile, job, verb, resource, namespace, allowed):
    return {'identity_namespace': profile + ('-jobs' if job else '-managers'),
            'account': 'rke2-gitlab-' + profile + ('-job' if job else ''),
            'verb': verb, 'resource': resource, 'namespace': namespace, 'allowed': allowed}


def baseline_contract():
    """The original manager/apps/platform acceptance checks, independent of policy."""
    expected = []
    for profile, other in [('apps', 'platform'), ('platform', 'apps')]:
        release = 'rke2-gitlab-' + profile
        own_job, own_manager = profile + '-jobs', profile + '-managers'
        for scope in [own_job, own_manager, other + '-jobs', other + '-managers', 'apps-acceptance', 'default']:
            for verb, resource in [('create', 'pods'), ('get', 'secrets')]:
                expected.append(probe(profile, False, verb, resource, scope, scope == own_job))
        for job in (False, True):
            for resource in ['validatingadmissionpolicies', 'validatingadmissionpolicybindings']:
                resource += '.admissionregistration.k8s.io'
                expected += [probe(profile, job, 'create', resource, '', False),
                             probe(profile, job, 'patch', resource + '/' + release + '-job-pods', '', False)]
            for verb, resource, scope in [
                ('create', 'rolebindings', own_job), ('patch', 'roles/' + release, own_job),
                ('patch', 'networkpolicies/' + release, own_job), ('create', 'serviceaccounts', own_job),
                ('create', 'clusterrolebindings', ''), ('get', 'secrets', other + '-managers'),
                ('get', 'secrets', 'kube-system'),
            ]:
                expected.append(probe(profile, job, verb, resource, scope, False))
        for scope in [own_job, own_manager, other + '-jobs', other + '-managers']:
            expected += [probe(profile, True, 'create', 'pods', scope, False),
                         probe(profile, True, 'get', 'secrets', scope, False)]
        for resource, name, scope, verbs, allowed in [
            ('configmaps', 'runner-acceptance', 'apps-acceptance', ['create', 'get', 'patch', 'delete'], profile == 'apps'),
            ('namespaces', 'platform-canary', '', ['create', 'get', 'delete'], profile == 'platform'),
            ('customresourcedefinitions.apiextensions.k8s.io', 'runnerchecks.acceptance.platform.example', '',
             ['create', 'get', 'patch', 'delete'], profile == 'platform'),
        ]:
            expected += [probe(profile, True, verb, resource + ('/' + name if verb != 'create' else ''), scope, allowed)
                         for verb in verbs]
        for verb, resource, scope in [
            ('patch', 'configmaps/not-runner-acceptance', 'apps-acceptance'),
            ('patch', 'namespaces/platform-canary', ''), ('delete', 'namespaces/default', ''),
            ('patch', 'customresourcedefinitions.apiextensions.k8s.io/foreign.example', ''),
        ]:
            expected.append(probe(profile, True, verb, resource, scope, False))
        expected += [probe(profile, False, 'create', resource, '', False)
                     for resource in ['namespaces', 'customresourcedefinitions.apiextensions.k8s.io']]
    return sorted(json.dumps(item, sort_keys=True) for item in expected)


def test_platform_policy_render_and_reversible_reconcile(harness, command_runner):
    root, fixture, config, run = harness
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    assert defaults[POLICY] == EMPTY_POLICY
    auth_task = next(task for task in yaml.safe_load((role / 'tasks/verify.yml').read_text())
                     if task['name'] == 'Inspect effective manager and job authorization including inherited groups')
    tasks = []
    cases = [('omitted', {}), ('empty', {POLICY: EMPTY_POLICY}),
             ('configured', {POLICY: EXAMPLE_POLICY}), ('subresource', {POLICY: SUBRESOURCE_POLICY})]
    for label, patch in cases:
        selected = defaults | config | patch
        dr = {k.removeprefix(PREFIX): v for k, v in selected.items() if k.startswith(PREFIX)}
        tasks += [
            {'ansible.builtin.set_fact': {'_deployment_runner_config': selected}},
            {'ansible.builtin.include_tasks': str(role / 'tasks/validate.yml'), 'vars': {
                '_dr': dr, '_dr_instances': config[ROLE], '_dr_leader': 'server',
            }},
        ]
        for template in ('resources', 'authorization'):
            tasks.append({'ansible.builtin.template': {
                'src': str(role / f'templates/{template}.yaml.j2'),
                'dest': str(root / f'{label}-{template}.yml'), 'mode': '0600',
            }, 'vars': {'_dr': dr, '_dr_instances': config[ROLE], '_dr_job_images': image_allowlists(dr)}})

    # Render the production command expression, including baseline argv and the
    # optional flag, independently of the API double's small RBAC evaluator.
    argv_probes = [probe('apps', False, 'create', 'pods', 'apps-jobs', True),
                   probe('platform', False, 'create', 'namespaces', '', False)] + [
        check | {'identity_namespace': 'platform-jobs', 'account': PLATFORM_JOB}
        for check in SUBRESOURCE_POLICY['checks'][-2:]]
    prefix = [str(fixture / 'kubectl'), '--kubeconfig', '/synthetic/kubeconfig', '--request-timeout=30s']
    tasks += [
        {'ansible.builtin.set_fact': {'_test_argv': auth_task['ansible.builtin.command']['argv']},
         'vars': {'_dr_kubectl': prefix}, 'loop': argv_probes, 'register': '_test_argv_results'},
        {'ansible.builtin.copy': {'dest': str(root / 'argv.json'), 'mode': '0600',
                                 'content': '{{ _test_argv_results.results | map(attribute="ansible_facts._test_argv") | list | to_json }}'}},
    ]
    playbook = root / 'policy-render.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False, 'tasks': tasks}]))
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook], timeout=60).assert_success()
    for item, argv in zip(argv_probes, json.loads((root / 'argv.json').read_text()), strict=True):
        assert argv == prefix + [
            'auth', 'can-i', item['verb'], item['resource'],
            '--as=system:serviceaccount:' + item['identity_namespace'] + ':' + item['account'],
            '--as-group=system:serviceaccounts', '--as-group=system:serviceaccounts:' + item['identity_namespace'],
            '--as-group=system:authenticated',
        ] + (['-n', item['namespace']] if item['namespace'] else []) + (
            ['--subresource=' + item['subresource']] if 'subresource' in item else [])

    objects, probes = {}, {}
    for label, _ in cases:
        documents = list(yaml.safe_load_all((root / f'{label}-resources.yml').read_text()))
        objects[label] = {'/'.join((o['kind'].lower(), o['metadata'].get('namespace', ''), o['metadata']['name'])): o
                          for o in documents}
        assert len(objects[label]) == len(documents) == 33
        probes[label] = yaml.safe_load((root / f'{label}-authorization.yml').read_text())
    baseline = objects['omitted']
    assert baseline == objects['empty']
    assert probes['omitted'] == probes['empty']
    assert sorted(json.dumps(item, sort_keys=True) for item in probes['empty']) == baseline_contract()
    assert baseline[DEPLOYMENT_ROLE]['rules'] == []
    assert baseline[ACCEPTANCE_ROLE]['rules'] == [
        {'apiGroups': [''], 'resources': ['namespaces'], 'verbs': ['create']},
        {'apiGroups': [''], 'resources': ['namespaces'], 'resourceNames': ['platform-canary'], 'verbs': ['get', 'delete']},
        {'apiGroups': ['apiextensions.k8s.io'], 'resources': ['customresourcedefinitions'], 'verbs': ['create']},
        {'apiGroups': ['apiextensions.k8s.io'], 'resources': ['customresourcedefinitions'],
         'resourceNames': ['runnerchecks.acceptance.platform.example'], 'verbs': ['get', 'patch', 'delete']},
    ]
    assert baseline['role/apps-acceptance/rke2-gitlab-apps-acceptance']['rules'] == [
        {'apiGroups': [''], 'resources': ['configmaps'], 'verbs': ['create']},
        {'apiGroups': [''], 'resources': ['configmaps'], 'resourceNames': ['runner-acceptance'],
         'verbs': ['get', 'patch', 'delete']},
    ]
    for profile in ('apps', 'platform'):
        release = 'rke2-gitlab-' + profile
        assert baseline[f'role/{profile}-jobs/{release}']['rules'] == [
            {'apiGroups': [''], 'resources': resources, 'verbs': verbs} for resources, verbs in [
                (['events'], ['list', 'watch']), (['pods'], ['create', 'delete', 'get', 'list', 'watch']),
                (['pods/attach', 'pods/exec'], ['create', 'delete', 'get', 'patch']), (['pods/log'], ['get', 'list']),
                (['secrets'], ['create', 'delete', 'get', 'update']), (['serviceaccounts'], ['get']),
                (['services'], ['create', 'get']),
            ]]
        binding = baseline[f'rolebinding/{profile}-jobs/{release}']
        assert binding['subjects'] == [{'kind': 'ServiceAccount', 'name': release, 'namespace': profile + '-managers'}]
        for namespace in (profile + '-jobs', profile + '-managers'):
            assert baseline[f'serviceaccount/{namespace}/{release}' + ('-job' if namespace.endswith('-jobs') else '')][
                'automountServiceAccountToken'] is True
            assert baseline[f'networkpolicy/{namespace}/{release}']['spec']['policyTypes'] == ['Ingress', 'Egress']
        assert baseline[f'validatingadmissionpolicy//{release}-job-pods']['spec']['failurePolicy'] == 'Fail'
        assert baseline[f'validatingadmissionpolicybinding//{release}-job-pods']['spec']['validationActions'] == ['Deny']
    namespaces = {o['metadata']['name'] for o in baseline.values() if o['kind'] == 'Namespace'}
    assert namespaces == {'apps-managers', 'apps-jobs', 'apps-acceptance', 'platform-managers', 'platform-jobs'}
    binding = baseline[DEPLOYMENT_BINDING]
    assert binding['roleRef'] == {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'ClusterRole',
                                  'name': 'rke2-gitlab-platform-deployment'}
    assert binding['subjects'] == [{'kind': 'ServiceAccount', 'name': PLATFORM_JOB, 'namespace': 'platform-jobs'}]
    for label, policy in [('configured', EXAMPLE_POLICY), ('subresource', SUBRESOURCE_POLICY)]:
        # No acceptance, manager, apps, admission, namespace, Secret or chart changes.
        assert objects[label] == baseline | {DEPLOYMENT_ROLE: baseline[DEPLOYMENT_ROLE] | {'rules': policy['rules']}}
        assert probes[label] == [p for p in probes['empty'] if p['account'] != PLATFORM_JOB or p['allowed']] + [
            check | {'identity_namespace': 'platform-jobs', 'account': PLATFORM_JOB} for check in policy['checks']]

    # Retain all objects, not just RBAC, across real production reconciliation.
    retained = copy.deepcopy(baseline)
    for obj in retained.values():
        obj['metadata'].update(uid='fixture-' + obj['metadata']['name'], resourceVersion='7',
                               annotations={'example.test/retained': 'yes'})
        if obj['kind'] == 'Secret':
            obj['data'] = {'retained': 'c3ludGhldGlj'}
    state_path = fixture / 'state.json'
    state_path.write_text(json.dumps(retained))
    environment = {'DEPLOYMENT_RUNNER_FIXTURE': str(fixture)}
    sample = [probe('apps', False, 'create', 'pods', 'apps-jobs', True),
              probe('platform', False, 'create', 'pods', 'apps-jobs', False),
              probe('platform', False, 'patch', 'networkpolicies/rke2-gitlab-platform', 'platform-jobs', False),
              probe('apps', True, 'patch', 'configmaps/runner-acceptance', 'apps-acceptance', True),
              probe('apps', True, 'get', 'secrets', 'platform-managers', False),
              probe('platform', True, 'create', 'namespaces', '', True),
              probe('platform', True, 'patch',
                    'customresourcedefinitions.apiextensions.k8s.io/runnerchecks.acceptance.platform.example', '', True)]
    # The double has no discovery; qualify only the known unqualified API here.
    groups = {'networkpolicies': 'networking.k8s.io'}
    for label in ('configured', 'empty'):
        settings = {'_dr_desired': objects[label][DEPLOYMENT_ROLE], '_dr_kubectl': [str(fixture / 'kubectl')]}
        before = state_path.read_bytes()
        predicted = run(tasks_from='reconcile', settings=settings, check=True).assert_success()
        assert 'changed=1' in predicted.stdout and state_path.read_bytes() == before
        applied = run(tasks_from='reconcile', settings=settings).assert_success()
        assert 'changed=1' in applied.stdout
        assert json.loads(state_path.read_text()) == retained | {
            DEPLOYMENT_ROLE: retained[DEPLOYMENT_ROLE] | {'rules': objects[label][DEPLOYMENT_ROLE]['rules'] or None}}
        before = state_path.read_bytes()
        for check in (False, True):
            replay = run(tasks_from='reconcile', settings=settings, check=check).assert_success()
            assert 'changed=0' in replay.stdout and state_path.read_bytes() == before
        assert all(item in probes[label] for item in sample)
        custom = probes['configured'][-len(EXAMPLE_POLICY['checks']):]
        selected = sample + [p | {'allowed': p['allowed'] and label == 'configured'} for p in custom]
        for index, item in enumerate(selected):
            raw, slash, name = item['resource'].partition('/')
            selected[index] = item | {'resource': raw + ('.' + groups[raw] if raw in groups else '') + slash + name}
        # Exercise the actual verify command task and all rendered custom probes,
        # with a small baseline sample rather than hundreds of subprocesses.
        playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False,
                                            'vars': {'_dr_kubectl': [str(fixture / 'kubectl')], '_dr_probes': selected},
                                            'tasks': [auth_task]}]))
        command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook, '--check'],
                           environment=environment, timeout=30).assert_success()
        assert state_path.read_bytes() == before
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()]
    assert sum(call[0] == 'replace' for call in calls) == 2
    assert sum(call[0] == 'auth' for call in calls) == 2 * (len(sample) + len(EXAMPLE_POLICY['checks']))
    assert all(call[0] in ('get', 'replace', 'auth') for call in calls)
    assert not list((fixture / 'manifests').iterdir())


def test_empty_rbac_rules_native_round_trip_comparisons(harness, command_runner):
    root, fixture, _, _ = harness
    role = root / 'roles' / ROLE
    verify = next(task for task in yaml.safe_load((role / 'tasks/verify.yml').read_text())
                  if task['name'] == 'Require exact policy RBAC account and namespace settings')
    cases = []
    for kind in ('Role', 'ClusterRole'):
        desired = {
            'apiVersion': 'rbac.authorization.k8s.io/v1', 'kind': kind,
            'metadata': {'name': 'empty-policy', 'labels': {
                'app.kubernetes.io/managed-by': 'platform-config',
                'app.kubernetes.io/part-of': 'rke2-gitlab-deployment-runners',
                'app.kubernetes.io/component': 'platform',
            }}, 'rules': [],
        }
        if kind == 'Role':
            desired['metadata']['namespace'] = 'platform-jobs'
        for observed in ({}, {'rules': None}, {'rules': []}):
            cases.append((desired, observed, True))
        for rules in (False, 0, '', {}, [POLICY_RULE]):
            cases.append((desired, {'rules': rules}, False))
        configured = desired | {'rules': [POLICY_RULE]}
        for observed, matches in (({}, False), ({'rules': None}, False), ({'rules': [POLICY_RULE]}, True)):
            cases.append((configured, observed, matches))
    # Empty-list normalization is specific to RBAC rules, not other list fields.
    binding = {key: value for key, value in cases[-1][0].items() if key != 'rules'} | {
        'kind': 'ClusterRoleBinding', 'subjects': [],
        'roleRef': {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'ClusterRole', 'name': 'empty-policy'},
    }
    cases.append((binding, {'subjects': None}, False))

    tasks = []
    for index, (desired, observed, matches) in enumerate(cases):
        live = {key: value for key, value in desired.items() if key != 'rules'} | observed
        live['metadata'] = desired['metadata'] | {'uid': 'fixture-policy', 'resourceVersion': '7'}
        object_key = '/'.join((desired['kind'].lower(), desired['metadata'].get('namespace', ''),
                               desired['metadata']['name']))
        state = {object_key: live}
        assertion = copy.deepcopy(verify)
        assertion['vars'] |= {'_dr_verified': {'results': [{'stdout': json.dumps(live), 'item': desired}]}}
        if not matches:
            assertion = {'block': [assertion, {'ansible.builtin.fail': {'msg': 'Unexpected verification success'}}],
                         'rescue': [{'ansible.builtin.assert': {
                             'that': 'ansible_failed_task.name == ' + json.dumps(verify['name'])}}]}
        tasks += [
            {'name': f'Seed live representation {index}', 'ansible.builtin.copy': {
                'dest': str(fixture / 'state.json'), 'content': json.dumps(state), 'mode': '0600'},
             'check_mode': False, 'changed_when': False},
            {'ansible.builtin.include_tasks': str(role / 'tasks/reconcile.yml'), 'vars': {
                '_dr_desired': desired, '_dr_kubectl': [str(fixture / 'kubectl')]}},
            {'ansible.builtin.assert': {'that': [
                '_dr_changed == ' + ('false' if matches else 'true'),
                "lookup('ansible.builtin.file', " + json.dumps(str(fixture / 'state.json'))
                + ') | from_json == _test_expected_state',
            ]}, 'vars': {'_test_expected_state': state}},
            assertion,
        ]
    playbook = root / 'rbac-round-trip.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False, 'tasks': tasks}]))
    command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook, '--check'],
                       environment={'DEPLOYMENT_RUNNER_FIXTURE': str(fixture)}, timeout=120).assert_success()
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()]
    assert len(calls) == len(cases) and all(call[0] == 'get' for call in calls)


def test_platform_policy_schema_rejects_malformed_data_before_io(harness, command_runner):
    root, fixture, config, run = harness
    role = root / 'roles' / ROLE
    schema_task = 'Validate deployment policy schema'
    rule_task = 'Validate deployment resource PolicyRules'
    check_task = 'Validate deployment authorization check schema'
    query_task = 'Require unambiguous deployment policy assertions'
    pair_task = 'Require positive and negative deployment policy assertions'
    cases = [(value, schema_task) for value in (None, False, 0, '', [], {}, {'rules': []}, {'checks': []},
                                               EMPTY_POLICY | {'subjects': []})]
    for field in ('rules', 'checks'):
        cases += [(EXAMPLE_POLICY | {field: value}, schema_task) for value in (None, {}, 'invalid', [])]
    cases += [(EXAMPLE_POLICY | {'checks': [check]}, pair_task) for check in (ALLOW, DENY)]
    cases += [(EXAMPLE_POLICY | {'checks': checks}, query_task)
              for checks in ([ALLOW, ALLOW, DENY], [ALLOW, ALLOW | {'allowed': False}])]
    rules = [None, [], POLICY_RULE | {'nonResourceURLs': ['/healthz']},
             POLICY_RULE | {'subjects': []}, POLICY_RULE | {'manifest': {}}, POLICY_RULE | {'command': 'id'}]
    for field in ('apiGroups', 'resources', 'verbs'):
        rules += [{key: value for key, value in POLICY_RULE.items() if key != field}]
        rules += [POLICY_RULE | {field: value} for value in (None, 'invalid', [], [None], [True], ['*'], ['bad value'])]
    rules += [POLICY_RULE | patch for patch in [
        {'apiGroups': ['*.example.test']}, {'apiGroups': ['bad..group']}, {'apiGroups': ['a' * 64]},
        {'resources': ['pods/*']}, {'resources': ['pods/log/extra']}, {'resources': ['--all']},
        {'verbs': ['bind']}, {'verbs': ['escalate']}, {'verbs': ['get\n']},
        {'verbs': ['create']}, {'verbs': ['deletecollection']},
    ]]
    rules += [POLICY_RULE | {'resourceNames': value} for value in ([], None, 'example', [False], [''], ['bad name'], ['--flag'])]
    cases += [(EXAMPLE_POLICY | {'rules': [rule]}, rule_task) for rule in rules]
    checks = [None, [], ALLOW | {'account': 'other'}, ALLOW | {'identity_namespace': 'other'},
              ALLOW | {'command': 'id'}, ALLOW | {'nonResourceURLs': ['/healthz']}]
    checks += [{key: value for key, value in ALLOW.items() if key != field} for field in ALLOW]
    checks += [ALLOW | {field: None} for field in ALLOW]
    checks += [ALLOW | {'allowed': value} for value in ('true', 1, 0, [], {})]
    checks += [ALLOW | {'resource': value} for value in (
        '--all', 'configmaps --all-namespaces', '/healthz', 'pods/', 'pods..example.test/name', 'pods.*', 'pods/name\n')]
    checks += [ALLOW | {'namespace': value} for value in ('--all', 'bad.name', 'bad namespace', 'a' * 64)]
    checks += [ALLOW | {'verb': value} for value in ('--list', '*', 'get ')]
    checks += [ALLOW | {'subresource': value} for value in ('', None, False, '--all', 'log/status', 'log ')]
    cases += [(EXAMPLE_POLICY | {'checks': [check, DENY]}, check_task) for check in checks]

    # Named authorizer strings are literal RBAC names, not wildcard rule fields.
    named_policy = {
        'rules': [{'apiGroups': ['certificates.k8s.io'], 'resources': ['signers'], 'verbs': ['sign'],
                   'resourceNames': ['example.test/*', 'example.test/signer']}],
        'checks': [ALLOW | {'verb': 'sign', 'resource': 'signers.certificates.k8s.io/example.test/*', 'namespace': ''},
                   DENY | {'verb': 'sign', 'resource': 'signers.certificates.k8s.io/other.test/signer', 'namespace': ''}],
    }
    tasks = [{'ansible.builtin.include_tasks': str(role / 'tasks/validate_policy.yml'),
              'vars': {'_dr': {'platform_policy': named_policy}}}]
    for index, (policy, failure_task) in enumerate(cases):
        tasks.append({'name': f'Invalid policy case {index}', 'block': [
            {'ansible.builtin.include_tasks': str(role / 'tasks/validate_policy.yml'),
             'vars': {'_dr': {'platform_policy': policy}}},
            {'name': 'Reject unexpected policy acceptance', 'ansible.builtin.fail': {'msg': 'Malformed policy was accepted'}},
        ], 'rescue': [{'ansible.builtin.assert': {'that': 'ansible_failed_task.name == ' + json.dumps(failure_task)}}]})
    playbook = root / 'policy-validation.yml'
    playbook.write_text(yaml.safe_dump([{'hosts': 'rke2_servers', 'gather_facts': False, 'tasks': tasks}]))
    result = command_runner.run(['ansible-playbook', '-i', root / 'inventory.yml', playbook], timeout=60).assert_success()
    assert 'changed=0' in result.stdout
    # One real entry rejection binds the policy import to the pre-I/O barrier.
    rejected = run(settings=config | {POLICY: EXAMPLE_POLICY | {'checks': []}}, check=True).assert_failure()
    assert schema_task in rejected.stdout
    for output in (result.stdout, rejected.stdout):
        assert 'Inspect fixed RKE2 manifest ancestors' not in output
        assert 'Inspect bounded controller source' not in output
    assert not (fixture / 'calls.jsonl').exists() and not (fixture / 'state.json').exists()
    assert not list((fixture / 'manifests').iterdir())
