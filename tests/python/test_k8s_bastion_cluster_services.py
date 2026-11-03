from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from ansible_test_helpers import assert_failed_with
from test_k8s_bastion_phase1_safety import admission_preflight_fixture  # noqa: F401


# Exercise the shipped Ansible tasks. Only external CLI/API and systemd I/O are
# doubled; this is not evidence of chart releases or Kubernetes admission.
CLI = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
import yaml
root = Path(os.environ['BASTION_FIXTURE'])
state_file = root / 'state.json'
state = json.loads(state_file.read_text())
args = sys.argv[1:]
tool = Path(sys.argv[0]).name
with (root / 'trace.jsonl').open('a') as stream:
    stream.write(json.dumps([tool, args]) + '\n')
def save():
    state_file.write_text(json.dumps(state))
def key(obj):
    return '/'.join([obj['kind'], obj['metadata'].get('namespace', ''), obj['metadata']['name']])
if tool == 'renderer':
    assert args == ['render-csr-configmap', '--input', str(root / 'policy.yml'), '--namespace', 'bastion-system', '--name', 'bastion-csr-policy']
    print((root / 'projection.yml').read_text())
elif tool == 'helm':
    assert args[:1] == ['template'] and '--skip-tests' in args and '--no-hooks' in args
    assert '--kube-context=fixture-admin' in args and '--namespace=bastion-system' in args
    component = args[1].removeprefix('bastion-')
    values = yaml.safe_load(Path(args[args.index('--values') + 1]).read_text())
    objects = json.loads((root / (component + '-render.json')).read_text())
    deployment = next(o for o in objects if o['kind'] == 'Deployment')
    image = values['image']
    deployment['spec']['template']['spec']['containers'][0]['image'] = image['repository'] + (
        ':' + image['tag'] if component == 'issuer' else '@' + image['digest'])
    if component == 'controller':
        assert values['policy']['revision'] and values['rbac']['signerName'] == 'kubernetes.io/kube-apiserver-client'
    print(yaml.safe_dump_all(objects))
elif tool == 'systemctl':
    if args[0] == 'fixture-set':
        unit, desired, enabled = args[1:]
        before = state['units'].get(unit, {})
        state['units'][unit] = {'active': 'active' if desired == 'started' else 'inactive',
                                'enabled': before.get('enabled', 'static') if enabled == 'keep' else ('enabled' if enabled == 'True' else 'disabled')}
        save()
    else:
        assert args[0] == 'show'
        unit = state['units'][args[1]]
        print('ActiveState=' + unit['active'] + '\nUnitFileState=' + unit['enabled'])
elif tool == 'kubectl':
    assert '--context=fixture-admin' in args and '--request-timeout=30s' in args
    assert any(a.startswith('--kubeconfig=') for a in args)
    args = [a for a in args if not a.startswith(('--context=', '--kubeconfig=', '--request-timeout='))]
    if args[:2] == ['config', 'view']:
        print(json.dumps({'contexts': [{'name': 'fixture-admin'}], 'clusters': [{'cluster': {'server': 'https://api.example.invalid:6443'}}]}))
    elif args == ['get', '--raw=/readyz']:
        print('ok')
    elif args[0] == 'get' and args[1] == 'deployments.apps':
        pass  # Real typed --ignore-not-found emits no JSON when all are absent.
    elif args[0] == 'get':
        desired = json.load(sys.stdin)['items']
        items = [state['objects'][key(o)] for o in desired if key(o) in state['objects']]
        if items:
            print(json.dumps({'items': items}))
    elif args[0] in ['create', 'apply', 'diff']:
        body = json.load(sys.stdin)
        objects = body['items'] if body['kind'] == 'List' else [body]
        if args[0] == 'diff':
            assert '--server-side=true' in args and '--field-manager=platform-config-bastion' in args
            sys.exit(int(any(state['objects'].get(key(o)) != o for o in objects)))
        assert all(v['active'] == 'inactive' for k, v in state['units'].items() if k.startswith(('bastion-csr-approver', 'bastion-csr-cleanup')))
        if args[0] == 'create':
            assert all(key(o) not in state['objects'] for o in objects)
        state['objects'].update({key(o): o for o in objects})
        save()
        print('configured')
    elif 'rollout' in args:
        sys.exit(1 if state.get('fail_rollout') else 0)
    else:
        raise AssertionError(args)
else:
    raise AssertionError(tool)
'''


def obj(kind, name, namespace='bastion-system', **fields):
    api = {'Role': 'rbac.authorization.k8s.io/v1', 'RoleBinding': 'rbac.authorization.k8s.io/v1',
           'ClusterRole': 'rbac.authorization.k8s.io/v1', 'ClusterRoleBinding': 'rbac.authorization.k8s.io/v1',
           'Deployment': 'apps/v1', 'NetworkPolicy': 'networking.k8s.io/v1', 'PodDisruptionBudget': 'policy/v1'}.get(kind, 'v1')
    return {'apiVersion': api, 'kind': kind, 'metadata': {'name': name, **({'namespace': namespace} if namespace else {})}, **fields}


@pytest.fixture
def cluster_fixture(tmp_path, repo_root, command_runner):
    role = repo_root / 'roles/k8s_bastion_access'
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    policy = yaml.safe_load((repo_root / 'tests/fixtures/k8s-bastion-phase1/access-policy.yml').read_text())
    policy['csr']['signerName'] = 'kubernetes.io/kube-apiserver-client'
    (tmp_path / 'policy.yml').write_text(yaml.safe_dump(policy))
    (tmp_path / 'projection.yml').write_text(yaml.safe_dump(obj('ConfigMap', 'bastion-csr-policy', data={
        'policy.yaml': yaml.safe_dump({'apiVersion': 'bastion.csr-policy/v1', 'csr': policy['csr']})})))
    endpoints = [{'cidr': '192.0.2.10/32', 'port': 6443}]
    digest = 'sha256:' + '1' * 64
    issuer_values = {'image': {'repository': 'example.invalid/issuer', 'tag': '0.3.1@' + digest},
                     'bootstrap': {'apiServer': policy['cluster']['server'], 'clusterName': policy['cluster']['name']},
                     'networkPolicy': {'enabled': True, 'allowedIngressNamespaces': [],
                                       'apiServerProxyCIDRs': ['192.0.2.20/32'],
                                       'apiServerCIDRs': ['192.0.2.10/32']}}
    controller_values = {'image': {'repository': 'example.invalid/controller', 'digest': digest},
                         'modes': {mode: {'enabled': mode == 'approver'} for mode in ['approver', 'signer', 'cleanup']},
                         'networkPolicy': {'enabled': True, 'apiServer': {'endpoints': endpoints}}}
    variables = {**defaults, 'role_path': str(role), 'ansible_become': False, 'k8s_bastion_enable_issuer_convergence': True,
                 'k8s_bastion_enable_controller_convergence': True, 'k8s_bastion_enable_controller_cutover': True,
                 'k8s_bastion_enable_csr_timers': False, 'k8s_bastion_policy_src': str(tmp_path / 'policy.yml'),
                 'k8s_bastion_admin_kubeconfig_src': str(tmp_path / 'unused-kubeconfig'),
                 'k8s_bastion_admin_kubeconfig_path': str(tmp_path / 'unused-kubeconfig'),
                 'k8s_bastion_policy_renderer_path': str(tmp_path / 'renderer'), 'k8s_bastion_cluster_context': 'fixture-admin',
                 'k8s_bastion_cluster_api_endpoints': endpoints}
    for component, values in [('issuer', issuer_values), ('controller', controller_values)]:
        chart = tmp_path / (component + '.tgz')
        chart.write_bytes(b'offline CLI fixture, not a deployable chart')
        value_path = tmp_path / (component + '-values.yml')
        value_path.write_text(yaml.safe_dump(values))
        variables.update({f'k8s_bastion_{component}_chart_src': str(chart),
                          f'k8s_bastion_{component}_chart_sha256': hashlib.sha256(chart.read_bytes()).hexdigest(),
                          f'k8s_bastion_{component}_values_src': str(value_path)})
    issuer = [obj(kind, 'bastion-token-issuer') for kind in ['ServiceAccount', 'ConfigMap', 'Service', 'NetworkPolicy', 'PodDisruptionBudget']]
    issuer += [obj('Role', 'capability-k8s-bootstrap-token-issuer', 'kube-system', rules=[{'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['create', 'delete']}]),
               obj('RoleBinding', 'rb-bootstrap-token-issuer-kube-system', 'kube-system',
                   subjects=[{'kind': 'ServiceAccount', 'name': 'bastion-token-issuer', 'namespace': 'bastion-system'}],
                   roleRef={'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': 'capability-k8s-bootstrap-token-issuer'})]
    controller = [obj(kind, 'bastion-csr-approver', ns) for kind, ns in [('ServiceAccount', 'bastion-system'), ('NetworkPolicy', 'bastion-system'), ('ClusterRoleBinding', '')]]
    controller += [obj('ClusterRole', 'bastion-csr-approver', '', rules=[
        {'apiGroups': ['certificates.k8s.io'], 'resources': ['certificatesigningrequests'], 'verbs': ['get', 'list', 'watch']},
        {'apiGroups': ['certificates.k8s.io'], 'resources': ['certificatesigningrequests/approval'], 'verbs': ['update']},
        {'apiGroups': ['certificates.k8s.io'], 'resources': ['signers'], 'resourceNames': ['kubernetes.io/kube-apiserver-client'], 'verbs': ['approve']}])]
    for name, ns in [('bastion-csr-policy-reader', 'bastion-system'), ('bastion-bootstrap-token-reader', 'kube-system'), ('bastion-csr-approver-events', 'default')]:
        controller += [obj('Role', name, ns, rules=[{'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['get']}]),
                       obj('RoleBinding', name + ('-approver' if name.endswith('policy-reader') else ''), ns)]
    for component, objects, name in [('issuer', issuer, 'bastion-token-issuer'), ('controller', controller, 'bastion-csr-approver')]:
        objects.append(obj('Deployment', name, spec={'replicas': 1, 'template': {'spec': {'serviceAccountName': name, 'containers': [
            {'name': component, 'image': 'replaced-by-helm-double', 'env': [{'name': 'CONTROLLER_MODE', 'value': 'approver'}]}]}}}))
        (tmp_path / (component + '-render.json')).write_text(json.dumps(objects))
    for tool in ['kubectl', 'helm', 'renderer', 'systemctl']:
        path = tmp_path / tool
        path.write_text(CLI)
        path.chmod(0o755)
    state_path = tmp_path / 'state.json'
    state_path.write_text(json.dumps({'objects': {}, 'units': {
        f'bastion-csr-{mode}.{kind}': {'active': 'active', 'enabled': 'enabled' if kind == 'timer' else 'static'}
        for mode in ['approver', 'cleanup'] for kind in ['service', 'timer']}}))

    # Keep production systemd order, loops, conditions and state selections;
    # replace only the service-manager I/O and unit-file installation.
    systemd = []
    for task in yaml.safe_load((role / 'tasks/systemd.yml').read_text()):
        if 'ansible.builtin.systemd' not in task:
            continue
        action = task.pop('ansible.builtin.systemd')
        task['ansible.builtin.command'] = {'argv': ['systemctl', 'fixture-set', action['name'], action['state'], action.get('enabled', 'keep')]}
        task['changed_when'] = False
        systemd.append(task)
    (tmp_path / 'systemd.yml').write_text(yaml.safe_dump(systemd))

    class Fixture:
        def issuer_cases(self, cases):
            render_dir = tmp_path / 'component-render'
            render_dir.mkdir()
            tasks = [
                {'ansible.builtin.copy': {'content': '{{ case.objects | to_json }}',
                                         'dest': str(tmp_path / 'issuer-render.json'), 'mode': '0600'}},
                {'ansible.builtin.set_fact': {'admitted': False, 'k8s_bastion_cluster_rendered': []}},
                {'block': [
                    {'ansible.builtin.import_tasks': str(role / 'tasks/cluster_component.yml')},
                    {'ansible.builtin.set_fact': {'admitted': True}},
                ], 'rescue': [{'ansible.builtin.set_fact': {
                    'admitted': False, 'failed_component_task': '{{ ansible_failed_task.name }}'}}]},
                {'ansible.builtin.assert': {'that': ['admitted == case.admitted'],
                                           'fail_msg': 'Unexpected admission for {{ case.name }}'}},
                {'ansible.builtin.assert': {'that': [
                    "failed_component_task == 'Verify rendered issuer Secret authority and image pin'"
                ]}, 'when': 'not admitted'},
            ]
            tasks_path = tmp_path / 'issuer-case.yml'
            tasks_path.write_text(yaml.safe_dump(tasks))
            play = [{'hosts': 'localhost', 'gather_facts': False, 'connection': 'local',
                     'vars': {**variables, 'k8s_bastion_cluster_tmp': {'path': str(render_dir)},
                              'k8s_bastion_cluster_component': {
                                  'name': 'issuer', 'chart': variables['k8s_bastion_issuer_chart_src'],
                                  'sha256': variables['k8s_bastion_issuer_chart_sha256'], 'values': issuer_values}},
                     'environment': {'PATH': f"{tmp_path}:{command_runner.environment['PATH']}",
                                     'BASTION_FIXTURE': str(tmp_path)},
                     'tasks': [{'ansible.builtin.import_tasks': str(role / 'tasks/validate_bootstrap.yml')},
                               {'ansible.builtin.include_tasks': str(tasks_path), 'loop': cases,
                                'loop_control': {'loop_var': 'case', 'label': '{{ case.name }}'}}]}]
            path = tmp_path / 'issuer-play.yml'
            path.write_text(yaml.safe_dump(play))
            return command_runner.run(['ansible-playbook', '-i', 'localhost,', str(path)], timeout=600)

        def preflight_cases(self, cases):
            # Batch the input matrix through the shipped preflight, before any
            # systemd/Helm/API stages. No validator logic is copied into the test.
            inputs = []
            for name, network, admitted in cases:
                path = tmp_path / (name + '-values.yml')
                path.write_text(yaml.safe_dump({**issuer_values, 'networkPolicy': network}))
                inputs.append({'name': name, 'path': str(path), 'admitted': admitted})
            tasks = [
                {'ansible.builtin.set_fact': {'admitted': False}},
                {'block': [
                    {'ansible.builtin.import_tasks': str(role / 'tasks/validate_bootstrap.yml')},
                    {'ansible.builtin.set_fact': {'admitted': True}},
                ], 'rescue': [{'ansible.builtin.set_fact': {
                    'admitted': False, 'failed_preflight_task': '{{ ansible_failed_task.name }}'}}]},
                {'ansible.builtin.assert': {'that': ['admitted == case.admitted'],
                                           'fail_msg': 'Unexpected admission for {{ case.name }}'}},
                {'ansible.builtin.assert': {'that': [
                    "failed_preflight_task in ['Require native issuer network list types before Ansible storage', "
                    "'Validate native issuer network inputs and translated API endpoint addresses']"
                ]}, 'when': 'not admitted'},
            ]
            tasks_path = tmp_path / 'preflight-case.yml'
            tasks_path.write_text(yaml.safe_dump(tasks))
            play = [{'hosts': 'localhost', 'gather_facts': False, 'connection': 'local',
                     'vars': variables,
                     'environment': {'PATH': f"{tmp_path}:{command_runner.environment['PATH']}",
                                     'BASTION_FIXTURE': str(tmp_path)},
                     'tasks': [{'ansible.builtin.include_tasks': str(tasks_path),
                                'loop': inputs, 'loop_control': {'loop_var': 'case', 'label': '{{ case.name }}'},
                                'vars': {'k8s_bastion_issuer_values_src': '{{ case.path }}'}}]}]
            path = tmp_path / 'preflight-play.yml'
            path.write_text(yaml.safe_dump(play))
            return command_runner.run(['ansible-playbook', '-i', 'localhost,', str(path), '--check'], timeout=600)

        def run(self, *, check=False, flags=None):
            play = [{'hosts': 'localhost', 'gather_facts': False, 'connection': 'local',
                     'vars': {**variables, **(flags or {}), 'k8s_bastion_systemd_units_result': {'changed': False}},
                     'environment': {'PATH': f"{tmp_path}:{command_runner.environment['PATH']}", 'BASTION_FIXTURE': str(tmp_path)},
                     'tasks': [
                         {'ansible.builtin.import_tasks': str(role / 'tasks/validate_bootstrap.yml')},
                         {'ansible.builtin.import_tasks': str(tmp_path / 'systemd.yml')},
                         {'ansible.builtin.import_tasks': str(role / 'tasks/cluster_services.yml')}]}]
            path = tmp_path / 'play.yml'
            path.write_text(yaml.safe_dump(play))
            return command_runner.run(['ansible-playbook', '-i', 'localhost,', str(path)] + (['--check'] if check else []), timeout=150)

        def state(self):
            return json.loads(state_path.read_text())

        def write(self, state):
            state_path.write_text(json.dumps(state))

        def trace(self):
            path = tmp_path / 'trace.jsonl'
            return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    return Fixture()


@pytest.mark.parametrize('verbs', [['create', 'delete'], ['create', 'get', 'delete']])
def test_native_issuer_exact_authority_profiles(cluster_fixture, tmp_path, verbs):
    values_path = tmp_path / 'issuer-values.yml'
    values = yaml.safe_load(values_path.read_text())
    values['image']['tag'] = '0.4.0@' + values['image']['tag'].split('@', 1)[1]
    values_path.write_text(yaml.safe_dump(values))
    path = tmp_path / 'issuer-render.json'
    objects = json.loads(path.read_text())
    next(o for o in objects if o['kind'] == 'Role')['rules'][0]['verbs'] = verbs
    path.write_text(json.dumps(objects))
    cluster_fixture.run().assert_success()
    assert cluster_fixture.state()['objects']['Role/kube-system/capability-k8s-bootstrap-token-issuer']['rules'] == [
        {'apiGroups': [''], 'resources': ['secrets'], 'verbs': verbs}]
    replay = cluster_fixture.run().assert_success()
    assert 'changed=0' in replay.stdout


def test_native_issuer_rejects_other_authority_and_identity(cluster_fixture, tmp_path):
    objects = json.loads((tmp_path / 'issuer-render.json').read_text())
    role = next(o for o in objects if o['kind'] == 'Role')
    role['rules'][0]['verbs'] = ['create', 'get', 'delete']
    cases = []
    for index, verbs in enumerate([[], ['get'], ['create', 'get'], ['get', 'delete'],
                                  ['create', 'get', 'delete', 'get'], ['*']] + [
                                      ['create', 'get', 'delete', extra]
                                      for extra in ['list', 'watch', 'update', 'patch', 'deletecollection']]):
        changed = deepcopy(objects)
        next(o for o in changed if o['kind'] == 'Role')['rules'][0]['verbs'] = verbs
        cases.append({'name': f'verbs-{index}', 'objects': changed, 'admitted': False})
    for field, value in [('apiGroups', ['*']), ('resources', ['*']), ('resources', ['secrets', 'configmaps'])]:
        changed = deepcopy(objects)
        next(o for o in changed if o['kind'] == 'Role')['rules'][0][field] = value
        cases.append({'name': f'{field}-{value}', 'objects': changed, 'admitted': False})
    changed = deepcopy(objects)
    next(o for o in changed if o['kind'] == 'Role')['rules'].append(
        {'apiGroups': [''], 'resources': ['secrets'], 'verbs': ['get']})
    cases.append({'name': 'extra-rule', 'objects': changed, 'admitted': False})
    for field, value in [('subjects', []), ('subjects', [{'kind': 'ServiceAccount', 'name': 'other', 'namespace': 'bastion-system'}]),
                         ('subjects', [{'kind': 'ServiceAccount', 'name': 'bastion-token-issuer', 'namespace': 'other'}]),
                         ('roleRef', {'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': 'other'})]:
        changed = deepcopy(objects)
        next(o for o in changed if o['kind'] == 'RoleBinding')[field] = value
        cases.append({'name': f'binding-{len(cases)}', 'objects': changed, 'admitted': False})
    changed = deepcopy(objects)
    next(o for o in changed if o['kind'] == 'Deployment')['spec']['template']['spec']['serviceAccountName'] = 'other'
    cases.append({'name': 'deployment-identity', 'objects': changed, 'admitted': False})
    cluster_fixture.issuer_cases(cases).assert_success()
    assert cluster_fixture.state()['objects'] == {}
    assert not any(args[0] in ['apply', 'create'] for tool, args in cluster_fixture.trace() if tool == 'kubectl')


def test_native_issuer_network_preflight(cluster_fixture):
    network = {'enabled': True, 'allowedIngressNamespaces': [],
               'apiServerProxyCIDRs': [f'192.0.2.{host}/32' for host in range(20, 26)],
               'apiServerCIDRs': ['192.0.2.10/32', '2001:db8::1/128']}
    cases = [('narrow-distinct-lists', network, True),
             ('namespace-default', {k: v for k, v in network.items() if k != 'allowedIngressNamespaces'}, True)]
    for index, namespaces in enumerate([['default'], ['bastion-system'], None, '', '[]', {}, False, [None], set()]):
        cases.append((f'namespace-{index}', {**network, 'allowedIngressNamespaces': namespaces}, False))
    invalid_cidrs = [None, '', '192.0.2.20/32', {}, [], [None], [True], [123], ['invalid'],
                     ['0.0.0.0/0'], ['::/0'], ['192.0.2.21/24'], ['192.0.2.20'],
                     ['192.0.2.0/255.255.255.0'], ['2001:0db8::/32'], ['2001:db8::1/64'], ['fe80::%eth0/64'],
                     {'192.0.2.20/32'}]
    for field in ['apiServerProxyCIDRs', 'apiServerCIDRs']:
        cases.append((field + '-omitted', {k: v for k, v in network.items() if k != field}, False))
        for index, cidrs in enumerate(invalid_cidrs):
            cases.append((f'{field}-{index}', {**network, field: cidrs}, False))
    cluster_fixture.preflight_cases(cases).assert_success()
    assert cluster_fixture.state()['objects'] == {}
    assert not any(tool in ['helm', 'kubectl', 'systemctl'] for tool, _ in cluster_fixture.trace())


@pytest.mark.parametrize('field,value', [('allowedIngressNamespaces', ['default']), ('apiServerProxyCIDRs', ['::/0'])])
def test_native_issuer_network_fails_before_writes(cluster_fixture, tmp_path, field, value):
    path = tmp_path / 'issuer-values.yml'
    values = yaml.safe_load(path.read_text())
    values['networkPolicy'][field] = value
    path.write_text(yaml.safe_dump(values))
    cluster_fixture.run().assert_failure()
    assert cluster_fixture.state()['objects'] == {}
    assert not any(tool in ['helm', 'kubectl', 'systemctl'] for tool, _ in cluster_fixture.trace())


def test_native_cluster_guards_precede_protected_writes(admission_preflight_fixture, cluster_fixture):
    fixture = admission_preflight_fixture
    before = fixture.snapshot()
    result = fixture.run(flags={'k8s_bastion_enable_controller_convergence': True})
    assert_failed_with(result, 'controller convergence and cutover must agree')
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()
    for flags in [{'k8s_bastion_enable_csr_timers': True}, {'k8s_bastion_issuer_chart_sha256': '0' * 64}]:
        cluster_fixture.run(flags=flags).assert_failure()
        assert cluster_fixture.state()['objects'] == {}
        assert not any(tool in ['helm', 'kubectl', 'systemctl'] for tool, _ in cluster_fixture.trace())
    result = cluster_fixture.run(flags={
        'k8s_bastion_enable_automatic_user_bootstrap': True,
        'k8s_bastion_runtime_shared_admin_capability_valid': True,
    })
    assert_failed_with(result, 'requires issuer-credential-v1')
    assert cluster_fixture.state()['objects'] == {}


@pytest.mark.parametrize('controller', [False, True])
def test_native_cluster_fresh_replay_and_owned_drift(cluster_fixture, controller):
    fixture = cluster_fixture
    flags = {'k8s_bastion_enable_controller_convergence': controller,
             'k8s_bastion_enable_controller_cutover': controller}
    fixture.run(check=True, flags=flags).assert_success()
    assert fixture.state()['objects'] == {}
    fixture.run(flags=flags).assert_success()
    state = fixture.state()
    desired = fixture.state()
    psa_labels = {f'pod-security.kubernetes.io/{mode}{suffix}': value
                  for mode in ('enforce', 'audit', 'warn')
                  for suffix, value in (('', 'restricted'), ('-version', 'latest'))}
    namespace = state['objects']['Namespace//bastion-system']
    assert namespace['metadata']['labels'] == {
        'app.kubernetes.io/managed-by': 'platform-config',
        'platform-config.io/bastion-cluster-owner': 'k8s-bastion-access',
        **psa_labels,
    }
    assert [o['metadata']['name'] for o in state['objects'].values() if o['kind'] == 'Namespace'] == ['bastion-system']
    assert all(not any(k.startswith('pod-security.kubernetes.io/') for k in o['metadata']['labels'])
               for o in state['objects'].values() if o['kind'] != 'Namespace')
    bootstrap = state['objects']['ClusterRole//bastion-bootstrap-csr-client']
    assert bootstrap['rules'][0]['verbs'] == ['create', 'get']
    assert state['objects']['ClusterRoleBinding//bastion-bootstrap-csr-client']['subjects'][0]['name'] == 'system:bootstrappers:platform-users'
    assert state['objects']['ServiceAccount/bastion-system/bastion-bootstrap-client']['automountServiceAccountToken'] is False
    assert state['objects']['Role/bastion-system/bastion-bootstrap-client']['rules'] == [{
        'apiGroups': [''], 'resources': ['services/proxy'],
        'resourceNames': ['bastion-token-issuer:http'], 'verbs': ['get', 'create'],
    }]
    binding = state['objects']['RoleBinding/bastion-system/bastion-bootstrap-client']
    assert binding['subjects'] == [{
        'kind': 'ServiceAccount', 'name': 'bastion-bootstrap-client', 'namespace': 'bastion-system',
    }]
    assert binding['roleRef'] == {
        'apiGroup': 'rbac.authorization.k8s.io', 'kind': 'Role', 'name': 'bastion-bootstrap-client',
    }
    assert not any(o['kind'] == 'Secret' for o in state['objects'].values())
    before = len(fixture.trace())
    replay = fixture.run(flags=flags).assert_success()
    assert 'changed=0' in replay.stdout
    assert fixture.state() == state
    assert not any('apply' in args or 'create' in args for tool, args in fixture.trace()[before:] if tool == 'kubectl')
    state['objects']['Role/kube-system/capability-k8s-bootstrap-token-issuer']['rules'][0]['verbs'].append('list')
    namespace['metadata']['labels']['pod-security.kubernetes.io/enforce'] = 'baseline'
    del namespace['metadata']['labels']['pod-security.kubernetes.io/warn-version']
    fixture.write(state)
    fixture.run(check=True, flags=flags).assert_success()
    assert fixture.state() == state
    fixture.run(flags=flags).assert_success()
    assert fixture.state() == desired  # Label repair must not change workload inputs or rollout hashes.


def test_foreign_collision_and_failed_cutover_keep_legacy_off(cluster_fixture, repo_root):
    fixture = cluster_fixture
    state = fixture.state()
    foreign = obj('Namespace', 'bastion-system', '')
    state['objects']['Namespace//bastion-system'] = foreign
    fixture.write(state)
    result = fixture.run()
    assert_failed_with(result, 'Refuse foreign or terminating bastion resource collisions')
    assert fixture.state()['objects'] == state['objects']
    state = fixture.state()
    state['objects'] = {}
    state['fail_rollout'] = True
    fixture.write(state)
    result = fixture.run()
    assert_failed_with(result, 'Wait for the desired bastion workloads')
    assert fixture.state()['objects']
    units = fixture.state()['units']
    assert all(v['active'] == 'inactive' for k, v in units.items() if k.startswith('bastion-csr-'))
    assert all(v['enabled'] == 'disabled' for k, v in units.items() if k.startswith('bastion-csr-') and k.endswith('.timer'))
    trace = fixture.trace()
    csr_stops = [(args[2], args[3]) for tool, args in trace if tool == 'systemctl' and args[0] == 'fixture-set' and args[1].startswith('bastion-csr-')]
    assert all(desired == 'stopped' for desired, _ in csr_stops)
    stopped = [args[1] for tool, args in trace if tool == 'systemctl' and args[0] == 'fixture-set' and args[1].startswith('bastion-csr-')]
    assert stopped[:4] == ['bastion-csr-approver.timer', 'bastion-csr-cleanup.timer',
                           'bastion-csr-approver.service', 'bastion-csr-cleanup.service']
    stages = [task['ansible.builtin.import_tasks'] for task in yaml.safe_load(
        (repo_root / 'roles/k8s_bastion_access/tasks/main.yml').read_text())]
    assert stages.index('systemd.yml') < stages.index('cluster_services.yml') < stages.index('users.yml')
