"""Native CEL is live-qualified by the role, not by the protocol double here."""
from __future__ import annotations

import json

import pytest
import yaml

from test_rke2_gitlab_deployment_runners import (  # noqa: F401
    APPS_EXTRA_IMAGES, EXTRA_IMAGES, PREFIX, ROLE, harness, image_allowlists,
)


@pytest.fixture
def admission(harness, command_runner, request):
    root, fixture, config, run = harness
    selection = getattr(request, 'param', {})
    if 'images' in selection:
        config[PREFIX + 'platform_additional_job_images'] = selection['images']
    if 'apps_images' in selection:
        config[PREFIX + 'apps_additional_job_images'] = selection['apps_images']
    probe_profile = selection.get('profile', 'apps')
    probe_runner = next(item for item in config[ROLE] if item['profile'] == probe_profile)
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    dr = {k.removeprefix(PREFIX): v for k, v in (defaults | config).items() if k.startswith(PREFIX)}
    play = [{'hosts': 'localhost', 'gather_facts': False, 'connection': 'local',
             'vars': {'_dr': dr, '_dr_instances': config[ROLE], '_dr_job_images': image_allowlists(dr)}, 'tasks': [
                 {'ansible.builtin.copy': {
                     'content': '{{ lookup("ansible.builtin.template", ' + json.dumps(str(role / 'templates/resources.yaml.j2')) + ') }}',
                     'dest': str(root / 'objects.yml'), 'mode': '0600',
                 }},
                 {'ansible.builtin.copy': {
                     'content': '{{ lookup("ansible.builtin.template", ' + json.dumps(str(role / 'templates/admission-probes.yaml.j2')) + ') }}',
                     'dest': str(root / 'probes.yml'), 'mode': '0600',
                 }, 'vars': {'_dr_runner': probe_runner, '_dr_release': 'rke2-gitlab-' + probe_profile}},
             ]}]
    path = root / 'render-admission.yml'
    path.write_text(yaml.safe_dump(play))
    command_runner.run(['ansible-playbook', '-i', 'localhost,', path]).assert_success()
    objects = list(yaml.safe_load_all((root / 'objects.yml').read_text()))
    state = {}
    for obj in objects:
        if obj['kind'] in ('Secret', 'HelmChart'):
            continue
        obj['metadata'].update(uid='fixture-' + obj['metadata']['name'], resourceVersion='1')
        if obj['kind'] == 'ValidatingAdmissionPolicy':
            obj['metadata']['generation'] = 1
            obj['status'] = {'observedGeneration': 1, 'typeChecking': {}}
        key = '/'.join((obj['kind'].lower(), obj['metadata'].get('namespace', ''), obj['metadata']['name']))
        state[key] = obj
    (fixture / 'state.json').write_text(json.dumps(state))
    settings = config | {
        '_dr': dr, '_dr_instances': config[ROLE], '_dr_objects': list(yaml.safe_load_all((root / 'objects.yml').read_text())),
        '_dr_job_images': image_allowlists(dr),
        '_dr_kubectl': [str(fixture / 'kubectl'), '--request-timeout=30s'],
        '_dr_job_pods': {'apps': [], 'platform': []},
    }
    probes = yaml.safe_load((root / 'probes.yml').read_text())
    return fixture, state, settings, probes, run


@pytest.mark.parametrize('admission', [
    {}, {'images': [], 'apps_images': []},
    {'images': EXTRA_IMAGES, 'profile': 'platform'}, {'images': EXTRA_IMAGES, 'profile': 'apps'},
    {'apps_images': APPS_EXTRA_IMAGES}, {'apps_images': APPS_EXTRA_IMAGES, 'profile': 'platform'},
    {'images': EXTRA_IMAGES, 'apps_images': APPS_EXTRA_IMAGES},
    {'images': EXTRA_IMAGES, 'apps_images': EXTRA_IMAGES[:1]},
], indirect=True, ids=['omitted', 'empty', 'platform-extra', 'platform-extra-denied-on-apps',
                       'apps-extra', 'apps-extra-denied-on-platform', 'both-profiles', 'shared-extra'])
def test_fixed_native_policy_render_contract_and_probe_cases(admission):
    _, state, settings, probes, _ = admission
    dr = settings['_dr']
    policies = [obj for obj in state.values() if obj['kind'] == 'NetworkPolicy']
    assert len(policies) == 4
    for policy in policies:
        assert 'ingress' not in policy['spec']
        assert policy['spec']['policyTypes'] == ['Ingress', 'Egress']
    for profile in ('apps', 'platform'):
        namespace = state[f'namespace//{profile}-jobs']
        for mode in ('enforce', 'audit', 'warn'):
            assert namespace['metadata']['labels']['pod-security.kubernetes.io/' + mode] == 'baseline'
            assert namespace['metadata']['labels']['pod-security.kubernetes.io/' + mode + '-version'] == 'v1.35'
        name = 'rke2-gitlab-' + profile + '-job-pods'
        policy = state['validatingadmissionpolicy//' + name]
        binding = state['validatingadmissionpolicybinding//' + name]
        selector = {'matchLabels': {'kubernetes.io/metadata.name': profile + '-jobs'}}
        assert policy['apiVersion'] == binding['apiVersion'] == 'admissionregistration.k8s.io/v1'
        assert policy['spec']['failurePolicy'] == 'Fail'
        assert policy['spec']['matchConstraints'] == {
            'matchPolicy': 'Exact', 'namespaceSelector': selector, 'objectSelector': {},
            'resourceRules': [{'apiGroups': [''], 'apiVersions': ['v1'], 'operations': ['CREATE', 'UPDATE'],
                               'resources': ['pods', 'pods/ephemeralcontainers'], 'scope': 'Namespaced'}],
        }
        assert binding['spec'] == {
            'policyName': name, 'validationActions': ['Deny'],
            'matchResources': {'matchPolicy': 'Exact', 'namespaceSelector': selector, 'objectSelector': {}},
        }
        expressions = [v['expression'] for v in policy['spec']['validations']]
        images = settings['_dr_job_images'][profile]
        build_check = ('c.image == ' + json.dumps(dr['job_image']) if len(images) == 1
                       else 'c.image in ' + json.dumps(images))
        assert expressions == [
            f'object.spec.serviceAccountName == "rke2-gitlab-{profile}-job"',
            'object.spec.containers.size() == 2 && '
            f"object.spec.containers.exists(c, c.name == 'build' && {build_check}) && "
            f"object.spec.containers.exists(c, c.name == 'helper' && c.image == {json.dumps(dr['helper_image'])})",
            '!has(object.spec.initContainers) || (object.spec.initContainers.size() <= 1 && '
            "object.spec.initContainers.all(c, c.name == 'init-permissions' && "
            f"c.image == {json.dumps(dr['helper_image'])} && !has(c.restartPolicy)))",
            '!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.size() == 0',
        ]
        assert all(v['reason'] == 'Forbidden' for v in policy['spec']['validations'])
        assert policy['metadata']['labels']['app.kubernetes.io/component'] == profile
        assert binding['metadata']['labels'] == policy['metadata']['labels']
    cases = {probe['name']: probe for probe in probes}
    extra_images = list(dict.fromkeys(dr.get('apps_additional_job_images', [])
                                     + dr.get('platform_additional_job_images', [])))
    extra_names = {'additional-image-' + str(i) for i in range(len(extra_images))}
    assert set(cases) == {'valid-no-init', 'valid-init-permissions', 'wrong-account', 'missing-helper', 'service',
                          'unpinned-build', 'unpinned-helper', 'other-init', 'unpinned-init', 'sidecar-init'} | (
                              extra_names | {'unapproved-build'} if extra_names else set())
    for index, image in enumerate(extra_images):
        probe = cases['additional-image-' + str(index)]
        profile = probe['pod']['metadata']['namespace'].removesuffix('-jobs')
        assert probe['pod']['spec']['containers'][0]['image'] == image
        assert probe['message'] == ('' if image in settings['_dr_job_images'][profile]
                                   else 'require only pinned build and helper')
    if extra_names:
        assert cases['unapproved-build']['message'] == 'require only pinned build and helper'
        for images in settings['_dr_job_images'].values():
            assert cases['unapproved-build']['pod']['spec']['containers'][0]['image'] not in images
    assert cases['valid-no-init']['message'] == cases['valid-init-permissions']['message'] == ''
    assert cases['wrong-account']['pod']['spec']['serviceAccountName'] == 'default'
    assert len(cases['service']['pod']['spec']['containers']) == 3
    assert cases['service']['pod']['spec']['containers'][2]['image'] == dr['helper_image']
    assert '@' not in cases['unpinned-build']['pod']['spec']['containers'][0]['image']
    assert '@' not in cases['unpinned-helper']['pod']['spec']['containers'][1]['image']
    assert cases['other-init']['pod']['spec']['initContainers'][0]['name'] == 'init-build-uid-gid-collector'
    assert cases['sidecar-init']['pod']['spec']['initContainers'][0]['restartPolicy'] == 'Always'


@pytest.mark.parametrize('failure', ['admission-off', 'admission-unrelated-denial', 'admission-warning', 'scope-drift'])
def test_read_only_admission_proof_fails_closed(admission, failure):
    fixture, state, settings, _, run = admission
    if failure == 'scope-drift':
        state['validatingadmissionpolicybinding//rke2-gitlab-apps-job-pods']['spec']['validationActions'] = ['Warn']
        (fixture / 'state.json').write_text(json.dumps(state))
    else:
        (fixture / failure).touch()
    before = (fixture / 'state.json').read_bytes()
    run(tasks_from='admission', settings=settings, check=True).assert_failure()
    assert (fixture / 'state.json').read_bytes() == before
    assert not list((fixture / 'manifests').iterdir())
    assert all('get' in call or '--dry-run=server' in call
               for call in map(json.loads, (fixture / 'calls.jsonl').read_text().splitlines()))


@pytest.mark.parametrize('admission', [
    {'images': EXTRA_IMAGES, 'profile': 'platform'}, {'apps_images': APPS_EXTRA_IMAGES},
    {'images': EXTRA_IMAGES, 'apps_images': EXTRA_IMAGES[:1] + APPS_EXTRA_IMAGES},
], indirect=True, ids=['platform-extra', 'apps-extra', 'both-profiles-with-shared-extra'])
def test_additional_images_read_only_admission_proof(admission):
    fixture, _, settings, _, run = admission
    before = (fixture / 'state.json').read_bytes()
    run(tasks_from='admission', settings=settings, check=True).assert_success()
    assert (fixture / 'state.json').read_bytes() == before
    assert not list((fixture / 'manifests').iterdir())
    probes = list(map(json.loads, (fixture / 'dry-runs.jsonl').read_text().splitlines()))
    extra_images = set(settings['_dr'].get('apps_additional_job_images', [])
                       + settings['_dr'].get('platform_additional_job_images', []))
    for profile in ('apps', 'platform'):
        build_images = {pod['spec']['containers'][0]['image'] for pod in probes
                        if pod['metadata']['namespace'] == profile + '-jobs'}
        assert extra_images <= build_images
    assert all('get' in call or '--dry-run=server' in call
               for call in map(json.loads, (fixture / 'calls.jsonl').read_text().splitlines()))


def test_failed_admission_gate_blocks_full_role_publication(admission):
    fixture, _, settings, _, run = admission
    (fixture / 'admission-off').touch()
    run(settings={k: v for k, v in settings.items() if not k.startswith('_')}).assert_failure()
    # Real convergence reached the native gate after reconciling its prerequisites,
    # but neither manager source may be published when rejection is unproved.
    calls = list(map(json.loads, (fixture / 'calls.jsonl').read_text().splitlines()))
    assert any('--dry-run=server' in call for call in calls)
    assert not list((fixture / 'manifests').iterdir())
    state = json.loads((fixture / 'state.json').read_text())
    assert len([v for v in state.values() if v['kind'] == 'ValidatingAdmissionPolicyBinding']) == 2


@pytest.mark.parametrize('admission,probe_name', [({}, 'service'),
                                                 ({'images': EXTRA_IMAGES}, 'additional-image-0'),
                                                 ({'apps_images': APPS_EXTRA_IMAGES, 'profile': 'platform'},
                                                  'additional-image-0'),
                                                 ({'images': EXTRA_IMAGES, 'profile': 'platform'}, 'unapproved-build')],
                         indirect=['admission'], ids=['service', 'platform-extra-on-apps', 'apps-extra-on-platform',
                                                     'platform-unapproved'])
def test_existing_incompatible_job_pod_is_rejected_before_any_write(admission, probe_name):
    fixture, state, settings, probes, run = admission
    pod = next(p['pod'] for p in probes if p['name'] == probe_name)
    pod['metadata'].update(name='old-incompatible-job', uid='old-uid', resourceVersion='1')
    state['pod/' + pod['metadata']['namespace'] + '/old-incompatible-job'] = pod
    (fixture / 'state.json').write_text(json.dumps(state))
    before = (fixture / 'state.json').read_bytes()
    run(settings={k: v for k, v in settings.items() if not k.startswith('_')}, check=True).assert_failure()
    assert (fixture / 'state.json').read_bytes() == before
    assert not list((fixture / 'manifests').iterdir())
    assert all('get' in call for call in map(json.loads, (fixture / 'calls.jsonl').read_text().splitlines()))
