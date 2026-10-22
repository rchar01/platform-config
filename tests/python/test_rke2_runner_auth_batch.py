"""Offline native-child boundaries for the batched authorization command."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time

import pytest
import yaml

from test_rke2_gitlab_deployment_runners import (  # noqa: F401
    PREFIX, ROLE, harness, image_allowlists,
)


CREDENTIAL = 'synthetic-sensitive-output-sentinel'


@pytest.fixture
def auth(repo_root):
    path = repo_root / 'roles' / ROLE / 'files/authorization-probes.py'
    spec = importlib.util.spec_from_file_location('runner_auth_batch', path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def probe(resource='pods/example-job', *, allowed=True, **patch):
    return {'identity_namespace': 'apps-managers', 'account': 'rke2-gitlab-apps',
            'verb': 'get', 'resource': resource, 'namespace': 'apps-jobs',
            'allowed': allowed} | patch


@pytest.fixture
def native(tmp_path):
    """A real executable: record argv/stdin and emit arbitrary native bytes."""
    executable = tmp_path / 'kubectl'
    executable.write_text(f'#!{sys.executable}\n' + '''import json
import os
import sys
import time
from pathlib import Path

root = Path(__file__).parent
args = sys.argv[1:]
# Concurrent native probes must fail this fixture rather than silently pass.
lock = root / 'native-active'
os.close(os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
with (root / 'calls.jsonl').open('a') as stream:
    stream.write(json.dumps({'argv': args, 'stdin': sys.stdin.buffer.read().hex(),
                             'pid': os.getpid()}) + '\\n')
response = json.loads((root / 'responses.json').read_text())[args[6]]
sys.stdout.buffer.write(bytes.fromhex(response['stdout']))
sys.stdout.buffer.flush()
sys.stderr.write(response['stderr'])
sys.stderr.flush()
time.sleep(response.get('sleep', 0))
lock.unlink()
sys.exit(response['rc'])
''')
    executable.chmod(0o755)
    prefix = [str(executable), '--kubeconfig', str(tmp_path / 'kubeconfig'), '--request-timeout=30s']
    # The child must never read or disclose even synthetic kubeconfig contents.
    (tmp_path / 'kubeconfig').write_text(CREDENTIAL)

    def configure(responses):
        (tmp_path / 'responses.json').write_text(json.dumps({
            resource: {'rc': rc, 'stdout': stdout.hex(), 'stderr': CREDENTIAL, **extra}
            for resource, rc, stdout, extra in responses
        }))

    def calls():
        path = tmp_path / 'calls.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    return prefix, configure, calls


def invoke(auth, payload, test_environment):
    result = subprocess.run([sys.executable, auth.__file__], input=json.dumps(payload).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=test_environment, timeout=5, check=False)
    assert CREDENTIAL.encode() not in result.stdout + result.stderr
    assert result.stderr == b''
    return result, json.loads(result.stdout)


def test_native_success_preserves_argv_groups_and_rc_stdout_semantics(auth, native, test_environment):
    prefix, configure, calls = native
    probes = [
        probe('pods/manager-check', subresource='log'),
        probe('secrets/denied', allowed=False, identity_namespace='apps-jobs', account='rke2-gitlab-apps-job'),
        probe('namespaces/denied', allowed=False, namespace='', identity_namespace='platform-managers',
              account='rke2-gitlab-platform'),
        probe('customresourcedefinitions.apiextensions.k8s.io/example.acceptance.test', namespace='',
              identity_namespace='platform-jobs', account='rke2-gitlab-platform-job'),
    ]
    # In particular, rc=0/no and rc=1/yes remain accepted when stdout matches.
    configure([(p['resource'], rc, answer, {'sleep': 0.01}) for p, rc, answer in zip(
        probes, [0, 1, 0, 1], [b'yes\n', b'no\n', b' no \n', b'\tyes\r\n'])])
    result, summary = invoke(auth, {'kubectl': prefix, 'probes': probes}, test_environment)
    assert result.returncode == 0
    assert summary == {'complete': True, 'checked': 4}
    recorded = calls()
    assert [call['argv'] for call in recorded] == [prefix[1:] + args for args in [
        ['auth', 'can-i', 'get', 'pods/manager-check',
         '--as=system:serviceaccount:apps-managers:rke2-gitlab-apps',
         '--as-group=system:serviceaccounts', '--as-group=system:serviceaccounts:apps-managers',
         '--as-group=system:authenticated', '-n', 'apps-jobs', '--subresource=log'],
        ['auth', 'can-i', 'get', 'secrets/denied',
         '--as=system:serviceaccount:apps-jobs:rke2-gitlab-apps-job',
         '--as-group=system:serviceaccounts', '--as-group=system:serviceaccounts:apps-jobs',
         '--as-group=system:authenticated', '-n', 'apps-jobs'],
        ['auth', 'can-i', 'get', 'namespaces/denied',
         '--as=system:serviceaccount:platform-managers:rke2-gitlab-platform',
         '--as-group=system:serviceaccounts', '--as-group=system:serviceaccounts:platform-managers',
         '--as-group=system:authenticated'],
        ['auth', 'can-i', 'get', 'customresourcedefinitions.apiextensions.k8s.io/example.acceptance.test',
         '--as=system:serviceaccount:platform-jobs:rke2-gitlab-platform-job',
         '--as-group=system:serviceaccounts', '--as-group=system:serviceaccounts:platform-jobs',
         '--as-group=system:authenticated'],
    ]]
    assert all(call['stdin'] == '' for call in recorded)
    assert len({call['pid'] for call in recorded}) == 4


def test_native_failures_stop_at_exact_index_without_disclosing_output(auth, native, test_environment):
    prefix, configure, calls = native
    cases = [
        (2, b'no', False, 'command-error'),
        (2, b'yes', True, 'command-error'),
        (17, b'yes', False, 'command-error'),
        (0, b'yes', False, 'unexpected-authorization'),
        (1, b'no', True, 'unexpected-authorization'),
    ] + [(0, output, True, 'unexpected-authorization') for output in (
        b'', b'YES', b'yes\nno', b'{"allowed":true}', b'yes\xff', CREDENTIAL.encode(),
    )]
    for rc, stdout, allowed, reason in cases:
        probes = [probe('pods/before'), probe('pods/failure', allowed=allowed), probe('pods/after')]
        configure([('pods/before', 0, b'yes', {}), ('pods/failure', rc, stdout, {}),
                   ('pods/after', 0, b'yes', {})])
        before = len(calls())
        result, summary = invoke(auth, {'kubectl': prefix, 'probes': probes}, test_environment)
        assert result.returncode == 1
        assert summary == {'complete': False, 'checked': 1, 'failed_index': 1,
                           'reason': reason, 'probe': probes[1]}
        assert [call['argv'][6] for call in calls()[before:]] == ['pods/before', 'pods/failure']


def test_entire_matrix_is_validated_before_any_native_child(auth, native, test_environment):
    prefix, _, calls = native
    valid = probe()
    bad_probes = [valid | patch for patch in (
        {'unknown': 'field'}, {'allowed': 1}, {'allowed': 'false'}, {'verb': '--help'},
        {'verb': 'get pods'}, {'namespace': '--all-namespaces'}, {'namespace': 'bad/name'},
        {'identity_namespace': '--namespace=default'}, {'account': '--as=admin'},
        {'resource': '--token=' + CREDENTIAL}, {'subresource': '--help'},
    )] + [{key: value for key, value in valid.items() if key != 'allowed'}]
    # Late errors must not run even the first valid probe. Batch through the real validator.
    for bad in bad_probes:
        payload = {'kubectl': prefix, 'probes': [valid, valid, bad]}
        with pytest.raises(ValueError, match='^invalid-probe$'):
            auth.inspect(payload)
    result, summary = invoke(auth, {'kubectl': prefix, 'probes': [valid, bad_probes[-1]]}, test_environment)
    assert result.returncode == 1
    assert summary == {'complete': False, 'checked': 0, 'reason': 'invalid-input'}
    assert calls() == []


def test_invalid_command_envelopes_never_start_a_child(auth, native):
    prefix, _, calls = native
    for payload in (
        None, [], {}, {'kubectl': prefix, 'probes': []},
        {'kubectl': prefix, 'probes': [probe()], 'extra': True},
        *({'kubectl': command, 'probes': [probe()]} for command in (
            prefix[:1], ['kubectl', *prefix[1:]], [prefix[0], '--token', *prefix[2:]],
            [*prefix[:2], 'relative-kubeconfig', prefix[3]],
            [*prefix[:3], '--request-timeout=0'], [prefix[0] + '\0', *prefix[1:]],
        )),
    ):
        with pytest.raises(ValueError, match='^invalid-input$'):
            auth.inspect(payload)
    assert calls() == []


def test_timeout_and_unavailable_commands_have_bounded_sanitized_diagnostics(auth, native):
    prefix, _, calls = native
    probes = [probe('pods/before'), probe('pods/failure'), probe('pods/after')]
    for reason in ('command-timeout', 'command-unavailable'):
        invoked = []

        def run(argv, **kwargs):
            invoked.append(argv)
            assert kwargs == {'stdin': subprocess.DEVNULL, 'stdout': subprocess.PIPE,
                              'stderr': subprocess.DEVNULL, 'timeout': 35, 'check': False}
            if len(invoked) == 1:
                return subprocess.CompletedProcess(argv, 0, b'yes')
            if reason == 'command-timeout':
                raise subprocess.TimeoutExpired(argv, 35, output=CREDENTIAL.encode(), stderr=CREDENTIAL.encode())
            raise OSError(CREDENTIAL)

        summary = auth.inspect({'kubectl': prefix, 'probes': probes}, run=run)
        assert summary == {'complete': False, 'checked': 1, 'failed_index': 1,
                           'reason': reason, 'probe': probes[1]}
        assert len(invoked) == 2
        assert CREDENTIAL not in json.dumps(summary)
    assert calls() == []


def test_real_timeout_kills_and_reaps_native_child(auth, native):
    prefix, configure, calls = native
    configure([('pods/sleeper', 0, CREDENTIAL.encode(), {'sleep': 60})])
    timeout_seen = []

    def shortened_run(argv, **kwargs):
        timeout_seen.append(kwargs.pop('timeout'))
        return subprocess.run(argv, timeout=0.2, **kwargs)

    started = time.monotonic()
    summary = auth.inspect({'kubectl': prefix, 'probes': [probe('pods/sleeper'), probe('pods/after')]},
                           run=shortened_run)
    assert time.monotonic() - started < 5
    assert timeout_seen == [35]
    assert summary == {'complete': False, 'checked': 0, 'failed_index': 0,
                       'reason': 'command-timeout', 'probe': probe('pods/sleeper')}
    recorded = calls()
    assert len(recorded) == 1
    pid = recorded[0]['pid']
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)
    assert CREDENTIAL not in json.dumps(summary)


def test_check_mode_runs_one_production_command_for_all_118_baseline_probes(harness):
    root, fixture, config, run = harness
    role = root / 'roles' / ROLE
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    dr = {key.removeprefix(PREFIX): value for key, value in (defaults | config).items()
          if key.startswith(PREFIX)}
    verify = yaml.safe_load((role / 'tasks/verify.yml').read_text())
    build = next(task for task in verify if task['name'] == 'Build positive and negative effective authorization probes')
    command = next(task for task in verify if task['name'] ==
                   'Inspect effective manager and job authorization including inherited groups')
    # Fixture provisioning only; no convergence or policy-validation lifecycle.
    seed = """{% set state = {} %}
{% for obj in lookup('ansible.builtin.template', 'resources.yaml.j2') | from_yaml_all %}
{% set key = obj.kind | lower ~ '/' ~ obj.metadata.namespace | default('') ~ '/' ~ obj.metadata.name %}
{% set _ = state.update({key: obj}) %}
{% endfor %}{{ state | to_json }}"""
    tasks = [
        {'name': 'Seed offline API state', 'ansible.builtin.copy': {
            'content': seed, 'dest': str(fixture / 'state.json'), 'mode': '0600'},
         'check_mode': False, 'changed_when': False},
        {'ansible.builtin.slurp': {'src': str(fixture / 'state.json')}, 'register': '_batch_before'},
        build, command | {'register': '_batch_result'},
        {'ansible.builtin.slurp': {'src': str(fixture / 'state.json')}, 'register': '_batch_after'},
        {'ansible.builtin.assert': {'that': [
            'ansible_check_mode', '_dr_probes | length == 118',
            "(_batch_result.stdout | from_json) == {'complete': true, 'checked': 118}",
            'not _batch_result.changed', "'results' not in _batch_result",
            '_batch_result.cmd | length == 3', "_batch_result.cmd[1] == '-c'",
            "_batch_result.cmd[2] == lookup('ansible.builtin.file', role_path ~ '/files/authorization-probes.py')",
            '_batch_before.content == _batch_after.content',
        ]}},
    ]
    (role / 'tasks/auth_batch_test.yml').write_text(yaml.safe_dump(tasks))
    settings = {'_dr': dr, '_dr_instances': config[ROLE], '_dr_job_images': image_allowlists(dr),
                '_dr_kubectl': [str(fixture / 'kubectl'), '--kubeconfig', '/synthetic/kubeconfig',
                                '--request-timeout=30s']}
    result = run(check=True, tasks_from='auth_batch_test', settings=settings, timeout=45).assert_success()
    assert 'changed=0' in result.stdout
    assert result.stdout.count('TASK [' + ROLE + ' : ' + command['name'] + ']') == 1
    calls = [json.loads(line) for line in (fixture / 'calls.jsonl').read_text().splitlines()]
    assert len(calls) == 118
    assert all(call[:5] == ['--kubeconfig', '/synthetic/kubeconfig', '--request-timeout=30s',
                            'auth', 'can-i'] for call in calls)
    assert not list((fixture / 'manifests').iterdir())
    assert 'glrt-synthetic' not in result.stdout + result.stderr
