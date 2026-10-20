"""Execute the rendered interactive profile with disposable user credentials."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shlex
import sys

from ansible.plugins.filter.core import to_bool
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import jinja2
import pytest
import yaml


# The toolbox deliberately has no kubectl/jq/yq. Double their read-only I/O;
# Bash, base64, OpenSSL and date still execute the shipped profile's real branches.
# The state double supplies protocol responses, never reimplements key/date checks.
CLI = r'''
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
tool = Path(sys.argv[0]).name
if tool == 'kubectl':
    if args == ['completion', 'bash']:
        sys.exit(0)
    assert args[:4] == ['config', 'view', '--raw', '--kubeconfig']
    assert Path(args[4]).parent == Path(os.environ['FIXTURE_KUBE_DIR'])
    assert args[5:] == ['-o', 'json']
    print(Path(args[4]).read_text())
elif tool == 'jq':
    query = args[-1]
    if args[0] == '-n':
        # Serialization used by the actual runtime inspector's json_out.
        values = {}
        for index in range(1, len(args) - 1, 3):
            flag, name, value = args[index:index + 3]
            assert flag in ('--arg', '--argjson')
            values[name] = json.loads(value) if flag == '--argjson' else value
        print(json.dumps(values))
        sys.exit(0)
    value = json.load(sys.stdin)
    if args[0] == '-e':
        assert query.startswith('(.credentialSource == "embedded"')
        valid = (value['credentialSource'] in ('embedded', 'files', 'mixed')
                 and isinstance(value['certFile'], str) and isinstance(value['keyFile'], str))
        sys.exit(0 if valid else 1)
    if query == '.["current-context"] // ""':
        print(value.get('current-context', ''))
    elif query in ('.status // ""', '.certFile', '.keyFile', '.credentialSource'):
        print(value.get(query.split()[0][1:], ''))
    else:
        assert args[:2] == ['-r', '--arg']
        collection = {'ctx': 'contexts', 'user': 'users', 'cluster': 'clusters'}[args[2]]
        entry = next((v[collection[:-1]] for v in value[collection] if v['name'] == args[3]), {})
        field = query.split(' | ')[-1].split(' // ')[0]
        field = field.removeprefix('.' + collection[:-1]).strip('.[]"')
        assert field in ('user', 'cluster', 'namespace', 'server', 'client-certificate-data', 'client-certificate')
        print(entry.get(field, 'default' if field == 'namespace' else ''))
elif tool == 'yq':
    assert args[0] == '-r'
    if args[1] == '.cluster.name // ""':
        print('fixture')
    else:
        assert args[1] == '.csr.renewal.thresholdSeconds // 900'
        print(os.environ.get('FIXTURE_THRESHOLD', '900'))
elif tool == 'id':
    assert args in (['-nG'], ['-un'])
    print(os.environ['FIXTURE_GROUPS'] if args == ['-nG'] else 'fixture-user')
elif tool == 'bastion-kube-state':
    assert args == []
    assert os.environ['POLICY_FILE'] == os.environ['FIXTURE_POLICY']
    parent = Path('/proc/' + str(os.getppid()) + '/cmdline').read_bytes().split(b'\0')
    assert Path(os.fsdecode(parent[0])).name == 'timeout'
    assert parent[1:3] == [b'--kill-after=1s', b'15s']
    with Path(os.environ['FIXTURE_STATE_CALLS']).open('a') as stream:
        stream.write('state\n')
    print(Path(os.environ['FIXTURE_STATE_REPLY']).read_text())
    sys.exit(int(os.environ['FIXTURE_STATE_EXIT']))
elif tool == 'bastion-login-bootstrap':
    assert args == ['--quiet']
    with Path(os.environ['FIXTURE_BOOTSTRAP_CALLS']).open('a') as stream:
        stream.write('login\n')
elif tool == 'bastion-version':
    print('fixture')
else:
    raise AssertionError(tool)
'''


# Exercise the actual candidate's state classifier and cryptographic extractor.
# Only identity/home admission and policy loading are adapted to disposable
# scratch; key matching, CA trust, EKU and validity classification remain native.
NATIVE_STATE = '''#!/usr/bin/env bash
set -euo pipefail
fixture_path="$PATH"
source "$FIXTURE_RUNTIME/internal-bin/bastion-kube-state"
export PATH="$fixture_path"
policy_read() {
  BASTION_CLUSTER_NAME=fixture
  BASTION_CLUSTER_SERVER=https://api.example.invalid
  BASTION_CLUSTER_CA_FILE="$FIXTURE_CA"
  BASTION_CLUSTER_CLIENT_CA_FILE="$FIXTURE_CA"
  CLIENT_CERT_RENEW_THRESHOLD_SECONDS="$FIXTURE_THRESHOLD"
}
python3() { "$FIXTURE_PYTHON" "$FIXTURE_EXTRACT" "$@" 2>> "$FIXTURE_NATIVE_ERRORS"; }
printf '%s\\n' runtime >> "$FIXTURE_STATE_CALLS"
main | tee "$FIXTURE_NATIVE_STATE"
'''

NATIVE_EXTRACT = '''
import os, sys
from pathlib import Path
assert Path(sys.argv[1]).resolve() == Path(os.environ['FIXTURE_RUNTIME']) / 'lib/python/bastion_credentials.py'
assert sys.argv[2] == 'extract'
sys.path.insert(0, str(Path(sys.argv[1]).parent))
import bastion_credentials as credentials
from bastion_kubeconfig_writer import TargetUser
credentials._current_user = lambda name: TargetUser(name, os.getuid(), os.getgid())
extract = credentials.extract_credentials
credentials.extract_credentials = lambda *args, **kwargs: extract(*args, **kwargs, allow_non_home=True)
raise SystemExit(credentials.main(sys.argv[2:]))
'''


@pytest.fixture
def login(tmp_path, repo_root, command_runner):
    role = repo_root / 'roles/k8s_bastion_access'
    defaults = yaml.safe_load((role / 'defaults/main.yml').read_text())
    environment = jinja2.Environment(loader=jinja2.FileSystemLoader(role / 'templates'),
                                    undefined=jinja2.StrictUndefined, trim_blocks=True)
    environment.filters.update(bool=to_bool, quote=shlex.quote)
    home = Path(command_runner.environment['HOME'])
    kube = home / '.kube'
    kube.mkdir()
    config = kube / 'config'
    calls = tmp_path / 'bootstrap-calls'
    state_calls = tmp_path / 'state-calls'
    state_reply_path = tmp_path / 'state-reply.json'
    native_errors = tmp_path / 'native-errors'
    native_state = tmp_path / 'native-state.json'
    ca_key = ed25519.Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'fixture-ca')])
    now = datetime.now(timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(1)
          .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(ca_key, None))
    ca_file = tmp_path / 'ca.crt'
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    policy = tmp_path / 'policy.yml'
    policy.write_text('cluster:\n  name: fixture\n')
    extract = tmp_path / 'extract.py'
    extract.write_text(NATIVE_EXTRACT)
    for tool in ('kubectl', 'jq', 'yq', 'id', 'bastion-login-bootstrap', 'bastion-version'):
        path = tmp_path / tool
        path.write_text(f'#!{sys.executable}\n' + CLI)
        path.chmod(0o700)

    def run(state, automatic, *, bootstrap=False, interactive=True, ssh=True, threshold='900',
            groups='users', shared_copy=True, inspector=True, state_reply=None, state_exit=0,
            selected='managed', layout='embedded', runtime=None):
        if bootstrap:
            (kube / 'bootstrap').write_text('synthetic obsolete bootstrap marker\n')
        if state != 'missing':
            user = {}
            if state in ('renewable', 'valid', 'expired', 'short-valid', 'short-renewable',
                         'missing-key', 'wrong-key', 'future'):
                now = datetime.now(timezone.utc)
                remaining = {'renewable': 300, 'valid': 1800, 'expired': -60,
                             'short-valid': 200, 'short-renewable': 60,
                             'missing-key': 300, 'wrong-key': 300, 'future': 1800}[state]
                validity = 600 if state.startswith('short-') else 3600
                key = ed25519.Ed25519PrivateKey.generate()
                name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'fixture-user')])
                cert = (x509.CertificateBuilder().subject_name(name).issuer_name(ca_name)
                        .public_key(key.public_key()).serial_number(2)
                        .not_valid_before(now + timedelta(seconds=60 if state == 'future' else remaining - validity))
                        .not_valid_after(now + timedelta(seconds=remaining))
                        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                        .sign(ca_key, None))
                user['client-certificate-data'] = base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()
                if state != 'missing-key':
                    if state == 'wrong-key':
                        key = ed25519.Ed25519PrivateKey.generate()
                    user['client-key-data'] = base64.b64encode(key.private_bytes(
                        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption())).decode()
            elif state == 'bad-base64':
                user['client-certificate-data'] = '!not-base64!'
            elif state == 'bad-cert':
                user['client-certificate-data'] = base64.b64encode(b'not a certificate').decode()
            elif state == 'missing-cert-file':
                user['client-certificate'] = 'absent.crt'
            if layout == 'files':
                for field, filename in [('certificate', 'user.crt'), ('key', 'user.key')]:
                    data = user.pop('client-' + field + '-data', None)
                    if data:
                        (kube / filename).write_bytes(base64.b64decode(data))
                        (kube / filename).chmod(0o600)
                        user['client-' + field] = filename
            body = {'apiVersion': 'v1', 'kind': 'Config', 'current-context': 'fixture',
                    'contexts': [{'name': 'fixture', 'context': {'cluster': 'fixture', 'user': 'fixture-user'}}],
                    'clusters': [{'name': 'fixture', 'cluster': {'server': 'https://api.example.invalid',
                                                               'certificate-authority': str(ca_file)}}],
                    'users': [{'name': 'fixture-user', 'user': user}]}
            if selected == 'other-context':
                body['current-context'] = 'other'
                body['contexts'].append({'name': 'other', 'context': {'cluster': 'fixture', 'user': 'fixture-user'}})
            if state == 'broken':
                body = {}
            config.write_text(json.dumps(body))
            config.chmod(0o600)
        selected_config = config
        if selected == 'other-file':
            selected_config = kube / 'other-config'
            config.rename(selected_config)
            config.write_text('{}')
        state_command = tmp_path / 'bastion-kube-state'
        if inspector:
            state_command.write_text(NATIVE_STATE if runtime else f'#!{sys.executable}\n' + CLI)
            state_command.chmod(0o700)
        # Independent protocol cases: these statuses are the runtime contract,
        # not a second credential validator implemented by the test double.
        status = {'valid': 'valid', 'short-valid': 'valid', 'renewable': 'renewable',
                  'short-renewable': 'renewable', 'expired': 'expired', 'missing-key': 'missing'}.get(state, 'broken')
        state_reply_path.write_text(json.dumps({'status': status}) if state_reply is None else state_reply)
        profile = tmp_path / 'login.sh'
        profile.write_text(environment.get_template('bastion-login.sh.j2').render(
            **(defaults | {'k8s_bastion_enable_automatic_user_bootstrap': automatic,
                           'k8s_bastion_user_tools': [], 'k8s_bastion_admin_tools': [],
                           'k8s_bastion_helper_tools': [], 'k8s_bastion_internal_bin_dir': str(tmp_path),
                           'k8s_bastion_policy_path': str(policy),
                           'k8s_bastion_bootstrap_admin_kubeconfigs': shared_copy,
                           'k8s_bastion_cluster_status_cache': str(tmp_path / 'absent-status-cache')})))
        command_runner.run(['bash', '-n', profile]).assert_success()
        before = {p: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns) for p in kube.iterdir()}
        result = command_runner.run(
            ['bash', '--noprofile', '--norc', *(['-i'] if interactive else []), '-c',
             'source "$1"; source "$1"', 'fixture', profile],
            environment={'PATH': f"{tmp_path}:{command_runner.environment['PATH']}",
                          'KUBECONFIG': str(selected_config), 'USER': 'fixture-user',
                          'FIXTURE_KUBE_DIR': str(kube), 'FIXTURE_GROUPS': groups,
                          'FIXTURE_STATE_CALLS': str(state_calls), 'FIXTURE_STATE_REPLY': str(state_reply_path),
                          'FIXTURE_STATE_EXIT': str(state_exit), 'FIXTURE_POLICY': str(policy),
                          'FIXTURE_RUNTIME': str(runtime or ''), 'FIXTURE_CA': str(ca_file),
                          'FIXTURE_EXTRACT': str(extract), 'FIXTURE_PYTHON': sys.executable,
                          'FIXTURE_NATIVE_ERRORS': str(native_errors), 'FIXTURE_NATIVE_STATE': str(native_state),
                         'SSH_CONNECTION': '192.0.2.1 1234 192.0.2.2 22' if ssh else '',
                         'FIXTURE_BOOTSTRAP_CALLS': str(calls), 'FIXTURE_THRESHOLD': threshold},
        ).assert_success()
        assert {p: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns) for p in kube.iterdir()} == before
        return result.stderr, calls.read_text().splitlines() if calls.exists() else []

    run.inspections = lambda: state_calls.read_text().splitlines() if state_calls.exists() else []
    run.native_diagnostics = lambda: '\n'.join(p.read_text() for p in (native_errors, native_state) if p.exists())
    return run


@pytest.mark.parametrize('automatic', [True, 'false'])
@pytest.mark.parametrize('state,bootstrap', [
    ('missing', False), ('missing', True), ('broken', False), ('expired', False),
    ('no-cert', False), ('no-cert', True), ('bad-base64', False), ('bad-cert', False),
    ('missing-cert-file', False), ('missing-key', False), ('wrong-key', False), ('future', False),
])
def test_login_recovery_guidance_reaches_real_status_branches(login, state, bootstrap, automatic):
    output, calls = login(state, automatic, bootstrap=bootstrap)
    assert 'bastion-renew-cert' not in output
    assert '(OK)' not in output
    assert 'operator' in output.lower()
    if automatic is True:
        assert 'new interactive SSH login' in output
        assert 'automatic recovery' in output
        assert calls == ['login']  # Re-sourcing the profile is not a fresh login.
    else:
        assert 'Automatic recovery is disabled' in output
        assert calls == []
    if state not in ('missing', 'broken'):
        assert login.inspections() == ['state']


@pytest.mark.parametrize('state,renew', [('renewable', True), ('valid', False),
                                       ('short-renewable', True), ('short-valid', False)])
def test_login_only_recommends_manual_renewal_inside_valid_window(login, state, renew):
    output, _ = login(state, False)
    assert ('Run: bastion-renew-cert' in output) is renew
    assert 'restore access' not in output
    assert login.inspections() == ['state']


@pytest.mark.parametrize('interactive,ssh', [(False, True), (True, False)])
def test_login_recovery_and_banner_require_interactive_ssh(login, interactive, ssh):
    output, calls = login('missing', True, interactive=interactive, ssh=ssh)
    assert 'Kubernetes Bastion:' not in output
    assert calls == []
    assert login.inspections() == []


@pytest.mark.parametrize('reply,exit_code', [('not json', 0), ('{}', 0), ('{"status":"unexpected"}', 0),
                                           ('{"status":"valid"}', 1), ('', 124)])
def test_failed_or_unknown_inspection_does_not_fall_back_to_certificate_dates(login, reply, exit_code):
    output, _ = login('renewable', True, state_reply=reply, state_exit=exit_code)
    assert '(UNKNOWN)' in output
    assert 'bastion-renew-cert' not in output
    assert login.inspections() == ['state']


def test_runtime_valid_state_overrides_date_only_renewal_hint(login):
    output, _ = login('renewable', True, state_reply='{"status":"valid"}')
    assert '(OK)' in output
    assert 'bastion-renew-cert' not in output
    assert login.inspections() == ['state']


@pytest.mark.parametrize('selected', ['other-context', 'other-file'])
def test_managed_state_does_not_replace_selected_context_or_file_status(login, selected):
    output, _ = login('valid', False, selected=selected, state_reply='{"status":"broken"}')
    assert '(OK)' in output
    assert 'Context         : ' + ('other' if selected == 'other-context' else 'fixture') in output
    assert login.inspections() == []


def test_shared_admin_copy_retains_date_display_without_personal_inspection(login):
    output, _ = login('valid', True, groups='users k8s-admin', state_reply='{"status":"broken"}')
    assert '(OK)' in output
    assert login.inspections() == []


@pytest.mark.parametrize('groups,shared_copy', [('users k8s-admin', False), ('users not-k8s-admin', True)])
def test_personal_admin_and_near_match_group_still_use_inspector(login, groups, shared_copy):
    output, _ = login('wrong-key', True, groups=groups, shared_copy=shared_copy)
    assert 'broken (CRIT)' in output
    assert 'bastion-renew-cert' not in output
    assert login.inspections() == ['state']


@pytest.mark.parametrize('state,renew', [('valid', False), ('renewable', True), ('future', False)])
def test_legacy_file_credentials_without_inspector_keep_date_fallback(login, state, renew):
    output, _ = login(state, False, layout='files', inspector=False)
    assert ('Run: bastion-renew-cert' in output) is renew
    assert ('(OK)' in output) is (state == 'valid')
    assert login.inspections() == []


@pytest.fixture
def candidate_runtime(repo_root):
    for source in (repo_root / 'vendor/platform-k8s-bastion/runtime',
                   repo_root.parent / 'platform-k8s-bastion/runtime'):
        if (source / 'lib/python/bastion_credentials.py').is_file():
            return source
    pytest.skip('native credential inspection requires a compatible reviewed runtime checkout')


@pytest.mark.parametrize('layout', ['embedded', 'files'])
@pytest.mark.parametrize('state,expected', [('valid', 'OK'), ('renewable', 'WARN'), ('expired', 'CRIT'),
                                          ('missing-key', 'CRIT'), ('wrong-key', 'CRIT'), ('future', 'CRIT')])
def test_banner_with_native_runtime_inspection(login, candidate_runtime, state, expected, layout):
    output, _ = login(state, True, layout=layout, runtime=candidate_runtime)
    assert f'({expected})' in output, output + login.native_diagnostics()
    assert ('Run: bastion-renew-cert' in output) is (state == 'renewable')
    assert login.inspections() == ['runtime']
