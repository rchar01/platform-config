from __future__ import annotations

import hashlib
import http.server
import json
import os
import secrets
import ssl
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from test_pki_host_local_lifecycle_helper import ca_usage, leaf_usage, tree_snapshot
from test_monitoring_etcd_stopped_stage_native import stage_case, etcd_case, request_scenario  # noqa: F401


@pytest.fixture
def native(repo_root):
    module = ModuleType('isolated_etcd_test')
    source = repo_root / 'roles/monitoring_etcd/files/isolated-validate.py'
    exec(compile(source.read_bytes(), str(source), 'exec'), module.__dict__)
    return module


@pytest.fixture
def local():
    members = [dict(name=f'etcd-{i}', dns=f'etcd-{i}.fixture.invalid', address=f'192.0.2.{i}')
               for i in range(1, 4)]
    return {**members[0], 'members': members}


def test_configuration_changes_only_isolated_bootstrap_fields(native, local):
    original = '''---
name: "etcd-1"
data-dir: "/var/lib/etcd"
listen-client-urls: "https://192.0.2.1:2379"
advertise-client-urls: "https://etcd-1.fixture.invalid:2379"
listen-peer-urls: "https://192.0.2.1:2380"
initial-advertise-peer-urls: "https://etcd-1.fixture.invalid:2380"
initial-cluster: "etcd-1=https://etcd-1.fixture.invalid:2380,etcd-2=https://etcd-2.fixture.invalid:2380,etcd-3=https://etcd-3.fixture.invalid:2380"
initial-cluster-token: "original-cluster"
initial-cluster-state: "new"
client-transport-security:
  cert-file: "/etc/etcd/pki/tls.crt"
  key-file: "/etc/etcd/pki/tls.key"
  trusted-ca-file: "/etc/etcd/pki/ca.crt"
  client-cert-auth: true
  auto-tls: false
peer-transport-security:
  cert-file: "/etc/etcd/pki/tls.crt"
  key-file: "/etc/etcd/pki/tls.key"
  trusted-ca-file: "/etc/etcd/pki/ca.crt"
  client-cert-auth: true
  auto-tls: false
enable-v2: false
logger: "zap"
log-level: "info"
log-outputs:
  - "stderr"
'''
    staging = dict(config=original, revision='a' * 64,
                   contract=json.dumps({'cluster': {'token': 'original-cluster'}}))
    changed = native.validation_config(staging, local).decode().splitlines()
    expected = original.splitlines()
    replacements = {
        'listen-client-urls': '"https://0.0.0.0:2379"',
        'listen-peer-urls': '"https://0.0.0.0:2380"',
        'initial-cluster': '"etcd-1=https://etcd-1.fixture.invalid:2380"',
        'initial-cluster-token': '"isolated-' + 'a' * 64 + '"',
    }
    assert changed == [f'{line.split(":", 1)[0]}: {replacements[line.split(":", 1)[0]]}'
                       if line.split(':', 1)[0] in replacements else line for line in expected]
    assert staging['config'] == original
    for source in (original.replace('listen-peer-urls:', 'missing-peer-urls:'),
                   original + 'listen-client-urls: "https://192.0.2.1:2379"\n'):
        with pytest.raises(ValueError):
            native.validation_config({**staging, 'config': source}, local)


@pytest.fixture(scope='module')
def certificates(tmp_path_factory):
    work = tmp_path_factory.mktemp('isolated-etcd-tls') / ('platform-etcd-validation-' + 'a' * 32)
    work.mkdir()
    (work / 'config/pki').mkdir(parents=True)
    now = datetime.now(UTC)

    def issue(name, stem, issuer=None):
        key = ec.generate_private_key(ec.SECP384R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject)
                   .issuer_name(issuer[0].subject if issuer else subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), True)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                       (issuer[1] if issuer else key).public_key()), False)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))
        if stem != 'untrusted':
            builder = builder.add_extension(leaf_usage() if issuer else ca_usage(), True)
        if issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
        cert = builder.sign(issuer[1] if issuer else key, hashes.SHA384())
        (work / (stem + '.crt')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (work / (stem + '.key')).write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return cert, key

    ca = issue('Synthetic etcd CA', 'config/pki/ca')
    leaf = issue('etcd.fixture.invalid', 'config/pki/tls', ca)
    issue('etcd.fixture.invalid', 'other-leaf', ca)
    issue('Synthetic foreign client', 'untrusted')
    return work, hashlib.sha256(leaf[0].public_bytes(serialization.Encoding.DER)).hexdigest()


@pytest.fixture
def endpoints(certificates):
    work, digest = certificates
    address = f'127.77.{secrets.randbelow(254) + 1}.{secrets.randbelow(254) + 1}'
    peer_urls = ['https://etcd.fixture.invalid:2380']
    servers, threads = {}, []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.requests.append((self.path, self.connection.getpeercert(binary_form=True)))
            body = json.dumps(self.server.body).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('X-Etcd-Cluster-ID', 'synthetic-singleton')
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class Server(http.server.ThreadingHTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(3)
            try:
                return self.context.wrap_socket(connection, server_side=True), address
            except BaseException:
                connection.close()
                raise

        def handle_error(self, *args):
            pass  # Expected client disconnect after rejecting the served leaf.

    try:
        for port in (2379, 2380):
            server = Server((address, port), Handler)
            servers[port] = server
            server.requests, server.names = [], []
            server.body = ({'etcdserver': '3.6.14'} if port == 2379 else
                           [{'id': 1, 'peerURLs': peer_urls}])
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(work / 'config/pki/tls.crt', work / 'config/pki/tls.key')
            context.load_verify_locations(work / 'config/pki/ca.crt')
            context.verify_mode = ssl.CERT_REQUIRED
            context.set_servername_callback(lambda sock, name, ctx, server=server: server.names.append(name))
            server.context = context
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
            thread.start()
            threads.append(thread)
        yield servers, [str(work), address, 'etcd.fixture.invalid', peer_urls, digest]
    finally:
        for server in servers.values():
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=3)
            assert not thread.is_alive()


def run_probe(native, endpoints, command_runner):
    return command_runner.run([sys.executable, '-c', native.PROBE, json.dumps(endpoints[1])], timeout=15)


def test_probe_real_mtls_all_negative_modes_on_both_ports(native, endpoints, command_runner):
    result = run_probe(native, endpoints, command_runner).assert_success()
    assert result.stdout == 'validated\n' and not result.stderr
    for port, server in endpoints[0].items():
        assert len(server.names) == 6  # valid, four negative handshakes, final valid
        assert sum(name.startswith('rejected-') for name in server.names) == 1
        assert [path for path, _ in server.requests] == ['/version' if port == 2379 else '/members'] * 2
        assert all(cert for _, cert in server.requests)


def test_probe_rejects_missing_foreign_clients_and_wrong_served_leaf(native, endpoints, command_runner, certificates):
    work, _ = certificates
    for server in endpoints[0].values():
        context = server.context
        context.verify_mode = ssl.CERT_OPTIONAL
        result = run_probe(native, endpoints, command_runner).assert_failure()
        assert 'TLS negative probe was accepted' in result.stderr
        assert server.requests[-1][1] is None
        context.verify_mode = ssl.CERT_REQUIRED

        context.load_verify_locations(work / 'untrusted.crt')
        result = run_probe(native, endpoints, command_runner).assert_failure()
        assert 'TLS negative probe was accepted' in result.stderr
        foreign = ssl.PEM_cert_to_DER_cert((work / 'untrusted.crt').read_text())
        assert server.requests[-1][1] == foreign

        # Replace the context to remove the deliberately added foreign CA.
        clean = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        clean.verify_mode = ssl.CERT_REQUIRED
        clean.load_verify_locations(work / 'config/pki/ca.crt')
        clean.load_cert_chain(work / 'other-leaf.crt', work / 'other-leaf.key')
        server.context = clean
        count = len(server.requests)
        result = run_probe(native, endpoints, command_runner).assert_failure()
        assert 'AssertionError' in result.stderr
        assert len(server.requests) == count  # Same trusted name, different DER: no HTTP.
        clean.load_cert_chain(work / 'config/pki/tls.crt', work / 'config/pki/tls.key')


def test_probe_requires_exact_version_and_singleton_peer_urls(native, endpoints, command_runner):
    servers, _ = endpoints
    for port, bad in [(2379, {'etcdserver': '3.6.13'}),
                      (2380, [{'id': 1, 'peerURLs': ['https://foreign.invalid:2380']}]),
                      (2380, [{'id': 1, 'peerURLs': []}, {'id': 2, 'peerURLs': endpoints[1][3]}])]:
        old = servers[port].body
        servers[port].body = bad
        result = run_probe(native, endpoints, command_runner).assert_failure()
        assert 'AssertionError' in result.stderr
        servers[port].body = old


def owned(runtime, *, running=True, exit_code=0):
    return dict(Id=runtime.cid, Name=runtime.work.name, ImageName=runtime.image,
                Config={'Labels': {'platform.etcd.validation': runtime.work.name}, 'User': '10001:10001'},
                State=dict(Running=running, Pid=12345, ExitCode=exit_code),
                HostConfig={'NetworkMode': 'none', 'ReadonlyRootfs': True, 'Privileged': False})


def test_runtime_start_hardening_and_descriptor_pinned_namespace(native, local, tmp_path, monkeypatch):
    runtime = native.Runtime('fixture.invalid/etcd@sha256:' + 'a' * 64, tmp_path, local, local['members'])
    calls, opens = [], []
    monkeypatch.setattr(runtime, 'read_cid', lambda: setattr(runtime, 'cid', 'b' * 64))

    def command(argv, **kwargs):
        calls.append((argv, kwargs))
        value = ([owned(runtime)] if argv[1:3] == ['container', 'inspect'] else
                 [{'ifname': 'lo'}] if argv[-3:] == ['-j', 'link', 'show'] else [])
        return SimpleNamespace(stdout=json.dumps(value).encode(), stderr=b'', returncode=0)

    def open_namespace(path, flags):
        opens.append((path, flags))
        return 41

    monkeypatch.setattr(native, 'command', command)
    monkeypatch.setattr(native, 'os', SimpleNamespace(
        open=open_namespace, O_RDONLY=os.O_RDONLY, O_CLOEXEC=os.O_CLOEXEC,
        fstat=lambda fd: SimpleNamespace(st_dev=1, st_ino=101),
        stat=lambda path: SimpleNamespace(st_dev=1, st_ino=202 if path == '/proc/self/ns/net' else 101)))
    runtime.start()
    create = calls[0][0]
    assert {'--network=none', '--pull=never', '--read-only', '--user=10001:10001', '--cap-drop=all',
            '--security-opt=no-new-privileges', '--image-volume=ignore', '--systemd=false',
            '--restart=no', '--timeout=120', '--log-driver=none',
             '--tmpfs=/var/lib/etcd:rw,noexec,nosuid,nodev,U,notmpcopyup,mode=0700,size=256m'} <= set(create)
    assert create[create.index('--volume') + 1] == str(tmp_path / 'config') + ':/etc/etcd:ro,Z'
    assert create[-3:] == ['--entrypoint=/usr/local/bin/etcd', runtime.image, '--config-file=/etc/etcd/etcd.yml']
    assert opens == [('/proc/12345/ns/net', os.O_RDONLY | os.O_CLOEXEC)]
    net = [(argv, options) for argv, options in calls if argv[0] == native.NSENTER]
    assert len(net) == 4
    assert all(argv[1:3] == ['--net=/proc/self/fd/41', '--'] and options['pass_fds'] == (41,)
               for argv, options in net)
    assert net[-2][0][-5:] == ['address', 'add', local['address'] + '/32', 'dev', 'lo']
    calls.clear()
    runtime.namespace_identity = None
    monkeypatch.setattr(native.os, 'fstat', lambda fd: SimpleNamespace(st_dev=1, st_ino=202))
    with pytest.raises(ValueError, match='network-isolation'):
        runtime.start()
    assert not any(argv[0] == native.NSENTER for argv, _ in calls)


def test_runtime_cleanup_owns_cid_and_retains_uncertain_failures(native, local, tmp_path, monkeypatch):
    runtime = native.Runtime('image', tmp_path, local, local['members'])
    runtime.created, runtime.cid = True, 'b' * 64
    monkeypatch.setattr(runtime, 'read_cid', lambda: None)
    for failure in (None, 'ownership', 'stop', 'absence', 'exit'):
        calls, closed = [], []
        runtime.namespace = 41

        def command(argv, **kwargs):
            calls.append(argv[1:])
            if argv[1:3] == ['container', 'inspect']:
                stopped = any(call[0] == 'stop' for call in calls)
                value = owned(runtime, running=not stopped or failure == 'stop', exit_code=1 if failure == 'exit' else 0)
                if failure == 'ownership':
                    value['Config']['Labels'] = {}
                return SimpleNamespace(stdout=json.dumps([value]).encode())
            if argv[1:3] == ['container', 'exists']:
                assert kwargs['accept'] == (1,)
                if failure == 'absence':
                    raise ValueError('native-command')
            return SimpleNamespace(stdout=b'', stderr=b'')

        monkeypatch.setattr(native, 'command', command)
        monkeypatch.setattr(native, 'os', SimpleNamespace(close=closed.append))
        if failure:
            with pytest.raises(ValueError):
                runtime.cleanup(True)
        else:
            runtime.cleanup(True)
        assert closed == [41] and runtime.namespace is None
        assert all(call[-1] == runtime.cid for call in calls)
        expected = [['container', 'inspect', runtime.cid], ['stop', '--time=10', runtime.cid],
                    ['container', 'inspect', runtime.cid], ['rm', runtime.cid],
                    ['container', 'exists', runtime.cid]]
        assert calls == expected[:1 if failure == 'ownership' else 3 if failure == 'stop' else 5]


def test_disposable_failure_cleanup_and_retained_workspace(native, local, tmp_path, monkeypatch):
    monkeypatch.setattr(native, 'RUN', tmp_path)
    monkeypatch.setattr(native, 'prerequisites', lambda: None)
    monkeypatch.setattr(native, 'negative_identity', lambda work: None)
    monkeypatch.setattr(native, 'os', SimpleNamespace(chown=lambda *args: None, chmod=os.chmod))
    events = []

    class RootPath(type(tmp_path)):
        def lstat(self):
            info = super().lstat()
            # Only ownership is mapped for this non-root orchestration double.
            return SimpleNamespace(st_uid=0, st_gid=0, st_mode=info.st_mode,
                                   st_dev=info.st_dev, st_ino=info.st_ino)

    class Runtime:
        def __init__(self, image, work, node, members):
            self.work = work

        def start(self):
            for directory in (self.work / 'config', self.work / 'config/pki'):
                assert directory.stat().st_mode & 0o777 == 0o750
            (self.work / 'cid').write_text('b' * 64)
            events.append('start')

        def prove(self):
            events.append('prove')
            if failure == 'probe':
                raise ValueError('probe-failure')

        def cleanup(self, success):
            events.append(('cleanup', success))
            if failure == 'cleanup':
                raise ValueError('cleanup-failure')

    monkeypatch.setattr(native, 'Runtime', Runtime)
    for failure in ('probe', 'cleanup', None):
        events.clear()
        # A different parent preserves the prior failed workspace without cleanup.
        run = tmp_path / str(failure)
        run.mkdir()
        monkeypatch.setattr(native, 'RUN', RootPath(run))
        args = (SimpleNamespace(IMAGE='image'), {}, local, {}, lambda: events.append('recheck'))
        previous_umask = os.umask(0o077)
        try:
            if failure:
                with pytest.raises(ValueError, match=failure + '-failure'):
                    native.disposable(*args)
            else:
                native.disposable(*args)
        finally:
            os.umask(previous_umask)
        assert events == ['recheck', 'start', 'prove', ('cleanup', failure != 'probe')] + ([] if failure else ['recheck'])
        retained = list(run.iterdir())
        assert len(retained) == (1 if failure == 'cleanup' else 0)
        if retained:
            assert (retained[0] / 'cid').read_text() == 'b' * 64


@pytest.mark.pki
def test_execute_real_signed_stage_authentication_locks_and_drift(stage_case, repo_root):
    stage = stage_case
    stage.run('apply')
    stopped_source = (repo_root / 'roles/monitoring_etcd/files/stopped-stage.py').read_text()
    isolated_source = (repo_root / 'roles/monitoring_etcd/files/isolated-validate.py').read_text()
    # Reuse Step 4's syscall adapter unchanged. Its root namespace, GID mapping,
    # fixed target paths and read-only system observations also cover the wrapper.
    # Real signed helper authentication, pins, locks and disposable files execute;
    # only runtime/tool prerequisites and the container process are substituted.
    adapter = r'''
RUNTIME_DRIFT = False
RUN_OVERRIDE = None
stage_execute = execute
def execute(values, action):
    import builtins
    from types import ModuleType
    isolated = ModuleType('_isolated_native_integration')
    builtins.exec(ISOLATED_SOURCE, isolated.__dict__)
    runtime_events = []

    def load(code, namespace):
        if namespace['__name__'] == '_etcd_validation_staging':
            namespace.update(globals())
            namespace['execute'] = stage_execute
        else:
            # The existing syscall adapter maps this boundary module name.
            namespace['__name__'] = '_stopped_etcd_boundary'
            exec(code, namespace)

    def prerequisites():
        for path in (CONFIG.parent, QUADLET.parent,
                     Path(values['pki_arguments'][values['pki_arguments'].index('--state-root') + 1]) / 'lock'):
            fd = os.open(path, os.O_RDONLY)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    raise AssertionError('required lock was not held')
            finally:
                os.close(fd)
        runtime_events.append('locked')

    class Runtime:
        def __init__(self, image, work, local, members):
            self.work = work
            assert image == IMAGE and len(members) == 3
        def start(self):
            assert (self.work / 'config/pki/tls.key').read_bytes() == (Path(values['version_path']) / 'tls.key').read_bytes()
            assert 'initial-cluster-token: "isolated-' in (self.work / 'config/etcd.yml').read_text()
            runtime_events.append('start')
        def prove(self):
            runtime_events.append('prove')
            if RUNTIME_DRIFT:
                (Path(values['version_path']) / 'tls.key').write_bytes(b'synthetic source drift\n')
        def cleanup(self, success):
            assert success
            runtime_events.append('cleanup')

    isolated.exec = load
    isolated.prerequisites = prerequisites
    isolated.Runtime = Runtime
    isolated.RUN = Path(RUN_OVERRIDE) if RUN_OVERRIDE is not None else CONFIG.parents[2] / 'run'
    result = isolated.execute({'staging_source': STAGING_SOURCE, 'staging': values}, action)
    result['fixture_runtime'] = runtime_events
    return result
'''
    source = stage.case.base.work.parent / 'isolated-adapter.py'
    source.write_text(stopped_source + '\nISOLATED_SOURCE = ' + repr(isolated_source)
                      + '\nSTAGING_SOURCE = ' + repr(stopped_source) + '\n' + adapter)
    inputs = source.with_suffix('.json')
    inputs.write_text(json.dumps(stage.values))
    script = '''import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_monitoring_etcd_stopped_stage_native import native_run
print(json.dumps(native_run(Path(sys.argv[2]).read_text(), sys.argv[3], json.loads(Path(sys.argv[4]).read_text()),
                            sys.argv[5], json.loads(sys.argv[6]), sys.argv[7])))
'''

    def run(action='check', scenario=None):
        result = stage.case.base.runner.run(
            [sys.executable, '-c', script, repo_root / 'tests/python', source, stage.target,
             inputs, action, json.dumps(scenario or {}), stage.group_file], timeout=30).assert_success()
        observed = json.loads(result.stdout)
        assert 'PRIVATE KEY' not in observed['stdout'] + observed['stderr']
        return observed

    before = tree_snapshot(stage.case.base.work)
    for action in ('check', 'test'):
        observed = run(action)
        assert observed['rc'] == 0, observed
        assert observed['status_calls'] >= 4
        assert json.loads(observed['stdout']) == dict(
            schema=1, state='ready' if action == 'check' else 'validated', changed=action == 'test',
            revision=stage.values['revision'],
            fixture_runtime=['locked'] if action == 'check' else ['locked', 'locked', 'start', 'prove', 'cleanup'])
        assert tree_snapshot(stage.case.base.work) == before
    rejected = run('test', {'locks': [[str(stage.target / 'etc/monitoring'), 'shared']]})
    assert rejected['rc'] == 1 and not rejected['stdout']
    assert tree_snapshot(stage.case.base.work) == before
    adapter_source = source.read_text()
    # Substitute actual protected directory inodes for RUN; this is an explicit
    # path replacement, not a privileged bind-mount qualification.
    for alias in (Path(stage.values['version_path']).parent, stage.case.exchange):
        source.write_text(adapter_source + '\nRUN_OVERRIDE = ' + repr(str(alias)) + '\n')
        before_alias = tree_snapshot(stage.case.base.work)
        observed = run('test')
        assert observed['rc'] == 1 and not observed['stdout'], observed
        assert tree_snapshot(stage.case.base.work) == before_alias
        assert observed['reasons'] == ['workspace-source-alias'], observed
    source.write_text(adapter_source)
    bundle = stage.target / 'etc/monitoring/etcd/bundles' / stage.values['revision']
    for path in (bundle / 'etcd.yml', Path(stage.values['version_path']) / 'response.sig'):
        saved = path.read_bytes()
        path.write_bytes(b'synthetic drift\n')
        drifted = tree_snapshot(stage.case.base.work)
        observed = run('test')
        assert observed['rc'] == 1 and not observed['stdout'], observed
        assert tree_snapshot(stage.case.base.work) == drifted
        path.write_bytes(saved)
    source.write_text(source.read_text() + '\nRUNTIME_DRIFT = True\n')
    key = Path(stage.values['version_path']) / 'tls.key'
    saved = key.read_bytes()
    try:
        observed = run('test')
        assert observed['rc'] == 1 and not observed['stdout'], observed
        assert key.read_bytes() == b'synthetic source drift\n'
        assert not list((stage.target / 'run').glob('platform-etcd-validation-*'))
    finally:
        key.write_bytes(saved)
