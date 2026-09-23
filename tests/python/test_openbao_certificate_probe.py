from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@pytest.fixture
def probe(repo_root):
    module = ModuleType('certificate_probe')
    source = repo_root / 'roles/openbao/files/certificate-test-probe.py'
    exec(compile(source.read_bytes(), str(source), 'exec'), module.__dict__)
    return module


@pytest.fixture
def tls_server(tmp_path, probe, monkeypatch):
    now = datetime.now(UTC)

    def certificate(name, issuer=None):
        key = ec.generate_private_key(ec.SECP384R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject)
                   .issuer_name(issuer[0].subject if issuer else subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True))
        if issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        return builder.sign(issuer[1] if issuer else key, hashes.SHA384()), key

    ca = certificate('Fixture CA')
    leaves = [certificate('bao.fixture.invalid', ca) for _ in range(2)]
    cert_paths, key_paths = [], []
    for index, (cert, key) in enumerate(leaves):
        cert_path, key_path = tmp_path / f'leaf-{index}.crt', tmp_path / f'leaf-{index}.key'
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        cert_paths.append(cert_path)
        key_paths.append(key_path)
    ca_path = tmp_path / 'ca.crt'
    ca_path.write_bytes(ca[0].public_bytes(serialization.Encoding.PEM))
    wrong_ca_path = tmp_path / 'wrong-ca.crt'
    wrong_ca_path.write_bytes(certificate('Other CA')[0].public_bytes(serialization.Encoding.PEM))
    health = dict(initialized=False, sealed=True, standby=True, version='2.6.1')
    response_status = [501]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == '/v1/sys/health'
            self.send_response(response_status[0])
            self.end_headers()
            self.wfile.write(json.dumps(health).encode())

        def log_message(self, format, *args):
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # Expected disconnects after the client rejects a served leaf.

    server = Server(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_paths[0], key_paths[0])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # Only synthetic target file IO is substituted; TLS, SNI, CA chain checks,
    # peer DER equality, HTTP parsing and health predicates execute natively.
    monkeypatch.setattr(probe, 'read', lambda path, *args, **kwargs: Path(path).read_bytes())
    values = dict(ca=str(ca_path), ca_sha256=hashlib.sha256(ca_path.read_bytes()).hexdigest(),
                  leaf=str(cert_paths[0]), leaf_sha256=hashlib.sha256(cert_paths[0].read_bytes()).hexdigest(),
                  hostname='bao.fixture.invalid', port=server.server_port)
    try:
        yield values, health, response_status, cert_paths[1], wrong_ca_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_native_tls_success(probe, tls_server):
    values, *_ = tls_server
    assert probe.tls(values) == {'tls': True, 'version': '2.6.1'}


@pytest.mark.parametrize('case', ['ca', 'sni', 'leaf', 'ca-pin', 'leaf-pin', 'status', 'initialized', 'sealed', 'standby', 'version'])
def test_native_tls_rejects_wrong_identity_and_typed_health(probe, tls_server, case, monkeypatch):
    values, health, status, other_leaf, other_ca = tls_server
    connections = []
    original = probe.socket.create_connection

    def connect(*args, **kwargs):
        connections.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(probe.socket, 'create_connection', connect)
    monkeypatch.setattr(probe, 'time', SimpleNamespace(monotonic=lambda: 0,
                                                     sleep=lambda _: pytest.fail('invalid TLS/health must not retry')))
    if case in ('ca', 'leaf'):
        path = other_ca if case == 'ca' else other_leaf
        values[case] = str(path)
        values[case + '_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
    elif case == 'sni':
        values['hostname'] = 'wrong.fixture.invalid'
    elif case in ('ca-pin', 'leaf-pin'):
        values[case.split('-')[0] + '_sha256'] = 'f' * 64
    elif case == 'status':
        status[0] = 200
    elif case == 'version':
        health['version'] = '2.6.0'
    else:
        health[case] = 0 if case == 'initialized' else 1
    with pytest.raises((ValueError, ssl.SSLError)):
        probe.tls(values)
    assert len(connections) == (0 if case in ('ca-pin', 'leaf-pin') else 1)


@pytest.mark.parametrize('failure', [ConnectionResetError, ssl.SSLEOFError])
def test_pre_readiness_reset_or_eof_then_native_success(probe, tls_server, monkeypatch, failure):
    values, *_ = tls_server
    original = probe.ssl.SSLContext.wrap_socket
    attempts, sleeps = [], []

    def wrap(context, *args, **kwargs):
        # Only the first client handshake is interrupted; the subsequent TLS,
        # certificate authentication and health response are real.
        if not kwargs.get('server_side', False):
            attempts.append(1)
            if len(attempts) == 1:
                raise failure('synthetic pre-readiness close')
        return original(context, *args, **kwargs)

    monkeypatch.setattr(probe.ssl.SSLContext, 'wrap_socket', wrap)
    monkeypatch.setattr(probe, 'time', SimpleNamespace(monotonic=lambda: sum(sleeps), sleep=sleeps.append))
    assert probe.tls(values) == {'tls': True, 'version': '2.6.1'}
    assert len(attempts) == 2 and sleeps == [1]


@pytest.mark.parametrize('failure', [ConnectionResetError, ssl.SSLEOFError])
def test_always_reset_or_eof_is_bounded(probe, tls_server, monkeypatch, failure):
    values, *_ = tls_server
    attempts, sleeps = [], []

    def connect(*args, **kwargs):
        attempts.append(1)
        raise failure('synthetic pre-readiness close')

    monkeypatch.setattr(probe.socket, 'create_connection', connect)
    monkeypatch.setattr(probe, 'time', SimpleNamespace(monotonic=lambda: sum(sleeps), sleep=sleeps.append))
    with pytest.raises(ValueError, match='TLS readiness deadline exceeded'):
        probe.tls(values)
    assert len(attempts) == 30 and sleeps == [1] * 30


@pytest.mark.parametrize('failure', [ConnectionResetError, ssl.SSLEOFError, http.client.RemoteDisconnected, TimeoutError])
def test_authenticated_http_transport_failure_is_not_retried(probe, tls_server, monkeypatch, failure):
    values, *_ = tls_server
    attempts = []

    def begin(response):
        attempts.append(1)
        raise failure('synthetic HTTP-stage close')

    monkeypatch.setattr(probe.http.client.HTTPResponse, 'begin', begin)
    monkeypatch.setattr(probe, 'time', SimpleNamespace(monotonic=lambda: 0,
                                                     sleep=lambda _: pytest.fail('HTTP failure must not retry')))
    with pytest.raises(failure):
        probe.tls(values)
    assert attempts == [1]


def test_receipt_canonical_binding_matrix(probe, monkeypatch):
    selected, dormant = b'selected\n', b'dormant\n'
    expected = dict(schema=1, listener_sha256=hashlib.sha256(selected).hexdigest(), service='openbao-fixture',
                    target='fixture', source_sha256={'probe': 'a' * 64}, ca_sha256='b' * 64,
                    image='example.invalid/bao@sha256:' + 'c' * 64, request_id='d' * 32)
    values = dict(expected=expected, listener='/listener', readiness='/receipt', require_ready=False,
                  dormant_sha256=hashlib.sha256(dormant).hexdigest())
    files = {'/listener': dormant, '/receipt': None}
    monkeypatch.setattr(probe, 'read', lambda path, *args, **kwargs: files[path])
    assert probe.observe(values)['ready'] is False
    files['/listener'] = selected
    assert probe.observe(values)['ready'] is False  # Interrupted selection is not old success.
    receipt = {**expected, 'tested_at_epoch': int(time.time())}
    files['/receipt'] = probe.canonical(receipt)
    assert probe.observe(values)['ready'] is True
    for key in expected:
        changed = {**receipt, key: True if key == 'schema' else 'drift'}
        files['/receipt'] = probe.canonical(changed)
        with pytest.raises(ValueError, match='stale receipt'):
            probe.observe(values)
    for raw in [b'{}\n', probe.canonical(receipt).rstrip(), json.dumps(receipt).encode(),
                probe.canonical({**receipt, 'tested_at_epoch': True}),
                probe.canonical({**receipt, 'tested_at_epoch': int(time.time()) + 60}),
                probe.canonical({**receipt, 'foreign': True})]:
        files['/receipt'] = raw
        with pytest.raises(ValueError):
            probe.observe(values)
    files['/receipt'] = probe.canonical(receipt)
    files['/listener'] = dormant
    with pytest.raises(ValueError, match='listener drift'):
        probe.observe(values)
    files['/receipt'] = None
    values['require_ready'] = True
    with pytest.raises(ValueError, match='receipt required'):
        probe.observe(values)


def test_native_descriptor_reader_rejects_unsafe_files(repo_root, isolated_test_dir, namespace_root_runner):
    # Rooted filesystem double substitutes only the host's / descriptor. Native
    # O_NOFOLLOW, bounded reads, link/mode/owner checks and binding rechecks run.
    script = r'''
import os, sys
from pathlib import Path
root, source = map(Path, sys.argv[1:])
root.mkdir(mode=0o700)
(root / 'safe').mkdir(mode=0o700)
file = root / 'safe/receipt'
file.write_bytes(b'{}\n')
file.chmod(0o600)
namespace = {'__name__': 'fixture_probe'}
exec(source.read_bytes(), namespace)
original_open = os.open
def rooted(path, *args, **kwargs):
    return original_open(str(root) if path == '/' else path, *args, **kwargs)
os.open = rooted
read = namespace['read']
assert read('/safe/receipt', 0o600) == file.read_bytes()
assert read('/safe/absent', 0o600, optional=True) is None
def rejects():
    try:
        read('/safe/receipt', 0o600)
    except (ValueError, OSError):
        return
    raise AssertionError('unsafe receipt accepted')
file.chmod(0o644); rejects(); file.chmod(0o600)
os.link(file, root / 'other'); rejects(); (root / 'other').unlink()
file.rename(root / 'other'); file.symlink_to(root / 'other'); rejects()
file.unlink(); (root / 'other').rename(file)
file.write_bytes(b'x' * 65537); rejects()
file.write_bytes(b''); rejects()
file.write_bytes(b'{}\n')
(root / 'safe').chmod(0o777); rejects(); (root / 'safe').chmod(0o700)
(root / 'safe').rename(root / 'foreign')
(root / 'safe').symlink_to(root / 'foreign'); rejects()
'''
    namespace_root_runner.run(['python3', '-c', script, isolated_test_dir / 'native',
                               repo_root / 'roles/openbao/files/certificate-test-probe.py']).assert_success()
