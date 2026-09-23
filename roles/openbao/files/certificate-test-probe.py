"""Read-only OpenBao receipt/file and loopback TLS observations; never starts processes."""
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import stat
import sys
import time
from contextlib import contextmanager


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(info):
    return tuple(getattr(info, field) for field in (
        'st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
        'st_size', 'st_mtime_ns', 'st_ctime_ns'))


@contextmanager
def parent(path):
    require(path.startswith('/') and os.path.normpath(path) == path, 'noncanonical path')
    descriptors = [os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)]
    bindings = []
    try:
        for name in path.split('/')[1:-1]:
            descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=descriptors[-1])
            descriptors.append(descriptor)
            info = os.fstat(descriptor)
            require(info.st_uid == 0 and info.st_gid in (0, 1000) and not info.st_mode & 0o022,
                    'unsafe ancestor')
            bindings.append((descriptors[-2], name, identity(info)))
        yield descriptors[-1], path.rsplit('/', 1)[1]
        for descriptor, name, expected in bindings:
            require(identity(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) == expected,
                    'ancestor binding changed')
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def read(path, mode, gid=0, *, optional=False):
    with parent(path) as (directory, name):
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                 dir_fd=directory)
        except FileNotFoundError:
            require(optional, 'required file absent')
            return None
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_gid == gid
                    and stat.S_IMODE(before.st_mode) == mode and before.st_nlink == 1
                    and 0 < before.st_size <= 65536, 'unsafe file metadata')
            data = b''
            while len(data) <= before.st_size:
                chunk = os.read(descriptor, min(65536, before.st_size + 1 - len(data)))
                if not chunk:
                    break
                data += chunk
            require(len(data) == before.st_size and identity(os.fstat(descriptor)) == identity(before)
                    and identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == identity(before),
                    'file binding changed')
            return data
        finally:
            os.close(descriptor)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode() + b'\n'


def observe(values):
    expected = values['expected']
    listener_bytes = read(values['listener'], 0o640, 1000)
    assert listener_bytes is not None
    listener = hashlib.sha256(listener_bytes).hexdigest()
    raw = read(values['readiness'], 0o600, optional=True)
    receipt = None
    if raw is not None:
        receipt = json.loads(raw)
        require(isinstance(receipt, dict) and canonical(receipt) == raw, 'noncanonical receipt')
        tested = receipt.get('tested_at_epoch')
        require(type(tested) is int and 0 < tested <= int(time.time()), 'invalid test time')
        require(canonical({key: value for key, value in receipt.items() if key != 'tested_at_epoch'})
                == canonical(expected), 'stale receipt')
        require(listener == expected['listener_sha256'], 'selected listener drift')
    else:
        require(listener in (expected['listener_sha256'], values['dormant_sha256']), 'unknown listener')
    require(not values['require_ready'] or receipt is not None, 'readiness receipt required')
    return {'ready': receipt is not None, 'receipt': receipt, 'listener_sha256': listener}


def pristine(values):
    # A missing intermediate directory is not permission to follow a symlink.
    for path in values['absent']:
        try:
            with parent(path) as (directory, name):
                try:
                    os.stat(name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise ValueError('retained test or lifecycle state')
        except FileNotFoundError:
            continue
    with parent(values['raft']) as (directory, name):
        descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=directory)
        try:
            info = os.fstat(descriptor)
            require(info.st_uid == 100 and info.st_gid == 1000 and stat.S_IMODE(info.st_mode) == 0o750,
                    'unsafe Raft directory')
            require(not os.listdir(descriptor), 'Raft is not pristine')
            require(identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == identity(info),
                    'Raft binding changed')
        finally:
            os.close(descriptor)
    return {'pristine': True}


def tls(values):
    ca = read(values['ca'], 0o644)
    leaf = read(values['leaf'], 0o644)
    assert ca is not None and leaf is not None
    require(isinstance(values['hostname'], str)
            and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}', values['hostname']) is not None,
            'invalid hostname')
    require(hashlib.sha256(ca).hexdigest() == values['ca_sha256'], 'CA changed')
    require(hashlib.sha256(leaf).hexdigest() == values['leaf_sha256'], 'leaf changed')
    require(type(values['port']) is int and 0 < values['port'] < 65536, 'invalid port')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=ca.decode('ascii'))
    expected_der = ssl.PEM_cert_to_DER_cert(leaf.decode('ascii'))
    deadline = time.monotonic() + 30
    while True:
        require(time.monotonic() < deadline, 'TLS readiness deadline exceeded')
        authenticated = False
        try:
            with socket.create_connection(('127.0.0.1', values['port']), timeout=2) as connection:
                with context.wrap_socket(connection, server_hostname=values['hostname']) as stream:
                    require(stream.getpeercert(binary_form=True) == expected_der, 'unexpected served leaf')
                    authenticated = True
                    stream.sendall(('GET /v1/sys/health HTTP/1.1\r\nHost: ' + values['hostname']
                                    + '\r\nConnection: close\r\n\r\n').encode('ascii'))
                    response = http.client.HTTPResponse(stream)
                    response.begin()
                    body = response.read(65537)
                    require(len(body) <= 65536 and response.status == 501, 'unexpected health response')
                    health = json.loads(body)
                    require(isinstance(health, dict) and health.get('initialized') is False
                            and health.get('sealed') is True and health.get('standby') is True
                            and health.get('version') == '2.6.1', 'unexpected typed health')
                    return {'tls': True, 'version': '2.6.1'}
        except (ConnectionRefusedError, TimeoutError, ConnectionResetError, ssl.SSLEOFError):
            # A starting listener may accept then reset/close before its TLS
            # handshake. Never retry certificate/pin failures or any HTTP-stage
            # failure after authenticating the peer (including truncated EOF).
            if authenticated:
                raise
            if time.monotonic() >= deadline:
                raise ValueError('TLS readiness deadline exceeded') from None
            time.sleep(1)


def copies(values):
    root = '/var/lib/platform-config/openbao-pki-test/config/'
    config = read(root + 'proof.hcl', 0o440, 1000)
    fullchain = read(root + 'fullchain.crt', 0o440, 1000)
    assert config is not None and fullchain is not None
    require(hashlib.sha256(config).hexdigest() == values['config_sha256'],
            'temporary configuration drift')
    require(hashlib.sha256(fullchain).hexdigest() == values['fullchain_sha256'],
            'temporary fullchain drift')
    require(read(root + 'tls.key', 0o440, 1000) == read(values['version_path'] + '/tls.key', 0o640, 1000),
            'temporary key drift')
    return {'copies': True}


def main():
    try:
        values = json.loads(sys.argv[2])
        result = {'observe': observe, 'pristine': pristine, 'tls': tls, 'copies': copies}[sys.argv[1]](values)
        print(canonical(result).decode(), end='')
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        sys.exit('OpenBao certificate test observation failed; retain unknown state for reviewed recovery')


if __name__ == '__main__':
    main()
