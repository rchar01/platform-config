"""Disposable etcd configuration/TLS proof; sent by Ansible, never installed.

The stopped-stage implementation remains the authority for source admission.
Only temporary copies enter the isolated container; no service paths are mounted.
"""

import sys

sys.dont_write_bytecode = True

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
from types import ModuleType


PODMAN = '/usr/bin/podman'
NSENTER = '/usr/bin/nsenter'
IP = '/usr/sbin/ip'
PYTHON = '/usr/bin/python3'
RUN = Path('/run')
PREFIX = 'platform-etcd-validation-'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}
MAXIMUM = 16 * 1024 * 1024


def require(value, reason):
    if not value:
        raise ValueError(reason)


def command(argv, *, timeout=20, pass_fds=(), accept=(0,)):
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=ENV, cwd='/', pass_fds=pass_fds,
                             start_new_session=True)
    try:
        stdout, stderr = child.communicate(timeout=timeout)
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=3)
        raise
    result = subprocess.CompletedProcess(argv, child.returncode, stdout, stderr)
    require(result.returncode in accept and len(result.stdout) <= 131072
            and len(result.stderr) <= 131072, 'native-command')
    return result


def prerequisites():
    for executable in (PODMAN, NSENTER, IP, PYTHON):
        resolved = Path(executable).resolve(strict=True)
        for path in (resolved, *resolved.parents):
            info = path.stat()
            require(info.st_uid == 0 and not info.st_mode & 0o022, 'tool-metadata')
        require(resolved.is_file() and os.access(resolved, os.X_OK), 'required-tool')
    info = RUN.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not info.st_mode & 0o022, 'workspace-parent')
    require(not any(path.name.startswith(PREFIX) for path in RUN.iterdir()), 'retained-validation')
    capabilities = re.findall(r'^CapEff:\s*([0-9a-fA-F]+)$', Path('/proc/self/status').read_text(), re.M)
    require(len(capabilities) == 1 and int(capabilities[0], 16) & ((1 << 21) | (1 << 12))
            == ((1 << 21) | (1 << 12)), 'namespace-capabilities')


def validation_config(staging, local):
    """Closed singleton derivation; all TLS, identity and other flags survive.

    Fresh three-member etcd does not serve client TLS until quorum publishes its
    attributes. A singleton is necessary for this isolated local-listener proof.
    """
    config = staging['config']
    for kind, port in (('client', 2379), ('peer', 2380)):
        original = f'listen-{kind}-urls: "https://{local["address"]}:{port}"\n'
        require(config.count(original) == 1, 'listen-binding')
        config = config.replace(original, f'listen-{kind}-urls: "https://0.0.0.0:{port}"\n')
    original = 'initial-cluster: "' + ','.join(f'{node["name"]}=https://{node["dns"]}:2380' for node in local['members']) + '"\n'
    require(config.count(original) == 1, 'cluster-binding')
    config = config.replace(original, f'initial-cluster: "{local["name"]}=https://{local["dns"]}:2380"\n')
    token = json.loads(staging['contract'])['cluster']['token']
    original = 'initial-cluster-token: ' + json.dumps(token) + '\n'
    require(config.count(original) == 1, 'token-binding')
    config = config.replace(original, 'initial-cluster-token: "isolated-' + staging['revision'] + '"\n')
    return config.encode()


def write(path, data, *, mode=0o600, gid=0):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, 'wb') as stream:
        os.fchown(stream.fileno(), 0, gid)
        os.fchmod(stream.fileno(), mode)
        stream.write(data)


def negative_identity(work):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone

    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'isolated-untrusted-client')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .sign(key, hashes.SHA384()))
    write(work / 'untrusted.crt', cert.public_bytes(serialization.Encoding.PEM))
    write(work / 'untrusted.key', key.private_bytes(serialization.Encoding.PEM,
                                                 serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


# Runs with the host filesystem and Python, but only the held container network
# namespace. No resolver, proxy, external endpoint or image-side tool is needed.
PROBE = r'''
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import sys
import time

work, address, hostname, peer_urls, leaf_sha256 = json.loads(sys.argv[1])
work = Path(work)

def request(port, mode):
    context = ssl.create_default_context(cafile=str(work / ('untrusted.crt' if mode == 'trust' else 'config/pki/ca.crt')))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    if mode != 'missing':
        cert, key = ('untrusted.crt', 'untrusted.key') if mode == 'client' else ('config/pki/tls.crt', 'config/pki/tls.key')
        context.load_cert_chain(str(work / cert), str(work / key))
    name = 'rejected-' + hashlib.sha256(work.name.encode()).hexdigest()[:32] + '.invalid' if mode == 'hostname' else hostname
    with socket.create_connection((address, port), timeout=3, source_address=(address, 0)) as raw:
        with context.wrap_socket(raw, server_hostname=name) as tls:
            assert hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() == leaf_sha256
            path = '/version' if port == 2379 else '/members'
            tls.sendall(('GET ' + path + ' HTTP/1.1\r\nHost: ' + hostname + '\r\nConnection: close\r\n\r\n').encode())
            response = http.client.HTTPResponse(tls)
            response.begin()
            body = response.read(65537)
            assert response.status == 200 and len(body) <= 65536
            value = json.loads(body)
            if port == 2379:
                assert value['etcdserver'] == '3.6.14'
            else:
                assert type(value) is list and len(value) == 1
                assert sorted(url for member in value for url in member['peerURLs']) == sorted(peer_urls)
                assert len({member['id'] for member in value}) == 1
                assert response.getheader('X-Etcd-Cluster-ID')

for port in (2379, 2380):
    # A bound socket precedes client TLS readiness during singleton election.
    # Retry only startup timeouts/refusal; certificate or application errors fail.
    for attempt in range(10):
        try:
            request(port, 'valid')
            break
        except (TimeoutError, ConnectionRefusedError):
            if attempt == 9:
                raise
            time.sleep(0.5)
    for mode in ('trust', 'hostname', 'missing', 'client'):
        try:
            request(port, mode)
        except ssl.SSLCertVerificationError as error:
            assert mode in ('trust', 'hostname')
            assert (error.verify_code == 62) if mode == 'hostname' else (error.verify_code in (18, 19, 20, 21))
        except ssl.SSLError as error:
            assert mode in ('missing', 'client')
            assert error.reason in ('TLSV1_ALERT_UNKNOWN_CA', 'SSLV3_ALERT_BAD_CERTIFICATE',
                                    'TLSV13_ALERT_CERTIFICATE_REQUIRED', 'SSLV3_ALERT_HANDSHAKE_FAILURE')
        else:
            raise AssertionError('TLS negative probe was accepted')
    request(port, 'valid')
print('validated')
'''


class Runtime:
    def __init__(self, image, work, local, members):
        self.image, self.work, self.local, self.members = image, work, local, members
        self.cid = None
        self.created = False
        self.namespace = None
        self.namespace_identity = None

    def inspect(self):
        observed = json.loads(command([PODMAN, 'container', 'inspect', self.cid]).stdout)
        require(type(observed) is list and len(observed) == 1, 'container-inspect')
        value = observed[0]
        require(value['Id'] == self.cid and value['Name'].lstrip('/') == self.work.name
                and value['Config']['Labels'].get('platform.etcd.validation') == self.work.name,
                'container-ownership')
        require(value['ImageName'] == self.image and value['Config']['User'] == '10001:10001'
                and value['HostConfig']['NetworkMode'] == 'none'
                and value['HostConfig']['ReadonlyRootfs'] is True
                and value['HostConfig']['Privileged'] is False, 'container-contract')
        if self.namespace_identity is not None and value['State']['Running']:
            observed = os.stat(f'/proc/{value["State"]["Pid"]}/ns/net')
            require((observed.st_dev, observed.st_ino) == self.namespace_identity, 'namespace-owner')
        return value

    def net(self, argv, *, timeout=20):
        return command([NSENTER, f'--net=/proc/self/fd/{self.namespace}', '--', *argv],
                       timeout=timeout, pass_fds=(self.namespace,))

    def start(self):
        # Podman derives tmpfs ownership from --user via U; explicit uid/gid
        # options are rejected. No copy-up or host data bind is involved.
        argv = [PODMAN, 'create', '--name', self.work.name, '--cidfile', str(self.work / 'cid'),
                '--label', 'platform.etcd.validation=' + self.work.name,
                '--network=none', '--pull=never', '--read-only', '--user=10001:10001',
                '--cap-drop=all', '--security-opt=no-new-privileges', '--image-volume=ignore',
                '--systemd=false', '--restart=no', '--timeout=120', '--log-driver=none',
                '--tmpfs=/var/lib/etcd:rw,noexec,nosuid,nodev,U,notmpcopyup,mode=0700,size=256m',
                '--volume', str(self.work / 'config') + ':/etc/etcd:ro,Z']
        for member in self.members:
            argv += ['--add-host', member['dns'] + ':' + member['address']]
        argv += ['--entrypoint=/usr/local/bin/etcd', self.image, '--config-file=/etc/etcd/etcd.yml']
        # If create is interrupted, the CID file (or retained workspace) is the
        # only cleanup authority; never discover and remove a container by name.
        self.created = True
        command(argv)
        self.read_cid()
        self.inspect()
        command([PODMAN, 'start', self.cid])
        value = self.inspect()
        require(value['State']['Running'] is True and type(value['State']['Pid']) is int
                and value['State']['Pid'] > 1 and value['HostConfig']['NetworkMode'] == 'none', 'isolated-running')
        self.namespace = os.open(f'/proc/{value["State"]["Pid"]}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        info = os.fstat(self.namespace)
        self.namespace_identity = (info.st_dev, info.st_ino)
        require(info.st_ino != os.stat('/proc/self/ns/net').st_ino, 'network-isolation')
        self.inspect()
        routes = json.loads(self.net([IP, '-j', 'route', 'show', 'table', 'all']).stdout)
        require(type(routes) is list and all(route.get('dev') == 'lo' and route.get('type') in ('local', 'broadcast')
                                           for route in routes), 'network-routes')
        links = json.loads(self.net([IP, '-j', 'link', 'show']).stdout)
        require(type(links) is list and len(links) == 1 and links[0]['ifname'] == 'lo', 'network-isolation')
        self.net([IP, 'address', 'add', self.local['address'] + '/32', 'dev', 'lo'])
        self.net([IP, 'link', 'set', 'lo', 'up'])

    def read_cid(self):
        path = self.work / 'cid'
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o022 and info.st_size <= 65, 'cid-file')
        cid = path.read_text().strip()
        require(re.fullmatch('[0-9a-f]{64}', cid) and (self.cid is None or self.cid == cid), 'container-id')
        self.cid = cid

    def prove(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        leaf = x509.load_pem_x509_certificate((self.work / 'config/pki/tls.crt').read_bytes())
        leaf_sha256 = hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest()
        payload = json.dumps([str(self.work), self.local['address'], self.local['dns'],
                              [f'https://{self.local["dns"]}:2380'], leaf_sha256])
        self.inspect()
        result = self.net([PYTHON, '-c', PROBE, payload], timeout=55)
        require(result.stdout == b'validated\n' and not result.stderr, 'tls-proof')

    def cleanup(self, success):
        if self.namespace is not None:
            os.close(self.namespace)
            self.namespace = None
        if self.created:
            # Missing/unknown CID after failed create is retained for review.
            self.read_cid()
            value = self.inspect()
            require(not success or value['State']['Running'] is True, 'premature-exit')
            command([PODMAN, 'stop', '--time=10', self.cid])
            stopped = self.inspect()
            require(stopped['State']['Running'] is False, 'container-stop')
            clean_exit = type(stopped['State']['ExitCode']) is int and stopped['State']['ExitCode'] == 0
            command([PODMAN, 'rm', self.cid])
            result = command([PODMAN, 'container', 'exists', self.cid], accept=(1,))
            require(not result.stdout and not result.stderr, 'container-absence')
            require(not success or clean_exit, 'container-exit')


def disposable(stage, staging, local, files, recheck):
    prerequisites()
    work = RUN / (PREFIX + secrets.token_hex(16))
    work.mkdir(mode=0o700)
    workspace_identity = (work.stat().st_dev, work.stat().st_ino)
    runtime = Runtime(stage.IMAGE, work, local, local['members'])
    cleaned = False
    success = False
    try:
        for path in (work / 'config', work / 'config/pki'):
            path.mkdir(mode=0o750)
            os.chown(path, 0, 10001)
            os.chmod(path, 0o750)
        for relative, (data, mode, gid) in files.items():
            if relative == 'etcd.yml':
                data = validation_config(staging, local)
            write(work / 'config' / relative, data, mode=mode, gid=gid)
        negative_identity(work)
        recheck()
        runtime.start()
        runtime.prove()
        success = True
    finally:
        runtime.cleanup(success)
        cleaned = True
        # Only this invocation's fresh workspace, after verified CID removal.
        info = work.lstat()
        require(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == workspace_identity
                and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o700), 'workspace-identity')
        shutil.rmtree(work)
    require(cleaned and success, 'validation-incomplete')
    recheck()


def execute(payload, action):
    require(action in ('check', 'test') and os.geteuid() == os.getegid() == 0, 'command-root')
    require(type(payload) is dict and set(payload) == {'staging_source', 'staging'}, 'payload')
    require(type(payload['staging_source']) is str and len(payload['staging_source']) <= 131072, 'source')
    stage = ModuleType('_etcd_validation_staging')
    exec(compile(payload['staging_source'], '<fixed-stopped-stage>', 'exec'), stage.__dict__)
    values = payload['staging']
    # Reuse the complete closed input and native preflight, then hold the same
    # source and destination locks/pins across temporary use and final checks.
    require(stage.execute(values, 'check')['state'] == 'staged', 'staged-required')
    core, helpers, trust, ca = stage.load_core(values['public'])
    boundary = {'__name__': '_isolated_etcd_boundary'}
    exec(compile(values['boundary_source'], '<fixed-etcd-boundary>', 'exec'), boundary)
    local = boundary['contract'](values['boundary'])
    args = stage.arguments(values, local, core)
    contract = stage.content(values, local)
    with ExitStack() as stack:
        pins = stage.Pins(core, stack)
        version, locked, protected = stage.source_pins(pins, values, args, helpers, trust, ca)
        for path in (stage.CONFIG.parent, stage.QUADLET.parent):
            directory = pins.directory(path)
            require(protected.isdisjoint(identity[:2] for identity in directory.identities), 'destination-pki-alias')
            identity = core.dir_identity(os.fstat(directory.fd))[:2]
            require(identity not in locked, 'overlapping-locks')
            stage.lock(directory.fd, action == 'test')
            locked.add(identity)
        original = stage.authenticate(pins, values, version)
        mapping = [('ca-chain.crt', 'pki/ca.crt', 0o644, 0), ('fullchain.crt', 'pki/tls.crt', 0o644, 0),
                   ('tls.key', 'pki/tls.key', 0o640, 10001)]
        require([hashlib.sha256(original[name]).hexdigest() for name, _, _, _ in mapping]
                == contract['pki_checksums'], 'pki-checksums')
        files = {dest: (original[name], mode, gid) for name, dest, mode, gid in mapping}
        files.update({'etcd.yml': (values['config'].encode(), 0o640, 10001),
                      'bundle-contract.json': (values['contract'].encode(), 0o640, 10001)})

        def recheck():
            pins.recheck()
            require(stage.authenticate(pins, values, version) == original, 'source-drift')
            require(stage.inspect_destination(pins, values, files) == 'staged', 'staged-required')

        recheck()
        workspace_parent = pins.directory(RUN)
        # A lexically separate /run can be a bind alias into protected state.
        # Reject before mkdir, not merely when the later tree recheck notices it.
        protected.update(core.dir_identity(os.fstat(pins.directories[str(path)].fd))[:2]
                         for path in (stage.CONFIG, stage.CONFIG / 'bundles',
                                      stage.CONFIG / 'bundles' / values['revision'],
                                      stage.CONFIG / 'bundles' / values['revision'] / 'pki'))
        require(protected.isdisjoint(identity[:2] for identity in workspace_parent.identities),
                'workspace-source-alias')
        stage.boundary_check(boundary, values['boundary'], local)
        prerequisites()
        if action == 'test':
            disposable(stage, values, local, files, recheck)
            stage.boundary_check(boundary, values['boundary'], local)
        recheck()
    return dict(schema=1, state='ready' if action == 'check' else 'validated',
                changed=action == 'test', revision=values['revision'])


def main():
    def interrupted(signum, frame):
        raise RuntimeError('interrupted')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        require(len(sys.argv) == 2, 'command')
        raw = sys.stdin.buffer.read(MAXIMUM + 1)
        require(len(raw) <= MAXIMUM, 'payload-size')
        result = execute(json.loads(raw), sys.argv[1])
    except Exception:
        print('Isolated etcd validation failed; retained temporary state requires review', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
