"""Read-only etcd PKI admission, executed from pinned public bytes.

No installed code is loaded. Exclude concurrent PKI and out-of-band path changes.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import time


HELPERS = {
    'etcd': ('/usr/local/libexec/platform-monitoring-etcd-pki', 0o755),
    'certificate': ('/usr/local/libexec/platform_pki_certificate.py', 0o644),
    'trust': ('/usr/local/libexec/platform-pki-host-local-trust', 0o755),
}
CA_PATH = '/etc/platform-config/monitoring-etcd-ca.crt'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def decoded(value, digest):
    data = base64.b64decode(value, validate=True)
    require(hashlib.sha256(data).hexdigest() == digest, 'public source digest changed')
    return data


def validate_public(values, *, preparation=False):
    """Reuse frozen pure trust and two-certificate CA validators without target IO."""
    modules = {}
    for name in ('trust', 'certificate'):
        data = decoded(values['helper_content'][name], values['helper_sha256'][name])
        module = {'__name__': '_etcd_preflight_' + name}
        exec(compile(data, '<pinned-' + name + '>', 'exec'), module)
        modules[name] = module
    trust, certificate = modules['trust'], modules['certificate']
    contents = {name: decoded(data, values['trust_sha256'][name]) for name, data in values['trust_content'].items()}
    require(set(contents) == set(trust['TRUST_NAMES']), 'incomplete public trust')
    requester, response = values['requester_principal'], values['response_principal']
    require(all(isinstance(value, str) and trust['IDENTITY_RE'].fullmatch(value)
                for value in (requester, response)), 'invalid trust principal')
    approver = trust['validate_policy'](contents['policy'], response)
    requesters = trust['parse_allowed_signers'](contents['requesters.allowed_signers'], 'requesters')
    approvers = trust['parse_allowed_signers'](contents['approvers.allowed_signers'], 'approvers')
    responses = trust['parse_allowed_signers'](contents['responses.allowed_signers'], 'responses')
    require(requester in requesters and set(approvers) == {approver} and set(responses) == {response},
            'trust principal mismatch')
    ca = decoded(values['ca_content'], values['ca_sha256'])
    intermediate, root = certificate['pem_certificates'](ca, 2, 'validation CA chain')
    certificate['require_ca'](intermediate, 0, 'validation intermediate')
    certificate['require_ca'](root, 1, 'validation root')
    try:
        intermediate.extensions.get_extension_for_class(certificate['x509'].SubjectKeyIdentifier)
    except certificate['x509'].ExtensionNotFound as error:
        raise ValueError('validation intermediate is missing its subject key identifier') from error
    require(intermediate.issuer == root.subject and root.issuer == root.subject, 'CA issuer mismatch')
    certificate['verify_certificate_signature'](intermediate, root, 'validation intermediate')
    certificate['verify_certificate_signature'](root, root, 'validation root')
    now = int(time.time())
    days = values['validity_days']
    require(type(days) is int and 1 <= days <= 365000, 'invalid validity days')
    for cert in (intermediate, root):
        require(int(cert.not_valid_before_utc.timestamp()) <= now < int(cert.not_valid_after_utc.timestamp()),
                'CA chain is not currently valid')
        if preparation:
            require(int(cert.not_valid_after_utc.timestamp()) >= now + days * 86400,
                    'CA validity does not cover requested lifetime')
    return certificate, requesters[requester]


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class TargetPins:
    def __init__(self):
        self.descriptors = []
        self.bindings = []
        self.absent = []

    def directory(self, path, mode=None):
        path = str(path)
        require(path.startswith('/') and os.path.normpath(path) == path, 'noncanonical target path')
        descriptor = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.descriptors.append(descriptor)
        self.safe_directory(os.fstat(descriptor))
        for name in path.split('/')[1:]:
            if not name:
                continue
            parent = descriptor
            descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            self.descriptors.append(descriptor)
            metadata = os.fstat(descriptor)
            self.safe_directory(metadata)
            self.bindings.append((parent, name, descriptor, identity(metadata)))
        if mode is not None:
            require(stat.S_IMODE(os.fstat(descriptor).st_mode) == mode, 'unsafe target directory mode')
        return descriptor

    @staticmethod
    def safe_directory(info):
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
                'unsafe target ancestor')

    def exists(self, path):
        path = Path(path)
        parent = self.directory(path.parent)
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            return True
        except FileNotFoundError:
            self.absent.append((parent, path.name))
            return False

    def file(self, path, mode, digest=None, maximum=1024 * 1024, empty=False):
        path = Path(path)
        parent = self.directory(path.parent)
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOATIME,
                             dir_fd=parent)
        self.descriptors.append(descriptor)
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == mode and (0 if empty else 1) <= info.st_size <= maximum,
                'unsafe target file metadata')
        self.bindings.append((parent, path.name, descriptor, identity(info)))
        data = bytearray()
        while len(data) <= maximum:
            chunk = os.read(descriptor, min(65536, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        require(len(data) == info.st_size, 'target file changed while reading')
        if digest is not None:
            require(hashlib.sha256(data).hexdigest() == digest, 'target file drift')
        return bytes(data)

    def recheck(self):
        for parent, name, descriptor, expected in self.bindings:
            require(identity(os.fstat(descriptor)) == expected
                    and identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected,
                    'target binding changed')
        for parent, name in self.absent:
            try:
                os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise ValueError('absent target appeared')

    def close(self):
        for descriptor in reversed(self.descriptors):
            os.close(descriptor)


def inspect(values):
    certificate, requester = validate_public(values['public'], preparation=values['preparation'])
    common, dns, _ = certificate['validate_sans'](values['common_name'], values['dns_sans'], values['ip_sans'])
    require(common in dns, 'CN missing from DNS SANs')
    require(all(shutil.which(tool) for tool in ('openssl', 'ssh-keygen')), 'request runtime missing')
    pins = TargetPins()
    try:
        present = []
        for name, (path, mode) in HELPERS.items():
            pins.directory(Path(path).parent, 0o755)
            exists = pins.exists(path)
            present.append(exists)
            if exists:
                pins.file(path, mode, values['public']['helper_sha256'][name])
        ca_exists = pins.exists(CA_PATH)
        if ca_exists:
            pins.file(CA_PATH, 0o644, values['public']['ca_sha256'])
        key = pins.file(values['signing_key'], 0o600, maximum=65536)
        descriptor = certificate['memfd'](key, 'requester signing key')
        try:
            public_key = subprocess.run(['ssh-keygen', '-y', '-P', '', '-f', '/proc/self/fd/' + str(descriptor)],
                                        pass_fds=(descriptor,), stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
            require(public_key.returncode == 0 and not public_key.stderr, 'requester key is unavailable')
            fields = public_key.stdout.decode('ascii').strip().split()
            require(fields[:2] == ['ssh-ed25519', requester], 'requester key mismatch')
        finally:
            os.close(descriptor)
        state = Path(values['state'])
        trust_exists = pins.exists(state)
        if trust_exists:
            descriptor = pins.directory(state, 0o700)
            require(set(os.listdir(descriptor)) == {'lock', 'trust'}, 'retained or partial identity state')
            pins.file(state / 'lock', 0o600, maximum=0, empty=True)
            descriptor = pins.directory(state / 'trust', 0o700)
            require(set(os.listdir(descriptor)) == {values['trust_id']}, 'foreign or partial trust')
            directory = state / 'trust' / values['trust_id']
            descriptor = pins.directory(directory, 0o700)
            require(set(os.listdir(descriptor)) == set(values['public']['trust_sha256']), 'partial trust files')
            for name, digest in values['public']['trust_sha256'].items():
                pins.file(directory / name, 0o600, digest, maximum=65536)
        for name in ('pending', 'versions'):
            exists = pins.exists(values[name])
            if values['preparation']:
                require(not exists, 'retained request or version state')
        exchange = Path(values['exchange'])
        exchange_exists = pins.exists(exchange)
        if exchange_exists:
            pins.directory(exchange, 0o755)
        service = exchange / values['service']
        service_exists = exchange_exists and pins.exists(service)
        if service_exists:
            descriptor = pins.directory(service, 0o755)
            require(set(os.listdir(descriptor)) <= {'requests', 'responses'}, 'foreign exchange state')
        exchange_complete = service_exists
        traversal = {exchange.parent, *exchange.parents}
        for path in (exchange, service, service / 'requests', service / 'responses'):
            if path == exchange:
                exists = exchange_exists
            elif path == service:
                exists = service_exists
            else:
                exists = service_exists and pins.exists(path)
            exchange_complete = exchange_complete and exists
            if exists:
                descriptor = pins.directory(path, 0o755)
                traversal.add(path)
                if values['preparation'] and path.name in ('requests', 'responses'):
                    require(not os.listdir(descriptor), 'retained exchange payload')
        uid = values['owner_uid']
        require(type(uid) is int and uid > 0, 'transfer UID must be nonroot')
        account = pwd.getpwuid(uid)
        child = os.fork()
        if child == 0:
            try:
                os.initgroups(account.pw_name, account.pw_gid)
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)
                os._exit(0 if all(os.access(path, os.X_OK) for path in traversal) else 1)
            except OSError:
                os._exit(1)
        _, status = os.waitpid(child, 0)
        require(status == 0, 'transfer identity cannot traverse exchange')
        exact = all(present) and ca_exists and trust_exists and exchange_complete
        require(not trust_exists or exact, 'partial retained preparation requires reviewed recovery')
        require(values['preparation'] or exact, 'etcd PKI preparation is incomplete')
        pins.recheck()
        return {'state': 'exact' if exact else 'absent', 'trust': 'exact' if trust_exists else 'absent'}
    finally:
        pins.close()


if __name__ == '__main__':
    try:
        print(json.dumps(inspect(json.load(sys.stdin)), sort_keys=True))
    except Exception:
        sys.exit('Etcd PKI preparation is unsafe or incomplete; reviewed recovery/provisioning required')
