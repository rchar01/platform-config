"""Initial source-file handoff of authenticated target-local etcd PKI.

Sent through Ansible, never installed. Directory locks coordinate this entry and
the existing PKI writers only; exclude all other lifecycle/out-of-band mutations.
Interrupted publication is deliberately retained for reviewed recovery.
"""

import base64
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
from types import ModuleType
from typing import Any


CONFIG = Path('/etc/monitoring/etcd')
QUADLET = Path('/etc/containers/systemd/monitoring-etcd.container')
CA = '/etc/platform-config/monitoring-etcd-ca.crt'
HELPERS = {
    'etcd': ('/usr/local/libexec/platform-monitoring-etcd-pki', 0o755),
    'certificate': ('/usr/local/libexec/platform_pki_certificate.py', 0o644),
    'trust': ('/usr/local/libexec/platform-pki-host-local-trust', 0o755),
}
CORE_SHA256 = '5ebaa51e239d8e8bbbf838dc782bb9bab873577b52f369567b291c8e0742d862'
IMAGE_DIGEST = 'sha256:a491baeaa0cb0c9cd89c0062ac44ece53886e3e5bddad18d2daf36678ce665b6'
IMAGE = 'gcr.io/etcd-development/etcd@' + IMAGE_DIGEST
MANIFEST = 'sha256:6efdcd9a81c9063554d107d0c163523e8bc1984d1245d914b56065f614d4d67b'
TRUST_NAMES = {'policy', 'requesters.allowed_signers', 'approvers.allowed_signers', 'responses.allowed_signers'}
MAXIMUM = 1024 * 1024
TEXT_MAXIMUM = 131072
PAYLOAD_MAXIMUM = 8 * MAXIMUM
COMMON = {'state-root', 'pending-root', 'versions-root', 'service', 'target', 'trust-id',
          'inventory-sha256', 'common-name', 'validity-days', 'minimum-remaining-lifetime-seconds',
          'validation-ca', 'validation-ca-sha256', 'exchange-root', 'owner-uid',
          'request-signing-key', 'request-ttl-seconds', 'response-principal'}
SCAN_ROOTS = ('/etc/containers/systemd', '/run/containers/systemd', '/usr/share/containers/systemd',
              '/etc/systemd/system', '/run/systemd/system', '/usr/lib/systemd/system',
              '/run/systemd/generator', '/run/systemd/generator.early', '/run/systemd/generator.late')


def require(value, reason):
    if not value:
        raise ValueError(reason)


def shape(value, keys):
    require(type(value) is dict and set(value) == set(keys), 'shape')


def text(value, maximum=TEXT_MAXIMUM):
    require(type(value) is str and 0 < len(value.encode('utf-8')) <= maximum
            and '\0' not in value and '\r' not in value, 'text')
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_value(data):
    def pairs(items):
        value = dict(items)
        require(len(value) == len(items), 'duplicate-json-key')
        return value

    def constant(_):
        raise ValueError('json-constant')

    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def decode(value, expected, maximum=MAXIMUM):
    text(value, 2 * maximum)
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected), 'digest')
    data = base64.b64decode(value, validate=True)
    require(0 < len(data) <= maximum and base64.b64encode(data).decode('ascii') == value
            and digest(data) == expected, 'public-source')
    return data


def load_core(public):
    shape(public, {'helper_content', 'helper_sha256', 'trust_content', 'trust_sha256',
                   'ca_content', 'ca_sha256', 'requester_principal', 'response_principal', 'validity_days'})
    for field in ('helper_content', 'helper_sha256'):
        shape(public[field], HELPERS)
    for field in ('trust_content', 'trust_sha256'):
        shape(public[field], TRUST_NAMES)
    helpers = {name: decode(public['helper_content'][name], public['helper_sha256'][name]) for name in HELPERS}
    require(digest(helpers['certificate']) == CORE_SHA256, 'frozen-core')
    trust = {name: decode(public['trust_content'][name], public['trust_sha256'][name], 65536) for name in TRUST_NAMES}
    ca = decode(public['ca_content'], public['ca_sha256'])
    require(type(public['validity_days']) is int and public['validity_days'] == 2192, 'leaf-lifetime')
    for field in ('requester_principal', 'response_principal'):
        require(re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', text(public[field], 253)), 'principal')
    core = ModuleType('_stopped_etcd_certificate')
    exec(compile(helpers['certificate'], '<frozen-certificate-core>', 'exec'), core.__dict__)
    return core, helpers, trust, ca


def arguments(values, local, core):
    argv = values['pki_arguments']
    require(type(argv) is list and 36 <= len(argv) <= 256 and len(argv) % 2 == 0, 'arguments')
    args: dict[str, Any] = {'dns-san': [], 'ip-san': []}
    for flag, value in zip(argv[::2], argv[1::2]):
        require(type(flag) is str and flag.startswith('--') and flag[2:] in COMMON | {'dns-san', 'ip-san'}, 'flag')
        name = flag[2:]
        text(value, 4096)
        require(not value.startswith('-') and '\n' not in value, 'argument-value')
        if name in ('dns-san', 'ip-san'):
            args[name].append(value)
        else:
            require(name not in args, 'duplicate-flag')
            args[name] = value
    shape(args, COMMON | {'dns-san', 'ip-san'})
    roots = [args[name] for name in ('state-root', 'pending-root', 'versions-root', 'exchange-root')]
    paths = [*roots, args['request-signing-key'], args['validation-ca'], *(item[0] for item in HELPERS.values())]
    for path in paths:
        core.canonical_path(path, 'PKI input')
    for index, left in enumerate(paths):
        for right in [*paths[index + 1:], str(CONFIG), str(QUADLET.parent), '/srv/monitoring/etcd',
                      '/var/lib/platform-config/monitoring-etcd-bootstrap.json']:
            require(os.path.commonpath((left, right)) not in {left, right}, 'overlapping-paths')
    require(values['boundary']['pki_roots'] == roots[:3]
            and Path(args['pending-root']).name == 'tls-pending'
            and Path(args['versions-root']).name == 'tls-versions', 'pki-roots')
    require(args['validation-ca'] == CA and args['validation-ca-sha256'] == values['public']['ca_sha256'], 'ca-binding')
    require(args['service'] == local['service'] and args['target'] == local['target']
            and values['public']['requester_principal'] == local['target']
            and args['response-principal'] == values['public']['response_principal'], 'identity-binding')
    require(args['common-name'] == local['dns'] and local['dns'] in args['dns-san']
            and args['ip-san'] in ([], [local['address']]), 'sans')
    core.validate_sans(args['common-name'], args['dns-san'], args['ip-san'])
    require(len({name.lower() for name in args['dns-san']}) == len(args['dns-san']), 'sans')
    require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}', args['trust-id']), 'trust-id')
    core.require_digest(args['inventory-sha256'], 'inventory')
    for name, maximum in (('owner-uid', 2**32 - 2), ('request-ttl-seconds', 604800),
                          ('minimum-remaining-lifetime-seconds', 2**63 - 1), ('validity-days', 365000)):
        require(re.fullmatch('[1-9][0-9]{0,18}', args[name]) and int(args[name]) <= maximum, 'integer-argument')
    require(args['validity-days'] == str(values['public']['validity_days']), 'validity-binding')
    version = text(values['version_path'], 4096)
    core.canonical_path(version, 'version')
    require(str(Path(version).parent) == args['versions-root']
            and re.fullmatch('[0-9a-f]{32}', Path(version).name), 'version-path')
    return args


def content(values, local):
    contract_text = text(values['contract'])
    require(type(values['revision']) is str and digest(contract_text.encode()) == values['revision'], 'revision')
    contract = json_value(contract_text)
    shape(contract, {'image', 'member', 'cluster', 'ports', 'logging', 'pki_checksums', 'template_checksums'})
    require(contract['image'] == dict(reference=IMAGE, manifest_digest=MANIFEST, architecture='amd64',
                                      runtime_uid='10001', runtime_gid='10001'), 'runtime-profile')
    require(contract['member'] == {name: local[name] for name in ('name', 'address', 'dns')}, 'member')
    shape(contract['cluster'], {'members', 'token', 'state'})
    require(contract['cluster']['members'] == local['members'] and contract['cluster']['state'] == 'new', 'cluster')
    token = text(contract['cluster']['token'], 128)
    require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', token), 'token')
    require(contract['ports'] == {'client': 2379, 'peer': 2380}
            and all(type(value) is int for value in contract['ports'].values()), 'ports')
    shape(contract['logging'], {'logger', 'level'})
    require(contract['logging']['logger'] == 'zap' and contract['logging']['level'] in ('error', 'warn', 'info'), 'logging')
    for field in ('pki_checksums', 'template_checksums'):
        require(type(contract[field]) is list and len(contract[field]) == 3
                and all(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) for value in contract[field]), 'checksums')
    # This is a closed content validator for the existing templates, not a target
    # renderer or an etcd validator. Even valid extra YAML/Quadlet directives fail.
    scalars = [
        ('name', local['name']), ('data-dir', '/var/lib/etcd'),
        ('listen-client-urls', f"https://{local['address']}:2379"),
        ('advertise-client-urls', f"https://{local['dns']}:2379"),
        ('listen-peer-urls', f"https://{local['address']}:2380"),
        ('initial-advertise-peer-urls', f"https://{local['dns']}:2380"),
        ('initial-cluster', ','.join(f"{member['name']}=https://{member['dns']}:2380" for member in local['members'])),
        ('initial-cluster-token', token), ('initial-cluster-state', 'new'),
    ]
    expected = '---\n' + ''.join(f'{key}: {json.dumps(value)}\n' for key, value in scalars)
    for section in ('client-transport-security', 'peer-transport-security'):
        expected += section + ':\n'
        expected += ''.join(f'  {key}: "/etc/etcd/pki/{name}"\n' for key, name in
                            (('cert-file', 'tls.crt'), ('key-file', 'tls.key'), ('trusted-ca-file', 'ca.crt')))
        expected += '  client-cert-auth: true\n  auto-tls: false\n'
    expected += ('enable-v2: false\nlogger: "zap"\nlog-level: ' + json.dumps(contract['logging']['level'])
                 + '\nlog-outputs:\n  - "stderr"\n')
    require(text(values['config']) == expected, 'config-content')
    quadlet = f'''[Unit]
Description=Monitoring Patroni etcd Member
Wants=network-online.target
After=network-online.target

[Container]
Image={IMAGE}
ContainerName=monitoring-etcd
User=10001:10001
Network=host
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
PodmanArgs=--arch=amd64
Volume=/etc/monitoring/etcd/current:/etc/etcd:ro,Z
Volume=/srv/monitoring/etcd:/var/lib/etcd:Z
Exec=/usr/local/bin/etcd --config-file /etc/etcd/etcd.yml

[Service]
Restart=on-failure
RestartSec=5s
TimeoutStartSec=90s
MemorySwapMax=0

'''
    require(text(values['quadlet']) == quadlet, 'quadlet-content')
    return contract


class Pins:
    """Invocation-local bindings; rereads never replace an earlier identity."""

    def __init__(self, core, stack):
        self.core, self.stack = core, stack
        self.directories, self.files, self.trees = {}, {}, {}

    def directory(self, path, *, gid=0, mode=None, tree=False):
        path = str(path)
        if path not in self.directories:
            directory = self.core.PinnedDirectory.open(path, 'stopped-stage directory', private=False,
                                                       allowed_owner_uids={0}, allowed_owner_gids={0, gid})
            self.stack.callback(directory.close)
            self.directories[path] = directory
            for descriptor in directory.descriptors:
                info = os.fstat(descriptor)
                require(info.st_uid == 0 and info.st_gid in {0, gid} and not info.st_mode & 0o022, 'protected-parent')
        directory = self.directories[path]
        directory.recheck('stopped-stage directory')
        info = os.fstat(directory.fd)
        require(info.st_uid == 0 and info.st_gid == gid
                and (mode is None or stat.S_IMODE(info.st_mode) == mode), 'directory-metadata')
        if tree:
            actual = self.entries(directory)
            require(self.trees.setdefault(path, actual) == actual, 'tree-changed')
        return directory

    def entries(self, directory):
        return {name: (self.core.dir_identity(info) if stat.S_ISDIR(info.st_mode) else self.core.file_identity(info))
                for name, info in self.core.scan(directory, 'stopped-stage tree').items()}

    def file(self, directory, name, *, mode=0o600, gid=0, maximum=MAXIMUM, empty=False):
        data, identity, descriptor = self.core.read_at(directory, name, 'stopped-stage file', mode=mode,
                                                      owner_gid=gid, maximum=maximum, allow_empty=empty, keep_open=True)
        self.stack.callback(os.close, descriptor)
        path = str(Path(directory.path) / name)
        original = self.files.setdefault(path, (directory, name, identity, descriptor))
        require(original[2] == identity, 'file-changed')
        return data

    def recheck(self):
        for path, directory in self.directories.items():
            directory.recheck('stopped-stage directory')
            if path in self.trees:
                require(self.entries(directory) == self.trees[path], 'tree-changed')
        for directory, name, identity, descriptor in self.files.values():
            directory.recheck('stopped-stage file parent')
            require(self.core.file_identity(os.fstat(descriptor)) == identity, 'file-changed')
            self.core.require_snapshot(directory, name, identity, 'stopped-stage file')


def lock(descriptor, exclusive=False):
    fcntl.flock(descriptor, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)


def source_pins(pins, values, args, helpers, trust, ca):
    for name, (path, mode) in HELPERS.items():
        parent = pins.directory(Path(path).parent, mode=0o755)
        require(pins.file(parent, Path(path).name, mode=mode) == helpers[name], 'installed-helper')
    parent = pins.directory(Path(CA).parent)
    require(pins.file(parent, Path(CA).name, mode=0o644) == ca, 'installed-ca')
    pins.file(pins.directory(Path(args['request-signing-key']).parent), Path(args['request-signing-key']).name)
    state = pins.directory(args['state-root'], mode=0o700, tree=True)
    protected = [state]
    require(set(pins.trees[state.path]) == {'lock', 'trust'}, 'state-tree')
    pins.file(state, 'lock', maximum=0, empty=True)
    lock(pins.files[str(Path(state.path) / 'lock')][3])
    locked = set()
    for name in ('pending-root', 'versions-root'):
        parent = pins.directory(Path(args[name]).parent)
        identity = pins.core.dir_identity(os.fstat(parent.fd))[:2]
        if identity not in locked:
            lock(parent.fd)
            locked.add(identity)
        root = pins.directory(args[name], mode=0o700, tree=True)
        protected.append(root)
        require(set(pins.trees[root.path]) == {Path(values['version_path']).name}, 'identity-root')
    trust_root = pins.directory(Path(state.path) / 'trust', mode=0o700, tree=True)
    require(set(pins.trees[trust_root.path]) == {args['trust-id']}, 'trust-root')
    selected = pins.directory(Path(trust_root.path) / args['trust-id'], mode=0o700, tree=True)
    require(set(pins.trees[selected.path]) == TRUST_NAMES, 'trust-tree')
    for name in TRUST_NAMES:
        require(pins.file(selected, name, maximum=65536) == trust[name], 'installed-trust')
    pending = pins.directory(Path(args['pending-root']) / Path(values['version_path']).name, mode=0o700, tree=True)
    require(set(pins.trees[pending.path]) == set(pins.core.PENDING_NAMES), 'pending-tree')
    version = pins.directory(values['version_path'], mode=0o700, tree=True)
    require(set(pins.trees[version.path]) == set(pins.core.VERSION_NAMES), 'version-tree')
    protected.extend((trust_root, selected, pending, version))
    exchange = Path(args['exchange-root'])
    service = exchange / args['service']
    for path in (exchange, service, service / 'requests', service / 'responses'):
        protected.append(pins.directory(path, mode=0o755, tree=True))
    return version, locked, {pins.core.dir_identity(os.fstat(directory.fd))[:2] for directory in protected}


def authenticate(pins, values, version):
    pins.recheck()
    result = subprocess.run([HELPERS['etcd'][0], 'status', *values['pki_arguments']], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
    require(result.returncode == 0 and not result.stderr and len(result.stdout) <= TEXT_MAXIMUM, 'pki-status')
    observed = json_value(result.stdout)
    shape(observed, {'schema', 'status', 'changed', 'request_id', 'version_path', 'request_expired', 'ingress',
                     'expires_epoch', 'request_sha256', 'certificate_sha256', 'artifact_sha256', 'not_after_epoch'})
    require(type(observed['schema']) is int and observed['schema'] == 1 and observed['status'] == 'installed'
            and observed['changed'] is False and observed['version_path'] == values['version_path']
            and observed['request_id'] == Path(version.path).name and type(observed['request_expired']) is bool
            and observed['ingress'] in ('absent', 'empty', 'complete'), 'installed-status')
    for field in ('expires_epoch', 'not_after_epoch'):
        require(type(observed[field]) is int and observed[field] > 0, 'status-epoch')
    for field in ('request_sha256', 'certificate_sha256', 'artifact_sha256'):
        pins.core.require_digest(observed[field], 'status digest')
    pins.recheck()
    files = {name: pins.file(version, name) for name in pins.core.VERSION_NAMES}
    require(digest(files['tls.crt']) == observed['certificate_sha256']
            and digest(files['artifact']) == observed['artifact_sha256'], 'status-files')
    pins.recheck()
    return files


def artifacts(boundary):
    def protected_lstat(path):
        # lexists() suppresses observation errors. Establish protected traversal
        # first; only ENOENT below already checked ancestors proves absence.
        for parent in reversed(path.parents):
            try:
                info = os.lstat(parent)
            except FileNotFoundError:
                return None
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                    and not info.st_mode & 0o022, 'artifact-parent')
        try:
            return os.lstat(path)
        except FileNotFoundError:
            return None

    require(protected_lstat(boundary['MARKER']) is None, 'bootstrap-marker')

    def scan_error(error):
        raise error

    for base in SCAN_ROOTS:
        root = Path(base)
        info = protected_lstat(root)
        if info is None:
            continue
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, 'artifact-root')
        for directory, directories, files in os.walk(root, followlinks=False, onerror=scan_error):
            for name in directories:
                info = (Path(directory) / name).lstat()
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, 'artifact-subtree')
            for name in directories + files:
                require(name not in {'container.d', 'monitoring-.container.d', 'service.d', 'monitoring-.service.d'},
                        'inherited-dropin')
                if re.search(r'(^|[.@_-])(?:monitoring-)?etcd([.@_-]|$)', name, re.I):
                    require(Path(directory) / name == QUADLET, 'foreign-service-artifact')


def boundary_check(boundary, values, local):
    require(os.uname().machine == 'x86_64', 'target-architecture')
    release = Path('/etc/os-release').read_text()
    require(re.search(r'^ID="?rocky"?$', release, re.M)
            and re.search(r'^VERSION_ID="?10(?:\.[0-9]+)?"?$', release, re.M), 'target-os')
    command = boundary['command']
    interfaces = json_value(command(['/usr/sbin/ip', '-j', '-4', 'address', 'show']))
    addresses = [item['local'] for interface in interfaces for item in interface['addr_info']
                 if item['family'] == 'inet' and item['scope'] == 'global']
    require(addresses.count(local['address']) == 1, 'local-address')
    boundary['storage'](values['mount_source'])
    artifacts(boundary)
    boundary['runtime'](values['pki_roots'])
    # Path.glob in the frozen boundary is not an error-reporting /proc scan.
    # Enumerate explicitly as well, so inaccessible process observations fail.
    protected = [str(boundary['DATA']), str(CONFIG), *values['pki_roots']]
    with os.scandir('/proc') as processes:
        for entry in processes:
            if not entry.name.isdecimal():
                continue
            require(entry.is_dir(follow_symlinks=False), 'process-directory')
            process = Path(entry.path)
            try:
                comm = (process / 'comm').read_text().strip()
                argv = (process / 'cmdline').read_bytes().split(b'\0')
            except FileNotFoundError:
                require(not process.exists(), 'process-observation')
                continue
            require(comm != 'etcd' and argv[0].rsplit(b'/', 1)[-1] != b'etcd', 'etcd-process')
            for argument in argv:
                value = os.fsdecode(argument).split('=', 1)[-1]
                require(not any(value == path or value.startswith(path + '/') for path in protected), 'process-consumer')
    require(not command(['/usr/sbin/ss', '-H', '-ltn', 'sport = :2379 or sport = :2380']).strip(), 'listener')
    images: Any = json_value(command(['/usr/bin/podman', 'image', 'inspect', IMAGE]))
    require(type(images) is list and len(images) == 1, 'image-observation')
    image: Any = images[0]
    require(image['Digest'] == IMAGE_DIGEST and image['Os'] == 'linux' and image['Architecture'] == 'amd64'
            and image['Config']['User'] == '0' and type(image['RepoDigests']) is list
            and all(type(value) is str for value in image['RepoDigests']) and IMAGE in image['RepoDigests'], 'image-profile')


def bundle(pins, path, files):
    directory = pins.directory(path, gid=10001, mode=0o750, tree=True)
    require(set(pins.trees[directory.path]) == {'pki', 'etcd.yml', 'bundle-contract.json'}, 'bundle-tree')
    pki = pins.directory(Path(path) / 'pki', gid=10001, mode=0o750, tree=True)
    require(set(pins.trees[pki.path]) == {'ca.crt', 'tls.crt', 'tls.key'}, 'bundle-pki-tree')
    for relative, (data, mode, gid) in files.items():
        parent = pki if relative.startswith('pki/') else directory
        require(pins.file(parent, Path(relative).name, mode=mode, gid=gid) == data, 'bundle-content')
    pins.recheck()
    return directory


def inspect_destination(pins, values, files):
    parent = pins.directory(CONFIG.parent)
    quadlet_parent = pins.directory(QUADLET.parent)
    config_exists = 'etcd' in pins.entries(parent)
    quadlet_exists = QUADLET.name in pins.entries(quadlet_parent)
    if not config_exists:
        require(not quadlet_exists, 'partial-stage')
        return 'fresh'
    config = pins.directory(CONFIG, gid=10001, mode=0o750, tree=True)
    if not pins.trees[config.path]:
        require(not quadlet_exists, 'partial-stage')
        return 'fresh'
    require(set(pins.trees[config.path]) == {'bundles', 'current'} and quadlet_exists, 'partial-stage')
    bundles = pins.directory(CONFIG / 'bundles', gid=10001, mode=0o750, tree=True)
    require(set(pins.trees[bundles.path]) == {values['revision']}, 'foreign-bundle')
    final = CONFIG / 'bundles' / values['revision']
    bundle(pins, final, files)
    pointer = os.stat('current', dir_fd=config.fd, follow_symlinks=False)
    require(stat.S_ISLNK(pointer.st_mode) and pointer.st_uid == 0 and pointer.st_gid == 10001
            and pointer.st_nlink == 1 and os.readlink('current', dir_fd=config.fd) == str(final), 'current-pointer')
    require(pins.file(quadlet_parent, QUADLET.name, mode=0o644) == values['quadlet'].encode(), 'quadlet-drift')
    pins.recheck()
    return 'staged'


def new_directory(pins, parent, name):
    parent.recheck('publication parent')
    os.mkdir(name, 0o700, dir_fd=parent.fd)
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent.fd)
    try:
        os.fchown(descriptor, 0, 10001)
        os.fchmod(descriptor, 0o750)
        os.fsync(descriptor)
        expected = pins.core.dir_identity(os.fstat(descriptor))
    finally:
        os.close(descriptor)
    os.fsync(parent.fd)
    directory = pins.directory(Path(parent.path) / name, gid=10001, mode=0o750)
    require(pins.core.dir_identity(os.fstat(directory.fd)) == expected, 'new-directory-binding')
    return directory


def publish(core, stack, values, files, parents, barrier, authenticate_sources):
    pins = Pins(core, stack)
    config_parent, quadlet_parent = parents
    if 'etcd' not in pins.entries(config_parent):
        config = new_directory(pins, config_parent, 'etcd')
    else:
        config = pins.directory(CONFIG, gid=10001, mode=0o750)
    require(not pins.entries(config), 'publication-conflict')
    bundles = new_directory(pins, config, 'bundles')
    stage_name = '.stage-' + values['revision'] + '-' + secrets.token_hex(16)
    stage = new_directory(pins, bundles, stage_name)
    pki = new_directory(pins, stage, 'pki')
    for relative, (data, mode, gid) in files.items():
        core.write_new_at(pki if relative.startswith('pki/') else stage, Path(relative).name, data, mode=mode, gid=gid)
    staged = Pins(core, stack)
    bundle(staged, stage.path, files)
    barrier()
    pins.recheck()
    staged.recheck()
    require(set(pins.entries(config)) == {'bundles'} and set(pins.entries(bundles)) == {stage_name}, 'publication-conflict')
    expected = core.dir_identity(os.fstat(stage.fd))
    core.rename_noreplace(bundles, stage_name, values['revision'])
    os.fsync(bundles.fd)
    final = CONFIG / 'bundles' / values['revision']
    published = Pins(core, stack)
    directory = bundle(published, final, files)
    require(core.dir_identity(os.fstat(directory.fd)) == expected, 'published-binding')
    for relative in files:
        require(published.files[str(final / relative)][2] == staged.files[str(Path(stage.path) / relative)][2], 'published-file-binding')
    barrier()
    published.recheck()
    config.recheck('pointer parent')
    os.symlink(str(final), 'current', dir_fd=config.fd)
    os.chown('current', 0, 10001, dir_fd=config.fd, follow_symlinks=False)
    os.fsync(config.fd)
    # An absent-only same-parent rename never overwrites another source file.
    quadlet_parent.recheck('Quadlet parent')
    candidate = '.monitoring-etcd.container.stage-' + secrets.token_hex(16)
    core.write_new_at(quadlet_parent, candidate, values['quadlet'].encode(), mode=0o644, gid=0)
    candidate_pins = Pins(core, stack)
    require(candidate_pins.file(quadlet_parent, candidate, mode=0o644) == values['quadlet'].encode(), 'quadlet-stage')
    authenticate_sources()
    candidate_pins.recheck()
    quadlet_identity = candidate_pins.files[str(Path(quadlet_parent.path) / candidate)][2]
    core.rename_noreplace(quadlet_parent, candidate, QUADLET.name)
    os.fsync(quadlet_parent.fd)
    require(inspect_destination(published, values, files) == 'staged', 'incomplete-publication')
    # Renaming this regular file changes ctime, but not its other bindings.
    require(published.files[str(QUADLET)][2][:-1] == quadlet_identity[:-1], 'quadlet-publication-binding')
    return published


def execute(values, command):
    require(command in ('check', 'apply') and os.geteuid() == os.getegid() == 0, 'command-root')
    shape(values, {'pki_arguments', 'public', 'boundary_source', 'boundary', 'contract', 'config', 'quadlet', 'revision', 'version_path'})
    shape(values['boundary'], {'host', 'cohort', 'mount_source', 'pki_roots'})
    require(type(values['boundary']['cohort']) is list and len(values['boundary']['cohort']) == 3, 'cohort')
    for node in values['boundary']['cohort']:
        shape(node, {'host', 'members', 'name', 'dns', 'address', 'enabled', 'contract_ready', 'service_enabled',
                     'service_state', 'bootstrap_ready', 'activation_ready', 'service', 'target', 'profile', 'transport', 'operation'})
    core, helpers, trust, ca = load_core(values['public'])
    # Like the surrounding Ansible python -c action, this is fixed controller
    # code. It is not an installed path or an inventory-selected implementation.
    boundary: dict[str, Any] = {'__name__': '_stopped_etcd_boundary'}
    exec(compile(text(values['boundary_source'], MAXIMUM), '<fixed-etcd-boundary>', 'exec'), boundary)
    local = boundary['contract'](values['boundary'])
    args = arguments(values, local, core)
    contract = content(values, local)
    with ExitStack() as stack:
        source = Pins(core, stack)
        version, locked, protected = source_pins(source, values, args, helpers, trust, ca)
        parents = Pins(core, stack)
        config_parent = parents.directory(CONFIG.parent)
        quadlet_parent = parents.directory(QUADLET.parent)
        for directory in (config_parent, quadlet_parent):
            # Lexically disjoint paths can still enter PKI through bind mounts.
            # Compare only the protected trees, not their shared / or /etc parents.
            require(protected.isdisjoint(identity[:2] for identity in directory.identities), 'destination-pki-alias')
            identity = core.dir_identity(os.fstat(directory.fd))[:2]
            require(identity not in locked, 'overlapping-locks')
            lock(directory.fd, command == 'apply')
            locked.add(identity)
        original = authenticate(source, values, version)
        mapping = [('ca-chain.crt', 'pki/ca.crt', 0o644, 0), ('fullchain.crt', 'pki/tls.crt', 0o644, 0),
                   ('tls.key', 'pki/tls.key', 0o640, 10001)]
        require([digest(original[name]) for name, _, _, _ in mapping] == contract['pki_checksums'], 'pki-checksums')
        files = {destination: (original[name], mode, gid) for name, destination, mode, gid in mapping}
        files.update({'etcd.yml': (values['config'].encode(), 0o640, 10001),
                      'bundle-contract.json': (values['contract'].encode(), 0o640, 10001)})

        def authenticate_sources():
            parents.recheck()
            require(authenticate(source, values, version) == original, 'source-changed')

        def barrier():
            authenticate_sources()
            boundary_check(boundary, values['boundary'], local)
            source.recheck()

        barrier()
        destination = Pins(core, stack)
        state = inspect_destination(destination, values, files)
        changed = command == 'apply' and state == 'fresh'
        if changed:
            barrier()
            destination.recheck()
            published = publish(core, stack, values, files, (config_parent, quadlet_parent), barrier, authenticate_sources)
            barrier()
            published.recheck()
            state = inspect_destination(published, values, files)
            require(state == 'staged', 'incomplete-publication')
        else:
            source.recheck()
            destination.recheck()
        return dict(schema=1, state=state, changed=changed, revision=values['revision'])


def main():
    try:
        require(len(sys.argv) == 2, 'command')
        payload = sys.stdin.buffer.read(PAYLOAD_MAXIMUM + 1)
        require(len(payload) <= PAYLOAD_MAXIMUM, 'payload-size')
        result = execute(json_value(payload), sys.argv[1])
    except Exception:
        # Neither exception details nor native output may disclose PKI inputs.
        print('Stopped etcd staging rejected unsafe, incomplete or unauthenticated state', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
