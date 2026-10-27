"""Read-only selected-host boundary before initial etcd certificate operations.

This is pre-consumption admission, not the existing staged bootstrap preflight.
All lifecycle and out-of-band mutations must be excluded during these operations.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


DATA = Path('/srv/monitoring/etcd')
CONFIG = Path('/etc/monitoring/etcd')
MARKER = Path('/var/lib/platform-config/monitoring-etcd-bootstrap.json')
SERVICE = 'monitoring-etcd.service'
DNS = re.compile(r'(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')


def require(value, reason):
    if not value:
        raise ValueError(reason)


def canonical_path(value):
    require(isinstance(value, str) and value.startswith('/') and value != '/'
            and os.path.normpath(value) == value
            and re.fullmatch(r'/[A-Za-z0-9_@%+=:,.-]+(?:/[A-Za-z0-9_@%+=:,.-]+)*', value), 'path')
    return Path(value)


def contract(values):
    cohort = values['cohort']
    require(isinstance(cohort, list) and len(cohort) == 3, 'cohort')
    members = cohort[0]['members']
    require(isinstance(members, list) and len(members) == 3, 'members')
    for member in members:
        require(isinstance(member, dict) and set(member) == {'name', 'dns', 'address'}, 'member-shape')
        require(isinstance(member['name'], str)
                and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', member['name']), 'member-name')
        require(isinstance(member['dns'], str) and DNS.fullmatch(member['dns']), 'member-dns')
        address = ipaddress.IPv4Address(member['address'])
        require(str(address) == member['address'] and not address.is_unspecified
                and not address.is_loopback and not address.is_multicast, 'member-address')
    for field in ('name', 'dns', 'address'):
        require(len({member[field] for member in members}) == 3, 'member-uniqueness')
    for node in cohort:
        require(node['members'] == members, 'cohort-agreement')
        require({key: node[key] for key in ('name', 'dns', 'address')} in members, 'node-binding')
        for flag, expected in (('enabled', True), ('contract_ready', True), ('service_enabled', False),
                               ('bootstrap_ready', False), ('activation_ready', False)):
            require(node[flag] is expected, 'inactive-intent')
        require(node['service_state'] == 'stopped', 'inactive-intent')
        require(isinstance(node['host'], str) and re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,252}', node['host'])
                and node['target'] == node['host'], 'target-binding')
        require(isinstance(node['service'], str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', node['service']), 'service-binding')
        require(node['profile'] == 'etcd-node-p384-sha384-v1'
                and node['transport'] == 'filesystem' and node['operation'] == 'issue', 'initial-profile')
    for field in ('host', 'name', 'dns', 'address', 'service'):
        require(len({node[field] for node in cohort}) == 3, 'cohort-uniqueness')
    local = [node for node in cohort if node['host'] == values['host']]
    require(len(local) == 1, 'selected-host')
    require(isinstance(values['mount_source'], str)
            and (values['mount_source'] == '' or re.fullmatch(r'/dev/[A-Za-z0-9_+./-]+', values['mount_source'])), 'mount-source')
    require(isinstance(values['pki_roots'], list) and len(values['pki_roots']) == 3, 'pki-roots')
    for path in values['pki_roots']:
        canonical_path(path)
    return local[0]


def command(argv):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=30, check=False, env={**os.environ, 'LC_ALL': 'C'})
    require(result.returncode == 0 and not result.stderr, 'native-observation')
    return result.stdout.decode('utf-8')


def ancestors(path):
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, 'protected-parent')


def storage(source):
    ancestors(DATA)
    info = DATA.lstat()
    require(stat.S_ISDIR(info.st_mode)
            and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            in {(0, 0, 0o700), (0, 0, 0o755), (10001, 10001, 0o700)}, 'data-metadata')
    require(not list(DATA.iterdir()), 'retained-data')
    mounts = json.loads(command(['/usr/bin/findmnt', '--json', '--mountpoint', str(DATA),
                                 '--output', 'TARGET,SOURCE,FSTYPE,OPTIONS']))['filesystems']
    require(isinstance(mounts, list) and len(mounts) == 1, 'mount-count')
    mount = mounts[0]
    require(mount['target'] == str(DATA) and mount['fstype'] == 'xfs'
            and mount['source'].startswith('/dev/') and (not source or mount['source'] == source)
            and {'rw', 'nosuid', 'nodev'} <= set(mount['options'].split(',')), 'mount')


def artifacts():
    def scan_error(error):
        raise error

    for path in (MARKER, CONFIG):
        # Missing service-owned directories are expected before consumption;
        # inspect existing ancestors too rather than following dangling symlinks.
        for parent in reversed(path.parents):
            if os.path.lexists(parent):
                info = parent.lstat()
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                        and not info.st_mode & 0o022, 'artifact-parent')
        if os.path.lexists(path):
            require(path == CONFIG, 'retained-bootstrap')
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                    and info.st_gid in (0, 10001) and not info.st_mode & 0o022
                    and not list(path.iterdir()), 'retained-config')
    for base in ('/etc/containers/systemd', '/run/containers/systemd', '/usr/share/containers/systemd',
                 '/etc/systemd/system', '/run/systemd/system', '/usr/lib/systemd/system',
                 '/run/systemd/generator', '/run/systemd/generator.early', '/run/systemd/generator.late'):
        root = Path(base)
        try:
            info = root.lstat()
        except FileNotFoundError:
            continue
        require(stat.S_ISDIR(info.st_mode), 'service-artifact-root')
        for _, directories, files in os.walk(root, followlinks=False, onerror=scan_error):
            for name in directories + files:
                require(name not in {SERVICE, SERVICE + '.d', 'etcd.service', 'etcd.service.d',
                                     'monitoring-etcd.container', 'monitoring-etcd.container.d',
                                     'etcd.container', 'etcd.container.d'}, 'retained-service-artifact')


def runtime(roots):
    for service in (SERVICE, 'etcd.service'):
        output = command(['/usr/bin/systemctl', 'show', service, '--no-pager',
                          '--property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath,SourcePath,DropInPaths'])
        pairs = [line.split('=', 1) for line in output.splitlines()]
        state = dict(pairs)
        require(len(pairs) == len(state) == 7 and set(state) == {'LoadState', 'ActiveState', 'SubState', 'UnitFileState',
                                                               'FragmentPath', 'SourcePath', 'DropInPaths'}, 'unit-observation')
        require(state['LoadState'] == 'not-found' and state['ActiveState'] == 'inactive' and state['SubState'] == 'dead'
                and not any(state[key] for key in ('UnitFileState', 'FragmentPath', 'SourcePath', 'DropInPaths')), 'unit-absent')
    protected = [DATA, CONFIG, *(Path(value) for value in roots)]
    containers = json.loads(command(['/usr/bin/podman', 'ps', '--all', '--format', 'json']))
    require(isinstance(containers, list), 'container-list')
    for container in containers:
        identifier = container['Id']
        require(isinstance(identifier, str) and re.fullmatch(r'[0-9a-f]{64}', identifier), 'container-id')
        inspected = json.loads(command(['/usr/bin/podman', 'container', 'inspect', identifier]))
        require(isinstance(inspected, list) and len(inspected) == 1, 'container-observation')
        observed = inspected[0]
        require(observed['Name'].lstrip('/') not in ('etcd', 'monitoring-etcd')
                and 'etcd' not in observed['ImageName'].split('/')[-1].split(':')[0].split('@')[0], 'retained-container')
        for mount in observed['Mounts']:
            path = canonical_path(mount['Source'])
            require(not any(path.is_relative_to(value) or value.is_relative_to(path) for value in protected), 'container-mount')
    for path in Path('/proc').glob('[0-9]*/comm'):
        try:
            comm = path.read_text().strip()
            arguments = (path.parent / 'cmdline').read_bytes().split(b'\0')
        except FileNotFoundError:
            continue
        require(comm != 'etcd' and not any(value.rsplit(b'/', 1)[-1] == b'etcd' for value in arguments[:1]), 'retained-process')


def preflight(values):
    local = contract(values)
    require(os.geteuid() == os.getegid() == 0, 'target-root')
    release = Path('/etc/os-release').read_text()
    require(re.search(r'^ID="?rocky"?$', release, re.M)
            and re.search(r'^VERSION_ID="?10(?:\.[0-9]+)?"?$', release, re.M), 'target-os')
    interfaces = json.loads(command(['/usr/sbin/ip', '-j', '-4', 'address', 'show']))
    addresses = [item['local'] for interface in interfaces for item in interface['addr_info']
                 if item['family'] == 'inet' and item['scope'] == 'global']
    require(addresses.count(local['address']) == 1, 'local-address')
    storage(values['mount_source'])
    artifacts()
    runtime(values['pki_roots'])


if __name__ == '__main__':
    try:
        preflight(json.load(sys.stdin))
    except Exception:
        # Native output can contain host configuration; expose only the gate.
        sys.exit('Initial etcd PKI custody is not pristine or could not be authenticated')
    print('ready')
