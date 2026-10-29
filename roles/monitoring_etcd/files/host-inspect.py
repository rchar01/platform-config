"""Static prerequisite observations, never host preparation authorization.

Only the pure policy decoder is used: constructing dnf.Base can write logs and
caches. No cached or static observation proves current RPM availability, the
effective DNF configuration, or solver success. Exclude concurrent mutations.
"""
import sys

sys.dont_write_bytecode = True

import configparser
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from types import ModuleType


TOOLS = {'rpm': '/usr/bin/rpm', 'systemctl': '/usr/bin/systemctl',
         'ip': '/usr/sbin/ip', 'findmnt': '/usr/bin/findmnt',
         'xfs_info': '/usr/sbin/xfs_info', 'openssl': '/usr/bin/openssl',
         'ssh-keygen': '/usr/bin/ssh-keygen'}
ADMISSION_TOOLS = ('rpm', 'systemctl', 'ip', 'findmnt', 'xfs_info')
PKI = ('issuer', 'trust', 'transfer', 'requester')


def require(value):
    if not value:
        raise ValueError('inspection-rejected')


def module(source):
    require(type(source) is str and len(source) <= 1024 * 1024)
    result = ModuleType('_fixed_inspection_source')
    exec(compile(source, '<fixed-inspection-source>', 'exec'), result.__dict__)
    return result


def executable(host, path):
    path = Path(path)
    if not host.protected(path):
        return False
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_mode & 0o111)
    return True


def process_owners():
    """The PKI observer's independent comm/argv[0] guard, without systemctl.

    Its runtime() combines unit, container and process observations. Keep this
    small process-only equivalent here rather than fabricate missing unit output
    to reach that function's tail. Directory scan/read errors fail closed; only
    a process disappearing during observation is expected.
    """
    def read(path, maximum):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read(maximum + 1)
        require(len(data) <= maximum)
        return data

    with os.scandir('/proc') as processes:
        for entry in processes:
            if not re.fullmatch(r'[0-9]+', entry.name):
                continue
            require(not entry.is_symlink())
            path = Path(entry.path)
            try:
                comm = read(path / 'comm', 4096).decode().strip()
                arguments = read(path / 'cmdline', 1024 * 1024).split(b'\0')
            except FileNotFoundError:
                continue
            require(comm != 'etcd' and arguments[0].rsplit(b'/', 1)[-1] != b'etcd')


def storage_observations(host, old, tools, podman, mount_source):
    """Split the frozen storage admission by actual native-tool dependencies.

    Reuse its protected reads and engine validator, and old.storage when findmnt
    exists. The remaining checks mirror host.storage, whose monolithic sequence
    otherwise stops at a missing findmnt/xfs_info before checking configuration.
    No missing-tool branch supplies synthetic successful native evidence.
    """
    require(host.protected(host.DATA) and host.DATA.is_dir())
    info = host.DATA.lstat()
    require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o755)
            and not list(host.DATA.iterdir()))
    require(host.protected(host.STORAGE) and host.STORAGE.is_dir())
    graph = host.protected(host.GRAPHROOT)
    if graph:
        require(host.GRAPHROOT.is_dir() and host.GRAPHROOT.stat().st_dev == host.STORAGE.stat().st_dev)
        if podman is not True:
            require(not list(host.GRAPHROOT.iterdir()))
    runroot = Path('/run/containers/storage')
    if host.protected(runroot):
        require(runroot.is_dir())
    for path in (Path('/usr/share/containers/storage.conf'), Path('/etc/containers/storage.conf')):
        data = host.read_file(path)
        if data is None:
            continue
        config = host.tomllib.loads(data.decode()).get('storage', {})
        require(type(config) is dict and config.get('driver', 'overlay') == 'overlay'
                and config.get('graphroot', str(host.GRAPHROOT)) == str(host.GRAPHROOT)
                and config.get('runroot', str(runroot)) == str(runroot)
                and config.get('transient_store', False) is False
                and not config.get('imagestore')
                and not config.get('options', {}).get('additionalimagestores'))
    host.engine_config()
    if tools['findmnt'] == 'present':
        old.command = host.command
        old.storage(mount_source)
        mounts = json.loads(host.command(['/usr/bin/findmnt', '--evaluate', '--json',
            '--mountpoint', str(host.STORAGE), '--output', 'TARGET,SOURCE,FSTYPE,OPTIONS,FSROOT']))['filesystems']
        require(type(mounts) is list and len(mounts) == 1)
        mount = mounts[0]
        require(mount['target'] == str(host.STORAGE) and mount['source'].startswith('/dev/')
                and mount['fstype'] == 'xfs' and mount['fsroot'] == '/'
                and 'rw' in mount['options'].split(',')
                and not {'ro', 'noexec'}.intersection(mount['options'].split(',')))
        if graph:
            covering = json.loads(host.command(['/usr/bin/findmnt', '--json', '--target',
                str(host.GRAPHROOT), '--output', 'TARGET']))['filesystems']
            require(covering == [{'target': str(host.STORAGE)}])
    if tools['xfs_info'] == 'present':
        require(re.search(r'\bftype=1\b', host.command(['/usr/sbin/xfs_info', str(host.STORAGE)])))


def source_observation(host, values):
    policy = module(values['policy_source'])
    require(type(values['policy_enabled']) is bool and type(values['allow_http']) is bool)
    declared = values['policy']
    require(type(declared) is dict)
    if declared:
        policy.decode_policy(json.dumps(declared), allow_http=values['allow_http'])
    require(not values['policy_enabled'] or bool(declared))
    release = values['releasever']
    require(release is None or (type(release) is str and re.fullmatch(r'10(?:\.[0-9]{1,3})?', release)))
    declared_ids = sorted(declared)
    require(len(declared_ids) <= 64 and all(len(key) <= 128 for key in declared_ids))
    ids, digests = [], []
    root = Path('/etc/yum.repos.d')
    if host.protected(root):
        require(root.is_dir())
        entries = list(root.iterdir())
        require(len(entries) <= 128)
        for path in sorted(entries):
            if path.name.endswith('.repo'):
                data = host.read_file(path)
                require(data is not None)
                parser = configparser.ConfigParser(interpolation=None, strict=True)
                parser.read_string(data.decode())
                for key in parser.sections():
                    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', key))
                    ids.append(key)
                digests.append(hashlib.sha256(data).hexdigest())
    require(len(ids) <= 64 and len(ids) == len(set(ids)))
    config = host.read_file(Path('/etc/dnf/dnf.conf'))
    observed = host.read_file(Path('/etc/dnf/vars/releasever'), 32)
    if observed is not None:
        observed = observed.decode().strip()
        require(re.fullmatch(r'10(?:\.[0-9]{1,3})?', observed))
    return dict(source_policy='declared' if declared else 'absent',
                source_policy_enabled=values['policy_enabled'],
                source_declared_repository_ids=declared_ids,
                source_repository_ids=sorted(ids), source_config_sha256=sorted(digests),
                source_dnf_config_sha256=hashlib.sha256(config).hexdigest() if config is not None else '',
                source_releasever_declared=release or '', source_releasever_file=observed or '',
                effective_dnf_settings='not_assessed', pinned_rpm_availability='not_assessed',
                package_solver='not_assessed', fresh_metadata='not_assessed')


def inspect(values):
    require(type(values) is dict and set(values) == {
        'host_source', 'pki_source', 'policy_source', 'address', 'mount_source',
        'podman_nevra', 'pki_roots', 'policy', 'policy_enabled', 'allow_http',
        'releasever', 'pki_declared'})
    require(os.geteuid() == os.getegid() == 0)
    host = module(values['host_source'])
    old = module(values['pki_source'])
    require(os.environ.get('HOME', '/root') == '/root' and not any(os.environ.get(key) for key in (
        'XDG_CONFIG_HOME', 'CONTAINERS_CONF', 'CONTAINERS_CONF_OVERRIDE', 'CONTAINERS_STORAGE_CONF',
        'STORAGE_DRIVER', 'STORAGE_OPTS', 'CONTAINER_HOST', 'CONTAINER_CONNECTION',
        'CONTAINERS_TRANSIENT_STORE')))
    address = host.ipaddress.IPv4Address(values['address'])
    require(str(address) == values['address'] and not (address.is_unspecified or address.is_loopback
                                                     or address.is_multicast))
    require(type(values['mount_source']) is str
            and re.fullmatch(r'/dev/[A-Za-z0-9_+./-]+', values['mount_source'])
            and str(old.canonical_path(values['mount_source'])) == values['mount_source'])
    require(type(values['podman_nevra']) is str and re.fullmatch(
        r'podman-[0-9]+:5\.8\.2-[A-Za-z0-9._+~]+\.x86_64', values['podman_nevra']))
    release_path = Path('/etc/os-release')
    require(host.protected(release_path.parent) and release_path.parent.is_dir())
    if release_path.is_symlink():
        info = release_path.lstat()
        require(info.st_uid == info.st_gid == 0 and info.st_nlink == 1)
        require(os.readlink(release_path) in ('../usr/lib/os-release', '/usr/lib/os-release'))
        release_path = Path('/usr/lib/os-release')
    release = host.read_file(release_path, 16384)
    require(release is not None)
    release = release.decode()
    require(re.search(r'^ID="?rocky"?$', release, re.M)
            and re.search(r'^VERSION_ID="?10(?:\.[0-9]+)?"?$', release, re.M))
    require(type(values['pki_declared']) is dict and set(values['pki_declared']) == set(PKI)
            and all(type(value) is bool for value in values['pki_declared'].values()))
    roots = values['pki_roots']
    require(type(roots) is list and len(roots) == 3)
    paths = [old.canonical_path(value) for value in roots]
    for index, path in enumerate(paths):
        for other in paths[index + 1:] + [host.DATA, old.CONFIG, host.STORAGE, Path('/etc/containers/systemd')]:
            require(not (path.is_relative_to(other) or other.is_relative_to(path)))
        host.protected(path, absent=True)
    # Even when admission tools are missing, unsafe and retained files are errors.
    absent_paths = (old.CONFIG, old.MARKER, Path('/usr/local/libexec/platform-monitoring-etcd-pki'),
                 Path('/usr/local/libexec/platform/monitoring-etcd-validate-config'),
                 Path('/etc/platform-config/monitoring-etcd-ca.crt'),
                 Path('/var/lib/platform-config/monitoring-etcd-firewalld.yml'))
    for path in absent_paths:
        host.protected(path, absent=True)
    host.parents(paths, [*paths, *absent_paths], False, [])
    old.artifacts()
    process_owners()
    tools = {name: 'present' if executable(host, path) else 'missing' for name, path in TOOLS.items()}
    if tools['ip'] == 'present':
        interfaces = json.loads(host.command(['/usr/sbin/ip', '-j', '-4', 'address', 'show']))
        addresses = [item['local'] for interface in interfaces for item in interface['addr_info']
                     if item['family'] == 'inet' and item['scope'] == 'global']
        require(addresses.count(values['address']) == 1)
    packages = {name: 'not_assessed' for name in host.PACKAGES}
    podman = None
    if tools['rpm'] == 'present':
        for name in host.PACKAGES:
            result = host.run(['/usr/bin/rpm', '-q', '--qf', '%{NAME}', name])
            require(not result.stderr)
            if result.returncode == 0:
                require(result.stdout == name.encode())
                packages[name] = 'present'
            else:
                require(result.returncode == 1 and result.stdout == f'package {name} is not installed\n'.encode())
                packages[name] = 'missing'
        podman = host.package(values['podman_nevra'])
    storage_observations(host, old, tools, podman, values['mount_source'])
    # Offline inventories may never be treated as empty after a native error.
    initialized = host.empty_store(podman is True)
    image = host.image_name_present()
    if tools['systemctl'] == 'present':
        host.stopped('firewalld.service', allow_absent=packages['firewalld'] != 'present')
        host.stopped('podman.socket', allow_absent=podman is not True)

        def without_podman(argv):
            if argv == ['/usr/bin/podman', 'ps', '--all', '--format', 'json']:
                return '[]'
            require(argv[0] != '/usr/bin/podman')
            return host.command(argv)

        old.command = without_podman
        old.runtime(roots)
    complete = all(tools[name] == 'present' for name in ADMISSION_TOOLS) and packages['firewalld'] == 'present'
    if complete:
        observation = host.preflight(dict(source=values['pki_source'], address=values['address'],
            mount_source=values['mount_source'], podman_nevra=values['podman_nevra'],
            pki_roots=roots, prepared=False, parents=[]))
        require(observation['schema'] == 1 and observation['ready'] is True)
    sources = source_observation(host, values)
    blockers = ['effective_dnf_settings_unverified', 'pinned_rpm_availability_unverified',
                'package_solver_unverified', 'fresh_metadata_unverified', 'pki_not_qualified']
    if not complete:
        blockers.append('static_admission_incomplete')
    if 'missing' in tools.values():
        blockers.append('missing_tools')
    if 'missing' in packages.values():
        blockers.append('missing_packages')
    if 'not_assessed' in packages.values():
        blockers.append('packages_not_assessed')
    if not all(values['pki_declared'].values()):
        blockers.append('pki_inputs_incomplete')
    return dict(schema=1, inspection='complete', host_preparation_authorized=False,
                custody='observed' if complete else 'not_assessed',
                tools=tools, packages=packages, blockers=blockers,
                podman='present' if podman is True else 'missing' if podman is False else 'not_assessed',
                store='initialized_empty' if initialized else 'uninitialized',
                image_name='observed' if image else 'absent',
                pki_inputs={key: 'declared' if values['pki_declared'][key] else 'absent' for key in PKI},
                pki_qualification='not_assessed', **sources)


def main():
    try:
        raw = sys.stdin.buffer.read(3 * 1024 * 1024 + 1)
        require(len(raw) <= 3 * 1024 * 1024)
        result = inspect(json.loads(raw))
    except Exception:
        print('Monitoring etcd prerequisite inspection rejected unsafe or unobservable state', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
