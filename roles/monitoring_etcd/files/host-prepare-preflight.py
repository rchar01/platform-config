"""Initial-only host admission, before Podman dependencies or etcd PKI writes.

The caller excludes concurrent lifecycle and out-of-band mutations. Reuse the
unchanged PKI observer's storage, artifact and process/unit checks, but not its
issuer contract. Admission never invokes Podman. Initialized stores must have
empty native container inventories and an empty, understood SQLite database.
"""
import sys

sys.dont_write_bytecode = True

import ipaddress
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import tomllib
from types import ModuleType, SimpleNamespace


DATA = Path('/srv/monitoring/etcd')
STORAGE = Path('/var/lib/containers')
GRAPHROOT = STORAGE / 'storage'
PACKAGES = ('policycoreutils-python-utils', 'python3-libselinux', 'container-selinux',
            'python3-firewall', 'firewalld', 'podman', 'python3-cryptography',
            'util-linux', 'iproute', 'xfsprogs', 'python3-dnf-plugin-versionlock',
            'openssl', 'openssh-clients')
IMAGE = 'gcr.io/etcd-development/etcd@sha256:a491baeaa0cb0c9cd89c0062ac44ece53886e3e5bddad18d2daf36678ce665b6'
PODMAN6 = 'podman-7:6.1.4-1.el10_3.x86_64'
EMPTY_TABLES = ('IDNamespace', 'ContainerConfig', 'ContainerState', 'ContainerExecSession',
                'ContainerDependency', 'ContainerVolume', 'ContainerExitCode',
                'PodConfig', 'PodState', 'VolumeConfig', 'VolumeState')


def require(value, reason):
    if not value:
        raise ValueError(reason)


def run(argv):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=30, check=False,
                          env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C',
                               'PYTHONDONTWRITEBYTECODE': '1'})


def command(argv):
    result = run(argv)
    require(result.returncode == 0 and not result.stderr
            and len(result.stdout) <= 1024 * 1024, 'native-observation')
    return result.stdout.decode().strip()


def protected(path, absent=False):
    """Inspect every existing component, including ancestors of absent paths."""
    for part in [*reversed(path.parents), path]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            return False
        require(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
                'protected-metadata')
        if part != path:
            require(stat.S_ISDIR(info.st_mode), 'protected-parent')
        else:
            require(not absent and not stat.S_ISLNK(info.st_mode), 'retained-artifact')
    return True


def read_file(path, maximum=131072):
    if not protected(path):
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size <= maximum, 'protected-file')
        data = bytearray()
        while len(data) <= maximum:
            chunk = os.read(fd, min(65536, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        require(len(data) == before.st_size and os.fstat(fd) == before and path.lstat() == before,
                'file-changed')
        return bytes(data)
    finally:
        os.close(fd)


def parents(paths, absent_paths, prepared, admitted):
    wanted = {Path('/etc/monitoring'), Path('/etc/platform-config'), Path('/usr/local/libexec'),
              Path('/var/lib/platform-config'),
              *(path.parent for path in paths)}
    require(Path('/') not in wanted, 'parent-scope')
    require(type(admitted) is list and all(type(value) is str for value in admitted), 'admitted-parents')
    for value in admitted:
        path = Path(value)
        require(str(path) == value and path != Path('/')
                and any(path == target or path in target.parents for target in wanted), 'admitted-parents')
        wanted.add(path)
    # Include missing intermediate directories explicitly; file must not create
    # uninspected ancestors implicitly. Existing system ancestors are not chmodded.
    for path in tuple(wanted):
        for ancestor in path.parents:
            if protected(ancestor):
                break
            wanted.add(ancestor)
    for path in wanted:
        require(not any(path.is_relative_to(root) for root in absent_paths), 'parent-overlap')
        exists = protected(path)
        require(exists or not prepared, 'missing-parent')
        if exists:
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755, 'parent-metadata')
    return [str(path) for path in sorted(wanted, key=lambda path: (len(path.parts), str(path)))]


def empty_store(present):
    """Podman 5.8.2 and 6.1.4 use the same SQLite schema 1 owner tables.

    See libpod/sqlite_state{,_internal}.go and vendor/go.podman.io/storage/
    {store,containers,images}.go (storage 1.62.0 / 1.64.2). Reject all retained
    containers, including unrelated ones: no recovery or general DB adapter.
    Deserialize only a bounded DB snapshot into memory; never open target SQLite
    through SQLite itself. Journals/WAL and legacy databases are not admitted.
    """
    for root in (GRAPHROOT, Path('/run/containers/storage')):
        if protected(root):
            require(root.is_dir(), 'store-directory')
            require(not any(entry.name.endswith('-containers') and entry.name != 'overlay-containers'
                            for entry in root.iterdir()), 'unknown-container-store')
        inventory = root / 'overlay-containers'
        if protected(inventory):
            require(inventory.is_dir(), 'container-inventory')
            require({entry.name for entry in inventory.iterdir()} <= {
                'containers.lock', 'containers.json', 'volatile-containers.json'}, 'retained-container')
            for name in ('containers.json', 'volatile-containers.json', 'containers.lock'):
                data = read_file(inventory / name)
                if name.endswith('.json') and data is not None:
                    require(json.loads(data) == [], 'retained-container')
    databases = []
    for path in (Path('/run/containers/storage/db.sql'), Path('/run/libpod/bolt_state.db')):
        protected(path, absent=True)
    for path in (GRAPHROOT / 'db.sql', GRAPHROOT / 'libpod/db.sql'):
        for suffix in ('-wal', '-shm', '-journal'):
            protected(Path(str(path) + suffix), absent=True)
        protected(path.with_name('bolt_state.db'), absent=True)
        data = read_file(path, 16 * 1024 * 1024)
        if data is not None:
            databases.append(data)
    require(len(databases) <= 1, 'ambiguous-database')
    if not databases:
        require(not protected(GRAPHROOT) or not list(GRAPHROOT.iterdir()), 'unrecognized-store')
        return False
    require(present, 'runtime-missing-for-store')
    with closing(sqlite3.connect(':memory:')) as db:
        db.deserialize(databases[0])
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        schema = db.execute("SELECT type, name FROM sqlite_master WHERE type != 'index'").fetchall()
        require(set(schema) == {('table', name) for name in ('DBConfig', *EMPTY_TABLES)}, 'database-schema')
        require(db.execute('PRAGMA quick_check').fetchall() == [('ok',)], 'database-integrity')
        require(db.execute('SELECT * FROM DBConfig').fetchall() == [(
            1, 1, 'linux', str(GRAPHROOT / 'libpod'), '/run/libpod', str(GRAPHROOT),
            '/run/containers/storage', 'overlay', str(GRAPHROOT / 'volumes'))], 'database-config')
        for table in EMPTY_TABLES:
            require(db.execute('SELECT 1 FROM ' + table + ' LIMIT 1').fetchone() is None, 'retained-owner')
    return True


def image_name_present(single_store=False, image_id=None):
    # Without a native ID this is only a check-mode prediction.
    path = GRAPHROOT / 'overlay-images/images.json'
    data = read_file(path, 16 * 1024 * 1024)
    if data is None:
        require(image_id is None, 'missing-local-image')
        return False
    images = json.loads(data)
    require(type(images) is list, 'image-inventory')
    names = []
    for image in images:
        require(type(image) is dict and type(image.get('names', [])) is list
                and all(type(name) is str for name in image.get('names', [])), 'image-inventory')
        names.extend(image.get('names', []))
    require(names.count(IMAGE) <= 1, 'image-inventory')
    named = IMAGE in names
    if single_store:
        require(len(images) == int(named), 'foreign-image')
        if named:
            require(type(images[0].get('id')) is str and re.fullmatch('[0-9a-f]{64}', images[0]['id']),
                    'local-image-id')
        if image_id is not None:
            require(named and images[0]['id'] == image_id, 'local-image-identity')
    return named


def engine_config():
    # Fixed rootful paths only. Do not discover arbitrary engine/DB locations.
    files = [Path('/usr/share/containers/containers.conf'), Path('/etc/containers/containers.conf'),
             Path('/root/.config/containers/containers.conf')]
    for directory in (Path('/etc/containers/containers.conf.d'), Path('/root/.config/containers/containers.conf.d')):
        if protected(directory):
            require(directory.is_dir(), 'engine-config-directory')
            files.extend(path for path in directory.iterdir() if path.name.endswith('.conf'))
    for path in files:
        data = read_file(path)
        if data is None:
            continue
        engine = tomllib.loads(data.decode()).get('engine', {})
        require(type(engine) is dict and engine.get('database_backend', 'sqlite') in ('', 'sqlite')
                and not engine.get('env') and engine.get('remote', False) is False, 'engine-config')
        for key, expected in (('static_dir', str(GRAPHROOT / 'libpod')), ('tmp_dir', '/run/libpod'),
                              ('volume_path', str(GRAPHROOT / 'volumes'))):
            require(engine.get(key, '') in ('', expected), 'engine-path')


def package(nevra):
    require(type(nevra) is str and (nevra == PODMAN6 or re.fullmatch(
        r'podman-[0-9]+:5\.8\.2-[A-Za-z0-9._+~]+\.x86_64', nevra)), 'podman-pin')
    result = run(['/usr/bin/rpm', '-q', '--qf',
                  '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}', 'podman'])
    require(not result.stderr, 'rpm-observation')
    present = result.returncode == 0
    if present:
        require(result.stdout.decode() == nevra, 'installed-podman-drift')
    else:
        require(result.returncode == 1 and result.stdout == b'package podman is not installed\n', 'rpm-observation')
    executable = Path('/usr/bin/podman')
    require(protected(executable) == present, 'podman-executable')
    if present:
        info = executable.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o111 and info.st_nlink == 1, 'podman-executable')
    return present


def storage(present, single_store=False):
    require(protected(STORAGE) and STORAGE.is_dir(), 'containers-directory')
    subtree = ['--submounts'] if single_store else []
    mounts = json.loads(command(['/usr/bin/findmnt', '--evaluate', '--json', *subtree, '--mountpoint', str(STORAGE),
                                 '--output', 'TARGET,SOURCE,FSTYPE,OPTIONS,FSROOT']))['filesystems']
    require(type(mounts) is list and len(mounts) == 1, 'containers-mount')
    mount = mounts[0]
    if single_store:
        # Bind both the image metadata and layer directories to the dedicated mount.
        require(mount.get('children', []) == [], 'containers-submount')
    require(mount['target'] == str(STORAGE) and mount['source'].startswith('/dev/')
            and mount['fstype'] == 'xfs' and mount['fsroot'] == '/'
            and 'rw' in mount['options'].split(',')
            and not {'ro', 'noexec'}.intersection(mount['options'].split(',')), 'containers-mount')
    require(re.search(r'\bftype=1\b', command(['/usr/sbin/xfs_info', str(STORAGE)])), 'containers-ftype')
    if protected(GRAPHROOT):
        require(GRAPHROOT.is_dir() and GRAPHROOT.stat().st_dev == STORAGE.stat().st_dev, 'graphroot-metadata')
        covering = json.loads(command(['/usr/bin/findmnt', '--json', '--target', str(GRAPHROOT),
                                        '--output', 'TARGET']))['filesystems']
        require(covering == [{'target': str(STORAGE)}], 'graphroot-mount')
        if not present:
            require(not list(GRAPHROOT.iterdir()), 'retained-graphroot')
    runroot = Path('/run/containers/storage')
    if protected(runroot):
        require(runroot.is_dir(), 'runroot-metadata')
    # Reject a redirected storage configuration before the first Podman command
    # can initialize it. Missing files select the native rootful defaults.
    for path in (Path('/usr/share/containers/storage.conf'), Path('/etc/containers/storage.conf')):
        if not protected(path):
            continue
        values = tomllib.loads(read_file(path).decode()).get('storage', {})
        require(type(values) is dict and values.get('driver', 'overlay') == 'overlay'
                and values.get('graphroot', str(GRAPHROOT)) == str(GRAPHROOT)
                and values.get('runroot', '/run/containers/storage') == '/run/containers/storage'
                and values.get('transient_store', False) is False
                and not values.get('imagestore')
                and not values.get('options', {}).get('additionalimagestores'), 'storage-config')
    engine_config()


def native_storage(expected_images=None):
    info = json.loads(command(['/usr/bin/podman', 'info', '--format', 'json']))
    require(info['host']['security']['rootless'] is False
            and info['store']['graphRoot'] == str(GRAPHROOT)
            and info['store']['graphDriverName'] == 'overlay'
            and info['store']['graphStatus']['Backing Filesystem'] == 'xfs'
            and str(info['store']['graphStatus']['Supports d_type']).lower() == 'true', 'effective-storage')
    if expected_images is not None:
        store = info['store']
        require(info['host']['serviceIsRemote'] is False and store['transientStore'] is False
                and store['runRoot'] == '/run/containers/storage'
                and store['graphStatus']['Supports d_type'] == 'true'
                and store['graphOptions'] == {'overlay.mountopt': 'nodev,metacopy=on'}
                and type(store['imageStore']['number']) is int
                and store['imageStore']['number'] == expected_images, 'effective-single-store')


def stopped(unit, allow_absent=False):
    output = command(['/usr/bin/systemctl', 'show', unit, '--no-pager',
                      '--property=LoadState,ActiveState,SubState,UnitFileState'])
    pairs = [line.split('=', 1) for line in output.splitlines()]
    state = dict(pairs)
    require(len(pairs) == len(state) == 4 and set(state) == {
        'LoadState', 'ActiveState', 'SubState', 'UnitFileState'}, 'unit-observation')
    require(state == dict(LoadState='loaded', ActiveState='inactive', SubState='dead', UnitFileState='disabled')
            or (allow_absent and state == dict(LoadState='not-found', ActiveState='inactive',
                                               SubState='dead', UnitFileState='')), 'stopped-disabled')


def fixed_module(source, name):
    require(type(source) is str and len(source) <= 1024 * 1024, 'fixed-source')
    result = ModuleType(name)
    exec(compile(source, name, 'exec'), result.__dict__)
    return result


def podman6_admission(readers):
    # Check every required observation tool before invoking any of them.
    inspect = fixed_module(readers['inspect_source'], '_initial_static_reader')
    host = SimpleNamespace(protected=protected, read_file=read_file)
    require(all(inspect.executable(host, path) for path in inspect.TOOLS.values()), 'missing-tools')
    inspect.process_owners()
    inspect.source_observation(host, readers)
    path = Path('/etc/os-release')
    require(protected(path.parent) and path.parent.is_dir(), 'os-release-parent')
    if path.is_symlink():
        info = path.lstat()
        require(info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and os.readlink(path) in ('../usr/lib/os-release', '/usr/lib/os-release'), 'os-release-link')
        path = Path('/usr/lib/os-release')
    data = read_file(path, 16384)
    require(data is not None, 'os-release')
    require(command(['/usr/bin/rpm', '-q', '--qf', '%{NAME}', 'firewalld']) == 'firewalld', 'missing-firewalld')
    return data.decode()


def preflight(values):
    require(type(values) is dict, 'input-shape')
    single_store = values.get('podman_nevra') == PODMAN6
    keys = {'source', 'address', 'mount_source', 'podman_nevra', 'pki_roots', 'prepared', 'parents'}
    if single_store:
        keys.add('podman6')
        if 'image_id' in values:
            keys.add('image_id')
            require(values['prepared'] is True and type(values['image_id']) is str
                    and re.fullmatch('[0-9a-f]{64}', values['image_id']), 'native-image-id')
    require(set(values) == keys, 'input-shape')
    require(type(values['prepared']) is bool and os.geteuid() == os.getegid() == 0, 'target-root')
    require(os.environ.get('HOME', '/root') == '/root' and not any(os.environ.get(key) for key in (
        'XDG_CONFIG_HOME', 'CONTAINERS_CONF', 'CONTAINERS_CONF_OVERRIDE', 'CONTAINERS_STORAGE_CONF',
        'STORAGE_DRIVER', 'STORAGE_OPTS', 'CONTAINER_HOST', 'CONTAINER_CONNECTION',
        'CONTAINERS_TRANSIENT_STORE')), 'runtime-environment')
    address = ipaddress.IPv4Address(values['address'])
    require(str(address) == values['address'] and not (address.is_unspecified or address.is_loopback
                                                     or address.is_multicast), 'address')
    old = fixed_module(values['source'], '_initial_etcd_pki_observer')
    # Restrict native command environment and output for all reused observations.
    old.command = command
    roots = values['pki_roots']
    require(type(roots) is list and len(roots) == 3, 'pki-roots')
    paths = [old.canonical_path(value) for value in roots]
    protected_paths = [DATA, old.CONFIG, STORAGE, Path('/etc/containers/systemd')]
    for index, path in enumerate(paths):
        for other in paths[index + 1:] + protected_paths:
            require(not (path.is_relative_to(other) or other.is_relative_to(path)), 'root-overlap')
        protected(path, absent=True)
    absent_paths = (old.CONFIG, old.MARKER,
                 Path('/usr/local/libexec/platform-monitoring-etcd-pki'),
                 Path('/usr/local/libexec/platform/monitoring-etcd-validate-config'),
                 Path('/etc/platform-config/monitoring-etcd-ca.crt'),
                 Path('/var/lib/platform-config/monitoring-etcd-firewalld.yml'))
    for path in absent_paths:
        protected(path, absent=True)
    admitted_parents = parents(paths, [*paths, *absent_paths], values['prepared'], values['parents'])
    release = podman6_admission(values['podman6']) if single_store else Path('/etc/os-release').read_text()
    require(re.search(r'^ID="?rocky"?$', release, re.M)
            and re.search(r'^VERSION_ID="?10(?:\.[0-9]+)?"?$', release, re.M), 'target-os')
    interfaces = json.loads(command(['/usr/sbin/ip', '-j', '-4', 'address', 'show']))
    addresses = [item['local'] for interface in interfaces for item in interface['addr_info']
                 if item['family'] == 'inet' and item['scope'] == 'global']
    require(addresses.count(values['address']) == 1, 'local-address')
    require(type(values['mount_source']) is str
            and re.fullmatch(r'/dev/[A-Za-z0-9_+./-]+', values['mount_source'])
            and str(old.canonical_path(values['mount_source'])) == values['mount_source'], 'mount-source')
    old.storage(values['mount_source'])
    info = DATA.lstat()
    require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o755), 'fresh-data-owner')
    old.artifacts()
    present = package(values['podman_nevra'])
    if single_store:
        fixed_module(values['podman6']['store_source'], '_initial_single_store').check(installed=present)
    storage(present, single_store)
    initialized = empty_store(present)
    image_named = image_name_present(single_store, values.get('image_id'))
    stopped('firewalld.service')
    stopped('podman.socket', allow_absent=not present)

    def without_podman(argv):
        if argv == ['/usr/bin/podman', 'ps', '--all', '--format', 'json']:
            # Both native inventories and all DB owner tables were checked above.
            return '[]'
        require(argv[0] != '/usr/bin/podman', 'unexpected-podman-command')
        return command(argv)

    old.command = without_podman
    old.runtime(roots)
    if values['prepared']:
        require(present and initialized, 'missing-podman')
        names = command(['/usr/bin/rpm', '-q', '--qf', '%{NAME}\n', *PACKAGES]).splitlines()
        require(sorted(names) == sorted(PACKAGES), 'missing-tooling')
        for path in (Path('/usr/bin/openssl'), Path('/usr/bin/ssh-keygen')):
            require(read_file(path, 16 * 1024 * 1024) is not None and os.access(path, os.X_OK), 'missing-pki-binary')
        # Normal apply only, after the all-host barrier and full role. Check mode
        # uses filesystem observations exclusively, even for installed Podman.
        native_storage(int(image_named) if single_store else None)
        old.command = command
        old.runtime(roots)
    return dict(schema=1, ready=True, podman_present=present, initialized=initialized,
                image_named=image_named, parents=admitted_parents)


def main():
    try:
        raw = sys.stdin.buffer.read(2 * 1024 * 1024 + 1)
        require(len(raw) <= 2 * 1024 * 1024, 'input-size')
        result = preflight(json.loads(raw))
    except Exception:
        print('Initial etcd host preparation rejected unsafe or incomplete state', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
