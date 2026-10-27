"""Read-only, source-only admission for initial stopped etcd runtime preparation.

Exclude concurrent lifecycle/out-of-band changes. Persisted DNF pin/configuration
checks are not a DNF solver or effective-plugin execution qualification.
"""

import sys

sys.dont_write_bytecode = True

import configparser
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from types import ModuleType


CONFIG = Path('/etc/monitoring/etcd')
DATA = Path('/srv/monitoring/etcd')
MANIFEST = Path('/var/lib/platform-config/monitoring-etcd-firewalld.yml')
LOCK = Path('/etc/dnf/plugins/versionlock.list')
PLUGIN = Path('/etc/dnf/plugins/versionlock.conf')
MAXIMUM = 16 * 1024 * 1024
PACKAGES = ('policycoreutils-python-utils', 'python3-libselinux', 'container-selinux',
            'python3-firewall', 'firewalld', 'podman', 'python3-cryptography',
            'util-linux', 'iproute', 'python3-dnf-plugin-versionlock')


def require(value):
    if not value:
        raise ValueError('runtime-preparation-boundary')


def shape(value, keys):
    require(type(value) is dict and set(value) == set(keys))


def text(value, maximum=131072):
    require(type(value) is str and 0 < len(value.encode()) <= maximum
            and '\0' not in value and '\r' not in value)
    return value


def json_value(data):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items))
        return result

    def constant(_):
        raise ValueError('json-constant')

    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def command(argv):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False, timeout=30,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C',
                                 'PYTHONDONTWRITEBYTECODE': '1'})
    require(result.returncode == 0 and not result.stderr and len(result.stdout) <= 1024 * 1024)
    return result.stdout.decode('utf-8').strip()


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def protected_file(path, optional=False):
    """Descriptor-relative traversal rejects links, writable parents and aliases."""
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
        try:
            child = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            require(optional)
            return None
        try:
            before = os.fstat(child)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
                    and stat.S_IMODE(before.st_mode) == 0o644 and before.st_nlink == 1
                    and before.st_size <= 131072)
            data = os.read(child, 131073)
            require(len(data) == before.st_size and identity(os.fstat(child)) == identity(before)
                    and identity(os.stat(path.name, dir_fd=fd, follow_symlinks=False)) == identity(before))
            return data.decode('utf-8')
        finally:
            os.close(child)
    finally:
        os.close(fd)


def security_inputs(values):
    security = values['security']
    shape(security, {'zone', 'rules', 'manifest', 'podman_nevra'})
    require(re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,31}', text(security['zone'], 32)))
    require(re.fullmatch(r'podman-[0-9]+:[A-Za-z0-9.+_~]+-[A-Za-z0-9.+_~]+\.x86_64',
                         text(security['podman_nevra'], 256)))
    rules = security['rules']
    require(type(rules) is list and 1 <= len(rules) <= 1024 and all(type(rule) is str for rule in rules))
    require(rules == sorted(set(rules)))
    ports = {'2379': set(), '2380': set()}
    for rule in rules:
        match = re.fullmatch(r'rule family="ipv4" source address="([0-9./]+)" '
                             r'port port="(2379|2380)" protocol="tcp" accept', rule)
        require(match is not None)
        source, port = match.groups()
        require(str(ipaddress.IPv4Network(source, strict=True)) == source)
        ports[port].add(source)
    contract = json_value(values['staging']['contract'])
    members = {member['address'] + '/32' for member in contract['cluster']['members']}
    require(members <= ports['2379'] and ports['2380'] == members - {contract['member']['address'] + '/32'})
    # to_nice_yaml's fixed mapping/list subset, including wrapped plain scalars.
    # The controller supplies the exact serialization used by the existing task;
    # replay below compares those bytes, without introducing target-side PyYAML.
    lines = text(security['manifest']).splitlines()
    require(lines[0] == 'rich_rules:' and lines[-1] in
            ('zone: ' + security['zone'], "zone: '" + security['zone'] + "'"))
    parsed = []
    for line in lines[1:-1]:
        if line.startswith('- rule '):
            parsed.append(line[2:])
        else:
            require(parsed and line.startswith('    ') and line.strip())
            parsed[-1] += ' ' + line.strip()
    require(parsed == rules and security['manifest'].endswith('\n'))
    return security


def prerequisites(security):
    names = command(['/usr/bin/rpm', '-q', '--qf', '%{NAME}\n', *PACKAGES]).splitlines()
    require(sorted(names) == sorted(PACKAGES))
    require(command(['/usr/bin/rpm', '-q', '--qf', '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}',
                     'podman']) == security['podman_nevra'])
    locks = protected_file(LOCK).splitlines()
    require([line for line in locks if re.match(r'^\s*!?podman(?:-|$)', line)] == [security['podman_nevra']])
    plugin = configparser.ConfigParser(interpolation=None)
    plugin.read_string(protected_file(PLUGIN))
    require(not plugin.defaults() and plugin.sections() == ['main']
            and set(plugin['main']) == {'enabled', 'locklist'}
            and plugin.getboolean('main', 'enabled')
            and plugin['main']['locklist'] == str(LOCK))
    require(command(['/usr/sbin/getenforce']) == 'Enforcing')
    require(command(['/usr/bin/systemctl', 'is-active', 'firewalld.service']) == 'active')
    require(command(['/usr/bin/systemctl', 'is-enabled', 'firewalld.service']) == 'enabled')
    require(command(['/usr/bin/firewall-cmd', '--state']) == 'running')


def unrelated(expression):
    # Admit only literal paths and their standard subtree suffix. A partial regex
    # prefix is insufficient: a following quantifier could make it optional.
    match = re.fullmatch(r'(/[A-Za-z0-9_/-]+)(?:\(/\.\*\)\?)?', expression)
    require(match is not None)
    prefix = match.group(1)
    return all(not str(root).startswith(prefix) and not prefix.startswith(str(root)) for root in (CONFIG, DATA))


def local_mappings(output):
    expected = {str(root) + '(/.*)?' for root in (CONFIG, DATA)}
    found = set()
    for line in output.splitlines():
        if not line.strip():
            continue
        if line.strip() in ('SELinux fcontext Equivalence', 'SELinux Local fcontext Equivalence'):
            continue
        equivalence = re.fullmatch(r'(\S+)\s+=\s+(\S+)', line.strip())
        if equivalence:
            require(all(unrelated(path) for path in equivalence.groups()))
            continue
        match = re.fullmatch(r'(\S+)\s+(all files|regular file|directory|character device|block device|'
                             r'socket|symbolic link|named pipe)\s+(\S+)', line.strip())
        require(match is not None)
        expression, kind, context = match.groups()
        if expression in expected:
            require(expression not in found and kind == 'all files' and context == 'system_u:object_r:container_file_t:s0')
            found.add(expression)
        else:
            require(unrelated(expression))
    require(not found or found == expected)
    return bool(found)


def labels(prepared):
    observed, directories = {}, set()

    def visit(path):
        require(len(observed) < 64)
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)
                or (path == CONFIG / 'current' and stat.S_ISLNK(info.st_mode)))
        if not stat.S_ISDIR(info.st_mode):
            require(info.st_nlink == 1)
        expected = command(['/usr/sbin/matchpathcon', '-n', str(path)])
        require(re.fullmatch(r'system_u:object_r:[a-z0-9_]+:s0', expected))
        require((expected == 'system_u:object_r:container_file_t:s0') == prepared)
        actual = os.getxattr(path, 'security.selinux', follow_symlinks=False).removesuffix(b'\0').decode()
        require(actual == expected and identity(path.lstat()) == identity(info))
        observed[str(path)] = (identity(info), actual)
        if stat.S_ISDIR(info.st_mode):
            key = (info.st_dev, info.st_ino)
            require(key not in directories)
            directories.add(key)
            with os.scandir(path) as entries:
                children = sorted(entry.name for entry in entries)
            if path == DATA:
                require(not children)
            for name in children:
                visit(path / name)

    visit(CONFIG)
    visit(DATA)
    return observed


def observe(security):
    prerequisites(security)
    mapped = local_mappings(command(['/usr/sbin/semanage', 'fcontext', '-l', '-n', '-C']))
    manifest = protected_file(MANIFEST, optional=True)
    require(manifest is None or manifest == security['manifest'])
    info = DATA.lstat()
    require(stat.S_ISDIR(info.st_mode))
    fresh = info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) in (0o700, 0o755)
    prepared = info.st_uid == info.st_gid == 10001 and stat.S_IMODE(info.st_mode) == 0o700
    present = []
    wanted = set(security['rules'])
    for flags in ([], ['--permanent']):
        rules = command(['/usr/bin/firewall-cmd', *flags, '--zone=' + security['zone'], '--list-rich-rules']).splitlines()
        require(len(rules) == len(set(rules)))
        present.append(wanted.intersection(rules))
    require((fresh and not mapped and manifest is None and present == [set(), set()])
            or (prepared and mapped and manifest is not None and present == [wanted, wanted]))
    return ('prepared' if prepared else 'fresh'), labels(prepared)


def execute(values, action):
    require(action == 'check' and os.geteuid() == os.getegid() == 0)
    shape(values, {'staging_source', 'staging', 'security'})
    security = security_inputs(values)
    stage = ModuleType('_runtime_etcd_staging')
    exec(compile(text(values['staging_source'], 1024 * 1024), '<fixed-stopped-stage>', 'exec'), stage.__dict__)
    expected = dict(schema=1, state='staged', changed=False, revision=values['staging']['revision'])
    require(stage.execute(values['staging'], 'check') == expected)
    before = observe(security)
    require(stage.execute(values['staging'], 'check') == expected)
    require(observe(security) == before)
    return dict(schema=1, state=before[0], changed=False, revision=values['staging']['revision'])


def main():
    try:
        require(len(sys.argv) == 2)
        payload = sys.stdin.buffer.read(MAXIMUM + 1)
        require(len(payload) <= MAXIMUM)
        result = execute(json_value(payload), sys.argv[1])
    except Exception:
        print('Stopped etcd runtime preparation rejected unsafe or incomplete state', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
