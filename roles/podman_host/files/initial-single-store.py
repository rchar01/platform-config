"""Read-only admission of the Rocky Podman 6.1.4 rootful configuration.

Admit the reviewed containers-common 6:6.1-2.el10_3 files and one later admin
drop-in. The caller verifies the effective store with Podman after installation.
Exclude concurrent config/package edits.
"""
import hashlib
from itertools import islice
import os
from pathlib import Path
import pwd
import stat
import sys


VENDOR = Path('/usr/share/containers')
ADMIN = Path('/etc/containers')
USER = Path('/root/.config/containers')
OVERRIDE = ADMIN / 'storage.rootful.conf.d/99-platform-single-store.conf'
CONTENTS = b'[storage.options]\nadditionalimagestores = []\n'
HASHES = {
    VENDOR / 'containers.conf': '0dc1c6cc0c41d1cb1ac63154c328cbcbe6ff4666f21f4795d7d12c506db41650',
    VENDOR / 'containers.conf.d/00-vendor.conf': '0906cce3f4e3ffd9e19c3d074db2329a1b91777a16c1962f75490685ae03520f',
    VENDOR / 'storage.conf': '322dffd5a543bb9e1ca9c67cc56999c62b746118674d004180fe60dddfc21979',
    VENDOR / 'storage.conf.d/00-vendor.conf': '358b7ba3201aea7dba1d8e0e42c8a11e21acdff1b2ca71a4f8b826f41ae5bc80',
    VENDOR / 'storage.rootful.conf.d/00-vendor-rootful.conf': '8bf36dd01420dc0e93ca85f84396def7863ee33407b51d75761bf9de3d9580e0',
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def metadata(path):
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            return None
        require(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022
                and not stat.S_ISLNK(info.st_mode), 'unsafe-path')
        if part != path:
            require(stat.S_ISDIR(info.st_mode), 'unsafe-parent')
    return info


def check(installed):
    require(os.geteuid() == os.getegid() == 0 and os.environ.get('HOME', '/root') == '/root'
            and pwd.getpwuid(0).pw_dir == '/root', 'not-root')
    require(not set(os.environ).intersection((
        'XDG_CONFIG_HOME', 'CONTAINERS_CONF', 'CONTAINERS_CONF_OVERRIDE', 'CONTAINERS_STORAGE_CONF',
        'CONTAINERS_STORAGE_CONF_OVERRIDE', 'STORAGE_OPTS', 'STORAGE_DRIVER', 'CONTAINERS_TRANSIENT_STORE',
        'CONTAINER_HOST', 'CONTAINER_CONNECTION', '_CONTAINERS_USERNS_CONFIGURED',
        '_CONTAINERS_ROOTLESS_UID', '_CONTAINERS_ROOTLESS_GID')), 'config-environment')
    # 6.1.4 storage/pkg/configfile: root's main file and .conf.d, plus the
    # ordinary and .rootful.conf.d system/admin locations (not .rootless).
    files = set()
    for root in (VENDOR, ADMIN, USER):
        for name in ('storage', 'containers'):
            main = root / (name + '.conf')
            if metadata(main) is not None:
                files.add(main)
            suffixes = ('.conf.d',) if root == USER else ('.conf.d', '.rootful.conf.d')
            for suffix in suffixes:
                directory = root / (name + suffix)
                info = metadata(directory)
                if info is None:
                    continue
                require(stat.S_ISDIR(info.st_mode), 'config-directory')
                if directory == OVERRIDE.parent:
                    require(stat.S_IMODE(info.st_mode) == 0o755, 'admin-directory-mode')
                entries = list(islice(directory.iterdir(), 129))
                require(len(entries) <= 128, 'config-directory-size')
                files.update(p for p in entries if p.name.endswith('.conf'))
    allowed = set(HASHES) | {OVERRIDE}
    require(files <= allowed and (not installed or files == allowed), 'unexpected-or-missing-config')
    for path in files:
        info = metadata(path)
        require(info is not None and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o644 and info.st_size <= 131072, 'config-file')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            require(os.fstat(fd) == info, 'config-changed')
            data = stream.read(131073)
            require(len(data) == info.st_size and path.lstat() == os.fstat(fd) == info, 'config-changed')
        require(data == CONTENTS if path == OVERRIDE else hashlib.sha256(data).hexdigest() == HASHES[path],
                'config-content')


if __name__ == '__main__':
    try:
        check(installed=True)
    except (OSError, ValueError):
        sys.exit('Installed Podman single-store configuration is missing, unsafe or different from the reviewed files')
