"""Read-only barrier for the fixed initial OpenBao PKI preparation route.

This is sent as command source, never installed as a lifecycle helper. Trust
contents are authenticated by the existing installer after this stricter shape
gate excludes all of its recovery paths. Exclude concurrent out-of-band edits.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import sys

import cryptography  # noqa: F401 -- preparation must not install a runtime


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parents(path, *, allow_missing=False, allowed_gid=0):
    for parent in reversed(path.parents):
        if allow_missing and not os.path.lexists(parent):
            continue
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and info.st_gid in {0, allowed_gid} and not info.st_mode & 0o022,
                "unsafe preparation ancestor")


def directory(path, mode, uid=0, gid=0):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == gid
            and stat.S_IMODE(info.st_mode) == mode, "unsafe preparation directory")


def regular(path, mode, digest=None, gid=0):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == gid
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode,
            "unsafe preparation file")
    if digest is not None:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOATIME)
        try:
            pinned = os.fstat(descriptor)
            require(all(getattr(pinned, field) == getattr(info, field) for field in (
                'st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns',
            )),
                    "preparation file binding changed")
            require(0 < pinned.st_size <= 1024 * 1024, "unsafe preparation file size")
            data = bytearray()
            while len(data) <= pinned.st_size:
                chunk = os.read(descriptor, min(65536, pinned.st_size + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            require(os.fstat(descriptor) == pinned and os.stat(path, follow_symlinks=False) == pinned,
                    "preparation file changed during read")
            require(len(data) == pinned.st_size and hashlib.sha256(data).hexdigest() == digest,
                    "preparation bytes differ from reviewed source")
        finally:
            os.close(descriptor)


def package(values):
    present = []
    files = values['certificate_package']
    # Check every file's metadata before reading any package bytes.
    for item in files:
        path = Path(item['path'])
        parents(path)
        directory(path.parent, 0o755)
        present.append(os.path.lexists(path))
        if present[-1]:
            regular(path, int(item['mode'], 8))
    require(present in ([False, False], [True, True]),
            "partial certificate package requires reviewed recovery")
    require(not values['require_package'] or all(present), "certificate package is not installed")
    ca = Path(values['ca'])
    parents(ca, allowed_gid=1000)
    directory(ca.parent, 0o750, gid=1000)
    if os.path.lexists(ca):
        regular(ca, 0o644)
    else:
        require(not values['require_package'], "validation CA is not installed")
    for item, exists in zip(files, present):
        if exists:
            regular(Path(item['path']), int(item['mode'], 8), item['sha256'])
    if os.path.lexists(ca):
        regular(ca, 0o644, values['ca_sha256'])


def dormant(values):
    for name in values['absent']:
        path = Path(name)
        parents(path, allow_missing=True, allowed_gid=1000)
        require(not os.path.lexists(path), "retained PKI or bootstrap material")
    listener = Path(values['listener'])
    parents(listener, allowed_gid=1000)
    regular(listener, 0o640, values['listener_sha256'], gid=1000)
    raft = Path(values['raft'])
    parents(raft)
    directory(raft, 0o750, uid=100, gid=1000)
    require(not any(raft.iterdir()), "Raft data is not pristine")


def inspect(values):
    package(values)
    if values.get('package_only'):
        return 'exact'
    if values.get('install_only'):
        dormant(values)
        return 'exact'
    present = []
    for helper in values['helpers']:
        path = Path(helper['path'])
        parents(path)
        directory(path.parent, 0o755)
        present.append(os.path.lexists(path))
        if present[-1]:
            regular(path, 0o755, helper['sha256'])
    require(present[0], "staged lifecycle helper must already be installed")
    state = Path(values['state'])
    parents(state, allow_missing=True)
    exists = os.path.lexists(state)
    require((not exists and present == [True, False, False])
            or (exists and all(present)),
            "partial preparation requires reviewed recovery")
    if exists:
        directory(state, 0o700)
        require({p.name for p in state.iterdir()} == {'lock', 'trust'},
                "retained lifecycle or partial trust state requires reviewed recovery")
        regular(state / 'lock', 0o600)
        trust = state / 'trust'
        directory(trust, 0o700)
        require({p.name for p in trust.iterdir()} == {values['trust_id']},
                "partial or foreign trust requires reviewed recovery")
        installed = trust / values['trust_id']
        directory(installed, 0o700)
        require({p.name for p in installed.iterdir()} == set(values['trust_sha256']),
                "incomplete or foreign installed trust")
        for name, digest in values['trust_sha256'].items():
            regular(installed / name, 0o600, digest)
    dormant(values)
    key = Path(values['signing_key'])
    parents(key)
    regular(key, 0o600)
    require(0 < key.stat().st_size <= 65536, "unsafe signing identity size")
    require(all(shutil.which(tool) for tool in ('openssl', 'ssh-keygen')),
            "request signing runtime is missing")

    # Check the preprovisioned numeric identity's actual local search access,
    # including supplementary groups/ACLs. Absent exchange parents are created
    # by the existing request route with 0755; no directories are created here.
    account = pwd.getpwuid(values['owner_uid'])
    exchange = Path(values['exchange']) / values['service']
    paths = {exchange / 'requests', exchange / 'responses'}
    if os.path.lexists(exchange):
        require({path.name for path in exchange.iterdir()} <= {'requests', 'responses'},
                "foreign service exchange state")
    for path in paths:
        require(not os.path.lexists(path) or not any(path.iterdir()),
                "retained request or response exchange state")
    paths |= {parent for path in tuple(paths) for parent in path.parents}
    existing = [path for path in paths if os.path.lexists(path)]
    child = os.fork()
    if child == 0:
        try:
            os.initgroups(account.pw_name, account.pw_gid)
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
            os._exit(0 if all(os.access(path, os.X_OK) for path in existing) else 1)
        except OSError:
            os._exit(1)
    _, status = os.waitpid(child, 0)
    require(status == 0, "transfer identity cannot traverse existing exchange paths")
    return 'exact' if exists else 'absent'


if __name__ == '__main__':
    try:
        print(inspect(json.loads(sys.argv[1])))
    except (OSError, KeyError, ValueError):
        sys.exit('OpenBao PKI preparation is unsafe or incomplete; reviewed recovery/provisioning required')
