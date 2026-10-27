"""Read-only initial filesystem-client admission; never installed on the target.

Exclude concurrent PKI operations and out-of-band path changes during preparation.
Existing shared helpers may be absent or exact; per-identity retained state fails.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import sys

import cryptography  # noqa: F401 -- require the runtime before preparation


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parents(path, allow_missing=False):
    for parent in reversed(path.parents):
        if allow_missing and not os.path.lexists(parent):
            continue
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, "unsafe client preparation ancestor")


def directory(path, mode):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == mode, "unsafe client preparation directory")


def regular(path, mode, digest=None, maximum=1024 * 1024):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode
            and info.st_size <= maximum, "unsafe client preparation file")
    if digest is not None:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOATIME)
        try:
            pinned = os.fstat(descriptor)
            require(pinned == info and 0 < pinned.st_size, "client preparation file binding changed")
            data = bytearray()
            while len(data) <= pinned.st_size:
                chunk = os.read(descriptor, min(65536, pinned.st_size + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            require(os.fstat(descriptor) == pinned and path.lstat() == pinned
                    and len(data) == pinned.st_size, "client preparation file changed")
            require(hashlib.sha256(data).hexdigest() == digest, "client preparation bytes drifted")
        finally:
            os.close(descriptor)


def inspect(values):
    helpers_present = []
    for helper in values['helpers']:
        path = Path(helper['path'])
        parents(path, allow_missing=True)
        if os.path.lexists(path.parent):
            directory(path.parent, 0o755)
        exists = os.path.lexists(path)
        helpers_present.append(exists)
        if exists:
            regular(path, 0o755, helper['sha256'])
    for name in ('pending', 'versions'):
        path = Path(values[name])
        parents(path)
        require(not os.path.lexists(path), "retained client request or version state")
    state = Path(values['state'])
    parents(state)
    exists = os.path.lexists(state)
    if exists:
        require(all(helpers_present), "partial client preparation requires reviewed recovery")
        directory(state, 0o700)
        require({p.name for p in state.iterdir()} == {'lock', 'trust'}, "retained or partial client state")
        regular(state / 'lock', 0o600)
        trust = state / 'trust'
        directory(trust, 0o700)
        require({p.name for p in trust.iterdir()} == {values['trust_id']}, "foreign or partial client trust")
        installed = trust / values['trust_id']
        directory(installed, 0o700)
        require({p.name for p in installed.iterdir()} == set(values['trust_sha256']), "incomplete client trust")
        for name, digest in values['trust_sha256'].items():
            regular(installed / name, 0o600, digest, maximum=65536)
    key = Path(values['signing_key'])
    parents(key)
    regular(key, 0o600, maximum=65536)
    require(key.stat().st_size > 0, "empty requester signing key")
    require(all(shutil.which(tool) for tool in ('openssl', 'ssh-keygen')), "request runtime missing")
    exchange = Path(values['exchange']) / values['service']
    if os.path.lexists(exchange):
        require({p.name for p in exchange.iterdir()} <= {'requests', 'responses'}, "foreign service exchange state")
    paths = {exchange / 'requests', exchange / 'responses'}
    for path in paths:
        require(not os.path.lexists(path) or not any(path.iterdir()), "retained client exchange payloads")
    account = pwd.getpwuid(values['owner_uid'])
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
    require(status == 0, "transfer identity cannot traverse exchange paths")
    return 'exact' if exists else 'absent'


if __name__ == '__main__':
    try:
        print(inspect(json.loads(sys.argv[1])))
    except (OSError, KeyError, ValueError):
        sys.exit('Client PKI preparation is unsafe or incomplete; reviewed recovery/provisioning required')
