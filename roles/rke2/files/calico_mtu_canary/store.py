"""Fixed Linux filesystem adapter; no orchestration, commands or SELinux calls.

Production callers use Store() without overrides. Only locked(read_only=False)
may create the fixed mutex, and only an explicit establish() creates the state
leaf after the caller's fresh authorization/guards. Receipt schema, inventory,
mapping ownership and actual labels belong to the caller.

Receipt JSON is an object, sorted/compact/ASCII-escaped with one final LF, at most
64 KiB, with no duplicate keys, nonfinite numbers, control characters or lone
surrogates. Unknown entries, including retained .receipt.next, require review.
No failure path deletes or repairs evidence. A failed publication poisons this
session; a later invocation must inspect retained state independently.

The advisory mutex coordinates cooperating callers only. Concurrent external
filesystem/label mutation must be excluded; check-then-rename is not a kernel
compare-and-swap against an uncooperative root writer. Test injection treats an
existing protected filesystem_root directory as the trusted namespace anchor.
"""

import contextlib
from dataclasses import dataclass
import fcntl
import functools
import hashlib
import json
import math
import os
import re
import stat
import unicodedata


STATE_ROOT = "/var/lib/platform-config/calico-mtu-canary"
LOCK_PATH = "/run/platform-calico-mtu-canary.lock"
MTU_PATH = "/var/lib/calico/mtu"
RECEIPT = "receipt.json"
_NEXT = ".receipt.next"
_LEAF = "calico-mtu-canary"
_LOCK = "platform-calico-mtu-canary.lock"
_MAX_JSON = 65536
_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | _FLAGS
_REASONS = frozenset((
    "store-input", "store-session", "store-read-only", "store-io",
    "directory-unsafe", "directory-changed", "state-absent", "state-entries",
    "staging-retained", "file-unsafe", "file-changed", "file-size",
    "lock-busy", "lock-changed", "receipt-json", "receipt-name",
    "receipt-snapshot", "receipt-changed", "publication-failed", "mtu-number",
))


class StoreError(RuntimeError):
    """Only bounded constant reason codes, never paths or raw evidence."""

    def __init__(self, reason):
        self.reason = reason if reason in _REASONS else "store-io"
        super().__init__(self.reason)


def _require(condition, reason):
    if not condition:
        raise StoreError(reason)


def _safe(function):
    @functools.wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except OSError:
            raise StoreError("store-io") from None
    return call


def _directory_id(value):
    # Directory timestamps/link counts legitimately change on our own writes.
    return (value.st_dev, value.st_ino, value.st_uid, value.st_gid, value.st_mode)


def _file_id(value):
    # atime is intentionally irrelevant; all adapter reads also use O_NOATIME.
    return _directory_id(value) + (
        value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns,
    )


def _lstat(parent, name):
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _json_shape(value, depth=0, budget=None):
    if budget is None:
        budget = [4096]
    budget[0] -= 1
    _require(depth <= 32 and budget[0] >= 0, "receipt-json")
    if type(value) is str:
        _require(len(value) <= _MAX_JSON and not any(
            unicodedata.category(char) in ("Cc", "Cf", "Cs")
            for char in value
        ), "receipt-json")
    elif type(value) is dict:
        _require(len(value) <= 4096, "receipt-json")
        for key, item in value.items():
            _require(type(key) is str, "receipt-json")
            _json_shape(key, depth + 1, budget)
            _json_shape(item, depth + 1, budget)
    elif type(value) is list:
        _require(len(value) <= 4096, "receipt-json")
        for item in value:
            _json_shape(item, depth + 1, budget)
    elif type(value) is float:
        _require(math.isfinite(value), "receipt-json")
    else:
        _require(value is None or type(value) in (bool, int), "receipt-json")


def _encode(value):
    _require(type(value) is dict, "receipt-json")
    _json_shape(value)
    try:
        raw = (json.dumps(value, sort_keys=True, ensure_ascii=True,
                          separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise StoreError("receipt-json") from None
    _require(len(raw) <= _MAX_JSON, "receipt-json")
    return raw


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "receipt-json")
        result[key] = value
    return result


def _constant(_value):
    raise StoreError("receipt-json")


def _decode(raw):
    _require(type(raw) is bytes and len(raw) <= _MAX_JSON, "receipt-json")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=_constant)
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise StoreError("receipt-json") from None
    _require(_encode(value) == raw, "receipt-json")
    return value


@dataclass(frozen=True, repr=False)
class Snapshot:
    """Opaque session-bound compare token; value returns a detached JSON object."""

    _session: object
    _directory: object
    _metadata: object
    _raw: object

    @property
    def exists(self):
        return self._raw is not None

    @property
    def value(self):
        return _decode(self._raw) if self.exists else None


@dataclass(repr=False)
class _Directory:
    fd: int
    parent: object
    name: str
    identity: tuple


class Store:
    """One locked session per instance. Injection arguments are offline-only."""

    @_safe
    def __init__(self, filesystem_root=None, owner_uid=0, owner_gid=0):
        _require(type(owner_uid) is int and owner_uid >= 0
                 and type(owner_gid) is int and owner_gid >= 0, "store-input")
        _require(filesystem_root is not None or (owner_uid, owner_gid) == (0, 0),
                 "store-input")
        try:
            anchor = "/" if filesystem_root is None else os.fspath(filesystem_root)
        except TypeError:
            raise StoreError("store-input") from None
        _require(type(anchor) is str and anchor.startswith("/") and "\x00" not in anchor
                 and (anchor == "/" or all(part not in ("", ".", "..")
                                           for part in anchor[1:].split("/"))), "store-input")
        self._anchor, self._uid, self._gid = anchor, owner_uid, owner_gid
        self._directories = []
        self._state = self._lock_fd = self._mtu = None
        self._active = self._used = self._poisoned = False
        self._token = object()

    def _directory_shape(self, value, modes=None):
        _require(value is not None and stat.S_ISDIR(value.st_mode)
                 and (value.st_uid, value.st_gid) == (self._uid, self._gid)
                 and not stat.S_IMODE(value.st_mode) & 0o022
                 and (modes is None or stat.S_IMODE(value.st_mode) in modes),
                 "directory-unsafe")

    def _file_shape(self, value, mode, bound):
        _require(value is not None and stat.S_ISREG(value.st_mode)
                 and (value.st_uid, value.st_gid) == (self._uid, self._gid)
                 and stat.S_IMODE(value.st_mode) == mode and value.st_nlink == 1,
                 "file-unsafe")
        _require(0 <= value.st_size <= bound, "file-size")

    def _guard_directories(self):
        for directory in self._directories:
            held = os.fstat(directory.fd)
            named = _lstat(directory.parent, directory.name)
            self._directory_shape(held)
            _require(named is not None and _directory_id(held) == directory.identity
                     == _directory_id(named), "directory-changed")

    def _pin_directory(self, parent, name, modes=None):
        self._guard_directories()
        before = _lstat(parent, name)
        self._directory_shape(before, modes)
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
        try:
            after = os.fstat(fd)
            self._directory_shape(after, modes)
            _require(_directory_id(before) == _directory_id(after), "directory-changed")
            directory = _Directory(fd, parent, name, _directory_id(after))
            self._directories.append(directory)
        except BaseException:
            os.close(fd)
            raise
        self._guard_directories()
        return directory

    def _entries(self, staging=False):
        if self._state is None:
            _require(_lstat(self._platform.fd, _LEAF) is None, "directory-changed")
            return set()
        # Read at most three entries; foreign directory contents are not evidence.
        with os.scandir(self._state.fd) as scan:
            names = set()
            for entry in scan:
                names.add(entry.name)
                _require(len(names) <= 2, "state-entries")
        _require(staging or _NEXT not in names, "staging-retained")
        _require(names <= ({RECEIPT, _NEXT} if staging else {RECEIPT}), "state-entries")
        _require(not staging or _NEXT in names, "file-changed")
        return names

    def _stable_read(self, fd, parent, name, mode, bound):
        self._guard_directories()
        before = os.fstat(fd)
        self._file_shape(before, mode, bound)
        named = _lstat(parent, name)
        _require(named is not None and _file_id(before) == _file_id(named), "file-changed")
        raw = bytearray()
        while len(raw) <= bound:
            chunk = os.pread(fd, bound + 1 - len(raw), len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        _require(len(raw) <= bound, "file-size")
        after = os.fstat(fd)
        named = _lstat(parent, name)
        _require(named is not None and _file_id(before) == _file_id(after) == _file_id(named)
                 and len(raw) == after.st_size, "file-changed")
        self._guard_directories()
        return bytes(raw), after

    def _guard_lock(self):
        if self._lock_fd is None:
            _require(self._read_only and _lstat(self._run.fd, _LOCK) is None, "lock-changed")
            return
        raw, metadata = self._stable_read(self._lock_fd, self._run.fd, _LOCK, 0o600, 0)
        _require(not raw and _file_id(metadata) == self._lock_identity, "lock-changed")

    def _guard(self, staging=False):
        _require(self._active and not self._poisoned, "store-session")
        self._guard_directories()
        self._guard_lock()
        entries = self._entries(staging)
        self._guard_directories()
        self._guard_lock()
        return entries

    def _mutable(self):
        _require(self._active and not self._poisoned, "store-session")
        _require(not self._read_only, "store-read-only")

    @_safe
    def _begin(self, read_only):
        _require(type(read_only) is bool and not self._used, "store-session")
        self._active = self._used = True
        self._read_only = read_only
        root = self._pin_directory(None, self._anchor)
        var = self._pin_directory(root.fd, "var")
        self._lib = self._pin_directory(var.fd, "lib")
        self._platform = self._pin_directory(self._lib.fd, "platform-config", (0o700, 0o755))
        self._run = self._pin_directory(root.fd, "run")
        if _lstat(self._platform.fd, _LEAF) is not None:
            self._state = self._pin_directory(self._platform.fd, _LEAF, (0o700,))
        self._entries()
        before = _lstat(self._run.fd, _LOCK)
        if before is None:
            if read_only:
                self._guard()
                return
            self._guard_directories()
            self._entries()
            self._lock_fd = os.open(_LOCK, os.O_RDWR | os.O_CREAT | os.O_EXCL | _FLAGS,
                                    0o600, dir_fd=self._run.fd)
        else:
            self._file_shape(before, 0o600, 0)
            self._lock_fd = os.open(_LOCK, os.O_RDONLY | _FLAGS, dir_fd=self._run.fd)
        raw, metadata = self._stable_read(self._lock_fd, self._run.fd, _LOCK, 0o600, 0)
        _require(not raw and (before is None or _file_id(before) == _file_id(metadata)),
                 "lock-changed")
        self._lock_identity = _file_id(metadata)
        try:
            fcntl.flock(self._lock_fd, (fcntl.LOCK_SH if read_only else fcntl.LOCK_EX)
                        | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StoreError("lock-busy") from None
        self._guard()

    @_safe
    def recheck(self):
        """Reauthenticate pinned directories, mutex and the exact entry set."""
        self._guard()

    def _close(self):
        # Closing all descriptors releases flock; nothing is unlinked on exit.
        descriptors = []
        if self._mtu is not None:
            descriptors.append(self._mtu._fd)
            self._mtu._fd = None
            self._mtu = None
        if self._lock_fd is not None:
            descriptors.append(self._lock_fd)
            self._lock_fd = None
        descriptors.extend(item.fd for item in reversed(self._directories))
        self._directories.clear()
        self._active = False
        failed = False
        for fd in descriptors:
            try:
                os.close(fd)
            except OSError:
                failed = True
        if failed:
            raise StoreError("store-io") from None

    @contextlib.contextmanager
    def locked(self, *, read_only=True):
        _require(not self._used, "store-session")
        try:
            self._begin(read_only)
            try:
                yield self
            finally:
                if not self._poisoned:
                    self.recheck()
        finally:
            self._close()

    @_safe
    def establish(self):
        """Explicit approved-apply leaf creation. Returns whether it was created."""
        self._mutable()
        self._guard()
        if self._state is not None:
            return False
        try:
            os.mkdir(_LEAF, 0o700, dir_fd=self._platform.fd)
            self._state = self._pin_directory(self._platform.fd, _LEAF, (0o700,))
            self._guard()
            os.fsync(self._state.fd)
            self._guard()
            os.fsync(self._platform.fd)
            self._guard()
        except BaseException:
            self._poisoned = True
            raise
        return True

    def _record(self, staging=False):
        entries = self._guard(staging)
        directory = None if self._state is None else self._state.identity
        if RECEIPT not in entries:
            snapshot = Snapshot(self._token, directory, None, None)
        else:
            parent = self._state.fd
            before = _lstat(parent, RECEIPT)
            self._file_shape(before, 0o600, _MAX_JSON)
            fd = os.open(RECEIPT, os.O_RDONLY | _FLAGS, dir_fd=parent)
            try:
                raw, metadata = self._stable_read(fd, parent, RECEIPT, 0o600, _MAX_JSON)
                _require(_file_id(before) == _file_id(metadata), "file-changed")
                _decode(raw)
                snapshot = Snapshot(self._token, directory, _file_id(metadata), raw)
            finally:
                os.close(fd)
        _require(entries == self._guard(staging), "receipt-changed")
        return snapshot

    @_safe
    def record(self, name=RECEIPT):
        """Read the sole receipt using pread and stable fd/path metadata checks."""
        _require(type(name) is str and name == RECEIPT, "receipt-name")
        return self._record()

    def _expected(self, snapshot, staging=False):
        _require(type(snapshot) is Snapshot and snapshot._session is self._token,
                 "receipt-snapshot")
        _require(snapshot == self._record(staging), "receipt-changed")

    @_safe
    def persist(self, value, expected_snapshot):
        """Exclusive staging, fsync, predecessor recheck, rename, fsync directory.

        Retain every entry on failure, including partial staging or a published
        receipt. A failed return is never evidence of durable success.
        """
        self._mutable()
        raw = _encode(value)
        self._expected(expected_snapshot)
        _require(self._state is not None, "state-absent")
        fd = None
        try:
            self._guard()
            fd = os.open(_NEXT, os.O_RDWR | os.O_CREAT | os.O_EXCL | _FLAGS,
                         0o600, dir_fd=self._state.fd)
            empty, initial = self._stable_read(fd, self._state.fd, _NEXT, 0o600, _MAX_JSON)
            _require(not empty, "file-changed")
            written = 0
            while written < len(raw):
                self._guard(staging=True)
                current, metadata = self._stable_read(fd, self._state.fd, _NEXT, 0o600, _MAX_JSON)
                _require(_directory_id(metadata) == _directory_id(initial)
                         and current == raw[:written], "file-changed")
                count = os.write(fd, raw[written:])
                _require(type(count) is int and 0 < count <= len(raw) - written,
                         "publication-failed")
                written += count
            staged, metadata = self._stable_read(fd, self._state.fd, _NEXT, 0o600, _MAX_JSON)
            _require(staged == raw, "file-changed")
            self._guard(staging=True)
            os.fsync(fd)
            self._guard(staging=True)
            os.fsync(self._state.fd)
            self._expected(expected_snapshot, staging=True)
            again, final = self._stable_read(fd, self._state.fd, _NEXT, 0o600, _MAX_JSON)
            _require(again == raw and _file_id(final) == _file_id(metadata), "file-changed")
            self._guard(staging=True)
            os.rename(_NEXT, RECEIPT, src_dir_fd=self._state.fd, dst_dir_fd=self._state.fd)
            self._guard()
            published, final = self._stable_read(fd, self._state.fd, RECEIPT, 0o600, _MAX_JSON)
            # rename may change ctime, but no other file attribute may move.
            _require(published == raw and _file_id(final)[:-1] == _file_id(metadata)[:-1],
                     "file-changed")
            self._guard()
            os.fsync(self._state.fd)
            result = self._record()
            _require(result._raw == raw and result._metadata == _file_id(final), "file-changed")
            return result
        except BaseException:
            self._poisoned = True
            raise
        finally:
            if fd is not None:
                os.close(fd)

    @_safe
    def _open_mtu(self):
        self._guard()
        _require(self._mtu is None, "store-session")
        parent = self._pin_directory(self._lib.fd, "calico", (0o755,))
        before = _lstat(parent.fd, "mtu")
        self._file_shape(before, 0o644, 64)
        fd = os.open("mtu", os.O_RDONLY | _FLAGS, dir_fd=parent.fd)
        try:
            raw, metadata = self._stable_read(fd, parent.fd, "mtu", 0o644, 64)
            _require(_file_id(before) == _file_id(metadata), "file-changed")
            _require(re.fullmatch(rb"[1-9][0-9]*\n?", raw) is not None, "mtu-number")
            handle = MTUHandle(self, parent, fd, metadata, raw)
        except BaseException:
            os.close(fd)
            raise
        self._mtu = handle
        return handle

    @contextlib.contextmanager
    def open_mtu(self):
        """Hold the fixed MTU read-only FD; bytes are never returned or logged."""
        handle = self._open_mtu()
        try:
            try:
                yield handle
            finally:
                if handle._fd is not None and not self._poisoned:
                    handle.check()
        finally:
            handle.close()


class MTUHandle:
    """Borrowed read-only descriptor for the caller's fget/fset label adapter."""

    def __init__(self, store, parent, fd, metadata, raw):
        self._store, self._parent, self._fd = store, parent, fd
        self._metadata, self._raw = metadata, raw
        self._label_open = False

    def _verify(self, label_write=False):
        _require(self._fd is not None, "store-session")
        self._store._guard()
        raw, metadata = self._store._stable_read(self._fd, self._parent.fd, "mtu", 0o644, 64)
        old, new = _file_id(self._metadata), _file_id(metadata)
        _require(raw == self._raw and (old[:-1] == new[:-1] if label_write else old == new),
                 "file-changed")
        self._metadata = metadata
        return {
            "device": metadata.st_dev, "inode": metadata.st_ino,
            "parent_inode": self._parent.identity[1], "uid": metadata.st_uid,
            "gid": metadata.st_gid, "mode": stat.S_IMODE(metadata.st_mode),
            "links": metadata.st_nlink, "kind": "regular",
            "sha256": hashlib.sha256(raw).hexdigest(),
        }

    @_safe
    def check(self):
        return self._verify()

    @property
    def number(self):
        self.check()
        return int(self._raw)

    def fileno(self):
        self.check()
        return self._fd

    @_safe
    def _before_label(self):
        self._store._mutable()
        _require(not self._label_open, "store-session")
        self._verify()
        self._label_open = True

    @_safe
    def _after_label(self):
        self._verify(label_write=True)

    @contextlib.contextmanager
    def label_write(self):
        """Permit a ctime-only delta, with no write; recheck even on failure."""
        self._before_label()
        try:
            yield self._fd
        finally:
            try:
                self._after_label()
            finally:
                self._label_open = False

    @_safe
    def close(self):
        if self._fd is not None:
            fd, self._fd = self._fd, None
            if self._store._mtu is self:
                self._store._mtu = None
            os.close(fd)
