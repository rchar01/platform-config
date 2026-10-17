"""Fixed native transaction adapter, configured in memory by the payload builder.

The builder supplies NODE, Store and StoreError, then execute's no-argument guard
and source binding. A decoded request is never a guard. Production factories have
no overrides; Sources relocation and native-library injection are offline seams.

Reviewed upstream: SELinuxProject/selinux 3.10, libsemanage/src/{semanage_store.c,
direct_api.c,conf-parse.y,conf-scan.l}, libselinux/src/{label_file.c,fgetfilecon.c,
procattr.c,compute_av.c}, python/semanage/seobject.py. commit_num is a 32-byte
NUL-padded decimal; commits replace active and reload policy. Local equivalences
are published .subs, not an active-store database. No semanage read/list API is
used: even readers create/truncate its read lock. The only read CLI is fixed RPM.

Recognized configurations are upstream 3.10 defaults and the complete EL10
Source3 semanage.conf at AlmaLinux libsemanage commit
58f9518d38f3e6adbdc8758727879216dd3b3a2e. Mixed settings are unsupported.
save-linked is parsed but has no operational reader in 3.10; direct_api retains
policy.linked/seusers.linked/users_extra.linked. EL10 selinux-policy declares
these %ghost and rebuilds them in posttrans. Missing caches force a rebuild and
are unsupported here. modules_checksum is not regenerated on this fixed path.

semanage_validate_and_compile_fcontexts recompiles base, local and homedirs
separately; no merging or timestamp serialization. Base/homedirs binary hashes
are conservative post-commit invariants, not a reproducibility promise. NSS/home
changes must be excluded even with usepasswd=False. This does not qualify every
native generation input. The matching libselinux PCRE2/SHA-2 patch affects label
digests, not compiler serialization; policycoreutils EL10 patches do not change
semanage/load_policy. libsepol 3.10-1 fixes publication to policy.35; this is not
qualification of kernel maximum, binary format, loader or fallback behavior.

Native commits take exactly one load_policy call; Linux v6.12 increments the AV
sequence once. Two fresh raw self process/getattr queries, validated helper
context and strict enforcement bind it. No context setters or status-page cache
are used. The sequence is not a boot identity or attribution to a policy writer.

Native sandbox directories are 0700, publication file-mode is 0644, active
seusers/users_extra and local text are 0600. Protected existing active/final
parents and absent publication .tmp names are required; never repair metadata
or truncate retained staging. Receipts bind ownership/mode/link/kind for all fixed
sources, publication outputs and ancestors. This is not recursive ACL/xattr or
whole-store rollback qualification.

Exclude concurrent policy/package/filesystem/runtime and out-of-band changes.
The Store mutex coordinates this adapter only. Rollback restores the saved actual
label and removes the one rule, not whole-store bytes. Uncertainty is persisted
BEFORE native entry; crash/nonzero/timeout never permits automatic repair.
Prospective decisions and receipts do not establish actual CNI execution.
"""

import ctypes as C
import hashlib
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import time

# NODE, Store and StoreError are injected by the authenticated source loader.
PATH = "/var/lib/calico/mtu"
OLD = "system_u:object_r:container_var_lib_t:s0"
NEW = "system_u:object_r:container_file_t:s0"
DEFAULT = "system_u:object_r:var_lib_t:s0"
RULE = {"path_expression": PATH, "file_type": "regular", "context": NEW}
RULE_TEXT = PATH + " -- " + NEW
PUBLISHED = "/etc/selinux/targeted/contexts/files/file_contexts"
ACTIVE = "/var/lib/selinux/targeted/active/"
PUBLISHED_KERNEL = "/etc/selinux/targeted/policy/policy.35"
PUBLISHED_SEUSERS = "/etc/selinux/targeted/seusers"
FINAL_PARENT = "/var/lib/selinux/final"
CONFIG = "/etc/selinux/config"
SEMANAGE_CONFIG = "/etc/selinux/semanage.conf"
MUTEX = "/run/platform-calico-mtu-canary.lock"
NATIVE_STAGING = ("/var/lib/selinux/targeted/tmp", "/var/lib/selinux/final/targeted",
                  "/var/lib/selinux/targeted/previous")
ADD = ("/usr/sbin/semanage", "fcontext", "-a", "-f", "f", "-t", "container_file_t", PATH)
DELETE = ("/usr/sbin/semanage", "fcontext", "-d", "-f", "f", PATH)
PACKAGE_IDENTITIES = (
    ("libselinux", "0:3.10-1.el10.x86_64", "libselinux-3.10-1.el10.src.rpm"),
    ("libselinux-utils", "0:3.10-1.el10.x86_64", "libselinux-3.10-1.el10.src.rpm"),
    ("libsemanage", "0:3.10-1.el10.x86_64", "libsemanage-3.10-1.el10.src.rpm"),
    ("libsepol", "0:3.10-1.el10.x86_64", "libsepol-3.10-1.el10.src.rpm"),
    ("policycoreutils", "0:3.10-1.el10.x86_64", "policycoreutils-3.10-1.el10.src.rpm"),
    ("policycoreutils-python-utils", "0:3.10-1.el10.noarch", "policycoreutils-3.10-1.el10.src.rpm"),
)
PACKAGES = tuple(row[0] for row in PACKAGE_IDENTITIES)
PACKAGE_OUTPUT = "".join("\t".join(row) + "\n" for row in PACKAGE_IDENTITIES).encode("ascii")
RPM = ("/usr/bin/rpm", "-q", "--qf",
       "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\t%{SOURCERPM}\n", *PACKAGES)
LIMIT = 1024 * 1024
MAX_SERIAL = 2**31 - 1
HEX = re.compile(r"[0-9a-f]{64}\Z")
CONTEXT = re.compile(r"[A-Za-z0-9_]+:[A-Za-z0-9_]+:[A-Za-z0-9_]+:s[0-9]+(?:[A-Za-z0-9_:.,-]*)\Z")
REASONS = frozenset((
    "input", "guard", "identity", "source-unsafe", "source-drift", "source-size", "source-metadata",
    "source-config", "source-record", "source-agreement", "package-version",
    "native-io", "native-timeout", "native-overflow", "native-failed", "native-cleanup-unverified", "context",
    "policy-generation", "policy-lookup", "receipt", "file-baseline", "pending",
    "mapping-uncertain", "unowned-mapping", "terminal", "missing-receipt",
    "profile-config-unsupported", "profile-rebuild-required", "profile-homedir-input-missing",
    "profile-compiled-input-missing", "profile-package-unsupported",
    "profile-publication-metadata-unsupported", "profile-directory-metadata-unsupported",
    "profile-store-metadata-unsupported",
))


class Refused(RuntimeError):
    def __init__(self, reason):
        self.reason = reason if reason in REASONS else "native-io"
        super().__init__(self.reason)


def need(value, reason):
    if not value:
        raise Refused(reason)


def digest(raw):
    return None if raw is None else hashlib.sha256(raw).hexdigest()


def hex_digest(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def lines(raw):
    if raw is None:
        return []
    need(type(raw) is bytes and len(raw) <= 8 * LIMIT
         and all(c in (9, 10) or 32 <= c < 127 for c in raw), "source-record")
    rows = raw.decode("ascii").splitlines()
    need(len(rows) <= 100000 and all(len(row) <= 8192 for row in rows), "source-record")
    return [row.strip() for row in rows if row.strip() and not row.lstrip().startswith("#")]


def local_records(raw):
    rows = lines(raw)
    need(len(rows) <= 1 and all(row.split() == RULE_TEXT.split() for row in rows), "source-record")
    return bool(rows)


def configuration(raw, *, semanage=False):
    # Only EL10's exact compiler block is an admitted external-command block.
    defaults = {
        "module-store": "direct", "store-root": "/var/lib/selinux",
        "compiler-directory": "/usr/libexec/selinux/hll", "target-platform": "selinux",
        "expand-check": "1", "file-mode": "0644", "save-previous": "false",
        "save-linked": "false", "disable-genhomedircon": "false", "usepasswd": "true",
        "bzip-blocksize": "9", "bzip-small": "false", "ignore-module-cache": "false",
        "remove-hll": "false", "relabel_store": "true", "optimize-policy": "true",
        "multiple-decls": "true", "ignoredirs": None,
    } if semanage else {"SELINUX": "enforcing", "SELINUXTYPE": "targeted"}
    packaged = dict(defaults, **{
        "expand-check": "0", "usepasswd": "false", "bzip-small": "true", "bzip-blocksize": "5",
        "ignoredirs": "/root;/bin;/boot;/dev;/etc;/lib;/lib64;/proc;/run;/sbin;/sys;/tmp;/usr;/var",
    }) if semanage else defaults
    seen, block, compiler = {}, None, False
    for row in lines(raw):
        if row == "[sefcontext_compile]":
            need(semanage and block is None and not compiler, "source-config")
            block = {}
            continue
        if row == "[end]":
            need(block == {"path": "/usr/sbin/sefcontext_compile", "args": "-r $@"}, "source-config")
            block, compiler = None, True
            continue
        match = re.fullmatch(r'([A-Za-z_-]+)[ \t]*=[ \t]*(?:"([^"\n]+)"|([^"\n]+))', row)
        need(match is not None, "source-config")
        key, quoted, plain = match.groups()
        value = quoted if quoted is not None else plain.strip()
        if block is not None:
            expected = {"path": "/usr/sbin/sefcontext_compile", "args": "-r $@"}
            need(key in expected and key not in block and value == expected[key], "source-config")
            block[key] = value
            continue
        need(key in defaults and key not in seen, "source-config")
        if defaults[key] in ("true", "false"):
            value = value.lower()  # Native boolean parsing uses strcasecmp.
        need(value in (defaults[key], packaged[key]), "source-config")
        seen[key] = value
    need(block is None and (semanage or set(seen) == set(defaults)), "source-config")
    if semanage:
        effective = dict(defaults, **seen)
        if effective == defaults and not compiler:
            return "upstream-3.10-defaults"
        if effective == packaged and compiler:
            return "el10-3.10-packaged"
        return "unsupported-config"


def commit_number(raw):
    need(type(raw) is bytes and len(raw) == 32
         and re.fullmatch(rb"(?:0|[1-9][0-9]{0,9})\x00+", raw) is not None, "policy-generation")
    number = int(raw.rstrip(b"\0"))
    need(0 <= number <= MAX_SERIAL, "policy-generation")
    return number


# Optional reads distinguish absent caches from unsafe files, not permission to
# rebuild. No recursive store discovery or reads.
SPECS = {CONFIG: (False, LIMIT), SEMANAGE_CONFIG: (False, LIMIT),
         "/usr/sbin/semanage": (False, 8 * LIMIT), "/usr/bin/rpm": (False, 8 * LIMIT),
         "/usr/sbin/sefcontext_compile": (False, 8 * LIMIT),
         PUBLISHED_KERNEL: (False, 64 * LIMIT), PUBLISHED_SEUSERS: (False, 8 * LIMIT)}
for suffix in ("", ".local", ".subs", ".subs_dist", ".bin", ".homedirs", ".local.bin", ".homedirs.bin"):
    SPECS[PUBLISHED + suffix] = (bool(suffix), 8 * LIMIT)
for name in ("policy.kern", "file_contexts", "seusers", "users_extra", "commit_num"):
    SPECS[ACTIVE + name] = (False, 64 * LIMIT if name.startswith("policy.") else 8 * LIMIT)
LINKED_INPUTS = tuple(ACTIVE + name for name in ("policy.linked", "seusers.linked", "users_extra.linked"))
for path in (*LINKED_INPUTS, ACTIVE + "modules_checksum", ACTIVE + "homedir_template"):
    SPECS[path] = (True, 64 * LIMIT if path.endswith("policy.linked") else 8 * LIMIT)
for name in ("file_contexts.local", "file_contexts.homedirs", "file_contexts.subs",
             "pkeys.local", "ibendports.local", "ports.local", "interfaces.local", "nodes.local",
             "booleans.local", "seusers.local", "users.local", "users_extra.local",
             "disable_dontaudit", "preserve_tunables"):
    SPECS[ACTIVE + name] = (True, 8 * LIMIT)
LOCAL_KEYS = (ACTIVE + "file_contexts.local", PUBLISHED + ".local", PUBLISHED + ".local.bin")
INVARIANT_KEYS = frozenset(set(SPECS) - set(LOCAL_KEYS) - {ACTIVE + "commit_num"}) | {"packages"}
PUBLICATION_FILES = (PUBLISHED_KERNEL, PUBLISHED_SEUSERS,
                     *(PUBLISHED + suffix for suffix in ("", ".bin", ".local", ".local.bin", ".homedirs", ".homedirs.bin")))
NATIVE_STAGING += tuple(path + ".tmp" for path in PUBLICATION_FILES)
DIRECTORY_KEYS = {FINAL_PARENT}
for path in SPECS:
    parent = os.path.dirname(path)
    while parent not in DIRECTORY_KEYS:
        DIRECTORY_KEYS.add(parent)
        if parent == "/":
            break
        parent = os.path.dirname(parent)
DIRECTORY_KEYS = frozenset(DIRECTORY_KEYS)
METADATA_KEYS = (frozenset(SPECS) - set(LOCAL_KEYS)) | DIRECTORY_KEYS
FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME


def metadata(info, directory=False):
    base = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)
    return base + (info.st_nlink,) if directory else base + (info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def metadata_digest(value):
    return None if value is None else digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii"))


class Sources:
    """Protected bounded descriptor reads; relocation is an offline-only seam."""

    def __init__(self, *, filesystem_root=None, owner_uid=0, owner_gid=0):
        need(filesystem_root is not None or (owner_uid, owner_gid) == (0, 0), "input")
        self.root = "/" if filesystem_root is None else os.fspath(filesystem_root)
        need(type(self.root) is str and self.root.startswith("/") and "\0" not in self.root
             and (self.root == "/" or all(p not in ("", ".", "..") for p in self.root[1:].split("/"))), "input")
        self.owner = (owner_uid, owner_gid)
        self.dirs, self.files = {}, {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for fd, *_ in reversed(list(self.files.values()) + list(self.dirs.values())):
            if fd is not None:
                os.close(fd)

    def safe(self, info, directory=False):
        need((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
             and (info.st_uid, info.st_gid) == self.owner
             and not info.st_mode & 0o7022 and (info.st_nlink > 0 if directory else info.st_nlink == 1), "source-unsafe")

    @staticmethod
    def named(parent, name):
        try:
            return os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def directory(self, path, *, optional=False):
        if path in self.dirs:
            need(optional or self.dirs[path][0] is not None, "source-unsafe")
            return self.dirs[path][0]
        parent, name = (None, self.root) if path == "/" else (
            self.directory(path.rsplit("/", 1)[0] or "/"), path.rsplit("/", 1)[1])
        before = self.named(parent, name)
        if before is None:
            need(optional, "source-unsafe")
            self.dirs[path] = (None, parent, name, None)
            return None
        self.safe(before, True)
        fd = os.open(name, FLAGS | os.O_DIRECTORY, dir_fd=parent)
        self.dirs[path] = (fd, parent, name, metadata(before, True))
        self.recheck()
        return fd

    def read(self, path, *, optional=False, bound=LIMIT):
        need(path in SPECS or path == MUTEX, "input")
        parent = self.directory(path.rsplit("/", 1)[0])
        name = path.rsplit("/", 1)[1]
        before = self.named(parent, name)
        if before is None:
            need(optional, "source-unsafe")
            self.files[path] = (None, parent, name, None)
            return None
        self.safe(before)
        need(0 <= before.st_size <= bound, "source-size")
        if path in (ADD[0], RPM[0], "/usr/sbin/sefcontext_compile"):
            need(stat.S_IMODE(before.st_mode) in (0o700, 0o755), "source-unsafe")
        fd = os.open(name, FLAGS, dir_fd=parent)
        self.files[path] = (fd, parent, name, metadata(before))
        self.recheck()
        raw = bytearray()
        while len(raw) <= bound:
            part = os.pread(fd, min(1024 * 1024, bound + 1 - len(raw)), len(raw))
            if not part:
                break
            raw.extend(part)
        need(len(raw) <= bound and len(raw) == before.st_size, "source-size")
        self.recheck()
        return bytes(raw)

    def absent(self, path):
        # Native sandbox creation deletes retained trees; never implicitly clean.
        need(path in NATIVE_STAGING, "input")
        parts = path[1:].split("/")
        for index in range(len(parts)):
            parent_path = "/" + "/".join(parts[:index])
            parent = self.directory(parent_path)
            if self.named(parent, parts[index]) is None:
                self.files[path] = (None, parent, parts[index], None)
                self.recheck()
                return
        raise Refused("source-unsafe")

    def recheck(self):
        for directory, entries in ((True, self.dirs), (False, self.files)):
            for fd, parent, name, expected in entries.values():
                named = self.named(parent, name)
                if fd is None:
                    need(named is None, "source-drift")
                else:
                    need(named is not None, "source-drift")
                    held = os.fstat(fd)
                    self.safe(named, directory)
                    self.safe(held, directory)
                    need(metadata(named, directory) == expected == metadata(held, directory), "source-drift")

    def epoch(self):
        self.recheck()
        return {path: row[3] for path, row in {**self.dirs, **self.files}.items()}

    def security(self):
        self.recheck()
        entries = {**self.dirs, **self.files}
        result = {}
        for path in sorted(set(SPECS) | DIRECTORY_KEYS):
            need(path in entries, "source-metadata")
            value = entries[path][3]
            result[path] = None if value is None else {
                "uid": value[2], "gid": value[3], "mode": stat.S_IMODE(value[4]), "nlink": value[5],
                "kind": "directory" if stat.S_ISDIR(value[4]) else "regular"}
        return result


def run_native(argv):
    """Fixed commands, bounded private streams, owned-group cleanup on failure.

    A leader exit does not prove descendants stopped. Kill/reap uncertainty is a
    failure, never successful cleanup or permission to repair a native commit.
    """
    need(type(argv) in (tuple, list) and tuple(argv) in (ADD, DELETE, RPM), "input")
    process = None
    try:
        process = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True, close_fds=True,
                                   cwd="/", env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C",
                                                 "HOME": "/root", "PYTHONDONTWRITEBYTECODE": "1"})
        deadline, total, output = time.monotonic() + 60, 0, bytearray()
        with selectors.DefaultSelector() as selector:
            for stream in (process.stdout, process.stderr):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                need(remaining > 0, "native-timeout")
                for key, _ in selector.select(min(remaining, 0.1)):
                    part = os.read(key.fileobj.fileno(), 65536)
                    if not part:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(part)
                    need(total <= LIMIT, "native-overflow")
                    if key.fileobj is process.stdout:
                        output.extend(part)
            remaining = deadline - time.monotonic()
            need(remaining > 0, "native-timeout")
            try:
                returncode = process.wait(timeout=remaining)
            except OSError:
                raise Refused("native-cleanup-unverified") from None
            need(returncode == 0, "native-failed")
        return bytes(output)
    except BaseException as error:
        cleanup_failed = False
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                cleanup_failed = True
            try:
                process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                cleanup_failed = True
        if cleanup_failed:
            raise Refused("native-cleanup-unverified") from None
        if isinstance(error, Refused):
            raise
        raise Refused("native-timeout" if isinstance(error, subprocess.TimeoutExpired) else "native-io") from None
    finally:
        if process is not None:
            process.stdout.close()
            process.stderr.close()


class Option(C.Structure):
    _fields_ = [("type", C.c_int), ("value", C.c_char_p)]


class Decision(C.Structure):
    _fields_ = [(name, C.c_uint) for name in ("allowed", "decided", "auditallow", "auditdeny", "seqno", "flags")]


LogCallback = C.CFUNCTYPE(C.c_int, C.c_int, C.c_char_p)


class Callback(C.Union):
    _fields_ = [("func_log", C.c_void_p)]


class NativePolicy:
    """Raw libselinux ABI plus descriptor-inspected direct-store operations."""

    def __init__(self, *, library=None, sources_factory=Sources, runner=run_native):
        self.sources_factory, self.runner = sources_factory, runner
        self.lib = C.CDLL("libselinux.so.1", use_errno=True) if library is None else library
        self._helper_context = None
        self.old_log = None
        signatures = {
            "fgetfilecon_raw": ([C.c_int, C.POINTER(C.c_void_p)], C.c_int),
            "getcon_raw": ([C.POINTER(C.c_void_p)], C.c_int),
            "fsetfilecon_raw": ([C.c_int, C.c_char_p], C.c_int),
            "freecon": ([C.c_void_p], None), "security_check_context_raw": ([C.c_char_p], C.c_int),
            "security_getenforce": ([], C.c_int),
            "string_to_security_class": ([C.c_char_p], C.c_ushort),
            "string_to_av_perm": ([C.c_ushort, C.c_char_p], C.c_uint),
            "security_compute_av_flags_raw": ([C.c_char_p, C.c_char_p, C.c_ushort, C.c_uint, C.POINTER(Decision)], C.c_int),
            "selinux_flush_class_cache": ([], None),
            "selabel_open": ([C.c_uint, C.POINTER(Option), C.c_uint], C.c_void_p),
            "selabel_lookup_raw": ([C.c_void_p, C.POINTER(C.c_void_p), C.c_char_p, C.c_int], C.c_int),
            "selabel_close": ([C.c_void_p], None),
            "selinux_get_callback": ([C.c_int], Callback),
            "selinux_set_callback": ([C.c_int, Callback], None),
        }
        self.locations = {"selinux_policy_root": "/etc/selinux/targeted",
                          "selinux_file_context_path": PUBLISHED,
                          "selinux_file_context_local_path": PUBLISHED + ".local",
                          "selinux_file_context_homedir_path": PUBLISHED + ".homedirs",
                          "selinux_file_context_subs_path": PUBLISHED + ".subs",
                          "selinux_file_context_subs_dist_path": PUBLISHED + ".subs_dist",
                          "selinux_usersconf_path": PUBLISHED_SEUSERS,
                          "selinux_binary_policy_path": PUBLISHED_KERNEL.rsplit(".", 1)[0]}
        signatures.update({name: ([], C.c_char_p) for name in self.locations})
        for name, (args, result) in signatures.items():
            fn = getattr(self.lib, name)
            fn.argtypes, fn.restype = args, result
        # Suppress native variadic logging; keep the callback alive and restore it.
        self.quiet_log = LogCallback(lambda _kind, _format: 0)
        self.old_log = self.lib.selinux_get_callback(0)
        self.lib.selinux_set_callback(0, Callback(C.cast(self.quiet_log, C.c_void_p)))

    def decoded(self, raw):
        try:
            return self.valid(raw.decode("ascii"))
        except UnicodeError:
            raise Refused("context") from None

    def valid(self, value):
        need(type(value) is str and len(value) <= 256 and CONTEXT.fullmatch(value)
             and self.lib.security_check_context_raw(value.encode("ascii")) == 0, "context")
        return value

    def context(self, fd):
        output = C.c_void_p()
        try:
            count = self.lib.fgetfilecon_raw(fd, C.byref(output))
            need(type(count) is int and 0 < count <= 257 and output.value, "context")
            raw = C.string_at(output, count)
            raw = raw[:-1] if raw.endswith(b"\0") else raw
            return self.decoded(raw)
        finally:
            if output.value:
                self.lib.freecon(output)

    def set_context(self, fd, before, after):
        need((before, after) in ((OLD, NEW), (NEW, OLD)), "context")
        need(self.context(fd) == self.valid(before), "context")
        self.valid(after)
        need(self.lib.fsetfilecon_raw(fd, after.encode("ascii")) == 0, "context")
        need(self.context(fd) == after, "context")

    def kernel(self):
        enforcing = self.lib.security_getenforce()
        need(type(enforcing) is int and enforcing == 1, "policy-generation")
        context = self.current_context()
        need(self._helper_context is None or self._helper_context == context, "policy-generation")
        samples = []
        for _ in range(2):
            self.lib.selinux_flush_class_cache()
            klass = self.lib.string_to_security_class(b"process")
            need(type(klass) is int and 0 < klass < 2**16, "policy-generation")
            requested = self.lib.string_to_av_perm(klass, b"getattr")
            need(type(requested) is int and 0 < requested < 2**32
                 and requested & (requested - 1) == 0, "policy-generation")
            decision = Decision()
            rc = self.lib.security_compute_av_flags_raw(context.encode("ascii"), context.encode("ascii"),
                                                        klass, requested, C.byref(decision))
            need(type(rc) is int and rc == 0 and decision.decided & requested == requested
                 and decision.allowed & requested == requested and 0 < decision.seqno <= MAX_SERIAL
                 and decision.flags == 0, "policy-generation")
            need(self.current_context() == context, "policy-generation")
            enforcing = self.lib.security_getenforce()
            need(type(enforcing) is int and enforcing == 1, "policy-generation")
            samples.append((klass, requested, decision.seqno))
        need(samples[0] == samples[1], "policy-generation")
        self._helper_context = context
        return samples[0][2]

    def current_context(self):
        output = C.c_void_p()
        try:
            rc = self.lib.getcon_raw(C.byref(output))
            # getcon_raw returns zero; fgetfilecon_raw returns a positive length.
            need(type(rc) is int and rc == 0 and output.value, "context")
            return self.decoded(C.string_at(output))
        finally:
            if output.value:
                self.lib.freecon(output)

    def lookup(self):
        handle, output = self.lib.selabel_open(0, None, 0), C.c_void_p()
        need(bool(handle), "policy-lookup")
        try:
            need(self.lib.selabel_lookup_raw(handle, C.byref(output), PATH.encode("ascii"), stat.S_IFREG) == 0
                 and output.value, "policy-lookup")
            return self.decoded(C.string_at(output))
        finally:
            if output.value:
                self.lib.freecon(output)
            self.lib.selabel_close(handle)

    def inspect(self):
        with self.sources_factory() as sources:
            raw = {RPM[0]: sources.read(RPM[0], bound=SPECS[RPM[0]][1])}
            packages = self.runner(RPM)
            sources.recheck()
            need(type(packages) is bytes and packages == PACKAGE_OUTPUT, "profile-package-unsupported")
            # Validate selectors before any version-derived policy.35 I/O.
            for path in (CONFIG, SEMANAGE_CONFIG):
                raw[path] = sources.read(path, bound=SPECS[path][1])
            configuration(raw[CONFIG])
            profile = configuration(raw[SEMANAGE_CONFIG], semanage=True)
            raw.update({path: sources.read(path, optional=optional, bound=bound)
                        for path, (optional, bound) in SPECS.items() if path not in raw})
            sources.directory(FINAL_PARENT, optional=True)
            for path in NATIVE_STAGING:
                sources.absent(path)
            for function, expected in self.locations.items():
                need(getattr(self.lib, function)() == expected.encode("ascii"), "source-config")
            owned = local_records(raw[LOCAL_KEYS[0]])
            need(owned == local_records(raw[LOCAL_KEYS[1]]), "source-agreement")
            for path in (PUBLISHED + ".subs", ACTIVE + "file_contexts.subs"):
                need(not lines(raw[path]), "source-record")
            for row in lines(raw[PUBLISHED + ".subs_dist"]):
                fields = row.split()
                need(len(fields) == 2 and all(re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/?)+|/", f) for f in fields)
                     and not any(p in (".", "..") for f in fields for p in f.split("/"))
                     and not (PATH == fields[0] or PATH.startswith(fields[0].rstrip("/") + "/")), "source-record")
            need(raw[ACTIVE + "file_contexts"] == raw[PUBLISHED], "source-agreement")
            need(raw[ACTIVE + "file_contexts.homedirs"] == raw[PUBLISHED + ".homedirs"], "source-agreement")
            need(raw[ACTIVE + "policy.kern"] == raw[PUBLISHED_KERNEL]
                 and raw[ACTIVE + "seusers"] == raw[PUBLISHED_SEUSERS], "source-agreement")
            for path in (PUBLISHED, ACTIVE + "file_contexts", PUBLISHED + ".homedirs", ACTIVE + "file_contexts.homedirs"):
                for row in lines(raw[path]):
                    fields = row.split()
                    need(len(fields) in (2, 3) and (len(fields) == 2 or fields[1] in ("--", "-b", "-c", "-d", "-p", "-l", "-s"))
                         and fields[0] != PATH, "source-record")
            need(raw[LOCAL_KEYS[2]] is None or raw[LOCAL_KEYS[1]] is not None, "source-record")
            kernel = self.kernel()
            self.valid(OLD)
            self.valid(NEW)
            sources.recheck()
            need(self.lookup() == (NEW if owned else DEFAULT), "policy-lookup")
            need(self.kernel() == kernel, "policy-generation")
            sources.recheck()
            security = sources.security()
            blockers = []
            if any(security[path] is not None and security[path]["mode"] != 0o644 for path in PUBLICATION_FILES):
                blockers.append("profile-publication-metadata-unsupported")
            if any(security[path] is None or security[path]["mode"] != 0o700
                   for path in (ACTIVE.rstrip("/"), FINAL_PARENT)):
                blockers.append("profile-directory-metadata-unsupported")
            if any(security[path] is not None and security[path]["mode"] != 0o600
                   for path in (ACTIVE + "seusers", ACTIVE + "users_extra", LOCAL_KEYS[0])):
                blockers.append("profile-store-metadata-unsupported")
            if owned and any(security[path] is None for path in LOCAL_KEYS):
                blockers.append("profile-publication-metadata-unsupported")
            if profile == "unsupported-config":
                blockers.append("profile-config-unsupported")
            if any(raw[path] is None for path in LINKED_INPUTS) or raw[ACTIVE + "preserve_tunables"] is not None:
                blockers.append("profile-rebuild-required")
            if any(raw[path] is None for path in (ACTIVE + "homedir_template", ACTIVE + "file_contexts.homedirs",
                                                 PUBLISHED + ".homedirs")):
                blockers.append("profile-homedir-input-missing")
            if any(not raw[path] for path in (PUBLISHED + ".bin", PUBLISHED + ".homedirs.bin")):
                blockers.append("profile-compiled-input-missing")
            hashes = {path: digest(value) for path, value in raw.items()}
            hashes["packages"] = digest(packages)
            return {"invariants": {key: hashes[key] for key in sorted(INVARIANT_KEYS)},
                    "metadata_sha256": {key: metadata_digest(security[key]) for key in sorted(METADATA_KEYS)},
                    "generation": {"commit": commit_number(raw[ACTIVE + "commit_num"]), "kernel": kernel,
                                   "locals": {key: hashes[key] for key in LOCAL_KEYS},
                                   "local_metadata_sha256": {key: metadata_digest(security[key]) for key in LOCAL_KEYS}},
                    "owned": owned, "epoch": sources.epoch(), "profile": profile, "blockers": blockers}

    def mutex(self):
        with self.sources_factory() as sources:
            need(sources.read(MUTEX, bound=0) == b"", "source-unsafe")
            identity = sources.epoch()[MUTEX]
            need(stat.S_IMODE(identity[4]) == 0o600, "source-unsafe")
            return identity

    def commit(self, operation):
        need(operation in ("add", "delete"), "input")
        self.runner(ADD if operation == "add" else DELETE)

    def close(self):
        if self.old_log is not None:
            self.lib.selinux_set_callback(0, self.old_log)
            self.old_log = None


def guard_evidence(guard, restoring, identity=None):
    need(callable(guard), "input")
    evidence = guard()  # Fresh collection, never permission booleans from JSON.
    fields = {"candidate_operator_read", "candidate_writer_write", "candidate_cni_read", "enforcing"}
    need(type(evidence) is dict and set(evidence) == fields | {"node", "identity_sha256"}
         and evidence["node"] == NODE and hex_digest(evidence["identity_sha256"])
         and all(type(evidence[k]) is bool for k in fields)
         and evidence["enforcing"] and (restoring or all(evidence[k] for k in fields)), "guard")
    need(identity is None or identity == evidence["identity_sha256"], "identity")
    return evidence["identity_sha256"]


def validate_generation(value):
    need(type(value) is dict and set(value) == {"commit", "kernel", "locals", "local_metadata_sha256"}
         and all(type(value[k]) is int and 0 <= value[k] <= MAX_SERIAL for k in ("commit", "kernel"))
         and value["kernel"] > 0
         and type(value["locals"]) is dict and set(value["locals"]) == set(LOCAL_KEYS)
         and all(v is None or hex_digest(v) for v in value["locals"].values()), "receipt")
    need(type(value["local_metadata_sha256"]) is dict and set(value["local_metadata_sha256"]) == set(LOCAL_KEYS)
         and all(v is None or hex_digest(v) for v in value["local_metadata_sha256"].values())
         and all((value["locals"][key] is None) == (value["local_metadata_sha256"][key] is None)
                 for key in LOCAL_KEYS), "receipt")


def validate_receipt(value, binding, identity):
    fields = {"schema", "node", "source_sha256", "identity_sha256", "path", "rule", "state", "baseline",
              "invariants", "metadata_sha256", "initial_generation", "generation", "operation", "original_mapping_absent"}
    need(type(value) is dict and set(value) == fields and type(value["schema"]) is int and value["schema"] == 1
         and value["node"] == NODE and value["source_sha256"] == binding
         and value["identity_sha256"] == identity and value["path"] == PATH and value["rule"] == RULE
         and value["original_mapping_absent"] is True
         and type(value["state"]) is str
         and value["state"] in ("intent", "mapped", "labels_applied", "rollback_intent", "rolled_back", "mapping_uncertain"), "receipt")
    baseline = value["baseline"]
    need(type(baseline) is dict and set(baseline) == {"device", "inode", "parent_inode", "uid", "gid", "mode", "links", "kind", "sha256", "context"}
         and all(type(baseline[k]) is int and baseline[k] > 0 for k in ("device", "inode", "parent_inode"))
         and all(type(baseline[k]) is int for k in ("uid", "gid", "mode", "links"))
         and baseline["uid"] >= 0 and baseline["gid"] >= 0 and baseline["mode"] == 0o644
         and baseline["links"] == 1 and baseline["kind"] == "regular"
         and hex_digest(baseline["sha256"]) and baseline["context"] == OLD, "receipt")
    need(type(value["invariants"]) is dict and set(value["invariants"]) == INVARIANT_KEYS
         and all(v is None or hex_digest(v) for v in value["invariants"].values()), "receipt")
    need(type(value["metadata_sha256"]) is dict and set(value["metadata_sha256"]) == METADATA_KEYS
         and all(v is None or hex_digest(v) for v in value["metadata_sha256"].values()), "receipt")
    for key in ("initial_generation", "generation"):
        validate_generation(value[key])
    initial, current = value["initial_generation"], value["generation"]
    need(all(initial[k] <= MAX_SERIAL - 2 for k in ("commit", "kernel")), "receipt")
    delta = current["commit"] - initial["commit"]
    need(current["kernel"] - initial["kernel"] == delta, "receipt")
    permitted = {"intent": (0,), "mapped": (1,), "labels_applied": (1,),
                 "rollback_intent": (0, 1), "rolled_back": (0, 2), "mapping_uncertain": (0, 1)}
    need(delta in permitted[value["state"]] and (delta != 0 or initial == current), "receipt")
    if value["state"] == "mapping_uncertain":
        need(value["operation"] == ("add" if delta == 0 else "delete"), "receipt")
    else:
        need(value["operation"] is None, "receipt")


def observe(policy, mtu, guard, restoring, identity):
    guard_evidence(guard, restoring, identity)
    before = policy.inspect()
    file = dict(mtu.check(), context=policy.context(mtu.fileno()))
    guard_evidence(guard, restoring, identity)
    need(policy.inspect() == before, "source-drift")
    need(dict(mtu.check(), context=policy.context(mtu.fileno())) == file, "file-baseline")
    return before, file


def authenticate(value, observation, file):
    need(value["state"] != "mapping_uncertain", "mapping-uncertain")
    need(observation["metadata_sha256"] == value["metadata_sha256"], "source-metadata")
    need(observation["invariants"] == value["invariants"]
         and observation["generation"] == value["generation"], "policy-generation")
    need({k: v for k, v in file.items() if k != "context"}
         == {k: v for k, v in value["baseline"].items() if k != "context"}, "file-baseline")
    state = value["state"]
    owned = value["generation"]["commit"] == value["initial_generation"]["commit"] + 1
    need(observation["owned"] is owned, "unowned-mapping")
    allowed = (NEW,) if state == "labels_applied" else ((OLD, NEW) if owned else (OLD,))
    need(file["context"] in allowed, "file-baseline")


def execute(action, guard, source_binding, store_factory=Store, policy_factory=NativePolicy):
    """check is read-only, unsupported is not readiness; failures retain evidence."""
    need(type(action) is str and action in ("check", "apply", "rollback") and hex_digest(source_binding), "input")
    policy = None
    try:
        restoring = action == "rollback"
        identity = guard_evidence(guard, restoring)
        policy = policy_factory()

        def inspect_session(store):
            saved = store.record()
            value = saved.value
            if value is not None:
                validate_receipt(value, source_binding, identity)
                need(value["state"] != "mapping_uncertain", "mapping-uncertain")
            with store.open_mtu() as mtu:
                observation, file = observe(policy, mtu, guard, restoring, identity)
            if value is None:
                need(not restoring, "missing-receipt")
                need(not observation["owned"], "unowned-mapping")
                need(file["context"] == OLD, "file-baseline")
                need(all(observation["generation"][k] <= MAX_SERIAL - 2 for k in ("commit", "kernel")), "policy-generation")
            else:
                authenticate(value, observation, file)
                if not restoring:
                    need(value["state"] in ("labels_applied", "rolled_back"), "pending")
                    need(action == "check" or value["state"] != "rolled_back", "terminal")
            return value, observation, file

        with store_factory().locked(read_only=True) as store:
            value, preflight, baseline = inspect_session(store)
        if preflight["blockers"]:
            if action == "check":
                return {"changed": False, "state": "unsupported", "would_change": False,
                        "policy_profile": preflight["profile"], "reason_codes": preflight["blockers"],
                        "runtime_acceptance": False}
            raise Refused(preflight["blockers"][0])
        done = value is not None and value["state"] == ("rolled_back" if restoring else "labels_applied")
        if action == "check" or done:
            return {"changed": False, "state": "fresh" if value is None else value["state"],
                    "would_change": value is None, "runtime_acceptance": False}

        mutex = policy.mutex() if restoring else None
        guard_evidence(guard, restoring, identity)
        with store_factory().locked(read_only=False) as store:
            if restoring:
                need(policy.mutex() == mutex, "source-drift")
            repeated, current, file = inspect_session(store)
            need((repeated, current, file) == (value, preflight, baseline), "source-drift")
            guard_evidence(guard, restoring, identity)
            if value is None:
                try:
                    store.establish()
                finally:
                    guard_evidence(guard, restoring, identity)
            saved = store.record()
            with store.open_mtu() as mtu:
                def boundary(expected, contexts):
                    obs, now = observe(policy, mtu, guard, restoring, identity)
                    need(obs == expected, "source-drift")
                    need({k: v for k, v in now.items() if k != "context"}
                         == {k: v for k, v in baseline.items() if k != "context"}
                         and now["context"] in contexts, "file-baseline")
                    need(store.record() == saved, "receipt")
                    return now["context"]

                def publish(next_value, contexts):
                    nonlocal saved, value
                    boundary(current, contexts)
                    validate_receipt(next_value, source_binding, identity)
                    try:
                        saved = store.persist(next_value, saved)
                    finally:
                        guard_evidence(guard, restoring, identity)
                    value = saved.value
                    boundary(current, contexts)

                def commit(operation, next_state):
                    nonlocal current
                    publish(dict(value, state="mapping_uncertain", operation=operation), (OLD,))
                    boundary(current, (OLD,))
                    try:
                        policy.commit(operation)
                    finally:
                        guard_evidence(guard, restoring, identity)
                    after, now = observe(policy, mtu, guard, restoring, identity)
                    need(after["metadata_sha256"] == current["metadata_sha256"], "source-metadata")
                    old_metadata = current["generation"]["local_metadata_sha256"]
                    new_metadata = after["generation"]["local_metadata_sha256"]
                    need(all(hex_digest(new_metadata[key]) and (old_metadata[key] is None or old_metadata[key] == new_metadata[key])
                             for key in LOCAL_KEYS), "source-metadata")
                    need(not after["blockers"] and after["profile"] == current["profile"]
                         and after["invariants"] == current["invariants"]
                         and after["generation"]["commit"] == current["generation"]["commit"] + 1
                         and after["generation"]["kernel"] == current["generation"]["kernel"] + 1
                         and after["owned"] is (operation == "add") and now == dict(baseline, context=OLD), "policy-generation")
                    current = after
                    publish(dict(value, state=next_state, operation=None, generation=current["generation"]), (OLD,))

                if not restoring:
                    value = {"schema": 1, "node": NODE, "source_sha256": source_binding,
                             "identity_sha256": identity, "path": PATH, "rule": dict(RULE),
                             "state": "intent", "baseline": baseline, "invariants": current["invariants"],
                             "metadata_sha256": current["metadata_sha256"],
                             "initial_generation": current["generation"], "generation": current["generation"],
                             "operation": None, "original_mapping_absent": True}
                    publish(value, (OLD,))
                    commit("add", "mapped")
                    boundary(current, (OLD,))
                    try:
                        with mtu.label_write() as fd:
                            policy.set_context(fd, OLD, NEW)
                    finally:
                        guard_evidence(guard, restoring, identity)
                    boundary(current, (NEW,))
                    publish(dict(value, state="labels_applied"), (NEW,))
                else:
                    publish(dict(value, state="rollback_intent"), (OLD, NEW) if current["owned"] else (OLD,))
                    label = boundary(current, (OLD, NEW) if current["owned"] else (OLD,))
                    if label == NEW:
                        try:
                            with mtu.label_write() as fd:
                                policy.set_context(fd, NEW, OLD)
                        finally:
                            guard_evidence(guard, restoring, identity)
                    boundary(current, (OLD,))
                    if current["owned"]:
                        commit("delete", "rolled_back")
                    else:
                        publish(dict(value, state="rolled_back"), (OLD,))
        return {"changed": True, "state": value["state"], "would_change": False, "runtime_acceptance": False}
    except Refused as error:
        if action == "check" and error.reason == "profile-package-unsupported":
            return {"changed": False, "state": "unsupported", "would_change": False,
                    "policy_profile": "unsupported-packages", "reason_codes": [error.reason],
                    "runtime_acceptance": False}
        raise
    except StoreError:
        raise
    except Exception:
        raise Refused("native-io") from None
    finally:
        if policy is not None:
            try:
                policy.close()
            except Exception:
                raise Refused("native-io") from None
