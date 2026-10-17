"""Relocated real Store/Sources with a pointer-shaped libselinux and native CLI.

Only I/O is doubled. Labels use a user xattr; no SELinux policy is touched.
The commit double replaces the active inode and republishes all native outputs.
"""

import ctypes as C
import hashlib
import json
import os
import shutil
import stat


EL10_CONFIG = b"""module-store = direct
expand-check=0
usepasswd=False
bzip-small=true
bzip-blocksize=5
ignoredirs=/root;/bin;/boot;/dev;/etc;/lib;/lib64;/proc;/run;/sbin;/sys;/tmp;/usr;/var
optimize-policy=true
[sefcontext_compile]
path = /usr/sbin/sefcontext_compile
args = -r $@
[end]
"""
REVIEWED_RPMS = {
    "libselinux": ("0:3.10-1.el10.x86_64", "libselinux-3.10-1.el10.src.rpm"),
    "libselinux-utils": ("0:3.10-1.el10.x86_64", "libselinux-3.10-1.el10.src.rpm"),
    "libsemanage": ("0:3.10-1.el10.x86_64", "libsemanage-3.10-1.el10.src.rpm"),
    "libsepol": ("0:3.10-1.el10.x86_64", "libsepol-3.10-1.el10.src.rpm"),
    "policycoreutils": ("0:3.10-1.el10.x86_64", "policycoreutils-3.10-1.el10.src.rpm"),
    "policycoreutils-python-utils": ("0:3.10-1.el10.noarch", "policycoreutils-3.10-1.el10.src.rpm"),
}


class Function:
    def __init__(self, callback):
        self.callback = callback

    def __call__(self, *args):
        return self.callback(*args)


class FakeLibrary:
    def __init__(self, fixture):
        self.f, self.n = fixture, fixture.n
        self.allocated, self.handles = {}, set()
        self.enforcing, self.generation, self.setter_failure = 1, 20, None
        self.helper_context = b"system_u:system_r:synthetic_canary_helper_t:s0"
        self.av_overrides, self.av_calls, self.flush_calls = {}, [], 0
        self.current_rc, self.current_null = 0, False
        self.lookup_value = None
        self.log_callback = self.n.Callback()
        callbacks = {
            "fgetfilecon_raw": self.get, "fsetfilecon_raw": self.set, "freecon": self.free,
            "getcon_raw": self.current, "security_check_context_raw": lambda value: 0,
            "security_getenforce": lambda: self.enforcing,
            "string_to_security_class": lambda name: 9 if name == b"process" else 0,
            "string_to_av_perm": lambda klass, name: 128 if (klass, name) == (9, b"getattr") else 0,
            "security_compute_av_flags_raw": self.access, "selinux_flush_class_cache": self.flush,
            "selabel_open": self.open, "selabel_close": self.close, "selabel_lookup_raw": self.lookup,
            "selinux_get_callback": lambda kind: self.log_callback, "selinux_set_callback": self.set_callback,
        }
        paths = {"selinux_policy_root": "/etc/selinux/targeted", "selinux_file_context_path": self.n.PUBLISHED,
                 "selinux_file_context_local_path": self.n.PUBLISHED + ".local",
                 "selinux_file_context_homedir_path": self.n.PUBLISHED + ".homedirs",
                 "selinux_file_context_subs_path": self.n.PUBLISHED + ".subs",
                 "selinux_file_context_subs_dist_path": self.n.PUBLISHED + ".subs_dist",
                 "selinux_usersconf_path": "/etc/selinux/targeted/seusers",
                 "selinux_binary_policy_path": "/etc/selinux/targeted/policy/policy"}
        callbacks.update({name: lambda value=value: value.encode() for name, value in paths.items()})
        for name, callback in callbacks.items():
            setattr(self, name, Function(callback))

    def allocation(self, pointer, raw):
        buffer = C.create_string_buffer(raw + b"\0")
        address = C.addressof(buffer)
        self.allocated[address] = buffer
        C.cast(pointer, C.POINTER(C.c_void_p))[0] = address

    def free(self, pointer):
        del self.allocated[pointer.value]

    def get(self, fd, pointer):
        raw = os.getxattr(fd, "user.calico_canary_context")
        self.allocation(pointer, raw)
        return len(raw) + 1

    def set(self, fd, raw):
        assert raw.decode() in (self.n.OLD, self.n.NEW)
        if self.setter_failure == "before":
            return -1
        os.setxattr(fd, "user.calico_canary_context", raw)
        self.f.events.append("label:" + raw.decode())
        return -1 if self.setter_failure == "after" else 0

    def current(self, pointer):
        if not self.current_null:
            self.allocation(pointer, self.helper_context)
        return self.current_rc

    def flush(self):
        self.flush_calls += 1

    def access(self, source, target, klass, requested, pointer):
        assert source == target == self.helper_context and (klass, requested) == (9, 128)
        self.av_calls.append((source, target, klass, requested))
        output = C.cast(pointer, C.POINTER(self.n.Decision)).contents
        values = dict(allowed=requested, decided=requested, auditallow=0,
                      auditdeny=0xFFFFFFFF, seqno=self.generation, flags=0)
        values.update(self.av_overrides)
        for key, value in values.items():
            setattr(output, key, value)
        return 0

    def set_callback(self, kind, callback):
        assert kind == 0
        self.log_callback = callback

    def open(self, backend, options, count):
        assert (backend, options, count) == (0, None, 0)
        self.handles.add(1234)
        return 1234

    def close(self, handle):
        self.handles.remove(handle)

    def lookup(self, handle, pointer, path, mode):
        assert handle in self.handles and path == self.n.PATH.encode() and mode == stat.S_IFREG
        local = self.f.path(self.n.PUBLISHED + ".local")
        owned = self.n.local_records(local.read_bytes() if local.exists() else None)
        self.allocation(pointer, (self.lookup_value or (self.n.NEW if owned else self.n.DEFAULT)).encode())
        return 0


class Fixture:
    def __init__(self, native, store, root):
        self.n, self.s, self.root = native, store, root
        self.events, self.guard_calls, self.native_calls = [], 0, []
        self.guard_hook, self.cli_fault, self.after_commit = None, None, None
        self.rpms = dict(REVIEWED_RPMS)
        self.identity, self.binding = "a" * 64, "b" * 64
        self.directory(root)
        for relative in ("var/lib/platform-config", "var/lib/calico", "run"):
            self.directory(root / relative)
        self.mtu = self.path(native.PATH)
        self.put(self.mtu, b"1450\n")
        os.setxattr(self.mtu, "user.calico_canary_context", native.OLD.encode())
        self.state = self.path(store.STATE_ROOT)
        self.receipt = self.state / "receipt.json"
        self.lock = self.path(native.MUTEX)
        for path, (optional, _) in native.SPECS.items():
            self.directory(self.path(path).parent)
            if not optional:
                self.put(self.path(path), b"synthetic-policy-data\n",
                         0o755 if path in (native.ADD[0], native.RPM[0], "/usr/sbin/sefcontext_compile") else 0o644)
        self.put(self.path(native.CONFIG), b"SELINUX=enforcing\nSELINUXTYPE=targeted\n")
        self.put(self.path(native.SEMANAGE_CONFIG), EL10_CONFIG)
        for path in (native.PUBLISHED, native.ACTIVE + "file_contexts"):
            self.put(self.path(path), b"/var/lib(/.*)? system_u:object_r:var_lib_t:s0\n")
        self.put(self.path(native.ACTIVE + "commit_num"), self.serial(7))
        for name in ("policy.linked", "seusers.linked", "users_extra.linked", "modules_checksum", "homedir_template"):
            self.put(self.path(native.ACTIVE + name), b"synthetic-retained-input\n")
        for name in (native.ACTIVE + "file_contexts.homedirs", native.PUBLISHED + ".homedirs"):
            self.put(self.path(name), b"/home/[^/]+ system_u:object_r:user_home_dir_t:s0\n")
        for suffix in ("", ".homedirs"):
            self.put(self.path(native.PUBLISHED + suffix + ".bin"), self.compiled(self.path(native.PUBLISHED + suffix).read_bytes()))
        for name in ("seusers", "users_extra", "policy.kern"):
            self.path(native.ACTIVE + name).chmod(0o600)
        self.path(native.ACTIVE.rstrip("/")).chmod(0o700)
        self.directory(self.path(native.FINAL_PARENT))
        self.path(native.FINAL_PARENT).chmod(0o700)
        self.put(self.path(native.PUBLISHED_KERNEL), self.path(native.ACTIVE + "policy.kern").read_bytes())
        self.put(self.path(native.PUBLISHED_SEUSERS), self.path(native.ACTIVE + "seusers").read_bytes())
        self.lib = FakeLibrary(self)

    def close(self):
        assert not self.lib.allocated and not self.lib.handles and not self.lib.log_callback.func_log

    def path(self, name):
        assert name.startswith("/")
        return self.root / name[1:]

    def directory(self, path):
        missing = []
        while not path.exists():
            missing.append(path)
            path = path.parent
        for path in reversed(missing):
            path.mkdir(mode=0o755)
            path.chmod(0o755)

    @staticmethod
    def put(path, raw, mode=0o644):
        path.write_bytes(raw)
        path.chmod(mode)

    @staticmethod
    def serial(number):
        return str(number).encode().ljust(32, b"\0")

    @staticmethod
    def compiled(raw):
        return b"synthetic-compiled:" + hashlib.sha256(raw).digest()

    def store(self):
        return self.s.Store(self.root, owner_uid=os.getuid(), owner_gid=os.getgid())

    def sources(self):
        return self.n.Sources(filesystem_root=self.root, owner_uid=os.getuid(), owner_gid=os.getgid())

    def policy(self):
        return self.n.NativePolicy(library=self.lib, sources_factory=self.sources, runner=self.cli)

    def guard(self):
        self.guard_calls += 1
        value = {"node": self.n.NODE, "identity_sha256": self.identity, "candidate_operator_read": True,
                 "candidate_writer_write": True, "candidate_cni_read": True, "enforcing": True}
        if self.guard_hook:
            self.guard_hook(value)
        return value

    def cli(self, argv):
        n = self.n
        assert tuple(argv) in (n.ADD, n.DELETE, n.RPM)
        if tuple(argv) == n.RPM:
            return "".join(name + "\t" + "\t".join(self.rpms[name]) + "\n" for name in n.PACKAGES).encode()
        assert self.receipt.exists() and self.lock.exists()
        value = self.saved()
        assert value["state"] == "mapping_uncertain" and self.guard_calls > 2
        adding = tuple(argv) == n.ADD
        assert value["operation"] == ("add" if adding else "delete") and self.label() == n.OLD
        self.native_calls.append(tuple(argv))
        self.events.append("add" if adding else "delete")
        if self.cli_fault in ("before", "overflow", "timeout"):
            raise n.Refused({"before": "native-failed", "overflow": "native-overflow", "timeout": "native-timeout"}[self.cli_fault])
        active = self.path(n.ACTIVE.rstrip("/"))
        replacement = active.with_name("fixture-next")
        shutil.copytree(active, replacement)
        replacement.chmod(0o700)
        local = b"# semanage-generated\n" + ((n.RULE_TEXT + "\n").encode() if adding else b"")
        self.put(replacement / "file_contexts.local", local, 0o600)
        for name in ("seusers", "users_extra"):
            self.put(replacement / name, (replacement / name).read_bytes(), 0o600)
        number = n.commit_number((active / "commit_num").read_bytes())
        self.put(replacement / "commit_num", self.serial(number + (2 if self.cli_fault == "serial" else 1)))
        previous = active.with_name("fixture-previous")
        active.rename(previous)
        replacement.rename(active)
        shutil.rmtree(previous)
        if self.cli_fault == "partial":
            raise n.Refused("native-failed")
        self.put(self.path(n.PUBLISHED + ".local"), local)
        for source, target in (("file_contexts", n.PUBLISHED), ("file_contexts.homedirs", n.PUBLISHED + ".homedirs"),
                               ("seusers", n.PUBLISHED_SEUSERS), ("policy.kern", n.PUBLISHED_KERNEL)):
            self.put(self.path(target), (active / source).read_bytes(), 0o644)
        for suffix in ("", ".local", ".homedirs"):
            path = self.path(n.PUBLISHED + suffix)
            output = self.compiled(path.read_bytes())
            if (self.cli_fault, suffix) in (("base-bin", ""), ("home-bin", ".homedirs")):
                output += b"foreign"
            replacement = path.with_name("fixture-compiled-next")
            self.put(replacement, output)
            replacement.replace(self.path(n.PUBLISHED + suffix + ".bin"))
        self.lib.generation += 2 if self.cli_fault == "generation" else 0 if self.cli_fault == "no-reload" else 1
        if self.cli_fault == "invariant":
            self.put(active / "policy.kern", b"foreign-policy")
        if self.cli_fault == "after":
            raise n.Refused("native-failed")
        if self.after_commit:
            self.after_commit()
        return b""

    def execute(self, action, **kwargs):
        return self.n.execute(action, kwargs.pop("guard", self.guard), kwargs.pop("source_binding", self.binding),
                              store_factory=self.store, policy_factory=self.policy, **kwargs)

    def saved(self):
        return json.loads(self.receipt.read_bytes())

    def save(self, value):
        with self.store().locked(read_only=False) as store:
            store.persist(value, store.record())

    def label(self):
        return os.getxattr(self.mtu, "user.calico_canary_context").decode()

    def capture(self):
        result = {}
        for path in [self.root, *self.root.rglob("*")]:
            info = path.lstat()
            result[str(path.relative_to(self.root))] = (
                self.n.metadata(info), path.read_bytes() if stat.S_ISREG(info.st_mode) else None,
                os.getxattr(path, "user.calico_canary_context") if path == self.mtu and stat.S_ISREG(info.st_mode) else None)
        return result
