"""Read-only actor, writer, mount and path guards used by the canary.

The builder injects native_io (the byte-pinned ingress reader with its call
function replaced by the strict query adapter). No diagnostic launcher, audit
scanner, package exporter or alternate target selector is retained here.
"""

import ctypes as C
import datetime
import errno
import hashlib
import json
import os
import posixpath
import re
import stat
import time


ERRORS = {errno.ENOENT: "absent", errno.EACCES: "permission_denied", errno.EPERM: "operation_not_permitted",
          errno.ENOTDIR: "not_directory", errno.ELOOP: "symlink_loop", errno.EIO: "io_error",
          errno.ENODATA: "unlabeled", errno.ENOTSUP: "unsupported"}
CONTEXT = re.compile(r"[A-Za-z0-9_]+:[A-Za-z0-9_]+:[A-Za-z0-9_]+:s[0-9]+(?:-s[0-9]+)?(?::c[0-9]+(?:[.,]c?[0-9]+)*)?\Z")
IMAGES = ("docker.io/rancher/mirrored-calico-node:v3.32.0", "rancher/mirrored-calico-node:v3.32.0")
IMAGE_ID = re.compile(r"(?:sha256:[0-9a-f]{64}|(?:docker-pullable://)?(?:docker.io/)?rancher/mirrored-calico-node@sha256:[0-9a-f]{64})\Z")
REQUEST = None


class DeadlineExceeded(Exception):
    pass


def need(condition):
    if not condition:
        raise ValueError("invalid-access-evidence")


def failure(error):
    return ERRORS.get(error.errno, "unrecognized")


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_size,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def label(parent_fd, name, api):
    try:
        raw = api.getxattr("/proc/self/fd/%d/%s" % (parent_fd, name), "security.selinux", follow_symlinks=False)
    except OSError as error:
        return {"state": failure(error)}
    if not isinstance(raw, bytes) or len(raw) > 256:
        return {"state": "unrecognized"}
    try:
        value = raw.decode("ascii").rstrip("\0")
    except UnicodeError:
        return {"state": "unrecognized"}
    return {"state": "present", "label": value} if CONTEXT.fullmatch(value) else {"state": "unrecognized"}


def entry(parent_fd, name, api):
    try:
        before = api.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        context = label(parent_fd, name, api)
        after = api.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as error:
        return {"state": failure(error)}, None
    if identity(before) != identity(after):
        return {"state": "changed_during_read"}, None
    kind = ("directory" if stat.S_ISDIR(before.st_mode) else "regular" if stat.S_ISREG(before.st_mode)
            else "symlink" if stat.S_ISLNK(before.st_mode) else "other")
    return {"state": "observed", "type": kind, "mode": "%04o" % stat.S_IMODE(before.st_mode),
            "uid": before.st_uid, "gid": before.st_gid, "size": before.st_size, "links": before.st_nlink,
            "selinux": context}, before


def target_snapshot(api=os):
    """O_PATH metadata only, with all traversal edges reauthenticated."""
    result = {"/var/lib/calico": {"state": "not_inspected"}, "/var/lib/calico/mtu": {"state": "not_inspected"}}
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fds, ancestors, targets, opened_paths = [], [], {}, {}

    def opened(name, **kwargs):
        fd = api.open(name, flags, **kwargs)
        fds.append(fd)
        info = api.fstat(fd)
        opened_paths[name] = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
        return fd

    def finish(state):
        for parent_fd, name, original in ancestors:
            try:
                current = api.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino, stat.S_IFMT(current.st_mode)) == original:
                    continue
            except OSError:
                pass
            state = "changed_during_read"
            break
        public = {"parent_state": state, "paths": result}
        return public, {"targets": targets, "ancestors": opened_paths}

    try:
        fd = opened("/")
        for component in ("var", "lib"):
            parent_fd = fd
            try:
                fd = opened(component, dir_fd=parent_fd)
            except OSError as error:
                return finish(failure(error))
            info = api.fstat(fd)
            ancestors.append((parent_fd, component, (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))))
        result["/var/lib/calico"], directory = entry(fd, "calico", api)
        if directory is not None:
            targets["calico"] = identity(directory)
        if directory is None or not stat.S_ISDIR(directory.st_mode):
            return finish("calico_not_verified_directory")
        try:
            directory_fd = opened("calico", dir_fd=fd)
            if identity(api.fstat(directory_fd)) != identity(directory):
                return finish("changed_during_read")
        except OSError as error:
            return finish(failure(error))
        result["/var/lib/calico/mtu"], leaf = entry(directory_fd, "mtu", api)
        if leaf is not None:
            targets["mtu"] = identity(leaf)
        try:
            unchanged = identity(api.stat("calico", dir_fd=fd, follow_symlinks=False)) == identity(directory)
        except OSError:
            unchanged = False
        return finish("verified_no_symlink_traversal" if unchanged else "changed_during_read")
    finally:
        for fd in reversed(fds):
            api.close(fd)


def protected_open(path, root_owned=True):
    """Pin fixed parents and leaf without following filesystem symlinks."""
    parts = path.strip("/").split("/")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directories, links = [], []
    try:
        parent = os.open("/", flags)
        directories.append(parent)
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=parent)
            info = os.fstat(child)
            directories.append(child)
            if root_owned:
                need(info.st_uid == 0 and not info.st_mode & 0o022)
            links.append((parent, part, (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))))
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            info = os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            if root_owned:
                need(info.st_uid == 0 and not info.st_mode & 0o022)
            return fd, info, directories, links, parent, parts[-1]
        except Exception:
            os.close(fd)
            raise
    except Exception:
        for fd in reversed(directories):
            os.close(fd)
        raise


def checked_close(handle):
    fd, before, directories, links, parent, leaf = handle
    try:
        after = os.fstat(fd)
        current = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        need((after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid, after.st_nlink) ==
             (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid, before.st_nlink))
        need((current.st_dev, current.st_ino) == (before.st_dev, before.st_ino))
        for directory, name, expected in links:
            observed = os.stat(name, dir_fd=directory, follow_symlinks=False)
            need((observed.st_dev, observed.st_ino, stat.S_IFMT(observed.st_mode)) == expected)
    finally:
        os.close(fd)
        for directory in reversed(directories):
            os.close(directory)


def bounded_file(path, cap, root_owned=True):
    handle = protected_open(path, root_owned)
    completed = False
    try:
        data = bytearray()
        while len(data) <= cap:
            chunk = os.read(handle[0], min(65536, cap + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        need(len(data) <= cap)
        completed = True
        return bytes(data)
    finally:
        if completed:
            checked_close(handle)
        else:
            os.close(handle[0])
            for directory in reversed(handle[2]):
                os.close(directory)


def enforcement():
    try:
        value = bounded_file("/sys/fs/selinux/enforce", 2)
        need(value in (b"0", b"1", b"0\n", b"1\n"))
        return {"state": "observed", "mode": "enforcing" if value.startswith(b"1") else "permissive"}
    except DeadlineExceeded:
        raise
    except OSError as error:
        return {"state": "unknown", "reason": failure(error)}
    except Exception:
        return {"state": "unknown", "reason": "invalid-or-unsafe-enforcement-source"}


def proc_snapshot(pid):
    root = "/proc/" + str(pid)
    before = bounded_file(root + "/stat", 8192, False).decode("ascii")
    end = before.rfind(")")
    need(before.startswith(str(pid) + " (operator)") and end > 0)
    fields = before[end + 2:].split()
    need(len(fields) >= 20 and fields[19].isdigit())
    ticks = int(fields[19])
    context = bounded_file(root + "/attr/current", 256, False).decode("ascii").rstrip("\n\0")
    need(CONTEXT.fullmatch(context) is not None)
    rows = {}
    for line in bounded_file(root + "/status", 16384, False).decode("ascii").splitlines():
        key, sep, value = line.partition(":")
        if sep and key in ("Uid", "Gid", "Groups", "CapEff"):
            need(key not in rows)
            rows[key] = value.split()
    need(set(rows) == {"Uid", "Gid", "Groups", "CapEff"})
    for key in ("Uid", "Gid"):
        need(len(rows[key]) == 4 and all(value.isdigit() and int(value) < 2**32 for value in rows[key]))
    need(len(rows["Groups"]) <= 64 and all(value.isdigit() and int(value) < 2**32 for value in rows["Groups"]))
    need(len(rows["CapEff"]) == 1 and re.fullmatch(r"[0-9a-f]{16}", rows["CapEff"][0]))
    after = bounded_file(root + "/stat", 8192, False).decode("ascii")
    need(after.startswith(str(pid) + " (operator)") and after[after.rfind(")") + 2:].split()[19] == str(ticks))
    need(context == bounded_file(root + "/attr/current", 256, False).decode("ascii").rstrip("\n\0"))
    current_ns, host_ns = os.stat(root + "/ns/user"), os.stat("/proc/self/ns/user")
    same_ns = (current_ns.st_dev, current_ns.st_ino) == (host_ns.st_dev, host_ns.st_ino)
    caps = int(rows["CapEff"][0], 16)
    return {"pid": pid, "start_ticks": ticks, "context": context, "uid": int(rows["Uid"][3]), "gid": int(rows["Gid"][3]),
            "groups": sorted(set(map(int, rows["Groups"]))), "host_user_namespace": same_ns,
            "dac_override": bool(caps & 2), "dac_read_search": bool(caps & 4)}


def timestamp_ns(value):
    need(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})", value))
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return int(parsed.timestamp() * 10**9)


def runtime_actor():
    phase = "cri_call"
    try:
        cid = REQUEST["container_id"].removeprefix("containerd://")
        argv = ["/var/lib/rancher/rke2/bin/crictl", "--runtime-endpoint", "unix:///run/k3s/containerd/containerd.sock",
                "--image-endpoint", "unix:///run/k3s/containerd/containerd.sock", "inspect", "--output", "json", cid]
        raw = native_io.call(argv, timeout=10)
        phase = "cri_decode"
        data = json.loads(raw)
        phase = "cri_binding"
        status, info = data["status"], data["info"]
        need(status["id"] == cid and status["state"] == "CONTAINER_RUNNING" and status["metadata"]["name"] == "tigera-operator")
        wanted = {"io.kubernetes.pod.uid": REQUEST["pod_uid"], "io.kubernetes.pod.name": REQUEST["pod_name"],
                  "io.kubernetes.pod.namespace": "tigera-operator", "io.kubernetes.container.name": "tigera-operator"}
        need(all(status["labels"].get(key) == value for key, value in wanted.items()))
        pid = info["pid"]
        need(type(pid) is int and 1 < pid < 2**31)
        started = timestamp_ns(status["startedAt"])
        need(0 < started <= time.time_ns())
        phase = "proc_binding"
        observed = proc_snapshot(pid)
        phase = "runtime_context_binding"
        configured = info.get("runtimeSpec", {}).get("process", {}).get("selinuxLabel")
        need(configured in (None, "", observed["context"]))
        return {"state": "observed", "started_ns": started, **observed}
    except DeadlineExceeded:
        raise
    except OSError as error:
        return {"state": "unavailable", "stage": phase, "reason": failure(error)}
    except Exception:
        return {"state": "unavailable", "stage": phase, "reason": "invalid_or_unavailable_actor_metadata"}


class Decision(C.Structure):
    _fields_ = [(name, C.c_uint) for name in ("allowed", "decided", "auditallow", "auditdeny", "seqno", "flags")]


class RepairPolicy:
    """Only the effective raw validation/access ABI; no diagnostic lookups."""

    def __init__(self):
        self.lib = C.CDLL("libselinux.so.1", use_errno=True)
        signatures = {
            "freecon": ([C.c_void_p], None),
            "security_check_context_raw": ([C.c_char_p], C.c_int),
            "string_to_security_class": ([C.c_char_p], C.c_ushort),
            "string_to_av_perm": ([C.c_ushort, C.c_char_p], C.c_uint),
            "security_compute_av_flags_raw": ([C.c_char_p, C.c_char_p, C.c_ushort, C.c_uint, C.POINTER(Decision)], C.c_int),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(self.lib, name)
            function.argtypes, function.restype = arguments, result

    def valid(self, context):
        need(isinstance(context, str) and len(context) <= 256 and CONTEXT.fullmatch(context)
             and self.lib.security_check_context_raw(context.encode("ascii")) == 0)
        return context

    def access(self, source, target, kind, permissions):
        security_class = self.lib.string_to_security_class(kind.encode("ascii"))
        need(security_class != 0)
        bits = {permission: self.lib.string_to_av_perm(security_class, permission.encode("ascii")) for permission in permissions}
        need(all(value != 0 for value in bits.values()))
        requested = 0
        for value in bits.values():
            requested |= value
        decision = Decision()
        need(self.lib.security_compute_av_flags_raw(source.encode("ascii"), target.encode("ascii"), security_class,
                                                    requested, C.byref(decision)) == 0)
        need(decision.decided & requested == requested)
        return {"state": "observed", "permissions": {name: bool(decision.allowed & value) for name, value in bits.items()},
                "all_requested_allowed": decision.allowed & requested == requested,
                "source_domain_permissive": bool(decision.flags & 1), "policy_sequence": decision.seqno}

    def close(self):
        pass  # No lookup handles or native stores are opened by this guard.


def proc_fields(pid):
    raw = bounded_file("/proc/" + str(pid) + "/stat", 8192, False).decode("ascii")
    end = raw.rfind(")")
    need(raw.startswith(str(pid) + " (") and end > 0)
    fields = raw[end + 2:].split()
    need(len(fields) >= 20 and fields[1].isdigit() and fields[19].isdigit())
    return {"pid": pid, "ppid": int(fields[1]), "start_ticks": int(fields[19])}


def process(pid):
    root = "/proc/" + str(pid)
    before = proc_fields(pid)
    raw = bounded_file(root + "/cmdline", 8192, False)
    need(raw.endswith(b"\0") and 1 <= raw.count(b"\0") <= 32)
    args = [part.decode("ascii") for part in raw[:-1].split(b"\0")]
    context = bounded_file(root + "/attr/current", 256, False).decode("ascii").rstrip("\n\0")
    need(CONTEXT.fullmatch(context))
    rows = {}
    for line in bounded_file(root + "/status", 16384, False).decode("ascii").splitlines():
        key, separator, value = line.partition(":")
        if separator and key in ("Uid", "Gid", "Groups", "CapEff"):
            need(key not in rows)
            rows[key] = value.split()
    need(set(rows) == {"Uid", "Gid", "Groups", "CapEff"})
    for key in ("Uid", "Gid"):
        need(len(rows[key]) == 4 and all(value.isdigit() and int(value) < 2**32 for value in rows[key]))
    need(len(rows["Groups"]) <= 64 and all(value.isdigit() and int(value) < 2**32 for value in rows["Groups"]))
    need(len(rows["CapEff"]) == 1 and re.fullmatch(r"[0-9a-f]{16}", rows["CapEff"][0]))
    cgroup = bounded_file(root + "/cgroup", 4096, False).decode("ascii")
    executable = os.readlink(root + "/exe")
    need(executable.startswith("/") and posixpath.normpath(executable) == executable and not executable.endswith(" (deleted)"))
    loaded, installed = os.stat(root + "/exe"), os.stat(root + "/root" + executable)
    need(stat.S_ISREG(loaded.st_mode) and loaded.st_uid == 0 and not loaded.st_mode & 0o022
         and identity(loaded) == identity(installed))
    namespaces = {name: (os.stat(root + "/ns/" + name).st_dev, os.stat(root + "/ns/" + name).st_ino)
                  for name in ("user", "mnt", "pid")}
    process_root = os.stat(root + "/root")
    need(stat.S_ISDIR(process_root.st_mode))
    need(proc_fields(pid) == before)
    return dict(before, args=args, context=context, uid=int(rows["Uid"][3]), gid=int(rows["Gid"][3]),
                groups=sorted(set(map(int, rows["Groups"]))), capabilities=rows["CapEff"][0], cgroup=cgroup,
                executable=executable, executable_identity=identity(loaded), namespaces=namespaces,
                root_identity=(process_root.st_dev, process_root.st_ino))


def children(pid):
    values = bounded_file("/proc/%d/task/%d/children" % (pid, pid), 4096, False).decode("ascii").split()
    need(len(values) <= 32 and all(value.isdigit() and 1 < int(value) < 2**31 for value in values)
         and len(set(values)) == len(values))
    return sorted(map(int, values))


def locate_writer(initial_pid):
    """Pinned runit tree: never substitute the supervisor label for Felix's."""
    initial = process(initial_pid)
    need(initial["executable"] == "/usr/local/bin/runsvdir"
         and initial["args"][0] in ("runsvdir", "/usr/local/bin/runsvdir")
         and initial["args"][1:] == ["-P", "/etc/service/enabled"])
    supervisors = [process(pid) for pid in children(initial_pid)]
    matches = [row for row in supervisors if row["ppid"] == initial_pid and len(row["args"]) == 2
               and row["executable"] == "/usr/local/bin/runsv"
               and row["args"][0] in ("runsv", "/usr/local/bin/runsv")
               and row["args"][1] in ("felix", "/etc/service/enabled/felix")]
    need(len(matches) == 1)
    supervisor = matches[0]
    candidates = [process(pid) for pid in children(supervisor["pid"])]
    writers = [row for row in candidates if row["ppid"] == supervisor["pid"]
               and row["args"] in (["calico-node", "-felix"], ["/bin/calico-node", "-felix"], ["/usr/bin/calico-node", "-felix"])
               and row["executable"] in ("/bin/calico-node", "/usr/bin/calico-node")]
    need(len(writers) == 1)
    writer = writers[0]
    need(all(row["cgroup"] == initial["cgroup"] and row["namespaces"] == initial["namespaces"]
             and row["root_identity"] == initial["root_identity"] for row in (supervisor, writer)))
    need(writer["uid"] == writer["gid"] == 0)
    return {"initial": initial, "supervisor": supervisor, "writer": writer}


def runtime_writer():
    request = REQUEST["writer"]
    cid = request["container_id"].removeprefix("containerd://")
    data = json.loads(native_io.call([
        "/var/lib/rancher/rke2/bin/crictl", "--runtime-endpoint", "unix:///run/k3s/containerd/containerd.sock",
        "--image-endpoint", "unix:///run/k3s/containerd/containerd.sock", "inspect", "--output", "json", cid], timeout=10))
    status, info = data["status"], data["info"]
    need(status["id"] == cid and status["state"] == "CONTAINER_RUNNING" and status["metadata"]["name"] == "calico-node")
    wanted = {"io.kubernetes.pod.uid": request["pod_uid"], "io.kubernetes.pod.name": request["pod_name"],
              "io.kubernetes.pod.namespace": "calico-system", "io.kubernetes.container.name": "calico-node"}
    need(all(status["labels"].get(key) == value for key, value in wanted.items()))
    need(status["image"]["image"] in IMAGES and isinstance(status.get("imageRef"), str)
         and IMAGE_ID.fullmatch(status["imageRef"]))
    need(status["imageRef"].split("sha256:")[-1] == request["image_id"].split("sha256:")[-1])
    pid = info["pid"]
    need(type(pid) is int and 1 < pid < 2**31)
    started = timestamp_ns(status["startedAt"])
    need(0 < started <= time.time_ns())
    tree = locate_writer(pid)
    need(re.fullmatch(r"0::/kubepods\.slice/(?:[A-Za-z0-9_.-]+/)*cri-containerd-" + cid + r"\.scope\n",
                      tree["initial"]["cgroup"]))
    configured = info.get("runtimeSpec", {}).get("process", {}).get("selinuxLabel")
    need(configured in (None, "", tree["initial"]["context"]))
    user_ns = os.stat("/proc/self/ns/user")
    need(tree["writer"]["namespaces"]["user"] == (user_ns.st_dev, user_ns.st_ino))
    return dict(tree, started_ns=started)


def mounted_objects(pid, readonly, targets):
    root = "/proc/" + str(pid)
    data = bounded_file(root + "/mountinfo", 1024 * 1024, False).decode("ascii")
    lines = data.splitlines()
    need(len(lines) <= 4096 and all(len(line) <= 8192 for line in lines))
    selected = []
    for line in lines:
        fields = line.split()
        need(len(fields) >= 10 and fields.count("-") == 1)
        if fields[4] == "/var/lib/calico":
            selected.append((line, fields))
        need(not fields[4].startswith("/var/lib/calico/"))
    need(len(selected) == 1)
    line, fields = selected[0]
    separator = fields.index("-")
    options, super_options = fields[5].split(","), fields[separator + 3].split(",")
    need(("ro" if readonly else "rw") in options and ("rw" if readonly else "ro") not in options)
    labels = [value.split("=", 1)[0] for value in options + super_options
              if value.split("=", 1)[0] in ("context", "fscontext", "defcontext", "rootcontext")]
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptors = []
    try:
        fd = os.open(root + "/root", flags & ~os.O_NOFOLLOW)
        descriptors.append(fd)
        for name in ("var", "lib", "calico"):
            fd = os.open(name, flags, dir_fd=fd)
            descriptors.append(fd)
        directory = os.fstat(fd)
        leaf = os.stat("mtu", dir_fd=fd, follow_symlinks=False)
        need(identity(directory) == targets["targets"]["calico"] and identity(leaf) == targets["targets"]["mtu"])
        need(stat.S_ISREG(leaf.st_mode) and leaf.st_nlink == 1)
    finally:
        for fd in reversed(descriptors):
            os.close(fd)
    return {"same_host_directory_and_file": True, "readonly": readonly,
            "filesystem": fields[separator + 1] if fields[separator + 1] in ("xfs", "ext4", "overlay") else "other",
            "label_options": sorted(set(labels)), "seclabel": "seclabel" in super_options,
            "binding": hashlib.sha256(line.encode()).hexdigest()}


def thread_snapshot(pid):
    def ids():
        with os.scandir("/proc/%d/task" % pid) as entries:
            result = []
            for entry in entries:
                need(entry.name.isdigit() and len(result) < 128)
                result.append(int(entry.name))
        need(pid in result)
        return sorted(result)

    before = ids()
    result = {}
    for tid in before:
        root = "/proc/%d/task/%d" % (pid, tid)
        context = bounded_file(root + "/attr/current", 256, False).decode("ascii").rstrip("\n\0")
        need(CONTEXT.fullmatch(context))
        try:
            raw = bounded_file(root + "/attr/fscreate", 256, False).decode("ascii").rstrip("\n\0")
            need(not raw or CONTEXT.fullmatch(raw))
            fscreate = {"state": "explicit" if raw else "unset", "context": raw or None}
        except DeadlineExceeded:
            raise
        except OSError as error:
            fscreate = {"state": "unavailable", "reason": failure(error)}
        result[tid] = {"context": context, "fscreate": fscreate}
    need(ids() == before)
    return result
