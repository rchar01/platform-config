"""Pinned host CNI reader; assembled with metadata.py, never a runtime test.

Reviewed semantics: RKE2 v1.35.5+rke2r2, K3s 7632c79a8a39
(pkg/agent/containerd/config_linux.go, templates/templates.go), containerd
23d62ac00e99a64e10448251f2b3e5aef08307bb / v2.2.3-k3s1, go-cni v1.1.13
opts.go and CNI v1.3.0 pkg/invoke/raw_exec.go. The complete built-in v3 template
defines the admitted fields; this is not a config-dump or exact template-byte
validator. Extra runtime handlers are the exact Linux runtimes.go discoveries.
Rootless/NRI, custom templates, nonempty imports, seccomp, pending exec labels,
nosuid/noexec executable mounts and mount-context overrides are unsupported.

All inputs and artifact pins are bound. Only MTU label/ctime are excluded from
identity_sha256 so an authenticated relabel can preserve identity; the full
observation hash retains them. Policy is freshly queried. Current config does
not establish containerd's cached configuration or historical startup contents.
Prospective exec/read/search and owner modes are not an observed CNI process,
post-exec credentials or runtime open. Raw config/argv/proc data stay local.
The only subprocess call is the allowlisted native_io.service('server') query.
"""

import contextlib
import tomllib


CNI_ARTIFACTS = {
    "containerd_sha256": "3c299156019c2474a2f0b71c20c35192e68faa89d294d2abc0e99dbae7ecb87a",
    "containerd_size": 72201376,
    "calico_sha256": "6b2fcfb801f70ac4af435600d457076bb3578988c67b06625dc024f80ee52bd1",
    "calico_size": 95159438,
}
CNI_CONTAINERD = "/var/lib/rancher/rke2/data/v1.35.5-rke2r2-6aa6f8678626/bin/containerd"
CNI_BIN_LINK = "/var/lib/rancher/rke2/bin"
CNI_CALICO = "/opt/cni/bin/calico"
CNI_CONFIG = "/var/lib/rancher/rke2/agent/etc/containerd/config.toml"
CNI_CONFLIST = "/etc/cni/net.d/10-calico.conflist"
CNI_UNIT = "/usr/lib/systemd/system/rke2-server.service"
CNI_MTU = "/var/lib/calico/mtu"
CNI_CONFIG_PARENT = posixpath.dirname(CNI_CONFIG)
CNI_IMPORTS = (CNI_CONFIG_PARENT + "/config-v3.toml.d/*.toml", "/etc/containerd/conf.d/*.toml")
CNI_DEFAULTS = {"bin_dirs": ["/opt/cni/bin"], "conf_dir": "/etc/cni/net.d", "max_conf_num": 1,
                "setup_serially": False, "conf_template": "", "ip_pref": "", "use_internal_loopback": False}
CNI_EXTRA_RUNTIMES = {
    "crun": "io.containerd.runc.v2", "nvidia": "io.containerd.runc.v2",
    "nvidia-experimental": "io.containerd.runc.v2", "nvidia-cdi": "io.containerd.runc.v2",
    "lunatic": "io.containerd.lunatic.v1", "slight": "io.containerd.slight.v1",
    "spin": "io.containerd.spin.v2", "wws": "io.containerd.wws.v1",
    "wasmedge": "io.containerd.wasmedge.v1", "wasmer": "io.containerd.wasmer.v1",
    "wasmtime": "io.containerd.wasmtime.v1",
}
CNI_FAILURE_REASONS = (
    "cni-artifact-inputs", "cni-config-unsupported", "cni-conflist-unsupported",
    "cni-service-unsupported", "cni-process-unsupported", "cni-thread-unsupported",
    "cni-path-unsupported", "cni-artifact-mismatch", "cni-mount-unsupported",
    "cni-policy-unsupported", "cni-evidence-changed", "cni-native-unavailable",
    "cni-deadline-exceeded", "cni-inspection-failed",
)
CNI_FIXED_PATHS = frozenset((
    "/", "/var", "/var/lib", "/var/lib/calico", "/opt", "/opt/cni", "/opt/cni/bin",
    CNI_MTU, "/usr/bin/rke2", CNI_UNIT,
    CNI_CONTAINERD, CNI_CALICO, CNI_CONFIG, CNI_CONFLIST, "/etc/cni/net.d",
    posixpath.dirname(CNI_BIN_LINK), CNI_CONFIG_PARENT + "/config-v3.toml.tmpl",
    CNI_CONFIG_PARENT + "/config.toml.tmpl", *(posixpath.dirname(p) for p in CNI_IMPORTS),
))


class CniUnsupported(ValueError):
    def __init__(self, reason):
        self.reason = reason if reason in CNI_FAILURE_REASONS else "cni-inspection-failed"
        super().__init__(self.reason)


def cni_need(condition, reason):
    if not condition:
        raise CniUnsupported(reason)


def cni_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False).encode("ascii")).hexdigest()


def cni_artifacts(value):
    reason = "cni-artifact-inputs"
    cni_need(type(value) is dict and set(value) == {
        "containerd_sha256", "containerd_size", "calico_sha256", "calico_size"}, reason)
    for name in ("containerd", "calico"):
        cni_need(type(value[name + "_sha256"]) is str, reason)
        cni_need(re.fullmatch(r"[0-9a-f]{64}", value[name + "_sha256"]) is not None, reason)
        cni_need(type(value[name + "_size"]) is int and 0 < value[name + "_size"] <= 128 * 1024**2, reason)
    return dict(value)


def cni_config(raw):
    """Validate all import strings before import-path I/O."""
    reason = "cni-config-unsupported"

    def fields(table, schema):
        cni_need(type(table) is dict and set(table) <= set(schema)
                 and all(type(value) is schema[key] for key, value in table.items()), reason)

    def registry(table):
        fields(table, {"config_path": str, "configs": dict})
        for row in table.get("configs", {}).values():
            fields(row, {"auth": dict})
            fields(row.get("auth", {}), {"username": str, "password": str, "auth": str, "identitytoken": str})

    cni_need(type(raw) is bytes and 0 < len(raw) <= 1024**2, reason)
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise CniUnsupported(reason) from None
    cni_need(set(data) <= {"version", "root", "state", "grpc", "imports", "plugins",
                           "disabled_plugins", "required_plugins", "proxy_plugins", "plugin_dir"}, reason)
    cni_need(type(data.get("version")) is int and data["version"] == 3, reason)
    cni_need(data.get("root") == "/var/lib/rancher/rke2/agent/containerd"
             and data.get("state") == "/run/k3s/containerd"
             and data.get("grpc") == {"address": "/run/k3s/containerd/containerd.sock"}, reason)
    imports = data.get("imports")
    cni_need(type(imports) is list and imports in ([CNI_IMPORTS[0]], list(CNI_IMPORTS), list(reversed(CNI_IMPORTS))), reason)
    for key in ("disabled_plugins", "required_plugins"):
        cni_need(type(data.get(key, [])) is list and data.get(key, []) == [], reason)
    cni_need(type(data.get("proxy_plugins", {})) is dict and not data.get("proxy_plugins", {})
             and data.get("plugin_dir", "") == "", reason)
    plugins = data.get("plugins")
    cni_need(type(plugins) is dict and set(plugins) <= {
        "io.containerd.internal.v1.opt", "io.containerd.grpc.v1.cri",
        "io.containerd.cri.v1.runtime", "io.containerd.cri.v1.images",
        "io.containerd.service.v1.tasks-service", "io.containerd.snapshotter.v1.stargz",
        "io.containerd.snapshotter.v1.nix", "io.containerd.transfer.v1.local"}
        and all(type(row) is dict for row in plugins.values()), reason)
    # These typed, byte-bound values are not additional endpoint/path inputs.
    fields(plugins.get("io.containerd.internal.v1.opt", {}), {"path": str})
    images = plugins.get("io.containerd.cri.v1.images", {})
    fields(images, {"snapshotter": str, "disable_snapshot_annotations": bool, "use_local_image_pull": bool,
                    "pinned_images": dict, "registry": dict})
    fields(images.get("pinned_images", {}), {"sandbox": str})
    registry(images.get("registry", {}))
    fields(plugins.get("io.containerd.service.v1.tasks-service", {}), {"blockio_config_file": str, "rdt_config_file": str})
    stargz = plugins.get("io.containerd.snapshotter.v1.stargz", {})
    fields(stargz, {"cri_keychain_image_service_path": str, "cri_keychain": dict, "registry": dict})
    fields(stargz.get("cri_keychain", {}), {"enable_keychain": bool})
    registry(stargz.get("registry", {}))
    nix = plugins.get("io.containerd.snapshotter.v1.nix", {})
    fields(nix, {"address": str, "image_service": dict})
    fields(nix.get("image_service", {}), {"enable": bool, "containerd_address": str})
    transfer = plugins.get("io.containerd.transfer.v1.local", {})
    fields(transfer, {"unpack_config": list})
    for row in transfer.get("unpack_config", []):
        fields(row, {"platform": str, "snapshotter": str, "differ": str})
    server = plugins.get("io.containerd.grpc.v1.cri", {})
    cni_need(set(server) <= {"stream_server_address", "stream_server_port"}, reason)
    cni_need(all(type(v) is str for v in server.values()), reason)
    runtime = plugins.get("io.containerd.cri.v1.runtime", {})
    cni_need(set(runtime) <= {"cni", "containerd", "enable_selinux", "enable_unprivileged_ports",
                              "enable_unprivileged_icmp", "device_ownership_from_security_context"}, reason)
    cni_need(all(type(v) is bool for k, v in runtime.items() if k not in ("cni", "containerd")), reason)
    selected = runtime.get("cni", {})
    cni_need(type(selected) is dict and set(selected) <= set(CNI_DEFAULTS), reason)
    for key, expected in CNI_DEFAULTS.items():
        actual = selected.get(key, expected)
        cni_need(type(actual) is type(expected) and actual == expected, reason)
    engine = runtime.get("containerd", {})
    fields(engine, {"default_runtime_name": str, "runtimes": dict})
    handlers = engine.get("runtimes", {})
    cni_need(set(handlers) <= {"runc", "runhcs-wcow-process"} | set(CNI_EXTRA_RUNTIMES), reason)
    selected_runtime = engine.get("default_runtime_name", "runc")
    cni_need(selected_runtime == "runc" or selected_runtime in CNI_EXTRA_RUNTIMES and selected_runtime in handlers, reason)
    for name, row in handlers.items():
        cni_need(type(row) is dict and set(row) <= {"runtime_type", "options", "cni_conf_dir", "sandboxer"}, reason)
        cni_need(row.get("cni_conf_dir", "") == "" and row.get("sandboxer", "podsandbox") == "podsandbox", reason)
        expected_type = CNI_EXTRA_RUNTIMES.get(name, "io.containerd.runc.v2" if name == "runc" else "io.containerd.runhcs.v1")
        cni_need(row.get("runtime_type", None if name in CNI_EXTRA_RUNTIMES else expected_type) == expected_type, reason)
        opts = row.get("options", {})
        fields(opts, {"SystemdCgroup": bool, "BinaryName": str} if name in CNI_EXTRA_RUNTIMES else {"SystemdCgroup": bool})
    return {"cni": {k: list(v) if type(v) is list else v for k, v in CNI_DEFAULTS.items()},
            "imports": list(imports)}


def cni_conflist(raw):
    reason = "cni-conflist-unsupported"
    cni_need(type(raw) is bytes and 0 < len(raw) <= 1024**2, reason)

    def pairs(items):
        result = {}
        for key, value in items:
            cni_need(key not in result, reason)
            result[key] = value
        return result

    def constant(_):
        raise CniUnsupported(reason)

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError):
        raise CniUnsupported(reason) from None
    cni_need(type(data) is dict and type(data.get("name")) is str
             and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", data["name"])
             and data.get("cniVersion") in ("0.3.1", "0.4.0", "1.0.0", "1.1.0"), reason)
    plugins = data.get("plugins")
    cni_need(type(plugins) is list and 1 <= len(plugins) <= 3
             and all(type(p) is dict and type(p.get("type")) is str for p in plugins), reason)
    types = [p["type"] for p in plugins]
    cni_need(types[0] == "calico" and len(set(types)) == len(types)
             and set(types) <= {"calico", "portmap", "bandwidth"}, reason)
    cni_need(type(plugins[0].get("ipam")) is dict and plugins[0]["ipam"].get("type") == "calico-ipam", reason)
    cni_need(set(data) <= {"name", "cniVersion", "plugins", "disableCheck", "disableGC"}
             and all(type(data[k]) is bool for k in ("disableCheck", "disableGC") if k in data), reason)
    return types


def cni_directory_identity(info):
    cni_need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
             and not info.st_mode & 0o022, "cni-path-unsupported")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


@contextlib.contextmanager
def cni_open(path, *, directory=False, optional=False, metadata=False):
    """Fixed paths only; retain parent FDs and reauthenticate every path edge."""
    cni_need(path in CNI_FIXED_PATHS, "cni-path-unsupported")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fds, edges, parents = [], [], []
    missing = None
    try:
        fd = os.open("/", flags)
        fds.append(fd)
        root = cni_directory_identity(os.fstat(fd))
        parents.append(root)
        parts = path.strip("/").split("/") if path != "/" else []
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            leaf_flags = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            leaf_flags |= os.O_PATH if metadata else os.O_RDONLY
            if directory:
                leaf_flags |= os.O_DIRECTORY
            try:
                child = os.open(part, leaf_flags if last else flags, dir_fd=fd)
            except FileNotFoundError:
                cni_need(optional, "cni-path-unsupported")
                missing = (fd, part)
                break
            fds.append(child)
            info = os.fstat(child)
            expected = identity(info) if last else cni_directory_identity(info)
            edges.append((fd, part, child, expected, last))
            fd = child
            if not last:
                parents.append(expected)
        if missing is not None:
            yield None, {"absent_component": index, "parents": parents}
            try:
                os.stat(missing[1], dir_fd=missing[0], follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise CniUnsupported("cni-evidence-changed")
        else:
            info = os.fstat(fd)
            if directory or path == "/":
                cni_directory_identity(info)
            else:
                cni_need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                         and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o6022,
                         "cni-path-unsupported")
            yield fd, {"identity": identity(info), "parents": parents}
        cni_need(cni_directory_identity(os.stat("/", follow_symlinks=False)) == root, "cni-evidence-changed")
        for parent, name, child, expected, last in edges:
            for info in (os.fstat(child), os.stat(name, dir_fd=parent, follow_symlinks=False)):
                actual = identity(info) if last else cni_directory_identity(info)
                cni_need(actual == expected, "cni-evidence-changed")
    finally:
        for fd in reversed(fds):
            os.close(fd)


def cni_xattr_absent(fd, name):
    try:
        os.getxattr("/proc/self/fd/%d" % fd, name)
    except OSError as error:
        cni_need(error.errno == errno.ENODATA, "cni-path-unsupported")
    else:
        raise CniUnsupported("cni-path-unsupported")


def cni_file(path, cap, policy, expected=None):
    with cni_open(path) as (fd, binding):
        info = os.fstat(fd)
        cni_need(0 < info.st_size <= cap, "cni-path-unsupported")
        if expected is not None:
            cni_need(info.st_mode & 0o100 and info.st_size == expected[1], "cni-artifact-mismatch")
            cni_xattr_absent(fd, "security.capability")
        digest, size, chunks, first = hashlib.sha256(), 0, [], b""
        while size <= cap:
            chunk = os.read(fd, min(65536, cap + 1 - size))
            if not chunk:
                break
            if size == 0:
                first = chunk[:4]
            size += len(chunk)
            digest.update(chunk)
            if expected is None:
                chunks.append(chunk)
        cni_need(size == info.st_size and size <= cap, "cni-evidence-changed")
        sha = digest.hexdigest()
        if expected is not None:
            cni_need(sha == expected[0] and first == b"\x7fELF", "cni-artifact-mismatch")
        binding.update(sha256=sha, context=policy.file_context(fd))
    return b"".join(chunks), binding


def cni_metadata(path, policy, directory=False, executable=False):
    with cni_open(path, directory=directory, metadata=True) as (fd, binding):
        info = os.fstat(fd)
        if executable:
            cni_need(info.st_mode & 0o100, "cni-path-unsupported")
            cni_xattr_absent(fd, "security.capability")
        binding["context"] = policy.file_context(fd)
    return binding


def cni_absent_or_empty(path, *, directory=False):
    with cni_open(path, directory=directory, optional=True) as (fd, binding):
        if fd is not None:
            cni_need(directory, "cni-config-unsupported")
            with os.scandir(fd) as entries:
                cni_need(next(entries, None) is None, "cni-config-unsupported")
    return binding


def cni_bin_link():
    with cni_open(posixpath.dirname(CNI_BIN_LINK), directory=True) as (fd, parent):
        before = os.stat("bin", dir_fd=fd, follow_symlinks=False)
        cni_need(stat.S_ISLNK(before.st_mode) and before.st_uid == before.st_gid == 0
                 and before.st_nlink == 1, "cni-path-unsupported")
        value = os.readlink("bin", dir_fd=fd)
        cni_need(value == posixpath.dirname(CNI_CONTAINERD), "cni-path-unsupported")
        cni_need(identity(before) == identity(os.stat("bin", dir_fd=fd, follow_symlinks=False)), "cni-evidence-changed")
    return {"parent": parent, "identity": identity(before), "target": value}


def cni_directory():
    with cni_open("/etc/cni/net.d", directory=True) as (fd, binding):
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                cni_need(len(names) < 64, "cni-conflist-unsupported")
                info = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                cni_need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == info.st_gid == 0
                         and not info.st_mode & 0o022, "cni-path-unsupported")
                names.append(entry.name)
        cni_need(sorted(n for n in names if n.endswith((".conf", ".conflist", ".json"))) == ["10-calico.conflist"],
                 "cni-conflist-unsupported")
        binding["entry_names_sha256"] = cni_digest(sorted(names))
    return binding


def cni_service(row):
    reason = "cni-service-unsupported"
    cni_need(type(row) is dict and all(type(k) is str and type(v) is str for k, v in row.items()), reason)
    cni_need(row.get("LoadState") == "loaded" and row.get("ActiveState") == "active"
             and row.get("SubState") == "running" and row.get("UnitFileState") == "enabled"
             and row.get("FragmentPath") == CNI_UNIT and row.get("DropInPaths") == ""
             and row.get("User") in ("", "root"), reason)
    cni_need(re.fullmatch(r"[0-9a-f]{32}", row.get("InvocationID", "")) is not None, reason)
    cni_need(re.fullmatch(r"[1-9][0-9]{0,9}", row.get("MainPID", "")) is not None, reason)
    pid = int(row["MainPID"])
    cni_need(1 < pid < 2**31, reason)
    start = row.get("ExecStart", "")
    cni_need(len(start) <= 8192 and start.count("{") == start.count("}") == 1
             and re.findall(r"path=([^ ;]+) ; argv\[\]=([^;]+) ;", start)
             in ([("/usr/bin/rke2", "/usr/bin/rke2 server")], [("/usr/bin/rke2", "/usr/bin/rke2 server ")]), reason)
    return pid


def cni_task_ids(pid):
    result = []
    with os.scandir("/proc/%d/task" % pid) as entries:
        for entry in entries:
            cni_need(re.fullmatch(r"[1-9][0-9]{0,9}", entry.name) and len(result) < 128, "cni-thread-unsupported")
            tid = int(entry.name)
            cni_need(1 < tid < 2**31, "cni-thread-unsupported")
            result.append(tid)
    cni_need(pid in result and len(set(result)) == len(result), "cni-thread-unsupported")
    return sorted(result)


def cni_children(pid):
    tids, result, tasks = cni_task_ids(pid), [], {}
    for tid in tids:
        before = proc_fields(tid)
        values = bounded_file("/proc/%d/task/%d/children" % (pid, tid), 4096, False).decode("ascii").split()
        cni_need(len(values) <= 256 and all(re.fullmatch(r"[1-9][0-9]{0,9}", v) for v in values), "cni-process-unsupported")
        values = list(map(int, values))
        cni_need(all(1 < v < 2**31 for v in values) and len(result) + len(values) <= 256, "cni-process-unsupported")
        cni_need(proc_fields(tid) == before, "cni-evidence-changed")
        tasks[tid] = {"identity": before, "children": sorted(values)}
        result.extend(values)
    cni_need(len(set(result)) == len(result) and cni_task_ids(pid) == tids, "cni-evidence-changed")
    return sorted(result), tasks


def cni_host_view(root):
    result = {}
    for name in ("user", "mnt", "pid"):
        info = os.stat(root + "/ns/" + name)
        result[name] = (info.st_dev, info.st_ino)
    info = os.stat(root + "/root")
    cni_need(stat.S_ISDIR(info.st_mode), "cni-process-unsupported")
    result["root"] = (info.st_dev, info.st_ino)
    return result


def cni_context(raw):
    cni_need(type(raw) is bytes and len(raw) <= 256, "cni-thread-unsupported")
    text = raw.decode("ascii")
    if text.endswith(("\n", "\0")):
        text = text[:-1]
    cni_need(CONTEXT.fullmatch(text) is not None, "cni-thread-unsupported")
    return text


def cni_status(raw, pid, tid, parent):
    """Strict credential parser; capabilities are observations, not exec proof."""
    reason = "cni-thread-unsupported"
    required = {"Tgid", "Pid", "PPid", "Uid", "Gid", "Groups", "TracerPid", "NoNewPrivs",
                "Seccomp", "Seccomp_filters", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"}
    cni_need(type(raw) is bytes and len(raw) <= 16384, reason)
    rows = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition(":")
        if sep and key in required:
            cni_need(key not in rows, reason)
            rows[key] = value.split()
    cni_need(set(rows) == required, reason)
    for key, expected in (("Tgid", pid), ("Pid", tid), ("PPid", parent), ("TracerPid", 0),
                          ("NoNewPrivs", 0), ("Seccomp", 0), ("Seccomp_filters", 0)):
        cni_need(rows[key] == [str(expected)], reason)
    cni_need(rows["Uid"] == rows["Gid"] == ["0"] * 4, reason)
    cni_need(len(rows["Groups"]) <= 64 and all(re.fullmatch(r"[0-9]{1,10}", v)
             and int(v) < 2**32 for v in rows["Groups"]), reason)
    caps = {}
    for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        cni_need(len(rows[key]) == 1 and re.fullmatch(r"[0-9a-f]{16}", rows[key][0]), reason)
        caps[key] = int(rows[key][0], 16)
        cni_need(caps[key] < 2**41, reason)
    cni_need(caps["CapEff"] & ~caps["CapPrm"] == 0 and caps["CapPrm"] & ~caps["CapBnd"] == 0
             and caps["CapInh"] & ~caps["CapBnd"] == 0
             and caps["CapAmb"] & ~(caps["CapInh"] & caps["CapPrm"]) == 0, reason)
    return rows


def cni_threads(row, host):
    pid, tids, result = row["pid"], cni_task_ids(row["pid"]), {}
    for tid in tids:
        prefix = "/proc/%d/task/%d" % (pid, tid)
        before = proc_fields(tid)
        cni_need(before["ppid"] == row["ppid"] and before["start_ticks"] > 0, "cni-thread-unsupported")
        status = cni_status(bounded_file(prefix + "/status", 16384, False), pid, tid, row["ppid"])
        context = cni_context(bounded_file(prefix + "/attr/current", 256, False))
        pending = bounded_file(prefix + "/attr/exec", 256, False)
        cni_need(pending == b"" and context == row["context"], "cni-thread-unsupported")
        view = cni_host_view(prefix)
        cni_need(view == host and os.readlink(prefix + "/exe") == row["executable"]
                 and identity(os.stat(prefix + "/exe")) == row["executable_identity"], "cni-thread-unsupported")
        cni_need(proc_fields(tid) == before, "cni-evidence-changed")
        result[tid] = {"identity": before, "status": status, "context": context, "exec_unset": True, "view": view}
    cni_need(cni_task_ids(pid) == tids, "cni-evidence-changed")
    return result


def cni_processes(rke2_file, containerd_file):
    cni_need(os.geteuid() == 0, "cni-process-unsupported")
    host = cni_host_view("/proc/self")
    root = os.stat("/")
    cni_need(host == cni_host_view("/proc/1") and host["root"] == (root.st_dev, root.st_ino), "cni-process-unsupported")
    service = native_io.service("server")
    pid = cni_service(service)
    parent = process(pid)
    cni_need(parent["executable"] == "/usr/bin/rke2" and parent["executable_identity"] == rke2_file["identity"]
             and parent["args"] in (["/usr/bin/rke2", "server"], ["rke2", "server"],
                                     ["/usr/bin/rke2 server"], ["rke2 server"]), "cni-process-unsupported")
    children, tasks = cni_children(pid)
    rows = [process(child) for child in children]
    cni_need(all(row["ppid"] == pid for row in rows), "cni-process-unsupported")
    matches = [row for row in rows if posixpath.basename(row["executable"]) == "containerd"
               or row["args"][0] in ("containerd", CNI_CONTAINERD, CNI_BIN_LINK + "/containerd")]
    cni_need(len(matches) == 1, "cni-process-unsupported")
    runtime = matches[0]
    cni_need(runtime["executable"] == CNI_CONTAINERD and runtime["executable_identity"] == containerd_file["identity"]
             and runtime["args"] in (["containerd", "-c", CNI_CONFIG], [CNI_CONTAINERD, "-c", CNI_CONFIG]),
             "cni-process-unsupported")
    threads = {"parent": cni_threads(parent, host), "containerd": cni_threads(runtime, host)}
    cni_need(cni_children(pid) == (children, tasks), "cni-evidence-changed")
    return {"host": host, "service_sha256": cni_digest(service), "parent": parent, "runtime": runtime,
            "children": rows, "parent_tasks": tasks, "threads": threads}


def cni_mounts(raw, paths):
    """Select covering mounts; never infer labels from mount option text."""
    reason = "cni-mount-unsupported"
    cni_need(type(raw) is bytes and len(raw) <= 1024**2, reason)
    lines = raw.decode("ascii").splitlines()
    cni_need(0 < len(lines) <= 4096, reason)
    mounts, ids = [], set()
    for line in lines:
        fields = line.split()
        cni_need(len(line) <= 8192 and len(fields) >= 10 and fields.count("-") == 1, reason)
        sep = fields.index("-")
        cni_need(sep >= 6 and len(fields) == sep + 4 and fields[0].isdigit() and fields[0] not in ids, reason)
        ids.add(fields[0])
        point = re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), fields[4])
        cni_need(point.startswith("/") and posixpath.normpath(point) == point and "\\" not in point, reason)
        mounts.append((point, fields, sep, line))
    result = {}
    for path in paths:
        covering = [m for m in mounts if m[0] == "/" or path == m[0] or path.startswith(m[0] + "/")]
        cni_need(bool(covering), reason)
        depth = max(len(m[0]) for m in covering)
        selected = [m for m in covering if len(m[0]) == depth]
        cni_need(len(selected) == 1, reason)
        _, fields, sep, line = selected[0]
        options = fields[5].split(",") + fields[sep + 3].split(",")
        cni_need(fields[sep + 1] in ("xfs", "ext4", "tmpfs") and "seclabel" in options, reason)
        cni_need(not any(o.split("=", 1)[0] in ("context", "fscontext", "rootcontext", "defcontext") for o in options), reason)
        if path in (CNI_CALICO, CNI_CONTAINERD, "/usr/bin/rke2"):
            cni_need(not {"nosuid", "noexec"}.intersection(options), reason)
        result[path] = hashlib.sha256(line.encode("ascii")).hexdigest()
    return result


class CniPolicy(RepairPolicy):
    def __init__(self):
        super().__init__()
        self.lib.security_compute_create_raw.argtypes = [C.c_char_p, C.c_char_p, C.c_ushort, C.POINTER(C.c_void_p)]
        self.lib.security_compute_create_raw.restype = C.c_int
        self.lib.getfilecon_raw.argtypes = [C.c_char_p, C.POINTER(C.c_void_p)]
        self.lib.getfilecon_raw.restype = C.c_int

    def access(self, source, target, kind, permissions):
        reason = "cni-policy-unsupported"
        klass = self.lib.string_to_security_class(kind.encode("ascii"))
        cni_need(klass != 0, reason)
        bits = {p: self.lib.string_to_av_perm(klass, p.encode("ascii")) for p in permissions}
        cni_need(bool(bits) and all(v != 0 for v in bits.values()), reason)
        requested = 0
        for value in bits.values():
            requested |= value
        decision = Decision()
        cni_need(self.lib.security_compute_av_flags_raw(self.valid(source).encode("ascii"),
                 self.valid(target).encode("ascii"), klass, requested, C.byref(decision)) == 0, reason)
        cni_need(decision.decided & requested == requested and decision.flags & ~1 == 0, reason)
        return {"state": "observed", "permissions": {p: bool(decision.allowed & v) for p, v in bits.items()},
                "all_requested_allowed": decision.allowed & requested == requested,
                "source_domain_permissive": bool(decision.flags & 1), "policy_sequence": decision.seqno}

    def process_context(self, source, executable):
        klass = self.lib.string_to_security_class(b"process")
        cni_need(klass != 0, "cni-policy-unsupported")
        output = C.c_void_p()
        try:
            rc = self.lib.security_compute_create_raw(self.valid(source).encode("ascii"),
                self.valid(executable).encode("ascii"), klass, C.byref(output))
            cni_need(rc == 0 and bool(output.value), "cni-policy-unsupported")
            return self.valid(C.string_at(output).decode("ascii"))
        finally:
            if output.value:
                self.lib.freecon(output)

    def file_context(self, fd):
        # Intentional procfs magic link to a held descriptor, including O_PATH.
        output = C.c_void_p()
        try:
            rc = self.lib.getfilecon_raw(("/proc/self/fd/%d" % fd).encode("ascii"), C.byref(output))
            cni_need(0 < rc <= 257 and bool(output.value), "cni-policy-unsupported")
            return self.valid(C.string_at(output).decode("ascii"))
        finally:
            if output.value:
                self.lib.freecon(output)


def cni_inputs(policy, pins):
    caller_context = policy.valid(cni_context(bounded_file("/proc/%d/attr/current" % os.getpid(), 256, False)))
    raw, config = cni_file(CNI_CONFIG, 1024**2, policy)
    parsed = cni_config(raw)
    sources = {path: cni_absent_or_empty(path) for path in (
        CNI_CONFIG_PARENT + "/config-v3.toml.tmpl", CNI_CONFIG_PARENT + "/config.toml.tmpl")}
    sources.update({posixpath.dirname(p): cni_absent_or_empty(posixpath.dirname(p), directory=True) for p in CNI_IMPORTS})
    directory = cni_directory()
    raw, conflist = cni_file(CNI_CONFLIST, 1024**2, policy)
    plugins = cni_conflist(raw)
    files = {}
    for name, path in (("containerd", CNI_CONTAINERD), ("calico", CNI_CALICO)):
        _, files[name] = cni_file(path, 128 * 1024**2, policy, (pins[name + "_sha256"], pins[name + "_size"]))
    _, unit = cni_file(CNI_UNIT, 65536, policy)
    rke2 = cni_metadata("/usr/bin/rke2", policy, executable=True)
    link = cni_bin_link()
    tree = cni_processes(rke2, files["containerd"])
    paths = {path: cni_metadata(path, policy, directory=path != CNI_MTU)
             for path in ("/", "/var", "/var/lib", "/var/lib/calico", CNI_MTU)}
    executable_dirs = {"/": paths["/"]}
    executable_dirs.update({path: cni_metadata(path, policy, directory=True)
                            for path in ("/opt", "/opt/cni", "/opt/cni/bin")})
    mounts = cni_mounts(bounded_file("/proc/%d/mountinfo" % tree["runtime"]["pid"], 1024**2, False),
                        (*paths, *executable_dirs, CNI_CALICO, CNI_CONTAINERD, "/usr/bin/rke2"))
    return {"caller_context": caller_context, "config": config, "effective": parsed, "sources": sources, "conflist": conflist,
            "cni_directory": directory, "plugins": plugins, "files": files, "unit": unit,
            "rke2": rke2, "bin_link": link, "tree": tree, "paths": paths,
            "executable_dirs": executable_dirs, "mounts": mounts}


def cni_policy_observation(policy, inputs):
    source = policy.valid(inputs["tree"]["runtime"]["context"])
    binary = policy.valid(inputs["files"]["calico"]["context"])
    future = policy.process_context(source, binary)
    decisions = {}

    def query(name, actor, target, kind, permissions):
        row = policy.access(policy.valid(actor), policy.valid(target), kind, permissions)
        cni_need(row["state"] == "observed" and row["source_domain_permissive"] is False, "cni-policy-unsupported")
        decisions[name] = row
        return row["all_requested_allowed"]

    execution = [query("binary", source, binary, "file", ("execute", "open", "read", "map"))]
    if source == future:
        execution.append(query("no_transition", source, binary, "file", ("execute_no_trans",)))
    else:
        execution.append(query("transition", source, future, "process", ("transition",)))
        execution.append(query("entrypoint", future, binary, "file", ("entrypoint",)))
        execution.append(query("binary_after_transition", future, binary, "file", ("open", "read", "map")))
    execution.extend(query("exec_search" + str(index), source, row["context"], "dir", ("search",))
                     for index, row in enumerate(inputs["executable_dirs"].values()))
    execution.append(all(row["identity"][2] & 0o100 for row in inputs["executable_dirs"].values()))
    search = [query("search" + str(index), future, row["context"], "dir", ("search",))
              for index, (path, row) in enumerate(inputs["paths"].items()) if path != CNI_MTU]
    actual = policy.valid(inputs["paths"][CNI_MTU]["context"])
    parts = actual.split(":", 3)
    candidate = policy.valid(":".join((parts[0], parts[1], "container_file_t", parts[3])))
    actual_read = query("actual_mtu", future, actual, "file", ("open", "read", "getattr"))
    candidate_read = query("candidate_mtu", future, candidate, "file", ("open", "read", "getattr"))
    dac = all(row["identity"][2] & (0o400 if path == CNI_MTU else 0o100)
              for path, row in inputs["paths"].items())
    base = all(execution) and all(search) and dac
    return {"source_context": source, "prospective_process_context": future,
            "transition_required": source != future, "actual_mtu_context": actual,
            "candidate_mtu_context": candidate, "prospective_execute_allowed": all(execution),
            "prospective_read_allowed": bool(base and actual_read),
            "candidate_prospective_read_allowed": bool(base and candidate_read), "decisions": decisions}


def cni_identity_digest(inputs, pins, prospective_context):
    """Exclude exactly the deliberate MTU label/ctime, not any future fields."""
    stable = dict(inputs)
    paths = dict(inputs["paths"])
    leaf = dict(paths[CNI_MTU])
    file_id = leaf["identity"]
    cni_need(type(file_id) in (tuple, list) and len(file_id) == 9
             and all(type(value) is int for value in file_id), "cni-evidence-changed")
    leaf["identity"] = tuple(file_id[:8])
    del leaf["context"]
    paths[CNI_MTU] = leaf
    stable["paths"] = paths
    return cni_digest({"inputs": stable, "pins": pins, "prospective_process_context": prospective_context})


def observe_cni():
    """Only fixed systemctl show executes; failures never carry raw evidence."""
    flags = {"actual_cni_process_observed": False, "runtime_read_tested": False, "migration_authorized": False}
    try:
        pins = cni_artifacts(CNI_ARTIFACTS)
        cni_need(enforcement() == {"state": "observed", "mode": "enforcing"}, "cni-policy-unsupported")
        policy = CniPolicy()
        try:
            caller = cni_context(bounded_file("/proc/%d/attr/current" % os.getpid(), 256, False))

            def sequence():
                return policy.access(policy.valid(caller), policy.valid(caller), "process", ("getattr",))["policy_sequence"]

            first_sequence = sequence()
            before = cni_inputs(policy, pins)
            observed = cni_policy_observation(policy, before)
            after = cni_inputs(policy, pins)
            cni_need(before == after, "cni-evidence-changed")
            cni_need(cni_policy_observation(policy, after) == observed, "cni-evidence-changed")
            cni_need(cni_context(bounded_file("/proc/%d/attr/current" % os.getpid(), 256, False)) == caller
                     and enforcement() == {"state": "observed", "mode": "enforcing"}, "cni-evidence-changed")
            cni_need(sequence() == first_sequence and all(row["policy_sequence"] == first_sequence
                     for row in observed["decisions"].values()), "cni-evidence-changed")
        finally:
            policy.close()
        public = {"observed": True, **flags, "qualification": "prospective-policy-only",
                  "containerd_artifact_authenticated": True, "calico_artifact_authenticated": True,
                  "containerd_thread_count": len(before["tree"]["threads"]["containerd"]),
                  "candidate_label_is_hypothetical": True, "inputs_rechecked": True,
                  **{k: v for k, v in observed.items() if k != "decisions"}}
        binding = {"schema": 1, "sha256": cni_digest({"inputs": before, "policy": observed, "pins": pins}),
                   "identity_sha256": cni_identity_digest(before, pins, observed["prospective_process_context"]),
                   "containerd_pid": before["tree"]["runtime"]["pid"],
                   "containerd_start_ticks": before["tree"]["runtime"]["start_ticks"],
                   "containerd_sha256": pins["containerd_sha256"], "calico_sha256": pins["calico_sha256"],
                   "config_sha256": before["config"]["sha256"], "conflist_sha256": before["conflist"]["sha256"],
                   "policy_sequence": first_sequence}
        return public, binding
    except Exception as error:
        reason = (error.reason if isinstance(error, CniUnsupported) and error.reason in CNI_FAILURE_REASONS else
                  "cni-deadline-exceeded" if isinstance(error, DeadlineExceeded) else
                  "cni-native-unavailable" if isinstance(error, OSError) else "cni-inspection-failed")
        return {"observed": False, "reason": reason, **flags}, None
