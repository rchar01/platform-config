"""Fixed, stdin-only target I/O for the October 2026 ingress migration.

Executed through Ansible's command module, never installed. Only stdlib and the
already installed RKE2 tools are needed. The controller owns YAML/Helm parsing.
Concurrent lifecycle work and out-of-band edits must be excluded by the caller.
"""

import hashlib
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode


CONFIG = "/etc/rancher/rke2/config.yaml"
MANIFESTS = "/var/lib/rancher/rke2/server/manifests"
SOURCE = MANIFESTS + "/rke2-traefik-config.yaml"
RECORD = "/var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json"
KUBECTL = ["/var/lib/rancher/rke2/bin/kubectl", "--kubeconfig=/etc/rancher/rke2/rke2.yaml",
           "--server=https://127.0.0.1:6443", "--request-timeout=20s", "--cache-dir=/dev/null"]
MAX_FILE = 4 * 1024 * 1024
MAX_OUTPUT = 32 * 1024 * 1024
PATHS = {
    "Namespace": "/api/v1/namespaces", "Node": "/api/v1/nodes",
    "Service": "/api/v1/services", "ServiceAccount": "/api/v1/serviceaccounts",
    "Pod": "/api/v1/pods", "Deployment": "/apis/apps/v1/deployments",
    "DaemonSet": "/apis/apps/v1/daemonsets", "StatefulSet": "/apis/apps/v1/statefulsets",
    "Job": "/apis/batch/v1/jobs", "Ingress": "/apis/networking.k8s.io/v1/ingresses",
    "IngressClass": "/apis/networking.k8s.io/v1/ingressclasses",
    "ClusterRole": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
    "ClusterRoleBinding": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
    "Role": "/apis/rbac.authorization.k8s.io/v1/roles",
    "RoleBinding": "/apis/rbac.authorization.k8s.io/v1/rolebindings",
    "CustomResourceDefinition": "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
    "HelmChart": "/apis/helm.cattle.io/v1/helmcharts",
    "HelmChartConfig": "/apis/helm.cattle.io/v1/helmchartconfigs",
    "Addon": "/apis/k3s.cattle.io/v1/addons",
}
CLEANUP = {
    "hcc": "/apis/helm.cattle.io/v1/namespaces/kube-system/helmchartconfigs/rke2-traefik",
    "addon": "/apis/k3s.cattle.io/v1/namespaces/kube-system/addons/rke2-traefik-config",
}


class Rejected(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Rejected(code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def parents(path):
    current = "/"
    for part in path.strip("/").split("/")[:-1]:
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return False
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "unsafe-parent")
    return True


def read(path, mode=None, optional=False):
    if not parents(path):
        require(optional, "missing-parent")
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        require(optional, "missing-file")
        return None
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
                and info.st_gid == 0 and not info.st_mode & 0o022 and info.st_size <= MAX_FILE,
                "unsafe-file")
        require(mode is None or stat.S_IMODE(info.st_mode) == mode, "unsafe-file-mode")
        data = bytearray()
        while len(data) <= MAX_FILE:
            chunk = os.read(fd, min(65536, MAX_FILE + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
                                  value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        require(len(data) == info.st_size and identity(after) == identity(info), "file-read-race")
        return bytes(data)
    finally:
        os.close(fd)


def files(root, maximum=256):
    """Read bounded protected trees, rejecting symlinks even in skipped files."""
    if not os.path.lexists(root):
        return {}
    require(parents(root + "/entry"), "unsafe-tree")
    result = {}
    visited = 0
    for parent, dirs, names in os.walk(root, followlinks=False):
        visited += 1 + len(names)
        require(visited <= maximum, "tree-too-large")
        for name in dirs:
            require(parents(os.path.join(parent, name, "entry")), "unsafe-tree")
        require(len(result) + len(dirs) + len(names) <= maximum, "tree-too-large")
        for name in names:
            path = os.path.join(parent, name)
            result[os.path.relpath(path, root)] = read(path).decode("utf-8")
        require(sum(len(text) for text in result.values()) <= MAX_OUTPUT, "tree-too-large")
    return result


def call(argv, data=None, timeout=30, optional=False):
    """Bound elapsed time and captured output; never expose native stderr."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "HOME": "/root"})
    try:
        if data is not None:
            proc.stdin.write(data)
            proc.stdin.close()
        output = bytearray()
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as poll:
            poll.register(proc.stdout, selectors.EVENT_READ)
            while poll.get_map():
                require(time.monotonic() < deadline, "native-timeout")
                for key, _ in poll.select(min(1, max(0, deadline - time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        poll.unregister(key.fileobj)
                    else:
                        output.extend(chunk)
                        require(len(output) <= MAX_OUTPUT, "native-output-too-large")
        rc = proc.wait(timeout=max(0.01, deadline - time.monotonic()))
        if rc:
            require(optional, "native-command-failed")
            return None
        return output.decode("utf-8").strip()
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        proc.stdout.close()


def raw(path):
    return json.loads(call(KUBECTL + ["get", "--raw=" + path]))


def listing(path, kind):
    separator = "&" if "?" in path else "?"
    document = raw(path + separator + "limit=500")
    require(isinstance(document, dict) and isinstance(document.get("items"), list)
            and isinstance(document.get("metadata"), dict)
            and not document["metadata"].get("continue"), "incomplete-list")
    parts = path.split("?", 1)[0].split("/")
    version = parts[2] if parts[1] == "api" else "/".join(parts[2:4])
    require(isinstance(kind, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", kind)
            and document.get("kind") == kind + "List" and document.get("apiVersion") == version,
            "unexpected-list-identity")
    # Native typed lists omit item GVK. Restore it only after the envelope has
    # matched the fixed endpoint (or the already-inspected CRD's served API).
    for item in document["items"]:
        require(isinstance(item, dict) and item.get("kind", kind) == kind
                and item.get("apiVersion", version) == version, "invalid-list-item")
        item.update(kind=kind, apiVersion=version)
    return document["items"]


def service(role):
    fields = "LoadState,ActiveState,SubState,UnitFileState,MainPID,InvocationID,ExecStart,Environment,EnvironmentFiles,DropInPaths,FragmentPath,User"
    output = call(["systemctl", "show", "rke2-" + role + ".service", "--property=" + fields])
    return dict(line.split("=", 1) for line in output.splitlines())


def inspect(role):
    info = service(role)
    env_files = {}
    # All systemd EnvironmentFiles must be in this RPM convention. Read both
    # loaded sources and not-yet-reloaded filesystem overrides.
    for path in ("/etc/default/rke2-" + role, "/etc/sysconfig/rke2-" + role,
                 "/usr/lib/systemd/system/rke2-" + role + ".env"):
        data = read(path, optional=True)
        env_files[path] = None if data is None else data.decode()
    for base in ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"):
        require(not files(base + "/rke2-" + role + ".service.d"), "service-dropin")
        if base != "/usr/lib/systemd/system":
            require(not os.path.lexists(base + "/rke2-" + role + ".service"), "service-override")
    require(not files("/etc/rancher/rke2/config.yaml.d"), "config-dropin")
    config = read(CONFIG, 0o600).decode()
    record = read(RECORD, 0o600, optional=True)
    require(record is None or len(record) <= 1024 * 1024, "record-too-large")
    result = {"config": config, "record": json.loads(record) if record is not None else None,
              "service": info, "env_files": env_files,
              "version": call(["/usr/bin/rke2", "--version"]), "api_ready": False}
    pid = info.get("MainPID", "0")
    if pid.isdecimal() and int(pid) > 0:
        # /proc entries are kernel-owned pseudo files with zero st_size.
        with open("/proc/" + pid + "/cmdline", "rb") as stream:
            cmdline = stream.read(65537)
        require(len(cmdline) <= 65536 and cmdline.endswith(b"\0"), "invalid-process-command-line")
        result["cmdline"] = cmdline.decode().split("\0")[:-1]
        executable = "/proc/" + pid + "/exe"
        result["executable"] = os.readlink(executable)
        result["executable_matches_installed"] = os.path.samefile(executable, "/usr/bin/rke2")
        with open("/proc/" + pid + "/environ", "rb") as stream:
            env = stream.read(65537)
        require(len(env) <= 65536, "process-environment-too-large")
        result["rke2_environment"] = [part.decode() for part in env.split(b"\0")
                                      if part.startswith((b"RKE2_", b"K3S_"))]
    if role == "server":
        result["manifests"] = files(MANIFESTS)
        result["api_ready"] = call(KUBECTL + ["get", "--raw=/readyz"], optional=True) == "ok"
    return result


def cluster(node):
    objects = []
    for kind, path in PATHS.items():
        objects.extend(listing(path, kind))
    crs = {}
    for obj in objects:
        if obj["kind"] != "CustomResourceDefinition":
            continue
        spec = obj["spec"]
        group = spec["group"]
        if group not in ("traefik.io", "hub.traefik.io", "traefik.containo.us", "gateway.networking.k8s.io"):
            continue
        versions = [item["name"] for item in spec["versions"] if item.get("served") is True]
        require(versions, "unserved-crd")
        plural = spec["names"]["plural"]
        require(all(re.fullmatch(r"[a-z0-9.-]+", value) for value in (group, versions[0], plural)), "invalid-crd")
        crs[obj["metadata"]["name"]] = listing("/apis/" + group + "/" + versions[0] + "/" + plural, spec["names"]["kind"])
    selector = urlencode({"labelSelector": "owner=helm,name in (rke2-traefik,rke2-traefik-crd)"})
    releases = listing("/api/v1/namespaces/kube-system/secrets?" + selector, "Secret")
    require(not listing("/api/v1/namespaces/kube-system/configmaps?" + selector, "ConfigMap"), "unsupported-helm-driver")
    # Check names independently of owner/name/type labels. A label-drifted Helm
    # storage object must not disappear from our evidence. Only names leave this
    # native query; unrelated secret values are never returned to the controller.
    names = call(KUBECTL + ["-n", "kube-system", "get", "secrets,configmaps",
                           '-o=jsonpath={range .items[*]}{.metadata.name}{"\\n"}{end}'])
    storage = sorted(name for name in names.splitlines() if name.startswith("sh.helm.release.v1.rke2-traefik.")
                     or name.startswith("sh.helm.release.v1.rke2-traefik-crd."))
    # etcdctl lives in the installed static Pod image, not a new target package.
    require(re.fullmatch(r"[a-z0-9.-]+", node), "invalid-node-name")
    etcd = KUBECTL + ["-n", "kube-system", "exec", "etcd-" + node, "-c", "etcd", "--", "/usr/local/bin/etcdctl",
                     "--endpoints=https://127.0.0.1:2379", "--dial-timeout=5s", "--command-timeout=10s",
                     "--cacert=/var/lib/rancher/rke2/server/tls/etcd/server-ca.crt",
                     "--cert=/var/lib/rancher/rke2/server/tls/etcd/server-client.crt",
                     "--key=/var/lib/rancher/rke2/server/tls/etcd/server-client.key"]
    return {"objects": objects, "custom_resources": crs, "releases": releases, "helm_storage": storage,
            "members": json.loads(call(etcd + ["member", "list", "--write-out=json"])),
            "etcd": json.loads(call(etcd + ["endpoint", "status", "--write-out=json"]))}


def atomic(path, data):
    require(parents(path), "unsafe-write-parent")
    # Keep existing SELinux/ACL metadata when replacing the managed config.
    # No policy changes or relabel repair are part of this migration.
    attributes = {name: os.getxattr(path, name, follow_symlinks=False)
                  for name in os.listxattr(path, follow_symlinks=False)} if os.path.lexists(path) else {}
    fd, temporary = tempfile.mkstemp(prefix=".ingress-none-", dir=os.path.dirname(path))
    try:
        os.fchmod(fd, 0o600)
        for name, value in attributes.items():
            os.setxattr(fd, name, value)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save(record):
    data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    require(len(data) <= 1024 * 1024, "record-too-large")
    atomic(RECORD, data)


def mutate(request):
    action = request["action"]
    expected = request["record"]
    old = read(RECORD, 0o600, optional=True)
    record = json.loads(old) if old is not None else None
    require(record == expected or (action == "establish" and record is None), "journal-race")
    current = digest(read(CONFIG, 0o600))
    require(current in (expected["predecessor"], expected["successor"]), "configuration-drift")
    if action == "establish":
        if record is not None:
            return False
        require(current == expected["predecessor"] and expected["stage"] == "prepared", "invalid-establishment")
        for directory in ("/var/lib/platform-config", "/var/lib/platform-config/migrations"):
            if not os.path.lexists(directory):
                require(parents(directory), "unsafe-journal-parent")
                os.mkdir(directory, 0o700)
            require(parents(directory + "/entry"), "unsafe-journal-parent")
        save(expected)
        return True
    require(record is not None, "missing-journal")
    if action == "stage":
        if record["stage"] != "prepared":
            require(current == record["successor"], "configuration-drift")
            return False
        successor = request["successor"].encode()
        require(digest(successor) == record["successor"], "successor-drift")
        if current != record["successor"]:
            atomic(CONFIG, successor)
        record["stage"] = "staged"
    elif action == "restart":
        require(current == record["successor"], "unstaged-configuration")
        if record["stage"] in ("restarted", "complete"):
            return False
        require(record["stage"] in ("staged", "restarting"), "invalid-restart-stage")
        now = service("server")
        if record["stage"] == "staged":
            record.update(stage="restarting", invocation=now["InvocationID"])
            save(record)  # Durable intent precedes even an unsuccessful restart.
        if now["ActiveState"] != "active" or now["InvocationID"] == record["invocation"]:
            call(["systemctl", "restart", "rke2-server.service"], timeout=180)
        return True  # Health and new invocation are independently checked next.
    elif action == "restarted":
        if record["stage"] in ("restarted", "complete"):
            return False
        require(record["stage"] == "restarting" and current == record["successor"], "invalid-restarted-stage")
        now = service("server")
        require(now["ActiveState"] == "active" and now["InvocationID"]
                and now["InvocationID"] != record["invocation"], "restart-not-observed")
        record.update(stage="restarted", invocation=now["InvocationID"])
    elif action == "clean-source":
        require(record["stage"] in ("restarted", "complete"), "cleanup-before-restarts")
        source = read(SOURCE, 0o644, optional=True)
        if source is None:
            return False
        require(digest(source) == record["source"], "source-drift")
        os.unlink(SOURCE)
        return True
    elif action == "clean-api":
        require(record["stage"] in ("restarted", "complete"), "cleanup-before-restarts")
        changed = False
        for key, path in CLEANUP.items():
            item = request["cleanup"].get(key)
            if item is None:
                continue
            require(item == record["baseline"]["cleanup"][key], "cleanup-binding-drift")
            # Raw DELETE supports actual apiserver UID preconditions; a GET
            # followed by ordinary kubectl delete would have a replacement race.
            options = {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Orphan",
                       "preconditions": {"uid": item["uid"]}}
            call(KUBECTL + ["delete", "--raw=" + path, "-f", "-"], json.dumps(options).encode())
            changed = True
        return changed
    elif action == "complete":
        if record["stage"] == "complete":
            return False
        require(record["stage"] == "restarted" and current == record["successor"], "invalid-completion-stage")
        record["stage"] = "complete"
    else:
        raise Rejected("unknown-action")
    save(record)
    return True


def main():
    def expired(_signum, _frame):
        raise Rejected("target-deadline")
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(240)
    request = json.loads(sys.stdin.buffer.read(MAX_OUTPUT + 1))
    action = request["action"]
    if action == "inspect":
        result = inspect(request["role"])
    elif action == "cluster":
        result = cluster(request["node"])
    else:
        result = {"changed": mutate(request)}
    output = json.dumps(result, separators=(",", ":"))
    require(len(output) <= MAX_OUTPUT, "observation-too-large")
    print(output)


if __name__ == "__main__":
    try:
        main()
    except (Rejected, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, subprocess.SubprocessError) as error:
        # No target content, native output, or exception text is disclosed.
        print(json.dumps({"error": str(error) if isinstance(error, Rejected) else "target-inspection-failed"}))
        sys.exit(1)
