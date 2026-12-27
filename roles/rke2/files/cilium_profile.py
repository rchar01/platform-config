"""Bounded read-only target probe. Never install a file or invoke a lifecycle dispatcher."""

import http.client
import json
import os
import re
import socket
import stat
import struct
from urllib.parse import urlencode


HANDOFF = "/var/lib/platform-config/rke2/cilium-profile.json"
SOURCE = "rke2-cilium-config.yaml"
CNI = "/etc/cni/net.d"
CRI = ["/var/lib/rancher/rke2/bin/crictl", "--runtime-endpoint", "unix:///run/k3s/containerd/containerd.sock",
       "--image-endpoint", "unix:///run/k3s/containerd/containerd.sock"]
PATHS = {
    "Node": "/api/v1/nodes", "Pod": "/api/v1/pods", "Service": "/api/v1/services",
    "Deployment": "/apis/apps/v1/deployments", "DaemonSet": "/apis/apps/v1/daemonsets",
    "ReplicaSet": "/apis/apps/v1/replicasets", "StatefulSet": "/apis/apps/v1/statefulsets",
    "Addon": "/apis/k3s.cattle.io/v1/addons", "Job": "/apis/batch/v1/jobs",
    "HelmChart": "/apis/helm.cattle.io/v1/helmcharts", "HelmChartConfig": "/apis/helm.cattle.io/v1/helmchartconfigs",
    "ServiceCIDR": "/apis/networking.k8s.io/v1/servicecidrs",
    "ConfigMap": "/api/v1/namespaces/kube-system/configmaps?fieldSelector=metadata.name%3Dcilium-config",
}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate-key")
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique)


def tree(io, root):
    """Include nested and skipped files. Only a genuinely absent optional directory is empty."""
    result = {}
    pending = [root]
    count = size = 0
    while pending:
        parent = pending.pop()
        if not io.parents(parent + "/entry"):
            io.require(parent == root and root != io.MANIFESTS, "missing-tree")
            return {}
        with os.scandir(parent) as entries:
            for entry in entries:
                count += 1
                io.require(count <= 256, "tree-too-large")
                path = os.path.join(parent, entry.name)
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                    continue
                name = os.path.relpath(path, root)
                profile = root == io.MANIFESTS and name == SOURCE
                data = io.read(path, 0o600 if profile else None)
                if profile:
                    io.call(["matchpathcon", "-V", path])
                size += len(data)
                io.require(size <= io.MAX_OUTPUT, "tree-too-large")
                result[name] = data.decode()
    return result


def cni(io):
    io.require(io.parents(CNI + "/entry"), "missing-cni")
    names = []
    with os.scandir(CNI) as entries:
        for index, entry in enumerate(entries):
            io.require(index < 64 and not entry.is_symlink(), "unsafe-cni-directory")
            if entry.name.lower().endswith((".conf", ".conflist", ".json")):
                names.append(entry.name)
    io.require(names == ["05-cilium.conflist"], "competing-cni")
    return names, decode(io.read(CNI + "/" + names[0]))


def local_api(io):
    # Inspect the minified cluster settings before even the readiness request.
    io.read("/etc/rancher/rke2/rke2.yaml", 0o600)
    view = decode(io.call(io.KUBECTL + ["config", "view", "--minify", "-o=json"]))
    cluster, = view["clusters"]
    settings = cluster["cluster"]
    io.require(settings["server"] == "https://127.0.0.1:6443" and settings["certificate-authority-data"]
               and not settings.get("insecure-skip-tls-verify") and not settings.get("proxy-url")
               and not settings.get("tls-server-name"), "unsupported-local-api")


def cluster(io):
    def raw(path):
        response = decode(io.call(io.KUBECTL + ["get", "--raw=" + path]))
        io.require(response["metadata"].get("remainingItemCount", 0) == 0, "incomplete-list")
        return response

    io.raw = raw
    ns = io.raw("/api/v1/namespaces/kube-system")
    io.require(ns["kind"] == "Namespace" and ns["apiVersion"] == "v1" and ns["metadata"]["name"] == "kube-system",
               "invalid-namespace")
    result = {"objects": [ns]}
    for kind, path in PATHS.items():
        items = io.listing(path, kind)
        io.require(len(items) <= 500, "too-many-items")
        result["objects"].extend(items)
        io.require(len(json.dumps(result)) <= io.MAX_OUTPUT, "observation-too-large")
    result["node_configs"] = io.listing("/apis/cilium.io/v2/ciliumnodeconfigs", "CiliumNodeConfig")
    # Discover label drift, alternate storage and optional mesh inputs by name only.
    names = io.call(io.KUBECTL + ["-n", "kube-system", "get", "secrets,configmaps",
                                '-o=jsonpath={range .items[*]}{.metadata.name}{"\\n"}{end}']).splitlines()
    io.require("cilium-config" in names and len(names) <= 1000, "incomplete-storage-list")
    result["mesh"] = any("clustermesh" in name.lower() for name in names)
    result["storage"] = sorted(n for n in names if n.startswith("sh.helm.release.v1.rke2-cilium."))
    selector = urlencode({"labelSelector": "owner=helm,name=rke2-cilium"})
    result["releases"] = io.listing("/api/v1/namespaces/kube-system/secrets?" + selector, "Secret")
    return result


def agent_get(io, pid, path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect("/run/cilium/cilium.sock")
        peer, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        io.require(peer == pid and uid == 0, "foreign-agent-socket")
        sock.sendall(b"GET /v1/" + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            io.require(response.status == 200, "agent-unavailable")
            body = response.read(io.MAX_FILE + 1)
            io.require(len(body) <= io.MAX_FILE, "agent-response-too-large")
            return decode(body)


def resolved(io, pid):
    """Read the exact atomic projection consumed by this running agent's --config-dir."""
    root = f"/proc/{pid}/root/tmp/cilium/config-map"
    for path in (os.path.dirname(os.path.dirname(root)), os.path.dirname(root), root):
        io.require(stat.S_ISDIR(os.lstat(path).st_mode), "foreign-config-directory")
    generation = os.readlink(root + "/..data")
    io.require(re.fullmatch(r"\.\.data_[0-9]+", generation), "unknown-config-projection")
    io.require(stat.S_ISDIR(os.lstat(root + "/" + generation).st_mode), "unsafe-config-generation")
    result = {}
    total = 0
    with os.scandir(root) as entries:
        for index, entry in enumerate(entries):
            io.require(index < 512, "projection-too-large")
            if entry.name == "..data" or entry.is_dir(follow_symlinks=False):
                continue
            io.require(os.readlink(entry.path) == "..data/" + entry.name, "foreign-config-key")
            fd = os.open(root + "/" + generation + "/" + entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                io.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                           and not info.st_mode & 0o022 and info.st_size <= 65536, "unsafe-config-key")
                data = os.read(fd, 65537)
                total += len(data)
                io.require(len(data) == info.st_size and total <= io.MAX_FILE, "invalid-config-key")
                result[entry.name] = data.decode()
            finally:
                os.close(fd)
    io.require(os.readlink(root + "/..data") == generation and decode(result.pop("config-sources")) == [
        {"kind": "config-map", "namespace": "kube-system", "name": "cilium-config"}], "agent-configuration-override")
    overrides = decode(result.pop("config-sources-overrides"))
    io.require(set(overrides) == {"allowConfigKeys", "denyConfigKeys"}
               and all(v in (None, []) for v in overrides.values()), "agent-configuration-override")
    return result


def runtime(io):
    containers = decode(io.call(CRI + ["ps", "-o", "json"]))["containers"]
    io.require(len(containers) <= 500, "too-many-containers")
    running = {}
    for item in containers:
        name = item["metadata"]["name"]
        if name not in ("cilium-agent", "cilium-operator"):
            continue
        cid = item["id"]
        io.require(name not in running and re.fullmatch(r"[a-f0-9]{64}", cid), "ambiguous-running-container")
        inspected = decode(io.call(CRI + ["inspect", "--output", "json", cid]))
        status = inspected["status"]
        labels = status["labels"]
        io.require(status["id"] == cid and status["state"] == "CONTAINER_RUNNING" and status["metadata"]["name"] == name
                   and labels["io.kubernetes.pod.namespace"] == "kube-system", "runtime-container-drift")
        running[name] = [labels["io.kubernetes.pod.uid"], cid, status["imageRef"]]
        process = inspected["info"]["runtimeSpec"]["process"]
        args = ["cilium-agent", "--config-dir=/tmp/cilium/config-map"]
        if name == "cilium-operator":
            args = ["cilium-operator-generic", "--config-dir=/tmp/cilium/config-map", "--debug=false"]
        else:
            pid = inspected["info"]["pid"]
            io.require(type(pid) is int and pid > 1, "invalid-agent-pid")
            io.require([e for e in process["env"] if e.startswith("CILIUM_CLUSTERMESH_CONFIG=")] == [
                "CILIUM_CLUSTERMESH_CONFIG=/var/lib/cilium/clustermesh/"], "foreign-clustermesh-path")
        io.require(process["args"] == args and not any(entry.startswith((
            "CILIUM_POLICY_", "CILIUM_ENABLE_POLICY=", "CILIUM_ENABLE_K8S_NETWORKPOLICY=",
            "CILIUM_TUNNEL_", "CILIUM_CONFIG=", "CILIUM_CONFIG_DIR=", "CILIUM_CNI_",
            "CILIUM_CLUSTER_ID=", "CILIUM_CLUSTER_NAME=", "CILIUM_KUBE_PROXY_REPLACEMENT=",
        )) for entry in process["env"]), "container-startup-override")
    io.require("cilium-agent" in running, "missing-agent")
    return {"runtime": running, "agent": agent_get(io, pid, b"config"), "health": agent_get(io, pid, b"healthz"),
            "resolved": resolved(io, pid)}


def observe(io, preflight, role):
    io.require(role in ("server", "agent") and io.call(["getenforce"]) == "Enforcing", "unsupported-platform")
    if role == "server":
        local_api(io)
    # The journal-bound ingress reader dispatches tree reads through its module
    # namespace. Use fail-closed scans for both config drop-ins and manifests.
    io.files = lambda root: tree(io, root)
    obs = io.inspect(role)
    obs.pop("record")  # Do not transport the unrelated ingress journal.
    flags = io.call(["systemctl", "show", "rke2-" + role + ".service",
                     "--property=NeedDaemonReload,PassEnvironment,EnvironmentFiles"]).splitlines()
    # systemd can print one EnvironmentFiles property per file.
    env_files = [s.removeprefix("EnvironmentFiles=") for s in flags if s.startswith("EnvironmentFiles=")]
    io.require(env_files and sorted(s for s in flags if not s.startswith("EnvironmentFiles=")) == [
        "NeedDaemonReload=no", "PassEnvironment="], "service-override")
    obs["service"]["EnvironmentFiles"] = " ".join(env_files)
    obs["platform"] = preflight._platform(io)
    record = io.read(HANDOFF, 0o600, optional=True)
    if record is not None:
        io.require(len(record) <= 4096, "oversized-handoff")
        io.call(["matchpathcon", "-V", HANDOFF])
    obs["handoff"] = None if record is None else decode(record)
    io.require(record is None or isinstance(obs["handoff"], dict), "invalid-handoff")
    obs["cni_files"], obs["cni_config"] = cni(io)
    obs.update(runtime(io))
    if role == "server":
        io.require(obs["api_ready"], "local-api-unavailable")
        obs["cluster"] = cluster(io)
    preflight._bounded(io, obs)
    return obs
