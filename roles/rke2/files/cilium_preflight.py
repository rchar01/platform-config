"""Read-only Calico migration observations; the controller owns admission.

The caller loads this and ingress_none_target as modules, never their dispatchers.
Exclude concurrent lifecycle work and out-of-band changes during observation.
"""

import json
import os
import platform
import re
import stat


# The pinned operator v1.42.0 DefaultCNIDirectories uses this Linux path for
# RKE2; the bundled Calico Installation does not override it. See provenance docs.
CNI_DIRECTORY = "/etc/cni/net.d"
PATHS = {
    "Node": "/api/v1/nodes", "Service": "/api/v1/services", "Pod": "/api/v1/pods",
    "Deployment": "/apis/apps/v1/deployments", "DaemonSet": "/apis/apps/v1/daemonsets",
    "HelmChart": "/apis/helm.cattle.io/v1/helmcharts",
    "HelmChartConfig": "/apis/helm.cattle.io/v1/helmchartconfigs",
    "Addon": "/apis/k3s.cattle.io/v1/addons", "Job": "/apis/batch/v1/jobs",
    "CustomResourceDefinition": "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
    "IngressClass": "/apis/networking.k8s.io/v1/ingressclasses",
    "ServiceCIDR": "/apis/networking.k8s.io/v1/servicecidrs",
}
CRD_VERSIONS = {"crd.projectcalico.org": "v1", "operator.tigera.io": "v1",
                "policy.networking.k8s.io": "v1alpha2"}


def _dns_name(value):
    return (isinstance(value, str) and 0 < len(value) <= 253
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in value.split(".")))


def _bounded(io, result):
    io.require(len(json.dumps(result, separators=(",", ":")).encode()) <= io.MAX_OUTPUT,
               "observation-too-large")


def _platform(io):
    # Rocky's /etc/os-release is a symlink. Read its protected vendor file directly.
    data = io.read("/usr/lib/os-release")
    io.require(len(data) <= 65536, "os-release-too-large")
    values = {}
    for line in data.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if key not in ("ID", "VERSION_ID"):
            continue
        io.require(separator and key not in values, "invalid-os-release")
        # Only these two literal fields matter; unrelated text and comments are
        # not shell syntax. Never evaluate expansions or concatenate quotes.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        pattern = r"[a-z0-9][a-z0-9._-]*" if key == "ID" else r"[0-9]{1,6}(?:\.[0-9]{1,6})*"
        io.require(re.fullmatch(pattern, value), "invalid-os-release")
        values[key] = value
    io.require(set(values) == {"ID", "VERSION_ID"}, "invalid-os-release")
    return {"id": values["ID"], "major": int(values["VERSION_ID"].split(".")[0]),
            "arch": platform.machine(), "kernel": platform.release()}


def _cni(io):
    io.require(io.parents(CNI_DIRECTORY + "/entry"), "missing-cni-directory")
    names = []
    with os.scandir(CNI_DIRECTORY) as entries:
        for entry in entries:
            info = os.lstat(entry.path)
            io.require(not stat.S_ISLNK(info.st_mode), "unsafe-cni-file")
            if not entry.name.endswith((".conf", ".conflist", ".json")):
                continue
            io.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
                       and info.st_nlink == 1 and not info.st_mode & 0o022
                       and info.st_size <= io.MAX_FILE, "unsafe-cni-file")
            names.append(entry.name)
            io.require(len(names) <= 64, "too-many-cni-files")
    io.require("10-calico.conflist" in names, "missing-calico-conflist")
    config = json.loads(io.read(CNI_DIRECTORY + "/10-calico.conflist"))
    io.require(isinstance(config, dict), "invalid-cni-config")
    return sorted(names), config


def _listing(io, path, kind):
    items = io.listing(path, kind)
    io.require(len(items) <= 500, "too-many-api-items")
    return items


def observe(io, request):
    """Collect bounded evidence, raising on unsafe, failed or incomplete reads."""
    # In-memory cursor for the caller's allowlisted failure envelope only.
    io.preflight_stage = "request"
    io.require(isinstance(request, dict) and set(request) == {"role", "node"}
               and request["role"] in ("server", "agent") and _dns_name(request["node"]),
               "invalid-observation-request")
    io.preflight_stage = "native-inspection"
    result = io.inspect(request["role"])
    io.preflight_stage = "platform"
    result["platform"] = _platform(io)
    io.preflight_stage = "cni"
    result["cni_files"], result["cni_config"] = _cni(io)
    _bounded(io, result)
    if request["role"] == "agent":
        return result

    io.preflight_stage = "api-namespace"
    namespace = io.raw("/api/v1/namespaces/kube-system")
    io.require(isinstance(namespace, dict) and namespace.get("kind") == "Namespace"
               and namespace.get("apiVersion") == "v1" and isinstance(namespace.get("metadata"), dict)
               and namespace["metadata"].get("name") == "kube-system", "invalid-namespace-object")
    cluster = {"objects": [namespace], "custom_resources": {}}
    result["cluster"] = cluster
    _bounded(io, result)
    for kind, path in PATHS.items():
        io.preflight_stage = "api-" + kind.lower()
        cluster["objects"].extend(_listing(io, path, kind))
        _bounded(io, result)
    io.preflight_stage = "api-networkpolicy"
    cluster["kubernetes_policies"] = _listing(io, "/apis/networking.k8s.io/v1/networkpolicies", "NetworkPolicy")
    _bounded(io, result)

    io.preflight_stage = "api-groups"
    groups = io.raw("/apis")
    io.require(isinstance(groups, dict) and groups.get("kind") == "APIGroupList"
               and groups.get("apiVersion") == "v1" and isinstance(groups.get("groups"), list)
               and len(groups["groups"]) <= 500, "invalid-api-groups")
    io.require(all(isinstance(group, dict) and _dns_name(group.get("name")) for group in groups["groups"]),
               "invalid-api-groups")
    cluster["api_groups"] = [group["name"] for group in groups["groups"]]
    io.require(len(set(cluster["api_groups"])) == len(cluster["api_groups"]), "invalid-api-groups")
    _bounded(io, result)
    io.preflight_stage = "calico-crds"
    crds = []
    for obj in cluster["objects"]:
        if obj["kind"] == "CustomResourceDefinition":
            io.require(isinstance(obj.get("spec"), dict) and _dns_name(obj["spec"].get("group")), "invalid-crd")
            if obj["spec"]["group"] in CRD_VERSIONS:
                crds.append(obj)
    io.require(len(crds) <= 64, "too-many-cni-crds")
    for obj in crds:
        io.preflight_stage = "calico-crds"
        spec, metadata = obj["spec"], obj.get("metadata")
        group, names, versions = spec["group"], spec.get("names"), spec.get("versions")
        io.require(isinstance(names, dict) and isinstance(names.get("plural"), str)
                   and re.fullmatch(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", names["plural"])
                   and isinstance(names.get("kind"), str)
                   and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", names["kind"]), "invalid-crd")
        name = names["plural"] + "." + group
        io.require(isinstance(metadata, dict) and metadata.get("name") == name
                   and name not in cluster["custom_resources"], "invalid-crd")
        io.require(isinstance(versions, list) and all(
            isinstance(item, dict) and isinstance(item.get("name"), str)
            and re.fullmatch(r"v[0-9]+(?:alpha[0-9]+|beta[0-9]+)?", item["name"])
            and type(item.get("served")) is bool for item in versions), "invalid-crd-versions")
        io.require(len({item["name"] for item in versions}) == len(versions)
                   and [item["name"] for item in versions if item["served"]] == [CRD_VERSIONS[group]],
                   "unqualified-served-crd-version")
        io.preflight_stage = "calico-resources"
        cluster["custom_resources"][name] = _listing(
            io, "/apis/" + group + "/" + CRD_VERSIONS[group] + "/" + names["plural"], names["kind"])
        _bounded(io, result)

    # Repeat only the two read-only etcd observations from io.cluster; that
    # collector also reads Helm Secrets, which are outside this preflight.
    etcd = io.KUBECTL + ["-n", "kube-system", "exec", "etcd-" + request["node"], "-c", "etcd", "--", "/usr/local/bin/etcdctl",
                        "--endpoints=https://127.0.0.1:2379", "--dial-timeout=5s", "--command-timeout=10s",
                        "--cacert=/var/lib/rancher/rke2/server/tls/etcd/server-ca.crt",
                        "--cert=/var/lib/rancher/rke2/server/tls/etcd/server-client.crt",
                        "--key=/var/lib/rancher/rke2/server/tls/etcd/server-client.key"]
    io.preflight_stage = "etcd-members"
    cluster["members"] = json.loads(io.call(etcd + ["member", "list", "--write-out=json"]))
    _bounded(io, result)
    io.preflight_stage = "etcd-status"
    cluster["etcd"] = json.loads(io.call(etcd + ["endpoint", "status", "--write-out=json"]))
    _bounded(io, result)
    return result
