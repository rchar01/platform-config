"""Read-only admission for the single reviewed, already installed RKE2 Cilium profile."""

from __future__ import annotations

import base64
import ipaddress
import json
from pathlib import Path
import re
import shlex
import zlib

try:
    from ansible.module_utils import platform_rke2_ingress_none as core
except ImportError:
    import platform_rke2_ingress_none as core


Invalid, need, sha = core.Invalid, core.need, core.sha
NAME = "rke2-cilium"
PROFILE = NAME + "-config"
SOURCE = PROFILE + ".yaml"
PACKAGED = NAME + ".yaml"
SYSTEM = "kube-system"
HELM = "helm.cattle.io/v1"
SOURCE_SHA = "fad9fce4d011189259d7b7bb4b848e5dbc1218a8f640e43e1c8703349cf4836d"
ARCHIVE_SHA = "d90538d9f21c3e8de62aa7f70d269bf1439c07010b749d670a1b5645d71f265d"
# All 18 objects from the authenticated Klipper render, indexed by kind/namespace/name.
RENDER_SHA = "f9446004acacf45f9d4502d81998123730486714ae705fcea272041628c5c7c7"
SET = {
    "global.clusterCIDR": "10.42.0.0/16", "global.clusterCIDRv4": "10.42.0.0/16",
    "global.clusterDNS": "10.43.0.10", "global.clusterDomain": "cluster.local",
    "global.serviceCIDR": "10.43.0.0/16", "global.rke2DataDir": "/var/lib/rancher/rke2",
    "global.systemDefaultIngressClass": "none", "global.prime.enabled": "false",
}
EMPTY = {"global.clusterCIDRv6", "global.systemDefaultRegistry", "global.cattle.systemDefaultRegistry"}
ANNOTATIONS = {
    "helm.cattle.io/chart-url": "https://rke2-charts.rancher.io/assets/rke2-cilium/rke2-cilium-1.19.303.tgz",
    "rke2.cattle.io/inject-cluster-config": "true",
}
CILIUM = re.compile(r"cilium|clustermesh", re.I)
RELATED = re.compile(r"cilium|clustermesh|rke2-(?:calico|canal|flannel|multus)", re.I)
OTHER_CNI = re.compile(r"(?:^|[/_-])(?:calico|canal|flannel|multus|tigera-operator)(?:$|[/_:-])", re.I)


def document(text):
    docs = core.documents(text)
    need(len(docs) == 1 and isinstance(docs[0], dict), "invalid-profile-document")
    return docs[0]


def canonical():
    data = (Path(__file__).resolve().parents[2] / "roles/rke2/files" / SOURCE).read_bytes()
    need(sha(data) == SOURCE_SHA, "unreviewed-profile")
    return data.decode()


def inventory(groups, hostvars):
    servers = groups["rke2_servers"]
    need(len(servers) == len(groups["rke2_agents"]) == 3
         and len(groups["rke2_cluster"]) == len(set(groups["rke2_cluster"])) == 6,
         "six-members-required")
    cohort = core.inventory(groups, hostvars, groups["rke2_cluster"])
    vip = hostvars[servers[0]]["rke2_kube_vip_api_vip"]
    need(str(ipaddress.IPv4Address(vip)) == vip and vip not in {m["address"] for m in cohort},
         "invalid-api-vip")
    for member in cohort:
        var = hostvars[member["host"]]
        need(var.get("rke2_cni") == "cilium" and var.get("rke2_selinux", True) is True
             and var.get("rke2_rpm_arch", "x86_64") == "x86_64" and var.get("rke2_rpm_el_major") == "10"
             and var.get("rke2_kube_vip_enabled") is True and var.get("rke2_kube_vip_api_vip") == vip
             and var.get("rke2_kube_vip_release_name", "kube-vip") == "kube-vip"
             and var.get("rke2_kube_vip_namespace", SYSTEM) == SYSTEM
             and var.get("rke2_kube_vip_env", {"cp_enable": "true"}).get("cp_enable") == "true"
             and type(var.get("rke2_disable_default_registry_endpoint", False)) is bool
             and type(var.get("rke2_audit_enabled", False)) is bool
             and var.get("rke2_disable", []) == [] and set(var.get("rke2_extra_config", {})) <= {"node-label", "node-taint"}
             and var.get("rke2_token_path", "/etc/rancher/rke2/cluster-token") == "/etc/rancher/rke2/cluster-token"
             and var.get("rke2_write_kubeconfig_mode", "0600") == "0600", "unsupported-cilium-intent")
        for key in ("global.clusterCIDR", "global.serviceCIDR"):
            subnet = ipaddress.IPv4Network(SET[key])
            need(all(ipaddress.IPv4Address(value) not in subnet for value in (vip, member["address"])),
                 "cluster-range-overlap")
        if member["role"] == "server":
            sans = var.get("rke2_tls_sans")
            need(isinstance(sans, list) and vip in sans, "missing-api-vip-san")
    return cohort


def native(obs, member, groups, hostvars):
    role, host = member["role"], member["host"]
    var = hostvars[host]
    platform = obs["platform"]
    need(platform["id"] == "rocky" and platform["major"] == 10 and platform["arch"] == "x86_64"
         and re.match(r"^rke2 version " + re.escape(core.VERSION) + r"(?: |\n)", obs["version"]),
         "unsupported-installed-release")
    unit = obs["service"]
    need(unit["LoadState"] == "loaded" and unit["ActiveState"] == "active" and unit["SubState"] == "running"
         and unit["UnitFileState"] == "enabled" and unit["FragmentPath"] == "/usr/lib/systemd/system/rke2-" + role + ".service"
         and unit["DropInPaths"] == "" and unit["User"] in ("", "root")
         and re.findall(r"path=([^ ;]+) ; argv\[\]=([^;]+?) *;", unit["ExecStart"]) == [
             ("/usr/bin/rke2", "/usr/bin/rke2 " + role)]
         and obs["cmdline"] in (["/usr/bin/rke2", role], ["rke2", role], ["/usr/bin/rke2 " + role], ["rke2 " + role])
         and obs["executable"] == "/usr/bin/rke2" and obs["executable_matches_installed"] is True,
         "native-service-drift")
    allowed = {"HOME=/root", "RKE2_SELINUX=true"}
    need(set(obs["rke2_environment"]) <= allowed and all(
        entry in allowed for entry in shlex.split(unit["Environment"]) if entry.startswith(("RKE2_", "K3S_"))
    ), "native-environment-override")
    paths = re.findall(r"([^ ]+) \(ignore_errors=(?:yes|no)\)", unit["EnvironmentFiles"])
    need(re.fullmatch(r"(?:[^ ]+ \(ignore_errors=(?:yes|no)\) *)*", unit["EnvironmentFiles"])
         and set(paths) <= obs["env_files"].keys(), "foreign-environment-file")
    for text in obs["env_files"].values():
        need(text is None or all(not line.strip() or line.lstrip().startswith("#") or line in allowed
                                 or re.fullmatch(r"(?:HTTP_PROXY|HTTPS_PROXY|NO_PROXY)=[^\\]*", line, re.I)
                                 for line in text.splitlines()), "native-environment-override")
    bootstrap = groups["rke2_servers"][0]
    expected = {"node-name": member["node"], "node-ip": member["address"], "selinux": True,
                "token-file": "/etc/rancher/rke2/cluster-token", **var.get("rke2_extra_config", {})}
    if host != bootstrap:
        address = var.get("rke2_bootstrap_host_address", hostvars[bootstrap].get("ansible_host", bootstrap))
        expected["server"] = var.get("rke2_server_url", "https://" + address + ":9345")
        need(re.fullmatch(r"https://[A-Za-z0-9.-]+:9345", expected["server"]), "unsupported-join-endpoint")
    if var.get("rke2_disable_default_registry_endpoint", False):
        expected["disable-default-registry-endpoint"] = True
    if role == "server":
        expected.update({"advertise-address": member["address"], "write-kubeconfig-mode": "0600",
                         "cni": "cilium", "ingress-controller": "none", "tls-san": var["rke2_tls_sans"]})
        if var.get("rke2_audit_enabled", False):
            expected["audit-policy-file"] = "/etc/rancher/rke2/audit-policy.yaml"
    need(sha(document(obs["config"])) == sha(expected), "native-config-drift")
    need(obs["cni_files"] == ["05-cilium.conflist"] and sha(obs["cni_config"]) == sha({
        "cniVersion": "0.3.1", "name": "portmap", "plugins": [
            {"type": "cilium-cni", "enable-debug": False, "log-file": "/var/run/cilium/cilium-cni.log"},
            {"type": "portmap", "capabilities": {"portMappings": True}},
        ],
    }), "local-cni-drift")


def get(objects, kind, name, namespace=SYSTEM):
    obj = objects.get("/".join((kind, namespace, name)))
    need(obj is not None, "missing-profile-object")
    meta = obj["metadata"]
    need(isinstance(meta.get("uid"), str) and meta["uid"] and not meta.get("deletionTimestamp"),
         "missing-or-deleting-profile-object")
    return obj


def addon(objects, name, content, obj):
    owner = get(objects, "Addon", name)
    need(owner["apiVersion"] == "k3s.cattle.io/v1" and not owner["metadata"].get("ownerReferences")
         and owner["spec"] == {"source": core.BASE + name + ".yaml", "checksum": sha(content)},
         "addon-source-drift")
    meta = obj["metadata"]
    core.addon_owned(obj, owner)
    refs = meta.get("ownerReferences", [])
    annotations = meta.get("annotations", {})
    if refs:
        need(len(refs) == 1 and refs[0]["apiVersion"] == owner["apiVersion"] and refs[0]["kind"] == "Addon"
             and refs[0]["uid"] == owner["metadata"]["uid"] and refs[0]["name"] == name, "foreign-addon-owner")
    if any(key.startswith("objectset.rio.cattle.io/owner-") for key in annotations):
        need(annotations.get("objectset.rio.cattle.io/owner-gvk") == "k3s.cattle.io/v1, Kind=Addon"
             and annotations.get("objectset.rio.cattle.io/owner-name") == name
             and annotations.get("objectset.rio.cattle.io/owner-namespace") == SYSTEM, "foreign-addon-owner")
    expected_manager = "helm-controller" if obj["kind"] == "HelmChart" else None
    need(obj["apiVersion"] == HELM and "helmcharts.helm.cattle.io/unmanaged" not in annotations
         and annotations.get("helmcharts.cattle.io/managed-by") == expected_manager
         and not any(k.startswith("meta.helm.sh/") for k in annotations), "foreign-chart-owner")
    return owner["metadata"]["uid"]


def packaged(content, live):
    source = document(content)
    need(set(source) == {"apiVersion", "kind", "metadata", "spec"} and source["apiVersion"] == HELM
         and source["kind"] == "HelmChart" and source["metadata"] == {
             "name": NAME, "namespace": SYSTEM, "annotations": ANNOTATIONS}
         and core.subset(ANNOTATIONS, live["metadata"]["annotations"]), "foreign-packaged-chart")
    spec = source["spec"]
    need(set(spec) == {"bootstrap", "takeOwnership", "chartContent", "set"}
         and spec["bootstrap"] is True and spec["takeOwnership"] is False, "packaged-chart-drift")
    archive = base64.b64decode(spec["chartContent"], validate=True)
    need(base64.b64encode(archive).decode() == spec["chartContent"] and sha(archive) == ARCHIVE_SHA,
         "packaged-archive-drift")
    values = spec["set"]
    # RKE2 only injects missing keys whose desired value differs from "".
    need(values == {**SET, **{key: "" for key in EMPTY if key in values}}, "injected-globals-drift")
    defaults = {"takeOwnership": False, "driver": "secret", "failurePolicy": "reinstall"}
    need(sha({**defaults, **live["spec"]}) == sha({**defaults, **spec}), "live-chart-drift")
    status = live["status"]
    need(status["jobName"] == "helm-install-" + NAME and not any(
        condition["type"] == "Failed" and condition["status"] == "True" for condition in status.get("conditions", [])
    ), "chart-not-installed")
    return values


def sources(obs, objects, bootstrap, *, installed):
    """Compare the published customization, before or after packaged chart creation."""
    files = obs["manifests"]
    data = canonical()
    # Before installation, Calico sources and their temporary .skip guards
    # remain subject to the separate retirement procedure.
    related = RELATED if installed else CILIUM
    need((SOURCE in files) == bootstrap and (not bootstrap or files[SOURCE] == data), "profile-source-drift")
    need((PACKAGED in files) == installed, "unexpected-chart-stage")
    for path, text in files.items():
        if path in (SOURCE, PACKAGED):
            continue
        need(text != data and not related.search(path), "competing-manifest-path")
        if path.lower().endswith((".yaml", ".yml", ".json")):
            for obj in core.documents(text):
                need(isinstance(obj, dict) and not related.search(json.dumps(obj)), "competing-manifest")
    accepted = {"Addon/kube-system/" + PROFILE, "HelmChartConfig/kube-system/" + NAME}
    if installed:
        accepted.update({"Addon/kube-system/" + NAME, "HelmChart/kube-system/" + NAME})
    else:
        need(obs["cluster"]["storage"] == obs["cluster"]["releases"] == [], "premature-cilium-release")
    for key, obj in objects.items():
        if obj["kind"] in ("Addon", "HelmChart", "HelmChartConfig") and key not in accepted:
            need(not related.search(json.dumps(core.normalize(obj))), "competing-chart-source")
        if not installed and obj["kind"] in (
                "Job", "Pod", "DaemonSet", "Deployment", "ReplicaSet", "StatefulSet", "Secret", "ConfigMap"):
            need(not related.search(json.dumps(obj)), "premature-cilium-install")
    hcc = get(objects, "HelmChartConfig", NAME)
    uid = addon(objects, PROFILE, data, hcc)
    need(hcc["spec"] == document(data)["spec"], "customization-spec-drift")
    return {"schema": 1, "cluster_uid": get(objects, "Namespace", SYSTEM, "")["metadata"]["uid"],
            "source_sha256": SOURCE_SHA, "addon_uid": uid, "helmchartconfig_uid": hcc["metadata"]["uid"]}


def manifest(text):
    objects = core.index({"objects": core.documents(text)})
    need(sha(objects) == RENDER_SHA, "release-manifest-drift")
    return objects


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "ambiguous-helm-release")
    return result


def release(snapshot, values):
    secrets = snapshot["releases"]
    names = [obj["metadata"]["name"] for obj in secrets]
    need(0 < len(names) <= 64 and len(names) == len(set(names)) and sorted(names) == snapshot["storage"],
         "incomplete-release-history")
    current = None
    for secret in secrets:
        meta = secret["metadata"]
        labels = meta["labels"]
        version = int(labels["version"])
        need(meta["namespace"] == SYSTEM and meta["uid"] and not meta.get("deletionTimestamp")
             and secret["type"] == "helm.sh/release.v1" and labels["owner"] == "helm" and labels["name"] == NAME
             and labels["version"] == str(version) and version > 0
             and meta["name"] == "sh.helm.release.v1." + NAME + ".v" + str(version), "foreign-helm-storage")
        if labels["status"] == "deployed":
            need(current is None, "multiple-deployed-revisions")
            current = secret
        else:
            need(labels["status"] in ("superseded", "failed"), "unfinished-helm-operation")
    need(current is not None and int(current["metadata"]["labels"]["version"]) == max(
        int(item["metadata"]["labels"]["version"]) for item in secrets), "stale-helm-release")
    compressed = base64.b64decode(base64.b64decode(current["data"]["release"], validate=True), validate=True)
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    decoded = decoder.decompress(compressed, 16 * 1024 * 1024 + 1)
    need(decoder.eof and not decoder.unused_data and len(decoded) <= 16 * 1024 * 1024, "invalid-helm-release")
    deployed = json.loads(decoded, object_pairs_hook=unique)
    need(deployed["name"] == NAME and deployed["namespace"] == SYSTEM and deployed["info"]["status"] == "deployed"
         and type(deployed["version"]) is int and str(deployed["version"]) == current["metadata"]["labels"]["version"]
         and core.subset({"name": NAME, "version": "1.19.303", "appVersion": "1.19.3"}, deployed["chart"]["metadata"])
         and not deployed.get("hooks"), "unsupported-helm-release")
    config = document(document(canonical())["spec"]["valuesContent"])
    for path, value in values.items():
        parent = config
        keys = path.split(".")
        for key in keys[:-1]:
            parent = parent.setdefault(key, {})
        parent[keys[-1]] = False if path == "global.prime.enabled" else value
    need(sha(deployed["config"]) == sha(config), "release-values-drift")
    return manifest(deployed["manifest"]), sha([current["metadata"]["uid"], sha(decoded)])


def ready(pod):
    status = pod["status"]
    need(pod["spec"].get("hostNetwork") is True and not pod["metadata"].get("deletionTimestamp")
         and status["phase"] == "Running" and [c["status"] for c in status["conditions"] if c["type"] == "Ready"] == ["True"],
         "network-pod-unready")


def network(objects, cohort, vip):
    need(sum(obj["kind"] == "Node" for obj in objects.values()) == 6, "unexpected-node-count")
    cidrs = {}
    for member in cohort:
        name = member["node"]
        node = get(objects, "Node", name, "")
        status = node["status"]
        cidr = ipaddress.IPv4Network(node["spec"]["podCIDR"])
        need(cidr.prefixlen == 24 and cidr.subnet_of(ipaddress.IPv4Network(SET["global.clusterCIDR"]))
             and node["spec"]["podCIDRs"] == [str(cidr)] and str(cidr) not in cidrs.values()
             and status["nodeInfo"]["architecture"] == "amd64" and status["nodeInfo"]["kubeletVersion"] == core.VERSION
             and [a["address"] for a in status["addresses"] if a["type"] == "InternalIP"] == [member["address"]]
             and [c["status"] for c in status["conditions"] if c["type"] == "Ready"] == ["True"]
             and not any(k.startswith("config.cilium.io") for field in ("labels", "annotations")
                         for k in node["metadata"].get(field, {})),
             "node-network-drift")
        cidrs[name] = str(cidr)
        proxy = get(objects, "Pod", "kube-proxy-" + name)
        ready(proxy)
        need(proxy["spec"]["nodeName"] == name and [c["name"] for c in proxy["spec"]["containers"]] == ["kube-proxy"],
             "kube-proxy-drift")
    need([o["spec"]["cidrs"] for o in objects.values() if o["kind"] == "ServiceCIDR"] == [[SET["global.serviceCIDR"]]]
         and get(objects, "Service", "kubernetes", "default")["spec"]["clusterIPs"] == ["10.43.0.1"]
         and get(objects, "Service", "rke2-coredns-rke2-coredns")["spec"]["clusterIPs"] == [SET["global.clusterDNS"]],
         "service-network-drift")
    values = document(get(objects, "HelmChart", "kube-vip")["spec"]["valuesContent"])
    need(values["config"]["address"] == vip and values["env"]["cp_enable"] == "true", "api-vip-drift")
    daemon = get(objects, "DaemonSet", "kube-vip")
    rollout(daemon, 3)
    vip_container, = daemon["spec"]["template"]["spec"]["containers"]
    need(vip_container["name"] == "kube-vip" and all(
        [e.get("value") for e in vip_container["env"] if e["name"] == key] == [value]
        for key, value in (("vip_address", vip), ("cp_enable", "true"))), "api-vip-workload-drift")
    return cidrs


def rollout(obj, count):
    status = obj["status"]
    fields = ("desiredNumberScheduled", "currentNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable")
    if obj["kind"] == "Deployment":
        need(obj["spec"]["replicas"] == count and obj["spec"].get("paused", False) is False, "operator-scale-drift")
        fields = ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")
    need(type(obj["metadata"]["generation"]) is int and type(status["observedGeneration"]) is int
         and status["observedGeneration"] == obj["metadata"]["generation"]
         and all(type(status[key]) is int and status[key] == count for key in fields)
         and all(status.get(key, 0) == 0 for key in ("numberMisscheduled", "numberUnavailable", "unavailableReplicas")),
         "incomplete-rollout")


def pod_spec(spec, expected, *, running=False):
    need(spec["hostNetwork"] is True and spec["serviceAccountName"] == expected["serviceAccountName"]
         and spec.get("securityContext", {}) == expected.get("securityContext", {})
         and spec.get("automountServiceAccountToken") == expected.get("automountServiceAccountToken")
         and not spec.get("ephemeralContainers") and not spec.get("hostPID") and not spec.get("hostIPC"),
         "pod-profile-drift")
    # The apiserver defaults ConfigMap permissions, HostPath type and the
    # projected ServiceAccount volume. No other volume or mount may be added.
    injected = [v for v in spec["volumes"] if v["name"].startswith("kube-api-access-")]
    if running:
        # Kubernetes 1.35 serviceaccount.TokenVolumeSource, including the 3607s token.
        projection = {"defaultMode": 0o644, "sources": [
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 3607}},
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {
                "apiVersion": "v1", "fieldPath": "metadata.namespace"}}]}},
        ]}
        need(len(injected) == 1 and injected[0] == {"name": injected[0]["name"], "projected": projection},
             "foreign-service-account-volume")
    else:
        need(not injected, "foreign-service-account-volume")
    volumes = [v for v in spec["volumes"] if v not in injected]
    need(len(volumes) == len(expected["volumes"]), "pod-volume-drift")
    for volume, source in zip(volumes, expected["volumes"]):
        desired = dict(source)
        if "configMap" in source and "defaultMode" in volume.get("configMap", {}):
            desired["configMap"] = {"defaultMode": 0o644, **source["configMap"]}
        if "hostPath" in source and "type" in volume.get("hostPath", {}):
            desired["hostPath"] = {"type": "", **source["hostPath"]}
        need(volume == desired, "pod-volume-drift")
    for field in ("containers", "initContainers"):
        actual, wanted = spec.get(field, []), expected.get(field, [])
        need(len(actual) == len(wanted), "unexpected-container")
        for item, original in zip(actual, wanted):
            need(all(item.get(k) == original.get(k) for k in ("name", "image", "command", "args", "env", "envFrom",
                                                              "workingDir", "restartPolicy", "securityContext", "lifecycle")),
                 "container-profile-drift")
            mounts = original["volumeMounts"] + [{"name": v["name"], "readOnly": True,
                                                "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"} for v in injected]
            need(item["volumeMounts"] == mounts, "container-override")


def controller(obj, parent):
    refs = obj["metadata"]["ownerReferences"]
    need(len(refs) == 1 and core.subset({
        "kind": parent["kind"], "apiVersion": "apps/v1", "name": parent["metadata"]["name"],
        "uid": parent["metadata"]["uid"], "controller": True,
    }, refs[0]), "foreign-workload-owner")


def helm_resource(objects, kind, name):
    obj = get(objects, kind, name)
    core.helm_owned(obj, NAME)
    need(not obj["metadata"].get("ownerReferences"), "foreign-release-owner")
    return obj


def workloads(objects, rendered, nodes):
    templates = {}
    for kind, name, count in (("DaemonSet", "cilium", 6), ("Deployment", "cilium-operator", 2)):
        obj = helm_resource(objects, kind, name)
        rollout(obj, count)
        expected = rendered[core.key(obj)]["spec"]
        need(obj["spec"]["selector"] == expected["selector"], "workload-selector-drift")
        templates[name] = expected["template"]["spec"]
        pod_spec(obj["spec"]["template"]["spec"], templates[name])
    running = {node: {} for node in nodes}
    for obj in objects.values():
        meta = obj["metadata"]
        kind, name = obj["kind"], meta["name"]
        if kind not in ("Pod", "DaemonSet", "Deployment", "StatefulSet", "Job"):
            continue
        spec = obj["spec"] if kind == "Pod" else obj["spec"]["template"]["spec"]
        containers = spec.get("containers", []) + spec.get("initContainers", [])
        need(not OTHER_CNI.search(name) and not any(OTHER_CNI.search(c["image"]) for c in containers),
             "competing-network-workload")
        if not (RELATED.search(name) or any(RELATED.search(c["image"]) for c in containers)
                or meta.get("labels", {}).get("k8s-app") in templates):
            continue
        need(meta.get("namespace") == SYSTEM, "foreign-network-workload")
        if (kind, name) in (("DaemonSet", "cilium"), ("Deployment", "cilium-operator")):
            continue
        if name == "helm-install-" + NAME and kind == "Job":
            refs = meta["ownerReferences"]
            owner = {"apiVersion": HELM, "kind": "HelmChart", "name": NAME,
                     "uid": get(objects, "HelmChart", NAME)["metadata"]["uid"],
                     "controller": False, "blockOwnerDeletion": False}
            need(sha(refs) == sha([owner]) and not meta.get("deletionTimestamp") and obj["status"].get("active", 0) == 0
                 and [c["status"] for c in obj["status"]["conditions"] if c["type"] == "Complete"] == ["True"],
                 "unfinished-or-foreign-installer")
            continue
        if kind == "Pod" and name.startswith("helm-install-" + NAME + "-"):
            job = get(objects, "Job", "helm-install-" + NAME)
            need(obj["status"]["phase"] == "Succeeded" and not meta.get("deletionTimestamp") and len(meta["ownerReferences"]) == 1
                 and core.subset({"apiVersion": "batch/v1", "kind": "Job", "name": job["metadata"]["name"], "controller": True,
                                  "uid": job["metadata"]["uid"]}, meta["ownerReferences"][0]), "foreign-installer-pod")
            continue
        need(kind == "Pod" and name.startswith("cilium-"), "unexpected-network-workload")
        ready(obj)
        node = spec["nodeName"]
        operator = name.startswith("cilium-operator-")
        parent = get(objects, "Deployment", "cilium-operator") if operator else get(objects, "DaemonSet", "cilium")
        if operator:
            rs = get(objects, "ReplicaSet", meta["ownerReferences"][0]["name"])
            controller(rs, parent)
            parent = rs
        controller(obj, parent)
        pod_spec(spec, templates["cilium-operator" if operator else "cilium"], running=True)
        for field, status_field in (("containers", "containerStatuses"), ("initContainers", "initContainerStatuses")):
            statuses = obj["status"].get(status_field, [])
            by_name = {s["name"]: s for s in statuses}
            need(len(by_name) == len(statuses) == len(spec.get(field, [])), "incomplete-container-status")
            for container in spec.get(field, []):
                key = container["name"]
                status = by_name[key]
                image, digest = container["image"].split("@")
                ref = image.rsplit(":", 1)[0] + "@" + digest
                need(status["imageID"] == ref, "runtime-image-drift")
                if field == "initContainers":
                    need(status["state"]["terminated"]["exitCode"] == 0, "init-container-failed")
                else:
                    need(node in running and key not in running[node] and status["ready"] is True
                         and "running" in status["state"] and re.fullmatch(r"containerd://[a-f0-9]{64}", status["containerID"]),
                         "missing-or-duplicate-container")
                    running[node][key] = [meta["uid"], status["containerID"].removeprefix("containerd://"), ref]
    need(all("cilium-agent" in items for items in running.values())
         and sum("cilium-operator" in items for items in running.values()) == 2, "incomplete-network-pods")
    return {node: sha(items) for node, items in running.items()}


def agent(obs):
    health = obs["health"]
    config = obs["agent"]["status"]
    need(health["cilium"]["state"] == health["kubernetes"]["state"] == "Ok"
         and health["routing"]["inter-host-routing-mode"] == "Tunnel" and health["routing"]["tunnel-protocol"] == "vxlan"
         and health["kube-proxy-replacement"]["mode"] == "False"
         and ("cluster-mesh" not in health or health["cluster-mesh"]["clusters"] in (None, [])), "unhealthy-or-meshed-agent")
    need(config["ipam-mode"] == "kubernetes" and config["realized"]["policy-enforcement"] == "default"
         and config["realized"]["options"]["PolicyAuditMode"] == "Disabled"
         and core.subset({"EnableIPv4": True, "EnableIPv6": False, "IPAM": "kubernetes",
                           "K8sRequireIPv4PodCIDR": True, "EnableK8sNetworkPolicy": True, "EnablePolicy": "default",
                          "PolicyCIDRMatchMode": ["nodes"], "PolicyAuditMode": False, "RoutingMode": "tunnel",
                          "ConfigDir": "/tmp/cilium/config-map", "ConfigFile": ""}, config["daemonConfigurationMap"]),
         "active-agent-drift")
    return sha(obs["runtime"]), sha(obs["resolved"])


def observation(obs, member, groups, hostvars, cohort):
    native(obs, member, groups, hostvars)
    host = member["host"]
    bootstrap = host == groups["rke2_servers"][0]
    need((obs["handoff"] is not None) == bootstrap, "missing-or-foreign-handoff")
    runtime, resolved = agent(obs)
    result = {"host": host, "runtime": runtime, "resolved": resolved}
    if member["role"] == "agent":
        return result
    need(obs["api_ready"] is True, "local-api-unavailable")
    snapshot = obs["cluster"]
    objects = core.index(snapshot)
    binding = sources(obs, objects, bootstrap, installed=True)
    if bootstrap:
        need(sha(obs["handoff"]) == sha(dict(binding, bootstrap=host)), "handoff-drift")
    live = get(objects, "HelmChart", NAME)
    addon(objects, NAME, obs["manifests"][PACKAGED], live)
    values = packaged(obs["manifests"][PACKAGED], live)
    rendered, revision = release(snapshot, values)
    config = helm_resource(objects, "ConfigMap", "cilium-config")
    need(config["data"] == rendered[core.key(config)]["data"] and not config.get("binaryData")
         and snapshot["mesh"] is False and snapshot["node_configs"] == [], "effective-config-drift")
    nodes = network(objects, cohort, hostvars[host]["rke2_kube_vip_api_vip"])
    expected = workloads(objects, rendered, nodes)
    identities = {key: obj["metadata"]["uid"] for key, obj in objects.items() if (
        obj["kind"] in ("Node", "ServiceCIDR") or RELATED.search(obj["metadata"]["name"])
        or key in ("Service/default/kubernetes", "Service/kube-system/rke2-coredns-rke2-coredns",
                   "HelmChart/kube-system/kube-vip", "DaemonSet/kube-system/kube-vip")
        or key.startswith("Pod/kube-system/kube-proxy-"))}
    result.update(api=sha([binding, identities, nodes, revision, sha(obs["manifests"][PACKAGED])]),
                  expected=expected, config=sha(config["data"]))
    return result


def verify(results, cohort):
    need(len(results) == 6 and all(item.get("observed") is True for item in results), "incomplete-profile-evidence")
    by_host = {item["evidence"]["host"]: item["evidence"] for item in results}
    need(set(by_host) == {m["host"] for m in cohort}, "incomplete-profile-cohort")
    servers = [by_host[m["host"]] for m in cohort if m["role"] == "server"]
    need(len(servers) == 3 and all(all(s[key] == servers[0][key] for key in ("api", "expected", "config"))
                                   for s in servers), "disagreeing-server-apis")
    for member in cohort:
        local = by_host[member["host"]]
        need(local["runtime"] == servers[0]["expected"][member["node"]] and local["resolved"] == servers[0]["config"],
             "runtime-or-resolved-config-drift")
