"""Read-only Calico predecessor evidence; never authorizes a CNI migration."""

from __future__ import annotations

import base64
import copy
import ipaddress
import re
import shlex

try:
    from ansible.module_utils import platform_rke2_ingress_none as core
except ImportError:
    import platform_rke2_ingress_none as core


Invalid, need = core.Invalid, core.need
VERSION = core.VERSION
CALICO_VERSION = "v3.32.0"
CHART_VERSION = "v3.32.003"
# Released linux/amd64 runtime layer, independently digest-verified; see docs.
CHARTS = {
    "rke2-calico": "6ca1befae58b0c72284099a1f6cb554e32dc06c4563513308e5b864cea00139b",
    "rke2-calico-crd": "6ae47951f97230e4b01e263e80b22bfb63b7f402f8aea571b510f3207d0fdfd0",
}
CALICO = "crd.projectcalico.org"
OPERATOR = "operator.tigera.io"
POLICY = "policy.networking.k8s.io"
RESOURCE_KINDS = {
    CALICO: ("BGPConfiguration BGPFilter BGPPeer BlockAffinity CalicoNodeStatus ClusterInformation "
             "FelixConfiguration GlobalNetworkPolicy GlobalNetworkSet HostEndpoint IPAMBlock IPAMConfig "
             "IPAMHandle IPPool IPReservation KubeControllersConfiguration NetworkPolicy NetworkSet "
             "StagedGlobalNetworkPolicy StagedKubernetesNetworkPolicy StagedNetworkPolicy Tier").split(),
    OPERATOR: ("APIServer GatewayAPI Goldmane ImageSet Installation Istio ManagementClusterConnection "
               "TigeraStatus Whisker").split(),
    POLICY: ["ClusterNetworkPolicy"],
}
NAMESPACED = {"NetworkPolicy", "NetworkSet", "StagedKubernetesNetworkPolicy", "StagedNetworkPolicy"}


def plural(kind):
    if kind.endswith("Status"):
        return kind.lower() + "es"
    return kind.lower()[:-1] + "ies" if kind.endswith("y") else kind.lower() + "s"


CRDS = {plural(kind) + "." + group: (group, kind, "Namespaced" if kind in NAMESPACED else "Cluster")
        for group, kinds in RESOURCE_KINDS.items() for kind in kinds}
REVIEW_KINDS = {
    "BGPConfiguration", "BGPFilter", "BGPPeer", "GlobalNetworkPolicy", "GlobalNetworkSet",
    "HostEndpoint", "IPReservation", "NetworkPolicy", "NetworkSet", "StagedGlobalNetworkPolicy",
    "StagedKubernetesNetworkPolicy", "StagedNetworkPolicy", "ClusterNetworkPolicy",
    "APIServer", "GatewayAPI", "Goldmane", "ImageSet", "Istio", "ManagementClusterConnection", "Whisker",
}
# Fixed disclosure vocabulary, not a schema or a list of permitted settings.
BGP_REVIEW_FIELDS = (
    "asNumber", "communities", "logSeverityScreen", "nodeToNodeMeshEnabled", "prefixAdvertisements",
    "programClusterRoutes", "serviceClusterIPs", "serviceExternalIPs", "serviceLoadBalancerAggregation", "serviceLoadBalancerIPs",
)
# All top-level spec defaults in the pinned rke2-calico-crd archive above.
BGP_CRD = "bgpconfigurations." + CALICO
BGP_PACKAGED_DEFAULTS = {"logSeverityScreen": "Info", "serviceLoadBalancerAggregation": "Enabled"}


def network(config):
    result = {}
    for key, default in (("cluster-cidr", "10.42.0.0/16"), ("service-cidr", "10.43.0.0/16")):
        value = config.get(key, default)
        need(isinstance(value, str), "unsupported-network-profile")
        try:
            parsed = ipaddress.IPv4Network(value, strict=True)
        except ValueError:
            raise Invalid("unsupported-network-profile") from None
        need(str(parsed) == value, "noncanonical-network")
        result[key] = value
    pod, service = (ipaddress.IPv4Network(result[key]) for key in ("cluster-cidr", "service-cidr"))
    need(not pod.overlaps(service), "overlapping-cluster-ranges")
    dns = config.get("cluster-dns", "10.43.0.10")
    need(isinstance(dns, str) and ipaddress.IPv4Address(dns) in service, "invalid-cluster-dns")
    need(config.get("disable-kube-proxy", False) is False, "kube-proxy-must-be-retained")
    result["cluster-dns"] = dns
    return result


def inventory(groups, hostvars, selected, defaults):
    cohort = core.inventory(groups, hostvars, selected)
    expected = []
    for member in cohort:
        var = hostvars[member["host"]]
        need(var.get("rke2_cni", defaults["rke2_cni"]) == "calico", "calico-predecessor-required")
        extra = var.get("rke2_extra_config", {})
        need(not any(key.endswith("+") for key in extra), "append-config-requires-review")
        need(not any("calico" in item or "cilium" in item or "kube-proxy" in item
                     for item in var.get("rke2_disable", [])), "competing-network-disable")
        expected.append(network(extra))
    need(all(value == expected[0] for value in expected), "incoherent-network-inventory")
    need(all(not any(ipaddress.IPv4Address(member["address"]) in ipaddress.IPv4Network(expected[0][key])
                     for key in ("cluster-cidr", "service-cidr")) for member in cohort), "node-cluster-range-overlap")
    return cohort, expected[0]


def document(text):
    docs = core.documents(text)
    need(len(docs) == 1 and isinstance(docs[0], dict), "invalid-preflight-document")
    return docs[0]


def local(obs, member, cohort, expected):
    config = document(obs["config"])
    need(re.match(r"^rke2 version " + re.escape(VERSION) + r"(?: |\n)", obs["version"]), "binary-version-drift")
    platform = obs["platform"]
    need(platform.get("id") == "rocky" and type(platform.get("major")) is int and platform["major"] == 10
         and platform.get("arch") == "x86_64" and isinstance(platform.get("kernel"), str)
         and re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", platform["kernel"]), "unsupported-node-platform")
    role = member["role"]
    service = obs["service"]
    need(service.get("LoadState") == "loaded" and service.get("ActiveState") == "active"
         and service.get("SubState") == "running" and service.get("UnitFileState") == "enabled"
         and service.get("FragmentPath") == "/usr/lib/systemd/system/rke2-" + role + ".service"
         and service.get("DropInPaths") == "" and service.get("User") in ("", "root"), "node-service-unhealthy")
    starts = re.findall(r"path=([^ ;]+) ; argv\[\]=([^;]+) ;", service.get("ExecStart", ""))
    need(starts in ([("/usr/bin/rke2", "/usr/bin/rke2 " + role)],
                    [("/usr/bin/rke2", "/usr/bin/rke2 " + role + " ")]), "service-command-drift")
    need(obs.get("cmdline") in (["/usr/bin/rke2", role], ["rke2", role], ["/usr/bin/rke2 " + role], ["rke2 " + role])
         and obs.get("executable") == "/usr/bin/rke2" and obs.get("executable_matches_installed") is True,
         "running-executable-drift")
    permitted = {"HOME=/root"} | ({"RKE2_SELINUX=true"} if config.get("selinux") is True else set())
    need(all(value in permitted for value in shlex.split(service.get("Environment", ""))
             if value.startswith(("RKE2_", "K3S_")))
         and all(value in permitted for value in obs.get("rke2_environment", [])), "process-environment-override")
    paths = re.findall(r"([^ ]+) \(ignore_errors=(?:yes|no)\)", service.get("EnvironmentFiles", ""))
    need(all(path in obs["env_files"] for path in paths)
         and (not service.get("EnvironmentFiles") or paths), "environment-source-drift")
    for text in obs["env_files"].values():
        need(text is None or all(not line.strip() or line.lstrip().startswith("#") or line in permitted
             or re.match(r"^(?:HTTP_PROXY|HTTPS_PROXY|NO_PROXY|http_proxy|https_proxy|no_proxy)=", line)
             for line in text.splitlines()), "environment-file-override")
    need(config.get("node-name") == member["node"] and config.get("node-ip") == member["address"], "native-node-identity-drift")
    need(config.get("data-dir", "/var/lib/rancher/rke2") == "/var/lib/rancher/rke2"
         and not any(key.endswith("+") for key in config), "native-config-override")
    need(network(config) == expected, "native-network-inventory-drift")
    need(not any("calico" in item or "cilium" in item or "kube-proxy" in item for item in config.get("disable", [])),
         "native-network-disable")
    record = obs.get("record")
    if role == "server":
        need(config.get("cni") == "calico" and config.get("ingress-controller") == "none", "predecessor-selector-drift")
        need(record is None or (record.get("stage") == "complete" and record.get("host") == member["host"]
                               and record.get("cohort") == cohort), "unfinished-or-foreign-ingress-record")
    else:
        need("cni" not in config and record is None, "agent-selector-or-record-drift")
    plugins = obs["cni_config"].get("plugins")
    need(obs["cni_files"] == ["10-calico.conflist"] and isinstance(plugins, list) and 1 <= len(plugins) <= 3,
         "competing-local-cni")
    types = [plugin["type"] for plugin in plugins]
    need(types[0] == "calico" and len(set(types)) == len(types) and set(types) <= {"calico", "portmap", "bandwidth"}
         and plugins[0].get("ipam", {}).get("type") == "calico-ipam", "unsupported-local-ipam")
    return {"service": {"ActiveState": "active"}, "platform": {key: platform[key] for key in ("id", "major", "arch", "kernel")},
            "ingress_record": "complete-observed" if record else "absent", "api_ready": obs.get("api_ready", False)}


def get(objects, kind, name, namespace=""):
    obj = objects.get("/".join((kind, namespace, name)))
    need(isinstance(obj, dict) and isinstance(obj.get("metadata", {}).get("uid"), str)
         and obj["metadata"]["uid"] and not obj["metadata"].get("deletionTimestamp"), "missing-or-deleting-predecessor-object")
    return obj


def chart_spec(obj):
    spec = copy.deepcopy(obj["spec"])
    for key, default in {"driver": "secret", "failurePolicy": "reinstall", "createNamespace": False,
                         "takeOwnership": False, "helmVersion": "v3", "targetNamespace": "kube-system"}.items():
        spec.setdefault(key, default)
    return spec


def charts(obs, objects, expected):
    blockers = []
    competing = {"rke2-cilium", "rke2-canal", "rke2-flannel", "rke2-multus"}
    sources = competing | {name + "-config" for name in competing}
    workloads = competing | {"cilium", "cilium-operator", "cilium-envoy", "kube-flannel-ds"}
    if any(name + ".yaml" in obs["manifests"] for name in sources) or any(
        (obj["metadata"].get("namespace") == "kube-system" and (
            obj["kind"] in ("HelmChart", "HelmChartConfig", "Addon") and obj["metadata"]["name"] in sources
            or obj["kind"] in ("Deployment", "DaemonSet") and obj["metadata"]["name"] in workloads
            or obj["kind"] == "Job" and obj["metadata"]["name"] in {
                "helm-" + action + "-" + name for name in competing for action in ("install", "delete")}))
        or obj["kind"] == "CustomResourceDefinition" and obj["spec"].get("group") == "cilium.io"
        for obj in objects.values()
    ):
        blockers.append("competing-cni-artifacts-require-review")
    for name, digest in CHARTS.items():
        source = document(obs["manifests"][name + ".yaml"])
        live = get(objects, "HelmChart", name, "kube-system")
        need(source.get("apiVersion") == "helm.cattle.io/v1" and source.get("kind") == "HelmChart"
             and source.get("metadata", {}).get("name") == name
             and source["metadata"].get("namespace") == "kube-system", "foreign-calico-chart-source")
        spec = chart_spec(live)
        need(core.sha(spec) == core.sha(chart_spec(source)) and spec.get("bootstrap") is True and spec["takeOwnership"] is False
             and spec["driver"] == "secret" and spec["helmVersion"] == "v3" and spec["targetNamespace"] == "kube-system"
             and not any(spec.get(key) for key in ("chart", "repo", "valuesSecrets", "valuesContent"))
             and "helmcharts.helm.cattle.io/unmanaged" not in live["metadata"].get("annotations", {}), "calico-chart-spec-drift")
        content = spec.get("chartContent")
        need(isinstance(content, str) and len(content) <= 4 * 1024 * 1024, "invalid-calico-chart-content")
        archive = base64.b64decode(content, validate=True)
        need(base64.b64encode(archive).decode() == content and core.sha(archive) == digest, "calico-chart-archive-drift")
        values = spec.get("set", {})
        need(values.get("global.clusterCIDRv4") == expected["cluster-cidr"]
             and values.get("global.clusterCIDR") == expected["cluster-cidr"]
             and values.get("global.serviceCIDR") == expected["service-cidr"]
             and values.get("global.clusterDNS") == expected["cluster-dns"]
             and values.get("global.rke2DataDir") == "/var/lib/rancher/rke2"
             and values.get("global.systemDefaultIngressClass") == "none"
             and values.get("global.clusterCIDRv6", "") == "", "calico-chart-network-drift")
        addon = get(objects, "Addon", name, "kube-system")
        core.addon_owned(live, addon)
        need(addon.get("spec", {}).get("source") == core.BASE + name + ".yaml", "foreign-calico-addon-source")
        status = live.get("status", {})
        need(status.get("jobName") == "helm-install-" + name
             and not any(item.get("type") == "Failed" and item.get("status") == "True"
                         for item in status.get("conditions", [])), "calico-helm-transition")
        job = get(objects, "Job", status["jobName"], "kube-system")
        refs = job["metadata"].get("ownerReferences")
        need(isinstance(refs, list) and len(refs) == 1 and isinstance(refs[0], dict), "foreign-calico-install-job")
        ref = refs[0]
        # Pinned K3s configures Helm-controller with WithSetOwnerReference(false,
        # false). Wrangler emits both flags explicitly; UID still binds ownership.
        need(set(ref) == {"apiVersion", "kind", "name", "uid", "controller", "blockOwnerDeletion"}
             and ref["apiVersion"] == "helm.cattle.io/v1" and ref["kind"] == "HelmChart"
             and ref["name"] == name and ref["uid"] == live["metadata"]["uid"]
             and ref["controller"] is False and ref["blockOwnerDeletion"] is False, "foreign-calico-install-job")
        conditions = job.get("status", {}).get("conditions", [])
        need([item.get("status") for item in conditions if item.get("type") == "Complete"] == ["True"]
             and not any(item.get("type") == "Failed" and item.get("status") == "True" for item in conditions)
             and job["status"].get("active", 0) == 0, "calico-install-job-incomplete")
        if "HelmChartConfig/kube-system/" + name in objects:
            blockers.append("calico-helm-customization-requires-review")
    return blockers


def custom_resources(snapshot, objects):
    resources = snapshot["custom_resources"]
    need(set(resources) == set(CRDS) and "projectcalico.org" not in snapshot["api_groups"], "unqualified-calico-api-set")
    for name, (group, kind, scope) in CRDS.items():
        crd = get(objects, "CustomResourceDefinition", name)
        core.helm_owned(crd, "rke2-calico-crd")
        spec = crd["spec"]
        version = "v1alpha2" if group == POLICY else "v1"
        need(spec.get("group") == group and spec.get("scope") == scope
             and spec.get("names", {}).get("kind") == kind
             and spec["names"].get("plural") + "." + group == name
             and len(spec.get("versions", [])) == 1
             and spec["versions"][0].get("name") == version
             and spec["versions"][0].get("served") is True and spec["versions"][0].get("storage") is True,
             "calico-crd-contract-drift")
        need(isinstance(resources[name], list), "incomplete-calico-list")
        identities = set()
        for obj in resources[name]:
            meta = obj["metadata"]
            identity = (meta.get("namespace", ""), meta["name"])
            need(identity not in identities and obj.get("kind") == kind and obj.get("apiVersion") == group + "/" + version
                 and meta.get("uid") and not meta.get("deletionTimestamp") and isinstance(obj.get("spec", {}), dict)
                 and bool(meta.get("namespace")) == (scope == "Namespaced"), "invalid-calico-resource")
            identities.add(identity)
    return resources


def one(resources, group, kind, name):
    matches = [obj for obj in resources[plural(kind) + "." + group] if obj["metadata"]["name"] == name]
    need(len(matches) == 1, "missing-calico-resource")
    return matches[0]


def bgp_packaged_defaults(spec, crd):
    # custom_resources already checked ownership and the sole served/storage v1.
    try:
        root = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
        spec_schema = root["properties"]["spec"]
        properties = spec_schema["properties"]
    except (KeyError, TypeError):
        raise Invalid("invalid-calico-bgp-default-schema") from None
    need(isinstance(properties, dict) and all(isinstance(prop, dict) for prop in properties.values()),
         "invalid-calico-bgp-default-schema")
    defaults = {key: (prop.get("type"), prop["default"]) for key, prop in properties.items() if "default" in prop}

    differences = [key for key, value in BGP_PACKAGED_DEFAULTS.items() if spec.get(key) != value]
    if spec.keys() - BGP_PACKAGED_DEFAULTS.keys():
        differences.append("extra-spec-fields")
    if (root.get("type") != "object" or spec_schema.get("type") != "object" or "default" in root or "default" in spec_schema
            or defaults != {key: ("string", value) for key, value in BGP_PACKAGED_DEFAULTS.items()}):
        differences.append("served-schema-defaults")
    return {"exact_match": not differences, "differences": differences}


def bgp_configuration_review(configs, crd):
    """Describe the validated list; even an empty default retains its presence blocker."""
    if not configs:
        return {"shape": "absent"}
    for obj in configs:
        meta = obj["metadata"]
        need(isinstance(meta["name"], str) and meta["name"] and isinstance(meta["uid"], str)
             and meta.get("namespace", "") == "", "invalid-calico-resource")
    if len(configs) > 1:
        return {"shape": "multiple"}
    obj = configs[0]
    if obj["metadata"]["name"] != "default":
        return {"shape": "non-default-name"}
    if "spec" not in obj:
        return {"shape": "default-spec-omitted"}
    spec = obj["spec"]  # custom_resources already requires a mapping when present.
    if not spec:
        return {"shape": "default-empty-spec"}
    fields = [field for field in BGP_REVIEW_FIELDS if field in spec]
    return {"shape": "default-with-settings", "review_fields": fields, "other_fields_present": len(spec) != len(fields),
            "packaged_defaults": bgp_packaged_defaults(spec, crd)}


def conditions(obj, expected, *, generation=False):
    actual = obj.get("status", {}).get("conditions", [])
    for name, value in expected.items():
        matches = [condition for condition in actual if condition.get("type") == name]
        need(len(matches) == 1 and matches[0].get("status") == value, "calico-operator-not-ready")
        if generation:
            need(type(matches[0].get("observedGeneration")) is int
                 and matches[0]["observedGeneration"] == obj["metadata"]["generation"], "calico-operator-status-stale")


def controllers(objects, resources, cohort):
    installation = one(resources, OPERATOR, "Installation", "default")
    core.helm_owned(installation, "rke2-calico")
    conditions(installation, {"Ready": "True", "Progressing": "False", "Degraded": "False"}, generation=True)
    need(installation["status"].get("variant") == "Calico"
         and installation["status"].get("calicoVersion") == CALICO_VERSION, "calico-version-drift")
    conditions(one(resources, OPERATOR, "TigeraStatus", "calico"),
               {"Available": "True", "Progressing": "False", "Degraded": "False"})
    workloads = [("Deployment", "tigera-operator", "tigera-operator", "tigera-operator", "operator:v1.42.0"),
                 ("Deployment", "calico-typha", "calico-system", "calico-typha", "typha:" + CALICO_VERSION),
                 ("Deployment", "calico-kube-controllers", "calico-system", "calico-kube-controllers", "kube-controllers:" + CALICO_VERSION),
                 ("DaemonSet", "calico-node", "calico-system", "calico-node", "node:" + CALICO_VERSION)]
    for kind, name, namespace, container, image in workloads:
        obj = get(objects, kind, name, namespace)
        if name == "tigera-operator":
            core.helm_owned(obj, "rke2-calico")
        else:
            need(any(ref.get("apiVersion") == "operator.tigera.io/v1" and ref.get("kind") == "Installation"
                     and ref.get("name") == "default" and ref.get("uid") == installation["metadata"]["uid"]
                     and ref.get("controller") is True
                     for ref in obj["metadata"].get("ownerReferences", [])), "foreign-calico-workload")
        images = [item.get("image") for item in obj["spec"]["template"]["spec"]["containers"] if item.get("name") == container]
        need(len(images) == 1 and images[0] in ("rancher/mirrored-calico-" + image,
                                              "docker.io/rancher/mirrored-calico-" + image), "calico-workload-image-drift")
        status = obj.get("status", {})
        need(type(obj["metadata"].get("generation")) is int
             and type(status.get("observedGeneration")) is int
             and status["observedGeneration"] == obj["metadata"]["generation"], "calico-rollout-stale")
        if kind == "DaemonSet":
            need(all(status.get(key) == len(cohort) for key in ("desiredNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable"))
                 and status.get("numberMisscheduled", 0) == 0, "calico-daemonset-unhealthy")
        else:
            desired = obj["spec"].get("replicas", 1)
            need(type(desired) is int and desired > 0 and all(status.get(key) == desired for key in
                 ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")), "calico-deployment-unhealthy")
    return installation


def addressing(objects, resources, installation, cohort, expected):
    pod = ipaddress.IPv4Network(expected["cluster-cidr"])
    service = ipaddress.IPv4Network(expected["service-cidr"])
    service_ranges = [obj for obj in objects.values() if obj["kind"] == "ServiceCIDR"]
    need(len(service_ranges) == 1 and service_ranges[0]["spec"].get("cidrs") == [str(service)], "servicecidr-api-drift")
    node_ranges = {}
    for member in cohort:
        node = get(objects, "Node", member["node"])
        need(node["status"].get("nodeInfo", {}).get("architecture") == "amd64"
             and node["status"]["nodeInfo"].get("kubeletVersion") == VERSION
             and [item["address"] for item in node["status"].get("addresses", []) if item["type"] == "InternalIP"] == [member["address"]],
             "api-node-identity-drift")
        cidr = ipaddress.IPv4Network(node["spec"]["podCIDR"], strict=True)
        need(node["spec"].get("podCIDRs") == [str(cidr)] and cidr.subnet_of(pod)
             and not any(cidr.overlaps(other) for other in node_ranges.values()), "invalid-node-podcidrs")
        node_ranges[member["node"]] = cidr
    computed = installation["status"].get("computed", {})
    need(computed.get("cni", {}).get("type") == "Calico" and computed["cni"].get("ipam", {}).get("type") == "Calico"
         and computed.get("calicoNetwork", {}).get("bgp") == "Disabled"
         and computed["calicoNetwork"].get("linuxDataplane") == "Iptables", "unsupported-calico-network-profile")
    pools = resources["ippools." + CALICO]
    need(len(pools) == 1, "unsupported-calico-pool-set")
    pool = pools[0]["spec"]
    need(pool.get("cidr") == str(pod) and pool.get("vxlanMode") == "Always"
         and pool.get("ipipMode", "Never") == "Never" and pool.get("natOutgoing") is True
         and pool.get("disabled", False) is False and pool.get("nodeSelector") == "all()"
         and pool.get("assignmentMode", "Automatic") == "Automatic"
         and set(pool.get("allowedUses", ["Workload", "Tunnel"])) == {"Workload", "Tunnel"}
         and type(pool.get("blockSize")) is int and pod.prefixlen <= pool["blockSize"] <= 32,
         "unsupported-calico-pool")
    ipam = one(resources, CALICO, "IPAMConfig", "default")["spec"]
    need(ipam.get("strictAffinity") is True and ipam.get("autoAllocateBlocks") is True, "unsupported-calico-ipam")
    blocks, outside = [], 0
    for block in resources["ipamblocks." + CALICO]:
        spec = block["spec"]
        cidr = ipaddress.IPv4Network(spec["cidr"], strict=True)
        owner = spec.get("affinity", "")
        need(owner.startswith("host:") and owner[5:] in node_ranges and cidr.subnet_of(pod)
             and cidr.prefixlen == pool["blockSize"] and not any(cidr.overlaps(other) for other in blocks), "invalid-calico-ipam-block")
        blocks.append(cidr)
        outside += not cidr.subnet_of(node_ranges[owner[5:]])
    need(blocks, "missing-calico-ipam-blocks")
    for obj in objects.values():
        if obj["kind"] == "Service":
            spec = obj["spec"]
            addresses = spec.get("clusterIPs", [])
            need(isinstance(addresses, list), "incomplete-service-addresses")
            if spec.get("type", "ClusterIP") == "ExternalName":
                need(not addresses and not spec.get("clusterIP"), "incomplete-service-addresses")
            else:
                need(len(addresses) == 1 and addresses[0] == spec.get("clusterIP")
                     and isinstance(addresses[0], str), "incomplete-service-addresses")
                need(addresses[0] == "None" or ipaddress.IPv4Address(addresses[0]) in service, "service-ip-outside-range")
        if obj["kind"] == "Pod":
            need(type(obj["spec"].get("hostNetwork", False)) is bool, "invalid-pod-network-mode")
            if obj["spec"].get("hostNetwork", False):
                continue
            status = obj.get("status", {})
            addresses = status.get("podIPs", [])
            phase = status.get("phase")
            need(phase in ("Pending", "Running", "Succeeded", "Failed", "Unknown")
                 and isinstance(addresses, list) and len(addresses) <= 1, "incomplete-pod-addresses")
            if phase == "Running":
                need(len(addresses) == 1 and obj["spec"].get("nodeName") in node_ranges, "incomplete-pod-addresses")
            if addresses:
                need(isinstance(addresses[0], dict) and addresses[0].get("ip") == status.get("podIP"), "incomplete-pod-addresses")
            for address in addresses:
                ip = ipaddress.IPv4Address(address["ip"])
                need(ip in pod, "pod-ip-outside-cluster-range")
                if phase not in ("Succeeded", "Failed") and not obj["metadata"].get("deletionTimestamp"):
                    need(any(ip in block for block in blocks), "pod-ip-outside-calico-allocation")
    return {"pod_cidr": str(pod), "service_cidr": str(service), "dns_ip": expected["cluster-dns"],
            "node_podcidr_prefixes": sorted({value.prefixlen for value in node_ranges.values()}),
            "calico_block_prefix": pool["blockSize"], "calico_blocks": len(blocks),
            "blocks_outside_node_podcidrs": outside}


def observation(obs, member, cohort, expected):
    result = local(obs, member, cohort, expected)
    if member["role"] == "agent":
        return dict(result, observed=True, blockers=[])
    snapshot = obs["cluster"]
    objects = core.index(snapshot)
    blockers = charts(obs, objects, expected)
    resources = custom_resources(snapshot, objects)
    installation = controllers(objects, resources, cohort)
    summary = addressing(objects, resources, installation, cohort, expected)
    counts = {kind: len(resources[plural(kind) + "." + group])
              for group, kinds in RESOURCE_KINDS.items() for kind in kinds}
    bgp = bgp_configuration_review(resources[BGP_CRD], get(objects, "CustomResourceDefinition", BGP_CRD))
    review = {kind for kind in REVIEW_KINDS if counts[kind]}
    # addressing() already required computed BGP Disabled and pool VXLAN Always.
    if (counts["BGPConfiguration"] == 1 and counts["BGPPeer"] == counts["BGPFilter"] == 0
            and bgp["shape"] == "default-with-settings" and bgp["packaged_defaults"]["exact_match"] is True):
        review.remove("BGPConfiguration")
    blockers += ["calico-" + kind.lower() + "-requires-review" for kind in sorted(review)]
    policies = snapshot["kubernetes_policies"]
    need(isinstance(policies, list), "incomplete-kubernetes-policies")
    policy_ipblocks = sum(any("ipBlock" in peer for direction, peers in (("ingress", "from"), ("egress", "to"))
                             for rule in obj.get("spec", {}).get(direction, []) for peer in rule.get(peers, [])) for obj in policies)
    summary.update(resource_counts=counts, kubernetes_network_policies=len(policies), ipblock_network_policies=policy_ipblocks,
                   bgp_configuration=bgp)
    # Retain only health inputs and hashes. Raw configs, policy specs, workload
    # environment and chart payloads never become host facts or report fields.
    nodes = [{"kind": "Node", "metadata": {"name": obj["metadata"]["name"]}, "status": {
        "nodeInfo": {"kubeletVersion": obj["status"]["nodeInfo"]["kubeletVersion"]},
        "conditions": [{"type": "Ready", "status": item["status"]} for item in obj["status"]["conditions"] if item["type"] == "Ready"],
    }} for obj in objects.values() if obj["kind"] == "Node"]
    members = {"members": [{key: item[key] for key in ("ID", "peerURLs", "isLearner") if key in item}
                            for item in snapshot["members"]["members"]]}
    need(all(type(item["ID"]) is int and item["ID"] > 0 for item in members["members"]), "invalid-etcd-identity")
    etcd = []
    for item in snapshot["etcd"]:
        status = item["Status"]
        need(not status.get("errors") and all(type(value) is int and value > 0 for value in
             (status["header"]["cluster_id"], status["header"]["member_id"], status["leader"])), "invalid-etcd-status")
        etcd.append({"Status": {"header": {key: status["header"][key] for key in ("cluster_id", "member_id")},
                                "leader": status["leader"], "isLearner": status.get("isLearner", False)}})
    stable = [core.normalize(obj) for obj in objects.values() if obj["kind"] in
              ("Node", "Service", "ServiceCIDR", "HelmChart", "HelmChartConfig", "Addon", "CustomResourceDefinition")]
    stable += [core.normalize(obj) for name, values in resources.items()
               if not name.startswith(("ipamblocks.", "ipamhandles.", "blockaffinities.", "caliconodestatus.")) for obj in values]
    stable += [core.normalize(obj) for obj in policies]
    return dict(result, observed=True, blockers=sorted(set(blockers)), summary=summary,
                cluster={"objects": nodes, "members": members, "etcd": etcd},
                cluster_uid=get(objects, "Namespace", "kube-system")["metadata"]["uid"],
                network_sha256=core.sha(sorted(stable, key=lambda obj: (obj["apiVersion"], core.key(obj)))))


def report(observations, cohort):
    result = {"status": "blocked", "observations_complete": False, "migration_authorized": False,
              "rke2_version": VERSION, "calico_version": CALICO_VERSION, "calico_chart_version": CHART_VERSION,
              "servers": sum(item["role"] == "server" for item in cohort),
              "agents": sum(item["role"] == "agent" for item in cohort), "blockers": [],
              "review_required": ["calico-teardown-ordering-and-sandbox-retirement", "workload-outage-backup-and-recovery",
                                  "kubernetes-network-policy-traffic-tests", "cilium-kernel-mtu-and-image-qualification",
                                  "calico-tier-felix-and-allocation-review",
                                  "helm-release-and-job-freshness-review"]}
    if set(observations) != {member["host"] for member in cohort}:
        result["blockers"] = ["incomplete-cohort-observations"]
        return result
    failed = [obs.get("reason", "node-observation-unavailable") for obs in observations.values() if obs.get("observed") is not True]
    if failed:
        result["blockers"] = sorted(set(failed))
        result["unobserved_nodes"] = [member["host"] for member in cohort
                                      if observations[member["host"]].get("observed") is not True]
        return result
    try:
        core.health(observations, cohort)
        servers = [observations[item["host"]] for item in cohort if item["role"] == "server"]
        need(len({obs["cluster_uid"] for obs in servers}) == 1, "api-cluster-identity-drift")
        need(len({obs["network_sha256"] for obs in servers}) == 1, "network-observation-disagreement")
        need(len({obs["ingress_record"] for obs in servers}) == 1, "partial-ingress-record-cohort")
        result.update(observations_complete=True, addressing=servers[0]["summary"], ingress_record=servers[0]["ingress_record"],
                      kernels=sorted({obs["platform"]["kernel"] for obs in observations.values()}))
        result["blockers"] = sorted({reason for obs in observations.values() for reason in obs["blockers"]})
        result["status"] = "blocked" if result["blockers"] else "observed"
    except Invalid as error:
        result["blockers"] = [str(error)]
    except (KeyError, TypeError, ValueError):
        result["blockers"] = ["cluster-health-or-observation-agreement-failed"]
    return result
