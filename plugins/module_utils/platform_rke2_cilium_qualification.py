"""Passive predecessor and bootstrap dependency checks. No target I/O."""

from collections import ChainMap, Counter
import ipaddress
import re
from types import SimpleNamespace

try:
    from ansible.module_utils import platform_rke2_calico_policy as policy
    from ansible.module_utils import platform_rke2_cilium_preflight as preflight
    from ansible.module_utils import platform_rke2_cilium_profile as profile
    from ansible.module_utils import platform_rke2_ingress as ingress
except ImportError:
    import platform_rke2_calico_policy as policy
    import platform_rke2_cilium_preflight as preflight
    import platform_rke2_cilium_profile as profile
    import platform_rke2_ingress as ingress


core, need, require = preflight.core, preflight.need, policy.require
KLIPPER = "docker.io/rancher/klipper-helm:v0.10.0-build20260513@sha256:25e559f85ec31a9414dfb95ad6d22229ab3f9dd1cb5049be4d4b62f2ac6efa6d"
CONTROL = "node-role.kubernetes.io/control-plane"
OPERATOR_TOLERATIONS = {
    CONTROL, "node-role.kubernetes.io/master", "node-role.kubernetes.io/etcd",
    "node.kubernetes.io/not-ready", "node.cloudprovider.kubernetes.io/uninitialized", "node.cilium.io/agent-not-ready",
}
KYVERNO = "kyverno/kyverno-svc"
GENERATION_HOOK = "protect-generation-labels.kyverno.svc"
GENERATION_SELECTOR = {"matchExpressions": [{"key": "generate.kyverno.io/policy-name", "operator": "Exists"}]}
BOOTSTRAP_NAMESPACES = ("kube-system", "tigera-operator", "calico-system")
CHART_NAMESPACE = "cilium-secrets"
REVIEW_LIMIT = 8
PDB_DEPLOYMENTS = {
    "Deployment/bastion-system/bastion-token-issuer": "issuer",
    "Deployment/calico-system/calico-kube-controllers": "calico-controllers",
    "Deployment/calico-system/calico-typha": "typha",
    "Deployment/kube-system/rke2-coredns-rke2-coredns": "coredns",
    "Deployment/kyverno/kyverno-admission-controller": "kyverno-admission",
    "Deployment/tigera-operator/tigera-operator": "tigera-operator",
}
NAMESPACED = {
    "Pod", "Service", "ServiceAccount", "Role", "RoleBinding", "PersistentVolumeClaim", "EndpointSlice",
    "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob", "PodDisruptionBudget",
    "NetworkPolicy", "HelmChart", "HelmChartConfig", "Addon",
}
ERRORS = (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError, StopIteration)


def images():
    config = profile.document(profile.canonical())
    values = profile.document(config["spec"]["valuesContent"])
    plugin = values["portmapPlugin"]["image"]
    return {"agent": values["image"]["override"], "operator": values["operator"]["image"]["override"],
            "portmap": plugin["repository"] + ":" + plugin["tag"], "klipper": KLIPPER}


def inventory(task_vars):
    groups, hosts = task_vars["groups"], task_vars["hostvars"]
    need(task_vars.get("ansible_limit") == "rke2_cluster", "literal-cluster-limit-required")
    cohort, network = preflight.inventory(groups, hosts, task_vars["ansible_play_hosts_all"], task_vars["rke2_cilium_defaults"])
    # Validate exactly one future selector change in memory. Do not copy or resolve unrelated inventory variables.
    successor = {m["host"]: ChainMap({"rke2_cni": "cilium"}, hosts[m["host"]]) for m in cohort}
    need(profile.inventory(groups, successor) == cohort, "unsupported-successor")
    return cohort, network


def index(api, paths):
    require(isinstance(api, dict) and api.keys() == paths.keys())
    for kind, path in paths.items():
        version = path.rsplit("/", 1)[0].split("/", 2)[2]
        require(isinstance(api[kind], list) and len(api[kind]) <= 500)
        for obj in api[kind]:
            meta = obj["metadata"]
            ns = meta.get("namespace", "")
            require(obj["kind"] == kind and obj["apiVersion"] == version
                    and isinstance(ns, str) and "/" not in ns and bool(ns) == (kind in NAMESPACED)
                    and all(isinstance(meta[k], str) and meta[k] and "/" not in meta[k] for k in ("name", "uid")))
    return core.index({"objects": [obj for rows in api.values() for obj in rows]})


def server_view(objects, ingress_record):
    # Ignore heartbeat timestamps and list order. Bind actual address, owner, policy, endpoint and disruption evidence.
    view = {}
    for key, obj in objects.items():
        meta = obj["metadata"]
        row = [meta["uid"], meta.get("generation"), meta.get("deletionTimestamp"), core.normalize(obj)]
        if obj["kind"] == "Pod":
            status = obj["status"]
            row += [status.get(k) for k in ("phase", "podIP", "podIPs")]
            row.append([c["status"] for c in status.get("conditions", []) if c["type"] == "Ready"])
        elif obj["kind"] == "PodDisruptionBudget" or key == "Deployment/kyverno/kyverno-admission-controller":
            row.append(obj["status"])
        view[key] = row
    return core.sha([ingress_record, view])


def network(api, objects, local, cohort, expected, vip, blockers):
    resources = {preflight.plural(kind) + "." + group: api[kind] for group, kinds in (
        (preflight.CALICO, ("IPPool", "IPAMConfig", "IPAMBlock")), (preflight.OPERATOR, ("Installation", "TigeraStatus"))
    ) for kind in kinds}
    blockers.extend(preflight.charts(local, objects, expected))
    installation = preflight.controllers(objects, resources, cohort)
    addressing = preflight.addressing(objects, resources, installation, cohort, expected)
    profile.network(objects, cohort, vip)
    require(addressing["calico_block_prefix"] == 26 and all(
        not obj["metadata"].get("deletionTimestamp") for rows in resources.values() for obj in rows))
    return {"kube_proxy": 6, "api_vip_and_dns_match": True, "calico_blocks": addressing["calico_blocks"],
            "blocks_outside_node_podcidrs": addressing["blocks_outside_node_podcidrs"]}


def ingress_absence(api, leader):
    # Same groups and settings as ingress_absence.yml, from the strict typed GETs.
    groups = (("HelmChart", "HelmChartConfig", "Addon"),
              ("DaemonSet", "Deployment", "StatefulSet", "ReplicaSet", "Pod", "Job", "CronJob", "Service",
               "ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"), ("IngressClass",))
    release = leader.get("kong_ingress_release_name", "kong")
    ingress.assert_absent([{"items": [obj for kind in kinds for obj in api[kind]]} for kinds in groups], {
        "release": release, "addon": leader.get("kong_ingress_addon_name", "kong-ingress"),
        "class": leader.get("kong_ingress_class_name", "kong"),
        "controller": leader.get("kong_ingress_controller_deployment_name", release + "-controller"),
        "gateway": leader.get("kong_ingress_gateway_deployment_name", release + "-gateway"),
        "proxy": leader.get("kong_ingress_proxy_service_name", release + "-gateway-proxy"),
    })


def ownership(api, objects, cohort, reference, blockers):
    # Reuse the policy reader against these exact lists. A second GET could mix two allocation generations.
    snapshot = SimpleNamespace(listing=lambda path, kind: api[kind])
    counts = policy.compare_policies(snapshot, reference["policies"])
    if counts["matched"] != 7 or counts["unexpected"]:
        blockers.append("calico-policy-drift")
    nodes, pool = reference["nodes"], ipaddress.IPv4Network(reference["pool"])
    tunnels = policy.tunnel_addresses(snapshot, nodes, pool)
    pods = policy.pod_addresses(snapshot, nodes, pool)
    for pod in api["Pod"]:
        status = pod["status"]
        if not pod["spec"].get("hostNetwork") and status["phase"] in ("Pending", "Running") and status.get("podIP"):
            require(pods[status["podIP"]] is not None)
    blocks = policy.allocation_blocks(snapshot, nodes, pool)
    affinities = {}
    for obj in api["BlockAffinity"]:
        spec = obj["spec"]
        require(not obj["metadata"].get("deletionTimestamp") and spec["state"] == "confirmed"
                and spec["deleted"] == "false" and spec.get("type", "host") == "host" and spec["cidr"] not in affinities)
        affinities[spec["cidr"]] = "host:" + spec["node"]
    require(affinities == {str(net): block["affinity"] for net, block in blocks.items()})

    allocated, handles = set(), Counter()
    for subnet, block in blocks.items():
        require(subnet.prefixlen == 26)
        free = block["unallocated"]
        require(all(type(i) is int for i in free)
                and sorted(free) == [i for i, index in enumerate(block["allocations"]) if index is None])
        for i, index in enumerate(block["allocations"]):
            if index is None:
                continue
            address = str(subnet[i])
            require(policy.classify(address, tunnels, pods, {subnet: block}) in ("pod", "tunnel"))
            handle = block["attributes"][index]["handle_id"]
            require(isinstance(handle, str) and handle)
            handles[handle, str(subnet)] += 1
            allocated.add(address)
    require(allocated == set(tunnels) | {ip for ip, owner in pods.items() if owner is not None})
    reported, handle_ids = {}, set()
    for obj in api["IPAMHandle"]:
        spec = obj["spec"]
        require(not obj["metadata"].get("deletionTimestamp") and spec.get("deleted", False) is False
                and isinstance(spec["block"], dict) and spec["block"] and spec["handleID"] not in handle_ids)
        handle_ids.add(spec["handleID"])
        for cidr, count in spec["block"].items():
            key = (spec["handleID"], cidr)
            require(type(count) is int and count > 0 and key not in reported)
            reported[key] = count
    require(reported == handles)
    candidates = reference["candidates"]
    require(len(set(candidates)) == len(candidates) == 3 and set(candidates) <= tunnels.keys())
    # Ordinals refer to lexically sorted inventory names. Bind the undisclosed six-node mapping and issuer order too.
    ordinal = {m["node"]: i for i, m in enumerate(cohort, 1)}
    namespace = preflight.get(objects, "Namespace", "kube-system")
    issuer = preflight.get(objects, "NetworkPolicy", "bastion-token-issuer", "bastion-system")
    binding = [namespace["metadata"]["uid"], issuer["metadata"]["uid"], cohort, tunnels, candidates]
    return {"policies": counts, "allocated_pods": len(allocated) - len(tunnels), "allocated_tunnels": len(tunnels),
            "issuer_tunnel_owners": [ordinal[tunnels[ip]] for ip in candidates], "tunnel_ownership_sha256": core.sha(binding)}


def tolerates(toleration, taint):
    # A finite NoExecute grace period cannot guarantee placement for the entire Job.
    if toleration.get("effect", "") not in ("", taint["effect"]) or "tolerationSeconds" in toleration:
        return False
    key = toleration.get("key", "")
    if toleration.get("operator", "Equal") == "Exists":
        return key in ("", taint["key"])
    return (toleration.get("operator", "Equal") == "Equal" and key == taint["key"]
            and toleration.get("value", "") == taint.get("value", ""))


def scheduling(objects, cohort, blockers):
    templates = []
    for name in preflight.CHARTS:
        pod = preflight.get(objects, "Job", "helm-install-" + name, "kube-system")["spec"]["template"]["spec"]
        container, = pod["containers"]
        if (pod.get("hostNetwork") is not True or container["name"] != "helm"
                or container["image"].removeprefix("docker.io/") != KLIPPER.split("@")[0].removeprefix("docker.io/")):
            blockers.append("bootstrap-job-profile")
        require(pod.get("schedulerName", "default-scheduler") == "default-scheduler"
                and not any(pod.get(k) for k in ("nodeName", "affinity", "schedulingGates", "topologySpreadConstraints"))
                and isinstance(pod.get("nodeSelector", {}), dict) and isinstance(pod.get("tolerations", []), list))
        templates.append(pod)
    domains, eligible_servers, linux, cordoned = set(), 0, 0, 0
    for member in cohort:
        node = preflight.get(objects, "Node", member["node"])
        labels, spec = node["metadata"]["labels"], node["spec"]
        require(isinstance(labels["kubernetes.io/hostname"], str) and labels["kubernetes.io/hostname"]
                and type(spec.get("unschedulable", False)) is bool and isinstance(spec.get("taints", []), list))
        if labels["kubernetes.io/os"] != "linux":
            continue
        linux += 1
        if spec.get("unschedulable"):
            cordoned += 1
            continue
        taints = spec.get("taints", [])
        require(all(t["effect"] in ("NoSchedule", "NoExecute", "PreferNoSchedule") and t["key"] for t in taints))
        hard = [t for t in taints if t["effect"] != "PreferNoSchedule"]
        if all(t["key"] in OPERATOR_TOLERATIONS for t in hard):
            domains.add(labels["kubernetes.io/hostname"])
        if member["role"] == "server" and CONTROL in labels:
            eligible_servers += all(
                pod.get("nodeSelector", {}).items() <= labels.items()
                and all(any(tolerates(t, taint) for t in pod.get("tolerations", [])) for taint in hard)
                for pod in templates)
    if linux != 6 or cordoned or len(domains) < 2 or not eligible_servers:
        blockers.append("bootstrap-placement")
    return {"linux_nodes": linux, "cordoned": cordoned, "operator_hostname_domains": len(domains),
            "control_plane_candidates": eligible_servers}


def pdb_pod_owner(pod, objects):
    """Only attribute a Pod to a known Deployment after verifying both controller UIDs."""
    child = pod
    try:
        for kind in ("ReplicaSet", "Deployment"):
            ref, = child["metadata"]["ownerReferences"]
            parent = preflight.get(objects, kind, ref["name"], pod["metadata"]["namespace"])
            profile.controller(child, parent)
            child = parent
        return PDB_DEPLOYMENTS.get(core.key(child), "unattributed")
    except ERRORS:
        return "unattributed"


def pdb_limit(value):
    if type(value) is int and 0 <= value < 2**31:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,3}%", value) and int(value[:-1]) <= 100:
        return value
    return None


def pdb_review(obj, objects, pods):
    """Compare actual Pod selection with template hints without changing the disruption gate."""
    meta, status = obj["metadata"], obj["status"]
    spec = obj["spec"] if isinstance(obj.get("spec"), dict) else {}
    minimum, maximum = spec.get("minAvailable"), spec.get("maxUnavailable")
    if minimum is not None and maximum is not None:
        minimum = maximum = None
    unhealthy = spec.get("unhealthyPodEvictionPolicy")

    def count(field):
        value = status.get(field)
        return value if type(value) is int and 0 <= value < 2**31 else None

    def selected(labels):
        # policy/v1: a nil selector matches no Pods; {} matches every Pod in the namespace.
        selector = obj["spec"].get("selector")
        return selector is not None and selects(selector, labels)

    reason = "unknown"
    conditions = status.get("conditions")
    if isinstance(conditions, list):
        decisions = [(c.get("status"), c.get("reason")) for c in conditions if isinstance(c, dict)
                     and c.get("type") == "DisruptionAllowed"]
        if len(decisions) == 1 and decisions[0] in (
                ("False", "InsufficientPods"), ("False", "SyncFailed"), ("True", "SufficientPods")):
            reason = decisions[0][1]
    try:
        owners = Counter(pdb_pod_owner(pod, objects) for pod in pods
                         if pod["metadata"]["namespace"] == meta["namespace"]
                         and selected(pod["metadata"].get("labels", {})))
        pod_count, pod_owners = sum(owners.values()), dict(sorted(owners.items()))
    except ERRORS:
        pod_count = pod_owners = None
    matches = []
    try:
        for key, label in PDB_DEPLOYMENTS.items():
            dep = objects.get(key)
            if dep and dep["metadata"]["namespace"] == meta["namespace"]:
                labels = dep["spec"]["template"].get("metadata", {}).get("labels", {})
                if selected(labels):
                    matches.append(label)
    except ERRORS:
        matches = None  # An unreadable hint must not hide a confirmed zero allowance.
    return {"name_sha256": core.sha(meta["namespace"] + "/" + meta["name"]), "deployment_candidates": matches,
            "min_available": pdb_limit(minimum), "max_unavailable": pdb_limit(maximum),
            "unhealthy_pod_eviction_policy": unhealthy if unhealthy in ("IfHealthyBudget", "AlwaysAllow") else None,
            "disruptions_allowed": count("disruptionsAllowed"),
            "selected_pods": pod_count, "selected_pod_owners": pod_owners,
            "current_healthy": count("currentHealthy"), "desired_healthy": count("desiredHealthy"),
            "expected_pods": count("expectedPods"), "reason": reason}


def workloads(api, objects, blockers):
    summary = {"deployments": len(api["Deployment"]), "daemonsets": len(api["DaemonSet"]),
               "statefulsets": len(api["StatefulSet"]), "cronjobs": len(api["CronJob"]),
               "pvs": len(api["PersistentVolume"]), "pvcs": len(api["PersistentVolumeClaim"]),
               "attachments": len(api["VolumeAttachment"]), "pdbs": len(api["PodDisruptionBudget"]),
               "pdbs_without_headroom": 0, "host_network": 0, "pod_network": 0, "unready": 0,
               "unmanaged": 0, "job_pods": 0, "empty_dir": 0, "storage_dependent": 0}
    budgets = sorted(api["PodDisruptionBudget"], key=lambda obj: (obj["status"]["disruptionsAllowed"] != 0, core.key(obj)))
    for i, obj in enumerate(budgets):
        status = obj["status"]
        require(type(status["observedGeneration"]) is int and type(obj["metadata"]["generation"]) is int
                and status["observedGeneration"] == obj["metadata"]["generation"]
                and type(status["disruptionsAllowed"]) is int and status["disruptionsAllowed"] >= 0)
        if status["disruptionsAllowed"] == 0:
            summary["pdbs_without_headroom"] += 1
        if i < REVIEW_LIMIT:
            summary.setdefault("pdb_review", []).append(pdb_review(obj, objects, api["Pod"]))
    for pod in api["Pod"]:
        meta, spec, status = pod["metadata"], pod["spec"], pod["status"]
        require(type(spec.get("hostNetwork", False)) is bool)
        if status["phase"] in ("Succeeded", "Failed") and not meta.get("deletionTimestamp"):
            continue
        summary["unready"] += (bool(meta.get("deletionTimestamp")) or status["phase"] != "Running"
                               or [c["status"] for c in status.get("conditions", []) if c["type"] == "Ready"] != ["True"])
        if spec.get("hostNetwork", False):
            summary["host_network"] += 1
            continue
        summary["pod_network"] += 1
        owners = [r for r in meta.get("ownerReferences", []) if r.get("controller") is True]
        if len(owners) != 1 or owners[0]["kind"] not in ("ReplicaSet", "DaemonSet", "StatefulSet", "Job"):
            summary["unmanaged"] += 1
        else:
            ref = owners[0]
            owner = preflight.get(objects, ref["kind"], ref["name"], meta["namespace"])
            require(ref["uid"] == owner["metadata"]["uid"] and ref["apiVersion"] == owner["apiVersion"])
            summary["job_pods"] += ref["kind"] == "Job"
        volumes = spec.get("volumes", [])
        require(isinstance(volumes, list) and all(isinstance(v, dict) and "name" in v and len(v) == 2 for v in volumes))
        summary["empty_dir"] += any("emptyDir" in v for v in volumes)
        summary["storage_dependent"] += any(not v.keys() <= {
            "name", "emptyDir", "configMap", "secret", "projected", "downwardAPI"
        } for v in volumes)
    if any(summary[k] for k in ("storage_dependent", "pvs", "pvcs", "attachments", "statefulsets")):
        blockers.append("storage-or-stateful-workloads")
    if any(summary[k] for k in ("unready", "unmanaged", "job_pods", "pdbs_without_headroom")):
        blockers.append("workload-disruption")
    if "Namespace//platform-network-smoke" in objects:
        blockers.append("retained-smoke-namespace")
    return summary


def selects(selector, labels):
    require(isinstance(selector, dict) and selector.keys() <= {"matchLabels", "matchExpressions"})
    required, expressions = selector.get("matchLabels", {}), selector.get("matchExpressions", [])
    require(isinstance(expressions, list))
    for mapping in (required, labels):
        require(isinstance(mapping, dict) and all(isinstance(k, str) and k and isinstance(v, str)
                                                  for k, v in mapping.items()))
    matches = required.items() <= labels.items()
    for expr in expressions:
        key, op, values = expr["key"], expr["operator"], expr.get("values", [])
        require(isinstance(key, str) and key and op in ("In", "NotIn", "Exists", "DoesNotExist") and isinstance(values, list)
                and bool(values) == (op in ("In", "NotIn")) and all(isinstance(v, str) for v in values))
        matches &= {"In": labels.get(key) in values, "NotIn": labels.get(key) not in values,
                    "Exists": key in labels, "DoesNotExist": key not in labels}[op]
    return matches


# Conservative candidates for bootstrap and retirement. Object selectors, CEL,
# exclusions and actual admission outcomes require separate workload-specific review.
TARGETS = {
    "Namespaced": {
        "": {"pods", "services", "services/status", "services/*", "*/status", "serviceaccounts", "configmaps", "secrets"},
        "coordination.k8s.io": {"leases"},
        "apps": {"deployments", "daemonsets", "replicasets"}, "batch": {"jobs"},
        "helm.cattle.io": {"helmcharts", "helmchartconfigs"}, "k3s.cattle.io": {"addons"},
        "rbac.authorization.k8s.io": {"roles", "rolebindings"}, "networking.k8s.io": {"networkpolicies"},
        "cilium.io": {"*"}, "crd.projectcalico.org": {"*"},
    },
    "Cluster": {
        "": {"nodes", "nodes/status", "nodes/*", "*/status", "namespaces"},
        "apiextensions.k8s.io": {"customresourcedefinitions"},
        "rbac.authorization.k8s.io": {"clusterroles", "clusterrolebindings"},
        "operator.tigera.io": {"*"}, "crd.projectcalico.org": {"*"}, "cilium.io": {"*"},
    },
}


def candidates(match, namespaces, field):
    possible = set()
    selector = match.get("namespaceSelector", {})
    selected = any(selects(selector, labels) for labels in namespaces)
    rules = match.get(field, [])
    require(isinstance(rules, list))
    for rule in rules:
        for key in ("apiGroups", "apiVersions", "operations", "resources"):
            require(isinstance(rule[key], list) and rule[key] and all(isinstance(v, str) for v in rule[key]))
        require(set(rule["operations"]) <= {"CREATE", "UPDATE", "DELETE", "CONNECT", "*"})
        scope, groups, resources = rule.get("scope", "*"), rule["apiGroups"], set(rule["resources"])
        require(scope in ("Namespaced", "Cluster", "*"))
        if not set(rule["operations"]) & {"CREATE", "UPDATE", "DELETE", "*"}:
            continue
        for target, pairs in TARGETS.items():
            if scope not in (target, "*") or target == "Namespaced" and not selected:
                continue
            for group, kinds in pairs.items():
                if (group in groups or "*" in groups) and ("*" in kinds or resources & (kinds | {"*", "*/*"})):
                    possible.add(target)
    if not rules and field == "resourceRules":
        return {"Cluster", "Namespaced"} if selected else {"Cluster"}
    return possible


# Selected requests for diagnosis only. Keep the broader TARGETS gate independent.
# Namespace, apiVersion, resource and relevant admission operations.
REVIEW_REQUESTS = (
    ("kube-system", "helm.cattle.io/v1", "helmcharts", ("CREATE", "UPDATE", "DELETE")),
    ("kube-system", "helm.cattle.io/v1", "helmchartconfigs", ("CREATE", "UPDATE")),
    ("kube-system", "k3s.cattle.io/v1", "addons", ("CREATE", "UPDATE", "DELETE")),
    ("kube-system", "batch/v1", "jobs", ("CREATE", "DELETE")),
    ("tigera-operator", "batch/v1", "jobs", ("CREATE", "DELETE")),
    ("tigera-operator", "v1", "pods", ("CREATE", "DELETE")),
    ("tigera-operator", "apps/v1", "deployments", ("UPDATE", "DELETE")),
    ("tigera-operator", "v1", "namespaces", ("DELETE",)),
    ("calico-system", "v1", "pods", ("CREATE", "DELETE")),
    ("calico-system", "v1", "services", ("UPDATE", "DELETE")),
    ("calico-system", "apps/v1", "daemonsets", ("UPDATE", "DELETE")),
    ("calico-system", "apps/v1", "deployments", ("UPDATE", "DELETE")),
    ("cluster", "crd.projectcalico.org/v1", "ipamblocks", ("UPDATE", "DELETE")),
    ("cluster", "crd.projectcalico.org/v1", "ipamhandles", ("UPDATE", "DELETE")),
    ("cluster", "crd.projectcalico.org/v1", "blockaffinities", ("UPDATE", "DELETE")),
    ("cluster", "operator.tigera.io/v1", "installations", ("UPDATE", "DELETE")),
    ("cluster", "apiextensions.k8s.io/v1", "customresourcedefinitions", ("CREATE", "UPDATE", "DELETE")),
    ("cluster", "v1", "nodes", ("UPDATE",)),
    ("cluster", "v1", "nodes/status", ("UPDATE",)),
    ("cluster", "cilium.io/v2", "ciliumnodes", ("CREATE", "UPDATE")),
    ("cluster", "rbac.authorization.k8s.io/v1", "clusterroles", ("CREATE", "UPDATE", "DELETE")),
    ("cluster", "rbac.authorization.k8s.io/v1", "clusterrolebindings", ("CREATE", "UPDATE", "DELETE")),
    (CHART_NAMESPACE, "v1", "namespaces", ("CREATE",)),
    (CHART_NAMESPACE, "rbac.authorization.k8s.io/v1", "roles", ("CREATE", "UPDATE")),
    (CHART_NAMESPACE, "rbac.authorization.k8s.io/v1", "rolebindings", ("CREATE", "UPDATE")),
    ("kube-system", "v1", "pods", ("CREATE", "DELETE")),
    ("kube-system", "v1", "serviceaccounts", ("CREATE", "UPDATE", "DELETE")),
    ("kube-system", "v1", "secrets", ("CREATE", "UPDATE", "DELETE")),
    ("kube-system", "v1", "configmaps", ("CREATE", "UPDATE", "DELETE")),
    ("kube-system", "v1", "services", ("UPDATE",)),
    ("kube-system", "v1", "services/status", ("UPDATE",)),
    ("kube-system", "coordination.k8s.io/v1", "leases", ("CREATE", "UPDATE")),
    ("kube-system", "rbac.authorization.k8s.io/v1", "roles", ("CREATE", "UPDATE")),
    ("kube-system", "rbac.authorization.k8s.io/v1", "rolebindings", ("CREATE", "UPDATE")),
    ("kube-system", "apps/v1", "daemonsets", ("CREATE", "UPDATE")),
    ("kube-system", "apps/v1", "deployments", ("CREATE", "UPDATE")),
    ("kube-system", "apps/v1", "replicasets", ("CREATE", "UPDATE")),
    ("kyverno", "apps/v1", "deployments", ("UPDATE",)),
    ("kyverno", "v1", "pods", ("CREATE", "DELETE")),
    ("bastion-system", "networking.k8s.io/v1", "networkpolicies", ("UPDATE",)),
    ("bastion-system", "v1", "pods", ("CREATE", "DELETE")),
)


def request_matches(rules, namespaces):
    """Intersect each rule separately. Do not infer equivalent versions or evaluate CEL."""
    matches = {}
    for rule in rules:
        groups, versions = set(rule["apiGroups"]), set(rule["apiVersions"])
        resources = set(rule["resources"])
        verbs = set(rule["operations"])
        for ns, api, resource, operations in REVIEW_REQUESTS:
            group, _, version = api.rpartition("/")
            scope = "Cluster" if ns == "cluster" or resource == "namespaces" else "Namespaced"
            if (rule.get("scope", "*") not in ("*", scope) or (ns != "cluster" and not namespaces[ns])
                    or not groups.intersection({"*", group}) or not versions.intersection({"*", version})):
                continue
            parent, _, sub = resource.partition("/")
            if not resources.intersection({resource, parent + "/*", "*/*", "*/" + sub if sub else "*"}):
                continue
            selected = operations if "*" in verbs else verbs.intersection(operations)
            if selected:
                matches.setdefault(f"{ns}/{api}/{resource}", set()).update(selected)
    return {key: sorted(ops) for key, ops in sorted(matches.items())}


def webhook_review(config, hook, kyverno, labels):
    selector = hook.get("namespaceSelector", {})
    unrestricted = not selector.get("matchLabels") and not selector.get("matchExpressions")
    namespaces = {}
    for ns, values in labels.items():
        if unrestricted:
            namespaces[ns] = True
            continue
        try:
            require(values["kubernetes.io/metadata.name"] == ns)
            namespaces[ns] = selects(selector, values)
        except ERRORS:
            namespaces[ns] = None  # Supplemental namespace evidence can be unavailable.
    kind, name = config["kind"], hook.get("name")
    digest = core.sha(f"{kind}/{config['metadata']['name']}/{name}") if isinstance(name, str) and name else None
    policy = hook.get("matchPolicy", "Equivalent")
    return {"kind": kind, "name_sha256": digest, "kyverno": kyverno, "failure_policy": hook["failurePolicy"],
            "match_policy": policy if policy in ("Exact", "Equivalent") else None,
            "object_selector": hook.get("objectSelector", {}) != {},
            "match_conditions": hook.get("matchConditions", []) != [],
            "namespace_selector_matches": namespaces, "request_matches": request_matches(hook["rules"], namespaces)}


def generation_registration(hook):
    """Compare the Kyverno v1.19.2 hook, allowing Kubernetes to default namespaceSelector and scope."""
    client = hook["clientConfig"]
    if not isinstance(client, dict) or len(hook["rules"]) != 1:
        return False
    bundle = client.get("caBundle")
    if (not isinstance(bundle, str) or not bundle.strip() or type(client.get("service", {}).get("port")) is not int
            or type(hook.get("timeoutSeconds")) is not int):
        return False
    observed = {"namespaceSelector": {}, "matchConditions": [], **hook}
    observed["rules"] = [{"scope": "*", **hook["rules"][0]}]
    return observed == {
        "name": GENERATION_HOOK, "failurePolicy": "Fail", "matchPolicy": "Equivalent",
        "sideEffects": "None", "timeoutSeconds": 10, "admissionReviewVersions": ["v1"],
        "clientConfig": {"caBundle": bundle, "service": {
            "namespace": "kyverno", "name": "kyverno-svc", "path": "/protect-generation-labels", "port": 443}},
        "rules": [{"apiGroups": ["*"], "apiVersions": ["*"], "resources": ["*/*"], "scope": "*",
                   "operations": ["CREATE", "UPDATE"]}],
        "namespaceSelector": {}, "matchConditions": [], "objectSelector": GENERATION_SELECTOR,
    }


def generation_counts(objects, *, templates):
    total = unknown = 0
    matches = Counter()
    for obj in objects.values():
        kind = obj["kind"]
        if templates and kind not in ("Deployment", "DaemonSet", "ReplicaSet", "StatefulSet", "Job", "CronJob"):
            continue
        total += 1
        try:
            if templates:
                if kind == "CronJob":
                    obj = obj["spec"]["jobTemplate"]
                obj = obj["spec"]["template"]
            if selects(GENERATION_SELECTOR, obj.get("metadata", {}).get("labels", {})):
                matches[kind] += 1
        except ERRORS:
            unknown += 1
    return {"total": total, "matches": sum(matches.values()), "unknown": unknown,
            "matches_by_kind": dict(sorted(matches.items()))}


def generation_review(objects):
    """Inspect the dedicated hook independently of the bounded candidate sample and the admission gate."""
    config = objects.get("ValidatingWebhookConfiguration//kyverno-resource-validating-webhook-cfg", {})
    hooks = [hook for hook in config.get("webhooks", []) if hook.get("name") == GENERATION_HOOK]
    if len(hooks) != 1:
        return {"registration": "ambiguous" if hooks else "absent"}
    hook, = hooks
    if hook.get("objectSelector") != GENERATION_SELECTOR:
        return {"registration": "selector-mismatch"}
    if config["metadata"].get("deletionTimestamp") is not None or not generation_registration(hook):
        return {"registration": "mismatch"}
    return {
        "registration": "matched",
        "objects": generation_counts(objects, templates=False),
        "pod_templates": generation_counts(objects, templates=True),
        # REVIEW_REQUESTS with UPDATE but no corresponding list in the fixed reader.
        "uncollected_updates": ["apiextensions.k8s.io/v1/customresourcedefinitions", "cilium.io/v2/ciliumnodes",
                                "coordination.k8s.io/v1/leases", "v1/configmaps", "v1/secrets"],
    }


def kyverno_endpoints(api, objects, deployment, progress):
    progress.stage = "kyverno-service"
    service = preflight.get(objects, "Service", "kyverno-svc", "kyverno")
    selector = service["spec"]["selector"]
    require(isinstance(selector, dict) and selector and service["spec"]["clusterIP"] != "None")
    port, = [p for p in service["spec"]["ports"] if p["port"] == 443 and p.get("protocol", "TCP") == "TCP"]
    target = port.get("targetPort", port["port"])
    ready = set()
    for item in api["EndpointSlice"]:
        progress.stage = "endpoint-slice"
        meta = item["metadata"]
        if meta["namespace"] != "kyverno" or meta.get("labels", {}).get("kubernetes.io/service-name") != "kyverno-svc":
            continue
        owner, = meta["ownerReferences"]
        require(not meta.get("deletionTimestamp") and item["addressType"] == "IPv4"
                and owner["controller"] is True and owner["apiVersion"] == "v1" and owner["kind"] == "Service"
                and owner["name"] == "kyverno-svc" and owner["uid"] == service["metadata"]["uid"])
        backend, = [p["port"] for p in item["ports"] if p.get("name", "") == port.get("name", "")
                    and p.get("protocol", "TCP") == "TCP"]
        require(type(backend) is int and 0 < backend <= 65535)
        for endpoint in item["endpoints"]:
            progress.stage = "endpoint-pod"
            if endpoint["conditions"].get("ready") is not True:
                continue
            ref = endpoint["targetRef"]
            require(ref["kind"] == "Pod" and ref["namespace"] == "kyverno"
                    and endpoint["conditions"].get("terminating", False) is False)
            pod = preflight.get(objects, "Pod", ref["name"], "kyverno")
            require(pod["metadata"]["uid"] == ref["uid"] and endpoint["addresses"] == [pod["status"]["podIP"]]
                    and selector.items() <= pod["metadata"]["labels"].items()
                    and pod["spec"].get("hostNetwork", False) is deployment["spec"]["template"]["spec"].get("hostNetwork", False)
                    and pod["status"]["phase"] == "Running"
                    and [c["status"] for c in pod["status"]["conditions"] if c["type"] == "Ready"] == ["True"])
            progress.stage = "endpoint-controller"
            rs = preflight.get(objects, "ReplicaSet", pod["metadata"]["ownerReferences"][0]["name"], "kyverno")
            profile.controller(pod, rs)
            profile.controller(rs, deployment)
            progress.stage = "endpoint-port"
            number = target
            if isinstance(target, str):
                number, = [p["containerPort"] for c in pod["spec"]["containers"] for p in c.get("ports", [])
                           if p.get("name") == target and p.get("protocol", "TCP") == "TCP"]
            require(type(number) is int and backend == number)
            ready.add(ref["uid"])
    return len(ready)


def policy_coverage(rules):
    for resource, scope in (("policies", "Namespaced"), ("clusterpolicies", "Cluster")):
        operations = set()
        for rule in rules:
            if (rule.get("scope", "*") in ("*", scope) and {"*", "kyverno.io"}.intersection(rule["apiGroups"])
                    and {"*", "v1"}.intersection(rule["apiVersions"])
                    and {"*", "*/*", resource}.intersection(rule["resources"])):
                operations.update(rule["operations"])
        if "*" not in operations and not {"CREATE", "UPDATE"} <= operations:
            return False
    return True


class AdmissionError(ValueError):
    """Only a fixed local stage may reach the report."""

    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage


def admission(api, objects, blockers):
    progress = SimpleNamespace(stage="bootstrap-namespaces")
    try:
        return _admission(api, objects, blockers, progress)
    except ERRORS:
        raise AdmissionError(progress.stage) from None


def _admission(api, objects, blockers, progress):
    namespaces = [preflight.get(objects, "Namespace", ns)["metadata"]["labels"] for ns in BOOTSTRAP_NAMESPACES]
    for ns, labels in zip(BOOTSTRAP_NAMESPACES, namespaces):
        require(labels["kubernetes.io/metadata.name"] == ns)
    # The pinned render creates this namespace and installs Roles and RoleBindings in it.
    if "Namespace//" + CHART_NAMESPACE in objects:
        blockers.append("retained-cilium-namespace")
    namespaces.append({"kubernetes.io/metadata.name": CHART_NAMESPACE, "app.kubernetes.io/part-of": "cilium"})
    progress.stage = "kyverno-rollout"
    deployment = preflight.get(objects, "Deployment", "kyverno-admission-controller", "kyverno")
    replicas = deployment["spec"]["replicas"]
    require(type(replicas) is int and 0 < replicas <= 500)
    profile.rollout(deployment, replicas)
    ready = kyverno_endpoints(api, objects, deployment, progress)
    if ready != replicas:
        blockers.append("kyverno-endpoints")
    progress.stage = "kyverno-rollout"
    counts = {"kyverno_replicas": replicas, "kyverno_ready_endpoints": ready,
              "kyverno_host_network": deployment["spec"]["template"]["spec"].get("hostNetwork", False),
              "webhooks": 0, "kyverno_webhooks": 0, "bootstrap_candidates": 0, "fail_closed_candidates": 0,
              "kyverno_fail_closed_candidates": 0, "denying_policy_candidates": 0}
    require(type(counts["kyverno_host_network"]) is bool)
    validation = False
    kyverno_closed, other_closed, ignored = [], [], []
    configs = api["ValidatingWebhookConfiguration"] + api["MutatingWebhookConfiguration"]
    for config in sorted(configs, key=core.key):
        progress.stage = "webhook-list"
        hooks = config.get("webhooks", [])
        require(isinstance(hooks, list) and len(hooks) <= 500)
        for hook in hooks:
            progress.stage = "webhook-client"
            client = hook["clientConfig"]
            require(("url" in client) != ("service" in client) and hook["failurePolicy"] in ("Fail", "Ignore"))
            kyverno = "service" in client and client["service"]["namespace"] + "/" + client["service"]["name"] == KYVERNO
            closed = hook["failurePolicy"] == "Fail"
            progress.stage = "webhook-rules"
            if (config["kind"] == "ValidatingWebhookConfiguration"
                    and config["metadata"]["name"] == "kyverno-policy-validating-webhook-cfg"
                    and not config["metadata"].get("deletionTimestamp") and len(hooks) == 1
                    and hook["name"] == "validate-policy.kyverno.svc" and kyverno and closed
                    and isinstance(client.get("caBundle"), str) and client["caBundle"]
                    and client["service"].get("path") == "/policyvalidate" and client["service"].get("port") == 443
                    and policy_coverage(hook["rules"])):
                validation = True
            require(hook["rules"])
            counts["webhooks"] += 1
            counts["kyverno_webhooks"] += kyverno
            progress.stage = "webhook-match"
            if candidates(hook, namespaces, "rules"):
                counts["bootstrap_candidates"] += 1
                counts["fail_closed_candidates"] += closed
                counts["kyverno_fail_closed_candidates"] += kyverno and closed
                bucket = (kyverno_closed if kyverno else other_closed) if closed else ignored
                if len(bucket) < REVIEW_LIMIT:
                    bucket.append((config, hook, kyverno))
    if not validation:
        blockers.append("kyverno-validation-webhook")
    if counts["bootstrap_candidates"]:
        labels = dict(zip((*BOOTSTRAP_NAMESPACES, CHART_NAMESPACE), namespaces))
        for ns in ("kyverno", "bastion-system"):
            labels[ns] = objects.get("Namespace//" + ns, {}).get("metadata", {}).get("labels")
        review = (kyverno_closed + other_closed + ignored)[:REVIEW_LIMIT]
        counts["webhook_review"] = [webhook_review(config, hook, kyverno, labels) for config, hook, kyverno in review]
    counts["kyverno_generation_protection"] = generation_review(objects)
    progress.stage = "policy-binding"
    for binding in api["ValidatingAdmissionPolicyBinding"]:
        spec = binding["spec"]
        actions = spec["validationActions"]
        require(isinstance(actions, list) and actions and set(actions) <= {"Deny", "Warn", "Audit"})
        admission_policy = preflight.get(objects, "ValidatingAdmissionPolicy", spec["policyName"])
        possible = candidates(admission_policy["spec"]["matchConstraints"], namespaces, "resourceRules")
        if "Deny" in actions and possible & candidates(spec.get("matchResources", {}), namespaces, "resourceRules"):
            counts["denying_policy_candidates"] += 1
    if counts["fail_closed_candidates"] or counts["denying_policy_candidates"]:
        blockers.append("bootstrap-admission-review")
    return counts


def report(cohort, observations):
    summary = {"observations_complete": False, "migration_authorized": False, "status": "blocked",
               "untested": ["udp-8472-and-path-mtu", "selinux-runtime-access", "registry-pulls",
                            "bootstrap-admission-and-service-paths", "issuer-and-workload-traffic", "independent-recovery"]}
    try:
        require(len(cohort) == len(observations) == 6)
        views = set()
        for member in cohort:
            row = observations[member["host"]]
            require(row["observed"] is True and row["member"] == member["host"] and type(row["blocked"]) is bool)
            if member["role"] == "server":
                require(re.fullmatch("[0-9a-f]{64}", row["view"]))
                views.add(row["view"])
        if len(views) != 1:
            summary["reason"] = "server-evidence-disagreement"
        else:
            summary["observations_complete"] = True
            if not any(row["blocked"] for row in observations.values()):
                summary["status"] = "observed"
    except ERRORS:
        summary["reason"] = "incomplete-cohort-evidence"
    return summary
