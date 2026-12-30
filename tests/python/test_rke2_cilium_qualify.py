"""Passive qualification with synthetic API, inventory and native evidence only."""

from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO
from itertools import permutations
import json
import sys
from types import SimpleNamespace

import pytest

import test_rke2_calico_policy_check as policies
import test_rke2_cilium_preflight as predecessor
from test_rke2_calico_mtu_operations import HOSTS, cohort
from test_rke2_cilium_guard import daemon_status
from test_rke2_cilium_preflight import (  # noqa: F401 -- shipped launcher fixtures
    ROOT, SERVERS, SYNTHETIC_DIGESTS, evidence, load, native_example, resource, shipped, validation,
)
from test_rke2_cilium_preflight_operation import CI, STUB, ci_transport
from test_rke2_cilium_preflight_target import KUBECTL, snapshot, target  # noqa: F401
from test_rke2_cilium_qualify_host import CRI, GOOD, IMAGES, IP, guest  # noqa: F401
from test_rke2_deployment_runner_operations import run_launcher
from test_rke2_ingress import EXTERNAL_KONG


ROUTE = "rke2-cilium-migration-qualify"
ACTION = load("qualify", ROOT / "plugins/action/platform_rke2_cilium_qualify.py")
check = ACTION.check
VIP = "192.0.2.20"
TUNNELS = [f"10.42.{i}.1" for i in range(6)]
NODES = {host: f"192.0.2.{i}" for i, host in enumerate(HOSTS, 1)}
MEMBERS = [{"host": h, "node": h, "address": NODES[h], "role": "server" if h in SERVERS else "agent"}
           for h in sorted(HOSTS)]
READY = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
POD_RULE = {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}
GENERATION_LABEL = "generate.kyverno.io/policy-name"


def add(api, kind, name, spec=None, namespace="", **kwargs):
    obj = resource(kind, name, spec, namespace, **kwargs)
    obj["apiVersion"] = ACTION.reader.PATHS[kind].rsplit("/", 1)[0].split("/", 2)[2]
    api[kind].append(obj)
    return obj


def allocations(api, order):
    for kind in ("IPAMBlock", "IPAMHandle", "BlockAffinity", "Node"):
        api[kind] = []
    for i, name in enumerate(order):
        subnet = f"10.42.{HOSTS.index(name)}.0/24"
        node = add(api, "Node", name, {"podCIDR": subnet, "podCIDRs": [subnet]}, status={
            "conditions": READY["conditions"], "nodeInfo": {"kubeletVersion": check.preflight.VERSION, "architecture": "amd64"},
            "addresses": [{"type": "InternalIP", "address": NODES[name]}]})
        labels = {"kubernetes.io/hostname": name, "kubernetes.io/os": "linux"}
        if name in SERVERS:
            labels[check.CONTROL] = "true"
        node["metadata"].update(annotations={policies.TUNNEL: TUNNELS[i]}, labels=labels)
        cidr = f"10.42.{i}.0/26"
        attrs = [{"handle_id": "vxlan-tunnel-addr-" + name, "secondary": {"type": "vxlanTunnelAddress", "node": name}}]
        if name == HOSTS[-1]:
            attrs.append({"handle_id": "cni-handle", "secondary": {"node": name, "namespace": "kyverno", "pod": "admission"}})
        for attr in attrs:
            handle = attr["handle_id"]
            add(api, "IPAMHandle", handle, {"handleID": handle, "block": {cidr: 1}})
        slots = [None] * 64
        slots[1:1 + len(attrs)] = range(len(attrs))
        add(api, "IPAMBlock", name, {"cidr": cidr, "affinity": "host:" + name, "strictAffinity": False,
                                     "allocations": slots, "attributes": attrs,
                                     "unallocated": [j for j, slot in enumerate(slots) if slot is None]})
        add(api, "BlockAffinity", name, {"cidr": cidr, "node": name, "state": "confirmed", "deleted": "false"})


@pytest.fixture
def api(evidence, monkeypatch):
    monkeypatch.setattr(check.preflight, "CHARTS", SYNTHETIC_DIGESTS)
    snapshot = evidence[1][SERVERS[0]]["cluster"]
    api = {kind: [] for kind in ACTION.reader.PATHS}
    for obj in snapshot["objects"] + [o for rows in snapshot["custom_resources"].values() for o in rows]:
        if obj["kind"] in api and obj["kind"] not in ("Pod", "Node", "IPAMBlock"):
            api[obj["kind"]].append(obj)
    for job in api["Job"]:
        pod = job["spec"]["template"]["spec"]
        pod.update(hostNetwork=True, nodeSelector={"kubernetes.io/os": "linux"},
                   tolerations=[{"key": check.CONTROL, "operator": "Exists"}])
        pod["containers"][0]["image"] = check.KLIPPER.split("@")[0]
    api["DaemonSet"][0]["status"] = daemon_status(6)
    allocations(api, HOSTS)
    for ns in ("calico-system", "tigera-operator", "kyverno"):
        add(api, "Namespace", ns)
    for ns in api["Namespace"]:
        ns["metadata"]["labels"] = {"kubernetes.io/metadata.name": ns["metadata"]["name"]}
    for name in HOSTS:
        add(api, "Pod", "kube-proxy-" + name, {"nodeName": name, "hostNetwork": True, "containers": [{"name": "kube-proxy"}]},
            "kube-system", status=dict(READY, podIP=NODES[name], podIPs=[{"ip": NODES[name]}]))
    add(api, "HelmChart", "kube-vip", {"valuesContent": f"config: {{address: {VIP}}}\nenv: {{cp_enable: 'true'}}"}, "kube-system")
    container = {"name": "kube-vip", "env": [{"name": "vip_address", "value": VIP}, {"name": "cp_enable", "value": "true"}]}
    vip = add(api, "DaemonSet", "kube-vip", {"template": {"spec": {"containers": [container]}}}, "kube-system",
              status=daemon_status(3))
    vip["metadata"]["generation"] = 1
    for ns, name, ip in (("kube-system", "rke2-coredns-rke2-coredns", "10.43.0.10"), ("kyverno", "kyverno-svc", "10.43.0.20")):
        add(api, "Service", name, {"clusterIP": ip, "clusterIPs": [ip], "ports": [{"port": 443}]}, ns)
    service = api["Service"][-1]
    service["spec"].update(selector={"app": "kyverno"}, ports=[{"name": "https", "port": 443, "targetPort": "webhook"}])
    dep = add(api, "Deployment", "kyverno-admission-controller", {"replicas": 1, "template": {"spec": {}}}, "kyverno",
              status=dict.fromkeys(("observedGeneration", "replicas", "updatedReplicas", "readyReplicas", "availableReplicas"), 1))
    dep["metadata"]["generation"] = 1
    rs = add(api, "ReplicaSet", "replica", {"template": {"spec": {}}}, "kyverno")
    rs["metadata"]["ownerReferences"] = [{"kind": "Deployment", "apiVersion": "apps/v1", "controller": True,
                                           "name": dep["metadata"]["name"], "uid": dep["metadata"]["uid"]}]
    pod = add(api, "Pod", "admission", {"nodeName": HOSTS[-1], "containers": [{"name": "controller",
              "ports": [{"name": "webhook", "containerPort": 9443}],
              "env": [{"name": "PASSWORD", "value": predecessor.WORKLOAD}]}]}, "kyverno",
              status=dict(READY, podIP="10.42.5.2", podIPs=[{"ip": "10.42.5.2"}]))
    pod["metadata"]["labels"] = {"app": "kyverno"}
    pod["metadata"]["ownerReferences"] = [{"kind": "ReplicaSet", "apiVersion": "apps/v1", "controller": True,
                                           "name": "replica", "uid": rs["metadata"]["uid"]}]
    endpoint = {"addresses": ["10.42.5.2"], "conditions": {"ready": True},
                "targetRef": {"kind": "Pod", "name": "admission", "namespace": "kyverno", "uid": pod["metadata"]["uid"]}}
    item = add(api, "EndpointSlice", "admission", namespace="kyverno", endpoints=[endpoint], addressType="IPv4",
               ports=[{"name": "https", "port": 9443, "protocol": "TCP"}])
    item["metadata"]["labels"] = {"kubernetes.io/service-name": "kyverno-svc"}
    item["metadata"]["ownerReferences"] = [{"kind": "Service", "apiVersion": "v1", "name": "kyverno-svc",
                                            "uid": service["metadata"]["uid"], "controller": True}]
    client = {"service": {"name": "kyverno-svc", "namespace": "kyverno", "path": "/policyvalidate", "port": 443},
              "caBundle": predecessor.POLICY}
    hook = {"name": "validate-policy.kyverno.svc", "failurePolicy": "Fail", "clientConfig": client,
            "rules": [dict(POD_RULE, apiGroups=["kyverno.io"], resources=["policies", "clusterpolicies"],
                           operations=["CREATE", "UPDATE"])]}
    add(api, "ValidatingWebhookConfiguration", "kyverno-policy-validating-webhook-cfg", webhooks=[hook])
    return api


def indexed(api):
    return check.index(api, ACTION.reader.PATHS)


def test_network_and_ingress(api, evidence):
    local = evidence[1][SERVERS[0]]
    blockers = []
    summary = check.network(api, indexed(api), local, MEMBERS, predecessor.NETWORK, VIP, blockers)
    assert not blockers and summary["kube_proxy"] == 6 and summary["calico_blocks"] == 6
    check.ingress_absence(api, {})
    add(api, "IngressClass", "traefik")
    with pytest.raises(ValueError):
        check.ingress_absence(api, {})
    api["Pod"][0]["status"]["conditions"] = []
    with pytest.raises(ValueError):
        check.network(api, indexed(api), local, MEMBERS, predecessor.NETWORK, VIP, [])


def test_only_allowlisted_failure_stages_cross_action_boundary(api, evidence):
    member = next(m for m in MEMBERS if m["host"] == SERVERS[0])
    for fields, expected in (
        ({"host_error": "image-cache", "api_error": "IPAMHandle"}, ["host-image-cache", "server-api-ipamhandle"]),
        ({"host_error": predecessor.TOKEN, "api_error": [predecessor.WORKLOAD]}, ["host-prerequisites", "server-api"]),
        ({"host": GOOD, "api": api, "api_error": "Node"}, ["server-api-node"]),
    ):
        row = ACTION.assess(dict(fields, local=evidence[1][SERVERS[0]]), member, MEMBERS, predecessor.NETWORK, {}, None)
        assert row["observed"] is False and row["blocked"] is True
        assert row["summary"]["unknown"] == expected
        predecessor.assert_sanitized(row)
    for peer in (1, 5, True, 0, 6, predecessor.TOKEN, [predecessor.WORKLOAD]):
        data = {"host_error": "peer-result", "route_peer": peer, "local": evidence[1][SERVERS[0]], "api": api}
        row = ACTION.assess(data, member, MEMBERS, predecessor.NETWORK, {"rke2_kube_vip_api_vip": VIP}, None)
        assert row["observed"] is False and row["blocked"] is True
        assert row["summary"]["unknown"] == ["host-routes"]
        assert row["summary"]["route_failure"] == "peer-result"
        assert row["summary"].get("route_peer") == (peer if type(peer) is int and peer in (1, 5) else None)
        predecessor.assert_sanitized(row)
    api["Namespace"][0]["metadata"]["namespace"] = "invalid"
    with pytest.raises(ValueError):
        indexed(api)


def policy_reference(api):
    for i in range(4):
        add(api, "NetworkPolicy", f"runner-{i}", {}, f"namespace-{i}")
    return {"nodes": NODES, "pool": "10.42.0.0/16", "policies": {
        f"namespace-{i}/runner-{i}": check.policy.digest({}) for i in range(4)}}


def test_all_six_tunnel_owners_are_verified_and_distinguishable(api):
    reference = policy_reference(api)
    snapshot = SimpleNamespace(listing=lambda path, kind: api[kind], Rejected=ValueError)
    seen = set()
    for owners in permutations(HOSTS):
        allocations(api, owners)
        ip = f"10.42.{owners.index(HOSTS[-1])}.2"
        api["Pod"][-1]["status"].update(podIP=ip, podIPs=[{"ip": ip}])
        report = policies.ACTION.policy.observe(snapshot, reference)
        assert policies.ACTION.validate_report(report)
        blockers = []
        current = check.ownership(api, indexed(api), MEMBERS, reference, blockers)
        assert not blockers and current["policies"] == report["policies"]
        assert current["tunnel_owners"] == report["tunnel_owners"] == [sorted(HOSTS).index(n) + 1 for n in owners]
        assert current["tunnel_mapping_sha256"] == report["tunnel_mapping_sha256"]
        assert current["allocated_tunnels"] == 6 and current["allocated_pods"] == 1
        assert not any(v in json.dumps(current) for v in (*TUNNELS, *HOSTS, *NODES.values(), "cni-handle"))
        seen.add(current["tunnel_ownership_sha256"])
    assert len(seen) == 720


def test_ownership_binds_addresses_and_nodes_independently_of_list_order(api):
    reference = policy_reference(api)
    snapshot = SimpleNamespace(listing=lambda path, kind: api[kind], Rejected=ValueError)

    def evidence():
        report = policies.ACTION.policy.observe(snapshot, reference)
        current = check.ownership(api, indexed(api), MEMBERS, reference, [])
        assert policies.ACTION.validate_report(report)
        assert all(current[key] == value for key, value in report.items())
        return current

    original = evidence()
    # Moving one tunnel within its block leaves all six ordinal positions unchanged.
    api["Node"][0]["metadata"]["annotations"][policies.TUNNEL] = "10.42.0.3"
    block = api["IPAMBlock"][0]["spec"]
    block["allocations"][1], block["allocations"][3] = None, 0
    block["unallocated"].remove(3)
    block["unallocated"].append(1)
    moved = evidence()
    assert moved["tunnel_owners"] == original["tunnel_owners"]
    assert moved["tunnel_mapping_sha256"] != original["tunnel_mapping_sha256"]
    assert moved["tunnel_ownership_sha256"] != original["tunnel_ownership_sha256"]
    for rows in api.values():
        rows.reverse()
    assert evidence() == moved
    api["Node"][0]["metadata"]["uid"] = "replacement"
    replacement = evidence()
    assert replacement["tunnel_mapping_sha256"] != moved["tunnel_mapping_sha256"]
    assert replacement["tunnel_ownership_sha256"] != moved["tunnel_ownership_sha256"]
    indexed(api)["Namespace//kube-system"]["metadata"]["uid"] = "other-cluster"
    assert evidence()["tunnel_ownership_sha256"] != replacement["tunnel_ownership_sha256"]


def test_unadvertised_seventh_vxlan_allocation_blocks_both_checks(api):
    reference = policy_reference(api)
    block = api["IPAMBlock"][0]["spec"]
    block["allocations"][3] = 0
    block["unallocated"].remove(3)
    api["IPAMHandle"][0]["spec"]["block"][block["cidr"]] = 2
    snapshot = SimpleNamespace(listing=lambda path, kind: api[kind], Rejected=ValueError)
    report = policies.ACTION.policy.observe(snapshot, reference)
    assert report["policies"]["matched"] == 4 and report["tunnel_owners"] is None
    assert not policies.ACTION.validate_report(report)
    with pytest.raises(ValueError):
        check.ownership(api, indexed(api), MEMBERS, reference, [])


def test_incomplete_allocation_evidence_fails_closed(api):
    reference = policy_reference(api)
    for fault in ("annotation", "affinity", "affinity-type", "slot", "handle", "handle-key", "orphan", "free", "duplicate-pod"):
        bad = deepcopy(api)
        if fault == "annotation":
            bad["Node"][0]["metadata"]["annotations"][policies.TUNNEL] = TUNNELS[2]
        elif fault == "affinity":
            bad["BlockAffinity"][0]["spec"]["state"] = "pending"
        elif fault == "affinity-type":
            bad["BlockAffinity"][0]["spec"]["type"] = "virtual"
        elif fault == "slot":
            bad["IPAMBlock"][-1]["spec"]["allocations"][2] = True
        elif fault == "handle":
            bad["IPAMHandle"][0]["spec"]["block"] = {"10.42.0.0/26": True}
        elif fault == "handle-key":
            bad["IPAMHandle"][0]["spec"]["block"] = {"10-42-0-0-26": 1}
        elif fault == "orphan":
            bad["Pod"].pop()
        elif fault == "duplicate-pod":
            duplicate = deepcopy(bad["Pod"][-1])
            duplicate["metadata"].update(name="second", uid="second")
            bad["Pod"].append(duplicate)
            bad["IPAMBlock"][-1]["spec"]["allocations"][2] = None
            bad["IPAMBlock"][-1]["spec"]["unallocated"].append(2)
            bad["IPAMHandle"].pop()
        else:
            bad["IPAMBlock"][-1]["spec"]["unallocated"].pop()
        with pytest.raises(ValueError):
            check.ownership(bad, indexed(bad), MEMBERS, reference, [])


def test_dependency_review_and_unknowns(api):
    def assess(data):
        objects, blockers = indexed(data), []
        results = [check.admission(data, objects, blockers), check.workloads(data, objects, blockers),
                   check.scheduling(objects, MEMBERS, blockers)]
        predecessor.assert_sanitized(results)
        return results, blockers

    assert assess(api)[1] == []
    hook = deepcopy(api["ValidatingWebhookConfiguration"][0]["webhooks"][0])
    hook.update(name="sensitive", rules=[POD_RULE], objectSelector={"matchLabels": {"x": "y"}})
    add(api, "MutatingWebhookConfiguration", "private", webhooks=[hook])
    results, blockers = assess(api)
    assert results[0]["kyverno_fail_closed_candidates"] == 1 and blockers == ["bootstrap-admission-review"]
    hook["namespaceSelector"] = {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn",
                                                       "values": [*check.BOOTSTRAP_NAMESPACES, check.CHART_NAMESPACE]}]}
    assert assess(api)[1] == []
    add(api, "ValidatingAdmissionPolicy", "policy", {"matchConstraints": {"resourceRules": [POD_RULE]}})
    binding = add(api, "ValidatingAdmissionPolicyBinding", "binding", {"policyName": "policy", "validationActions": ["Deny"]})
    assert assess(api)[1] == ["bootstrap-admission-review"]
    binding["spec"]["matchResources"] = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "apps-job"}}}
    assert assess(api)[1] == []
    add(api, "PersistentVolumeClaim", "claim", {}, "other")
    add(api, "Namespace", "platform-network-smoke")
    pdb = add(api, "PodDisruptionBudget", "budget", {}, "kyverno", status={"observedGeneration": 1, "disruptionsAllowed": 0})
    pdb["metadata"]["generation"] = 1
    api["EndpointSlice"][0]["endpoints"][0]["conditions"]["ready"] = False
    for node in api["Node"][1:]:
        node["spec"]["taints"] = [{"key": "foreign", "effect": "NoSchedule"}]
    assert set(assess(api)[1]) == {"kyverno-endpoints", "workload-disruption", "storage-or-stateful-workloads",
                                  "retained-smoke-namespace", "bootstrap-placement"}
    for field in ("observedGeneration", "disruptionsAllowed"):
        broken = deepcopy(api)
        broken["PodDisruptionBudget"][0]["status"][field] = False
        with pytest.raises(ValueError):
            assess(broken)


def test_pdb_review_includes_available_budgets_but_prioritizes_blockers(api):
    labels = {"app": predecessor.WORKLOAD}
    api["Deployment"][-1]["spec"]["template"]["metadata"] = {"labels": labels}
    status = {"observedGeneration": 1, "disruptionsAllowed": 0, "currentHealthy": 1, "desiredHealthy": 1,
              "expectedPods": 1, "conditions": [{"type": "DisruptionAllowed", "status": "False",
                                                "reason": "InsufficientPods", "message": predecessor.TOKEN}]}

    def budget(ns, name, **updates):
        obj = add(api, "PodDisruptionBudget", name, {"selector": {"matchLabels": labels}}, ns,
                  status=dict(status, **updates))
        obj["metadata"]["generation"] = 1
        return obj

    available = budget("kyverno", "available", disruptionsAllowed=1, desiredHealthy=0,
                       conditions=[{"type": "DisruptionAllowed", "status": "True", "reason": "SufficientPods"}])
    available["spec"] = {"selector": {}, "maxUnavailable": "25%", "unhealthyPodEvictionPolicy": "AlwaysAllow"}
    blocked = budget("kyverno", predecessor.POLICY)
    blocked["spec"]["minAvailable"] = 1
    unknown = budget("private-namespace", "private-budget", currentHealthy=True, desiredHealthy=-1,
                     expectedPods=predecessor.TOKEN, conditions=[{"type": "DisruptionAllowed", "reason": predecessor.TOKEN}])
    unknown["spec"].update(maxUnavailable=predecessor.WORKLOAD, unhealthyPodEvictionPolicy=predecessor.TOKEN)
    blockers = []
    summary = check.workloads(api, indexed(api), blockers)
    assert blockers == ["workload-disruption"] and summary["pdbs"] == 3 and summary["pdbs_without_headroom"] == 2
    assert summary["pdb_review"] == [
        {"name_sha256": check.core.sha("kyverno/" + predecessor.POLICY), "deployment_candidates": ["kyverno-admission"],
         "min_available": 1, "max_unavailable": None, "unhealthy_pod_eviction_policy": None, "disruptions_allowed": 0,
         "selected_pods": 0, "selected_pod_owners": {},
         "current_healthy": 1, "desired_healthy": 1, "expected_pods": 1, "reason": "InsufficientPods"},
        {"name_sha256": check.core.sha("private-namespace/private-budget"), "deployment_candidates": [],
         "min_available": None, "max_unavailable": None, "unhealthy_pod_eviction_policy": None, "disruptions_allowed": 0,
         "selected_pods": 0, "selected_pod_owners": {},
         "current_healthy": None, "desired_healthy": None, "expected_pods": None, "reason": "unknown"},
        {"name_sha256": check.core.sha("kyverno/available"), "deployment_candidates": ["kyverno-admission"],
         "min_available": None, "max_unavailable": "25%", "unhealthy_pod_eviction_policy": "AlwaysAllow",
         "disruptions_allowed": 1, "selected_pods": 1, "selected_pod_owners": {"kyverno-admission": 1},
         "current_healthy": 1, "desired_healthy": 0, "expected_pods": 1, "reason": "SufficientPods"},
    ]
    predecessor.assert_sanitized(summary)
    blocked["spec"]["selector"] = {"matchLabels": {"app": "different"}}
    malformed = budget("kyverno", "zz-malformed")
    malformed["spec"]["selector"] = {"matchExpressions": [predecessor.TOKEN]}
    for i in range(7):
        budget("z", str(i))
    api["PodDisruptionBudget"].reverse()
    summary = check.workloads(api, indexed(api), [])
    assert summary["pdbs_without_headroom"] == 10 and len(summary["pdb_review"]) == 8
    assert all(row["disruptions_allowed"] == 0 for row in summary["pdb_review"])
    assert summary["pdb_review"][0]["deployment_candidates"] == []
    for field in ("deployment_candidates", "selected_pods", "selected_pod_owners"):
        assert summary["pdb_review"][1][field] is None
    predecessor.assert_sanitized(summary)


def test_pdb_spec_diagnostics_are_typed_and_do_not_decide_headroom(api):
    pdb = add(api, "PodDisruptionBudget", "available", {}, "kyverno",
              status={"observedGeneration": 1, "disruptionsAllowed": 1})
    pdb["metadata"]["generation"] = 1
    for spec, expected in (
        ({"maxUnavailable": 0}, (None, 0)), ({"minAvailable": "100%"}, ("100%", None)),
        ({"minAvailable": 1, "maxUnavailable": 1}, (None, None)),
        *(({"minAvailable": value}, (None, None)) for value in (True, -1, 2**31, "1", "101%", "0" * 500 + "%", [])),
    ):
        pdb["spec"] = spec
        blockers = []
        row, = check.workloads(api, indexed(api), blockers)["pdb_review"]
        assert not blockers and (row["min_available"], row["max_unavailable"]) == expected


def test_pdb_selection_uses_pod_labels_and_both_controller_identities(api, monkeypatch):
    ns = "calico-system"
    pdb = add(api, "PodDisruptionBudget", predecessor.POLICY, {}, ns,
              status={"observedGeneration": 1, "disruptionsAllowed": 0})
    pdb["metadata"]["generation"] = 1
    dep = indexed(api)["Deployment/calico-system/calico-typha"]
    rs = add(api, "ReplicaSet", predecessor.WORKLOAD, {}, ns)
    pod = add(api, "Pod", predecessor.TOKEN, {}, ns, status=READY)
    pod["metadata"]["labels"] = api["Pod"][0]["metadata"]["labels"] = {"app": "typha"}
    for child, parent in ((pod, rs), (rs, dep)):
        child["metadata"]["ownerReferences"] = [{"controller": True, "apiVersion": "apps/v1", "kind": parent["kind"],
                                                  "name": parent["metadata"]["name"], "uid": parent["metadata"]["uid"]}]
    extra = add(api, "Pod", "other", {"hostNetwork": True}, ns, status=READY)

    def selection():
        blockers = []
        review, = check.workloads(api, indexed(api), blockers)["pdb_review"]
        assert blockers == ["workload-disruption"]
        predecessor.assert_sanitized(review)
        return review["selected_pods"], review["selected_pod_owners"]

    assert selection() == (0, {})  # Omitted policy/v1 selector.
    pdb["spec"]["selector"] = {"matchLabels": {"app": "typha"}}
    assert selection() == (1, {"typha": 1})
    pdb["spec"]["selector"] = {"matchExpressions": [{"key": "app", "operator": "Exists"}]}
    assert selection() == (1, {"typha": 1})
    ref, = rs["metadata"]["ownerReferences"]
    for bad in ({"uid": "stale"}, {"controller": 1}, {"apiVersion": "apps/v1beta1"}, {"kind": "DaemonSet"}):
        with monkeypatch.context() as patch:
            patch.setitem(rs["metadata"], "ownerReferences", [dict(ref, **bad)])
            assert selection() == (1, {"unattributed": 1})
    with monkeypatch.context() as patch:
        patch.setitem(dep["metadata"], "name", predecessor.POLICY)
        patch.setitem(ref, "name", predecessor.POLICY)
        assert selection() == (1, {"unattributed": 1})
    extra["metadata"]["ownerReferences"] = [dict(pod["metadata"]["ownerReferences"][0], uid="stale")]
    pdb["spec"]["selector"] = {}
    assert selection() == (2, {"typha": 1, "unattributed": 1})
    for selector in ({"matchLabels": {"missing": None}}, {"matchExpressions": {}}):
        pdb["spec"]["selector"] = selector
        assert selection() == (None, None)


def test_optional_webhook_lists_do_not_replace_required_kyverno_validation(api):
    required, = api["ValidatingWebhookConfiguration"]
    add(api, "ValidatingWebhookConfiguration", "inactive")
    add(api, "MutatingWebhookConfiguration", "empty", webhooks=[])
    blockers = []
    counts = check.admission(api, indexed(api), blockers)
    assert counts["webhooks"] == counts["kyverno_webhooks"] == 1 and not blockers
    del required["webhooks"]
    for fields in ({}, {"webhooks": []}):
        api["ValidatingWebhookConfiguration"][0] = dict(required, **fields)
        blockers = []
        counts = check.admission(api, indexed(api), blockers)
        assert counts["webhooks"] == 0 and blockers == ["kyverno-validation-webhook"]


def add_generation_hook(api):
    hook = {
        "name": "protect-generation-labels.kyverno.svc", "failurePolicy": "Fail", "matchPolicy": "Equivalent",
        "sideEffects": "None", "timeoutSeconds": 10, "admissionReviewVersions": ["v1"],
        "clientConfig": {"caBundle": predecessor.POLICY, "service": {
            "namespace": "kyverno", "name": "kyverno-svc", "path": "/protect-generation-labels", "port": 443}},
        "rules": [{"apiGroups": ["*"], "apiVersions": ["*"], "resources": ["*/*"], "scope": "*",
                   "operations": ["CREATE", "UPDATE"]}],
        "namespaceSelector": {},
        "objectSelector": {"matchExpressions": [{"key": GENERATION_LABEL, "operator": "Exists"}]},
    }
    return add(api, "ValidatingWebhookConfiguration", "kyverno-resource-validating-webhook-cfg", webhooks=[hook])


def test_generation_review_counts_existing_objects_and_pod_templates_separately(api):
    config = add_generation_hook(api)
    hook, = config["webhooks"]
    # Kyverno can register other policy hooks in the same configuration.
    config["webhooks"].append(dict(hook, name=predecessor.WORKLOAD, rules=[POD_RULE], failurePolicy="Ignore"))
    api["Node"][0]["metadata"]["labels"][GENERATION_LABEL] = ""
    api["Pod"][0]["metadata"]["labels"] = {"app.kubernetes.io/managed-by": "kyverno"}
    api["IPAMHandle"][0]["metadata"]["annotations"] = {GENERATION_LABEL: predecessor.TOKEN}
    policy = add(api, "NetworkPolicy", predecessor.POLICY, {}, "private-namespace")
    policy["metadata"]["labels"] = {GENERATION_LABEL: predecessor.WORKLOAD}
    template = {"metadata": {"labels": {GENERATION_LABEL: predecessor.TOKEN}}, "spec": {}}
    kinds = ("Deployment", "DaemonSet", "ReplicaSet", "Job", "StatefulSet")
    add(api, "StatefulSet", "example", {"template": {}}, "other")
    for kind in kinds:
        api[kind][0]["spec"]["template"]["metadata"] = template["metadata"]
    add(api, "CronJob", "example", {"jobTemplate": {"spec": {"template": template}}}, "other")

    blockers = []
    summary = check.admission(api, indexed(api), blockers)
    assert blockers == ["bootstrap-admission-review"] and summary["fail_closed_candidates"] == 1
    assert len(summary["webhook_review"][0]["request_matches"]) == 38
    review = summary["kyverno_generation_protection"]
    assert review["registration"] == "matched"
    assert review["objects"] == {"total": len(indexed(api)), "matches": 2, "unknown": 0,
                                 "matches_by_kind": {"NetworkPolicy": 1, "Node": 1}}
    assert review["pod_templates"] == {"total": sum(len(api[k]) for k in kinds) + 1, "matches": 6, "unknown": 0,
                                       "matches_by_kind": dict.fromkeys((*kinds, "CronJob"), 1)}
    paths = {path.split("/", 2)[2] for path in ACTION.reader.PATHS.values()}
    updates = {version + "/" + resource.split("/")[0] for _, version, resource, operations in check.REVIEW_REQUESTS
               if "UPDATE" in operations}
    assert review["uncollected_updates"] == sorted(updates - paths)
    predecessor.assert_sanitized(summary)
    assert GENERATION_LABEL not in json.dumps(summary) and "private-namespace" not in json.dumps(summary)


def test_generation_review_distinguishes_incomplete_labels_from_absence(api):
    config = add_generation_hook(api)
    hook, = config["webhooks"]
    del hook["namespaceSelector"], hook["rules"][0]["scope"]  # Before API defaulting.
    api["Job"][0]["spec"]["template"]["metadata"] = {"labels": {GENERATION_LABEL: ""}}
    api["IPAMHandle"][0]["metadata"]["labels"] = {GENERATION_LABEL: False}
    api["ReplicaSet"][0]["spec"]["template"] = None
    add(api, "CronJob", "example", {"jobTemplate": {"metadata": {"labels": {GENERATION_LABEL: predecessor.TOKEN}}}},
        "other")
    blockers = []
    review = check.admission(api, indexed(api), blockers)["kyverno_generation_protection"]
    assert blockers == ["bootstrap-admission-review"] and review["registration"] == "matched"
    assert review["objects"]["unknown"] == 1 and review["objects"]["matches"] == 0
    assert review["pod_templates"]["unknown"] == 2 and review["pod_templates"]["matches"] == 1
    predecessor.assert_sanitized(review)


def test_generation_review_requires_unique_pinned_registration_without_changing_gate(api):
    config = add_generation_hook(api)
    for change, expected, blocked in (
        (lambda c, h: c["metadata"].update(name=predecessor.TOKEN), "absent", True),
        (lambda c, h: h.update(name=predecessor.TOKEN), "absent", True),
        (lambda c, h: c["webhooks"].append(h), "ambiguous", True),
        (lambda c, h: c["metadata"].update(deletionTimestamp=predecessor.TOKEN), "mismatch", True),
        (lambda c, h: h.update(objectSelector={}), "selector-mismatch", True),
        (lambda c, h: h["objectSelector"]["matchExpressions"][0].update(operator="DoesNotExist"), "selector-mismatch", True),
        (lambda c, h: h["objectSelector"].update(matchLabels={"x": predecessor.TOKEN}), "selector-mismatch", True),
        (lambda c, h: h.update(namespaceSelector={"matchLabels": {"x": predecessor.POLICY}}), "mismatch", True),
        (lambda c, h: h.update(matchConditions=[{"expression": predecessor.WORKLOAD}]), "mismatch", True),
        (lambda c, h: h["clientConfig"]["service"].update(path="/policyvalidate"), "mismatch", True),
        (lambda c, h: h["clientConfig"]["service"].update(port=443.0), "mismatch", True),
        (lambda c, h: h.update(clientConfig={"url": predecessor.TOKEN}), "mismatch", True),
        (lambda c, h: h["clientConfig"].update(caBundle=""), "mismatch", True),
        (lambda c, h: h["rules"][0].update(resources=["*"]), "mismatch", True),
        (lambda c, h: h["rules"].append(POD_RULE), "mismatch", True),
        (lambda c, h: h.update(timeoutSeconds=10.0), "mismatch", True),
        (lambda c, h: h.update(matchPolicy="Exact"), "mismatch", True),
        (lambda c, h: h.update(failurePolicy="Ignore"), "mismatch", False),
        (lambda c, h: h["rules"][0].update(operations=["CONNECT"]), "mismatch", False),
    ):
        candidate = deepcopy(config)
        change(candidate, candidate["webhooks"][0])
        api["ValidatingWebhookConfiguration"][-1] = candidate
        blockers = []
        summary = check.admission(api, indexed(api), blockers)
        assert summary["kyverno_generation_protection"] == {"registration": expected}
        assert blockers == (["bootstrap-admission-review"] if blocked else [])
        predecessor.assert_sanitized(summary)


def test_webhook_review_pairs_operations_with_matching_requests_and_redacts_inputs(api):
    base = api["ValidatingWebhookConfiguration"][0]["webhooks"][0]
    ns = next(o for o in api["Namespace"] if o["metadata"]["name"] == "tigera-operator")
    ns["metadata"]["labels"]["review"] = predecessor.TOKEN
    hook = dict(base, name=predecessor.WORKLOAD, matchPolicy="Exact",
                namespaceSelector={"matchLabels": {"review": predecessor.TOKEN}},
                objectSelector={"matchLabels": {"private": predecessor.WORKLOAD}},
                matchConditions=[{"name": "private", "expression": predecessor.POLICY}],
                rules=[POD_RULE, dict(POD_RULE, apiGroups=["batch"], resources=["jobs"]),
                       dict(POD_RULE, apiVersions=["v2"], operations=["DELETE"]),
                       dict(POD_RULE, apiGroups=["apiextensions.k8s.io"], resources=["customresourcedefinitions"],
                            operations=["DELETE"], scope="Cluster")])
    add(api, "MutatingWebhookConfiguration", predecessor.TOKEN, webhooks=[hook])
    blockers = []
    summary = check.admission(api, indexed(api), blockers)
    assert blockers == ["bootstrap-admission-review"] and summary["bootstrap_candidates"] == 1
    row, = summary["webhook_review"]
    assert row == {
        "kind": "MutatingWebhookConfiguration", "kyverno": True, "failure_policy": "Fail", "match_policy": "Exact",
        "name_sha256": check.core.sha(f"MutatingWebhookConfiguration/{predecessor.TOKEN}/{predecessor.WORKLOAD}"),
        "object_selector": True, "match_conditions": True,
        "namespace_selector_matches": {"kube-system": False, "tigera-operator": True, "calico-system": False,
                                        "cilium-secrets": False, "kyverno": False},
        "request_matches": {"tigera-operator/v1/pods": ["CREATE"], "tigera-operator/batch/v1/jobs": ["CREATE"],
                            "cluster/apiextensions.k8s.io/v1/customresourcedefinitions": ["DELETE"]},
    }
    predecessor.assert_sanitized(summary)


def test_webhook_review_is_bounded_and_keeps_conservative_blockers(api):
    base = api["ValidatingWebhookConfiguration"][0]["webhooks"][0]
    ignored = [dict(base, name=f"private-{i}", failurePolicy="Ignore", clientConfig={"url": predecessor.TOKEN},
                    rules=[dict(POD_RULE, resources=["*/*"], apiGroups=["*"], operations=["*"], apiVersions=["*"])])
               for i in range(10)]
    ignored[0]["namespaceSelector"] = {"matchLabels": {}, "matchExpressions": []}
    add(api, "MutatingWebhookConfiguration", predecessor.POLICY, webhooks=ignored)
    # The chart creates RBAC in cilium-secrets, but no Pods. A conservative match must still block.
    closed = dict(base, name=predecessor.WORKLOAD, rules=[POD_RULE],
                  namespaceSelector={"matchLabels": {"kubernetes.io/metadata.name": "cilium-secrets"}})
    add(api, "ValidatingWebhookConfiguration", predecessor.TOKEN, webhooks=[closed])
    blockers = []
    summary = check.admission(api, indexed(api), blockers)
    assert blockers == ["bootstrap-admission-review"]
    assert summary["bootstrap_candidates"] == 11 and summary["kyverno_fail_closed_candidates"] == 1
    first, *others = summary["webhook_review"]
    assert first["kyverno"] and first["failure_policy"] == "Fail" and first["request_matches"] == {}
    assert first["namespace_selector_matches"]["cilium-secrets"] is True
    assert not first["object_selector"] and not first["match_conditions"]
    assert len(others) == 7 and all(row["failure_policy"] == "Ignore" and not row["kyverno"] for row in others)
    matches = others[0]["request_matches"]
    assert "CREATE" in matches["kube-system/apps/v1/daemonsets"]
    assert "CREATE" in matches["cilium-secrets/rbac.authorization.k8s.io/v1/roles"]
    assert "CREATE" in matches["kyverno/v1/pods"]
    for row in others:
        assert "bastion-system" not in row["namespace_selector_matches"]
        assert not any(k.startswith("bastion-system/") for k in row["request_matches"])
    predecessor.assert_sanitized(summary)
    for hook in ignored[:8]:
        hook["failurePolicy"] = "Fail"
    summary = check.admission(api, indexed(api), [])
    assert summary["bootstrap_candidates"] == 11 and summary["fail_closed_candidates"] == 9
    first, *others = summary["webhook_review"]
    assert first["kyverno"] and len(others) == 7
    assert all(row["failure_policy"] == "Fail" and not row["kyverno"] for row in others)


def test_webhook_review_respects_scope_subresources_and_namespace_object_labels(api):
    base = api["ValidatingWebhookConfiguration"][0]["webhooks"][0]
    hook = dict(base, failurePolicy="Ignore", rules=[
        dict(POD_RULE, scope="Cluster", resources=["*"], operations=["*"]),
        dict(POD_RULE, scope="Namespaced", resources=["*/status"], operations=["UPDATE"]),
        dict(POD_RULE, apiGroups=["networking.k8s.io"], resources=["networkpolicies"], operations=["UPDATE"]),
    ])
    add(api, "ValidatingWebhookConfiguration", "example", webhooks=[hook])
    blockers = []
    row, = check.admission(api, indexed(api), blockers)["webhook_review"]
    assert not blockers and row["match_policy"] == "Equivalent"
    assert row["request_matches"] == {
        "cluster/v1/nodes": ["UPDATE"], "cilium-secrets/v1/namespaces": ["CREATE"],
        "tigera-operator/v1/namespaces": ["DELETE"], "kube-system/v1/services/status": ["UPDATE"],
    }
    hook["namespaceSelector"] = {"matchLabels": {"kubernetes.io/metadata.name": "kyverno"}}
    row, = check.admission(api, indexed(api), blockers)["webhook_review"]
    assert not blockers and row["request_matches"] == {"cluster/v1/nodes": ["UPDATE"]}


def test_admission_failures_preserve_the_unknown_and_hide_object_data(api, evidence):
    member = next(m for m in MEMBERS if m["host"] == SERVERS[0])
    for stage, change in (
        ("bootstrap-namespaces", lambda a: a["Namespace"][0]["metadata"].pop("labels")),
        ("kyverno-rollout", lambda a: a["Deployment"][-1]["status"].update(readyReplicas=0)),
        ("kyverno-service", lambda a: a["Service"][-1]["spec"].update(ports=[])),
        ("endpoint-slice", lambda a: a["EndpointSlice"][0]["metadata"]["ownerReferences"][0].update(uid=predecessor.TOKEN)),
        ("endpoint-pod", lambda a: a["EndpointSlice"][0]["endpoints"][0]["targetRef"].update(uid=predecessor.TOKEN)),
        ("endpoint-controller", lambda a: a["ReplicaSet"][-1]["metadata"]["ownerReferences"][0].update(uid=predecessor.TOKEN)),
        ("endpoint-port", lambda a: a["Service"][-1]["spec"]["ports"][0].update(targetPort=predecessor.TOKEN)),
        ("webhook-list", lambda a: add(a, "MutatingWebhookConfiguration", predecessor.TOKEN, webhooks=None)),
        ("webhook-list", lambda a: a["ValidatingWebhookConfiguration"][0].update(webhooks={})),
        ("webhook-list", lambda a: a["ValidatingWebhookConfiguration"][0].update(webhooks=[{}] * 501)),
        ("webhook-client", lambda a: a["ValidatingWebhookConfiguration"][0]["webhooks"][0].pop("clientConfig")),
        ("webhook-rules", lambda a: a["ValidatingWebhookConfiguration"][0]["webhooks"][0].pop("rules")),
        ("webhook-rules", lambda a: a["ValidatingWebhookConfiguration"][0]["webhooks"][0].update(rules=[])),
        ("webhook-match", lambda a: a["ValidatingWebhookConfiguration"][0]["webhooks"][0].update(namespaceSelector=False)),
        ("policy-binding", lambda a: add(a, "ValidatingAdmissionPolicyBinding", predecessor.POLICY,
                                         {"policyName": predecessor.TOKEN, "validationActions": ["Deny"]})),
    ):
        bad = deepcopy(api)
        change(bad)
        data = {"host": GOOD, "local": evidence[1][SERVERS[0]], "api": bad}
        row = ACTION.assess(data, member, MEMBERS, predecessor.NETWORK, {"rke2_kube_vip_api_vip": VIP}, {})
        assert row["observed"] is False and row["blocked"] is True
        assert "admission" in row["summary"]["unknown"] and "admission" not in row["summary"]
        assert row["summary"]["admission_failure"] == stage
        assert "workloads" in row["summary"]
        predecessor.assert_sanitized(row)


def test_bootstrap_jobs_and_operator_have_separate_placement_constraints(api):
    def placement():
        blockers = []
        counts = check.scheduling(indexed(api), MEMBERS, blockers)
        return counts["operator_hostname_domains"], counts["control_plane_candidates"], blockers

    for node in api["Node"][:3]:
        node["spec"]["taints"] = [{"key": "reserved", "effect": "NoSchedule", "value": "helm"}]
    assert placement() == (3, 0, ["bootstrap-placement"])
    job, other = (j["spec"]["template"]["spec"] for j in api["Job"])
    job["tolerations"].append({"operator": "Exists", "effect": "NoSchedule"})
    other["tolerations"].append({"key": "reserved", "value": "helm", "effect": "NoExecute"})
    assert placement() == (3, 0, ["bootstrap-placement"])
    other["tolerations"][-1]["effect"] = "NoSchedule"
    assert placement() == (3, 3, [])
    job["nodeSelector"][check.CONTROL] = "different"
    assert placement() == (3, 0, ["bootstrap-placement"])


def test_namespaced_cilium_admission_and_kyverno_rule_coverage(api):
    config = api["ValidatingWebhookConfiguration"][0]
    hook, = config["webhooks"]
    rule, = hook["rules"]
    for change in ({"apiGroups": ["unrelated"]}, {"apiVersions": ["v2"]}, {"resources": ["policies"]},
                   {"operations": ["UPDATE"]}, {"scope": "Cluster"}):
        hook["rules"] = [dict(rule, **change)]
        blockers = []
        check.admission(api, indexed(api), blockers)
        assert blockers == ["kyverno-validation-webhook"]
    hook["rules"] = [rule]
    targets = [dict(POD_RULE, apiGroups=["cilium.io"], apiVersions=["v2"], resources=["ciliumendpoints"],
                    scope="Namespaced")]
    add(api, "MutatingWebhookConfiguration", "private", webhooks=[dict(hook, rules=targets)])
    blockers = []
    counts = check.admission(api, indexed(api), blockers)
    assert counts["fail_closed_candidates"] == 1 and blockers == ["bootstrap-admission-review"]


def test_admission_covers_rendered_namespace_rbac_and_operator_updates(api):
    base, = api["ValidatingWebhookConfiguration"][0]["webhooks"]
    hook = dict(base, namespaceSelector={"matchLabels": {"kubernetes.io/metadata.name": "cilium-secrets"}})
    config = add(api, "MutatingWebhookConfiguration", "example", webhooks=[hook])
    for group, resource, action in (("rbac.authorization.k8s.io", "roles", "CREATE"),
                                    ("coordination.k8s.io", "leases", "UPDATE"), ("", "nodes/status", "UPDATE")):
        hook["rules"] = [dict(POD_RULE, apiGroups=[group], resources=[resource], operations=[action])]
        blockers = []
        check.admission(api, indexed(api), blockers)
        assert blockers == ["bootstrap-admission-review"]
        hook["namespaceSelector"] = {}
    api["MutatingWebhookConfiguration"].remove(config)
    add(api, "Namespace", "cilium-secrets")
    blockers = []
    check.admission(api, indexed(api), blockers)
    assert blockers == ["retained-cilium-namespace"]


def test_kyverno_endpoints_require_deployment_and_service_port_identity(api):
    service = api["Service"][-1]["spec"]
    service["ports"][0]["targetPort"] = 9443
    assert check.admission(api, indexed(api), [])["kyverno_ready_endpoints"] == 1
    for change in (
        lambda a: a["EndpointSlice"][0]["metadata"]["ownerReferences"][0].update(uid="foreign"),
        lambda a: a["EndpointSlice"][0]["ports"][0].update(port=8443),
        lambda a: a["EndpointSlice"][0]["ports"][0].update(protocol="UDP"),
        lambda a: a["Service"][-1]["spec"]["ports"][0].update(targetPort="unknown"),
        lambda a: a["Service"][-1]["spec"]["selector"].update(app="unrelated"),
        lambda a: a["ReplicaSet"][-1]["metadata"]["ownerReferences"][0].update(uid="foreign"),
        lambda a: a["Pod"][-1]["metadata"]["ownerReferences"][0].update(uid="foreign"),
    ):
        bad = deepcopy(api)
        change(bad)
        with pytest.raises(ValueError):
            check.admission(bad, indexed(bad), [])


def test_qualification_requires_all_rows_and_matching_server_views(api):
    digest = check.server_view(indexed(api), "absent")
    api["Deployment"][-1]["status"]["readyReplicas"] = 0
    assert digest != check.server_view(indexed(api), "absent")
    api["Deployment"][-1]["status"]["readyReplicas"] = 1
    rows = {h: {"member": h, "observed": True, "blocked": False, "view": digest} for h in HOSTS}
    assert check.report(MEMBERS, rows)["status"] == "observed"
    api["IPAMBlock"][0]["spec"]["allocations"][1] = None
    changed = check.server_view(indexed(api), "absent")
    assert digest != changed
    for row in ({"view": changed}, {"observed": 1}, {"member": HOSTS[-1]}, {"blocked": 0}, {"blocked": True}):
        assessment = check.report(MEMBERS, rows | {"server3": rows["server3"] | row})
        assert assessment["status"] == "blocked" and assessment["migration_authorized"] is False
        assert assessment["observations_complete"] is (row == {"blocked": True})
    del rows[HOSTS[-1]]
    assert check.report(MEMBERS, rows)["observations_complete"] is False


@pytest.mark.parametrize("route", [ROUTE, policies.ROUTE])
def test_refuse_before_connectivity(repo_root, isolated_test_dir, command_runner, route):
    for i, fault in enumerate(("not-ci", "extra", "missing-agent", "five-servers", "transport-override")):
        inventory = cohort()
        if fault == "missing-agent":
            inventory["rke2_agents"]["hosts"].pop()
            del inventory["_meta"]["hostvars"][HOSTS[-1]]
        if fault == "five-servers":
            inventory.update(rke2_servers={"hosts": HOSTS[:5]}, rke2_agents={"hosts": HOSTS[5:]})
        transport = ci_transport(command_runner.environment["HOME"], inventory["_meta"]["hostvars"])
        if fault == "transport-override":
            transport["rke2_cni"] = "cilium"
        root = isolated_test_dir / str(i)
        root.mkdir()
        result, calls = run_launcher(repo_root, root, command_runner, route, fake=STUB, values=transport,
                                     args=("--node", "server1") if fault == "extra" else (),
                                     environment=CI | {"GITLAB_CI": "false" if fault == "not-ci" else "true",
                                                       "INVENTORY": json.dumps(inventory), "TRANSPORT": json.dumps(transport)})
        result.assert_failure()
        assert [c[0] for c in calls] == (["ansible-inventory"] if fault in ("missing-agent", "five-servers") else [])


def test_generated_reader_uses_only_complete_local_gets(api, target, guest, monkeypatch):
    source = ACTION.probe_source()
    assert len(source.encode()) < 128 * 1024
    target.write("/etc/rancher/rke2/rke2.yaml", predecessor.TOKEN, 0o600)
    before = snapshot(target.root)
    reads = []
    allowed = {
        "": "Namespace Node Pod Service ServiceAccount PersistentVolume PersistentVolumeClaim",
        "rbac.authorization.k8s.io": "Role RoleBinding ClusterRole ClusterRoleBinding",
        "networking.k8s.io": "IngressClass ServiceCIDR NetworkPolicy",
        "discovery.k8s.io": "EndpointSlice", "storage.k8s.io": "VolumeAttachment",
        "apps": "Deployment DaemonSet StatefulSet ReplicaSet", "batch": "Job CronJob", "policy": "PodDisruptionBudget",
        "helm.cattle.io": "HelmChart HelmChartConfig", "k3s.cattle.io": "Addon",
        "operator.tigera.io": "Installation TigeraStatus",
        "crd.projectcalico.org": "IPPool IPAMConfig IPAMBlock BlockAffinity IPAMHandle",
        "admissionregistration.k8s.io": ("ValidatingWebhookConfiguration MutatingWebhookConfiguration "
                                        "ValidatingAdmissionPolicy ValidatingAdmissionPolicyBinding"),
    }
    paths = {}
    for group, kinds in allowed.items():
        for kind in kinds.split():
            plural = "ingressclasses" if kind == "IngressClass" else check.preflight.plural(kind)
            paths[(f"/apis/{group}" if group else "/api") + "/v1/" + plural + "?limit=500"] = kind
    assert set(paths.values()) == ACTION.reader.PATHS.keys()
    settings = {"server": "https://127.0.0.1:6443", "certificate-authority-data": "test"}

    def call(argv, **kwargs):
        if tuple(argv) in guest.responses:
            return target.io.call(argv, **kwargs)
        if argv[:1] == ["systemctl"] or argv == ["/usr/bin/rke2", "--version"]:
            return target.call(argv, **kwargs)
        if argv == KUBECTL + ["config", "view", "--minify", "-o=json"]:
            return json.dumps({"clusters": [{"cluster": settings}]})
        assert argv[:-1] == KUBECTL + ["--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt",
                                       "--insecure-skip-tls-verify=false", "get"]
        assert argv[-1].startswith("--raw=")
        path = argv[-1].removeprefix("--raw=")
        if path == "/readyz":
            return "ok"
        kind = paths[path]
        reads.append(kind)
        version = path.rsplit("/", 1)[0].split("/", 2)[2]
        document = policies.typed(kind, api[kind], version)
        if kind == "ValidatingAdmissionPolicyBinding":
            document.update(fault)
        return json.dumps(document)

    def relocate(code, namespace):
        exec(code, namespace)
        name = namespace["__name__"]
        if name == "ingress_none_target":
            namespace.update(os=target.native_os, call=call, open=target.io.open)
        elif name == "cilium_qualify_host":
            namespace.update(os=guest.host.os, open=guest.host.open)
        elif name in ("cilium_preflight", "cilium_profile"):
            namespace.update(os=target.native_os)
        elif name == "ingress":
            namespace["inspect_local"] = lambda host: {"fresh": False, "configs": [target.location(target.io.CONFIG).read_text()]}

    for role, fault in (("agent", {}), ("server", {}), ("server", {"metadata": {"continue": "private"}}),
                        ("server", {"metadata": {"remainingItemCount": 1}}), ("server", {"items": [{}] * 501}),
                        ("server", {"kind": "List"}), ("server", {"apiVersion": "foreign"}), ("server", {"insecure": True}),
                        ("server", {"route": True}), ("server", {"cache": True})):
        reads.clear()
        settings["insecure-skip-tls-verify"] = fault.get("insecure", False)
        if fault.get("cache"):
            guest.responses[CRI] = OSError(predecessor.TOKEN)
        if fault.get("route"):
            guest.responses[IP + ("route", "get", NODES[HOSTS[-1]])] = OSError(predecessor.TOKEN)
        request = {"role": role, "host": "server1", "address": NODES["server1"], "peers": list(NODES.values())[1:], "images": IMAGES}
        monkeypatch.setattr(sys, "stdin", StringIO(json.dumps(request)))
        with redirect_stdout(StringIO()) as output:
            exec(source, {"exec": relocate})
        result = json.loads(output.getvalue())
        if fault.get("cache"):
            assert "host" not in result and result["host_error"] == "image-cache"
        elif fault.get("route"):
            assert "host" not in result and result["host_error"] == "peer-command" and result["route_peer"] == 5
            guest.responses[IP + ("route", "get", NODES[HOSTS[-1]])] = [guest.routes[NODES[HOSTS[-1]]]]
        else:
            assert result["host"] == GOOD
        assert ("local" in result) == (not fault.get("insecure"))
        assert reads == (list(ACTION.reader.PATHS) if role == "server" and not fault.get("insecure") else [])
        assert ("api" in result) == (role == "server" and (not fault or "cache" in fault or "route" in fault))
        if "api" in result:
            assert result["local"]["api_ready"] is True
            assert indexed(result["api"]) == indexed(api)
        elif reads:
            assert result["api_error"] == "ValidatingAdmissionPolicyBinding"
        assert predecessor.TOKEN not in output.getvalue()
    assert snapshot(target.root) == before


@pytest.mark.parametrize("case", [
    "observed", "late-disagreement", "blocked", "incomplete", "diagnostics", "generation", "policy-input-drift", "retained-policy",
])
def test_shipped_qualification(shipped, api, case):
    run, (variables, observations) = shipped
    policies.six_nodes(variables, observations)
    for row in variables.values():
        row.update(rke2_rpm_el_major="10", rke2_kube_vip_enabled=True, rke2_kube_vip_api_vip=VIP, rke2_tls_sans=[VIP])

    def setup(root, inventory, hostvars):
        if case == "observed":
            inventory["all"]["vars"]["rke2_external_kong"] = dict(
                EXTERNAL_KONG, release="private-release", namespace="private-namespace")
        path, specs = policies.setup_case(root, inventory, hostvars, case, inputs_only=True)
        for obj in specs:
            add(api, "NetworkPolicy", obj["metadata"]["name"], obj["spec"], obj["metadata"]["namespace"])
        if case == "observed":
            add(api, "MutatingWebhookConfiguration", predecessor.TOKEN)
            base = api["ValidatingWebhookConfiguration"][0]["webhooks"][0]
            add(api, "MutatingWebhookConfiguration", predecessor.POLICY,
                webhooks=[dict(base, name=predecessor.WORKLOAD, failurePolicy="Ignore", rules=[POD_RULE])])
            pdb = add(api, "PodDisruptionBudget", "private-budget", {"selector": {}, "maxUnavailable": 1}, "kyverno",
                      status={"observedGeneration": 1, "disruptionsAllowed": 1})
            pdb["metadata"]["generation"] = 1
        if case == "generation":
            add_generation_hook(api)
        if case == "diagnostics":
            add(api, "MutatingWebhookConfiguration", predecessor.TOKEN, webhooks=None)
            pdb = add(api, "PodDisruptionBudget", "private-budget", {"selector": {}}, "kyverno",
                      status={"observedGeneration": 1, "disruptionsAllowed": 0})
            pdb["metadata"]["generation"] = 1
        for name, local in observations.items():
            obs = {"host": GOOD, "local": {k: v for k, v in local.items() if k != "cluster"}}
            if name in SERVERS:
                obs["api"] = deepcopy(api)
                if name == SERVERS[-1] and case == "late-disagreement":
                    obs["api"]["NetworkPolicy"][-1]["metadata"]["uid"] = "foreign-private-uid"
            if name == HOSTS[-1] and case == "blocked":
                obs["host"] = dict(GOOD, agent_cached=False)
            if name == HOSTS[-1] and case == "incomplete":
                del obs["host"]
            if case == "diagnostics":
                del obs["host"]
                obs.update(host_error="peer-json", route_peer=3)
            request = dict(host=name, address=NODES[name], peers=[NODES[k] for k in sorted(NODES) if k != name],
                           images=check.images(), role="server" if name in SERVERS else "agent")
            (root / f"{name}.json").write_text(json.dumps([request, obs]))
        (root / "qualify.py").write_text(ACTION.probe_source())
        (root / "plugins/action/platform_rke2_cilium_qualify.py").write_text(
            predecessor.ACTION_WRAPPER.replace("SOURCE", repr(ACTION.__file__)).replace("DIGESTS", repr(SYNTHETIC_DIGESTS))
            .replace("production.validation.CHARTS", "production.check.preflight.CHARTS"))
        return path

    result, events = run(via_launcher=True, route=ROUTE, inventory_setup=setup)
    reads = [e["host"] for e in events if e.get("kind") == "qualify"]
    assert not any(word in result.stdout + result.stderr for word in (
        *TUNNELS, *NODES.values(), "198.51.100.7", "foreign-private-uid", "cni-handle",
        "private-release", "private-namespace", "private-budget", "bastion-token-issuer", "issuer_tunnel_owners",
        "issuer-and-workload-traffic"))
    if case == "policy-input-drift":
        result.assert_failure()
        assert not reads and "reviewed-policy-inputs" in result.stdout
        return
    assert sorted(reads) == sorted(HOSTS), result.diagnostics()
    assert "tunnel_owners:" in result.stdout and "migration_authorized: false" in result.stdout, result.diagnostics()
    assert "matched: 4" in result.stdout and "allocated_tunnels: 6" in result.stdout
    if case == "observed":
        result.assert_success()
        assert result.stdout.count("webhook_review:") == result.stdout.count("pdb_review:") == 1
        assert "kube-system/v1/pods" in result.stdout and "failure_policy: Ignore" in result.stdout
        assert "max_unavailable: 1" in result.stdout and "disruptions_allowed: 1" in result.stdout
        predecessor.assert_sanitized(result.stdout + result.stderr)
        for host in HOSTS:
            role = "server" if host in SERVERS else "agent"
            rows = [line.split()[2:] for line in result.stdout.splitlines() if line.split()[:2] == [host, role]]
            assert rows == [[phase, "PASS", "0", "0", "0", "PASS"] for phase in ("inventory", "connectivity", ROUTE[5:])]
    else:
        result.assert_failure()
        assert "Overall: FAIL" in result.stdout
        if case == "generation":
            assert result.stdout.count("kyverno_generation_protection:") == 1
            assert "registration: matched" in result.stdout and "observations_complete: true" in result.stdout
            assert result.stdout.count("matches: 0") == 2 and "v1/secrets" in result.stdout
            assert GENERATION_LABEL not in result.stdout and "protect-generation-labels" not in result.stdout
            predecessor.assert_sanitized(result.stdout + result.stderr)
        if case == "diagnostics":
            assert result.stdout.count("route_failure: peer-json") == result.stdout.count("route_peer: 3") == 6
            assert result.stdout.count("admission_failure: webhook-list") == result.stdout.count("pdb_review:") == 1
            assert "selected_pods: 1" in result.stdout and "kyverno-admission: 1" in result.stdout
            assert "workload-disruption" in result.stdout
        assert {"late-disagreement": "server-evidence-disagreement", "blocked": "agent-image-cache-review",
                "generation": "bootstrap-admission-review", "retained-policy": "calico-policy-drift",
                "incomplete": "incomplete-cohort-evidence", "diagnostics": "incomplete-cohort-evidence"}[case] in result.stdout
