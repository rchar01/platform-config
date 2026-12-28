"""Exercise the fixed launcher/play with real rendering, native typed GETs and synthetic private inputs."""

import copy
import hashlib
import json
import subprocess
import sys

import pytest
import yaml

from test_rke2_cilium_preflight import (  # noqa: F401 -- shared real-launcher fixture
    HOSTS, ROOT, SERVERS, evidence, load, native_example, shipped, validation,
)


ROUTE = "rke2-calico-policy-check"
ACTION = load("policy_action", ROOT / "plugins/action/platform_rke2_calico_policy_check.py")
POLICIES = "/apis/networking.k8s.io/v1/networkpolicies"
BLOCKS = "/apis/crd.projectcalico.org/v1/ipamblocks"
TUNNEL = "projectcalico.org/IPv4VXLANTunnelAddr"
CANDIDATES = ["10.42.8.1", "10.42.8.2", "10.42.8.3"]


def typed(kind, items, version="v1"):
    return {"kind": kind + "List", "apiVersion": version, "metadata": {}, "items": items}


def address_api(nodes):
    node = next(iter(nodes))
    addresses = typed("Node", [
        {"metadata": {"name": name, "annotations": {TUNNEL: CANDIDATES[1] if name == node else f"10.42.9.{i}"}},
         "status": {"addresses": [{"type": "InternalIP", "address": address}]}}
        for i, (name, address) in enumerate(nodes.items(), 1)])
    pod = {"metadata": {"namespace": "exercise", "name": "client"}, "spec": {"nodeName": node},
           "status": {"phase": "Pending", "podIP": CANDIDATES[0], "podIPs": [{"ip": CANDIDATES[0]}]}}
    block = {"metadata": {"name": "one"}, "spec": {"cidr": "10.42.8.0/29", "affinity": "host:" + node, "strictAffinity": False,
             "allocations": [None, 0, 1, None, None, None, None, None], "unallocated": [0, 3, 4, 5, 6, 7],
             "attributes": [{"handle_id": "cni", "secondary": {"node": node, "namespace": "exercise", "pod": "client"}},
                            {"handle_id": "vxlan-tunnel-addr-" + node, "secondary": {"type": "vxlanTunnelAddress", "node": node}}]}}
    return {"/api/v1/nodes": addresses, "/api/v1/pods": typed("Pod", [pod]),
            BLOCKS: typed("IPAMBlock", [block], "crd.projectcalico.org/v1")}


def test_incomplete_or_conflicting_evidence_remains_unknown():
    io = load("native_policy", ROOT / "roles/rke2/files/ingress_none_target.py")
    nodes = {"node-a": "192.0.2.1"}
    request = {"nodes": nodes, "pool": "10.42.0.0/16", "candidates": CANDIDATES, "policies": {"exercise/absent": "a" * 64}}
    missing = {"matched": 0, "missing": 1, "changed": 0, "unexpected": 0}
    for fault, expected in (
        ("partial-pod-list", ["unknown"] * 3), ("missing-tunnel", ["unknown"] * 3),
        ("conflict", ["unknown", "unknown", "neither"]), ("stale-pod", ["unknown", "tunnel", "neither"]),
        ("bad-index", ["pod", "unknown", "neither"]), ("stale-free-list", ["pod", "tunnel", "unknown"]),
        ("wrong-allocation-node", ["unknown", "tunnel", "neither"]),
    ):
        api = address_api(nodes)
        api[POLICIES] = typed("NetworkPolicy", [], "networking.k8s.io/v1")
        pod = api["/api/v1/pods"]["items"][0]
        block = api[BLOCKS]["items"][0]["spec"]
        if fault == "partial-pod-list":
            api["/api/v1/pods"]["metadata"]["continue"] = "page"
        elif fault == "missing-tunnel":
            api["/api/v1/nodes"]["items"][0]["metadata"]["annotations"].clear()
        elif fault == "conflict":
            pod["status"].update(podIP=CANDIDATES[1], podIPs=[{"ip": CANDIDATES[1]}])
        elif fault == "stale-pod":
            pod["status"]["phase"] = "Succeeded"
        elif fault == "bad-index":
            block["allocations"][2] = True
        elif fault == "wrong-allocation-node":
            block["attributes"][0]["secondary"]["node"] = "other"
        else:
            block["unallocated"].remove(3)
        io.raw = lambda path: copy.deepcopy(api[path.removesuffix("?limit=500")])
        assert ACTION.policy.observe(io, request) == {"policies": missing, "issuer_sources": expected}, fault
    api = address_api(nodes)
    api[POLICIES] = typed("NetworkPolicy", [], "networking.k8s.io/v1")
    api[POLICIES]["metadata"]["continue"] = "incomplete"
    assert ACTION.policy.observe(io, request) == {"policies": None, "issuer_sources": ["pod", "tunnel", "neither"]}


def setup_case(root, inventory, hostvars, case, *, inputs_only=False):
    config = root / "private/config"
    directory = config / "inventories/test"
    directory.mkdir(parents=True)
    values = config / "files/k8s-bastion/test"
    values.mkdir(parents=True)
    nodes = {h: v.get("rke2_node_ip", v["ansible_host"]) for h, v in hostvars.items()}
    api = address_api(nodes)
    sources = [addr + "/32" for addr in [*(nodes[h] for h in SERVERS), *CANDIDATES]]
    issuer_spec = {"policyTypes": ["Ingress"], "podSelector": {}, "ingress": [{"from": [{"ipBlock": {"cidr": c}} for c in sources]}]}
    approver_spec = {"policyTypes": ["Ingress"], "podSelector": {}, "ingress": []}
    bastion = {"k8s_bastion_enable_issuer_convergence": True, "k8s_bastion_enable_controller_convergence": True,
               "k8s_bastion_cluster_api_endpoints": [{"cidr": "192.0.2.1/32", "port": 6443}]}
    reference = {}
    for comp, chart, spec in (("issuer", "bootstrap-token-issuer", issuer_spec), ("controller", "bootstrap-cert-controller", approver_spec)):
        path = values / (chart + "-native.values.yaml")
        path.write_text(yaml.safe_dump({"networkPolicy": {"apiServerProxyCIDRs": sources}} if comp == "issuer" else {}))
        bastion["k8s_bastion_" + comp + "_values_src"] = str(path)
        bastion["k8s_bastion_" + comp + "_chart_sha256"] = "a" * 64
        reference[comp] = {"chart_sha256": "a" * 64, "values_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "spec": spec}
    (directory / "calico-policy-charts.json").write_text(json.dumps(reference))
    subprocess.run(["git", "init", "-q", root / "private"], check=True)
    subprocess.run(["git", "-C", root / "private", "add", "config"], check=True)
    if case == "changed-chart-input":
        path.write_text("# different reviewed bytes\n" + path.read_text())
    inventory["all"]["children"]["k8s_bastion"] = {"hosts": {"bastion": bastion}}
    instances = [{"profile": p, "manager_namespace": p + "-manager", "job_namespace": p + "-job"} for p in ("apps", "platform")]
    inventory["all"]["vars"]["rke2_gitlab_deployment_runners"] = instances

    def obj(ns, name, spec):
        return {"metadata": {"namespace": ns, "name": name, "resourceVersion": "23"}, "spec": spec}

    dns = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                   "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
           "ports": [{"protocol": p, "port": 53} for p in ("UDP", "TCP")]}
    policies = [obj(r[ns], "rke2-gitlab-" + r["profile"], {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "egress": [dns]})
                for r in instances for ns in ("manager_namespace", "job_namespace")]
    if case == "apps-job-egress":
        labels = {"app.kubernetes.io/name": "example-gateway"}
        inventory["all"]["vars"]["rke2_gitlab_deployment_runner_apps_job_ip_egress"] = [
            {"address": "192.0.2.42", "ports": [8082]}]
        inventory["all"]["vars"]["rke2_gitlab_deployment_runner_apps_job_pod_egress"] = [
            {"namespace": "example-apps", "pod_labels": labels, "port": 8443}]
        apps_job, = [p for p in policies if p["metadata"]["namespace"] == "apps-job"]
        apps_job["spec"]["egress"].append({
            "to": [{"ipBlock": {"cidr": "192.0.2.42/32"}}],
            "ports": [{"protocol": "TCP", "port": 8082}]})
        apps_job["spec"]["egress"].append({
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "example-apps"}},
                    "podSelector": {"matchLabels": labels}}],
            "ports": [{"protocol": "TCP", "port": 8443}]})
    policies += [obj("bastion-system", "bastion-token-issuer", issuer_spec),
                 obj("bastion-system", "bastion-csr-approver", {"policyTypes": ["Ingress"], "podSelector": {}}),
                 obj("bastion-system", "bastion-token-issuer-api-endpoints", {
                     "podSelector": {"matchLabels": {"app.kubernetes.io/name": "bastion-token-issuer"}}, "policyTypes": ["Egress"],
                     "egress": [{"to": [{"ipBlock": {"cidr": "192.0.2.1/32"}}], "ports": [{"protocol": "TCP", "port": 6443}]}]})]
    if case == "drift-and-unknown":
        policies[0]["metadata"]["name"] = "unexpected-private-name"
        policies[1]["spec"]["podSelector"] = {"matchLabels": {"private-label": "private-value"}}
        api["/api/v1/pods"]["metadata"]["continue"] = "next"
    api[POLICIES] = typed("NetworkPolicy", policies, "networking.k8s.io/v1")
    if inputs_only:
        return directory / "hosts.yml", policies
    (root / "api.json").write_text(json.dumps(api))
    kubectl = root / "kubectl"
    kubectl.write_text(f'''#!{sys.executable}
import json, pathlib, sys
assert sys.argv[1:-1] == ["--kubeconfig=/etc/rancher/rke2/rke2.yaml", "--server=https://127.0.0.1:6443",
                          "--request-timeout=20s", "--cache-dir=/dev/null",
                          "--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt", "--insecure-skip-tls-verify=false", "get"]
arg = sys.argv[-1]
assert arg.startswith("--raw=/") and arg.endswith("?limit=500")
print(json.dumps(json.loads(pathlib.Path({str(root / 'api.json')!r}).read_text())[arg[6:].removesuffix("?limit=500")]))
''')
    kubectl.chmod(0o700)
    # Use the real command module instead of the predecessor fixture's service/etcd double.
    # Relocate the two installed binaries; execute the exact probe against our typed API.
    (root / "library/command.py").unlink()
    (root / "plugins/action/platform_rke2_calico_policy_check.py").write_text(f'''import importlib.util
import json
spec = importlib.util.spec_from_file_location("policy_owner", {str(ACTION.__file__)!r})
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
class ActionModule(owner.ActionModule):
    def _execute_module(self, module_name, module_args, task_vars):
        assert module_name == "ansible.legacy.command" and not self._task.check_mode
        assert module_args["argv"] == ["/usr/bin/python3", "-c", owner.probe_source()]
        with open({str(root / 'events')!r}, "a") as out:
            out.write(json.dumps({{"type": "io", "kind": "policy-read", "host": task_vars["inventory_hostname"]}}) + "\\n")
        module_args["argv"] = [{sys.executable!r}, "-c", owner.probe_source().replace("/var/lib/rancher/rke2/bin/kubectl", {str(kubectl)!r})]
        return super()._execute_module(module_name=module_name, module_args=module_args, task_vars=task_vars)
''')
    return directory / "hosts.yml"


@pytest.mark.parametrize("case", ["matches", "apps-job-egress", "drift-and-unknown", "changed-chart-input"])
def test_fixed_route(shipped, case):
    run, _ = shipped
    result, events = run(via_launcher=True, route=ROUTE, inventory_setup=lambda *args: setup_case(*args, case))
    reads = [e["host"] for e in events if e.get("kind") == "policy-read"]
    assert not any(word in result.stdout + result.stderr for word in (*CANDIDATES, "private-value", "unexpected-private-name"))
    if case == "changed-chart-input":
        result.assert_failure()
        assert not reads and "reviewed-policy-inputs-unavailable" in result.stdout
        return
    assert reads == [SERVERS[0]], result.diagnostics()
    if case == "drift-and-unknown":
        result.assert_failure()
        assert "Overall: FAIL" in result.stdout and "unknown" in result.stdout
        counts = {"matched": 5, "changed": 1, "missing": 1, "unexpected": 1}
    else:
        result.assert_success()
        assert all(label in result.stdout for label in ("pod", "tunnel", "neither"))
        counts = {"matched": 7, "changed": 0, "missing": 0, "unexpected": 0}
        for host in HOSTS:
            assert any(row.split()[:1] == [host] and row.split()[2:] == ["calico-policy-check", "PASS", "0", "0", "0", "PASS"]
                       for row in result.stdout.splitlines())
    for key, value in counts.items():
        assert f"{key}: {value}" in result.stdout
