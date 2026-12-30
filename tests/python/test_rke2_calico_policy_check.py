"""Exercise the fixed launcher/play with real rendering, native typed GETs and synthetic private inputs."""

import copy
import json
import sys

import pytest

from test_rke2_calico_mtu_operations import HOSTS
from test_rke2_cilium_preflight import (  # noqa: F401 -- shared real-launcher fixture
    ROOT, SERVERS, evidence, load, native_example, shipped, validation,
)


ROUTE = "rke2-calico-policy-check"
ACTION = load("policy_action", ROOT / "plugins/action/platform_rke2_calico_policy_check.py")
POLICIES = "/apis/networking.k8s.io/v1/networkpolicies"
BLOCKS = "/apis/crd.projectcalico.org/v1/ipamblocks"
TUNNEL = "projectcalico.org/IPv4VXLANTunnelAddr"
TUNNELS = [f"10.42.{i}.1" for i in (2, 3, 4, 10, 11, 12)]
OWNERS = [4, 5, 6, 1, 2, 3]  # Numeric tunnel order, one-based positions in sorted Node names.


def typed(kind, items, version="v1"):
    return {"kind": kind + "List", "apiVersion": version, "metadata": {}, "items": items}


def address_api(nodes):
    addresses, blocks = [], []
    for name, tunnel in zip(HOSTS, TUNNELS, strict=True):
        addresses.append({"metadata": {"name": name, "uid": "uid-" + name, "annotations": {TUNNEL: tunnel}},
                          "status": {"addresses": [{"type": "InternalIP", "address": nodes[name]}]}})
        blocks.append({"metadata": {"name": name}, "spec": {
            "cidr": tunnel[:-1] + "0/26", "affinity": "host:" + name, "strictAffinity": False,
            "allocations": [None, 0] + [None] * 62, "unallocated": [0, *range(2, 64)],
            "attributes": [{"handle_id": "vxlan-tunnel-addr-" + name,
                            "secondary": {"type": "vxlanTunnelAddress", "node": name}}]}})
    return {"/api/v1/nodes": typed("Node", addresses[::-1]), "/api/v1/pods": typed("Pod", []),
            BLOCKS: typed("IPAMBlock", blocks, "crd.projectcalico.org/v1")}


def test_incomplete_or_conflicting_evidence_remains_unknown():
    io = load("native_policy", ROOT / "roles/rke2/files/ingress_none_target.py")
    nodes = {h: f"192.0.2.{i}" for i, h in enumerate(HOSTS, 1)}
    request = {"nodes": nodes, "pool": "10.42.0.0/16", "policies": {"exercise/absent": "a" * 64}}
    missing = {"matched": 0, "missing": 1, "changed": 0, "unexpected": 0}
    io.call = lambda argv: json.dumps(api[argv[-1].removeprefix("--raw=").removesuffix("?limit=500")])
    for fault in ("partial-pod-list", "remaining-blocks", "missing-tunnel", "duplicate-tunnel", "duplicate-uid",
                  "conflict", "stale-pod", "bad-index", "stale-free-list", "wrong-allocation-node",
                  "wrong-handle", "wrong-type", "wrong-prefix", "no-block"):
        api = address_api(nodes)
        api[POLICIES] = typed("NetworkPolicy", [], "networking.k8s.io/v1")
        block = api[BLOCKS]["items"][-1]["spec"]
        if fault == "partial-pod-list":
            api["/api/v1/pods"]["metadata"]["continue"] = "page"
        elif fault == "remaining-blocks":
            api[BLOCKS]["metadata"]["remainingItemCount"] = 1
        elif fault == "missing-tunnel":
            api["/api/v1/nodes"]["items"][0]["metadata"]["annotations"].clear()
        elif fault == "duplicate-tunnel":
            api["/api/v1/nodes"]["items"][0]["metadata"]["annotations"][TUNNEL] = TUNNELS[0]
        elif fault == "duplicate-uid":
            api["/api/v1/nodes"]["items"][0]["metadata"]["uid"] = "uid-" + HOSTS[0]
        elif fault in ("conflict", "stale-pod"):
            api["/api/v1/pods"]["items"].append({
                "metadata": {"namespace": "exercise", "name": "client"}, "spec": {"nodeName": HOSTS[-1]},
                "status": {"phase": "Succeeded" if fault == "stale-pod" else "Running",
                           "podIP": TUNNELS[-1], "podIPs": [{"ip": TUNNELS[-1]}]}})
        elif fault == "bad-index":
            block["allocations"][1] = False
        elif fault == "wrong-allocation-node":
            block["attributes"][0]["secondary"]["node"] = HOSTS[0]
        elif fault == "wrong-handle":
            block["attributes"][0]["handle_id"] = "wrong"
        elif fault == "wrong-type":
            block["attributes"][0]["secondary"]["type"] = "ipipTunnelAddress"
        elif fault == "wrong-prefix":
            block["cidr"] = block["cidr"].replace("/26", "/27")
            block["allocations"] = block["allocations"][:32]
            block["unallocated"] = [0, *range(2, 32)]
        elif fault == "no-block":
            api[BLOCKS]["items"].pop()
        else:
            block["unallocated"].append(1)
        assert ACTION.policy.observe(io, request) == {
            "policies": missing, "tunnel_owners": None, "tunnel_mapping_sha256": None}, fault
    api = address_api(nodes)
    api[POLICIES] = typed("NetworkPolicy", [], "networking.k8s.io/v1")
    api[POLICIES]["metadata"]["continue"] = "incomplete"
    report = ACTION.policy.observe(io, request)
    assert report["policies"] is None and report["tunnel_owners"] == OWNERS
    assert report["tunnel_mapping_sha256"] and not ACTION.validate_report(report)
    original = io.call
    io.call = lambda argv: original(argv).replace('"node":', '"node": "other", "node":')
    assert ACTION.policy.observe(io, request)["tunnel_owners"] is None


def test_report_requires_exact_policy_counts_and_six_unique_integer_positions():
    counts = {"matched": 4, "missing": 0, "changed": 0, "unexpected": 0}
    report = {"policies": counts, "tunnel_owners": OWNERS, "tunnel_mapping_sha256": "a" * 64}
    assert ACTION.validate_report(report)
    assert not ACTION.validate_report(dict(report, tunnel_owners=None, tunnel_mapping_sha256=None))
    assert not ACTION.validate_report(dict(report, policies=dict(counts, unexpected=1)))
    for change in ({"tunnel_owners": [True, 2, 3, 4, 5, 6]}, {"tunnel_owners": [1] * 6},
                   {"tunnel_owners": OWNERS[:-1]}, {"tunnel_owners": [1, 2, 3, 4, 5, 7]},
                   {"tunnel_mapping_sha256": "g" * 64}, {"tunnel_mapping_sha256": None}, {"tunnel_owners": None},
                   {"policies": dict(counts, matched=7)}, {"private": "do not log"}):
        with pytest.raises(ValueError):
            ACTION.validate_report(report | change)


def six_nodes(variables, observations):
    for i, name in enumerate(HOSTS[4:], 5):
        address = f"192.0.2.{i}"
        variables[name] = dict(variables["agent1"], ansible_host=address)
        obs = observations[name] = copy.deepcopy(observations["agent1"])
        obs["config"] = obs["config"].replace("agent1", name).replace(variables["agent1"]["ansible_host"], address)


def setup_case(root, inventory, hostvars, case, *, inputs_only=False):
    instances = [{"profile": p, "manager_namespace": p + "-manager", "job_namespace": p + "-job"} for p in ("apps", "platform")]
    if case == "policy-input-drift":
        instances[1]["job_namespace"] = instances[0]["job_namespace"]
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
    if case == "retained-policy":
        policies.append(obj("bastion-system", "bastion-token-issuer", {"podSelector": {}}))
    if inputs_only:
        return root / "hosts.yml", policies
    api = address_api({h: v.get("rke2_node_ip", v["ansible_host"]) for h, v in hostvars.items()})
    if case == "drift-and-unknown":
        policies[0]["metadata"]["name"] = "unexpected-private-name"
        policies[1]["spec"]["podSelector"] = {"matchLabels": {"private-label": "private-value"}}
        api["/api/v1/pods"]["metadata"]["continue"] = "next"
    api[POLICIES] = typed("NetworkPolicy", policies, "networking.k8s.io/v1")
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
    return root / "hosts.yml"


@pytest.mark.parametrize("case", ["matches", "apps-job-egress", "drift-and-unknown", "retained-policy", "policy-input-drift"])
def test_fixed_route(shipped, case):
    run, data = shipped
    six_nodes(*data)
    result, events = run(via_launcher=True, route=ROUTE, inventory_setup=lambda *args: setup_case(*args, case))
    reads = [e["host"] for e in events if e.get("kind") == "policy-read"]
    assert not any(word in result.stdout + result.stderr for word in (
        *TUNNELS, "private-value", "unexpected-private-name", "bastion-token-issuer", "issuer_sources"))
    if case == "policy-input-drift":
        result.assert_failure()
        assert not reads and "reviewed-policy-inputs-unavailable" in result.stdout
        return
    assert reads == [SERVERS[0]], result.diagnostics()
    if case == "drift-and-unknown":
        result.assert_failure()
        assert "Overall: FAIL" in result.stdout and "tunnel_owners: null" in result.stdout
        counts = {"matched": 2, "changed": 1, "missing": 1, "unexpected": 1}
    elif case == "retained-policy":
        result.assert_failure()
        counts = {"matched": 4, "changed": 0, "missing": 0, "unexpected": 1}
    else:
        result.assert_success()
        assert result.stdout.count("tunnel_owners:") == result.stdout.count("tunnel_mapping_sha256:") == 1
        counts = {"matched": 4, "changed": 0, "missing": 0, "unexpected": 0}
        for host in HOSTS:
            assert any(row.split()[:1] == [host] and row.split()[2:] == ["calico-policy-check", "PASS", "0", "0", "0", "PASS"]
                       for row in result.stdout.splitlines())
    for key, value in counts.items():
        assert f"{key}: {value}" in result.stdout
