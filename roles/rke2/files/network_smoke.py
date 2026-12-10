"""Disposable IPv4 traffic proof. Run once on the bootstrap server by the fixed playbook."""
import ipaddress
import json
import re
import subprocess
import sys
import time
import uuid


NAMESPACE = "platform-network-smoke"
RUN_LABEL = "platform-config-run"
NAMESPACE_URI = f"/api/v1/namespaces/{NAMESPACE}"
POLICY_URI = f"/apis/networking.k8s.io/v1/namespaces/{NAMESPACE}/networkpolicies"

# Executed in a fresh client process for each observation. Only a timeout in
# TCP connect itself can count as a drop; exec, DNS, HTTP and read errors fail.
PROBE = """\
import http.client, socket, sys
mode, target, expected = sys.argv[1:]
if mode == "dns":
    try:
        records = socket.getaddrinfo(target, 8080, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        print("dns-pending")
    else:
        print("resolved" if {r[4][0] for r in records} == {expected} else "dns-pending")
else:
    conn = http.client.HTTPConnection(target, 8080, timeout=2)
    try:
        conn.connect()
    except TimeoutError:
        print("connect-timeout")
    except ConnectionRefusedError:
        print("refused")
    else:
        conn.request("GET", "/", headers={"Connection": "close"})
        response = conn.getresponse()
        if response.status != 200 or response.read(len(expected) + 1) != expected.encode("ascii"):
            sys.exit(1)
        print("reachable")
    finally:
        conn.close()
"""


class SmokeError(Exception):
    pass


class OwnershipError(SmokeError):
    """Known foreign or replaced state must survive namespace cleanup."""


def kubectl(*args, payload=None):
    command = ["/var/lib/rancher/rke2/bin/kubectl", "--kubeconfig=/etc/rancher/rke2/rke2.yaml",
               "--server=https://127.0.0.1:6443", "--insecure-skip-tls-verify=false",
               "--cache-dir=/dev/null", "--request-timeout=12s", *args]
    try:
        result = subprocess.run(command, input=json.dumps(payload) if payload is not None else "",
                                capture_output=True, text=True, timeout=18, check=True)
    except (OSError, subprocess.SubprocessError):
        raise SmokeError("kubectl/API or Pod execution failed") from None
    return result.stdout.strip()


def namespaced(*args, **kwargs):
    return kubectl("-n", NAMESPACE, *args, **kwargs)


def wait_for(description, check, seconds=45):
    deadline = time.monotonic() + seconds
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise SmokeError("timed out: " + description)
        time.sleep(1)


def create(call, manifest):
    return json.loads(call("create", "-f", "-", "-o", "json", payload=manifest))


def delete_owned(call, resource, path, uid):
    live = json.loads(call("get", resource, "-o", "json"))["metadata"]
    if not uid or live["uid"] != uid or not live["resourceVersion"]:
        raise OwnershipError("cleanup refused: object identity changed")
    options = {"apiVersion": "v1", "kind": "DeleteOptions",
               "preconditions": {"uid": uid, "resourceVersion": live["resourceVersion"]}}
    call("delete", "--raw", path, "-f", "-", payload=options)
    wait_for(resource + " removal", lambda: call("get", resource, "--ignore-not-found", "-o", "name") == "", 120)


def fixture_pods(original=None):
    pods = {}
    for pod in json.loads(namespaced("get", "pods", "-o", "json"))["items"]:
        meta = pod["metadata"]
        role = meta.get("labels", {}).get("role")
        if role not in {"responder", "same", "cross"} or role in pods or meta.get("deletionTimestamp"):
            raise OwnershipError("unexpected or replaced fixture Pod")
        pods[role] = pod
    if original is not None and (
        pods.keys() != original.keys() or any(pod["metadata"]["uid"] != original[role][2] for role, pod in pods.items())
    ):
        raise OwnershipError("fixture Pod membership or UID changed")
    return pods


def placements(workers, original=None):
    rows = {}
    for role, pod in fixture_pods(original).items():
        spec, status = pod["spec"], pod["status"]
        if not any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions", [])):
            return None
        node = spec["nodeName"]
        expected_node = workers[1] if role == "cross" else workers[0]
        if node != expected_node or spec.get("hostNetwork", False):
            raise SmokeError("unexpected fixture placement")
        rows[role] = (node, str(ipaddress.IPv4Address(status["podIP"])), str(uuid.UUID(pod["metadata"]["uid"])))
    if len(rows) == 3:
        if len({r[1] for r in rows.values()}) != 3:
            raise SmokeError("fixture Pod addresses overlap")
        return rows
    return None


def probe(client, mode, target, expected):
    return namespaced("exec", client, "-c", "fixture", "--", "python3", "-IB", "-c", PROBE, mode, target, expected)


def create_fixture(manifests, workers):
    policies = []
    for obj in manifests["items"]:
        kind, spec = obj["kind"], obj["spec"]
        if kind == "NetworkPolicy":
            policies.append(obj)
            continue
        if kind in {"Deployment", "Pod"}:
            pod = spec["template"]["spec"] if kind == "Deployment" else spec
            node = workers[1] if obj["metadata"]["name"] == "cross" else workers[0]
            match_node = {"key": "metadata.name", "operator": "In", "values": [node]}
            pod["affinity"] = {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [{"matchFields": [match_node]}]}}}
        result = create(namespaced, obj)
        if kind == "Service":
            service = str(ipaddress.IPv4Address(result["spec"]["clusterIP"]))
    return service, policies


def exercise(original, workers, service, policies, owned_policies):
    for role, (node, ip, _) in sorted(original.items()):
        print(f"placement {role}: {node} {ip}", flush=True)
    _, endpoint, responder_uid = original["responder"]
    targets = (endpoint, service)

    def stable_pods():
        current = placements(workers, original)
        if current is None:
            raise SmokeError("fixture Pods are no longer Ready")
        if current != original:
            raise OwnershipError("fixture Pod identity or placement changed")

    def reachable(client, addresses):
        return all(probe(client, "http", ip, responder_uid) == "reachable" for ip in addresses)

    def both_reachable():
        wait_for("both clients to reach the original Pod and ClusterIP",
                 lambda: all(reachable(client, targets) for client in ("same", "cross")))
        stable_pods()

    def isolated(allowed, denied, addresses, *, egress):
        def matrix():
            if not reachable(allowed, addresses):
                return False
            if egress:
                # The isolated client must still reach a selector-allowed Pod
                # on the very same remote node as the excluded responder.
                _, control_ip, control_uid = original["same"]
                if probe(denied, "http", control_ip, control_uid) != "reachable":
                    return False
            return all(probe(denied, "http", ip, responder_uid) == "connect-timeout" for ip in addresses)
        wait_for("policy enforcement", matrix)
        # Fresh connections in a second sample, including the healthy witness.
        if not matrix() or not reachable(allowed, addresses):
            raise SmokeError("policy result did not persist")
        stable_pods()

    for client in ("same", "cross"):
        # Use the Pod's normal namespace search domain, including on clusters
        # whose Service domain is not cluster.local.
        wait_for("Service DNS to return the ClusterIP for " + client,
                 lambda: probe(client, "dns", "responder", service) == "resolved")
    both_reachable()
    print("PASS DNS, same-node and cross-node Pod and ClusterIP HTTP", flush=True)
    selector, excluded = policies
    excluded["spec"]["egress"][1]["to"][0]["ipBlock"] = {
        "cidr": str(ipaddress.ip_network(endpoint + "/31", strict=False)), "except": [endpoint + "/32"]}

    for policy, allowed, denied, addresses in ((selector, "cross", "same", targets),
                                               (excluded, "same", "cross", (endpoint,))):
        name = policy["metadata"]["name"]
        if namespaced("get", "networkpolicies", "-o", "name"):
            raise OwnershipError("unexpected policy in the fixture namespace")
        print("testing " + name, flush=True)
        uid = create(namespaced, policy)["metadata"]["uid"]
        owned_policies[name] = uid
        isolated(allowed, denied, addresses, egress=name == "excluded-endpoint")
        delete_owned(namespaced, "networkpolicy/" + name, f"{POLICY_URI}/{name}", uid)
        del owned_policies[name]
        both_reachable()
        print(f"PASS {name}: allow, deny and restored reachability", flush=True)


def run(manifests, workers):
    if (len(workers) != 2 or workers[0] == workers[1]
            or any(not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?", node) for node in workers)):
        raise SmokeError("two distinct inventory worker node names are required")
    run_id = str(uuid.uuid4())
    ns = create(kubectl, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": NAMESPACE, "labels": {RUN_LABEL: run_id, "pod-security.kubernetes.io/enforce": "restricted"}}})
    meta = ns["metadata"]
    if meta["name"] != NAMESPACE or meta["labels"].get(RUN_LABEL) != run_id or not meta["uid"]:
        raise SmokeError("namespace create was not confirmed; review retained state")
    print("created " + NAMESPACE + " " + meta["uid"], flush=True)
    owned = True
    original = None
    owned_policies = {}
    try:
        wait_for("default ServiceAccount", lambda: namespaced("get", "sa/default", "--ignore-not-found", "-o", "name"))
        service, policies = create_fixture(manifests, workers)
        original = wait_for("three Ready fixture Pods on two workers", lambda: placements(workers), 180)
        exercise(original, workers, service, policies, owned_policies)
    except OwnershipError:
        # Deleting our Namespace would also delete the observed foreign child.
        owned = False
        raise
    finally:
        if owned:
            print("checking owned namespace cleanup", flush=True)
            # A failed exec can be the first symptom of a replaced Pod. Check
            # UIDs even for unready Pods, before deleting the namespace tree.
            if original is not None:
                fixture_pods(original)
            for policy in json.loads(namespaced("get", "networkpolicies", "-o", "json"))["items"]:
                identity = policy["metadata"]
                if identity["uid"] != owned_policies.get(identity["name"]):
                    raise OwnershipError("unowned NetworkPolicy at cleanup")
            delete_owned(kubectl, "namespace/" + NAMESPACE, NAMESPACE_URI, meta["uid"])
            print("removed " + NAMESPACE, flush=True)
    print("PASS traffic and cleanup", flush=True)


if __name__ == "__main__":
    try:
        run(json.load(sys.stdin), sys.argv[1:])
    except OwnershipError as error:
        print(f"FAIL {error}; inspect {NAMESPACE} for ownership review", flush=True)
        sys.exit(1)
    except SmokeError as error:
        print("FAIL " + str(error), flush=True)
        sys.exit(1)
    except (KeyError, ValueError, TypeError):
        print("FAIL invalid fixture or API response", flush=True)
        sys.exit(1)
