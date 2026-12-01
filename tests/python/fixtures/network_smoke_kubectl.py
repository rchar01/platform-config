#!/usr/bin/env python3
"""Synthetic, namespace-local kubectl boundary for the real traffic launcher."""
import json
from pathlib import Path
import sys
import uuid


root = Path(__file__).parent
state_file = root / "state.json"
state = json.loads(state_file.read_text()) if state_file.exists() else {}
fault = (root / "case").read_text()
ns = "platform-network-smoke"
args = sys.argv[1:]
assert args[:5] == ["--kubeconfig=/etc/rancher/rke2/rke2.yaml", "--server=https://127.0.0.1:6443",
                    "--insecure-skip-tls-verify=false", "--cache-dir=/dev/null", "--request-timeout=12s"]
args = args[5:]
scoped = args[:2] == ["-n", ns]
if scoped:
    assert "namespace/" + ns in state
    args = args[2:]
active = [k.split("/")[1] for k in state if k.startswith("networkpolicy/")]
ip = "10.51.7.23"
service = "10.43.0.42"
uids = {role: str(uuid.UUID(int=i)) for i, role in enumerate(("responder", "same", "cross"), 1)}
if args == ["create", "-f", "-", "-o", "json"]:
    obj = json.load(sys.stdin)
    kind, meta = obj["kind"].lower(), obj["metadata"]
    key = kind + "/" + meta["name"]
    assert key not in state and scoped == (kind != "namespace")
    meta.update(uid=str(uuid.uuid4()), resourceVersion="37")
    if kind == "service":
        assert obj["spec"]["selector"] == {"role": "responder"}
        obj["spec"]["clusterIP"] = service
    if key == "networkpolicy/selector":
        assert obj["spec"] == {"podSelector": {"matchLabels": {"role": "responder"}}, "policyTypes": ["Ingress"],
                               "ingress": [{"from": [{"podSelector": {"matchLabels": {"role": "cross"}}}],
                                            "ports": [{"protocol": "TCP", "port": 8080}]}]}
    if key == "networkpolicy/excluded-endpoint":
        assert not active and obj["spec"]["podSelector"] == {"matchLabels": {"role": "cross"}}
        assert obj["spec"]["egress"] == [
            {"to": [{"podSelector": {"matchLabels": {"role": "same"}}}], "ports": [{"protocol": "TCP", "port": 8080}]},
            {"to": [{"ipBlock": {"cidr": "10.51.7.22/31", "except": [ip + "/32"]}}],
             "ports": [{"protocol": "TCP", "port": 8080}]}]
    state[key] = obj
    print(json.dumps(obj))
elif args == ["get", "sa/default", "--ignore-not-found", "-o", "name"]:
    print("serviceaccount/default")
elif args == ["get", "pods", "-o", "json"]:
    pods = []
    for role, key in (("responder", "deployment/responder"), ("same", "pod/same"), ("cross", "pod/cross")):
        pod = state[key]["spec"]["template"] if role == "responder" else state[key]
        term, = pod["spec"]["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
        field, = term["matchFields"]
        assert field == {"key": "metadata.name", "operator": "In", "values": ["worker-2" if role == "cross" else "worker-1"]}
        replaced = "replacement" in state and role == "responder"
        pods.append({"metadata": {"labels": pod["metadata"]["labels"], "uid": str(uuid.UUID(int=42)) if replaced else uids[role]},
                     "spec": {"nodeName": field["values"][0]}, "status": {
                         "conditions": [{"type": "Ready", "status": "False" if replaced else "True"}],
                         "podIP": {"responder": ip, "same": "10.51.7.24", "cross": "10.51.5.12"}[role]}})
    print(json.dumps({"items": pods}))
elif args == ["get", "networkpolicies", "-o", "name"]:
    if fault == "foreign-policy":
        state["networkpolicy/foreign"] = {"metadata": {"uid": "other-owner"}}
        print("networkpolicy/foreign")
    else:
        print("\n".join(active))
elif args == ["get", "networkpolicies", "-o", "json"]:
    print(json.dumps({"items": [state["networkpolicy/" + name] for name in active]}))
elif args[0] == "exec":
    client, (mode, address, expected) = args[1], args[-3:]
    assert args[2:8] == ["-c", "fixture", "--", "python3", "-IB", "-c"]
    with (root / "observations").open("a") as out:
        print(*active or ["baseline"], client, mode, address, file=out)
    if mode == "dns":
        assert address == "responder" and expected == service
        pending = root / "dns-started"
        print("resolved" if pending.exists() else "dns-pending")
        pending.touch()
    elif address == "10.51.7.24":
        assert mode == "http" and client == "cross" and active == ["excluded-endpoint"] and expected == uids["same"]
        print("connect-timeout" if fault == "blanket-drop" else "reachable")
    else:
        assert mode == "http" and address in (ip, service) and expected == uids["responder"]
        denied = (active == ["selector"] and client == "same") or (active == ["excluded-endpoint"] and client == "cross")
        if active and fault == "replaced-pod":
            state["replacement"] = True
            state_file.write_text(json.dumps(state))
            sys.exit(1)  # mismatched response UID before the next readiness check
        if denied and fault == "exec-error":
            sys.exit(1)
        print("connect-timeout" if denied else "reachable")
elif args[0] == "get" and args[2:] == ["-o", "json"]:
    print(json.dumps(state[args[1]]))
elif args[0] == "delete":
    assert args[1] == "--raw" and args[3:] == ["-f", "-"]
    key = "networkpolicy/" + args[2].rsplit("/", 1)[1] if scoped else "namespace/" + ns
    assert args[2] == (f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/" + key.split("/")[1]
                       if scoped else "/api/v1/namespaces/" + ns)
    meta = state[key]["metadata"]
    assert json.load(sys.stdin)["preconditions"] == {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}
    del state[key]
    if not scoped:
        state.clear()
elif args[0] == "get" and args[2:] == ["--ignore-not-found", "-o", "name"]:
    if args[1] in state:
        print(args[1])
else:
    raise AssertionError(args)
state_file.write_text(json.dumps(state))
