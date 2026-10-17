"""Command-boundary double for controller tests, not native canary qualification.

Decode and authenticate the actual generated programs against the shipped builder.
Use its real API parser over target_io's synthetic documents and its real request
and report contracts. Only command outputs/native state are synthetic; never call
action_main, systemctl, kubectl, SELinux or a target transaction here.
"""

import ast
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import types
import zlib


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


target = load("calico_action_documents", Path(__file__).with_name("target_io.py"))
RAW_SENTINEL = "synthetic-untrusted-native-output-must-not-be-logged"
NODE = "s2"
HOSTS = ["s1", "s2", "s3", "a1"]
ADDRESSES = {host: "192.0.2." + str(index) for index, host in enumerate(HOSTS, 1)}


def namespace(source):
    module = types.ModuleType("calico_action_transport_fixture")
    exec(compile(source, "<shipped-canary-transport>", "exec"), module.__dict__)
    return module


def configuration(node):
    return (f"node-name: {node}\nnode-ip: {ADDRESSES[node]}\ncni: calico\n"
            f"ingress-controller: none\ntoken: {target.SENTINEL}\n")


def snapshot(module, healthy):
    docs = target.documents(healthy, node=module.NODE, count=module.COHORT_SIZE)
    module.native_io.raw = lambda endpoint: copy.deepcopy(docs[endpoint])
    return module.canary_api.observe(module.native_io)


def report(module, state, evidence):
    action = module.CANARY_ACTION
    result = module.empty_report(action)
    result.update(complete=True, phase="complete", reason="none", evidence=evidence,
                  calico_ready=state == "labels_applied" or action == "apply",
                  changed=action in ("apply", "rollback"),
                  mutation_attempted=action in ("apply", "rollback"),
                  operator_readiness_accepted=action == "apply")
    for phase in module.PHASE_ORDER[action]:
        fresh = phase in ("plan_check", "preflight")
        result["phases"][phase] = {
            "state": "fresh" if fresh else "labels_applied" if action in ("apply", "rollback-plan") else "rolled_back",
            "changed": phase in ("apply", "rollback"), "would_change": fresh, "runtime_acceptance": False,
        }
    if action == "plan" and state != "fresh":
        result = module.empty_report(action)
        result.update(phase="plan_check", reason="not-fresh")
    assert module.validate_report(result, action, module.NODE)
    return result


class Commands:
    def __init__(self, root, state=None):
        self.root = Path(root)
        self.builder = load("calico_action_payload_fixture", self.root / "plugins/module_utils/platform_rke2_calico_mtu_payload.py")
        self.state = state if state is not None else {"native": "fresh", "counts": {}}
        self.events = []
        self.bundles = {}
        self.hook = None

    def execute(self, arguments, host=NODE):
        assert host == NODE, "command escaped selected node"
        argv = arguments["argv"]
        assert argv[:2] == ["/usr/bin/python3", "-c"] and argv[-1] == NODE
        assert arguments["expand_argument_vars"] is False
        if len(argv) == 5:
            kind = "target"
            assert set(arguments) == {"argv", "stdin", "stdin_add_newline", "expand_argument_vars"}
            assert arguments["stdin_add_newline"] is False
            source = zlib.decompress(base64.b64decode(argv[3], validate=True)).decode()
        else:
            assert len(argv) == 4 and set(arguments) == {"argv", "expand_argument_vars"}
            source = argv[2]
            kind = "api" if "raise SystemExit(api_main())" in source else "identity"
        # Decode literals independently before rebuilding the exact shipped program.
        assignments = ast.parse(source).body[:6]
        compiled = {}
        for node in assignments:
            assert isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
            compiled[node.targets[0].id] = ast.literal_eval(node.value)
        assert set(compiled) == {"NODE", "CANARY_ACTION", "CANARY_SOURCE_BINDING", "EXPECTED_EVIDENCE", "COHORT_SIZE", "_SOURCES"}
        action, binding, expected = (compiled[key] for key in ("CANARY_ACTION", "CANARY_SOURCE_BINDING", "EXPECTED_EVIDENCE"))
        assert compiled["NODE"] == NODE and compiled["COHORT_SIZE"] == len(HOSTS)
        # Authenticate the dispatched snapshot once. Subsequent commands carry
        # that same bundle even if controller sources change during observation.
        key = (action, binding, json.dumps(expected, sort_keys=True))
        if key not in self.bundles:
            self.bundles[key] = self.builder.build_payload(
                self.root, NODE, action, binding, expected_evidence=expected, cohort_size=len(HOSTS))
        bundle = self.bundles[key]
        assert source == bundle["source" if kind == "target" else kind]
        if kind == "target":
            assert argv[2] == bundle["bootstrap"] and argv[3] == bundle["encoded"]
        module = namespace(source)
        api = snapshot(module, self.state["native"] == "labels_applied")
        counts = self.state.setdefault("counts", {})
        key = action + ":" + kind
        counts[key] = counts.get(key, 0) + 1
        event = {"type": "io", "host": host, "action": action, "kind": kind, "ordinal": counts[key],
                 "binding": binding, "expected": expected, "cohort_size": compiled["COHORT_SIZE"]}
        self.events.append(event)
        if kind == "api":
            value = api
        elif kind == "identity":
            value = {"config": configuration(NODE)}
        else:
            request = module.action_request(arguments["stdin"])
            assert request == {"actors": api["actor_request"],
                               "native_config_sha256": hashlib.sha256(configuration(NODE).encode()).hexdigest()}
            event["request_verified"] = True
            evidence = {"identity_sha256": "1" * 64, "source_sha256": binding,
                        "api_binding": api["binding"], "native_config_sha256": request["native_config_sha256"]}
            assert expected == (evidence if action in ("apply", "rollback") else None)
            if action.startswith("rollback"):
                assert self.state["native"] == "labels_applied"
            value = report(module, self.state["native"], evidence)
            if action in ("apply", "rollback"):
                assert self.state["native"] == ("fresh" if action == "apply" else "labels_applied")
                self.state["native"] = "labels_applied" if action == "apply" else "rolled_back"
            fault = self.state.get("fault")
            if action == "apply" and fault in ("unchanged", "changed", "uncertain"):
                value.update(complete=False, phase="apply", reason="native-refused", operator_readiness_accepted=False,
                             mutation_attempted=fault != "unchanged", changed={"unchanged": False, "changed": True, "uncertain": None}[fault])
                value["phases"] = {"preflight": value["phases"]["preflight"]}
                if fault == "unchanged":
                    self.state["native"] = "fresh"
            assert self.builder.validate_report(value, action, NODE)
        rc = 1 if kind == "target" and not value["complete"] else 0
        raw = {"rc": rc, "failed": rc != 0, "changed": kind == "target", "stdout": json.dumps(value),
               "stderr": RAW_SENTINEL, "invocation": {"module_args": arguments}, "diff": {"after": RAW_SENTINEL}}
        if kind == "target" and action == "apply" and self.state.get("fault") == "malformed":
            raw.update(rc=1, failed=True, stdout=RAW_SENTINEL)
        if kind == "api" and self.state.get("fault") == "malformed-api":
            raw.update(rc=1, failed=True, stdout=RAW_SENTINEL)
        if self.hook:
            self.hook(event, raw)
        return raw
