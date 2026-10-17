"""Bounded target orchestration and controller report contract.

NODE, CANARY_ACTION, CANARY_SOURCE_BINDING, EXPECTED_EVIDENCE and COHORT_SIZE
are compiled by the builder, never JSON selectors. The first mutator guard must
match the reviewed plan, before native policy or Store work, and every subsequent
guard must retain that binding. No top-level I/O. Rollback plans require
controller-verified completion before transport; native rollback preserves owned
recovery semantics. No exception-triggered rollback or mutation retry.
"""

import contextlib
import json
import re
import signal
import sys
import time


ACTION_PHASES = ("input", "plan_check", "rollback_plan_check", "preflight", "apply", "acceptance",
                 "replay", "post_check", "rollback", "rollback_replay", "rollback_post_check", "complete")
ACTION_REASONS = frozenset(("none", "input", "deadline", "acceptance-timeout", "not-fresh",
                            "result-contract", "guard-drift", "predecessor-health", "runtime-error",
                            "native-refused", "store-refused", "mapping-uncertain"))
NATIVE_FIELDS = {"changed", "state", "would_change", "runtime_acceptance"}
REPORT_FIELDS = {"schema", "node", "action", "complete", "changed", "mutation_attempted", "phase",
                 "reason", "phases", "calico_ready", "operator_readiness_accepted", "evidence",
                 "runtime_acceptance", "migration_authorized"}
EVIDENCE_FIELDS = {"identity_sha256", "source_sha256", "api_binding", "native_config_sha256"}
PHASE_ORDER = {"plan": ("plan_check",), "rollback-plan": ("rollback_plan_check",),
               "apply": ("preflight", "apply", "replay", "post_check"),
               "rollback": ("rollback", "rollback_replay", "rollback_post_check")}
_ACTION_DEADLINES = []


class ActionRefused(Exception):
    def __init__(self, reason):
        self.reason = reason if reason in ACTION_REASONS else "runtime-error"
        super().__init__(self.reason)


def action_need(value, reason):
    if not value:
        raise ActionRefused(reason)


def native_result(value, state, changed, prediction=False):
    return (type(value) is dict and set(value) == NATIVE_FIELDS
            and value["state"] == state and value["changed"] is changed
            and value["would_change"] is prediction and value["runtime_acceptance"] is False)


def validate_report(value, action, node):
    """Strict bounded schema, ordered phase prefix, and exact completion facts."""
    if (type(action) is not str or action not in PHASE_ORDER or type(node) is not str
            or type(value) is not dict or set(value) != REPORT_FIELDS
            or type(value["schema"]) is not int or value["schema"] != 1
            or value["node"] != node or value["action"] != action
            or any(type(value[k]) is not bool for k in ("complete", "mutation_attempted", "operator_readiness_accepted"))
            or not (value["changed"] is None or type(value["changed"]) is bool)
            or not (value["calico_ready"] is None or type(value["calico_ready"]) is bool)
            or type(value["phase"]) is not str or value["phase"] not in ACTION_PHASES
            or type(value["reason"]) is not str or value["reason"] not in ACTION_REASONS
            or value["runtime_acceptance"] is not False or value["migration_authorized"] is not False
            or type(value["phases"]) is not dict):
        return False
    evidence = value["evidence"]
    if evidence is not None and (type(evidence) is not dict or set(evidence) != EVIDENCE_FIELDS
            or any(type(v) is not str or not re.fullmatch(r"[0-9a-f]{64}", v) for v in evidence.values())):
        return False
    order, phases = PHASE_ORDER[action], value["phases"]
    if set(phases) != set(order[:len(phases)]):
        return False
    for name, result in phases.items():
        fresh = name in ("preflight", "plan_check")
        state = "fresh" if fresh else "labels_applied" if action in ("apply", "rollback-plan") else "rolled_back"
        if name == "rollback" and (type(result) is not dict or type(result.get("changed")) is not bool):
            return False
        changed = result["changed"] if name == "rollback" else name == "apply"
        if not native_result(result, state, changed, fresh):
            return False
    readonly = action in ("plan", "rollback-plan")
    if readonly and (value["changed"] is not False or value["mutation_attempted"] or value["operator_readiness_accepted"]):
        return False
    if not value["mutation_attempted"] and (value["changed"] is not False
            or not readonly and any(name != "preflight" for name in phases) or value["operator_readiness_accepted"]):
        return False
    if value["operator_readiness_accepted"] and (action != "apply" or value["calico_ready"] is not True):
        return False
    if value["complete"]:
        if (set(phases) != set(order) or value["phase"] != "complete" or value["reason"] != "none"
                or evidence is None or type(value["calico_ready"]) is not bool):
            return False
        if readonly:
            return action != "plan" or value["calico_ready"] is False
        return (value["mutation_attempted"] and type(value["changed"]) is bool
                and (action == "rollback" and not value["operator_readiness_accepted"]
                     and value["changed"] is phases["rollback"]["changed"]
                     or action == "apply" and value["changed"] and value["operator_readiness_accepted"]))
    return value["phase"] != "complete" and value["reason"] != "none"


@contextlib.contextmanager
def action_budget(seconds):
    """Nested deadlines shorten, never extend or renew, an enclosing deadline."""
    prior, interval = signal.getitimer(signal.ITIMER_REAL)
    action_need(interval == 0 and seconds > 0, "deadline")
    started = time.monotonic()
    inherited = [*_ACTION_DEADLINES, *([started + prior] if prior else [])]
    deadline = min(started + seconds, *inherited) if inherited else started + seconds
    action_need(deadline > started, "deadline")
    _ACTION_DEADLINES.append(deadline)
    signal.setitimer(signal.ITIMER_REAL, deadline - started)
    try:
        yield
    finally:
        _ACTION_DEADLINES.pop()
        remaining = min(inherited) - time.monotonic() if inherited else 0
        signal.setitimer(signal.ITIMER_REAL, max(remaining, 0))


def empty_report(action):
    return {"schema": 1, "node": NODE, "action": action, "complete": False,
            "changed": False, "mutation_attempted": False, "phase": "input", "reason": "input",
            "phases": {}, "calico_ready": None, "operator_readiness_accepted": False, "evidence": None,
            "runtime_acceptance": False, "migration_authorized": False}


def action_expectations(action):
    """Reject incomplete compiled admission even when directly loading the entry."""
    action_need(type(COHORT_SIZE) is int and 4 <= COHORT_SIZE <= 500, "input")
    if action in ("apply", "rollback"):
        action_need(type(EXPECTED_EVIDENCE) is dict and set(EXPECTED_EVIDENCE) == EVIDENCE_FIELDS
                    and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                            for value in EXPECTED_EVIDENCE.values())
                    and EXPECTED_EVIDENCE["source_sha256"] == CANARY_SOURCE_BINDING, "input")
        return dict(EXPECTED_EVIDENCE)
    action_need(action in ("plan", "rollback-plan") and EXPECTED_EVIDENCE is None, "input")
    return None


def run_canary(action, guard, result):
    action_need(action in PHASE_ORDER and callable(guard), "input")
    expected = action_expectations(action)
    identity = None

    def checked_guard():
        nonlocal identity
        with action_budget(60):
            evidence = guard()
        current = evidence.get("identity_sha256") if type(evidence) is dict else None
        action_need(type(current) is str and re.fullmatch(r"[0-9a-f]{64}", current), "guard-drift")
        action_need(identity is None or identity == current, "guard-drift")
        identity = current
        report = guard.last_report
        action_need(type(report) is dict and type(report.get("calico_ready")) is bool, "guard-drift")
        result["calico_ready"] = report["calico_ready"]
        bounded = {key: report.get(key) for key in EVIDENCE_FIELDS - {"source_sha256"}}
        bounded["source_sha256"] = CANARY_SOURCE_BINDING
        action_need(bounded["identity_sha256"] == current and all(
            type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v) for v in bounded.values()), "guard-drift")
        action_need(expected is None or bounded == expected, "guard-drift")
        action_need(result["evidence"] is None or result["evidence"] == bounded, "guard-drift")
        result["evidence"] = bounded
        return evidence

    def native_call(phase, operation, state, changed, prediction=False):
        result["phase"] = phase
        if operation != "check":
            result["mutation_attempted"] = True
        try:
            with action_budget(600):
                value = canary_native.execute(operation, checked_guard, CANARY_SOURCE_BINDING)
            if phase == "rollback":
                action_need(type(value) is dict and type(value.get("changed")) is bool, "result-contract")
                changed = value["changed"]
            action_need(native_result(value, state, changed, prediction),
                        "not-fresh" if phase in ("preflight", "plan_check") else "result-contract")
        except BaseException:
            if operation != "check":
                result["changed"] = None
            raise
        result["phases"][phase] = value
        if changed:
            result["changed"] = True
        return value

    if action == "plan":
        native_call("plan_check", "check", "fresh", False, True)
        action_need(result["calico_ready"] is False, "predecessor-health")
    elif action == "rollback-plan":
        native_call("rollback_plan_check", "check", "labels_applied", False)
    elif action == "apply":
        native_call("preflight", "check", "fresh", False, True)
        action_need(result["calico_ready"] is False, "predecessor-health")
        native_call("apply", "apply", "labels_applied", True)
        result["phase"] = "acceptance"
        with action_budget(180):
            for number in range(12):
                checked_guard()
                if result["calico_ready"]:
                    break
                if number == 11:
                    raise ActionRefused("acceptance-timeout")
                time.sleep(10)
        native_call("replay", "apply", "labels_applied", False)
        native_call("post_check", "check", "labels_applied", False)
        action_need(result["calico_ready"] is True, "guard-drift")
        result["operator_readiness_accepted"] = True
    else:
        # Native rollback admits owned recoverable states. Controller completion
        # authorization is required separately; do not adopt uncertain commits.
        native_call("rollback", "rollback", "rolled_back", True)
        native_call("rollback_replay", "rollback", "rolled_back", False)
        native_call("rollback_post_check", "check", "rolled_back", False)
    result.update(complete=True, phase="complete", reason="none")


def action_request(raw):
    def unique(items):
        value = {}
        for key, item in items:
            action_need(key not in value, "input")
            value[key] = item
        return value

    action_need(type(raw) is str and len(raw.encode("utf-8")) <= 4096, "input")
    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: action_need(False, "input"))
    except (ValueError, RecursionError):
        raise ActionRefused("input") from None
    action_need(type(value) is dict and set(value) == {"actors", "native_config_sha256"}, "input")
    action_need(type(value["native_config_sha256"]) is str
                and re.fullmatch(r"[0-9a-f]{64}", value["native_config_sha256"]), "input")
    actors = value["actors"]
    action_need(type(actors) is dict and set(actors) == {"container_id", "pod_uid", "pod_name", "writer"}, "input")
    for item, prefix in ((actors, "tigera-operator-"), (actors["writer"], "calico-node-")):
        action_need(type(item) is dict and type(item.get("container_id")) is str
                    and re.fullmatch(r"containerd://[0-9a-f]{64}", item["container_id"])
                    and type(item.get("pod_uid")) is str
                    and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", item["pod_uid"])
                    and type(item.get("pod_name")) is str
                    and re.fullmatch(prefix + r"[a-z0-9-]{1,200}", item["pod_name"]), "input")
    item = actors["writer"]
    action_need(set(item) == {"container_id", "pod_uid", "pod_name", "image", "image_id"}
                and item["image"] in ("docker.io/rancher/mirrored-calico-node:v3.32.0", "rancher/mirrored-calico-node:v3.32.0")
                and type(item["image_id"]) is str and re.fullmatch(
                    r"(?:sha256:[0-9a-f]{64}|(?:docker-pullable://)?(?:docker.io/)?rancher/mirrored-calico-node@sha256:[0-9a-f]{64})",
                    item["image_id"]), "input")
    return value


def action_main():
    global REQUEST
    action = CANARY_ACTION
    result = empty_report(action)
    previous = signal.getsignal(signal.SIGALRM)

    def expired(*_):
        raise ActionRefused("deadline")

    signal.signal(signal.SIGALRM, expired)
    try:
        with action_budget(2160 if action == "apply" else 1500 if action == "rollback" else 600):
            action_need(action in PHASE_ORDER and sys.argv == ["-c", NODE], "input")
            action_expectations(action)
            request = action_request(sys.stdin.read(4097))
            REQUEST = request["actors"]
            guard = CanaryGuard(request["native_config_sha256"], REQUEST)
            run_canary(action, guard, result)
    except ActionRefused as error:
        result["reason"] = error.reason
    except canary_native.Refused as error:
        result["reason"] = "mapping-uncertain" if error.reason == "mapping-uncertain" else "native-refused"
    except canary_store.StoreError:
        result["reason"] = "store-refused"
    except BaseException:
        result["reason"] = "runtime-error"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    if not validate_report(result, action, NODE):
        result = dict(empty_report(action), reason="result-contract")
        if action in ("apply", "rollback"):
            result.update(changed=None, mutation_attempted=True)
    encoded = json.dumps(result, sort_keys=True, allow_nan=False)
    if len(encoded.encode("utf-8")) > 16384:
        result = dict(empty_report(action), reason="result-contract")
        if action in ("apply", "rollback"):
            result.update(changed=None, mutation_attempted=True)
        encoded = json.dumps(result, sort_keys=True)
    print(encoded)
    return 0 if result["complete"] else 1
