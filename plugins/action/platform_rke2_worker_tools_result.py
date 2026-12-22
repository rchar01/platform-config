"""Validate a protected worker helper response before reporting or applying it."""
import json
import re

from ansible.plugins.action import ActionBase


STAGES = (
    "input", "rpm-state", "receipts", "policy", "configuration", "plugins", "sources",
    "metadata", "repository-metadata", "post-metadata-sources", "resolve", "projection",
    "pre-transaction", "download", "signature", "transaction", "verification", "cleanup",
)
TOOLS = {"tcpdump", "traceroute"}


def valid_plan(plan, desired):
    if (not isinstance(plan, dict)
            or set(plan) != {"desired", "install", "remove", "preserved", "changed", "packages"}
            or plan["desired"] != desired or not isinstance(desired, dict) or not desired
            or desired.keys() - TOOLS or any(v not in ("present", "absent") for v in desired.values())):
        return False
    seen = set()
    for field, state in (("install", "present"), ("remove", "absent"), ("preserved", None)):
        names = plan[field]
        if (not isinstance(names, list) or not all(isinstance(n, str) and n in desired for n in names)
                or names != sorted(set(names)) or seen.intersection(names)
                or any(state and desired[n] != state for n in names)):
            return False
        seen.update(names)
    packages = plan["packages"]
    return (plan["changed"] is bool(plan["install"] or plan["remove"])
            and isinstance(packages, dict) and len(packages) <= 64
            and packages.keys() & TOOLS == set(plan["install"])
            and bool(packages) == bool(plan["install"])
            and all(isinstance(spec, str) and len(spec) <= 255 and re.fullmatch(r"[A-Za-z0-9_.+-]+", name)
                    and spec.startswith(name + "-")
                    and re.fullmatch(r"[0-9]+:[A-Za-z0-9_.+~^]+-[A-Za-z0-9_.+~^]+\.[A-Za-z0-9_]+",
                                     spec[len(name) + 1:])
                    for name, spec in packages.items()))


def decode(raw, desired):
    # Never include native output, exception messages or the request in an error.
    if (not isinstance(raw, dict) or raw.get("failed") or raw.get("unreachable") or raw.get("skipped")
            or not isinstance(raw.get("rc"), int) or isinstance(raw["rc"], bool)
            or not isinstance(raw.get("stdout"), str) or raw.get("stderr") != ""):
        return None, "execution"
    output = raw["stdout"]
    if raw["rc"] != 0:
        return None, output if raw["rc"] == 1 and output in STAGES else "execution"
    if 0 < len(output) <= 65536:
        try:
            plan = json.loads(output)
            # The helper emits sorted ASCII JSON. Reject duplicates and extra output.
            if valid_plan(plan, desired) and json.dumps(plan, sort_keys=True) == output:
                return plan, None
        except (ValueError, RecursionError):
            pass
    return None, "invalid-result"


class ActionModule(ActionBase):
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        plan, stage = decode(task_vars.get("worker_tools_command"), self._task.args["desired"])
        if stage:
            return dict(result, failed=True, changed=False, msg=f"Worker diagnostic tools failed [stage={stage}]")
        changed = plan["changed"] and (self._task.check_mode or self._task.args["phase"] == "apply")
        return dict(result, plan=plan, changed=changed)
