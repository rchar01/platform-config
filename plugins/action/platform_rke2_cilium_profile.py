"""Verify the installed profile without exposing native, API or Helm payloads."""

import json
from pathlib import Path
import sys
import zlib

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_cilium_profile as profile
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_cilium_profile as profile


def probe_source():
    files = Path(__file__).resolve().parents[2] / "roles/rke2/files"
    source = "import json, sys, types\ntry:\n"
    for name in ("ingress_none_target", "cilium_preflight", "cilium_profile"):
        source += f" {name} = types.ModuleType({name!r})\n exec({(files / (name + '.py')).read_text()!r}, {name}.__dict__)\n"
    return source + (
        " result = cilium_profile.observe(ingress_none_target, cilium_preflight, json.load(sys.stdin))\n"
        " print(json.dumps(result, separators=(',', ':')))\n"
        "except Exception:\n sys.exit(1)\n"
    )


class ActionModule(ActionBase):
    def probe(self, member, task_vars):
        check = self._task.check_mode
        self._task.check_mode = False
        try:
            result = self._execute_module(module_name="ansible.legacy.command", module_args={
                "argv": ["/usr/bin/python3", "-c", probe_source()],
                "stdin": json.dumps(member["role"]), "stdin_add_newline": False, "expand_argument_vars": False,
            }, task_vars=task_vars)
        finally:
            self._task.check_mode = check
        profile.need(not result.get("failed") and type(result.get("rc")) is int and result["rc"] == 0
                     and len(result["stdout"]) <= 32 * 1024 * 1024, "profile-observation-unavailable")
        return json.loads(result["stdout"])

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, observed=False)
        try:
            groups, hostvars = task_vars["groups"], task_vars["hostvars"]
            cohort = profile.inventory(groups, hostvars)
            profile.need(task_vars["inventory_hostname"] in groups["rke2_cluster"], "outside-profile-cohort")
            args = self._task.args
            if args == {"phase": "scope"}:
                profile.canonical()
            elif args == {"phase": "verify"}:
                profile.verify(task_vars["rke2_profile_reads"]["results"], cohort)
            else:
                profile.need(set(args) == {"phase", "host"} and args["phase"] == "observe", "invalid-profile-request")
                member = next(m for m in cohort if m["host"] == args["host"])
                result["evidence"] = profile.observation(self.probe(member, task_vars), member, groups, hostvars, cohort)
            result["observed"] = True
        except profile.Invalid as error:
            result["reason"] = str(error)
        except (AnsibleError, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, StopIteration,
                RecursionError, zlib.error):
            result["reason"] = "malformed-or-unavailable-profile-evidence"
        return result
