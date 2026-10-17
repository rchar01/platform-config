"""Fixed read-only Cilium migration preflight; no mutation or install branch."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_cilium_preflight as validation
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_cilium_preflight as validation


# Both sides of the transport restrict diagnostics to these literal values.
# Never forward exception text, native stderr, filenames or API response bodies.
FAILURE_STAGES = (
    "source-load", "request", "observation", "native-inspection", "platform", "cni",
    "api-namespace", "api-node", "api-service", "api-pod", "api-deployment", "api-daemonset",
    "api-helmchart", "api-helmchartconfig", "api-addon", "api-job", "api-customresourcedefinition",
    "api-ingressclass", "api-servicecidr", "api-networkpolicy", "api-groups", "calico-crds",
    "calico-resources", "etcd-members", "etcd-status",
)
FAILURE_REASONS = (
    "inspection-failed", "unsafe-parent", "missing-parent", "missing-file", "unsafe-file",
    "unsafe-file-mode", "file-read-race", "unsafe-tree", "tree-too-large", "native-timeout",
    "native-output-too-large", "native-command-failed", "incomplete-list", "unexpected-list-identity",
    "invalid-list-item", "service-dropin", "service-override", "config-dropin", "record-too-large",
    "invalid-process-command-line", "process-environment-too-large", "observation-too-large",
    "os-release-too-large", "invalid-os-release", "missing-cni-directory", "unsafe-cni-file",
    "too-many-cni-files", "missing-calico-conflist", "invalid-cni-config", "too-many-api-items",
    "invalid-observation-request", "invalid-namespace-object", "invalid-api-groups", "invalid-crd",
    "too-many-cni-crds", "invalid-crd-versions", "unqualified-served-crd-version",
)


def probe_source():
    root = Path(__file__).resolve().parents[2]
    # Reuse the existing readers without invoking their ingress lifecycle
    # dispatcher or altering journal-bound bytes. Loading is also protected.
    source = "import json, sys, types\nnative = None\nstage = 'source-load'\ntry:\n"
    for name, path in (("native", "roles/rke2/files/ingress_none_target.py"),
                       ("preflight", "roles/rke2/files/cilium_preflight.py")):
        source += f" {name} = types.ModuleType({name!r})\n exec({(root / path).read_text()!r}, {name}.__dict__)\n"
    source += (" stage = 'request'\n request = json.load(sys.stdin)\n stage = 'observation'\n"
               " print(json.dumps(preflight.observe(native, request)))\n"
               "except Exception as error:\n"
               " stage = getattr(native, 'preflight_stage', stage)\n"
               " reason = str(error) if isinstance(error, getattr(native, 'Rejected', ())) else 'inspection-failed'\n"
               f" if stage not in {FAILURE_STAGES!r}: stage = 'observation'\n"
               f" if reason not in {FAILURE_REASONS!r}: reason = 'inspection-failed'\n"
               " print(json.dumps({'stage': stage, 'error': reason}))\n sys.exit(1)\n")
    return source


class ActionModule(ActionBase):
    def probe(self, member, task_vars):
        source = probe_source()
        old_check = self._task.check_mode
        self._task.check_mode = False
        try:
            raw = self._execute_module(module_name="ansible.legacy.command", module_args={
                "argv": ["/usr/bin/python3", "-c", source],
                "stdin": json.dumps({"role": member["role"], "node": member["node"]}),
                "stdin_add_newline": False, "expand_argument_vars": False,
            }, task_vars=task_vars)
        finally:
            self._task.check_mode = old_check
        if raw.get("failed") or type(raw.get("rc")) is not int or raw["rc"] != 0:
            reason = "node-observation-unavailable"
            output = raw.get("stdout")
            if type(raw.get("rc")) is int and raw["rc"] == 1 and isinstance(output, str) and len(output) <= 1024:
                try:
                    diagnostic = json.loads(output)
                except ValueError:
                    diagnostic = None
                if (isinstance(diagnostic, dict) and set(diagnostic) == {"stage", "error"}
                        and diagnostic["stage"] in FAILURE_STAGES and diagnostic["error"] in FAILURE_REASONS):
                    reason = "node-observation-" + diagnostic["stage"] + "-" + diagnostic["error"]
            raise validation.Invalid(reason)
        return json.loads(raw["stdout"])

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, observed=False)
        task_vars = task_vars or {}
        try:
            validation.need(set(self._task.args) == {"phase"} and self._task.args["phase"] in ("scope", "observe", "report"),
                            "invalid-preflight-phase")
            validation.need(task_vars.get("ansible_limit") == "rke2_cluster", "literal-cluster-limit-required")
            cohort, expected = validation.inventory(task_vars["groups"], task_vars["hostvars"],
                                                   task_vars["ansible_play_hosts_all"], task_vars["rke2_cilium_defaults"])
            phase = self._task.args["phase"]
            if phase == "scope":
                return dict(result, observed=True)
            if phase == "report":
                observations = {member["host"]: task_vars["hostvars"][member["host"]].get("rke2_cilium_observation", {})
                                for member in cohort}
                return dict(result, observed=True, report=validation.report(observations, cohort))
            member = next(item for item in cohort if item["host"] == task_vars["inventory_hostname"])
            return dict(result, **validation.observation(self.probe(member, task_vars), member, cohort, expected))
        except validation.Invalid as error:
            result["reason"] = str(error)
        except (AnsibleError, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, StopIteration, RecursionError):
            result["reason"] = "malformed-or-unavailable-preflight-evidence"
        return result
