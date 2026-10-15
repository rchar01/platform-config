"""Separate, fresh-only chart preparation; migration helpers remain immutable."""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
from pathlib import Path

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AnsibleActionFail("RKE2 chart preparation: missing-local-helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROOT = Path(__file__).resolve().parents[2]
migration = load("ingress_migration_action", ROOT / "plugins/action/platform_rke2_ingress_none.py")
startup = load("ingress_startup_action", ROOT / "plugins/action/platform_rke2_ingress_none_startup.py")
preparation = load("ingress_prepare_validation", ROOT / "plugins/module_utils/platform_rke2_ingress_none_prepare.py")
v = migration.validation


def plain(value):
    # Ansible wraps registered mappings/lists lazily. Restore their JSON types
    # before strict comparisons; booleans, numbers and strings remain distinct.
    return json.loads(json.dumps(value, allow_nan=False))


class ActionModule(migration.ActionModule):
    def run(self, tmp=None, task_vars=None):
        result = ActionBase.run(self, tmp, task_vars)
        task_vars = task_vars or {}
        try:
            args = self._task.args
            v.need(set(args) == {"operation", "mode"}, "invalid-preparation-action")
            operation, mode = args["operation"], args["mode"]
            v.need(mode in ("plan", "apply") and operation in ("plan", "check", "apply", "verify", "vip"),
                   "invalid-preparation-action")
            v.need(task_vars.get("ansible_limit") == "rke2_cluster", "literal-cluster-limit-required")
            if mode == "apply":
                v.need(all(os.environ.get(key) == "true" for key in ("CI", "GITLAB_CI", "CI_JOB_MANUAL")),
                       "manual-ci-preparation-required")
                v.need(not self._task.check_mode, "use-readonly-preparation-plan")
            cohort = plain(v.inventory(task_vars["groups"], task_vars["hostvars"], task_vars["ansible_play_hosts_all"]))
            host = task_vars["inventory_hostname"]
            bootstrap = task_vars["groups"]["rke2_servers"][0]
            member = next(item for item in cohort if item["host"] == host)
            observations = plain({item["host"]: task_vars["hostvars"][item["host"]]["rke2_ingress_none_observation"]["observation"]
                                  for item in cohort})
            result.update(changed=False, observed=True)
            if operation == "plan":
                planned = preparation.plan(observations, cohort, bootstrap, task_vars["hostvars"],
                                           plain(task_vars["rke2_ingress_none_decision"]), startup)
                v.need(not task_vars.get("rke2_ingress_none_prepare_require_ready", False) or planned["ready"],
                       "preparation-still-required")
                return dict(result, preparation=planned, ready=planned["ready"], summary=planned["summary"])
            if operation == "verify":
                try:
                    preparation.verify(observations, cohort, plain(task_vars["rke2_ingress_none_preparation"]["preparation"]), startup)
                except v.Invalid as error:
                    # Poll only in this invocation after its guarded write. A
                    # failure remains failed at the bounded final assertion.
                    return dict(result, ready=False, reason=str(error))
                return dict(result, ready=True, reason="none")

            # Execute the unchanged protected readers with their old main inert.
            # The appended helper exposes only the fixed preparation/read routes.
            self.probe = ("_preparation_entry = __name__ == '__main__'\n__name__ = 'ingress_prepare'\n"
                          + (ROOT / "roles/rke2/files/ingress_none_target.py").read_text()
                          + "\n" + (ROOT / "roles/rke2/files/ingress_none_prepare_target.py").read_text()
                          + "\nif _preparation_entry:\n    preparation_main()\n")
            if operation == "vip":
                variables = task_vars["hostvars"][bootstrap]
                if variables.get("rke2_kube_vip_enabled", False) is not True:
                    return result
                vip = variables.get("rke2_kube_vip_api_vip")
                v.need(isinstance(vip, str) and str(ipaddress.IPv4Address(vip)) == vip, "preparation-vip-input")
                for item in cohort:
                    if item["role"] == "server":
                        values = task_vars["hostvars"][item["host"]]
                        config = v.documents(observations[item["host"]]["config"])[0]
                        v.need(values.get("rke2_kube_vip_api_vip") == vip and vip in config.get("tls-san", []),
                               "preparation-vip-cohort")
                v.need(member["role"] == "server", "server-only-vip-probe")
                v.need(self.target({"action": "verify-vip", "address": vip}, task_vars).get("ready") is True,
                       "preparation-vip-unhealthy")
                return result

            v.need(member["role"] == "server", "server-only-preparation")
            v.need(operation != "apply" or mode == "apply", "readonly-preparation")
            planned = plain(task_vars["rke2_ingress_none_preparation"]["preparation"])
            v.need(planned["cohort"] == cohort, "preparation-cohort-drift")
            original = planned["original"][host]
            request = dict(original, action="prepare-sources" if operation == "apply" else "check-sources",
                           changes=planned["changes"][host])
            outcome = self.target(request, task_vars)
            v.need(type(outcome.get("changed")) is bool and type(outcome.get("files")) is int,
                   "preparation-writer-result")
            v.need(operation == "apply" or outcome["changed"] is False, "preparation-check-mutated")
            return dict(result, **outcome)
        except (v.Invalid, startup.Rejected, KeyError, TypeError, ValueError, OSError,
                RecursionError, AttributeError, IndexError) as error:
            reason = str(error) if isinstance(error, v.Invalid) else "malformed-preparation-evidence"
            raise AnsibleActionFail("RKE2 chart preparation: " + reason) from None
