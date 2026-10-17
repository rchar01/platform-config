"""Fixed CI canary transport; protected evidence never enters the public summary."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import time

from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_calico_mtu_payload as payload
    from ansible.module_utils import platform_rke2_calico_mtu_plan as custody
    from ansible.module_utils import platform_rke2_cilium_preflight as scope
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_calico_mtu_payload as payload
    import platform_rke2_calico_mtu_plan as custody
    import platform_rke2_cilium_preflight as scope


ROOT = Path(__file__).resolve().parents[2]
CONFIG_SOURCE = ROOT / "plugins/action/platform_rke2_calico_mtu_canary.py"
READINESS_FIELDS = {"readiness_healthy", "categories_agree", "error_category"}


def need(condition):
    if not condition:
        raise ValueError("canary-contract")


def loads(text, maximum):
    need(type(text) is str and len(text.encode("utf-8")) <= maximum)

    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result)
            result[key] = value
        return result

    return json.loads(text, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False))


def clean_result(raw):
    need(type(raw) is dict and all(raw.get(key, False) is False for key in
                                  ("failed", "unreachable", "skipped", "rescued", "ignored")))
    need(type(raw.get("rc")) is int)


def api_snapshot(raw, node, count):
    clean_result(raw)
    need(raw["rc"] == 0)
    value = loads(raw.get("stdout"), 32768)
    need(type(value) is dict and set(value) == {"diagnostic_complete", "migration_authorized", "binding", "actor_request", "report"}
         and value["diagnostic_complete"] is True and value["migration_authorized"] is False)
    report, writer = value["report"], value["report"]["writer"]
    need(report["node"] == node and report["mount_verified"] is True and report["condition_evidence_agrees"] is True
         and type(report["readiness_healthy"]) is bool and report["categories_agree"] is True
         and report["error_category"] == ("none" if report["readiness_healthy"] else "permission_denied")
         and writer["node"] == node and writer["mount_verified"] is True
         and writer["owner_chain_verified"] is True and writer["image_reference_verified"] is True
         and writer["image_id_bound"] is True and writer["repair_authorized"] is False
         and type(writer["ready_nodes"]) is int and writer["ready_nodes"] == count
         and writer["mounted_consumers"]["repair_blocked"] is False)
    return value


def stable_api(before, after):
    need(before["binding"] == after["binding"] and before["actor_request"] == after["actor_request"])
    need(custody.canonical({key: value for key, value in before["report"].items() if key not in READINESS_FIELDS})
         == custody.canonical({key: value for key, value in after["report"].items() if key not in READINESS_FIELDS}))


def coherent_inputs(cohort, hostvars, node, path, completion_path):
    expected = {"rke2_calico_mtu_node": node, "rke2_calico_mtu_plan_path": path,
                "rke2_calico_mtu_completion_path": completion_path}
    for member in cohort:
        host = hostvars[member["host"]]
        need(all(isinstance(host.get(key), str) and host[key] == value for key, value in expected.items()))


class ActionModule(ActionBase):
    def command(self, source, node, task_vars, encoded=None, request=None):
        arguments = ["/usr/bin/python3", "-c", source]
        if encoded is not None:
            arguments.append(encoded)
        arguments.append(node)
        arguments = {"argv": arguments, "expand_argument_vars": False}
        if request is not None:
            text = json.dumps(request, allow_nan=False)
            need(len(text.encode("utf-8")) <= 4096)
            arguments.update(stdin=text, stdin_add_newline=False)
        previous = self._task.check_mode
        self._task.check_mode = False
        try:
            return self._execute_module(module_name="ansible.legacy.command", module_args=arguments, task_vars=task_vars)
        finally:
            self._task.check_mode = previous

    def config(self, bundle, member, task_vars):
        raw = self.command(bundle["identity"], member["node"], task_vars)
        clean_result(raw)
        need(raw["rc"] == 0)
        value = loads(raw.get("stdout"), 32 * 1024 * 1024)
        need(type(value) is dict and set(value) == {"config"})
        return payload.validate_native_config(value["config"], member["node"], member["address"], scope.core)

    def inspect(self, action, plan, member, cohort, task_vars, expected=None, before_mutation=None):
        """One target process and its protected pre/post API/native identity checks."""
        bundle = payload.build_payload(ROOT, member["node"], action, plan["target_binding"],
                                       expected_evidence=expected, cohort_size=len(cohort))
        before = api_snapshot(self.command(bundle["api"], member["node"], task_vars), member["node"], len(cohort))
        native = self.config(bundle, member, task_vars)
        request = {"actors": before["actor_request"], "native_config_sha256": hashlib.sha256(native.encode()).hexdigest()}
        if action in ("apply", "rollback"):
            custody.validate_evidence(plan, expected)
            need(before["binding"] == expected["api_binding"]
                 and request["native_config_sha256"] == expected["native_config_sha256"])
            need(callable(before_mutation))
            before_mutation(bundle)
            self.possibly_changed = True
        raw = self.command(bundle["bootstrap"], member["node"], task_vars, bundle["encoded"], request)
        # command reports failed on a nonzero native exit. Permit that flag only
        # alongside rc=1 and an authenticated, incomplete target report; never
        # turn it into success or discard its conservative change observation.
        need(type(raw) is dict and type(raw.get("rc")) is int and raw["rc"] in (0, 1)
             and type(raw.get("failed", False)) is bool
             and (not raw.get("failed", False) or raw["rc"] == 1)
             and all(raw.get(key, False) is False for key in ("unreachable", "skipped", "rescued", "ignored")))
        report = loads(raw.get("stdout"), 16384)
        need(payload.validate_report(report, action, member["node"]) and (raw["rc"] == 0) is report["complete"])
        self.target_report = report
        if action in ("apply", "rollback"):
            self.observed_change = report["changed"]
        need(self.config(bundle, member, task_vars) == native)
        need(report["complete"] is True)
        after = api_snapshot(self.command(bundle["api"], member["node"], task_vars), member["node"], len(cohort))
        stable_api(before, after)
        evidence = report["evidence"]
        need(evidence["source_sha256"] == plan["target_binding"] and evidence["api_binding"] == before["binding"]
             and evidence["native_config_sha256"] == request["native_config_sha256"]
             and (action != "apply" or after["report"]["readiness_healthy"] is True))
        return report

    def run(self, tmp=None, task_vars=None):
        self._task.no_log = True
        result = super().run(tmp, task_vars)
        result.update(changed=False, observed=False)
        variables = task_vars or {}
        phase, action = "admission", None
        self.possibly_changed, self.observed_change, self.target_report = False, None, None
        try:
            need(set(self._task.args) == {"operation"} and self._task.args["operation"] in payload.ACTIONS)
            # Ansible 2.20 tags inventory/task strings and containers. Strip
            # provenance at this boundary, retaining strict JSON types in custody
            # and payload contracts rather than weakening those shared validators.
            action = str(self._task.args["operation"])
            readonly = action in ("plan", "rollback-plan")
            need(readonly or self._task.check_mode is False)
            need(not self._task.delegate_to and not self._task.async_val)
            need(variables.get("ansible_limit") == "rke2_cluster")
            cohort, _ = scope.inventory(variables["groups"], variables["hostvars"], variables["ansible_play_hosts_all"],
                                        variables["rke2_cilium_defaults"])
            cohort = json.loads(json.dumps(cohort, allow_nan=False))
            need(sorted(variables["ansible_play_hosts"]) == [member["host"] for member in cohort])
            node = variables["rke2_calico_mtu_node"]
            need(isinstance(node, str))
            node = str(node)
            need(variables["inventory_hostname"] == node)
            member = next(item for item in cohort if item["host"] == node)
            need(member["role"] == "server" and member["node"] == node)
            path, completion_path = variables["rke2_calico_mtu_plan_path"], variables["rke2_calico_mtu_completion_path"]
            need(isinstance(path, str) and isinstance(completion_path, str))
            path, completion_path = str(path), str(completion_path)
            coherent_inputs(cohort, variables["hostvars"], node, path, completion_path)
            for item in cohort:
                host = variables["hostvars"][item["host"]]
                evidence = host["rke2_calico_mtu_scope"]
                need(evidence["observed"] is True and evidence["changed"] is False
                     and host["rke2_calico_mtu_scope_complete"] is True
                     and all(evidence.get(key, False) is False for key in ("failed", "unreachable", "skipped", "rescued", "ignored")))
            inventories = variables["ansible_inventory_sources"]
            need(isinstance(inventories, (list, tuple)) and len(inventories) == 1 and isinstance(inventories[0], str))
            inventory = str(inventories[0])
            current = custody.context(CONFIG_SOURCE, inventory, action)
            source = payload.source_digest(ROOT)
            completion = None
            if action.startswith("rollback"):
                completion = custody.read_and_validate_completion(completion_path, node, cohort, source, current)
            if readonly:
                custody.check_output_path(path)
                need(action != "plan" or completion_path == "")
                plan = custody.new_plan(action, node, cohort, source, current, completion)
            else:
                plan = custody.read_and_validate_plan(path, "plan" if action == "apply" else "rollback-plan",
                                                     node, cohort, source, current, completion)
                if action == "apply":
                    custody.check_output_path(completion_path)
                    need(path != completion_path)
            phase = "fresh-observation"
            check_action = "plan" if action in ("plan", "apply") else "rollback-plan"
            report = self.inspect(check_action, plan, member, cohort, variables)
            need(payload.source_digest(ROOT) == source and custody.context(CONFIG_SOURCE, inventory, action) == current)
            if not readonly:
                fresh_evidence = report["evidence"]
                custody.validate_evidence(plan, fresh_evidence)
                # Repeat artifact/expiry checks after the bounded fresh read and
                # before entering the fixed mutator. Never renew a review TTL.
                if completion is not None:
                    need(custody.read_and_validate_completion(completion_path, node, cohort, source, current) == completion)
                need(custody.read_and_validate_plan(path, check_action, node, cohort, source, current, completion) == plan)
                if action == "apply":
                    custody.check_output_path(completion_path)

                def before_mutation(bundle):
                    # API/config collection above may consume the remaining TTL
                    # or overlap controller edits. Reauthorize only after those
                    # reads, before dispatch or any uncertain-change observation.
                    coherent_inputs(cohort, variables["hostvars"], node, path, completion_path)
                    custody.validate_evidence(plan, fresh_evidence)
                    need(custody.context(CONFIG_SOURCE, inventory, action) == current and payload.source_digest(ROOT) == source)
                    # A transient source edit during the first build can disappear
                    # before this gate. Compare every transported byte with a new
                    # build bracketed by the reviewed source/context checks.
                    need(bundle == payload.build_payload(ROOT, node, action, plan["target_binding"],
                                                         expected_evidence=fresh_evidence, cohort_size=len(cohort)))
                    need(payload.source_digest(ROOT) == source and custody.context(CONFIG_SOURCE, inventory, action) == current)
                    if completion is not None:
                        need(custody.read_and_validate_completion(completion_path, node, cohort, source, current) == completion)
                    if action == "apply":
                        custody.check_output_path(completion_path)
                    need(custody.read_and_validate_plan(path, check_action, node, cohort, source, current, completion) == plan)
                    # The reader samples time before its bounded file validation;
                    # sample again last so validation itself cannot outlive entry.
                    need(plan["created"] <= int(time.time()) < plan["expires"])

                phase = "target-action"
                report = self.inspect(action, plan, member, cohort, variables, fresh_evidence, before_mutation=before_mutation)
                custody.validate_evidence(plan, report["evidence"])
            phase = "publication"
            need(payload.source_digest(ROOT) == source and custody.context(CONFIG_SOURCE, inventory, action) == current)
            if readonly:
                custody.finish_plan(plan, report["evidence"], path)
            elif action == "apply":
                custody.write_completion(completion_path, plan, report, current["job_id"])
            result["observed"] = True
            phase = "complete"
        except Exception:
            # Never forward native, inventory, Git, parser or artifact exceptions.
            pass
        change = self.observed_change if self.possibly_changed else False
        result["changed"] = change is not False
        target = self.target_report
        result["summary"] = {"complete": result["observed"], "phase": phase, "changed": change,
                             "change_uncertain": change is None, "runtime_acceptance": False,
                             "migration_authorized": False,
                             "target_phase": target["phase"] if target else None,
                             "target_reason": target["reason"] if target else None,
                             "calico_ready": target["calico_ready"] if target else None}
        return result
