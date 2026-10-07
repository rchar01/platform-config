"""Fixed migration orchestration with controller YAML parsing and target I/O."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import time

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_ingress_none as validation
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_ingress_none as validation


class ActionModule(ActionBase):
    def target(self, request, task_vars):
        # Read-only commands must also execute in check mode. Mutations have an
        # independent mode/CI/check guard before reaching this method.
        old = self._task.check_mode
        self._task.check_mode = False
        try:
            result = self._execute_module(module_name="ansible.legacy.command", module_args={
                "argv": ["/usr/bin/python3", "-c", self.probe], "stdin": json.dumps(request),
                "stdin_add_newline": False, "expand_argument_vars": False,
            }, task_vars=task_vars)
        finally:
            self._task.check_mode = old
        try:
            payload = json.loads(result.get("stdout", ""))
        except ValueError as error:
            raise validation.Invalid("target-observation-unavailable") from error
        if result.get("failed") or result.get("rc") != 0:
            raise validation.Invalid("target-io-failed")
        return payload

    def observe(self, member, task_vars):
        obs = self.target({"action": "inspect", "role": member["role"]}, task_vars)
        if member["role"] == "server" and obs["api_ready"]:
            try:
                obs["cluster"] = self.target({"action": "cluster", "node": member["node"]}, task_vars)
            except validation.Invalid:
                # An API failure is retained as unknown, never an empty list.
                obs["cluster_error"] = "cluster-inspection-failed"
        return obs

    def wait_cleanup(self, member, baseline, task_vars, pending_only=False):
        # Recovery may resume after DELETE was accepted but before the native
        # orphan finalizer disappeared. Reauthenticate on every read; never edit it.
        for _ in range(36):
            snapshot = self.target({"action": "cluster", "node": member["node"]}, task_vars)
            remaining = validation.authenticate_cluster(snapshot, baseline, final=True, deleting=True)
            if not (validation.cleanup_deleting(snapshot) if pending_only else remaining):
                return
            time.sleep(5)
        raise validation.Invalid("cleanup-still-pending")

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        task_vars = task_vars or {}
        args = self._task.args
        operation, mode = args.get("operation"), args.get("mode")
        try:
            validation.need(set(args) == {"operation", "mode"}, "invalid-action-input")
            validation.need(mode in ("plan", "status", "apply", "recover"), "invalid-mode")
            validation.need(task_vars.get("ansible_limit") == "rke2_cluster", "literal-cluster-limit-required")
            if mode in ("apply", "recover"):
                validation.need(os.environ.get("CI") == "true" and os.environ.get("GITLAB_CI") == "true",
                                "ci-only-migration")
                validation.need(not self._task.check_mode, "use-readonly-plan")
            cohort = validation.inventory(task_vars["groups"], task_vars["hostvars"], task_vars["ansible_play_hosts_all"])
            host = task_vars["inventory_hostname"]
            member = next(item for item in cohort if item["host"] == host)
            bootstrap = task_vars["groups"]["rke2_servers"][0]
            root = Path(__file__).resolve().parents[2]
            self.probe = (root / "roles/rke2/files/ingress_none_target.py").read_text()
            helpers = {"target": validation.sha(self.probe), "validator": validation.sha(Path(validation.__file__).read_bytes()),
                       "action": validation.sha(Path(__file__).read_bytes())}
            result.update(changed=False, observed=True)
            if operation == "observe":
                try:
                    obs = self.observe(member, task_vars)
                except validation.Invalid:
                    obs = {"error": "target-observation-failed"}
                healthy = (obs.get("service", {}).get("ActiveState") == "active"
                           and (member["role"] == "agent" or obs.get("api_ready") is True and "cluster" in obs))
                result.update(observation=obs, healthy=healthy)
                return result
            if operation in ("preflight", "continue", "final", "health"):
                observations = {item["host"]: task_vars["hostvars"][item["host"]]["rke2_ingress_none_observation"]["observation"]
                                for item in cohort}
            rendered = {item["host"]: task_vars["hostvars"][item["host"]]["rke2_ingress_none_rendered"] for item in cohort}
            if operation in ("preflight", "continue", "final"):
                try:
                    decision = validation.preflight(observations, rendered, cohort, helpers, bootstrap,
                                                    "recover" if operation != "preflight" else mode,
                                                    final=operation == "final", cleanup_absent=operation == "final")
                except validation.Invalid as error:
                    if mode != "status":
                        raise
                    result.update(status="incomplete", complete=False, reason=str(error),
                                  observed="error" not in observations[host], stages={
                        item["host"]: observations[item["host"]].get("record", {}).get("stage", "unstarted")
                        if isinstance(observations[item["host"]].get("record"), dict) else "unstarted" for item in cohort
                    })
                    return result
                down = [name for name in task_vars["groups"]["rke2_servers"] if name not in decision["healthy"]]
                if mode == "recover" and operation != "final" and member["role"] == "server" and host not in down:
                    if validation.cleanup_deleting(observations[host]["cluster"]):
                        self.wait_cleanup(member, decision["baseline"], task_vars, pending_only=True)
                result.update(decision, order=down + [name for name in task_vars["groups"]["rke2_servers"] if name not in down])
                return result
            validation.need(mode in ("apply", "recover"), "readonly-mode")
            decision = task_vars["rke2_ingress_none_decision"]
            baseline = decision["baseline"]
            if operation == "health":
                if any("error" in obs for obs in observations.values()):
                    return dict(result, healthy=False)
                try:
                    validation.health(observations, cohort)
                except validation.Invalid as error:
                    if str(error) not in ("node-not-ready", "etcd-unhealthy", "quorum-unverified",
                                           "server-unhealthy", "agent-service-unhealthy"):
                        raise
                    return dict(result, healthy=False)
                for item in cohort:
                    if item["role"] == "server":
                        validation.authenticate_cluster(observations[item["host"]]["cluster"], baseline)
                return dict(result, healthy=True)
            validation.need(member["role"] == "server", "server-only-mutation")
            obs = self.target({"action": "inspect", "role": "server"}, task_vars)
            current = validation.local(obs, member, rendered[host]["config"], helpers, cohort,
                                       rendered[host]["hcc"], host == bootstrap)
            if operation == "absence":
                for attempt in range(36):
                    snapshot = self.target({"action": "cluster", "node": member["node"]}, task_vars)
                    try:
                        validation.authenticate_cluster(snapshot, baseline, final=True)
                        break
                    except validation.Invalid as error:
                        if str(error) not in ("native-uninstall-incomplete", "helm-release-remains", "native-owned-resource-remains") or attempt == 35:
                            raise
                        time.sleep(5)
                return result
            if obs["record"] is None:
                validation.need(operation == "establish", "missing-journal")
                current = decision["records"][host]
            else:
                validation.need(current["baseline"] == baseline, "journal-baseline-drift")
            request = {"action": operation, "record": current}
            if operation == "stage":
                request["successor"] = rendered[host]["config"]
            if operation in ("restart", "clean-api", "complete"):
                # Reauthenticate current resources immediately before service or
                # Kubernetes mutation. Recovery of a stopped server uses the
                # all-host barrier's authenticated surviving quorum.
                if obs["api_ready"]:
                    snapshot = self.target({"action": "cluster", "node": member["node"]}, task_vars)
                    cleanup = validation.authenticate_cluster(snapshot, baseline, final=operation != "restart",
                                                               cleanup_absent=operation == "complete")
                    if operation == "clean-api":
                        request["cleanup"] = cleanup
                else:
                    validation.need(operation == "restart" and current["stage"] in ("staged", "restarting"), "local-api-unavailable")
            result.update(self.target(request, task_vars))
            if operation == "clean-api":
                self.wait_cleanup(member, baseline, task_vars)
            return result
        except (validation.Invalid, KeyError, TypeError, ValueError, OSError, RecursionError, AttributeError, IndexError) as error:
            reason = str(error) if isinstance(error, validation.Invalid) else "malformed-migration-evidence"
            raise AnsibleActionFail("RKE2 ingress migration: " + reason) from None
