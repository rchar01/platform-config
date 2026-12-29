"""CI-only passive observations. Keep native results inside the action boundary."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_cilium_qualification as check
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_cilium_qualification as check


ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "roles/rke2/files"
ERRORS = check.ERRORS + (AnsibleError, OSError, subprocess.SubprocessError)


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


policy_inputs = load(ROOT / "plugins/action/platform_rke2_calico_policy_check.py")
reader = load(FILES / "cilium_qualify.py")
host = load(FILES / "cilium_qualify_host.py")


def probe_source():
    source = "import json, sys, types\ntry:\n"
    for name in ("ingress_none_target", "cilium_preflight", "cilium_profile", "cilium_qualify_host", "cilium_qualify"):
        source += f" {name} = types.ModuleType({name!r})\n exec({(FILES / (name + '.py')).read_text()!r}, {name}.__dict__)\n"
    source += f" ingress = types.ModuleType('ingress')\n exec({Path(check.ingress.__file__).read_text()!r}, ingress.__dict__)\n"
    return source + (
        " result = cilium_qualify.collect(ingress_none_target, cilium_preflight, cilium_profile,"
        " cilium_qualify_host, ingress, json.load(sys.stdin))\n"
        " print(json.dumps(result, separators=(',', ':')))\n"
        "except Exception:\n sys.exit(1)\n"
    )


def assess(evidence, member, cohort, network, leader, reference):
    summary = {"migration_authorized": False, "blockers": [], "unknown": []}
    result = {"observed": False, "blocked": True, "member": member["host"], "summary": summary}
    if not isinstance(evidence, dict):
        summary["unknown"].append("node-observation")
        return result
    try:
        check.require("host_error" not in evidence)
        summary["host"], blockers = host.assess(evidence["host"])
        summary["blockers"].extend(blockers)
    except ERRORS:
        stage = evidence.get("host_error")
        if stage in host.ROUTE_STAGES:
            summary["route_failure"] = stage
            peer = evidence.get("route_peer")
            if stage.startswith("peer-") and type(peer) is int and 1 <= peer <= 5:
                summary["route_peer"] = peer
            stage = "routes"
        summary["unknown"].append("host-" + stage if stage in host.STAGES else "host-prerequisites")
    try:
        local = evidence["local"]
        native = check.preflight.local(local, member, cohort, network)
        config = check.preflight.document(local["config"])
        check.require(config.get("selinux") is True and not config.get("system-default-registry"))
    except ERRORS:
        summary["unknown"].append("native-predecessor")
        return result
    if member["role"] == "server":
        try:
            check.require(native["api_ready"] is True and "api_error" not in evidence)
            api = evidence["api"]
            objects = check.index(api, reader.PATHS)
            result["view"] = check.server_view(objects, native["ingress_record"])
        except ERRORS:
            kind = evidence.get("api_error")
            summary["unknown"].append("server-api-" + kind.lower() if isinstance(kind, str) and kind in reader.PATHS else "server-api")
            return result
        # All three servers validate local chart ownership and the installed network.
        # One controller render suffices for the identical, digest-compared API views.
        try:
            check.ingress_absence(api, leader)
        except ERRORS:
            summary["unknown"].append("ingress-absence")
        checks = {"network": (check.network, api, objects, local, cohort, network, leader["rke2_kube_vip_api_vip"])}
        if reference is not None:
            checks.update(ownership=(check.ownership, api, objects, cohort, reference),
                          scheduling=(check.scheduling, objects, cohort), admission=(check.admission, api, objects),
                          workloads=(check.workloads, api, objects))
        for name, (validate, *args) in checks.items():
            try:
                details = validate(*args, summary["blockers"])
                if reference is not None:
                    summary[name] = details
            except ERRORS as error:
                summary["unknown"].append(name)
                if isinstance(error, check.AdmissionError):
                    summary["admission_failure"] = error.stage
    summary["blockers"] = sorted(set(summary["blockers"]))
    result.update(observed=not summary["unknown"], blocked=bool(summary["blockers"] or summary["unknown"]))
    return result


class ActionModule(ActionBase):
    def probe(self, member, cohort, task_vars):
        request = {"role": member["role"], "host": member["host"], "address": member["address"], "images": check.images(),
                   "peers": [m["address"] for m in cohort if m != member]}
        old_check = self._task.check_mode
        try:
            self._task.check_mode = False  # Only the fixed read-only command runs in either mode.
            raw = self._execute_module(module_name="ansible.legacy.command", module_args={
                "argv": ["/usr/bin/python3", "-c", probe_source()], "stdin": json.dumps(request),
                "stdin_add_newline": False, "expand_argument_vars": False,
            }, task_vars=task_vars)
        finally:
            self._task.check_mode = old_check
        check.require(not raw.get("failed") and type(raw.get("rc")) is int and raw["rc"] == 0
                      and isinstance(raw["stdout"], str) and len(raw["stdout"]) <= 32 * 1024 * 1024)
        return json.loads(raw["stdout"], object_pairs_hook=check.profile.unique)

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, observed=False, blocked=True)
        stage = "qualification-scope"
        try:
            phase = self._task.args["phase"]
            check.require(set(self._task.args) == {"phase"} and phase in ("scope", "observe", "report"))
            cohort, network = check.inventory(task_vars)
            hosts = task_vars["hostvars"]
            bootstrap = task_vars["groups"]["rke2_servers"][0]
            member = next(m for m in cohort if m["host"] == task_vars["inventory_hostname"])
            if phase == "report":
                rows = {m["host"]: hosts[m["host"]].get("rke2_qualification", {}) for m in cohort}
                return dict(result, summary=check.report(cohort, rows))
            stage = "reviewed-policy-inputs"
            reference = policy_inputs.request(task_vars) if member["host"] == bootstrap else None
            if phase == "scope":
                check.images()
                return dict(result, observed=True)
            stage = "node-observation"
            evidence = self.probe(member, cohort, task_vars)
            result.update(assess(evidence, member, cohort, network, hosts[bootstrap], reference))
            return result
        except ERRORS:
            return dict(result, reason=stage, summary={"status": "blocked", "observations_complete": False,
                                                       "migration_authorized": False, "unknown": [stage]})
