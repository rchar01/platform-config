"""Observe one node independently after admitting the complete migration-status cohort."""

import json
from pathlib import Path
import re
import sys

import yaml
from ansible.errors import AnsibleConnectionFailure, AnsibleError
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_cilium_status as status
    from ansible.module_utils import platform_rke2_cni as cni
    from ansible.module_utils import platform_rke2_ingress_none as core
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_cilium_status as status
    import platform_rke2_cni as cni
    import platform_rke2_ingress_none as core


def scope(variables):
    groups, hostvars = variables["groups"], variables["hostvars"]
    core.need(variables.get("ansible_limit") == "rke2_cluster"
              and len(groups["rke2_servers"]) == len(groups["rke2_agents"]) == 3, "six-members-required")
    cohort = core.inventory(groups, hostvars, variables["ansible_play_hosts_all"])
    selectors = set()
    for member in cohort:
        values = hostvars[member["host"]]
        desired = values.get("rke2_cni", variables["rke2_status_defaults"]["rke2_cni"])
        extra = values.get("rke2_extra_config", {})
        core.need(desired in ("calico", "cilium") and all(
            re.fullmatch(r"[a-z][a-z0-9-]*\+?", key) and key.rstrip("+") != "cni" for key in extra
        ), "unsupported-desired-selector")
        selectors.add(desired)
    core.need(len(selectors) == 1, "incoherent-desired-selector")
    role = "server" if variables["inventory_hostname"] in groups["rke2_servers"] else "agent"
    return role, selectors.pop()


def disk_selector(configs, role):
    """Resolve the ordered scalar setting. Agents normally have no local declaration."""
    selector = None
    try:
        core.need(isinstance(configs, list) and 0 < len(configs) <= 129, "unknown-config")
        for text in configs:
            core.need(isinstance(text, str) and len(text) <= cni.MAX_FILE, "unknown-config")
            core.need(not any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)), "unknown-config")
            # RKE2 reads only the first document. Reject extra documents, even empty ones.
            doc = yaml.load(text, Loader=core.StrictLoader)
            core.need(isinstance(doc, dict), "unknown-config")
            core.need(not {"cni+", "config", "config+", "data-dir+"}.intersection(doc)
                      and doc.get("data-dir", "/var/lib/rancher/rke2") == "/var/lib/rancher/rke2", "unknown-config")
            if "cni" in doc:
                selector = cni.selector(doc["cni"])
        if selector is not None:
            return selector, True
        return "absent", role == "agent"
    except (ValueError, TypeError, RecursionError, yaml.YAMLError):
        return "unknown", False


def summarize(data, role):
    core.need(isinstance(data, dict) and set(data) == {"service", "configs", "cni_files", "local_api"}, "invalid-report")
    service, files, api = data["service"], data["cni_files"], data["local_api"]
    core.need(isinstance(service, dict) and service.keys() == status.SERVICE_STATES.keys()
              and all(value in (*status.SERVICE_STATES[key], "unknown") for key, value in service.items()), "invalid-service")
    if files not in ("absent", "unknown"):
        core.need(isinstance(files, dict) and set(files) == {"known", "other"}
                  and isinstance(files["known"], list)
                  and files["known"] == [name for name in status.CNI_NAMES if name in files["known"]]
                  and type(files["other"]) is int and 0 <= files["other"] <= 128 - len(files["known"]), "invalid-files")
    allowed = ("ready", "not-ready", "connection-refused", "unknown") if role == "server" else ("not-applicable",)
    core.need(api in allowed, "invalid-api")
    selector, parsed = disk_selector(data["configs"], role)
    report = {"disk_selector": selector, "cni_files": files, "service": service, "local_api": api}
    complete = parsed and files != "unknown" and "unknown" not in service.values() and api != "unknown"
    return report, complete


def probe_source():
    return ("import json, sys, types\ncni = types.ModuleType('cni')\n"
            + f"exec({Path(cni.__file__).read_text()!r}, cni.__dict__)\n"
            + Path(status.__file__).read_text() + "\nprint(json.dumps(observe(cni, sys.argv[1])))")


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, complete=False, ssh="unknown")
        try:
            core.need(not self._task.args, "unexpected-arguments")
            role, desired = scope(task_vars)
        except (AnsibleError, KeyError, TypeError, ValueError):
            return dict(result, failed=True, msg="Status requires the pinned six-member cohort and one supported CNI intent.")
        result["desired_selector"] = desired
        old_check = self._task.check_mode
        try:
            self._task.check_mode = False  # Execute the read-only probe under --check.
            raw = self._execute_module(module_name="ansible.legacy.command", module_args={
                "argv": ["/usr/bin/python3", "-I", "-B", "-c", probe_source(), role], "expand_argument_vars": False,
            }, task_vars=task_vars)
            if raw.get("unreachable"):
                return dict(result, ssh="unreachable", unreachable=True)
            if type(raw.get("rc")) is not int:
                return result
            result["ssh"] = "reachable"
            if not raw.get("failed") and raw.get("rc") == 0:
                report, complete = summarize(json.loads(raw["stdout"]), role)
                result.update(report, complete=complete)
        except AnsibleConnectionFailure:
            result.update(ssh="unreachable", unreachable=True)
        except (AnsibleError, KeyError, OSError, TypeError, ValueError, RecursionError):
            pass  # Never include native stderr, config text or connection diagnostics.
        finally:
            self._task.check_mode = old_check
        return result
