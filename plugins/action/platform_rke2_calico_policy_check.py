"""Render the four Runner policies and validate the bounded tunnel evidence."""

import json
from pathlib import Path
import re
import subprocess
import sys

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase
from ansible.template import Templar, trust_as_template

try:
    from ansible.module_utils import platform_rke2_calico_policy as policy
    from ansible.module_utils import platform_rke2_cilium_preflight as preflight
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_calico_policy as policy
    import platform_rke2_cilium_preflight as preflight


ROOT = Path(__file__).resolve().parents[2]
RUNNERS = ROOT / "roles/rke2_gitlab_deployment_runners"
API = "networking.k8s.io/v1"
require = policy.require


def render(path, variables):
    text = Templar(variables=variables).template(trust_as_template(path.read_text()))
    return preflight.core.documents(text) if isinstance(text, str) else [text]


def runner_policies(leader):
    defaults = preflight.core.documents((RUNNERS / "defaults/main.yml").read_text())[0]
    prefix = "rke2_gitlab_deployment_runner_"
    # Render the owner's template without resolving credentials or unrelated source lookups.
    fields = ("acceptance_namespace", "platform_acceptance_namespace", "egress",
              "apps_job_ip_egress", "apps_job_pod_egress", "job_image", "helper_image",
              "platform_policy", "apps_policy", "apps_additional_job_images", "platform_additional_job_images")
    dr = {key: leader.get(prefix + key, defaults[prefix + key]) for key in fields}
    instances = [{key: row[key] for key in ("profile", "manager_namespace", "job_namespace")}
                 for row in leader["rke2_gitlab_deployment_runners"]]
    require(sorted(row["profile"] for row in instances) == ["apps", "platform"])
    namespaces = [row[key] for row in instances for key in ("manager_namespace", "job_namespace")]
    require(all(isinstance(ns, str) and ns and "/" not in ns for ns in namespaces)
            and len(set(namespaces)) == policy.POLICY_COUNT)
    images = {p: [dr["job_image"]] + dr[p + "_additional_job_images"] for p in ("apps", "platform")}
    documents = render(RUNNERS / "templates/resources.yaml.j2", {"_dr": dr, "_dr_instances": instances, "_dr_job_images": images})
    return [doc for doc in documents if doc["kind"] == "NetworkPolicy"]


def request(task_vars):
    groups, hosts = task_vars["groups"], task_vars["hostvars"]
    require(task_vars["ansible_limit"] == "rke2_cluster" and task_vars["inventory_hostname"] == groups["rke2_servers"][0])
    cohort, network = preflight.inventory(groups, hosts, task_vars["ansible_play_hosts_all"], task_vars["rke2_cilium_defaults"])
    require(len(groups["rke2_servers"]) == len(groups["rke2_agents"]) == 3 and len(cohort) == policy.TUNNEL_COUNT)
    runner = runner_policies(hosts[groups["rke2_servers"][0]])
    expected = {}
    for obj in runner:
        require(obj["apiVersion"] == API)
        expected[obj["metadata"]["namespace"] + "/" + obj["metadata"]["name"]] = policy.digest(obj["spec"])
    require(len(runner) == len(expected) == policy.POLICY_COUNT)
    return {"policies": expected, "nodes": {m["node"]: m["address"] for m in cohort},
            "pool": network["cluster-cidr"]}


def probe_source():
    native = (ROOT / "roles/rke2/files/ingress_none_target.py").read_text()
    return ("import types\nio = types.ModuleType('native')\n" + f"exec({native!r}, io.__dict__)\n"
            + "io.KUBECTL.extend(['--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt', "
              "'--insecure-skip-tls-verify=false'])\n"
            + Path(policy.__file__).read_text() + "\nimport sys\nprint(json.dumps(observe(io, json.load(sys.stdin))))")


def validate_report(report):
    require(isinstance(report, dict) and report.keys() == policy.EMPTY_REPORT.keys())
    counts, owners, mapping = report["policies"], report["tunnel_owners"], report["tunnel_mapping_sha256"]
    require((owners is None) == (mapping is None))
    if owners is not None:
        require(isinstance(mapping, str) and re.fullmatch("[0-9a-f]{64}", mapping)
                and isinstance(owners, list) and all(type(i) is int for i in owners)
                and sorted(owners) == list(range(1, policy.TUNNEL_COUNT + 1)))
    if counts is not None:
        require(isinstance(counts, dict) and counts.keys() == {"matched", "changed", "missing", "unexpected"}
                and all(type(value) is int and 0 <= value <= 500 for value in counts.values())
                and counts["matched"] + counts["changed"] + counts["missing"] == policy.POLICY_COUNT
                and counts["matched"] + counts["changed"] + counts["unexpected"] <= 500)
    return counts is not None and counts["matched"] == policy.POLICY_COUNT and counts["unexpected"] == 0 and owners is not None


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, complete=False, report=policy.EMPTY_REPORT.copy())
        errors = (AnsibleError, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError,
                  subprocess.SubprocessError)
        try:
            require(not self._task.args)
            data = request(task_vars)
        except errors:
            return dict(result, reason="reviewed-policy-inputs-unavailable")
        old_check = self._task.check_mode
        try:
            self._task.check_mode = False  # The command performs only four bounded API GETs.
            raw = self._execute_module(module_name="ansible.legacy.command", module_args={
                "argv": ["/usr/bin/python3", "-c", probe_source()], "stdin": json.dumps(data),
                "stdin_add_newline": False, "expand_argument_vars": False,
            }, task_vars=task_vars)
            require(not raw.get("failed") and type(raw.get("rc")) is int and raw["rc"] == 0 and len(raw["stdout"]) <= 512)
            report = json.loads(raw["stdout"], object_pairs_hook=policy.unique)
            complete = validate_report(report)
            return dict(result, report=report, complete=complete)
        except errors:
            return dict(result, reason="policy-observation-unavailable")
        finally:
            self._task.check_mode = old_check
