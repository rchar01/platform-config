"""Render the reviewed policy set on the controller; disclose only validated counts/classes."""

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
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
BASTION = ROOT / "roles/k8s_bastion_access/templates/cluster-services.yml.j2"
CHARTS = {"issuer": ("bootstrap-token-issuer", "bastion-token-issuer"),
          "controller": ("bootstrap-cert-controller", "bastion-csr-approver")}
API = "networking.k8s.io/v1"
require = policy.require


def read_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 1024 * 1024)
        data = stream.read(info.st_size + 1)
        require(len(data) == info.st_size)
        return data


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
    images = {p: [dr["job_image"]] + dr[p + "_additional_job_images"] for p in ("apps", "platform")}
    documents = render(RUNNERS / "templates/resources.yaml.j2", {"_dr": dr, "_dr_instances": instances, "_dr_job_images": images})
    return [doc for doc in documents if doc["kind"] == "NetworkPolicy"]


def bastion_policies(bastion, inventory):
    require(bastion["k8s_bastion_enable_issuer_convergence"] is True
            and bastion["k8s_bastion_enable_controller_convergence"] is True)
    private_config = inventory.parent.parent
    lock = inventory / "calico-policy-charts.json"
    values_dir = private_config / "files/k8s-bastion" / inventory.name
    paths = {component: values_dir / (chart + "-native.values.yaml") for component, (chart, _) in CHARTS.items()}
    # The protected job already establishes a clean checkout at CI_COMMIT_SHA.
    # Ignored/untracked files are not a reviewed reference, even if they parse.
    subprocess.run(["git", "-C", private_config, "ls-files", "--error-unmatch", "--",
                    *(path.relative_to(private_config) for path in (lock, *paths.values()))],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)
    reference = json.loads(read_file(lock))
    require(reference.keys() == CHARTS.keys())
    charts = []
    for component, (_, name) in CHARTS.items():
        prefix = "k8s_bastion_" + component
        path = paths[component]
        require(Path(os.path.abspath(bastion[prefix + "_values_src"])) == path)
        values = read_file(path)
        row = reference[component]
        require(row.keys() == {"chart_sha256", "values_sha256", "spec"}
                and re.fullmatch(r"[0-9a-f]{64}", row["chart_sha256"])
                and row["chart_sha256"] == bastion[prefix + "_chart_sha256"]
                and row["values_sha256"] == hashlib.sha256(values).hexdigest())
        charts.append({"kind": "NetworkPolicy", "apiVersion": API, "metadata": {"name": name}, "spec": row["spec"]})
        if component == "issuer":
            network = preflight.core.documents(values.decode())[0]["networkPolicy"]
            require(network.get("allowedIngressNamespaces", []) == [])
            sources = network["apiServerProxyCIDRs"]
            peers = [peer for rule in row["spec"]["ingress"] for peer in rule["from"]]
            require(peers == [{"ipBlock": {"cidr": cidr}} for cidr in sources])
    # Use the same namespace and empty-ingress normalization as ordinary native staging.
    objects = render(BASTION, {"k8s_bastion_enable_controller_convergence": False,
                               "k8s_bastion_cluster_api_endpoints": bastion["k8s_bastion_cluster_api_endpoints"],
                               "k8s_bastion_cluster_rendered": charts})[0]["items"]
    return [obj for obj in objects if obj["kind"] == "NetworkPolicy"], sources


def request(task_vars):
    groups, hosts = task_vars["groups"], task_vars["hostvars"]
    require(task_vars["ansible_limit"] == "rke2_cluster" and task_vars["inventory_hostname"] == groups["rke2_servers"][0])
    cohort, network = preflight.inventory(groups, hosts, task_vars["ansible_play_hosts_all"], task_vars["rke2_cilium_defaults"])
    bastion_host, = groups["k8s_bastion"]
    runner = runner_policies(hosts[groups["rke2_servers"][0]])
    bastion, sources = bastion_policies(hosts[bastion_host], Path(task_vars["inventory_dir"]).resolve())
    expected = {}
    for obj in runner + bastion:
        require(obj["apiVersion"] == API)
        expected[obj["metadata"]["namespace"] + "/" + obj["metadata"]["name"]] = policy.spec_digest(obj["spec"])
    require(len(runner) == 4 and len(bastion) == 3 and len(expected) == 7)
    addresses = []
    for cidr in sources:
        addr = ipaddress.IPv4Network(cidr)
        require(addr.prefixlen == 32 and str(addr) == cidr)
        addresses.append(str(addr.network_address))
    pool = ipaddress.IPv4Network(network["cluster-cidr"])
    candidates = [addr for addr in addresses if ipaddress.IPv4Address(addr) in pool]
    servers = {member["address"] for member in cohort if member["role"] == "server"}
    require(len(addresses) == len(set(addresses)) == 6 and len(candidates) == len(servers) == 3
            and set(addresses) - set(candidates) == servers)
    return {"policies": expected, "nodes": {m["node"]: m["address"] for m in cohort},
            "pool": str(pool), "candidates": candidates}


def probe_source():
    native = (ROOT / "roles/rke2/files/ingress_none_target.py").read_text()
    return ("import types\nio = types.ModuleType('native')\n" + f"exec({native!r}, io.__dict__)\n"
            + "io.KUBECTL.extend(['--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt', "
              "'--insecure-skip-tls-verify=false'])\n"
            + Path(policy.__file__).read_text() + "\nimport sys\nprint(json.dumps(observe(io, json.load(sys.stdin))))")


def validate_report(report):
    require(isinstance(report, dict) and report.keys() == {"policies", "issuer_sources"})
    counts, classes = report["policies"], report["issuer_sources"]
    require(isinstance(classes, list) and len(classes) == 3 and all(c in policy.CLASSES for c in classes))
    if counts is not None:
        require(isinstance(counts, dict) and counts.keys() == {"matched", "changed", "missing", "unexpected"}
                and all(type(value) is int and 0 <= value <= 500 for value in counts.values())
                and counts["matched"] + counts["changed"] + counts["missing"] == 7
                and counts["matched"] + counts["changed"] + counts["unexpected"] <= 500)
    return counts is not None and counts["matched"] == 7 and counts["unexpected"] == 0 and "unknown" not in classes


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, complete=False, report={"policies": None, "issuer_sources": ["unknown"] * 3})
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
            report = json.loads(raw["stdout"])
            complete = validate_report(report)
            return dict(result, report=report, complete=complete)
        except errors:
            return dict(result, reason="policy-observation-unavailable")
        finally:
            self._task.check_mode = old_check
