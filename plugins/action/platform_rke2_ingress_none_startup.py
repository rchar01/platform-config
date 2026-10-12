"""Fresh-only admission; keep the three journal-bound migration helpers intact."""

from __future__ import annotations

from pathlib import Path
import re
import sys

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_ingress_none as validation
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_ingress_none as validation


INJECTION = "rke2.cattle.io/inject-cluster-config"
# RKE2 a779b949 / K3s 7632c79a: deliberately admit only the native IPv4 defaults.
# This is a closed input contract, not a second implementation of flag resolution.
DEFAULT_CONFIG = {
    "cluster-cidr": "10.42.0.0/16", "service-cidr": "10.43.0.0/16",
    "cluster-dns": "10.43.0.10", "cluster-domain": "cluster.local",
    "data-dir": "/var/lib/rancher/rke2", "system-default-registry": "",
    "prime": False, "disable-agent": False,
}
ORDINARY_CONFIG = {
    "node-name", "node-ip", "token-file", "selinux", "disable-default-registry-endpoint",
    "advertise-address", "write-kubeconfig-mode", "cni", "ingress-controller", "server", "disable", "tls-san",
}
GLOBALS = {
    "global.clusterCIDR": "10.42.0.0/16", "global.clusterCIDRv4": "10.42.0.0/16",
    "global.clusterCIDRv6": "", "global.clusterDNS": "10.43.0.10",
    "global.clusterDomain": "cluster.local", "global.rke2DataDir": "/var/lib/rancher/rke2",
    "global.serviceCIDR": "10.43.0.0/16", "global.prime.enabled": "false",
    "global.systemDefaultRegistry": "", "global.cattle.systemDefaultRegistry": "",
}
# The eleventh key, global.systemDefaultIngressClass, is already checked and
# normalized by the pinned validator for the intended Traefik -> none transition.


class Rejected(ValueError):
    def __init__(self, reason, host, chart=""):
        super().__init__(reason)
        self.host, self.chart = host, chart


def identifier(value):
    """Expose only bounded Kubernetes/inventory names, never manifest content."""
    return value if isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", value) else "unknown"


def contains(expected, actual):
    """Require every source field, including explicit null/false and exact types."""
    if type(expected) is not type(actual):
        return False
    if isinstance(expected, dict):
        return all(key in actual and contains(value, actual[key]) for key, value in expected.items())
    if isinstance(expected, list):
        return len(expected) == len(actual) and all(contains(a, b) for a, b in zip(expected, actual))
    return expected == actual


def check(observations, cohort):
    """Consume the already-authenticated all-host snapshot without target I/O."""
    servers = [member for member in cohort if member["role"] == "server"]
    validation.need(all(observations[item["host"]]["record"] is None for item in servers),
                    "fresh-startup-evidence-required")
    injected = False
    for member in servers:
        host, observation = member["host"], observations[member["host"]]
        live = validation.index(observation["cluster"])
        for name, text in observation["manifests"].items():
            if not name.lower().endswith((".yaml", ".yml", ".json")):
                continue
            docs = validation.documents(text)
            # Wrangler flattens Lists before injection. Refuse that representation
            # instead of silently treating its nested charts as non-chart data.
            if any("items" in source for source in docs):
                raise Rejected("unqualified-list-manifest", host, "manifest/" + identifier(Path(name).name))
            for source in docs:
                if source.get("kind") != "HelmChart":
                    continue
                identity = validation.key(source)
                if identity in {"HelmChart/kube-system/" + chart for chart in validation.CHARTS}:
                    continue
                meta = source["metadata"]
                label = "HelmChart/" + identifier(meta.get("namespace")) + "/" + identifier(meta.get("name"))
                try:
                    validation.need(len(docs) == 1 and source.get("apiVersion") == "helm.cattle.io/v1", "unqualified-chart-source")
                    policy = meta.get("annotations", {}).get(INJECTION, "true")
                    validation.need(type(policy) is str and policy in ("true", "false"), "unqualified-injection-policy")
                    # Match the native injector's case-sensitive YAML suffixes.
                    inject = name.endswith((".yaml", ".yml")) and policy != "false"
                    if inject:
                        values = source["spec"].get("set", {})
                        validation.need(isinstance(values, dict) and all(
                            type(values.get(key, "")) is str and values.get(key, "") == expected
                            for key, expected in GLOBALS.items()), "unqualified-chart-globals")
                        # The injector exports the entire document through pinned
                        # Wrangler, which removes ownership and kubectl metadata.
                        # Reject changes the old normalizer would still observe.
                        kept_meta = validation.normalize(source)["metadata"]
                        validation.need(not kept_meta.get("ownerReferences") and not any(
                            key.startswith("kubectl.kubernetes.io/")
                            for field in ("labels", "annotations") for key in kept_meta.get(field, {})),
                            "unqualified-chart-export")
                    validation.need(identity in live and contains(validation.normalize(source), validation.normalize(live[identity])),
                                    "chart-source-live-mismatch")
                except validation.Invalid as error:
                    raise Rejected(str(error), host, label) from None
                injected = injected or inject
    if injected:
        # A joining server receives cluster settings from a peer: qualify the
        # complete server cohort, even if only one server has an injected chart.
        for member in servers:
            host = member["host"]
            config = validation.documents(observations[host]["config"])[0]
            if (not set(config) <= ORDINARY_CONFIG | DEFAULT_CONFIG.keys()
                    or config.get("node-ip") != member["address"]
                    or any(type(config.get(key, default)) is not type(default) or config.get(key, default) != default
                           for key, default in DEFAULT_CONFIG.items())):
                raise Rejected("unqualified-chart-startup-config", host)


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        task_vars = task_vars or {}
        try:
            validation.need(set(self._task.args) == {"mode"} and self._task.args["mode"] in ("plan", "apply"),
                            "invalid-startup-guard-input")
            validation.need(task_vars.get("ansible_limit") == "rke2_cluster", "literal-cluster-limit-required")
            decision = task_vars["rke2_ingress_none_decision"]
            validation.need(decision.get("observed") is True and decision.get("status") == "ready"
                            and decision.get("complete") is False, "fresh-startup-evidence-required")
            cohort = validation.inventory(task_vars["groups"], task_vars["hostvars"], task_vars["ansible_play_hosts_all"])
            observations = {item["host"]: task_vars["hostvars"][item["host"]]["rke2_ingress_none_observation"]["observation"]
                            for item in cohort}
            check(observations, cohort)
            return dict(result, changed=False, observed=True)
        except Rejected as error:
            context = identifier(error.host) + (" " + error.chart if error.chart else "")
            raise AnsibleActionFail("RKE2 ingress startup guard: " + str(error) + " (" + context + ")") from None
        except (validation.Invalid, KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError) as error:
            reason = str(error) if isinstance(error, validation.Invalid) else "malformed-startup-evidence"
            raise AnsibleActionFail("RKE2 ingress startup guard: " + reason) from None
