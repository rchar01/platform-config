"""Migration validators and shipped Ansible chain, with target I/O doubles only."""

from __future__ import annotations

import base64
import copy
import gzip
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ingress_none_validation", ROOT / "plugins/module_utils/platform_rke2_ingress_none.py")
assert SPEC is not None and SPEC.loader is not None
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
HOSTS = ["server1", "server2", "server3", "agent1"]
SERVERS = HOSTS[:3]
GROUPS = {"rke2_cluster": HOSTS, "rke2_servers": SERVERS, "rke2_agents": HOSTS[3:]}
HELPERS = {"target": "a" * 64, "validator": "b" * 64}
# Native default IPv4 startup values, independently represented as observed YAML
# strings. The three empty globals may be absent in native exported documents.
NATIVE_GLOBALS = {
    "global.clusterCIDR": "10.42.0.0/16", "global.clusterCIDRv4": "10.42.0.0/16",
    "global.clusterDNS": "10.43.0.10", "global.clusterDomain": "cluster.local",
    "global.rke2DataDir": "/var/lib/rancher/rke2", "global.serviceCIDR": "10.43.0.0/16",
    "global.prime.enabled": "false", "global.systemDefaultIngressClass": "traefik",
}


def obj(kind, name, spec=None, namespace="", **kwargs):
    versions = {"HelmChart": "helm.cattle.io/v1", "HelmChartConfig": "helm.cattle.io/v1", "Addon": "k3s.cattle.io/v1",
                "DaemonSet": "apps/v1", "Deployment": "apps/v1", "StatefulSet": "apps/v1",
                "Ingress": "networking.k8s.io/v1", "IngressClass": "networking.k8s.io/v1",
                "CustomResourceDefinition": "apiextensions.k8s.io/v1", "ClusterRole": "rbac.authorization.k8s.io/v1",
                "ClusterRoleBinding": "rbac.authorization.k8s.io/v1"}
    value = {"apiVersion": versions.get(kind, "v1"), "kind": kind,
             "metadata": {"name": name, "uid": "uid-" + kind + "-" + name}, **kwargs}
    if namespace:
        value["metadata"]["namespace"] = namespace
    if spec is not None:
        value["spec"] = spec
    return value


def helm_object(kind, name, spec=None, release="rke2-traefik", namespace="", **kwargs):
    value = obj(kind, name, spec, namespace, **kwargs)
    value["metadata"].update(labels={"app.kubernetes.io/managed-by": "Helm"}, annotations={
        "meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": "kube-system",
    })
    return value


def owned(value, owner):
    value["metadata"].setdefault("annotations", {}).update({
        "objectset.rio.cattle.io/owner-gvk": "k3s.cattle.io/v1, Kind=Addon",
        "objectset.rio.cattle.io/owner-name": owner, "objectset.rio.cattle.io/owner-namespace": "kube-system",
    })
    return value


def stored_release(name, docs):
    docs = copy.deepcopy(docs)
    for value in docs:
        value["metadata"].pop("uid")
        value["metadata"]["creationTimestamp"] = None
        annotation = value["metadata"].get("annotations", {})
        annotation.pop("meta.helm.sh/release-name", None)
        annotation.pop("meta.helm.sh/release-namespace", None)
        value["metadata"]["annotations"] = annotation or None
    release = {"name": name, "namespace": "kube-system", "version": 1, "info": {"status": "deployed"},
               "chart": {"metadata": {"name": name, "version": v.CHARTS[name]}}, "manifest": yaml.safe_dump_all(docs)}
    return encode_release(release)


def encode_release(release):
    name, version = release["name"], release["version"]
    secret = obj("Secret", f"sh.helm.release.v1.{name}.v{version}", namespace="kube-system", type="helm.sh/release.v1",
                 data={"release": base64.b64encode(base64.b64encode(gzip.compress(json.dumps(release).encode()))).decode()})
    secret["metadata"]["labels"] = {"name": name, "owner": "helm", "version": str(version), "status": release["info"]["status"]}
    return secret


def example():
    hostvars = {host: {"platform_ingress_controller": "none", "rke2_version": v.VERSION,
                       "rke2_traefik_http_node_port": 30080, "rke2_traefik_https_node_port": 30443,
                       "ansible_host": "192.0.2." + str(i + 1)} for i, host in enumerate(HOSTS)}
    # Render the actual templates with the same effective defaults for pure tests.
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader(ROOT / "roles/rke2/templates"), trim_blocks=True, lstrip_blocks=False, keep_trailing_newline=True)
    env.filters.update(to_json=json.dumps, bool=bool)
    defaults = yaml.safe_load((ROOT / "roles/rke2/defaults/main.yml").read_text())
    rendered = {}
    for host in HOSTS:
        var = dict(defaults, **hostvars[host], inventory_hostname=host, rke2_node_name=host,
                   rke2_node_ip=hostvars[host]["ansible_host"], rke2_node_role="server" if host in SERVERS else "agent",
                   rke2_bootstrap_host=SERVERS[0], rke2_token_path="/etc/rancher/rke2/cluster-token",
                   rke2_server_url="https://192.0.2.1:9345")
        rendered[host] = {"config": env.get_template("config.yaml.j2").render(var),
                          "hcc": env.get_template("rke2-traefik-helmchartconfig.yaml.j2").render(var)}
    hcc = yaml.safe_load(rendered[SERVERS[0]]["hcc"])
    hcc["metadata"]["uid"] = "uid-hcc"
    owned(hcc, "rke2-traefik-config")
    addons = [obj("Addon", "rke2-traefik-config", {"source": v.BASE + v.SOURCE, "checksum": v.sha(rendered[SERVERS[0]]["hcc"])}, "kube-system")]
    charts = []
    for name, version in v.CHARTS.items():
        charts.append(owned(obj("HelmChart", name, {"chart": f"https://%{{KUBERNETES_API}}%/static/charts/{name}-{version}.tgz",
                                                       "set": {"global.systemDefaultIngressClass": "traefik"}}, "kube-system"), name))
        addons.append(obj("Addon", name, {"source": v.BASE + name + ".yaml", "checksum": "c" * 64}, "kube-system"))
    ds = helm_object("DaemonSet", "rke2-traefik", {"template": {"spec": {"containers": [{"name": "traefik", "image": "rancher/mirrored-library-traefik:3.6.12"}]}}}, namespace="kube-system")
    service = helm_object("Service", "rke2-traefik", {"type": "NodePort", "ports": [{"name": "web", "nodePort": 30080}, {"name": "websecure", "nodePort": 30443}]}, namespace="kube-system")
    ingress = helm_object("IngressClass", "traefik", {"controller": "traefik.io/ingress-controller"})
    ingress["metadata"]["annotations"]["ingressclass.kubernetes.io/is-default-class"] = "true"
    native = [ds, service, ingress, helm_object("ServiceAccount", "rke2-traefik", namespace="kube-system"),
              helm_object("ClusterRole", "rke2-traefik-kube-system", rules=[{"apiGroups": ["traefik.io"], "resources": ["*"], "verbs": ["get", "list", "watch"]}]),
              helm_object("ClusterRoleBinding", "rke2-traefik-kube-system", subjects=[{"name": "rke2-traefik", "namespace": "kube-system", "kind": "ServiceAccount"}])]
    crds = []
    for name in sorted(v.TRAEFIK_CRDS | {"gatewayclasses.gateway.networking.k8s.io", "gateways.gateway.networking.k8s.io", "httproutes.gateway.networking.k8s.io"}):
        plural, group = name.split(".", 1)
        crd = helm_object("CustomResourceDefinition", name, {"group": group, "names": {"plural": plural, "kind": plural.title()},
                                                            "versions": [{"name": "v1", "served": True, "storage": True}],
                                                            "scope": "Namespaced"}, release="rke2-traefik-crd")
        if group == v.GATEWAY:
            crd["metadata"]["annotations"]["helm.sh/resource-policy"] = "keep"
        crds.append(crd)
    nodes = [obj("Node", host, status={"nodeInfo": {"kubeletVersion": v.VERSION}, "conditions": [{"type": "Ready", "status": "True"}]}) for host in HOSTS]
    other = [obj("Namespace", "kube-system"), obj("HelmChart", "application", {"chart": "https://example.test/application.tgz", "set": {"global.systemDefaultIngressClass": "traefik"}}, "kube-system"),
             obj("Deployment", "application", {"replicas": 1, "template": {"spec": {"containers": [{"name": "app", "image": "example.test/app:1"}]}}}, "default")]
    other[1]["metadata"]["annotations"] = {"rke2.cattle.io/inject-cluster-config": "false"}
    snapshot = {"objects": [*native, *crds, *charts, *addons, hcc, *nodes, *other],
                "custom_resources": {value["metadata"]["name"]: [] for value in crds},
                "releases": [stored_release("rke2-traefik", native), stored_release("rke2-traefik-crd", crds)],
                "helm_storage": ["sh.helm.release.v1.rke2-traefik-crd.v1", "sh.helm.release.v1.rke2-traefik.v1"],
                "members": {"members": [{"ID": index + 1, "name": host + "-abc", "peerURLs": [f"https://192.0.2.{index + 1}:2380"], "isLearner": False} for index, host in enumerate(SERVERS)]},
                "etcd": [{"Status": {"header": {"cluster_id": 10, "member_id": 1}, "leader": 1, "isLearner": False}}]}
    observations = {}
    for host in HOSTS:
        role = "server" if host in SERVERS else "agent"
        manifests = {value["metadata"]["name"] + ".yaml": yaml.safe_dump({k: val for k, val in value.items() if k != "status"}) for value in charts}
        manifests["application.yaml"] = yaml.safe_dump(other[1])
        if host == SERVERS[0]:
            manifests[v.SOURCE] = rendered[host]["hcc"]
        observations[host] = {"config": v.configuration(rendered[host]["config"], host in SERVERS), "record": None,
                              "manifests": manifests, "version": f"rke2 version {v.VERSION} (abc)\n",
                              "service": {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled", "MainPID": "100",
                                          "InvocationID": "before-" + host, "ExecStart": "{ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 " + role + " ; ignore_errors=no ; }",
                                          "Environment": "", "EnvironmentFiles": "", "DropInPaths": "", "FragmentPath": "/usr/lib/systemd/system/rke2-" + role + ".service", "User": ""},
                              "cmdline": ["/usr/bin/rke2 " + role], "executable": "/usr/bin/rke2",
                              "executable_matches_installed": True, "env_files": {}, "api_ready": role == "server"}
        if role == "server":
            observations[host]["cluster"] = copy.deepcopy(snapshot)
            observations[host]["cluster"]["etcd"][0]["Status"]["header"]["member_id"] = SERVERS.index(host) + 1
    return hostvars, rendered, observations


@pytest.fixture
def evidence():
    return example()


def preflight(evidence, mode="plan", **kwargs):
    variables, rendered, observations = evidence
    cohort = v.inventory(GROUPS, variables, HOSTS)
    return v.preflight(observations, rendered, cohort, HELPERS, SERVERS[0], mode, **kwargs)


def pending(evidence, stage="staged"):
    decision = preflight(evidence)
    for host in SERVERS:
        evidence[2][host]["record"] = copy.deepcopy(decision["records"][host])
        evidence[2][host]["record"]["stage"] = stage
        if stage in ("restarted", "complete"):
            evidence[2][host]["record"]["invocation"] = "after-" + host
        evidence[2][host]["config"] = evidence[1][host]["config"]
    return decision


def uninstall(evidence, decision):
    for host in SERVERS:
        snapshot = evidence[2][host]["cluster"]
        snapshot["objects"] = [value for value in snapshot["objects"] if v.key(value) not in decision["baseline"]["removed"]]
        snapshot["releases"] = []
        snapshot["helm_storage"] = []
        evidence[2][host]["manifests"] = {name: text for name, text in evidence[2][host]["manifests"].items() if name not in ("rke2-traefik.yaml", "rke2-traefik-crd.yaml")}


def test_valid_plan_and_native_manifest_contract(evidence):
    decision = preflight(evidence)
    assert decision["status"] == "ready" and not decision["complete"]
    assert len(decision["baseline"]["removed"]) == len(v.TRAEFIK_CRDS) + 10
    assert len(decision["baseline"]["releases"]) == 2
    assert evidence[2][SERVERS[0]]["record"] is None


@pytest.fixture
def startup_guard():
    spec = importlib.util.spec_from_file_location("ingress_none_startup", ROOT / "plugins/action/platform_rke2_ingress_none_startup.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def application_sources(evidence, values=None, policy="false", source_change=None, live_change=None):
    for host in SERVERS:
        observation = evidence[2][host]
        chart = next(value for value in observation["cluster"]["objects"] if value["kind"] == "HelmChart" and value["metadata"]["name"] == "application")
        if values is not None:
            chart["spec"]["set"] = copy.deepcopy(values)
        if policy == "absent":
            chart["metadata"].pop("annotations", None)
        else:
            chart["metadata"].setdefault("annotations", {})["rke2.cattle.io/inject-cluster-config"] = policy
        source = copy.deepcopy(chart)
        if live_change:
            live_change(chart)
        if source_change:
            source_change(source)
        observation["manifests"]["application.yaml"] = yaml.safe_dump(source)


def test_startup_guard_keeps_original_helper_bindings():
    pins = {
        "roles/rke2/files/ingress_none_target.py": "9409bc5d0348293b62a27edb3705fa6f3868e4fc4558aa8422af366861013bc9",
        "plugins/module_utils/platform_rke2_ingress_none.py": "d2e6ffe30de1b53d1b9280eccc6b9846af074c5022bb5f8290979026e2c80ccd",
        "plugins/action/platform_rke2_ingress_none.py": "ba31ca12241741788816faf6e8437852c420348f748ea455378fe566b4f7632d",
    }
    assert {path: v.sha((ROOT / path).read_bytes()) for path in pins} == pins


@pytest.mark.parametrize("policy", ["false", "true", "absent"])
@pytest.mark.parametrize("empty", [False, True])
def test_startup_guard_qualified_sources_are_readonly(evidence, startup_guard, policy, empty):
    values = dict(NATIVE_GLOBALS, **{"application.flag": True})
    if empty:
        values.update({"global.clusterCIDRv6": "", "global.systemDefaultRegistry": "", "global.cattle.systemDefaultRegistry": ""})
    application_sources(evidence, values, policy, source_change=lambda chart: chart["spec"].update(createNamespace=False),
                        live_change=lambda chart: chart["spec"].update(createNamespace=False, driver="secret", failurePolicy="reinstall"))
    assert preflight(evidence)["status"] == "ready"
    before = copy.deepcopy(evidence)
    startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))
    assert evidence == before


@pytest.mark.parametrize("key,value", [
    ("global.clusterCIDR", "10.99.0.0/16"), ("global.clusterCIDRv4", "10.99.0.0/16"),
    ("global.clusterCIDRv6", "fd00::/56"), ("global.clusterDNS", "10.43.0.11"),
    ("global.clusterDomain", "other.test"), ("global.rke2DataDir", "/other"),
    ("global.serviceCIDR", "10.99.0.0/16"), ("global.prime.enabled", "true"),
    ("global.systemDefaultRegistry", "registry.example.test"), ("global.cattle.systemDefaultRegistry", "registry.example.test"),
    ("global.prime.enabled", False), ("global.clusterCIDRv6", None), ("global.clusterDNS", 0),
])
def test_startup_guard_rejects_present_but_wrong_globals(evidence, startup_guard, key, value):
    application_sources(evidence, {**NATIVE_GLOBALS, key: value}, "absent")
    assert preflight(evidence)["status"] == "ready"
    with pytest.raises(startup_guard.Rejected, match="unqualified-chart-globals"):
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


@pytest.mark.parametrize("policy", [None, False, "False", "0", "no", ""])
def test_startup_guard_requires_canonical_injection_policy(evidence, startup_guard, policy):
    application_sources(evidence, NATIVE_GLOBALS, policy)
    with pytest.raises(startup_guard.Rejected, match="unqualified-injection-policy"):
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


@pytest.mark.parametrize("extra", [
    {"prime": True}, {"prime": "false"}, {"cluster-cidr": "10.99.0.0/16"},
    {"cluster-cidr": ["10.42.0.0/16"]}, {"cluster-cidr+": "10.42.0.0/16"},
    {"cluster-dns": None}, {"system-default-registry": "registry.example.test"},
    {"node-ip+": "2001:db8::1"}, {"d": "/other"}, {"unqualified-flag": False},
])
def test_startup_guard_rejects_unresolved_config_on_last_peer(evidence, startup_guard, extra):
    application_sources(evidence, NATIVE_GLOBALS, "absent")
    for collection, key in ((evidence[1], "config"), (evidence[2], "config")):
        collection[SERVERS[-1]][key] += yaml.safe_dump(extra)
    assert preflight(evidence)["status"] == "ready"
    with pytest.raises(startup_guard.Rejected, match="unqualified-chart-startup-config") as error:
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))
    assert error.value.host == SERVERS[-1]


def test_startup_guard_accepts_exact_explicit_defaults(evidence, startup_guard):
    application_sources(evidence, NATIVE_GLOBALS, "absent")
    extra = {"cluster-cidr": "10.42.0.0/16", "service-cidr": "10.43.0.0/16", "cluster-dns": "10.43.0.10",
             "cluster-domain": "cluster.local", "system-default-registry": "", "prime": False, "disable-agent": False}
    evidence[1][SERVERS[-1]]["config"] += yaml.safe_dump(extra)
    evidence[2][SERVERS[-1]]["config"] += yaml.safe_dump(extra)
    assert preflight(evidence)["status"] == "ready"
    startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


@pytest.mark.parametrize("change", [
    lambda chart: chart["spec"].update(createNamespace=False),
    lambda chart: chart["spec"].update(createNamespace=0),
    lambda chart: chart["spec"].update(createNamespace=None),
    lambda chart: chart["spec"].update(chart="https://different.example.test/chart.tgz"),
    lambda chart: chart["metadata"]["annotations"].update(extra="source-only"),
])
def test_startup_guard_opt_out_still_requires_source_live_agreement(evidence, startup_guard, change):
    application_sources(evidence, source_change=change)
    assert preflight(evidence)["status"] == "ready"
    with pytest.raises(startup_guard.Rejected, match="chart-source-live-mismatch"):
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


def test_startup_guard_rejects_false_versus_zero(evidence, startup_guard):
    application_sources(evidence, source_change=lambda chart: chart["spec"].update(createNamespace=False),
                        live_change=lambda chart: chart["spec"].update(createNamespace=0))
    with pytest.raises(startup_guard.Rejected, match="chart-source-live-mismatch"):
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


def test_startup_guard_does_not_inject_json_or_opted_out_sources(evidence, startup_guard):
    application_sources(evidence, policy="absent")
    for host in SERVERS:
        files = evidence[2][host]["manifests"]
        files["application.json"] = json.dumps(yaml.safe_load(files.pop("application.yaml")))
    assert preflight(evidence)["status"] == "ready"
    startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))
    application_sources(evidence)
    for host in SERVERS:
        evidence[2][host]["manifests"].pop("application.json")
    startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


@pytest.mark.parametrize("kind", ["List", "HelmChartList", "ConfigMap"])
def test_startup_guard_rejects_list_shaped_sources(evidence, startup_guard, kind):
    chart = obj("HelmChart", "nested-application", {"chart": "https://example.test/nested.tgz"}, "kube-system")
    evidence[2][SERVERS[-1]]["manifests"]["nested.yaml"] = yaml.safe_dump({"apiVersion": "v1", "kind": kind, "items": [chart]})
    assert preflight(evidence)["status"] == "ready"
    with pytest.raises(startup_guard.Rejected, match="unqualified-list-manifest"):
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


@pytest.mark.parametrize("field,value", [
    ("ownerReferences", [{"kind": "ConfigMap", "apiVersion": "v1", "name": "parent", "uid": "parent"}]),
    ("labels", {"kubectl.kubernetes.io/exported": "true"}),
    ("annotations", {"kubectl.kubernetes.io/exported": "true"}),
])
def test_startup_guard_rejects_native_export_metadata_loss(evidence, startup_guard, field, value):
    def change(chart):
        chart["metadata"][field] = value
    application_sources(evidence, NATIVE_GLOBALS, "absent", source_change=change, live_change=change)
    assert preflight(evidence)["status"] == "ready"
    with pytest.raises(startup_guard.Rejected, match="unqualified-chart-export"):
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


def test_startup_guard_allows_export_changes_already_excluded_from_baseline(evidence, startup_guard):
    def change(chart):
        chart["metadata"].setdefault("annotations", {})["kubectl.kubernetes.io/last-applied-configuration"] = "{}"
    application_sources(evidence, NATIVE_GLOBALS, "absent", source_change=change, live_change=change)
    assert preflight(evidence)["status"] == "ready"
    startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


def test_startup_guard_rejects_shared_chart_files(evidence, startup_guard):
    application_sources(evidence, NATIVE_GLOBALS, "absent")
    evidence[2][SERVERS[-1]]["manifests"]["application.yaml"] += "---\n" + yaml.safe_dump(
        obj("ConfigMap", "other", namespace="default", data={"key": "value"}))
    assert preflight(evidence)["status"] == "ready"
    with pytest.raises(startup_guard.Rejected, match="unqualified-chart-source"):
        startup_guard.check(evidence[2], v.inventory(GROUPS, evidence[0], HOSTS))


@pytest.mark.parametrize("style", ["absolute-title", "bare-title", "absolute-argv", "bare-argv"])
def test_native_process_titles_and_original_argv(evidence, style):
    for host, observation in evidence[2].items():
        role = "server" if host in SERVERS else "agent"
        executable = "/usr/bin/rke2" if style.startswith("absolute") else "rke2"
        observation["cmdline"] = [executable + " " + role] if style.endswith("title") else [executable, role]
    assert preflight(evidence)["status"] == "ready"


@pytest.fixture
def embedded_evidence(evidence, monkeypatch):
    # Synthetic payloads replace only the authenticated archive digests. Both
    # source files and live objects still pass the complete migration validator.
    archives = {"rke2-traefik": b"f", "rke2-traefik-crd": b"crd"}
    monkeypatch.setattr(v, "CHART_CONTENT_SHA256", {name: v.sha(data) for name, data in archives.items()}, raising=False)
    for host in SERVERS:
        observation = evidence[2][host]
        for chart in observation["cluster"]["objects"]:
            name = chart["metadata"]["name"]
            if chart["kind"] != "HelmChart" or name not in archives:
                continue
            chart["spec"].pop("chart")
            chart["spec"]["chartContent"] = base64.b64encode(archives[name]).decode()
            observation["manifests"][name + ".yaml"] = yaml.safe_dump(chart)
    return evidence


def test_native_embedded_charts_match_authenticated_archives(embedded_evidence):
    assert preflight(embedded_evidence)["status"] == "ready"


def test_native_hcc_default_is_authenticated(evidence):
    for host in SERVERS:
        hcc = next(value for value in evidence[2][host]["cluster"]["objects"] if value["kind"] == "HelmChartConfig")
        hcc["spec"]["failurePolicy"] = "reinstall"
    decision = preflight(evidence)
    assert decision["status"] == "ready"
    assert decision["baseline"]["cleanup"]["hcc"] == v.signature(hcc)


@pytest.mark.parametrize("extra", [
    {"failurePolicy": "abort"}, {"failurePolicy": ""}, {"failurePolicy": None},
    {"failurePolicy": True}, {"failurePolicy": 1}, {"values": {}}, {"valuesSecrets": []},
])
def test_native_hcc_defaults_preserve_exact_spec_validation(evidence, extra):
    for host in SERVERS:
        hcc = next(value for value in evidence[2][host]["cluster"]["objects"] if value["kind"] == "HelmChartConfig")
        hcc["spec"].update(extra)
    with pytest.raises(v.Invalid, match="live-hcc-drift"):
        preflight(evidence)


@pytest.fixture
def native_manifest_evidence(evidence):
    for host in SERVERS:
        snapshot = evidence[2][host]["cluster"]
        for index, secret in enumerate(snapshot["releases"]):
            release = v.release_documents(secret)
            docs = v.documents(release["manifest"])
            for obj in docs:
                if obj["kind"] == "DaemonSet":
                    obj["spec"]["minReadySeconds"] = 0
                    obj["spec"]["template"]["spec"]["hostNetwork"] = False
                if obj["kind"] == "CustomResourceDefinition":
                    obj["status"] = {"acceptedNames": {"kind": "", "plural": ""}}
                    actual = next(value for value in snapshot["objects"] if v.key(value) == v.key(obj))
                    actual["status"] = {"acceptedNames": copy.deepcopy(actual["spec"]["names"])}
            release["manifest"] = yaml.safe_dump_all(docs)
            snapshot["releases"][index] = encode_release(release)
    return evidence


def test_native_manifest_status_and_omitted_defaults(native_manifest_evidence):
    before = copy.deepcopy(native_manifest_evidence)
    decision = preflight(native_manifest_evidence)
    assert decision["status"] == "ready" and native_manifest_evidence == before
    daemon = next(value for value in before[2][SERVERS[0]]["cluster"]["objects"] if value["kind"] == "DaemonSet")
    assert decision["baseline"]["removed"][v.key(daemon)] == v.signature(daemon)


@pytest.mark.parametrize("change", [
    lambda obj: obj["spec"].update(minReadySeconds=1),
    lambda obj: obj["spec"].update(minReadySeconds=False),
    lambda obj: obj["spec"]["template"]["spec"].update(hostNetwork=True),
    lambda obj: obj["spec"]["template"]["spec"].update(hostNetwork=0),
    lambda obj: obj["spec"]["template"]["spec"]["containers"][0].update(image="foreign.example.test/changed:1"),
])
def test_native_manifest_defaults_reject_spec_drift(native_manifest_evidence, change):
    snapshot = native_manifest_evidence[2][SERVERS[0]]["cluster"]
    change(next(value for value in snapshot["objects"] if value["kind"] == "DaemonSet"))
    with pytest.raises(v.Invalid, match="installed-manifest-drift"):
        preflight(native_manifest_evidence)


def test_native_manifest_status_does_not_hide_crd_spec_drift(native_manifest_evidence):
    snapshot = native_manifest_evidence[2][SERVERS[0]]["cluster"]
    crd = next(value for value in snapshot["objects"] if value["kind"] == "CustomResourceDefinition")
    crd["spec"]["scope"] = "Cluster"
    with pytest.raises(v.Invalid, match="installed-manifest-drift"):
        preflight(native_manifest_evidence)


@pytest.mark.parametrize("change", [
    lambda spec: spec.update(chartContent="Y3Jk"),  # valid bytes of the other release
    lambda spec: spec.update(chartContent="Zg==\n"),
    lambda spec: spec.update(chartContent="Zh=="),  # same decoded bytes, noncanonical padding bits
    lambda spec: spec.update(chartContent="!"),
    lambda spec: spec.update(chartContent=[]),
    lambda spec: spec.update(chartContent="A" * (4 * 1024 * 1024 + 1)),
    lambda spec: spec.update(chart="https://%{KUBERNETES_API}%/static/charts/rke2-traefik-39.0.703.tgz"),
    lambda spec: spec.update(repo="https://foreign.example.test"),
    lambda spec: spec.update(valuesSecrets=[{"name": "foreign"}]),
])
def test_embedded_chart_content_rejections(embedded_evidence, change):
    observation = embedded_evidence[2][SERVERS[-1]]
    chart = yaml.safe_load(observation["manifests"]["rke2-traefik.yaml"])
    change(chart["spec"])
    observation["manifests"]["rke2-traefik.yaml"] = yaml.safe_dump(chart)
    with pytest.raises(v.Invalid, match="unsupported-helmchart"):
        preflight(embedded_evidence)


@pytest.mark.parametrize("host", [SERVERS[-1], HOSTS[-1]])
@pytest.mark.parametrize("field,value,reason", [
    ("cmdline", ["/usr/bin/rke2 {role} --config=/other"], "process-override"),
    ("cmdline", ["/usr/bin/rke2", "{role}", "--ingress-controller=none"], "process-override"),
    ("cmdline", ["/usr/bin/rke2 {role}", ""], "process-override"),
    ("cmdline", ["/usr/bin/rke2  {role}"], "process-override"),
    ("cmdline", ["/usr/bin/rke2 {role} "], "process-override"),
    ("cmdline", ["/other/rke2 {role}"], "process-override"),
    ("cmdline", ["/usr/bin/rke2 {other}"], "process-override"),
    ("executable", "/other/rke2", "process-executable-drift"),
    ("executable", "/usr/bin/rke2 (deleted)", "process-executable-drift"),
    ("executable", None, "process-executable-drift"),
    ("executable_matches_installed", False, "process-executable-drift"),
    ("executable_matches_installed", "true", "process-executable-drift"),
    ("executable_matches_installed", None, "process-executable-drift"),
])
def test_process_overrides_and_executable_drift_fail_closed(evidence, host, field, value, reason):
    role = "server" if host in SERVERS else "agent"
    evidence[2][host][field] = [part.format(role=role, other="agent" if role == "server" else "server")
                              for part in value] if isinstance(value, list) else value
    with pytest.raises(v.Invalid, match=reason):
        preflight(evidence)


def test_inventory_and_bundled_release_pins(evidence):
    variables, _, observations = evidence
    for field, value in (("platform_ingress_controller", "traefik"), ("rke2_version", "v1.36.0+rke2r1"),
                         ("rke2_node_role", "agent"), ("rke2_service_enabled", "true"),
                         ("rke2_config_path", "/other"), ("rke2_extra_config", {"ingress-controller+": ["none"]})):
        bad = copy.deepcopy(variables)
        bad[SERVERS[-1]][field] = value
        with pytest.raises(v.Invalid):
            v.inventory(GROUPS, bad, HOSTS)
    with pytest.raises(v.Invalid, match="incomplete-cluster-selection"):
        v.inventory(GROUPS, variables, SERVERS)
    chart = next(value for value in observations[SERVERS[0]]["cluster"]["objects"] if value["kind"] == "HelmChart")
    chart["spec"]["chart"] = chart["spec"]["chart"].replace("%{KUBERNETES_API}%", "foreign.example.test")
    with pytest.raises(v.Invalid, match="unsupported-helmchart"):
        preflight(evidence)


@pytest.mark.parametrize("mutation,reason", [
    (lambda s: s["objects"].append(obj("Ingress", "classless", {}, "default")), "ingress-dependency"),
    (lambda s: s["objects"].append(obj("Ingress", "selected", {"ingressClassName": "traefik"}, "default")), "ingress-dependency"),
    (lambda s: s["objects"].append(dict(obj("Ingress", "legacy", {"ingressClassName": "other"}, "default"), metadata={"name": "legacy", "namespace": "default", "annotations": {"traefik.ingress.kubernetes.io/router.entrypoints": "web"}})), "ingress-dependency"),
    (lambda s: s["custom_resources"]["apis.hub.traefik.io"].append({"spec": {}}), "custom-resource-dependency"),
    (lambda s: s["custom_resources"].pop("tlsstores.traefik.io"), "custom-resource-dependency"),
    (lambda s: s["custom_resources"]["httproutes.gateway.networking.k8s.io"].append({}), "custom-resource-dependency"),
    (lambda s: s["objects"].append(obj("IngressClass", "other", {"controller": "example.test/controller"})), "foreign-ingress-controller"),
    (lambda s: s["objects"].append(obj("Deployment", "other", {"template": {"spec": {"containers": [{"image": "traefik:3"}]}}}, "other")), "foreign-ingress-controller"),
    (lambda s: s["objects"].append(obj("ClusterRole", "shared", rules=[{"apiGroups": ["hub.traefik.io"]}])), "shared-crd-consumer"),
])
def test_dependency_rejections(evidence, mutation, reason):
    mutation(evidence[2][SERVERS[0]]["cluster"])
    with pytest.raises(v.Invalid, match=reason):
        preflight(evidence)


@pytest.fixture
def unrelated_helm_installers(evidence):
    pod_spec = {"containers": [{"name": "helm", "image": "rancher/klipper-helm:example",
                                "args": ["install", "--set-string", "global.systemDefaultIngressClass=traefik"]}]}
    job = obj("Job", "helm-install-application", {"template": {"spec": pod_spec}}, "kube-system")
    job["metadata"]["ownerReferences"] = [{"apiVersion": "helm.cattle.io/v1", "kind": "HelmChart",
                                          "name": "application", "uid": "uid-HelmChart-application", "controller": True}]
    pod = obj("Pod", "helm-install-application-example", copy.deepcopy(pod_spec), "kube-system")
    pod["metadata"]["ownerReferences"] = [{"apiVersion": "batch/v1", "kind": "Job", "name": job["metadata"]["name"],
                                          "uid": job["metadata"]["uid"], "controller": True}]
    for host in SERVERS:
        evidence[2][host]["cluster"]["objects"].extend(copy.deepcopy([job, pod]))
    return evidence


@pytest.mark.parametrize("parent", ["present", "absent", "replaced"])
def test_unrelated_helm_global_argument_is_not_controller_identity(unrelated_helm_installers, parent):
    evidence = unrelated_helm_installers
    for host in SERVERS:
        snapshot = evidence[2][host]["cluster"]
        job = next(value for value in snapshot["objects"] if value["kind"] == "Job")
        if parent == "absent":
            snapshot["objects"].remove(job)
        elif parent == "replaced":
            job["metadata"]["uid"] = "replacement-job"
    before = copy.deepcopy(evidence)
    baseline = preflight(evidence)["baseline"]
    assert evidence == before
    snapshot = evidence[2][SERVERS[0]]["cluster"]
    for value in snapshot["objects"]:
        if value["kind"] in ("Job", "Pod"):
            signature = v.signature(value)
            assert not v.controller_related(value) and v.signature(value) == signature
    snapshot["objects"] = [value for value in snapshot["objects"] if v.key(value) not in baseline["removed"]]
    snapshot.update(releases=[], helm_storage=[])
    v.authenticate_cluster(snapshot, baseline, final=True)


@pytest.mark.parametrize("kind", ["Job", "Pod"])
@pytest.mark.parametrize("change", ["namespace", "name", "container", "flag", "value", "image", "label", "other-arg"])
def test_helm_global_argument_exclusion_is_narrow(unrelated_helm_installers, kind, change):
    evidence = unrelated_helm_installers
    value = next(value for value in evidence[2][SERVERS[0]]["cluster"]["objects"] if value["kind"] == kind)
    pod = value["spec"]["template"]["spec"] if kind == "Job" else value["spec"]
    container = pod["containers"][0]
    if change == "namespace": value["metadata"]["namespace"] = "other"
    if change == "name": value["metadata"]["name"] = "other"
    if change == "container": container["name"] = "other"
    if change == "flag": container["args"][1] = "--set"
    if change == "value": container["args"][2] += "-other"
    if change == "image": container["image"] = "traefik:3"
    if change == "label": value["metadata"]["labels"] = {"app.kubernetes.io/name": "traefik"}
    if change == "other-arg": container["args"].append("--controller=traefik")
    with pytest.raises(v.Invalid, match="foreign-ingress-controller"):
        preflight(evidence)


def test_stored_manifest_keep_is_required_even_when_live_crd_has_keep(evidence):
    snapshot = evidence[2][SERVERS[0]]["cluster"]
    release = v.release_documents(snapshot["releases"][1])
    docs = list(yaml.safe_load_all(release["manifest"]))
    for value in docs:
        (value["metadata"].get("annotations") or {}).pop("helm.sh/resource-policy", None)
    release["manifest"] = yaml.safe_dump_all(docs)
    snapshot["releases"][1] = encode_release(release)
    with pytest.raises(v.Invalid, match="gateway-not-kept-in-stored-manifest"):
        preflight(evidence)


@pytest.mark.parametrize("change,reason", [
    (lambda obs: obs.update(config=obs["config"] + "debug: true\n"), "predecessor-config-drift"),
    (lambda obs: obs["service"].update(ExecStart="{ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 server --ingress-controller=traefik ; }"), "execstart-override"),
    (lambda obs: obs["service"].update(Environment="RKE2_CONFIG_FILE=/other"), "environment-override"),
    (lambda obs: obs["service"].update(EnvironmentFiles="/foreign (ignore_errors=yes)"), "foreign-environment-file"),
    (lambda obs: obs.update(rke2_environment=["RKE2_INGRESS_CONTROLLER"]), "environment-override"),
    (lambda obs: obs["manifests"].update({v.SOURCE: "foreign: true\n"}), "hcc-source-drift"),
    (lambda obs: obs["manifests"].update({"other.yml": "kind: HelmChartConfig\nmetadata:\n  name: rke2-traefik\n"}), "competing-ingress-manifest"),
    (lambda obs: obs["manifests"].update({"rke2-traefik.yaml.skip": ""}), "competing-ingress-file"),
])
def test_all_server_preflight_rejects_last_server_drift(evidence, change, reason):
    change(evidence[2][SERVERS[-1]])
    with pytest.raises(v.Invalid, match=reason):
        preflight(evidence)


def test_partial_journal_and_unauthenticated_recovery_fail_closed(evidence):
    with pytest.raises(v.Invalid, match="no-migration-to-recover"):
        preflight(evidence, "recover")
    decision = preflight(evidence)
    evidence[2][SERVERS[0]]["record"] = decision["records"][SERVERS[0]]
    with pytest.raises(v.Invalid, match="partial-journal-establishment-manual-review"):
        preflight(evidence, "recover")


def test_recovery_admits_one_failed_restart_with_surviving_quorum(evidence):
    pending(evidence, "restarting")
    obs = evidence[2][SERVERS[0]]
    obs["service"]["ActiveState"] = "failed"
    obs["api_ready"] = False
    obs.pop("cluster")
    assert preflight(evidence, "recover")["healthy"] == SERVERS[1:]
    with pytest.raises(v.Invalid, match="use-explicit-recover"):
        preflight(evidence, "apply")
    evidence[2][SERVERS[1]]["api_ready"] = False
    with pytest.raises(v.Invalid, match="unsupported-recovery-health"):
        preflight(evidence, "recover")


def test_forward_completion_requires_real_absence_and_keeps_unrelated_charts(evidence):
    decision = pending(evidence, "restarted")
    with pytest.raises(v.Invalid, match="native-uninstall-incomplete"):
        preflight(evidence, "recover", final=True)
    uninstall(evidence, decision)
    # Native RKE2 startup changes this field in unrelated charts and sources.
    for host in SERVERS:
        observation = evidence[2][host]
        for value in observation["cluster"]["objects"]:
            if value["kind"] == "HelmChart":
                value["spec"]["set"]["global.systemDefaultIngressClass"] = ""
        source = yaml.safe_load(observation["manifests"]["application.yaml"])
        source["spec"]["set"]["global.systemDefaultIngressClass"] = ""
        observation["manifests"]["application.yaml"] = yaml.safe_dump(source)
    assert preflight(evidence, "recover", final=True)["status"] == "pending"
    for host in SERVERS:
        evidence[2][host]["cluster"]["objects"] = [value for value in evidence[2][host]["cluster"]["objects"] if v.key(value) not in ("HelmChartConfig/kube-system/rke2-traefik", "Addon/kube-system/rke2-traefik-config")]
        evidence[2][host]["manifests"].pop(v.SOURCE, None)
        evidence[2][host]["record"]["stage"] = "complete"
    assert preflight(evidence, "apply")["complete"]
    kept = next(value for value in evidence[2][SERVERS[0]]["cluster"]["objects"] if value["kind"] == "HelmChart")
    kept["spec"]["chart"] = "https://example.test/drift.tgz"
    with pytest.raises(v.Invalid, match="preserved-resource-drift"):
        preflight(evidence, "apply")


def test_helm_uninstall_progress_authenticates_content_and_storage_names(evidence):
    decision = pending(evidence)
    snapshot = evidence[2][SERVERS[0]]["cluster"]
    release = v.release_documents(snapshot["releases"][0])
    release["info"] = {"status": "uninstalling", "description": "Deletion in progress"}
    snapshot["releases"][0] = encode_release(release)
    v.authenticate_cluster(snapshot, decision["baseline"])
    release["manifest"] += "\n# foreign edit\n"
    snapshot["releases"][0] = encode_release(release)
    with pytest.raises(v.Invalid, match="retained-release-drift"):
        v.authenticate_cluster(snapshot, decision["baseline"])
    snapshot["releases"] = []
    with pytest.raises(v.Invalid, match="foreign-or-hidden-helm-storage"):
        v.authenticate_cluster(snapshot, decision["baseline"])


@pytest.mark.parametrize("field,value", [("schema", True), ("migration", "foreign"), ("helpers", {}),
                                         ("cohort", []), ("host", "server4"), ("stage", "done"),
                                         ("successor", "a" * 64)])
def test_record_bindings_reject_drift(evidence, field, value):
    pending(evidence)
    evidence[2][SERVERS[-1]]["record"][field] = value
    with pytest.raises(v.Invalid):
        preflight(evidence, "recover")


@pytest.mark.parametrize("identity", ["HelmChartConfig/kube-system/rke2-traefik", "Addon/kube-system/rke2-traefik-config",
                                      "CustomResourceDefinition//gateways.gateway.networking.k8s.io"])
def test_retained_ownership_and_uid_are_reauthenticated(evidence, identity):
    decision = pending(evidence)
    snapshot = evidence[2][SERVERS[0]]["cluster"]
    value = next(value for value in snapshot["objects"] if v.key(value) == identity)
    value["metadata"].setdefault("annotations", {})["foreign-owner"] = "other"
    with pytest.raises(v.Invalid):
        v.authenticate_cluster(snapshot, decision["baseline"])


def test_prepared_successor_crash_and_quorum_identity(evidence):
    pending(evidence, "prepared")
    assert preflight(evidence, "recover")["status"] == "pending"
    evidence[2][SERVERS[-1]]["cluster"]["etcd"][0]["Status"]["header"]["member_id"] = 1
    with pytest.raises(v.Invalid, match="etcd-local-identity-drift"):
        preflight(evidence, "recover")


def test_native_pods_require_actual_parent_uid_not_only_labels(evidence):
    snapshot = evidence[2][SERVERS[0]]["cluster"]
    decision = preflight(evidence)
    pod = obj("Pod", "rke2-traefik-abc", {"containers": [{"name": "traefik", "image": "traefik:3"}]}, "kube-system")
    pod["metadata"]["labels"] = {"app.kubernetes.io/name": "traefik"}
    snapshot["objects"].append(pod)
    with pytest.raises(v.Invalid, match="foreign-ingress-controller"):
        v.authenticate_cluster(snapshot, decision["baseline"])
    pod["metadata"]["ownerReferences"] = [{"kind": "DaemonSet", "name": "rke2-traefik", "uid": "uid-DaemonSet-rke2-traefik"}]
    v.authenticate_cluster(snapshot, decision["baseline"])
    pod["metadata"]["ownerReferences"][0]["uid"] = "replaced"
    with pytest.raises(v.Invalid, match="foreign-ingress-controller"):
        v.authenticate_cluster(snapshot, decision["baseline"])


def test_cleanup_wait_admits_only_native_orphan_transition(evidence):
    decision = pending(evidence, "restarted")
    uninstall(evidence, decision)
    snapshot = evidence[2][SERVERS[0]]["cluster"]
    hcc = next(value for value in snapshot["objects"] if value["kind"] == "HelmChartConfig")
    hcc["metadata"].update(deletionTimestamp="2026-10-01T00:00:00Z", finalizers=["orphan"])
    with pytest.raises(v.Invalid, match="cleanup-object-drift-or-remains"):
        v.authenticate_cluster(snapshot, decision["baseline"], final=True)
    assert v.authenticate_cluster(snapshot, decision["baseline"], final=True, deleting=True)
    hcc["metadata"]["finalizers"] = ["foreign"]
    with pytest.raises(v.Invalid, match="cleanup-object-drift-or-remains"):
        v.authenticate_cluster(snapshot, decision["baseline"], final=True, deleting=True)


def test_target_native_calls_are_bounded_and_failure_is_not_empty_success(monkeypatch):
    spec = importlib.util.spec_from_file_location("ingress_none_target", ROOT / "roles/rke2/files/ingress_none_target.py")
    assert spec is not None and spec.loader is not None
    target = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(target)
    assert target.call([sys.executable, "-c", "print('{}')"]) == "{}"
    assert target.call([sys.executable, "-c", "raise SystemExit(1)"], optional=True) is None
    with pytest.raises(target.Rejected, match="native-command-failed"):
        target.call([sys.executable, "-c", "raise SystemExit(1)"])
    with pytest.raises(target.Rejected, match="native-timeout"):
        target.call([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.1)
    monkeypatch.setattr(target, "MAX_OUTPUT", 1024)
    with pytest.raises(target.Rejected, match="native-output-too-large"):
        target.call([sys.executable, "-c", "print('x' * 2048)"])


@pytest.fixture
def target_io():
    spec = importlib.util.spec_from_file_location("ingress_none_target", ROOT / "roles/rke2/files/ingress_none_target.py")
    target = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(target)
    return target


def test_native_typed_lists_restore_omitted_item_identity(target_io, monkeypatch):
    kinds = {path: kind for kind, path in target_io.PATHS.items()}
    kinds.update({"/api/v1/namespaces/kube-system/secrets": "Secret",
                  "/api/v1/namespaces/kube-system/configmaps": "ConfigMap"})

    def raw(path):
        endpoint = path.split("?", 1)[0]
        parts = endpoint.split("/")
        version = parts[2] if parts[1] == "api" else "/".join(parts[2:4])
        kind = kinds[endpoint]
        return {"kind": kind + "List", "apiVersion": version, "metadata": {},
                "items": [{"metadata": {"name": "kube-system"}}] if kind == "Namespace" else []}

    monkeypatch.setattr(target_io, "raw", raw)
    monkeypatch.setattr(target_io, "call", lambda argv: "" if "secrets,configmaps" in argv else "{}")
    result = target_io.cluster("server1")
    assert result["objects"] == [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kube-system"}}]


@pytest.mark.parametrize("change,reason", [
    (lambda value: value.update(kind="List"), "unexpected-list-identity"),
    (lambda value: value.update(kind="SecretList"), "unexpected-list-identity"),
    (lambda value: value.update(apiVersion="other/v1"), "unexpected-list-identity"),
    (lambda value: value["metadata"].update({"continue": "next-page"}), "incomplete-list"),
    (lambda value: value.update(metadata=[]), "incomplete-list"),
    (lambda value: value["items"].append(None), "invalid-list-item"),
    (lambda value: value["items"][0].update(kind="Secret"), "invalid-list-item"),
    (lambda value: value["items"][0].update(apiVersion="other/v1"), "invalid-list-item"),
])
def test_native_typed_lists_reject_mismatches_and_partial_results(target_io, monkeypatch, change, reason):
    value = {"kind": "NamespaceList", "apiVersion": "v1", "metadata": {}, "items": [{"metadata": {"name": "kube-system"}}]}
    change(value)
    monkeypatch.setattr(target_io, "raw", lambda _path: value)
    with pytest.raises(target_io.Rejected, match=reason):
        target_io.listing("/api/v1/namespaces", "Namespace")


def test_native_rpm_environment_files_and_exact_defaults(evidence, monkeypatch):
    import io

    spec = importlib.util.spec_from_file_location('ingress_none_target', ROOT / 'roles/rke2/files/ingress_none_target.py')
    assert spec is not None and spec.loader is not None
    target = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(target)
    variables, rendered, observations = evidence
    cohort = v.inventory(GROUPS, variables, HOSTS)
    native_readlink, native_samefile = target.os.readlink, target.os.path.samefile
    monkeypatch.setattr(target.os, 'readlink', lambda path: '/usr/bin/rke2'
                        if path == '/proc/100/exe' else native_readlink(path))
    monkeypatch.setattr(target.os.path, 'samefile', lambda left, right: True
                        if (left, right) == ('/proc/100/exe', '/usr/bin/rke2') else native_samefile(left, right))
    # EL10 links the EL8 packaging spec: /usr/local/lib/systemd/system is
    # rewritten to %{_unitdir}; the shipped sysconfig file contains these two
    # exact lines. Source: rancher/rke2-packaging/rpm/centos8/{server,agent}.
    for host in ('server1', 'agent1'):
        member = next(item for item in cohort if item['host'] == host)
        role = member['role']
        original = observations[host]
        info = copy.deepcopy(original['service'])
        paths = [f'/etc/default/rke2-{role}', f'/etc/sysconfig/rke2-{role}', f'/usr/lib/systemd/system/rke2-{role}.env']
        info['EnvironmentFiles'] = ' '.join(path + ' (ignore_errors=yes)' for path in paths)
        contents = {target.CONFIG: original['config'].encode(), paths[1]: b'HOME=/root\nRKE2_SELINUX=true\n'}
        monkeypatch.setattr(target, 'service', lambda _role: info)
        monkeypatch.setattr(target, 'read', lambda path, *args, **kwargs: contents.get(path))
        monkeypatch.setattr(target, 'files', lambda root: original['manifests'] if root == target.MANIFESTS else {})
        monkeypatch.setattr(target, 'call', lambda argv, **kwargs: original['version'] if '--version' in argv else 'ok')
        monkeypatch.setattr(target.os.path, 'lexists', lambda _path: False)
        monkeypatch.setattr(target, 'open', lambda path, *_args: io.BytesIO(
            ('/usr/bin/rke2 ' + role + '\0').encode() if path.endswith('/cmdline') else b'HOME=/root\0RKE2_SELINUX=true\0'
        ), raising=False)
        observed = target.inspect(role)
        assert set(observed['env_files']) == set(paths)
        assert observed['rke2_environment'] == ['RKE2_SELINUX=true']
        assert observed['cmdline'] == ['/usr/bin/rke2 ' + role]
        assert observed['executable'] == '/usr/bin/rke2' and observed['executable_matches_installed'] is True
        v.local(observed, member, rendered[host]['config'], HELPERS, cohort, rendered[host]['hcc'], host == 'server1')
        for override in ('RKE2_SELINUX=false', 'RKE2_CONFIG_FILE=/other', 'RKE2_INGRESS_CONTROLLER=traefik'):
            contents[paths[1]] = ('HOME=/root\nRKE2_SELINUX=true\n' + override + '\n').encode()
            with pytest.raises(v.Invalid, match='environment-file-override'):
                v.local(target.inspect(role), member, rendered[host]['config'], HELPERS, cohort, rendered[host]['hcc'], host == 'server1')
        for raw in (b'/usr/bin/rke2\0' + role.encode() + b'\0--config=/other', b'x' * 65536 + b'\0'):
            monkeypatch.setattr(target, 'open', lambda _path, *_args: io.BytesIO(raw), raising=False)
            with pytest.raises(target.Rejected, match='invalid-process-command-line'):
                target.inspect(role)


@pytest.fixture
def scenario(isolated_test_dir, namespace_root_runner):
    root = isolated_test_dir
    for directory in ("roles/rke2/tasks", "roles/rke2/templates", "roles/rke2/defaults", "roles/rke2/files", "plugins/action", "plugins/module_utils", "playbooks", "migrations", "library"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    for path in (ROOT / "roles/rke2/tasks").glob("ingress_none_*.yml"):
        (root / "roles/rke2/tasks" / path.name).write_text(path.read_text().replace("retries: 36", "retries: 1")
                                                       .replace("range(36)", "range(3)").replace("seconds: 5", "seconds: 0")
                                                       .replace("delay: 5", "delay: 0"))
    for path in (ROOT / "roles/rke2/templates").glob("*.j2"):
        shutil.copy(path, root / "roles/rke2/templates" / path.name)
    shutil.copy(ROOT / "roles/rke2/defaults/main.yml", root / "roles/rke2/defaults/main.yml")
    for subdir in ("plugins/action", "plugins/module_utils"):
        text = (ROOT / subdir / "platform_rke2_ingress_none.py").read_text()
        if subdir.endswith("action"):
            text = text.replace("range(36)", "range(3)").replace("attempt == 35", "attempt == 2").replace("time.sleep(5)", "time.sleep(0)")
        (root / subdir / "platform_rke2_ingress_none.py").write_text(text)
    shutil.copy(ROOT / "plugins/action/platform_rke2_ingress_none_startup.py", root / "plugins/action")
    shutil.copy(ROOT / "roles/rke2/files/ingress_none_target.py", root / "roles/rke2/files/ingress_none_target.py")
    for directory, pattern in (("playbooks", "rke2-ingress-none-*.yml"), ("migrations", "2026-10-rke2-traefik-to-none*.yml")):
        for path in (ROOT / directory).glob(pattern):
            text = path.read_text().replace("become: true", "become: false")
            if path.name == "rke2-ingress-none-common.yml":
                text = text.replace("  tasks:\n", "  environment:\n    INGRESS_TEST_HOST: '{{ inventory_hostname }}'\n  tasks:\n", 1)
            (root / directory / path.name).write_text(text)
    variables, rendered, observations = example()
    for host in HOSTS:
        target = root / "targets" / host
        config = target / "etc/rancher/rke2/config.yaml"
        config.parent.mkdir(parents=True)
        config.write_text(observations[host]["config"])
        config.chmod(0o600)
        manifests = target / "var/lib/rancher/rke2/server/manifests"
        manifests.mkdir(parents=True)
        for name, text in observations[host]["manifests"].items():
            (manifests / name).write_text(text)
            (manifests / name).chmod(0o644)
        observations[host].pop("cluster", None)
    state = {"hosts": observations, "cluster": example()[2][SERVERS[0]]["cluster"], "events": []}
    state_path = root / "state.json"
    state_path.write_text(json.dumps(state))
    inventory = root / "inventory.yml"
    inventory.write_text(yaml.safe_dump({"all": {"vars": {"ansible_connection": "local", "ansible_python_interpreter": sys.executable},
                                               "children": {"rke2_cluster": {"children": {
                                                   "rke2_servers": {"hosts": {host: variables[host] for host in SERVERS}},
                                                   "rke2_agents": {"hosts": {HOSTS[-1]: variables[HOSTS[-1]]}},
                                               }}}}}))
    # Execute the actual target program, replacing only fixed filesystem roots,
    # /proc reads and native systemctl/kubectl/RKE2 process I/O. Journals, atomic
    # publication, mode checks and every production controller validator are real.
    module = r'''
import builtins, copy, io, json, os, pathlib, sys, types, yaml
from ansible.module_utils.basic import AnsibleModule
ROOT = pathlib.Path(ROOT_LITERAL)
module = AnsibleModule(argument_spec={'argv': {'type':'list','elements':'str'}, 'stdin': {'type':'str'}, 'stdin_add_newline': {'type':'bool'}, 'expand_argument_vars': {'type':'bool'}}, supports_check_mode=True)
host = os.environ['INGRESS_TEST_HOST']
target = ROOT / 'targets' / host
source = module.params['argv'][2]
for prefix in ('/etc/', '/var/', '/run/', '/usr/local/lib/systemd/', '/usr/lib/systemd/'):
    source = source.replace('"' + prefix, '"' + str(target) + prefix)
# The relocated target is a virtual / under pytest's world-writable /tmp.
# Preserve every production metadata check below that root.
source = source.replace('current = "/"', 'current = ' + repr(str(target)))
source = source.replace('path.strip("/").split("/")[:-1]', 'path[len(' + repr(str(target)) + '):].strip("/").split("/")[:-1]')
namespace = {'__name__': 'target_io_fixture'}
exec(compile(source, '<production-target>', 'exec'), namespace)
request = json.loads(module.params['stdin'])
path = ROOT / 'state.json'
state = json.loads(path.read_text())
def persist():
    path.write_text(json.dumps(state))
def call(argv, data=None, timeout=30, optional=False):
    if argv[0] == 'systemctl':
        if argv[1] == 'show':
            return '\n'.join(k+'='+value for k,value in state['hosts'][host]['service'].items())
        assert argv == ['systemctl', 'restart', 'rke2-server.service']
        for server in ('server1', 'server2', 'server3'):
            tree = ROOT / 'targets' / server
            assert 'ingress-controller: "none"' in (tree / 'etc/rancher/rke2/config.yaml').read_text()
            assert (tree / 'var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json').exists()
        state['events'].append('restart:'+host)
        if state.pop('fail_restart', '') == host:
            state['hosts'][host]['service']['ActiveState'] = 'failed'
            persist()
            raise namespace['Rejected']('synthetic-restart-failure')
        state['hosts'][host]['service'].update(ActiveState='active', InvocationID='after-'+host)
        for name in ('rke2-traefik.yaml', 'rke2-traefik-crd.yaml'):
            (target / 'var/lib/rancher/rke2/server/manifests' / name).unlink(missing_ok=True)
        # Model the observed native startup rewrite and forced source replay,
        # including explicit false. This must not be a no-op I/O double.
        for manifest in (target / 'var/lib/rancher/rke2/server/manifests').rglob('*'):
            if manifest.suffix not in ('.yaml', '.yml', '.json'):
                continue
            docs = list(yaml.safe_load_all(manifest.read_text()))
            changed = False
            for chart in docs:
                if chart.get('kind') != 'HelmChart':
                    continue
                if manifest.suffix != '.json' and chart['metadata'].get('annotations', {}).get('rke2.cattle.io/inject-cluster-config') != 'false':
                    values = chart['spec'].setdefault('set', {})
                    for key, value in dict(NATIVE_GLOBALS_LITERAL, **{'global.systemDefaultIngressClass': 'none'}).items():
                        if values.get(key, '') != value:
                            values[key] = value
                            changed = True
                for actual in state['cluster']['objects']:
                    if (actual['kind'], actual['metadata'].get('namespace'), actual['metadata']['name']) == (chart['kind'], chart['metadata'].get('namespace'), chart['metadata']['name']):
                        actual['spec'].update(copy.deepcopy(chart['spec']))
            if changed:
                for chart in docs:
                    chart['metadata'].pop('ownerReferences', None)
                    for field in ('labels', 'annotations'):
                        values = chart['metadata'].get(field, {})
                        for key in list(values):
                            if key.startswith('kubectl.kubernetes.io/'):
                                values.pop(key)
                manifest.write_text(yaml.safe_dump_all(docs))
        if not state.get('masked_uninstall'):
            record = json.loads((target / 'var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json').read_text())
            state['cluster']['objects'] = [value for value in state['cluster']['objects'] if '/'.join((value['kind'], value['metadata'].get('namespace',''), value['metadata']['name'])) not in record['baseline']['removed']]
            state['cluster']['releases'] = []
            state['cluster']['helm_storage'] = []
        persist()
        if state.pop('fail_after_restart', '') == host:
            persist()
            raise namespace['Rejected']('synthetic-post-restart-interruption')
        return ''
    if argv[0] == '/usr/bin/rke2':
        return state['hosts'][host]['version']
    assert 'kubectl' in argv[0], argv
    if 'exec' in argv:
        assert '/usr/local/bin/etcdctl' in argv
        assert '--cert=/var/lib/rancher/rke2/server/tls/etcd/server-client.crt' in argv
        state['cluster']['etcd'][0]['Status']['header']['member_id'] = int(host[-1])
        if state.get('ready_lag') and state['events']:
            state['cluster']['etcd'][0]['Status']['leader'] = 2 if state.get('health_reads', {}).get(host, 0) == 2 and host == 'server1' else 1
        return json.dumps(state['cluster']['members'] if 'member' in argv else state['cluster']['etcd'])
    if 'secrets,configmaps' in argv:
        return '\n'.join(state['cluster']['helm_storage'])
    uri = next(value.split('=',1)[1] for value in argv if value.startswith('--raw='))
    if uri == '/readyz':
        return 'ok' if state['hosts'][host]['service']['ActiveState'] == 'active' else None
    if 'delete' in argv:
        options = json.loads(data)
        name = uri.split('/')[-1]
        kind = 'HelmChartConfig' if 'helmchartconfigs' in uri else 'Addon'
        value = next(value for value in state['cluster']['objects'] if value['kind'] == kind and value['metadata']['name'] == name)
        assert value['metadata']['uid'] == options['preconditions']['uid']
        assert options['propagationPolicy'] == 'Orphan'
        state['events'].append('delete:'+kind)
        state['cluster']['objects'].remove(value)
        persist()
        return '{}'
    if state.get('fail_api') and 'customresourcedefinitions' in uri:
        raise namespace['Rejected']('synthetic-api-failure')
    if 'helmchartconfigs?' in uri and state.get('orphan_pending_reads'):
        state['orphan_pending_reads'] -= 1
        if state['orphan_pending_reads'] == 0:
            state['cluster']['objects'] = [value for value in state['cluster']['objects'] if value['kind'] != 'HelmChartConfig']
            state['events'].append('orphan-disappeared')
        persist()
    if '/secrets?' in uri:
        values = state['cluster']['releases']
        kind = 'Secret'
    elif '/configmaps?' in uri:
        values = []
        kind = 'ConfigMap'
    elif uri.split('?')[0] in namespace['PATHS'].values():
        kind = next(kind for kind,path in namespace['PATHS'].items() if path == uri.split('?')[0])
        values = copy.deepcopy([value for value in state['cluster']['objects'] if value['kind'] == kind])
        if kind == 'Node' and state.get('ready_lag') and state['events']:
            rounds = state.setdefault('health_reads', {})
            rounds[host] = rounds.get(host, 0) + 1
            if rounds[host] == 1 or state['ready_lag'] == 'persistent':
                values[0]['status']['conditions'][0]['status'] = 'False'
            persist()
    else:
        parts = uri.split('?')[0].split('/')
        name = parts[-1]+'.'+parts[2]
        values = state['cluster']['custom_resources'][name]
        kind = next(value['spec']['names']['kind'] for value in state['cluster']['objects']
                    if value['kind'] == 'CustomResourceDefinition' and value['metadata']['name'] == name)
    parts = uri.split('?')[0].split('/')
    version = parts[2] if parts[1] == 'api' else '/'.join(parts[2:4])
    items = [{name: value for name, value in item.items() if name not in ('kind', 'apiVersion')} for item in values]
    return json.dumps({'kind': kind+'List', 'apiVersion': version, 'items': items, 'metadata': {}})
def opened(path, *args, **kwargs):
    if str(path).startswith('/proc/'):
        if str(path).endswith('/cmdline'):
            return io.BytesIO(('\0'.join(state['hosts'][host]['cmdline'])+'\0').encode())
        return io.BytesIO(b'PATH=/usr/bin\0')
    return builtins.open(path, *args, **kwargs)
process_exe = '/proc/' + state['hosts'][host]['service']['MainPID'] + '/exe'
native_os = types.SimpleNamespace(**vars(os))
native_os.path = types.SimpleNamespace(**vars(os.path))
native_os.readlink = lambda path: state['hosts'][host]['executable'] if path == process_exe else os.readlink(path)
native_os.path.samefile = lambda left, right: state['hosts'][host]['executable_matches_installed'] if (left, right) == (process_exe, '/usr/bin/rke2') else os.path.samefile(left, right)
namespace.update(call=call, open=opened, os=native_os)
try:
    if request['action'] == 'inspect':
        output = namespace['inspect'](request['role'])
    elif request['action'] == 'cluster':
        output = namespace['cluster'](request['node'])
    else:
        if request['action'] == 'establish' and state.get('fail_establish') == host:
            raise namespace['Rejected']('synthetic-establishment-failure')
        output = {'changed': namespace['mutate'](request)}
    module.exit_json(changed=False, rc=0, stdout=json.dumps(output))
except Exception as error:
    with (ROOT / 'io-errors').open('a') as stream:
        stream.write(repr(error)+'\n')
    module.exit_json(changed=False, rc=1, stdout=json.dumps({'error': str(error)}))
'''.replace("ROOT_LITERAL", repr(str(root))).replace("NATIVE_GLOBALS_LITERAL", repr(NATIVE_GLOBALS))
    (root / "library/command.py").write_text(module)

    def run(mode="plan", check=False, limit="rke2_cluster", ci=True, restart_only=False):
        playbook = (root / "migrations" / ("2026-10-rke2-traefik-to-none" + ("-recover" if mode == "recover" else "") + ".yml")
                    if mode in ("apply", "recover") else root / "playbooks" / ("rke2-ingress-none-" + mode + ".yml"))
        if restart_only:
            # Exercise the real preflight/staging and exactly one shipped restart
            # chain. Broader rollout/cleanup is covered by its existing tests.
            play = yaml.safe_load((root / "playbooks/rke2-ingress-none-common.yml").read_text())[0]
            boundary = next(index for index, task in enumerate(play['tasks']) if 'block' in task)
            stage = play['tasks'][boundary]['block'][:2]
            play['tasks'] = play['tasks'][:boundary] + stage + [{
                'ansible.builtin.import_tasks': '../roles/rke2/tasks/ingress_none_restart.yml',
            }]
            play['vars'] = {'rke2_ingress_none_mode': mode, 'rke2_ingress_none_restart_host': SERVERS[0]}
            playbook = root / 'playbooks/restart-only.yml'
            playbook.write_text(yaml.safe_dump([play]))
        result = namespace_root_runner.run(["ansible-playbook", "-i", inventory, playbook, "--limit", limit, "--forks", "1", *(["--check"] if check else [])], environment={
            "ANSIBLE_ACTION_PLUGINS": str(root / "plugins/action"), "ANSIBLE_MODULE_UTILS": str(root / "plugins/module_utils"),
            "ANSIBLE_LIBRARY": str(root / "library"), "ANSIBLE_ROLES_PATH": str(root / "roles"),
            "CI": "true" if ci else "", "GITLAB_CI": "true" if ci else "",
        }, timeout=180)
        if result.returncode and (root / 'io-errors').exists():
            print((root / 'io-errors').read_text())
        return result

    return run, root, state_path


def test_recover_waits_for_authenticated_pending_orphan(scenario):
    run, root, state_path = scenario
    evidence = example()
    decision = pending(evidence, "restarted")
    uninstall(evidence, decision)
    helpers = {"target": v.sha((root / 'roles/rke2/files/ingress_none_target.py').read_bytes()),
               "validator": v.sha((root / 'plugins/module_utils/platform_rke2_ingress_none.py').read_bytes()),
               "action": v.sha((root / 'plugins/action/platform_rke2_ingress_none.py').read_bytes())}
    for host in SERVERS:
        observation = evidence[2][host]
        observation['record']['helpers'] = helpers
        record_path = journal(root, host)
        record_path.parent.mkdir(parents=True, mode=0o700)
        record_path.write_text(json.dumps(observation['record']))
        record_path.chmod(0o600)
        (root / 'targets' / host / 'etc/rancher/rke2/config.yaml').write_text(evidence[1][host]['config'])
        manifests = root / 'targets' / host / 'var/lib/rancher/rke2/server/manifests'
        for name in ('rke2-traefik.yaml', 'rke2-traefik-crd.yaml', v.SOURCE):
            (manifests / name).unlink(missing_ok=True)
    snapshot = evidence[2][SERVERS[0]]['cluster']
    hcc = next(value for value in snapshot['objects'] if value['kind'] == 'HelmChartConfig')
    hcc['metadata'].update(deletionTimestamp='2026-10-01T00:00:00Z', finalizers=['orphan'])
    # Three initial observations see pending deletion; recovery must then poll
    # twice, retaining UID/content checks, before any action can continue.
    update_state(state_path, cluster=snapshot, orphan_pending_reads=5)
    run('recover').assert_success()
    assert json.loads(state_path.read_text())['events'] == ['orphan-disappeared', 'delete:Addon']
    assert all(json.loads(journal(root, host).read_text())['stage'] == 'complete' for host in SERVERS)
    hcc['metadata']['uid'] = 'replacement'
    with pytest.raises(v.Invalid, match='cleanup-object-drift-or-remains'):
        v.authenticate_cluster(snapshot, decision['baseline'], deleting=True)


def test_restart_waits_for_node_ready_and_common_etcd_leader(scenario):
    run, root, state = scenario
    update_state(state, ready_lag='transient')
    run('apply', restart_only=True).assert_success()
    actual = json.loads(state.read_text())
    assert actual['health_reads'] == dict.fromkeys(SERVERS, 3)
    assert actual['events'] == ['restart:server1']
    assert json.loads(journal(root, SERVERS[0]).read_text())['stage'] == 'restarted'
    assert all(json.loads(journal(root, host).read_text())['stage'] == 'staged' for host in SERVERS[1:])


def test_restart_health_timeout_retains_intent(scenario):
    run, root, state = scenario
    update_state(state, ready_lag='persistent')
    result = run('apply', restart_only=True).assert_failure()
    assert 'Require complete post-restart health within the bounded poll' in result.stdout
    assert json.loads(state.read_text())['health_reads'] == dict.fromkeys(SERVERS, 3)
    assert json.loads(state.read_text())['events'] == ['restart:server1']
    assert json.loads(journal(root, SERVERS[0]).read_text())['stage'] == 'restarting'


def journal(root, host):
    return root / "targets" / host / "var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json"


def update_state(path, **kwargs):
    value = json.loads(path.read_text())
    value.update(kwargs)
    path.write_text(json.dumps(value))


@pytest.mark.parametrize("overrides,installed_url,ready", [
    pytest.param({}, "https://198.51.100.1:9345", True, id="fallback"),
    pytest.param({"rke2_bootstrap_host_address": "192.0.2.1"}, "https://192.0.2.1:9345", True, id="bootstrap-address"),
    pytest.param({"rke2_bootstrap_host_address": "192.0.2.1", "rke2_server_url": "https://join.example.test:9345"},
                 "https://join.example.test:9345", True, id="explicit-url"),
    pytest.param({"rke2_bootstrap_host_address": "192.0.2.1"}, "https://192.0.2.99:9345", False, id="drift"),
])
def test_real_plan_preserves_join_endpoint(scenario, overrides, installed_url, ready):
    run, root, state = scenario
    inventory = root / "inventory.yml"
    data = yaml.safe_load(inventory.read_text())
    cluster = data["all"]["children"]["rke2_cluster"]
    cluster["vars"] = overrides
    for index, host in enumerate(HOSTS, 1):
        group = "rke2_servers" if host in SERVERS else "rke2_agents"
        variables = cluster["children"][group]["hosts"][host]
        # Separate management transport from the existing node/etcd network.
        variables["rke2_node_ip"] = variables["ansible_host"]
        variables["ansible_host"] = f"198.51.100.{index}"
        config = root / "targets" / host / "etc/rancher/rke2/config.yaml"
        config.write_text(config.read_text().replace("https://192.0.2.1:9345", installed_url))
    inventory.write_text(yaml.safe_dump(data))
    before = {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
              for path in (root / "targets").rglob("*") if path.is_file()}
    result = run("plan", check=True)
    if ready:
        result.assert_success()
        assert "status: ready" in result.stdout and "changed=0" in result.stdout
    else:
        result.assert_failure()
        assert "Authenticate the complete read-only migration boundary" in result.stdout
    assert before == {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
                      for path in (root / "targets").rglob("*") if path.is_file()}
    assert not any(journal(root, host).exists() for host in HOSTS)
    assert json.loads(state.read_text())["events"] == []


def test_real_plan_check_and_status_are_readonly(scenario):
    run, root, state = scenario
    before = {str(path): (path.read_bytes(), path.stat().st_mtime_ns) for path in (root / "targets").rglob("*") if path.is_file()}
    for mode, check in (("plan", False), ("plan", True), ("status", True)):
        result = run(mode, check).assert_success()
        assert "changed=0" in result.stdout and "Require successful phase evidence on every selected server and agent" in result.stdout
    assert before == {str(path): (path.read_bytes(), path.stat().st_mtime_ns) for path in (root / "targets").rglob("*") if path.is_file()}
    assert not any(journal(root, host).exists() for host in HOSTS)
    assert json.loads(state.read_text())["events"] == []


def test_readonly_postcheck_rejects_ready_but_unapplied_migration(scenario):
    run, root, state = scenario
    result = run("verify").assert_failure()
    assert "Require successful phase evidence on every selected server and agent" in result.stdout
    assert not any(journal(root, host).exists() for host in HOSTS)
    assert json.loads(state.read_text())["events"] == []


def test_real_apply_replay_and_completed_check_status(scenario):
    run, root, state = scenario
    config = root / "targets/server1/etc/rancher/rke2/config.yaml"
    os.setxattr(config, "user.migration-test", b"preserved")
    run("apply").assert_success()
    assert os.getxattr(config, "user.migration-test") == b"preserved"
    assert json.loads(state.read_text())["events"] == ["restart:" + host for host in SERVERS] + ["delete:HelmChartConfig", "delete:Addon"]
    assert all(json.loads(journal(root, host).read_text())["stage"] == "complete" for host in SERVERS)
    assert not journal(root, HOSTS[-1]).exists()
    before = state.read_bytes()
    assert "changed=0" in run("apply").assert_success().stdout
    assert before == state.read_bytes()
    result = run("status", check=True).assert_success()
    assert "complete: true" in result.stdout
    assert "changed=0" in run("verify").assert_success().stdout


def test_real_startup_guard_accepts_qualified_native_rewrites(scenario):
    run, root, state_path = scenario
    evidence = example()
    application_sources(evidence, NATIVE_GLOBALS, "absent")
    update_state(state_path, cluster=evidence[2][SERVERS[0]]["cluster"])
    for host in SERVERS:
        source = root / "targets" / host / "var/lib/rancher/rke2/server/manifests/application.yaml"
        source.write_text(evidence[2][host]["manifests"]["application.yaml"])
    run("apply").assert_success()
    for host in SERVERS:
        source = root / "targets" / host / "var/lib/rancher/rke2/server/manifests/application.yaml"
        assert yaml.safe_load(source.read_text())["spec"]["set"]["global.systemDefaultIngressClass"] == "none"
        assert json.loads(journal(root, host).read_text())["stage"] == "complete"


def test_real_startup_guard_preserves_pre_guard_recovery_and_replay(scenario):
    run, root, state_path = scenario
    evidence = example()
    # Historical records intentionally contain a state the fresh guard rejects.
    application_sources(evidence, policy="absent")
    decision = pending(evidence, "restarted")
    uninstall(evidence, decision)
    helpers = {"target": v.sha((root / "roles/rke2/files/ingress_none_target.py").read_bytes()),
               "validator": v.sha((root / "plugins/module_utils/platform_rke2_ingress_none.py").read_bytes()),
               "action": v.sha((root / "plugins/action/platform_rke2_ingress_none.py").read_bytes())}
    for host in SERVERS:
        observation = evidence[2][host]
        observation["record"]["helpers"] = helpers
        observation["service"]["InvocationID"] = "after-" + host
        record = journal(root, host)
        record.parent.mkdir(parents=True, mode=0o700)
        record.write_text(json.dumps(observation["record"]))
        record.chmod(0o600)
        (root / "targets" / host / "etc/rancher/rke2/config.yaml").write_text(evidence[1][host]["config"])
        manifests = root / "targets" / host / "var/lib/rancher/rke2/server/manifests"
        for name in ("rke2-traefik.yaml", "rke2-traefik-crd.yaml"):
            (manifests / name).unlink()
        (manifests / "application.yaml").write_text(observation["manifests"]["application.yaml"])
    state = json.loads(state_path.read_text())
    for host in SERVERS:
        state["hosts"][host]["service"] = evidence[2][host]["service"]
    update_state(state_path, hosts=state["hosts"], cluster=evidence[2][SERVERS[0]]["cluster"])
    run("recover").assert_success()
    assert json.loads(state_path.read_text())["events"] == ["delete:HelmChartConfig", "delete:Addon"]
    for host in SERVERS:
        expected = dict(evidence[2][host]["record"], stage="complete")
        assert json.loads(journal(root, host).read_text()) == expected
    before = {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
              for path in (root / "targets").rglob("*") if path.is_file()}
    for mode in ("plan", "apply", "status", "verify"):
        assert "changed=0" in run(mode, check=mode in ("plan", "status", "verify")).assert_success().stdout
    assert before == {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
                      for path in (root / "targets").rglob("*") if path.is_file()}


def test_real_restart_failure_status_and_forward_recovery(scenario):
    run, root, state = scenario
    update_state(state, fail_restart=SERVERS[0])
    run("apply").assert_failure()
    assert json.loads(journal(root, SERVERS[0]).read_text())["stage"] == "restarting"
    assert json.loads(state.read_text())["events"] == ["restart:server1"]
    result = run("status", check=True).assert_success()
    assert "incomplete" in result.stdout and "complete: false" in result.stdout
    run("recover").assert_success()
    assert json.loads(state.read_text())["events"] == ["restart:server1", "restart:server1", "restart:server2", "restart:server3", "delete:HelmChartConfig", "delete:Addon"]


def test_real_uninstall_success_cannot_mask_retained_resources(scenario):
    run, root, state = scenario
    update_state(state, masked_uninstall=True)
    run("apply").assert_failure()
    assert json.loads(state.read_text())["events"] == ["restart:" + host for host in SERVERS]
    assert all(json.loads(journal(root, host).read_text())["stage"] == "restarted" for host in SERVERS)
    assert (root / "targets/server1/var/lib/rancher/rke2/server/manifests" / v.SOURCE).exists()


def test_real_late_server_failure_barrier_and_ci_guards(scenario):
    run, root, state = scenario
    for kwargs in ({"ci": False}, {"check": True}, {"limit": "server1"}):
        run("apply", **kwargs).assert_failure()
    config = root / "targets/server3/etc/rancher/rke2/config.yaml"
    config.write_text(config.read_text() + "debug: true\n")
    run("apply").assert_failure()
    assert not any(journal(root, host).exists() for host in HOSTS)
    assert json.loads(state.read_text())["events"] == []


@pytest.mark.parametrize("hazard,reason", [
    ("injection", "unqualified-chart-globals"),
    ("source-default", "chart-source-live-mismatch"),
    ("list", "unqualified-list-manifest"),
    ("export", "unqualified-chart-export"),
    ("shared-file", "unqualified-chart-source"),
])
def test_real_late_chart_guard_precedes_all_writes(scenario, hazard, reason):
    run, root, state_path = scenario
    chart = obj("HelmChart", "late-application", {"chart": "https://example.test/late.tgz"}, "kube-system")
    if hazard == "source-default":
        chart["metadata"]["annotations"] = {"rke2.cattle.io/inject-cluster-config": "false"}
    if hazard in ("export", "shared-file"):
        chart["spec"]["set"] = dict(NATIVE_GLOBALS)
    if hazard == "export":
        chart["metadata"]["labels"] = {"kubectl.kubernetes.io/exported": "true"}
    state = json.loads(state_path.read_text())
    state["cluster"]["objects"].append(copy.deepcopy(chart))
    update_state(state_path, cluster=state["cluster"])
    if hazard == "source-default":
        chart["spec"]["createNamespace"] = False
    if hazard == "list":
        chart = {"apiVersion": "v1", "kind": "List", "items": [chart]}
    source = root / "targets/server3/var/lib/rancher/rke2/server/manifests/late-application.yaml"
    source.write_text(yaml.safe_dump(chart))
    if hazard == "shared-file":
        source.write_text(source.read_text() + "---\n" + yaml.safe_dump(obj("ConfigMap", "other", namespace="default")))
    source.chmod(0o644)
    before = {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
              for path in (root / "targets").rglob("*") if path.is_file()}
    for mode, check in (("plan", False), ("plan", True), ("apply", False)):
        result = run(mode, check=check).assert_failure()
        assert reason in result.stdout and "late-application" in result.stdout
        assert before == {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
                          for path in (root / "targets").rglob("*") if path.is_file()}
        assert not any(journal(root, host).exists() for host in HOSTS)
        assert json.loads(state_path.read_text())["events"] == []


def test_real_failed_inspection_is_not_absence(scenario):
    run, root, state = scenario
    update_state(state, fail_api=True)
    run("apply").assert_failure()
    assert not any(journal(root, host).exists() for host in HOSTS)
    assert json.loads(state.read_text())["events"] == []


def test_real_interruption_after_restart_does_not_repeat_verified_process_transition(scenario):
    run, root, state = scenario
    update_state(state, fail_after_restart=SERVERS[0])
    run("apply").assert_failure()
    assert json.loads(journal(root, SERVERS[0]).read_text())["stage"] == "restarting"
    run("recover").assert_success()
    assert json.loads(state.read_text())["events"] == ["restart:" + host for host in SERVERS] + ["delete:HelmChartConfig", "delete:Addon"]


def test_real_partial_journal_establishment_requires_review(scenario):
    run, root, state = scenario
    update_state(state, fail_establish=SERVERS[-1])
    run("apply").assert_failure()
    before = {str(path): path.read_bytes() for path in (root / "targets").rglob("*") if path.is_file()}
    run("recover").assert_failure()
    assert before == {str(path): path.read_bytes() for path in (root / "targets").rglob("*") if path.is_file()}
    assert json.loads(state.read_text())["events"] == []


@pytest.mark.parametrize("unsafe", ["symlink", "writable", "hardlink", "dropin"])
def test_real_unsafe_target_input_precedes_journal_creation(scenario, unsafe):
    run, root, state = scenario
    config = root / "targets/server3/etc/rancher/rke2/config.yaml"
    if unsafe == "symlink":
        config.rename(config.with_suffix(".original"))
        config.symlink_to(config.with_suffix(".original"))
    elif unsafe == "writable":
        config.chmod(0o666)
    elif unsafe == "hardlink":
        os.link(config, config.with_suffix(".linked"))
    else:
        directory = config.parent / "config.yaml.d"
        directory.mkdir()
        (directory / "ingress.yaml").write_text('ingress-controller: "traefik"\n')
    run("apply").assert_failure()
    assert not any(journal(root, host).exists() for host in HOSTS)
    assert json.loads(state.read_text())["events"] == []
