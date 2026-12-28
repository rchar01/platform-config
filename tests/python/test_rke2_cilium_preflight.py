"""Calico predecessor validation and the shipped, read-only Ansible preflight.

Only target I/O and the two synthetic chart-content digest pins are substituted.
The collector's native listing/filesystem tests live in the separate target suite.
"""

from __future__ import annotations

import ast
import base64
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import importlib.util
import io as streams
import json
from pathlib import Path
import re
import shlex
import sys

import pytest
import yaml

import test_rke2_ingress_none as ingress
from test_rke2_cilium_preflight_operation import CI, ROUTE, ci_transport
from test_rke2_cilium_preflight_target import snapshot, target  # noqa: F401 -- pytest fixture


ROOT = Path(__file__).resolve().parents[2]
HOSTS, SERVERS, GROUPS = ingress.HOSTS, ingress.SERVERS, ingress.GROUPS
TOKEN = "synthetic-cilium-preflight-token-must-not-escape"
POLICY = "synthetic-policy-body-must-not-escape"
WORKLOAD = "synthetic-workload-credential-must-not-escape"
PLAYBOOK = ROOT / "playbooks/rke2-cilium-migration-preflight.yml"
RECORD = "var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json"

# Extracted, verified release metadata; see docs/rke2-cilium-migration.md.
# docker.io/rancher/rke2-runtime:v1.35.5-rke2r2, linux/amd64 manifest:
# sha256:0dd44dd0469146ae7ba81893ee9791425dcb56d53713fb03c54e1df2bda9d1e1
# runtime layer: 4d61235bd89a11b7026f391505bed68463c76cbe534688eaa756aca14decd87b
RELEASE_DIGESTS = {
    "rke2-calico": "6ca1befae58b0c72284099a1f6cb554e32dc06c4563513308e5b864cea00139b",
    "rke2-calico-crd": "6ae47951f97230e4b01e263e80b22bfb63b7f402f8aea571b510f3207d0fdfd0",
}
ORIGINAL_HELPERS = {
    "roles/rke2/files/ingress_none_target.py": "9409bc5d0348293b62a27edb3705fa6f3868e4fc4558aa8422af366861013bc9",
    "plugins/module_utils/platform_rke2_ingress_none.py": "d2e6ffe30de1b53d1b9280eccc6b9846af074c5022bb5f8290979026e2c80ccd",
    "plugins/action/platform_rke2_ingress_none.py": "ba31ca12241741788816faf6e8437852c420348f748ea455378fe566b4f7632d",
}
# Small, deliberately synthetic contents; no archive parser is replaced. The
# production base64/canonical-encoding/SHA-256/source/live checks still run.
ARCHIVES = {"rke2-calico": b"f", "rke2-calico-crd": b"crd"}
SYNTHETIC_DIGESTS = {name: hashlib.sha256(data).hexdigest() for name, data in ARCHIVES.items()}
CALICO, OPERATOR, POLICY_GROUP = "crd.projectcalico.org", "operator.tigera.io", "policy.networking.k8s.io"
BGP_CRD = "bgpconfigurations." + CALICO
# Independently verified against the embedded v3.32.003 CRD, not validator constants.
BGP_DEFAULT_SPEC = {"logSeverityScreen": "Info", "serviceLoadBalancerAggregation": "Enabled"}
# Independent names and scopes from the packaged CRDs, not validation.CRDS or
# its pluralization function. In particular this release has ClusterNetworkPolicy.
CRD_ROWS = {
    CALICO: """
        bgpconfigurations BGPConfiguration Cluster
        bgpfilters BGPFilter Cluster
        bgppeers BGPPeer Cluster
        blockaffinities BlockAffinity Cluster
        caliconodestatuses CalicoNodeStatus Cluster
        clusterinformations ClusterInformation Cluster
        felixconfigurations FelixConfiguration Cluster
        globalnetworkpolicies GlobalNetworkPolicy Cluster
        globalnetworksets GlobalNetworkSet Cluster
        hostendpoints HostEndpoint Cluster
        ipamblocks IPAMBlock Cluster
        ipamconfigs IPAMConfig Cluster
        ipamhandles IPAMHandle Cluster
        ippools IPPool Cluster
        ipreservations IPReservation Cluster
        kubecontrollersconfigurations KubeControllersConfiguration Cluster
        networkpolicies NetworkPolicy Namespaced
        networksets NetworkSet Namespaced
        stagedglobalnetworkpolicies StagedGlobalNetworkPolicy Cluster
        stagedkubernetesnetworkpolicies StagedKubernetesNetworkPolicy Namespaced
        stagednetworkpolicies StagedNetworkPolicy Namespaced
        tiers Tier Cluster
    """,
    OPERATOR: """
        apiservers APIServer Cluster
        gatewayapis GatewayAPI Cluster
        goldmanes Goldmane Cluster
        imagesets ImageSet Cluster
        installations Installation Cluster
        istios Istio Cluster
        managementclusterconnections ManagementClusterConnection Cluster
        tigerastatuses TigeraStatus Cluster
        whiskers Whisker Cluster
    """,
    POLICY_GROUP: "clusternetworkpolicies ClusterNetworkPolicy Cluster",
}
CRDS = {plural + "." + group: (group, kind, scope)
        for group, rows in CRD_ROWS.items() for row in rows.strip().splitlines()
        for plural, kind, scope in [row.split()]}
NETWORK = {"cluster-cidr": "10.42.0.0/16", "service-cidr": "10.43.0.0/16", "cluster-dns": "10.43.0.10"}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def validation(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "plugins/module_utils"))
    return load("cilium_validation", ROOT / "plugins/module_utils/platform_rke2_cilium_preflight.py")


def resource(kind, name, spec=None, namespace="", **kwargs):
    value = ingress.obj(kind, name, spec, namespace, **kwargs)
    value["apiVersion"] = {
        "Job": "batch/v1", "ServiceCIDR": "networking.k8s.io/v1", "NetworkPolicy": "networking.k8s.io/v1",
    }.get(kind, value["apiVersion"])
    return value


def custom(kind, name, spec=None, **kwargs):
    group, _, scope = next(row for row in CRDS.values() if row[1] == kind)
    value = resource(kind, name, spec or {}, "default" if scope == "Namespaced" else "", **kwargs)
    value["apiVersion"] = group + ("/v1alpha2" if group == POLICY_GROUP else "/v1")
    return value


def helm(value, release="rke2-calico"):
    value["metadata"].update(labels={"app.kubernetes.io/managed-by": "Helm"}, annotations={
        "meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": "kube-system",
    })
    return value


def object_from(observation, kind, name):
    return next(obj for obj in observation["cluster"]["objects"]
                if obj["kind"] == kind and obj["metadata"]["name"] == name)


def custom_list(observation, kind):
    name = next(name for name, row in CRDS.items() if row[1] == kind)
    return observation["cluster"]["custom_resources"][name]


def chart_change(observation, name, update):
    chart = object_from(observation, "HelmChart", name)
    update(chart)
    observation["manifests"][name + ".yaml"] = yaml.safe_dump(chart)


@pytest.fixture(scope="module")
def native_example():
    variables, rendered, observations = ingress.example()
    for host, observation in observations.items():
        # example() models Traefik's predecessor; this preflight observes the
        # actual rendered successor, including on every server, with no journal.
        observation["config"] = rendered[host]["config"] + f"token: {TOKEN}\n"
        observation.update(platform={"id": "rocky", "major": 10, "arch": "x86_64", "kernel": "6.12.0-55.9.1.el10_0.x86_64"},
                           cni_files=["10-calico.conflist"], cni_config={"cniVersion": "0.3.1", "plugins": [
                               {"type": "calico", "ipam": {"type": "calico-ipam"}}, {"type": "portmap"}, {"type": "bandwidth"},
                           ]}, rke2_environment=["RKE2_SELINUX=true"])
        observation["manifests"] = {}
        if host not in SERVERS:
            continue
        snapshot = observation["cluster"]
        snapshot["objects"] = [obj for obj in snapshot["objects"] if obj["kind"] in ("Node", "Namespace")]
        snapshot.update(custom_resources={name: [] for name in CRDS}, kubernetes_policies=[],
                        api_groups=[CALICO, OPERATOR, POLICY_GROUP, "apps", "networking.k8s.io"])
        snapshot.pop("releases")
        snapshot.pop("helm_storage")
        objects = snapshot["objects"]
        for index, node_host in enumerate(HOSTS):
            node = object_from(observation, "Node", node_host)
            node["spec"] = {"podCIDR": f"10.42.{index}.0/24", "podCIDRs": [f"10.42.{index}.0/24"]}
            node["status"]["nodeInfo"]["architecture"] = "amd64"
            node["status"]["addresses"] = [{"type": "InternalIP", "address": variables[node_host]["ansible_host"]}]
            block = custom("IPAMBlock", f"10-42-{index}-0-26", {"cidr": f"10.42.{index}.0/26", "affinity": "host:" + node_host})
            custom_list(observation, "IPAMBlock").append(block)
            objects.append(resource("Pod", "application-" + node_host, {"nodeName": node_host, "containers": [
                {"name": "app", "image": "example.test/application:1", "env": [{"name": "PASSWORD", "value": WORKLOAD}]},
            ]}, "default", status={"phase": "Running", "podIP": f"10.42.{index}.10", "podIPs": [{"ip": f"10.42.{index}.10"}]}))
        objects += [resource("ServiceCIDR", "kubernetes", {"cidrs": ["10.43.0.0/16"]}),
                    resource("Service", "kubernetes", {"clusterIP": "10.43.0.1", "clusterIPs": ["10.43.0.1"]}, "default")]
        for name, archive in ARCHIVES.items():
            chart = ingress.owned(resource("HelmChart", name, {
                "bootstrap": True, "chartContent": base64.b64encode(archive).decode(),
                "set": dict(ingress.NATIVE_GLOBALS, **{"global.systemDefaultIngressClass": "none"}),
            }, "kube-system"), name)
            # Native sources omit API defaults. Live helm-controller defaults are
            # represented explicitly so the real normalizer must reconcile them.
            observation["manifests"][name + ".yaml"] = yaml.safe_dump(chart)
            chart["spec"].update(driver="secret", failurePolicy="reinstall", createNamespace=False,
                                 takeOwnership=False, helmVersion="v3", targetNamespace="kube-system")
            chart["status"] = {"jobName": "helm-install-" + name, "conditions": []}
            addon = resource("Addon", name, {"source": ingress.v.BASE + name + ".yaml"}, "kube-system")
            job = resource("Job", "helm-install-" + name, {"template": {"spec": {"containers": [
                {"name": "helm", "image": "rancher/klipper-helm:synthetic", "args": ["install", "--set-string", "global.systemDefaultIngressClass=none"]},
            ]}}}, "kube-system", status={"active": 0, "conditions": [{"type": "Complete", "status": "True"}]})
            # Pinned K3s uses WithSetOwnerReference(false, false) for Helm Jobs;
            # Wrangler serializes both non-nil boolean pointers explicitly.
            job["metadata"]["ownerReferences"] = [{"apiVersion": "helm.cattle.io/v1", "kind": "HelmChart", "name": name,
                "uid": chart["metadata"]["uid"], "controller": False, "blockOwnerDeletion": False}]
            objects += [chart, addon, job]
        for name, (group, kind, scope) in CRDS.items():
            objects.append(helm(resource("CustomResourceDefinition", name, {
                "group": group, "names": {"plural": name.split(".", 1)[0], "kind": kind}, "scope": scope,
                "versions": [{"name": "v1alpha2" if group == POLICY_GROUP else "v1", "served": True, "storage": True}],
            }), "rke2-calico-crd"))
        properties = {name: {"type": "string", "default": value} for name, value in BGP_DEFAULT_SPEC.items()}
        # A nested default is not a default on its enclosing spec field.
        properties["nodeMeshPassword"] = {"type": "object", "properties": {"secretKeyRef": {
            "type": "object", "properties": {"name": {"type": "string", "default": ""}}}}}
        object_from(observation, "CustomResourceDefinition", BGP_CRD)["spec"]["versions"][0]["schema"] = {
            "openAPIV3Schema": {"type": "object", "properties": {"spec": {"type": "object", "properties": properties}}}}
        installation = helm(custom("Installation", "default", {
            "cni": {"type": "Calico", "ipam": {"type": "Calico"}}, "registry": "docker.io",
            "imagePath": "rancher", "imagePrefix": "mirrored-calico-", "controlPlaneReplicas": 2,
            "calicoNetwork": {"bgp": "Disabled", "linuxDataplane": "Iptables", "nodeAddressAutodetectionV4": {"firstFound": True},
                              "ipPools": [{"cidr": "10.42.0.0/16", "encapsulation": "VXLAN", "natOutgoing": "Enabled"}]},
        }, status={"variant": "Calico", "calicoVersion": "v3.32.0", "computed": {
            "cni": {"type": "Calico", "ipam": {"type": "Calico"}},
            "calicoNetwork": {"bgp": "Disabled", "linuxDataplane": "Iptables"},
        }, "conditions": [{"type": kind, "status": value, "observedGeneration": 1}
                           for kind, value in (("Ready", "True"), ("Progressing", "False"), ("Degraded", "False"))]}))
        installation["metadata"]["generation"] = 1
        custom_list(observation, "Installation").append(installation)
        custom_list(observation, "TigeraStatus").append(custom("TigeraStatus", "calico", status={
            "conditions": [{"type": kind, "status": value}
                           for kind, value in (("Available", "True"), ("Progressing", "False"), ("Degraded", "False"))],
        }))
        custom_list(observation, "IPPool").append(custom("IPPool", "default-ipv4-ippool", {
            "cidr": "10.42.0.0/16", "vxlanMode": "Always", "ipipMode": "Never", "natOutgoing": True,
            "blockSize": 26, "nodeSelector": "all()", "allowedUses": ["Workload", "Tunnel"], "assignmentMode": "Automatic",
        }))
        custom_list(observation, "IPAMConfig").append(helm(custom("IPAMConfig", "default", {
            "strictAffinity": True, "autoAllocateBlocks": True,
        })))
        custom_list(observation, "FelixConfiguration").append(helm(custom("FelixConfiguration", "default", {
            "wireguardEnabled": False, "featureDetectOverride": "ChecksumOffloadBroken=true", "healthPort": 9099,
            "defaultEndpointToHostAction": "Drop", "logSeveritySys": "Info", "xdpEnabled": True,
        })))
        for kind, name, namespace, image, replicas in (
            ("Deployment", "tigera-operator", "tigera-operator", "operator:v1.42.0", 1),
            ("Deployment", "calico-typha", "calico-system", "typha:v3.32.0", 2),
            ("Deployment", "calico-kube-controllers", "calico-system", "kube-controllers:v3.32.0", 2),
            ("DaemonSet", "calico-node", "calico-system", "node:v3.32.0", len(HOSTS)),
        ):
            workload = resource(kind, name, {"template": {"spec": {"containers": [
                {"name": name, "image": "docker.io/rancher/mirrored-calico-" + image},
            ]}}}, namespace, status={"observedGeneration": 1})
            workload["metadata"]["generation"] = 1
            if name == "tigera-operator":
                helm(workload)
                workload["spec"]["template"]["spec"]["hostNetwork"] = True
            else:
                workload["metadata"]["ownerReferences"] = [{"apiVersion": "operator.tigera.io/v1", "kind": "Installation",
                    "name": "default", "uid": installation["metadata"]["uid"], "controller": True}]
            if kind == "DaemonSet":
                workload["status"].update(dict.fromkeys(("desiredNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable"), replicas))
            else:
                workload["spec"]["replicas"] = replicas
                workload["status"].update(dict.fromkeys(("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"), replicas))
            objects.append(workload)
    return variables, observations


@pytest.fixture
def evidence(native_example, validation, monkeypatch):
    monkeypatch.setattr(validation, "CHARTS", dict(SYNTHETIC_DIGESTS))
    return copy.deepcopy(native_example)


def scope(validation, evidence):
    return validation.inventory(GROUPS, evidence[0], HOSTS, {"rke2_cni": "calico"})


def observe(validation, evidence, host=SERVERS[-1]):
    cohort, network = scope(validation, evidence)
    member = next(item for item in cohort if item["host"] == host)
    return validation.observation(evidence[1][host], member, cohort, network)


def assess(validation, evidence):
    cohort, _ = scope(validation, evidence)
    return validation.report({host: observe(validation, evidence, host) for host in HOSTS}, cohort)


def complete_records(evidence):
    predecessor = ingress.example()
    decision = ingress.preflight(predecessor)
    for host in SERVERS:
        record = copy.deepcopy(decision["records"][host])
        record.update(stage="complete", invocation="after-" + host, helpers=dict(zip(
            ("target", "validator", "action"), ORIGINAL_HELPERS.values(), strict=True)))
        evidence[1][host]["record"] = record


def add_policies(evidence):
    for host in SERVERS:
        policy = resource("NetworkPolicy", "private-policy-name", {
            "podSelector": {"matchLabels": {"private.example.test/policy": POLICY}},
            "ingress": [{"from": [{"ipBlock": {"cidr": "192.0.2.0/24"}}]}],
            "egress": [{"to": [{"ipBlock": {"cidr": "198.51.100.0/24"}}]}],
        }, "default")
        evidence[1][host]["cluster"]["kubernetes_policies"] = [policy, resource("NetworkPolicy", "pod-only", {
            "podSelector": {}, "ingress": [{"from": [{"podSelector": {}}]}],
        }, "default")]


def assert_sanitized(value):
    text = value if isinstance(value, str) else json.dumps(value)
    for secret in (TOKEN, POLICY, WORKLOAD, "private-policy-name", "private.example.test/policy"):
        assert secret not in text


def test_release_fixture_and_original_helper_pins(validation):
    assert validation.VERSION == "v1.35.5+rke2r2"
    assert validation.CALICO_VERSION == "v3.32.0"
    assert validation.CHART_VERSION == "v3.32.003"
    assert validation.CHARTS == RELEASE_DIGESTS
    assert {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest() for path in ORIGINAL_HELPERS} == ORIGINAL_HELPERS
    assert len(CRDS) == 32 and validation.CRDS == CRDS


@pytest.mark.parametrize("journal", ["absent", "complete"])
def test_complete_observation_is_readonly_sanitized_and_never_authorization(validation, evidence, journal):
    if journal == "complete":
        complete_records(evidence)
    add_policies(evidence)
    before = copy.deepcopy(evidence)
    report = assess(validation, evidence)
    assert report["status"] == "observed"
    assert report["observations_complete"] is True and report["migration_authorized"] is False
    assert report["ingress_record"] == ("absent" if journal == "absent" else "complete-observed")
    assert (report["servers"], report["agents"], report["blockers"]) == (3, 1, [])
    summary = report["addressing"]
    assert summary["pod_cidr"] == "10.42.0.0/16" and summary["service_cidr"] == "10.43.0.0/16"
    assert summary["node_podcidr_prefixes"] == [24] and summary["calico_block_prefix"] == 26
    assert summary["calico_blocks"] == 4 and summary["blocks_outside_node_podcidrs"] == 0
    assert summary["kubernetes_network_policies"] == 2 and summary["ipblock_network_policies"] == 1
    assert summary["resource_counts"]["IPAMBlock"] == 4 and len(summary["resource_counts"]) == 32
    assert summary["bgp_configuration"] == {"shape": "absent"}
    assert "kubernetes-network-policy-traffic-tests" in report["review_required"]
    for host in HOSTS:
        result = observe(validation, evidence, host)
        assert_sanitized(result)
        assert not {"config", "manifests", "custom_resources", "kubernetes_policies"}.intersection(result)
    assert_sanitized(report)
    assert evidence == before


def test_inventory_matrix_requires_complete_disjoint_pinned_ipv4_cohort(validation, native_example):
    variables = native_example[0]
    cases = [({"rke2_cni": value}, "calico-predecessor-required") for value in ("cilium", "multus,calico", None, False, ["calico"])]
    cases += [({"rke2_extra_config": extra}, reason) for extra, reason in (
        ({"cluster-cidr": "fd00::/56"}, "unsupported-network-profile"),
        ({"cluster-cidr": ["10.42.0.0/16", "fd00::/56"]}, "unsupported-network-profile"),
        ({"cluster-cidr": "10.42.1.0/16"}, "unsupported-network-profile"),
        ({"service-cidr": "10.42.0.0/16"}, "overlapping-cluster-ranges"),
        ({"cluster-dns": "192.0.2.10"}, "invalid-cluster-dns"),
        ({"disable-kube-proxy": True}, "kube-proxy-must-be-retained"),
        ({"disable-kube-proxy": "false"}, "kube-proxy-must-be-retained"),
        ({"cluster-cidr+": "10.42.0.0/16"}, "append-config-requires-review"),
        ({"cluster-cidr": "10.44.0.0/16"}, "incoherent-network-inventory"),
    )]
    cases += [({"rke2_disable": [name]}, "competing-network-disable") for name in ("rke2-calico", "rke2-cilium", "kube-proxy")]
    cases += [({"rke2_version": "v1.35.4+rke2r1"}, "unsupported-inventory"),
              ({"platform_ingress_controller": "traefik"}, "unsupported-inventory"),
              ({"rke2_service_enabled": False}, "inactive-inventory"),
              ({"rke2_config_path": "/other"}, "unsupported-path-or-service")]
    for update, reason in cases:
        changed = copy.deepcopy(variables)
        changed[SERVERS[-1]].update(update)
        with pytest.raises(validation.Invalid, match="^" + reason + "$"):
            validation.inventory(GROUPS, changed, HOSTS, {"rke2_cni": "calico"})
    for selected in (SERVERS, HOSTS[:-1], HOSTS + [HOSTS[-1]], HOSTS + ["foreign"]):
        with pytest.raises(validation.Invalid, match="incomplete-cluster-selection"):
            validation.inventory(GROUPS, variables, selected, {"rke2_cni": "calico"})
    for groups in (dict(GROUPS, rke2_servers=SERVERS[:2]), dict(GROUPS, rke2_agents=[SERVERS[-1], HOSTS[-1]])):
        with pytest.raises(validation.Invalid):
            validation.inventory(groups, variables, HOSTS, {"rke2_cni": "calico"})
    for cidr in ("10.42.0.0/16", "10.43.0.0/16"):
        changed = copy.deepcopy(variables)
        changed[SERVERS[-1]]["rke2_node_ip"] = cidr.replace("0.0/16", "0.99")
        with pytest.raises(validation.Invalid, match="node-cluster-range-overlap"):
            validation.inventory(GROUPS, changed, HOSTS, {"rke2_cni": "calico"})


@pytest.mark.parametrize("host", [SERVERS[-1], HOSTS[-1]])
def test_local_node_matrix_checks_actual_runtime_not_inventory_defaults(validation, evidence, host):
    changes = [
        (lambda obs: obs.update(version="rke2 version v1.36.0+rke2r1 (wrong)\n"), "binary-version-drift"),
        (lambda obs: obs["platform"].update(major=9), "unsupported-node-platform"),
        (lambda obs: obs["platform"].update(arch="aarch64"), "unsupported-node-platform"),
        (lambda obs: obs["service"].update(ActiveState="inactive"), "node-service-unhealthy"),
        (lambda obs: obs["service"].update(DropInPaths="/etc/systemd/system/override.conf"), "node-service-unhealthy"),
        (lambda obs: obs.update(executable_matches_installed=False), "running-executable-drift"),
        (lambda obs: obs.update(rke2_environment=["RKE2_CNI=cilium"]), "process-environment-override"),
        (lambda obs: obs.update(config=obs["config"] + "cluster-cidr: 10.44.0.0/16\n"), "native-network-inventory-drift"),
        (lambda obs: obs.update(cni_files=["10-calico.conflist", "05-cilium.conflist"]), "competing-local-cni"),
        (lambda obs: obs["cni_config"]["plugins"][0]["ipam"].update(type="host-local"), "unsupported-local-ipam"),
    ]
    for change, reason in changes:
        bad = copy.deepcopy(evidence)
        change(bad[1][host])
        with pytest.raises(validation.Invalid, match="^" + reason + "$"):
            observe(validation, bad, host)


def test_chart_matrix_authenticates_content_source_ownership_and_native_job(validation, evidence, monkeypatch):
    changes = [
        (lambda obs: object_from(obs, "HelmChart", "rke2-calico")["metadata"]["annotations"].update({"objectset.rio.cattle.io/owner-name": "foreign"}), "foreign-addon-object"),
        (lambda obs: object_from(obs, "Addon", "rke2-calico")["spec"].update(source="/foreign.yaml"), "foreign-calico-addon-source"),
        (lambda obs: object_from(obs, "Job", "helm-install-rke2-calico")["metadata"]["ownerReferences"][0].update(uid="replaced"), "foreign-calico-install-job"),
        (lambda obs: object_from(obs, "Job", "helm-install-rke2-calico")["metadata"]["ownerReferences"][0].update(controller=True), "foreign-calico-install-job"),
        (lambda obs: object_from(obs, "Job", "helm-install-rke2-calico")["status"].update(active=1), "calico-install-job-incomplete"),
        (lambda obs: object_from(obs, "HelmChart", "rke2-calico")["status"].update(conditions=[{"type": "Failed", "status": "True"}]), "calico-helm-transition"),
        (lambda obs: object_from(obs, "HelmChart", "rke2-calico")["spec"].update(timeout="301s"), "calico-chart-spec-drift"),
        (lambda obs: object_from(obs, "HelmChart", "rke2-calico")["spec"].update(createNamespace=0), "calico-chart-spec-drift"),
        (lambda obs: chart_change(obs, "rke2-calico", lambda chart: chart["spec"].update(repo="https://foreign.example.test")), "calico-chart-spec-drift"),
        (lambda obs: chart_change(obs, "rke2-calico", lambda chart: chart["spec"]["set"].update({"global.clusterCIDRv6": "fd00::/56"})), "calico-chart-network-drift"),
        (lambda obs: chart_change(obs, "rke2-calico", lambda chart: chart["spec"].update(chartContent="Y3Jk")), "calico-chart-archive-drift"),
        (lambda obs: chart_change(obs, "rke2-calico", lambda chart: chart["spec"].update(chartContent="Zh==")), "calico-chart-archive-drift"),
        (lambda obs: chart_change(obs, "rke2-calico", lambda chart: chart["spec"].update(chartContent=[])), "invalid-calico-chart-content"),
    ]
    for change, reason in changes:
        bad = copy.deepcopy(evidence)
        change(bad[1][SERVERS[-1]])
        with pytest.raises(validation.Invalid, match="^" + reason + "$"):
            observe(validation, bad)
    # A pinned version string cannot authenticate different archive bytes.
    monkeypatch.setattr(validation, "CHARTS", RELEASE_DIGESTS)
    with pytest.raises(validation.Invalid, match="calico-chart-archive-drift"):
        observe(validation, evidence)


@pytest.mark.parametrize("chart_name", ["rke2-calico", "rke2-calico-crd"])
def test_job_ownership_requires_single_exact_native_helmchart_reference(validation, evidence, chart_name):
    job_name = "helm-install-" + chart_name
    reference = copy.deepcopy(object_from(evidence[1][SERVERS[-1]], "Job", job_name)["metadata"]["ownerReferences"][0])
    assert reference["controller"] is False and reference["blockOwnerDeletion"] is False
    assert observe(validation, evidence)["observed"] is True
    malformed = [None, False, {}, TOKEN, [], [None], [[]], [False], [TOKEN], [{}],
                 [reference, reference], [reference, dict(reference, uid=TOKEN)],
                 [dict(reference, uid=TOKEN), reference], [dict(reference, unexpected=TOKEN)]]
    for key in reference:
        malformed.append([{field: value for field, value in reference.items() if field != key}])
    for key in ("apiVersion", "kind", "name", "uid"):
        for value in (TOKEN, "", None, False, 0, [], {}):
            malformed.append([dict(reference, **{key: value})])
    for key in ("controller", "blockOwnerDeletion"):
        for value in (True, 0, 1, 0.0, "false", "true", None, [], {}):
            malformed.append([dict(reference, **{key: value})])
    for references in malformed:
        bad = copy.deepcopy(evidence)
        object_from(bad[1][SERVERS[-1]], "Job", job_name)["metadata"]["ownerReferences"] = references
        with pytest.raises(validation.Invalid, match="^foreign-calico-install-job$") as error:
            observe(validation, bad)
        assert_sanitized(str(error.value))
    bad = copy.deepcopy(evidence)
    object_from(bad[1][SERVERS[-1]], "Job", job_name)["metadata"].pop("ownerReferences")
    with pytest.raises(validation.Invalid, match="^foreign-calico-install-job$"):
        observe(validation, bad)


def test_coherent_competing_cilium_artifacts_require_review_without_authorization(validation, evidence):
    chart = ingress.owned(resource("HelmChart", "rke2-cilium", {"chart": "https://example.test/cilium.tgz"}, "kube-system"), "rke2-cilium")
    addon = resource("Addon", "rke2-cilium", {"source": ingress.v.BASE + "rke2-cilium.yaml"}, "kube-system")
    crd = resource("CustomResourceDefinition", "ciliumnodes.cilium.io", {
        "group": "cilium.io", "names": {"kind": "CiliumNode", "plural": "ciliumnodes"}, "scope": "Cluster",
        "versions": [{"name": "v2", "served": True, "storage": True}],
    })
    workload = resource("DaemonSet", "cilium", {"template": {"spec": {"hostNetwork": True, "containers": [
        {"name": "cilium-agent", "image": "example.test/cilium:synthetic"},
    ]}}}, "kube-system")
    for objects, manifests in (([chart, addon], {}), ([], {"rke2-cilium.yaml": yaml.safe_dump(chart)}),
                               ([crd], {}), ([workload], {})):
        changed = copy.deepcopy(evidence)
        for host in SERVERS:
            changed[1][host]["cluster"]["objects"].extend(copy.deepcopy(objects))
            changed[1][host]["manifests"].update(manifests)
        before = copy.deepcopy(changed)
        report = assess(validation, changed)
        assert report["observations_complete"] is True
        assert report["status"] == "blocked" and report["migration_authorized"] is False
        assert report["blockers"] == ["competing-cni-artifacts-require-review"]
        assert_sanitized(report)
        assert changed == before


def test_all_crds_are_required_with_native_helm_owner_scope_and_version(validation, evidence):
    for name in CRDS:
        bad = copy.deepcopy(evidence)
        bad[1][SERVERS[-1]]["cluster"]["custom_resources"].pop(name)
        with pytest.raises(validation.Invalid, match="unqualified-calico-api-set"):
            observe(validation, bad)
    for change, reason in (
        (lambda obj: obj["metadata"]["annotations"].update({"meta.helm.sh/release-namespace": "calico-system"}), "foreign-release-object"),
        (lambda obj: obj["spec"].update(scope="Namespaced"), "calico-crd-contract-drift"),
        (lambda obj: obj["spec"]["versions"][0].update(name="v1beta1"), "calico-crd-contract-drift"),
        (lambda obj: obj["spec"]["versions"][0].update(served=False), "calico-crd-contract-drift"),
    ):
        bad = copy.deepcopy(evidence)
        change(object_from(bad[1][SERVERS[-1]], "CustomResourceDefinition", "ippools." + CALICO))
        with pytest.raises(validation.Invalid, match=reason):
            observe(validation, bad)
    evidence[1][SERVERS[-1]]["cluster"]["api_groups"].append("projectcalico.org")
    with pytest.raises(validation.Invalid, match="unqualified-calico-api-set"):
        observe(validation, evidence)


def test_controller_health_owner_version_and_reconciliation_matrix(validation, evidence):
    changes = [
        (lambda obs: custom_list(obs, "Installation")[0]["status"].update(calicoVersion="v3.31.0"), "calico-version-drift"),
        (lambda obs: custom_list(obs, "Installation")[0]["status"]["conditions"][0].update(status="False"), "calico-operator-not-ready"),
        (lambda obs: custom_list(obs, "Installation")[0]["status"]["conditions"][0].update(observedGeneration=0), "calico-operator-status-stale"),
        (lambda obs: custom_list(obs, "Installation")[0]["status"]["conditions"][0].update(observedGeneration=True), "calico-operator-status-stale"),
        (lambda obs: custom_list(obs, "TigeraStatus")[0]["status"]["conditions"][2].update(status="True"), "calico-operator-not-ready"),
        (lambda obs: custom_list(obs, "TigeraStatus")[0]["status"].update(conditions=[]), "calico-operator-not-ready"),
        (lambda obs: object_from(obs, "Deployment", "tigera-operator")["metadata"]["annotations"].update({"meta.helm.sh/release-name": "other"}), "foreign-release-object"),
        (lambda obs: object_from(obs, "Deployment", "calico-typha")["metadata"]["ownerReferences"][0].update(uid="other"), "foreign-calico-workload"),
        (lambda obs: object_from(obs, "Deployment", "calico-typha")["metadata"]["ownerReferences"][0].update(controller=False), "foreign-calico-workload"),
        (lambda obs: object_from(obs, "DaemonSet", "calico-node")["spec"]["template"]["spec"]["containers"][0].update(image="rancher/mirrored-calico-node:v3.31.0"), "calico-workload-image-drift"),
    ]
    for kind, name in (("Deployment", "tigera-operator"), ("Deployment", "calico-typha"),
                       ("Deployment", "calico-kube-controllers"), ("DaemonSet", "calico-node")):
        for field, value, reason in (("observedGeneration", 0, "calico-rollout-stale"),
                                     ("numberReady" if kind == "DaemonSet" else "readyReplicas", 0,
                                      "calico-daemonset-unhealthy" if kind == "DaemonSet" else "calico-deployment-unhealthy")):
            bad = copy.deepcopy(evidence)
            object_from(bad[1][SERVERS[-1]], kind, name)["status"][field] = value
            with pytest.raises(validation.Invalid, match=reason):
                observe(validation, bad)
    for change, reason in changes:
        bad = copy.deepcopy(evidence)
        change(bad[1][SERVERS[-1]])
        with pytest.raises(validation.Invalid, match=reason):
            observe(validation, bad)


def test_addressing_rejects_mismatched_pools_nodes_services_and_allocations(validation, evidence):
    changes = [
        (lambda obs: custom_list(obs, "IPPool")[0]["spec"].update(cidr="10.44.0.0/16"), "unsupported-calico-pool"),
        (lambda obs: custom_list(obs, "IPPool")[0]["spec"].update(cidr="fd00::/56"), "unsupported-calico-pool"),
        (lambda obs: custom_list(obs, "IPPool")[0]["spec"].update(ipipMode="Always"), "unsupported-calico-pool"),
        (lambda obs: custom_list(obs, "IPAMConfig")[0]["spec"].update(strictAffinity=False), "unsupported-calico-ipam"),
        (lambda obs: custom_list(obs, "Installation")[0]["status"]["computed"]["calicoNetwork"].update(linuxDataplane="BPF"), "unsupported-calico-network-profile"),
        (lambda obs: object_from(obs, "Node", "server3")["spec"].update(podCIDRs=["10.42.2.0/24", "fd00::/64"]), "invalid-node-podcidrs"),
        (lambda obs: object_from(obs, "Node", "server3")["spec"].update(podCIDR="10.42.0.0/24", podCIDRs=["10.42.0.0/24"]), "invalid-node-podcidrs"),
        (lambda obs: object_from(obs, "Node", "server3")["spec"].update(podCIDR="10.44.0.0/24", podCIDRs=["10.44.0.0/24"]), "invalid-node-podcidrs"),
        (lambda obs: custom_list(obs, "IPAMBlock")[0]["spec"].update(affinity="host:foreign"), "invalid-calico-ipam-block"),
        (lambda obs: custom_list(obs, "IPAMBlock")[0]["spec"].update(cidr="10.42.1.0/26"), "invalid-calico-ipam-block"),
        (lambda obs: custom_list(obs, "IPAMBlock").clear(), "missing-calico-ipam-blocks"),
        (lambda obs: object_from(obs, "ServiceCIDR", "kubernetes")["spec"].update(cidrs=["10.44.0.0/16"]), "servicecidr-api-drift"),
        (lambda obs: object_from(obs, "Service", "kubernetes")["spec"].update(clusterIP="10.44.0.1", clusterIPs=["10.44.0.1"]), "service-ip-outside-range"),
        (lambda obs: object_from(obs, "Pod", "application-server1")["status"].update(podIP="10.44.0.10", podIPs=[{"ip": "10.44.0.10"}]), "pod-ip-outside-cluster-range"),
        (lambda obs: object_from(obs, "Pod", "application-server1")["status"].update(podIP="10.42.99.10", podIPs=[{"ip": "10.42.99.10"}]), "pod-ip-outside-calico-allocation"),
    ]
    for change, reason in changes:
        bad = copy.deepcopy(evidence)
        change(bad[1][SERVERS[-1]])
        with pytest.raises(validation.Invalid, match=reason):
            observe(validation, bad)


def test_running_pod_and_ordinary_service_require_complete_address_evidence(validation, evidence):
    for kind, name, field, change, reason in (
        ("Pod", "application-server1", "status", lambda value: value.pop("podIPs"), "incomplete-pod-addresses"),
        ("Pod", "application-server1", "status", lambda value: value.update(podIPs=[]), "incomplete-pod-addresses"),
        ("Pod", "application-server1", "status", lambda value: value.update(podIP="10.42.0.11"), "incomplete-pod-addresses"),
        ("Pod", "application-server1", "spec", lambda value: value.pop("nodeName"), "incomplete-pod-addresses"),
        ("Pod", "application-server1", "spec", lambda value: value.update(nodeName="foreign"), "incomplete-pod-addresses"),
        ("Service", "kubernetes", "spec", lambda value: value.pop("clusterIPs"), "incomplete-service-addresses"),
        ("Service", "kubernetes", "spec", lambda value: value.update(clusterIPs=[]), "incomplete-service-addresses"),
        ("Service", "kubernetes", "spec", lambda value: value.update(clusterIP="10.43.0.2"), "incomplete-service-addresses"),
    ):
        bad = copy.deepcopy(evidence)
        change(object_from(bad[1][SERVERS[-1]], kind, name)[field])
        with pytest.raises(validation.Invalid, match="^" + reason + "$"):
            observe(validation, bad)
    # Native exceptions have no assigned service/Pod address; they must not be
    # mistaken for incomplete Running Pod or ordinary ClusterIP observations.
    for host in SERVERS:
        evidence[1][host]["cluster"]["objects"].extend([
            resource("Service", "external", {"type": "ExternalName", "externalName": "service.example.test"}, "default"),
            resource("Service", "headless", {"clusterIP": "None", "clusterIPs": ["None"]}, "default"),
            resource("Pod", "pending", {"containers": [{"name": "app", "image": "example.test/application:1"}]},
                     "default", status={"phase": "Pending"}),
        ])
    report = assess(validation, evidence)
    assert report["status"] == "observed" and report["observations_complete"] is True
    assert report["migration_authorized"] is False


def test_calico_block_outside_owner_node_podcidr_is_reported_not_prohibited(validation, evidence):
    for host in SERVERS:
        # Calico IPAM allocation is not Kubernetes' node PodCIDR allocator.
        object_from(evidence[1][host], "Node", "server1")["spec"].update(
            podCIDR="10.42.99.0/24", podCIDRs=["10.42.99.0/24"],
        )
    report = assess(validation, evidence)
    assert report["status"] == "observed" and report["migration_authorized"] is False
    assert report["addressing"]["blocks_outside_node_podcidrs"] == 1
    assert report["addressing"]["node_podcidr_prefixes"] == [24]
    assert report["addressing"]["calico_block_prefix"] == 26


def test_policy_inventory_counts_and_review_blockers_are_sanitized(validation, evidence):
    kinds = ["BGPConfiguration", "BGPFilter", "BGPPeer", "GlobalNetworkPolicy", "GlobalNetworkSet", "HostEndpoint",
             "IPReservation", "NetworkPolicy", "NetworkSet", "StagedGlobalNetworkPolicy", "StagedKubernetesNetworkPolicy",
             "StagedNetworkPolicy", "ClusterNetworkPolicy", "APIServer", "GatewayAPI", "Goldmane", "ImageSet", "Istio",
             "ManagementClusterConnection", "Whisker"]
    add_policies(evidence)
    for host in SERVERS:
        for kind in kinds:
            custom_list(evidence[1][host], kind).append(custom(kind, "private-policy-name", {"private.example.test/policy": POLICY}))
        evidence[1][host]["cluster"]["objects"].append(resource("HelmChartConfig", "rke2-calico", {"valuesContent": POLICY}, "kube-system"))
    report = assess(validation, evidence)
    assert report["status"] == "blocked" and report["observations_complete"] is True
    assert report["migration_authorized"] is False
    assert report["blockers"] == sorted(["calico-helm-customization-requires-review", *["calico-" + kind.lower() + "-requires-review" for kind in kinds]])
    assert all(report["addressing"]["resource_counts"][kind] == 1 for kind in kinds)
    assert report["addressing"]["kubernetes_network_policies"] == 2
    assert report["addressing"]["ipblock_network_policies"] == 1
    assert_sanitized(report)


def test_bgp_configuration_shapes_preserve_review_and_redaction(validation, evidence):
    empty = custom("BGPConfiguration", "default", {})
    omitted = {k: v for k, v in empty.items() if k != "spec"}
    named = custom("BGPConfiguration", "node.private-policy-name", {"prefixAdvertisements": [{"cidr": POLICY}]})
    for objects, diagnostic in (
        ([empty], {"shape": "default-empty-spec"}),
        ([omitted], {"shape": "default-spec-omitted"}),
        ([named], {"shape": "non-default-name"}),
        ([dict(named, spec=BGP_DEFAULT_SPEC)], {"shape": "non-default-name"}),
        ([empty, named], {"shape": "multiple"}),
        ([dict(empty, spec=BGP_DEFAULT_SPEC), dict(named, spec=BGP_DEFAULT_SPEC)], {"shape": "multiple"}),
        ([dict(empty, spec={"nodeToNodeMeshEnabled": False, "serviceClusterIPs": []})],
         {"shape": "default-with-settings", "review_fields": ["nodeToNodeMeshEnabled", "serviceClusterIPs"],
          "other_fields_present": False}),
        ([dict(empty, spec={"programClusterRoutes": "Disabled", "private.example.test/policy": POLICY})],
         {"shape": "default-with-settings", "review_fields": ["programClusterRoutes"], "other_fields_present": True}),
        ([dict(empty, spec={"private.example.test/policy": None})],
         {"shape": "default-with-settings", "review_fields": [], "other_fields_present": True}),
    ):
        for host in SERVERS:
            custom_list(evidence[1][host], "BGPConfiguration")[:] = copy.deepcopy(objects)
        report = assess(validation, evidence)
        if diagnostic["shape"] == "default-with-settings":
            diagnostic["packaged_defaults"] = {"exact_match": False, "differences": [
                "logSeverityScreen", "serviceLoadBalancerAggregation", "extra-spec-fields"]}
        assert report["addressing"]["bgp_configuration"] == diagnostic
        assert report["addressing"]["resource_counts"]["BGPConfiguration"] == len(objects)
        assert report["blockers"] == ["calico-bgpconfiguration-requires-review"]
        assert report["observations_complete"] is True and report["status"] == "blocked"
        assert report["migration_authorized"] is False
        assert_sanitized(report)
        assert_sanitized(observe(validation, evidence))


def test_bgp_packaged_defaults_compare_entire_spec_and_served_schema(validation, evidence):
    for spec, schema_change, differences in (
        (BGP_DEFAULT_SPEC, None, []),
        (dict(reversed(BGP_DEFAULT_SPEC.items())), None, []),
        ({"logSeverityScreen": "Info"}, None, ["serviceLoadBalancerAggregation"]),
        (dict(BGP_DEFAULT_SPEC, logSeverityScreen="info"), None, ["logSeverityScreen"]),
        (dict(BGP_DEFAULT_SPEC, serviceLoadBalancerAggregation="Disabled"), None, ["serviceLoadBalancerAggregation"]),
        (dict(BGP_DEFAULT_SPEC, logSeverityScreen=False, serviceLoadBalancerAggregation=["Enabled"]), None,
         ["logSeverityScreen", "serviceLoadBalancerAggregation"]),
        (dict(BGP_DEFAULT_SPEC, listenPort=1180), None, ["extra-spec-fields"]),
        (dict(BGP_DEFAULT_SPEC, **{"private.example.test/policy": None}), None, ["extra-spec-fields"]),
        (BGP_DEFAULT_SPEC, lambda props: props["logSeverityScreen"].pop("default"), ["served-schema-defaults"]),
        (BGP_DEFAULT_SPEC, lambda props: props["logSeverityScreen"].update(type="integer"), ["served-schema-defaults"]),
        (BGP_DEFAULT_SPEC, lambda props: props["serviceLoadBalancerAggregation"].update(default="Disabled"), ["served-schema-defaults"]),
        (BGP_DEFAULT_SPEC, lambda props: props["nodeMeshPassword"].update(default={}), ["served-schema-defaults"]),
        (dict(BGP_DEFAULT_SPEC, **{"private.example.test/policy": POLICY}),
         lambda props: props.update({"private.example.test/policy": {"type": "string", "default": POLICY}}),
         ["extra-spec-fields", "served-schema-defaults"]),
    ):
        sample = copy.deepcopy(evidence)
        for host in SERVERS:
            obs = sample[1][host]
            custom_list(obs, "BGPConfiguration").append(custom("BGPConfiguration", "default", spec))
            if schema_change:
                version = object_from(obs, "CustomResourceDefinition", BGP_CRD)["spec"]["versions"][0]
                schema_change(version["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"])
        report = assess(validation, sample)
        bgp = report["addressing"]["bgp_configuration"]
        assert bgp["shape"] == "default-with-settings"
        assert bgp["packaged_defaults"] == {"exact_match": not differences, "differences": differences}
        if not differences:
            assert bgp["review_fields"] == ["logSeverityScreen", "serviceLoadBalancerAggregation"]
            assert bgp["other_fields_present"] is False
        assert report["addressing"]["resource_counts"]["BGPConfiguration"] == 1
        assert report["blockers"] == (["calico-bgpconfiguration-requires-review"] if differences else [])
        assert report["status"] == ("blocked" if differences else "observed")
        assert report["observations_complete"] is True and report["migration_authorized"] is False
        assert_sanitized(report)
        assert_sanitized(observe(validation, sample))


def test_exact_bgp_default_preserves_profile_and_other_blockers(validation, evidence):
    for host in SERVERS:
        custom_list(evidence[1][host], "BGPConfiguration").append(custom("BGPConfiguration", "default", BGP_DEFAULT_SPEC))
    for kind, blockers in (
        ("BGPPeer", ["calico-bgpconfiguration-requires-review", "calico-bgppeer-requires-review"]),
        ("BGPFilter", ["calico-bgpconfiguration-requires-review", "calico-bgpfilter-requires-review"]),
        ("HostEndpoint", ["calico-hostendpoint-requires-review"]),
    ):
        sample = copy.deepcopy(evidence)
        for host in SERVERS:
            custom_list(sample[1][host], kind).append(custom(kind, "private-policy-name", {}))
        report = assess(validation, sample)
        assert report["addressing"]["bgp_configuration"]["packaged_defaults"]["exact_match"] is True
        assert report["status"] == "blocked" and report["blockers"] == blockers
        assert report["observations_complete"] is True and report["migration_authorized"] is False
        assert_sanitized(report)
    for change, reason in (
        (lambda obs: custom_list(obs, "Installation")[0]["status"]["computed"]["calicoNetwork"].update(bgp="Enabled"),
         "unsupported-calico-network-profile"),
        (lambda obs: custom_list(obs, "IPPool")[0]["spec"].update(vxlanMode="CrossSubnet"), "unsupported-calico-pool"),
    ):
        sample = copy.deepcopy(evidence)
        change(sample[1][SERVERS[-1]])
        with pytest.raises(validation.Invalid, match="^" + reason + "$"):
            observe(validation, sample)


def test_bgp_packaged_defaults_require_valid_agreeing_schema(validation, evidence):
    for host in SERVERS:
        custom_list(evidence[1][host], "BGPConfiguration").append(custom("BGPConfiguration", "default", BGP_DEFAULT_SPEC))
    version = object_from(evidence[1][SERVERS[-1]], "CustomResourceDefinition", BGP_CRD)["spec"]["versions"][0]
    version["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["logSeverityScreen"]["default"] = "Debug"
    report = assess(validation, evidence)
    assert report["blockers"] == ["network-observation-disagreement"]
    assert report["observations_complete"] is False and report["migration_authorized"] is False and "addressing" not in report
    for schema in ({}, None, {"openAPIV3Schema": {"properties": {"spec": {"properties": {"logSeverityScreen": None}}}}}):
        version["schema"] = schema
        with pytest.raises(validation.Invalid, match="^invalid-calico-bgp-default-schema$"):
            observe(validation, evidence)


def test_bgp_diagnostic_requires_valid_resources_and_full_spec_agreement(validation, evidence):
    for host in SERVERS:
        custom_list(evidence[1][host], "BGPConfiguration").append(custom("BGPConfiguration", "default", {"asNumber": 64512}))
    obj = custom_list(evidence[1][SERVERS[-1]], "BGPConfiguration")[0]
    # Same public field name on every server; its undisclosed value still has to agree.
    obj["spec"]["asNumber"] = 64513
    report = assess(validation, evidence)
    assert report["blockers"] == ["network-observation-disagreement"] and report["status"] == "blocked"
    assert report["observations_complete"] is False and report["migration_authorized"] is False
    assert "addressing" not in report
    for invalid in (None, [], False, ""):
        obj["spec"] = invalid
        with pytest.raises(validation.Invalid, match="^invalid-calico-resource$"):
            observe(validation, evidence)
    obj["spec"] = {}
    original = obj["metadata"]
    for bad_meta in ({"namespace": None}, {"namespace": "default"}, {"uid": True}, {"uid": ""}, {"name": ""}):
        obj["metadata"] = dict(original, **bad_meta)
        with pytest.raises(validation.Invalid, match="^invalid-calico-resource$"):
            observe(validation, evidence)


@pytest.mark.parametrize("host", [SERVERS[-1], HOSTS[-1]])
@pytest.mark.parametrize("failure", ["missing", "failed"])
def test_report_requires_every_server_and_agent_observation(validation, evidence, host, failure):
    cohort, _ = scope(validation, evidence)
    observations = {host: observe(validation, evidence, host) for host in HOSTS}
    if failure == "missing":
        observations.pop(host)
    else:
        observations[host] = {"observed": False, "reason": "node-observation-unavailable"}
    report = validation.report(observations, cohort)
    assert report["status"] == "blocked" and report["observations_complete"] is False
    assert report["migration_authorized"] is False
    assert report["blockers"] == ["incomplete-cohort-observations" if failure == "missing" else "node-observation-unavailable"]


def test_cluster_agreement_rejects_partial_records_health_quorum_and_spec_drift(validation, evidence):
    complete_records(evidence)
    changes = [
        (lambda obs: obs.update(record=None), "partial-ingress-record-cohort"),
        (lambda obs: obs.update(api_ready=False), "server-unhealthy"),
        (lambda obs: obs["cluster"]["etcd"][0]["Status"]["header"].update(member_id=1), "etcd-local-identity-drift"),
        (lambda obs: obs["cluster"]["etcd"][0]["Status"]["header"].update(cluster_id=11), "quorum-unverified"),
        (lambda obs: obs["cluster"]["etcd"][0]["Status"].update(leader=2), "quorum-unverified"),
        (lambda obs: obs["cluster"]["members"]["members"][0].update(isLearner=True), "unexpected-etcd-membership"),
        (lambda obs: obs["cluster"]["members"]["members"][0].update(peerURLs=["https://192.0.2.99:2380"]), "unexpected-etcd-membership"),
        (lambda obs: object_from(obs, "Node", "agent1")["status"]["conditions"][0].update(status="False"), "node-not-ready"),
        (lambda obs: object_from(obs, "Namespace", "kube-system")["metadata"].update(uid="different-cluster"), "api-cluster-identity-drift"),
        (lambda obs: custom_list(obs, "FelixConfiguration")[0]["spec"].update(healthPort=9098), "network-observation-disagreement"),
    ]
    for change, reason in changes:
        bad = copy.deepcopy(evidence)
        change(bad[1][SERVERS[-1]])
        report = assess(validation, bad)
        assert report["status"] == "blocked" and report["observations_complete"] is False
        assert report["migration_authorized"] is False
        assert report["blockers"] == [reason]
    for update in ({"stage": "restarting"}, {"host": "foreign"}, {"cohort": []}):
        bad = copy.deepcopy(evidence)
        bad[1][SERVERS[-1]]["record"].update(update)
        with pytest.raises(validation.Invalid, match="unfinished-or-foreign-ingress-record"):
            observe(validation, bad)


@pytest.fixture
def action(evidence, monkeypatch):
    from ansible.parsing.dataloader import DataLoader
    from ansible.playbook.play_context import PlayContext
    from ansible.playbook.task import Task
    from ansible.plugins.connection.local import Connection
    from ansible.template import Templar

    plugin = load("cilium_action", ROOT / "plugins/action/platform_rke2_cilium_preflight.py")
    monkeypatch.setattr(plugin.validation, "CHARTS", dict(SYNTHETIC_DIGESTS))
    loader, context, task = DataLoader(), PlayContext(), Task()
    task.args = {"phase": "observe"}
    instance = plugin.ActionModule(task, Connection(context, None), context, loader, Templar(loader=loader), None)
    variables = {"groups": GROUPS, "hostvars": evidence[0], "ansible_limit": "rke2_cluster",
                 "ansible_play_hosts_all": HOSTS, "rke2_cilium_defaults": {"rke2_cni": "calico"}, "inventory_hostname": HOSTS[-1]}
    return instance, variables


@pytest.fixture
def generated_probe(action, target, monkeypatch):
    """Execute the entire shipped wrapper, relocating only its native I/O."""
    instance, variables = action
    raw_results, faults = [], {}

    def load_source(source, namespace):
        if faults.get("load") == namespace["__name__"]:
            raise RuntimeError(TOKEN + POLICY)
        exec(source, namespace)
        if namespace["__name__"] == "native":
            def native_call(*args, **kwargs):
                try:
                    return target.io.call(*args, **kwargs)
                except target.io.Rejected as error:
                    raise namespace["Rejected"](*error.args) from None

            namespace.update(os=target.native_os, call=native_call, open=target.io.open)
        elif namespace["__name__"] == "preflight":
            namespace["os"] = target.native_os
        else:
            pytest.fail("unexpected embedded module")

    def execute(module_name, module_args, task_vars):
        assert module_name == "ansible.legacy.command"
        assert module_args["argv"][:2] == ["/usr/bin/python3", "-c"]
        stdout, stderr, rc = streams.StringIO(), streams.StringIO(), 0
        with monkeypatch.context() as patch, redirect_stdout(stdout), redirect_stderr(stderr):
            patch.setattr(sys, "stdin", streams.StringIO(faults.get("stdin", module_args["stdin"])))
            try:
                exec(compile(module_args["argv"][2], "<generated-probe>", "exec"), {"exec": load_source})
            except SystemExit as error:
                rc = error.code if type(error.code) is int else 1
                if isinstance(error.code, str):
                    stderr.write(error.code)
        raw = {"rc": rc, "failed": rc != 0, "stdout": stdout.getvalue(), "stderr": stderr.getvalue()}
        raw_results.append(raw)
        return raw

    monkeypatch.setattr(instance, "_execute_module", execute)
    return instance, variables, target, raw_results, faults


@pytest.mark.parametrize("role", ["server", "agent"])
def test_generated_probe_executes_native_layout_and_preserves_success(generated_probe, role):
    instance, variables, target, raw_results, _ = generated_probe
    before = snapshot(target.root)
    expected = target.observe(role)
    assert instance.probe({"role": role, "node": "server1"}, variables) == expected
    assert raw_results[-1]["rc"] == 0 and raw_results[-1]["stderr"] == ""
    assert snapshot(target.root) == before


@pytest.mark.parametrize("fault,stage,reason", [
    ("load-native", "source-load", "inspection-failed"),
    ("load-preflight", "source-load", "inspection-failed"),
    ("malformed-stdin", "request", "inspection-failed"),
    ("invalid-request", "request", "invalid-observation-request"),
    ("native-rejected", "native-inspection", "unsafe-file"),
    ("native-unexpected", "native-inspection", "inspection-failed"),
    ("native-unlisted", "native-inspection", "inspection-failed"),
    ("unsafe-platform", "platform", "unsafe-file"),
    ("missing-cni", "cni", "missing-cni-directory"),
    ("unsafe-cni", "cni", "unsafe-cni-file"),
    ("invalid-cni-json", "cni", "inspection-failed"),
    ("failed-api", "api-node", "native-command-failed"),
    ("failed-etcd", "etcd-status", "native-timeout"),
])
def test_generated_probe_reports_only_allowlisted_stage_and_reason(generated_probe, monkeypatch, fault, stage, reason):
    instance, variables, target, raw_results, faults = generated_probe
    instance._task.check_mode = True
    variables["inventory_hostname"] = SERVERS[0]
    if fault.startswith("load-"):
        faults["load"] = fault.removeprefix("load-")
    elif fault in ("malformed-stdin", "invalid-request"):
        faults["stdin"] = TOKEN if fault == "malformed-stdin" else "{}"
    elif fault.startswith("native-"):
        def failed_native(*args, **kwargs):
            if fault == "native-unexpected":
                raise RuntimeError(TOKEN + POLICY)
            raise target.io.Rejected(TOKEN + POLICY)

        if fault == "native-rejected":
            target.location("/etc/rancher/rke2/config.yaml").chmod(0o666)
        else:
            monkeypatch.setattr(target.io, "call", failed_native)
    elif fault == "unsafe-platform":
        target.location("/usr/lib/os-release").chmod(0o666)
    elif fault == "missing-cni":
        target.location("/etc/cni/net.d").rename(target.location("/etc/cni/retained"))
    elif fault == "unsafe-cni":
        target.location("/etc/cni/net.d/10-calico.conflist").chmod(0o666)
    elif fault == "invalid-cni-json":
        target.write("/etc/cni/net.d/10-calico.conflist", TOKEN + POLICY)
    else:
        def failed_command(argv, **kwargs):
            if (fault == "failed-api" and argv[-1] == "--raw=/api/v1/nodes?limit=500"
                    or fault == "failed-etcd" and argv[-3:] == ["endpoint", "status", "--write-out=json"]):
                raise target.io.Rejected(reason)
            return target.call(argv, **kwargs)
        monkeypatch.setattr(target.io, "call", failed_command)
    before = snapshot(target.root)
    result = instance.run(task_vars=variables)
    assert result["observed"] is False and result["changed"] is False
    assert result["reason"] == "node-observation-" + stage + "-" + reason
    assert instance._task.check_mode is True
    assert raw_results[-1]["rc"] == 1 and raw_results[-1]["stderr"] == ""
    assert json.loads(raw_results[-1]["stdout"]) == {"stage": stage, "error": reason}
    assert_sanitized(raw_results)
    assert_sanitized(result)
    assert snapshot(target.root) == before


@pytest.mark.parametrize("check", [False, True])
def test_action_keeps_fixed_readonly_transport_and_restores_check_mode(action, evidence, monkeypatch, check):
    from ansible.errors import AnsibleError

    instance, variables = action
    calls = []
    instance._task.check_mode = check

    def execute(module_name, module_args, task_vars):
        assert instance._task.check_mode is False
        assert module_name == "ansible.legacy.command" and task_vars is variables
        assert set(module_args) == {"argv", "stdin", "stdin_add_newline", "expand_argument_vars"}
        assert module_args["argv"][:2] == ["/usr/bin/python3", "-c"] and len(module_args["argv"]) == 3
        embedded = [ast.literal_eval(node.args[0]) for node in ast.walk(ast.parse(module_args["argv"][2]))
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "exec"]
        assert embedded == [(ROOT / "roles/rke2/files" / name).read_text()
                            for name in ("ingress_none_target.py", "cilium_preflight.py")]
        assert module_args["stdin"] == json.dumps({"role": "agent", "node": "agent1"})
        assert module_args["stdin_add_newline"] is False and module_args["expand_argument_vars"] is False
        calls.append(module_args)
        return {"rc": 0, "stdout": json.dumps(evidence[1][HOSTS[-1]])}

    monkeypatch.setattr(instance, "_execute_module", execute)
    result = instance.run(task_vars=variables)
    assert result["observed"] is True and result["changed"] is False and len(calls) == 1
    assert instance._task.check_mode is check
    assert_sanitized(result)
    for raw, reason in (({"failed": True, "rc": 1, "stdout": TOKEN, "stderr": POLICY}, "node-observation-unavailable"),
                        ({"rc": 0, "stdout": TOKEN}, "malformed-or-unavailable-preflight-evidence")):
        monkeypatch.setattr(instance, "_execute_module", lambda **kwargs: raw)
        result = instance.run(task_vars=variables)
        assert result["changed"] is False and result["observed"] is False and result["reason"] == reason
        assert instance._task.check_mode is check
        assert_sanitized(result)

    def unavailable(**kwargs):
        assert instance._task.check_mode is False
        raise AnsibleError(TOKEN + POLICY)

    monkeypatch.setattr(instance, "_execute_module", unavailable)
    result = instance.run(task_vars=variables)
    assert result["observed"] is False and result["changed"] is False
    assert result["reason"] == "malformed-or-unavailable-preflight-evidence"
    assert instance._task.check_mode is check
    assert_sanitized(result)


def test_action_accepts_only_bounded_exact_failure_envelopes(action, monkeypatch):
    instance, variables = action
    instance._task.check_mode = True
    diagnostic = {"stage": "cni", "error": "missing-cni-directory"}
    valid = json.dumps(diagnostic)
    reason = "node-observation-cni-missing-cni-directory"
    cases = [(1, valid, reason), (1, valid + " " * 1024, "node-observation-unavailable")]
    cases += [(1, json.dumps(value), "node-observation-unavailable") for value in (
        None, [], {}, {"error": "missing-cni-directory"}, {**diagnostic, "stage": TOKEN},
        {**diagnostic, "error": POLICY}, {**diagnostic, "stderr": WORKLOAD},
        {**diagnostic, "stage": []}, {**diagnostic, "error": {}},
    )]
    cases += [(rc, valid, "node-observation-unavailable") for rc in (None, True, "1", 2, -1)]
    cases += [(1, TOKEN + valid, "node-observation-unavailable"),
              (0, valid, "malformed-or-unavailable-preflight-evidence")]
    for rc, stdout, expected in cases:
        monkeypatch.setattr(instance, "_execute_module", lambda **kwargs: {
            "rc": rc, "failed": rc != 0, "stdout": stdout, "stderr": TOKEN + POLICY + WORKLOAD,
        })
        result = instance.run(task_vars=variables)
        assert result["reason"] == expected
        assert result["observed"] is False and result["changed"] is False
        assert instance._task.check_mode is True
        assert_sanitized(result)


def test_action_scope_and_phase_matrix_never_reaches_transport(action, monkeypatch):
    instance, variables = action

    def forbidden(**kwargs):
        pytest.fail("invalid scope or controller-only phase attempted target I/O")

    monkeypatch.setattr(instance, "_execute_module", forbidden)
    for args in ({"phase": "apply"}, {"phase": "observe", "path": TOKEN}, {}, {"phase": False}):
        instance._task.args = args
        result = instance.run(task_vars=variables)
        assert result["observed"] is False and result["reason"] == "invalid-preflight-phase"
        assert_sanitized(result)
    instance._task.args = {"phase": "scope"}
    assert instance.run(task_vars=variables)["observed"] is True
    for update in ({"ansible_limit": "server1"}, {"ansible_limit": ",".join(HOSTS)},
                   {"ansible_play_hosts_all": SERVERS}, {"ansible_play_hosts_all": HOSTS + ["foreign"]}):
        result = instance.run(task_vars=dict(variables, **update))
        assert result["observed"] is False and result["changed"] is False
        assert result["reason"] in ("literal-cluster-limit-required", "incomplete-cluster-selection")
    instance._task.args = {"phase": "report"}
    result = instance.run(task_vars=variables)
    assert result["observed"] is True and result["changed"] is False
    assert result["report"]["observations_complete"] is False and result["report"]["migration_authorized"] is False


# Keep the production module's __file__ for probe source resolution and replace
# only the two chart digest constants. Capture its sanitized return before
# Ansible censors no_log callback results; leave the returned object untouched.
ACTION_WRAPPER = '''import importlib.util, json, os
spec = importlib.util.spec_from_file_location("shipped_cilium_action", SOURCE)
production = importlib.util.module_from_spec(spec)
spec.loader.exec_module(production)
production.validation.CHARTS = DIGESTS
class ActionModule(production.ActionModule):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        event = {"type": "action-result", "host": task_vars["inventory_hostname"],
                 "phase": self._task.args["phase"], "result": result}
        with open(os.environ["CILIUM_TEST_EVENTS"], "a") as stream:
            stream.write(json.dumps(event) + "\\n")
        return result
'''

# A command-module transport double, not a replacement action or task chain.
# CNI/ingress inspectors run with real protected files and real validators;
# only the fixed systemctl reads are synthesized. The separately tested Calico
# collector is represented by coherent snapshots after exact argv/stdin checks.
COMMAND_DOUBLE = r'''
import json, os, pathlib, types
from ansible.module_utils.basic import AnsibleModule
ROOT = pathlib.Path(REPO_LITERAL)
CASE = pathlib.Path(CASE_LITERAL)
module = AnsibleModule(argument_spec={
    "argv": {"type": "list", "elements": "str"}, "stdin": {"type": "str"},
    "stdin_add_newline": {"type": "bool"}, "expand_argument_vars": {"type": "bool"},
    "_raw_params": {"type": "str"}, "_uses_shell": {"type": "bool", "default": False},
}, supports_check_mode=True)
assert not module.check_mode, "the read-only probe must execute also in check mode"
assert not module.params["_uses_shell"] and not module.params["_raw_params"]
host = os.environ["CILIUM_TEST_HOST"]
state = json.loads((CASE / "evidence.json").read_text())
observation = state["observations"][host]
argv = module.params["argv"]
def event(kind):
    with (CASE / "events").open("a") as stream:
        stream.write(json.dumps({"type": "io", "kind": kind, "host": host}) + "\n")
def systemctl(argv, **kwargs):
    assert argv[:3] == ["systemctl", "show", "rke2-server.service"]
    properties = [part.removeprefix("--property=") for part in argv[3:]]
    assert properties in (["LoadState", "ExecStart", "Environment", "EnvironmentFiles"],
                          ["LoadState", "ExecStart", "Environment", "EnvironmentFiles", "PassEnvironment", "NeedDaemonReload"])
    assert kwargs == dict(capture_output=True, text=True, timeout=30) or kwargs == dict(check=True, capture_output=True, text=True, timeout=30)
    info = dict(observation["service"], PassEnvironment="", NeedDaemonReload="no")
    return types.SimpleNamespace(returncode=0, stdout="\n".join(key + "=" + info[key] for key in properties))
def helper(source):
    namespace = {"__name__": "native_guard_transport"}
    exec(compile(source, "<shipped-native-guard>", "exec"), namespace)
    namespace["ROOT"] = CASE / "targets" / host
    namespace["subprocess"] = types.SimpleNamespace(run=systemctl)
    return namespace
try:
    if argv == ["/usr/bin/python3", "-c", COLLECTOR_SOURCE_LITERAL]:
        request = json.loads(module.params["stdin"])
        assert request == {"role": "server" if host.startswith("server") else "agent", "node": host}
        assert module.params["stdin_add_newline"] is False and module.params["expand_argument_vars"] is False
        event("observe")
        if state.get("fail_observation") == host:
            module.exit_json(changed=False, rc=1, stdout=TOKEN_LITERAL, stderr=POLICY_LITERAL)
        if state.get("diagnostic_observation") == host:
            module.exit_json(changed=False, rc=1, stdout=json.dumps({"stage": "cni", "error": "missing-cni-directory"}), stderr=POLICY_LITERAL)
        if state.get("malformed_observation") == host:
            module.exit_json(changed=False, rc=0, stdout=TOKEN_LITERAL, stderr="")
        output = observation
    elif (CASE / "qualify.py").exists() and argv == ["/usr/bin/python3", "-c", (CASE / "qualify.py").read_text()]:
        request, output = json.loads((CASE / (host + ".json")).read_text())
        assert json.loads(module.params["stdin"]) == request
        assert module.params["stdin_add_newline"] is False and module.params["expand_argument_vars"] is False
        if request["role"] == "server":
            native = helper((ROOT / "plugins/module_utils/platform_rke2_ingress.py").read_text())
            assert native["inspect_local"](host) == {"fresh": False, "configs": [observation["config"]]}
        event("qualify")
        module.exit_json(changed=False, rc=0, stdout=json.dumps(output), stderr=TOKEN_LITERAL)
    elif argv == ["/usr/bin/python3", "-c", (ROOT / "plugins/module_utils/platform_rke2_cni.py").read_text()]:
        assert module.params["stdin"] is None and module.params["expand_argument_vars"] is False
        event("cni")
        output = helper(argv[2])["inspect_local"]()
    elif argv[:2] == ["/usr/bin/python3", "-c"]:
        assert argv[2] == (ROOT / "plugins/module_utils/platform_rke2_ingress.py").read_text().rstrip()
        native = helper(argv[2])
        if argv[3:] == ["inspect", host]:
            assert module.params["stdin"] is None
            event("ingress-inspect")
            output = native["inspect_local"](host)
        else:
            assert argv[3:] == ["absence"]
            event("ingress-absence")
            request = json.loads(module.params["stdin"])
            native["assert_absent"](request["documents"], request["settings"])
            output = "Platform ingress controllers and default IngressClass are absent"
    else:
        assert argv[:7] == ["/var/lib/rancher/rke2/bin/kubectl", "--kubeconfig", "/etc/rancher/rke2/rke2.yaml",
                           "--server=https://127.0.0.1:6443", "--cache-dir=/dev/null", "--request-timeout=30s", "get"]
        assert argv[8:] == ["--all-namespaces", "-o=json"] and module.params["stdin"] is None
        kinds = {
            "helmcharts.helm.cattle.io,helmchartconfigs.helm.cattle.io,addons.k3s.cattle.io": {"HelmChart", "HelmChartConfig", "Addon"},
            "daemonsets,deployments,statefulsets,replicasets,pods,jobs,cronjobs,services,serviceaccounts,roles,rolebindings,clusterroles,clusterrolebindings":
                {"DaemonSet", "Deployment", "StatefulSet", "ReplicaSet", "Pod", "Job", "CronJob", "Service", "ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"},
            "ingressclasses.networking.k8s.io": {"IngressClass"},
        }[argv[7]]
        event("ingress-api")
        output = {"apiVersion": "v1", "kind": "List", "metadata": {},
                  "items": [obj for obj in observation["cluster"]["objects"] if obj["kind"] in kinds]}
    module.exit_json(changed=False, rc=0, stdout=json.dumps(output), stderr="")
except ValueError as error:
    module.exit_json(changed=False, rc=1, stdout="", stderr=str(error))
'''

AUDIT_CALLBACK = '''import json, os
from ansible.plugins.callback import CallbackBase
class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "cilium_audit"
    CALLBACK_NEEDS_ENABLED = True
    def record(self, result, failed=False):
        task = result._task
        event = {"type": "task", "name": task.get_name(), "action": task.action,
                 "host": result._host.name, "changed": result._result.get("changed", False),
                 "failed": failed, "role": str(task._role) if task._role else None}
        if task.action == "platform_rke2_cilium_preflight":
            event["phase"] = task.args["phase"]
        with open(os.environ["CILIUM_TEST_EVENTS"], "a") as stream:
            stream.write(json.dumps(event) + "\\n")
    def v2_runner_on_ok(self, result):
        self.record(result)
    def v2_runner_on_failed(self, result, ignore_errors=False):
        self.record(result, True)
'''


def tree_snapshot(root):
    return {str(path.relative_to(root)): (path.stat().st_mode, path.stat().st_mtime_ns, path.stat().st_ctime_ns,
                                         path.read_bytes() if path.is_file() else None)
            for path in root.rglob("*")}


@pytest.fixture
def shipped(evidence, isolated_test_dir, namespace_root_runner):
    root = isolated_test_dir
    for directory in ("plugins/action", "library", "callbacks", "bin", "targets"):
        (root / directory).mkdir(parents=True)
    (root / "plugins/action/platform_rke2_cilium_preflight.py").write_text(ACTION_WRAPPER.replace(
        "SOURCE", repr(str(ROOT / "plugins/action/platform_rke2_cilium_preflight.py"))).replace("DIGESTS", repr(SYNTHETIC_DIGESTS)))
    # Action plugins are controller-only; the target command module's Ansible
    # payload does not contain ansible.plugins. Compute its expected source here.
    builder = load("probe_builder", ROOT / "plugins/action/platform_rke2_cilium_preflight.py")
    (root / "library/command.py").write_text(COMMAND_DOUBLE.replace("REPO_LITERAL", repr(str(ROOT))).replace(
        "CASE_LITERAL", repr(str(root))).replace("TOKEN_LITERAL", repr(TOKEN)).replace("POLICY_LITERAL", repr(POLICY)).replace(
        "COLLECTOR_SOURCE_LITERAL", repr(builder.probe_source())))
    (root / "callbacks/cilium_audit.py").write_text(AUDIT_CALLBACK)

    def run(*, check=False, limit="rke2_cluster", fail_observation=None, malformed_observation=None,
            diagnostic_observation=None, variables=None, via_launcher=False, route=ROUTE, inventory_setup=None):
        inventory = {"all": {"vars": {"ansible_connection": "ssh" if via_launcher else "local", "ansible_become": False}, "children": {"rke2_cluster": {"children": {
            "rke2_servers": {"hosts": {}}, "rke2_agents": {"hosts": {}},
        }}}}}
        hostvars = {h: {**values, **(variables or {}).get(h, {})} for h, values in evidence[0].items()}
        if via_launcher:
            # Shared management address, distinct ports and unchanged Kubernetes node IPs.
            for i, host in enumerate(SERVERS):
                hostvars[host].update(rke2_node_ip=hostvars[host]["ansible_host"], ansible_host="198.51.100.7",
                                      ansible_port=2201 + i)
        for host in hostvars:
            interpreter = root / "bin" / host
            verify_target = f'test "${{CILIUM_SSH_TARGET:-}}" = {shlex.quote(host)} || exit 1\n' if via_launcher else ""
            interpreter.write_text("#!/bin/sh\n" + verify_target + "export CILIUM_TEST_HOST=" + shlex.quote(host)
                                   + "\nexec " + shlex.quote(sys.executable) + ' "$@"\n')
            interpreter.chmod(0o700)
            group = "rke2_servers" if host in SERVERS else "rke2_agents"
            inventory["all"]["children"]["rke2_cluster"]["children"][group]["hosts"][host] = {
                "ansible_python_interpreter": str(interpreter), **hostvars[host],
            }
            observation = evidence[1][host]
            files = {"etc/rancher/rke2/config.yaml": observation["config"], "etc/rancher/rke2/rke2.yaml": "synthetic kubeconfig\n",
                     "usr/bin/rke2": "synthetic binary\n"}
            files.update({"var/lib/rancher/rke2/server/manifests/" + name: text for name, text in observation["manifests"].items()})
            if observation["record"] is not None:
                files[RECORD] = json.dumps(observation["record"])
            for name, content in files.items():
                path = root / "targets" / host / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
                path.chmod(0o600)
        inventory_file = inventory_setup(root, inventory, hostvars) if inventory_setup else root / "inventory.yml"
        inventory_file.write_text(yaml.safe_dump(inventory, sort_keys=False))
        (root / "evidence.json").write_text(json.dumps({"observations": evidence[1], "fail_observation": fail_observation,
                                                     "malformed_observation": malformed_observation,
                                                     "diagnostic_observation": diagnostic_observation}))
        (root / "events").write_text("")
        before = tree_snapshot(root / "targets")
        command = [
            "ansible-playbook", "-i", inventory_file, PLAYBOOK, "--forks", "1", "-vvv", "--diff",
            *(["--limit", limit] if limit is not None else []), *(["--check"] if check else []),
        ]
        if via_launcher:
            home = Path(namespace_root_runner.command_runner.environment["HOME"])
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            # Native Ansible SSH plugin; substitute only the final remote process.
            # All target commands/modules operate on the existing synthetic fixture.
            transport = ci_transport(home, hostvars)
            destinations = {(hostvars[h]["ansible_host"], str(hostvars[h].get("ansible_port", 22))):
                             (h, str(ssh_dir / f"identity-{i}")) for i, h in enumerate(sorted(hostvars))}
            facade = ssh_dir / "job-ssh"
            facade.write_text(f'''#!/usr/bin/env python3
import os, subprocess, sys
options = {{}}
for line in subprocess.check_output(["ssh", "-G", *sys.argv[1:]], text=True, timeout=5).splitlines():
    name, _, value = line.partition(" ")
    options.setdefault(name, []).append(value)
host, key = {destinations!r}[(options["hostname"][0], options["port"][0])]
assert options["identityfile"] == [key]
os.environ["CILIUM_SSH_TARGET"] = host
os.execl("/bin/sh", "sh", "-c", sys.argv[-1])
''')
            facade.chmod(0o700)
            controller = root / "controller.json"
            controller.write_text(json.dumps(transport))
            controller.chmod(0o600)
            command = [ROOT / "scripts/platform-config-operation", route, "--inventory", inventory_file,
                       "--controller-vars", controller]
        result = namespace_root_runner.run(command, environment={
            "ANSIBLE_ACTION_PLUGINS": str(root / "plugins/action") + ":" + str(ROOT / "plugins/action"),
            "ANSIBLE_MODULE_UTILS": str(ROOT / "plugins/module_utils"), "ANSIBLE_LIBRARY": str(root / "library"),
            "ANSIBLE_ROLES_PATH": str(ROOT / "roles"), "ANSIBLE_CALLBACK_PLUGINS": str(root / "callbacks"),
            "ANSIBLE_CALLBACKS_ENABLED": "cilium_audit", "CILIUM_TEST_EVENTS": str(root / "events"),
            **(CI | {"ANSIBLE_FORKS": "1", "ANSIBLE_SSH_PIPELINING": "true"} if via_launcher else {}),
        }, timeout=120)
        events = [json.loads(line) for line in (root / "events").read_text().splitlines()]
        assert tree_snapshot(root / "targets") == before, "read-only preflight changed target bytes or metadata"
        allowed = {"ansible.builtin.include_vars", "ansible.builtin.include_tasks", "ansible.builtin.set_fact",
                   "ansible.builtin.assert", "ansible.builtin.command", "ansible.builtin.debug",
                   "platform_rke2_cni", "platform_rke2_cilium_preflight", "platform_rke2_calico_policy_check"}
        if route == "rke2-cilium-migration-qualify":
            allowed.add("platform_rke2_cilium_qualify")
        assert all(not event["changed"] and event["role"] is None and event["action"] in allowed
                   for event in events if event["type"] == "task"), events
        assert all(event["result"]["changed"] is False for event in events if event["type"] == "action-result"), events
        assert_sanitized(result.stdout + result.stderr)
        assert_sanitized(events)
        return result, events

    return run, evidence


@pytest.mark.parametrize("blocked", [False, True])
def test_gitlab_route_shipped_play_and_callback(shipped, blocked):
    run, _ = shipped
    result, events = run(via_launcher=True, diagnostic_observation=HOSTS[-1] if blocked else None)
    assert_all_host_barrier(events)
    if blocked:
        result.assert_failure()
        assert "node-observation-cni-missing-cni-directory" in result.stdout and "Overall: FAIL" in result.stdout
    else:
        result.assert_success()
        assert "Predecessor status: observed; migration_authorized: false" in result.stdout
        for host in HOSTS:
            assert any(row.split()[0:1] == [host] and row.split()[2:] ==
                       ["cilium-migration-preflight", "PASS", "0", "0", "0", "PASS"]
                       for row in result.stdout.splitlines())


@pytest.mark.parametrize(("spec", "shape", "exact"), [
    ({}, "default-empty-spec", None),
    (BGP_DEFAULT_SPEC, "default-with-settings", True),
    (dict(BGP_DEFAULT_SPEC, listenPort=1180), "default-with-settings", False),
], ids=["empty", "packaged-defaults", "extra-field"])
def test_gitlab_route_accepts_only_exact_packaged_bgp_default(shipped, spec, shape, exact):
    run, evidence = shipped
    for host in SERVERS:
        custom_list(evidence[1][host], "BGPConfiguration").append(custom("BGPConfiguration", "default", spec))
    result, events = run(via_launcher=True)
    assert_all_host_barrier(events)
    assert "shape: " + shape in result.stdout
    if exact:
        result.assert_success()
        assert "Overall: PASS" in result.stdout and "Predecessor status: observed; migration_authorized: false" in result.stdout
        assert "exact_match: true" in result.stdout and "differences: []" in result.stdout
    else:
        result.assert_failure()
        assert "Overall: FAIL" in result.stdout
    for event in phase_events(events, "report"):
        report = event["result"]["report"]
        bgp = report["addressing"]["bgp_configuration"]
        assert bgp.get("packaged_defaults", {}).get("exact_match") is exact
        assert report["blockers"] == ([] if exact else ["calico-bgpconfiguration-requires-review"])
        assert report["observations_complete"] is True and report["migration_authorized"] is False
        assert report["status"] == ("observed" if exact else "blocked")


def phase_events(events, phase):
    return [event for event in events if event["type"] == "action-result" and event["phase"] == phase]


def assert_all_host_barrier(events):
    for phase in ("scope", "observe", "report"):
        assert {event["host"] for event in phase_events(events, phase)} == set(HOSTS)
    assert max(index for index, event in enumerate(events) if event["type"] == "action-result" and event["phase"] == "scope") < next(
        index for index, event in enumerate(events) if event["type"] == "io")
    assert max(index for index, event in enumerate(events) if event["type"] == "action-result" and event["phase"] == "observe") < next(
        index for index, event in enumerate(events) if event["type"] == "action-result" and event["phase"] == "report")
    for kind in ("cni", "ingress-inspect"):
        assert [event["host"] for event in events if event.get("kind") == kind] == SERVERS
    assert len([event for event in events if event.get("kind") == "ingress-api"]) == 3
    assert len([event for event in events if event.get("kind") == "ingress-absence"]) == 1
    assert {event["host"] for event in events if event.get("kind") == "observe"} == set(HOSTS)


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("journal", ["absent", "complete"])
def test_shipped_playbook_runs_guards_and_reports_observations_without_mutation(shipped, check, journal):
    run, evidence = shipped
    if journal == "complete":
        complete_records(evidence)
    add_policies(evidence)
    result, events = run(check=check)
    result.assert_success()
    assert_all_host_barrier(events)
    assert "status: observed" in result.stdout and "migration_authorized: false" in result.stdout
    assert len(re.findall(r"changed=0\s+unreachable=0\s+failed=0", result.stdout)) == len(HOSTS)
    for event in phase_events(events, "report"):
        report = event["result"]["report"]
        assert report["status"] == "observed" and report["observations_complete"] is True
        assert report["migration_authorized"] is False and report["addressing"]["kubernetes_network_policies"] == 2


@pytest.mark.parametrize("check", [False, True])
def test_shipped_scope_refuses_before_any_target_io(shipped, check):
    run, _ = shipped
    for kwargs in ({"limit": "server1"}, {"limit": None}, {"limit": ",".join(HOSTS)},
                   {"variables": {SERVERS[-1]: {"rke2_cni": "cilium"}}},
                   {"variables": {HOSTS[-1]: {"rke2_extra_config": {"cluster-cidr": "fd00::/56"}}}}):
        result, events = run(check=check, **kwargs)
        result.assert_failure()
        assert not any(event["type"] == "io" for event in events)
        assert not phase_events(events, "observe") and not phase_events(events, "report")
        assert "Require the pinned Calico cohort and literal cluster limit" in result.stdout


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("host", [SERVERS[-1], HOSTS[-1]])
def test_shipped_failed_last_node_observation_blocks_whole_cohort(shipped, host, check):
    run, _ = shipped
    result, events = run(check=check, fail_observation=host)
    result.assert_failure()
    assert_all_host_barrier(events)
    failed = [event for event in phase_events(events, "observe") if event["result"]["observed"] is False]
    assert [event["host"] for event in failed] == [host]
    assert failed[0]["result"]["reason"] == "node-observation-unavailable"
    for event in phase_events(events, "report"):
        report = event["result"]["report"]
        assert report["status"] == "blocked" and report["observations_complete"] is False
        assert report["migration_authorized"] is False
        assert report["blockers"] == ["node-observation-unavailable"]


@pytest.mark.parametrize("check", [False, True])
def test_shipped_probe_diagnostic_reaches_sanitized_failed_report(shipped, check):
    run, _ = shipped
    result, events = run(check=check, diagnostic_observation=HOSTS[-1])
    result.assert_failure()
    assert_all_host_barrier(events)
    reason = "node-observation-cni-missing-cni-directory"
    assert reason in result.stdout
    for event in phase_events(events, "report"):
        report = event["result"]["report"]
        assert report["status"] == "blocked" and report["observations_complete"] is False
        assert report["migration_authorized"] is False
        assert report["blockers"] == [reason] and report["unobserved_nodes"] == [HOSTS[-1]]


@pytest.mark.parametrize("guard", ["cni", "ingress-local", "ingress-api"])
def test_shipped_existing_guards_really_reject_before_calico_collection(shipped, guard):
    run, evidence = shipped
    if guard == "cni":
        evidence[1][SERVERS[-1]]["config"] = evidence[1][SERVERS[-1]]["config"].replace('cni: "calico"', 'cni: "cilium"')
        expected = "cni-change-requires-migration"
    elif guard == "ingress-local":
        complete_records(evidence)
        evidence[1][SERVERS[-1]]["record"]["stage"] = "restarting"
        expected = "incomplete ingress migration requires its separate recovery route"
    else:
        evidence[1][SERVERS[0]]["cluster"]["objects"].append(resource("IngressClass", "retained", {"controller": "traefik.io/ingress-controller"}))
        expected = "retained platform ingress resources"
    result, events = run(check=True)
    result.assert_failure()
    assert expected in result.stdout
    assert not phase_events(events, "observe") and not phase_events(events, "report")
    assert not any(event.get("kind") == "observe" for event in events)


@pytest.mark.parametrize("problem", ["partial-journal", "quorum", "spec", "policy", "job-owner", "missing-api", "invalid-json", "invalid-base64"])
def test_shipped_action_and_report_fail_closed_on_late_evidence(shipped, problem):
    run, evidence = shipped
    last = evidence[1][SERVERS[-1]]
    kwargs = {}
    if problem == "partial-journal":
        complete_records(evidence)
        evidence[1][SERVERS[0]]["record"] = None
        reason = "partial-ingress-record-cohort"
    elif problem == "quorum":
        last["cluster"]["etcd"][0]["Status"]["header"]["member_id"] = 1
        reason = "etcd-local-identity-drift"
    elif problem == "spec":
        custom_list(last, "FelixConfiguration")[0]["spec"]["healthPort"] = 9098
        reason = "network-observation-disagreement"
    elif problem == "policy":
        add_policies(evidence)
        for host in SERVERS:
            custom_list(evidence[1][host], "GlobalNetworkPolicy").append(custom("GlobalNetworkPolicy", "private-policy-name", {"selector": POLICY}))
        reason = "calico-globalnetworkpolicy-requires-review"
    elif problem == "job-owner":
        object_from(last, "Job", "helm-install-rke2-calico-crd")["metadata"]["ownerReferences"][0]["uid"] = TOKEN
        reason = "foreign-calico-install-job"
    elif problem == "missing-api":
        last["cluster"].pop("kubernetes_policies")
        reason = "malformed-or-unavailable-preflight-evidence"
    elif problem == "invalid-json":
        kwargs["malformed_observation"] = SERVERS[-1]
        reason = "malformed-or-unavailable-preflight-evidence"
    else:
        chart_change(last, "rke2-calico", lambda chart: chart["spec"].update(chartContent="!" + TOKEN))
        reason = "malformed-or-unavailable-preflight-evidence"
    result, events = run(check=True, **kwargs)
    result.assert_failure()
    assert_all_host_barrier(events)
    for event in phase_events(events, "report"):
        report = event["result"]["report"]
        assert report["status"] == "blocked" and report["migration_authorized"] is False
        assert report["observations_complete"] is (problem == "policy")
        assert report["blockers"] == [reason]
