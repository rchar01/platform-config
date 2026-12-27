"""Ordinary Cilium admission, with synthetic observations only."""

import base64
from copy import deepcopy
import gzip
import io as streams
import json
from pathlib import Path
import struct

import pytest
import yaml

from test_rke2_cilium_preflight_target import load, snapshot, target  # noqa: F401
from test_rke2_ingress import CONFIG, assert_no_mutation, scenario  # noqa: F401


SERVERS = ("server1", "server2", "server3")
AGENTS = ("agent", "agent2", "agent3")
HOSTS = SERVERS + AGENTS
SECRET = "synthetic-guard-value-must-not-appear"
ROOT = Path(__file__).resolve().parents[2]
INTENT = {
    "rke2_cni": "cilium", "rke2_version": "v1.35.5+rke2r2", "platform_ingress_controller": "none",
    "rke2_rpm_el_major": "10",
    "rke2_kube_vip_enabled": True, "rke2_kube_vip_api_vip": "192.0.2.20", "rke2_tls_sans": ["192.0.2.20"],
}
GROUPS = {"rke2_servers": SERVERS, "rke2_agents": AGENTS, "rke2_cluster": HOSTS}
VARS = {host: {**INTENT, "rke2_node_ip": f"192.0.2.{i}"} for i, host in enumerate(HOSTS, 1)}


@pytest.fixture
def profile(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "plugins/module_utils"))
    import platform_rke2_cilium_profile as module

    return module


def resource(kind, name, spec=None, namespace="kube-system", **fields):
    api = {"HelmChart": "helm.cattle.io/v1", "HelmChartConfig": "helm.cattle.io/v1", "Addon": "k3s.cattle.io/v1",
           "Deployment": "apps/v1", "DaemonSet": "apps/v1", "ReplicaSet": "apps/v1", "ServiceCIDR": "networking.k8s.io/v1"}
    return {"apiVersion": api.get(kind, "v1"), "kind": kind, "metadata": {
        "name": name, "namespace": namespace, "uid": kind + "-" + name, "generation": 1,
    }, "spec": spec or {}, **fields}


def owned(obj, parent):
    meta = parent["metadata"]
    obj["metadata"]["ownerReferences"] = [{"apiVersion": parent["apiVersion"], "kind": parent["kind"],
                                           "name": meta["name"], "uid": meta["uid"], "controller": True}]
    return obj


def object_from(obs, kind, name):
    return next(o for o in obs["cluster"]["objects"] if o["kind"] == kind and o["metadata"]["name"] == name)


def release_data(deployed):
    return {"release": base64.b64encode(base64.b64encode(gzip.compress(json.dumps(deployed).encode()))).decode()}


def daemon_status(count):
    return {"observedGeneration": 1, **{k: count for k in (
        "desiredNumberScheduled", "currentNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable")}}


def admitted_pod(template, host):
    spec = dict(deepcopy(template), nodeName=host)
    spec["volumes"].append({"name": "kube-api-access-12345", "projected": {"defaultMode": 420, "sources": [
        {"serviceAccountToken": {"path": "token", "expirationSeconds": 3607}},
        {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
        {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.namespace"}}]}},
    ]}})
    for container in spec["containers"] + spec.get("initContainers", []):
        container["volumeMounts"].append({"name": "kube-api-access-12345", "readOnly": True,
                                          "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"})
    return spec


def host_observation(host, config):
    role = "server" if host in SERVERS else "agent"
    address = VARS[host]["rke2_node_ip"]
    native = {"node-name": host, "node-ip": address, "selinux": True, "token-file": "/etc/rancher/rke2/cluster-token"}
    if role == "server":
        native.update({"cni": "cilium", "ingress-controller": "none", "tls-san": INTENT["rke2_tls_sans"],
                       "advertise-address": address, "write-kubeconfig-mode": "0600"})
    if host != "server1":
        native["server"] = "https://server1:9345"
    return {
        "config": yaml.safe_dump(native), "platform": {"id": "rocky", "major": 10, "arch": "x86_64"},
        "version": "rke2 version " + INTENT["rke2_version"] + " (fixture)", "api_ready": host in SERVERS,
        "service": {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled",
                    "FragmentPath": f"/usr/lib/systemd/system/rke2-{role}.service", "DropInPaths": "", "User": "",
                    "ExecStart": "{ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 " + role + " ; }",
                    "Environment": "", "EnvironmentFiles": ""},
        "env_files": {}, "rke2_environment": ["RKE2_SELINUX=true"], "cmdline": ["rke2 " + role],
        "executable": "/usr/bin/rke2", "executable_matches_installed": True, "handoff": None,
        "cni_files": ["05-cilium.conflist"], "cni_config": {"name": "portmap", "cniVersion": "0.3.1", "plugins": [
            {"type": "cilium-cni", "enable-debug": False, "log-file": "/var/run/cilium/cilium-cni.log"},
            {"type": "portmap", "capabilities": {"portMappings": True}}]},
        "health": {"cilium": {"state": "Ok"}, "kubernetes": {"state": "Ok"}, "kube-proxy-replacement": {"mode": "False"},
                   "routing": {"inter-host-routing-mode": "Tunnel", "tunnel-protocol": "vxlan"}},
        "agent": {"status": {"realized": {"policy-enforcement": "default", "options": {"PolicyAuditMode": "Disabled"}},
                             "ipam-mode": "kubernetes", "daemonConfigurationMap": {
                                 "EnableIPv4": True, "EnableIPv6": False, "IPAM": "kubernetes", "K8sRequireIPv4PodCIDR": True,
                                 "EnablePolicy": "default",
                                 "EnableK8sNetworkPolicy": True, "PolicyCIDRMatchMode": ["nodes"], "PolicyAuditMode": False,
                                 "RoutingMode": "tunnel", "ConfigDir": "/tmp/cilium/config-map", "ConfigFile": ""}}},
        "runtime": {}, "resolved": deepcopy(config),
    }


@pytest.fixture
def installed(profile, monkeypatch):
    """Use a small synthetic chart and render; the separate native test authenticates both real pins."""
    data = profile.canonical()
    hcc = yaml.safe_load(data)
    values = yaml.safe_load(hcc["spec"]["valuesContent"])
    config = {"policy-default-local-cluster": "false", "policy-cidr-match-mode": "nodes", "tunnel-port": "8472"}
    hosts = {host: host_observation(host, config) for host in HOSTS}
    archive = b"synthetic packaged chart"
    monkeypatch.setattr(profile, "ARCHIVE_SHA", profile.sha(archive))
    spec = {"bootstrap": True, "takeOwnership": False, "chartContent": base64.b64encode(archive).decode(), "set": profile.SET}
    packaged = yaml.safe_dump({"kind": "HelmChart", "apiVersion": profile.HELM,
                               "metadata": dict(hcc["metadata"], annotations=profile.ANNOTATIONS), "spec": spec})
    ready = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
    objects = [
        resource("Namespace", "kube-system", namespace=""),
        resource("ServiceCIDR", "kubernetes", {"cidrs": ["10.43.0.0/16"]}, ""),
        resource("Service", "kubernetes", {"clusterIPs": ["10.43.0.1"]}, "default"),
        resource("Service", "rke2-coredns-rke2-coredns", {"clusterIPs": ["10.43.0.10"]}),
        resource("HelmChart", "kube-vip", {"valuesContent": "config: {address: 192.0.2.20}\nenv: {cp_enable: 'true'}"}),
        resource("DaemonSet", "kube-vip", {"template": {"spec": {"containers": [{
            "name": "kube-vip", "image": "kube-vip", "env": [
                {"name": "vip_address", "value": "192.0.2.20"}, {"name": "cp_enable", "value": "true"}],
        }]}}}, status=daemon_status(3)),
    ]
    for kind, name, content in (("HelmChartConfig", profile.PROFILE, data), ("HelmChart", profile.NAME, packaged)):
        addon = resource("Addon", name, {"source": profile.core.BASE + name + ".yaml", "checksum": profile.sha(content)})
        obj = owned(resource(kind, profile.NAME, yaml.safe_load(content)["spec"]), addon)
        if kind == "HelmChart":
            obj["metadata"]["annotations"] = {**profile.ANNOTATIONS, "helmcharts.cattle.io/managed-by": "helm-controller"}
            obj["spec"].update(driver="secret", failurePolicy="reinstall")
            obj["status"] = {"jobName": "helm-install-rke2-cilium"}
        objects.extend([addon, obj])
    for i, host in enumerate(HOSTS):
        cidr = f"10.42.{i}.0/24"
        objects.append(resource("Node", host, {"podCIDR": cidr, "podCIDRs": [cidr]}, "", status={
            "conditions": ready["conditions"], "nodeInfo": {"architecture": "amd64", "kubeletVersion": INTENT["rke2_version"]},
            "addresses": [{"type": "InternalIP", "address": VARS[host]["rke2_node_ip"]}]}))
        objects.append(resource("Pod", "kube-proxy-" + host, {"nodeName": host, "hostNetwork": True,
                                "containers": [{"name": "kube-proxy", "image": "proxy"}]}, status=deepcopy(ready)))
    rendered = [resource("ConfigMap", "cilium-config", data=config)]
    for operator in (False, True):
        kind, name = ("Deployment", "cilium-operator") if operator else ("DaemonSet", "cilium")
        image = (values["operator"] if operator else values)["image"]["override"]
        pod_spec = {"hostNetwork": True, "serviceAccountName": name, "automountServiceAccountToken": True, "volumes": [], "containers": [
            {"name": name if operator else "cilium-agent", "image": image, "volumeMounts": []}]}
        if not operator:
            plugin = values["portmapPlugin"]["image"]
            pod_spec["initContainers"] = [{"name": "install-portmap-cni-plugin", "image": plugin["repository"] + ":" + plugin["tag"],
                                           "volumeMounts": []}]
        workload = resource(kind, name, {"selector": {}, "template": {"spec": pod_spec}}, status=daemon_status(6))
        parent = workload
        if operator:
            workload["spec"]["replicas"] = 2
            workload["status"] = {"observedGeneration": 1, "replicas": 2, "readyReplicas": 2, "updatedReplicas": 2,
                                  "availableReplicas": 2}
            parent = owned(resource("ReplicaSet", "cilium-operator-rs"), workload)
            objects.append(parent)
        rendered.append(workload)
        for i, host in enumerate(HOSTS[:2] if operator else HOSTS):
            pod = owned(resource("Pod", name + "-" + host, admitted_pod(pod_spec, host),
                                 status=deepcopy(ready)), parent)
            for field, status_field in (("containers", "containerStatuses"), ("initContainers", "initContainerStatuses")):
                for container in pod_spec.get(field, []):
                    tag, digest = container["image"].split("@")
                    ref = tag.rsplit(":", 1)[0] + "@" + digest
                    status = {"name": container["name"], "imageID": ref, "state": {"terminated": {"exitCode": 0}}}
                    if field == "containers":
                        cid = profile.sha(name + host)
                        status.update(ready=True, state={"running": {}}, containerID="containerd://" + cid)
                        hosts[host]["runtime"][container["name"]] = [pod["metadata"]["uid"], cid, ref]
                    pod["status"].setdefault(status_field, []).append(status)
            objects.append(pod)
    for obj in deepcopy(rendered):
        obj["metadata"].update(labels={"app.kubernetes.io/managed-by": "Helm"}, annotations={
            "meta.helm.sh/release-name": profile.NAME, "meta.helm.sh/release-namespace": "kube-system"})
        objects.append(obj)
    monkeypatch.setattr(profile, "RENDER_SHA", profile.sha(profile.core.index({"objects": rendered})))
    values["global"] = {"clusterCIDR": "10.42.0.0/16", "clusterCIDRv4": "10.42.0.0/16", "clusterDNS": "10.43.0.10",
                        "clusterDomain": "cluster.local", "serviceCIDR": "10.43.0.0/16", "rke2DataDir": "/var/lib/rancher/rke2",
                        "systemDefaultIngressClass": "none", "prime": {"enabled": False}}
    deployed = {"version": 2, "name": profile.NAME, "namespace": "kube-system", "info": {"status": "deployed"},
                "config": values, "manifest": yaml.safe_dump_all(rendered),
                "chart": {"metadata": {"name": profile.NAME, "version": "1.19.303", "appVersion": "1.19.3"}}}
    storage = "sh.helm.release.v1.rke2-cilium.v2"
    secret = resource("Secret", storage, type="helm.sh/release.v1", data=release_data(deployed))
    secret["metadata"]["labels"] = {"owner": "helm", "name": profile.NAME, "version": "2", "status": "deployed"}
    for host in SERVERS:
        hosts[host].update(manifests={profile.PACKAGED: packaged},
                           cluster=deepcopy({"objects": objects, "releases": [secret], "storage": [storage],
                                             "node_configs": [], "mesh": False}))
    hosts["server1"]["manifests"][profile.SOURCE] = data
    hosts["server1"]["handoff"] = {"schema": 1, "cluster_uid": "Namespace-kube-system", "bootstrap": "server1",
                                    "source_sha256": profile.SOURCE_SHA, "addon_uid": "Addon-rke2-cilium-config",
                                    "helmchartconfig_uid": "HelmChartConfig-rke2-cilium"}
    return hosts


def setup_cluster(scenario):
    _, write, installed, root, _ = scenario
    # Undo the shared ingress fixture's kubectl path relocation for this action.
    # Only replace native transport and the two synthetic chart digests.
    (root / "plugins/action/platform_rke2_cilium_profile.py").write_text(f"""
import importlib.util
import json
from pathlib import Path
from collections import ChainMap

root = Path({str(root)!r})
spec = importlib.util.spec_from_file_location('real_profile', {str(ROOT / 'plugins/action/platform_rke2_cilium_profile.py')!r})
real = importlib.util.module_from_spec(spec)
spec.loader.exec_module(real)
if (root / "digests.json").exists():
    real.profile.ARCHIVE_SHA, real.profile.RENDER_SHA = json.loads((root / "digests.json").read_text())

class ActionModule(real.ActionModule):
    def run(self, tmp=None, task_vars=None):
        variables = dict(task_vars)
        variables["hostvars"] = {{host: ChainMap({{
            "rke2_kubectl": "/var/lib/rancher/rke2/bin/kubectl", "rke2_kubeconfig": "/etc/rancher/rke2/rke2.yaml",
        }}, task_vars["hostvars"][host]) for host in task_vars["groups"]["rke2_cluster"]}}
        return super().run(tmp, variables)

    def _execute_module(self, module_name, module_args, task_vars):
        host = self._task.args["host"]
        assert self._task.no_log and not self._task.check_mode
        assert module_name == "ansible.legacy.command"
        assert module_args["argv"] == ["/usr/bin/python3", "-c", real.probe_source()]
        assert json.loads(module_args["stdin"]) == ("server" if host in task_vars["groups"]["rke2_servers"] else "agent")
        assert self._task.delegate_to == host
        assert self._play_context.private_key_file == "/synthetic/" + host
        log = root / "reads"
        with log.open("a") as stream:
            stream.write(host + "\\n")
        obs = json.loads((root / (host + ".json")).read_text())
        if (root / "fail-final").exists() and host == "server3" and log.read_text().splitlines().count(host) == 3:
            obs["api_ready"] = False
        return {{"rc": 0, "stdout": json.dumps(obs)}}
""")
    for host in SERVERS:
        installed(host)
        write(host, CONFIG, f"ingress-controller: none\ncni: cilium\ntoken: {SECRET}\n")
    return {host: {"rke2_node_ip": f"192.0.2.{i}", "ansible_ssh_private_key_file": "/synthetic/" + host}
            for i, host in enumerate(HOSTS, 1)}


@pytest.mark.parametrize("scenario", [(SERVERS, AGENTS)], indirect=True)
@pytest.mark.parametrize("check", [False, True])
def test_unsupported_unselected_peer_stops_before_dependencies(scenario, check):
    run, _, _, root, _ = scenario
    peers = setup_cluster(scenario)
    peers["server3"]["rke2_version"] = "v1.35.6+rke2r1"
    result = run(play="rke2.yml", limit="agent", variables=INTENT, peer=peers, check=check, verbose=True)
    assert_no_mutation(root)
    result.assert_failure()
    assert "unsupported-inventory" in result.stdout, result.diagnostics()
    assert SECRET not in result.stdout + result.stderr


def observe(profile, host, obs):
    cohort = profile.inventory(GROUPS, VARS)
    member = next(m for m in cohort if m["host"] == host)
    return profile.observation(obs, member, GROUPS, VARS, cohort)


def test_complete_evidence_and_unavailable_or_disagreeing_peers(profile, installed):
    cohort = profile.inventory(GROUPS, VARS)
    results = [{"observed": True, "evidence": observe(profile, host, installed[host])} for host in HOSTS]
    profile.verify(results, cohort)
    assert SECRET not in json.dumps(results)
    for bad in (results[:-1], results[:-1] + [results[0]], results[:-1] + [{"observed": False}]):
        with pytest.raises(profile.Invalid):
            profile.verify(bad, cohort)
    for host, key in ((2, "api"), (1, "expected"), (3, "runtime"), (5, "resolved")):
        bad = deepcopy(results)
        bad[host]["evidence"][key] = "changed"
        with pytest.raises(profile.Invalid):
            profile.verify(bad, cohort)


def test_closed_intent_and_native_inputs(profile, installed):
    for override in ({"rke2_cni": "calico"}, {"rke2_cni": "multus,cilium"}, {"rke2_version": "v1.35.6+rke2r1"},
                     {"rke2_bootstrap_host": "server2"}, {"platform_ingress_controller": "traefik"},
                     {"rke2_kube_vip_enabled": False}, {"rke2_kube_vip_api_vip": "192.0.2.30"},
                     {"rke2_kube_vip_env": {"cp_enable": "false"}}, {"rke2_rpm_el_major": 10},
                     {"rke2_extra_config": {"cluster-cidr": "10.44.0.0/16"}}, {"rke2_disable": ["kube-proxy"]},
                     {"rke2_extra_config": {"disable-kube-proxy": True}}, {"rke2_extra_config": {"system-default-registry": "example"}}):
        variables = deepcopy(VARS)
        variables["agent3"].update(override)
        with pytest.raises(profile.Invalid):
            profile.inventory(GROUPS, variables)
    with pytest.raises(profile.Invalid):
        profile.inventory(dict(GROUPS, rke2_agents=AGENTS[:-1]), VARS)
    for host, change in (
        ("agent3", {"version": "rke2 version v1.35.6+rke2r1 (fixture)"}), ("agent3", {"config": ""}),
        ("agent3", {"config": installed["agent3"]["config"] + "cni: cilium\n"}),
        ("server2", {"config": installed["server2"]["config"] + "disable-kube-proxy: true\n"}),
        ("server3", {"rke2_environment": ["RKE2_CONFIG_FILE=" + SECRET]}), ("server1", {"api_ready": False}),
        ("agent2", {"cni_files": ["10-calico.conflist", "05-cilium.conflist"]}),
        ("server1", {"handoff": None}), ("server3", {"handoff": installed["server1"]["handoff"]}),
    ):
        with pytest.raises(profile.Invalid) as error:
            observe(profile, host, dict(installed[host], **change))
        assert SECRET not in str(error.value)


def test_preinstall_sources_cannot_admit_an_early_install(profile, installed):
    obs = deepcopy(installed["server1"])
    snapshot = obs["cluster"]
    obs["manifests"].pop(profile.PACKAGED)
    obs["manifests"]["rke2-calico.yaml.skip"] = ""
    keep = {"Namespace", "HelmChartConfig"}
    snapshot["objects"] = [obj for obj in snapshot["objects"] if obj["kind"] in keep
                           or obj["kind"] == "Addon" and obj["metadata"]["name"] == profile.PROFILE]
    snapshot.update(storage=[], releases=[])
    objects = profile.core.index(snapshot)
    binding = profile.sources(obs, objects, True, installed=False)
    assert dict(binding, bootstrap="server1") == obs["handoff"]
    with pytest.raises(profile.Invalid, match="unexpected-chart-stage"):
        profile.sources(obs, objects, True, installed=True)
    for kind, name in (("HelmChart", profile.NAME), ("Addon", profile.NAME), ("Job", "helm-install-rke2-cilium"),
                       ("Pod", "helm-install-rke2-cilium-123"), ("Deployment", "cilium-operator")):
        early = resource(kind, name)
        with pytest.raises(profile.Invalid):
            profile.sources(obs, {**objects, profile.core.key(early): early}, True, installed=False)
    snapshot["storage"] = ["sh.helm.release.v1.rke2-cilium.v1"]
    with pytest.raises(profile.Invalid, match="premature-cilium-release"):
        profile.sources(obs, objects, True, installed=False)


def test_profile_ownership_and_manifest_collisions(profile, installed):
    original = installed["server1"]
    for name, text in (("other/nested.YmL", profile.canonical()), ("rke2-cilium-config.yaml.skip", ""),
                       ("other/backup.yaml.skip", profile.canonical()),
                       ("elsewhere/rke2-cilium-config.more.json", "{}"), ("rke2-cilium.yaml.skip", ""),
                       ("list.YAML", "kind: List\nitems:\n- kind: HelmChartConfig\n  metadata: {name: rke2-cilium}\n"),
                       ("other.yaml", "kind: Service\n" + profile.canonical()), ("a.yml", "kind: Job\nkind: Pod\n"),
                       ("a.json", "{"), (profile.SOURCE, profile.canonical() + "\n")):
        obs = deepcopy(original)
        obs["manifests"][name] = text
        with pytest.raises(profile.Invalid):
            observe(profile, "server1", obs)
    for host in ("server1", "server3"):
        obs = deepcopy(installed[host])
        if host == "server1":
            del obs["manifests"][profile.SOURCE]
        else:
            obs["manifests"][profile.SOURCE] = profile.canonical()
        with pytest.raises(profile.Invalid, match="profile-source-drift"):
            observe(profile, host, obs)
    for key in original["handoff"]:
        obs = deepcopy(original)
        obs["handoff"][key] = True if key == "schema" else SECRET
        with pytest.raises(profile.Invalid, match="handoff-drift"):
            observe(profile, "server1", obs)
    for change in (
        lambda a, h: a["spec"].update(checksum="0" * 64), lambda a, h: a["spec"].update(source="foreign"),
        lambda a, h: h["metadata"].update(uid="new"), lambda a, h: h["metadata"].update(deletionTimestamp="pending"),
        lambda a, h: h["metadata"]["ownerReferences"][0].update(uid="foreign"),
        lambda a, h: h["metadata"].update(annotations={"objectset.rio.cattle.io/owner-name": "foreign"}),
        lambda a, h: h["spec"].pop("failurePolicy"), lambda a, h: h["spec"].update(failurePolicy="reinstall"),
        lambda a, h: h["spec"].update(valuesSecrets=[{"name": SECRET}]), lambda a, h: h["spec"].update(unknown=True),
        lambda a, h: h["spec"].update(valuesContent=h["spec"]["valuesContent"] + "\n"),
    ):
        obs = deepcopy(original)
        change(object_from(obs, "Addon", profile.PROFILE), object_from(obs, "HelmChartConfig", profile.NAME))
        with pytest.raises(profile.Invalid) as error:
            observe(profile, "server1", obs)
        assert SECRET not in str(error.value)


def test_packaged_chart_and_deployed_release_are_independent_pins(profile, installed):
    for change in (lambda s: s.update(bootstrap=False), lambda s: s.update(chartContent="eA=="),
                   lambda s: s.update(valuesContent="bad: true"), lambda s: s.update(jobImage="other"),
                   lambda s: s["set"].update({"global.systemDefaultRegistry": "other"}),
                   lambda s: s["set"].update({"global.prime.enabled": False}),
                   lambda s: s["set"].pop("global.clusterCIDRv4"), lambda s: s["set"].update({"image.override": "other"})):
        obs = deepcopy(installed["server2"])
        chart = yaml.safe_load(obs["manifests"][profile.PACKAGED])
        change(chart["spec"])
        content = yaml.safe_dump(chart)
        obs["manifests"][profile.PACKAGED] = content
        object_from(obs, "HelmChart", profile.NAME)["spec"] = chart["spec"]
        object_from(obs, "Addon", profile.NAME)["spec"]["checksum"] = profile.sha(content)
        with pytest.raises(profile.Invalid):
            observe(profile, "server2", obs)
    for change in (lambda r: r["config"].update(image={}), lambda r: r.update(version=1),
                   lambda r: r.update(manifest=r["manifest"] + "\n---\nkind: Pod\nmetadata: {name: foreign}"),
                   lambda r: r["info"].update(status="superseded"), lambda r: r["chart"]["metadata"].update(version="other")):
        obs = deepcopy(installed["server2"])
        secret = obs["cluster"]["releases"][0]
        release = json.loads(gzip.decompress(base64.b64decode(base64.b64decode(secret["data"]["release"]))))
        change(release)
        secret["data"] = release_data(release)
        with pytest.raises(profile.Invalid):
            observe(profile, "server2", obs)
    stale = deepcopy(installed["server2"])
    stale["cluster"]["storage"].append("sh.helm.release.v1.rke2-cilium.v3")
    with pytest.raises(profile.Invalid, match="incomplete-release-history"):
        observe(profile, "server2", stale)


def test_correct_source_does_not_hide_runtime_or_policy_drift(profile, installed):
    for kind, name, change in (
        ("DaemonSet", "cilium", lambda o: o["status"].update(numberReady=5)),
        ("Deployment", "cilium-operator", lambda o: o["status"].update(observedGeneration=0)),
        ("Deployment", "cilium-operator", lambda o: o["spec"]["template"]["spec"].update(hostNetwork=False)),
        ("Pod", "cilium-agent3", lambda o: o["spec"]["containers"][0].update(image="other")),
        ("Pod", "cilium-agent3", lambda o: o["spec"]["initContainers"][0].update(args=["extra"])),
        ("Pod", "cilium-agent3", lambda o: o["spec"]["volumes"][0]["projected"].update(sources=[])),
        ("Pod", "cilium-agent3", lambda o: o["spec"]["containers"][0]["volumeMounts"][0].update(readOnly=False)),
        ("Pod", "cilium-agent3", lambda o: o["spec"]["containers"].append({"name": "sidecar", "image": "extra"})),
        ("Pod", "cilium-agent3", lambda o: o["status"]["containerStatuses"][0].update(imageID="other")),
        ("Pod", "cilium-operator-server2", lambda o: o["metadata"]["ownerReferences"][0].update(uid="old")),
        ("ConfigMap", "cilium-config", lambda o: o["data"].update({"policy-default-local-cluster": "true"})),
        ("ConfigMap", "cilium-config", lambda o: o["data"].update({"policy-audit-mode": "true"})),
        ("ConfigMap", "cilium-config", lambda o: o["metadata"].update(ownerReferences=[{"uid": "other"}])),
        ("HelmChart", "rke2-cilium", lambda o: o["metadata"]["annotations"].update({"helmcharts.cattle.io/managed-by": "other"})),
        ("Node", "server3", lambda o: o["metadata"].update(labels={"config.cilium.io/enable-policy": "never"})),
        ("Node", "server3", lambda o: o["metadata"].update(annotations={"config.cilium.io/enable-policy": "never"})),
        ("Service", "rke2-coredns-rke2-coredns", lambda o: o["spec"].update(clusterIPs=["10.43.0.11"])),
        ("DaemonSet", "kube-vip", lambda o: o["spec"]["template"]["spec"]["containers"][0].update(env=[])),
        ("Pod", "kube-proxy-agent", lambda o: o["status"].update(phase="Pending")),
    ):
        obs = deepcopy(installed["server2"])
        change(object_from(obs, kind, name))
        with pytest.raises(profile.Invalid):
            observe(profile, "server2", obs)
    for change in (lambda o: o["health"].update({"cluster-mesh": {"clusters": [{}]}}),
                   lambda o: o["agent"]["status"]["realized"]["options"].update(PolicyAuditMode="Enabled"),
                   lambda o: o["agent"]["status"]["daemonConfigurationMap"].update(EnablePolicy="never"),
                   lambda o: o["agent"]["status"]["daemonConfigurationMap"].update(PolicyCIDRMatchMode=[]),
                   lambda o: o["cluster"].update(mesh=True), lambda o: o["cluster"].update(node_configs=[{}])):
        obs = deepcopy(installed["server3"])
        change(obs)
        with pytest.raises(profile.Invalid):
            observe(profile, "server3", obs)


def test_installer_and_competing_workloads(profile, installed):
    obs = deepcopy(installed["server3"])
    job = resource("Job", "helm-install-rke2-cilium", {"template": {"spec": {"containers": [{"image": "helm"}]}}},
                   status={"conditions": [{"type": "Complete", "status": "True"}]})
    job["apiVersion"] = "batch/v1"
    owned(job, object_from(obs, "HelmChart", profile.NAME))
    job["metadata"]["ownerReferences"][0].update(controller=False, blockOwnerDeletion=False)
    pod = owned(resource("Pod", "helm-install-rke2-cilium-123", {"containers": [{"image": "helm"}]},
                         status={"phase": "Succeeded"}), job)
    obs["cluster"]["objects"].extend([job, pod])
    observe(profile, "server3", obs)
    for kind, name, change in (
        ("Job", job["metadata"]["name"], lambda o: o["status"].update(active=1)),
        ("Job", job["metadata"]["name"], lambda o: o["metadata"]["ownerReferences"][0].update(uid="old")),
        ("Job", job["metadata"]["name"], lambda o: o["metadata"]["ownerReferences"][0].pop("controller")),
        ("Pod", pod["metadata"]["name"], lambda o: o["status"].update(phase="Failed")),
        ("Pod", pod["metadata"]["name"], lambda o: o["metadata"]["ownerReferences"][0].update(uid="old")),
    ):
        bad = deepcopy(obs)
        change(object_from(bad, kind, name))
        with pytest.raises(profile.Invalid):
            observe(profile, "server3", bad)
    for name in ("calico-node", "cilium-extra", "kube-flannel"):
        other = deepcopy(obs)
        other["cluster"]["objects"].append(resource("DaemonSet", name, {"template": {"spec": {"containers": [
            {"image": "other"}]}}}))
        with pytest.raises(profile.Invalid):
            observe(profile, "server3", other)


def install_fixture(scenario, profile, installed):
    _, _, _, root, _ = scenario
    peers = setup_cluster(scenario)
    (root / "digests.json").write_text(json.dumps([profile.ARCHIVE_SHA, profile.RENDER_SHA]))
    for host, obs in installed.items():
        (root / (host + ".json")).write_text(json.dumps(obs))
    return peers


@pytest.mark.parametrize("scenario", [(SERVERS, AGENTS)], indirect=True)
@pytest.mark.parametrize("check", [False, True])
def test_unselected_foreign_profile_is_sanitized_before_dependencies(scenario, profile, installed, check):
    run, _, _, root, _ = scenario
    object_from(installed["server3"], "HelmChartConfig", profile.NAME)["spec"]["valuesContent"] = SECRET
    peers = install_fixture(scenario, profile, installed)
    result = run(play="rke2.yml", limit="agent", variables=INTENT, peer=peers, check=check, verbose=True).assert_failure()
    assert "customization-spec-drift" in result.stdout, result.diagnostics()
    assert SECRET not in result.stdout + result.stderr and "chartContent" not in result.stdout
    assert_no_mutation(root)


@pytest.mark.parametrize("scenario", [(SERVERS, AGENTS)], indirect=True)
def test_readonly_entrypoints_and_failed_final_read(scenario, profile, installed):
    run, _, _, root, _ = scenario
    peers = install_fixture(scenario, profile, installed)
    for _ in range(2):
        result = run(play="rke2-smoke.yml", limit="agent", variables=INTENT, peer=peers, check=True, verbose=True)
        result.assert_success()
        assert "changed=0" in result.stdout and SECRET not in result.stdout + result.stderr
        assert_no_mutation(root)
    log = root / "reads"
    assert log.read_text().splitlines() == list(HOSTS) * 2
    log.write_text("")
    (root / "fail-final").touch()
    play = root / "playbooks/rke2.yml"
    plays = yaml.safe_load(play.read_text())
    plays.append({"hosts": "rke2_agents", "gather_facts": False, "tasks": [
        {"name": "ADDON MUTATION SENTINEL", "ansible.builtin.debug": {"msg": "addon reached"}}]})
    play.write_text(yaml.safe_dump(plays, sort_keys=False))
    result = run(play="rke2.yml", limit="agent", variables=INTENT, peer=peers).assert_failure()
    assert log.read_text().splitlines() == list(HOSTS) * 3
    assert "local-api-unavailable" in result.stdout, result.diagnostics()
    assert "BASE MUTATION SENTINEL" in result.stdout and "ADDON MUTATION SENTINEL" not in result.stdout


def test_native_scan_errors_unsafe_sources_and_overrides(target, monkeypatch):
    reader = load("cilium_profile")
    reader.os = target.native_os
    io = target.io
    source = target.write(io.MANIFESTS + "/" + reader.SOURCE, "reviewed", 0o600)
    target.write(io.MANIFESTS + "/nested/other.YmL", SECRET)
    calls = []
    monkeypatch.setattr(io, "call", lambda argv: calls.append(argv))
    assert reader.tree(io, io.MANIFESTS)["nested/other.YmL"] == SECRET
    assert calls == [["matchpathcon", "-V", io.MANIFESTS + "/" + reader.SOURCE]]
    source.chmod(0o644)
    with pytest.raises(io.Rejected, match="unsafe-file-mode"):
        reader.tree(io, io.MANIFESTS)
    source.chmod(0o600)
    with monkeypatch.context() as patch:
        patch.setattr(io, "call", lambda argv: io.require(False, "wrong-selinux-label"))
        with pytest.raises(io.Rejected, match="wrong-selinux-label"):
            reader.tree(io, io.MANIFESTS)
    with monkeypatch.context() as patch:
        fstat = target.native_os.fstat

        def foreign(fd):
            info = fstat(fd)
            info.st_uid = 1001
            return info

        patch.setattr(target.native_os, "fstat", foreign)
        with pytest.raises(io.Rejected, match="unsafe-file"):
            reader.tree(io, io.MANIFESTS)
    link = source.parent / "ignored.skip"
    link.symlink_to(source)
    with pytest.raises(OSError):
        reader.tree(io, io.MANIFESTS)
    link.unlink()
    scan = target.native_os.scandir

    def denied(path):
        if path.endswith("nested"):
            raise PermissionError(SECRET)
        return scan(path)

    monkeypatch.setattr(target.native_os, "scandir", denied)
    with pytest.raises(PermissionError):
        reader.tree(io, io.MANIFESTS)
    target.write(reader.CNI + "/05-cilium.conflist", "{}")
    with pytest.raises(io.Rejected, match="competing-cni"):
        reader.cni(io)
    target.location(reader.CNI + "/10-calico.conflist").unlink()
    target.write(reader.CNI + "/05-cilium.conflist", '{"plugins":[],"plugins":[]}')
    with pytest.raises(ValueError, match="duplicate-key"):
        reader.cni(io)


def test_agent_socket_identity_and_bounded_json(target, monkeypatch):
    reader = load("cilium_profile")
    peer, uid = 120, 0
    status, body = 200, b'{"ok":true}'

    class Socket:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def connect(self, path):
            assert path == "/run/cilium/cilium.sock"

        def settimeout(self, seconds):
            assert 0 < seconds <= 10

        def getsockopt(self, level, option, length):
            assert (level, option, length) == (reader.socket.SOL_SOCKET, reader.socket.SO_PEERCRED, 12)
            return struct.pack("3i", peer, uid, 0)

        def sendall(self, request):
            assert request.startswith(b"GET /v1/config HTTP/1.1\r\n")

        def makefile(self, mode):
            assert mode == "rb"
            return streams.BytesIO(b"HTTP/1.1 %d Status\r\nContent-Length: %d\r\n\r\n" % (status, len(body)) + body)

    monkeypatch.setattr(reader.socket, "socket", lambda family: Socket())
    monkeypatch.setattr(target.io, "MAX_FILE", 64)
    assert reader.agent_get(target.io, 120, b"config") == {"ok": True}
    for peer, uid, status, body in ((123, 0, 200, b"{}"), (120, 12, 200, b"{}"), (120, 0, 500, b"{}"),
                                    (120, 0, 200, b'{"ok":false,"ok":true}'), (120, 0, 200, b"{}" + b" " * 64)):
        with pytest.raises((target.io.Rejected, ValueError)):
            reader.agent_get(target.io, 120, b"config")


def test_native_observation_through_real_validation(target, profile, installed, monkeypatch):
    """Relocate file I/O and supply native command/API outputs; retain typed list and projection checks."""
    reader = load("cilium_profile")
    reader.os = target.native_os
    io, obs = target.io, installed["server1"]
    target.write(io.CONFIG, obs["config"], 0o600)
    target.write(reader.HANDOFF, json.dumps(obs["handoff"]), 0o600)
    target.write("/etc/rancher/rke2/rke2.yaml", SECRET, 0o600)
    target.location(reader.CNI + "/10-calico.conflist").unlink()
    target.location(io.MANIFESTS + "/rke2-calico.yaml").unlink()
    target.write(reader.CNI + "/05-cilium.conflist", json.dumps(obs["cni_config"]))
    for name, data in obs["manifests"].items():
        target.write(io.MANIFESTS + "/" + name, data, 0o600)
    root = target.location("/proc/120/root/tmp/cilium/config-map")
    root.mkdir(parents=True)
    (root / "..data").symlink_to("..data_123")
    for key, value in {**obs["resolved"], "config-sources-overrides": '{"allowConfigKeys":[],"denyConfigKeys":[]}',
                       "config-sources": '[{"kind":"config-map","namespace":"kube-system","name":"cilium-config"}]'}.items():
        target.write(root / "..data_123" / key, value)
        (root / key).symlink_to("..data/" + key)
    settings = {"server": "https://127.0.0.1:6443", "certificate-authority-data": "DATA+OMITTED"}
    endpoints = {**reader.PATHS, "CiliumNodeConfig": "/apis/cilium.io/v2/ciliumnodeconfigs",
                 "Secret": "/api/v1/namespaces/kube-system/secrets?labelSelector=owner%3Dhelm%2Cname%3Drke2-cilium"}
    api = {}
    for kind, path in endpoints.items():
        version = "v1" if path.startswith("/api/") else "/".join(path.split("/")[2:4])
        items = obs["cluster"]["releases"] if kind == "Secret" else [
            item for item in obs["cluster"]["objects"] if item["kind"] == kind]
        api[path] = {"apiVersion": version, "kind": kind + "List", "metadata": {}, "items": items}
    containers = [{"id": cid, "metadata": {"name": name}} for name, (_, cid, _) in obs["runtime"].items()]
    agent = {"args": ["cilium-agent", "--config-dir=/tmp/cilium/config-map"],
             "env": ["CILIUM_CLUSTERMESH_CONFIG=/var/lib/cilium/clustermesh/"]}
    operator = {"args": ["cilium-operator-generic", "--config-dir=/tmp/cilium/config-map", "--debug=false"], "env": []}

    def call(argv, **kwargs):
        if argv == ["getenforce"]:
            return "Enforcing"
        if argv[:2] == ["matchpathcon", "-V"]:
            assert argv[2] in (reader.HANDOFF, io.MANIFESTS + "/" + reader.SOURCE)
            return "verified"
        if argv[-1] == "--property=NeedDaemonReload,PassEnvironment,EnvironmentFiles":
            return ("NeedDaemonReload=no\nPassEnvironment=\nEnvironmentFiles=/etc/default/rke2-server (ignore_errors=yes)\n"
                    "EnvironmentFiles=/etc/sysconfig/rke2-server (ignore_errors=yes)")
        if argv == reader.CRI + ["ps", "-o", "json"]:
            return json.dumps({"containers": containers})
        if argv[:-1] == reader.CRI + ["inspect", "--output", "json"]:
            item, = [c for c in containers if c["id"] == argv[-1]]
            uid, _, ref = obs["runtime"][item["metadata"]["name"]]
            process = agent if item["metadata"]["name"] == "cilium-agent" else operator
            return json.dumps({"status": dict(item, state="CONTAINER_RUNNING", imageRef=ref, labels={
                "io.kubernetes.pod.namespace": "kube-system", "io.kubernetes.pod.uid": uid}),
                "info": {"pid": 120, "runtimeSpec": {"process": process}}})
        if argv == io.KUBECTL + ["config", "view", "--minify", "-o=json"]:
            return json.dumps({"clusters": [{"cluster": settings}]})
        if argv[:-1] == io.KUBECTL + ["-n", "kube-system", "get", "secrets,configmaps"]:
            assert ".metadata.name" in argv[-1] and ".data" not in argv[-1]
            return "cilium-config\n" + obs["cluster"]["storage"][0]
        if argv[:-1] == io.KUBECTL + ["get"]:
            path = argv[-1].removeprefix("--raw=")
            if path == "/api/v1/namespaces/kube-system":
                return json.dumps(object_from(obs, "Namespace", "kube-system"))
            if path != "/readyz":
                assert path.endswith("limit=500")
                return json.dumps(api[path[:-10]])
        return target.call(argv, **kwargs)

    monkeypatch.setattr(io, "call", call)
    monkeypatch.setattr(reader, "agent_get", lambda io, pid, path: {(120, b"config"): obs["agent"],
                                                                   (120, b"healthz"): obs["health"]}[pid, path])
    before = snapshot(target.root)
    actual = reader.observe(io, target.collector, "server")
    assert snapshot(target.root) == before
    assert SECRET not in json.dumps(actual)
    assert observe(profile, "server1", actual) == observe(profile, "server1", obs)
    agent["env"].append("CILIUM_CLUSTERMESH_CONFIG=/other/")
    with pytest.raises(io.Rejected, match="foreign-clustermesh-path"):
        reader.observe(io, target.collector, "server")
    agent["env"][-1] = "CILIUM_POLICY_DEFAULT_LOCAL_CLUSTER=true"
    with pytest.raises(io.Rejected, match="container-startup-override"):
        reader.observe(io, target.collector, "server")
    agent["env"].pop()
    operator["args"].append("--debug=true")
    with pytest.raises(io.Rejected, match="container-startup-override"):
        reader.observe(io, target.collector, "server")
    operator["args"].pop()
    with monkeypatch.context() as patch:
        patch.setattr(io, "MAX_OUTPUT", 4000)
        with pytest.raises(io.Rejected, match="observation-too-large"):
            reader.observe(io, target.collector, "server")
    handoff = target.location(reader.HANDOFF)
    handoff.chmod(0o644)
    with pytest.raises(io.Rejected, match="unsafe-file-mode"):
        reader.observe(io, target.collector, "server")
    handoff.chmod(0o600)
    sources = root / "..data_123" / "config-sources-overrides"
    original = sources.read_bytes()
    sources.write_text('{"allowConfigKeys":["enable-policy"],"denyConfigKeys":[]}')
    with pytest.raises(io.Rejected, match="agent-configuration-override"):
        reader.observe(io, target.collector, "server")
    sources.write_bytes(original)
    assert observe(profile, "server1", reader.observe(io, target.collector, "server")) == observe(profile, "server1", obs)
    api[reader.PATHS["HelmChartConfig"]]["metadata"]["continue"] = SECRET
    with pytest.raises(io.Rejected, match="incomplete-list"):
        reader.observe(io, target.collector, "server")
    settings["insecure-skip-tls-verify"] = True
    with pytest.raises(io.Rejected, match="unsupported-local-api"):
        reader.observe(io, target.collector, "server")
