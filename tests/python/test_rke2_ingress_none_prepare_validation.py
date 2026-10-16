"""Pure fixed-source preparation against the frozen validator/startup guard.

Fixtures are synthetic, with independently spelled native arguments and hash
preimages. They establish neither native reconciliation nor API VIP TLS evidence.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json

import pytest
import yaml

import test_rke2_ingress_none as frozen
from test_rke2_ingress_none import startup_guard  # noqa: F401 -- real pytest fixture


HOSTS, SERVERS = frozen.HOSTS, frozen.SERVERS
BOOTSTRAP = SERVERS[0]
RELEASES = ("kube-vip", "rke2-gitlab-apps", "rke2-gitlab-platform")
HASH_ANNOTATION = "helmcharts.helm.cattle.io/configHash"
INGRESS_ARGS = ["--set-string", "global.systemDefaultIngressClass=traefik"]
# Independently ordered, including native boolean parsing of the string "false".
FULL_ARGS = [
    "--set-string", "global.clusterCIDR=10.42.0.0/16",
    "--set-string", "global.clusterCIDRv4=10.42.0.0/16",
    "--set-string", "global.clusterDNS=10.43.0.10",
    "--set-string", "global.clusterDomain=cluster.local",
    "--set", "global.prime.enabled=false",
    "--set-string", "global.rke2DataDir=/var/lib/rancher/rke2",
    "--set-string", "global.serviceCIDR=10.43.0.0/16",
    "--set-string", "global.systemDefaultIngressClass=traefik",
]


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def identity(kind, release):
    namespace = release.removeprefix("rke2-gitlab-") + "-managers" if kind == "Deployment" else "kube-system"
    return "/".join((kind, namespace, release))


def objects(evidence, host=BOOTSTRAP):
    return frozen.v.index(evidence[2][host]["cluster"])


def proof(snapshot, release, full=False, ca=False, message="Upgrading helm chart\n", ingress=True):
    """Native Job/Pod fixture, not generated with planner args/hash helpers."""
    chart = frozen.v.index(snapshot)[identity("HelmChart", release)]
    runner = release != "kube-vip"
    target = release.removeprefix("rke2-gitlab-") + "-managers" if runner else "kube-system"
    version = "0.88.3" if runner else "0.9.9"
    repo = "https://charts.gitlab.io" if runner else "https://kube-vip.github.io/helm-charts"
    chart_name = "gitlab-runner" if runner else "kube-vip"
    name = "helm-install-" + release
    # {}\n -> e30K; foo\n -> Zm9vCg==. In particular the hash is neither
    # decoded values nor JSON nor a hash of spec.set, and RepoCA sorts second.
    preimage = b"HelmChartValuesContente30K" + (b"RepoCAZm9vCg==" if ca else b"")
    config_hash = "SHA256=" + hashlib.sha256(preimage).hexdigest().upper()
    env = [
        {"name": "NAME", "value": release}, {"name": "VERSION", "value": version},
        {"name": "REPO", "value": repo}, {"name": "HELM_DRIVER", "value": "secret"},
        {"name": "CHART_NAMESPACE", "value": "kube-system"},
        {"name": "CHART", "value": release + "/" + chart_name}, {"name": "HELM_VERSION"},
        {"name": "TARGET_NAMESPACE", "value": target},
        {"name": "AUTH_PASS_CREDENTIALS", "value": "false"},
        {"name": "INSECURE_SKIP_TLS_VERIFY", "value": "false"},
        {"name": "PLAIN_HTTP", "value": "false"},
        # K3s 7632c79a8a39 PrepareServer/setNoProxyEnv runs even with no
        # inherited proxies, before the embedded Helm controller starts.
        {"name": "NO_PROXY", "value": ".svc,.cluster.local,10.42.0.0/16,10.43.0.0/16"},
        {"name": "FAILURE_POLICY", "value": "reinstall"},
        {"name": "EXPECTED_RELEASE_REVISION", "value": "1"},
    ]
    set_args = FULL_ARGS if full else INGRESS_ARGS
    container = {"name": "helm", "image": "rancher/klipper-helm:v0.10.0-build20260513",
                 "args": ["install", "--namespace", target, "--version", version] + (set_args if ingress else set_args[:-2]),
                 "env": env, "terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File"}
    # Independently spelled v0.17.1 setValuesSecret projection and native mounts.
    projection_items = [{"key": "HelmChartValuesContent", "path": "values-0-000-HelmChart-ValuesContent.yaml"}]
    if ca:
        projection_items.append({"key": "RepoCA", "path": "ca-file.pem"})
    container["volumeMounts"] = [
        {"name": "klipper-helm", "mountPath": "/home/klipper-helm/.helm"},
        {"name": "klipper-cache", "mountPath": "/home/klipper-helm/.cache"},
        {"name": "klipper-config", "mountPath": "/home/klipper-helm/.config"},
        {"name": "tmp", "mountPath": "/tmp"},
        {"name": "values", "mountPath": "/config"},
        {"name": "content", "mountPath": "/chart"},
    ]
    volumes = [
        {"name": "klipper-helm", "emptyDir": {"medium": "Memory"}},
        {"name": "klipper-cache", "emptyDir": {"medium": "Memory"}},
        {"name": "klipper-config", "emptyDir": {"medium": "Memory"}},
        {"name": "tmp", "emptyDir": {"medium": "Memory"}},
        {"name": "values", "projected": {"defaultMode": 420, "sources": [
            {"secret": {"name": "chart-values-" + release, "items": projection_items}},
        ]}},
        {"name": "content", "configMap": {"name": "chart-content-" + release, "defaultMode": 420}},
    ]
    template = {"metadata": {"annotations": {HASH_ANNOTATION: config_hash}},
                "spec": {"containers": [container], "volumes": volumes}}
    job = frozen.obj("Job", name, {"template": template}, "kube-system", apiVersion="batch/v1",
                     status={"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]})
    if full:
        # Exercise both omitted fields and native API-defaulted values.
        job["spec"].update(completions=1, parallelism=1, suspend=False, manualSelector=False)
    job["metadata"]["uid"] += "-after" if full else "-before"
    job["metadata"]["ownerReferences"] = [{"apiVersion": "helm.cattle.io/v1", "kind": "HelmChart",
        "name": release, "uid": chart["metadata"]["uid"], "controller": False, "blockOwnerDeletion": False}]
    pod = frozen.obj("Pod", name + "-sample", copy.deepcopy(template["spec"]), "kube-system",
                     status={"phase": "Succeeded", "containerStatuses": [{"name": "helm", "state": {
                         "terminated": {"exitCode": 0, "message": message}}}]})
    pod["metadata"]["annotations"] = copy.deepcopy(template["metadata"]["annotations"])
    pod["metadata"]["ownerReferences"] = [{"apiVersion": "batch/v1", "kind": "Job", "name": name,
        "uid": job["metadata"]["uid"], "controller": True, "blockOwnerDeletion": True}]
    snapshot["objects"] = [obj for obj in snapshot["objects"] if frozen.v.key(obj) not in (frozen.v.key(job), frozen.v.key(pod))]
    snapshot["objects"].extend([job, pod])
    chart["status"] = {"jobName": name}


@pytest.fixture
def preparation_module(monkeypatch):
    monkeypatch.syspath_prepend(str(frozen.ROOT / "plugins/module_utils"))
    spec = importlib.util.spec_from_file_location("ingress_none_prepare", frozen.ROOT / "plugins/module_utils/platform_rke2_ingress_none_prepare.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def managed_evidence():
    evidence = frozen.example()
    # Match the shipped collector: agents have neither cluster nor manifests.
    evidence[2][HOSTS[-1]].pop("manifests")
    for host in SERVERS:
        evidence[0][host].update(rke2_kube_vip_enabled=True, rke2_gitlab_deployment_runners=[
            {"profile": "apps", "manager_namespace": "apps-managers", "name": "apps", "job_namespace": "apps-jobs", "token_src": "/private/apps"},
            {"profile": "platform", "manager_namespace": "platform-managers", "name": "platform", "job_namespace": "platform-jobs", "token_src": "/private/platform"},
        ])
    for release in RELEASES:
        runner = release != "kube-vip"
        namespace = release.removeprefix("rke2-gitlab-") + "-managers" if runner else "kube-system"
        source = frozen.obj("HelmChart", release, {
            "chart": "gitlab-runner" if runner else "kube-vip",
            "repo": "https://charts.gitlab.io" if runner else "https://kube-vip.github.io/helm-charts",
            "version": "0.88.3" if runner else "0.9.9", "targetNamespace": namespace,
            "valuesContent": "{}\n", "set": {"global.systemDefaultIngressClass": "traefik"},
        }, "kube-system")
        source["metadata"].pop("uid")
        if runner:
            source["spec"]["createNamespace"] = False
            source["metadata"]["labels"] = {
                "app.kubernetes.io/managed-by": "platform-config",
                "app.kubernetes.io/part-of": "rke2-gitlab-deployment-runners",
                "app.kubernetes.io/component": release.removeprefix("rke2-gitlab-"),
            }
        text = "# synthetic managed source\n" + yaml.safe_dump(source, sort_keys=False)
        evidence[2][BOOTSTRAP]["manifests"][release + ".yaml"] = text
        chart = frozen.owned(copy.deepcopy(source), release)
        chart["metadata"]["uid"] = "uid-chart-" + release
        chart["spec"].update(driver="secret", failurePolicy="reinstall")
        chart["spec"].pop("createNamespace", None)
        addon = frozen.obj("Addon", release, {"source": frozen.v.BASE + release + ".yaml", "checksum": digest(text)}, "kube-system")
        kind = "Deployment" if runner else "DaemonSet"
        workload = frozen.helm_object(kind, release, {"template": {"spec": {"containers": [{"name": "app", "image": "example.test/app:1"}]}}},
                                      release=release, namespace=namespace)
        workload["metadata"]["annotations"]["meta.helm.sh/release-namespace"] = namespace
        workload["metadata"]["generation"] = 7
        workload["status"] = {"observedGeneration": 7}
        if runner:
            workload["spec"]["replicas"] = 1
            workload["status"].update(replicas=1, updatedReplicas=1, readyReplicas=1, availableReplicas=1)
        else:
            workload["status"].update(desiredNumberScheduled=3, currentNumberScheduled=3,
                                      updatedNumberScheduled=3, numberReady=3, numberAvailable=3)
        for host in SERVERS:
            snapshot = evidence[2][host]["cluster"]
            snapshot["objects"].extend(copy.deepcopy([chart, addon, workload]))
            proof(snapshot, release)
    return evidence


def prepare(module, evidence, startup, decision=None):
    cohort = frozen.v.inventory(frozen.GROUPS, evidence[0], HOSTS)
    decision = frozen.preflight(evidence) if decision is None else decision
    return module.plan(evidence[2], cohort, BOOTSTRAP, evidence[0], decision, startup), cohort


def rewrite(evidence, release, change):
    files = evidence[2][BOOTSTRAP]["manifests"]
    source = yaml.safe_load(files[release + ".yaml"])
    change(source)
    files[release + ".yaml"] = yaml.safe_dump(source, sort_keys=False)
    for host in SERVERS:
        objects(evidence, host)[identity("Addon", release)]["spec"]["checksum"] = digest(files[release + ".yaml"])


def published(evidence, preparation, refresh=True):
    result = copy.deepcopy(evidence)
    for host, changes in preparation["changes"].items():
        for change in changes:
            result[2][host]["manifests"][change["name"]] = change["content"]
    for host in SERVERS:
        live = objects(result, host)
        for release in RELEASES:
            chart = live[identity("HelmChart", release)]
            chart["spec"]["set"] = copy.deepcopy(frozen.NATIVE_GLOBALS)
            if release != "kube-vip":
                chart["spec"]["createNamespace"] = False
            live[identity("Addon", release)]["spec"]["checksum"] = digest(result[2][BOOTSTRAP]["manifests"][release + ".yaml"])
            if refresh:
                proof(result[2][host]["cluster"], release, full=True, ca="repoCA" in chart["spec"])
    return result


def test_missing_globals_fixed_writer_projection_and_preservation(preparation_module, managed_evidence, startup_guard):
    module, evidence = preparation_module, managed_evidence
    before = copy.deepcopy(evidence)
    decision = frozen.preflight(evidence)
    old_decision = copy.deepcopy(decision)
    preparation, cohort = prepare(module, evidence, startup_guard, decision)
    assert evidence == before and decision == old_decision
    assert json.loads(json.dumps(preparation)) == preparation
    assert preparation["ready"] is False and len(preparation["summary"]) == 3
    assert set(preparation["changes"]) == set(HOSTS)
    assert preparation["sources"][HOSTS[-1]] == {}
    assert all(not preparation["changes"][host] for host in HOSTS if host != BOOTSTRAP)
    expected_keys = sorted(set(frozen.NATIVE_GLOBALS) - {"global.systemDefaultIngressClass"})
    for change, summary in zip(preparation["changes"][BOOTSTRAP], preparation["summary"]):
        release = change["name"][:-5]
        old_text = before[2][BOOTSTRAP]["manifests"][change["name"]]
        source, candidate = yaml.safe_load(old_text), frozen.v.documents(change["content"])[0]
        assert candidate["spec"].pop("set") == frozen.NATIVE_GLOBALS
        source["spec"].pop("set")
        assert candidate == source
        live, addon = (objects(before)[identity(kind, release)] for kind in ("HelmChart", "Addon"))
        assert change == {"name": release + ".yaml", "before": digest(old_text), "content": change["content"],
                          "chart": {"name": release, "uid": live["metadata"]["uid"],
                                    "spec_sha256": digest(json.dumps(live["spec"], sort_keys=True, separators=(",", ":")))},
                          "addon": {"name": release, "uid": addon["metadata"]["uid"], "checksum": digest(old_text)}}
        assert summary == {"host": BOOTSTRAP, "chart": identity("HelmChart", release), "add_globals": expected_keys,
                           "replay_create_namespace": release != "kube-vip"}
    final = published(evidence, preparation)
    expected_baseline = copy.deepcopy(decision["baseline"])
    for release in RELEASES:
        key = identity("HelmChart", release)
        expected_baseline["kept"][key] = frozen.v.signature(objects(final)[key])
    assert preparation["baseline"] == expected_baseline
    assert module.verify(final[2], cohort, preparation, startup_guard) is None
    # A real second planning pass retains exact source bytes and has no writes.
    replay, _ = prepare(module, final, startup_guard)
    assert replay["ready"] is True and replay["summary"] == []
    assert replay["changes"] == dict.fromkeys(HOSTS, [])
    module.verify(final[2], cohort, replay, startup_guard)


def test_source_missing_globals_can_have_current_live_globals(preparation_module, managed_evidence, startup_guard):
    evidence = managed_evidence
    for host in SERVERS:
        for release in RELEASES:
            objects(evidence, host)[identity("HelmChart", release)]["spec"]["set"] = copy.deepcopy(frozen.NATIVE_GLOBALS)
            proof(evidence[2][host]["cluster"], release, full=True)
    preparation, cohort = prepare(preparation_module, evidence, startup_guard)
    assert not preparation["ready"]
    preparation_module.verify(published(evidence, preparation)[2], cohort, preparation, startup_guard)


def test_absent_set_and_present_empty_string_are_preserved(preparation_module, managed_evidence, startup_guard):
    evidence = managed_evidence
    for release in RELEASES:
        rewrite(evidence, release, lambda source: source["spec"].pop("set"))
        for host in SERVERS:
            objects(evidence, host)[identity("HelmChart", release)]["spec"].pop("set")
            proof(evidence[2][host]["cluster"], release, ingress=False)
    # An existing empty key is preserved, but absent empty keys are not added.
    rewrite(evidence, "kube-vip", lambda source: source["spec"].update(set={"global.clusterCIDRv6": ""}))
    preparation, cohort = prepare(preparation_module, evidence, startup_guard)
    final = published(evidence, preparation)
    for host in SERVERS:
        for release in RELEASES:
            chart = objects(final, host)[identity("HelmChart", release)]
            chart["spec"]["set"].pop("global.systemDefaultIngressClass")
            if release == "kube-vip":
                chart["spec"]["set"]["global.clusterCIDRv6"] = ""
            proof(final[2][host]["cluster"], release, full=True, ingress=False)
            if release == "kube-vip":
                for kind, name in (("Job", "helm-install-kube-vip"), ("Pod", "helm-install-kube-vip-sample")):
                    obj = objects(final, host)[kind + "/kube-system/" + name]
                    spec = obj["spec"]["template"]["spec"] if kind == "Job" else obj["spec"]
                    # Native lexical position after clusterCIDRv4, before clusterDNS.
                    spec["containers"][0]["args"][9:9] = ["--set-string", "global.clusterCIDRv6="]
    for change in preparation["changes"][BOOTSTRAP]:
        values = yaml.safe_load(change["content"])["spec"]["set"]
        expected = {key: value for key, value in frozen.NATIVE_GLOBALS.items() if key != "global.systemDefaultIngressClass"}
        if change["name"] == "kube-vip.yaml":
            expected["global.clusterCIDRv6"] = ""
        assert values == expected
    preparation_module.verify(final[2], cohort, preparation, startup_guard)


def test_no_generic_live_repair_when_source_complete(preparation_module, managed_evidence, startup_guard):
    evidence = managed_evidence
    for release in RELEASES:
        rewrite(evidence, release, lambda source: source["spec"].update(set=copy.deepcopy(frozen.NATIVE_GLOBALS)))
    # Current old Jobs match current live specs, but completing sources alone
    # must not authorize a no-delta source replay to repair missing live globals.
    with pytest.raises(preparation_module.v.Invalid, match="preparation-live-repair-required"):
        prepare(preparation_module, evidence, startup_guard)
    for host in SERVERS:
        for release in RELEASES:
            objects(evidence, host)[identity("HelmChart", release)]["spec"]["set"] = copy.deepcopy(frozen.NATIVE_GLOBALS)
            proof(evidence[2][host]["cluster"], release, full=True)
    # Even false-versus-omitted alone needs an actual missing-global source edit.
    with pytest.raises(preparation_module.v.Invalid, match="preparation-live-repair-required"):
        prepare(preparation_module, evidence, startup_guard)


def test_batched_conflicts_ownership_scope_and_late_server_barrier(preparation_module, managed_evidence, startup_guard):
    cases = ("wrong-global", "boolean-global", "wrong-empty-global", "arbitrary-set", "source-values",
             "namespace-true", "take-ownership", "optout", "labels", "duplicate", "cross-server",
             "custom-path", "disabled", "string-enabled", "duplicate-profile", "addon-checksum", "addon-owner",
             "chart-name", "chart-version", "chart-repo", "replicas-zero", "daemon-health", "chart-config", "stale-job", "noop-pod",
             "unknown-affected", "retained-temporary", "last-config", "server-journal", "agent-journal", "stale-decision")
    for case in cases:
        bad = copy.deepcopy(managed_evidence)
        if case in ("wrong-global", "boolean-global", "source-values", "namespace-true", "optout"):
            def mutate(source):
                if case == "wrong-global": source["spec"]["set"]["global.clusterDNS"] = "sensitive-wrong-value"
                if case == "boolean-global": source["spec"]["set"]["global.prime.enabled"] = False
                if case == "source-values": source["spec"]["valuesContent"] = "sensitive-source-drift"
                if case == "namespace-true": source["spec"]["createNamespace"] = True
                if case == "optout": source["metadata"]["annotations"] = {"rke2.cattle.io/inject-cluster-config": "false"}
            rewrite(bad, "rke2-gitlab-apps", mutate)
        for host in SERVERS:
            live = objects(bad, host)
            chart = live[identity("HelmChart", "rke2-gitlab-apps")]
            if case == "wrong-empty-global": chart["spec"]["set"]["global.clusterCIDRv6"] = None
            if case == "arbitrary-set": chart["spec"]["set"]["private.flag"] = "sensitive-value"
            if case == "take-ownership": chart["spec"]["takeOwnership"] = True
            if case == "chart-name": chart["spec"]["chart"] = "other"
            if case == "chart-version": chart["spec"]["version"] = "0.88.2"
            if case == "chart-repo": chart["spec"]["repo"] = "https://other.example.test"
            if case == "labels": chart["metadata"]["labels"]["app.kubernetes.io/managed-by"] = "foreign"
            if case == "addon-checksum": live[identity("Addon", "rke2-gitlab-apps")]["spec"]["checksum"] = "0" * 64
            if case == "addon-owner": chart["metadata"]["ownerReferences"] = [{"apiVersion": "k3s.cattle.io/v1", "kind": "Addon", "name": "rke2-gitlab-apps", "uid": "stale"}]
            if case == "custom-path": bad[0][host]["rke2_kube_vip_manifest_path"] = "/custom/kube-vip.yaml"
            if case == "disabled": bad[0][host]["rke2_kube_vip_enabled"] = False
            if case == "string-enabled": bad[0][host]["rke2_kube_vip_enabled"] = "true"
            if case == "duplicate-profile": bad[0][host]["rke2_gitlab_deployment_runners"][1]["profile"] = "apps"
            if case == "replicas-zero": live[identity("Deployment", "rke2-gitlab-apps")]["spec"]["replicas"] = 0
            if case == "daemon-health": live[identity("DaemonSet", "kube-vip")]["status"]["numberReady"] = 2
            if case == "chart-config": bad[2][host]["cluster"]["objects"].append(frozen.obj("HelmChartConfig", "rke2-gitlab-apps", {}, "kube-system"))
            if case == "stale-job": chart["spec"]["set"] = copy.deepcopy(frozen.NATIVE_GLOBALS)
            if case == "noop-pod": live["Pod/kube-system/helm-install-rke2-gitlab-apps-sample"]["status"]["containerStatuses"][0]["state"]["terminated"]["message"] = "Current release revision 2 does not match expected revision 1\n"
        if case in ("duplicate", "cross-server"):
            host = BOOTSTRAP if case == "duplicate" else SERVERS[-1]
            name = "duplicate.yaml" if case == "duplicate" else "kube-vip.yaml"
            bad[2][host]["manifests"][name] = bad[2][BOOTSTRAP]["manifests"]["kube-vip.yaml"]
        if case == "unknown-affected": frozen.application_sources(bad, policy="absent")
        if case == "retained-temporary": bad[2][BOOTSTRAP]["manifests"][".ingress-none-prepare-retained.tmp"] = "retained"
        if case == "last-config":
            bad[1][SERVERS[-1]]["config"] += "cluster-domain: other.example\n"
            bad[2][SERVERS[-1]]["config"] += "cluster-domain: other.example\n"
        decision = frozen.preflight(bad)
        if case.endswith("-journal"):
            bad[2][SERVERS[-1] if case == "server-journal" else HOSTS[-1]]["record"] = {}
        if case == "stale-decision": decision["complete"] = True
        before = copy.deepcopy(bad)
        with pytest.raises(preparation_module.v.Invalid) as error:
            prepare(preparation_module, bad, startup_guard, decision)
        assert "sensitive" not in str(error.value), case
        assert bad == before, case


def test_values_repo_ca_vector_and_real_install_message(preparation_module, managed_evidence, startup_guard):
    evidence = managed_evidence
    rewrite(evidence, "kube-vip", lambda source: source["spec"].update(repoCA="foo\n"))
    for host in SERVERS:
        evidence[0][host].update(rke2_kube_vip_chart_repo_ca_src="/private/repo-ca.pem", rke2_kube_vip_chart_repo_ca_sha256=digest("foo\n"))
        objects(evidence, host)[identity("HelmChart", "kube-vip")]["spec"]["repoCA"] = "foo\n"
        proof(evidence[2][host]["cluster"], "kube-vip", ca=True, message="Installing helm chart\n")
    preparation, cohort = prepare(preparation_module, evidence, startup_guard)
    preparation_module.verify(published(evidence, preparation)[2], cohort, preparation, startup_guard)


def test_native_no_proxy_is_exact_in_job_and_pod(preparation_module, managed_evidence, startup_guard):
    baseline = objects(managed_evidence)
    chart_id = identity("HelmChart", "kube-vip")
    native = ".svc,.cluster.local,10.42.0.0/16,10.43.0.0/16"
    original = copy.deepcopy(baseline)
    preparation_module._completion(baseline, baseline[chart_id], startup_guard)
    assert baseline == original
    valid = {"name": "NO_PROXY", "value": native}
    cases = {
        "absent": [],
        "empty": [{"name": "NO_PROXY"}],
        "wildcard": [{"name": "NO_PROXY", "value": "*"}],
        "inherited-prefix": [{"name": "NO_PROXY", "value": "sensitive.example," + native}],
        "reordered": [{"name": "NO_PROXY", "value": ".cluster.local,.svc,10.42.0.0/16,10.43.0.0/16"}],
        "wrong-cidr": [{"name": "NO_PROXY", "value": ".svc,.cluster.local,10.44.0.0/16,10.43.0.0/16"}],
        "wrong-type": [{"name": "NO_PROXY", "value": False}],
        "duplicate": [valid, valid],
        "reference": [{"name": "NO_PROXY", "valueFrom": {
            "configMapKeyRef": {"name": "sensitive", "key": "proxy"}}}],
    }
    for name in ("ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "no_proxy"):
        for value in ("", "sensitive-value"):
            cases[name + ("-empty" if not value else "-set")] = [valid, {"name": name, "value": value}]
    for kind in ("Job", "Pod"):
        for case, entries in cases.items():
            bad = copy.deepcopy(baseline)
            suffix = "-sample" if kind == "Pod" else ""
            obj = bad[kind + "/kube-system/helm-install-kube-vip" + suffix]
            pod_spec = obj["spec"]["template"]["spec"] if kind == "Job" else obj["spec"]
            helm = pod_spec["containers"][0]
            helm["env"] = [entry for entry in helm["env"] if entry["name"] != "NO_PROXY"] + copy.deepcopy(entries)
            with pytest.raises(preparation_module.v.Invalid, match="^preparation-job-environment$") as error:
                preparation_module._completion(bad, bad[chart_id], startup_guard)
            assert "sensitive" not in str(error.value), (kind, case)


def test_stale_job_noop_pod_and_native_binding_refusals(preparation_module, managed_evidence, startup_guard):
    preparation, cohort = prepare(preparation_module, managed_evidence, startup_guard)
    # The former complete Job/Pod remains successful, but no longer binds spec.set.
    stale = published(managed_evidence, preparation, refresh=False)
    with pytest.raises(preparation_module.v.Invalid, match="preparation-job-command"):
        preparation_module.verify(stale[2], cohort, preparation, startup_guard)
    final = published(managed_evidence, preparation)
    for case in ("noop", "job-owner", "owner-bool", "extra-owner", "pod-owner", "args", "hash", "pod-hash",
                 "env", "pod-env", "image", "command", "envFrom", "succeeded-bool", "failed", "active",
                 "values-secret", "values-extra-source", "pod-projection", "values-mode", "config-subpath", "config-overlay",
                 "completions-bool", "parallelism", "suspended", "manual-selector", "chart-failed", "proxy-empty"):
        bad = copy.deepcopy(final)
        live = objects(bad, SERVERS[-1])
        job = live["Job/kube-system/helm-install-rke2-gitlab-apps"]
        pod = live["Pod/kube-system/helm-install-rke2-gitlab-apps-sample"]
        helm = job["spec"]["template"]["spec"]["containers"][0]
        if case == "noop": pod["status"]["containerStatuses"][0]["state"]["terminated"]["message"] = "Current release revision 2 does not match expected revision 1\n"
        if case == "job-owner": job["metadata"]["ownerReferences"][0]["uid"] = "foreign"
        if case == "owner-bool": job["metadata"]["ownerReferences"][0]["controller"] = 0
        if case == "extra-owner": job["metadata"]["ownerReferences"] *= 2
        if case == "pod-owner": pod["metadata"]["ownerReferences"][0]["uid"] = "old-job"
        if case == "args": helm["args"] = helm["args"][:-2]
        if case == "hash": job["spec"]["template"]["metadata"]["annotations"][HASH_ANNOTATION] = "SHA256=" + "0" * 64
        if case == "pod-hash": pod["metadata"]["annotations"][HASH_ANNOTATION] = "SHA256=" + "0" * 64
        if case == "env": helm["env"].append({"name": "PLAIN_HTTP", "value": "true"})
        if case == "pod-env": pod["spec"]["containers"][0]["env"][-1]["value"] = "2"
        if case == "image": helm["image"] = "rancher/klipper-helm:latest"
        if case == "command": helm["command"] = ["true"]
        if case == "envFrom": helm["envFrom"] = [{"secretRef": {"name": "foreign"}}]
        if case == "succeeded-bool": job["status"]["succeeded"] = True
        if case == "failed": job["status"]["conditions"].append({"type": "Failed", "status": "True"})
        if case == "active": job["status"]["active"] = 1
        job_values = next(volume["projected"] for volume in job["spec"]["template"]["spec"]["volumes"] if volume["name"] == "values")
        pod_values = next(volume["projected"] for volume in pod["spec"]["volumes"] if volume["name"] == "values")
        if case == "values-secret":
            # Matching Job/Pod and configHash cannot excuse the wrong source.
            for projection in (job_values, pod_values):
                projection["sources"][0]["secret"]["name"] = "chart-values-foreign"
        if case == "values-extra-source": job_values["sources"].append({"secret": {"name": "foreign"}})
        if case == "pod-projection": pod_values["sources"][0]["secret"]["items"][0]["path"] = "different-values.yaml"
        if case == "values-mode": job_values["defaultMode"] = 420.0
        if case == "config-subpath": next(mount for mount in helm["volumeMounts"] if mount["name"] == "values")["subPath"] = "other"
        if case == "config-overlay": pod["spec"]["containers"][0]["volumeMounts"].append({"name": "tmp", "mountPath": "/config/ca-file.pem"})
        if case == "completions-bool": job["spec"]["completions"] = True
        if case == "parallelism": job["spec"]["parallelism"] = 2
        if case == "suspended": job["spec"]["suspend"] = True
        if case == "manual-selector": job["spec"]["manualSelector"] = True
        if case == "chart-failed": live[identity("HelmChart", "rke2-gitlab-apps")]["status"]["conditions"] = [{"type": "Failed", "status": "True"}]
        if case == "proxy-empty": helm["env"].append({"name": "HTTP_PROXY"})
        with pytest.raises(preparation_module.v.Invalid):
            preparation_module.verify(bad[2], cohort, preparation, startup_guard)


def test_unexpected_post_drift_is_not_rebased(preparation_module, managed_evidence, startup_guard):
    preparation, cohort = prepare(preparation_module, managed_evidence, startup_guard)
    final = published(managed_evidence, preparation)
    for case in ("workload-spec", "workload-uid", "health-bool", "generation", "addon-uid", "source",
                 "native-source", "native-loss", "ingress", "config", "invocation", "journal", "quorum"):
        bad = copy.deepcopy(final)
        obs = bad[2][SERVERS[-1]]
        live = objects(bad, SERVERS[-1])
        if case == "workload-spec": live["Deployment/default/application"]["spec"]["replicas"] = 2
        if case == "workload-uid": live[identity("Deployment", "rke2-gitlab-apps")]["metadata"]["uid"] = "replacement"
        if case == "health-bool": live[identity("Deployment", "rke2-gitlab-apps")]["status"]["readyReplicas"] = True
        if case == "generation": live[identity("DaemonSet", "kube-vip")]["status"]["observedGeneration"] = 6
        if case == "addon-uid": live[identity("Addon", "kube-vip")]["metadata"]["uid"] = "replacement"
        if case == "source": bad[2][BOOTSTRAP]["manifests"]["kube-vip.yaml"] += "\n"
        if case == "native-source": obs["manifests"]["rke2-traefik.yaml"] += "\n"
        if case == "native-loss": obs["cluster"]["objects"].remove(live["Service/kube-system/rke2-traefik"])
        if case == "ingress": live["HelmChart/kube-system/application"]["spec"]["set"]["global.systemDefaultIngressClass"] = ""
        if case == "config": obs["config"] += "\n"
        if case == "invocation": bad[2][HOSTS[-1]]["service"]["InvocationID"] = "new-invocation"
        if case == "journal": bad[2][HOSTS[-1]]["record"] = {}
        if case == "quorum": obs["api_ready"] = False
        with pytest.raises(preparation_module.v.Invalid):
            preparation_module.verify(bad[2], cohort, preparation, startup_guard)
