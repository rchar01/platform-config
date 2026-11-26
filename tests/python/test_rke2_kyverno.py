"""Real Ansible entry points with local files and read-only Kubernetes doubles.

These cover orchestration, not live Helm reconciliation or webhook connectivity.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys

import pytest
import yaml


KUBECTL = r'''
import base64
import hashlib
import json
from pathlib import Path
import sys
import yaml

root = Path(__file__).parent.parent
args = sys.argv[1:]
with (root / "calls.jsonl").open("a") as stream:
    stream.write(json.dumps([Path(__file__).name, args]) + "\n")
assert args[:3] == ["--kubeconfig", str(root / "unused-kubeconfig"), "--request-timeout=30s"], args
args = args[3:]
mode = (root / "mode").read_text()
if mode == "api-error":
    print("synthetic API unavailable", file=sys.stderr)
    sys.exit(1)
if args == ["get", "--raw=/version"]:
    print(json.dumps({"major": "1", "minor": "35"}))
    sys.exit(0)
source = root / "manifests/kyverno.yaml"
chart = yaml.safe_load(source.read_text()) if source.exists() else None
if args[:2] == ["-n", "kube-system"]:
    args = args[2:]
    assert args[0] == "get" and args[2] in ("kyverno", "helm-install-kyverno"), args
    kind = args[1]
    if kind == "helmchartconfigs.helm.cattle.io":
        print(json.dumps({"spec": {"valuesContent": "foreign: true"}}) if mode == "hcc" else "")
        sys.exit(0)
    if kind == "helmcharts.helm.cattle.io":
        if chart is None:
            print("")
            sys.exit(0)
        chart["metadata"]["uid"] = "fixture-chart-uid"
        print(json.dumps(chart))
        sys.exit(0)
    assert kind == "job" and chart, args
    preimage = b"HelmChartValuesContent" + base64.b64encode(chart["spec"]["valuesContent"].encode())
    if "repoCA" in chart["spec"] and mode != "stale-ca":
        preimage += b"RepoCA" + base64.b64encode(chart["spec"]["repoCA"].encode())
    digest = hashlib.sha256(preimage).hexdigest().upper()
    result = {
        "metadata": {"ownerReferences": [{"kind": "HelmChart", "uid": "fixture-chart-uid"}]},
        "status": {"succeeded": 1},
        "spec": {"template": {
            "metadata": {"annotations": {"helmcharts.helm.cattle.io/configHash": "SHA256=" +
                ("0" * 64 if mode == "stale-job" else digest)}},
            "spec": {"containers": [{"name": "helm", "env": [
                {"name": name, "value": value} for name, value in {
                    "VERSION": chart["spec"]["version"], "REPO": chart["spec"]["repo"],
                    "TARGET_NAMESPACE": "kyverno", "FAILURE_POLICY": "abort",
                }.items()] + [{"name": "HELM_VERSION"}]}]},
        }},
    }
elif args[:3] == ["get", "namespace", "kyverno"]:
    print(json.dumps({"metadata": {"name": "kyverno"}}) if chart or mode == "foreign-namespace" else "")
    sys.exit(0)
elif args[:1] == ["wait"]:
    assert args[1:3] == ["--for=condition=Established", "--timeout=1s"], args
    assert len(args[3:]) == 22 and all(name.startswith("crd/") for name in args[3:]), args
    print("conditions met")
    sys.exit(0)
elif args[:2] == ["-n", "kyverno"]:
    args = args[2:]
    assert args[0] == "get", args
    if args[1] == "deployment":
        component = args[2].removeprefix("kyverno-").removesuffix("-controller")
        assert component in ("admission", "background", "cleanup", "reports"), args
        all_values = yaml.safe_load(chart["spec"]["valuesContent"])
        registry = all_values.get("global", {}).get("image", {}).get("registry", "reg.kyverno.io")
        if mode == "wrong-registry":
            registry = "wrong.example.test"
        values = all_values[component + "Controller"]
        image = values["container"]["image"] if component == "admission" else values["image"]
        repository = "kyverno" if component == "admission" else component + "-controller"
        pod = {"containers": [{"image": registry + "/kyverno/" + repository + ":" + image["tag"]}]}
        if component == "admission":
            pod["initContainers"] = [{"image": registry + "/kyverno/kyvernopre:" + values["initContainer"]["image"]["tag"]}]
        result = {
            "metadata": {"generation": 2, "labels": {"helm.sh/chart": "kyverno-3.9.2"},
                         "annotations": {"meta.helm.sh/release-name": "kyverno", "meta.helm.sh/release-namespace": "kyverno"}},
            "spec": {"replicas": values["replicas"], "template": {"spec": pod}},
            "status": {"observedGeneration": 2, "updatedReplicas": values["replicas"],
                       "replicas": values["replicas"] + (1 if mode == "retained-old-pod" else 0),
                       "readyReplicas": 0 if mode == "degraded" else values["replicas"],
                       "availableReplicas": values["replicas"]},
        }
    elif args[1] == "secrets":
        assert args == ["get", "secrets", "-l", "owner=helm,name=kyverno",
                        "-o=jsonpath-as-json={.items[*].metadata.labels}"], args
        result = [
            {"owner": "helm", "name": "kyverno", "version": "10",
             "status": "failed" if mode == "failed-release" else "deployed"},
            {"owner": "helm", "name": "kyverno", "version": "9",
             "status": "deployed" if mode == "failed-release" else "superseded"},
        ]
    else:
        assert args == ["get", "endpointslices.discovery.k8s.io", "-l", "kubernetes.io/service-name=kyverno-svc", "-o=json"], args
        result = {"items": [{"endpoints": [{"conditions": {"ready": True}}]}]}
else:
    assert args == ["get", "validatingwebhookconfiguration", "kyverno-policy-validating-webhook-cfg", "-o=json"], args
    result = {"webhooks": [{"name": "validate-policy.kyverno.svc", "failurePolicy": "Fail", "clientConfig": {
        "caBundle": "" if mode == "no-ca" else "c3ludGhldGlj",
        "service": {"name": "kyverno-svc", "namespace": "kyverno", "port": 443, "path": "/policyvalidate"},
    }}]}
print(json.dumps(result))
'''


@pytest.fixture
def kyverno_fixture(repo_root, isolated_test_dir, namespace_root_runner):
    root = isolated_test_dir
    (root / "manifests").mkdir(mode=0o755)
    (root / "bin").mkdir()
    (root / "mode").write_text("healthy")
    for host in ("server-a", "server-b"):
        stub = root / "bin" / f"{host}-kubectl"
        stub.write_text(f"#!{sys.executable}\n" + KUBECTL)
        stub.chmod(0o700)
    systemctl = root / "bin/systemctl"
    systemctl.write_text('#!/bin/sh\n[ "$*" = "is-active rke2-server.service" ] || exit 91\necho active\n')
    systemctl.chmod(0o700)
    supplied = {
        "ansible_connection": "local", "ansible_become": False,
        "ansible_python_interpreter": sys.executable,
        "rke2_kyverno_enabled": True,
        "rke2_kyverno_manifest_dir": str(root / "manifests"),
        "rke2_kyverno_kubeconfig": str(root / "unused-kubeconfig"),
        "rke2_kyverno_wait_seconds": 1,
    }
    inventory = root / "inventory.yml"
    inventory.write_text(yaml.safe_dump({"all": {"vars": supplied, "children": {
        "rke2_servers": {"hosts": {host: {"rke2_kyverno_kubectl": str(root / "bin" / f"{host}-kubectl")}
                                   for host in ("server-a", "server-b")}},
    }}}, sort_keys=False))

    def run(*, smoke=False, check=False, overrides=None, limit=None):
        extra = root / "extra.json"
        extra.write_text(json.dumps(overrides or {}))
        return namespace_root_runner.run([
            "ansible-playbook", "-i", inventory,
            repo_root / "playbooks" / ("smoke-kyverno.yml" if smoke else "kyverno.yml"),
            "-e", "@" + str(extra), *(["--check"] if check else []),
            *(["--limit", limit] if limit else []),
        ], environment={"PATH": str(root / "bin") + ":" + os.environ["PATH"]}, timeout=90)

    return root, run


def test_kyverno_check_apply_replay_and_standalone_smoke(kyverno_fixture):
    root, run = kyverno_fixture
    manifest = root / "manifests/kyverno.yaml"
    run(check=True).assert_success()
    assert not manifest.exists(), "Fresh check must not create the RKE2 watched source"
    run().assert_success()
    chart = yaml.safe_load(manifest.read_text())
    assert chart["metadata"]["annotations"]["rke2.cattle.io/inject-cluster-config"] == "false"
    assert chart["spec"]["failurePolicy"] == "abort"
    assert chart["spec"]["version"] == "3.9.2"
    assert "repoCA" not in chart["spec"]
    values = yaml.safe_load(chart["spec"]["valuesContent"])
    assert "global" not in values
    assert "rbac" not in values["reportsController"]
    before = manifest.read_bytes()
    for args in ({}, {"check": True}, {"smoke": True}, {"smoke": True, "check": True}):
        result = run(**args).assert_success()
        assert "changed=0" in result.stdout
        assert "changed=1" not in result.stdout
        assert manifest.read_bytes() == before
    calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
    assert {host for host, _ in calls} == {"server-a-kubectl"}
    assert not (root / "unused-kubeconfig").exists()

    # Inventory overrides must also reach smoke, without an install-role dependency.
    ca = root / "chart-ca.pem"
    ca.write_text("synthetic reviewed public CA bytes\n")
    overrides = {
        "rke2_kyverno_admission_replicas": 3,
        "rke2_kyverno_reports_read_ephemeralcontainers": True,
        "rke2_kyverno_chart_repo": "https://charts.example.test/kyverno/",
        "rke2_kyverno_image_registry": "registry.example.test:5443",
        "rke2_kyverno_chart_repo_ca_src": str(ca),
        "rke2_kyverno_chart_repo_ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
    }
    run(check=True, overrides=overrides).assert_success()
    assert manifest.read_bytes() == before
    run(overrides=overrides).assert_success()
    run(smoke=True, overrides=overrides).assert_success()
    for args in ({}, {"check": True}, {"smoke": True, "check": True}):
        result = run(overrides=overrides, **args).assert_success()
        assert "changed=1" not in result.stdout
    chart = yaml.safe_load(manifest.read_text())
    assert chart["spec"]["repoCA"] == ca.read_text()
    values = yaml.safe_load(chart["spec"]["valuesContent"])
    assert values["admissionController"]["replicas"] == 3
    assert values["global"]["image"]["registry"] == "registry.example.test:5443"
    assert values["reportsController"]["rbac"] == {
        "clusterRole": {"extraResources": [{"apiGroups": [""], "resources": ["pods/ephemeralcontainers"]}]}
    }
    for mode, task in (("wrong-registry", "Kyverno controller images and rollout"),
                       ("stale-ca", "matching Kyverno Helm installation Job")):
        (root / "mode").write_text(mode)
        result = run(smoke=True, overrides=overrides).assert_failure()
        assert task in result.stdout


def test_kyverno_refuses_invalid_inputs_and_foreign_state(kyverno_fixture):
    root, run = kyverno_fixture
    for overrides in ({"rke2_kyverno_reports_read_ephemeralcontainers": "true"},
                      {"rke2_kyverno_enabled": "true"}, {"rke2_kyverno_admission_replicas": 0},
                      {"rke2_kyverno_chart_repo": "http://charts.example.test/"}, {"rke2_kyverno_image_tags": {}},
                      {"rke2_kyverno_image_registry": "https://registry.example.test/"},
                      {"rke2_kyverno_chart_repo_ca_src": "/missing/ca.pem"}):
        run(overrides=overrides).assert_failure()
        assert not (root / "calls.jsonl").exists(), "Input validation must precede target commands"
    run(limit="server-b").assert_failure()
    assert not (root / "calls.jsonl").exists()
    run(overrides={"rke2_kyverno_enabled": False}).assert_success()
    assert not (root / "calls.jsonl").exists()

    for mode in ("foreign-namespace", "hcc", "api-error"):
        (root / "mode").write_text(mode)
        run().assert_failure()
        assert not (root / "manifests/kyverno.yaml").exists()
    (root / "mode").write_text("healthy")
    other = root / "other.yaml"
    other.write_text("foreign bytes\n")
    (root / "manifests/kyverno.yaml").symlink_to(other)
    run().assert_failure()
    assert other.read_text() == "foreign bytes\n"


def test_kyverno_rejects_unreviewed_chart_ca_before_target_commands(kyverno_fixture):
    root, run = kyverno_fixture
    ca = root / "chart-ca.pem"
    data = b"synthetic reviewed public CA bytes\n"
    overrides = {
        "rke2_kyverno_chart_repo_ca_src": str(ca),
        "rke2_kyverno_chart_repo_ca_sha256": hashlib.sha256(data).hexdigest(),
    }
    ca.write_bytes(b"unreviewed CA bytes\n")
    run(check=True, overrides=overrides).assert_failure()
    ca.write_bytes(b"x" * (1048576 + 1))
    run(check=True, overrides=overrides).assert_failure()
    ca.unlink()
    target = root / "other-ca.pem"
    target.write_bytes(data)
    ca.symlink_to(target)
    run(check=True, overrides=overrides).assert_failure()
    ca.unlink()
    run(check=True, overrides=overrides).assert_failure()
    assert not (root / "calls.jsonl").exists(), "CA admission must precede target commands"
    assert not (root / "manifests/kyverno.yaml").exists()


def test_kyverno_smoke_rejects_incomplete_readiness(kyverno_fixture):
    root, run = kyverno_fixture
    run().assert_success()
    before = (root / "manifests/kyverno.yaml").read_bytes()
    for mode, task in (("retained-old-pod", "Kyverno controller images and rollout"),
                       ("failed-release", "latest Kyverno Helm release to be deployed"),
                       ("stale-job", "matching Kyverno Helm installation Job"),
                       ("degraded", "Kyverno controller images and rollout"),
                       ("no-ca", "Kyverno policy validation webhook")):
        (root / "mode").write_text(mode)
        result = run(smoke=True, check=True).assert_failure()
        assert task in result.stdout
        assert (root / "manifests/kyverno.yaml").read_bytes() == before
