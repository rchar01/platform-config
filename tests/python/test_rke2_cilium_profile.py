"""Exercise the installed-profile comparison with the actual RKE2 chart and Klipper Helm."""

import copy
import hashlib
import os
from pathlib import Path

import pytest
import yaml

from test_rke2_cilium_guard import admitted_pod


def test_pinned_cilium_render(repo_root, tmp_path, command_runner, monkeypatch):
    monkeypatch.syspath_prepend(str(repo_root / "plugins/module_utils"))
    import platform_rke2_cilium_profile as verifier

    helm = os.environ.get("PLATFORM_CONFIG_TEST_HELM")
    chart = os.environ.get("PLATFORM_CONFIG_TEST_RKE2_CILIUM_CHART")
    if not chart:
        pytest.skip("requires the local RKE2 v1.35.5+rke2r2 Cilium chart and Klipper Helm")
    assert helm
    for path, digest in (
        (helm, "8c24b1841896d08d07fee34508d3044cbff7a2fe4cc5a9e5c481841c69f0c89f"),
        (chart, "d90538d9f21c3e8de62aa7f70d269bf1439c07010b749d670a1b5645d71f265d"),
    ):
        with Path(path).open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    assert verifier.sha(Path(chart).read_bytes()) == verifier.ARCHIVE_SHA

    assert not (repo_root / "migrations/files/rke2-cilium-config.yaml").exists()
    hcc = yaml.safe_load(verifier.canonical())
    assert hcc["apiVersion"] == "helm.cattle.io/v1" and hcc["kind"] == "HelmChartConfig"
    assert hcc["metadata"] == {"name": "rke2-cilium", "namespace": "kube-system"}
    assert set(hcc["spec"]) == {"valuesContent", "failurePolicy"}
    assert hcc["spec"]["failurePolicy"] == "abort"
    values = tmp_path / "values.yaml"
    values.write_text(hcc["spec"]["valuesContent"])
    # These are RKE2's IPv4 HelmChart.spec.set inputs. Klipper passes the
    # boolean-looking prime value via --set and the remaining strings via --set-string.
    args = [
        helm, "template", "rke2-cilium", chart, "--namespace=kube-system", "--kube-version=1.35.5",
        "--set", "global.prime.enabled=false", "--set-string",
        "global.clusterCIDR=10.42.0.0/16,global.clusterCIDRv4=10.42.0.0/16,global.clusterCIDRv6=,"
        "global.clusterDNS=10.43.0.10,global.clusterDomain=cluster.local,global.serviceCIDR=10.43.0.0/16,"
        "global.rke2DataDir=/var/lib/rancher/rke2,global.systemDefaultIngressClass=none,"
        "global.systemDefaultRegistry=,global.cattle.systemDefaultRegistry=",
    ]
    baseline = command_runner.run(args).assert_success().stdout
    with pytest.raises(verifier.Invalid, match="release-manifest-drift"):
        verifier.manifest(baseline)
    defaults = verifier.core.index({"objects": verifier.core.documents(baseline)})
    default_config = defaults["ConfigMap/kube-system/cilium-config"]["data"]
    assert default_config["policy-default-local-cluster"] == "true"
    assert default_config["policy-cidr-match-mode"] == ""
    rendered = command_runner.run([*args, "--values", values]).assert_success()
    objects = list(verifier.manifest(rendered.stdout).values())
    assert len(objects) == 18
    configs = [obj["data"] for obj in objects if (obj["kind"], obj["metadata"]["name"]) == ("ConfigMap", "cilium-config")]
    config, = configs
    expected = {
        "enable-ipv4": "true", "enable-ipv6": "false", "ipam": "kubernetes", "k8s-require-ipv4-pod-cidr": "true",
        "kube-proxy-replacement": "false", "routing-mode": "tunnel", "tunnel-protocol": "vxlan", "tunnel-port": "8472",
        "cni-exclusive": "false", "cni-chaining-mode": "portmap", "enable-k8s-networkpolicy": "true",
        "enable-policy": "default",
        "write-cni-conf-when-ready": "/host/etc/cni/net.d/05-cilium.conflist",
        "policy-default-local-cluster": "false", "cluster-id": "0", "policy-cidr-match-mode": "nodes",
    }
    assert {key: config[key] for key in expected} == expected
    assert config.get("policy-audit-mode", "false") == "false"

    workloads = [obj for obj in objects if obj["kind"] in {
        "Pod", "DaemonSet", "Deployment", "StatefulSet", "Job", "CronJob", "ReplicaSet",
    }]
    assert [(obj["kind"], obj["metadata"]["name"]) for obj in workloads] == [
        ("DaemonSet", "cilium"), ("Deployment", "cilium-operator"),
    ]
    images = set()
    for obj in workloads:
        pod = obj["spec"]["template"]["spec"]
        assert pod["hostNetwork"] is True
        verifier.pod_spec(pod, pod)
        admitted = admitted_pod(pod, "worker")
        for volume in admitted["volumes"]:
            if "configMap" in volume:
                volume["configMap"].setdefault("defaultMode", 420)
            if "hostPath" in volume:
                volume["hostPath"].setdefault("type", "")
        verifier.pod_spec(admitted, pod, running=True)
        default = defaults[verifier.core.key(obj)]["spec"]["template"]["spec"]
        assert all("@sha256:" not in c["image"] for c in default.get("initContainers", []) + default["containers"])
        images.update(container["image"] for container in pod.get("initContainers", []) + pod["containers"])
    assert images == {
        "docker.io/rancher/mirrored-cilium-cilium:v1.19.3@sha256:2fc150a148f9aa6685cb122d2bc6c6e503bce981135a9963fa2e0971f6bc4161",
        "docker.io/rancher/mirrored-cilium-operator-generic:v1.19.3@sha256:3bdeea7e10c7793c98cf013a8f2c6d0519509b0750cac3e086f2bc414e083e12",
        "docker.io/rancher/hardened-cni-plugins:v1.9.1-build20260511@sha256:04c328ea6da7f96bd4e78cdf8d82a75fe277ceff75fe8869c39cb357be34b421",
    }
    for obj in workloads:
        pod = obj["spec"]["template"]["spec"]
        for field in ("containers", "initContainers"):
            for index, container in enumerate(pod.get(field, [])):
                for image in (container["image"].split("@")[0], next(i for i in images if i != container["image"])):
                    drift = copy.deepcopy(pod)
                    drift[field][index]["image"] = image
                    with pytest.raises(verifier.Invalid, match="container-profile-drift"):
                        verifier.pod_spec(drift, pod)
