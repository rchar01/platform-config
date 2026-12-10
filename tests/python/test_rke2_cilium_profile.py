"""Render the migration candidate with the actual RKE2 chart and Klipper Helm."""

import hashlib
import os
from pathlib import Path

import pytest
import yaml


def test_pinned_cilium_render(repo_root, tmp_path, command_runner):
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

    hcc = yaml.safe_load((repo_root / "migrations/files/rke2-cilium-config.yaml").read_text())
    assert hcc["apiVersion"] == "helm.cattle.io/v1" and hcc["kind"] == "HelmChartConfig"
    assert hcc["metadata"] == {"name": "rke2-cilium", "namespace": "kube-system"}
    assert set(hcc["spec"]) == {"valuesContent", "failurePolicy"}
    assert hcc["spec"]["failurePolicy"] == "abort"
    values = tmp_path / "values.yaml"
    values.write_text(hcc["spec"]["valuesContent"])
    # These are RKE2's IPv4 HelmChart.spec.set inputs. Klipper passes the
    # boolean-looking prime value via --set and the remaining strings via --set-string.
    rendered = command_runner.run([
        helm, "template", "rke2-cilium", chart, "--namespace=kube-system", "--kube-version=1.35.5",
        "--values", values, "--set", "global.prime.enabled=false", "--set-string",
        "global.clusterCIDR=10.42.0.0/16,global.clusterCIDRv4=10.42.0.0/16,global.clusterCIDRv6=,"
        "global.clusterDNS=10.43.0.10,global.clusterDomain=cluster.local,global.serviceCIDR=10.43.0.0/16,"
        "global.rke2DataDir=/var/lib/rancher/rke2,global.systemDefaultIngressClass=none,"
        "global.systemDefaultRegistry=,global.cattle.systemDefaultRegistry=",
    ]).assert_success()
    objects = [obj for obj in yaml.safe_load_all(rendered.stdout) if obj]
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
        images.update(container["image"] for container in pod.get("initContainers", []) + pod["containers"])
    assert images == {
        "docker.io/rancher/mirrored-cilium-cilium:v1.19.3@sha256:2fc150a148f9aa6685cb122d2bc6c6e503bce981135a9963fa2e0971f6bc4161",
        "docker.io/rancher/mirrored-cilium-operator-generic:v1.19.3@sha256:3bdeea7e10c7793c98cf013a8f2c6d0519509b0750cac3e086f2bc414e083e12",
        "docker.io/rancher/hardened-cni-plugins:v1.9.1-build20260511@sha256:04c328ea6da7f96bd4e78cdf8d82a75fe277ceff75fe8869c39cb357be34b421",
    }
