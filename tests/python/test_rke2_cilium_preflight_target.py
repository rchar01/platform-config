"""Execute the collector and reused inspection/list checks with native I/O doubles."""

from __future__ import annotations

import copy
import importlib.util
import io as streams
import json
import os
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
# Independently pinned Calico operator v1.42.0 Linux default, not the collector's
# constant. See DefaultCNIDirectories and CNI_CONF_NAME in pkg/render/node.go.
CNI = "/etc/cni/net.d"
CRDS = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
LISTS = {
    "/api/v1/nodes": ("v1", "Node"),
    "/api/v1/services": ("v1", "Service"),
    "/api/v1/pods": ("v1", "Pod"),
    "/apis/apps/v1/deployments": ("apps/v1", "Deployment"),
    "/apis/apps/v1/daemonsets": ("apps/v1", "DaemonSet"),
    "/apis/helm.cattle.io/v1/helmcharts": ("helm.cattle.io/v1", "HelmChart"),
    "/apis/helm.cattle.io/v1/helmchartconfigs": ("helm.cattle.io/v1", "HelmChartConfig"),
    "/apis/k3s.cattle.io/v1/addons": ("k3s.cattle.io/v1", "Addon"),
    "/apis/batch/v1/jobs": ("batch/v1", "Job"),
    CRDS: ("apiextensions.k8s.io/v1", "CustomResourceDefinition"),
    "/apis/networking.k8s.io/v1/ingressclasses": ("networking.k8s.io/v1", "IngressClass"),
    "/apis/networking.k8s.io/v1/servicecidrs": ("networking.k8s.io/v1", "ServiceCIDR"),
    "/apis/networking.k8s.io/v1/networkpolicies": ("networking.k8s.io/v1", "NetworkPolicy"),
}
CUSTOM = {
    "/apis/crd.projectcalico.org/v1/ippools": ("crd.projectcalico.org/v1", "IPPool"),
    "/apis/crd.projectcalico.org/v1/networkpolicies": ("crd.projectcalico.org/v1", "NetworkPolicy"),
    "/apis/operator.tigera.io/v1/installations": ("operator.tigera.io/v1", "Installation"),
    "/apis/policy.networking.k8s.io/v1alpha2/adminnetworkpolicies": ("policy.networking.k8s.io/v1alpha2", "AdminNetworkPolicy"),
}
KUBECTL = ["/var/lib/rancher/rke2/bin/kubectl", "--kubeconfig=/etc/rancher/rke2/rke2.yaml",
           "--server=https://127.0.0.1:6443", "--request-timeout=20s", "--cache-dir=/dev/null"]
ETCD = ["-n", "kube-system", "exec", "etcd-server1", "-c", "etcd", "--", "/usr/local/bin/etcdctl",
        "--endpoints=https://127.0.0.1:2379", "--dial-timeout=5s", "--command-timeout=10s",
        "--cacert=/var/lib/rancher/rke2/server/tls/etcd/server-ca.crt",
        "--cert=/var/lib/rancher/rke2/server/tls/etcd/server-client.crt",
        "--key=/var/lib/rancher/rke2/server/tls/etcd/server-client.key"]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "roles/rke2/files" / (name + ".py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def crd(plural, group, kind, version="v1"):
    # Native typed lists may omit item GVK; the real io.listing must restore it.
    return {"metadata": {"name": plural + "." + group}, "spec": {
        "group": group, "names": {"plural": plural, "kind": kind}, "scope": "Cluster",
        "versions": [{"name": version, "served": True, "storage": True}],
    }}


def snapshot(root):
    return {str(path.relative_to(root)): (
        path.lstat().st_mode, path.lstat().st_mtime_ns, path.lstat().st_ctime_ns,
        os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None,
    ) for path in root.rglob("*")}


@pytest.fixture
def target(tmp_path, monkeypatch):
    io, collector = load("ingress_none_target"), load("cilium_preflight")
    root = tmp_path / "target"
    root.mkdir()
    calls, reads, opens = [], [], []

    def location(path):
        path = Path(path)
        return path if path.is_relative_to(root) else root / str(path).lstrip("/")

    def write(path, data, mode=0o644):
        path = location(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        path.chmod(mode)
        return path

    write(io.CONFIG, "cni: calico\nnode-name: server1\n", 0o600)
    write(io.RECORD, '{"stage":"complete"}', 0o600)
    for role in ("server", "agent"):
        write("/etc/sysconfig/rke2-" + role, "HOME=/root\nRKE2_SELINUX=true\n")
    write(io.MANIFESTS + "/rke2-calico.yaml", "kind: HelmChart\n")
    write("/usr/lib/os-release", '# Vendor comments may contain unbalanced "quotes\n'
          'NAME="Rocky Linux"\nID="rocky"\nVERSION_ID="10.1"\n# user\'s system\n')
    location("/etc/os-release").symlink_to("../usr/lib/os-release")
    conflist = {"cniVersion": "0.3.1", "name": "k8s-pod-network", "plugins": [
        {"type": "calico", "ipam": {"type": "calico-ipam"},
         "kubernetes": {"kubeconfig": CNI + "/calico-kubeconfig"}},
        {"type": "portmap"}, {"type": "bandwidth"},
    ]}
    write(CNI + "/10-calico.conflist", json.dumps(conflist))
    write(CNI + "/calico-kubeconfig", "synthetic-credential-must-not-be-read", 0o600)
    write(CNI + "/token", "synthetic-token-must-not-be-read", 0o600)

    # Relocate native filesystem I/O only. The actual parents/read/files checks
    # run against real modes, links and bytes; fixture ownership represents root.
    def root_stat(info):
        fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
        if info.st_uid == os.getuid():
            fields["st_uid"] = 0
        if info.st_gid == os.getgid():
            fields["st_gid"] = 0
        return SimpleNamespace(**fields)

    def native_open(path, flags, *args, **kwargs):
        assert not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        opens.append(str(path))
        assert Path(path).name not in ("calico-kubeconfig", "token")
        return os.open(location(path), flags, *args, **kwargs)

    def walk(path, **kwargs):
        for parent, dirs, names in os.walk(location(path), **kwargs):
            yield "/" + str(Path(parent).relative_to(root)), dirs, names

    def forbidden(*args, **kwargs):
        pytest.fail("target mutation attempted")

    native_os = SimpleNamespace(**vars(os))
    native_os.path = SimpleNamespace(**vars(os.path))
    native_os.path.lexists = lambda path: os.path.lexists(location(path))
    native_os.path.samefile = lambda left, right: (left, right) == ("/proc/4242/exe", "/usr/bin/rke2")
    native_os.readlink = lambda path: "/usr/bin/rke2" if path == "/proc/4242/exe" else os.readlink(location(path))
    native_os.lstat = lambda path: root_stat(os.lstat(location(path)))
    native_os.fstat = lambda fd: root_stat(os.fstat(fd))
    native_os.open = native_open
    native_os.walk = walk
    native_os.scandir = lambda path: os.scandir(location(path))
    for name in ("mkdir", "makedirs", "unlink", "remove", "rmdir", "rename", "replace", "chmod", "chown", "write"):
        setattr(native_os, name, forbidden)
    monkeypatch.setattr(io, "os", native_os)
    monkeypatch.setattr(collector, "os", native_os)
    protected_read = io.read

    def read(path, *args, **kwargs):
        reads.append(path)
        return protected_read(path, *args, **kwargs)

    monkeypatch.setattr(io, "read", read)
    monkeypatch.setattr(collector.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(collector.platform, "release", lambda: "6.12.0-fixture")
    proc = {"/proc/4242/cmdline": b"/usr/bin/rke2 server\0",
            "/proc/4242/environ": b"HOME=/root\0RKE2_SELINUX=true\0"}

    def proc_open(path, mode):
        assert mode == "rb" and path in proc
        opens.append(path)
        return streams.BytesIO(proc[path])

    monkeypatch.setattr(io, "open", proc_open, raising=False)
    api: dict = {path: {"apiVersion": version, "kind": kind + "List", "metadata": {}, "items": []}
           for path, (version, kind) in {**LISTS, **CUSTOM}.items()}
    api[CRDS]["items"] = [
        crd("ippools", "crd.projectcalico.org", "IPPool"),
        crd("networkpolicies", "crd.projectcalico.org", "NetworkPolicy"),
        crd("installations", "operator.tigera.io", "Installation"),
        crd("adminnetworkpolicies", "policy.networking.k8s.io", "AdminNetworkPolicy", "v1alpha2"),
        crd("widgets", "unrelated.example.test", "Widget"),
    ]
    api["/api/v1/namespaces/kube-system"] = {
        "kind": "Namespace", "apiVersion": "v1", "metadata": {"name": "kube-system", "uid": "synthetic-namespace"},
    }
    api["/apis"] = {"kind": "APIGroupList", "apiVersion": "v1", "groups": [
        {"name": name} for name in ("crd.projectcalico.org", "operator.tigera.io", "policy.networking.k8s.io")
    ]}
    api["/readyz"] = "ok"
    members = {"members": [{"ID": 1, "name": "server1-abc", "isLearner": False}]}
    etcd = [{"Status": {"header": {"cluster_id": 10, "member_id": 1}, "leader": 1}}]

    def call(argv, data=None, timeout=30, optional=False):
        calls.append(list(argv))
        assert data is None and 0 < timeout <= 30
        if argv[:2] == ["systemctl", "show"]:
            assert len(argv) == 4 and argv[2] in ("rke2-server.service", "rke2-agent.service")
            role = argv[2].split("-")[1].split(".")[0]
            proc["/proc/4242/cmdline"] = ("/usr/bin/rke2 " + role + "\0").encode()
            return ("LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=4242\n"
                    "InvocationID=fixture\nExecStart={ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 " + role + " ; }\n"
                    "Environment=\nEnvironmentFiles=\nDropInPaths=\nUser=\n"
                    "FragmentPath=/usr/lib/systemd/system/rke2-" + role + ".service")
        if argv == ["/usr/bin/rke2", "--version"]:
            return "rke2 version v1.35.5+rke2r2 (fixture)"
        assert argv[:len(KUBECTL)] == KUBECTL
        command = argv[len(KUBECTL):]
        if command == ETCD + ["member", "list", "--write-out=json"]:
            assert not optional
            return json.dumps(members)
        if command == ETCD + ["endpoint", "status", "--write-out=json"]:
            assert not optional
            return json.dumps(etcd)
        assert len(command) == 2 and command[0] == "get" and command[1].startswith("--raw=")
        path = command[1][6:]
        endpoint = path.removesuffix("?limit=500")
        assert path == endpoint + ("?limit=500" if endpoint in LISTS or endpoint in CUSTOM else "")
        assert optional == (endpoint == "/readyz")
        value = api[endpoint]  # Unknown, broad or Secret reads fail here.
        return value if isinstance(value, str) else json.dumps(value)

    real_call = io.call
    monkeypatch.setattr(io, "call", call)
    return SimpleNamespace(io=io, collector=collector, calls=calls, reads=reads, opens=opens, api=api,
                           root=root, location=location, write=write, native_os=native_os, call=call,
                           real_call=real_call, conflist=conflist, members=members, etcd=etcd,
                           observe=lambda role="server", node="server1": collector.observe(io, {"role": role, "node": node}))


@pytest.mark.parametrize("role", ["agent", "server"])
def test_observation_reuses_real_inspection_without_target_mutations(target, role):
    before = snapshot(target.root)
    result = target.observe(role)
    assert snapshot(target.root) == before
    assert result["config"] == "cni: calico\nnode-name: server1\n"
    assert result["record"] == {"stage": "complete"}
    assert result["service"]["ActiveState"] == "active"
    assert result["version"].startswith("rke2 version v1.35.5+rke2r2")
    assert result["cmdline"] == ["/usr/bin/rke2 " + role]
    assert result["executable"] == "/usr/bin/rke2" and result["executable_matches_installed"] is True
    assert result["rke2_environment"] == ["RKE2_SELINUX=true"]
    assert result["env_files"]["/etc/sysconfig/rke2-" + role] == "HOME=/root\nRKE2_SELINUX=true\n"
    assert result["platform"] == {"id": "rocky", "major": 10, "arch": "x86_64", "kernel": "6.12.0-fixture"}
    assert result["cni_files"] == ["10-calico.conflist"] and result["cni_config"] == target.conflist
    assert [path for path in target.reads if path.startswith(CNI)] == [CNI + "/10-calico.conflist"]
    assert "/etc/os-release" not in target.reads
    assert "synthetic-credential" not in json.dumps(result) and "synthetic-token" not in json.dumps(result)
    if role == "agent":
        assert "cluster" not in result and "manifests" not in result
        assert result["api_ready"] is False
        assert len(target.calls) == 2
        assert all(call[0] in ("systemctl", "/usr/bin/rke2") for call in target.calls)
        return
    assert result["api_ready"] is True and result["manifests"] == {"rke2-calico.yaml": "kind: HelmChart\n"}
    cluster = result["cluster"]
    assert set(cluster) == {"objects", "custom_resources", "kubernetes_policies", "api_groups", "members", "etcd"}
    assert cluster["objects"][0] == target.api["/api/v1/namespaces/kube-system"]
    assert cluster["members"] == target.members and cluster["etcd"] == target.etcd
    assert cluster["custom_resources"] == {
        "ippools.crd.projectcalico.org": [], "networkpolicies.crd.projectcalico.org": [],
        "installations.operator.tigera.io": [], "adminnetworkpolicies.policy.networking.k8s.io": [],
    }
    queried = [call[-1][6:] for call in target.calls if call[-1].startswith("--raw=")]
    expected = ["/readyz", "/api/v1/namespaces/kube-system", "/apis"]
    expected += [path + "?limit=500" for path in {**LISTS, **CUSTOM}]
    assert sorted(queried) == sorted(expected)
    assert target.calls[-2:] == [KUBECTL + ETCD + operation for operation in (
        ["member", "list", "--write-out=json"], ["endpoint", "status", "--write-out=json"],
    )]
    assert not any("secret" in part.lower() for call in target.calls for part in call)


def test_invalid_requests_fail_before_any_io(target):
    requests = [None, [], {}, {"role": "server"}, {"role": "agent", "node": "server1", "action": "inspect"}]
    requests += [{"role": role, "node": "server1"} for role in (None, [], 1, True, "Server", "server\n", "worker")]
    requests += [{"role": "server", "node": node} for node in (
        None, [], 1, True, "", "Server1", "server_1", "-server", "server-", "server..test", "server.test.",
        "../server", "server/exec", "server?x=y", "server\n", "a" * 64, ".".join(["a" * 63] * 4),
    )]
    for request in requests:
        with pytest.raises(target.io.Rejected, match="invalid-observation-request"):
            target.collector.observe(target.io, request)
    assert target.calls == target.reads == target.opens == []
    for name in ("a", "server-1", "node.example.test", "a" * 63):
        assert "cluster" not in target.observe("agent", name)


def test_os_release_observes_other_platforms_without_admission(target, monkeypatch):
    target.write("/usr/lib/os-release", "# user's machine\nID=other_linux\nVERSION_ID='42.3'\nNAME=\"Other's Linux\"\n")
    monkeypatch.setattr(target.collector.platform, "machine", lambda: "aarch64")
    assert target.observe("agent")["platform"] == {
        "id": "other_linux", "major": 42, "arch": "aarch64", "kernel": "6.12.0-fixture",
    }


def test_os_release_requires_bounded_unambiguous_literals(target):
    for data, reason in [
        ("ID=rocky\n", "invalid-os-release"),
        ("ID=rocky\nID=other\nVERSION_ID=10\n", "invalid-os-release"),
        ("ID=rocky\nVERSION_ID=10\nVERSION_ID=11\n", "invalid-os-release"),
        ("ID=rocky\nVERSION_ID=$(command)\n", "invalid-os-release"),
        ('ID="rocky\nVERSION_ID=10\n', "invalid-os-release"),
        ('ID="rock""y"\nVERSION_ID=10\n', "invalid-os-release"),
        ("ID=Rocky\nVERSION_ID=10\n", "invalid-os-release"),
        ("ID=rocky\nVERSION_ID=10-beta\n", "invalid-os-release"),
        ("#" * 65537, "os-release-too-large"),
    ]:
        target.write("/usr/lib/os-release", data)
        with pytest.raises(target.io.Rejected, match=reason):
            target.observe("agent")
    target.location("/usr/lib/os-release").unlink()
    with pytest.raises(target.io.Rejected, match="missing-file"):
        target.observe("agent")


def test_cni_reports_sorted_active_names_without_reading_other_contents(target):
    for name in ("99-extra.json", "01-extra.conf", "30-extra.conflist", "ignored.conf.bak"):
        target.write(CNI + "/" + name, "not JSON; do not read")
    result = target.observe("agent")
    assert result["cni_files"] == ["01-extra.conf", "10-calico.conflist", "30-extra.conflist", "99-extra.json"]
    assert [path for path in target.reads if path.startswith(CNI)] == [CNI + "/10-calico.conflist"]


def test_cni_does_not_fall_back_to_rke2_internal_directory(target):
    shutil.rmtree(target.location(CNI))
    target.write("/var/lib/rancher/rke2/agent/etc/cni/net.d/10-calico.conflist", json.dumps(target.conflist))
    before = snapshot(target.root)
    with pytest.raises(target.io.Rejected, match="^missing-cni-directory$"):
        target.observe("agent")
    assert snapshot(target.root) == before


@pytest.mark.parametrize("fault,reason", [
    ("missing-parent", "missing-cni-directory"), ("missing-directory", "missing-cni-directory"),
    ("empty-directory", "missing-calico-conflist"), ("missing-calico", "missing-calico-conflist"),
    ("parent-link", "unsafe-parent"), ("directory-link", "unsafe-parent"),
    ("writable-parent", "unsafe-parent"), ("writable-directory", "unsafe-parent"),
    ("file-link", "unsafe-cni-file"), ("ignored-link", "unsafe-cni-file"),
    ("hardlink", "unsafe-cni-file"), ("writable-file", "unsafe-cni-file"),
    ("active-directory", "unsafe-cni-file"), ("fifo", "unsafe-cni-file"),
    ("oversized", "unsafe-cni-file"),
])
def test_incomplete_or_unsafe_cni_paths_fail_without_writes(target, fault, reason):
    directory = target.location(CNI)
    config = directory / "10-calico.conflist"
    if fault in ("missing-parent", "missing-directory", "empty-directory"):
        shutil.rmtree(directory.parent if fault == "missing-parent" else directory)
        if fault == "empty-directory":
            directory.mkdir()
    elif fault in ("parent-link", "directory-link"):
        path = directory.parent if fault == "parent-link" else directory
        replacement = path.with_name(path.name + "-original")
        path.rename(replacement)
        path.symlink_to(replacement)
    elif fault in ("writable-parent", "writable-directory", "writable-file"):
        path = directory.parent if fault == "writable-parent" else directory if fault == "writable-directory" else config
        path.chmod(0o777)
    elif fault == "hardlink":
        os.link(config, directory / "linked")
    elif fault == "ignored-link":
        (directory / "ignored").symlink_to(config)
    elif fault == "oversized":
        with config.open("wb") as stream:
            stream.truncate(target.io.MAX_FILE + 1)
    else:
        config.unlink()
        if fault == "file-link":
            config.symlink_to(directory / "token")
        elif fault == "active-directory":
            config.mkdir()
        elif fault == "fifo":
            os.mkfifo(config)
    before = snapshot(target.root)
    with pytest.raises(target.io.Rejected, match=reason):
        target.observe()
    assert snapshot(target.root) == before
    assert not any("--raw=/api" in part for call in target.calls for part in call)


@pytest.mark.parametrize("path,field,value", [
    (CNI, "st_uid", 12345), (CNI + "/10-calico.conflist", "st_uid", 12345),
    (CNI + "/10-calico.conflist", "st_gid", 12345),
])
def test_cni_metadata_rejects_foreign_ownership(target, monkeypatch, path, field, value):
    lstat = target.native_os.lstat

    def foreign(candidate):
        info = lstat(candidate)
        if target.location(candidate) == target.location(path):
            setattr(info, field, value)
        return info

    monkeypatch.setattr(target.native_os, "lstat", foreign)
    with pytest.raises(target.io.Rejected, match="unsafe-parent|unsafe-cni-file"):
        target.observe("agent")


def test_cni_requires_object_json_and_at_most_64_active_files(target):
    for invalid in ("not-json", "[]", "null", "1"):
        target.write(CNI + "/10-calico.conflist", invalid)
        with pytest.raises((target.io.Rejected, ValueError)):
            target.observe("agent")
    target.write(CNI + "/10-calico.conflist", json.dumps(target.conflist))
    for index in range(63):
        target.write(CNI + f"/extra-{index:02}.conf", "not read")
    assert len(target.observe("agent")["cni_files"]) == 64
    target.write(CNI + "/overflow.conf", "not read")
    with pytest.raises(target.io.Rejected, match="too-many-cni-files"):
        target.observe("agent")


def test_typed_items_and_colliding_policy_kinds_remain_separate(target):
    for path in ("/api/v1/nodes", "/apis/networking.k8s.io/v1/servicecidrs",
                 "/apis/networking.k8s.io/v1/networkpolicies", "/apis/crd.projectcalico.org/v1/networkpolicies"):
        target.api[path]["items"] = [{"metadata": {"name": "synthetic"}}]
    cluster = target.observe()["cluster"]
    assert {obj["kind"] for obj in cluster["objects"]} == {"Namespace", "CustomResourceDefinition", "Node", "ServiceCIDR"}
    assert cluster["kubernetes_policies"][0]["apiVersion"] == "networking.k8s.io/v1"
    assert cluster["custom_resources"]["networkpolicies.crd.projectcalico.org"][0]["apiVersion"] == "crd.projectcalico.org/v1"


@pytest.mark.parametrize("endpoint", ["/api/v1/nodes", "/apis/networking.k8s.io/v1/servicecidrs",
                                      "/apis/networking.k8s.io/v1/networkpolicies", *CUSTOM])
def test_missing_kind_is_not_empty_success_and_pagination_is_refused(target, endpoint):
    original = copy.deepcopy(target.api[endpoint])
    for change, reason in [
        (lambda doc: doc.pop("kind"), "unexpected-list-identity"),
        (lambda doc: doc.update(kind="List"), "unexpected-list-identity"),
        (lambda doc: doc.update(kind="SecretList"), "unexpected-list-identity"),
        (lambda doc: doc.update(apiVersion="other/v1"), "unexpected-list-identity"),
        (lambda doc: doc.pop("items"), "incomplete-list"),
        (lambda doc: doc.update(items={}), "incomplete-list"),
        (lambda doc: doc.update(metadata=[]), "incomplete-list"),
        (lambda doc: doc["metadata"].update({"continue": "next-page"}), "incomplete-list"),
        (lambda doc: doc.update(items=[None]), "invalid-list-item"),
        (lambda doc: doc.update(items=[{"kind": "Secret"}]), "invalid-list-item"),
        (lambda doc: doc.update(items=[{"apiVersion": "other/v1"}]), "invalid-list-item"),
        (lambda doc: doc.update(items=[{}] * 501), "too-many-api-items"),
    ]:
        target.api[endpoint] = copy.deepcopy(original)
        change(target.api[endpoint])
        with pytest.raises(target.io.Rejected, match=reason):
            target.observe()
    target.api[endpoint] = original
    assert target.observe()["cluster"]["kubernetes_policies"] == []


def test_namespace_requires_exact_object_envelope(target):
    endpoint = "/api/v1/namespaces/kube-system"
    original = copy.deepcopy(target.api[endpoint])
    for value in ([], {}, {**original, "kind": "NamespaceList"}, {**original, "apiVersion": "other/v1"},
                  {**original, "metadata": []}, {**original, "metadata": {"name": "default"}}):
        target.api[endpoint] = value
        with pytest.raises(target.io.Rejected, match="invalid-namespace-object"):
            target.observe()


def test_api_group_discovery_retains_aggregated_calico_without_querying_it(target):
    target.api["/apis"]["groups"].append({"name": "projectcalico.org", "versions": [{"version": "v3"}]})
    assert "projectcalico.org" in target.observe()["cluster"]["api_groups"]
    assert not any("/apis/projectcalico.org/" in part for call in target.calls for part in call)
    original = copy.deepcopy(target.api["/apis"])
    for value in ([], {}, {**original, "kind": "List"}, {**original, "apiVersion": "other/v1"},
                  {**original, "groups": None}, {**original, "groups": [None]},
                  {**original, "groups": [{"name": "../other"}]},
                  {**original, "groups": [{"name": "apps"}] * 2}):
        target.api["/apis"] = value
        with pytest.raises(target.io.Rejected, match="invalid-api-groups"):
            target.observe()


def test_discovered_crds_require_safe_identity_and_one_exact_served_version(target):
    original = copy.deepcopy(target.api[CRDS]["items"])
    for change in (
        lambda obj: obj.update(spec=[]),
        lambda obj: obj["spec"].update(group="crd.projectcalico.org/../secrets"),
        lambda obj: obj["spec"]["names"].update(plural="ippools?limit=1"),
        lambda obj: obj["spec"]["names"].update(plural="../secrets"),
        lambda obj: obj["spec"]["names"].update(kind="IPPool/List"),
        lambda obj: obj["metadata"].update(name="wrong.crd.projectcalico.org"),
        lambda obj: obj["spec"].update(versions=None),
        lambda obj: obj["spec"].update(versions=[]),
        lambda obj: obj["spec"]["versions"][0].update(served=False),
        lambda obj: obj["spec"]["versions"][0].update(served="true"),
        lambda obj: obj["spec"]["versions"][0].update(name="v3"),
        lambda obj: obj["spec"]["versions"].append({"name": "v2", "served": True}),
        lambda obj: obj["spec"]["versions"].append({"name": "v1", "served": False}),
    ):
        target.api[CRDS]["items"] = copy.deepcopy(original)
        change(target.api[CRDS]["items"][0])
        with pytest.raises(target.io.Rejected):
            target.observe()
    target.api[CRDS]["items"] = copy.deepcopy(original)
    target.api[CRDS]["items"][0]["spec"]["versions"].append({"name": "v2", "served": False})
    assert target.observe()["cluster"]["custom_resources"]["ippools.crd.projectcalico.org"] == []
    for index in (2, 3):
        target.api[CRDS]["items"] = copy.deepcopy(original)
        target.api[CRDS]["items"][index]["spec"]["versions"][0]["name"] = "v1alpha1"
        with pytest.raises(target.io.Rejected, match="unqualified-served-crd-version"):
            target.observe()
    target.api[CRDS]["items"] = original + [copy.deepcopy(original[0])]
    with pytest.raises(target.io.Rejected, match="invalid-crd"):
        target.observe()
    target.api[CRDS]["items"] = [copy.deepcopy(original[0])] * 65
    with pytest.raises(target.io.Rejected, match="too-many-cni-crds"):
        target.observe()


@pytest.mark.parametrize("endpoint", ["/api/v1/namespaces/kube-system", "/apis", *LISTS, *CUSTOM])
def test_api_failures_never_become_empty_lists(target, monkeypatch, endpoint):
    def failed(argv, **kwargs):
        if argv[-1].split("?", 1)[0] == "--raw=" + endpoint:
            assert not kwargs.get("optional", False)
            raise target.io.Rejected("native-command-failed")
        return target.call(argv, **kwargs)

    monkeypatch.setattr(target.io, "call", failed)
    with pytest.raises(target.io.Rejected, match="native-command-failed"):
        target.observe()


@pytest.mark.parametrize("operation", ["member", "endpoint"])
def test_etcd_failure_is_not_retried_or_hidden(target, monkeypatch, operation):
    attempts = []

    def failed(argv, **kwargs):
        if len(argv) >= 3 and argv[-3] == operation:
            attempts.append(argv)
            raise target.io.Rejected("native-command-failed")
        return target.call(argv, **kwargs)

    monkeypatch.setattr(target.io, "call", failed)
    with pytest.raises(target.io.Rejected, match="native-command-failed"):
        target.observe()
    assert len(attempts) == 1


def test_cumulative_serialized_observations_are_bounded_during_collection(target, monkeypatch):
    local = target.observe("agent")
    # Each response fits; the combined observations exceed the native output cap.
    limit = len(json.dumps(local).encode()) + 6000
    monkeypatch.setattr(target.io, "MAX_OUTPUT", limit)
    for endpoint in ("/api/v1/nodes", "/api/v1/services"):
        target.api[endpoint]["items"] = [{"metadata": {"name": "synthetic", "annotation": "x" * 4000}}]
        assert len(json.dumps(target.api[endpoint]).encode()) < limit
    with pytest.raises(target.io.Rejected, match="observation-too-large"):
        target.observe()
    assert not any("exec" in command for command in target.calls)
    assert not any("--raw=/api/v1/pods?limit=500" in command for command in target.calls)


@pytest.mark.parametrize("program,reason,timeout", [
    ("raise SystemExit(1)", "native-command-failed", 30),
    ("import time; time.sleep(10)", "native-timeout", 0.1),
    ("print('x' * 32769)", "native-output-too-large", 30),
])
def test_real_native_command_bounds_propagate_through_collector(target, monkeypatch, program, reason, timeout):
    monkeypatch.setattr(target.io, "MAX_OUTPUT", 32768)

    def call(argv, **kwargs):
        if argv[-1] == "--raw=/api/v1/nodes?limit=500":
            return target.real_call([sys.executable, "-c", program], timeout=timeout)
        return target.call(argv, **kwargs)

    monkeypatch.setattr(target.io, "call", call)
    with pytest.raises(target.io.Rejected, match=reason):
        target.observe()
