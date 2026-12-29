"""Passive qualification with synthetic native output and relocated guest files."""

import io
import json
import os
import re
from types import SimpleNamespace

import pytest

from test_rke2_cilium_preflight_target import load, snapshot, target  # noqa: F401


ADDRESS = "192.0.2.1"
PEERS = [f"192.0.2.{i}" for i in range(2, 7)]
PRIVATE = "synthetic-private-data"
IMAGES = {name: f"images.example.test:5000/{PRIVATE}/{name}:v1@sha256:{char * 64}"
          for name, char in zip(("agent", "operator", "portmap", "klipper"), "abcd")}
CONFIG = "/boot/config-6.12-fixture"
MTU = "/var/lib/calico/mtu"
MOUNTS = "/proc/self/mountinfo"
FORWARD = "/proc/sys/net/ipv4/ip_forward"
FIREWALL = ("systemctl", "show", "firewalld.service", "--property=LoadState,ActiveState,UnitFileState")
NFT = ("nft", "-n", "-j", "list", "chains")
IP = ("ip", "-j", "-4")
SOCKET = "unix:///run/k3s/containerd/containerd.sock"
CRI = ("/var/lib/rancher/rke2/bin/crictl", "--runtime-endpoint", SOCKET,
       "--image-endpoint", SOCKET, "images", "-o", "json")
GOOD = {
    "kernel_bpf": True, "kernel_network": True, "kernel_vxlan": True, "cgroup_v2": True,
    "cilium_cgroup": "unmounted", "bpffs": "unmounted", "selinux_enforcing": True,
    "calico_mtu_label": "container-file", "ipv4_forwarding": True, "ipv4_interface": True,
    "peer_routes": 5, "min_mtu_bytes": 1500, "firewalld_stopped_disabled": True,
    "nft_filter_policy": "accept", "udp_8472_unused": True, "tcp_9879_unused": True,
    "tcp_9234_unused": True, "tcp_9963_unused": True, "agent_cached": True,
    "operator_cached": True, "portmap_cached": True, "klipper_cached": True,
}


@pytest.fixture
def guest(target):
    host = load("cilium_qualify_host")
    config = target.write(CONFIG, "".join("CONFIG_" + k + "=y\n" for k in (
        "BPF", "BPF_SYSCALL", "BPF_JIT", "BPF_EVENTS", "CGROUP_BPF", "CGROUPS", "PERF_EVENTS",
        "NET", "INET", "NET_NS", "IP_MULTIPLE_TABLES", "NETFILTER", "NF_CONNTRACK", "NF_NAT",
        "VETH", "NET_CLS_ACT", "NET_ACT_BPF",
    )) + "CONFIG_VXLAN=m\nCONFIG_NET_CLS_BPF=m\nCONFIG_NET_SCH_INGRESS=m\n")
    mtu = target.write(MTU, PRIVATE)
    files = {
        "/proc/filesystems": "nodev\tcgroup2\nnodev\tbpf\n",
        MOUNTS: "2 1 0:1 / /sys/fs/cgroup rw,nosuid shared:2 - cgroup2 cgroup rw\n",
        "/sys/fs/selinux/enforce": "1", FORWARD: "1\n",
        **{"/proc/net/" + proto: " sl local_address rem_address st tx_queue rx_queue\n"
           for proto in ("udp", "udp6", "tcp", "tcp6")},
    }
    link = {"ifname": PRIVATE, "flags": ["UP", "LOWER_UP"], "mtu": 1500, "addr_info": [
        {"family": "inet", "local": ADDRESS, "scope": "global"},
        {"family": "inet", "local": "192.0.2.99", "scope": "global"}]}
    routes = {peer: {"dst": peer, "dev": PRIVATE, "prefsrc": ADDRESS, "flags": [], "cache": []}
              for peer in PEERS}
    responses = {
        FIREWALL: "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled",
        NFT: {"nftables": [{"metainfo": {}}, {"chain": {"family": "inet", "name": PRIVATE,
                            "type": "filter", "hook": "input", "policy": "accept"}}]},
        IP + ("address", "show"): [link],
        **{IP + ("route", "get", peer): [route] for peer, route in routes.items()},
        CRI: {"images": [{"repoDigests": [image.replace(":v1@", "@")], "repoTags": [image.split("@")[0]]}
                         for image in IMAGES.values()]},
    }
    g = SimpleNamespace(host=host, config=config, mtu=mtu, files=files, link=link, routes=routes,
                        responses=responses, context=b"system_u:object_r:container_file_t:s0\0", nft=True)

    def call(argv, *, timeout):
        assert type(argv) is list and 0 < timeout <= 5
        target.calls.append(tuple(argv))
        value = responses[tuple(argv)]  # Reject every other command, endpoint and option.
        if isinstance(value, Exception):
            raise value
        return value if type(value) is str else json.dumps(value)

    class Sysctl(io.BytesIO):
        def read(self, size=-1):
            # Linux can reject a large /proc/sys read before returning even two bytes.
            assert 0 < size <= 3
            return super().read(size)

    def virtual(path, mode, *, buffering=-1):
        assert mode == "rb"
        if path == FORWARD:
            assert buffering == 0  # Bound the underlying kernel read as well.
            return Sysctl(files[path].encode())
        return io.BytesIO(files[path].encode())

    def getxattr(fd, name):
        assert os.fstat(fd).st_ino == mtu.stat().st_ino and name == "security.selinux"
        return g.context

    def stat(path):
        assert path == "/sys/module/nf_tables"
        if not g.nft:
            raise FileNotFoundError

    host.open = virtual
    host.os = SimpleNamespace(uname=lambda: SimpleNamespace(release="6.12-fixture"), stat=stat,
                              open=target.native_os.open, fstat=target.native_os.fstat, close=os.close,
                              getxattr=getxattr, O_RDONLY=os.O_RDONLY, O_NONBLOCK=os.O_NONBLOCK,
                              O_NOFOLLOW=os.O_NOFOLLOW)
    target.io.call = call
    g.collect = lambda: host.collect(target.io, ADDRESS, PEERS, IMAGES)
    g.assess = lambda: host.assess(json.loads(json.dumps(g.collect())))
    return g


def test_only_fixed_local_reads_and_bounded_summary(guest, target, capsys):
    before = snapshot(target.root)
    assert guest.assess() == (GOOD, [])
    assert sorted(target.calls) == sorted(guest.responses)
    assert target.reads == [CONFIG] and target.opens == [CONFIG, MTU]
    assert snapshot(target.root) == before
    assert capsys.readouterr() == ("", "")


def test_bad_inputs_never_reach_guest_io(guest, target):
    for peers in (None, PEERS[:4], PEERS + [ADDRESS], [PEERS[0]] * 5,
                  *([bad, *PEERS[1:]] for bad in (ADDRESS, True, 1, "::1", "node.test", "--help"))):
        with pytest.raises(ValueError):
            guest.host.collect(target.io, ADDRESS, peers, IMAGES)
    for images in ({}, dict(IMAGES, extra=PRIVATE), dict(IMAGES, agent=IMAGES["operator"]),
                   dict(IMAGES, agent="images.example.test/repo:v1"), dict(IMAGES, klipper=False)):
        with pytest.raises(ValueError):
            guest.host.collect(target.io, ADDRESS, PEERS, images)
    assert target.calls == target.reads == target.opens == []


def test_kernel_and_mount_requirements_allow_chart_automount(guest):
    guest.files["/proc/filesystems"] = "nodev\tcgroup2\n"
    assert guest.assess() == (dict(GOOD, bpffs="incompatible"), ["bpffs-mount"])
    guest.files["/proc/filesystems"] += "nodev\tbpf\n"
    guest.files[MOUNTS] += ("3 1 0:2 / /sys/fs/bpf rw - bpf bpf rw\n"
                            "4 1 0:1 / /run/cilium/cgroupv2 rw - cgroup2 cgroup rw\n")
    assert guest.assess() == (dict(GOOD, bpffs="mounted", cilium_cgroup="mounted"), [])
    guest.config.write_text(guest.config.read_text().replace("BPF_SYSCALL=y", "BPF_SYSCALL=m")
                            .replace("NET_CLS_BPF=m", "NET_CLS_BPF=n").replace("VXLAN=m", "VXLAN=n"))
    guest.files[MOUNTS] = guest.files[MOUNTS].replace("/sys/fs/cgroup rw", "/sys/fs/cgroup ro").replace(
        "bpf bpf rw", "tmpfs tmpfs rw").replace("/run/cilium/cgroupv2 rw", "/run/cilium/cgroupv2 ro")
    assert set(guest.assess()[1]) == {"kernel-bpf-config", "kernel-network-config", "kernel-vxlan-config",
                                     "cgroup-v2-mount", "bpffs-mount", "cilium-cgroup-mount"}


def test_label_risk_is_independent_of_enforcement_and_never_exposes_context(guest):
    guest.context = b"system_u:object_r:container_var_lib_t:s0"
    assert guest.assess() == (dict(GOOD, calico_mtu_label="container-var-lib"), ["calico-mtu-label-review"])
    guest.context = b"system_u:object_r:container_file_t:s0:" + PRIVATE.encode()
    guest.files["/sys/fs/selinux/enforce"] = "0"
    assert guest.assess() == (dict(GOOD, selinux_enforcing=False, calico_mtu_label="other"),
                              ["selinux-not-enforcing", "calico-mtu-label-review"])
    guest.mtu.unlink()
    assert guest.assess()[0]["calico_mtu_label"] == "absent"
    guest.mtu.symlink_to(guest.config)
    with pytest.raises(OSError):
        guest.collect()


def test_ipv4_interface_and_all_five_preferred_routes_required(guest):
    for field in ("dev", "prefsrc", "dst", "type"):
        route = guest.routes[PEERS[-1]]
        original = route.copy()
        route[field] = "unexpected"
        assert guest.assess() == (dict(GOOD, peer_routes=4, min_mtu_bytes=0), ["incomplete-peer-routes"])
        route.clear()
        route.update(original)
    guest.files[FORWARD] = "0\n"
    guest.link["flags"].remove("LOWER_UP")
    assert set(guest.assess()[1]) == {"ipv4-forwarding-disabled", "node-ipv4-interface", "incomplete-peer-routes"}
    guest.link["flags"].append("LOWER_UP")
    guest.responses[IP + ("address", "show")].append(guest.link.copy())
    assert guest.assess()[0]["ipv4_interface"] is False


def test_route_failures_locate_the_read_or_validation_step(guest, target, monkeypatch):
    addresses = IP + ("address", "show")
    peer = IP + ("route", "get", PEERS[-1])
    for stage, source, key, value in (
        ("forwarding-read", guest.files, FORWARD, None),
        ("forwarding-read", guest.files, FORWARD, "1"),
        ("forwarding-read", guest.files, FORWARD, "1\n0"),
        ("forwarding-read", guest.files, FORWARD, "2\n"),
        ("address-command", guest.responses, addresses, FileNotFoundError(PRIVATE)),
        ("address-json", guest.responses, addresses, PRIVATE),
        ("address-records", guest.responses, addresses, [{"ifname": PRIVATE}]),
        ("interface-state", guest.link, "flags", PRIVATE),
        ("interface-mtu", guest.link, "mtu", None),
        ("peer-command", guest.responses, peer, target.io.Rejected("native-timeout")),
        ("peer-json", guest.responses, peer, '{"dst":"one","dst":"two"}'),
        ("peer-result", guest.responses, peer, []),
        ("peer-metrics", guest.routes[PEERS[-1]], "metrics", PRIVATE),
        ("peer-mtu", guest.routes[PEERS[-1]], "mtu", True),
    ):
        with monkeypatch.context() as patch:
            if value is None:
                patch.delitem(source, key)
            else:
                patch.setitem(source, key, value)
            with pytest.raises((KeyError, ValueError, OSError, target.io.Rejected)):
                guest.collect()
            assert target.io.host_stage == stage and stage in guest.host.ROUTE_STAGES
            if stage.startswith("peer-"):
                assert target.io.route_peer == 5
    assert FIREWALL not in target.calls


def test_mtu_includes_interface_and_lower_route_metrics(guest):
    guest.link["mtu"] = 9000
    guest.routes[PEERS[0]]["mtu"] = 1500
    assert guest.assess() == (GOOD, [])
    guest.routes[PEERS[-1]]["metrics"] = [{"mtu": 1499}]
    assert guest.assess() == (dict(GOOD, min_mtu_bytes=1499), ["vxlan-mtu-review"])
    guest.routes[PEERS[0]]["mtu"] = True
    with pytest.raises(ValueError):
        guest.collect()


def test_firewall_and_filter_policy_review_without_loading_modules(guest, target):
    guest.responses[FIREWALL] = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled"
    guest.responses[NFT]["nftables"][1]["chain"]["policy"] = "drop"
    assert guest.assess() == (dict(GOOD, firewalld_stopped_disabled=False, nft_filter_policy="drop"),
                              ["firewalld-requires-review", "nft-filter-requires-review"])
    guest.responses[NFT]["nftables"][1]["chain"].pop("hook")
    with pytest.raises(ValueError):
        guest.collect()
    guest.nft = False
    target.calls.clear()
    summary, blockers = guest.assess()
    assert NFT not in target.calls and summary["nft_filter_policy"] == "unavailable"
    assert "nft-filter-requires-review" in blockers


def test_conflicts_match_local_port_and_protocol_in_both_families(guest):
    def bind(proto, port, remote=0):
        addr = "0" * (32 if proto.endswith("6") else 8)
        state = "07" if proto.startswith("udp") else "0A"
        guest.files["/proc/net/" + proto] += f"  1: {addr}:{port:04X} {addr}:{remote:04X} {state}\n"

    bind("udp", 9234, 8472)
    bind("tcp6", 8472, 9879)
    assert guest.assess() == (GOOD, [])
    for proto, port in (("udp6", 8472), ("tcp", 9879), ("tcp6", 9234), ("tcp", 9963)):
        bind(proto, port)
    assert set(guest.assess()[1]) == {"udp-8472-in-use", "tcp-9879-in-use", "tcp-9234-in-use", "tcp-9963-in-use"}


def test_only_exact_manifest_references_count_as_cached(guest):
    images = guest.responses[CRI]["images"]
    ref, = images[0]["repoDigests"]
    images[0] = {"id": ref.partition("@")[2], "repoTags": [IMAGES["agent"].split("@")[0]],
                 "repoDigests": [ref.replace("agent@", "other@"), ref[:-1] + "1"]}
    assert guest.assess() == (dict(GOOD, agent_cached=False), ["agent-image-cache-review"])
    images.clear()
    assert set(guest.assess()[1]) == {name + "-image-cache-review" for name in IMAGES}


def test_tag_only_bootstrap_job_needs_tag_and_digest_on_the_same_image(guest):
    images = guest.responses[CRI]["images"]
    images[0]["repoTags"] = []  # The agent is addressed by digest.
    assert guest.assess() == (GOOD, [])
    tag = images[-1]["repoTags"].pop()
    images.append({"repoTags": [tag], "repoDigests": ["unrelated"]})
    assert guest.assess() == (dict(GOOD, klipper_cached=False), ["klipper-image-cache-review"])


def test_incomplete_or_malformed_reads_cannot_prove_absence(guest, target):
    guest.responses[CRI] = target.io.Rejected("native-timeout")
    with pytest.raises(target.io.Rejected, match="native-timeout"):
        guest.collect()
    assert target.calls.count(CRI) == 1
    for value in ('{"images":[],"images":[]}', {"images": False}, {"images": [{"repoDigests": "not-a-list"}]}):
        guest.responses[CRI] = value
        with pytest.raises(ValueError):
            guest.collect()
    guest.responses[CRI] = {"images": []}
    for value in ("", " sl local_address rem_address st\npartial\n", "a" * 4194305):
        guest.files["/proc/net/tcp6"] = value
        with pytest.raises(ValueError):
            guest.collect()


def test_controller_rejects_missing_extra_coerced_and_inconsistent_fields():
    host = load("cilium_qualify_host")
    invalid = [None, [], {}, dict(GOOD, extra=PRIVATE), dict(GOOD, min_mtu_bytes=65536),
               dict(GOOD, peer_routes=6), dict(GOOD, peer_routes=4), dict(GOOD, min_mtu_bytes=0),
               dict(GOOD, ipv4_interface=False)]
    for key, value in GOOD.items():
        invalid.append({k: v for k, v in GOOD.items() if k != key})
        bad = [None, PRIVATE, [], {}, "true", 1.0]
        bad += [0, 1] if type(value) is bool else [False, True, -1]
        invalid.extend({**GOOD, key: item} for item in bad)
    for evidence in invalid:
        with pytest.raises(ValueError, match="^invalid-host-evidence$"):
            host.assess(evidence)
    failed = {k: False if type(v) is bool else v for k, v in GOOD.items()}
    failed.update(peer_routes=0, min_mtu_bytes=0)
    _, blockers = host.assess(failed)
    assert blockers and all(re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", code) for code in blockers)
