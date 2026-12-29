"""Passive per-guest observations for the IPv4 VXLAN profile. No dispatcher."""

import ipaddress
import json
import os
import re
import stat


_SOCKET = "unix:///run/k3s/containerd/containerd.sock"
_IMAGES = ["/var/lib/rancher/rke2/bin/crictl", "--runtime-endpoint", _SOCKET,
           "--image-endpoint", _SOCKET, "images", "-o", "json"]
_NAMES = ("agent", "operator", "portmap", "klipper")
_PORTS = {"udp": (8472,), "tcp": (9879, 9234, 9963)}
_FLAGS = {
    "kernel_bpf": "kernel-bpf-config",
    "kernel_network": "kernel-network-config",
    "kernel_vxlan": "kernel-vxlan-config",
    "cgroup_v2": "cgroup-v2-mount",
    "selinux_enforcing": "selinux-not-enforcing",
    "ipv4_forwarding": "ipv4-forwarding-disabled",
    "ipv4_interface": "node-ipv4-interface",
    "firewalld_stopped_disabled": "firewalld-requires-review",
    **{f"{proto}_{port}_unused": f"{proto}-{port}-in-use" for proto in _PORTS for port in _PORTS[proto]},
    **{name + "_cached": name + "-image-cache-review" for name in _NAMES},
}
_MOUNT = ("mounted", "unmounted", "incompatible")
_ENUMS = {
    "bpffs": _MOUNT,
    "cilium_cgroup": _MOUNT,
    "calico_mtu_label": ("container-file", "container-var-lib", "other", "absent"),
    "nft_filter_policy": ("none", "accept", "drop", "unavailable"),
}
_COUNTS = {"peer_routes": 5, "min_mtu_bytes": 65535}
ROUTE_STAGES = ("forwarding-read", "address-command", "address-json", "address-records", "interface-state",
                "interface-mtu", "peer-command", "peer-json", "peer-result", "peer-metrics", "peer-mtu")
STAGES = ("kernel", "mounts", "selinux", "routes", *ROUTE_STAGES, "firewall", "ports", "image-cache")


def _require(ok):
    if not ok:
        raise ValueError("invalid-host-evidence")


def assess(evidence):
    """Revalidate the complete wire schema before allowing any field into a report."""
    _require(type(evidence) is dict and evidence.keys() == _FLAGS.keys() | _ENUMS.keys() | _COUNTS.keys())
    _require(all(type(key) is str for key in evidence))
    _require(all(type(evidence[key]) is bool for key in _FLAGS))
    _require(all(type(evidence[k]) is str and evidence[k] in choices for k, choices in _ENUMS.items()))
    _require(all(type(evidence[k]) is int and 0 <= evidence[k] <= limit for k, limit in _COUNTS.items()))
    _require(evidence["ipv4_interface"] or evidence["peer_routes"] == 0)
    _require((evidence["peer_routes"] == 5) == (evidence["min_mtu_bytes"] > 0))

    blockers = [code for key, code in _FLAGS.items() if not evidence[key]]
    for key, code in (("bpffs", "bpffs-mount"), ("cilium_cgroup", "cilium-cgroup-mount")):
        if evidence[key] == "incompatible":
            blockers.append(code)
    if evidence["calico_mtu_label"] != "container-file":
        blockers.append("calico-mtu-label-review")
    if evidence["nft_filter_policy"] in ("drop", "unavailable"):
        blockers.append("nft-filter-requires-review")
    if evidence["peer_routes"] != 5:
        blockers.append("incomplete-peer-routes")
    elif evidence["min_mtu_bytes"] < 1500:  # Keep 1450 bytes after IPv4 VXLAN encapsulation.
        blockers.append("vxlan-mtu-review")
    return evidence.copy(), blockers


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _json(io, argv, *, route=None):
    if route:
        io.host_stage = route + "-command"
    output = io.call(argv, timeout=5)
    if route:
        io.host_stage = route + "-json"
    return json.loads(output, object_pairs_hook=_unique)


def _virtual(path):
    # procfs and sysfs do not provide reliable st_size values for io.read().
    limit = 4 * 1024 * 1024
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    _require(len(data) <= limit)
    return data.decode().splitlines()


def _kernel(io):
    release = os.uname().release
    _require(re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", release))
    config = _unique(re.findall(r"^CONFIG_(\w+)=(.*)$", io.read("/boot/config-" + release).decode(), re.M))
    core = ("BPF", "BPF_SYSCALL", "BPF_JIT", "BPF_EVENTS", "PERF_EVENTS", "CGROUPS", "CGROUP_BPF")
    net = ("NET", "INET", "NET_NS", "IP_MULTIPLE_TABLES", "NETFILTER", "NF_CONNTRACK", "NF_NAT",
           "VETH", "NET_CLS_ACT", "NET_CLS_BPF", "NET_ACT_BPF", "NET_SCH_INGRESS")
    return {"kernel_bpf": all(config.get(k) == "y" for k in core),
            "kernel_network": all(config.get(k) in ("y", "m") for k in net),
            "kernel_vxlan": config.get("VXLAN") in ("y", "m")}


def _mounts():
    supported = {line.split()[-1] for line in _virtual("/proc/filesystems")}
    mounts = {}
    for line in _virtual("/proc/self/mountinfo"):
        before, sep, after = line.partition(" - ")
        fields, fs = before.split(), after.split()
        _require(sep and len(fields) >= 6 and len(fs) == 3)
        rw = all("rw" in opts.split(",") for opts in (fields[5], fs[2]))
        mounts.setdefault(fields[4], []).append((fields[3], fs[0], rw))

    def state(path, kind):
        if kind not in supported:
            return "incompatible"
        if path not in mounts:
            return "unmounted"
        return "mounted" if mounts[path] == [("/", kind, True)] else "incompatible"

    # The chart can mount its own two filesystems on the predecessor.
    return {"cgroup_v2": state("/sys/fs/cgroup", "cgroup2") == "mounted",
            "cilium_cgroup": state("/run/cilium/cgroupv2", "cgroup2"),
            "bpffs": state("/sys/fs/bpf", "bpf")}


def _label(io):
    path = "/var/lib/calico/mtu"
    if not io.parents(path):
        return "absent"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return "absent"
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                 and info.st_nlink == 1 and not info.st_mode & 0o022)
        context = os.getxattr(fd, "security.selinux").removesuffix(b"\0")
    finally:
        os.close(fd)
    return {b"system_u:object_r:container_file_t:s0": "container-file",
            b"system_u:object_r:container_var_lib_t:s0": "container-var-lib"}.get(context, "other")


def _network(io, address, peers):
    ip = ["ip", "-j", "-4"]
    links = _json(io, ip + ["address", "show"], route="address")
    io.host_stage = "address-records"
    _require(type(links) is list and 0 < len(links) <= 1024)
    matches = [(link, addr) for link in links for addr in link["addr_info"]
               if addr["family"] == "inet" and addr["local"] == address]
    missing = {"ipv4_interface": False, "peer_routes": 0, "min_mtu_bytes": 0}
    if len(matches) != 1:
        return missing
    link, addr = matches[0]
    io.host_stage = "interface-state"
    _require(type(link["flags"]) is list and type(link["ifname"]) is str and link["ifname"])
    if (addr["scope"] != "global" or not {"UP", "LOWER_UP"} <= set(link["flags"])
            or "LOOPBACK" in link["flags"]):
        return missing
    io.host_stage = "interface-mtu"
    mtu = link["mtu"]
    _require(type(mtu) is int and 0 < mtu <= 65535)
    count = 0
    for index, peer in enumerate(peers, 1):
        # Local route lookup only; let the kernel choose the preferred source.
        io.route_peer = index
        routes = _json(io, ip + ["route", "get", peer], route="peer")
        io.host_stage = "peer-result"
        route, = routes
        if (route.get("type", "unicast") != "unicast" or route.get("dst") != peer
                or route.get("prefsrc") != address or route.get("dev") != link["ifname"]
                or route.get("flags", []) != []):
            continue
        count += 1
        io.host_stage = "peer-metrics"
        metrics = route.get("metrics", [])
        if type(metrics) is dict:
            metrics = [metrics]
        _require(type(metrics) is list and all(type(m) is dict for m in metrics))
        io.host_stage = "peer-mtu"
        for item in [route, *metrics]:
            if "mtu" in item:
                _require(type(item["mtu"]) is int and 0 < item["mtu"] <= 65535)
                mtu = min(mtu, item["mtu"])
    return {"ipv4_interface": True, "peer_routes": count, "min_mtu_bytes": mtu if count == 5 else 0}


def _nft(io):
    # Avoid requesting an unloaded netfilter subsystem. Only inspect base chain
    # policies; an accept policy says nothing about individual rules or delivery.
    try:
        os.stat("/sys/module/nf_tables")
    except FileNotFoundError:
        return "unavailable"
    entries = _json(io, ["nft", "-n", "-j", "list", "chains"])["nftables"]
    _require(type(entries) is list and 1 <= len(entries) <= 8192
             and type(entries[0]) is dict and type(entries[0].get("metainfo")) is dict)
    policies = set()
    for entry in entries[1:]:
        chain = entry["chain"]
        _require(("hook" in chain) == ("policy" in chain))
        if chain["family"] != "ip6" and "hook" in chain and chain["type"] == "filter":
            _require(chain["policy"] in ("accept", "drop"))
            policies.add(chain["policy"])
    return "drop" if "drop" in policies else "accept" if policies else "none"


def _ports():
    unused = {}
    for proto, ports in _PORTS.items():
        bound = set()
        for suffix, width in (("", 8), ("6", 32)):
            lines = _virtual("/proc/net/" + proto + suffix)
            header = lines[0].split() if lines else []
            _require(header[:2] == ["sl", "local_address"] and header[3:4] == ["st"])
            for line in lines[1:]:
                fields = line.split()
                _require(len(fields) >= 4 and re.fullmatch(rf"[0-9A-Fa-f]{{{width}}}:[0-9A-Fa-f]{{4}}", fields[1]))
                bound.add(int(fields[1][-4:], 16))
        unused.update({f"{proto}_{port}_unused": port not in bound for port in ports})
    return unused


def _references(images):
    _require(type(images) is dict and set(images) == set(_NAMES))
    refs = {}
    for name in _NAMES:
        image = images[name]
        _require(type(image) is str and len(image) <= 512)
        match = re.fullmatch(r"([a-z0-9.-]+(?::[0-9]{1,5})?(?:/[a-z0-9._-]+)+)"
                             r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(@sha256:[a-f0-9]{64})", image)
        _require(match)
        refs[name] = (image.split("@")[0], match[1] + match[2])
    _require(len({digest for _, digest in refs.values()}) == len(_NAMES))
    return refs


def _cache(io, refs):
    images = _json(io, _IMAGES)["images"]
    _require(type(images) is list and len(images) <= 2048)
    cached, klipper = set(), []
    tag, expected = refs["klipper"]
    for item in images:
        digests, tags = item["repoDigests"], item.get("repoTags", [])
        _require(all(type(group) is list and all(type(ref) is str for ref in group) for group in (digests, tags)))
        cached.update(digests)
        if tag in tags:
            klipper.append(expected in digests)
    # The bootstrap Job selects by tag. Only one CRI record may resolve it.
    return {name + "_cached": klipper == [True] if name == "klipper" else digest in cached
            for name, (_, digest) in refs.items()}


def collect(io, address, peers, images):
    """Reduce native reads on the guest. Failed observations never imply absence."""
    _require(type(peers) is list and len(peers) == 5)
    nodes = [address, *peers]
    _require(all(type(ip) is str and len(ip) <= 15 and str(ipaddress.IPv4Address(ip)) == ip for ip in nodes)
             and len(set(nodes)) == 6)
    refs = _references(images)
    io.host_stage = "kernel"
    result = _kernel(io)
    io.host_stage = "mounts"
    result.update(_mounts())
    io.host_stage = "selinux"
    result.update(selinux_enforcing=_virtual("/sys/fs/selinux/enforce") == ["1"], calico_mtu_label=_label(io))
    io.host_stage = "forwarding-read"
    # Linux can reject large /proc/sys reads with ENOMEM. Read the toggle plus one overflow byte.
    with open("/proc/sys/net/ipv4/ip_forward", "rb", buffering=0) as stream:
        forwarding = stream.read(3)
    _require(forwarding in (b"0\n", b"1\n"))
    result.update(ipv4_forwarding=forwarding == b"1\n", **_network(io, address, peers))
    io.host_stage = "firewall"
    service = io.call(["systemctl", "show", "firewalld.service",
                       "--property=LoadState,ActiveState,UnitFileState"], timeout=5)
    result["firewalld_stopped_disabled"] = sorted(service.splitlines()) == [
        "ActiveState=inactive", "LoadState=loaded", "UnitFileState=disabled"]
    result["nft_filter_policy"] = _nft(io)
    io.host_stage = "ports"
    result.update(_ports())
    io.host_stage = "image-cache"
    result.update(_cache(io, refs))
    return result
