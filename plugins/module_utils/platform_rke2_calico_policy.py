"""Target-side policy and address observations. Only the standard library is needed."""

import hashlib
import ipaddress
import json
import subprocess


CLASSES = ("pod", "tunnel", "neither", "unknown")
TUNNEL_ANNOTATION = "projectcalico.org/IPv4VXLANTunnelAddr"


def require(condition):
    if not condition:
        raise ValueError("incomplete evidence")


def spec_digest(spec):
    require(isinstance(spec, dict))
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def listing(io, path, kind):
    # The same bounded native GET/typed-list/pagination reader as the CNI preflight.
    items = io.listing(path, kind)
    require(len(items) <= 500)
    return items


def compare_policies(io, expected):
    actual = {}
    for policy in listing(io, "/apis/networking.k8s.io/v1/networkpolicies", "NetworkPolicy"):
        meta = policy["metadata"]
        require(all(isinstance(meta[key], str) and meta[key] and "/" not in meta[key] for key in ("namespace", "name")))
        identity = meta["namespace"] + "/" + meta["name"]
        require(identity not in actual and not meta.get("deletionTimestamp"))
        actual[identity] = spec_digest(policy["spec"])
    shared = actual.keys() & expected.keys()
    matched = sum(actual[key] == expected[key] for key in shared)
    return {"matched": matched, "changed": len(shared) - matched,
            "missing": len(expected.keys() - actual.keys()), "unexpected": len(actual.keys() - expected.keys())}


def tunnel_addresses(io, nodes, pool):
    tunnels = {}
    live = {}
    for node in listing(io, "/api/v1/nodes", "Node"):
        meta = node["metadata"]
        name = meta["name"]
        internal = [item["address"] for item in node["status"]["addresses"] if item["type"] == "InternalIP"]
        require(name not in live and len(internal) == 1 and not meta.get("deletionTimestamp"))
        live[name] = internal[0]
        address = meta["annotations"][TUNNEL_ANNOTATION]
        require(isinstance(address, str) and ipaddress.IPv4Address(address) in pool and address not in tunnels)
        tunnels[address] = name
    require(live == nodes)
    return tunnels


def pod_addresses(io, nodes, pool):
    pods = {}
    for pod in listing(io, "/api/v1/pods", "Pod"):
        spec, meta, status = pod["spec"], pod["metadata"], pod["status"]
        require(type(spec.get("hostNetwork", False)) is bool)
        phase = status["phase"]
        require(phase in ("Pending", "Running", "Succeeded", "Failed", "Unknown"))
        address = status.get("podIP")
        if address is None or address == "":
            require(status.get("podIPs", []) == [] and phase not in ("Running", "Unknown"))
            continue
        require(isinstance(address, str) and status.get("podIPs") == [{"ip": address}])
        if spec.get("hostNetwork", False):
            require(ipaddress.IPv4Address(address) not in pool)
            continue
        require(ipaddress.IPv4Address(address) in pool)
        owner = None
        if phase in ("Running", "Pending") and not meta.get("deletionTimestamp") and spec.get("nodeName") in nodes:
            require(all(isinstance(meta.get(key), str) and meta[key] for key in ("namespace", "name")))
            owner = (meta["namespace"], meta["name"], spec["nodeName"])
        # Terminal/deleting Pods and duplicate IP claims are not current ownership proof.
        pods[address] = owner if address not in pods else None
    return pods


def allocation_blocks(io, nodes, pool):
    blocks = {}
    affinities = {"host:" + name for name in nodes}
    for block in listing(io, "/apis/crd.projectcalico.org/v1/ipamblocks", "IPAMBlock"):
        spec = block["spec"]
        network = ipaddress.IPv4Network(spec["cidr"])
        require(network.subnet_of(pool) and not any(network.overlaps(other) for other in blocks))
        require(not block["metadata"].get("deletionTimestamp") and spec.get("deleted", False) is False
                and spec["affinity"] in affinities and type(spec["strictAffinity"]) is bool)
        require(isinstance(spec["allocations"], list) and len(spec["allocations"]) == network.num_addresses
                and isinstance(spec["attributes"], list) and isinstance(spec["unallocated"], list))
        blocks[network] = spec
    require(blocks)
    return blocks


def allocation(address, blocks):
    ip = ipaddress.IPv4Address(address)
    for network, block in blocks.items():
        if ip in network:
            slot = int(ip) - int(network.network_address)
            index = block["allocations"][slot]
            free = block["unallocated"]
            require(all(type(i) is int and 0 <= i < network.num_addresses for i in free)
                    and len(set(free)) == len(free) and (slot in free) == (index is None))
            if index is not None:
                require(type(index) is int and 0 <= index < len(block["attributes"]))
                attr = block["attributes"][index]
                require(isinstance(attr, dict) and attr.get("alternateOwnerAttrs", {}) == {})
                # This predecessor uses strict affinity; never use the block owner alone.
                require(block["affinity"] == "host:" + attr["secondary"]["node"])
                return attr
    return None


def classify(address, tunnels, pods, blocks):
    attr = allocation(address, blocks)
    if attr is None:
        return "neither" if address not in tunnels and address not in pods else "unknown"
    owner = attr["secondary"]
    require(isinstance(owner, dict) and all(isinstance(value, str) for value in owner.values()))
    if address in tunnels:
        node = tunnels[address]
        if (address not in pods and owner.get("type") == "vxlanTunnelAddress" and owner.get("node") == node
                and "pod" not in owner and "namespace" not in owner and attr.get("handle_id") == "vxlan-tunnel-addr-" + node):
            return "tunnel"
    elif (address in pods and pods[address] is not None and not owner.get("type")
          and pods[address] == (owner.get("namespace"), owner.get("pod"), owner.get("node"))):
        return "pod"
    return "unknown"


def observe(io, request):
    errors = (io.Rejected, OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError,
              IndexError, RecursionError)
    report = {"policies": None, "issuer_sources": ["unknown"] * 3}
    try:
        report["policies"] = compare_policies(io, request["policies"])
    except errors:
        pass  # An unreadable policy list is not seven missing policies.
    try:
        nodes, pool = request["nodes"], ipaddress.IPv4Network(request["pool"])
        tunnels = tunnel_addresses(io, nodes, pool)
        pods = pod_addresses(io, nodes, pool)
        blocks = allocation_blocks(io, nodes, pool)
    except errors:
        return report
    for i, address in enumerate(request["candidates"]):
        try:
            report["issuer_sources"][i] = classify(address, tunnels, pods, blocks)
        except errors:
            continue  # Keep a malformed allocation unknown without losing independent results.
    return report
