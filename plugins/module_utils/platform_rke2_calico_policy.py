"""Target-side policy and address observations. Only the standard library is needed."""

import hashlib
import ipaddress
import json
import subprocess


POLICY_COUNT = 4
TUNNEL_COUNT = 6
TUNNEL_ANNOTATION = "projectcalico.org/IPv4VXLANTunnelAddr"
EMPTY_REPORT = {"policies": None, "tunnel_owners": None, "tunnel_mapping_sha256": None}


def require(condition):
    if not condition:
        raise ValueError("incomplete evidence")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def digest(mapping):
    require(isinstance(mapping, dict))
    return hashlib.sha256(json.dumps(mapping, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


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
        actual[identity] = digest(policy["spec"])
    shared = actual.keys() & expected.keys()
    matched = sum(actual[key] == expected[key] for key in shared)
    return {"matched": matched, "changed": len(shared) - matched,
            "missing": len(expected.keys() - actual.keys()), "unexpected": len(actual.keys() - expected.keys())}


def tunnel_addresses(io, nodes, pool):
    tunnels = {}
    live = {}
    for node in listing(io, "/api/v1/nodes", "Node"):
        meta = node["metadata"]
        name, uid = meta["name"], meta["uid"]
        require(isinstance(uid, str) and uid and "/" not in uid)
        internal = [item["address"] for item in node["status"]["addresses"] if item["type"] == "InternalIP"]
        require(name not in live and len(internal) == 1 and not meta.get("deletionTimestamp"))
        live[name] = internal[0]
        address = meta["annotations"][TUNNEL_ANNOTATION]
        require(isinstance(address, str) and ipaddress.IPv4Address(address) in pool and address not in tunnels)
        tunnels[address] = (name, uid)
    require(live == nodes and len(live) == len({uid for _, uid in tunnels.values()}) == TUNNEL_COUNT)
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


def allocations(io, nodes, pool):
    """Index all allocated slots once, including tunnels missing from the Node annotations."""
    affinities, allocated = {}, {}
    hosts = {"host:" + name for name in nodes}
    for block in listing(io, "/apis/crd.projectcalico.org/v1/ipamblocks", "IPAMBlock"):
        spec = block["spec"]
        network = ipaddress.IPv4Network(spec["cidr"])
        cidr = str(network)
        require(cidr == spec["cidr"] and network.prefixlen == 26 and network.subnet_of(pool) and cidr not in affinities)
        require(not block["metadata"].get("deletionTimestamp") and spec.get("deleted", False) is False
                and spec["affinity"] in hosts and type(spec["strictAffinity"]) is bool)
        affinities[cidr] = spec["affinity"]
        slots, attributes, free = spec["allocations"], spec["attributes"], spec["unallocated"]
        require(isinstance(slots, list) and len(slots) == network.num_addresses and isinstance(attributes, list)
                and isinstance(free, list) and all(type(i) is int for i in free)
                and sorted(free) == [i for i, index in enumerate(slots) if index is None])
        for i, index in enumerate(slots):
            if index is None:
                continue
            require(type(index) is int and 0 <= index < len(attributes))
            attr = attributes[index]
            require(isinstance(attr, dict) and attr.get("alternateOwnerAttrs", {}) == {})
            owner, handle = attr["secondary"], attr["handle_id"]
            require(isinstance(owner, dict) and all(isinstance(value, str) for value in owner.values())
                    and spec["affinity"] == "host:" + owner["node"] and isinstance(handle, str) and handle)
            allocated[str(network[i])] = (cidr, handle, owner)
    require(affinities)
    return affinities, allocated


def tunnel_evidence(tunnels, pods, allocated):
    require(tunnels.keys() <= allocated.keys())
    for address, (_, handle, owner) in allocated.items():
        if address in tunnels:
            node, _ = tunnels[address]
            require(address not in pods and owner.get("type") == "vxlanTunnelAddress" and owner["node"] == node
                    and "pod" not in owner and "namespace" not in owner and handle == "vxlan-tunnel-addr-" + node)
        else:
            require(not owner.get("type") and not handle.startswith("vxlan-tunnel-addr-"))
    # Ordinals expose owner swaps; the digest also binds address changes that preserve their order.
    ordinal = {owner: i for i, owner in enumerate(sorted(tunnels.values()), 1)}
    return {"tunnel_owners": [ordinal[tunnels[ip]] for ip in sorted(tunnels, key=ipaddress.IPv4Address)],
            "tunnel_mapping_sha256": digest(tunnels)}


def observe(io, request):
    # Keep the native typed-list checks and reject ambiguous or incomplete pages just as qualification does.
    def raw(path):
        response = json.loads(io.call(io.KUBECTL + ["get", "--raw=" + path]), object_pairs_hook=unique)
        meta = response["metadata"]
        remaining = meta.get("remainingItemCount", 0)
        require(type(remaining) is int and remaining == 0 and meta.get("continue", "") == "")
        return response

    io.raw = raw
    errors = (io.Rejected, OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError,
              IndexError, RecursionError)
    report = EMPTY_REPORT.copy()
    try:
        report["policies"] = compare_policies(io, request["policies"])
    except errors:
        pass  # Preserve independent tunnel evidence when the policy list is unreadable.
    try:
        nodes, pool = request["nodes"], ipaddress.IPv4Network(request["pool"])
        tunnels = tunnel_addresses(io, nodes, pool)
        pods = pod_addresses(io, nodes, pool)
        _, allocated = allocations(io, nodes, pool)
        report.update(tunnel_evidence(tunnels, pods, allocated))
    except errors:
        pass  # Never report a partial owner permutation as a valid baseline.
    return report
