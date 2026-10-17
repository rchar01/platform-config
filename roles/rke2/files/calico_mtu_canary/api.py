"""Protected, read-only operator/writer API observation for one compiled NODE.

Pins: operator v1.42.0 (d52eb950de28b06f90623544ee09f322d931651b), Calico
v3.32.0. API declarations do not authenticate image bytes or actual runtime
processes. Only actor_request carries Pod/container coordinates, through no_log
transport. Every observation requires the exact controller-compiled COHORT_SIZE.
"""

import hashlib
import json
import posixpath
import re


REPAIR_DIRECTORY = "/var/lib/calico"
REPAIR_DS_PATH = "/apis/apps/v1/namespaces/calico-system/daemonsets/calico-node"
REPAIR_IMAGES = ("docker.io/rancher/mirrored-calico-node:v3.32.0", "rancher/mirrored-calico-node:v3.32.0")
REPAIR_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
REPAIR_CID = re.compile(r"containerd://[0-9a-f]{64}\Z")
REPAIR_IMAGE_ID = re.compile(
    r"(?:sha256:[0-9a-f]{64}|(?:docker-pullable://)?(?:docker.io/)?"
    r"rancher/mirrored-calico-node@sha256:[0-9a-f]{64})\Z")


def number(mapping, key):
    if key not in mapping:
        return {"state": "absent", "value": None}
    value = mapping[key]
    if type(value) is int and 0 <= value < 2**63:
        return {"state": "integer", "value": value}
    return {"state": "invalid", "value": None}


def read_object(io, resource, kind, name):
    obj = io.raw("/apis/operator.tigera.io/v1/" + resource + "/" + name)
    io.require(isinstance(obj, dict) and obj.get("apiVersion") == "operator.tigera.io/v1"
               and obj.get("kind") == kind, "invalid-status-object")
    meta = obj.get("metadata")
    io.require(isinstance(meta, dict) and meta.get("name") == name and not meta.get("namespace")
               and isinstance(meta.get("uid"), str) and 0 < len(meta["uid"]) <= 128
               and not meta.get("deletionTimestamp"), "invalid-status-object")
    io.require(isinstance(obj.get("status", {}), dict), "invalid-status-object")
    return obj


def degraded_message(io, obj, generation):
    conditions = obj.get("status", {}).get("conditions")
    io.require(isinstance(conditions, list) and len(conditions) <= 16
               and all(isinstance(row, dict) for row in conditions), "invalid-classification-condition")
    matches = [row for row in conditions if row.get("type") == "Degraded"]
    io.require(len(matches) == 1, "invalid-classification-condition")
    condition = matches[0]
    io.require(condition.get("status") == "True" and condition.get("reason") == "ResourceReadError"
               and type(condition.get("observedGeneration")) is int
               and condition["observedGeneration"] == generation, "unqualified-classification-condition")
    message = condition.get("message")
    io.require(isinstance(message, str) and 0 < len(message.encode("utf-8")) <= 32768,
               "invalid-classification-message")
    return message


def canary_readiness(io, installation, tigera, generation):
    health, predecessor = [], []
    for obj, availability in ((installation, "Ready"), (tigera, "Available")):
        rows = obj.get("status", {}).get("conditions", [])
        io.require(isinstance(rows, list) and len(rows) <= 16, "canary-conditions")
        selected = {}
        for kind in (availability, "Progressing", "Degraded"):
            values = [row for row in rows if isinstance(row, dict) and row.get("type") == kind]
            io.require(len(values) == 1 and type(values[0].get("observedGeneration")) is int
                       and values[0]["observedGeneration"] == generation and values[0].get("status") in ("True", "False"),
                       "canary-conditions")
            selected[kind] = values[0]["status"]
        health.append(selected[availability] == "True" and selected["Progressing"] == selected["Degraded"] == "False")
        predecessor.append(selected[availability] == "False" and selected["Progressing"] == "False" and selected["Degraded"] == "True")
    if all(health):
        return True, ["none", "none"]
    io.require(all(predecessor), "canary-health-disagreement")
    messages = [degraded_message(io, obj, generation) for obj in (installation, tigera)]
    # This is the only admitted classification from the diagnostic predecessor.
    # Compare complete messages locally; never export messages or their hashes.
    io.require(messages[0] == messages[1] and all(message.split("\n", 1)[0] in (
        "error reading network MTU: open /var/lib/calico/mtu: permission denied",
        "error reading network MTU: read /var/lib/calico/mtu: permission denied") for message in messages),
        "canary-mtu-predecessor")
    return False, ["permission_denied", "permission_denied"]


def object_identity(io, obj, kind, namespace, name=None):
    io.require(isinstance(obj, dict) and obj.get("apiVersion") == ("v1" if kind == "Pod" else "apps/v1")
               and obj.get("kind") == kind, "invalid-mtu-identity")
    meta = obj.get("metadata")
    io.require(isinstance(meta, dict) and meta.get("namespace") == namespace
               and isinstance(meta.get("name"), str) and 0 < len(meta["name"]) <= 253
               and (name is None or meta["name"] == name)
               and isinstance(meta.get("uid"), str) and 0 < len(meta["uid"]) <= 128,
               "invalid-mtu-identity")
    return meta


def controller_owner(obj, kind, name, uid):
    refs = obj["metadata"].get("ownerReferences")
    return (isinstance(refs, list) and len(refs) == 1 and isinstance(refs[0], dict)
            and refs[0].get("apiVersion") == "apps/v1" and refs[0].get("kind") == kind
            and refs[0].get("name") == name and refs[0].get("uid") == uid and refs[0].get("controller") is True)


def operator_mount(io, pod_spec):
    io.require(isinstance(pod_spec, dict), "invalid-mtu-pod-spec")
    containers = pod_spec.get("containers")
    io.require(isinstance(containers, list) and len(containers) == 1 and isinstance(containers[0], dict)
               and containers[0].get("name") == "tigera-operator"
               and containers[0].get("image") in ("docker.io/rancher/mirrored-calico-operator:v1.42.0",
                                                 "rancher/mirrored-calico-operator:v1.42.0")
               and pod_spec.get("initContainers", []) == [], "unqualified-mtu-container")
    volumes, mounts = pod_spec.get("volumes"), containers[0].get("volumeMounts")
    io.require(isinstance(volumes, list) and len(volumes) <= 32 and all(isinstance(v, dict) for v in volumes)
               and isinstance(mounts, list) and len(mounts) <= 32 and all(isinstance(v, dict) for v in mounts), "invalid-mtu-mounts")
    selected = [v for v in volumes if v.get("name") == "var-lib-calico"]
    io.require(len(selected) == 1 and set(selected[0]) == {"name", "hostPath"}, "unexpected-mtu-volume")
    hostpath = selected[0]["hostPath"]
    io.require(isinstance(hostpath, dict) and set(hostpath) <= {"path", "type"}
               and hostpath.get("path") == "/var/lib/calico" and hostpath.get("type", "") == "", "unexpected-mtu-hostpath")
    selected_mounts = []
    for mount in mounts:
        path = mount.get("mountPath")
        io.require(isinstance(path, str) and path.startswith("/") and posixpath.normpath(path) == path
                   and "//" not in path and all(ord(c) >= 32 and ord(c) != 127 for c in path), "unsafe-mount-path")
        if mount.get("name") == "var-lib-calico":
            io.require(path == "/var/lib/calico" and mount.get("readOnly") is True
                       and mount.get("subPath", "") == "" and mount.get("subPathExpr", "") == ""
                       and mount.get("mountPropagation", "None") == "None"
                       and mount.get("recursiveReadOnly", "Disabled") == "Disabled"
                       and set(mount) <= {"name", "mountPath", "readOnly", "subPath", "subPathExpr", "mountPropagation", "recursiveReadOnly"},
                       "unexpected-mtu-mount")
            selected_mounts.append(mount)
        else:
            io.require(not (path == "/" or path == "/var/lib/calico" or path.startswith("/var/lib/calico/")
                            or "/var/lib/calico".startswith(path + "/")), "shadowed-mtu-mount")
    io.require(len(selected_mounts) == 1, "ambiguous-mtu-mount")
    return containers[0]


def process_user(io, status):
    user = status.get("user")
    if user is None:
        return {"reported": False}
    io.require(isinstance(user, dict), "invalid-process-user")
    linux = user.get("linux")
    if linux is None:
        return {"reported": False}
    io.require(isinstance(linux, dict), "invalid-process-user")
    io.require(all(type(linux.get(key)) is int and 0 <= linux[key] < 2**32 for key in ("uid", "gid")), "invalid-process-user")
    groups = linux.get("supplementalGroups")
    io.require(groups is None or isinstance(groups, list) and len(groups) <= 64
               and all(type(group) is int and 0 <= group < 2**32 for group in groups), "invalid-process-groups")
    return {"reported": True, "uid": linux["uid"], "gid": linux["gid"], "supplemental_groups": groups}


def operator_observe(io):
    installation = read_object(io, "installations", "Installation", "default")
    tigera = read_object(io, "tigerastatuses", "TigeraStatus", "calico")
    generation = installation["metadata"].get("generation")
    io.require(type(generation) is int and 0 < generation < 2**63, "invalid-mtu-generation")
    healthy, categories = canary_readiness(io, installation, tigera, generation)
    namespace, name = "tigera-operator", "tigera-operator"
    deployment = io.raw("/apis/apps/v1/namespaces/tigera-operator/deployments/tigera-operator")
    meta = object_identity(io, deployment, "Deployment", namespace, name)
    annotations, labels = meta.get("annotations", {}), meta.get("labels", {})
    io.require(not meta.get("deletionTimestamp") and isinstance(annotations, dict) and isinstance(labels, dict)
               and annotations.get("meta.helm.sh/release-name") == "rke2-calico"
               and annotations.get("meta.helm.sh/release-namespace") == "kube-system"
               and labels.get("app.kubernetes.io/managed-by") == "Helm", "foreign-operator-deployment")
    deployment_spec, deployment_status = deployment["spec"], deployment["status"]
    selector = deployment_spec.get("selector", {})
    io.require(isinstance(selector, dict) and selector.get("matchLabels") == {"name": name}
               and selector.get("matchExpressions", []) == [] and set(selector) <= {"matchLabels", "matchExpressions"}
               and type(deployment_spec.get("replicas", 1)) is int and deployment_spec.get("replicas", 1) == 1
               and type(meta.get("generation")) is int and meta["generation"] > 0
               and type(deployment_status.get("observedGeneration")) is int
               and deployment_status["observedGeneration"] == meta["generation"]
               and all(type(deployment_status.get(key)) is int and deployment_status[key] == 1
                       for key in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")), "operator-rollout-incomplete")
    operator_mount(io, deployment_spec["template"]["spec"])
    replicasets = io.listing("/apis/apps/v1/namespaces/tigera-operator/replicasets?labelSelector=name%3Dtigera-operator", "ReplicaSet")
    pods = io.listing("/api/v1/namespaces/tigera-operator/pods?labelSelector=name%3Dtigera-operator", "Pod")
    io.require(len(replicasets) <= 32 and len(pods) == 1, "ambiguous-operator-pod")
    for rs in replicasets:
        object_identity(io, rs, "ReplicaSet", namespace)
    pod = pods[0]
    pod_meta = object_identity(io, pod, "Pod", namespace)
    parents = [rs for rs in replicasets if controller_owner(rs, "Deployment", name, meta["uid"])
               and not rs["metadata"].get("deletionTimestamp")
               and controller_owner(pod, "ReplicaSet", rs["metadata"]["name"], rs["metadata"]["uid"])]
    io.require(len(parents) == 1 and not pod_meta.get("deletionTimestamp"), "foreign-operator-pod")
    container = operator_mount(io, pod["spec"])
    node = pod["spec"].get("nodeName")
    io.require(node == NODE, "operator-node-outside-scope")
    pod_status = pod.get("status", {})
    ready = [condition for condition in pod_status.get("conditions", []) if condition.get("type") == "Ready"]
    statuses = pod_status.get("containerStatuses", [])
    io.require(pod_status.get("phase") == "Running" and len(ready) == 1 and ready[0].get("status") == "True"
               and isinstance(statuses, list) and len(statuses) == 1 and statuses[0].get("name") == name
               and statuses[0].get("ready") is True and isinstance(statuses[0].get("state"), dict)
               and set(statuses[0]["state"]) == {"running"}
               and statuses[0].get("image") in ("docker.io/rancher/mirrored-calico-operator:v1.42.0",
                                               "rancher/mirrored-calico-operator:v1.42.0"), "operator-pod-not-ready")
    container_id = statuses[0].get("containerID")
    io.require(isinstance(container_id, str) and re.fullmatch(r"containerd://[0-9a-f]{64}", container_id), "invalid-container-identity")
    pod_security, container_security = pod["spec"].get("securityContext", {}), container.get("securityContext", {})
    io.require(isinstance(pod_security, dict) and isinstance(container_security, dict), "invalid-security-context")
    report = {"node": node, "readiness_healthy": healthy, "mount_verified": True, "categories_agree": categories[0] == categories[1],
              "condition_evidence_agrees": True, "error_category": categories[0], "initial_process_user": process_user(io, statuses[0]),
              "declared_identity": {"pod_uid": number(pod_security, "runAsUser"), "pod_gid": number(pod_security, "runAsGroup"),
                                    "fs_group": number(pod_security, "fsGroup"), "container_uid": number(container_security, "runAsUser"),
                                    "container_gid": number(container_security, "runAsGroup")}}
    binding = hashlib.sha256(json.dumps([meta["uid"], parents[0]["metadata"]["uid"], pod_meta["uid"], container_id,
                                        node, meta["generation"]], separators=(",", ":")).encode()).hexdigest()
    io.require(pod["spec"].get("hostUsers", True) is True, "access-check-node-scope")
    io.require(report["initial_process_user"] == {"reported": True, "uid": 10001, "gid": 0, "supplemental_groups": [0]}, "access-check-identity-drift")
    return {"diagnostic_complete": True, "migration_authorized": False, "binding": binding, "report": report,
            "actor_request": {"container_id": container_id, "pod_uid": pod_meta["uid"], "pod_name": pod_meta["name"]}}


def _repair_name(value, maximum=253):
    return (isinstance(value, str) and 0 < len(value) <= maximum
            and all(re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", part) for part in value.split(".")))


def _repair_rows(io, mapping, key, limit, required=False):
    rows = mapping.get(key, None if required else [])
    io.require(isinstance(rows, list) and len(rows) <= limit
               and all(isinstance(row, dict) for row in rows), "repair-invalid-" + key)
    return rows


def _repair_hash(io, value):
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError):
        io.require(False, "repair-invalid-binding-input")
    io.require(len(encoded) <= 32 * 1024 * 1024, "repair-binding-input-too-large")
    return hashlib.sha256(encoded).hexdigest()


def _repair_meta(io, obj, kind, namespace, name=None):
    meta = object_identity(io, obj, kind, namespace, name)
    io.require(_repair_name(meta["name"]) and _repair_name(namespace, 63)
               and REPAIR_UUID.fullmatch(meta["uid"]), "repair-invalid-object-identity")
    io.require(isinstance(meta.get("labels", {}), dict)
               and isinstance(meta.get("annotations", {}), dict), "repair-invalid-object-metadata")
    return meta


def _repair_owner(io, meta, api, kind, name, uid):
    refs = _repair_rows(io, meta, "ownerReferences", 1, required=True)
    io.require(len(refs) == 1 and set(refs[0]) <= {
        "apiVersion", "kind", "name", "uid", "controller", "blockOwnerDeletion"}
        and refs[0].get("apiVersion") == api and refs[0].get("kind") == kind
        and refs[0].get("name") == name and refs[0].get("uid") == uid
        and refs[0].get("controller") is True
        and type(refs[0].get("blockOwnerDeletion", False)) is bool, "repair-foreign-owner")


def _repair_snapshot(obj):
    # Bind full workload specs/statuses. Exclude only API bookkeeping metadata.
    return {"metadata": {key: obj["metadata"][key] for key in (
        "name", "namespace", "uid", "generation", "ownerReferences", "labels", "annotations", "deletionTimestamp")
        if key in obj["metadata"]}, "spec": obj.get("spec", {}), "status": obj.get("status", {})}


def _repair_path(io, value):
    io.require(isinstance(value, str) and 0 < len(value) <= 4096 and value.startswith("/")
               and posixpath.normpath(value) == value and "//" not in value
               and all(32 <= ord(char) < 127 for char in value), "repair-unsafe-mount-path")
    return value


def _repair_relation(path):
    if path == REPAIR_DIRECTORY:
        return "exact"
    if path == "/" or REPAIR_DIRECTORY.startswith(path + "/"):
        return "ancestor"
    if path.startswith(REPAIR_DIRECTORY + "/"):
        return "descendant"
    return None


def _repair_mounts(io, spec):
    """Inspect all container classes; never narrow subPath claims."""
    io.require(isinstance(spec, dict), "repair-invalid-pod-spec")
    volumes = {}
    for volume in _repair_rows(io, spec, "volumes", 64):
        name = volume.get("name")
        io.require(_repair_name(name, 63) and name not in volumes and len(volume) == 2, "repair-invalid-volume")
        if "hostPath" in volume:
            host = volume["hostPath"]
            io.require(isinstance(host, dict) and set(host) <= {"path", "type"}
                       and host.get("type", "") in ("", "DirectoryOrCreate", "Directory", "FileOrCreate",
                                                       "File", "Socket", "CharDevice", "BlockDevice"), "repair-invalid-hostpath")
            _repair_path(io, host.get("path"))
        volumes[name] = volume
    groups, records, names = {}, [], set()
    for key in ("containers", "initContainers", "ephemeralContainers"):
        containers = _repair_rows(io, spec, key, 32, required=key == "containers")
        io.require(key != "containers" or len(containers) > 0, "repair-empty-containers")
        groups[key] = containers
        for container in containers:
            name = container.get("name")
            io.require(_repair_name(name, 63) and name not in names, "repair-invalid-container-name")
            names.add(name)
            paths = set()
            for mount in _repair_rows(io, container, "volumeMounts", 64):
                volume_name = mount.get("name")
                io.require(isinstance(volume_name, str) and volume_name in volumes, "repair-unknown-mount-volume")
                path = _repair_path(io, mount.get("mountPath"))
                io.require(path not in paths and type(mount.get("readOnly", False)) is bool
                           and all(isinstance(mount.get(field, ""), str) and len(mount.get(field, "")) <= 4096
                                   for field in ("subPath", "subPathExpr"))
                           and mount.get("mountPropagation", "None") in ("None", "HostToContainer", "Bidirectional")
                           and mount.get("recursiveReadOnly", "Disabled") in ("Disabled", "IfPossible", "Enabled"), "repair-invalid-mount")
                paths.add(path)
                host = volumes[volume_name].get("hostPath")
                records.append((key, name, mount, host, _repair_relation(host["path"]) if host else None))
            for device in _repair_rows(io, container, "volumeDevices", 64):
                name = device.get("name")
                io.require(isinstance(name, str) and name in volumes and "hostPath" not in volumes[name], "repair-hostpath-volume-device")
    return groups, volumes, records


def _repair_selected_mount(io, mount, readonly):
    io.require(set(mount) <= {"name", "mountPath", "readOnly", "subPath", "subPathExpr", "mountPropagation", "recursiveReadOnly"}
               and mount.get("name") == "var-lib-calico" and mount.get("mountPath") == REPAIR_DIRECTORY
               and mount.get("readOnly", False) is readonly
               and mount.get("subPath", "") == "" and mount.get("subPathExpr", "") == ""
               and mount.get("mountPropagation", "None") == "None"
               and mount.get("recursiveReadOnly", "Disabled") == "Disabled", "repair-unqualified-calico-mount")


def _repair_writer_spec(io, spec):
    groups, volumes, mounts = _repair_mounts(io, spec)
    io.require(len(groups["containers"]) == 1 and not groups["ephemeralContainers"]
               and spec.get("hostNetwork") is True and spec.get("hostUsers", True) is True, "repair-unqualified-writer-spec")
    main = groups["containers"][0]
    io.require(main["name"] == "calico-node" and main.get("image") in REPAIR_IMAGES
               and all(isinstance(main.get(key, []), list) and main.get(key, []) == [] for key in ("command", "args")), "repair-writer-image-or-command")
    security, pod_security = main.get("securityContext"), spec.get("securityContext", {})
    io.require(isinstance(security, dict) and isinstance(pod_security, dict), "repair-invalid-security-context")
    io.require(security.get("privileged") is True and security.get("runAsNonRoot", False) is False
               and all(type(security.get(key)) is int and security[key] == 0 for key in ("runAsUser", "runAsGroup"))
               and pod_security.get("runAsNonRoot", False) is False
               and all(key not in pod_security or type(pod_security[key]) is int and pod_security[key] == 0
                       for key in ("runAsUser", "runAsGroup")), "repair-writer-security-drift")
    io.require(volumes.get("var-lib-calico") == {
        "name": "var-lib-calico", "hostPath": {"path": REPAIR_DIRECTORY, "type": "DirectoryOrCreate"}}, "repair-writer-hostpath-drift")
    selected = []
    for group, name, mount, host, relation in mounts:
        if relation is not None:
            io.require(group == "containers" and name == "calico-node" and relation == "exact"
                       and host == {"path": REPAIR_DIRECTORY, "type": "DirectoryOrCreate"}, "repair-unexpected-writer-consumer")
            _repair_selected_mount(io, mount, False)
            selected.append(mount)
        if name == "calico-node" and mount.get("name") != "var-lib-calico":
            io.require(_repair_relation(mount["mountPath"]) is None, "repair-shadowed-writer-mount")
    io.require(len(selected) == 1, "repair-ambiguous-writer-mount")
    return groups


def _repair_writer_status(io, pod, groups):
    status = pod.get("status")
    io.require(isinstance(status, dict) and status.get("phase") == "Running", "repair-writer-not-running")
    conditions = _repair_rows(io, status, "conditions", 32, required=True)
    ready = [row for row in conditions if row.get("type") == "Ready"]
    rows = _repair_rows(io, status, "containerStatuses", 32, required=True)
    io.require(len(ready) == 1 and ready[0].get("status") == "True" and len(rows) == 1, "repair-writer-not-ready")
    main = rows[0]
    state = main.get("state")
    io.require(main.get("name") == "calico-node" and main.get("ready") is True
               and main.get("started", True) is True and main.get("image") in REPAIR_IMAGES
               and isinstance(state, dict) and set(state) == {"running"} and isinstance(state["running"], dict)
               and isinstance(state["running"].get("startedAt"), str)
               and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", state["running"]["startedAt"])
               and type(main.get("restartCount")) is int and 0 <= main["restartCount"] < 2**31, "repair-unqualified-writer-status")
    io.require(isinstance(main.get("containerID"), str) and REPAIR_CID.fullmatch(main["containerID"])
               and isinstance(main.get("imageID"), str) and REPAIR_IMAGE_ID.fullmatch(main["imageID"]), "repair-invalid-writer-runtime-identity")
    initial_user = process_user(io, main)
    io.require(not initial_user["reported"] or initial_user["uid"] == 0 and initial_user["gid"] == 0, "repair-writer-initial-user-drift")
    init = _repair_rows(io, status, "initContainerStatuses", 32)
    io.require(len(init) == len(groups["initContainers"])
               and all(isinstance(row.get("name"), str) for row in init)
               and len({row["name"] for row in init}) == len(init)
               and {row["name"] for row in init} == {row["name"] for row in groups["initContainers"]}
               and not _repair_rows(io, status, "ephemeralContainerStatuses", 0), "repair-unqualified-init-status")
    for row in init:
        state = row.get("state")
        io.require(isinstance(state, dict) and set(state) == {"terminated"} and isinstance(state["terminated"], dict)
                   and type(state["terminated"].get("exitCode")) is int and state["terminated"]["exitCode"] == 0
                   and type(row.get("restartCount")) is int and 0 <= row["restartCount"] < 2**31, "repair-unqualified-init-status")
    return main, initial_user


def _repair_consumers(io, pods, operator, writer):
    classes = ("containers", "initContainers", "ephemeralContainers")
    summary = {"pods_scanned": len(pods), "containers_scanned": dict.fromkeys(classes, 0),
               "overlap_pods": 0, "overlap_mounts": 0, "known_operator_mounts": 0, "known_writer_mounts": 0,
               "unexpected_overlap_pods": 0, "unexpected_overlap_mounts": 0,
               "overlap_container_classes": dict.fromkeys(classes, 0),
               "hostpath_relations": dict.fromkeys(("exact", "ancestor", "descendant"), 0)}
    for pod in pods:
        groups, _, mounts = _repair_mounts(io, pod["spec"])
        for group, rows in groups.items():
            summary["containers_scanned"][group] += len(rows)
        overlapping = unexpected = False
        for group, name, mount, host, relation in mounts:
            if relation is None:
                continue
            overlapping = True
            summary["overlap_mounts"] += 1
            summary["overlap_container_classes"][group] += 1
            summary["hostpath_relations"][relation] += 1
            if pod is writer and group == "containers" and name == "calico-node":
                classification = "known_writer_mounts"
            elif pod is operator and group == "containers" and name == "tigera-operator" and relation == "exact":
                _repair_selected_mount(io, mount, True)
                io.require(host == {"path": REPAIR_DIRECTORY} or host == {"path": REPAIR_DIRECTORY, "type": ""}, "repair-operator-hostpath-drift")
                classification = "known_operator_mounts"
            else:
                classification, unexpected = "unexpected_overlap_mounts", True
            summary[classification] += 1
        summary["overlap_pods"] += int(overlapping)
        summary["unexpected_overlap_pods"] += int(unexpected)
    io.require(summary["known_operator_mounts"] == summary["known_writer_mounts"] == 1, "repair-known-consumer-missing")
    blocked = summary["unexpected_overlap_mounts"] > 0
    summary.update(classification="unsupported_overlap" if blocked else "known_pair_only",
                   repair_blocked=blocked, api_hostpath_declarations_only=True,
                   includes_inactive_init_and_terminal_pods=True, runtime_access_proven=False)
    return summary


def observe(io):
    io.require(type(COHORT_SIZE) is int and 4 <= COHORT_SIZE <= 500, "repair-invalid-cohort-size")
    original = operator_observe(io)
    request = original["actor_request"]
    io.require(isinstance(request, dict) and set(request) == {"container_id", "pod_uid", "pod_name"}
               and isinstance(request["container_id"], str) and REPAIR_CID.fullmatch(request["container_id"])
               and isinstance(request["pod_uid"], str) and REPAIR_UUID.fullmatch(request["pod_uid"])
               and _repair_name(request["pod_name"]) and request["pod_name"].startswith("tigera-operator-"), "repair-invalid-operator-request")
    installation = read_object(io, "installations", "Installation", "default")
    imeta = installation["metadata"]
    io.require(REPAIR_UUID.fullmatch(imeta["uid"]) and type(imeta.get("generation")) is int
               and 0 < imeta["generation"] < 2**63 and isinstance(installation.get("spec"), dict)
               and isinstance(imeta.get("labels"), dict) and isinstance(imeta.get("annotations"), dict)
               and imeta["labels"].get("app.kubernetes.io/managed-by") == "Helm"
               and imeta["annotations"].get("meta.helm.sh/release-name") == "rke2-calico"
               and imeta["annotations"].get("meta.helm.sh/release-namespace") == "kube-system", "repair-unqualified-installation")
    daemonset = io.raw(REPAIR_DS_PATH)
    meta = _repair_meta(io, daemonset, "DaemonSet", "calico-system", "calico-node")
    _repair_owner(io, meta, "operator.tigera.io/v1", "Installation", "default", imeta["uid"])
    spec, status = daemonset.get("spec"), daemonset.get("status")
    io.require(isinstance(status, dict), "repair-writer-rollout-incomplete")
    count = status.get("desiredNumberScheduled")
    io.require(type(count) is int and count == COHORT_SIZE, "repair-writer-rollout-incomplete")
    io.require(not meta.get("deletionTimestamp") and isinstance(spec, dict)
               and type(meta.get("generation")) is int and 0 < meta["generation"] < 2**63
               and type(status.get("observedGeneration")) is int and status["observedGeneration"] == meta["generation"]
               and all(type(status.get(key)) is int and status[key] == count for key in (
                   "desiredNumberScheduled", "currentNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable"))
               and all(type(status.get(key, 0)) is int and status.get(key, 0) == 0 for key in (
                   "numberMisscheduled", "numberUnavailable")), "repair-writer-rollout-incomplete")
    selector, template = spec.get("selector"), spec.get("template")
    io.require(isinstance(selector, dict) and set(selector) <= {"matchLabels", "matchExpressions"}
               and selector.get("matchLabels") == {"k8s-app": "calico-node"} and selector.get("matchExpressions", []) == []
               and isinstance(template, dict) and isinstance(template.get("metadata"), dict)
               and isinstance(template["metadata"].get("labels"), dict)
               and template["metadata"]["labels"].get("k8s-app") == "calico-node", "repair-writer-selector-drift")
    _repair_writer_spec(io, template.get("spec"))
    pods = io.listing("/api/v1/pods?fieldSelector=spec.nodeName%3D" + NODE, "Pod")
    io.require(isinstance(pods, list) and 1 <= len(pods) <= 500, "repair-incomplete-node-pods")
    seen_names, seen_uids, writers, operators = set(), set(), [], []
    for pod in pods:
        io.require(isinstance(pod, dict) and isinstance(pod.get("metadata"), dict), "repair-invalid-node-pod")
        pmeta = _repair_meta(io, pod, "Pod", pod["metadata"].get("namespace"))
        identity = (pmeta["namespace"], pmeta["name"])
        io.require(identity not in seen_names and pmeta["uid"] not in seen_uids
                   and isinstance(pod.get("spec"), dict) and pod["spec"].get("nodeName") == NODE
                   and isinstance(pod.get("status"), dict), "repair-ambiguous-node-pods")
        seen_names.add(identity)
        seen_uids.add(pmeta["uid"])
        if identity == ("tigera-operator", request["pod_name"]):
            io.require(pmeta["uid"] == request["pod_uid"] and not pmeta.get("deletionTimestamp"), "repair-operator-pod-drift")
            operators.append(pod)
        refs = _repair_rows(io, pmeta, "ownerReferences", 32)
        if pmeta["namespace"] == "calico-system" and (
                pmeta.get("labels", {}).get("k8s-app") == "calico-node"
                or any(ref.get("kind") == "DaemonSet" and ref.get("name") == "calico-node" for ref in refs)):
            writers.append(pod)
    io.require(len(writers) == len(operators) == 1, "repair-ambiguous-selected-pods")
    writer, operator = writers[0], operators[0]
    pmeta = writer["metadata"]
    io.require(not pmeta.get("deletionTimestamp") and pmeta.get("labels", {}).get("k8s-app") == "calico-node"
               and pmeta["name"].startswith("calico-node-"), "repair-unqualified-writer-pod")
    _repair_owner(io, pmeta, "apps/v1", "DaemonSet", "calico-node", meta["uid"])
    groups = _repair_writer_spec(io, writer["spec"])
    main, user = _repair_writer_status(io, writer, groups)
    operator_mount(io, operator["spec"])
    op_status = _repair_rows(io, operator["status"], "containerStatuses", 1, required=True)
    op_ready = [row for row in _repair_rows(io, operator["status"], "conditions", 32, required=True) if row.get("type") == "Ready"]
    io.require(len(op_status) == 1 and op_status[0].get("name") == "tigera-operator"
               and op_status[0].get("containerID") == request["container_id"] and op_status[0].get("ready") is True
               and operator["status"].get("phase") == "Running" and len(op_ready) == 1 and op_ready[0].get("status") == "True"
               and isinstance(op_status[0].get("state"), dict) and set(op_status[0]["state"]) == {"running"}
               and isinstance(op_status[0]["state"]["running"], dict) and operator["spec"].get("hostUsers", True) is True
               and process_user(io, op_status[0]) == {"reported": True, "uid": 10001, "gid": 0, "supplemental_groups": [0]}, "repair-operator-container-drift")
    consumers = _repair_consumers(io, pods, operator, writer)
    install_snapshot = _repair_snapshot(installation)
    install_snapshot.pop("status")
    binding = _repair_hash(io, ["calico-repair-api-v1", original["binding"], install_snapshot,
        _repair_hash(io, _repair_snapshot(daemonset)), [
            _repair_hash(io, _repair_snapshot(pod)) for pod in sorted(
                pods, key=lambda item: (item["metadata"]["namespace"], item["metadata"]["name"], item["metadata"]["uid"]))]])
    report = dict(original["report"], writer={
        "node": NODE, "namespace": "calico-system", "container": "calico-node",
        "profile": "operator-v1.42.0/calico-v3.32.0", "owner_chain_verified": True,
        "rollout_generation": meta["generation"], "ready_nodes": count, "mount_verified": True,
        "declared_identity": {"uid": 0, "gid": 0, "privileged": True, "host_network": True,
                              "host_users": True, "image_command_unmodified": True},
        "initial_process_user": user, "init_container_count": len(groups["initContainers"]),
        "image_reference_verified": True, "image_id_bound": True, "restart_count": main["restartCount"],
        "mounted_consumers": consumers, "repair_authorized": False})
    actor_request = dict(request, writer={"container_id": main["containerID"], "pod_uid": pmeta["uid"],
        "pod_name": pmeta["name"], "image": main["image"], "image_id": main["imageID"]})
    io.require(len(json.dumps(report)) <= 16384 and len(json.dumps(actor_request)) <= 4096, "repair-output-too-large")
    return dict(original, binding=binding, report=report, actor_request=actor_request)
