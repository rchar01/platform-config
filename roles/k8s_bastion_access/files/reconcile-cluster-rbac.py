"""One-shot Ansible reconciliation of explicitly scoped bastion RBAC policy."""

import json
import re
import subprocess
import sys
import time
from datetime import datetime
from urllib.parse import quote


API_GROUP = "rbac.authorization.k8s.io"
API_VERSION = API_GROUP + "/v1"
ENDPOINT = "/apis/" + API_VERSION + "/clusterrolebindings"
NS_ENDPOINT = "/apis/" + API_VERSION + "/rolebindings"
OWNER_LABEL = "platform-config.io/rbac-owner"
OWNER = "k8s-bastion-access"
GROUP_ANNOTATION = "platform-config.io/policy-group"
ROLE_ANNOTATION = "platform-config.io/policy-role"
LABELS = {"app.kubernetes.io/managed-by": "platform-config", OWNER_LABEL: OWNER}
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
FIELD_MANAGER = "platform-config-bastion-rbac"
# Typed JSON output otherwise strips the ownership evidence we validate.
SHOW_MANAGED_FIELDS = "--show-managed-fields=true"
CSR_PROFILE = "csr-client"
CSR_ROLE_NAME = "bastion-user-csr-client"
CSR_RULES = [{"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests"],
              "verbs": ["create", "get"]}]
LINUX_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
NAMESPACE_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DELETE_COMPLETION_SECONDS = 30.0
DELETE_POLL_SECONDS = 0.5
DELETE_TIMEOUT = "binding deletion completion timed out; retained state requires read-only recheck"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def admit_source(source):
    # Controller-only dependency. Managed reconciliation remains stdlib-only.
    import yaml

    loader = yaml.SafeLoader(source)
    try:
        root = loader.get_single_node()
        require(isinstance(root, yaml.MappingNode), "policy must be a mapping")
        pending, visited, merge_key = [root], set(), object()
        while pending:
            node = pending.pop()
            if id(node) in visited:
                continue
            visited.add(id(node))
            if isinstance(node, yaml.MappingNode):
                seen_scalars, seen_values = set(), set()
                for key, value in node.value:
                    require(isinstance(key, yaml.ScalarNode), "mapping keys must be scalar")
                    scalar = key.tag, key.value
                    if key.tag == "tag:yaml.org,2002:merge":
                        canonical = merge_key
                    elif key.tag == "tag:yaml.org,2002:value":
                        canonical = key.value
                    else:
                        canonical = loader.construct_object(key)
                    # Check the original, unflattened node graph. Inherited keys
                    # may be overridden explicitly; duplicate literal keys may
                    # not. Canonical scalar equality also catches true/1, etc.
                    require(scalar not in seen_scalars and canonical not in seen_values,
                            "duplicate mapping key")
                    seen_scalars.add(scalar)
                    seen_values.add(canonical)
                    pending.extend((key, value))
            elif isinstance(node, yaml.SequenceNode):
                pending.extend(node.value)
        policy = loader.construct_document(root)
    except yaml.YAMLError:
        raise ValueError("invalid YAML source") from None
    finally:
        loader.dispose()

    require(isinstance(policy, dict) and isinstance(policy.get("groups"), dict),
            "policy must have an explicit groups mapping")
    groups = policy["groups"]
    for group, config in groups.items():
        require(isinstance(group, str) and isinstance(config, dict)
                and set(config) <= {"namespaces", "role"}, "invalid native group metadata")
        require(isinstance(config.get("namespaces"), list)
                and all(isinstance(ns, str) for ns in config["namespaces"]), "invalid native namespaces")
        require("role" not in config or isinstance(config["role"], str), "invalid native role")
    # Pure model admission also protects the earlier host/user pipeline, before
    # kubectl exists or any managed-host configuration has been written.
    desired_bindings(groups, "cluster-admin")
    # Role admission and reconciliation consume only groups. Project that input,
    # avoiding JSON coercion of unrelated dates, binary data, aliases or fields.
    return {"groups": groups}


def binding_name(group, profile="cluster-admin"):
    # Match platform-tools' host-policy Linux names, including on retained
    # ownership annotations, before applying the historical underscore mapping.
    require(isinstance(group, str) and LINUX_NAME_RE.fullmatch(group),
            "invalid policy group for deterministic binding name")
    return "bastion-" + group.replace("_", "-") + "-" + profile


def subject(group):
    return {"apiGroup": API_GROUP, "kind": "Group", "name": group}


def valid_namespace(value):
    return isinstance(value, str) and NAMESPACE_RE.fullmatch(value) is not None


def desired_bindings(groups, cluster_role):
    require(isinstance(groups, dict), "Invalid bastion RBAC policy: groups must be an explicit mapping")
    result, normalized = {}, set()
    for group, config in groups.items():
        require(isinstance(group, str) and LINUX_NAME_RE.fullmatch(group),
                "Invalid bastion RBAC policy: invalid Linux group name")
        name = group.replace("_", "-")
        require(name not in normalized, "binding normalization collision: " + name)
        normalized.add(name)
        require(isinstance(config, dict) and set(config) <= {"namespaces", "role"},
                "Invalid bastion RBAC policy: group metadata only permits namespaces and role")
        namespaces = config.get("namespaces")
        require(isinstance(namespaces, list) and namespaces and all(valid_namespace(ns) for ns in namespaces),
                "Invalid bastion RBAC policy: namespaces must be a nonempty list of valid namespace strings")
        require(len(set(namespaces)) == len(namespaces), "Invalid bastion RBAC policy: duplicate namespaces")
        if "all" in namespaces:
            require(namespaces == ["all"], "Invalid bastion RBAC policy: all must be the sole namespace entry")
            require("role" not in config or config["role"] == "cluster-admin",
                    "Invalid bastion RBAC policy: all permits only omitted role or cluster-admin")
            profile, namespaces = "cluster-admin", [""]
        else:
            require(isinstance(config.get("role"), str) and config["role"] in ("view", "edit"),
                    "Invalid bastion RBAC policy: scoped groups require explicit role view or edit")
            profile = config["role"]
        for namespace in namespaces:
            obj = expected_binding(group, profile, namespace, cluster_role)
            result[binding_key(obj)] = obj
        if profile in ("view", "edit"):
            obj = expected_binding(group, CSR_PROFILE, "", cluster_role)
            result[binding_key(obj)] = obj
    return result


def expected_binding(group, profile, namespace, cluster_role):
    metadata = {"name": binding_name(group, profile), "labels": LABELS,
                "annotations": {GROUP_ANNOTATION: group, ROLE_ANNOTATION: profile}}
    if namespace:
        metadata["namespace"] = namespace
    return {"apiVersion": API_VERSION, "kind": "RoleBinding" if namespace else "ClusterRoleBinding",
            "metadata": metadata, "subjects": [subject(group)],
            "roleRef": {"apiGroup": API_GROUP, "kind": "ClusterRole",
                        "name": CSR_ROLE_NAME if profile == CSR_PROFILE else profile if namespace else cluster_role}}


def expected_csr_role():
    return {"apiVersion": API_VERSION, "kind": "ClusterRole", "rules": CSR_RULES,
            "metadata": {"name": CSR_ROLE_NAME, "labels": LABELS, "annotations": {ROLE_ANNOTATION: CSR_PROFILE}}}


def validate_csr_role(obj, *, converged=False, uid=None):
    require(isinstance(obj, dict) and obj.get("apiVersion") == API_VERSION
            and obj.get("kind") == "ClusterRole", "invalid CSR client role identity")
    metadata = obj.get("metadata")
    require(isinstance(metadata, dict) and metadata.get("name") == CSR_ROLE_NAME, "invalid CSR client role name")
    check_ownership(metadata, True)
    require(metadata_maps(metadata) == (LABELS, {ROLE_ANNOTATION: CSR_PROFILE}),
            "CSR client role ownership requires exact project purpose metadata; no adoption")
    require(uid is None or metadata["uid"] == uid, "CSR client role replaced during update")
    if converged:
        require(obj.get("rules") == CSR_RULES and "aggregationRule" not in obj,
                "CSR client role write did not return exact minimal rules")


def binding_key(obj):
    kind = obj.get("kind")
    require(kind in ("ClusterRoleBinding", "RoleBinding"), "invalid binding item identity")
    metadata = obj.get("metadata")
    require(isinstance(metadata, dict) and isinstance(metadata.get("name"), str) and metadata["name"],
            "missing binding name")
    namespace = metadata.get("namespace", "")
    require(valid_namespace(namespace) if kind == "RoleBinding" else namespace == "",
            "invalid binding namespace")
    return kind, namespace, metadata["name"]


def display(obj):
    _, namespace, name = binding_key(obj)
    return namespace + "/" + name if namespace else name


def scope_args(obj):
    namespace = obj["metadata"].get("namespace", "")
    return ["--namespace", namespace] if namespace else []


def delete_path(obj):
    _, namespace, name = binding_key(obj)
    base = "/apis/" + API_VERSION + "/namespaces/" + quote(namespace, safe="") + "/rolebindings" if namespace else ENDPOINT
    return base + "/" + quote(name, safe="")


def metadata_maps(metadata):
    labels = metadata.get("labels", {})
    annotations = metadata.get("annotations", {})
    require(isinstance(labels, dict) and isinstance(annotations, dict), "invalid ownership metadata")
    return labels, annotations


def check_pending_deletion(metadata):
    timestamp = metadata.get("deletionTimestamp")
    require(isinstance(timestamp, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", timestamp
    ), "invalid pending binding deletion timestamp")
    try:
        datetime.fromisoformat(timestamp[:-1] + "+00:00")
    except ValueError:
        raise ValueError("invalid pending binding deletion timestamp") from None
    require(metadata.get("finalizers", []) in ([], ["orphan"]),
            "external ownership or unexpected pending binding finalizers")


def check_ownership(metadata, owned, allow_pending=False, namespace=""):
    labels, annotations = metadata_maps(metadata)
    require(metadata.get("namespace", "") == namespace, "invalid binding namespace")
    # Unknown metadata/managers are deliberately not guessed to be harmless.
    # The previous role used kubectl client-side apply; retain that annotation
    # and manager as the sole legacy compatibility exception.
    require(not metadata.get("ownerReferences"), "external ownership requires manual review")
    if allow_pending and metadata.get("deletionTimestamp") is not None:
        check_pending_deletion(metadata)
    else:
        require(metadata.get("finalizers", []) == [], "external ownership or finalizers require manual review")
        require(metadata.get("deletionTimestamp") is None, "binding deletion is already pending")
    require(set(labels) <= (set(LABELS) if owned else set()),
            "external or ambiguous label ownership")
    require(all(value == LABELS[key] for key, value in labels.items()),
            "conflicting label ownership")
    require(set(annotations) <= ({LAST_APPLIED, GROUP_ANNOTATION, ROLE_ANNOTATION} if owned else {LAST_APPLIED}),
            "external or ambiguous annotation ownership")
    fields = metadata.get("managedFields", [])
    require(isinstance(fields, list) and all(
        isinstance(entry, dict) and entry.get("manager") in (
            "kubectl-client-side-apply", FIELD_MANAGER,
        ) for entry in fields
    ), "external or ambiguous managedFields ownership")
    for key in ("uid", "resourceVersion"):
        require(isinstance(metadata.get(key), str) and metadata[key], "missing binding " + key)


def reconcile(inputs):
    require(isinstance(inputs, dict), "Invalid bastion RBAC policy: invalid helper inputs")
    role = inputs["role"]
    require(isinstance(role, str) and role, "invalid configured ClusterRole")
    require(type(inputs["check"]) is bool, "invalid check mode")
    desired = desired_bindings(inputs["groups"], role)
    csr_needed = any(obj["metadata"]["annotations"][ROLE_ANNOTATION] == CSR_PROFILE for obj in desired.values())
    scoped_families = {
        binding_name(group, profile): group
        for group, config in inputs["groups"].items() if config["namespaces"] != ["all"]
        for profile in ("cluster-admin", "view", "edit", CSR_PROFILE)
    }

    def kubectl(*args, body=None, deadline=None):
        request_timeout, process_timeout = "30s", 45
        if deadline is not None:
            process_timeout = deadline - time.monotonic()
            milliseconds = int(min(30, process_timeout) * 1000)
            require(milliseconds > 0, DELETE_TIMEOUT)
            request_timeout = str(milliseconds) + "ms"
        try:
            result = subprocess.run(
                ["kubectl", "--kubeconfig", inputs["kubeconfig"], "--request-timeout=" + request_timeout, *args],
                input=json.dumps(body) if body is not None else "",
                text=True, capture_output=True, timeout=process_timeout, check=False,
            )
        except subprocess.TimeoutExpired:
            if deadline is not None:
                raise ValueError(DELETE_TIMEOUT) from None
            raise
        if deadline is not None:
            require(time.monotonic() < deadline, DELETE_TIMEOUT)
        # Auth-plugin output can contain credentials; expose only action/status.
        require(result.returncode == 0,
                "kubectl " + args[0] + " failed (exit " + str(result.returncode) + "); no mutation retries")
        return result.stdout

    def wait_for_deletion(admitted, deadline):
        expected = admitted["metadata"]
        kind, namespace, _ = binding_key(admitted)
        timestamp = expected.get("deletionTimestamp")
        while True:
            # Only this typed GET's successful empty result means NotFound.
            # ACK, Status JSON and failed reads are never evidence of removal.
            output = kubectl("get", kind.lower(), expected["name"], *scope_args(admitted),
                             "--ignore-not-found", "-o", "json", SHOW_MANAGED_FIELDS, deadline=deadline)
            if not output.strip():
                return
            current = json.loads(output)
            require(isinstance(current, dict) and current.get("apiVersion") == API_VERSION
                    and current.get("kind") == kind, "invalid deletion observation identity")
            metadata = current.get("metadata")
            require(isinstance(metadata, dict) and metadata.get("name") == expected["name"]
                    and metadata.get("uid") == expected["uid"], "binding replaced during deletion verification")
            check_ownership(metadata, True, allow_pending=True, namespace=namespace)
            require(metadata.get("namespace", "") == namespace
                    and metadata.get("deletionTimestamp") is not None, "unexpected binding deletion state")
            require(metadata_maps(metadata) == metadata_maps(expected)
                    and current.get("roleRef") == admitted["roleRef"]
                    and current.get("subjects") == admitted["subjects"], "binding identity changed during deletion")
            if timestamp is None:
                timestamp = metadata["deletionTimestamp"]
            require(metadata["deletionTimestamp"] == timestamp, "binding deletion timestamp changed")
            remaining = deadline - time.monotonic()
            require(remaining > 0, DELETE_TIMEOUT)
            time.sleep(min(DELETE_POLL_SECONDS, remaining))

    objects = {}
    # Both fixed collection endpoints are read even for groups: {}. Otherwise
    # removed groups/namespaces could leave owned namespace grants undiscovered.
    # Failed lists (including endpoint 404) are never treated as empty lists.
    for endpoint, kind in ((ENDPOINT, "ClusterRoleBinding"), (NS_ENDPOINT, "RoleBinding")):
        live = json.loads(kubectl("get", "--raw=" + endpoint))
        require(isinstance(live, dict) and live.get("apiVersion") == API_VERSION
                and live.get("kind") == kind + "List", "invalid binding list identity")
        require(isinstance(live.get("metadata"), dict) and not live["metadata"].get("continue"),
                "incomplete binding list")
        require(isinstance(live.get("items"), list), "invalid binding list items")
        for obj in live["items"]:
            # Typed collection items may omit GVK; infer only from the validated
            # collection identity, never from untrusted names or policy input.
            require(isinstance(obj, dict) and obj.get("apiVersion", API_VERSION) == API_VERSION
                    and obj.get("kind", kind) == kind, "invalid binding item identity")
            obj = {**obj, "apiVersion": API_VERSION, "kind": kind}
            key = binding_key(obj)
            require(key not in objects, "duplicate binding name in API list")
            objects[key] = obj

    creates, updates, deletes, preserved = [], [], [], []
    # Finish all admission checks before the first mutation, including stale
    # candidates. An existing normalized name must never transfer to a new group.
    for key, obj in objects.items():
        kind, namespace, name = key
        metadata = obj["metadata"]
        labels, annotations = metadata_maps(metadata)
        owned = labels.get(OWNER_LABEL) == OWNER
        if key not in desired and not owned:
            # A scoped plan cannot silently retain a known family grant to its
            # group outside that plan. Names are not ownership evidence, so
            # refuse this ambiguous transition rather than adopting or pruning.
            family_group = scoped_families.get(name)
            subjects = obj.get("subjects", [])
            conflict = family_group is not None and isinstance(subjects, list) and any(
                isinstance(entry, dict) and entry.get("apiGroup") == API_GROUP
                and entry.get("kind") == "Group" and entry.get("name") == family_group
                for entry in subjects
            )
            require(not conflict,
                    "unmarked binding family conflicts with scoped policy; ownership review required")
            if name.startswith("bastion-") and name.endswith(("-cluster-admin", "-view", "-edit", "-csr-client")):
                preserved.append(display(obj))
            continue
        target = desired.get(key)
        legacy_global = kind == "ClusterRoleBinding" and target is not None and target["metadata"]["annotations"][ROLE_ANNOTATION] == "cluster-admin"
        require(owned or legacy_global, "unowned namespace binding collision requires manual review" if namespace
                else "unowned generated binding collision requires manual review")
        check_ownership(metadata, owned, allow_pending=owned and key not in desired, namespace=namespace)
        if owned:
            group = annotations.get(GROUP_ANNOTATION)
            # The sole legacy metadata exception is the existing cluster-admin
            # path. A namespace binding must carry an explicit view/edit marker.
            profile = annotations.get(ROLE_ANNOTATION, "cluster-admin" if not namespace else None)
            require(profile in (("view", "edit") if namespace else ("cluster-admin", CSR_PROFILE)),
                    "invalid owned binding policy role")
            recorded = expected_binding(group, profile, namespace, role)
            require(binding_key(recorded) == key, "invalid owned binding name/group/profile identity")
            require(target is None or recorded["metadata"]["annotations"] == target["metadata"]["annotations"],
                    "conflicting policy group identity")
        else:
            recorded = target
        require(obj.get("roleRef") == recorded["roleRef"],
                "immutable roleRef mismatch for " + name + "; reviewed migration required")
        expected_subjects = recorded["subjects"]
        if target is None:
            require(obj.get("subjects") == expected_subjects, "invalid stale binding subject identity")
            deletes.append(obj)
            continue
        require(owned or obj.get("subjects") == expected_subjects,
                "unmarked legacy binding identity mismatch for " + name)
        expected_labels = {**labels, **LABELS}
        expected_annotations = {**annotations, **target["metadata"]["annotations"]}
        patch = [
            {"op": "test", "path": "/metadata/" + key, "value": metadata[key]}
            for key in ("uid", "resourceVersion")
        ]
        for path, actual, expected in (
            ("/subjects", obj.get("subjects"), expected_subjects),
            ("/metadata/labels", labels, expected_labels),
            ("/metadata/annotations", annotations, expected_annotations),
        ):
            if actual != expected:
                patch.append({"op": "add", "path": path, "value": expected})
        if len(patch) > 2:
            updates.append((obj, patch))

    creates.extend(obj for key, obj in desired.items() if key not in objects)

    # Namespace existence is a prerequisite, not something this role creates.
    # This and all binding admission finish before the first create/patch/delete.
    for namespace in sorted({key[1] for key in desired if key[1]}):
        output = kubectl("get", "namespace", namespace, "--ignore-not-found", "-o", "json")
        require(output.strip(), "desired namespace does not exist")
        live = json.loads(output)
        require(isinstance(live, dict) and live.get("apiVersion") == "v1" and live.get("kind") == "Namespace",
                "invalid desired namespace identity")
        metadata, status = live.get("metadata"), live.get("status", {})
        require(isinstance(metadata, dict) and metadata.get("name") == namespace
                and all(isinstance(metadata.get(k), str) and metadata[k] for k in ("uid", "resourceVersion")),
                "invalid desired namespace metadata")
        require(metadata.get("deletionTimestamp") is None and isinstance(status, dict)
                and status.get("phase") != "Terminating", "desired namespace is terminating")

    csr_action, csr_live, csr_patch = None, None, []
    if csr_needed:
        output = kubectl("get", "clusterrole", CSR_ROLE_NAME, "--ignore-not-found", "-o", "json", SHOW_MANAGED_FIELDS)
        if not output.strip():
            csr_action = "create"
        else:
            csr_live = json.loads(output)
            validate_csr_role(csr_live)
            if csr_live.get("rules") != CSR_RULES or "aggregationRule" in csr_live:
                csr_action = "update"
                csr_patch = [{"op": "test", "path": "/metadata/" + key, "value": csr_live["metadata"][key]}
                             for key in ("uid", "resourceVersion")]
                csr_patch.append({"op": "add", "path": "/rules", "value": CSR_RULES})
                if "aggregationRule" in csr_live:
                    csr_patch.append({"op": "remove", "path": "/aggregationRule"})

    if not inputs["check"]:
        # All binding/namespace/role admission above precedes any write. Never
        # activate new bindings against an overprivileged or aggregated role.
        if csr_action == "create":
            output = kubectl("create", "--field-manager=" + FIELD_MANAGER, "-f", "-", "-o", "json",
                             SHOW_MANAGED_FIELDS, body=expected_csr_role())
            validate_csr_role(json.loads(output), converged=True)
        elif csr_action == "update":
            output = kubectl("patch", "clusterrole", CSR_ROLE_NAME, "--type=json", "--field-manager=" + FIELD_MANAGER,
                             "--patch=" + json.dumps(csr_patch), "-o", "json", SHOW_MANAGED_FIELDS)
            validate_csr_role(json.loads(output), converged=True, uid=csr_live["metadata"]["uid"])
        for obj in creates:
            # CREATE refuses a concurrent name occupant instead of adopting it.
            kubectl("create", "--field-manager=" + FIELD_MANAGER, *scope_args(obj), "-f", "-", body=obj)
        for obj, patch in updates:
            kubectl("patch", obj["kind"].lower(), obj["metadata"]["name"], *scope_args(obj), "--type=json",
                    "--field-manager=" + FIELD_MANAGER, "--patch=" + json.dumps(patch))
        for obj in deletes:
            metadata = obj["metadata"]
            deadline = time.monotonic() + DELETE_COMPLETION_SECONDS
            # kubectl v1.29.15 RawDelete sends stdin verbatim as the DELETE body;
            # ordinary `delete NAME` does not enforce resourceVersion checks.
            if metadata.get("deletionTimestamp") is None:
                kubectl("delete", "--raw=" + delete_path(obj), "-f", "-", body={
                    "apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Orphan",
                    "preconditions": {key: metadata[key] for key in ("uid", "resourceVersion")},
                }, deadline=deadline)
            # Replay authenticates retained native intent in the admission pass
            # above, then only waits. Never repeat DELETE or strip finalizers.
            wait_for_deletion(obj, deadline)

    return {"changed": bool(csr_action or creates or updates or deletes),
            "csr_client_role": {"name": CSR_ROLE_NAME, "action": csr_action or "none"} if csr_needed else None,
            "create": [display(obj) for obj in creates],
            "update": [display(obj) for obj, _ in updates],
            "delete": [display(obj) for obj in deletes],
            "unmarked_preserved": sorted(preserved)}


if __name__ == "__main__":
    if sys.argv[1:] == ["--admit-source"]:
        try:
            output = json.dumps(admit_source(sys.stdin.read()), allow_nan=False)
        except (ImportError, ValueError, TypeError, RecursionError):
            # Parser/constructor exceptions can include source snippets. Never
            # forward their messages, values, key names or locations to Ansible.
            sys.exit("Invalid bastion RBAC policy: source admission failed")
        print(output)
    else:
        try:
            require(not sys.argv[1:], "invalid helper arguments")
            print(json.dumps(reconcile(json.load(sys.stdin))))
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as error:
            sys.exit("Bastion RBAC reconciliation refused: " + str(error))
