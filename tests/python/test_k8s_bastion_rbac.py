from __future__ import annotations

import copy
import json
import re
import sys
from datetime import date
from pathlib import Path

import pytest
import yaml

from ansible_test_helpers import assert_failed_with
from conftest import CommandRunner


API_GROUP = "rbac.authorization.k8s.io"
ENDPOINT = f"/apis/{API_GROUP}/v1/clusterrolebindings"
NS_ENDPOINT = f"/apis/{API_GROUP}/v1/rolebindings"
BASE_READS = [["get", "--raw=" + ENDPOINT], ["get", "--raw=" + NS_ENDPOINT]]
OWNER_LABEL = "platform-config.io/rbac-owner"
GROUP_ANNOTATION = "platform-config.io/policy-group"
ROLE_ANNOTATION = "platform-config.io/policy-role"
LABELS = {
    "app.kubernetes.io/managed-by": "platform-config",
    OWNER_LABEL: "k8s-bastion-access",
}
FIELD_MANAGER = "platform-config-bastion-rbac"
UNSET_POLICY = object()
SOURCE_ADMISSION_ERROR = "Invalid bastion RBAC policy: source admission failed"
CSR_ROLE_NAME = "bastion-user-csr-client"
SHOW_MANAGED_FIELDS = "--show-managed-fields=true"
CSR_RULES = [{"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests"],
              "verbs": ["create", "get"]}]


def binding(group: str, *, owned: bool = True) -> dict:
    metadata = {
        "name": f"bastion-{group.replace('_', '-')}-cluster-admin",
        "uid": f"uid-{group}",
        "resourceVersion": "17",
    }
    if owned:
        metadata.update(labels=LABELS.copy(), annotations={GROUP_ANNOTATION: group, ROLE_ANNOTATION: "cluster-admin"})
    return {
        "apiVersion": f"{API_GROUP}/v1",
        "kind": "ClusterRoleBinding",
        "metadata": metadata,
        "roleRef": {"apiGroup": API_GROUP, "kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"apiGroup": API_GROUP, "kind": "Group", "name": group}],
    }


def pending_binding(group: str, *, finalizers=None) -> dict:
    obj = binding(group)
    obj["metadata"].update(
        deletionTimestamp="2026-10-17T17:44:33Z",
        finalizers=["orphan"] if finalizers is None else finalizers,
    )
    return obj


def namespace_binding(group: str, namespace: str, role: str, *, owned=True) -> dict:
    obj = binding(group, owned=owned)
    obj["kind"] = "RoleBinding"
    obj["metadata"].update(name=f"bastion-{group.replace('_', '-')}-{role}", namespace=namespace,
                           uid=f"uid-{namespace}-{group}-{role}")
    if owned:
        obj["metadata"]["annotations"][ROLE_ANNOTATION] = role
    obj["roleRef"]["name"] = role
    return obj


def csr_binding(group: str, *, owned=True) -> dict:
    obj = binding(group, owned=owned)
    obj["metadata"]["name"] = f"bastion-{group.replace('_', '-')}-csr-client"
    if owned:
        obj["metadata"]["annotations"][ROLE_ANNOTATION] = "csr-client"
    obj["roleRef"]["name"] = CSR_ROLE_NAME
    return obj


def csr_role() -> dict:
    return {"apiVersion": f"{API_GROUP}/v1", "kind": "ClusterRole",
            "metadata": {"name": CSR_ROLE_NAME, "uid": "uid-csr-role", "resourceVersion": "17",
                         "labels": LABELS.copy(), "annotations": {ROLE_ANNOTATION: "csr-client"}},
            "rules": copy.deepcopy(CSR_RULES)}


def namespace(name: str) -> dict:
    return {"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": name, "uid": f"uid-{name}", "resourceVersion": "1"},
            "status": {"phase": "Active"}}


# Only the reviewed CLI forms are accepted. The double enforces API CAS semantics,
# including a concurrent object replacement/update immediately before mutation.
FAKE_KUBECTL = r'''
import json
import os
import sys
import time
from pathlib import Path

state_path = Path(os.environ["RBAC_STATE"])
state = json.loads(state_path.read_text())
args = sys.argv[1:]
assert args[:2] == ["--kubeconfig", "/unused/fixture.kubeconfig"], args
assert args[2].startswith("--request-timeout="), args
duration = args[2].split("=", 1)[1]
request_timeout = float(duration[:-2]) / 1000 if duration.endswith("ms") else float(duration[:-1])
assert 0 < request_timeout <= 30, args
args = args[3:]
body = sys.stdin.read()
with Path(os.environ["RBAC_LOG"]).open("a") as log:
    log.write(json.dumps({"args": args, "body": body, "request_timeout": request_timeout,
                           "time": time.monotonic()}) + "\n")
show_managed_fields = "--show-managed-fields=true" in args
assert args.count("--show-managed-fields=true") <= 1, args
args = [arg for arg in args if arg != "--show-managed-fields=true"]

def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)

def printed_object(payload):
    # Match kubectl's JSON/YAML printer, without changing the server object.
    rendered = json.loads(json.dumps(payload))
    if not show_managed_fields:
        rendered.get("metadata", {}).pop("managedFields", None)
    return json.dumps(rendered)

def publish(payload=None):
    state_path.write_text(json.dumps(state))
    print(printed_object(payload) if payload is not None else "ok")

endpoint = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
ns_endpoint = "/apis/rbac.authorization.k8s.io/v1/rolebindings"
manager = "--field-manager=platform-config-bastion-rbac"
def find(items, name, namespace=""):
    return next((o for o in items if o["metadata"]["name"] == name
                 and o["metadata"].get("namespace", "") == namespace), None)

if args[0] == state.get("error_action"):
    fail(state["error_message"])
if args in (["get", "--raw=" + endpoint], ["get", "--raw=" + ns_endpoint]):
    scoped = args[1] == "--raw=" + ns_endpoint
    if state.get("read_error"):
        fail(state["read_error"])
    if scoped and state.get("rolebindings_read_error"):
        fail(state["rolebindings_read_error"])
    payload = state.get("rolebindings_read_payload" if scoped else "read_payload", {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBindingList" if scoped else "ClusterRoleBindingList", "metadata": {},
        "items": state["rolebindings"] if scoped else state["items"],
    })
    print(payload if isinstance(payload, str) else json.dumps(payload))
elif args[:2] == ["get", "clusterrole"]:
    assert args == ["get", "clusterrole", "bastion-user-csr-client", "--ignore-not-found", "-o", "json"], args
    assert show_managed_fields, "CSR role ownership checks require unstripped output"
    if state.get("role_read_error"):
        fail(state["role_read_error"])
    obj = find(state["clusterroles"], args[2])
    if "role_read_payload" in state:
        print(state["role_read_payload"])
    elif obj is not None:
        print(printed_object(obj))
elif args[:2] == ["get", "namespace"]:
    assert args[3:] == ["--ignore-not-found", "-o", "json"], args
    if state.get("namespace_error"):
        fail(state["namespace_error"])
    obj = state["namespaces"].get(args[2])
    if obj is not None:
        print(printed_object(obj))
elif args[:2] in (["get", "clusterrolebinding"], ["get", "rolebinding"]):
    scoped = args[1] == "rolebinding"
    assert args[3:] == (["--namespace", args[4]] if scoped else []) + ["--ignore-not-found", "-o", "json"], args
    assert show_managed_fields, "deletion completion ownership checks require unstripped output"
    scope = args[4] if scoped else ""
    items = state["rolebindings"] if scoped else state["items"]
    state["completion_gets"] = state.get("completion_gets", 0) + 1
    state_path.write_text(json.dumps(state))
    if state.get("completion_error"):
        fail(state["completion_error"])
    time.sleep(state.get("completion_sleep", 0))
    obj = find(items, args[2], scope)
    if "completion_override" in state:
        override = state["completion_override"]
        items[items.index(obj)] = override
        obj = override
    if "delete_after_gets" in state and state["completion_gets"] > state["delete_after_gets"]:
        if obj is not None:
            items.remove(obj)
        obj = None
    state_path.write_text(json.dumps(state))
    if "completion_payload" in state:
        print(state["completion_payload"])
    elif obj is not None:
        print(printed_object(obj))
elif args[0] == "create":
    obj = json.loads(body)
    is_role = obj["kind"] == "ClusterRole"
    expected_scope = ["--namespace", obj["metadata"]["namespace"]] if obj["kind"] == "RoleBinding" else []
    assert args == ["create", manager, *expected_scope, "-f", "-"] + (["-o", "json"] if is_role else []), args
    assert not is_role or show_managed_fields, "CSR role create validation requires unstripped output"
    name = obj["metadata"]["name"]
    assert obj["kind"] in ("RoleBinding", "ClusterRoleBinding", "ClusterRole"), obj
    if is_role and state.get("role_write_error"):
        fail(state["role_write_error"])
    items = state["clusterroles"] if is_role else state["rolebindings"] if obj["kind"] == "RoleBinding" else state["items"]
    scope = obj["metadata"].get("namespace", "")
    if state.get("create_conflict") or find(items, name, scope) is not None:
        fail("AlreadyExists")
    obj["metadata"].update(uid="new-uid", resourceVersion="1")
    obj["metadata"]["managedFields"] = [{"manager": "platform-config-bastion-rbac", "operation": "Update"}]
    if is_role and "role_write_override" in state:
        obj = state["role_write_override"]
    items.append(obj)
    publish(obj if is_role else None)
elif args[:2] in (["patch", "clusterrolebinding"], ["patch", "rolebinding"], ["patch", "clusterrole"]):
    is_role = args[1] == "clusterrole"
    scoped = args[1] == "rolebinding"
    scope = args[4] if scoped else ""
    flags = args[5:] if scoped else args[3:]
    assert not scoped or args[3] == "--namespace", args
    assert flags[:2] == ["--type=json", manager], args
    assert len(flags) == (5 if is_role else 3) and flags[2].startswith("--patch="), args
    assert not is_role or flags[3:] == ["-o", "json"], args
    assert not is_role or show_managed_fields, "CSR role patch validation requires unstripped output"
    operations = json.loads(flags[2].split("=", 1)[1])
    if is_role and state.get("role_write_error"):
        fail(state["role_write_error"])
    items = state["clusterroles"] if is_role else state["rolebindings"] if scoped else state["items"]
    obj = find(items, args[2], scope)
    assert [o["path"] for o in operations[:2]] == ["/metadata/uid", "/metadata/resourceVersion"]
    if (is_role and state.get("race_role_patch")) or (not is_role and state.get("race_patch")):
        field = state.get("race_role_patch", "resourceVersion") if is_role else "resourceVersion"
        obj["metadata"][field] = "concurrent-version"
        state_path.write_text(json.dumps(state))
    updated = json.loads(json.dumps(obj))
    for op in operations:
        parts = op["path"].strip("/").split("/")
        parent = updated
        for part in parts[:-1]:
            parent = parent[part]
        if op["op"] == "test":
            if parent[parts[-1]] != op["value"]:
                fail("Invalid: HTTP 422 JSON patch test failed")
        elif is_role:
            if op["op"] == "add":
                assert op["path"] == "/rules", op
                parent[parts[-1]] = op["value"]
            else:
                assert op["op"] == "remove" and op["path"] == "/aggregationRule", op
                del parent[parts[-1]]
        else:
            assert op["op"] == "add" and op["path"] in (
                "/subjects", "/metadata/labels", "/metadata/annotations",
            ), op
            parent[parts[-1]] = op["value"]
    updated["metadata"]["resourceVersion"] = "18"
    fields = updated["metadata"].setdefault("managedFields", [])
    if not any(f["manager"] == "platform-config-bastion-rbac" for f in fields):
        fields.append({"manager": "platform-config-bastion-rbac", "operation": "Update"})
    if is_role and "role_write_override" in state:
        updated = state["role_write_override"]
    items[items.index(obj)] = updated
    publish(updated if is_role else None)
elif len(args) == 4 and args[0] == "delete" and args[2:] == ["-f", "-"]:
    path = args[1].removeprefix("--raw=")
    if path.startswith(endpoint + "/"):
        scope, name = "", path.rsplit("/", 1)[1]
        items = state["items"]
    else:
        prefix = "/apis/rbac.authorization.k8s.io/v1/namespaces/"
        assert path.startswith(prefix), args
        scope, resource, name = path[len(prefix):].split("/")
        assert resource == "rolebindings", args
        items = state["rolebindings"]
    options = json.loads(body)
    assert options["apiVersion"] == "v1" and options["kind"] == "DeleteOptions"
    assert options["propagationPolicy"] == "Orphan"
    assert set(options["preconditions"]) == {"uid", "resourceVersion"}
    obj = find(items, name, scope)
    if state.get("race_delete"):
        obj["metadata"][state["race_delete"]] = "concurrent-value"
        state_path.write_text(json.dumps(state))
    if options["preconditions"] != {k: obj["metadata"][k] for k in ("uid", "resourceVersion")}:
        fail("Conflict: DeleteOptions precondition failed")
    if state.get("delete_pending"):
        obj["metadata"].update(deletionTimestamp="2026-10-17T17:44:33Z", finalizers=["orphan"], resourceVersion="18")
    else:
        items.remove(obj)
    state_path.write_text(json.dumps(state))
    print(json.dumps({"kind": "Status", "status": "Success", "code": state.get("delete_ack_code", 200)}))
else:
    fail("Unsupported fixture command: " + repr(args))
'''


@pytest.fixture
def rbac_fixture(tmp_path: Path, repo_root: Path, command_runner: CommandRunner):
    defaults = yaml.safe_load((repo_root / "roles/k8s_bastion_access/defaults/main.yml").read_text())
    fake = tmp_path / "kubectl"
    fake.write_text(f"#!{sys.executable}\n" + FAKE_KUBECTL)
    fake.chmod(0o755)
    state_path = tmp_path / "state.json"
    log_path = tmp_path / "commands.jsonl"
    policy_path = tmp_path / "policy.yml"
    playbook = tmp_path / "rbac.yml"
    play = {
        "name": "Exercise only shipped bastion RBAC tasks",
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {
            "role_path": str(repo_root / "roles/k8s_bastion_access"),
            "k8s_bastion_policy_src": str(policy_path),
            "k8s_bastion_admin_kubeconfig_path": "/unused/fixture.kubeconfig",
            "k8s_bastion_cluster_admin_role": defaults["k8s_bastion_cluster_admin_role"],
        },
        "environment": {
            "PATH": f"{tmp_path}:{command_runner.environment['PATH']}",
            "RBAC_STATE": str(state_path), "RBAC_LOG": str(log_path),
        },
        "tasks": [{"ansible.builtin.import_tasks": str(
            repo_root / "roles/k8s_bastion_access/tasks/cluster_rbac.yml"
        )}, {"ansible.builtin.debug": {"msg": "{{ k8s_bastion_cluster_rbac_result.stdout }}"}}],
    }
    base_tasks = play["tasks"]
    playbook.write_text(yaml.safe_dump([play]))

    class Fixture:
        def seed(self, items: list[dict], **options):
            state_path.write_text(json.dumps({"items": items, "rolebindings": [], "namespaces": {},
                                              "clusterroles": [csr_role()], **options}))

        def run(self, groups=None, *, check=False, role=None, policy=UNSET_POLICY, raw_policy=None,
                duplicate_policy=None, flags=None, next_policy=None):
            if groups is None:
                groups = {"k8s-admin": {"namespaces": ["all"]}}
            if policy is UNSET_POLICY:
                policy = {"groups": groups}
            policy_path.write_text(yaml.safe_dump(policy) if raw_policy is None else raw_policy)
            play["tasks"] = list(base_tasks)
            if next_policy is not None:
                play["tasks"].extend([
                    {"name": "Replace public fixture policy between task entries",
                     "ansible.builtin.copy": {"dest": str(policy_path), "content": yaml.safe_dump(next_policy), "mode": "0644"},
                     "check_mode": False},
                    {"ansible.builtin.import_tasks": str(repo_root / "roles/k8s_bastion_access/tasks/cluster_rbac.yml")},
                ])
            playbook.write_text(yaml.safe_dump([play]))
            argv = ["ansible-playbook", "-i", "localhost,", str(playbook)]
            if check:
                argv.append("--check")
            if role is not None:
                argv.extend(["-e", json.dumps({"k8s_bastion_cluster_admin_role": role})])
            if flags:
                argv.extend(["-e", json.dumps(flags)])
            environment = {"ANSIBLE_DUPLICATE_YAML_DICT_KEY": duplicate_policy} if duplicate_policy else None
            return command_runner.run(argv, timeout=60, environment=environment)

        def state(self):
            return json.loads(state_path.read_text())

        def calls(self):
            return [json.loads(line) for line in log_path.read_text().splitlines()] if log_path.exists() else []

        def mutations(self):
            return [c for c in self.calls() if c["args"][0] != "get"]

        def kubectl_output(self, *args):
            return command_runner.run([str(fake), "--kubeconfig", "/unused/fixture.kubeconfig",
                                       "--request-timeout=30s", *args], environment={
                "PATH": f"{tmp_path}:{command_runner.environment['PATH']}",
                "RBAC_STATE": str(state_path), "RBAC_LOG": str(log_path),
            })

        def csr_allowed(self, group, verb, resource="certificatesigningrequests", api_group="certificates.k8s.io"):
            # Cluster-scoped requests do not consult namespace RoleBindings.
            # Evaluate the API objects, not the host policy or reconciler model.
            state = self.state()
            for obj in state["items"]:
                if {"apiGroup": API_GROUP, "kind": "Group", "name": group} not in obj.get("subjects", []):
                    continue
                ref = obj.get("roleRef", {})
                if ref.get("apiGroup") != API_GROUP or ref.get("kind") != "ClusterRole":
                    continue
                role = next((r for r in state["clusterroles"] if r["metadata"]["name"] == ref.get("name")), {})
                for rule in role.get("rules", []):
                    if all(value in rule.get(key, []) or "*" in rule.get(key, [])
                           for key, value in (("verbs", verb), ("resources", resource), ("apiGroups", api_group))):
                        return True
            return False

        def short_delete_wait(self, seconds=0.3):
            # Only these timing constants differ in the disposable helper copy;
            # production has no environment/Ansible/CLI timeout bypass.
            source = (repo_root / "roles/k8s_bastion_access/files/reconcile-cluster-rbac.py").read_text()
            assert source.count("DELETE_COMPLETION_SECONDS = 30.0") == 1
            assert source.count("DELETE_POLL_SECONDS = 0.5") == 1
            source = source.replace("DELETE_COMPLETION_SECONDS = 30.0", f"DELETE_COMPLETION_SECONDS = {seconds!r}")
            source = source.replace("DELETE_POLL_SECONDS = 0.5", "DELETE_POLL_SECONDS = 0.01")
            role = tmp_path / "short-wait-role"
            (role / "files").mkdir(parents=True, exist_ok=True)
            (role / "files/reconcile-cluster-rbac.py").write_text(source)
            play["vars"]["role_path"] = str(role)
            playbook.write_text(yaml.safe_dump([play]))

        def run_managed_without_site_packages(self):
            helper = repo_root / "roles/k8s_bastion_access/files/reconcile-cluster-rbac.py"
            inputs = tmp_path / "stdlib-input.json"
            inputs.write_text(json.dumps({
                "groups": {"k8s-admin": {"namespaces": ["all"]}}, "role": "cluster-admin",
                "kubeconfig": "/unused/fixture.kubeconfig", "check": True,
            }))
            code = (
                "import importlib.util, runpy, sys; "
                "assert importlib.util.find_spec('yaml') is None; "
                f"sys.stdin = open({str(inputs)!r}); sys.argv = [{str(helper)!r}]; "
                f"runpy.run_path({str(helper)!r}, run_name='__main__')"
            )
            return command_runner.run([sys.executable, "-I", "-S", "-c", code], environment={
                "PATH": f"{tmp_path}:{command_runner.environment['PATH']}",
                "RBAC_STATE": str(state_path), "RBAC_LOG": str(log_path),
            })

    return Fixture()


def assert_changes(result, count: int):
    result.assert_success()
    assert re.search(rf"localhost\s+:.*changed={count}\s", result.stdout), result.diagnostics()


def test_owned_extra_subject_is_removed_and_replay_is_zero_change(rbac_fixture):
    obj = binding("k8s-admin")
    obj["subjects"].append({"apiGroup": API_GROUP, "kind": "Group", "name": "foreign-admin"})
    rbac_fixture.seed([obj])
    assert_changes(rbac_fixture.run(), 1)
    assert rbac_fixture.state()["items"][0]["subjects"] == binding("k8s-admin")["subjects"]
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["patch"]
    assert_changes(rbac_fixture.run(), 0)
    assert_changes(rbac_fixture.run(check=True), 0)
    assert len(rbac_fixture.mutations()) == 1


def test_missing_binding_check_apply_and_replay(rbac_fixture):
    rbac_fixture.seed([])
    assert_changes(rbac_fixture.run(check=True), 1)
    assert rbac_fixture.state()["items"] == []
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(), 1)
    obj = rbac_fixture.state()["items"][0]
    assert obj["metadata"]["labels"] == LABELS
    assert obj["metadata"]["annotations"] == {GROUP_ANNOTATION: "k8s-admin", ROLE_ANNOTATION: "cluster-admin"}
    assert obj["roleRef"] == binding("k8s-admin")["roleRef"]
    assert obj["subjects"] == binding("k8s-admin")["subjects"]
    assert_changes(rbac_fixture.run(), 0)
    assert_changes(rbac_fixture.run(check=True), 0)
    assert_changes(rbac_fixture.run({}, check=True), 1)
    assert rbac_fixture.state()["items"][0] == obj
    assert_changes(rbac_fixture.run({}), 1)
    assert rbac_fixture.state()["items"] == []
    assert_changes(rbac_fixture.run({}), 0)


def test_exact_legacy_adoption_only_adds_project_metadata(rbac_fixture):
    obj = binding("k8s-admin", owned=False)
    obj["metadata"]["annotations"] = {"kubectl.kubernetes.io/last-applied-configuration": "legacy bytes"}
    obj["metadata"]["managedFields"] = [{"manager": "kubectl-client-side-apply"}]
    original = copy.deepcopy(obj)
    rbac_fixture.seed([obj])
    assert_changes(rbac_fixture.run(check=True), 1)
    assert rbac_fixture.state()["items"] == [original]
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(), 1)
    adopted = rbac_fixture.state()["items"][0]
    assert adopted["metadata"]["uid"] == original["metadata"]["uid"]
    assert adopted["metadata"]["annotations"]["kubectl.kubernetes.io/last-applied-configuration"] == "legacy bytes"
    assert adopted["subjects"] == original["subjects"]
    assert adopted["roleRef"] == original["roleRef"]
    assert_changes(rbac_fixture.run(), 0)


def test_prunes_only_owned_exact_stale_bindings_and_reports_unmarked(rbac_fixture):
    stale = binding("k8s-retired")
    unmarked = binding("k8s-historical", owned=False)
    unmarked["metadata"]["labels"] = {"app.kubernetes.io/managed-by": "platform-config"}
    unrelated = binding("someone-else", owned=False)
    unrelated["metadata"]["name"] = "unrelated-binding"
    rbac_fixture.seed([stale, unmarked, unrelated])
    before = copy.deepcopy(rbac_fixture.state())
    groups = {}
    result = rbac_fixture.run(groups, check=True)
    assert_changes(result, 1)
    assert "bastion-k8s-historical-cluster-admin" in result.stdout
    assert rbac_fixture.state() == before
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(groups), 1)
    assert rbac_fixture.state()["items"] == [unmarked, unrelated]
    delete = rbac_fixture.mutations()[0]
    assert delete["args"] == ["delete", "--raw=" + ENDPOINT + "/" + stale["metadata"]["name"], "-f", "-"]
    assert json.loads(delete["body"])["preconditions"] == {"uid": "uid-k8s-retired", "resourceVersion": "17"}
    assert_changes(rbac_fixture.run(groups), 0)
    assert_changes(rbac_fixture.run(groups, check=True), 0)


@pytest.mark.parametrize("owned", [False, True])
@pytest.mark.parametrize("metadata", [
    {"labels": {OWNER_LABEL: "another-project-role"}},
    {"labels": {"app.kubernetes.io/managed-by": "Helm"}},
    {"annotations": {"meta.helm.sh/release-name": "foreign"}},
    {"annotations": {"argocd.argoproj.io/tracking-id": "foreign"}},
    {"labels": {"kustomize.toolkit.fluxcd.io/name": "foreign"}},
    {"ownerReferences": [{"uid": "foreign-owner"}]},
    {"finalizers": ["foreign.example/retain"]},
    {"managedFields": [{"manager": "foreign-controller"}]},
])
def test_external_or_ambiguous_ownership_is_refused_before_any_write(rbac_fixture, owned, metadata):
    obj = binding("k8s-admin", owned=owned)
    for key, value in metadata.items():
        if key in ("labels", "annotations"):
            obj["metadata"].setdefault(key, {}).update(value)
        else:
            obj["metadata"][key] = value
    rbac_fixture.seed([obj])
    groups = {"k8s-first": {"namespaces": ["all"]}, "k8s-admin": {"namespaces": ["all"]}}
    for check in (False, True):
        assert_failed_with(rbac_fixture.run(groups, check=check), "ownership")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("drift", ["extra", "apiGroup", "kind", "name", "duplicate", "namespace"])
def test_unmarked_identity_drift_is_not_adopted(rbac_fixture, drift):
    obj = binding("k8s-admin", owned=False)
    if drift in ("extra", "duplicate"):
        obj["subjects"].append(copy.deepcopy(obj["subjects"][0]))
    else:
        obj["subjects"][0][drift] = "unexpected"
    rbac_fixture.seed([obj])
    assert_failed_with(rbac_fixture.run(), "legacy binding identity")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("field", ["apiGroup", "kind", "name"])
def test_immutable_role_ref_mismatch_is_refused(rbac_fixture, field):
    obj = binding("k8s-admin")
    obj["roleRef"][field] = "unexpected"
    rbac_fixture.seed([obj])
    assert_failed_with(rbac_fixture.run(), "immutable roleRef")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("drift", ["extra", "apiGroup", "kind", "name", "duplicate", "namespace"])
def test_owned_subject_drift_replaced_exactly(rbac_fixture, drift):
    obj = binding("k8s-admin")
    if drift in ("extra", "duplicate"):
        obj["subjects"].append(copy.deepcopy(obj["subjects"][0]))
    else:
        obj["subjects"][0][drift] = "unexpected"
    rbac_fixture.seed([obj])
    assert_changes(rbac_fixture.run(check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(), 1)
    assert rbac_fixture.state()["items"][0]["subjects"] == binding("k8s-admin")["subjects"]


@pytest.mark.parametrize("drift", ["group", "name", "subjects", "role", "uid", "resourceVersion"])
def test_malformed_owned_stale_binding_is_never_pruned(rbac_fixture, drift):
    obj = binding("k8s-retired")
    if drift == "group":
        obj["metadata"]["annotations"][GROUP_ANNOTATION] = "different-group"
    elif drift == "name":
        obj["metadata"]["name"] = "bastion-lookalike"
    elif drift == "subjects":
        obj["subjects"].append({"apiGroup": API_GROUP, "kind": "Group", "name": "another"})
    elif drift == "role":
        obj["roleRef"]["name"] = "foreign-role"
    else:
        del obj["metadata"][drift]
    rbac_fixture.seed([obj])
    rbac_fixture.run({}).assert_failure()
    assert rbac_fixture.mutations() == []


def test_stale_binding_external_owner_blocks_other_creates_before_any_write(rbac_fixture):
    obj = binding("k8s-retired")
    obj["metadata"]["annotations"]["meta.helm.sh/release-name"] = "external-owner"
    rbac_fixture.seed([obj])
    for check in (False, True):
        assert_failed_with(rbac_fixture.run(check=check), "ownership")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("field", ["uid", "resourceVersion"])
def test_stale_delete_conflict_is_not_retried(rbac_fixture, field):
    rbac_fixture.seed([binding("k8s-retired")], race_delete=field)
    assert_failed_with(rbac_fixture.run({}), "kubectl delete failed (exit 1)")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]
    assert len(rbac_fixture.state()["items"]) == 1
    assert rbac_fixture.state()["items"][0]["metadata"][field] == "concurrent-value"


def test_json_patch_test_failure_is_not_retried_or_recreated(rbac_fixture):
    obj = binding("k8s-admin")
    obj["subjects"] = []
    rbac_fixture.seed([obj], race_patch=True)
    assert_failed_with(rbac_fixture.run(), "kubectl patch failed (exit 1)")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["patch"]
    assert rbac_fixture.state()["items"][0]["subjects"] == []
    assert rbac_fixture.state()["items"][0]["metadata"]["resourceVersion"] == "concurrent-version"


@pytest.mark.parametrize("check", [False, True])
def test_normalization_collision_fails_before_api_or_mutations(rbac_fixture, check):
    rbac_fixture.seed([binding("k8s-retired")])
    groups = {"k8s-a_b": {"namespaces": ["all"]}, "k8s-a-b": {"namespaces": ["all"]}}
    assert_failed_with(rbac_fixture.run(groups, check=check), SOURCE_ADMISSION_ERROR)
    assert rbac_fixture.calls() == []


def test_historical_owned_normalized_name_cannot_cross_bind_new_group(rbac_fixture):
    rbac_fixture.seed([binding("k8s-a_b")])
    groups = {"k8s-a-b": {"namespaces": ["all"]}}
    assert_failed_with(rbac_fixture.run(groups), "policy group identity")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("check", [False, True])
def test_namespace_policy_without_explicit_role_fails_before_any_api_call(rbac_fixture, check):
    rbac_fixture.seed([binding("k8s-retired")])
    groups = {"k8s-admin": {"namespaces": ["all"]}, "k8s-developer": {"namespaces": ["app"]}}
    assert_failed_with(rbac_fixture.run(groups, check=check), SOURCE_ADMISSION_ERROR)
    assert rbac_fixture.calls() == []


@pytest.mark.parametrize("error", ["Forbidden", "connection refused", "NotFound: endpoint 404", "TLS verification failed"])
def test_read_errors_are_fatal_not_absence(rbac_fixture, error):
    rbac_fixture.seed([], read_error=error)
    for check in (False, True):
        assert_failed_with(rbac_fixture.run(check=check), "kubectl get failed (exit 1)")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("payload", [
    "not JSON", {},
    {"apiVersion": f"{API_GROUP}/v1", "kind": "ClusterRoleBindingList", "metadata": {"continue": "more"}, "items": []},
    {"apiVersion": f"{API_GROUP}/v1", "kind": "ClusterRoleBindingList", "metadata": {}, "items": [binding("k8s-admin"), binding("k8s-admin")]},
])
def test_incomplete_or_malformed_api_list_is_fatal(rbac_fixture, payload):
    rbac_fixture.seed([], read_payload=payload)
    rbac_fixture.run().assert_failure()
    assert rbac_fixture.mutations() == []


def test_raw_typed_list_items_may_omit_gvk(rbac_fixture):
    obj = binding("k8s-admin")
    del obj["apiVersion"], obj["kind"]
    rbac_fixture.seed([obj])
    assert_changes(rbac_fixture.run(), 0)


def test_configured_role_is_used_without_rewriting_clusterroles(rbac_fixture):
    rbac_fixture.seed([])
    assert_changes(rbac_fixture.run(role="reviewed-existing-role"), 1)
    assert rbac_fixture.state()["items"][0]["roleRef"]["name"] == "reviewed-existing-role"
    assert_changes(rbac_fixture.run(role="reviewed-existing-role"), 0)


def test_create_conflict_is_not_overwritten(rbac_fixture):
    rbac_fixture.seed([], create_conflict=True)
    assert_failed_with(rbac_fixture.run(), "kubectl create failed (exit 1)")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create"]


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("policy", [
    pytest.param(None, id="null-top"),
    pytest.param("policy", id="string-top"),
    pytest.param([], id="list-top"),
    pytest.param({}, id="missing-groups"),
    pytest.param({"groups": None}, id="null-groups"),
    pytest.param({"groups": "groups"}, id="string-groups"),
    pytest.param({"groups": []}, id="list-groups"),
    pytest.param({"groups": {"k8s-admin": None}}, id="null-group-metadata"),
    pytest.param({"groups": {"k8s-admin": "all"}}, id="string-group-metadata"),
    pytest.param({"groups": {"k8s-admin": []}}, id="list-group-metadata"),
    pytest.param({"groups": {"k8s-admin": {}}}, id="missing-namespaces"),
    *[
        pytest.param({"groups": {"k8s-admin": {"namespaces": scopes}}}, id=name)
        for name, scopes in [
            ("scalar-small", "small"), ("scalar-all", "all"),
            ("null-scopes", None), ("empty-scopes", []),
            ("mapping-scopes", {"all": True}),
            ("null-element", [None]), ("boolean-element", [True]),
            ("integer-element", [1]), ("mapping-element", [{}]),
            ("nested-list-element", [["all"]]), ("empty-element", [""]),
            ("uppercase-namespace", ["App"]), ("underscore-namespace", ["app_one"]),
            ("dotted-namespace", ["app.one"]), ("leading-hyphen", ["-app"]),
            ("trailing-hyphen", ["app-"]), ("newline-namespace", ["app\n"]),
            ("long-namespace", ["a" * 64]),
            ("all-mixed", ["all", "app"]), ("all-duplicated", ["all", "all"]),
        ]
    ],
])
def test_invalid_policy_rejected_before_api_and_stale_binding_retained(rbac_fixture, check, policy):
    rbac_fixture.seed([binding("k8s-retired")])
    original = rbac_fixture.state()
    assert_failed_with(rbac_fixture.run(check=check, policy=policy), "Invalid bastion RBAC policy")
    assert rbac_fixture.calls() == []
    assert rbac_fixture.state() == original


@pytest.mark.parametrize("group", ["", "K8s-admin", "1admin", "k8s.admin", "k8s/admin", "k8s%admin",
                                   "k8s-admin\n", "k8s-ä", "k8s-$", "a" * 33, 1, None, True, False])
def test_invalid_linux_policy_group_rejected_before_api(rbac_fixture, group):
    rbac_fixture.seed([binding("k8s-retired")])
    original = rbac_fixture.state()
    assert_failed_with(rbac_fixture.run({group: {"namespaces": ["all"]}}), "Invalid bastion RBAC policy")
    assert rbac_fixture.calls() == []
    assert rbac_fixture.state() == original


@pytest.mark.parametrize("group", ["_", "a" * 32])
def test_host_policy_linux_name_boundaries_are_accepted(rbac_fixture, group):
    rbac_fixture.seed([])
    assert_changes(rbac_fixture.run({group: {"namespaces": ["all"]}}), 1)
    assert rbac_fixture.state()["items"][0]["subjects"][0]["name"] == group


@pytest.mark.parametrize("namespace", ["a", "1", "a" * 63, "app-1"])
def test_valid_namespace_boundaries_still_require_explicit_role(rbac_fixture, namespace):
    rbac_fixture.seed([binding("k8s-retired")])
    original = rbac_fixture.state()
    assert_failed_with(rbac_fixture.run({"k8s-app": {"namespaces": [namespace]}}),
                       SOURCE_ADMISSION_ERROR)
    assert rbac_fixture.calls() == []
    assert rbac_fixture.state() == original


@pytest.mark.parametrize("action", ["get", "create", "patch", "delete"])
def test_kubectl_failure_never_exposes_auth_plugin_output(rbac_fixture, action):
    secret = "synthetic-exec-plugin-bearer-token-MUST-NOT-APPEAR"
    obj = binding("k8s-admin")
    if action == "patch":
        obj["subjects"] = []
    items = [] if action == "create" else [obj]
    groups = {} if action == "delete" else None
    rbac_fixture.seed(items, error_action=action, error_message="auth plugin token=" + secret)
    original = rbac_fixture.state()
    result = rbac_fixture.run(groups)
    result.assert_failure()
    assert secret not in result.stdout + result.stderr
    assert "auth plugin token=" not in result.stdout + result.stderr
    assert_failed_with(result, f"kubectl {action} failed (exit 1)")
    assert rbac_fixture.state() == original
    assert [c["args"][0] for c in rbac_fixture.calls()] == (
        ["get"] if action == "get" else ["get", "get", action]
    )


@pytest.mark.parametrize("ack_code", [200, 202])
def test_async_delete_ack_waits_for_object_absence(rbac_fixture, ack_code):
    rbac_fixture.seed([binding("k8s-retired")], delete_pending=True, delete_after_gets=2,
                      delete_ack_code=ack_code)
    assert_changes(rbac_fixture.run({}), 1)
    assert rbac_fixture.state()["items"] == []
    assert rbac_fixture.state()["completion_gets"] == 3
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]
    gets = [c for c in rbac_fixture.calls() if c["args"][:2] == ["get", "clusterrolebinding"]]
    assert all(c["args"] == ["get", "clusterrolebinding", "bastion-k8s-retired-cluster-admin",
                              "--ignore-not-found", "-o", "json", SHOW_MANAGED_FIELDS] for c in gets)
    assert len(gets) == 3
    assert gets[0]["request_timeout"] > gets[1]["request_timeout"] > gets[2]["request_timeout"]


def test_real_delete_completion_timeout_retains_pending_and_stops_later_prunes(rbac_fixture):
    rbac_fixture.seed([binding("k8s-first"), binding("k8s-second")], delete_pending=True)
    result = rbac_fixture.run({})
    assert_failed_with(result, "binding deletion completion timed out")
    assert 28 <= result.duration_seconds < 45
    assert "stdout: ''" in result.stdout
    items = rbac_fixture.state()["items"]
    assert items[0]["metadata"]["finalizers"] == ["orphan"]
    assert items[0]["metadata"]["deletionTimestamp"]
    assert "deletionTimestamp" not in items[1]["metadata"]
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]
    # Resume the retained native intent read-only on the next invocation.
    rbac_fixture.short_delete_wait(0.8)
    rbac_fixture.seed([items[0]], delete_after_gets=1)
    previous_mutations = rbac_fixture.mutations()
    assert_changes(rbac_fixture.run({}), 1)
    assert rbac_fixture.mutations() == previous_mutations
    assert rbac_fixture.state()["items"] == []


@pytest.mark.parametrize("finalizers", [["orphan"], []])
def test_owned_stale_pending_replay_only_waits_readonly(rbac_fixture, finalizers):
    rbac_fixture.seed([pending_binding("k8s-retired", finalizers=finalizers)], delete_after_gets=1)
    assert_changes(rbac_fixture.run({}), 1)
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state()["items"] == []
    assert rbac_fixture.state()["completion_gets"] == 2


def test_pending_stale_check_mode_predicts_without_wait_or_write(rbac_fixture):
    obj = pending_binding("k8s-retired")
    rbac_fixture.seed([obj])
    assert_changes(rbac_fixture.run({}, check=True), 1)
    assert rbac_fixture.state()["items"] == [obj]
    assert [c["args"] for c in rbac_fixture.calls()] == BASE_READS


@pytest.mark.parametrize("drift", ["uid", "name", "labels", "annotations", "roleRef", "subjects",
                                  "foreign-finalizer", "missing-timestamp", "malformed-timestamp",
                                  "resourceVersion", "kind", "apiVersion", "timestamp-change", "namespace"])
def test_delete_completion_identity_or_state_changes_fail_without_other_mutations(rbac_fixture, drift):
    obj = pending_binding("k8s-retired")
    if drift in ("uid", "name"):
        obj["metadata"][drift] = "replaced"
    elif drift == "labels":
        obj["metadata"]["labels"]["app.kubernetes.io/managed-by"] = "foreign"
    elif drift == "annotations":
        obj["metadata"]["annotations"][GROUP_ANNOTATION] = "k8s-other"
    elif drift == "roleRef":
        obj["roleRef"]["name"] = "view"
    elif drift == "subjects":
        obj["subjects"].append({"apiGroup": API_GROUP, "kind": "Group", "name": "extra"})
    elif drift == "foreign-finalizer":
        obj["metadata"]["finalizers"] = ["orphan", "foreign.example/retain"]
    elif drift == "missing-timestamp":
        del obj["metadata"]["deletionTimestamp"]
    elif drift == "malformed-timestamp":
        obj["metadata"]["deletionTimestamp"] = "2026-02-31T00:00:00Z"
    elif drift == "timestamp-change":
        obj["metadata"]["deletionTimestamp"] = "2026-10-17T17:44:34Z"
    elif drift == "resourceVersion":
        del obj["metadata"]["resourceVersion"]
    elif drift == "namespace":
        obj["metadata"]["namespace"] = "foreign"
    else:
        obj[drift] = "foreign"
    rbac_fixture.short_delete_wait()
    # A pending replay already authenticates its timestamp before the first GET.
    seed = pending_binding("k8s-retired") if drift == "timestamp-change" else binding("k8s-retired")
    rbac_fixture.seed([seed, binding("k8s-later")], delete_pending=True, completion_override=obj)
    rbac_fixture.run({}).assert_failure()
    assert rbac_fixture.state()["completion_gets"] == 1
    assert len(rbac_fixture.state()["items"]) == 2
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ([] if drift == "timestamp-change" else ["delete"])


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("state", ["desired", "unmarked-desired", "foreign-finalizer", "orphan-without-timestamp",
                                  "malformed-timestamp", "nonempty-namespace"])
def test_pending_binding_admission_refuses_unsafe_state_before_any_mutation(rbac_fixture, check, state):
    obj = pending_binding("k8s-retired")
    groups = {"k8s-new": {"namespaces": ["all"]}}
    if state in ("desired", "unmarked-desired"):
        groups["k8s-retired"] = {"namespaces": ["all"]}
        if state == "unmarked-desired":
            del obj["metadata"]["labels"], obj["metadata"]["annotations"]
    elif state == "foreign-finalizer":
        obj["metadata"]["finalizers"].append("foreign.example/retain")
    elif state == "orphan-without-timestamp":
        del obj["metadata"]["deletionTimestamp"]
    elif state == "nonempty-namespace":
        obj["metadata"]["namespace"] = "foreign"
    else:
        obj["metadata"]["deletionTimestamp"] = "invalid"
    rbac_fixture.seed([obj])
    rbac_fixture.run(groups, check=check).assert_failure()
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state()["items"] == [obj]
    assert "completion_gets" not in rbac_fixture.state()


@pytest.mark.parametrize("error", ["Forbidden", "NotFound: transport endpoint 404", "connection reset"])
def test_completion_get_errors_are_fatal_not_absence(rbac_fixture, error):
    rbac_fixture.seed([binding("k8s-retired")], delete_pending=True, completion_error=error)
    assert_failed_with(rbac_fixture.run({}), "kubectl get failed (exit 1)")
    assert rbac_fixture.state()["completion_gets"] == 1
    assert len(rbac_fixture.state()["items"]) == 1
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]


@pytest.mark.parametrize("payload", ["not JSON", "{}", "null", '{"kind":"Status","code":404}'])
def test_completion_get_malformed_success_is_not_absence(rbac_fixture, payload):
    rbac_fixture.seed([binding("k8s-retired")], delete_pending=True, completion_payload=payload)
    rbac_fixture.run({}).assert_failure()
    assert rbac_fixture.state()["completion_gets"] == 1
    assert len(rbac_fixture.state()["items"]) == 1
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]


def test_completion_get_process_timeout_uses_remaining_budget(rbac_fixture):
    rbac_fixture.short_delete_wait(0.25)
    rbac_fixture.seed([pending_binding("k8s-retired")], completion_sleep=5)
    result = rbac_fixture.run({})
    assert_failed_with(result, "binding deletion completion timed out")
    assert result.duration_seconds < 4
    assert "stdout: ''" in result.stdout
    assert rbac_fixture.mutations() == []
    get = rbac_fixture.calls()[-1]
    assert get["args"][:2] == ["get", "clusterrolebinding"]
    assert 0 < get["request_timeout"] <= 0.25
    assert rbac_fixture.state()["items"][0]["metadata"]["finalizers"] == ["orphan"]


def test_legacy_owned_cluster_binding_infers_profile_and_adds_annotation(rbac_fixture):
    obj = binding("k8s-admin")
    del obj["metadata"]["annotations"][ROLE_ANNOTATION]
    rbac_fixture.seed([obj])
    assert_changes(rbac_fixture.run(check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(), 1)
    assert rbac_fixture.state()["items"][0]["metadata"]["annotations"][ROLE_ANNOTATION] == "cluster-admin"
    assert_changes(rbac_fixture.run(), 0)
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["patch"]


def test_explicit_cluster_admin_profile_keeps_existing_role_override(rbac_fixture):
    rbac_fixture.seed([])
    groups = {"k8s-admin": {"namespaces": ["all"], "role": "cluster-admin"}}
    assert_changes(rbac_fixture.run(groups, role="reviewed-existing-role"), 1)
    obj = rbac_fixture.state()["items"][0]
    assert obj["roleRef"]["name"] == "reviewed-existing-role"
    assert obj["metadata"]["annotations"][ROLE_ANNOTATION] == "cluster-admin"
    assert rbac_fixture.state()["rolebindings"] == []


def test_explicit_namespace_view_and_edit_check_apply_replay(rbac_fixture):
    rbac_fixture.seed([], namespaces={n: namespace(n) for n in ("app-one", "app-two")})
    groups = {
        "k8s-admin": {"namespaces": ["all"]},
        "k8s-reader": {"namespaces": ["app-one", "app-two"], "role": "view"},
        "k8s-builder": {"namespaces": ["app-two"], "role": "edit"},
    }
    result = rbac_fixture.run(groups, check=True)
    assert_changes(result, 1)
    assert "app-one/bastion-k8s-reader-view" in result.stdout
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state()["items"] == rbac_fixture.state()["rolebindings"] == []
    assert_changes(rbac_fixture.run(groups), 1)
    assert len(rbac_fixture.state()["items"]) == 3
    assert {o["metadata"]["annotations"][GROUP_ANNOTATION] for o in rbac_fixture.state()["items"]
            if o["metadata"]["annotations"][ROLE_ANNOTATION] == "csr-client"} == {"k8s-reader", "k8s-builder"}
    objects = rbac_fixture.state()["rolebindings"]
    assert {(o["metadata"]["namespace"], o["metadata"]["name"], o["roleRef"]["name"]) for o in objects} == {
        ("app-one", "bastion-k8s-reader-view", "view"),
        ("app-two", "bastion-k8s-reader-view", "view"),
        ("app-two", "bastion-k8s-builder-edit", "edit"),
    }
    for obj in objects:
        assert obj["kind"] == "RoleBinding"
        assert obj["roleRef"] == {"apiGroup": API_GROUP, "kind": "ClusterRole", "name": obj["metadata"]["annotations"][ROLE_ANNOTATION]}
        assert obj["subjects"] == [{"apiGroup": API_GROUP, "kind": "Group", "name": obj["metadata"]["annotations"][GROUP_ANNOTATION]}]
        assert obj["metadata"]["labels"] == LABELS
    assert_changes(rbac_fixture.run(groups), 0)
    assert_changes(rbac_fixture.run(groups, check=True), 0)
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create"] * 6
    assert set(rbac_fixture.state()["namespaces"]) == {"app-one", "app-two"}
    calls = rbac_fixture.calls()
    first_mutation = next(i for i, call in enumerate(calls) if call["args"][0] != "get")
    assert {c["args"][2] for c in calls[:first_mutation] if c["args"][:2] == ["get", "namespace"]} == {"app-one", "app-two"}


@pytest.mark.parametrize("config", [
    {"namespaces": ["app"]},
    *[{"namespaces": ["app"], "role": r} for r in (None, True, False, 1, [], {}, "", "admin", "cluster-admin", "csr-client")],
    *[{"namespaces": ["all"], "role": r} for r in (None, True, False, "view", "edit", "admin", "csr-client")],
    {"namespaces": ["all"], "rol": "view"},
    {"namespaces": ["app"], "role": "view", "roles": "edit"},
    {"namespaces": ["app", "app"], "role": "view"},
])
@pytest.mark.parametrize("check", [False, True])
def test_profile_contract_rejects_ambiguous_grants_before_any_api(rbac_fixture, config, check):
    rbac_fixture.seed([binding("k8s-retired")], rolebindings=[namespace_binding("k8s-old", "old-app", "edit")])
    before = rbac_fixture.state()
    assert_failed_with(rbac_fixture.run({"k8s-developer": config}, check=check), "Invalid bastion RBAC policy")
    assert rbac_fixture.calls() == []
    assert rbac_fixture.state() == before


@pytest.mark.parametrize("second", ["view", "edit", "cluster-admin"])
def test_group_normalization_collision_across_profiles_is_pre_api(rbac_fixture, second):
    rbac_fixture.seed([binding("k8s-retired")])
    groups = {"k8s-a_b": {"namespaces": ["app"], "role": "view"},
              "k8s-a-b": {"namespaces": ["all"] if second == "cluster-admin" else ["other"], "role": second}}
    assert_failed_with(rbac_fixture.run(groups), SOURCE_ADMISSION_ERROR)
    assert rbac_fixture.calls() == []


@pytest.mark.parametrize("profile", ["view", "edit"])
def test_owned_namespace_subject_drift_is_exactly_replaced(rbac_fixture, profile):
    obj = namespace_binding("k8s-app", "app", profile)
    obj["subjects"].append({"apiGroup": API_GROUP, "kind": "Group", "name": "foreign"})
    rbac_fixture.seed([csr_binding("k8s-app")], rolebindings=[obj], namespaces={"app": namespace("app")})
    groups = {"k8s-app": {"namespaces": ["app"], "role": profile}}
    assert_changes(rbac_fixture.run(groups, check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(groups), 1)
    assert rbac_fixture.state()["rolebindings"][0]["subjects"] == binding("k8s-app")["subjects"]
    assert_changes(rbac_fixture.run(groups), 0)
    assert [c["args"][:5] for c in rbac_fixture.mutations()] == [["patch", "rolebinding", f"bastion-k8s-app-{profile}", "--namespace", "app"]]


@pytest.mark.parametrize("field", ["apiGroup", "kind", "name"])
def test_namespace_immutable_role_ref_mismatch_fails_before_cluster_create(rbac_fixture, field):
    obj = namespace_binding("k8s-app", "app", "view")
    obj["roleRef"][field] = "unexpected"
    rbac_fixture.seed([], rolebindings=[obj], namespaces={"app": namespace("app")})
    groups = {"k8s-admin": {"namespaces": ["all"]}, "k8s-app": {"namespaces": ["app"], "role": "view"}}
    assert_failed_with(rbac_fixture.run(groups), "immutable roleRef")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("foreign", [False, True])
def test_unowned_namespace_collision_is_never_adopted_even_if_exact(rbac_fixture, foreign):
    obj = namespace_binding("k8s-app", "app", "view", owned=False)
    if foreign:
        obj["metadata"]["labels"] = {OWNER_LABEL: "external-owner"}
    rbac_fixture.seed([], rolebindings=[obj], namespaces={"app": namespace("app")})
    groups = {"k8s-admin": {"namespaces": ["all"]}, "k8s-app": {"namespaces": ["app"], "role": "view"}}
    assert_failed_with(rbac_fixture.run(groups), "unowned namespace binding collision")
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state()["rolebindings"] == [obj]


@pytest.mark.parametrize("metadata", [
    {"annotations": {"meta.helm.sh/release-name": "foreign"}},
    {"managedFields": [{"manager": "external-controller"}]},
    {"ownerReferences": [{"uid": "external"}]},
    {"finalizers": ["foreign.example/keep"]},
])
def test_namespace_external_ownership_is_refused_before_any_write(rbac_fixture, metadata):
    obj = namespace_binding("k8s-app", "app", "view")
    for key, value in metadata.items():
        if key == "annotations":
            obj["metadata"][key].update(value)
        else:
            obj["metadata"][key] = value
    rbac_fixture.seed([], rolebindings=[obj], namespaces={"app": namespace("app")})
    groups = {"k8s-new": {"namespaces": ["all"]}, "k8s-app": {"namespaces": ["app"], "role": "view"}}
    assert_failed_with(rbac_fixture.run(groups), "ownership")
    assert rbac_fixture.mutations() == []


def test_namespace_and_group_removal_only_prunes_valid_owned_bindings(rbac_fixture):
    kept = namespace_binding("k8s-reader", "keep-app", "view")
    removed_ns = namespace_binding("k8s-reader", "removed-app", "view")
    removed_group = namespace_binding("k8s-retired", "other-app", "edit")
    unmarked = namespace_binding("k8s-historical", "removed-app", "edit", owned=False)
    rbac_fixture.seed([csr_binding("k8s-reader")], rolebindings=[kept, removed_ns, removed_group, unmarked],
                      namespaces={"keep-app": namespace("keep-app")})
    groups = {"k8s-reader": {"namespaces": ["keep-app"], "role": "view"}}
    result = rbac_fixture.run(groups, check=True)
    assert_changes(result, 1)
    assert "removed-app/bastion-k8s-historical-edit" in result.stdout
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(groups), 1)
    assert rbac_fixture.state()["rolebindings"] == [kept, unmarked]
    deletes = rbac_fixture.mutations()
    assert [c["args"][0] for c in deletes] == ["delete", "delete"]
    for call, original in zip(deletes, (removed_ns, removed_group)):
        meta = original["metadata"]
        assert call["args"][1] == f"--raw=/apis/{API_GROUP}/v1/namespaces/{meta['namespace']}/rolebindings/{meta['name']}"
        assert json.loads(call["body"])["preconditions"] == {"uid": meta["uid"], "resourceVersion": "17"}
    assert_changes(rbac_fixture.run(groups), 0)


@pytest.mark.parametrize("old,new", [("edit", "view"), ("view", "edit")])
def test_namespace_profile_change_creates_new_name_and_confirms_old_removed(rbac_fixture, old, new):
    obj = namespace_binding("k8s-app", "app", old)
    rbac_fixture.seed([csr_binding("k8s-app")], rolebindings=[obj], namespaces={"app": namespace("app")},
                      delete_pending=True, delete_after_gets=1)
    groups = {"k8s-app": {"namespaces": ["app"], "role": new}}
    assert_changes(rbac_fixture.run(groups), 1)
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create", "delete"]
    remaining = rbac_fixture.state()["rolebindings"]
    assert len(remaining) == 1 and remaining[0]["metadata"]["name"] == f"bastion-k8s-app-{new}"
    assert remaining[0]["roleRef"]["name"] == new
    assert rbac_fixture.state()["completion_gets"] == 2
    assert_changes(rbac_fixture.run(groups), 0)


def test_cluster_to_namespace_transition_revokes_cluster_binding(rbac_fixture):
    obj = binding("k8s-app")
    del obj["metadata"]["annotations"][ROLE_ANNOTATION]
    rbac_fixture.seed([obj], namespaces={"app": namespace("app")})
    groups = {"k8s-app": {"namespaces": ["app"], "role": "view"}}
    assert_changes(rbac_fixture.run(groups), 1)
    assert len(rbac_fixture.state()["items"]) == 1
    assert rbac_fixture.state()["items"][0]["roleRef"]["name"] == CSR_ROLE_NAME
    assert rbac_fixture.state()["rolebindings"][0]["roleRef"]["name"] == "view"
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create", "create", "delete"]


@pytest.mark.parametrize("state", ["missing", "deleting", "terminating", "wrong-kind", "wrong-name", "missing-uid"])
@pytest.mark.parametrize("check", [False, True])
def test_namespace_preflight_blocks_all_cluster_writes(rbac_fixture, state, check):
    obj = namespace("app")
    if state == "missing":
        obj = None
    elif state == "deleting":
        obj["metadata"]["deletionTimestamp"] = "2026-10-17T17:44:33Z"
    elif state == "terminating":
        obj["status"]["phase"] = "Terminating"
    elif state == "wrong-kind":
        obj["kind"] = "ConfigMap"
    elif state == "wrong-name":
        obj["metadata"]["name"] = "different"
    else:
        del obj["metadata"]["uid"]
    rbac_fixture.seed([binding("k8s-retired")], namespaces={"app": obj})
    before = rbac_fixture.state()
    groups = {"k8s-new-admin": {"namespaces": ["all"]}, "k8s-app": {"namespaces": ["app"], "role": "view"}}
    rbac_fixture.run(groups, check=check).assert_failure()
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state() == before


@pytest.mark.parametrize("error", ["Forbidden", "transport endpoint 404"])
def test_namespace_get_errors_are_fatal_without_any_writes(rbac_fixture, error):
    rbac_fixture.seed([binding("k8s-retired")], namespace_error=error)
    assert_failed_with(rbac_fixture.run({"k8s-app": {"namespaces": ["app"], "role": "edit"}}), "kubectl get failed (exit 1)")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("error", ["Forbidden", "transport endpoint 404"])
def test_all_namespace_binding_list_failure_blocks_pruning_even_without_scoped_policy(rbac_fixture, error):
    rbac_fixture.seed([binding("k8s-retired")], rolebindings_read_error=error)
    assert_failed_with(rbac_fixture.run({}), "kubectl get failed (exit 1)")
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("drift", ["role-marker", "group", "namespace", "name", "subject", "roleRef", "uid", "resourceVersion"])
def test_stale_namespace_binding_requires_full_identity_before_any_write(rbac_fixture, drift):
    obj = namespace_binding("k8s-retired", "app", "edit")
    if drift == "role-marker":
        del obj["metadata"]["annotations"][ROLE_ANNOTATION]
    elif drift == "group":
        obj["metadata"]["annotations"][GROUP_ANNOTATION] = "k8s-other"
    elif drift == "namespace":
        del obj["metadata"]["namespace"]
    elif drift == "name":
        obj["metadata"]["name"] = "bastion-lookalike"
    elif drift == "subject":
        obj["subjects"].append({"apiGroup": API_GROUP, "kind": "Group", "name": "foreign"})
    elif drift == "roleRef":
        obj["roleRef"]["name"] = "cluster-admin"
    else:
        del obj["metadata"][drift]
    rbac_fixture.seed([], rolebindings=[obj])
    rbac_fixture.run({"k8s-new": {"namespaces": ["all"]}}).assert_failure()
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("field", ["uid", "resourceVersion"])
def test_namespace_delete_race_has_no_retry_or_later_prune(rbac_fixture, field):
    rbac_fixture.seed([], rolebindings=[namespace_binding("k8s-first", "app", "edit"), namespace_binding("k8s-later", "app", "view")], race_delete=field)
    assert_failed_with(rbac_fixture.run({}), "kubectl delete failed (exit 1)")
    assert len(rbac_fixture.state()["rolebindings"]) == 2
    assert rbac_fixture.state()["rolebindings"][0]["metadata"][field] == "concurrent-value"
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]


def test_namespace_json_patch_test_failure_is_not_retried_or_recreated(rbac_fixture):
    obj = namespace_binding("k8s-app", "app", "view")
    obj["subjects"] = []
    rbac_fixture.seed([csr_binding("k8s-app")], rolebindings=[obj], namespaces={"app": namespace("app")}, race_patch=True)
    assert_failed_with(rbac_fixture.run({"k8s-app": {"namespaces": ["app"], "role": "view"}}), "kubectl patch failed (exit 1)")
    assert rbac_fixture.state()["rolebindings"][0]["metadata"]["resourceVersion"] == "concurrent-version"
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["patch"]


def test_namespace_pending_timeout_and_readonly_replay_preserve_barrier(rbac_fixture):
    rbac_fixture.short_delete_wait(0.3)
    obj = namespace_binding("k8s-retired", "app", "edit")
    rbac_fixture.seed([], rolebindings=[obj], delete_pending=True)
    result = rbac_fixture.run({})
    assert_failed_with(result, "binding deletion completion timed out")
    assert "stdout: ''" in result.stdout
    pending = rbac_fixture.state()["rolebindings"][0]
    assert pending["metadata"]["finalizers"] == ["orphan"]
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]
    previous = rbac_fixture.mutations()
    rbac_fixture.seed([], rolebindings=[pending], delete_after_gets=0)
    result = rbac_fixture.run({}, check=True)
    assert_changes(result, 1)
    assert "app/bastion-k8s-retired-edit" in result.stdout
    assert "completion_gets" not in rbac_fixture.state()
    assert_changes(rbac_fixture.run({}), 1)
    assert rbac_fixture.state()["rolebindings"] == []
    assert rbac_fixture.mutations() == previous


@pytest.mark.parametrize("change", ["uid", "namespace", "finalizers"])
def test_namespace_completion_state_change_never_mutates_replacement(rbac_fixture, change):
    obj = namespace_binding("k8s-retired", "app", "edit")
    obj["metadata"].update(deletionTimestamp="2026-10-17T17:44:33Z", finalizers=["orphan"])
    override = copy.deepcopy(obj)
    override["metadata"][change] = ["orphan", "foreign.example/retain"] if change == "finalizers" else "replacement"
    rbac_fixture.seed([], rolebindings=[obj], completion_override=override)
    rbac_fixture.run({}).assert_failure()
    assert rbac_fixture.state()["completion_gets"] == 1
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state()["rolebindings"] == [override]


def test_namespace_typed_list_can_omit_item_gvk(rbac_fixture):
    obj = namespace_binding("k8s-app", "app", "view")
    del obj["apiVersion"], obj["kind"]
    rbac_fixture.seed([csr_binding("k8s-app")], rolebindings=[obj], namespaces={"app": namespace("app")})
    assert_changes(rbac_fixture.run({"k8s-app": {"namespaces": ["app"], "role": "view"}}), 0)


@pytest.mark.parametrize("config", [
    {"namespaces": [date(2026, 10, 17)], "role": "view"},
    {"namespaces": [b"app"], "role": "view"},
    {"namespaces": {"app"}, "role": "view"},
    {"namespaces": ["app"], "role": b"view"},
    {"namespaces": ["all"], "role": b"cluster-admin"},
])
def test_yaml_native_types_are_not_coerced_into_valid_grants(rbac_fixture, config):
    rbac_fixture.seed([binding("k8s-retired")], namespaces={n: namespace(n) for n in ("app", "2026-10-17")})
    before = rbac_fixture.state()
    assert_failed_with(rbac_fixture.run({"k8s-app": config}), "Invalid bastion RBAC policy")
    assert rbac_fixture.calls() == []
    assert rbac_fixture.state() == before


@pytest.mark.parametrize("error", ["Forbidden", "transport endpoint 404", "connection reset"])
def test_namespace_completion_get_error_stops_without_retry_or_later_prune(rbac_fixture, error):
    rbac_fixture.seed([], rolebindings=[namespace_binding("k8s-first", "app", "edit"),
                                       namespace_binding("k8s-later", "other", "view")],
                      delete_pending=True, completion_error=error)
    assert_failed_with(rbac_fixture.run({}), "kubectl get failed (exit 1)")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]
    assert rbac_fixture.state()["completion_gets"] == 1
    objects = rbac_fixture.state()["rolebindings"]
    assert objects[0]["metadata"]["finalizers"] == ["orphan"]
    assert "deletionTimestamp" not in objects[1]["metadata"]
    assert rbac_fixture.calls()[-1]["args"][:5] == ["get", "rolebinding", "bastion-k8s-first-edit", "--namespace", "app"]


def test_namespace_concurrent_create_is_not_overwritten_and_stops_stale_prune(rbac_fixture):
    retired = binding("k8s-retired")
    rbac_fixture.seed([retired], namespaces={"app": namespace("app")}, create_conflict=True)
    groups = {"k8s-app": {"namespaces": ["app"], "role": "view"}}
    assert_failed_with(rbac_fixture.run(groups), "kubectl create failed (exit 1)")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create"]
    assert rbac_fixture.state()["items"] == [retired]
    assert rbac_fixture.state()["rolebindings"] == []


@pytest.mark.parametrize("check", [False, True])
def test_namespace_desired_pending_binding_is_not_adopted_or_repaired(rbac_fixture, check):
    obj = namespace_binding("k8s-app", "app", "edit")
    obj["metadata"].update(deletionTimestamp="2026-10-17T17:44:33Z", finalizers=["orphan"])
    rbac_fixture.seed([], rolebindings=[obj], namespaces={"app": namespace("app")})
    groups = {"k8s-new-admin": {"namespaces": ["all"]}, "k8s-app": {"namespaces": ["app"], "role": "edit"}}
    rbac_fixture.run(groups, check=check).assert_failure()
    assert rbac_fixture.mutations() == []
    assert "completion_gets" not in rbac_fixture.state()
    assert rbac_fixture.state()["rolebindings"] == [obj]


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("source", [
    pytest.param("groups: {k8s-admin: {namespaces: [all]}}\ngroups: {}\n", id="duplicate-top-groups-revoke-all"),
    pytest.param("groups:\n  k8s-app: {namespaces: [app], role: view}\n  k8s-app: {namespaces: [app], role: edit}\n", id="duplicate-group"),
    pytest.param("groups: {k8s-app: {namespaces: [app], role: view, role: edit}}\n", id="duplicate-role-upgrade"),
    pytest.param("groups: {k8s-app: {namespaces: [app], role: edit, role: view}}\n", id="duplicate-role-downgrade"),
    pytest.param('groups: {k8s-app: {namespaces: [app], role: view, "role": edit}}\n', id="quoted-duplicate-role"),
    pytest.param("groups: {k8s-app: {namespaces: [app], namespaces: [other], role: view}}\n", id="duplicate-namespaces"),
    pytest.param("groups: {k8s-admin: {namespaces: [all], role: cluster-admin, role: cluster-admin}}\n", id="identical-duplicate-value"),
    pytest.param("groups: {k8s-app: {<<: {namespaces: [app], role: view, role: edit}}}\n", id="inline-merged-duplicate"),
    pytest.param("defaults: &d {namespaces: [app], role: view, role: edit}\ngroups: {k8s-app: {<<: *d}}\n", id="anchored-merged-duplicate"),
    pytest.param("unused: {note: first, note: second}\ngroups: {}\n", id="unused-mapping-duplicate"),
    pytest.param("key: &role role\ngroups: {k8s-app: {namespaces: [app], *role: view, role: edit}}\n", id="alias-key-duplicate"),
    pytest.param("one: &one {namespaces: [app], role: view}\ntwo: &two {role: edit}\ngroups: {k8s-app: {<<: *one, <<: *two}}\n", id="duplicate-merge-key"),
    pytest.param("unused: {true: first, 1: second}\ngroups: {}\n", id="boolean-integer-key-collision"),
    pytest.param("unused: {0x1: first, 1: second}\ngroups: {}\n", id="numeric-key-collision"),
    pytest.param("unused: {null: first, ~: second}\ngroups: {}\n", id="null-key-collision"),
])
def test_duplicate_source_keys_fail_before_api_even_with_ansible_ignore(rbac_fixture, check, source):
    rbac_fixture.seed([binding("k8s-retired")], rolebindings=[namespace_binding("k8s-retired", "old-app", "edit")],
                      namespaces={n: namespace(n) for n in ("app", "other")})
    before = rbac_fixture.state()
    assert_failed_with(rbac_fixture.run(raw_policy=source, check=check, duplicate_policy="ignore"),
                       "Invalid bastion RBAC policy")
    assert rbac_fixture.calls() == []
    assert rbac_fixture.state() == before


@pytest.mark.parametrize("source", [
    "defaults: &d {namespaces: [app], role: edit}\ngroups: {k8s-app: {<<: *d, role: view}}\n",
    "defaults: &d {namespaces: [app], role: edit}\ngroups: {k8s-app: {role: view, <<: *d}}\n",
    "one: &one {namespaces: [app], role: view}\ntwo: &two {role: edit}\ngroups: {k8s-app: {<<: [*one, *two]}}\n",
    "scope: &scope [app]\nprofile: &profile view\ngroups: &groups {k8s-app: {namespaces: *scope, role: *profile}}\nalias: *groups\n",
])
def test_yaml_aliases_and_explicit_merge_overrides_remain_valid(rbac_fixture, source):
    rbac_fixture.seed([], namespaces={"app": namespace("app")})
    assert_changes(rbac_fixture.run(raw_policy=source, check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(raw_policy=source), 1)
    assert len(rbac_fixture.state()["rolebindings"]) == 1
    assert rbac_fixture.state()["rolebindings"][0]["roleRef"]["name"] == "view"
    assert_changes(rbac_fixture.run(raw_policy=source), 0)


def test_explicit_empty_groups_can_override_a_yaml_merge(rbac_fixture):
    source = "base: &base {groups: {k8s-retired: {namespaces: [all]}}}\n<<: *base\ngroups: {}\n"
    rbac_fixture.seed([binding("k8s-retired")])
    assert_changes(rbac_fixture.run(raw_policy=source, check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(raw_policy=source), 1)
    assert rbac_fixture.state()["items"] == []


@pytest.mark.parametrize("source", [
    "ignored: !unknown synthetic-parser-secret-MUST-NOT-APPEAR\ngroups: {}\n",
    "ignored: !!python/name:os.system synthetic-parser-secret-MUST-NOT-APPEAR\ngroups: {}\n",
    "ignored: [synthetic-parser-secret-MUST-NOT-APPEAR\ngroups: {}\n",
    "ignored: {key: synthetic-parser-secret-MUST-NOT-APPEAR, key: duplicate}\ngroups: {}\n",
    "groups: {}\n---\nignored: synthetic-parser-secret-MUST-NOT-APPEAR\ngroups: {}\n",
])
def test_source_admission_errors_never_echo_yaml_snippets(rbac_fixture, source):
    rbac_fixture.seed([binding("k8s-retired")])
    result = rbac_fixture.run(raw_policy=source, duplicate_policy="ignore")
    assert_failed_with(result, "Invalid bastion RBAC policy")
    assert "synthetic-parser-secret-MUST-NOT-APPEAR" not in result.stdout + result.stderr
    assert rbac_fixture.calls() == []
    assert len(rbac_fixture.state()["items"]) == 1


def test_normal_managed_mode_does_not_require_pyyaml(rbac_fixture):
    rbac_fixture.seed([])
    result = rbac_fixture.run_managed_without_site_packages().assert_success()
    assert json.loads(result.stdout)["create"] == ["bastion-k8s-admin-cluster-admin"]
    assert rbac_fixture.mutations() == []


def test_non_json_unrelated_policy_fields_do_not_affect_group_projection(rbac_fixture):
    source = "unrelated: 2026-10-17\ngroups: {k8s-admin: {namespaces: [all]}}\n"
    rbac_fixture.seed([binding("k8s-admin")])
    assert_changes(rbac_fixture.run(raw_policy=source), 0)


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("case,profile,multiple", [
    pytest.param("global-admin", "view", False, id="global-admin-to-view"),
    pytest.param("global-admin", "edit", False, id="global-admin-to-edit"),
    pytest.param("global-admin", "view", True, id="global-admin-multi-to-view"),
    pytest.param("global-admin", "edit", True, id="global-admin-multi-to-edit"),
    pytest.param("namespace-edit", "view", False, id="namespace-edit-to-view"),
    pytest.param("namespace-edit", "view", True, id="namespace-edit-multi-to-view"),
    pytest.param("wrong-namespace", "view", False, id="wrong-namespace-view"),
    pytest.param("wrong-namespace", "edit", False, id="wrong-namespace-edit"),
    pytest.param("namespace-admin", "view", False, id="namespace-cluster-admin"),
    pytest.param("global-profile", "view", False, id="global-view-profile"),
    pytest.param("global-profile", "edit", False, id="global-edit-profile"),
    pytest.param("foreign-owner", "view", False, id="global-foreign-owner"),
])
def test_unmarked_family_outside_scoped_plan_refuses_all_mutations(rbac_fixture, check, case, profile, multiple):
    group = "k8s-current_group"
    if case in ("namespace-edit", "namespace-admin", "wrong-namespace"):
        old_profile = "cluster-admin" if case == "namespace-admin" else "edit" if case == "namespace-edit" else profile
        old_namespace = "old-app" if case == "wrong-namespace" else "app"
        conflict = namespace_binding(group, old_namespace, old_profile, owned=False)
    else:
        conflict = binding(group, owned=False)
        if case == "global-profile":
            conflict["metadata"]["name"] = f"bastion-{group.replace('_', '-')}-{profile}"
            conflict["roleRef"]["name"] = profile
        elif case == "foreign-owner":
            conflict["metadata"]["labels"] = {OWNER_LABEL: "external-controller"}
            conflict["metadata"]["managedFields"] = [{"manager": "external-controller"}]
    if multiple:
        conflict["subjects"] = [
            {"apiGroup": API_GROUP, "kind": "User", "name": "observer"},
            *conflict["subjects"],
            {"apiGroup": API_GROUP, "kind": "Group", "name": "other-group"},
        ]
    dirty = binding("k8s-admin")
    dirty["subjects"] = []
    cluster = [dirty, binding("k8s-retired")]
    scoped = []
    (cluster if conflict["kind"] == "ClusterRoleBinding" else scoped).append(conflict)
    rbac_fixture.seed(cluster, rolebindings=scoped, namespaces={"app": namespace("app")})
    before = rbac_fixture.state()
    # Unrelated creates, subject repairs and stale pruning must all remain
    # unapplied when a later binding makes the scoped transition ambiguous.
    groups = {"k8s-new": {"namespaces": ["all"]}, "k8s-admin": {"namespaces": ["all"]},
              group: {"namespaces": ["app"], "role": profile}}
    result = rbac_fixture.run(groups, check=check)
    assert_failed_with(result, "unmarked binding family conflicts with scoped policy")
    assert re.search(r"stderr:\s*['\"]?Bastion RBAC reconciliation refused:\s*unmarked binding family", result.stdout)
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state() == before


@pytest.mark.parametrize("case", ["other-group", "other-family", "external-name", "non-family-prefix",
                                 "user-subject", "other-api-group", "subject-name-prefix"])
def test_unmarked_external_grants_outside_exact_group_family_are_preserved(rbac_fixture, case):
    group = "k8s-current_group"
    external = binding(group, owned=False)
    if case == "other-group":
        external["subjects"][0]["name"] = "k8s-other"
    elif case == "other-family":
        external = binding("k8s-retired", owned=False)
    elif case == "external-name":
        external["metadata"]["name"] = "external-admin-binding"
    elif case == "non-family-prefix":
        external["metadata"]["name"] = "bastion-k8s-current-group-extra-cluster-admin"
    elif case == "user-subject":
        external["subjects"][0]["kind"] = "User"
    elif case == "other-api-group":
        external["subjects"][0]["apiGroup"] = "external.example"
    else:
        external["subjects"][0]["name"] = group + "-other"
    external["metadata"]["managedFields"] = [{"manager": "external-controller"}]
    rbac_fixture.seed([external], namespaces={"app": namespace("app")})
    groups = {group: {"namespaces": ["app"], "role": "view"}}
    assert_changes(rbac_fixture.run(groups, check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(groups), 1)
    assert [o for o in rbac_fixture.state()["items"] if o["metadata"]["name"] == external["metadata"]["name"]] == [external]
    assert len(rbac_fixture.state()["items"]) == 2
    assert rbac_fixture.state()["rolebindings"][0]["roleRef"]["name"] == "view"
    assert_changes(rbac_fixture.run(groups), 0)
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create", "create"]


def test_exact_desired_global_legacy_adoption_survives_mixed_scoped_policy(rbac_fixture):
    legacy = binding("k8s-admin", owned=False)
    rbac_fixture.seed([legacy], namespaces={"app": namespace("app")})
    groups = {"k8s-admin": {"namespaces": ["all"]}, "k8s-reader": {"namespaces": ["app"], "role": "view"}}
    assert_changes(rbac_fixture.run(groups, check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(groups), 1)
    adopted = rbac_fixture.state()["items"][0]
    assert adopted["metadata"]["uid"] == legacy["metadata"]["uid"]
    assert adopted["subjects"] == legacy["subjects"]
    assert adopted["roleRef"] == legacy["roleRef"]
    assert adopted["metadata"]["labels"] == LABELS
    assert_changes(rbac_fixture.run(groups), 0)
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create", "create", "patch"]


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("flags,allowed", [
    pytest.param({}, True, id="undefined-copy-flags"),
    pytest.param({"k8s_bastion_admin_kubeconfig_src": "/fixture/public-input"}, False, id="copy-source-with-role-defaults"),
    pytest.param({"k8s_bastion_admin_kubeconfig_src": "/fixture/public-input", "k8s_bastion_configure_users": False}, True, id="users-disabled"),
    pytest.param({"k8s_bastion_admin_kubeconfig_src": "/fixture/public-input", "k8s_bastion_bootstrap_admin_kubeconfigs": False}, True, id="shared-copy-disabled"),
    pytest.param({"k8s_bastion_admin_kubeconfig_src": ""}, True, id="copy-source-empty"),
    pytest.param({"k8s_bastion_admin_kubeconfig_src": "/fixture/public-input", "k8s_bastion_manage_cluster_rbac": False,
                  "k8s_bastion_enable_automatic_user_bootstrap": False, "k8s_bastion_initial_user_bootstrap_mode": "disabled"},
                 False, id="independent-bootstrap-gates-do-not-disable-copy"),
])
def test_standalone_rbac_admin_scope_guard_uses_actual_copy_activation(rbac_fixture, check, flags, allowed):
    rbac_fixture.seed([], namespaces={"app": namespace("app")})
    before = rbac_fixture.state()
    result = rbac_fixture.run({"k8s-admin": {"namespaces": ["app"], "role": "view"}}, flags=flags, check=check)
    if allowed:
        assert_changes(result, 1)
        assert [c["args"][0] for c in rbac_fixture.mutations()] == ([] if check else ["create", "create"])
    else:
        assert_failed_with(result, "Shared admin kubeconfig copying requires a globally cluster-admin policy group")
        assert rbac_fixture.calls() == []
        assert rbac_fixture.state() == before


@pytest.mark.parametrize("check", [False, True])
def test_standalone_entries_read_fresh_policy_instead_of_cached_admission(rbac_fixture, check):
    rbac_fixture.seed([])
    result = rbac_fixture.run({}, flags={"k8s_bastion_admin_kubeconfig_src": "/fixture/public-input"}, check=check,
                              next_policy={"groups": {"k8s-admin": {"namespaces": ["app"], "role": "view"}}})
    assert_failed_with(result, "Shared admin kubeconfig copying requires a globally cluster-admin policy group")
    assert [call["args"] for call in rbac_fixture.calls()] == BASE_READS
    assert rbac_fixture.mutations() == []


@pytest.mark.parametrize("profile", ["view", "edit"])
def test_scoped_clients_can_create_and_get_csr_without_approval_or_other_rights(rbac_fixture, profile):
    rbac_fixture.seed([], namespaces={"app": namespace("app")})
    group = "k8s-renewer"
    assert_changes(rbac_fixture.run({group: {"namespaces": ["app"], "role": profile}}), 1)
    assert rbac_fixture.csr_allowed(group, "create"), "CSR create forbidden for the scoped certificate identity"
    assert rbac_fixture.csr_allowed(group, "get"), "CSR get forbidden for the scoped certificate identity"
    for verb in ("list", "watch", "patch", "update", "delete", "approve", "sign"):
        assert not rbac_fixture.csr_allowed(group, verb)
    for resource in ("certificatesigningrequests/approval", "certificatesigningrequests/status", "signers"):
        for verb in ("create", "get", "update", "patch", "approve", "sign"):
            assert not rbac_fixture.csr_allowed(group, verb, resource)
    for resource in ("secrets", "pods/proxy", "nodes/proxy"):
        assert not rbac_fixture.csr_allowed(group, "get", resource, "")
    assert not rbac_fixture.csr_allowed("k8s-unselected", "create")


def test_csr_role_and_one_binding_per_scoped_group_check_apply_replay(rbac_fixture):
    rbac_fixture.seed([], clusterroles=[], namespaces={n: namespace(n) for n in ("app", "other")})
    groups = {"k8s-reader": {"namespaces": ["app", "other"], "role": "view"}}
    before = rbac_fixture.state()
    assert_changes(rbac_fixture.run(groups, check=True), 1)
    assert rbac_fixture.state() == before and rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(groups), 1)
    role = rbac_fixture.state()["clusterroles"][0]
    assert role["rules"] == CSR_RULES and "aggregationRule" not in role
    assert role["metadata"]["labels"] == LABELS
    assert role["metadata"]["annotations"] == {ROLE_ANNOTATION: "csr-client"}
    bindings = rbac_fixture.state()["items"]
    assert len(bindings) == 1
    assert bindings[0]["metadata"]["name"] == "bastion-k8s-reader-csr-client"
    assert bindings[0]["metadata"]["annotations"] == {GROUP_ANNOTATION: "k8s-reader", ROLE_ANNOTATION: "csr-client"}
    assert bindings[0]["subjects"] == binding("k8s-reader")["subjects"]
    assert bindings[0]["roleRef"] == {"apiGroup": API_GROUP, "kind": "ClusterRole", "name": CSR_ROLE_NAME}
    writes = rbac_fixture.mutations()
    assert [json.loads(c["body"])["kind"] for c in writes] == ["ClusterRole", "RoleBinding", "RoleBinding", "ClusterRoleBinding"]
    assert_changes(rbac_fixture.run(groups), 0)
    assert_changes(rbac_fixture.run(groups, check=True), 0)
    assert rbac_fixture.mutations() == writes


@pytest.mark.parametrize("aggregation", ["absent", None, {"clusterRoleSelectors": [{"matchLabels": {"grant": "admin"}}]}])
def test_owned_csr_role_is_atomically_narrowed_before_new_binding_writes(rbac_fixture, aggregation):
    role = csr_role()
    role["rules"] = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
    if aggregation != "absent":
        role["aggregationRule"] = aggregation
    rbac_fixture.seed([], clusterroles=[role], namespaces={"app": namespace("app")})
    groups = {"k8s-reader": {"namespaces": ["app"], "role": "view"}}
    assert_changes(rbac_fixture.run(groups, check=True), 1)
    assert rbac_fixture.mutations() == []
    assert_changes(rbac_fixture.run(groups), 1)
    writes = rbac_fixture.mutations()
    assert writes[0]["args"][:3] == ["patch", "clusterrole", CSR_ROLE_NAME]
    operations = json.loads(writes[0]["args"][5].split("=", 1)[1])
    assert operations[:2] == [{"op": "test", "path": "/metadata/uid", "value": "uid-csr-role"},
                              {"op": "test", "path": "/metadata/resourceVersion", "value": "17"}]
    assert operations[2] == {"op": "add", "path": "/rules", "value": CSR_RULES}
    assert ({"op": "remove", "path": "/aggregationRule"} in operations) == (aggregation != "absent")
    assert rbac_fixture.state()["clusterroles"][0]["rules"] == CSR_RULES
    assert "aggregationRule" not in rbac_fixture.state()["clusterroles"][0]
    assert rbac_fixture.csr_allowed("k8s-reader", "create")
    assert not rbac_fixture.csr_allowed("k8s-reader", "approve")
    assert_changes(rbac_fixture.run(groups), 0)


@pytest.mark.parametrize("metadata", [
    {"labels": {}}, {"labels": {"app.kubernetes.io/managed-by": "Helm"}},
    {"annotations": {}}, {"annotations": {ROLE_ANNOTATION: "view"}},
    {"annotations": {ROLE_ANNOTATION: "csr-client", GROUP_ANNOTATION: "k8s-reader"}},
    {"managedFields": [{"manager": "external-controller"}]},
    {"ownerReferences": [{"uid": "foreign"}]}, {"finalizers": ["orphan"]},
    {"deletionTimestamp": "2026-10-17T17:44:33Z"}, {"uid": None}, {"resourceVersion": None},
])
def test_csr_role_foreign_or_malformed_ownership_refuses_all_binding_writes(rbac_fixture, metadata):
    role = csr_role()
    role["metadata"].update(metadata)
    rbac_fixture.seed([binding("k8s-retired")], clusterroles=[role], namespaces={"app": namespace("app")})
    before = rbac_fixture.state()
    groups = {"k8s-new": {"namespaces": ["all"]}, "k8s-reader": {"namespaces": ["app"], "role": "view"}}
    for check in (False, True):
        rbac_fixture.run(groups, check=check).assert_failure()
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state() == before


@pytest.mark.parametrize("method", ["create", "patch"])
@pytest.mark.parametrize("corruption", ["rules", "aggregation", "name", "kind", "purpose", "missing-uid"])
def test_csr_role_write_response_must_be_exact_before_binding(rbac_fixture, method, corruption):
    reply = csr_role()
    if corruption == "rules":
        reply["rules"][0]["verbs"].append("approve")
    elif corruption == "aggregation":
        reply["aggregationRule"] = {}
    elif corruption == "name":
        reply["metadata"]["name"] = "wrong-role"
    elif corruption == "kind":
        reply["kind"] = "Role"
    elif corruption == "purpose":
        reply["metadata"]["annotations"][ROLE_ANNOTATION] = "foreign"
    else:
        del reply["metadata"]["uid"]
    existing = csr_role()
    existing["rules"] = []
    rbac_fixture.seed([], clusterroles=[] if method == "create" else [existing],
                      namespaces={"app": namespace("app")}, role_write_override=reply)
    rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}).assert_failure()
    assert [c["args"][0] for c in rbac_fixture.mutations()] == [method]
    assert rbac_fixture.state()["items"] == rbac_fixture.state()["rolebindings"] == []


@pytest.mark.parametrize("field", ["uid", "resourceVersion"])
def test_csr_role_cas_failure_never_retries_or_binds(rbac_fixture, field):
    role = csr_role()
    role["rules"] = []
    rbac_fixture.seed([], clusterroles=[role], namespaces={"app": namespace("app")}, race_role_patch=field)
    assert_failed_with(rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}), "kubectl patch failed (exit 1)")
    assert rbac_fixture.state()["clusterroles"][0]["metadata"][field] == "concurrent-version"
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["patch"]
    assert rbac_fixture.state()["items"] == rbac_fixture.state()["rolebindings"] == []


@pytest.mark.parametrize("error", ["Forbidden", "transport endpoint 404"])
def test_csr_role_get_errors_are_not_absence(rbac_fixture, error):
    rbac_fixture.seed([], namespaces={"app": namespace("app")}, role_read_error=error)
    assert_failed_with(rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}), "kubectl get failed (exit 1)")
    assert rbac_fixture.mutations() == []


def test_csr_role_concurrent_create_is_not_adopted(rbac_fixture):
    rbac_fixture.seed([], clusterroles=[], namespaces={"app": namespace("app")}, create_conflict=True)
    assert_failed_with(rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}), "kubectl create failed (exit 1)")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create"]
    assert rbac_fixture.state()["items"] == rbac_fixture.state()["rolebindings"] == []


@pytest.mark.parametrize("all_scope", [False, True])
def test_csr_client_binding_pruned_on_group_removal_or_global_transition_without_role_delete(rbac_fixture, all_scope):
    old = csr_binding("k8s-reader")
    old["metadata"]["uid"] = "uid-csr-binding"
    rbac_fixture.seed([old], rolebindings=[namespace_binding("k8s-reader", "app", "view")])
    shared = rbac_fixture.state()["clusterroles"]
    groups = {"k8s-reader": {"namespaces": ["all"]}} if all_scope else {}
    assert_changes(rbac_fixture.run(groups), 1)
    assert rbac_fixture.state()["clusterroles"] == shared
    assert not any(c["args"][:2] == ["get", "clusterrole"] for c in rbac_fixture.calls())
    assert rbac_fixture.state()["rolebindings"] == []
    assert all(o["metadata"]["annotations"][ROLE_ANNOTATION] == "cluster-admin" for o in rbac_fixture.state()["items"])
    deletes = [c for c in rbac_fixture.mutations() if c["args"][0] == "delete"]
    assert len(deletes) == 2
    assert json.loads(deletes[0]["body"])["preconditions"] == {"uid": "uid-csr-binding", "resourceVersion": "17"}
    assert all("/clusterroles/" not in c["args"][1] for c in deletes)
    assert_changes(rbac_fixture.run(groups), 0)


def test_global_only_legacy_does_not_manage_csr_role_or_add_csr_binding(rbac_fixture):
    foreign_role = csr_role()
    foreign_role["metadata"]["labels"] = {"app.kubernetes.io/managed-by": "external"}
    rbac_fixture.seed([], clusterroles=[foreign_role])
    assert_changes(rbac_fixture.run(), 1)
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["create"]
    assert not any(c["args"][:2] == ["get", "clusterrole"] for c in rbac_fixture.calls())
    assert rbac_fixture.state()["clusterroles"] == [foreign_role]
    assert len(rbac_fixture.state()["items"]) == 1
    assert rbac_fixture.state()["items"][0]["roleRef"]["name"] == "cluster-admin"


def test_unmarked_csr_binding_is_never_adopted(rbac_fixture):
    old = csr_binding("k8s-reader", owned=False)
    rbac_fixture.seed([old], namespaces={"app": namespace("app")})
    assert_failed_with(rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}), "unowned generated binding collision")
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state()["items"] == [old]


@pytest.mark.parametrize("payload", ["not JSON", "null", "{}"])
def test_csr_role_malformed_get_success_does_not_create_or_bind(rbac_fixture, payload):
    rbac_fixture.seed([], namespaces={"app": namespace("app")}, role_read_payload=payload)
    rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}).assert_failure()
    assert rbac_fixture.mutations() == []


def test_csr_role_patch_reply_cannot_change_admitted_uid(rbac_fixture):
    role = csr_role()
    role["rules"] = []
    reply = csr_role()
    reply["metadata"]["uid"] = "replacement-uid"
    rbac_fixture.seed([], clusterroles=[role], namespaces={"app": namespace("app")}, role_write_override=reply)
    assert_failed_with(rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}), "CSR client role replaced during update")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["patch"]
    assert rbac_fixture.state()["items"] == rbac_fixture.state()["rolebindings"] == []


def test_last_scoped_group_removal_leaves_shared_role_but_no_managed_client_bindings(rbac_fixture):
    rbac_fixture.seed([], namespaces={n: namespace(n) for n in ("app", "other")})
    groups = {"k8s-first": {"namespaces": ["app", "other"], "role": "view"},
              "k8s-last": {"namespaces": ["app"], "role": "edit"}}
    assert_changes(rbac_fixture.run(groups), 1)
    assert len(rbac_fixture.state()["items"]) == 2
    role = copy.deepcopy(rbac_fixture.state()["clusterroles"])
    assert_changes(rbac_fixture.run({"k8s-last": groups["k8s-last"]}), 1)
    assert not rbac_fixture.csr_allowed("k8s-first", "create")
    assert rbac_fixture.csr_allowed("k8s-last", "create")
    assert_changes(rbac_fixture.run({}), 1)
    assert rbac_fixture.state()["items"] == rbac_fixture.state()["rolebindings"] == []
    assert rbac_fixture.state()["clusterroles"] == role
    assert_changes(rbac_fixture.run({}), 0)


def test_fake_json_printer_strips_managed_fields_by_default_but_raw_lists_retain_them(rbac_fixture):
    obj = namespace("app")
    obj["metadata"]["managedFields"] = [{"manager": "external-controller"}]
    raw_binding = binding("k8s-admin")
    raw_binding["metadata"]["managedFields"] = [{"manager": "external-controller"}]
    rbac_fixture.seed([raw_binding], namespaces={"app": obj})
    args = ("get", "namespace", "app", "--ignore-not-found", "-o", "json")
    hidden = json.loads(rbac_fixture.kubectl_output(*args).assert_success().stdout)
    visible = json.loads(rbac_fixture.kubectl_output(*args, SHOW_MANAGED_FIELDS).assert_success().stdout)
    raw = json.loads(rbac_fixture.kubectl_output("get", "--raw=" + ENDPOINT).assert_success().stdout)
    assert "managedFields" not in hidden["metadata"]
    assert visible["metadata"]["managedFields"] == raw_binding["metadata"]["managedFields"]
    assert raw["items"][0]["metadata"]["managedFields"] == raw_binding["metadata"]["managedFields"]
    assert rbac_fixture.state()["namespaces"]["app"] == obj


@pytest.mark.parametrize("check", [False, True])
def test_typed_csr_role_read_exposes_foreign_manager_before_any_binding_write(rbac_fixture, check):
    role = csr_role()
    role["metadata"]["managedFields"] = [{"manager": "external-controller"}]
    rbac_fixture.seed([binding("k8s-retired")], clusterroles=[role], namespaces={"app": namespace("app")})
    before = rbac_fixture.state()
    groups = {"k8s-new": {"namespaces": ["all"]}, "k8s-reader": {"namespaces": ["app"], "role": "view"}}
    assert_failed_with(rbac_fixture.run(groups, check=check), "external or ambiguous managedFields ownership")
    assert rbac_fixture.mutations() == []
    assert rbac_fixture.state() == before
    gets = [c for c in rbac_fixture.calls() if c["args"][:2] == ["get", "clusterrole"]]
    assert len(gets) == 1 and SHOW_MANAGED_FIELDS in gets[0]["args"]


@pytest.mark.parametrize("action", ["create", "patch"])
def test_csr_role_write_response_exposes_foreign_manager_before_binding(rbac_fixture, action):
    existing = csr_role()
    existing["rules"] = []
    reply = csr_role()
    reply["metadata"]["managedFields"] = [{"manager": "external-controller"}]
    rbac_fixture.seed([], clusterroles=[] if action == "create" else [existing], namespaces={"app": namespace("app")},
                      role_write_override=reply)
    assert_failed_with(rbac_fixture.run({"k8s-reader": {"namespaces": ["app"], "role": "view"}}),
                       "external or ambiguous managedFields ownership")
    writes = rbac_fixture.mutations()
    assert [c["args"][0] for c in writes] == [action]
    assert SHOW_MANAGED_FIELDS in writes[0]["args"]
    assert rbac_fixture.state()["items"] == rbac_fixture.state()["rolebindings"] == []


@pytest.mark.parametrize("scoped", [False, True])
def test_pending_typed_get_exposes_new_foreign_manager_and_stops_readonly_wait(rbac_fixture, scoped):
    obj = namespace_binding("k8s-retired", "app", "view") if scoped else binding("k8s-retired")
    reply = copy.deepcopy(obj)
    reply["metadata"].update(deletionTimestamp="2026-10-17T17:44:33Z", finalizers=["orphan"],
                             managedFields=[{"manager": "kube-controller-manager"}])
    rbac_fixture.seed([] if scoped else [obj], rolebindings=[obj] if scoped else [],
                      delete_pending=True, delete_after_gets=1, completion_override=reply)
    assert_failed_with(rbac_fixture.run({}), "external or ambiguous managedFields ownership")
    assert [c["args"][0] for c in rbac_fixture.mutations()] == ["delete"]
    assert rbac_fixture.state()["completion_gets"] == 1
    remaining = rbac_fixture.state()["rolebindings" if scoped else "items"]
    assert remaining[0]["metadata"]["finalizers"] == ["orphan"]
    assert SHOW_MANAGED_FIELDS in rbac_fixture.calls()[-1]["args"]
