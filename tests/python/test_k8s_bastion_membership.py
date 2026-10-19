from __future__ import annotations

import copy
import hashlib
import json
import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest
import yaml

from conftest import CommandRunner


GROUP_DRIFT = "Check Kubernetes bastion user group drift"
GROUP_REVOKE = "Revoke stale Kubernetes bastion group memberships from policy"
ADMIN_DRIFT = "Check Kubernetes bastion admin kubeconfig drift"
ADMIN_REVOKE = "Revoke stale Kubernetes bastion admin kubeconfigs from policy"


@pytest.fixture(scope="module")
def reconciliation_tasks(repo_root: Path) -> list[dict]:
    return yaml.safe_load(
        (repo_root / "roles/k8s_bastion_access/tasks/users.yml").read_text()
    )


@pytest.fixture
def pinned_yq(repo_root: Path, command_runner: CommandRunner) -> str:
    executable = shutil.which("yq", path=command_runner.environment["PATH"])
    if executable is None:
        pytest.skip("native membership regression requires the role-pinned Mike Farah yq")
    defaults = yaml.safe_load(
        (repo_root / "roles/k8s_bastion_access/defaults/main.yml").read_text()
    )
    tool = next(t for t in defaults["k8s_bastion_external_tools"] if t["name"] == "yq")
    digest = hashlib.sha256(Path(executable).read_bytes()).hexdigest()
    assert "sha256:" + digest == tool["checksum"], "yq does not match the role pin"
    version = command_runner.run([executable, "--version"]).assert_success().stdout
    assert "github.com/mikefarah/yq/" in version
    assert "version " + defaults["k8s_bastion_versions"]["yq"] in version
    return executable


@pytest.mark.parametrize(
    ("groups", "target", "expected"),
    [
        (["k8s-admin-readonly"], "k8s-admin", False),
        (["k8s-admin"], "k8s-admin", True),
        (["other", "k8s-admin", False, None], "k8s-admin", True),
        (["k8s-view-team"], "k8s-view", False),
        (["k8s-edit-team"], "k8s-edit", False),
        ([], "k8s-admin", False),
        (None, "k8s-admin", False),
        (False, "false", False),
        ("k8s-admin", "k8s-admin", False),
        ({"nested": ["k8s-admin"]}, "k8s-admin", False),
        ([["k8s-admin"]], "k8s-admin", False),
        ([{"nested": "k8s-admin"}], "k8s-admin", False),
        ([False, None, 0], "false", False),
        (["false"], "false", True),
        (["false-readonly"], "false", False),
        ([0], "0", False),
        (["0"], "0", True),
    ],
)
def test_all_membership_queries_use_exact_typed_members(
    reconciliation_tasks: list[dict], pinned_yq: str, command_runner: CommandRunner,
    tmp_path: Path, groups: object, target: str, expected: bool,
) -> None:
    policy = tmp_path / "policy.yml"
    policy.write_text(yaml.safe_dump({"users": {"alice": {"ensureGroups": groups}}}))
    queries = [
        (task["name"], query)
        for task in reconciliation_tasks
        for query in re.findall(r"yq -e\s+(?:\\\n\s*)?'([^']+)'", task.get("ansible.builtin.shell", ""))
        if ".ensureGroups" in query
    ]
    assert len(queries) == 5
    failures = []
    for task, query in queries:
        result = command_runner.run(
            [pinned_yq, "-e", query, policy],
            environment={"USER_KEY": "alice", "GROUP_KEY": target, "ADMIN_GROUP": target},
        )
        if result.returncode != (0 if expected else 1):
            failures.append(
                f"{task}: {groups!r} must {'include' if expected else 'exclude'} {target!r}\n"
                + result.diagnostics()
            )
        elif expected:
            assert result.stdout.strip() == target
    assert not failures, "\n".join(failures)


# Only NSS lookups and supplementary-group removal are doubled. The real Ansible
# shell tasks, pinned yq, cmp and rm run against disposable fixture state.
NSS_DOUBLE = r'''
import json
import os
import sys
from pathlib import Path

path = Path(os.environ["MEMBERSHIP_STATE"])
state = json.loads(path.read_text())
command = Path(sys.argv[0]).name
args = sys.argv[1:]
users = state["users"]

def passwd(name):
    user = users[name]
    print(f"{name}:x:{user['uid']}:1000::{user['home']}:/bin/bash")

if command == "getent" and args == ["passwd"]:
    for name in users:
        passwd(name)
elif command == "getent" and args[:1] == ["passwd"] and len(args) == 2:
    if args[1] not in users:
        sys.exit(2)
    passwd(args[1])
elif command == "getent" and args[:1] == ["group"] and len(args) == 2:
    group = args[1]
    if group not in state["groups"]:
        sys.exit(2)
    members = [name for name, user in users.items() if group in user["supplementary"]]
    print(f"{group}:x:1000:{','.join(members)}")
elif command == "id" and len(args) == 2 and args[0] == "-nG":
    user = users[args[1]]
    print(" ".join([user["primary"], *user["supplementary"]]))
elif command == "gpasswd" and len(args) == 3 and args[0] == "-d":
    name, group = args[1:]
    assert group != users[name]["primary"], "must not remove a primary group"
    users[name]["supplementary"].remove(group)
    state["removed"].append([name, group])
    path.write_text(json.dumps(state))
else:
    raise AssertionError((command, args))
'''


@pytest.mark.parametrize(
    ("reconcile", "admin_bootstrap", "check"),
    [(True, True, False), (False, True, False), (True, False, False), (True, True, True)],
)
def test_real_tasks_demote_prefix_members_without_changing_exact_members(
    reconciliation_tasks: list[dict], pinned_yq: str, command_runner: CommandRunner,
    tmp_path: Path, reconcile: bool, admin_bootstrap: bool, check: bool,
) -> None:
    admin_bytes = b"synthetic shared admin credential\n"
    admin_source = tmp_path / "admin-source"
    admin_source.write_bytes(admin_bytes)
    daemon = "k8s-login"
    admin = "k8s-admin"
    prefix = "k8s-admin-readonly"
    memberships = {
        "exact": [admin], "newadmin": [admin], "prefix": [prefix],
        "custom": [prefix], "root": [prefix], "primary": [prefix],
        "legacy": ["legacy-team-view"], "ghost": [prefix],
    }
    policy = tmp_path / "policy.yml"
    policy.write_text(yaml.safe_dump({
        "daemon": {"allowedLoginGroup": daemon},
        # The admin group need not have a current group-table declaration.
        "groups": {prefix: {"scope": "namespace", "namespaces": ["team"], "roles": ["view"]}},
        "users": {name: {"ensureGroups": groups} for name, groups in memberships.items()},
    }))
    manifest = tmp_path / "previous-managed.yml"
    manifest.write_text(yaml.safe_dump({"managedGroups": [admin, "legacy-team", "retired"]}))
    state = {"users": {}, "groups": [daemon, admin, prefix, "legacy-team", "legacy-team-view", "retired"], "removed": []}
    configs = {}
    bootstraps = {}
    for number, name in enumerate([n for n in memberships if n != "ghost"] + ["removed", "outside"]):
        # Production cleanup admits /home/* only. Rewrite just that fixed prefix
        # in the extracted test tasks, keeping all fixture writes under tmp_path.
        base = "other" if name in {"root", "outside"} else "home"
        home = tmp_path / base / name
        (home / ".kube").mkdir(parents=True)
        config = home / ".kube/config"
        if name != "newadmin":
            config.write_bytes(b"personal credential\n" if name == "custom" else admin_bytes)
            configs[name] = config.read_bytes()
        if name in {"newadmin", "prefix"}:
            (home / ".kube/bootstrap").write_bytes(b"existing bootstrap\n")
            bootstraps[name] = b"existing bootstrap\n"
        supplementary = [daemon, *memberships.get(name, [])]
        if name not in {"exact", "newadmin", "primary"}:
            supplementary.append(admin)
        if name == "legacy":
            supplementary += ["legacy-team", "retired"]
        state["users"][name] = {
            "home": str(home), "uid": 0 if name == "root" else 1000 + number,
            "primary": admin if name == "primary" else name,
            "supplementary": supplementary,
        }
    state_path = tmp_path / "nss.json"
    state_path.write_text(json.dumps(state))
    binaries = tmp_path / "bin"
    binaries.mkdir()
    for name in ("getent", "id", "gpasswd"):
        binary = binaries / name
        binary.write_text(f"#!{sys.executable}\n" + NSS_DOUBLE)
        binary.chmod(0o700)
    selected = copy.deepcopy([
        task for task in reconciliation_tasks
        if task["name"] in {GROUP_DRIFT, GROUP_REVOKE, ADMIN_DRIFT, ADMIN_REVOKE}
    ])
    assert len(selected) == 4
    for task in selected:
        task["ansible.builtin.shell"] = task["ansible.builtin.shell"].replace(
            '"$home_dir" == /home/*', f'"$home_dir" == {shlex.quote(str(tmp_path / "home"))}/*'
        )
    evidence = tmp_path / "evidence.json"
    selected.append({
        "name": "Record synthetic drift evidence",
        "ansible.builtin.copy": {
            "dest": str(evidence),
            "content": "{{ {'groups': k8s_bastion_user_group_drift.stdout_lines | default([]), 'admin': k8s_bastion_admin_kubeconfig_drift.stdout_lines | default([])} | to_json }}",
            "mode": "0600",
        },
        "check_mode": False, "changed_when": False,
    })
    playbook = tmp_path / "play.yml"
    playbook.write_text(yaml.safe_dump([{
        "name": "Exercise native membership reconciliation", "hosts": "localhost",
        "gather_facts": False,
        "environment": {
            "PATH": str(binaries) + ":" + command_runner.environment["PATH"],
            "MEMBERSHIP_STATE": str(state_path),
        },
        "vars": {
            "ansible_python_interpreter": sys.executable,
            "k8s_bastion_installed_policy": {"stat": {"exists": True}},
            "k8s_bastion_policy_path": str(policy),
            "k8s_bastion_policy_access_managed_manifest_path": str(manifest),
            "k8s_bastion_admin_kubeconfig_path": str(admin_source),
            "k8s_bastion_admin_kubeconfig_src": str(admin_source),
            "k8s_bastion_admin_group": admin,
            "k8s_bastion_reconcile_policy_access": reconcile,
            "k8s_bastion_bootstrap_admin_kubeconfigs": admin_bootstrap,
        },
        "tasks": selected,
    }], sort_keys=False))
    argv = ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook)]
    if check:
        argv.append("--check")
    result = command_runner.run(argv, timeout=45).assert_success()
    drift = json.loads(evidence.read_text())
    expected_removals = {
        (name, admin) for name in ("prefix", "custom", "root", "legacy", "removed", "outside")
    } | {("legacy", "legacy-team"), ("legacy", "retired"), ("removed", daemon), ("outside", daemon)}
    assert set(drift["groups"]) == (
        {f"extra-membership {name} {group}" for name, group in expected_removals} if reconcile else set()
    ), result.diagnostics()
    expected_admin_drift = {"admin-bootstrap-present newadmin", "admin-config-drift newadmin"}
    stale_configs = {"prefix", "primary", "legacy", "removed"}
    if reconcile:
        expected_admin_drift |= {f"stale-admin-config {name}" for name in stale_configs}
    assert set(drift["admin"]) == (expected_admin_drift if admin_bootstrap else set()), result.diagnostics()
    mutated = json.loads(state_path.read_text())
    assert {tuple(pair) for pair in mutated["removed"]} == (expected_removals if reconcile and not check else set())
    expected_state = copy.deepcopy(state)
    if reconcile and not check:
        for name, group in expected_removals:
            expected_state["users"][name]["supplementary"].remove(group)
    assert mutated["users"] == expected_state["users"]
    for name, original in configs.items():
        config = Path(state["users"][name]["home"]) / ".kube/config"
        if name in stale_configs and reconcile and admin_bootstrap and not check:
            assert not config.exists(), name
        else:
            assert config.read_bytes() == original, name
    for name, original in bootstraps.items():
        assert (Path(state["users"][name]["home"]) / ".kube/bootstrap").read_bytes() == original
    if not check:
        replay = command_runner.run(argv, timeout=45).assert_success()
        assert re.search(r"changed=0\s", replay.stdout), replay.diagnostics()
        assert json.loads(state_path.read_text()) == mutated
