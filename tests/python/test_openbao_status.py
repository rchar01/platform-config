from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from ansible_test_helpers import assert_failed_with, run_playbook
from conftest import CommandRunner


FORBIDDEN_ACTIONS = {
    "ansible.builtin.command",
    "ansible.builtin.copy",
    "ansible.builtin.file",
    "ansible.builtin.service",
    "ansible.builtin.shell",
    "ansible.builtin.systemd_service",
    "ansible.builtin.template",
}


def _assert_no_mutating_actions(node: Any) -> None:
    if isinstance(node, dict):
        assert not FORBIDDEN_ACTIONS.intersection(node)
        for value in node.values():
            _assert_no_mutating_actions(value)
    elif isinstance(node, list):
        for value in node:
            _assert_no_mutating_actions(value)


def _assert_no_external_collection_actions(node: Any) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and key.count(".") == 2:
                assert key.startswith("ansible.builtin.")
            _assert_no_external_collection_actions(value)
    elif isinstance(node, list):
        for value in node:
            _assert_no_external_collection_actions(value)


def test_openbao_status_source_security_contract(repo_root: Path) -> None:
    status = (repo_root / "roles/openbao_status/tasks/status.yml").read_text(encoding="utf-8")
    token = (repo_root / "roles/openbao_status/tasks/read_token.yml").read_text(encoding="utf-8")
    raft = (repo_root / "roles/openbao_status/tasks/observe_raft.yml").read_text(encoding="utf-8")
    playbook = (repo_root / "playbooks/maintenance/openbao-status.yml").read_text(encoding="utf-8")
    assert "mode is match('^0?[46]00$')" in token
    assert "validate_certs: true" in status
    assert "follow_redirects: none" in status
    assert "X-Vault-Token:" in raft
    assert "no_log: true" in raft
    assert "follow_redirects: none" in raft
    assert "run_once: true" in playbook


def test_openbao_status_role_contains_no_explicit_mutating_modules(repo_root: Path) -> None:
    task_root = repo_root / "roles/openbao_status/tasks"
    for path in sorted((*task_root.rglob("*.yml"), *task_root.rglob("*.yaml"))):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        _assert_no_mutating_actions(data)


def test_openbao_status_path_uses_no_external_collection_actions(
    repo_root: Path,
) -> None:
    paths = [
        repo_root / "playbooks/maintenance/openbao-status.yml",
        repo_root / "roles/openbao/tasks/active_preflight.yml",
        *sorted((repo_root / "roles/openbao_status/tasks").glob("*.yml")),
    ]
    for path in paths:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        _assert_no_external_collection_actions(data)


def test_openbao_status_mutation_scanner_rejects_nested_shell() -> None:
    with pytest.raises(AssertionError):
        _assert_no_mutating_actions(
            [{"block": [{"ansible.builtin.shell": "touch /tmp/unsafe"}]}]
        )


def test_openbao_status_collection_scanner_rejects_external_action() -> None:
    with pytest.raises(AssertionError):
        _assert_no_external_collection_actions(
            [{"ansible.posix.firewalld": {"state": "enabled"}}]
        )


def test_healthy_openbao_status_fixture_succeeds(
    repo_root: Path, command_runner: CommandRunner
) -> None:
    run_playbook(
        command_runner, repo_root / "tests/fixtures/openbao-status/validate.yml"
    ).assert_success()


def test_fresh_zero_index_openbao_status_fixture_succeeds(
    repo_root: Path, command_runner: CommandRunner
) -> None:
    run_playbook(
        command_runner,
        repo_root / "tests/fixtures/openbao-status/validate.yml",
        extra_vars=({"openbao_status_test_mode": "zero-index"},),
    ).assert_success()


@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("sealed", "all initialized, unsealed"),
        ("split-cluster", "all initialized, unsealed"),
        ("empty-cluster-id", "all initialized, unsealed"),
        ("numeric-health", "all initialized, unsealed"),
        ("nonvoter", "three expected unique voters"),
        ("leader-mismatch", "three expected unique voters"),
        ("malformed-index", "three expected unique voters"),
        ("numeric-raft", "three expected unique voters"),
        ("swapped-address", "three expected unique voters"),
        ("unstable", "changed between strict status observations"),
    ],
)
def test_invalid_openbao_status_fixture_is_rejected(
    mode: str, message: str, repo_root: Path, command_runner: CommandRunner
) -> None:
    result = run_playbook(
        command_runner,
        repo_root / "tests/fixtures/openbao-status/validate.yml",
        extra_vars=({"openbao_status_test_mode": mode},),
    )
    assert_failed_with(result, message)


@pytest.fixture
def status_routing(repo_root: Path, isolated_test_dir: Path, command_runner: CommandRunner):
    root = isolated_test_dir
    fixture = repo_root / "tests/fixtures/openbao-status"
    routing = root / "routing.yml"
    routing.write_text((fixture / "routing.yml").read_text().replace(
        "fixture_entry == 'bootstrap_complete_ssh.yml'",
        "fixture_entry in ['bootstrap_complete_ssh.yml', 'active_ssh.yml'] "
        "or (fixture_entry == 'active.yml' and openbao_active_status_via_ssh | default(false) is sameas true)",
    ))
    role = root / "roles/openbao_status"
    shutil.copytree(repo_root / "roles/openbao_status", role)
    # Preserve task keywords, includes and native guards; only replace external I/O.
    for path in (role / "tasks").glob("*.yml"):
        tasks = yaml.safe_load(path.read_text())
        for task in tasks:
            for action in ("uri", "wait_for", "stat"):
                key = f"ansible.builtin.{action}"
                if key in task and (action != "stat" or path.name == "authenticate_target_ca.yml"):
                    task["status_io"] = {"kind": action, **task.pop(key)}
        path.write_text(yaml.safe_dump(tasks, sort_keys=False))

    ca = root / "ca.crt"
    ca.write_text("synthetic controller CA bytes\n")
    checksum = hashlib.sha256(ca.read_bytes()).hexdigest()
    token = root / "status.token"
    token.write_text("synthetic-status-routing-token\n")
    token.chmod(0o600)
    members = [
        {"name": f"bao-{i}", "node_id": f"raft-{i}",
         "dns": f"bao-{i}.test.invalid", "address": f"192.0.2.{i}"}
        for i in range(1, 4)
    ]
    hosts = {
        member["name"]: {
            "ansible_connection": "ssh",
            "openbao_node_name": member["node_id"],
            "openbao_node_dns": member["dns"],
            "openbao_node_address": member["address"],
            "openbao_active_observation": {
                "inventory_host": member["name"], "node_id": member["node_id"],
                "cluster_id": "test-cluster", "cluster_signature": "c" * 64,
                "ca_checksum": checksum,
                "image_digest": "sha256:" + "b" * 64,
                "image_reference": "registry.test.invalid/openbao@sha256:" + "b" * 64,
            },
            "openbao_bootstrap_pending_observation": {
                "inventory_host": member["name"], "node_id": member["node_id"],
                "ca_checksum": checksum,
                **{key: "a" * 64 for key in (
                    "config_checksum", "quadlet_checksum", "certificate_checksum", "key_checksum",
                )},
                "image_digest": "sha256:" + "b" * 64,
            },
        }
        for member in members
    }
    variables = {
        "ansible_python_interpreter": sys.executable,
        "openbao_cluster_members": members,
        "openbao_tls_ca_src": str(ca), "openbao_tls_ca_sha256": checksum,
        "openbao_status_token_src": str(token),
        "openbao_bootstrap_status_via_ssh": True,
        "openbao_bootstrap_complete_ready": True,
        "openbao_active_status_via_ssh": True,
        "openbao_enabled": True, "openbao_service_enabled": True,
        "openbao_service_state": "started",
        "openbao_status_retries": 1, "openbao_status_retry_delay": 0,
        "fixture_log": str(root / "events.jsonl"),
        "fixture_entry": "bootstrap_complete_ssh.yml", "fixture_fault": "",
    }

    def run(*, entry="bootstrap_complete_ssh.yml", fault="", keep_files=False, connection="ssh",
            check_mode=True, active_optin=True, host_overrides=None, extra_vars=None,
            playbook=None, limit="openbao", serial=None):
        run_variables = {**variables, "fixture_entry": entry, "fixture_fault": fault}
        if active_optin is None:
            run_variables.pop("openbao_active_status_via_ssh")
        else:
            run_variables["openbao_active_status_via_ssh"] = active_optin
        run_hosts = copy.deepcopy(hosts)
        run_hosts["bao-3"]["ansible_connection"] = connection
        for name, overrides in (host_overrides or {}).items():
            run_hosts[name].update(overrides)
        if serial is not None:
            plays = yaml.safe_load(routing.read_text())
            plays[0]["serial"] = serial
            routing.write_text(yaml.safe_dump(plays, sort_keys=False))
        inventory = root / "inventory.yml"
        inventory.write_text(yaml.safe_dump({"all": {
            "vars": run_variables,
            "hosts": {"localhost": {"ansible_connection": "local"}},
            "children": {"openbao": {"hosts": run_hosts}},
        }}))
        result = command_runner.run([
            "ansible-playbook", "-i", str(inventory), str(playbook or routing),
            "--limit", limit,
        ] + (["--check"] if check_mode else []) + (
            ["--extra-vars", json.dumps(extra_vars)] if extra_vars else []
        ), environment={
            "ANSIBLE_ROLES_PATH": str(root / "roles"),
            "ANSIBLE_ACTION_PLUGINS": str(fixture / "action_plugins"),
            "ANSIBLE_KEEP_REMOTE_FILES": str(keep_files).lower(),
            "ANSIBLE_FORCE_COLOR": "0",
        }, timeout=45)
        output = result.stdout + result.stderr
        assert token.read_text().strip() not in output
        assert base64.b64encode(token.read_bytes()).decode() not in output
        log = Path(variables["fixture_log"])
        events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        assert all(token.read_text().strip() not in json.dumps(event) for event in events)
        return result, events

    return run


@pytest.mark.parametrize(("entry", "check_mode"), [
    ("bootstrap_complete_ssh.yml", True), ("bootstrap_complete_ssh.yml", False), ("main.yml", True),
    ("active.yml", True), ("active.yml", False),
])
def test_openbao_status_real_role_routing(status_routing, entry: str, check_mode: bool) -> None:
    result, events = status_routing(entry=entry, check_mode=check_mode)
    result.assert_success()
    ssh = entry != "main.yml"
    assert re.findall(r"changed=(\d+)", result.stdout) == ["0", "0", "0"]
    health = [event for event in events if event["uri"].endswith("/health")]
    authenticated = [event for event in events if event["has_status_header"]]
    assert len(health) == 3
    assert [event["host"] for event in health] == (
        ["bao-1", "bao-2", "bao-3"] if ssh else ["localhost"] * 3
    )
    assert [event["uri"] for event in health] == [
        f"https://bao-{i}.test.invalid:18200/v1/sys/health" for i in range(1, 4)
    ]
    assert all(not event["has_status_header"] for event in health)
    assert all(event["token_read"] is (not ssh) for event in health)
    assert all(event["token_stat"] is (not ssh) for event in health)
    assert len(authenticated) == 3
    assert [event["uri"].split("/v1/")[1] for event in authenticated] == [
        "sys/storage/raft/configuration", "sys/storage/raft/configuration", "sys/audit",
    ]
    assert all(event["host"] == ("bao-2" if ssh else "localhost") for event in authenticated)
    assert all(event["uri"].startswith("https://bao-2.test.invalid:") for event in authenticated)
    assert all(event["header_matches_controller_token"] for event in authenticated)
    for event in health + authenticated:
        assert event["role_host"] == "bao-1"
        assert event["become"] is ssh
        assert event["become_user"] == "root"
        assert event["connection"] == ("ssh" if ssh else "local")
        assert event["pipelining"] and event["ssh_pipelining"]
        assert event["check_mode"] is False  # URI still executes during --check.
        assert event["method"] == "GET"
        assert event["strict_tls"] and not event["proxy"] and event["redirects"] == "none"
        assert event["ca"] == ("/etc/openbao/tls/ca.crt" if ssh else event["controller_ca"])
    ca_events = [event for event in events if event["kind"] == "stat"]
    assert [event["host"] for event in ca_events] == (
        ["bao-1", "bao-2", "bao-3", "bao-2", "bao-2", "bao-2"] if ssh else []
    )
    assert all(event["become"] and event["become_user"] == "root" for event in ca_events)
    assert all(event["connection"] == "ssh" for event in ca_events)
    assert all(event["pipelining"] and event["ssh_pipelining"] for event in ca_events)
    if ssh:
        assert "Verified transient SSH status cleanup" in result.stdout
        assert result.stdout.index("Validate strict direct-node OpenBao health") < result.stdout.index(
            "Read OpenBao status token on controller"
        )


@pytest.mark.parametrize("entry", ["bootstrap_complete_ssh.yml", "active.yml"])
@pytest.mark.parametrize("fault", ["ca-drift", "bad-health", "audit-failure"])
def test_openbao_status_ssh_failure_cleanup(status_routing, fault: str, entry: str) -> None:
    result, events = status_routing(entry=entry, fault=fault)
    assert_failed_with(result, "Fixture rethrows status failure after cleanup")
    assert "Verified transient SSH status cleanup" in result.stdout
    if fault == "audit-failure":
        assert events[-1]["uri"].endswith("/audit")
        assert events[-1]["header_matches_controller_token"]
    else:
        assert "Read OpenBao status token on controller" not in result.stdout
        assert not any(event["token_read"] or event["token_stat"] for event in events)
        assert not any(event["has_status_header"] for event in events)
        if fault == "ca-drift":
            assert "0644 CA to match" in result.stdout
            assert [event["kind"] for event in events] == ["stat", "stat"]
        else:
            assert "all initialized, unsealed" in result.stdout
            assert len([event for event in events if event["uri"].endswith("/health")]) == 3


@pytest.mark.parametrize("option", ["retention", "connection", "missing-signature"])
def test_openbao_status_ssh_guard_before_io(status_routing, option: str) -> None:
    result, events = status_routing(
        keep_files=option == "retention", connection="local" if option == "connection" else "ssh",
        fault="missing-signature" if option == "missing-signature" else "",
    )
    assert_failed_with(result, "Fixture rethrows status failure after cleanup")
    assert "Verified transient SSH status cleanup" in result.stdout
    assert ("module-file retention disabled" if option == "retention" else
            "native SSH connection plugin") in result.stdout
    assert "Check OpenBao status CA source on controller" not in result.stdout
    assert "Read OpenBao status token on controller" not in result.stdout
    assert events == []


@pytest.mark.parametrize("optin", [None, False, "true", 1])
def test_openbao_active_status_fixed_selection(status_routing, optin) -> None:
    result, events = status_routing(entry="active.yml", active_optin=optin)
    if optin is None or optin is False:
        result.assert_success()
        assert events and all(event["host"] == "localhost" for event in events)
        assert all(event["token_read"] for event in events if event["uri"].endswith("/health"))
    else:
        assert_failed_with(result, "must be a strict boolean")
        assert events == []
        assert "Read OpenBao status token on controller" not in result.stdout


def test_openbao_active_status_marker_identity_before_token(status_routing) -> None:
    result, events = status_routing(entry="active.yml", host_overrides={
        f"bao-{i}": {"openbao_active_observation": {
            "inventory_host": f"bao-{i}", "node_id": f"raft-{i}",
            "cluster_id": "other-marked-cluster", "cluster_signature": "c" * 64,
            "ca_checksum": "{{ openbao_tls_ca_sha256 }}",
        }} for i in range(1, 4)
    })
    assert_failed_with(result, "runtime cluster identity does not match active markers")
    assert "Verified transient SSH status cleanup" in result.stdout
    assert len([event for event in events if event["uri"].endswith("/health")]) == 3
    assert not any(event["token_read"] or event["token_stat"] or event["has_status_header"] for event in events)
    assert "Check OpenBao status token source on controller" not in result.stdout


@pytest.mark.parametrize("options", [
    {"keep_files": True}, {"connection": "local"},
    {"extra_vars": {"_openbao_status_via_ssh": False}},
    {"extra_vars": {"_openbao_status_ssh_guard": "none"}},
    {"limit": "bao-1,bao-2"},
    {"serial": 1},
])
def test_openbao_active_status_guard_before_io(status_routing, options) -> None:
    result, events = status_routing(entry="active.yml", **options)
    assert_failed_with(result, "Fixture rethrows status failure after cleanup")
    assert "Verified transient SSH status cleanup" in result.stdout
    assert events == []
    assert "Check OpenBao status CA source on controller" not in result.stdout
    assert "Check OpenBao status token source on controller" not in result.stdout


def test_openbao_status_internal_ssh_flag_still_requires_default_guard(status_routing) -> None:
    result, events = status_routing(
        entry="main.yml", fault="missing-signature",
        extra_vars={"_openbao_status_via_ssh": True},
    )
    assert_failed_with(result, "Every completion target must retain its approved pending signature")
    assert events == []
    assert "Check OpenBao status token source on controller" not in result.stdout


def test_openbao_active_status_guard_matrix(status_routing, isolated_test_dir: Path) -> None:
    # Batch cheap input cases through the shipped guard, without repeating HTTP/token I/O.
    cases = [
        ("valid", {}),
        ("missing-observation", {"openbao_active_observation": {}}),
        ("wrong-host", {"openbao_active_observation": {"inventory_host": "bao-2"}}),
        ("duplicate-node", {"openbao_active_observation": {"node_id": "raft-2"}}),
        ("split-cluster", {"openbao_active_observation": {"cluster_id": "other"}}),
        ("split-signature", {"openbao_active_observation": {"cluster_signature": "d" * 64}}),
        ("bad-signature", {"openbao_active_observation": {"cluster_signature": "bad"}}),
        ("ca-drift", {"openbao_active_observation": {"ca_checksum": "0" * 64}}),
        ("pin-drift", {"openbao_tls_ca_sha256": "0" * 64}),
        ("disabled", {"openbao_service_enabled": False}),
        ("string-enabled", {"openbao_service_enabled": "true"}),
        ("stopped", {"openbao_service_state": "stopped"}),
        ("mixed-optin", {"openbao_active_status_via_ssh": False}),
        ("nonboolean-optin", {"openbao_active_status_via_ssh": "true"}),
        ("valid", {}),
    ]
    tasks = []
    for name, overrides in cases:
        # Restore inventory values for each case; mutate only the third host.
        baseline = {
            "openbao_active_status_via_ssh": True,
            "openbao_service_enabled": True, "openbao_service_state": "started",
            "openbao_tls_ca_sha256": "{{ hostvars['bao-1'].openbao_tls_ca_sha256 }}",
            "openbao_active_observation": {
                "inventory_host": "bao-3", "node_id": "raft-3",
                "cluster_id": "test-cluster", "cluster_signature": "c" * 64,
                "ca_checksum": "{{ hostvars['bao-1'].openbao_tls_ca_sha256 }}",
            },
        }
        overrides = copy.deepcopy(overrides)
        observation = overrides.pop("openbao_active_observation", None)
        if observation is not None:
            baseline["openbao_active_observation"] = (
                {**baseline["openbao_active_observation"], **observation} if observation else {}
            )
        tasks.extend([
            {"ansible.builtin.set_fact": {**baseline, **overrides},
             "when": "inventory_hostname == 'bao-3'"},
            {"ansible.builtin.set_fact": {"guard_rejected": False}},
            {"name": f"Exercise {name}",
             "block": [{"ansible.builtin.include_role": {
                 "name": "openbao_status", "tasks_from": "active_ssh_guard.yml"}}],
             "rescue": [{"ansible.builtin.set_fact": {"guard_rejected": True}}]},
            {"name": f"Verify {name}",
             "ansible.builtin.assert": {"that": f"guard_rejected == {name != 'valid'}"}},
        ])
    playbook = isolated_test_dir / "guard-matrix.yml"
    playbook.write_text(yaml.safe_dump([{
        "hosts": "openbao", "gather_facts": False, "strategy": "linear", "tasks": tasks,
    }], sort_keys=False))
    result, events = status_routing(playbook=playbook)
    result.assert_success()
    assert events == []
