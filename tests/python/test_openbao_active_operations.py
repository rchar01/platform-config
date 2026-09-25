"""Fixed active routes validate transport before inventory and bind delegated keys."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import textwrap
from types import SimpleNamespace
from typing import Any

import pytest

from test_openbao_preparation_operations import HOSTS, inventory, launcher  # noqa: F401
from test_storage_check import summary  # noqa: F401
from test_transport_controller_vars import KEY_MAP, TARGET_MAP, delegated_controller_vars
from test_operation_summary import _initialize, _append, _phase, _render


ROUTES = (
    "openbao-status", "openbao-haproxy-plan", "openbao-haproxy-activate",
    "openbao-keepalived-plan", "openbao-keepalived-activate", "openbao-smoke", "openbao-vip-smoke",
)
WORKER = "worker-a"


def cohort(observer=True) -> dict[str, Any]:
    data = inventory()
    data["rke2_agents"] = {"hosts": [WORKER]}
    data["rke2_cluster"] = {"children": ["rke2_agents"]}
    data["_meta"]["hostvars"] = {
        host: {"ansible_host": f"192.0.2.{i}", "ansible_port": 2200 + i,
               "openbao_active_status_via_ssh": True,
               "openbao_edge_probe_host": WORKER if observer else ""}
        for i, host in enumerate(HOSTS, 1)
    }
    data["_meta"]["hostvars"][WORKER] = {"ansible_host": "192.0.2.4", "rke2_node_ip": "192.0.2.4"}
    return data


def transport(data, observer=True):
    values = delegated_controller_vars()
    scope = [*HOSTS, WORKER] if observer else HOSTS
    values[KEY_MAP] = {host: f"/synthetic/{host}" for host in scope}
    values[TARGET_MAP] = {}
    for host in scope:
        variables = data["_meta"]["hostvars"][host]
        values[TARGET_MAP].setdefault(variables.get("ansible_host", host), {})[
            str(variables.get("ansible_port", 22))] = values[KEY_MAP][host]
    return values


def run(launcher, root, operation="openbao-status", **kwargs):
    extra = []
    if operation.endswith(("-plan", "-activate")):
        plan = root / "plan.json"
        if operation.endswith("-activate"):
            plan.write_text("{}")
            plan.chmod(0o600)
        extra = ["--plan", str(plan)]
    return launcher(operation, extra=extra, **kwargs)


@pytest.mark.parametrize("operation", ROUTES)
@pytest.mark.parametrize("observer", [False, True])
def test_active_routes_snapshot_and_keep_three_summary_targets(launcher, isolated_test_dir, operation, observer):
    data = cohort(observer)
    result, calls = run(launcher, isolated_test_dir, operation, data=data,
                        controller=transport(data, observer), tamper=True)
    result.assert_success()
    assert "Overall: PASS" in result.stdout
    assert WORKER not in result.stdout
    assert all(host in result.stdout for host in HOSTS)
    snapshots = {arg for call in calls for arg in call["args"] if arg.startswith("@")}
    assert len(snapshots) == 1
    assert next(iter(snapshots)).endswith("/controller-vars.json")
    for call in calls:
        if "--limit" in call["args"]:
            assert call["args"][call["args"].index("--limit") + 1] == "openbao"


@pytest.mark.parametrize("operation", ROUTES)
def test_active_routes_reject_operation_fields_before_inventory(launcher, isolated_test_dir, operation):
    result, calls = run(launcher, isolated_test_dir, operation,
                        controller={"openbao_active_status_via_ssh": True})
    result.assert_failure()
    assert not calls
    assert "transport-only JSON" in result.stderr


@pytest.mark.parametrize("fault", ["missing-worker", "swapped-keys", "wrong-port", "wrong-target", "partial-cohort"])
def test_active_transport_scope_rejected_before_ping(launcher, isolated_test_dir, fault):
    data = cohort()
    values = transport(data)
    if fault == "missing-worker":
        del values[KEY_MAP][WORKER]
        del values[TARGET_MAP]["192.0.2.4"]
    if fault == "swapped-keys":
        values[TARGET_MAP]["192.0.2.1"]["2201"], values[TARGET_MAP]["192.0.2.4"]["22"] = (
            values[KEY_MAP][WORKER], values[KEY_MAP][HOSTS[0]])
    if fault == "wrong-port": data["_meta"]["hostvars"][WORKER]["ansible_port"] = 2222
    if fault == "wrong-target": data["_meta"]["hostvars"][WORKER]["ansible_host"] = "192.0.2.99"
    if fault == "partial-cohort": data["bao_nodes"]["hosts"] = HOSTS[:2]
    result, calls = run(launcher, isolated_test_dir, data=data, controller=values)
    result.assert_failure()
    assert [call["phase"] for call in calls] == ["inventory"]


def validate_hosts(summary, root, data, values):
    root.chmod(0o700)
    inv, variables, events = [root / name for name in ("inventory.json", "controller.json", "events.jsonl")]
    for path, content in ((inv, json.dumps(data)), (variables, json.dumps(values)), (events, "")):
        path.write_text(content)
        path.chmod(0o600)
    summary.command_hosts(SimpleNamespace(operation="openbao-status", inventory=inv,
                                          controller_vars=variables, output=events))
    return [json.loads(line)["host"] for line in events.read_text().splitlines()]


def test_inventory_input_matrix_through_real_validator(summary, isolated_test_dir):
    for fault in ("string-bool", "int-bool", "null-probe", "different-probe", "missing-worker-vars",
                  "not-agent", "not-cluster", "openbao-probe", "invalid-ip", "ipv6", "int-ip",
                  "missing-ip", "group-collision", "extra-staged-host", "string-port", "bool-port",
                  "null-meta", "bad-hostvars", "bad-host", "extra-cohort"):
        data = cohort()
        values = transport(data)
        hosts = data["_meta"]["hostvars"]
        if fault == "string-bool": hosts[HOSTS[0]]["openbao_active_status_via_ssh"] = "true"
        if fault == "int-bool": hosts[HOSTS[0]]["openbao_active_status_via_ssh"] = 1
        if fault == "null-probe": hosts[HOSTS[0]]["openbao_edge_probe_host"] = None
        if fault == "different-probe": hosts[HOSTS[0]]["openbao_edge_probe_host"] = ""
        if fault == "missing-worker-vars": del hosts[WORKER]
        if fault == "not-agent": data["rke2_agents"] = {}
        if fault == "not-cluster": data["rke2_cluster"] = {}
        if fault == "openbao-probe":
            for host in HOSTS: hosts[host]["openbao_edge_probe_host"] = HOSTS[0]
        if fault == "invalid-ip": hosts[WORKER]["rke2_node_ip"] = "192.0.2.256"
        if fault == "ipv6": hosts[WORKER]["rke2_node_ip"] = "2001:db8::4"
        if fault == "int-ip": hosts[WORKER]["rke2_node_ip"] = 4
        if fault == "missing-ip": del hosts[WORKER]["rke2_node_ip"]
        if fault == "group-collision": data[WORKER] = {}
        if fault == "extra-staged-host":
            values[KEY_MAP]["foreign"] = "/synthetic/foreign"
            values[TARGET_MAP]["192.0.2.5"] = {"22": "/synthetic/foreign"}
        if fault == "string-port": hosts[WORKER]["ansible_port"] = "22"
        if fault == "bool-port": hosts[WORKER]["ansible_port"] = True
        if fault == "null-meta": data["_meta"] = None
        elif fault == "bad-hostvars": data["_meta"]["hostvars"] = []
        if fault == "bad-host": hosts[HOSTS[0]] = None
        if fault == "extra-cohort": data["bao_nodes"]["hosts"] = [*HOSTS, WORKER]
        with pytest.raises(summary.SummaryError):
            validate_hosts(summary, isolated_test_dir, data, values)


def test_legacy_transport_and_inventory_defaults(summary, isolated_test_dir):
    data = cohort(False)
    for host in HOSTS:
        del data["_meta"]["hostvars"][host]["openbao_active_status_via_ssh"]
        del data["_meta"]["hostvars"][host]["openbao_edge_probe_host"]
    for values in ({}, {KEY_MAP: {host: f"/synthetic/{host}" for host in HOSTS}}):
        assert validate_hosts(summary, isolated_test_dir, data, values) == HOSTS
    # A supplied hostname map still needs the privately selected observer key.
    data = cohort()
    with pytest.raises(summary.SummaryError):
        validate_hosts(summary, isolated_test_dir, data, {KEY_MAP: {host: f"/synthetic/{host}" for host in HOSTS}})


def test_forbidden_schema_fields_use_real_validator(summary, isolated_test_dir):
    path = isolated_test_dir / "controller.json"
    for field, value in {
        "openbao_activation_mode": "ci", "openbao_activation_plan_path": "/tmp/plan",
        "openbao_haproxy_activation_ready": True, "openbao_keepalived_activation_ready": True,
        "openbao_active_preflight_allow_desired_config_drift": True,
        "openbao_active_status_via_ssh": True, "openbao_edge_probe_host": WORKER,
        "openbao_status_token_src": "/tmp/token", "ansible_connection": "local",
    }.items():
        path.write_text(json.dumps({field: value}))
        path.chmod(0o600)
        with pytest.raises(summary.SummaryError):
            summary.transport_controller_vars(path)


def test_native_delegated_callback_keeps_openbao_summary_scope(
    summary, repo_root, isolated_test_dir, command_runner,
):
    data = cohort()
    events = _initialize(repo_root, command_runner, isolated_test_dir, "openbao-smoke")
    for host in validate_hosts(summary, isolated_test_dir, data, {}):
        _append(events, {"schema": 1, "kind": "host", "host": host, "role": "openbao"})
    _append(events, *_phase("inventory"))
    summary.command_phase(SimpleNamespace(output=events, phase="openbao-smoke", state="started", status=None))
    inv = isolated_test_dir / "native-inventory.json"
    inv.write_text(json.dumps({"all": {"children": {
        "openbao": {"hosts": {host: {} for host in HOSTS}},
        "rke2_agents": {"hosts": {WORKER: {"ansible_connection": "local"}}},
    }}}))
    play = isolated_test_dir / "delegated.yml"
    play.write_text(json.dumps([{
        "hosts": "openbao", "gather_facts": False,
        "tasks": [{"name": "Token-free delegated fixture", "ansible.builtin.command": "/bin/true",
                   "changed_when": False, "delegate_to": WORKER}],
    }]))
    command_runner.run(["ansible-playbook", "-i", inv, play, "--limit", "openbao"], environment={
        "ANSIBLE_CONFIG": str(repo_root / "ansible.cfg"),
        "ANSIBLE_CALLBACK_PLUGINS": str(repo_root / "plugins/callback"),
        "ANSIBLE_CALLBACKS_ENABLED": "platform_config_operation_summary",
        "PLATFORM_CONFIG_OPERATION_SUMMARY_PATH": str(events),
        "PLATFORM_CONFIG_OPERATION_PHASE": "openbao-smoke",
    }).assert_success()
    summary.command_phase(SimpleNamespace(output=events, phase="openbao-smoke", state="completed", status=0))
    result = _render(repo_root, command_runner, events, 0).assert_success()
    assert WORKER not in result.stdout
    assert "Overall: PASS" in result.stdout


def test_generated_ci_json_with_real_validator(summary, isolated_test_dir, command_runner):
    # Optional public sibling sources are supplied as JSON text to the sanitized
    # container; no private checkout or CI job execution is needed.
    source = os.environ.get("PLATFORM_CONFIG_OPENBAO_CI_TEMPLATES")
    if source is None:
        pytest.skip("supply the public openbao-status.yml and openbao-operations.yml template texts")
    templates = json.loads(source)
    assert set(templates) == {"openbao-status.yml", "openbao-operations.yml"}
    keygen, ssh = shutil.which("ssh-keygen"), shutil.which("ssh")
    assert keygen and ssh
    key = isolated_test_dir / "synthetic-key"
    command_runner.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", key]).assert_success()
    for name, template in templates.items():
        matches = re.findall(r"      python3 - \"\$key_bundle_source\".*?<<'PY'\n(.*?)      PY\n", template, re.S)
        assert len(matches) == 1
        script = isolated_test_dir / f"{name}.py"
        script.write_text(textwrap.dedent(matches[0]))
        for observer in (False, True):
            root = isolated_test_dir / f"{name}-{observer}"
            root.mkdir(mode=0o700)
            data = cohort(observer)
            inv, selected, bundle, variables = [root / part for part in ("inventory", "selected", "bundle", "vars")]
            inv.write_text(json.dumps(data))
            selected.write_text("hosts (3):\n" + "\n".join(HOSTS))
            scope = [*HOSTS, WORKER] if observer else HOSTS
            bundle.write_text(json.dumps({"schema": 1, "environment": "fixture",
                                          "keys": {host: key.read_text() for host in scope}}))
            bundle.chmod(0o600)
            command_runner.run([sys.executable, script, bundle, inv, selected, "fixture", root,
                                variables, keygen, ssh, root / "known_hosts"]).assert_success()
            values = summary.transport_controller_vars(variables)
            assert set(values[KEY_MAP]) == set(scope)
            assert validate_hosts(summary, root, data, values) == HOSTS
