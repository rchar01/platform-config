from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from test_storage_apply import CI_CONTROLLER_VARS


HOSTS = [f"monitor-{index}" for index in range(3)]
OPERATION = "monitoring-etcd-host-inspect"


@pytest.fixture
def inspection_launcher(repo_root, isolated_test_dir, command_runner):
    root = isolated_test_dir
    root.chmod(0o700)
    inventory = root / "inventory.json"
    variables = root / "vars.json"
    log = root / "commands.jsonl"
    binary = root / "bin"
    binary.mkdir()
    code = '''#!/usr/bin/env python3
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
controller = pathlib.Path(sys.argv[sys.argv.index("--extra-vars") + 1][1:])
with open(os.environ["CALL_LOG"], "a") as out:
    out.write(json.dumps([name, *sys.argv[1:]]) + "\\n")
with open(os.environ["VARS_LOG"], "a") as out:
    out.write(json.dumps(json.loads(controller.read_text())) + "\\n")
if name == "ansible-inventory":
    print(pathlib.Path(os.environ["INVENTORY"]).read_text())
    if os.environ.get("TAMPER") == "1":
        pathlib.Path(os.environ["ORIGINAL"]).write_text('{"monitoring_etcd_enabled": true}')
    raise SystemExit(0)
phase = os.environ["PLATFORM_CONFIG_OPERATION_PHASE"]
fault = os.environ.get("FAULT", "") if phase == os.environ.get("PHASE") else ""
hosts = [f"monitor-{index}" for index in range(3)]
if fault == "missing":
    hosts.pop()
if fault == "extra":
    hosts.append("unrelated")
changes = json.loads(os.environ.get("CHANGES", "{}"))
with open(os.environ["PLATFORM_CONFIG_OPERATION_SUMMARY_PATH"], "a") as out:
    for host in hosts:
        counts = dict(ok=1, changed=0, failures=0, unreachable=0, skipped=0, ignored=0, rescued=0)
        counts["changed"] = changes.get(phase, 0)
        if host == "monitor-2" and fault in counts:
            counts[fault] = 0 if fault == "ok" else 1
        out.write(json.dumps(dict(schema=1, kind="recap", phase=phase, host=host, counters=counts)) + "\\n")
raise SystemExit(7 if fault == "exit" else 0)
'''
    for name in ("ansible-inventory", "ansible", "ansible-playbook"):
        path = binary / name
        path.write_text(code)
        path.chmod(0o755)

    def run(*, controller=None, scope="", phase="", fault="", extra=(), ci="true", tamper=False, summary=False,
            operation=OPERATION, gitlab="true", manual="true", changes=None, overrides=None):
        for path in (log, root / "used-vars.jsonl", root / "summary.txt"):
            path.unlink(missing_ok=True)
        (root / "summary.txt").touch(mode=0o600)
        members = [{"name": host, "address": f"192.0.2.{index + 1}", "dns": f"{host}.example.test"}
                   for index, host in enumerate(HOSTS)]
        values = {
            host: {"monitoring_etcd_cluster_members": members,
                   "monitoring_etcd_node_name": member["name"],
                   "monitoring_etcd_node_address": member["address"],
                   "monitoring_etcd_node_dns": member["dns"],
                   "monitoring_etcd_enabled": operation == "monitoring-etcd-host-prepare",
                   "monitoring_etcd_contract_ready": operation == "monitoring-etcd-host-prepare",
                   "monitoring_etcd_converge": False, "monitoring_etcd_orchestration_ready": False,
                   "monitoring_etcd_bootstrap_ready": False, "monitoring_etcd_activation_ready": False,
                   "monitoring_etcd_service_enabled": False, "monitoring_etcd_service_state": "stopped",
                   "firewalld_service_enabled": False, "firewalld_service_state": "stopped"}
            for host, member in zip(HOSTS, members)
        }
        data = {"monitoring": {"hosts": HOSTS}, "rocky": {"hosts": HOSTS}, "_meta": {"hostvars": values}}
        values[HOSTS[-1]].update(overrides or {})
        if scope == "missing":
            data["monitoring"]["hosts"] = HOSTS[:-1]
        elif scope == "overlap":
            data["openbao"] = {"hosts": HOSTS[:1]}
        elif scope == "non-rocky":
            data["rocky"]["hosts"] = HOSTS[:-1]
        elif scope == "incoherent":
            values[HOSTS[-1]]["monitoring_etcd_cluster_members"] = list(reversed(members))
        elif scope == "duplicate-node":
            values[HOSTS[-1]] = values[HOSTS[0]]
        elif scope == "group-collision":
            data[HOSTS[0]] = {"hosts": []}
        elif scope == "duplicate-target":
            for value in values.values():
                value["ansible_host"] = "192.0.2.100"
        elif scope == "case-duplicate-target":
            values[HOSTS[0]]["ansible_host"] = "shared.example.test"
            values[HOSTS[1]]["ansible_host"] = "SHARED.example.test"
        elif scope == "invalid-port":
            values[HOSTS[0]]["ansible_port"] = True
        elif scope == "invalid-member":
            members[0]["address"] = "192.0.2.999"
        inventory.write_text(json.dumps(data))
        variables.write_text(controller if isinstance(controller, str) else json.dumps(controller or {}))
        variables.chmod(0o600)
        result = command_runner.run([
            repo_root / "scripts/platform-config-operation", operation,
            "--inventory", inventory, "--controller-vars", variables, *extra,
        ], environment={
            "PATH": f"{binary}:{os.environ['PATH']}", "CI": ci,
            "CALL_LOG": str(log), "INVENTORY": str(inventory),
            "VARS_LOG": str(root / "used-vars.jsonl"), "ORIGINAL": str(variables),
            "TAMPER": str(int(tamper)), "PHASE": phase, "FAULT": fault,
            "GITLAB_CI": gitlab, "CI_JOB_MANUAL": manual, "CHANGES": json.dumps(changes or {}),
            **({"PLATFORM_CONFIG_OPERATION_SUMMARY_OUTPUT": str(root / "summary.txt")} if summary else {}),
        }, timeout=30)
        commands = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, commands

    return run


@pytest.mark.parametrize("target_map", [False, True])
def test_inspection_fixed_calls_snapshot_and_summary(repo_root, inspection_launcher, isolated_test_dir, target_map):
    controller = {**CI_CONTROLLER_VARS,
                  "platform_ci_ssh_private_key_files": {host: f"/synthetic/{host}" for host in HOSTS}}
    if target_map:
        controller.update({
            "platform_ci_ssh_private_key_files_by_target": {host: {"22": f"/synthetic/{host}"} for host in HOSTS},
            "ansible_ssh_private_key_file": (
                "{{ platform_ci_ssh_private_key_files_by_target[ansible_host | default(inventory_hostname)]"
                "[ansible_port | default(22, true) | string] }}"),
        })
    result, commands = inspection_launcher(controller=controller, tamper=True, summary=True)
    result.assert_success()
    summary = isolated_test_dir / "summary.txt"
    assert result.stdout == ""
    assert "Overall: PASS" in summary.read_text()
    assert all(host in summary.read_text() for host in HOSTS)
    assert len(commands) == 3
    assert commands[0][0] == "ansible-inventory"
    assert commands[1][3:6] == ["monitoring", "-m", "ansible.builtin.ping"]
    assert commands[2] == ["ansible-playbook", "-i", commands[0][2],
                           str(repo_root / "playbooks/monitoring-etcd-host-inspect.yml"),
                           "--limit", "monitoring", *commands[0][-2:]]
    assert not Path(commands[0][-1][1:]).parent.exists()
    assert [json.loads(line) for line in (isolated_test_dir / "used-vars.jsonl").read_text().splitlines()] == [controller] * 3
    assert summary.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("phase,count", [("connectivity", 2), (OPERATION, 3)])
def test_inspection_requires_complete_zero_change_evidence(inspection_launcher, phase, count):
    for fault in ("missing", "extra", "failures", "unreachable", "ignored", "rescued", "ok", "changed", "exit"):
        result, commands = inspection_launcher(phase=phase, fault=fault)
        result.assert_failure()
        assert result.returncode == (7 if fault == "exit" else 2), fault
        assert len(commands) == count, fault
        assert "Overall: FAIL" in result.stdout


def test_inspection_scope_and_key_coverage_fail_before_ping(inspection_launcher):
    for scope in ("missing", "overlap", "non-rocky", "incoherent", "duplicate-node", "group-collision",
                  "duplicate-target", "case-duplicate-target", "invalid-port", "invalid-member"):
        result, commands = inspection_launcher(scope=scope)
        result.assert_failure()
        assert len(commands) == 1, scope
    for keys in (HOSTS[:-1], [*HOSTS, "outside"]):
        result, commands = inspection_launcher(controller={**CI_CONTROLLER_VARS,
            "platform_ci_ssh_private_key_files": {host: f"/synthetic/{host}" for host in keys}})
        result.assert_failure()
        assert len(commands) == 1


def test_inspection_rejects_duplicate_target_map_destinations_before_ping(inspection_launcher):
    key = "/synthetic/shared"
    controller = {**CI_CONTROLLER_VARS,
        "platform_ci_ssh_private_key_files": {host: key for host in HOSTS},
        "platform_ci_ssh_private_key_files_by_target": {"192.0.2.100": {"22": key, "23": key, "24": key}},
        "ansible_ssh_private_key_file": (
            "{{ platform_ci_ssh_private_key_files_by_target[ansible_host | default(inventory_hostname)]"
            "[ansible_port | default(22, true) | string] }}"),
    }
    result, commands = inspection_launcher(controller=controller, scope="duplicate-target")
    result.assert_failure()
    assert len(commands) == 1


def test_inspection_rejects_nontransport_inputs_before_inventory(inspection_launcher):
    for controller in ({"monitoring_etcd_enabled": True}, {"ansible_become": False},
                       {"ansible_connection": "local"}, "null", "---\nansible_become: true",
                       '{"ansible_ssh_args":"one","ansible_ssh_args":"two"}'):
        result, commands = inspection_launcher(controller=controller)
        result.assert_failure()
        assert "transport-only JSON" in result.stderr
        assert commands == []


def test_inspection_requires_ci_and_rejects_extra_selectors(inspection_launcher):
    result, commands = inspection_launcher(ci="false")
    result.assert_failure()
    assert commands == []
    for extra in (("--node", HOSTS[0]), ("--plan", "/tmp/plan"), ("--limit", "all"),
                  ("--check",), ("--apply",), ("--completion", "/tmp/completion"),
                  ("--extra-vars", "monitoring_etcd_enabled=true")):
        result, commands = inspection_launcher(extra=extra)
        result.assert_failure()
        assert commands == []
