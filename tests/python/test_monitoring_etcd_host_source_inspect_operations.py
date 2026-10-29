"""Exercise the fixed policy-discovery route without managed-host access."""
import json
from pathlib import Path

import pytest

from test_monitoring_etcd_host_inspect_operations import HOSTS, inspection_launcher
from test_storage_apply import CI_CONTROLLER_VARS


OPERATION = "monitoring-etcd-host-source-inspect"


@pytest.mark.parametrize("target_map", [False, True])
def test_fixed_route_snapshot_and_no_readiness_or_policy_requirement(
        repo_root, inspection_launcher, isolated_test_dir, target_map):
    controller = {**CI_CONTROLLER_VARS,
                  "platform_ci_ssh_private_key_files": {host: f"/synthetic/{host}" for host in HOSTS}}
    if target_map:
        controller.update({
            "platform_ci_ssh_private_key_files_by_target": {host: {"22": f"/synthetic/{host}"} for host in HOSTS},
            "ansible_ssh_private_key_file": (
                "{{ platform_ci_ssh_private_key_files_by_target[ansible_host | default(inventory_hostname)]"
                "[ansible_port | default(22, true) | string] }}"),
        })
    result, calls = inspection_launcher(operation=OPERATION, controller=controller, tamper=True, summary=True)
    result.assert_success()
    assert result.stdout == ""
    summary = isolated_test_dir / "summary.txt"
    assert f"Operation: {OPERATION}" in summary.read_text()
    assert "Overall: PASS" in summary.read_text()
    assert summary.stat().st_mode & 0o777 == 0o600
    assert len(calls) == 3
    assert calls[0][0] == "ansible-inventory"
    assert calls[1][3:6] == ["monitoring", "-m", "ansible.builtin.ping"]
    assert calls[2] == ["ansible-playbook", "-i", calls[0][2],
                        str(repo_root / f"playbooks/{OPERATION}.yml"), "--limit", "monitoring", *calls[0][-2:]]
    assert all(call[-2:] == calls[0][-2:] for call in calls)
    assert not Path(calls[0][-1][1:]).parent.exists()
    used = (isolated_test_dir / "used-vars.jsonl").read_text().splitlines()
    assert [json.loads(line) for line in used] == [controller] * 3


@pytest.mark.parametrize("phase,count", [("connectivity", 2), (OPERATION, 3)])
def test_complete_successful_zero_change_evidence(inspection_launcher, phase, count):
    for fault in ("missing", "extra", "failures", "unreachable", "ignored", "rescued", "ok", "changed", "exit"):
        result, calls = inspection_launcher(operation=OPERATION, phase=phase, fault=fault)
        result.assert_failure()
        assert result.returncode == (7 if fault == "exit" else 2), fault
        assert len(calls) == count, fault
        assert "Overall: FAIL" in result.stdout


def test_manual_gitlab_and_transport_gates_before_inventory(inspection_launcher):
    cases = [{"ci": "false"}, {"gitlab": "false"}, {"manual": "false"}]
    cases += [{"controller": value} for value in (
        {"rocky_repository_policy_enabled": True}, {"monitoring_etcd_enabled": True},
        {"ansible_connection": "local"}, {"ansible_become": False}, "null",
        '{"ansible_ssh_args":"one","ansible_ssh_args":"two"}',
    )]
    cases += [{"extra": value} for value in (
        ("--node", HOSTS[0]), ("--plan", "/tmp/plan"), ("--limit", "all"),
        ("--check",), ("--apply",), ("--completion", "/tmp/completion"),
        ("--extra-vars", "rocky_repository_policy_releasever=10.2"),
    )]
    for kwargs in cases:
        result, calls = inspection_launcher(operation=OPERATION, **kwargs)
        result.assert_failure()
        assert calls == [], kwargs


def test_coherent_scope_and_key_coverage_before_ping(inspection_launcher):
    for scope in ("missing", "overlap", "non-rocky", "incoherent", "duplicate-node", "group-collision",
                  "duplicate-target", "case-duplicate-target", "invalid-port", "invalid-member"):
        result, calls = inspection_launcher(operation=OPERATION, scope=scope)
        result.assert_failure()
        assert len(calls) == 1, scope
    for keys in (HOSTS[:-1], [*HOSTS, "outside"]):
        result, calls = inspection_launcher(operation=OPERATION, controller={**CI_CONTROLLER_VARS,
            "platform_ci_ssh_private_key_files": {host: f"/synthetic/{host}" for host in keys}})
        result.assert_failure()
        assert len(calls) == 1
