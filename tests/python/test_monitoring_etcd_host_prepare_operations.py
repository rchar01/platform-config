"""Exercise fixed preparation routes through the real launcher and evidence gate."""
import json
from pathlib import Path

import pytest

from test_monitoring_etcd_host_inspect_operations import HOSTS, inspection_launcher
from test_storage_apply import CI_CONTROLLER_VARS


PLAN = "monitoring-etcd-host-prepare-plan"
APPLY = "monitoring-etcd-host-prepare"
QUALIFY = "monitoring-etcd-host-qualify"
PHASES = ["connectivity", QUALIFY, APPLY + "-check", APPLY,
          APPLY + "-idempotence", APPLY + "-post-check"]


@pytest.mark.parametrize("operation", [PLAN, APPLY])
def test_fixed_full_cohort_sequence_and_snapshot(inspection_launcher, repo_root, isolated_test_dir, operation):
    controller = {**CI_CONTROLLER_VARS,
                  "platform_ci_ssh_private_key_files": {host: f"/synthetic/{host}" for host in HOSTS}}
    result, calls = inspection_launcher(operation=operation, controller=controller, tamper=True,
                                       summary=True, changes={APPLY: 2, APPLY + "-check": 2})
    result.assert_success()
    assert result.stdout == ""
    assert "Overall: PASS" in (isolated_test_dir / "summary.txt").read_text()
    assert len(calls) == (3 if operation == PLAN else 7)
    assert calls[0][0] == "ansible-inventory"
    assert calls[1][3:6] == ["monitoring", "-m", "ansible.builtin.ping"]
    assert calls[2][0:6] == ["ansible-playbook", "-i", calls[0][2],
                             str(repo_root / "playbooks/monitoring-etcd-host-qualify.yml"), "--limit", "monitoring"]
    if operation == APPLY:
        for call in calls[3:]:
            assert call[3:6] == [str(repo_root / "playbooks/monitoring-etcd-host-prepare.yml"), "--limit", "monitoring"]
        assert ["--check" in call for call in calls[3:]] == [True, False, False, True]
        assert ["--diff" in call for call in calls[3:]] == [True, False, False, True]
    assert all(call[-2:] == calls[0][-2:] for call in calls)
    assert not Path(calls[0][-1][1:]).exists()
    used = (isolated_test_dir / "used-vars.jsonl").read_text().splitlines()
    assert [json.loads(line) for line in used] == [controller] * len(calls)


@pytest.mark.parametrize("phase", PHASES)
def test_every_phase_stops_before_next_command(inspection_launcher, phase):
    faults = ["missing", "extra", "failures", "unreachable", "ignored", "rescued", "ok", "exit"]
    if phase not in (APPLY, APPLY + "-check"):
        faults.append("changed")
    for fault in faults:
        result, calls = inspection_launcher(operation=APPLY, phase=phase, fault=fault)
        result.assert_failure()
        assert result.returncode == (7 if fault == "exit" else 2), fault
        assert len(calls) == PHASES.index(phase) + 2, fault
        assert "Overall: FAIL" in result.stdout


def test_plan_qualification_cannot_be_predicted_or_incomplete(inspection_launcher):
    for fault in ("changed", "ok", "missing", "extra", "ignored", "rescued", "exit"):
        result, calls = inspection_launcher(operation=PLAN, phase=QUALIFY, fault=fault)
        result.assert_failure()
        assert len(calls) == 3


def test_manual_ci_and_transport_admission_before_inventory(inspection_launcher):
    for operation in (PLAN, APPLY):
        for kwargs in ({"ci": "false"}, {"gitlab": "false"},
                       {"controller": {"monitoring_etcd_contract_ready": True}},
                       {"controller": {"ansible_connection": "local"}},
                       {"extra": ("--node", HOSTS[0])}, {"extra": ("--plan", "/tmp/plan")},
                       {"extra": ("--check",)}, {"extra": ("--completion", "/tmp/result")}):
            result, calls = inspection_launcher(operation=operation, **kwargs)
            result.assert_failure()
            assert calls == []
    result, calls = inspection_launcher(operation=APPLY, manual="false")
    result.assert_failure()
    assert calls == []
    inspection_launcher(operation=PLAN, manual="false")[0].assert_success()


def test_complete_scope_and_keys_before_connectivity(inspection_launcher):
    for operation in (PLAN, APPLY):
        for scope in ("missing", "overlap", "non-rocky", "incoherent", "duplicate-node",
                      "group-collision", "duplicate-target", "case-duplicate-target", "invalid-port"):
            result, calls = inspection_launcher(operation=operation, scope=scope)
            result.assert_failure()
            assert len(calls) == 1
        result, calls = inspection_launcher(operation=operation, controller={**CI_CONTROLLER_VARS,
            "platform_ci_ssh_private_key_files": {HOSTS[0]: "/synthetic/key"}})
        result.assert_failure()
        assert len(calls) == 1


def test_apply_requires_explicit_inactive_preparation_intent_before_ping(inspection_launcher):
    wrong = {
        "monitoring_etcd_enabled": False, "monitoring_etcd_contract_ready": "true",
        "monitoring_etcd_converge": True, "monitoring_etcd_orchestration_ready": True,
        "monitoring_etcd_bootstrap_ready": True, "monitoring_etcd_activation_ready": True,
        "monitoring_etcd_service_enabled": True, "monitoring_etcd_service_state": "started",
        "firewalld_service_enabled": True, "firewalld_service_state": "started",
    }
    for key, value in wrong.items():
        result, calls = inspection_launcher(operation=APPLY, overrides={key: value})
        result.assert_failure()
        assert len(calls) == 1, key
