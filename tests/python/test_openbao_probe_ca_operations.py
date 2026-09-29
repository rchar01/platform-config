"""Worker-only probe CA routes retain full cohort/transport and phase gates."""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from test_openbao_active_operations import WORKER, cohort as active_cohort, transport
from test_openbao_initial_operations import cohort as initial_cohort
from test_openbao_preparation_operations import HOSTS, launcher  # noqa: F401
from test_storage_check import summary  # noqa: F401
from test_transport_controller_vars import KEY_MAP, TARGET_MAP


PLAN = "openbao-probe-ca-plan"
APPLY = "openbao-probe-ca-apply"
PHASES = ["inventory", "connectivity", "openbao-probe-ca-check",
          "openbao-probe-ca-apply", "openbao-probe-ca-post-check"]


def cohort():
    data = active_cohort()
    members = initial_cohort()["_meta"]["hostvars"][HOSTS[0]]["openbao_cluster_members"]
    for host in HOSTS:
        data["_meta"]["hostvars"][host].update({
            "openbao_cluster_members": copy.deepcopy(members),
            "openbao_edge_probe_ca_path": "/etc/platform-config/openbao-validation-ca.crt",
            "openbao_tls_ca_sha256": "a" * 64,
            "openbao_tls_ca_src": "{{ lookup('env', 'PLATFORM_INFRASTRUCTURE_CONFIG_DIR') }}/openbao/validation-ca.pem",
        })
    return data


def run(launcher, operation=APPLY, **kwargs):
    data = kwargs.setdefault("data", cohort())
    kwargs.setdefault("controller", transport(data))
    return launcher(operation, **kwargs)


@pytest.mark.parametrize("operation", [PLAN, APPLY])
def test_fixed_worker_routes_and_transport_snapshot(launcher, operation):
    result, calls = run(launcher, operation, tamper=True)
    result.assert_success()
    assert "Overall: PASS" in result.stdout and "openbao-probe" in result.stdout
    assert WORKER in result.stdout and all(host not in result.stdout for host in HOSTS)
    assert [call["phase"] for call in calls] == (PHASES[:3] if operation == PLAN else PHASES)
    assert calls[1]["args"][2] == WORKER
    snapshots = {arg for call in calls for arg in call["args"] if arg.startswith("@")}
    assert len(snapshots) == 1 and next(iter(snapshots)).endswith("/controller-vars.json")
    for call in calls[2:]:
        args = call["args"]
        assert args[2].endswith("/playbooks/openbao-probe-ca.yml")
        assert args[args.index("--limit") + 1] == WORKER
        assert ("--check" in args) == call["phase"].endswith("-check")
        assert ("--diff" in args) == ("--check" in args)
        assert args.count("--extra-vars") == 1


@pytest.mark.parametrize("phase", PHASES)
def test_every_phase_requires_complete_evidence(launcher, phase):
    result, calls = run(launcher, phase=phase, fault="missing")
    result.assert_failure()
    assert calls[-1]["phase"] == phase
    assert "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("fault", ["extra", "duplicate", "exit", "failures", "unreachable", "rescued", "ignored", "ok"])
def test_bad_check_evidence_blocks_apply(launcher, fault):
    result, calls = run(launcher, phase=PHASES[2], fault=fault)
    result.assert_failure()
    assert [call["phase"] for call in calls] == PHASES[:3]


def test_post_check_requires_zero_changes(launcher):
    result, calls = run(launcher, phase=PHASES[-1], fault="changed")
    result.assert_failure()
    assert calls[-1]["phase"] == PHASES[-1]
    assert "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("kwargs", [
    {"ci": "false"}, {"extra": ("--node", WORKER)}, {"extra": ("--limit", WORKER)},
    {"extra": ("--plan", "/tmp/plan")}, {"controller": {"openbao_edge_probe_host": WORKER}},
])
def test_ci_only_fixed_transport_boundary(launcher, kwargs):
    result, calls = run(launcher, **kwargs)
    result.assert_failure()
    assert not calls


def validate(summary, root, data, values, operation=APPLY):
    root.chmod(0o700)
    inv, variables, events = [root / name for name in ("inventory.json", "controller.json", "events.jsonl")]
    for path, content in ((inv, json.dumps(data)), (variables, json.dumps(values)), (events, "")):
        path.write_text(content)
        path.chmod(0o600)
    summary.command_hosts(SimpleNamespace(operation=operation, inventory=inv,
                                          controller_vars=variables, output=events))
    return [json.loads(line) for line in events.read_text().splitlines()]


def test_real_inventory_validator_input_matrix(summary, isolated_test_dir):
    for operation in (PLAN, APPLY):
        data = cohort()
        assert validate(summary, isolated_test_dir, data, transport(data), operation) == [
            {"schema": 1, "kind": "host", "host": WORKER, "role": "openbao-probe"}]
    for fault in (
        "partial", "extra-cohort", "missing-members", "duplicate-member", "different-members",
        "false-ssh", "string-ssh", "missing-ssh", "empty-probe", "different-probe", "pattern-probe",
        "cohort-probe", "server", "not-agent", "not-cluster", "group-collision", "missing-worker-vars",
        "invalid-ip", "wrong-path", "missing-path", "bad-sha", "different-sha", "empty-source",
        "different-source", "missing-key", "swapped-keys", "wrong-port", "extra-key",
    ):
        data = cohort()
        values = transport(data)
        hosts = data["_meta"]["hostvars"]
        first = hosts[HOSTS[0]]
        if fault == "partial": data["bao_nodes"]["hosts"] = HOSTS[:2]
        if fault == "extra-cohort": data["bao_nodes"]["hosts"] = [*HOSTS, WORKER]
        if fault == "missing-members": del first["openbao_cluster_members"]
        if fault == "duplicate-member": first["openbao_cluster_members"][0]["name"] = HOSTS[1]
        if fault == "different-members": first["openbao_cluster_members"][0]["address"] = "192.0.2.99"
        if fault == "false-ssh": first["openbao_active_status_via_ssh"] = False
        if fault == "string-ssh": first["openbao_active_status_via_ssh"] = "true"
        if fault == "missing-ssh": del first["openbao_active_status_via_ssh"]
        if fault in ("empty-probe", "pattern-probe", "cohort-probe"):
            for host in HOSTS:
                hosts[host]["openbao_edge_probe_host"] = {
                    "empty-probe": "", "pattern-probe": "worker-*", "cohort-probe": HOSTS[0]}[fault]
        if fault == "different-probe": first["openbao_edge_probe_host"] = "other-worker"
        if fault == "server": data["rke2_servers"] = {"hosts": [WORKER]}
        if fault == "not-agent": data["rke2_agents"] = {}
        if fault == "not-cluster": data["rke2_cluster"] = {}
        if fault == "group-collision": data[WORKER] = {}
        if fault == "missing-worker-vars": del hosts[WORKER]
        if fault == "invalid-ip": hosts[WORKER]["rke2_node_ip"] = "2001:db8::4"
        if fault == "wrong-path": first["openbao_edge_probe_ca_path"] = "/tmp/ca.crt"
        if fault == "missing-path": del first["openbao_edge_probe_ca_path"]
        if fault == "bad-sha": first["openbao_tls_ca_sha256"] = "not-sha256"
        if fault == "different-sha": first["openbao_tls_ca_sha256"] = "b" * 64
        if fault == "empty-source": first["openbao_tls_ca_src"] = ""
        if fault == "different-source": first["openbao_tls_ca_src"] = "/different/ca.pem"
        if fault == "missing-key":
            del values[KEY_MAP][WORKER]
            del values[TARGET_MAP]["192.0.2.4"]
        if fault == "swapped-keys":
            values[TARGET_MAP]["192.0.2.1"]["2201"], values[TARGET_MAP]["192.0.2.4"]["22"] = (
                values[KEY_MAP][WORKER], values[KEY_MAP][HOSTS[0]])
        if fault == "wrong-port": hosts[WORKER]["ansible_port"] = 2222
        if fault == "extra-key":
            values[KEY_MAP]["foreign"] = "/synthetic/foreign"
            values[TARGET_MAP]["192.0.2.5"] = {"22": "/synthetic/foreign"}
        with pytest.raises(summary.SummaryError):
            validate(summary, isolated_test_dir, data, values)


def test_inventory_failure_blocks_worker_io(launcher):
    data = cohort()
    data["rke2_servers"] = {"hosts": [WORKER]}
    result, calls = run(launcher, data=data)
    result.assert_failure()
    assert [call["phase"] for call in calls] == ["inventory"]
