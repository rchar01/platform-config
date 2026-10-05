"""Fixed tokenless local preparation keeps full-cohort transport and phase gates."""

from __future__ import annotations

import pytest

from test_openbao_active_operations import WORKER, cohort as active_cohort, transport
from test_openbao_preparation_operations import HOSTS, launcher  # noqa: F401
from test_openbao_probe_ca_operations import validate
from test_storage_check import summary  # noqa: F401
from test_transport_controller_vars import KEY_MAP, TARGET_MAP


PLAN = "openbao-haproxy-local-prepare-plan"
APPLY = "openbao-haproxy-local-prepare"
PHASES = ["inventory", "connectivity", f"{APPLY}-check", APPLY,
          f"{APPLY}-idempotence", f"{APPLY}-post-check"]


def cohort(observer=True):
    data = active_cohort(observer)
    data["rocky"] = {"hosts": HOSTS.copy()}
    for host in HOSTS:
        data["_meta"]["hostvars"][host]["openbao_cluster_members"] = [
            dict(name=member, node_id=member, address=f"192.0.2.{i}", dns=f"{member}.test")
            for i, member in enumerate(HOSTS, 1)
        ]
    return data


def run(launcher, operation=APPLY, observer=True, **kwargs):
    data = kwargs.setdefault("data", cohort(observer))
    kwargs.setdefault("controller", transport(data, observer))
    return launcher(operation, **kwargs)


@pytest.mark.parametrize("operation", [PLAN, APPLY])
@pytest.mark.parametrize("observer", [False, True])
def test_fixed_three_host_routes_and_snapshot(launcher, operation, observer):
    result, calls = run(launcher, operation, observer, tamper=True)
    result.assert_success()
    assert "Overall: PASS" in result.stdout and all(host in result.stdout for host in HOSTS)
    assert WORKER not in result.stdout
    assert [call["phase"] for call in calls] == (PHASES[:3] if operation == PLAN else PHASES)
    assert calls[1]["args"][2] == "openbao"
    snapshots = {arg for call in calls for arg in call["args"] if arg.startswith("@")}
    assert len(snapshots) == 1 and next(iter(snapshots)).endswith("/controller-vars.json")
    for call in calls[2:]:
        args = call["args"]
        assert args[2].endswith("/playbooks/openbao-haproxy-local-prepare.yml")
        assert args[args.index("--limit") + 1] == "openbao"
        assert ("--check" in args) == call["phase"].endswith("-check")
        assert ("--diff" in args) == ("--check" in args)
        assert args.count("--extra-vars") == 1


@pytest.mark.parametrize("phase", PHASES)
def test_missing_evidence_stops_before_next_command(launcher, phase):
    result, calls = run(launcher, phase=phase, fault="missing")
    result.assert_failure()
    assert [call["phase"] for call in calls] == PHASES[:PHASES.index(phase) + 1]
    assert "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("fault", ["extra", "duplicate", "exit", "failures", "unreachable", "rescued", "ignored", "ok"])
def test_invalid_check_evidence_blocks_apply(launcher, fault):
    result, calls = run(launcher, phase=PHASES[2], fault=fault)
    result.assert_failure()
    assert [call["phase"] for call in calls] == PHASES[:3]


@pytest.mark.parametrize("phase", PHASES[3:])
def test_only_first_real_apply_may_change(launcher, phase):
    result, calls = run(launcher, phase=phase, fault="changed")
    if phase == APPLY:
        result.assert_success()
        assert [call["phase"] for call in calls] == PHASES
    else:
        result.assert_failure()
        assert [call["phase"] for call in calls] == PHASES[:PHASES.index(phase) + 1]
        assert "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("kwargs", [
    {"ci": "false"}, {"extra": ("--node", HOSTS[0])}, {"extra": ("--limit", "openbao")},
    {"extra": ("--plan", "/tmp/plan")}, {"extra": ("--check",)},
    {"controller": {"openbao_edge_vip_only": True}},
    {"controller": {"openbao_haproxy_client_allowed_sources": ["127.0.0.1/32"]}},
    {"controller": {"ansible_connection": "local"}},
])
def test_ci_only_fixed_transport_boundary(launcher, kwargs):
    result, calls = run(launcher, **kwargs)
    result.assert_failure()
    assert not calls


def test_apply_alias_is_not_an_operation(launcher):
    result, calls = run(launcher, f"{APPLY}-apply")
    result.assert_failure()
    assert "unsupported operation" in result.stderr
    assert not calls


def test_real_three_host_transport_validator_matrix(summary, isolated_test_dir):
    expected = [{"schema": 1, "kind": "host", "host": host, "role": "openbao"} for host in HOSTS]
    for operation in (PLAN, APPLY):
        for observer in (False, True):
            data = cohort(observer)
            assert validate(summary, isolated_test_dir, data, transport(data, observer), operation) == expected
        data = cohort(False)
        for host in HOSTS:
            del data["_meta"]["hostvars"][host]["openbao_active_status_via_ssh"]
            del data["_meta"]["hostvars"][host]["openbao_edge_probe_host"]
        assert validate(summary, isolated_test_dir, data, {}, operation) == expected
        for fault in ("partial", "extra-cohort", "string-ssh", "different-probe", "not-agent", "not-cluster",
                      "group-collision", "missing-worker-vars", "invalid-ip", "missing-key", "swapped-keys",
                      "wrong-port", "extra-key"):
            data = cohort()
            values = transport(data)
            hosts = data["_meta"]["hostvars"]
            if fault == "partial": data["bao_nodes"]["hosts"] = HOSTS[:2]
            if fault == "extra-cohort": data["bao_nodes"]["hosts"] = [*HOSTS, WORKER]
            if fault == "string-ssh": hosts[HOSTS[0]]["openbao_active_status_via_ssh"] = "true"
            if fault == "different-probe": hosts[HOSTS[0]]["openbao_edge_probe_host"] = ""
            if fault == "not-agent": data["rke2_agents"] = {}
            if fault == "not-cluster": data["rke2_cluster"] = {}
            if fault == "group-collision": data[HOSTS[0]] = {}
            if fault == "missing-worker-vars": del hosts[WORKER]
            if fault == "invalid-ip": hosts[WORKER]["rke2_node_ip"] = "2001:db8::4"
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
                validate(summary, isolated_test_dir, data, values, operation)


def test_incomplete_transport_scope_stops_before_ping(launcher):
    data = cohort()
    values = transport(data)
    del values[KEY_MAP][WORKER]
    del values[TARGET_MAP]["192.0.2.4"]
    result, calls = run(launcher, data=data, controller=values)
    result.assert_failure()
    assert [call["phase"] for call in calls] == ["inventory"]


@pytest.mark.parametrize("operation", [PLAN, APPLY])
@pytest.mark.parametrize("fault", ["rke2-overlap", "storage-overlap", "non-rocky", "mismatched-members"])
def test_invalid_preparation_scope_stops_before_ping(launcher, operation, fault):
    data = cohort()
    if fault == "rke2-overlap": data["rke2_agents"]["hosts"].append(HOSTS[-1])
    if fault == "storage-overlap": data["openbao_storage"] = {"hosts": [HOSTS[-1]]}
    if fault == "non-rocky": data["rocky"]["hosts"] = HOSTS[:2]
    if fault == "mismatched-members":
        data["_meta"]["hostvars"][HOSTS[-1]]["openbao_cluster_members"][0]["address"] = "192.0.2.99"
    result, calls = run(launcher, operation, data=data)
    result.assert_failure()
    assert [call["phase"] for call in calls] == ["inventory"]
