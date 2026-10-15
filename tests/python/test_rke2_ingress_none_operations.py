"""The actual fixed launcher and summary, with only Ansible process I/O doubled."""

import json
import os
from pathlib import Path

import pytest

from test_storage_apply import CI_CONTROLLER_VARS


HOSTS = ["server1", "server2", "server3", "agent1"]
TARGET_EXPRESSION = (
    "{{ platform_ci_ssh_private_key_files_by_target[ansible_host | default(inventory_hostname)]"
    "[ansible_port | default(22, true) | string] }}"
)


@pytest.fixture
def launcher(repo_root, isolated_test_dir, command_runner):
    root = isolated_test_dir
    inv, variables, log = (root / name for name in ("inventory.json", "vars.json", "commands.jsonl"))
    binary = root / "bin"
    binary.mkdir()
    stub = '''#!/usr/bin/env python3
import json, os, pathlib, signal, sys
name = pathlib.Path(sys.argv[0]).name
with open(os.environ['CALL_LOG'], 'a') as out:
    out.write(json.dumps([name, *sys.argv[1:]]) + '\\n')
if name == 'ansible-inventory':
    print(pathlib.Path(os.environ['INVENTORY']).read_text())
    if os.environ.get('TAMPER') == 'true':
        pathlib.Path(os.environ['ORIGINAL']).write_text('{"platform_ingress_controller":"traefik"}')
    raise SystemExit(0)
phase = os.environ['PLATFORM_CONFIG_OPERATION_PHASE']
fault = os.environ.get('FAULT') if phase == os.environ.get('PHASE') else ''
if fault == 'interrupt':
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    os.kill(os.getppid(), signal.SIGTERM)
    signal.pause()
hosts = ['server1', 'server2', 'server3', 'agent1']
if fault == 'missing':
    hosts.pop()
if fault == 'extra':
    hosts.append('unrelated')
with open(os.environ['PLATFORM_CONFIG_OPERATION_SUMMARY_PATH'], 'a') as out:
    for host in hosts:
        counts = dict(ok=1, changed=int(phase in ('ingress-none-apply', 'ingress-none-recover',
                                               'ingress-none-prepare-apply')),
                      failures=0, unreachable=0, skipped=0, ignored=0, rescued=0)
        if host == 'server3' and fault in counts:
            counts[fault] = 0 if fault == 'ok' else 1
        out.write(json.dumps(dict(schema=1, kind='recap', phase=phase, host=host, counters=counts)) + '\\n')
raise SystemExit(7 if fault == 'exit' else 0)
'''
    for name in ("ansible-inventory", "ansible", "ansible-playbook"):
        script = binary / name
        script.write_text(stub)
        script.chmod(0o755)

    def run(mode="apply", *, phase="", fault="", controller=None, scope="", extra=(), env=None, tamper=False):
        log.write_text("")
        data = {"rke2_cluster": {"hosts": HOSTS}, "rke2_servers": {"hosts": HOSTS[:3]},
                "rke2_agents": {"hosts": HOSTS[3:]}, "_meta": {"hostvars": {host: {} for host in HOSTS}}}
        if scope == "dual-role":
            data["rke2_agents"]["hosts"] = HOSTS
        elif scope == "no-server":
            data["rke2_servers"]["hosts"] = []
        elif scope == "missing-role":
            data["rke2_agents"]["hosts"] = []
        elif scope == "target-drift":
            data["_meta"]["hostvars"]["server3"]["ansible_port"] = 2222
        elif scope == "missing-hostvars":
            del data["_meta"]
        inv.write_text(json.dumps(data))
        variables.write_text(json.dumps(controller or {}))
        variables.chmod(0o600)
        result = command_runner.run([
            repo_root / "scripts/platform-config-operation", "rke2-ingress-none-" + mode,
            "--inventory", inv, "--controller-vars", variables, *extra,
        ], environment={
            "PATH": f"{binary}:{os.environ['PATH']}", "CALL_LOG": str(log), "INVENTORY": str(inv),
            "ORIGINAL": str(variables), "TAMPER": str(tamper).lower(), "PHASE": phase, "FAULT": fault,
            "CI": "true", "GITLAB_CI": "true", "CI_JOB_MANUAL": "true", **(env or {}),
        }, timeout=15)
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, calls

    return run


@pytest.mark.parametrize("mode,play", [
    ("plan", "playbooks/rke2-ingress-none-plan.yml"),
    ("status", "playbooks/rke2-ingress-none-status.yml"),
    ("apply", "migrations/2026-10-rke2-traefik-to-none.yml"),
    ("recover", "migrations/2026-10-rke2-traefik-to-none-recover.yml"),
])
def test_fixed_calls_and_successful_complete_evidence(repo_root, launcher, mode, play):
    result, calls = launcher(mode, tamper=True)
    result.assert_success()
    assert "Overall: PASS" in result.stdout
    assert all(host in result.stdout for host in HOSTS)
    assert "N/A" not in result.stdout
    expected = [repo_root / play]
    if mode in ("apply", "recover"):
        expected.append(repo_root / "playbooks/rke2-ingress-none-verify.yml")
    assert len(calls) == 2 + len(expected)
    assert calls[1][3:6] == ["rke2_cluster", "-m", "ansible.builtin.ping"]
    for call, path in zip(calls[2:], expected):
        assert call[3:6] == [str(path), "--limit", "rke2_cluster"]
        assert call[-2:] == calls[0][-2:]  # One validated snapshot, never the tampered input.
    assert not Path(calls[0][-1][1:]).exists()
    if mode == "status":
        assert "PASS means observation succeeded" in result.stdout


@pytest.mark.parametrize("phase,fault,count", [
    ("connectivity", "missing", 2), ("connectivity", "extra", 2),
    ("ingress-none-apply", "exit", 3), ("ingress-none-apply", "missing", 3),
    ("ingress-none-apply", "failures", 3), ("ingress-none-apply", "unreachable", 3),
    ("ingress-none-apply", "ignored", 3), ("ingress-none-apply", "rescued", 3),
    ("ingress-none-apply", "ok", 3), ("ingress-none-apply", "interrupt", 3),
    ("ingress-none-post-check", "changed", 4), ("ingress-none-post-check", "missing", 4),
])
def test_failed_or_incomplete_phase_stops_following_commands(launcher, phase, fault, count):
    result, calls = launcher(phase=phase, fault=fault)
    result.assert_failure()
    assert len(calls) == count
    assert "Overall: FAIL" in result.stdout
    assert not Path(calls[0][-1][1:]).exists()


@pytest.mark.parametrize("mode", ["plan", "status"])
def test_readonly_phases_reject_changes(launcher, mode):
    launcher(mode, phase="ingress-none-" + mode, fault="changed")[0].assert_failure()


@pytest.mark.parametrize("kwargs,expected_calls", [
    ({"env": {"CI": ""}}, 0), ({"env": {"GITLAB_CI": ""}}, 0),
    ({"env": {"CI_JOB_MANUAL": "false"}}, 0),
    ({"controller": {"platform_ingress_controller": "none"}}, 0),
    ({"extra": ["--node", "server1"]}, 0), ({"extra": ["--plan", "/tmp/plan"]}, 0),
    ({"extra": ["--limit", "rke2_cluster"]}, 0),
    ({"scope": "dual-role"}, 1), ({"scope": "no-server"}, 1), ({"scope": "missing-role"}, 1),
])
def test_reject_unsupported_scope_inputs_and_lanes(launcher, kwargs, expected_calls):
    result, calls = launcher(**kwargs)
    result.assert_failure()
    assert len(calls) == expected_calls


@pytest.mark.parametrize("scope", ["", "target-drift", "missing-hostvars"])
def test_destination_key_map_matches_actual_inventory(launcher, scope):
    keys = {host: f"/synthetic/{host}" for host in HOSTS}
    controller = {**CI_CONTROLLER_VARS, "platform_ci_ssh_private_key_files": keys,
                  "platform_ci_ssh_private_key_files_by_target": {host: {"22": path} for host, path in keys.items()},
                  "ansible_ssh_private_key_file": TARGET_EXPRESSION}
    result, calls = launcher(controller=controller, scope=scope)
    if scope:
        result.assert_failure()
        assert len(calls) == 1
    else:
        result.assert_success()


@pytest.mark.parametrize("mode", ["prepare-plan", "prepare-apply"])
def test_prepare_fixed_calls_and_successful_complete_evidence(repo_root, launcher, mode):
    result, calls = launcher(mode, tamper=True, env={"CI_JOB_MANUAL": str(mode == "prepare-apply").lower()})
    result.assert_success()
    assert "Overall: PASS" in result.stdout
    assert "N/A" not in result.stdout
    inventory = calls[0][2]
    common = calls[0][-2:]
    snapshot = Path(common[1][1:])
    assert snapshot != Path(inventory).with_name("vars.json")
    assert not snapshot.exists()
    plan = ["ansible-playbook", "-i", inventory,
            str(repo_root / "playbooks/rke2-ingress-none-prepare-plan.yml"), "--limit", "rke2_cluster"]
    apply = ["ansible-playbook", "-i", inventory,
             str(repo_root / "playbooks/rke2-ingress-none-prepare-apply.yml"), "--limit", "rke2_cluster"]
    expected = [
        ["ansible-inventory", "-i", inventory, "--list", *common],
        ["ansible", "-i", inventory, "rke2_cluster", "-m", "ansible.builtin.ping", *common],
        [*plan, "--check", *common],
    ]
    phases = ["inventory", "connectivity", "ingress-none-prepare-report"]
    if mode == "prepare-apply":
        expected += [
            [*apply, *common],
            [*apply, *common],
            [*plan, "--check", "--extra-vars", "rke2_ingress_none_prepare_require_ready=true", *common],
        ]
        phases += ["ingress-none-prepare-apply", "ingress-none-prepare-second-apply", "ingress-none-prepare-postcheck"]
    assert calls == expected
    for host in HOSTS:
        rows = [line.split() for line in result.stdout.splitlines() if line.startswith(host + " ")]
        assert [row[2] for row in rows] == phases
        assert all(row[3:] == ["PASS", str(int(row[2] == "ingress-none-prepare-apply")), "0", "0", "PASS"]
                   for row in rows)


def test_prepare_rejects_non_gitlab_and_nonmanual_apply_before_inventory(launcher):
    for mode, environment in [
        (mode, {flag: ""}) for mode in ("prepare-plan", "prepare-apply") for flag in ("CI", "GITLAB_CI")
    ] + [("prepare-apply", {"CI_JOB_MANUAL": "false"})]:
        result, calls = launcher(mode, env=environment)
        result.assert_failure()
        assert calls == [], (mode, environment)
        message = ("requires a manual CI action" if "CI_JOB_MANUAL" in environment
                   else "require the GitLab CI lane")
        assert message in result.stderr


def test_prepare_rejects_non_transport_vars_before_inventory(launcher):
    for mode in ("prepare-plan", "prepare-apply"):
        result, calls = launcher(mode, controller={"rke2_ingress_none_prepare_require_ready": True})
        result.assert_failure()
        assert calls == [], mode
        assert "controller-vars must be transport-only JSON" in result.stderr


def test_prepare_failed_or_incomplete_phase_stops_following_commands(launcher):
    cases = [
        ("prepare-plan", "ingress-none-prepare-report", "changed", 3),
        ("prepare-plan", "ingress-none-prepare-report", "missing", 3),
        ("prepare-apply", "connectivity", "missing", 2),
        ("prepare-apply", "ingress-none-prepare-report", "changed", 3),
        ("prepare-apply", "ingress-none-prepare-report", "missing", 3),
        ("prepare-apply", "ingress-none-prepare-apply", "missing", 4),
        ("prepare-apply", "ingress-none-prepare-second-apply", "changed", 5),
        ("prepare-apply", "ingress-none-prepare-second-apply", "missing", 5),
        ("prepare-apply", "ingress-none-prepare-postcheck", "changed", 6),
        ("prepare-apply", "ingress-none-prepare-postcheck", "missing", 6),
    ]
    for mode, phase, fault, count in cases:
        result, calls = launcher(mode, phase=phase, fault=fault)
        result.assert_failure()
        assert len(calls) == count, (mode, phase, fault)
        assert "Overall: FAIL" in result.stdout
        assert not Path(calls[0][-1][1:]).exists()
