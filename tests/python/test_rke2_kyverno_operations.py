"""Fixed CI routes: real playbooks plus focused phase/admission failures."""
import json
import os
from pathlib import Path

import pytest
import yaml

from test_rke2_deployment_runner_operations import run_launcher
from test_rke2_kyverno import kyverno_fixture
from test_rke2_operations import _operation_fake_script


PLAN = "rke2-kyverno-plan"
APPLY = "rke2-kyverno-apply"
PHASES = ("connectivity", "kyverno-check", "kyverno-apply", "kyverno-idempotence",
          "kyverno-post-check", "kyverno-smoke")
CI = {"CI": "true", "GITLAB_CI": "true", "CI_JOB_MANUAL": "true"}


def fake_inventory(data=None):
    script = _operation_fake_script()
    start = script.index("    print(json.dumps({")
    end = script.index("    raise SystemExit(0)", start)
    inventory = data if data is not None else {
        "rke2_cluster": {"hosts": ["server-a", "agent-a"]},
        "rke2_servers": {"hosts": ["server-a"]},
        "rke2_agents": {"hosts": ["agent-a"]},
        "_meta": {"hostvars": {"server-a": {"rke2_kyverno_enabled": True}}},
    }
    return script[:start] + f"    print({json.dumps(inventory)!r})\n" + script[end:]


def test_ci_launcher_real_playbooks_server_scope_and_inventory_order(
    repo_root, kyverno_fixture, namespace_root_runner,
):
    root, _ = kyverno_fixture
    inventory = root / "inventory.yml"
    data = yaml.safe_load(inventory.read_text())
    children = data["all"]["children"]
    servers = children["rke2_servers"]["hosts"]
    children["rke2_servers"]["hosts"] = {host: servers[host] for host in ("server-b", "server-a")}
    children["rke2_agents"] = {"hosts": {"agent-a": {"ansible_connection": "ssh", "ansible_host": "must-not-contact.invalid"}}}
    children["rke2_cluster"] = {"children": {"rke2_servers": {}, "rke2_agents": {}}}
    inventory.write_text(yaml.safe_dump(data, sort_keys=False))
    controller = root / "controller.json"
    controller.write_text("{}\n")
    controller.chmod(0o600)
    source = root / "manifests/kyverno.yaml"
    for operation in (PLAN, APPLY):
        result = namespace_root_runner.run([
            repo_root / "scripts/platform-config-operation", operation,
            "--inventory", inventory, "--controller-vars", controller,
        ], environment=CI | {"PATH": str(root / "bin") + ":" + os.environ["PATH"]}, timeout=180).assert_success()
        assert "Overall: PASS" in result.stdout
        assert "agent-a" not in result.stdout
        if operation == PLAN:
            assert not source.exists()
        else:
            assert source.exists()
            for phase in PHASES:
                rows = [line.split() for line in result.stdout.splitlines()
                        if len(line.split()) == 8 and line.split()[2] == phase]
                assert {row[0] for row in rows} == {"server-a", "server-b"}
                if phase in ("kyverno-idempotence", "kyverno-post-check", "kyverno-smoke"):
                    assert all(row[3:] == ["PASS", "0", "0", "0", "PASS"] for row in rows)
    calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
    assert {host for host, _ in calls} == {"server-b-kubectl"}


def test_ci_phase_failures_stop_advancement(repo_root, isolated_test_dir, command_runner):
    cases = [(phase, "MISSING") for phase in PHASES]
    cases += [("kyverno-apply", fault) for fault in ("IGNORED", "RESCUED")]
    cases += [(phase, "CHANGED") for phase in ("kyverno-idempotence", "kyverno-post-check", "kyverno-smoke")]
    for index, (phase, fault) in enumerate(cases):
        root = isolated_test_dir / str(index)
        root.mkdir()
        result, commands = run_launcher(repo_root, root, command_runner, APPLY,
            environment=CI | {f"PLATFORM_CONFIG_{fault}_PHASE": phase}, fake=fake_inventory())
        result.assert_failure()
        assert len(commands) == PHASES.index(phase) + 2, (phase, fault)
        assert "Overall: FAIL" in result.stdout


def test_ci_context_scope_and_transport_admission(repo_root, isolated_test_dir, command_runner):
    data = {
        "rke2_cluster": {"hosts": ["server-a", "agent-a"]},
        "rke2_servers": {"hosts": ["server-a"]},
        "rke2_agents": {"hosts": ["agent-a"]},
        "_meta": {"hostvars": {"server-a": {"rke2_kyverno_enabled": True}}},
    }
    cases = [({"CI": "false"}, {}, (), None, 0),
             ({"GITLAB_CI": "false"}, {}, (), None, 0),
             ({"CI_JOB_MANUAL": "false"}, {}, (), None, 0),
             ({}, {"rke2_kyverno_enabled": True}, (), None, 0),
             ({}, {}, ("--limit", "server-a"), None, 0),
             ({}, {}, ("--node", "server-a"), None, 0),
             ({}, {}, ("--plan", "/unselected"), None, 0)]
    for enabled in (None, False, "true"):
        changed = json.loads(json.dumps(data))
        changed["_meta"]["hostvars"]["server-a"]["rke2_kyverno_enabled"] = enabled
        cases.append(({}, {}, (), changed, 1))
    for group, hosts in (("rke2_servers", []), ("rke2_agents", ["server-a", "agent-a"]),
                         ("rke2_cluster", ["server-a"])):
        cases.append(({}, {}, (), data | {group: {"hosts": hosts}}, 1))
    cases.append(({}, {"platform_ci_ssh_private_key_files": {"agent-a": "/unselected"}}, (), None, 1))
    for index, (environment, values, args, inventory, count) in enumerate(cases):
        root = isolated_test_dir / str(index)
        root.mkdir()
        result, commands = run_launcher(repo_root, root, command_runner, APPLY,
            environment=CI | environment, values=values, args=args, fake=fake_inventory(inventory))
        result.assert_failure()
        assert len(commands) == count


def test_ci_fixed_plan_and_apply_commands(repo_root, isolated_test_dir, command_runner):
    for operation in (PLAN, APPLY):
        root = isolated_test_dir / operation
        root.mkdir()
        result, calls = run_launcher(repo_root, root, command_runner, operation,
            environment=CI | {"CI_JOB_MANUAL": str(operation == APPLY).lower(),
                              "PLATFORM_CONFIG_CHANGED_PHASE": "kyverno-check"}, fake=fake_inventory())
        result.assert_success()
        assert len(calls) == (3 if operation == PLAN else 7)
        assert calls[1][3:6] == ["rke2_servers", "-m", "ansible.builtin.ping"]
        assert all(call[-2:] == calls[0][-2:] for call in calls)
        assert calls[0][-1] != "@" + str(root / "controller.json")
        assert not Path(calls[0][-1][1:]).exists()
        assert ["--check" in call for call in calls[2:]] == ([True] if operation == PLAN else [True, False, False, True, False])
        for call in calls[2:]:
            name = "smoke-kyverno.yml" if operation == APPLY and call is calls[-1] else "kyverno.yml"
            assert call[3:6] == [str(repo_root / "playbooks" / name), "--limit", "rke2_servers"]
