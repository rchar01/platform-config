"""CI-only Cilium preflight: fixed invocation and complete zero-change evidence."""
import json
from pathlib import Path

from test_rke2_calico_mtu_operations import HOSTS, TARGET_EXPRESSION, cohort
from test_rke2_deployment_runner_operations import run_launcher
from test_storage_apply import CI_CONTROLLER_VARS


ROUTE = "rke2-cilium-migration-preflight"
PHASE = "cilium-migration-preflight"
CI = {"CI": "true", "GITLAB_CI": "true"}


def ci_transport(home, hostvars):
    ssh = Path(home) / ".ssh"
    keys = {host: str(ssh / f"identity-{i}") for i, host in enumerate(sorted(hostvars))}
    targets = {}
    for host, values in hostvars.items():
        targets.setdefault(values.get("ansible_host", host), {})[str(values.get("ansible_port", 22))] = keys[host]
    return {
        **CI_CONTROLLER_VARS,
        "ansible_ssh_executable": str(ssh / "job-ssh"),
        "ansible_ssh_args": CI_CONTROLLER_VARS["ansible_ssh_args"].replace("/synthetic/known_hosts", str(ssh / "known_hosts"))
        + " -o ControlMaster=auto -o ControlPersist=60s -o ControlPath=none",
        "ansible_ssh_private_key_file": TARGET_EXPRESSION,
        "platform_ci_ssh_private_key_files": keys,
        "platform_ci_ssh_private_key_files_by_target": targets,
    }


STUB = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
with open(os.environ["PLATFORM_CONFIG_OPERATION_LOG"], "a") as out:
    out.write(json.dumps([name, *sys.argv[1:]]) + "\n")
original = Path(sys.argv[2]).parent / "controller.json"
snapshot = Path(sys.argv[-1][1:])
assert snapshot != original and snapshot.stat().st_mode & 0o777 == 0o600
assert json.loads(snapshot.read_bytes()) == json.loads(os.environ["TRANSPORT"])
data = json.loads(os.environ["INVENTORY"])
if os.environ.get("PRIVATE_DIAGNOSTICS"):
    print("synthetic-private-diagnostic 192.0.2.219", file=sys.stderr)
    if name == "ansible":
        print("synthetic-private-diagnostic 192.0.2.219")
if name == "ansible-inventory":
    original.write_text('{"rke2_cni":"cilium"}')
    print(json.dumps(data))
    sys.exit(0)
assert name in {"ansible", "ansible-playbook"}
hosts = sorted(data["_meta"]["hostvars"])
phase = os.environ["PLATFORM_CONFIG_OPERATION_PHASE"]
fault = os.environ["FAULT"] if phase == os.environ["FAULT_PHASE"] else ""
with open(os.environ["PLATFORM_CONFIG_OPERATION_SUMMARY_PATH"], "a") as out:
    def emit(kind, host, **values):
        out.write(json.dumps(dict(schema=1, kind=kind, phase=phase, host=host, **values)) + "\n")
    for host in hosts:
        issue = fault if host == hosts[-1] else ""
        if phase in ("cilium-migration-preflight", "calico-policy-check", "cilium-migration-qualify") and issue != "no-assessment":
            emit("cilium-observed", host)
        if issue == "duplicate":
            emit("cilium-observed", host)
        if issue == "extra":
            emit("cilium-observed", "foreign")
        counts = dict(ok=1, changed=0, failures=0, unreachable=0, skipped=0, rescued=0, ignored=0)
        if issue in counts:
            counts[issue] = int(issue != "ok")
        if issue != "no-recap":
            emit("recap", host, counters=counts)
sys.exit(7 if fault == "exit" else 0)
'''


def test_launcher_contract_and_evidence(repo_root, isolated_test_dir, command_runner):
    inventory = cohort()
    transport = ci_transport(command_runner.environment["HOME"], inventory["_meta"]["hostvars"])
    cases = [(ROUTE, PHASE, fault) for fault in ("", "no-assessment", "no-recap", "ok", "changed", "unreachable",
                                                  "ignored", "rescued", "failures", "duplicate", "extra", "exit")]
    cases += [(ROUTE, "connectivity", fault) for fault in ("no-recap", "ok", "changed", "unreachable", "exit")]
    policy_check = "rke2-calico-policy-check"
    cases += [(policy_check, "calico-policy-check", "no-assessment"), (policy_check, "connectivity", "unreachable")]
    qualify = "rke2-cilium-migration-qualify"
    cases += [(qualify, "cilium-migration-qualify", issue) for issue in ("", "no-assessment", "changed", "ignored", "duplicate")]
    cases.append((qualify, "connectivity", "unreachable"))
    for index, (route, phase, fault) in enumerate(cases):
        root = isolated_test_dir / str(index)
        root.mkdir()
        result, calls = run_launcher(repo_root, root, command_runner, route, fake=STUB, values=transport,
            environment=CI | {"INVENTORY": json.dumps(inventory), "TRANSPORT": json.dumps(transport),
                              "FAULT": fault, "FAULT_PHASE": phase, "PRIVATE_DIAGNOSTICS": "1" if route != ROUTE else ""})
        inv = str(root / "hosts.yml")
        common = ["--extra-vars", calls[0][-1]]
        expected = [
            ["ansible-inventory", "-i", inv, "--list", *common],
            ["ansible", "-i", inv, "rke2_cluster", "-m", "ansible.builtin.ping", *common],
            ["ansible-playbook", "-i", inv, str(repo_root / f"playbooks/{route}.yml"),
             "--limit", "rke2_cluster", "--check", *common],
        ]
        assert calls == (expected[:2] if phase == "connectivity" else expected)
        assert not Path(common[-1][1:]).exists()
        if route != ROUTE:
            assert "192.0.2.219" not in result.stdout + result.stderr
        if fault:
            result.assert_failure()
            assert "Overall: FAIL" in result.stdout and "Predecessor status: observed" not in result.stdout
            if fault == "exit":
                assert result.returncode == 7
        else:
            result.assert_success()
            assert ("Predecessor status: observed; migration_authorized: false" if route == ROUTE
                    else "Passive observations only; traffic and recovery untested; migration_authorized: false") in result.stdout
            for host in HOSTS:
                rows = [line.split() for line in result.stdout.splitlines() if line.startswith(host + " ")]
                assert [row[2] for row in rows] == ["inventory", "connectivity", phase]
                assert all(row[3:] == ["PASS", "0", "0", "0", "PASS"] for row in rows)


def test_lane_arguments_and_transport_refusals(repo_root, isolated_test_dir, command_runner):
    inventory = cohort()
    hostvars = inventory["_meta"]["hostvars"]
    home = command_runner.environment["HOME"]
    values = ci_transport(home, hostvars)
    missing_target = {k: v for k, v in values.items() if k != "platform_ci_ssh_private_key_files_by_target"}
    args_cases = [("--node", "server1"), ("--limit", "rke2_cluster"), ("--plan", "/unused"),
                  ("--completion", "/unused"), ("--extra-vars", "rke2_cni=cilium"), ("--check",), ("--diff",)]
    cases = [(CI, args, values, inventory, 0) for args in args_cases]
    cases += [(CI | {name: "false"}, (), values, inventory, 0) for name in CI]
    cases += [(CI, (), v, inventory, 0) for v in (
        {}, missing_target, values | {"ansible_ssh_private_key_file": "{{ platform_ci_ssh_private_key_files[inventory_hostname] }}"},
        values | {"rke2_cni": "cilium"}, values | {"ansible_ssh_args": "-o StrictHostKeyChecking=no"},
        values | {"ansible_ssh_executable": "/usr/bin/ssh"},
    )]
    cases += [(CI, (), values, inventory | {"rke2_agents": {"hosts": HOSTS}}, 1),
              (CI, (), ci_transport(home, dict(list(hostvars.items())[:-1])), inventory, 1),
              (CI, (), ci_transport(home, hostvars | {"foreign": {}}), inventory, 1)]
    for change in ({"ansible_port": 2222}, {"ansible_connection": "local"},
                   {"ansible_ssh_host": "other.example.test"}, {"ansible_ssh_port": 2223}):
        different = hostvars | {"agent3": hostvars["agent3"] | change}
        cases.append((CI, (), values, inventory | {"_meta": {"hostvars": different}}, 1))
    for index, (flags, args, controller, data, count) in enumerate(cases):
        root = isolated_test_dir / str(index)
        root.mkdir()
        result, calls = run_launcher(repo_root, root, command_runner, ROUTE, fake=STUB, args=args, values=controller,
            environment=flags | {"INVENTORY": json.dumps(data), "TRANSPORT": json.dumps(controller), "FAULT": ""})
        result.assert_failure()
        assert [call[0] for call in calls] == ["ansible-inventory"] * count, index
