"""Real fixed launcher, summary and callback; only Ansible process I/O is doubled."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from test_storage_apply import CI_CONTROLLER_VARS
from test_storage_check import summary  # noqa: F401


MODES = ("plan", "apply", "rollback-plan", "rollback")
HOSTS = ["server1", "server2", "server3", "agent1", "agent2", "agent3"]
NODE = "server2"
TARGET_EXPRESSION = (
    "{{ platform_ci_ssh_private_key_files_by_target[ansible_host | default(inventory_hostname)]"
    "[ansible_port | default(22, true) | string] }}"
)
RAW_RESULT = "raw-result-and-credential-sentinel"


def cohort():
    return {
        "rke2_cluster": {"children": ["rke2_servers", "rke2_agents"]},
        "rke2_servers": {"hosts": HOSTS[:3]},
        "rke2_agents": {"hosts": HOSTS[3:]},
        "_meta": {"hostvars": {
            host: {"ansible_host": f"192.0.2.{index}", "ansible_port": 2200 + index,
                   "private_value": RAW_RESULT}
            for index, host in enumerate(HOSTS, 1)
        }},
    }


def transport():
    keys = {host: f"/synthetic/not-staged/{host}" for host in HOSTS}
    return {
        **CI_CONTROLLER_VARS,
        "platform_ci_ssh_private_key_files": keys,
        "platform_ci_ssh_private_key_files_by_target": {
            f"192.0.2.{index}": {str(2200 + index): keys[host]}
            for index, host in enumerate(HOSTS, 1)
        },
        "ansible_ssh_private_key_file": TARGET_EXPRESSION,
    }


@pytest.fixture
def launcher(repo_root, isolated_test_dir, command_runner):
    root = isolated_test_dir
    binary = root / "bin"
    binary.mkdir()
    stub = '''#!/usr/bin/env python3
import importlib.util, json, os, pathlib, signal, sys
from types import SimpleNamespace

name = pathlib.Path(sys.argv[0]).name
phase = os.environ['PLATFORM_CONFIG_OPERATION_PHASE']
fault = os.environ.get('FAULT', '') if phase == os.environ.get('FAULT_PHASE') else ''
values = [sys.argv[index + 1] for index, arg in enumerate(sys.argv[:-1]) if arg == '--extra-vars']
snapshot = next(pathlib.Path(value[1:]) for value in values if value.startswith('@'))
with open(os.environ['CALL_LOG'], 'a') as out:
    out.write(json.dumps(dict(argv=[name, *sys.argv[1:]], phase=phase,
        transport=json.loads(snapshot.read_text()), mode=snapshot.stat().st_mode & 0o777,
        play_vars=[json.loads(value) for value in values if not value.startswith('@')])) + '\\n')
if fault == 'interrupt':
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    os.kill(os.getppid(), signal.SIGTERM)
    signal.pause()
if name == 'ansible-inventory':
    print(pathlib.Path(os.environ['INVENTORY']).read_text())
    if os.environ.get('TAMPER') == 'true':
        pathlib.Path(os.environ['ORIGINAL']).write_text('{"rke2_calico_mtu_node":"agent3"}')
    raise SystemExit(7 if fault == 'exit' else 0)
assert name == 'ansible-playbook', 'unexpected connectivity probe'
spec = importlib.util.spec_from_file_location('operation_callback', os.environ['CALLBACK_SOURCE'])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
callback = module.CallbackModule()
variables = next(json.loads(value) for value in values if not value.startswith('@'))
node = variables['rke2_calico_mtu_node']
hosts = ['server1', 'server2', 'server3', 'agent1', 'agent2', 'agent3']
if fault == 'missing': hosts.pop()
if fault == 'extra': hosts.append('unrelated')
counts = {}
for host in hosts:
    changed = int(host == node and phase in ('calico-mtu-canary-apply', 'calico-mtu-canary-rollback'))
    counts[host] = dict(ok=1, changed=changed, failures=0, unreachable=0, skipped=0, rescued=0, ignored=0)
    if host == 'agent3' and fault in counts[host]:
        counts[host][fault] = 0 if fault == 'ok' else 1
    if fault == 'changed-node' and host == node:
        counts[host]['changed'] = 1
    result = SimpleNamespace(
        _host=SimpleNamespace(get_name=lambda host=host: host),
        _task=SimpleNamespace(get_name=lambda: 'Guarded Calico MTU canary', action='synthetic'),
        _result=dict(changed=bool(counts[host]['changed']), password=os.environ['RAW_RESULT'],
                     stdout=os.environ['RAW_RESULT'], diff=os.environ['RAW_RESULT']))
    callback.v2_runner_on_ok(result)
stats = SimpleNamespace(processed=hosts, summarize=lambda host: counts[host])
if fault != 'no-recap': callback.v2_playbook_on_stats(stats)
if fault == 'duplicate': callback.v2_playbook_on_stats(stats)
raise SystemExit(7 if fault == 'exit' else 0)
'''
    for name in ("ansible-inventory", "ansible", "ansible-playbook"):
        script = binary / name
        script.write_text(stub)
        script.chmod(0o755)
    invocation = 0

    def run(mode="apply", *, data=None, controller=None, node=NODE, extra=(), env=None,
            phase="", fault="", tamper=False, arguments=None, path_fault=None, operation=None):
        nonlocal invocation
        invocation += 1
        work = root / f"run-{invocation}"
        work.mkdir(mode=0o700)
        inv, variables, log = (work / name for name in ("inventory.json", "vars.json", "calls.jsonl"))
        inv.write_text(json.dumps(cohort() if data is None else data))
        content = transport() if controller is None else controller
        variables.write_text(content if isinstance(content, str) else json.dumps(content))
        variables.chmod(0o600)
        # Quotes, whitespace, backslashes and shell substitutions must stay literal JSON data.
        paths = {field: work / (field + ' "quoted" \\ $(false); &.json') for field in ("plan", "completion")}
        inputs = {"plan"} if mode in ("apply", "rollback") else set()
        if mode in ("rollback-plan", "rollback"):
            inputs.add("completion")
        for field in inputs:
            paths[field].write_text('{"private":"retained-input"}')
            paths[field].chmod(0o600)
        fields = ["plan"] if mode == "plan" else ["plan", "completion"]
        if path_fault:
            field, issue = path_fault
            path = paths[field]
            if issue == "missing":
                fields.remove(field)
            elif issue == "relative":
                paths[field] = Path("relative.json")
            elif issue == "absent":
                path.unlink()
            elif issue == "exists":
                path.write_text("retained-output")
            elif issue == "public":
                path.chmod(0o644)
            elif issue in ("symlink", "directory"):
                path.unlink(missing_ok=True)
                if issue == "symlink":
                    path.symlink_to(work / "missing-target")
                else:
                    path.mkdir()
            else:
                raise AssertionError(issue)
        route_args = [] if node is None else ["--node", node]
        for field in fields:
            route_args.extend(["--" + field, str(paths[field])])
        result = command_runner.run([
            repo_root / "scripts/platform-config-operation", operation or "rke2-calico-mtu-canary-" + mode,
            "--inventory", inv, "--controller-vars", variables,
            *(route_args if arguments is None else arguments), *extra,
        ], environment={
            "PATH": f"{binary}:{os.environ['PATH']}", "CALL_LOG": str(log), "INVENTORY": str(inv),
            "ORIGINAL": str(variables), "TAMPER": str(tamper).lower(), "FAULT_PHASE": phase, "FAULT": fault,
            "CALLBACK_SOURCE": str(repo_root / "plugins/callback/platform_config_operation_summary.py"),
            "RAW_RESULT": RAW_RESULT, "CI": "true", "GITLAB_CI": "true", "CI_JOB_MANUAL": "true",
            **(env or {}),
        }, timeout=15)
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, calls

    return run


@pytest.mark.parametrize("mode", MODES)
def test_fixed_calls_snapshot_json_paths_and_complete_six_host_summary(repo_root, launcher, mode):
    result, calls = launcher(mode, tamper=True, env={"CI_JOB_MANUAL": str(mode in ("apply", "rollback")).lower()})
    result.assert_success()
    assert "Overall: PASS" in result.stdout
    assert f"Canary node: {NODE}" in result.stdout
    assert "N/A" not in result.stdout
    assert len(calls) == 2
    assert [call["phase"] for call in calls] == ["inventory", "calico-mtu-canary-" + mode]
    inventory = calls[0]["argv"][2]
    common = calls[0]["argv"][-2:]
    assert common[0] == "--extra-vars"
    snapshot = Path(common[1][1:])
    assert snapshot != Path(inventory).with_name("vars.json")
    assert not snapshot.parent.exists()
    assert all(call["transport"] == transport() and call["mode"] == 0o600 for call in calls)
    assert calls[0]["argv"] == ["ansible-inventory", "-i", inventory, "--list", *common]
    play = calls[1]["argv"]
    check = ["--check"] if mode.endswith("plan") else []
    assert play == [
        "ansible-playbook", "-i", inventory,
        str(repo_root / f"playbooks/rke2-calico-mtu-canary-{mode}.yml"), "--limit", "rke2_cluster",
        *check, "--extra-vars", play[-3], *common,
    ]
    assert calls[0]["play_vars"] == []
    expected = {"rke2_calico_mtu_node": NODE}
    for field in ("plan", "completion"):
        expected[f"rke2_calico_mtu_{field}_path"] = (
            "" if field == "completion" and mode == "plan"
            else str(Path(inventory).parent / (field + ' "quoted" \\ $(false); &.json'))
        )
    assert calls[1]["play_vars"] == [expected]
    for host in HOSTS:
        rows = [line.split() for line in result.stdout.splitlines() if line.startswith(host + " ")]
        assert [row[2] for row in rows] == ["inventory", "calico-mtu-canary-" + mode]
        assert all(row[3] == row[-1] == "PASS" for row in rows)
        assert rows[-1][4] == str(int(host == NODE and mode in ("apply", "rollback")))
    for private in (RAW_RESULT, "192.0.2.", "/synthetic/", expected["rke2_calico_mtu_plan_path"], "retained-input"):
        assert private not in result.stdout + result.stderr


@pytest.mark.parametrize("mode", MODES)
def test_native_ci_flags_and_manual_action_required_before_inventory(launcher, mode):
    flags = ["CI", "GITLAB_CI"]
    if mode in ("apply", "rollback"):
        flags.append("CI_JOB_MANUAL")
    for flag in flags:
        for value in ("", "false", "True", "1"):
            result, calls = launcher(mode, env={flag: value})
            assert result.returncode == 2
            assert calls == [], (mode, flag, value)
            assert "Overall: FAIL" in result.stdout


def test_only_one_literal_node_and_fixed_arguments_are_accepted(launcher):
    for node in (None, "", "all", "ungrouped", "server*", "server1,server2", "server1:server2", "!agent1", "$(false)"):
        result, calls = launcher(node=node)
        assert result.returncode == 2
        assert calls == [], node
    for extra in (
        ["--node", NODE], ["--plan", "/duplicate"], ["--completion", "/duplicate"],
        ["--check"], ["--diff"], ["--limit", "rke2_cluster"], ["--playbook", "other.yml"],
        ["--extra-vars", "rke2_calico_mtu_node=agent1"], ["--action", "rollback"],
        ["--tags", "canary"], ["--retry"], ["--"],
    ):
        result, calls = launcher(extra=extra)
        assert result.returncode == 2
        assert calls == [], extra


@pytest.mark.parametrize("mode", MODES)
def test_artifact_inputs_and_outputs_have_route_specific_bounds(launcher, mode):
    inputs = {"plan"} if mode in ("apply", "rollback") else set()
    if mode in ("rollback-plan", "rollback"):
        inputs.add("completion")
    for field in (["plan"] if mode == "plan" else ["plan", "completion"]):
        faults = ["missing", "relative", "symlink", "directory"]
        faults.extend(["absent", "public"] if field in inputs else ["exists"])
        for fault in faults:
            result, calls = launcher(mode, path_fault=(field, fault))
            assert result.returncode == 2
            assert calls == [], (mode, field, fault)
            assert "retained-input" not in result.stdout + result.stderr


def test_completion_is_forbidden_on_plan_and_unrelated_routes(launcher, isolated_test_dir):
    for operation in ("rke2-calico-mtu-canary-plan", "rke2-ingress-none-plan", "storage-check", "openbao-haproxy-plan"):
        arguments = None if operation == "rke2-calico-mtu-canary-plan" else (
            ["--node", NODE] if operation == "storage-check" else []
        )
        result, calls = launcher("plan", operation=operation,
                                 arguments=arguments, extra=["--completion", "/unused/completion.json"])
        assert result.returncode == 2
        assert calls == [], operation
        assert "--completion" in result.stderr
    same = isolated_test_dir / "same.json"
    same.write_text("{}")
    same.chmod(0o600)
    result, calls = launcher("rollback", arguments=[
        "--node", NODE, "--plan", str(same), "--completion", str(same),
    ])
    assert result.returncode == 2
    assert not calls
    assert "paths must differ" in result.stderr
    result, calls = launcher(path_fault=("completion", "missing"),
                             env={"PLATFORM_CONFIG_CALICO_MTU_COMPLETION": str(same)})
    assert result.returncode == 2
    assert not calls


@pytest.mark.parametrize("mode", MODES)
def test_untrusted_controller_fields_fail_before_inventory_without_leaking(launcher, mode):
    result, calls = launcher(mode, controller={"rke2_calico_mtu_node": RAW_RESULT})
    assert result.returncode == 2
    assert calls == []
    assert "transport-only JSON" in result.stderr
    assert RAW_RESULT not in result.stdout + result.stderr


def test_transport_schema_matrix_through_real_validator(summary, isolated_test_dir):
    path = isolated_test_dir / "vars.json"
    for content in (
        "null", "[]", "{", "ansible_host: localhost", '{"ansible_ssh_args":"one","ansible_ssh_args":"two"}',
        {"ansible_connection": "local"}, {"ansible_become": False}, {"ansible_host": "192.0.2.1"},
        {"ansible_password": RAW_RESULT}, {"rke2_calico_mtu_plan_path": "/override"},
        {"rke2_calico_mtu_completion_path": "/override"}, {"rke2_calico_mtu_action": "apply"},
        {"platform_ci_ssh_private_key_files": {}}, {"ansible_ssh_args": "{{ injected }}"},
        {**transport(), "ansible_ssh_private_key_file": CI_CONTROLLER_VARS["ansible_ssh_private_key_file"]},
        {**transport(), "platform_ci_ssh_private_key_files_by_target": {}},
    ):
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        path.chmod(0o600)
        with pytest.raises(summary.SummaryError):
            summary.transport_controller_vars(path)


def select_hosts(summary, root, data, values, *, node: str | None = NODE, mode="apply"):
    root.chmod(0o700)
    inv, variables, events = (root / name for name in ("inventory.json", "vars.json", "events.jsonl"))
    for path, content in ((inv, json.dumps(data)), (variables, json.dumps(values)), (events, "")):
        path.write_text(content)
        path.chmod(0o600)
    summary.command_hosts(SimpleNamespace(
        operation="rke2-calico-mtu-canary-" + mode, inventory=inv, controller_vars=variables, output=events, node=node,
    ))
    return [json.loads(line) for line in events.read_text().splitlines()]


def test_complete_cohort_and_selected_server_matrix(summary, isolated_test_dir):
    for fault in ("", "empty", "no-server", "no-role", "dual-role", "outside", "collision", "pattern", "ip",
                  "cycle", "agent-node", "group-node", "unknown-node", "missing-node"):
        data = cohort()
        node = NODE
        if fault == "empty": data["rke2_cluster"] = {}
        if fault == "no-server": data["rke2_servers"]["hosts"] = []
        if fault == "no-role": data["rke2_cluster"]["hosts"] = ["unassigned"]
        if fault == "dual-role": data["rke2_agents"]["hosts"] = [*HOSTS[3:], NODE]
        if fault == "outside": data["rke2_cluster"] = {"hosts": HOSTS[:-1]}
        if fault == "collision": data[NODE] = {"hosts": [HOSTS[0]]}
        if fault in ("pattern", "ip"):
            data["rke2_servers"]["hosts"] = [*HOSTS[:3], "server*" if fault == "pattern" else "192.0.2.99"]
        if fault == "cycle": data["rke2_cluster"]["children"].append("rke2_cluster")
        if fault == "agent-node": node = HOSTS[-1]
        if fault == "group-node": node = "rke2_servers"
        if fault == "unknown-node": node = "unknown"
        if fault == "missing-node": node = None
        if fault:
            with pytest.raises(summary.SummaryError):
                select_hosts(summary, isolated_test_dir, data, {}, node=node)
            assert (isolated_test_dir / "events.jsonl").read_text() == ""
        else:
            records = select_hosts(summary, isolated_test_dir, data, {}, node=node)
            assert records == [
                *[dict(schema=1, kind="host", host=host, role="server" if host in HOSTS[:3] else "agent")
                  for host in sorted(HOSTS)],
                dict(schema=1, kind="calico-mtu-node", node=NODE),
            ]


def test_full_cohort_key_coverage_and_destination_pair_matrix(summary, isolated_test_dir):
    for fault in ("", "hostname-only", "missing-selected", "missing-unselected", "wrong-port", "string-port",
                  "bool-port", "wrong-target", "swapped-keys", "missing-meta", "missing-hostvars"):
        data, values = cohort(), transport()
        keys = values["platform_ci_ssh_private_key_files"]
        targets = values["platform_ci_ssh_private_key_files_by_target"]
        if fault == "hostname-only":
            del values["platform_ci_ssh_private_key_files_by_target"]
            values["ansible_ssh_private_key_file"] = CI_CONTROLLER_VARS["ansible_ssh_private_key_file"]
        if fault in ("missing-selected", "missing-unselected"):
            host = NODE if fault == "missing-selected" else HOSTS[-1]
            del keys[host]
            del targets[data["_meta"]["hostvars"][host]["ansible_host"]]
        if fault == "wrong-port": data["_meta"]["hostvars"][HOSTS[-1]]["ansible_port"] = 22
        if fault == "string-port": data["_meta"]["hostvars"][HOSTS[-1]]["ansible_port"] = "2206"
        if fault == "bool-port": data["_meta"]["hostvars"][HOSTS[-1]]["ansible_port"] = True
        if fault == "wrong-target": data["_meta"]["hostvars"][HOSTS[-1]]["ansible_host"] = "192.0.2.99"
        if fault == "swapped-keys":
            targets["192.0.2.1"]["2201"], targets["192.0.2.6"]["2206"] = keys[HOSTS[-1]], keys[HOSTS[0]]
        if fault == "missing-meta": del data["_meta"]
        if fault == "missing-hostvars": del data["_meta"]["hostvars"][HOSTS[-1]]
        if fault not in ("", "hostname-only"):
            with pytest.raises(summary.SummaryError):
                select_hosts(summary, isolated_test_dir, data, values)
            assert (isolated_test_dir / "events.jsonl").read_text() == ""
        else:
            records = select_hosts(summary, isolated_test_dir, data, values)
            assert len(records) == len(HOSTS) + 1
            assert all(not Path(path).exists() for path in keys.values())


@pytest.mark.parametrize("mode", MODES)
def test_inventory_gate_blocks_incoherent_scope_or_incomplete_keys(launcher, mode):
    for fault in ("agent-node", "empty", "missing-unselected-key", "wrong-unselected-target"):
        data, values = cohort(), transport()
        if fault == "empty": data["rke2_cluster"] = {}
        if fault == "missing-unselected-key":
            del values["platform_ci_ssh_private_key_files"][HOSTS[-1]]
            del values["platform_ci_ssh_private_key_files_by_target"]["192.0.2.6"]
        if fault == "wrong-unselected-target": data["_meta"]["hostvars"][HOSTS[-1]]["ansible_port"] = 22
        result, calls = launcher(mode, data=data, controller=values, node=HOSTS[-1] if fault == "agent-node" else NODE)
        assert result.returncode == 2
        assert [call["phase"] for call in calls] == ["inventory"]
        assert "Overall: FAIL" in result.stdout
        assert RAW_RESULT not in result.stdout + result.stderr


@pytest.mark.parametrize("mode,fault", [
    *[("apply", fault) for fault in ("missing", "extra", "duplicate", "no-recap", "failures", "unreachable",
                                     "rescued", "ignored", "ok", "changed")],
    ("rollback", "changed"), ("plan", "changed-node"), ("rollback-plan", "changed-node"),
])
def test_incomplete_or_unsafe_callback_evidence_fails_without_replay(launcher, mode, fault):
    result, calls = launcher(mode, phase="calico-mtu-canary-" + mode, fault=fault)
    assert result.returncode == 2
    assert len(calls) == 2
    assert "Overall: FAIL" in result.stdout
    assert RAW_RESULT not in result.stdout + result.stderr
    assert not Path(calls[0]["argv"][-1][1:]).parent.exists()


@pytest.mark.parametrize("mode,phase", [("apply", "inventory"), ("apply", "calico-mtu-canary-apply"),
                                       ("rollback", "calico-mtu-canary-rollback")])
@pytest.mark.parametrize("fault,status", [("exit", 7), ("interrupt", 143)])
def test_nonzero_and_interruption_stop_without_retries_or_artifact_cleanup(launcher, mode, phase, fault, status):
    result, calls = launcher(mode, phase=phase, fault=fault)
    assert result.returncode == status
    assert len(calls) == (1 if phase == "inventory" else 2)
    assert "Overall: FAIL" in result.stdout
    assert not Path(calls[0]["argv"][-1][1:]).parent.exists()
    work = Path(calls[0]["argv"][2]).parent
    inputs = ["plan"] if mode == "apply" else ["plan", "completion"]
    for field in inputs:
        path = work / (field + ' "quoted" \\ $(false); &.json')
        assert path.read_text() == '{"private":"retained-input"}'


def evidence(mode):
    phase = "calico-mtu-canary-" + mode
    records: list[dict[str, Any]] = [dict(schema=1, kind="operation", operation="rke2-" + phase, phases=["inventory", phase])]
    records.extend(dict(schema=1, kind="host", host=host, role="server" if host in HOSTS[:3] else "agent") for host in HOSTS)
    records.append(dict(schema=1, kind="calico-mtu-node", node=NODE))
    for current in ("inventory", phase):
        records.append(dict(schema=1, kind="phase", phase=current, state="started"))
        if current != "inventory":
            records.extend(dict(schema=1, kind="recap", phase=current, host=host, counters=dict(
                ok=1, changed=int(host == NODE and mode in ("apply", "rollback")), failures=0,
                unreachable=0, skipped=0, rescued=0, ignored=0,
            )) for host in HOSTS)
        records.append(dict(schema=1, kind="phase", phase=current, state="completed", status=0))
    return records


@pytest.mark.parametrize("mode", MODES)
def test_summary_rejects_missing_duplicate_unknown_or_contradictory_evidence(summary, isolated_test_dir, capsys, mode):
    path = isolated_test_dir / "events.jsonl"
    for fault in ("", "missing", "duplicate", "unknown-host", "unknown-phase", "bad-counter", "missing-counter",
                  "ignored", "rescued", "failures", "unreachable", "ok", "changed-agent", "changed-server",
                  "missing-node", "duplicate-node", "agent-node", "unknown-node", "duplicate-host", "empty-hosts",
                  "incomplete-phase", "duplicate-phase", "callback-error", "task-change", "task-failure",
                  "task-unreachable", "task-unknown-host", "inventory-recap"):
        records = evidence(mode)
        phase = "calico-mtu-canary-" + mode
        recap = next(record for record in records if record["kind"] == "recap" and record["host"] == HOSTS[-1])
        selection = next(record for record in records if record["kind"] == "calico-mtu-node")
        if fault == "missing": records.remove(recap)
        if fault == "duplicate": records.append(recap.copy())
        if fault == "unknown-host": recap["host"] = "unknown"
        if fault == "unknown-phase": recap["phase"] = "unknown"
        if fault == "bad-counter": recap["counters"]["changed"] = False
        if fault == "missing-counter": del recap["counters"]["rescued"]
        if fault in ("ignored", "rescued", "failures", "unreachable", "ok"):
            recap["counters"][fault] = 0 if fault == "ok" else 1
        if fault in ("changed-agent", "changed-server"):
            host = HOSTS[-1] if fault == "changed-agent" else HOSTS[0]
            next(record for record in records if record["kind"] == "recap" and record["host"] == host)["counters"]["changed"] = 1
        if fault == "missing-node": records.remove(selection)
        if fault == "duplicate-node": records.append(selection.copy())
        if fault == "agent-node": selection["node"] = HOSTS[-1]
        if fault == "unknown-node": selection["node"] = "unknown"
        if fault == "duplicate-host": records.append(records[1].copy())
        if fault == "empty-hosts": records = [record for record in records if record["kind"] != "host"]
        if fault == "incomplete-phase": records.pop()
        if fault == "duplicate-phase": records.append(records[-1].copy())
        if fault == "callback-error": records.append(dict(schema=1, kind="error", phase=phase))
        if fault.startswith("task-"):
            records.append(dict(schema=1, kind="task", phase=phase, task="Sanitized task",
                                host="unknown" if fault == "task-unknown-host" else HOSTS[-1],
                                outcome={"task-failure": "failed", "task-unreachable": "unreachable"}.get(fault, "changed")))
        if fault == "inventory-recap": recap["phase"] = "inventory"
        path.write_text("".join(json.dumps(record) + "\n" for record in records))
        path.chmod(0o600)
        try:
            status = summary.command_render(SimpleNamespace(input=path, status=0))
        except summary.SummaryError:
            status = 2
        output = capsys.readouterr()
        assert status == (2 if fault else 0), (mode, fault)
        assert RAW_RESULT not in output.out + output.err
