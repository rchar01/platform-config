"""Fixed full-cluster kube-bench routes and failure-safe report collection."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_storage_apply import CI_CONTROLLER_VARS
from test_storage_check import summary  # noqa: F401


PLAN = "rke2-kube-bench-prepare-plan"
PREPARE = "rke2-kube-bench-prepare"
ASSESS = "rke2-kube-bench-assess"
HOSTS = ["server-a", "server-b", "agent-a", "agent-b"]
PHASES = {
    PLAN: ["inventory", "connectivity", "kube-bench-prepare-check"],
    PREPARE: ["inventory", "connectivity", "kube-bench-prepare-check", "kube-bench-prepare",
              "kube-bench-prepare-idempotence", "kube-bench-prepare-post-check"],
    ASSESS: ["inventory", "connectivity", "kube-bench-assess"],
}


def cohort():
    return {
        "rke2_cluster": {"children": ["rke2_servers", "rke2_agents"]},
        "rke2_servers": {"hosts": HOSTS[:2]},
        "rke2_agents": {"hosts": HOSTS[2:]},
        "unrelated": {"hosts": ["foreign"]},
    }


def transport():
    return {**CI_CONTROLLER_VARS,
            "platform_ci_ssh_private_key_files": {host: f"/synthetic/{host}" for host in HOSTS}}


def read_records(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture
def launcher(repo_root, isolated_test_dir, command_runner):
    root = isolated_test_dir
    root.chmod(0o700)
    sandbox = root / "sandbox"
    scripts = sandbox / "scripts"
    scripts.mkdir(parents=True)
    for name in ("platform-config-operation", "platform-config-operation-summary"):
        shutil.copy2(repo_root / "scripts" / name, scripts / name)
    shutil.copy2(repo_root / "ansible.cfg", sandbox / "ansible.cfg")
    (sandbox / "plugins").symlink_to(repo_root / "plugins", target_is_directory=True)
    binary = root / "bin"
    binary.mkdir()
    inv, variables, log = (root / name for name in ("inventory.json", "vars.json", "calls.jsonl"))
    reports = root / "reports with spaces"
    reports.mkdir(mode=0o700)
    collector = scripts / "platform-config-kube-bench-report"
    collector.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
command = sys.argv[1]
with open(os.environ["CALL_LOG"], "a") as stream:
    stream.write(json.dumps(dict(command=command, args=sys.argv[2:])) + "\\n")
if os.environ.get("REAL_COLLECTOR"):
    os.execv(os.environ["REAL_COLLECTOR"], [os.environ["REAL_COLLECTOR"], *sys.argv[1:]])
if command == "check-directory":
    assert sys.argv[2:] == ["--directory", os.environ["PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR"]]
    raise SystemExit(2 if os.environ.get("COLLECTOR_FAULT") == "check" else 0)
assert command == "summarize"
assert sys.argv[2:5] == ["--directory", os.environ["PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR"], "--events"]
events = pathlib.Path(sys.argv[5])
assert events.is_file()
payload = events.read_text()
pathlib.Path(os.environ["CAPTURED_EVENTS"]).write_text(payload)
records = [json.loads(line) for line in payload.splitlines()]
hosts = sorted(record["host"] for record in records if record["kind"] == "host")
complete_inventory = any(record.get("kind") == "phase" and record.get("phase") == "inventory"
                         and record.get("state") == "completed" and record.get("status") == 0
                         for record in records)
print("kube-bench report: nodes=" + str(len(hosts)) + " " + ", ".join(hosts))
if os.environ.get("COLLECTOR_FAULT") == "summarize":
    print("raw-result-sentinel", file=sys.stderr)
    raise SystemExit(9)
raise SystemExit(0 if complete_inventory and hosts else 2)
''')
    collector.chmod(0o755)
    code = '''#!/usr/bin/env python3
import json, os, pathlib, signal, sys
name = pathlib.Path(sys.argv[0]).name
phase = os.environ["PLATFORM_CONFIG_OPERATION_PHASE"]
controller = pathlib.Path(sys.argv[sys.argv.index("--extra-vars") + 1][1:])
with open(os.environ["CALL_LOG"], "a") as stream:
    stream.write(json.dumps(dict(command=name, phase=phase, args=sys.argv[1:],
                                controller=json.loads(controller.read_text()))) + "\\n")
if os.environ.get("NATIVE") == "1":
    executable = os.environ["REAL_" + name]
    os.execv(executable, [executable, *sys.argv[1:]])
fault = os.environ.get("FAULT", "") if phase == os.environ.get("FAULT_PHASE") else ""
if fault == "interrupt":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    os.kill(os.getppid(), signal.SIGTERM)
    signal.pause()
if name == "ansible-inventory":
    print("{}" if fault == "missing" else pathlib.Path(os.environ["INVENTORY"]).read_text())
    if os.environ.get("TAMPER") == "1":
        pathlib.Path(os.environ["ORIGINAL"]).write_text('{"rke2_kube_bench_enabled":false}')
    raise SystemExit(7 if fault == "exit" else 0)
hosts = json.loads(os.environ["HOSTS"])
if fault == "missing": hosts.pop()
if fault == "extra": hosts.append("foreign")
with open(os.environ["PLATFORM_CONFIG_OPERATION_SUMMARY_PATH"], "a") as stream:
    for host in hosts:
        counts = dict(ok=1, changed=int(phase in ("kube-bench-prepare-check", "kube-bench-prepare")),
                      failures=0, unreachable=0, skipped=0, ignored=0, rescued=0)
        if host == hosts[-1] and fault in counts:
            counts[fault] = 0 if fault == "ok" else 1
        if fault == "all-skipped": counts.update(ok=0, changed=0, skipped=1)
        record = dict(schema=1, kind="recap", phase=phase, host=host, counters=counts)
        stream.write(json.dumps(record) + "\\n")
        if fault == "duplicate": stream.write(json.dumps(record) + "\\n")
raise SystemExit(7 if fault == "exit" else 0)
'''
    for name in ("ansible-inventory", "ansible", "ansible-playbook"):
        path = binary / name
        path.write_text(code)
        path.chmod(0o755)

    def run(operation=PREPARE, *, data=None, controller=None, phase="", fault="", extra=(),
            tamper=False, ci=False, collector_fault="", report_dir=None, native=False,
            real_collector=False):
        inv.write_text(json.dumps(cohort() if data is None else data))
        values = {} if controller is None else controller
        variables.write_text(values if isinstance(values, str) else json.dumps(values))
        variables.chmod(0o600)
        environment = {
            "PATH": f"{binary}:{os.environ['PATH']}", "CALL_LOG": str(log), "INVENTORY": str(inv),
            "ORIGINAL": str(variables), "TAMPER": str(int(tamper)), "HOSTS": json.dumps(HOSTS),
            "FAULT_PHASE": phase, "FAULT": fault, "COLLECTOR_FAULT": collector_fault,
            "CI": str(ci).lower(), "GITLAB_CI": str(ci).lower(),
            "CAPTURED_EVENTS": str(root / "captured-events.jsonl"),
            "PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR": str(reports) if report_dir is None else report_dir,
        }
        if real_collector:
            real = repo_root / "scripts/platform-config-kube-bench-report"
            if not real.is_file():
                pytest.skip("report collector is supplied by the parallel implementation")
            environment["REAL_COLLECTOR"] = str(real)
        if native:
            inv.write_text(json.dumps({"all": {"children": {
                "rke2_cluster": {"children": {
                    "rke2_servers": {"hosts": {host: {} for host in HOSTS[:2]}},
                    "rke2_agents": {"hosts": {host: {} for host in HOSTS[2:]}},
                }, "vars": {"ansible_connection": "local", "ansible_become": False}},
            }}}))
            plays = sandbox / "playbooks"
            plays.mkdir()
            task = {
                "name": "Observe native preparation check and apply modes",
                "ansible.builtin.assert": {"that": [
                    "ansible_check_mode == (lookup('env', 'PLATFORM_CONFIG_OPERATION_PHASE') "
                    "in ['kube-bench-prepare-check', 'kube-bench-prepare-post-check'])",
                ]},
                "when": "not (lookup('env', 'FAULT') == 'all-skipped' and "
                        "lookup('env', 'PLATFORM_CONFIG_OPERATION_PHASE') == lookup('env', 'FAULT_PHASE'))",
                "changed_when": "lookup('env', 'PLATFORM_CONFIG_OPERATION_PHASE') "
                                "in ['kube-bench-prepare-check', 'kube-bench-prepare'] or "
                                "(lookup('env', 'FAULT') == 'changed' and "
                                "lookup('env', 'PLATFORM_CONFIG_OPERATION_PHASE') == lookup('env', 'FAULT_PHASE'))",
            }
            (plays / "rke2-kube-bench-prepare.yml").write_text(json.dumps([
                {"hosts": "rke2_cluster", "gather_facts": False, "tasks": [task]},
            ]))
            environment["NATIVE"] = "1"
            for name in ("ansible-inventory", "ansible", "ansible-playbook"):
                executable = shutil.which(name)
                assert executable is not None
                environment["REAL_" + name] = executable
        result = command_runner.run([
            scripts / "platform-config-operation", operation, "--inventory", inv,
            "--controller-vars", variables, *extra,
        ], environment=environment, timeout=90)
        return result, read_records(log)

    return run


def ansible_calls(calls):
    return [call for call in calls if call["command"].startswith("ansible")]


@pytest.mark.parametrize("operation", PHASES)
@pytest.mark.parametrize("ci", [False, True])
def test_fixed_paths_full_cluster_and_transport_snapshot(launcher, isolated_test_dir, operation, ci):
    result, calls = launcher(operation, controller=transport(), tamper=True, ci=ci)
    result.assert_success()
    assert "Overall: PASS" in result.stdout and "N/A" not in result.stdout
    assert all(host in result.stdout for host in HOSTS)
    assert "foreign" not in result.stdout
    commands = ansible_calls(calls)
    assert [call["phase"] for call in commands] == PHASES[operation]
    assert [call["controller"] for call in commands] == [transport()] * len(commands)
    common = commands[0]["args"][-2:]
    snapshot = Path(common[1][1:])
    assert common[0] == "--extra-vars"
    assert snapshot.name == "controller-vars.json"
    assert not snapshot.parent.exists()
    assert json.loads((isolated_test_dir / "vars.json").read_text()) == {"rke2_kube_bench_enabled": False}
    inv = str(isolated_test_dir / "inventory.json")
    assert commands[0]["args"] == ["-i", inv, "--list", *common]
    assert commands[1]["args"] == ["-i", inv, "rke2_cluster", "-m", "ansible.builtin.ping", *common]
    play_name = "rke2-kube-bench-assess.yml" if operation == ASSESS else "rke2-kube-bench-prepare.yml"
    play = str(isolated_test_dir / "sandbox/playbooks" / play_name)
    for call in commands[2:]:
        flags = ["--check", "--diff"] if call["phase"].endswith("-check") else []
        assert call["args"] == ["-i", inv, play, "--limit", "rke2_cluster", *flags, *common]
    if operation == ASSESS:
        assert [call["command"] for call in calls] == [
            "check-directory", "ansible-inventory", "ansible", "ansible-playbook", "summarize",
        ]
        assert calls[-1]["args"] == ["--directory", str(isolated_test_dir / "reports with spaces"),
                                     "--events", str(snapshot.parent / "events.jsonl")]
        events = read_records(isolated_test_dir / "captured-events.jsonl")
        assert events[0] == dict(schema=1, kind="operation", operation=ASSESS, phases=PHASES[ASSESS])
        assert {event["host"]: event["role"] for event in events if event["kind"] == "host"} == {
            host: "server" if host.startswith("server") else "agent" for host in HOSTS
        }
        assert result.stdout.index("kube-bench report: nodes=4") < result.stdout.index("Overall: PASS")
    else:
        assert calls == commands


@pytest.mark.parametrize("phase", PHASES[PREPARE])
def test_missing_phase_evidence_stops_preparation(launcher, phase):
    result, calls = launcher(phase=phase, fault="missing")
    assert result.returncode == 2
    assert [call["phase"] for call in calls] == PHASES[PREPARE][:PHASES[PREPARE].index(phase) + 1]
    assert "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("fault", ["exit", "extra", "duplicate", "failures", "unreachable", "ignored",
                                  "rescued", "ok", "all-skipped"])
def test_invalid_check_evidence_prevents_apply(launcher, fault):
    result, calls = launcher(phase="kube-bench-prepare-check", fault=fault)
    assert result.returncode == (7 if fault == "exit" else 2)
    assert [call["phase"] for call in calls] == PHASES[PLAN]
    assert "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("phase", PHASES[PREPARE][-2:])
def test_second_real_apply_and_postcheck_must_be_unchanged(launcher, phase):
    result, calls = launcher(phase=phase, fault="changed")
    assert result.returncode == 2
    assert [call["phase"] for call in calls] == PHASES[PREPARE][:PHASES[PREPARE].index(phase) + 1]
    assert "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("phase,fault", [
    ("inventory", "exit"), ("inventory", "missing"), ("connectivity", "missing"),
    ("connectivity", "all-skipped"), ("kube-bench-assess", "exit"),
    ("kube-bench-assess", "ignored"), ("kube-bench-assess", "missing"),
    ("kube-bench-assess", "all-skipped"), ("kube-bench-assess", "interrupt"),
])
def test_assessment_collects_after_failure_and_interruption(launcher, isolated_test_dir, phase, fault):
    result, calls = launcher(ASSESS, phase=phase, fault=fault)
    assert result.returncode == (7 if fault == "exit" else 143 if fault == "interrupt" else 2)
    assert [call["phase"] for call in ansible_calls(calls)] == PHASES[ASSESS][:PHASES[ASSESS].index(phase) + 1]
    assert calls[0]["command"] == "check-directory" and calls[-1]["command"] == "summarize"
    assert (isolated_test_dir / "captured-events.jsonl").is_file()
    assert result.stdout.index("kube-bench report:") < result.stdout.index("Overall: FAIL")


@pytest.mark.parametrize("fault", ["", "exit"])
def test_collector_failure_changes_overall_result_before_rendering(launcher, fault):
    result, calls = launcher(ASSESS, phase="kube-bench-assess", fault=fault, collector_fault="summarize")
    assert result.returncode == (7 if fault else 2)
    assert calls[-1]["command"] == "summarize"
    assert "Overall: FAIL" in result.stdout and "Overall: PASS" not in result.stdout
    assert "raw-result-sentinel" not in result.stdout + result.stderr
    assert "kube-bench report: nodes=4" in result.stdout


def test_directory_validation_failure_never_reaches_inventory_or_summarize(launcher):
    result, calls = launcher(ASSESS, collector_fault="check")
    assert result.returncode == 2
    assert [call["command"] for call in calls] == ["check-directory"]


def test_assessment_requires_explicit_report_directory(launcher):
    result, calls = launcher(ASSESS, report_dir="")
    assert result.returncode == 2
    assert not ansible_calls(calls)
    assert not any(call["command"] == "summarize" for call in calls)


@pytest.mark.parametrize("operation", PHASES)
@pytest.mark.parametrize("extra", [
    ["--node", "server-a"], ["--limit", "rke2_cluster"], ["--plan", "/tmp/plan"],
    ["--args", "--check"], ["--report-dir", "/tmp/reports"], ["--extra-vars", "enabled=true"],
    ["--playbook", "other.yml"], ["--check"],
])
def test_fixed_routes_reject_selectors_and_extra_arguments(launcher, operation, extra):
    result, calls = launcher(operation, extra=extra)
    assert result.returncode == 2
    assert calls == []


@pytest.mark.parametrize("operation", PHASES)
def test_controller_injection_rejected_before_inventory(launcher, operation):
    result, calls = launcher(operation, controller={"rke2_kube_bench_report_dir": "raw-result-sentinel"})
    assert result.returncode == 2
    assert "transport-only JSON" in result.stderr
    assert "raw-result-sentinel" not in result.stdout + result.stderr
    assert calls == []


def test_transport_json_input_matrix(summary, isolated_test_dir):
    path = isolated_test_dir / "vars.json"
    for values in [
        "rke2_kube_bench_enabled: true", "null", "[]", "{",
        '{"ansible_ssh_args":"first","ansible_ssh_args":"second"}',
        {"ansible_host": "192.0.2.1"}, {"ansible_connection": "local"}, {"ansible_become": False},
        {"PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR": "/tmp/report"},
        {"platform_ci_ssh_private_key_files": {}}, {"ansible_ssh_args": "{{ injected }}"},
        {"rke2_kube_bench_enabled": False}, {"rke2_kube_bench_report_dir": "/tmp/report"},
    ]:
        path.write_text(values if isinstance(values, str) else json.dumps(values))
        path.chmod(0o600)
        with pytest.raises(summary.SummaryError):
            summary.transport_controller_vars(path)


@pytest.mark.parametrize("operation", PHASES)
@pytest.mark.parametrize("fault", ["no-role", "missing-key"])
def test_incomplete_selection_prevents_connectivity(launcher, operation, fault):
    data = cohort()
    values = transport()
    if fault == "no-role":
        data["rke2_cluster"] = {"hosts": HOSTS}
        data["rke2_agents"]["hosts"] = HOSTS[2:-1]
    else:
        del values["platform_ci_ssh_private_key_files"][HOSTS[-1]]
    result, calls = launcher(operation, data=data, controller=values)
    assert result.returncode == 2
    assert [call["phase"] for call in ansible_calls(calls)] == ["inventory"]


def test_full_cluster_selection_matrix(summary, isolated_test_dir):
    isolated_test_dir.chmod(0o700)
    inv, variables, output = (isolated_test_dir / name for name in ("inv.json", "vars.json", "events.jsonl"))
    for operation in PHASES:
        for fault in ("", "server-only", "empty", "no-server", "no-role", "dual-role", "outside", "collision", "pattern", "ip"):
            data = cohort()
            data["rke2_cluster"] = {"hosts": HOSTS}
            if fault == "server-only":
                data["rke2_cluster"]["hosts"] = HOSTS[:2]
                data["rke2_agents"]["hosts"] = []
            if fault == "empty": data["rke2_cluster"]["hosts"] = []
            if fault == "no-server": data["rke2_servers"]["hosts"] = []
            if fault == "no-role": data["rke2_agents"]["hosts"] = HOSTS[2:-1]
            if fault == "dual-role": data["rke2_agents"]["hosts"] = HOSTS
            if fault == "outside": data["rke2_agents"]["hosts"] = [*HOSTS[2:], "foreign"]
            if fault == "collision": data[HOSTS[0]] = {}
            if fault in ("pattern", "ip"):
                data["rke2_cluster"]["hosts"] = data["rke2_servers"]["hosts"] = [
                    "server*" if fault == "pattern" else "192.0.2.1",
                ]
                data["rke2_agents"]["hosts"] = []
            inv.write_text(json.dumps(data))
            variables.write_text("{}")
            output.write_text("")
            for path in (inv, variables, output): path.chmod(0o600)
            args = SimpleNamespace(operation=operation, inventory=inv, controller_vars=variables, output=output)
            if fault not in ("", "server-only"):
                with pytest.raises(summary.SummaryError):
                    summary.command_hosts(args)
                assert output.read_text() == ""
            else:
                summary.command_hosts(args)
                selected = HOSTS[:2] if fault == "server-only" else HOSTS
                assert read_records(output) == [
                    dict(schema=1, kind="host", host=host, role="server" if host in HOSTS[:2] else "agent")
                    for host in sorted(selected)
                ]


def test_every_phase_rejects_failed_or_incomplete_evidence(summary, isolated_test_dir, capsys):
    path = isolated_test_dir / "events.jsonl"
    for operation, phases in PHASES.items():
        for last in phases:
            prefix = phases[:phases.index(last) + 1]
            faults = ("", "missing", "exit") if last == "inventory" else (
                "", "missing", "exit", "unreachable", "failures", "ignored", "rescued", "ok", "all-skipped",
            )
            for fault in faults:
                records: list[dict[str, object]] = [dict(schema=1, kind="operation", operation=operation, phases=phases)]
                records.extend(dict(schema=1, kind="host", host=host,
                                    role="server" if host in HOSTS[:2] else "agent") for host in HOSTS)
                for phase in prefix:
                    records.append(dict(schema=1, kind="phase", phase=phase, state="started"))
                    if not (phase == last and fault == "missing" and phase == "inventory"):
                        records.append(dict(schema=1, kind="phase", phase=phase, state="completed",
                                            status=7 if phase == last and fault == "exit" else 0))
                    if phase == "inventory":
                        continue
                    for host in HOSTS:
                        counts = dict(ok=1, changed=0, failures=0, unreachable=0, skipped=0, ignored=0, rescued=0)
                        if phase == last and host == HOSTS[-1]:
                            if fault == "missing":
                                continue
                            if fault in counts:
                                counts[fault] = 0 if fault == "ok" else 1
                            if fault == "all-skipped":
                                counts.update(ok=0, skipped=1)
                        records.append(dict(schema=1, kind="recap", phase=phase, host=host, counters=counts))
                path.write_text("".join(json.dumps(record) + "\n" for record in records))
                path.chmod(0o600)
                status = summary.command_render(SimpleNamespace(input=path, status=0, through=last))
                assert status == (2 if fault else 0), (operation, last, fault)
                capsys.readouterr()


@pytest.mark.parametrize("fault", ["mode", "nonempty", "symlink", "relative"])
def test_real_collector_validates_directory_before_inventory(launcher, isolated_test_dir, fault):
    reports = isolated_test_dir / "reports with spaces"
    if fault == "mode": reports.chmod(0o755)
    if fault == "nonempty": (reports / "retained.json").write_text("raw-result-sentinel")
    if fault == "symlink":
        link = isolated_test_dir / "reports-link"
        link.symlink_to(reports, target_is_directory=True)
        reports = link
    result, calls = launcher(ASSESS, report_dir="relative" if fault == "relative" else str(reports),
                             real_collector=True)
    assert result.returncode == 2
    assert [call["command"] for call in calls] == ["check-directory"]
    assert "raw-result-sentinel" not in result.stdout + result.stderr


def test_real_collector_rejects_successful_play_without_node_reports(launcher):
    result, calls = launcher(ASSESS, real_collector=True)
    assert result.returncode == 2
    assert [call["phase"] for call in ansible_calls(calls)] == PHASES[ASSESS]
    assert calls[-1]["command"] == "summarize"
    assert "Overall: FAIL" in result.stdout
    assert "kube-bench report summarization failed" in result.stderr


@pytest.mark.parametrize("phase,fault", [
    ("", ""), ("kube-bench-prepare-check", "all-skipped"),
    ("kube-bench-prepare-idempotence", "changed"), ("kube-bench-prepare-post-check", "changed"),
])
def test_native_ansible_callback_gates_real_check_and_second_apply(launcher, phase, fault):
    result, calls = launcher(native=True, phase=phase, fault=fault)
    if not fault:
        result.assert_success()
        expected = PHASES[PREPARE]
    else:
        assert result.returncode == 2
        assert "Overall: FAIL" in result.stdout
        expected = PHASES[PREPARE][:PHASES[PREPARE].index(phase) + 1]
    assert [call["phase"] for call in calls] == expected
