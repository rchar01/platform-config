"""Private report collection through the CLI and the real relocated Ansible role."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import os
import shutil
import stat
import sys

import pytest

from test_rke2_kube_bench import (
    BENCHMARK,
    CALICO,
    CREDENTIAL,
    MODULE,
    POLICY_NOT_ASSESSED,
    PRIVATE,
    ROLE,
    https_source,  # noqa: F401
    installed,
    load_module,
    native,  # noqa: F401
    native_report,
    sandbox,  # noqa: F401
    snapshot,
    write_executable,
)


ASSESS = "rke2-kube-bench-assess"
PHASES = ["inventory", "connectivity", "kube-bench-assess"]
HOSTS = {**{f"server-{i:02}": "server" for i in range(1, 4)},
         **{f"agent-{i:02}": "agent" for i in range(1, 4)}}
SERVER_TARGETS = ["master", "etcd", "controlplane", "node"]
# Independent totals for the fixture's 97 server, 25 agent and 34 policy checks.
# The eleven fixed API skips contribute INFO, never PASS.
SERVER_COUNTS = {"PASS": 29, "FAIL": 27, "WARN": 22, "INFO": 19}
POLICY_SERVER_COUNTS = {"PASS": 37, "FAIL": 32, "WARN": 27, "INFO": 35}
AGENT_COUNTS = {"PASS": 8, "FAIL": 7, "WARN": 5, "INFO": 5}
CLUSTER_COUNTS = {"PASS": 119, "FAIL": 107, "WARN": 86, "INFO": 88}


def write_json(path, value):
    path.write_text(json.dumps(value) + "\n")
    path.chmod(0o600)


def node_report(native, host, role, policies=False):
    report = native.envelope(host, role, policies)
    report.pop("error")
    report.update(execution_status="complete", rke2_version="v1.35.5+rke2r2",
                  results=native.parse_results(json.dumps(native_report(report["targets"])), report["targets"]))
    return report


def operation_records():
    records: list[dict] = [dict(schema=1, kind="operation", operation=ASSESS, phases=PHASES)]
    records.extend(dict(schema=1, kind="host", host=host, role=role) for host, role in HOSTS.items())
    for phase in PHASES:
        records.append(dict(schema=1, kind="phase", phase=phase, state="started"))
        if phase != "inventory":
            records.extend(dict(schema=1, kind="recap", phase=phase, host=host,
                                counters=dict(ok=1, changed=int(phase == "kube-bench-assess"), failures=0,
                                              unreachable=0, skipped=0, ignored=0, rescued=0))
                           for host in HOSTS)
        records.append(dict(schema=1, kind="phase", phase=phase, state="completed", status=0))
    return records


def write_events(path, records):
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    path.chmod(0o600)


def artifact_state(path):
    details = path.lstat()
    content = (path.read_bytes() if stat.S_ISREG(details.st_mode)
               else os.readlink(path) if stat.S_ISLNK(details.st_mode) else None)
    return (details.st_ino, details.st_mode, details.st_uid, details.st_gid,
            details.st_nlink, details.st_mtime_ns, content)


def retained_reports(directory):
    return {path.name: artifact_state(path) for path in directory.iterdir()
            if path.name not in {"summary.json", "summary.md"}}


def read_summary(directory, result):
    machine, readable = directory / "summary.json", directory / "summary.md"
    for path in (machine, readable):
        details = path.lstat()
        assert stat.S_ISREG(details.st_mode)
        assert stat.S_IMODE(details.st_mode) == 0o600
        assert details.st_uid == os.geteuid() and details.st_nlink == 1
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert PRIVATE not in result.stdout + result.stderr + machine.read_text() + readable.read_text()
    assert "actual_value" not in machine.read_text() + readable.read_text()
    return json.loads(machine.read_text()), readable.read_text()


@pytest.fixture
def collection(repo_root, isolated_test_dir, command_runner, native):
    directory = isolated_test_dir / "reports with spaces"
    directory.mkdir(mode=0o700)
    events = isolated_test_dir / "events.jsonl"
    write_events(events, operation_records())
    for host, role in HOSTS.items():
        write_json(directory / (host + ".json"), node_report(native, host, role, host == "server-01"))

    def run(command="summarize", *, environment=None):
        return command_runner.run([
            sys.executable, repo_root / "scripts/platform-config-kube-bench-report", command,
            "--directory", directory, *(["--events", events] if command == "summarize" else []),
        ], environment=environment)

    return directory, events, run


def test_complete_six_node_reports_are_report_only_with_exact_private_aggregates(
    collection, native, command_runner,
):
    directory, events, run = collection
    # Even task labels printed by the operation renderer must stay out of the
    # collector's console/summary; raw native findings already carry this marker.
    records = operation_records()
    records.append(dict(schema=1, kind="task", phase="kube-bench-assess", host="server-01",
                        outcome="changed", task=PRIVATE))
    write_events(events, records)
    before = retained_reports(directory)
    started = datetime.now(timezone.utc)
    result = run(environment={"CI_COMMIT_SHA": "a" * 40, "CI_PIPELINE_ID": "123", "CI_JOB_ID": "456",
                              "CI_JOB_TOKEN": PRIVATE}).assert_success()
    report, readable = read_summary(directory, result)
    assert retained_reports(directory) == before
    assert report["schema"] == 1 and report["mode"] == "report-only"
    assert report["execution_status"] == "complete" and report["errors"] == []
    assert report["expected_nodes"] == report["completed_nodes"] == 6
    assert report["counts"] == CLUSTER_COUNTS
    assert report["scanner_version"] == "0.16.0" and report["benchmark"] == BENCHMARK
    assert report["archive_sha256"] == native.ARCHIVE_SHA256
    assert report["file_sha256"] == native.PINS
    assert report["source_file_sha256"] == native.SOURCE_PINS
    assert report["bundle_id"] == native.BUNDLE_ID
    assert report["benchmark_source"] == native.benchmark_source()
    assert report["ci"] == {"ci_commit_sha": "a" * 40, "ci_pipeline_id": "123", "ci_job_id": "456"}
    revision = command_runner.run(["git", "rev-parse", "HEAD"]).assert_success().stdout.strip()
    assert report["config_source"]["revision"] == revision
    assert type(report["config_source"]["dirty"]) is bool
    assert started <= datetime.fromisoformat(report["generated_at"]) <= datetime.now(timezone.utc)
    assert "not CIS 2.0 compliance" in report["notice"]
    assert "FAIL findings are report-only" in readable
    assert "WARN requires review; INFO is not a pass" in readable
    assert "Cluster policy API inspection is not performed" in readable
    assert "Execution: **complete**; node coverage: **6/6**" in readable
    assert "execution=complete; PASS=119, FAIL=107, WARN=86, INFO=88" in result.stdout
    assert [row["node"] for row in report["nodes"]] == sorted(HOSTS)
    for row in report["nodes"]:
        host = row["node"]
        policies = host == "server-01"
        targets = (SERVER_TARGETS if HOSTS[host] == "server" else ["node"]) + (["policies"] if policies else [])
        counts = POLICY_SERVER_COUNTS if policies else SERVER_COUNTS if HOSTS[host] == "server" else AGENT_COUNTS
        assert row == dict(node=host, role=HOSTS[host], execution_status="complete", counts=counts,
                           targets=targets, rke2_version="v1.35.5+rke2r2")
        values = " | ".join(str(counts[key]) for key in ("PASS", "FAIL", "WARN", "INFO"))
        assert f"| [{host}]({host}.json) | {HOSTS[host]} | complete | {values} |" in readable
        raw = json.loads((directory / (host + ".json")).read_text())
        assert raw["not_assessed"] == (POLICY_NOT_ASSESSED if policies else [])
        assert PRIVATE in (directory / (host + ".json")).read_text()


@pytest.mark.parametrize("field,value", [
    ("schema", True), ("schema", "1"), ("node", "foreign"), ("role", "agent"),
    ("scanner_version", "0.15.0"), ("benchmark", "cis-1.9"), ("archive_sha256", "0" * 64),
    ("benchmark", "rke2-cis-1.9"), ("bundle_id", "0.16.0"), ("bundle_id", None),
    ("benchmark_source", None), ("benchmark_source", {"version": "0.10.2"}),
    ("rke2_version", "v1.35.4+rke2r1"), ("rke2_version", None),
    ("not_assessed", POLICY_NOT_ASSESSED), ("not_assessed", None),
    ("targets", ["node"]), ("targets", list(reversed(SERVER_TARGETS))),
    ("targets", SERVER_TARGETS + ["node"]), ("targets", "master,etcd,controlplane,node"),
    ("targets", []),
])
def test_report_identity_actual_version_and_exact_scope_are_required(collection, field, value):
    directory, _, run = collection
    path = directory / "server-02.json"
    raw = json.loads(path.read_text())
    raw[field] = value
    write_json(path, raw)
    before = retained_reports(directory)
    result = run().assert_failure()
    report, readable = read_summary(directory, result)
    assert report["execution_status"] == "incomplete" and report["completed_nodes"] == 5
    row = next(row for row in report["nodes"] if row["node"] == "server-02")
    assert row["error"] == "invalid-node-report" and "counts" not in row
    assert "invalid-node-report" in readable
    assert retained_reports(directory) == before


@pytest.mark.parametrize("fault", ["invalid", "empty", "missing", "error", "duplicate-json-key", "bad-totals"])
def test_invalid_missing_and_error_reports_retain_partial_results(collection, native, fault):
    directory, _, run = collection
    path = directory / "agent-03.json"
    if fault == "invalid":
        path.write_text(PRIVATE)
    elif fault == "empty":
        path.write_bytes(b"")
    elif fault == "missing":
        path.unlink()
    elif fault == "error":
        report = native.envelope("agent-03", "agent", False)
        report["error"] = PRIVATE
        write_json(path, report)
    elif fault == "duplicate-json-key":
        path.write_text('{"node":"' + PRIVATE + '",' + path.read_text().lstrip()[1:])
    else:
        report = json.loads(path.read_text())
        report["results"]["Totals"]["total_fail"] += 1
        write_json(path, report)
    before = retained_reports(directory)
    result = run().assert_failure()
    report, readable = read_summary(directory, result)
    assert report["execution_status"] == "incomplete"
    assert report["expected_nodes"] == 6 and report["completed_nodes"] == 5
    assert report["counts"] == {"PASS": 111, "FAIL": 100, "WARN": 81, "INFO": 83}
    row = next(row for row in report["nodes"] if row["node"] == "agent-03")
    error = {"missing": "missing-node-report", "error": "node-execution-failed"}.get(fault, "invalid-node-report")
    assert row == dict(node="agent-03", role="agent", execution_status="error", error=error)
    assert f"| [agent-03](agent-03.json) | agent | {error} | — | — | — | — |" in readable
    assert retained_reports(directory) == before


def test_no_node_reports_still_publishes_incomplete_private_artifacts(collection):
    directory, _, run = collection
    for path in directory.iterdir():
        path.unlink()
    result = run().assert_failure()
    report, _ = read_summary(directory, result)
    assert report["expected_nodes"] == 6 and report["completed_nodes"] == 0
    assert report["execution_status"] == "incomplete"
    assert report["counts"] == dict(PASS=0, FAIL=0, WARN=0, INFO=0)
    assert all(row["error"] == "missing-node-report" for row in report["nodes"])
    assert {path.name for path in directory.iterdir()} == {"summary.json", "summary.md"}


@pytest.mark.parametrize("fault", [
    "missing-policy-report", "two-policy-reports", "missing-policy-control", "duplicate-policy-control",
    "duplicate-policy-target", "agent-policy-target", "missing-not-assessed", "duplicate-not-assessed",
    "wrong-skip-reason", "api-check-pass",
])
def test_policy_checklist_must_appear_once_with_exact_skips_and_native_coverage(collection, native, fault):
    directory, _, run = collection
    path = directory / "server-01.json"
    report = json.loads(path.read_text())
    if fault == "missing-policy-report":
        report = node_report(native, "server-01", "server")
    elif fault == "two-policy-reports":
        path = directory / "server-02.json"
        report = node_report(native, "server-02", "server", True)
    elif fault == "missing-policy-control":
        report["results"] = native_report(SERVER_TARGETS)
    elif fault == "duplicate-policy-control":
        report["results"] = native_report(SERVER_TARGETS + ["policies", "policies"])
    elif fault == "duplicate-policy-target":
        report["targets"].append("policies")
        report["results"] = native_report(report["targets"])
    elif fault == "agent-policy-target":
        path = directory / "agent-03.json"
        report.update(node="agent-03", role="agent", targets=["node", "policies"],
                      results=native_report(["node", "policies"]))
    elif fault == "missing-not-assessed":
        report.pop("not_assessed")
    elif fault == "duplicate-not-assessed":
        report["not_assessed"].append(copy.deepcopy(report["not_assessed"][0]))
    elif fault == "wrong-skip-reason":
        report["not_assessed"][0]["reason"] = PRIVATE
    else:
        control = report["results"]["Controls"][-1]
        section = control["tests"][0]
        check = next(value for value in section["results"] if value["test_number"] == "5.1.1")
        assert check["status"] == "INFO"
        check["status"] = "PASS"
        # Keep all native counters consistent: rejection must be about the skip.
        for counters, prefix in ((section, ""), (control, "total_"), (report["results"]["Totals"], "total_")):
            counters[prefix + "info"] -= 1
            counters[prefix + "pass"] += 1
    write_json(path, report)
    before = retained_reports(directory)
    result = run().assert_failure()
    summary, _ = read_summary(directory, result)
    assert summary["execution_status"] == "incomplete"
    if fault in {"missing-policy-report", "two-policy-reports"}:
        assert summary["completed_nodes"] == 6
        assert "incomplete-policy-checklist-coverage" in summary["errors"]
    else:
        row = next(row for row in summary["nodes"] if row["node"] == path.stem)
        assert summary["completed_nodes"] == 5 and row["error"] == "invalid-node-report"
    assert retained_reports(directory) == before


@pytest.mark.parametrize("fault", ["symlink", "hardlink", "mode-0644", "mode-0400", "directory", "fifo"])
def test_node_report_metadata_is_rejected_without_repair(collection, fault):
    directory, _, run = collection
    path = directory / "agent-03.json"
    saved = directory.parent / "saved-report.json"
    if fault == "symlink":
        path.rename(saved)
        path.symlink_to(saved)
    elif fault == "hardlink":
        os.link(path, saved)
    elif fault.startswith("mode-"):
        path.chmod(int(fault.split("-")[1], 8))
    else:
        path.unlink()
        if fault == "directory":
            path.mkdir(mode=0o700)
        else:
            os.mkfifo(path, 0o600)
    before = retained_reports(directory)
    external = artifact_state(saved) if saved.exists() else None
    result = run().assert_failure()
    report, _ = read_summary(directory, result)
    assert report["completed_nodes"] == 5 and report["execution_status"] == "incomplete"
    assert next(row for row in report["nodes"] if row["node"] == "agent-03")["error"] == "invalid-node-report"
    assert retained_reports(directory) == before
    if external is not None:
        assert artifact_state(saved) == external


def test_unexpected_report_file_cannot_be_ignored_or_expose_its_name(collection):
    directory, _, run = collection
    write_json(directory / (PRIVATE + ".json"), {"raw": PRIVATE})
    before = retained_reports(directory)
    result = run().assert_failure()
    report, _ = read_summary(directory, result)
    assert report["completed_nodes"] == 6 and report["execution_status"] == "incomplete"
    assert "unexpected-report-files" in report["errors"]
    assert retained_reports(directory) == before


@pytest.mark.parametrize("name", ["summary.json", "summary.md"])
@pytest.mark.parametrize("kind", ["regular", "symlink", "hardlink"])
def test_summary_publication_never_overwrites_retained_files_or_link_targets(collection, name, kind):
    directory, _, run = collection
    destination = directory / name
    external = directory.parent / "retained-summary"
    external.write_text(PRIVATE)
    external.chmod(0o600)
    if kind == "regular":
        destination.write_text(PRIVATE)
        destination.chmod(0o600)
    elif kind == "symlink":
        destination.symlink_to(external)
    else:
        os.link(external, destination)
    before = {path: artifact_state(path) for path in (destination, external)}
    nodes = retained_reports(directory)
    result = run().assert_failure()
    assert PRIVATE not in result.stdout + result.stderr
    assert {path: artifact_state(path) for path in before} == before
    assert retained_reports(directory) == nodes


def test_completed_collection_cannot_be_reused_or_republished(collection):
    directory, _, run = collection
    result = run().assert_success()
    read_summary(directory, result)
    before = {path: artifact_state(path) for path in directory.iterdir()}
    for command in ("check-directory", "summarize"):
        result = run(command).assert_failure()
        assert PRIVATE not in result.stdout + result.stderr
        assert {path: artifact_state(path) for path in directory.iterdir()} == before


@pytest.mark.parametrize("phase", PHASES)
@pytest.mark.parametrize("fault", ["missing", "unfinished", "nonzero"])
def test_all_reports_cannot_replace_successful_complete_phase_evidence(collection, phase, fault):
    directory, events, run = collection
    records = operation_records()
    if fault == "missing":
        records = [record for record in records if record.get("phase") != phase]
    elif fault == "unfinished":
        records = [record for record in records if not (record.get("phase") == phase
                   and record.get("state") == "completed")]
    else:
        next(record for record in records if record.get("phase") == phase
             and record.get("state") == "completed")["status"] = 7
    write_events(events, records)
    result = run().assert_failure()
    report, _ = read_summary(directory, result)
    assert report["expected_nodes"] == report["completed_nodes"] == 6
    assert report["counts"] == CLUSTER_COUNTS
    assert report["execution_status"] == "incomplete"
    assert "incomplete-operation-evidence" in report["errors"]


@pytest.mark.parametrize("phase", PHASES[1:])
@pytest.mark.parametrize("fault", [
    "missing", "duplicate", "foreign", "failures", "unreachable", "ignored", "rescued", "all-skipped", "callback-error",
])
def test_all_reports_cannot_replace_per_host_callback_evidence(collection, phase, fault):
    directory, events, run = collection
    records = operation_records()
    recap = next(record for record in records if record.get("kind") == "recap"
                 and record["phase"] == phase and record["host"] == "agent-03")
    if fault == "missing":
        records.remove(recap)
    elif fault in {"duplicate", "foreign"}:
        extra = copy.deepcopy(recap)
        if fault == "foreign":
            extra["host"] = "foreign"
        records.append(extra)
    elif fault == "callback-error":
        records.append(dict(schema=1, kind="error", phase=phase))
    elif fault == "all-skipped":
        recap["counters"].update(ok=0, changed=0, skipped=1)
    else:
        recap["counters"][fault] = 1
    write_events(events, records)
    result = run().assert_failure()
    report, _ = read_summary(directory, result)
    assert report["completed_nodes"] == 6 and report["counts"] == CLUSTER_COUNTS
    assert report["execution_status"] == "incomplete"
    assert set(report["errors"]) & {"incomplete-operation-evidence", "invalid-operation-evidence"}


@pytest.mark.parametrize("fault", ["missing", "empty", "invalid", "wrong-operation", "no-hosts"])
def test_no_trustworthy_operation_scope_retains_reports_and_reports_failure(collection, fault):
    directory, events, run = collection
    if fault == "missing":
        events.unlink()
    elif fault == "empty":
        events.write_text("")
    elif fault == "invalid":
        events.write_text(PRIVATE)
    else:
        records = operation_records()
        if fault == "wrong-operation":
            # Valid evidence for a different fixed operation is still wrong here.
            records[0].update(operation="rke2-kube-bench-prepare-plan",
                              phases=["inventory", "connectivity", "kube-bench-prepare-check"])
            for record in records[1:]:
                if record.get("phase") == "kube-bench-assess":
                    record["phase"] = "kube-bench-prepare-check"
        else:
            records = [record for record in records if record["kind"] != "host"]
        write_events(events, records)
    before = retained_reports(directory)
    result = run().assert_failure()
    report, _ = read_summary(directory, result)
    assert report["execution_status"] == "incomplete" and report["expected_nodes"] == 0
    assert report["completed_nodes"] == 0 and report["nodes"] == []
    assert "no-established-node-scope" in report["errors"]
    assert retained_reports(directory) == before


@pytest.fixture
def real_operation(sandbox, repo_root, command_runner):
    root, hosts, source, run_role = sandbox
    run_role(check=True).assert_success()  # Write the local inventory without installing.
    scripts = root / "scripts"
    scripts.mkdir()
    for name in ("platform-config-operation", "platform-config-operation-summary", "platform-config-kube-bench-report"):
        shutil.copy2(repo_root / "scripts" / name, scripts / name)
    shutil.copy2(repo_root / "ansible.cfg", root / "ansible.cfg")
    (root / "plugins").symlink_to(repo_root / "plugins", target_is_directory=True)
    variables = root / "controller-vars.json"
    write_json(variables, {})
    directory = root / "reports"
    # The collector loads the same relocated library as the Ansible role, so its
    # synthetic archive/file pins are authenticated without changing report bytes.
    environment = {"ANSIBLE_ROLES_PATH": str(root / "roles"), "KUBE_BENCH_FIXTURE": str(root / "server-01"),
                   "PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR": str(directory)}

    def run(operation=ASSESS):
        return command_runner.run([
            scripts / "platform-config-operation", operation, "--inventory", root / "inventory.yml",
            "--controller-vars", variables,
        ], environment=environment, timeout=90)

    return root, hosts, source, run_role, run


@pytest.mark.parametrize("fault,code", [
    ("controller", "KUBERNETES_PROCESS_MISSING"),
    ("native-command", "NATIVE_COMMAND_FAILED"),
    ("missing-path", "MISSING_PATH"),
])
def test_real_prepare_rejection_code_reaches_operation_summary_without_native_details(real_operation, fault, code):
    root, hosts, source, _, run = real_operation
    if fault == "controller":
        (root / "server-01/controller-processes").write_text(CALICO + " --token=" + PRIVATE + "\n")
    elif fault == "native-command":
        write_executable(root / "agent-01/bin/systemctl",
                         f"import sys\nprint({CREDENTIAL!r})\nprint({PRIVATE!r}, file=sys.stderr)\nsys.exit(23)\n")
    else:
        (root / "agent-01/data/agent/kubelet.kubeconfig").unlink()
    before = {name: snapshot(root / name) for name in hosts}
    result = run("rke2-kube-bench-prepare").assert_failure()
    summary = result.stdout.split("=== PLATFORM CONFIG OPERATION SUMMARY ===", 1)[1]
    failures = summary.split("Observed failed tasks:", 1)[1].split("Unreachable tasks:", 1)[0]
    host = "server-01" if fault == "controller" else "agent-01"
    assert f"rke2_kube_bench : Reject kube-bench validation: {code}: {host}" in failures
    assert "Overall: FAIL" in summary and "Overall: PASS" not in summary
    assert "kube-bench-prepare-check" in summary
    assert "Prepare the exact supplemental kube-bench installation]" not in result.stdout
    assert PRIVATE not in result.stdout + result.stderr
    assert CREDENTIAL not in result.stdout + result.stderr
    assert not any(installed(root, name).exists() for name in hosts)
    assert {name: snapshot(root / name) for name in hosts} == before
    assert source["calls"] == 0


def test_real_role_reports_and_callbacks_pass_through_fixed_launcher_and_collector(real_operation, monkeypatch):
    """Only native I/O/byte pins are synthetic; reports and evidence are not rewritten."""
    root, hosts, source, run_role, run = real_operation
    run_role().assert_success()
    assert source["calls"] == 4
    directory = root / "reports"
    result = run().assert_success()
    report, readable = read_summary(directory, result)
    assert report["expected_nodes"] == report["completed_nodes"] == 2
    assert report["execution_status"] == "complete" and report["errors"] == []
    assert report["mode"] == "report-only"
    assert report["counts"] == {"PASS": 45, "FAIL": 39, "WARN": 32, "INFO": 40}
    assert "node coverage: **2/2**" in readable
    assert "Overall: PASS" in result.stdout
    assert result.stdout.index("kube-bench report: 2/2") < result.stdout.index("Overall: PASS")
    for phase in PHASES:
        assert phase in result.stdout
    monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(root / "server-01"))
    installed_module = load_module(root / ROLE / MODULE)
    assert report["archive_sha256"] == installed_module.ARCHIVE_SHA256
    assert report["file_sha256"] == installed_module.PINS
    for host, values in hosts.items():
        path = directory / (host + ".json")
        role = "server" if host == "server-01" else "agent"
        assert json.loads(path.read_text()) == node_report(installed_module, host, role, host == "server-01")
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert (root / host / "scan-called").is_file()
        assert values["ansible_connection"] == "local"
    assert "SYNTHETIC_CREDENTIAL_CONTENT" not in result.stdout + result.stderr + json.dumps(report) + readable
    assert source["calls"] == 4
    before = {path: artifact_state(path) for path in directory.iterdir()}
    scans = {host: artifact_state(root / host / "scan-called") for host in hosts}
    rerun = run().assert_failure()
    assert "empty directory" in rerun.stderr and "Overall: PASS" not in rerun.stdout
    assert PRIVATE not in rerun.stdout + rerun.stderr
    assert {path: artifact_state(path) for path in directory.iterdir()} == before
    assert {host: artifact_state(root / host / "scan-called") for host in hosts} == scans
    assert source["calls"] == 4
