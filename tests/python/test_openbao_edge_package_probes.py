from __future__ import annotations

import json
import os
import sys

import pytest
import yaml

from ansible_test_helpers import assert_failed_with, run_playbook


TASK_NAMES = {
    "openbao_haproxy": [
        "Track OpenBao HAProxy binary readiness",
        "Verify installed OpenBao HAProxy package identity",
        "Assert installed OpenBao HAProxy package identity",
        "Inspect OpenBao HAProxy build features",
        "Assert OpenBao HAProxy supports TLS and Prometheus metrics",
    ],
    "keepalived_vip": [
        "Track Keepalived validation dependency readiness",
        "Verify installed Keepalived package identity",
        "Assert installed Keepalived package identity",
    ],
}
OPENSSL = "Built with OpenSSL version 3.2.2"
PROMETHEUS = "Built with the Prometheus exporter as a service"


@pytest.fixture
def probes(repo_root, tmp_path, command_runner):
    # Only the subprocess binaries are doubles; command and assert are native.
    calls = tmp_path / "calls.jsonl"
    responses = tmp_path / "responses.json"
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    for name in ("rpm", "haproxy"):
        binary = binary_dir / name
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            f"with open({str(calls)!r}, 'a') as stream:\n"
            "    stream.write(json.dumps(sys.argv) + '\\n')\n"
            f"responses = json.loads(pathlib.Path({str(responses)!r}).read_text())\n"
            "output, code = responses[pathlib.Path(sys.argv[0]).name]\n"
            "print(output)\n"
            "sys.exit(code)\n",
            encoding="utf-8",
        )
        binary.chmod(0o755)

    def run(role, *, check=True, pending=None, rpm_output=None, rpm_rc=0,
            features=f"{OPENSSL}\n{PROMETHEUS}", haproxy_rc=0):
        names = TASK_NAMES[role]
        source = yaml.safe_load((repo_root / f"roles/{role}/tasks/main.yml").read_text())
        tasks = [
            task for block in source for task in block.get("block", [])
            if task["name"] in names
        ]
        assert [task["name"] for task in tasks] == names
        assert all(
            task["changed_when"] is False
            for task in tasks if "ansible.builtin.command" in task
        )
        snippet = tmp_path / "probes.yml"
        snippet.write_text(yaml.safe_dump(tasks), encoding="utf-8")
        package = "haproxy" if role == "openbao_haproxy" else "keepalived"
        nevra = f"{package}-0:3.0.0-1.el10.x86_64"
        responses.write_text(json.dumps({
            "rpm": [nevra if rpm_output is None else rpm_output, rpm_rc],
            "haproxy": [features, haproxy_rc],
        }), encoding="utf-8")
        variables = {
            "ansible_python_interpreter": sys.executable,
            f"{role}_package_name": package,
            f"{role}_package_nevra": nevra,
            # Simulate only upstream package/account/stat observations.
            f"{role}_package_result": {"changed": pending == "package"},
            "openbao_haproxy_backend_ca_stat": {"stat": {"exists": pending != "ca"}},
            "openbao_haproxy_binary_path": str(binary_dir / "haproxy"),
            "keepalived_vip_script_group_result": {"changed": pending == "group"},
            "keepalived_vip_script_user_result": {"changed": pending == "user"},
        }
        playbook = tmp_path / "playbook.yml"
        playbook.write_text(yaml.safe_dump([{
            "name": "Exercise shipped read-only package probes",
            "hosts": "localhost", "gather_facts": False,
            "vars": variables,
            "environment": {"PATH": f"{binary_dir}:{os.environ['PATH']}"},
            "tasks": [{"ansible.builtin.import_tasks": str(snippet)}],
        }]), encoding="utf-8")
        result = command_runner.run([
            "ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook),
            *(["--check"] if check else []),
        ], timeout=15)
        observed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
        expected = [[str(binary_dir / "rpm"), "-q", "--qf",
                     "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}", package]]
        if role == "openbao_haproxy" and rpm_rc == 0 and rpm_output is None:
            expected.append([str(binary_dir / "haproxy"), "-vv"])
        assert observed == ([] if check and pending else expected), result.diagnostics()
        assert "changed=0" in result.stdout, result.diagnostics()
        return result

    return run


@pytest.mark.parametrize("role", TASK_NAMES)
@pytest.mark.parametrize("check", [True, False], ids=["check", "normal"])
def test_installed_probes_are_read_only(probes, role, check):
    result = probes(role, check=check).assert_success()
    assert "skipped=0" in result.stdout


@pytest.mark.parametrize(("role", "pending"), [
    ("openbao_haproxy", "package"),
    ("openbao_haproxy", "ca"),
    ("keepalived_vip", "package"),
    ("keepalived_vip", "group"),
    ("keepalived_vip", "user"),
])
def test_fresh_check_defers_probes(probes, role, pending):
    result = probes(role, pending=pending).assert_success()
    assert f"skipped={len(TASK_NAMES[role]) - 1}" in result.stdout


@pytest.mark.parametrize("role", TASK_NAMES)
@pytest.mark.parametrize("failure", ["nevra", "query"])
def test_package_failures_remain_strict(probes, role, failure):
    if failure == "nevra":
        result = probes(role, rpm_output="wrong-0:1.0-1.el10.x86_64")
        assert_failed_with(result, "does not match required")
    else:
        result = probes(role, rpm_rc=7)
        assert_failed_with(result, "non-zero return code")
        assert "rc: 7" in result.stdout, result.diagnostics()


@pytest.mark.parametrize("features", [PROMETHEUS, OPENSSL], ids=["missing-openssl", "missing-prometheus"])
def test_missing_features_remain_strict(probes, features):
    assert_failed_with(
        probes("openbao_haproxy", features=features),
        "requires a build with OpenSSL and the Prometheus",
    )


def test_feature_query_failure_remains_strict(probes):
    result = probes("openbao_haproxy", haproxy_rc=8)
    assert_failed_with(result, "non-zero return code")
    assert "rc: 8" in result.stdout, result.diagnostics()


def test_shipped_task_files_syntax(repo_root, tmp_path, command_runner):
    playbook = tmp_path / "syntax.yml"
    playbook.write_text(yaml.safe_dump([{
        "name": "Syntax check the two affected task files",
        "hosts": "localhost", "gather_facts": False,
        "tasks": [
            {"ansible.builtin.import_tasks": str(repo_root / f"roles/{role}/tasks/main.yml")}
            for role in TASK_NAMES
        ],
    }]), encoding="utf-8")
    run_playbook(command_runner, playbook, syntax_check=True, timeout=15).assert_success()
