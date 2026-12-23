from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import signal
import subprocess
import termios
import time
from pathlib import Path

import pytest
import yaml

from ansible_test_helpers import assert_failed_with, run_playbook
from conftest import CommandRunner
from test_openbao_edge_guard import shadow_edge_tasks


FIXTURE = "tests/fixtures/openbao-bootstrap/inventory.yml"
START_PLAYBOOK = "playbooks/maintenance/openbao-bootstrap-start.yml"
COMPLETE_PLAYBOOK = "playbooks/maintenance/openbao-bootstrap-complete.yml"
HAPROXY_PLAYBOOK = "playbooks/maintenance/openbao-haproxy-activate.yml"
STATUS_PLAYBOOK = "playbooks/maintenance/openbao-status.yml"


def _environment(repo_root: Path, path_prefix: Path | None = None) -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "ANSIBLE_FORCE_COLOR": "0",
            "ANSIBLE_ROLES_PATH": os.pathsep.join(
                [
                    str(repo_root / "tests/fixtures/openbao-bootstrap/roles"),
                    str(repo_root / "roles"),
                ]
            ),
        }
    )
    if path_prefix is not None:
        environment["PATH"] = os.pathsep.join(
            [str(path_prefix), environment.get("PATH", "")]
        )
    return environment


def _run_tty_playbook(
    repo_root: Path,
    playbook: str,
    root: Path,
    approval_pattern: str,
    *,
    variables: dict[str, object] | None = None,
    approval: str | None = None,
    path_prefix: Path | None = None,
    timeout: float = 45,
) -> tuple[int, str]:
    extra_vars: dict[str, object] = {"openbao_test_root": str(root)}
    extra_vars.update(variables or {})
    environment = _environment(repo_root, path_prefix)
    if playbook == HAPROXY_PLAYBOOK:
        playbook = str(shadow_edge_tasks(repo_root, root, 'haproxy'))
        environment['ANSIBLE_ACTION_PLUGINS'] = str(root / 'action_plugins')
    command = [
        "ansible-playbook",
        "-i",
        str(repo_root / FIXTURE),
        str(repo_root / playbook),
        "--limit",
        "openbao",
        "--extra-vars",
        json.dumps(extra_vars, separators=(",", ":")),
    ]
    master_fd, slave_fd = pty.openpty()

    def establish_controlling_terminal() -> None:
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    process = subprocess.Popen(
        command,
        cwd=repo_root,
        env=environment,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=establish_controlling_terminal,
    )
    os.close(slave_fd)
    output = bytearray()
    approval_sent = False
    deadline = time.monotonic() + timeout
    try:
        while process.poll() is None:
            if time.monotonic() >= deadline:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
                raise AssertionError(output.decode(errors="replace"))
            readable, _, _ = select.select([master_fd], [], [], 0.1)
            if not readable:
                continue
            try:
                output.extend(os.read(master_fd, 65536))
            except OSError:
                break
            rendered = output.decode(errors="replace")
            match = re.search(r"Type exactly (" + approval_pattern + r")", rendered)
            if match and not approval_sent:
                time.sleep(0.2)
                os.write(master_fd, ((approval or match.group(1)) + "\r").encode())
                approval_sent = True
    finally:
        os.close(master_fd)
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
    return process.returncode, output.decode(errors="replace")


def _run_start_playbook(
    repo_root: Path,
    root: Path,
    *,
    variables: dict[str, object] | None = None,
    timeout: float = 45,
) -> tuple[int, str]:
    extra_vars: dict[str, object] = {"openbao_test_root": str(root)}
    extra_vars.update(variables or {})
    result = subprocess.run(
        [
            "ansible-playbook",
            "-i",
            str(repo_root / FIXTURE),
            str(repo_root / START_PLAYBOOK),
            "--limit",
            "openbao",
            "--extra-vars",
            json.dumps(extra_vars, separators=(",", ":")),
        ],
        cwd=repo_root,
        env=_environment(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    return result.returncode, result.stdout


def _run_complete_playbook(
    repo_root: Path,
    root: Path,
    *,
    check_mode: bool = False,
    variables: dict[str, object] | None = None,
    timeout: float = 45,
) -> tuple[int, str]:
    extra_vars: dict[str, object] = {"openbao_test_root": str(root)}
    extra_vars.update(variables or {})
    command = [
        "ansible-playbook",
        "-i",
        str(repo_root / FIXTURE),
        str(repo_root / COMPLETE_PLAYBOOK),
        "--limit",
        "openbao",
        "--extra-vars",
        json.dumps(extra_vars, separators=(",", ":")),
    ]
    if check_mode:
        command.append("--check")
    result = subprocess.run(
        command,
        cwd=repo_root,
        env=_environment(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    return result.returncode, result.stdout


def _complete_pattern() -> str:
    return (
        r"complete-openbao-bootstrap\|"
        r"bao-bootstrap-1,bao-bootstrap-2,bao-bootstrap-3\|"
        r"[a-f0-9]{64}\|shamir-5-of-3"
    )


def _haproxy_pattern() -> str:
    return r"activate-openbao-haproxy\|[a-f0-9]{32}\|[a-f0-9]{64}"


def test_openbao_bootstrap_source_keeps_custody_outside_ansible(
    repo_root: Path,
) -> None:
    sources = "\n".join(
        (repo_root / path).read_text(encoding="utf-8")
        for path in (
            START_PLAYBOOK,
            COMPLETE_PLAYBOOK,
            HAPROXY_PLAYBOOK,
            "playbooks/maintenance/tasks/openbao-haproxy-preflight.yml",
            "playbooks/maintenance/tasks/openbao-edge-prepare.yml",
            "playbooks/maintenance/tasks/openbao-edge-acquire.yml",
            "playbooks/maintenance/tasks/openbao-edge-release.yml",
            "roles/openbao/tasks/bootstrap_pending_preflight.yml",
        )
    )
    for fragment in (
        "ansible_limit is defined",
        "shamir-5-of-3",
        "ansible.builtin.pause:",
        "bootstrap_preflight.yml",
        "bootstrap_pending_preflight.yml",
        "activation_enable.yml",
        "openbao_status",
    ):
        assert fragment in sources
    assert "operator init" not in sources
    assert "operator unseal" not in sources
    assert "unseal_key" not in sources
    assert "root_token" not in sources
    start_source = (repo_root / START_PLAYBOOK).read_text(encoding="utf-8")
    preflight_source = (
        repo_root / "roles/openbao/tasks/bootstrap_preflight.yml"
    ).read_text(encoding="utf-8")
    assert "ansible.builtin.pause:" not in start_source
    assert "openbao_bootstrap_ready" in preflight_source


def test_openbao_bootstrap_completion_has_promptless_check_apply_boundary(
    repo_root: Path,
) -> None:
    source = (repo_root / COMPLETE_PLAYBOOK).read_text(encoding="utf-8")
    preflight = (
        repo_root / "roles/openbao/tasks/bootstrap_pending_preflight.yml"
    ).read_text(encoding="utf-8")
    status = (repo_root / "roles/openbao_status/tasks/status.yml").read_text(
        encoding="utf-8"
    )
    raft = (repo_root / "roles/openbao_status/tasks/observe_raft.yml").read_text(
        encoding="utf-8"
    )

    assert "ansible.builtin.pause:" not in source
    assert "not ansible_check_mode" not in preflight
    assert "shamir-5-of-3 custody ceremony and status identity" in preflight
    assert source.count("when: not ansible_check_mode") == 4
    assert status.count("check_mode: false") >= 2
    assert "check_mode: false" in raft


def test_openbao_bootstrap_status_fixed_entry_selection(repo_root: Path) -> None:
    plays = yaml.safe_load((repo_root / COMPLETE_PLAYBOOK).read_text())
    status_tasks = [
        task for play in plays for task in play["tasks"]
        if task.get("ansible.builtin.include_role", {}).get("name") == "openbao_status"
    ]
    assert len(status_tasks) == 2
    for task in status_tasks:
        assert task["ansible.builtin.include_role"]["tasks_from"] == (
            "{{ 'bootstrap_complete_ssh.yml' if openbao_bootstrap_status_via_ssh "
            "| default(false) else 'main.yml' }}"
        )
        assert task["run_once"] is True
    defaults = yaml.safe_load((repo_root / "roles/openbao/defaults/main.yml").read_text())
    assert defaults["openbao_bootstrap_status_via_ssh"] is False
    main = yaml.safe_load((repo_root / "roles/openbao_status/tasks/main.yml").read_text())
    assert main[0]["ansible.builtin.include_tasks"] == "status.yml"
    assert main[0]["vars"]["_openbao_status_via_ssh"] is False


@pytest.mark.parametrize("value", ["true", 1])
def test_openbao_bootstrap_completion_rejects_nonboolean_status_optin(
    repo_root: Path, isolated_test_dir: Path, value: object,
) -> None:
    code, output = _run_complete_playbook(
        repo_root, isolated_test_dir, check_mode=True,
        variables={"openbao_bootstrap_status_via_ssh": value},
    )
    assert code != 0
    assert "consistent boolean SSH status opt-in" in output
    assert "Inspect local pending OpenBao bootstrap state" not in output


def test_openbao_bootstrap_completion_check_qualifies_without_mutation(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    marker_paths = sorted(isolated_test_dir.glob("*-bootstrap.json"))
    marker_contents = {path.name: path.read_bytes() for path in marker_paths}

    complete_code, complete_output = _run_complete_playbook(
        repo_root,
        isolated_test_dir,
        check_mode=True,
    )

    assert complete_code == 0, complete_output
    assert "Record mocked strict OpenBao status" in complete_output
    assert "Enable persistent OpenBao activation" in complete_output
    assert "skipping" in complete_output
    assert not list(isolated_test_dir.glob("*.container"))
    assert {
        path.name: path.read_bytes() for path in sorted(marker_paths)
    } == marker_contents


def test_openbao_status_token_has_bounded_outside_git_lifecycle(
    repo_root: Path,
) -> None:
    runbook = (repo_root / "docs/services/openbao/bootstrap.md").read_text(encoding="utf-8")
    private_workflow = (repo_root / "docs/private-workflow.md").read_text(
        encoding="utf-8"
    )
    openbao_readme = (repo_root / "roles/openbao/README.md").read_text(
        encoding="utf-8"
    )
    status_readme = (repo_root / "roles/openbao_status/README.md").read_text(
        encoding="utf-8"
    )
    start_playbook = (repo_root / START_PLAYBOOK).read_text(encoding="utf-8")
    inventory = (
        repo_root / "inventories/dev/group_vars/openbao.yml.example"
    ).read_text(encoding="utf-8")

    for fragment in (
        "-no-default-policy",
        "-type=service",
        "-orphan",
        "-renewable=false",
        "-ttl=2160h",
        "-explicit-max-ttl=2160h",
        "auth.lease_duration",
        "7776000",
        ".config/platform-infrastructure/config/openbao/dev/status.token",
        "make status-openbao ENV=dev LIMIT=openbao",
    ):
        assert fragment in runbook

    assert 'path "sys/audit"' in runbook
    assert 'capabilities = ["read", "sudo"]' in runbook
    assert "OpenBao tokens" in private_workflow
    assert "read` plus `sudo` on `sys/audit" in private_workflow
    assert "owner-private `0600` file" in private_workflow
    assert "until named administrator authentication is configured" in openbao_readme
    assert "operational lifecycle installs it with `0600`" in status_readme
    assert "until named administrator authentication is verified" in start_playbook
    assert "revoke the initial root token" not in start_playbook
    assert "PLATFORM_INFRASTRUCTURE_CONFIG_DIR" in inventory
    assert "/openbao/dev/status.token" in inventory


def test_openbao_bootstrap_verifies_leaf_with_explicit_ca_chain(
    repo_root: Path,
) -> None:
    tasks = yaml.safe_load(
        (repo_root / "roles/openbao/tasks/bootstrap_preflight.yml").read_text(
            encoding="utf-8"
        )
    )
    verification = next(
        task
        for task in tasks
        if task["name"] == "Verify staged OpenBao certificate identities"
    )

    assert verification["ansible.builtin.command"]["argv"] == [
        "openssl",
        "verify",
        "-CAfile",
        "{{ openbao_tls_ca_path }}",
        "-untrusted",
        "{{ openbao_tls_custody.host_cert_path | dirname }}/ca-chain.crt",
        "-verify_hostname",
        "{{ item }}",
        "{{ openbao_tls_custody.host_cert_path | dirname }}/tls.crt",
    ]
    assert verification["loop"] == [
        "{{ openbao_node_dns }}",
        "{{ openbao_service_dns }}",
    ]


def test_openbao_bootstrap_requires_canonical_member_resolution(
    repo_root: Path,
) -> None:
    tasks = yaml.safe_load(
        (repo_root / "roles/openbao/tasks/bootstrap_preflight.yml").read_text(
            encoding="utf-8"
        )
    )
    resolution = next(
        task
        for task in tasks
        if task["name"] == "Resolve canonical OpenBao bootstrap member addresses"
    )
    requirement = next(
        task
        for task in tasks
        if task["name"] == "Require canonical OpenBao bootstrap member resolution"
    )

    assert resolution["ansible.builtin.command"]["argv"] == [
        "getent",
        "ahostsv4",
        "{{ item.dns }}",
    ]
    assert resolution["loop"] == "{{ openbao_cluster_members }}"
    assert resolution["failed_when"] is False
    assert "item.rc == 0" in requirement["ansible.builtin.assert"]["that"]
    assert "item.item.address" in "\n".join(
        requirement["ansible.builtin.assert"]["that"]
    )
    assert "difference" in "\n".join(requirement["ansible.builtin.assert"]["that"])


@pytest.mark.parametrize(
    ("addresses", "member_name", "return_code", "should_pass"),
    [
        (["192.0.2.10"], "bao-1", 0, True),
        ([], "bao-1", 2, False),
        (["192.0.2.11"], "bao-1", 0, False),
        (["192.0.2.10", "192.0.2.11"], "bao-1", 0, False),
        (["127.0.0.1", "192.0.2.10"], "localhost", 0, True),
    ],
)
def test_openbao_bootstrap_member_resolution_behavior(
    addresses: list[str],
    member_name: str,
    return_code: int,
    should_pass: bool,
    repo_root: Path,
    command_runner: CommandRunner,
    isolated_test_dir: Path,
) -> None:
    tasks = yaml.safe_load(
        (repo_root / "roles/openbao/tasks/bootstrap_preflight.yml").read_text(
            encoding="utf-8"
        )
    )
    requirement = next(
        task
        for task in tasks
        if task["name"] == "Require canonical OpenBao bootstrap member resolution"
    )
    result_entry = {
        "rc": return_code,
        "stdout_lines": [f"{address} STREAM bao-1" for address in addresses],
        "item": {
            "name": member_name,
            "node_id": "bao-1",
            "address": "192.0.2.10",
            "dns": "bao-1.test.invalid",
        },
    }
    playbook = isolated_test_dir / "resolution-gate.yml"
    playbook.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Test OpenBao member resolution gate",
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "openbao_bootstrap_member_resolution": {
                            "results": [result_entry]
                        }
                    },
                    "tasks": [requirement],
                }
            ],
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    result = run_playbook(command_runner, playbook)

    if should_pass:
        result.assert_success()
    else:
        assert_failed_with(result, "must resolve to its canonical IPv4 address")


def test_openbao_smoke_and_rollback_source_contract(repo_root: Path) -> None:
    smoke = (repo_root / "playbooks/openbao-smoke.yml").read_text(encoding="utf-8")
    assert "ansible.builtin.import_tasks: tasks/openbao-smoke.yml" in smoke
    smoke = (repo_root / "playbooks/tasks/openbao-smoke.yml").read_text(encoding="utf-8")
    rollback = (
        repo_root / "roles/openbao_haproxy/tasks/activation_rollback.yml"
    ).read_text(encoding="utf-8")
    for fragment in (
        "openbao_smoke_active_observations",
        "runtime cluster identity does not match active markers",
        "--noproxy",
        "--connect-timeout",
        "--max-time",
    ):
        assert fragment in smoke
    assert "stdout == 'inactive'" in rollback
    assert "stdout == 'disabled'" in rollback


def test_openbao_bootstrap_unmasks_start_and_remasks_rollback(
    repo_root: Path,
) -> None:
    start = (repo_root / "roles/openbao/tasks/bootstrap_start.yml").read_text(
        encoding="utf-8"
    )
    rollback = (
        repo_root / "roles/openbao/tasks/bootstrap_rollback.yml"
    ).read_text(encoding="utf-8")

    assert start.index("masked: false") < start.index("state: started")
    assert "masked: true" in rollback


@pytest.mark.parametrize(
    "playbook",
    [START_PLAYBOOK, COMPLETE_PLAYBOOK, HAPROXY_PLAYBOOK],
)
def test_openbao_bootstrap_playbook_syntax(
    playbook: str, repo_root: Path, command_runner: CommandRunner
) -> None:
    run_playbook(
        command_runner,
        repo_root / playbook,
        inventory=repo_root / "inventories/dev/hosts.yml.example",
        syntax_check=True,
    ).assert_success()


def test_openbao_bootstrap_rejects_omitted_limit(
    repo_root: Path, command_runner: CommandRunner, isolated_test_dir: Path
) -> None:
    result = run_playbook(
        command_runner,
        repo_root / START_PLAYBOOK,
        inventory=repo_root / FIXTURE,
        extra_vars=({"openbao_test_root": str(isolated_test_dir)},),
        environment=_environment(repo_root),
    )
    assert_failed_with(result, "requires an explicit limit selecting exactly")


def test_openbao_bootstrap_accepts_non_tty_start(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    returncode, output = _run_start_playbook(repo_root, isolated_test_dir)
    assert returncode == 0, output


def test_openbao_bootstrap_rejects_closed_private_readiness_gate(
    repo_root: Path, command_runner: CommandRunner, isolated_test_dir: Path
) -> None:
    result = run_playbook(
        command_runner,
        repo_root / START_PLAYBOOK,
        inventory=repo_root / FIXTURE,
        extra_vars=(
            {
                "openbao_test_root": str(isolated_test_dir),
                "openbao_bootstrap_ready": False,
            },
        ),
        limit="openbao",
        environment=_environment(repo_root),
    )
    assert_failed_with(result, "requires explicit readiness")
    assert not list(isolated_test_dir.glob("*-rollback"))


def test_openbao_bootstrap_rejects_post_validation_drift(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    returncode, output = _run_start_playbook(
        repo_root,
        isolated_test_dir,
        variables={"openbao_bootstrap_test_drift": True},
    )
    assert returncode != 0
    assert "evidence changed after initial validation" in output


def test_openbao_bootstrap_rolls_back_failed_pristine_start(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    returncode, output = _run_start_playbook(
        repo_root,
        isolated_test_dir,
        variables={"openbao_bootstrap_test_start_failure_host": "bao-bootstrap-2"},
    )
    assert returncode != 0
    assert "failed before initialization" in output
    assert "Mocked OpenBao bootstrap start failed." in output
    assert '"host": "bao-bootstrap-2"' in output
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        assert (isolated_test_dir / f"{host}-rollback").exists()


def test_openbao_bootstrap_rolls_back_failed_marker_publication(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    returncode, output = _run_start_playbook(
        repo_root,
        isolated_test_dir,
        variables={"openbao_bootstrap_test_publish_failure_host": "bao-bootstrap-2"},
    )
    assert returncode != 0
    assert "pending-marker publication failed" in output
    assert "Mocked OpenBao marker publication failed." in output
    assert '"host": "bao-bootstrap-2"' in output
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        assert (isolated_test_dir / f"{host}-rollback").exists()
        assert not (isolated_test_dir / f"{host}-bootstrap.json").exists()


def test_openbao_bootstrap_cleans_markers_after_publication_rollback_failure(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    returncode, output = _run_start_playbook(
        repo_root,
        isolated_test_dir,
        variables={
            "openbao_bootstrap_test_publish_failure_host": "bao-bootstrap-2",
            "openbao_bootstrap_test_rollback_failure_host": "bao-bootstrap-1",
        },
    )
    assert returncode != 0
    assert "pending-marker publication failed" in output
    assert "Mocked OpenBao bootstrap rollback failed." in output
    assert '"phase": "service rollback"' in output
    assert '"host": "bao-bootstrap-1"' in output
    assert not (isolated_test_dir / "bao-bootstrap-1-rollback").exists()
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        assert not (isolated_test_dir / f"{host}-bootstrap.json").exists()


def test_openbao_bootstrap_reports_publication_marker_cleanup_failure(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    returncode, output = _run_start_playbook(
        repo_root,
        isolated_test_dir,
        variables={
            "openbao_bootstrap_test_publish_failure_host": "bao-bootstrap-2",
            "openbao_bootstrap_test_cleanup_failure_host": "bao-bootstrap-1",
        },
    )
    assert returncode != 0
    assert "pending-marker publication failed" in output
    assert "Mocked OpenBao marker cleanup failed." in output
    assert '"phase": "marker cleanup"' in output
    assert '"host": "bao-bootstrap-1"' in output
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        assert (isolated_test_dir / f"{host}-rollback").exists()
    assert (isolated_test_dir / "bao-bootstrap-1-bootstrap.json").exists()
    assert not (isolated_test_dir / "bao-bootstrap-2-bootstrap.json").exists()
    assert not (isolated_test_dir / "bao-bootstrap-3-bootstrap.json").exists()


def test_openbao_bootstrap_completion_and_haproxy_activation(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    ca_path = isolated_test_dir / "ca.crt"
    ca_path.write_text("test-ca\n", encoding="utf-8")

    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output

    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output

    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        marker = json.loads(
            (isolated_test_dir / f"{host}-bootstrap.json").read_text(
                encoding="utf-8"
            )
        )
        assert marker["state"] == "active"
        assert marker["cluster_id"] == "test-cluster"
        assert marker["audit_config_checksum"] == "a" * 64

    fake_bin = isolated_test_dir / "bin"
    fake_bin.mkdir()
    fake_curl = fake_bin / "curl"
    fake_curl.write_text("#!/bin/sh\nprintf 200\n", encoding="utf-8")
    fake_curl.chmod(0o755)
    fake_systemctl = fake_bin / "systemctl"
    fake_systemctl.write_text("#!/bin/sh\nprintf enabled\n", encoding="utf-8")
    fake_systemctl.chmod(0o755)
    haproxy_code, haproxy_output = _run_tty_playbook(
        repo_root,
        HAPROXY_PLAYBOOK,
        isolated_test_dir,
        _haproxy_pattern(),
        path_prefix=fake_bin,
    )
    assert haproxy_code == 0, haproxy_output
    assert not list(isolated_test_dir.glob('*-edge-lock'))
    assert len(list(isolated_test_dir.glob('*-consumed-*'))) == 3


def test_openbao_completion_recovers_missing_pending_marker(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    (isolated_test_dir / "bao-bootstrap-2-bootstrap.json").unlink()

    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output
    marker = json.loads(
        (isolated_test_dir / "bao-bootstrap-2-bootstrap.json").read_text(
            encoding="utf-8"
        )
    )
    assert marker["state"] == "active"


def test_openbao_completion_upgrades_legacy_pending_markers(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        marker_path = isolated_test_dir / f"{host}-bootstrap.json"
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        marker.pop("audit_config_checksum")
        marker_path.write_text(json.dumps(marker), encoding="utf-8")

    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        marker = json.loads(
            (isolated_test_dir / f"{host}-bootstrap.json").read_text(
                encoding="utf-8"
            )
        )
        assert marker["audit_config_checksum"] == "a" * 64


def test_openbao_completion_rejects_audit_checksum_drift(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    marker_path = isolated_test_dir / "bao-bootstrap-2-bootstrap.json"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    marker["audit_config_checksum"] = "b" * 64
    marker_path.write_text(json.dumps(marker), encoding="utf-8")

    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code != 0
    assert "Mocked OpenBao declarative audit checksum changed" in complete_output


def test_openbao_completion_rejects_all_missing_pending_markers(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        (isolated_test_dir / f"{host}-bootstrap.json").unlink()

    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code != 0
    assert "Existing OpenBao markers do not match" in complete_output


def test_openbao_completion_resumes_partial_enablement(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output

    failed_code, failed_output = _run_tty_playbook(
        repo_root,
        COMPLETE_PLAYBOOK,
        isolated_test_dir,
        _complete_pattern(),
        variables={"openbao_bootstrap_test_enable_failure_host": "bao-bootstrap-2"},
    )
    assert failed_code != 0
    assert "Mocked persistent OpenBao activation failed" in failed_output

    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output


def test_openbao_completion_resumes_partial_active_marker_publication(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output

    marker_path = isolated_test_dir / "bao-bootstrap-1-bootstrap.json"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    marker.update({"state": "active", "cluster_id": "test-cluster"})
    marker_path.write_text(json.dumps(marker), encoding="utf-8")
    (isolated_test_dir / "bao-bootstrap-1.container").write_text(
        "active-openbao", encoding="utf-8"
    )

    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        active_marker = json.loads(
            (isolated_test_dir / f"{host}-bootstrap.json").read_text(
                encoding="utf-8"
            )
        )
        assert active_marker["state"] == "active"
        assert active_marker["cluster_id"] == "test-cluster"
        assert active_marker["cluster_signature"] == marker["cluster_signature"]


def test_openbao_completion_rejects_final_cluster_identity_drift(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output

    complete_code, complete_output = _run_tty_playbook(
        repo_root,
        COMPLETE_PLAYBOOK,
        isolated_test_dir,
        _complete_pattern(),
        variables={"openbao_bootstrap_test_final_cluster_drift": True},
    )
    assert complete_code != 0
    assert "cluster identity changed during persistent activation" in complete_output


def test_openbao_haproxy_rejects_running_keepalived_before_approval(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output

    haproxy_code, haproxy_output = _run_tty_playbook(
        repo_root,
        HAPROXY_PLAYBOOK,
        isolated_test_dir,
        _haproxy_pattern(),
        variables={"openbao_haproxy_test_keepalived_running": True},
    )
    assert haproxy_code != 0
    assert "actual inactive and boot-disabled edge services" in haproxy_output
    assert "Observed Keepalived state=running status=disabled" in haproxy_output
    assert 'Type exactly' not in haproxy_output
    assert not list(isolated_test_dir.glob('*-edge-lock'))


def test_openbao_haproxy_rejects_staged_config_drift_after_approval(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output

    haproxy_code, haproxy_output = _run_tty_playbook(
        repo_root,
        HAPROXY_PLAYBOOK,
        isolated_test_dir,
        _haproxy_pattern(),
        variables={"openbao_haproxy_test_config_drift": True},
    )
    assert haproxy_code != 0
    assert "Verify the same OpenBao HAProxy activation plan before mutation" in haproxy_output
    assert not list(isolated_test_dir.glob('*-haproxy-rollback'))


def test_openbao_status_rejects_active_marker_cluster_drift(
    repo_root: Path, command_runner: CommandRunner, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output

    marker_path = isolated_test_dir / "bao-bootstrap-2-bootstrap.json"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    marker["cluster_id"] = "unexpected-cluster"
    marker_path.write_text(json.dumps(marker), encoding="utf-8")

    result = run_playbook(
        command_runner,
        repo_root / STATUS_PLAYBOOK,
        inventory=repo_root / FIXTURE,
        extra_vars=({"openbao_test_root": str(isolated_test_dir)},),
        limit="openbao",
        environment=_environment(repo_root),
    )
    assert_failed_with(result, "requires one exact marked active cluster")


def test_openbao_status_rejects_malformed_active_marker_signature(
    repo_root: Path, command_runner: CommandRunner, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output

    marker_path = isolated_test_dir / "bao-bootstrap-2-bootstrap.json"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    marker["cluster_signature"] = "invalid"
    marker_path.write_text(json.dumps(marker), encoding="utf-8")

    result = run_playbook(
        command_runner,
        repo_root / STATUS_PLAYBOOK,
        inventory=repo_root / FIXTURE,
        extra_vars=({"openbao_test_root": str(isolated_test_dir)},),
        limit="openbao",
        environment=_environment(repo_root),
    )
    assert_failed_with(result, "marker identity is invalid")


def test_openbao_haproxy_path_failure_rolls_back_every_host(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output

    fake_bin = isolated_test_dir / "failing-bin"
    fake_bin.mkdir()
    fake_curl = fake_bin / "curl"
    fake_curl.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_curl.chmod(0o755)
    fake_systemctl = fake_bin / "systemctl"
    fake_systemctl.write_text("#!/bin/sh\nprintf enabled\n", encoding="utf-8")
    fake_systemctl.chmod(0o755)

    haproxy_code, haproxy_output = _run_tty_playbook(
        repo_root,
        HAPROXY_PLAYBOOK,
        isolated_test_dir,
        _haproxy_pattern(),
        path_prefix=fake_bin,
    )
    assert haproxy_code != 0
    assert "path qualification failed" in haproxy_output
    assert not list(isolated_test_dir.glob('*-edge-lock'))
    for host in ("bao-bootstrap-1", "bao-bootstrap-2", "bao-bootstrap-3"):
        assert (
            isolated_test_dir / f"{host}-haproxy-rollback"
        ).exists(), haproxy_output


def test_openbao_haproxy_reports_unverified_path_rollback(
    repo_root: Path, isolated_test_dir: Path
) -> None:
    start_code, start_output = _run_start_playbook(repo_root, isolated_test_dir)
    assert start_code == 0, start_output
    complete_code, complete_output = _run_tty_playbook(
        repo_root, COMPLETE_PLAYBOOK, isolated_test_dir, _complete_pattern()
    )
    assert complete_code == 0, complete_output

    fake_bin = isolated_test_dir / "unverified-bin"
    fake_bin.mkdir()
    fake_curl = fake_bin / "curl"
    fake_curl.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_curl.chmod(0o755)
    fake_systemctl = fake_bin / "systemctl"
    fake_systemctl.write_text("#!/bin/sh\nprintf enabled\n", encoding="utf-8")
    fake_systemctl.chmod(0o755)

    haproxy_code, haproxy_output = _run_tty_playbook(
        repo_root,
        HAPROXY_PLAYBOOK,
        isolated_test_dir,
        _haproxy_pattern(),
        variables={"openbao_haproxy_test_rollback_failure_host": "bao-bootstrap-2"},
        path_prefix=fake_bin,
    )
    assert haproxy_code != 0
    assert "Unverified rollback hosts: bao-bootstrap-2" in haproxy_output
    assert (isolated_test_dir / "bao-bootstrap-1-haproxy-rollback").exists()
    assert not (isolated_test_dir / "bao-bootstrap-2-haproxy-rollback").exists()
    assert (isolated_test_dir / "bao-bootstrap-3-haproxy-rollback").exists()
    assert sorted(path.name for path in isolated_test_dir.glob('*-edge-lock')) == ['bao-bootstrap-2-edge-lock']
