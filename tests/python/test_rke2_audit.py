"""Small audit-policy checks using the real Ansible tasks and config template."""

from __future__ import annotations

import copy
import json
import stat
import sys

import pytest
import yaml


@pytest.fixture
def audit(repo_root, isolated_test_dir, namespace_root_runner):
    role = repo_root / "roles/rke2"
    config = isolated_test_dir / "rke2"
    config.mkdir()
    logs = isolated_test_dir / "logs"
    variables = yaml.safe_load((role / "defaults/main.yml").read_text()) | {
        "ansible_python_interpreter": sys.executable,
        "rke2_node_role": "server",
        "rke2_bootstrap_host": "localhost",
        "rke2_node_ip": "192.0.2.1",
        "rke2_config_dir": str(config),
        "rke2_config_dir_stat": {"stat": {"exists": True}},
        "rke2_audit_enabled": True,
    }

    def run(*, overrides=None, check=False, tasks=None):
        if tasks is None:
            main = yaml.safe_load((role / "tasks/main.yml").read_text())
            names = {"Validate RKE2 audit configuration", "Stage RKE2 audit policy", "Write RKE2 configuration"}
            tasks = [copy.deepcopy(task) for task in main if task.get("name") in names]
            assert len(tasks) == 3
            for task in tasks:
                if "ansible.builtin.import_tasks" in task:
                    source = role / "tasks" / task["ansible.builtin.import_tasks"]
                    # Relocate only target paths; preserve real ownership, modes and modules.
                    text = source.read_text().replace("/var/lib/rancher/rke2/server/logs", str(logs))
                    text = text.replace("src: audit-policy.yaml", f"src: {role / 'files/audit-policy.yaml'}")
                    target = isolated_test_dir / source.name
                    target.write_text(text)
                    task["ansible.builtin.import_tasks"] = str(target)
                else:
                    task["ansible.builtin.template"]["src"] = str(role / "templates/config.yaml.j2")
        handler = yaml.safe_load((role / "handlers/main.yml").read_text())[0]
        handler.pop("ansible.builtin.systemd_service")
        handler["ansible.builtin.debug"] = {"msg": "AUDIT_RESTART_NOTIFICATION"}
        play = isolated_test_dir / "audit-test.yml"
        play.write_text(yaml.safe_dump([{
            "hosts": "localhost", "connection": "local", "gather_facts": False,
            "become": False, "vars": variables | (overrides or {}),
            "tasks": tasks, "handlers": [handler],
        }]))
        return namespace_root_runner.run([
            "ansible-playbook", "-i", "localhost,", play, *(["--check", "--diff"] if check else []),
        ], timeout=60)

    return run, variables, config, logs


def test_audit_selection_is_server_only(repo_root, audit):
    run, _, _, _ = audit
    template = str(repo_root / "roles/rke2/templates/config.yaml.j2")
    tasks = []
    for node_role, enabled in [("server", True), ("agent", True), ("server", False), ("agent", False)]:
        selected = node_role == "server" and enabled
        tasks.append({
            "vars": {"rke2_node_role": node_role, "rke2_audit_enabled": enabled},
            "block": [
                {"ansible.builtin.set_fact": {
                    "rendered": "{{ lookup('ansible.builtin.template', " + json.dumps(template) + ") | from_yaml }}",
                }},
                {"ansible.builtin.assert": {"that": [
                    f"('audit-policy-file' in rendered) == {selected}",
                    "rendered.get('audit-policy-file', rke2_config_dir ~ '/audit-policy.yaml') == rke2_config_dir ~ '/audit-policy.yaml'",
                    "'profile' not in rendered",
                    "'kube-apiserver-arg' not in rendered",
                ]}},
            ],
        })
    run(tasks=tasks).assert_success()
    defaults = yaml.safe_load((repo_root / "roles/rke2/defaults/main.yml").read_text())
    assert defaults["rke2_audit_enabled"] is False


def test_audit_check_apply_and_replay(audit):
    run, _, config, logs = audit
    policy = config / "audit-policy.yaml"
    native = config / "config.yaml"
    before = run(check=True).assert_success()
    assert not policy.exists() and not native.exists() and not logs.exists()
    assert "AUDIT_RESTART_NOTIFICATION" not in before.stdout

    first = run().assert_success()
    assert "AUDIT_RESTART_NOTIFICATION" in first.stdout
    assert yaml.safe_load(policy.read_text()) == {
        "apiVersion": "audit.k8s.io/v1", "kind": "Policy",
        "omitStages": ["RequestReceived"], "rules": [{"level": "Metadata"}],
    }
    assert stat.S_IMODE(policy.stat().st_mode) == 0o600
    assert stat.S_IMODE(logs.stat().st_mode) == 0o700
    assert yaml.safe_load(native.read_text())["audit-policy-file"] == str(policy)
    snapshot = {path: (path.stat().st_mtime_ns, path.stat().st_ino) for path in (policy, native, logs)}
    for check in (False, True):
        replay = run(check=check).assert_success()
        assert "changed=0" in replay.stdout
        assert "AUDIT_RESTART_NOTIFICATION" not in replay.stdout
        assert snapshot == {path: (path.stat().st_mtime_ns, path.stat().st_ino) for path in snapshot}

    # A repaired managed policy must notify the same restart as configuration changes.
    policy.write_text("apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: None\n")
    repaired = run().assert_success()
    assert "AUDIT_RESTART_NOTIFICATION" in repaired.stdout
    assert yaml.safe_load(policy.read_text())["rules"] == [{"level": "Metadata"}]


def test_audit_disabled_and_agent_preserve_policy(audit):
    run, _, config, logs = audit
    policy = config / "audit-policy.yaml"
    policy.write_text("existing unmanaged policy\n")
    for overrides in ({"rke2_audit_enabled": False}, {"rke2_node_role": "agent"}):
        run(overrides=overrides).assert_success()
        assert policy.read_text() == "existing unmanaged policy\n"
        assert not logs.exists()
        assert "audit-policy-file" not in yaml.safe_load((config / "config.yaml").read_text())


def test_audit_rejects_invalid_inputs_before_writes(repo_root, audit):
    run, _, config, logs = audit
    validator = str(repo_root / "roles/rke2/tasks/validate_audit.yml")
    cases = [{"rke2_audit_enabled": value} for value in ("true", "false", 1, 0, None, [], {})]
    cases += [{"rke2_extra_config": value} for value in (
        [], {"audit-policy-file": "/other/policy.yaml"}, {"audit-policy-file+": "/other/policy.yaml"},
        {"data-dir": "/other"}, {"data-dir+": "/other"},
        {"kube-apiserver-arg": "audit-log-path=-"},
        {"kube-apiserver-arg": [False]},
        {"kube-apiserver-arg": ["audit-log-maxage=1"]},
        {"kube-apiserver-arg+": ["--audit-policy-file=/other"]},
    )]
    tasks = []
    for case in cases:
        tasks.append({"vars": case, "block": [
            {"ansible.builtin.set_fact": {"audit_rejected": False}},
            {"block": [{"ansible.builtin.import_tasks": validator}],
             "rescue": [
                 {"ansible.builtin.assert": {"that": ["ansible_failed_task.action == 'ansible.builtin.assert'"]}},
                 {"ansible.builtin.set_fact": {"audit_rejected": True}},
             ]},
            {"ansible.builtin.assert": {"that": ["audit_rejected"]}},
        ]})
    run(tasks=tasks, check=True).assert_success()
    assert not (config / "audit-policy.yaml").exists() and not logs.exists()


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("destination", ["policy", "log"])
def test_audit_rejects_unsafe_destination_before_config(audit, check, destination):
    run, _, config, logs = audit
    foreign = config / "foreign"
    foreign.write_text("preserve this file\n")
    if destination == "policy":
        (config / "audit-policy.yaml").symlink_to(foreign)
    else:
        logs.mkdir(mode=0o700)
        (logs / "audit.log").symlink_to(foreign)
    result = run(check=check).assert_failure()
    assert "Require safe RKE2 audit paths" in result.stdout
    assert foreign.read_text() == "preserve this file\n"
    assert not (config / "config.yaml").exists()
    if destination == "policy":
        assert not logs.exists()
    else:
        assert not (config / "audit-policy.yaml").exists()
