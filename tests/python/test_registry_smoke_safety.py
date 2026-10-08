from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def _task(tasks: list[dict[str, Any]], name: str) -> dict[str, Any]:
    return next(task for task in tasks if task.get("name") == name)


def test_upload_location_is_checked_before_authenticated_put(repo_root: Path) -> None:
    plays = yaml.safe_load((repo_root / "playbooks/registry-smoke.yml").read_text())
    tasks = plays[1]["tasks"]
    guard_index = next(
        index for index, task in enumerate(tasks)
        if task.get("name") == "Require same-origin HTTPS OCI upload location"
    )
    push_index = next(
        index for index, task in enumerate(tasks)
        if task.get("name") == "Push OCI config blob"
    )
    assert guard_index < push_index
    checks = "\n".join(tasks[guard_index]["ansible.builtin.assert"]["that"])
    assert "urlsplit('scheme') == 'https'" in checks
    assert "urlsplit('hostname')" in checks
    assert "urlsplit('port')" in checks
    assert "urlsplit('fragment')" in checks
    assert "not zot_registry_smoke_config_upload.location.startswith('//')" in checks
    assert tasks[push_index]["ansible.builtin.uri"]["follow_redirects"] == "none"
    for play in plays[:2]:
        for task in play["tasks"]:
            uri = task.get("ansible.builtin.uri")
            if uri and "url_username" in uri:
                assert uri["follow_redirects"] == "none"


def test_upload_location_guard_matrix(repo_root, isolated_test_dir, command_runner) -> None:
    plays = yaml.safe_load((repo_root / "playbooks/registry-smoke.yml").read_text())
    production_tasks = plays[1]["tasks"]
    guard = _task(production_tasks, "Require same-origin HTTPS OCI upload location")
    build = _task(production_tasks, "Build OCI config blob upload URL")
    cases = [
        {"name": "relative", "location": "/v2/repo/uploads/1?state=x", "valid": True},
        {"name": "absolute", "location": "https://registry.test/v2/repo/uploads/1", "valid": True},
        {"name": "http", "location": "http://registry.test/v2/repo/uploads/1", "valid": False},
        {"name": "cross-origin", "location": "https://other.test/v2/repo/uploads/1", "valid": False},
        {"name": "other-port", "location": "https://registry.test:5443/v2/repo/uploads/1", "valid": False},
        {"name": "scheme-relative", "location": "//other.test/v2/repo/uploads/1", "valid": False},
        {"name": "userinfo", "location": "https://user@registry.test/v2/repo/uploads/1", "valid": False},
        {"name": "fragment", "location": "/v2/repo/uploads/1#fragment", "valid": False},
        {"name": "backslash", "location": "/v2/repo\\uploads/1", "valid": False},
    ]
    case_file = isolated_test_dir / "case.yml"
    case_file.write_text(yaml.safe_dump([
        {"ansible.builtin.set_fact": {"accepted": False}},
        {"block": [guard, build, {"ansible.builtin.set_fact": {"accepted": True}}],
         "rescue": [{"ansible.builtin.debug": {"msg": "rejected"}}]},
        {"ansible.builtin.assert": {
            "that": ["accepted == upload_case.valid"],
            "fail_msg": "Unexpected decision for {{ upload_case.name }}",
        }},
    ], sort_keys=False))
    play = isolated_test_dir / "matrix.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"zot_registry_smoke_base_url": "https://registry.test"},
        "tasks": [{
            "ansible.builtin.include_tasks": str(case_file), "loop": cases,
            "loop_control": {"loop_var": "upload_case", "label": "{{ upload_case.name }}"},
            "vars": {"zot_registry_smoke_config_upload": {"location": "{{ upload_case.location }}"}},
        }],
    }], sort_keys=False))
    result = command_runner.run(["ansible-playbook", "-i", "localhost,", play])
    result.assert_success()
    assert "changed=0" in result.stdout


def test_tool_credentials_use_distinct_temporary_homes_with_always_cleanup(
    repo_root: Path,
) -> None:
    plays = yaml.safe_load((repo_root / "playbooks/registry-smoke.yml").read_text())
    wrapper = _task(plays[2]["tasks"], "Run registry client tools with temporary authentication state")
    block = wrapper["block"]
    cleanup = wrapper["always"]

    podman_tmp = _task(block, "Create temporary Podman authentication directory")
    helm_tmp = _task(block, "Create temporary Helm smoke workspace")
    assert podman_tmp["register"] == "zot_registry_smoke_podman_auth"
    assert helm_tmp["register"] == "zot_registry_smoke_helm_tmp"

    for name in (
        "Pull source hello-world image",
        "Log in to Zot with Podman",
        "Push hello-world image to Zot",
        "Pull hello-world image back from Zot",
    ):
        argv = str(_task(block, name)["ansible.builtin.command"]["argv"])
        assert "--authfile" in argv
        assert "zot_registry_smoke_podman_auth.path" in argv

    for name in (
        "Check Helm client command",
        "Package temporary Helm smoke chart",
        "Log in to Zot with Helm",
        "Push temporary Helm smoke chart to Zot",
        "Pull temporary Helm smoke chart from Zot",
    ):
        environment = _task(block, name)["environment"]
        assert set(environment) == {
            "HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME",
            "HELM_REGISTRY_CONFIG",
        }
        assert all("zot_registry_smoke_helm_tmp.path" in value for value in environment.values())

    removed = {
        task["ansible.builtin.file"]["path"]
        for task in cleanup
        if "ansible.builtin.file" in task
    }
    assert removed == {
        "{{ (zot_registry_smoke_podman_auth | default({})).get('path', '') }}",
        "{{ (zot_registry_smoke_helm_tmp | default({})).get('path', '') }}",
    }


def test_temporary_auth_homes_are_removed_after_failure(
    repo_root, isolated_test_dir, command_runner,
) -> None:
    plays = yaml.safe_load((repo_root / "playbooks/registry-smoke.yml").read_text())
    wrapper = _task(plays[2]["tasks"], "Run registry client tools with temporary authentication state")
    setup_names = {
        "Create temporary Podman authentication directory",
        "Initialize temporary Podman authentication file",
        "Create temporary Helm smoke workspace",
    }
    record = isolated_test_dir / "temporary-paths"
    registry_record = isolated_test_dir / "effective-registry-config"
    inherited_registry = isolated_test_dir / "inherited-registry-config"
    inherited_registry.write_text("unchanged\n")
    helm_environment = _task(wrapper["block"], "Log in to Zot with Helm")["environment"]
    block = [task for task in wrapper["block"] if task.get("name") in setup_names]
    block.extend([
        {"name": "Record temporary paths", "ansible.builtin.copy": {
            "dest": str(record),
            "content": "{{ zot_registry_smoke_podman_auth.path }}\n{{ zot_registry_smoke_helm_tmp.path }}\n",
            "mode": "0600",
        }},
        {"name": "Record effective Helm registry config", "ansible.builtin.command": {
            "argv": ["python3", "-c", "import os, pathlib, sys; pathlib.Path(sys.argv[1]).write_text(os.environ['HELM_REGISTRY_CONFIG'])", str(registry_record)],
        }, "environment": helm_environment, "changed_when": False},
        {"name": "Force client tool failure", "ansible.builtin.fail": {"msg": "forced failure"}},
    ])
    play = isolated_test_dir / "cleanup.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"zot_registry_smoke_image_enabled": True, "zot_registry_smoke_helm_enabled": True},
        "environment": {"HELM_REGISTRY_CONFIG": str(inherited_registry)},
        "tasks": [{"name": wrapper["name"], "block": block, "always": wrapper["always"]}],
    }], sort_keys=False))
    command_runner.run(["ansible-playbook", "-i", "localhost,", play]).assert_failure()
    temporary_paths = record.read_text().splitlines()
    assert registry_record.read_text() == str(Path(temporary_paths[1]) / "registry.json")
    assert inherited_registry.read_text() == "unchanged\n"
    assert all(not Path(path).exists() for path in temporary_paths)
