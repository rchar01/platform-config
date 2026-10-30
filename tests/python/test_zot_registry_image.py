"""Execute image tasks with only Podman/root escalation replaced by local fixtures."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import pytest
import yaml


DIGEST = "a" * 64
REFERENCE = f"nexus.example.test:5443/mirror/zot@sha256:{DIGEST}"
TAG = "ghcr.io/project-zot/zot:v2.1.17"


def metadata(reference=REFERENCE, architecture="amd64"):
    return [{
        "Id": "b" * 64,
        "Digest": "sha256:" + "c" * 64,
        "RepoDigests": [reference] if "@" in reference else [],
        "RepoTags": [reference] if "@" not in reference else None,
        "Os": "linux",
        "Architecture": architecture,
    }]


def leaves(tasks):
    for task in tasks:
        if "block" in task:
            yield from leaves(task["block"])
        else:
            yield task


@pytest.fixture
def image_harness(repo_root, isolated_test_dir, command_runner):
    tasks = yaml.safe_load((repo_root / "roles/zot_registry/tasks/image.yml").read_text())
    log = isolated_test_dir / "podman.jsonl"
    state = isolated_test_dir / "present"
    settings = isolated_test_dir / "settings.json"
    podman = isolated_test_dir / "podman"
    podman.write_text(f"""#!{sys.executable}
import json
import pathlib
import sys
args = sys.argv[1:]
with open({str(log)!r}, 'a') as stream:
    stream.write(json.dumps(args) + '\\n')
settings = json.loads(pathlib.Path({str(settings)!r}).read_text())
state = pathlib.Path({str(state)!r})
if args[:2] == ['image', 'exists']:
    sys.exit(settings.get('exists_rc', 0 if state.exists() else 1))
if args[0] == 'pull':
    if settings.get('pull_rc', 0):
        sys.exit(settings['pull_rc'])
    state.touch()
    sys.exit(0)
if args[:2] == ['image', 'inspect']:
    print(settings['inspect'])
    sys.exit(settings.get('inspect_rc', 0))
sys.exit(99)
""")
    podman.chmod(0o755)
    for task in leaves(tasks):
        if "ansible.builtin.stat" in task:
            assert task["ansible.builtin.stat"]["path"] == "/usr/bin/podman"
            assert task["become"] is True
            task["ansible.builtin.stat"]["path"] = str(podman)
            task["become"] = False
        if task["name"] == "Validate existing Zot Podman executable":
            assertions = task["ansible.builtin.assert"]["that"]
            # Preserve native stat validation under the container fixture owner.
            for field, value in (("uid", os.getuid()), ("gid", os.getgid())):
                original = f"zot_registry_image_podman.stat.{field} == 0"
                assert original in assertions
                assertions[assertions.index(original)] = (
                    f"zot_registry_image_podman.stat.{field} == {value}")
        argv = task.get("ansible.builtin.command", {}).get("argv", [])
        if "/usr/bin/python3" in argv:
            # Rocky's system Python lives at a different path in the dev image.
            argv[argv.index("/usr/bin/python3")] = sys.executable
        if "/usr/bin/podman" in argv:
            # Keep real command, timeout, conditions, parsing and assertions.
            assert task["become"] is True
            assert task["become_user"] == "root"
            argv[argv.index("/usr/bin/podman")] = str(podman)
            task["become"] = False
    task_file = isolated_test_dir / "image.yml"
    task_file.write_text(yaml.safe_dump(tasks, sort_keys=False))

    def run(*, present=False, check=False, ready=None, reference=REFERENCE,
            inspect=None, facts=True, architecture="x86_64", binary="safe", **options):
        if binary == "missing":
            podman.unlink()
        elif binary == "nonexecutable":
            podman.chmod(0o644)
        elif binary == "writable":
            podman.chmod(0o777)
        elif binary == "symlink":
            target = podman.with_name("podman-target")
            podman.rename(target)
            podman.symlink_to(target)
        elif binary == "directory":
            podman.unlink()
            podman.mkdir()
        if present:
            state.touch()
        settings.write_text(json.dumps({
            "inspect": json.dumps(metadata(reference)) if inspect is None else inspect,
            **options,
        }))
        variables = {"zot_registry_image": reference}
        if facts:
            variables.update(ansible_system="Linux", ansible_architecture=architecture)
        if ready is not None:
            variables["registry_zot_image_require_ready"] = ready
        play = [{
            "name": "Exercise real Zot image tasks",
            "hosts": "localhost", "connection": "local", "gather_facts": False,
            "vars": variables,
            "tasks": [
                {"ansible.builtin.include_tasks": str(task_file)},
                {"name": "Expose observed readiness", "ansible.builtin.debug": {
                    "msg": "image-ready={{ zot_registry_image_ready }}"}},
            ],
        }]
        playbook = isolated_test_dir / "play.yml"
        playbook.write_text(yaml.safe_dump(play, sort_keys=False))
        log.write_text("")
        result = command_runner.run([
            "ansible-playbook", "-i", "localhost,", str(playbook),
            *(["--check"] if check else []),
        ], timeout=90)
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        return result, calls

    return run


def test_missing_check_predicts_without_pull(image_harness):
    result, calls = image_harness(check=True)
    result.assert_success()
    assert calls == [["image", "exists", REFERENCE]]
    assert re.search(r"changed=1\s", result.stdout)
    assert "image-ready=False" in result.stdout


def test_fresh_binary_missing_check_predicts_without_podman(image_harness):
    result, calls = image_harness(check=True, binary="missing", facts=False)
    result.assert_success()
    assert calls == []
    assert re.search(r"changed=1\s", result.stdout)
    assert "image-ready=False" in result.stdout


@pytest.mark.parametrize("check,ready", [(False, False), (False, True), (True, True)])
def test_missing_binary_fails_normal_and_readiness(image_harness, check, ready):
    result, calls = image_harness(check=check, ready=ready, binary="missing")
    result.assert_failure()
    assert "Podman is required" in result.stdout
    assert calls == []


@pytest.mark.parametrize("binary", ["nonexecutable", "writable", "symlink", "directory"])
def test_unsafe_binary_fails_even_preparation_check(image_harness, binary):
    result, calls = image_harness(check=True, binary=binary)
    result.assert_failure()
    assert "Unsafe Zot Podman executable" in result.stdout
    assert calls == []


def test_missing_apply_pulls_strict_tls_then_zero_change_replay(image_harness):
    result, calls = image_harness()
    result.assert_success()
    assert calls == [
        ["image", "exists", REFERENCE],
        ["pull", "--tls-verify=true", "--platform", "linux/amd64", REFERENCE],
        ["image", "inspect", REFERENCE],
    ]
    assert "image-ready=True" in result.stdout
    assert re.search(r"changed=1\s", result.stdout)
    replay, calls = image_harness()
    replay.assert_success()
    assert calls == [["image", "exists", REFERENCE], ["image", "inspect", REFERENCE]]
    assert re.search(r"changed=0\s", replay.stdout)


@pytest.mark.parametrize("check", [False, True])
def test_readiness_missing_refuses_without_pull(image_harness, check):
    result, calls = image_harness(check=check, ready=True)
    result.assert_failure()
    assert "readiness-only callers cannot pull" in result.stdout
    assert calls == [["image", "exists", REFERENCE]]


@pytest.mark.parametrize("check", [False, True])
def test_readiness_accepts_index_in_repo_digests(image_harness, check):
    result, calls = image_harness(present=True, check=check, ready=True)
    result.assert_success()
    assert calls == [["image", "exists", REFERENCE], ["image", "inspect", REFERENCE]]
    assert re.search(r"changed=0\s", result.stdout)
    assert "image-ready=True" in result.stdout


@pytest.mark.parametrize("options,expected", [
    ({"exists_rc": 125}, ["image", "exists"]),
    ({"exists_rc": 124}, ["image", "exists"]),
    ({"pull_rc": 125}, ["pull", "--tls-verify=true"]),
    ({"present": True, "inspect_rc": 125}, ["image", "inspect"]),
])
def test_native_failures_stop_the_task_chain(image_harness, options, expected):
    result, calls = image_harness(**options)
    result.assert_failure()
    assert calls[-1][:2] == expected
    assert "image-ready=True" not in result.stdout


@pytest.mark.parametrize("check", [False, True])
def test_wrong_digest_is_rejected_without_repull(image_harness, check):
    value = metadata()
    value[0]["RepoDigests"] = [REFERENCE.replace(DIGEST, "d" * 64)]
    # Matching Digest alone is insufficient: the exact repository must be bound.
    value[0]["Digest"] = "sha256:" + DIGEST
    result, calls = image_harness(present=True, check=check, inspect=json.dumps(value))
    result.assert_failure()
    assert calls == [["image", "exists", REFERENCE], ["image", "inspect", REFERENCE]]


@pytest.mark.parametrize("check", [False, True])
def test_public_tag_and_factless_readiness(image_harness, check):
    result, calls = image_harness(present=True, ready=True, reference=TAG, facts=False, check=check)
    result.assert_success()
    assert calls == [["image", "exists", TAG], ["image", "inspect", TAG]]
    assert "image-ready=True" in result.stdout


def test_arm64_host_selects_matching_pull_platform(image_harness):
    result, calls = image_harness(
        architecture="aarch64", inspect=json.dumps(metadata(architecture="arm64")))
    result.assert_success()
    assert calls[1] == ["pull", "--tls-verify=true", "--platform", "linux/arm64", REFERENCE]


def test_native_metadata_rejects_invalid_shapes_and_bindings(repo_root):
    tasks = yaml.safe_load((repo_root / "roles/zot_registry/tasks/image.yml").read_text())
    validator = next(task for task in leaves(tasks)
                     if task["name"] == "Validate native Zot image identity and platform")
    script = validator["ansible.builtin.command"]["argv"][5]
    bad = ["not-json", "{}", "[]", "[null]", json.dumps(metadata() * 2)]
    for key, value in [
        ("Id", "b" * 12), ("Id", 42), ("Os", "windows"),
        ("Architecture", "arm64"), ("RepoDigests", REFERENCE),
        ("RepoDigests", [1]), ("RepoDigests", []), ("RepoTags", {}),
        ("RepoDigests", ["other.example.test/zot@sha256:" + DIGEST]),
    ]:
        image = metadata()
        image[0][key] = value
        bad.append(json.dumps(image))
    for raw in bad:
        result = subprocess.run([sys.executable, "-c", script, REFERENCE, "amd64"],
                                input=raw, text=True, capture_output=True, timeout=5)
        assert result.returncode != 0, raw
        assert "does not match" in result.stderr


def test_invalid_input_matrix_fails_before_io(repo_root, isolated_test_dir, command_runner):
    task = yaml.safe_load((repo_root / "roles/zot_registry/tasks/image.yml").read_text())[0]
    cases = [
        {"image": image, "ready": False} for image in [
            "zot:latest", "ghcr.io/project-zot/zot", "--help", "https://" + TAG,
            REFERENCE + "\n", REFERENCE.replace(DIGEST, "A" * 64),
            "user:password@" + REFERENCE, "ghcr.io/../zot:v1", 42, None,
            "ghcr.io:65536/project-zot/zot:v1", "a" * 64 + ".test/zot:v1",
        ]
    ] + [{"image": REFERENCE, "ready": value} for value in ["true", "false", 1, []]]
    task.update({
        "vars": {"zot_registry_image": "{{ item.image }}",
                 "registry_zot_image_require_ready": "{{ item.ready }}"},
        "loop": cases, "ignore_errors": True, "register": "invalid",
    })
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "tasks": [task, {"ansible.builtin.assert": {"that": [
                 "invalid.results | rejectattr('failed') | list | length == 0"]}}]}]
    path = isolated_test_dir / "invalid.yml"
    path.write_text(yaml.safe_dump(play))
    command_runner.run(["ansible-playbook", "-i", "localhost,", path], timeout=60).assert_success()


def test_image_entry_order_bounds_and_public_default(repo_root):
    role = repo_root / "roles/zot_registry"
    tasks = yaml.safe_load((role / "tasks/image.yml").read_text())
    for task in leaves(tasks):
        if "ansible.builtin.command" in task:
            argv = task["ansible.builtin.command"]["argv"]
            assert argv[0] == "/usr/bin/timeout"
            assert argv[1].startswith("--kill-after=")
        assert "ansible.builtin.systemd_service" not in task
        assert "notify" not in task
    main = yaml.safe_load((role / "tasks/main.yml").read_text())
    names = [task["name"] for task in main]
    image = names.index("Prepare and verify the exact Zot image")
    assert names.index("Refuse host-local Zot configuration drift") < image
    assert image < names.index("Write Zot configuration") < names.index("Write Zot Quadlet unit")
    assert yaml.safe_load((role / "defaults/main.yml").read_text())["zot_registry_image"] == TAG
