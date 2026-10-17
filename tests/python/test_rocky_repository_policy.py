from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
import yaml


HELPER = Path(
    "roles/rocky_repository_policy/files/platform-rocky-repository-policy"
)
PACKAGE_MODULES = tuple(
    "ansible.builtin." + name for name in ("package", "dnf", "dnf5", "yum")
)


@pytest.fixture(scope="module")
def helper(repo_root: Path) -> ModuleType:
    path = repo_root / HELPER
    loader = importlib.machinery.SourceFileLoader(
        "platform_rocky_repository_policy", str(path)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def policy() -> dict[str, dict[str, object]]:
    return {
        "baseos": {
            "baseurl": ["https://repo.example.test/rocky/10/BaseOS/x86_64/os/"],
            "gpgcheck": True,
            "gpgkey": ["file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10"],
            "metalink": None,
            "mirrorlist": None,
            "repo_gpgcheck": False,
        }
    }


def repository(repository_id: str = "baseos") -> SimpleNamespace:
    values = policy()["baseos"]
    return SimpleNamespace(id=repository_id, enabled=True, **values)


class FakeSubstitutions:
    def __init__(self) -> None:
        self.arguments: tuple[str, tuple[str, ...]] | None = None

    def update_from_etc(
        self, installroot: str, varsdir: tuple[str, ...]
    ) -> None:
        self.arguments = (installroot, varsdir)


class FakeBase:
    def __init__(self, repositories: list[SimpleNamespace]) -> None:
        self.conf = SimpleNamespace(
            read=lambda: None,
            installroot="/",
            releasever="10",
            substitutions=FakeSubstitutions(),
            varsdir=("/etc/yum/vars", "/etc/dnf/vars"),
        )
        self.repos = SimpleNamespace(values=lambda: repositories)
        self.read_all_repos_called = False
        self.closed = False

    def read_all_repos(self) -> None:
        self.read_all_repos_called = True

    def close(self) -> None:
        self.closed = True


def install_fake_dnf(
    monkeypatch: pytest.MonkeyPatch,
    repositories: list[SimpleNamespace],
) -> FakeBase:
    base = FakeBase(repositories)
    monkeypatch.setitem(sys.modules, "dnf", SimpleNamespace(Base=lambda: base))
    return base


def test_helper_is_executable_and_does_not_load_metadata(
    repo_root: Path, helper: ModuleType
) -> None:
    path = repo_root / HELPER
    source = path.read_text(encoding="utf-8")

    assert path.stat().st_mode & 0o111
    assert "fill_sack" not in source
    assert ".enable()" not in source
    assert ".disable()" not in source
    assert "read_all_repos" in source


def test_collects_only_effective_enabled_repositories(
    helper: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    disabled = repository("extras")
    disabled.enabled = False
    base = install_fake_dnf(monkeypatch, [disabled, repository()])

    releasever, repositories = helper.collect_repositories()

    assert releasever == "10"
    assert repositories == policy()
    assert base.read_all_repos_called
    assert base.closed
    assert base.conf.substitutions.arguments == (
        "/",
        ("/etc/yum/vars", "/etc/dnf/vars"),
    )


def test_exact_policy_passes_with_list_order_normalized(helper: ModuleType) -> None:
    expected = policy()
    expected["baseos"]["gpgkey"] = [
        "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-TEST",
        "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10",
    ]
    actual = json.loads(json.dumps(expected))
    actual["baseos"]["gpgkey"].reverse()

    decoded = helper.decode_policy(json.dumps(expected))
    helper.validate_repositories(decoded, actual)


def test_requires_exact_releasever(helper: ModuleType) -> None:
    helper.validate_releasever("10", "10")

    with pytest.raises(helper.PolicyError, match="releasever differs"):
        helper.validate_releasever("10.2", "10")
    with pytest.raises(helper.PolicyError, match="releasever is invalid"):
        helper.validate_releasever("10\n2", "10.2")


def test_allows_http_only_with_explicit_exception(helper: ModuleType) -> None:
    candidate = policy()
    candidate["10_0-BaseOS-x86_64"] = candidate.pop("baseos")
    candidate["10_0-BaseOS-x86_64"]["baseurl"] = [
        "http://repo.example.test/rocky/10/BaseOS/x86_64/os/"
    ]

    with pytest.raises(helper.PolicyError):
        helper.decode_policy(json.dumps(candidate))

    assert helper.decode_policy(json.dumps(candidate), allow_http=True) == candidate

    candidate["10_0-BaseOS-x86_64"]["gpgkey"] = [
        "http://repo.example.test/RPM-GPG-KEY-Rocky-10"
    ]
    with pytest.raises(helper.PolicyError, match="local gpgkey"):
        helper.decode_policy(json.dumps(candidate), allow_http=True)

    for field in ("mirrorlist", "metalink"):
        candidate = policy()
        candidate["baseos"]["baseurl"] = []
        candidate["baseos"][field] = "http://repo.example.test/metadata"
        with pytest.raises(helper.PolicyError):
            helper.decode_policy(json.dumps(candidate), allow_http=True)


@pytest.mark.parametrize(
    ("allow_http_argument", "expected_status"),
    [(None, 1), ("false", 1), ("true", 0)],
)
def test_cli_http_exception_is_disabled_by_default(
    helper: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    allow_http_argument: str | None,
    expected_status: int,
) -> None:
    candidate = policy()
    candidate["baseos"]["baseurl"] = ["http://repo.example.test/baseos/"]
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(candidate)))
    monkeypatch.setattr(
        helper, "collect_repositories", lambda: ("10", candidate)
    )
    arguments = ["validate", "--releasever", "10"]
    if allow_http_argument is not None:
        arguments.extend(["--allow-http", allow_http_argument])

    assert helper.main(arguments) == expected_status


@pytest.mark.parametrize(
    "mutator",
    [
        lambda value: value.update({"bad/id": value["baseos"]}),
        lambda value: value["baseos"].update({"gpgcheck": False}),
        lambda value: value["baseos"].update({"baseurl": ["http://repo.test/"]}),
        lambda value: value["baseos"].update(
            {"gpgkey": ["https://repo.test/key"]}
        ),
        lambda value: value["baseos"].update({"unknown": None}),
    ],
)
def test_rejects_malformed_or_unsafe_policy(
    helper: ModuleType, mutator
) -> None:
    value = policy()
    mutator(value)

    with pytest.raises(helper.PolicyError):
        helper.decode_policy(json.dumps(value))


@pytest.mark.parametrize(
    ("field", "value", "secret"),
    [
        (
            "baseurl",
            "https://operator:password@repo.example.test/rocky/10/",
            "password",
        ),
        (
            "mirrorlist",
            "https://repo.example.test/mirrorlist?token=private-value",
            "private-value",
        ),
    ],
)
def test_rejects_credentials_without_echoing_values(
    helper: ModuleType, field: str, value: str, secret: str
) -> None:
    candidate = policy()
    candidate["baseos"]["baseurl"] = []
    candidate["baseos"][field] = value

    with pytest.raises(helper.PolicyError) as error:
        helper.decode_policy(json.dumps(candidate))

    assert secret not in str(error.value)


def test_rejects_missing_unexpected_and_changed_repositories(
    helper: ModuleType,
) -> None:
    expected = policy()

    with pytest.raises(helper.PolicyError, match="missing IDs: baseos"):
        helper.validate_repositories(expected, {})
    with pytest.raises(helper.PolicyError, match="unexpected IDs: extras"):
        helper.validate_repositories(
            expected, {**expected, "extras": expected["baseos"]}
        )
    changed = json.loads(json.dumps(expected))
    changed["baseos"]["repo_gpgcheck"] = True
    with pytest.raises(helper.PolicyError, match="baseos.repo_gpgcheck"):
        helper.validate_repositories(expected, changed)


def test_role_runs_read_only_validation_in_check_mode(repo_root: Path) -> None:
    defaults = yaml.safe_load(
        (repo_root / "roles/rocky_repository_policy/defaults/main.yml").read_text(
            encoding="utf-8"
        )
    )
    tasks = yaml.safe_load(
        (repo_root / "roles/rocky_repository_policy/tasks/main.yml").read_text(
            encoding="utf-8"
        )
    )

    assert defaults == {
        "rocky_repository_policy_enabled": False,
        "rocky_repository_policy_allow_http": False,
        "rocky_repository_policy_releasever": None,
        "rocky_repository_policy": {},
    }
    validation_block = tasks[1]["block"][1]["block"]
    command_task = validation_block[2]
    command = command_task["ansible.builtin.command"]
    assert command["argv"][-5:] == [
        "validate",
        "--releasever",
        "{{ rocky_repository_policy_releasever }}",
        "--allow-http",
        "{{ rocky_repository_policy_allow_http | ternary('true', 'false') }}",
    ]
    assert command["stdin"] == "{{ rocky_repository_policy | to_json }}"
    assert command_task["changed_when"] is False
    assert command_task["check_mode"] is False
    assert command_task["no_log"] is True
    assert "policy-b64" not in (
        repo_root / "roles/rocky_repository_policy/tasks/main.yml"
    ).read_text(encoding="utf-8")

    cleanup_task = tasks[1]["block"][1]["always"][0]
    assert cleanup_task["ansible.builtin.file"]["state"] == "absent"
    assert cleanup_task["when"] == (
        "rocky_repository_policy_tempdir.path is defined"
    )
    assert cleanup_task["changed_when"] is False
    assert cleanup_task["check_mode"] is False

    playbook = yaml.safe_load(
        (
            repo_root
            / "playbooks/maintenance/rocky-repository-policy.yml"
        ).read_text(encoding="utf-8")
    )
    assert playbook[0]["gather_facts"] is False
    assert playbook[0]["roles"] == ["rocky_repository_policy"]


def test_every_package_consuming_role_requires_policy(repo_root: Path) -> None:
    def has_package_task(task: dict) -> bool:
        return any(module in task for module in PACKAGE_MODULES) or any(
            has_package_task(child)
            for section in ("block", "rescue", "always")
            for child in task.get(section, [])
        )

    role_root = repo_root / "roles"
    consumers = set()
    for task_file in role_root.glob("*/tasks/**/*.yml"):
        source = task_file.read_text(encoding="utf-8")
        if any(module in source for module in PACKAGE_MODULES):
            consumers.add(task_file.relative_to(role_root).parts[0])

    for role_name in sorted(consumers):
        if role_name in {"grafana_alloy", "keepalived_vip", "openbao_haproxy"}:
            # Read-only entry points cannot execute the policy's temporary writes.
            # Normal convergence must still enforce it before every package task.
            main = role_root / role_name / "tasks/main.yml"
            tasks = yaml.safe_load(main.read_text())
            if role_name == "grafana_alloy":
                metadata = yaml.safe_load((role_root / role_name / "meta/main.yml").read_text())
                assert metadata["dependencies"] == []
                assert tasks[0]["ansible.builtin.import_tasks"] == "initial_guard.yml"
                assert tasks[1]["ansible.builtin.include_tasks"] == "preflight.yml"
                assert all("when" not in task for task in tasks[:2])
            else:
                tasks = next(task["block"] for task in tasks if "block" in task)
            policy_index = next(index for index, task in enumerate(tasks)
                                if task.get("ansible.builtin.include_role", {}).get("name")
                                == "rocky_repository_policy")
            assert "when" not in tasks[policy_index]
            if role_name == "grafana_alloy":
                assert policy_index > 1
                assert tasks[policy_index]["ansible.builtin.include_role"]["public"] is True
            for task_file in (role_root / role_name / "tasks").glob("**/*.yml"):
                if any(module in task_file.read_text() for module in PACKAGE_MODULES):
                    assert task_file == main
            package_indices = [index for index, task in enumerate(tasks)
                               if has_package_task(task)]
            assert package_indices and all(index > policy_index for index in package_indices)
            continue
        metadata_path = role_root / role_name / "meta/main.yml"
        assert metadata_path.is_file(), role_name
        metadata = yaml.safe_load(metadata_path.read_text(encoding="utf-8"))
        dependencies = [
            item if isinstance(item, str) else item.get("role")
            for item in metadata.get("dependencies", [])
        ]
        assert "rocky_repository_policy" in dependencies, role_name
