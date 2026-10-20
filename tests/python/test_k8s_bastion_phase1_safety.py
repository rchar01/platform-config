from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
import yaml

from ansible_test_helpers import assert_failed_with, run_playbook
from conftest import CommandRunner


CAPABILITY_MISSING = object()


@pytest.fixture(scope="module")
def phase1_sources(repo_root: Path) -> dict[str, str]:
    role = repo_root / "roles/k8s_bastion_access"
    paths = {
        "defaults": role / "defaults/main.yml",
        "preflight": role / "tasks/preflight.yml",
        "validate": role / "tasks/validate_bootstrap.yml",
        "host_config": role / "tasks/host_config.yml",
        "users": role / "tasks/users.yml",
        "select_users": role / "tasks/select_bootstrap_users.yml",
        "login": role / "templates/bastion-login.sh.j2",
        "systemd": role / "tasks/systemd.yml",
        "daemon_start": role / "tasks/bootstrap_daemon.yml",
        "runtime": role / "tasks/runtime.yml",
        "bootstrapd": role / "templates/bastion-bootstrapd.service.j2",
        "example": repo_root
        / "inventories/dev/group_vars/k8s_bastion_user_access.yml.example",
        "docs": role / "README.md",
    }
    return {name: path.read_text(encoding="utf-8") for name, path in paths.items()}


def test_bootstrapd_write_allowlist_is_narrow(phase1_sources: dict[str, str]) -> None:
    unit = phase1_sources["bootstrapd"]
    assert re.search(r"^ProtectSystem=strict$", unit, re.MULTILINE)
    assert re.search(r"^ProtectHome=false$", unit, re.MULTILINE)
    assert re.search(
        r"^ReadWritePaths=/run/bastion-bootstrapd /home "
        r"/var/lib/bastion/bootstrap-tokens$",
        unit,
        re.MULTILINE,
    )
    assert not re.search(r"^ReadWritePaths=.* /var/lib/bastion($| )", unit, re.MULTILINE)
    assert "/var/lib/bastion/bootstrap-tokens" in phase1_sources["host_config"]
    assert 'mode: "0700"' in phase1_sources["host_config"]


def test_bootstrap_modes_are_safe_by_default(phase1_sources: dict[str, str]) -> None:
    defaults = phase1_sources["defaults"]
    validation = phase1_sources["validate"]
    assert re.search(
        r"^k8s_bastion_initial_user_bootstrap_mode: disabled$", defaults, re.MULTILINE
    )
    assert re.search(
        r"^k8s_bastion_enable_automatic_user_bootstrap: false$",
        defaults,
        re.MULTILINE,
    )
    assert "validate_bootstrap.yml" in phase1_sources["preflight"]
    assert "['disabled', 'online', 'offline']" in validation
    assert "k8s_bastion_enable_bootstrapd is not defined" in validation
    assert validation.count("k8s_bastion_enable_automatic_user_bootstrap | bool") >= 2
    assert "k8s_bastion_initial_user_bootstrap_mode == 'disabled'" in validation
    assert "shared-admin-exclusion-v1" in validation
    assert "k8s_bastion_enable_automatic_user_bootstrap | bool" in phase1_sources["login"]
    assert "k8s_bastion_enable_automatic_user_bootstrap | bool" in phase1_sources["daemon_start"]


@pytest.mark.parametrize("mode", ["disabled", "online", "offline"])
@pytest.mark.parametrize("value", ["false", "no", "off", "0"])
def test_false_automatic_bootstrap_values_are_accepted(
    mode: str, value: str, repo_root: Path, command_runner: CommandRunner
) -> None:
    run_playbook(
        command_runner,
        repo_root / "tests/fixtures/k8s-bastion-phase1/validate-bootstrap.yml",
        extra_vars=(
            {
                "phase1_initial_mode": mode,
                "phase1_automatic_bootstrap": value,
            },
        ),
    ).assert_success()


def test_default_initial_mode_with_native_false_is_accepted(
    repo_root: Path, command_runner: CommandRunner
) -> None:
    run_playbook(
        command_runner,
        repo_root / "tests/fixtures/k8s-bastion-phase1/validate-bootstrap.yml",
        extra_vars=({"phase1_automatic_bootstrap": False},),
    ).assert_success()


@pytest.mark.parametrize("value", ["invalid", "maybe", "2", ""])
def test_invalid_automatic_bootstrap_strings_are_rejected(
    value: str, repo_root: Path, command_runner: CommandRunner
) -> None:
    result = run_playbook(
        command_runner,
        repo_root / "tests/fixtures/k8s-bastion-phase1/validate-bootstrap.yml",
        extra_vars=({"phase1_automatic_bootstrap": value},),
    )
    assert_failed_with(result, "must be a boolean or a boolean-compatible")


@pytest.mark.parametrize("value", ["true", "yes", "on", "1", True])
def test_truthy_automatic_bootstrap_is_blocked_by_runtime_gate(
    value: str | bool, repo_root: Path, command_runner: CommandRunner
) -> None:
    result = run_playbook(
        command_runner,
        repo_root / "tests/fixtures/k8s-bastion-phase1/validate-bootstrap.yml",
        extra_vars=({"phase1_automatic_bootstrap": value},),
    )
    assert_failed_with(result, "runtime capability shared-admin-exclusion-v1")


def test_automatic_bootstrap_accepts_explicit_runtime_capability(
    repo_root: Path, command_runner: CommandRunner
) -> None:
    run_playbook(
        command_runner,
        repo_root / "tests/fixtures/k8s-bastion-phase1/validate-bootstrap.yml",
        extra_vars=({"phase1_automatic_bootstrap": True, "phase1_shared_admin_capability": True},),
    ).assert_success()


def test_quoted_false_render_behavior(repo_root: Path, command_runner: CommandRunner) -> None:
    run_playbook(
        command_runner,
        repo_root / "tests/fixtures/k8s-bastion-phase1/render-behavior.yml",
    ).assert_success()


def test_initial_bootstrap_selects_only_eligible_non_admin_users(
    phase1_sources: dict[str, str], repo_root: Path, command_runner: CommandRunner
) -> None:
    users = phase1_sources["users"]
    selector = phase1_sources["select_users"]
    assert "import_tasks: select_bootstrap_users.yml" in users
    assert "k8s_bastion_admin_group not in" in selector
    assert "lookup('template', 'select-bootstrap-users.sh.j2')" in selector
    assert "--user {{ item }}" in users
    assert "--all" not in users
    assert "k8s_bastion_initial_user_bootstrap_mode == 'offline'" in users
    run_playbook(
        command_runner,
        repo_root / "tests/fixtures/k8s-bastion-phase1/select-users.yml",
    ).assert_success()


def test_cluster_interfaces_are_opt_in_and_sanitized(
    phase1_sources: dict[str, str]
) -> None:
    variables = (
        "k8s_bastion_enable_issuer_convergence",
        "k8s_bastion_enable_controller_staging",
        "k8s_bastion_enable_controller_convergence",
        "k8s_bastion_enable_controller_cutover",
        "k8s_bastion_enable_automatic_user_bootstrap",
    )
    for variable in variables:
        pattern = rf"^{variable}: false$"
        assert re.search(pattern, phase1_sources["defaults"], re.MULTILINE)
        assert re.search(pattern, phase1_sources["example"], re.MULTILINE)
    example = phase1_sources["example"]
    assert ".invalid" in example
    assert "192.0.2.10/32" in example
    assert "k8s_bastion_controller_chart_src:" in example
    assert "k8s_bastion_controller_chart_sha256:" in example
    assert "k8s_bastion_policy_renderer_path:" in example
    assert "kubernetes.io/kube-apiserver-client" in example
    assert "k8s_bastion_controller_signing_secret:" not in example
    assert not re.search(
        r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|client-certificate-data:|"
        r"token: [A-Za-z0-9]",
        example,
    )


def test_public_rbac_and_runtime_ownership_boundaries(
    phase1_sources: dict[str, str]
) -> None:
    docs = phase1_sources["docs"]
    defaults = phase1_sources["defaults"]
    runtime = phase1_sources["runtime"]
    assert re.search(r"Issuer.*Secret verbs.*exactly `create/delete`", docs)
    assert re.search(r"Approver.*Secret `get`", docs)
    assert "vendor/platform-k8s-bastion/runtime" in defaults
    assert re.search(r"src:.*k8s_bastion_runtime_src", runtime)
    assert "src: files/" not in runtime


def test_bootstrap_source_checks_are_mutation_sensitive(
    phase1_sources: dict[str, str]
) -> None:
    widened = phase1_sources["bootstrapd"].replace(
        " /var/lib/bastion/bootstrap-tokens", " /var/lib/bastion", 1
    )
    assert re.search(r"^ReadWritePaths=.* /var/lib/bastion($| )", widened, re.MULTILINE)


@pytest.fixture
def admission_preflight_fixture(tmp_path: Path, repo_root: Path, command_runner: CommandRunner):
    role = repo_root / "roles/k8s_bastion_access"
    defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    directories = {"publicCommands": "bin", "internalCommands": "internal-bin", "adminCommands": "sbin",
                   "libraries": "lib", "pythonLibraries": "lib/python"}
    for directory in directories.values():
        (runtime / directory).mkdir(parents=True, exist_ok=True)
    runtime_manifest = {
        **{name: {"sourceDir": directory} for name, directory in directories.items()},
        "libexec": {"sourceDir": "libexec", "optional": True},
    }
    policy_path = tmp_path / "policy.yml"
    installed_policy = tmp_path / "installed-policy.yml"
    public_input = tmp_path / "public-input.txt"
    public_input.write_text("Non-secret fixture input; never parsed as credentials.\n")
    protected = tmp_path / "protected"
    protected.mkdir()
    tasks_dir = tmp_path / "pipeline"
    tasks_dir.mkdir()
    main = (role / "tasks/main.yml").read_text()
    (tasks_dir / "main.yml").write_text(main)

    def recorder(name):
        destination = protected / name
        destination.write_text("unchanged fixture state\n")
        destination.chmod(0o600)
        return {"name": "Record protected pipeline stage " + name,
                "ansible.builtin.copy": {"dest": str(destination), "content": "stage invoked\n", "mode": "0600"},
                "become": False, "vars": {"ansible_become": False}, "check_mode": False}

    # Execute the shipped main ordering and real preflight, replacing only
    # protected stages with scratch-only recorders. Forced recording also makes
    # reaching a protected stage observable under --check.
    for task in yaml.safe_load(main):
        filename = task["ansible.builtin.import_tasks"]
        if filename == "preflight.yml":
            stub = [{"ansible.builtin.import_tasks": str(role / "tasks/preflight.yml")}]
        else:
            stub = [recorder(Path(filename).stem)]
            if filename == "users.yml":
                admin = recorder("admin-copy")
                admin["when"] = ["k8s_bastion_configure_users | bool", "k8s_bastion_bootstrap_admin_kubeconfigs | bool",
                                 "k8s_bastion_admin_kubeconfig_src | length > 0"]
                stub.append(admin)
        (tasks_dir / filename).write_text(yaml.safe_dump(stub))

    kubectl_trace = tmp_path / "unexpected-kubectl"
    fake_kubectl = tmp_path / "kubectl"
    fake_kubectl.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\ntouch {str(kubectl_trace)!r}\nexit 72\n")
    fake_kubectl.chmod(0o755)

    class Fixture:
        def run(self, *, policy=None, raw_policy=None, flags=None, check=False, capabilities=("namespace-policy-v1",)):
            manifest = dict(runtime_manifest)
            if capabilities is not CAPABILITY_MISSING:
                manifest["capabilities"] = list(capabilities) if isinstance(capabilities, tuple) else capabilities
            (runtime / "install-manifest.yml").write_text(yaml.safe_dump(manifest))
            if policy is None:
                policy = {"groups": {"k8s-admin": {"namespaces": ["all"]}}}
            policy_path.write_text(raw_policy if raw_policy is not None else yaml.safe_dump(policy))
            # Managed-host reads use this unprivileged local fixture user. All
            # policy paths are scratch paths, never the container/host /etc.
            variables = {**defaults, "role_path": str(role), "ansible_become": False,
                         "k8s_bastion_runtime_src": str(runtime), "k8s_bastion_runtime_expected_version": "",
                         "k8s_bastion_external_tools": [], "k8s_bastion_install_external_tools": False,
                         "k8s_bastion_policy_src": str(policy_path), "k8s_bastion_policy_path": str(installed_policy),
                         "k8s_bastion_admin_kubeconfig_src": str(public_input),
                         "k8s_bastion_ca_src": str(public_input), "k8s_bastion_enable_systemd": False,
                         **(flags or {})}
            playbook = tmp_path / "preflight.yml"
            playbook.write_text(yaml.safe_dump([{
                "name": "Verify early policy admission before protected stages",
                "hosts": "localhost", "connection": "local", "gather_facts": False, "become": True,
                "vars": variables, "environment": {"PATH": f"{tmp_path}:{command_runner.environment['PATH']}"},
                "tasks": [{"ansible.builtin.import_tasks": str(tasks_dir / "main.yml")}],
            }]))
            argv = ["ansible-playbook", "-i", "localhost,", str(playbook)]
            if check:
                argv.append("--check")
            return command_runner.run(argv, timeout=60, environment={"ANSIBLE_DUPLICATE_YAML_DICT_KEY": "ignore"})

        def snapshot(self):
            return {path.name: (path.read_bytes(), path.stat().st_mode, path.stat().st_uid,
                                path.stat().st_gid, path.stat().st_mtime_ns) for path in protected.iterdir()}

        def admin_copy_invoked(self):
            return (protected / "admin-copy").read_text() == "stage invoked\n"

        def assert_no_kubectl(self):
            assert not kubectl_trace.exists()

        def missing_policy(self):
            return str(tmp_path / "missing-policy.yml")

        def install_policy(self, source, *, kind="regular"):
            text = source if isinstance(source, str) else yaml.safe_dump(source)
            if kind == "directory":
                installed_policy.mkdir()
            elif kind == "fifo":
                os.mkfifo(installed_policy)
            elif kind == "symlink":
                target = tmp_path / "policy-link-target.yml"
                target.write_text(text)
                installed_policy.symlink_to(target)
            else:
                installed_policy.write_text(text)
                if kind == "unreadable":
                    installed_policy.chmod(0)

    return Fixture()


@pytest.mark.parametrize("group", ["k8s-admin", "k8s-reviewed_admin"])
@pytest.mark.parametrize("profile", ["view", "edit"])
@pytest.mark.parametrize("check", [False, True])
def test_early_admission_blocks_scoped_admin_copy_before_protected_writes(admission_preflight_fixture, group, profile, check):
    fixture = admission_preflight_fixture
    before = fixture.snapshot()
    # RBAC management, automatic login and initial personal bootstrap are all
    # disabled by defaults; none of them disables the separate shared copy path.
    result = fixture.run(policy={"groups": {group: {"namespaces": ["app"], "role": profile}}},
                         flags={"k8s_bastion_admin_group": group}, check=check)
    assert_failed_with(result, "Shared admin kubeconfig copying requires a globally cluster-admin policy group")
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("consumer", ["users", "rbac"])
@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("source", [
    "groups: {k8s-admin: {namespaces: [all]}}\ngroups: {}\n",
    "groups: {k8s-app: {namespaces: [app], role: view, role: edit}}\n",
    "groups: {k8s-admin: {namespaces: [all]}, k8s-app: {namespaces: [app]}}\n",
    "groups: {k8s-app: {namespaces: [app], role: administrator}}\n",
    "groups: {k8s-app: {namespaces: [App], role: view}}\n",
    "groups: {k8s-app: {namespaces: [app, app], role: edit}}\n",
    "groups: {k8s-a_b: {namespaces: [app], role: view}, k8s-a-b: {namespaces: [other], role: edit}}\n",
    "groups: {\n",
])
def test_early_source_and_semantic_admission_precedes_all_protected_stages(admission_preflight_fixture, consumer, check, source):
    fixture = admission_preflight_fixture
    before = fixture.snapshot()
    result = fixture.run(raw_policy=source, flags={"k8s_bastion_configure_users": consumer == "users",
                                                 "k8s_bastion_manage_cluster_rbac": consumer == "rbac"}, check=check)
    assert_failed_with(result, "Invalid bastion RBAC policy")
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("flags", [
    {"k8s_bastion_configure_users": False},
    {"k8s_bastion_bootstrap_admin_kubeconfigs": False},
    {"k8s_bastion_admin_kubeconfig_src": ""},
])
def test_inactive_shared_copy_skips_only_admin_scope_guard(admission_preflight_fixture, flags):
    fixture = admission_preflight_fixture
    fixture.run(policy={"groups": {"k8s-admin": {"namespaces": ["app"], "role": "view"}}},
                flags={**flags, "k8s_bastion_manage_cluster_rbac": True}).assert_success()
    assert not fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("profile", [None, "cluster-admin"])
@pytest.mark.parametrize("check", [False, True])
def test_global_selected_admin_profile_permits_existing_copy_path(admission_preflight_fixture, profile, check):
    config = {"namespaces": ["all"]}
    if profile is not None:
        config["role"] = profile
    fixture = admission_preflight_fixture
    fixture.run(policy={"groups": {"k8s-admin": config}}, check=check).assert_success()
    assert fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("check", [False, True])
def test_undeclared_manual_admin_group_remains_compatible(admission_preflight_fixture, check):
    fixture = admission_preflight_fixture
    fixture.run(policy={"groups": {"k8s-reader": {"namespaces": ["app"], "role": "view"}}}, check=check).assert_success()
    assert fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("check", [False, True])
def test_empty_source_preserves_installed_policy_workflow(admission_preflight_fixture, check):
    fixture = admission_preflight_fixture
    fixture.run(flags={"k8s_bastion_policy_src": ""}, check=check).assert_success()
    assert fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()


def test_full_role_admits_source_even_without_user_or_rbac_reconciliation(admission_preflight_fixture):
    fixture = admission_preflight_fixture
    before = fixture.snapshot()
    result = fixture.run(raw_policy="groups: {\n", flags={"k8s_bastion_configure_users": False,
                                                           "k8s_bastion_manage_cluster_rbac": False})
    assert_failed_with(result, "Invalid bastion RBAC policy")
    assert fixture.snapshot() == before
    assert not fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()


def test_policy_source_existence_gate_still_precedes_admission(admission_preflight_fixture):
    fixture = admission_preflight_fixture
    before = fixture.snapshot()
    result = fixture.run(flags={"k8s_bastion_policy_src": fixture.missing_policy()})
    assert_failed_with(result, "Configured Kubernetes bastion policy file not found")
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("profile", ["view", "edit"])
@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("capabilities", [CAPABILITY_MISSING, None, "namespace-policy-v1", [],
                                         ["namespace-policy-v10"], {"namespace-policy-v1": True},
                                         ["namespace-policy-v1", True], {"namespace-policy-v1"}])
def test_namespace_profiles_require_compatible_runtime_before_any_host_write(admission_preflight_fixture, profile, check, capabilities):
    fixture = admission_preflight_fixture
    before = fixture.snapshot()
    result = fixture.run(policy={"groups": {"k8s-reader": {"namespaces": ["app"], "role": profile}}},
                         flags={"k8s_bastion_configure_users": False, "k8s_bastion_manage_cluster_rbac": False},
                         capabilities=capabilities, check=check)
    assert_failed_with(result, "Namespace policy requires runtime capability namespace-policy-v1")
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("check", [False, True])
def test_legacy_global_policy_accepts_runtime_without_namespace_capability(admission_preflight_fixture, check):
    fixture = admission_preflight_fixture
    fixture.run(capabilities=CAPABILITY_MISSING, check=check).assert_success()
    assert fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("check", [False, True])
def test_mixed_global_and_scoped_policy_still_requires_runtime_capability(admission_preflight_fixture, check):
    fixture = admission_preflight_fixture
    before = fixture.snapshot()
    policy = {"groups": {"k8s-admin": {"namespaces": ["all"]},
                         "k8s-reader": {"namespaces": ["app"], "role": "view"}}}
    result = fixture.run(policy=policy, capabilities=CAPABILITY_MISSING, check=check)
    assert_failed_with(result, "Namespace policy requires runtime capability namespace-policy-v1")
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("empty_source", [False, True])
@pytest.mark.parametrize("profile", ["view", "edit"])
@pytest.mark.parametrize("check", [False, True])
def test_installed_namespace_policy_blocks_unsafe_runtime_rollback(admission_preflight_fixture, empty_source, profile, check):
    fixture = admission_preflight_fixture
    fixture.install_policy({"groups": {"k8s-reader": {"namespaces": ["app"], "role": profile}}})
    before = fixture.snapshot()
    flags = {"k8s_bastion_policy_src": ""} if empty_source else {}
    result = fixture.run(flags=flags, capabilities=CAPABILITY_MISSING, check=check)
    assert_failed_with(result, "Installed policy requires runtime capability namespace-policy-v1")
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("check", [False, True])
@pytest.mark.parametrize("source", [
    "groups: {\n", "null\n", "users: {}\n", "groups: null\n",
    "groups: {k8s-reader: {namespaces: [app]}}\n",
    "groups: {k8s-reader: {namespaces: [app], role: view}}\ngroups: {}\n",
    "ignored: !unknown synthetic-policy-fragment-MUST-NOT-APPEAR\ngroups: {}\n",
])
def test_unassessable_installed_policy_blocks_unsafe_runtime_rollback(admission_preflight_fixture, check, source):
    fixture = admission_preflight_fixture
    fixture.install_policy(source)
    before = fixture.snapshot()
    result = fixture.run(capabilities=CAPABILITY_MISSING, check=check)
    assert_failed_with(result, "Installed policy requires runtime capability namespace-policy-v1")
    assert "synthetic-policy-fragment-MUST-NOT-APPEAR" not in result.stdout + result.stderr
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("kind", ["symlink", "directory", "fifo", "unreadable"])
@pytest.mark.parametrize("check", [False, True])
def test_unsafe_installed_policy_path_is_not_read_by_legacy_target(admission_preflight_fixture, kind, check):
    fixture = admission_preflight_fixture
    fixture.install_policy({"groups": {}}, kind=kind)
    before = fixture.snapshot()
    result = fixture.run(flags={"k8s_bastion_policy_src": ""}, capabilities=CAPABILITY_MISSING, check=check)
    assert_failed_with(result, "Installed policy requires runtime capability namespace-policy-v1")
    assert fixture.snapshot() == before
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("installed", ["groups: {\n", "groups: {k8s-reader: {namespaces: [app], role: view}}\n"])
@pytest.mark.parametrize("check", [False, True])
def test_capable_runtime_skips_installed_policy_probe_for_upgrade(admission_preflight_fixture, installed, check):
    fixture = admission_preflight_fixture
    fixture.install_policy(installed, kind="symlink")
    fixture.run(check=check).assert_success()
    assert fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()


@pytest.mark.parametrize("empty_source", [False, True])
@pytest.mark.parametrize("check", [False, True])
def test_installed_global_policy_keeps_legacy_runtime_compatible(admission_preflight_fixture, empty_source, check):
    fixture = admission_preflight_fixture
    fixture.install_policy({"groups": {"k8s-admin": {"namespaces": ["all"]}}})
    flags = {"k8s_bastion_policy_src": ""} if empty_source else {}
    fixture.run(flags=flags, capabilities=CAPABILITY_MISSING, check=check).assert_success()
    assert fixture.admin_copy_invoked()
    fixture.assert_no_kubectl()
