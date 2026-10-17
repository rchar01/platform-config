"""Offline controller custody and shipped playbook tests with command I/O doubled.

Native Store/SELinux/process transactions are covered by test_rke2_calico_mtu_native;
artifact schema matrices by test_rke2_calico_mtu_plan. Here the real action, scope,
payload builder, request/API/report validators and artifact custody run together.
Only disposable synthetic repositories are committed. No managed hosts, private
inventory, production Git operations or native canary mutations are exercised.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import sys
import tempfile

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/calico-mtu-canary"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


io = load("calico_action_io", FIXTURES / "action_io.py")
plugin = load("calico_controller_action", ROOT / "plugins/action/platform_rke2_calico_mtu_canary.py")
plans, payload = plugin.custody, plugin.payload
NODE, HOSTS = io.NODE, io.HOSTS
IMAGE = "registry.example.invalid/tools@sha256:" + "c" * 64
SUMMARY = {"complete", "phase", "changed", "change_uncertain", "runtime_acceptance", "migration_authorized",
           "target_phase", "target_reason", "calico_ready"}


def ci(action, private_sha="b" * 40, job=None):
    return {"CI": "true", "GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "web", "CI_COMMIT_REF_PROTECTED": "true",
            "CI_DEFAULT_BRANCH": "main", "CI_COMMIT_BRANCH": "main", "CI_COMMIT_SHA": private_sha,
            "CI_PROJECT_ID": "41", "CI_PIPELINE_ID": "42", "CI_JOB_ID": job or str(51 + payload.ACTIONS.index(action)),
            "CI_JOB_IMAGE": IMAGE, "CI_JOB_NAME": "fixture-rke2-calico-mtu-canary-" + action,
            "CI_JOB_MANUAL": "true" if action in ("apply", "rollback") else "false", "PLATFORM_CONFIG_ENV": "fixture"}


def hostvars():
    return {host: {"ansible_host": io.ADDRESSES[host], "rke2_version": plugin.scope.core.VERSION,
                   "platform_ingress_controller": "none"} for host in HOSTS}


def sanitized(value):
    text = value if isinstance(value, str) else json.dumps(value)
    io.target.assert_private(text)
    assert io.RAW_SENTINEL not in text
    assert "token:" not in text


def outcome(result, *, complete, phase, changed: bool | None = False, uncertain=False):
    assert result["observed"] is complete
    assert result["changed"] is (changed is not False)
    summary = result["summary"]
    assert set(summary) == SUMMARY
    assert summary["complete"] is complete and summary["phase"] == phase
    assert summary["changed"] is changed and summary["change_uncertain"] is uncertain
    assert summary["runtime_acceptance"] is summary["migration_authorized"] is False
    sanitized(result)


@pytest.fixture
def outside():
    # pytest scratch is inside /workspace/.ansible; custody intentionally rejects it.
    with tempfile.TemporaryDirectory(prefix="calico-action-", dir="/tmp") as directory:
        yield Path(directory)


class Unit:
    def __init__(self, root, monkeypatch):
        self.root, self.patch = root, monkeypatch
        self.private_sha = "b" * 40
        self.plan, self.completion, self.rollback = (root / name for name in ("plan.json", "completion.json", "rollback.json"))
        self.commands = io.Commands(ROOT)
        self.variables = {"groups": {"rke2_servers": HOSTS[:3], "rke2_agents": HOSTS[3:], "rke2_cluster": HOSTS},
                          "hostvars": hostvars(), "ansible_limit": "rke2_cluster", "ansible_play_hosts_all": HOSTS[:],
                          "ansible_play_hosts": HOSTS[:], "rke2_cilium_defaults": {"rke2_cni": "calico"},
                          "inventory_hostname": NODE, "rke2_calico_mtu_node": NODE,
                          "ansible_inventory_sources": [str(root / "hosts.yml")]}
        for values in self.variables["hostvars"].values():
            values.update(rke2_calico_mtu_scope={"observed": True, "changed": False}, rke2_calico_mtu_scope_complete=True)
        # Unit-only source identity seam. Real Ansible below uses actual clean repos.
        self.source_identity = plans._source_identity
        monkeypatch.setattr(plans, "_source_identity", lambda path: (
            ("b" * 40, "config/hosts.yml") if Path(path).name == "hosts.yml" else ("a" * 40, "plugins/action/platform_rke2_calico_mtu_canary.py")))

    def run(self, action="plan", *, check=False, env=None, args=None, task=None):
        from ansible.parsing.dataloader import DataLoader
        from ansible.playbook.play_context import PlayContext
        from ansible.playbook.task import Task
        from ansible.plugins.connection.local import Connection
        from ansible.template import Templar

        loader, context, current = DataLoader(), PlayContext(), Task()
        current.args = {"operation": action} if args is None else args
        current.check_mode = check
        for key, value in (task or {}).items():
            setattr(current, key, value)
        instance = plugin.ActionModule(current, Connection(context, None), context, loader, Templar(loader=loader), None)
        variables = {**self.variables,
                     "rke2_calico_mtu_plan_path": str(self.rollback if action.startswith("rollback") else self.plan),
                     "rke2_calico_mtu_completion_path": "" if action == "plan" else str(self.completion)}
        # Model effective per-host inventory/extra vars, including deliberate
        # host-specific overrides. The real playbook tests use Ansible precedence.
        inputs = {key: variables[key] for key in ("rke2_calico_mtu_node", "rke2_calico_mtu_plan_path",
                                                 "rke2_calico_mtu_completion_path")}
        variables["hostvars"] = {host: {**inputs, **values} for host, values in self.variables["hostvars"].items()}

        def execute(module_name, module_args, task_vars):
            try:
                assert module_name == "ansible.legacy.command" and task_vars is variables
                assert current.check_mode is False and current.no_log is True
                return self.commands.execute(module_args, task_vars["inventory_hostname"])
            except AssertionError as error:
                # Production catches Exception for redaction; a broken test double
                # must fail the test rather than imitate an expected refusal.
                pytest.fail(f"command fixture contract: {error}")

        self.patch.setattr(instance, "_execute_module", execute)
        for key, value in {**ci(action, self.private_sha), **(env or {})}.items():
            self.patch.setenv(key, value)
        result = instance.run(task_vars=variables)
        assert current.check_mode is check and current.no_log is True
        return result

    def prepare(self, action="apply"):
        outcome(self.run(), complete=True, phase="complete")
        if action.startswith("rollback"):
            outcome(self.run("apply"), complete=True, phase="complete", changed=True)
            if action == "rollback":
                outcome(self.run("rollback-plan"), complete=True, phase="complete")
        self.commands.events.clear()
        self.commands.state["counts"] = {}


@pytest.fixture
def unit(outside, monkeypatch):
    return Unit(outside, monkeypatch)


def test_action_complete_custody_and_compiled_evidence_workflow(unit):
    for action in payload.ACTIONS:
        before = unit.commands.state["native"]
        result = unit.run(action, check=action in ("plan", "rollback-plan"))
        outcome(result, complete=True, phase="complete", changed=action in ("apply", "rollback"))
        if action in ("plan", "rollback-plan"):
            assert unit.commands.state["native"] == before
    plan, completion, rollback = (json.loads(path.read_text()) for path in (unit.plan, unit.completion, unit.rollback))
    assert plan["expires"] - plan["created"] == rollback["expires"] - rollback["created"] == 1800
    assert completion["plan"] == plan and completion["apply_job_id"] == "52"
    assert plan["plan_job_id"] == "51" and rollback["plan_job_id"] == "53"
    assert rollback["completion_digest"] == completion["digest"]
    assert rollback["target_binding"] == plan["target_binding"] != payload.source_digest(ROOT)
    assert rollback["plan_id"] != plan["plan_id"] == rollback["apply_plan_id"]
    events = [event for event in unit.commands.events if event["kind"] == "target"]
    assert [event["action"] for event in events] == ["plan", "plan", "apply", "rollback-plan", "rollback-plan", "rollback"]
    for event in events:
        assert event["binding"] == plan["target_binding"] and event["request_verified"]
        assert event["expected"] == (plan["evidence"] if event["action"] in ("apply", "rollback") else None)
    for path in (unit.plan, unit.completion, unit.rollback):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.stat().st_nlink == 1
    assert unit.commands.state["native"] == "rolled_back"


@pytest.mark.parametrize("field", ["operation", "node", "inventory", "inventory-tuple", "cohort", "output"])
def test_action_accepts_ansible_origin_tags_without_weakening_json_contracts(unit, field):
    from ansible._internal._datatag._tags import Origin
    tag = Origin(description="synthetic Ansible inventory")
    args = None
    if field == "operation":
        args = {"operation": tag.tag("plan")}
    elif field == "node":
        unit.variables["rke2_calico_mtu_node"] = tag.tag(NODE)
    elif field == "inventory":
        unit.variables["ansible_inventory_sources"] = tag.tag([tag.tag(str(unit.root / "hosts.yml"))])
    elif field == "inventory-tuple":
        unit.variables["ansible_inventory_sources"] = (str(unit.root / "hosts.yml"),)
    elif field == "cohort":
        for values in unit.variables["hostvars"].values():
            values["ansible_host"] = tag.tag(values["ansible_host"])
    else:
        # Path.__str__ in run normally supplies an untagged value.
        class TaggedPath:
            def __str__(self):
                return tag.tag(str(unit.root / "plan.json"))
        unit.plan = TaggedPath()
    outcome(unit.run(args=args), complete=True, phase="complete")


def test_action_admission_matrix_rejects_before_command_io(unit):
    original = copy.deepcopy(unit.variables)
    changes = [
        {"ansible_limit": "s2"}, {"ansible_play_hosts_all": HOSTS[:3]}, {"ansible_play_hosts": HOSTS[:3]},
        {"rke2_calico_mtu_node": "a1", "inventory_hostname": "a1"}, {"rke2_calico_mtu_node": "s1"},
        {"rke2_calico_mtu_node": "absent"}, {"ansible_inventory_sources": []},
        {"ansible_inventory_sources": ["one", "two"]},
    ]
    for flag, value in (("observed", 1), ("changed", 0), ("failed", True), ("skipped", True),
                        ("rescued", True), ("ignored", True), ("unreachable", True)):
        values = copy.deepcopy(original["hostvars"])
        values[HOSTS[-1]]["rke2_calico_mtu_scope"][flag] = value
        changes.append({"hostvars": values})
    for key, value in (("rke2_cni", "cilium"), ("rke2_calico_mtu_scope_complete", 1),
                       ("rke2_service_enabled", False), ("rke2_extra_config", {"cluster-cidr": "10.44.0.0/16"})):
        values = copy.deepcopy(original["hostvars"])
        values[HOSTS[-1]][key] = value
        changes.append({"hostvars": values})
    for update in changes:
        unit.variables = {**original, **update}
        outcome(unit.run(), complete=False, phase="admission")
        assert not unit.commands.events and not unit.plan.exists()
    unit.variables = original
    for args in ({}, {"operation": "apply", "path": "foreign"}, {"operation": "recover"}, {"operation": True}):
        outcome(unit.run(args=args), complete=False, phase="admission")
    outcome(unit.run(task={"delegate_to": "localhost"}), complete=False, phase="admission")
    from ansible.errors import AnsibleActionFail
    with pytest.raises(AnsibleActionFail, match="does not support async"):
        unit.run(task={"async_val": 1})
    assert not unit.commands.events


@pytest.mark.parametrize("action", ["apply", "rollback"])
def test_check_mode_and_nonmanual_mutators_refuse_before_io(unit, action):
    unit.prepare(action)
    outcome(unit.run(action, check=True), complete=False, phase="admission")
    outcome(unit.run(action, env={"CI_JOB_MANUAL": "false"}), complete=False, phase="admission")
    assert not unit.commands.events


@pytest.mark.parametrize("action", ["plan", "apply", "rollback-plan"])
@pytest.mark.parametrize("fault", ["existing", "public-parent", "missing-parent", "symlink-parent"])
def test_output_custody_is_checked_before_target_observation(unit, action, fault):
    if action != "plan":
        unit.prepare(action)
    attribute = {"plan": "plan", "apply": "completion", "rollback-plan": "rollback"}[action]
    destination = getattr(unit, attribute)
    if fault == "existing":
        destination.write_text("retained-unrelated-evidence")
        destination.chmod(0o600)
    else:
        parent = unit.root / "unsafe"
        if fault == "public-parent":
            parent.mkdir(mode=0o755)
        elif fault == "symlink-parent":
            parent.symlink_to(unit.root, target_is_directory=True)
        destination = parent / "new.json"
        setattr(unit, attribute, destination)
    outcome(unit.run(action), complete=False, phase="admission")
    assert not unit.commands.events
    if fault == "existing":
        assert destination.read_text() == "retained-unrelated-evidence"
    else:
        assert not destination.exists()


@pytest.mark.parametrize("action", ["rollback-plan", "rollback"])
@pytest.mark.parametrize("fault", ["absent", "malformed", "wrong-pipeline", "incomplete"])
def test_rollback_predecessor_is_authenticated_before_any_target_io(unit, action, fault):
    unit.prepare(action)
    env = None
    if fault == "absent":
        unit.completion.unlink()
    elif fault == "malformed":
        unit.completion.write_text(io.RAW_SENTINEL)
    elif fault == "wrong-pipeline":
        env = {"CI_PIPELINE_ID": "99"}
    else:
        value = json.loads(unit.completion.read_text())
        value["report"]["phases"].pop("post_check")
        value["digest"] = plans.digest(value)
        unit.completion.write_bytes(plans.canonical(value))
    outcome(unit.run(action, env=env), complete=False, phase="admission")
    assert not unit.commands.events


@pytest.mark.parametrize("fault,changed", [("unchanged", False), ("changed", True), ("uncertain", None), ("malformed", None)])
def test_failed_native_apply_preserves_typed_change_and_never_publishes_completion(unit, fault, changed):
    unit.prepare()
    unit.commands.state["fault"] = fault
    result = unit.run("apply")
    outcome(result, complete=False, phase="target-action", changed=changed, uncertain=changed is None)
    if fault != "malformed":
        assert result["summary"]["target_reason"] == "native-refused"
        assert result["summary"]["target_phase"] == "apply"
    assert not unit.completion.exists()
    assert [event["action"] for event in unit.commands.events if event["kind"] == "target"] == ["plan", "apply"]


@pytest.mark.parametrize("raw_update", [{"rc": 0, "failed": True}, {"rc": 2, "failed": True},
                                       {"rc": True}, {"rc": "1"}, {"failed": 1}, {"unreachable": True}])
def test_only_boolean_failed_with_rc_one_can_carry_native_failure_evidence(unit, raw_update):
    unit.prepare()
    unit.commands.state["fault"] = "unchanged"
    def corrupt(event, raw):
        if event["action"] == "apply" and event["kind"] == "target":
            raw.update(raw_update)
    unit.commands.hook = corrupt
    outcome(unit.run("apply"), complete=False, phase="target-action", changed=None, uncertain=True)
    assert not unit.completion.exists()


@pytest.mark.parametrize("field", ["identity_sha256", "api_binding", "native_config_sha256", "source_sha256"])
def test_fresh_report_must_match_reviewed_evidence_before_mutator(unit, field):
    unit.prepare()
    def drift(event, raw):
        if event["kind"] == "target":
            value = json.loads(raw["stdout"])
            value["evidence"][field] = "f" * 64
            raw["stdout"] = json.dumps(value)
    unit.commands.hook = drift
    outcome(unit.run("apply"), complete=False, phase="fresh-observation")
    assert not unit.completion.exists() and unit.commands.state["native"] == "fresh"
    assert all(event["action"] == "plan" for event in unit.commands.events)


@pytest.mark.parametrize("fault", ["config-bytes", "config-node", "api-binding", "actor", "api-report", "api-stable-fields", "writer-count", "not-ready"])
def test_post_observation_guards_refuse_completion_after_target_success(unit, fault):
    unit.prepare()
    def drift(event, raw):
        if event["action"] != "apply" or event["ordinal"] != 2:
            return
        value = json.loads(raw["stdout"])
        if event["kind"] == "identity" and fault.startswith("config-"):
            value["config"] += "# byte drift\n" if fault == "config-bytes" else "node-name: s1\n"
        elif event["kind"] == "api":
            if fault == "api-binding":
                value["binding"] = "f" * 64
            elif fault == "actor":
                value["actor_request"]["container_id"] = "containerd://" + "d" * 64
            elif fault == "api-report":
                value["report"]["mount_verified"] = False
            elif fault == "api-stable-fields":
                value["report"]["writer"]["mounted_consumers"]["pods_scanned"] += 1
            elif fault == "writer-count":
                value["report"]["writer"]["ready_nodes"] = len(HOSTS) - 1
            elif fault == "not-ready":
                value["report"].update(readiness_healthy=False, error_category="permission_denied")
        raw["stdout"] = json.dumps(value)
    unit.commands.hook = drift
    outcome(unit.run("apply"), complete=False, phase="target-action", changed=True)
    assert not unit.completion.exists()


@pytest.mark.parametrize("action", ["plan", "apply"])
def test_plan_deadline_is_not_renewed_after_fresh_observation(unit, monkeypatch, action):
    now = [1_800_000_000]
    monkeypatch.setattr(plans.time, "time", lambda: now[0])
    if action == "apply":
        unit.prepare()
    def expire(event, raw):
        if event["kind"] == "api" and event["ordinal"] == 2:
            now[0] += 1800
    unit.commands.hook = expire
    outcome(unit.run(action), complete=False, phase="publication" if action == "plan" else "fresh-observation")
    assert unit.plan.exists() is (action == "apply")
    assert not unit.completion.exists() and unit.commands.state["native"] == "fresh"


def test_admitted_apply_may_finish_after_deadline_but_cannot_be_retried(unit, monkeypatch):
    now = [1_800_000_000]
    monkeypatch.setattr(plans.time, "time", lambda: now[0])
    unit.prepare()
    def expire(event, raw):
        if event["action"] == "apply" and event["kind"] == "target":
            now[0] += 1800
    unit.commands.hook = expire
    outcome(unit.run("apply"), complete=True, phase="complete", changed=True)
    saved = unit.completion.read_bytes()
    unit.commands.events.clear()
    outcome(unit.run("apply"), complete=False, phase="admission")
    assert not unit.commands.events and unit.completion.read_bytes() == saved


@pytest.mark.parametrize("fault", ["plan-changed", "completion-appeared", "rollback-completion-changed"])
def test_artifact_custody_is_rechecked_after_observation_before_mutator(unit, fault):
    action = "rollback" if fault.startswith("rollback") else "apply"
    unit.prepare(action)
    def change(event, raw):
        if event["kind"] != "api" or event["ordinal"] != 2:
            return
        if fault == "plan-changed":
            unit.plan.write_text(io.RAW_SENTINEL)
        elif fault == "completion-appeared":
            unit.completion.write_text(io.RAW_SENTINEL)
        else:
            completion = json.loads(unit.completion.read_text())
            completion["apply_job_id"] = "99"
            completion["digest"] = plans.digest(completion)
            unit.completion.write_bytes(plans.canonical(completion))
    unit.commands.hook = change
    outcome(unit.run(action), complete=False, phase="fresh-observation")
    assert all(event["action"] in ("plan", "rollback-plan") for event in unit.commands.events)


@pytest.mark.parametrize("count", [3, 5, True, "4"])
def test_api_ready_node_count_is_inventory_bound_before_target_payload(unit, count):
    def bad_count(event, raw):
        value = json.loads(raw["stdout"])
        value["report"]["writer"]["ready_nodes"] = count
        raw["stdout"] = json.dumps(value)
    unit.commands.hook = bad_count
    outcome(unit.run(), complete=False, phase="fresh-observation")
    assert [event["kind"] for event in unit.commands.events] == ["api"]
    assert not unit.plan.exists()


@pytest.mark.parametrize("fault", ["duplicate", "nan", "oversized", "unknown", "exception"])
def test_command_output_errors_are_bounded_sanitized_and_check_mode_restored(unit, fault):
    def corrupt(event, raw):
        if fault == "exception":
            raise RuntimeError(io.RAW_SENTINEL)
        raw["stdout"] = {"duplicate": '{"diagnostic_complete":true,"diagnostic_complete":true}',
                         "nan": '{"binding":NaN}', "oversized": " " * 32769,
                         "unknown": io.RAW_SENTINEL}[fault]
    unit.commands.hook = corrupt
    outcome(unit.run(check=True), complete=False, phase="fresh-observation")
    assert len(unit.commands.events) == 1 and not unit.plan.exists()


@pytest.mark.parametrize("fault", ["missing-phase", "integer-changed", "unknown-reason", "mismatched-rc"])
def test_malformed_success_report_cannot_become_a_completion(unit, fault):
    unit.prepare()
    def corrupt(event, raw):
        if event["action"] != "apply" or event["kind"] != "target":
            return
        value = json.loads(raw["stdout"])
        if fault == "missing-phase":
            value["phases"].pop("post_check")
        elif fault == "integer-changed":
            value["changed"] = 1
        elif fault == "unknown-reason":
            value["reason"] = io.RAW_SENTINEL
        else:
            raw.update(rc=1, failed=True)
        raw["stdout"] = json.dumps(value)
    unit.commands.hook = corrupt
    outcome(unit.run("apply"), complete=False, phase="target-action", changed=None, uncertain=True)
    assert not unit.completion.exists()


class Checkout:
    def __init__(self, root, runner):
        self.root, self.runner = root, runner
        self.config, self.private = root / "public", root / "private"
        self.inventory = self.private / "config/hosts.yml"
        self.artifacts = root / "artifacts"
        self.artifacts.mkdir(mode=0o700)
        self.plan, self.completion, self.rollback = (self.artifacts / name for name in ("plan.json", "completion.json", "rollback.json"))
        required = {*payload.SOURCE_FILES, "ansible.cfg", "plugins/action/platform_rke2_calico_mtu_canary.py",
                    "plugins/action/platform_rke2_cilium_preflight.py", "plugins/module_utils/platform_rke2_calico_mtu_plan.py",
                    "plugins/module_utils/platform_openbao_activation_plan.py", "plugins/module_utils/platform_rke2_cilium_preflight.py",
                    "roles/rke2/tasks/calico_mtu_canary_scope.yml", "roles/rke2/tasks/calico_mtu_canary_result.yml"}
        required.update("playbooks/rke2-calico-mtu-canary-" + action + ".yml" for action in payload.ACTIONS)
        for name in sorted(required):
            path = self.config / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, path)
        for directory in ("defaults", "meta"):
            shutil.copytree(ROOT / "roles/rke2" / directory, self.config / "roles/rke2" / directory)
        self.data = {"all": {"vars": {"ansible_connection": "local", "ansible_become": False}, "children": {
            "rke2_cluster": {"children": {"rke2_servers": {"hosts": {}}, "rke2_agents": {"hosts": {}}}}}}}
        self.variables = hostvars()
        (root / "bin").mkdir()
        for host, values in self.variables.items():
            interpreter = root / "bin" / host
            interpreter.write_text("#!/bin/sh\nexport CALICO_ACTION_HOST=" + shlex.quote(host) + "\nexec " + shlex.quote(sys.executable) + ' "$@"\n')
            interpreter.chmod(0o700)
            values["ansible_python_interpreter"] = str(interpreter)
            group = "rke2_servers" if host in HOSTS[:3] else "rke2_agents"
            self.data["all"]["children"]["rke2_cluster"]["children"][group]["hosts"][host] = values
        self.inventory.parent.mkdir(parents=True)
        self.inventory.write_text(yaml.safe_dump(self.data, sort_keys=False))
        for repository in (self.config, self.private):
            self.git(repository, "init", "--template=", "--object-format=sha1", "--initial-branch=main")
            self.commit(repository)
        self.config_sha = self.git(self.config, "rev-parse", "HEAD")
        self.private_sha = self.git(self.private, "rev-parse", "HEAD")
        self.library = root / "library"
        self.library.mkdir()
        shutil.copyfile(FIXTURES / "action_command.py", self.library / "command.py")
        self.callbacks = root / "callbacks"
        self.callbacks.mkdir()
        shutil.copyfile(FIXTURES / "action_audit.py", self.callbacks / "action_audit.py")
        self.events_path, self.state_path = root / "events.jsonl", root / "state.json"
        self.state_path.write_text(json.dumps({"native": "fresh", "counts": {}}))
        self.events = []

    def git(self, directory, *args):
        assert directory in (self.config, self.private)
        return self.runner.run([
            "git", "-c", "user.name=Calico Action Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args,
        ], cwd=directory, environment={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}, timeout=10).assert_success().stdout.strip()

    def commit(self, repository):
        self.git(repository, "add", ".")
        self.git(repository, "commit", "-m", "Synthetic Calico action fixture")
        assert self.git(repository, "status", "--porcelain") == ""

    def run(self, action, *, check=False, limit="rke2_cluster", variables=None, env=None, fault=None, omit_inputs=()):
        self.events_path.write_text("")
        state = json.loads(self.state_path.read_text())
        state.update(counts={}, fault=fault)
        self.state_path.write_text(json.dumps(state))
        inputs = {"rke2_calico_mtu_node": NODE,
                  "rke2_calico_mtu_plan_path": str(self.rollback if action.startswith("rollback") else self.plan),
                  "rke2_calico_mtu_completion_path": "" if action == "plan" else str(self.completion), **(variables or {})}
        for key in omit_inputs:
            inputs.pop(key)
        result = self.runner.run([
            "ansible-playbook", "-i", self.inventory, self.config / ("playbooks/rke2-calico-mtu-canary-" + action + ".yml"),
            "--limit", limit, "--forks", "4", "-vvv", "--diff", "-e", json.dumps(inputs), *(["--check"] if check else []),
        ], cwd=self.config, environment={
            **ci(action, self.private_sha), "ANSIBLE_CONFIG": str(self.config / "ansible.cfg"),
            "ANSIBLE_ACTION_PLUGINS": str(self.config / "plugins/action"),
            "ANSIBLE_MODULE_UTILS": str(self.config / "plugins/module_utils"), "ANSIBLE_LIBRARY": str(self.library),
            "ANSIBLE_ROLES_PATH": str(self.config / "roles"), "ANSIBLE_CALLBACK_PLUGINS": str(self.callbacks),
            "ANSIBLE_CALLBACKS_ENABLED": "action_audit", "CALICO_ACTION_FIXTURES": str(FIXTURES),
            "CALICO_ACTION_STATE": str(self.state_path), "CALICO_ACTION_SOURCE": str(self.config),
            "CALICO_ACTION_EVENTS": str(self.events_path), **(env or {}),
        }, timeout=90)
        self.events = [json.loads(line) for line in self.events_path.read_text().splitlines()]
        if fault != "admission-probe":
            assert sum(event["type"] == "command" for event in self.events) == sum(event["type"] == "io" for event in self.events), (
                "command double failed before recording a validated payload", self.events)
        sanitized(result.stdout + result.stderr)
        sanitized(self.events)
        allowed = {"ansible.builtin.include_vars", "ansible.builtin.assert", "ansible.builtin.set_fact", "ansible.builtin.debug",
                   "platform_rke2_cilium_preflight", "platform_rke2_calico_mtu_canary"}
        for event in self.events:
            if event["type"] == "task":
                assert event["role"] is None and event["action"] in allowed, event
                assert not event["changed"] or event["action"] == "platform_rke2_calico_mtu_canary", event
        return result

    def prepare(self, action="apply"):
        self.run("plan").assert_success()
        if action.startswith("rollback"):
            self.run("apply").assert_success()
            if action == "rollback":
                self.run("rollback-plan").assert_success()


@pytest.fixture
def checkout(outside, command_runner):
    return Checkout(outside, command_runner)


def test_shipped_entry_points_require_linear_full_cohort_task_only_execution():
    for action in payload.ACTIONS:
        plays = yaml.safe_load((ROOT / ("playbooks/rke2-calico-mtu-canary-" + action + ".yml")).read_text())
        assert len(plays) == 1
        play = plays[0]
        assert play["hosts"] == "rke2_cluster" and play["strategy"] == "linear"
        assert play["gather_facts"] is False and play["any_errors_fatal"] is True
        assert not any(key in play for key in ("roles", "handlers", "serial"))
        tasks = [task for task in play["tasks"] if "platform_rke2_calico_mtu_canary" in task]
        assert len(tasks) == 1 and tasks[0]["platform_rke2_calico_mtu_canary"] == {"operation": action}
        assert tasks[0]["when"] == "inventory_hostname == rke2_calico_mtu_node" and tasks[0]["no_log"] is True


def test_shipped_four_playbook_workflow_uses_clean_repos_and_private_artifacts(checkout):
    world = checkout
    transports = []
    for action in payload.ACTIONS:
        world.run(action, check=action in ("plan", "rollback-plan")).assert_success()
        events = world.events
        first_io = next(index for index, event in enumerate(events) if event["type"] == "command")
        barrier = [event for event in events[:first_io] if event.get("action") == "ansible.builtin.set_fact"]
        assert {event["host"] for event in barrier} == set(HOSTS)
        assert all(event["host"] == NODE for event in events if event["type"] in ("command", "io"))
        summaries = [event["summary"] for event in events if "summary" in event]
        assert len(summaries) == 1 and set(summaries[0]) == SUMMARY
        assert summaries[0]["phase"] == "complete" and summaries[0]["complete"] is True
        assert summaries[0]["changed"] is (action in ("apply", "rollback"))
        assert summaries[0]["change_uncertain"] is False
        transports.extend(event for event in events if event.get("kind") == "target")
        assert world.git(world.config, "status", "--porcelain") == world.git(world.private, "status", "--porcelain") == ""
        if action == "apply":
            saved = world.completion.read_bytes()
            world.run("apply", env={"CI_JOB_ID": "92"}).assert_failure()
            assert not any(event["type"] == "io" for event in world.events)
            assert world.completion.read_bytes() == saved
    plan, completion, rollback = (json.loads(path.read_text()) for path in (world.plan, world.completion, world.rollback))
    assert plan["context"]["config_sha"] == world.config_sha and plan["context"]["private_sha"] == world.private_sha
    assert plan["context"]["inventory"] == "config/hosts.yml"
    assert completion["plan"] == plan and completion["apply_job_id"] == "52"
    assert set(completion["report"]["phases"]) == {"preflight", "apply", "replay", "post_check"}
    assert rollback["completion_digest"] == completion["digest"] and rollback["target_binding"] == plan["target_binding"]
    assert plan["expires"] - plan["created"] == rollback["expires"] - rollback["created"] == 1800
    assert [event["action"] for event in transports] == ["plan", "plan", "apply", "rollback-plan", "rollback-plan", "rollback"]
    for event in transports:
        assert event["binding"] == plan["target_binding"] and event["request_verified"]
        assert event["expected"] == (plan["evidence"] if event["action"] in ("apply", "rollback") else None)
    for path in (world.plan, world.completion, world.rollback):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.stat().st_uid == os.geteuid()
    assert json.loads(world.state_path.read_text())["native"] == "rolled_back"


@pytest.mark.parametrize("fault", ["wrong-node", "agent", "partial", "late-host"])
def test_shipped_scope_barrier_refuses_before_command_io(checkout, fault):
    kwargs = {}
    if fault in ("wrong-node", "agent"):
        kwargs["variables"] = {"rke2_calico_mtu_node": "s9" if fault == "wrong-node" else "a1"}
    elif fault == "partial":
        kwargs["limit"] = "s2"
    else:
        checkout.variables[HOSTS[-1]]["rke2_cni"] = "cilium"
        checkout.inventory.write_text(yaml.safe_dump(checkout.data, sort_keys=False))
        checkout.commit(checkout.private)
        checkout.private_sha = checkout.git(checkout.private, "rev-parse", "HEAD")
    checkout.run("plan", **kwargs).assert_failure()
    assert not any(event["type"] == "io" for event in checkout.events)
    assert not checkout.plan.exists()


@pytest.mark.parametrize("fault,changed", [("uncertain", None), ("unchanged", False), ("changed", True), ("malformed", None)])
def test_shipped_failure_reports_are_sanitized_and_cannot_authorize_rollback(checkout, fault, changed):
    checkout.prepare()
    checkout.run("apply", fault=fault).assert_failure()
    summaries = [event["summary"] for event in checkout.events if "summary" in event]
    assert len(summaries) == 1
    assert summaries[0]["changed"] is changed and summaries[0]["change_uncertain"] is (changed is None)
    assert summaries[0]["phase"] == "target-action" and summaries[0]["complete"] is False
    assert not checkout.completion.exists()
    if fault == "changed":
        checkout.run("apply", env={"CI_JOB_ID": "92"}).assert_failure()
        calls = [event for event in checkout.events if event["type"] == "io"]
        assert calls and all(event["action"] == "plan" for event in calls)
        retry = next(event["summary"] for event in checkout.events if "summary" in event)
        assert retry["phase"] == "fresh-observation" and retry["target_reason"] == "not-fresh"
        assert retry["changed"] is False and retry["change_uncertain"] is False
        assert not checkout.completion.exists()
    checkout.run("rollback-plan").assert_failure()
    assert not any(event["type"] == "io" for event in checkout.events)
    assert not checkout.rollback.exists()


@pytest.mark.parametrize("action", ["apply", "rollback"])
def test_shipped_check_and_automatic_jobs_cannot_mutate(checkout, action):
    checkout.prepare(action)
    for kwargs in ({"check": True}, {"env": {"CI_JOB_MANUAL": "false"}}):
        checkout.run(action, **kwargs).assert_failure()
        assert not any(event["type"] == "io" for event in checkout.events)


def test_shipped_apply_rejects_foreign_same_lane_context_before_io(checkout):
    checkout.prepare()
    for key, value in (("CI_PROJECT_ID", "99"), ("CI_PIPELINE_ID", "99"),
                       ("CI_JOB_IMAGE", "registry.example.invalid/other@sha256:" + "d" * 64),
                       ("CI_JOB_NAME", "other-rke2-calico-mtu-canary-apply")):
        checkout.run("apply", env={key: value}).assert_failure()
        assert not any(event["type"] == "io" for event in checkout.events)
        assert not checkout.completion.exists()


def test_shipped_output_parent_is_admitted_before_commands(checkout):
    inside = checkout.config / "artifacts"
    inside.mkdir(mode=0o700)
    public = checkout.root / "public-output"
    public.mkdir(mode=0o755)
    existing = checkout.artifacts / "retained.json"
    existing.write_text("retained fixture evidence")
    existing.chmod(0o600)
    for path in (inside / "plan.json", public / "plan.json", existing):
        checkout.run("plan", variables={"rke2_calico_mtu_plan_path": str(path)}).assert_failure()
        assert not any(event["type"] == "io" for event in checkout.events)
    assert existing.read_text() == "retained fixture evidence"
    assert not (inside / "plan.json").exists() and not (public / "plan.json").exists()


def test_shipped_unknown_api_stdout_is_not_exposed_even_in_verbose_diff(checkout):
    checkout.run("plan", fault="malformed-api").assert_failure()
    assert [event["kind"] for event in checkout.events if event["type"] == "io"] == ["api"]
    assert not checkout.plan.exists()


@pytest.mark.parametrize("source", ["public", "private"])
@pytest.mark.parametrize("change", ["dirty", "committed"])
def test_shipped_reviewed_repository_change_refuses_apply_before_io(checkout, source, change):
    checkout.prepare()
    repository, path = ((checkout.config, checkout.config / "ansible.cfg") if source == "public"
                        else (checkout.private, checkout.inventory))
    path.write_text(path.read_text() + "\n# synthetic reviewed revision change\n")
    if change == "committed":
        checkout.commit(repository)
        if source == "private":
            checkout.private_sha = checkout.git(repository, "rev-parse", "HEAD")
    checkout.run("apply").assert_failure()
    assert not any(event["type"] == "io" for event in checkout.events)
    assert not checkout.completion.exists()


@pytest.mark.parametrize("source", ["public", "private", "payload"])
@pytest.mark.parametrize("window", ["fresh", "post-mutator"])
def test_real_context_and_source_are_rechecked_between_observations(unit, checkout, monkeypatch, source, window):
    # Keep every custody/Git function real; only the disposable fixture roots differ.
    bind_real_context(unit, checkout, monkeypatch)
    unit.prepare()
    path = {"public": checkout.config / "ansible.cfg", "private": checkout.inventory,
            "payload": checkout.config / payload.DIRECTORY / "entry.py"}[source]
    def drift(event, raw):
        if event["action"] == ("plan" if window == "fresh" else "apply") and event["kind"] == "api" and event["ordinal"] == 2:
            path.write_text(path.read_text() + "\n# synthetic concurrent change\n")
    unit.commands.hook = drift
    outcome(unit.run("apply"), complete=False, phase="fresh-observation" if window == "fresh" else "publication",
            changed=window == "post-mutator")
    assert not unit.completion.exists()
    assert any(event["action"] == "apply" for event in unit.commands.events) is (window == "post-mutator")


@pytest.mark.parametrize("field", ["node", "plan_path", "completion_path"])
@pytest.mark.parametrize("action", ["plan", "rollback"])
def test_action_requires_cohort_equal_inputs_even_with_completed_scope(unit, field, action):
    if action != "plan":
        unit.prepare(action)
    unit.variables["hostvars"]["s1"]["rke2_calico_mtu_" + field] = (
        "s1" if field == "node" else str(unit.root / "different.json"))
    result = unit.run(action)
    assert not unit.commands.events, "mixed cohort reached target I/O"
    outcome(result, complete=False, phase="admission")


@pytest.mark.parametrize("field", ["node", "plan_path", "completion_path"])
def test_shipped_mixed_cohort_inputs_fail_before_barrier_or_commands(checkout, field):
    variable_name = "rke2_calico_mtu_" + field
    for host, values in checkout.variables.items():
        if field == "node":
            # The reported hole: every server independently selects itself.
            values[variable_name] = host if host in HOSTS[:3] else NODE
        else:
            values[variable_name] = str(checkout.plan) if field == "plan_path" else ""
            if host == HOSTS[-1]:
                values[variable_name] = str(checkout.artifacts / "different.json")
    checkout.inventory.write_text(yaml.safe_dump(checkout.data, sort_keys=False))
    checkout.commit(checkout.private)
    checkout.private_sha = checkout.git(checkout.private, "rev-parse", "HEAD")
    checkout.run("plan", omit_inputs=(variable_name,), fault="admission-probe").assert_failure()
    commands = [event for event in checkout.events if event["type"] == "command"]
    assert not commands, commands
    assert not any(event.get("action") == "ansible.builtin.set_fact" for event in checkout.events)
    assert not checkout.plan.exists()


def bind_real_context(unit, checkout, monkeypatch):
    monkeypatch.setattr(plans, "_source_identity", unit.source_identity)
    monkeypatch.setattr(plugin, "ROOT", checkout.config)
    monkeypatch.setattr(plugin, "CONFIG_SOURCE", checkout.config / "plugins/action/platform_rke2_calico_mtu_canary.py")
    unit.private_sha = checkout.private_sha
    unit.variables["ansible_inventory_sources"] = [str(checkout.inventory)]
    unit.commands = io.Commands(checkout.config)


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("boundary", ["api", "identity"])
def test_final_mutator_observation_cannot_outlive_clean_private_context(unit, checkout, monkeypatch, action, boundary):
    bind_real_context(unit, checkout, monkeypatch)
    unit.prepare(action)
    before = unit.commands.state["native"]
    def dirty(event, raw):
        if event["action"] == action and event["kind"] == boundary and event["ordinal"] == 1:
            checkout.inventory.write_text(checkout.inventory.read_text() + "\n# concurrent private drift\n")
    unit.commands.hook = dirty
    result = unit.run(action)
    assert not any(event["action"] == action and event["kind"] == "target" for event in unit.commands.events), (
        "mutating bootstrap dispatched after private context drift")
    assert unit.commands.state["native"] == before
    outcome(result, complete=False, phase="target-action")


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("boundary", ["api", "identity"])
def test_final_mutator_observation_cannot_outlive_plan_ttl(unit, monkeypatch, action, boundary):
    now = [1_800_000_000]
    monkeypatch.setattr(plans.time, "time", lambda: now[0])
    unit.prepare(action)
    before = unit.commands.state["native"]
    def expire(event, raw):
        if event["action"] == action and event["kind"] == boundary and event["ordinal"] == 1:
            now[0] += 1800
    unit.commands.hook = expire
    result = unit.run(action)
    assert not any(event["action"] == action and event["kind"] == "target" for event in unit.commands.events), (
        "mutating bootstrap dispatched after authorization expired")
    assert unit.commands.state["native"] == before
    outcome(result, complete=False, phase="target-action")


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("fault", ["modified", "missing", "unsafe"])
def test_final_mutator_gate_rechecks_payload_source_independently_of_git(unit, checkout, monkeypatch, action, fault):
    # Keep the unit's source-identity seam stable to isolate the payload pin from
    # Git cleanliness. The real builder/digest still reads the disposable sources.
    monkeypatch.setattr(plugin, "ROOT", checkout.config)
    unit.commands = io.Commands(checkout.config)
    unit.prepare(action)
    before = unit.commands.state["native"]
    path = checkout.config / payload.DIRECTORY / "entry.py"
    def drift(event, raw):
        if event["action"] == action and event["kind"] == "identity" and event["ordinal"] == 1:
            if fault == "modified":
                path.write_text(path.read_text() + "\n# concurrent payload change\n")
            elif fault == "missing":
                path.unlink()
            else:
                path.chmod(0o666)
    unit.commands.hook = drift
    result = unit.run(action)
    assert not any(event["action"] == action and event["kind"] == "target" for event in unit.commands.events)
    assert unit.commands.state["native"] == before
    outcome(result, complete=False, phase="target-action")


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("fault", ["plan", "plan-evidence", "completion"])
def test_final_mutator_gate_reauthenticates_unchanged_artifacts(unit, action, fault):
    unit.prepare(action)
    before = unit.commands.state["native"]
    def change(event, raw):
        if event["action"] != action or event["kind"] != "identity" or event["ordinal"] != 1:
            return
        if fault == "completion" and action == "apply":
            unit.completion.write_text("retained competing output")
            unit.completion.chmod(0o600)
            return
        path = unit.completion if fault == "completion" else unit.plan if action == "apply" else unit.rollback
        value = json.loads(path.read_text())
        if fault == "plan-evidence":
            value["evidence"]["identity_sha256"] = "f" * 64
        else:
            value["apply_job_id" if fault == "completion" else "plan_job_id"] = "99"
        value["digest"] = plans.digest(value)
        path.write_bytes(plans.canonical(value))
    unit.commands.hook = change
    result = unit.run(action)
    assert not any(event["action"] == action and event["kind"] == "target" for event in unit.commands.events)
    assert unit.commands.state["native"] == before
    outcome(result, complete=False, phase="target-action")


def test_final_apply_gate_rechecks_output_parent_after_native_identity(unit):
    parent = unit.root / "completion-output"
    parent.mkdir(mode=0o700)
    unit.completion = parent / "completion.json"
    unit.prepare()
    def change(event, raw):
        if event["action"] == "apply" and event["kind"] == "identity" and event["ordinal"] == 1:
            parent.chmod(0o755)
    unit.commands.hook = change
    result = unit.run("apply")
    assert not any(event["action"] == "apply" and event["kind"] == "target" for event in unit.commands.events)
    assert not unit.completion.exists()
    outcome(result, complete=False, phase="target-action")


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("field,value", [("CI_PIPELINE_ID", "99"), ("CI_JOB_MANUAL", "false")])
def test_final_mutator_gate_revalidates_ci_identity_and_manual_authorization(unit, monkeypatch, action, field, value):
    unit.prepare(action)
    before = unit.commands.state["native"]
    def change(event, raw):
        if event["action"] == action and event["kind"] == "api" and event["ordinal"] == 1:
            monkeypatch.setenv(field, value)
    unit.commands.hook = change
    result = unit.run(action)
    assert not any(event["action"] == action and event["kind"] == "target" for event in unit.commands.events)
    assert unit.commands.state["native"] == before
    outcome(result, complete=False, phase="target-action")


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("helper", ["entry.py", "bootstrap.py", "transports.py"])
def test_final_gate_rejects_transient_source_build_then_revert(unit, checkout, monkeypatch, action, helper):
    bind_real_context(unit, checkout, monkeypatch)
    unit.prepare(action)
    before = unit.commands.state["native"]
    source = payload.source_digest(checkout.config)
    transient = checkout.root / "transient-public-sources"
    shutil.copytree(checkout.config, transient, ignore=shutil.ignore_patterns(".git"))
    original = checkout.config / payload.DIRECTORY / helper
    saved = original.read_bytes()
    changed = saved + b"\n# transient build-only source change\n"
    (transient / payload.DIRECTORY / helper).write_bytes(changed)
    build, bundles = payload.build_payload, []

    def transient_build(root, node, operation, binding, **kwargs):
        if operation != action:
            return build(root, node, operation, binding, **kwargs)
        if not bundles:
            original.write_bytes(changed)
            try:
                bundle = build(root, node, operation, binding, **kwargs)
            finally:
                original.write_bytes(saved)
            # The command double authenticates the genuinely built, transient
            # snapshot. Only the controller gate can notice its later reversion.
            unit.commands.root = transient
        else:
            bundle = build(root, node, operation, binding, **kwargs)
        bundles.append(bundle)
        return bundle

    monkeypatch.setattr(payload, "build_payload", transient_build)
    result = unit.run(action)
    assert len(bundles) == 2 and bundles[0] != bundles[1]
    assert payload.source_digest(checkout.config) == source
    assert checkout.git(checkout.config, "status", "--porcelain") == ""
    assert not any(event["action"] == action and event["kind"] == "target" for event in unit.commands.events)
    assert unit.commands.state["native"] == before
    outcome(result, complete=False, phase="target-action")


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("stage", ["bundle", "plan-read"])
def test_final_gate_checks_expiry_after_its_last_controller_work(unit, monkeypatch, action, stage):
    now = [1_800_000_000]
    monkeypatch.setattr(plans.time, "time", lambda: now[0])
    unit.prepare(action)
    before = unit.commands.state["native"]
    reached = []
    if stage == "bundle":
        original = payload.build_payload
        def delayed_build(root, node, operation, binding, **kwargs):
            bundle = original(root, node, operation, binding, **kwargs)
            if operation == action:
                reached.append(operation)
                if len(reached) == 2:
                    now[0] += 1800
            return bundle
        monkeypatch.setattr(payload, "build_payload", delayed_build)
    else:
        original = plans.read_and_validate_plan
        def delayed_read(*args, **kwargs):
            plan = original(*args, **kwargs)
            if unit.commands.state["counts"].get(action + ":identity") == 1:
                reached.append("last-plan-read")
                now[0] += 1800
            return plan
        monkeypatch.setattr(plans, "read_and_validate_plan", delayed_read)
    result = unit.run(action)
    assert reached == ([action, action] if stage == "bundle" else ["last-plan-read"])
    assert not any(event["action"] == action and event["kind"] == "target" for event in unit.commands.events)
    assert unit.commands.state["native"] == before
    outcome(result, complete=False, phase="target-action")


def test_admitted_rollback_may_finish_after_review_expiry(unit, monkeypatch):
    now = [1_800_000_000]
    monkeypatch.setattr(plans.time, "time", lambda: now[0])
    unit.prepare("rollback")
    saved = unit.completion.read_bytes()
    def expire(event, raw):
        if event["action"] == "rollback" and event["kind"] == "target":
            now[0] += 1800
    unit.commands.hook = expire
    outcome(unit.run("rollback"), complete=True, phase="complete", changed=True)
    assert unit.commands.state["native"] == "rolled_back" and unit.completion.read_bytes() == saved
