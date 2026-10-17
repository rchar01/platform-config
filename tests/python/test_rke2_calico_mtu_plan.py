"""Offline CI artifact contracts; commits occur only in disposable Git fixtures.

Use the shipped inventory and payload report validators. No managed-host I/O,
native mutation, GitLab API, production repository commit or publication occurs.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import uuid

import pytest

from plugins.module_utils import platform_rke2_calico_mtu_plan as plans
from plugins.module_utils import platform_rke2_ingress_none as core


NOW = 1_800_000_000
NODE = "server2"
SOURCE = "e" * 64
CONTEXT = {"config_sha": "a" * 40, "private_sha": "b" * 40, "inventory": "config/hosts.yml",
           "environment": "fixture", "lane": "gitlab", "project": "41", "pipeline": "42",
           "image": "registry.example.invalid/tools@sha256:" + "c" * 64,
           "job_family": "fixture-rke2-calico-mtu-canary", "job_id": "51"}


@pytest.fixture
def cohort():
    servers, agents = [f"server{i}" for i in range(1, 4)], [f"agent{i}" for i in range(1, 4)]
    hosts = servers + agents
    groups = {"rke2_servers": servers, "rke2_agents": agents, "rke2_cluster": hosts}
    variables = {host: {"platform_ingress_controller": "none", "rke2_version": core.VERSION,
                        "ansible_host": f"192.0.2.{index}"} for index, host in enumerate(hosts, 1)}
    return core.inventory(groups, variables, hosts)


@pytest.fixture
def artifacts():
    # The default pytest scratch is beneath /workspace/.ansible, inside Git.
    # Reuse the actual primitive's outside-every-checkout publication boundary.
    with tempfile.TemporaryDirectory(prefix="calico-mtu-plan-", dir="/tmp") as root:
        yield Path(root)


@pytest.fixture
def draft(cohort):
    return plans.new_plan("plan", NODE, cohort, SOURCE, CONTEXT, now=NOW)


def evidence(plan):
    return {"identity_sha256": "1" * 64, "source_sha256": plan["target_binding"],
            "api_binding": "2" * 64, "native_config_sha256": "3" * 64}


@pytest.fixture
def plan(draft, artifacts):
    return plans.finish_plan(draft, evidence(draft), artifacts / "plan.json", now=NOW + 10)


def read_plan(path, cohort, *, now=NOW + 20, context=None, source=SOURCE, node=NODE,
              kind="plan", completion=None):
    return plans.read_and_validate_plan(path, kind, node, cohort, source,
                                        CONTEXT if context is None else context, completion, now=now)


def apply_report(plan):
    phases = {name: {"changed": name == "apply", "state": "fresh" if name == "preflight" else "labels_applied",
                     "would_change": name == "preflight", "runtime_acceptance": False}
              for name in ("preflight", "apply", "replay", "post_check")}
    return {"schema": 1, "node": NODE, "action": "apply", "complete": True, "changed": True,
            "mutation_attempted": True, "phase": "complete", "reason": "none", "phases": phases,
            "calico_ready": True, "operator_readiness_accepted": True, "evidence": copy.deepcopy(plan["evidence"]),
            "runtime_acceptance": False, "migration_authorized": False}


@pytest.fixture
def completion(plan, artifacts):
    # A target apply can finish after its entry plan expires.
    return plans.write_completion(artifacts / "completion.json", plan, apply_report(plan), "52", now=NOW + 1900)


def read_completion(path, cohort, *, now=NOW + 2000, context=None, node=NODE, source=SOURCE):
    return plans.read_and_validate_completion(path, node, cohort, source,
                                              CONTEXT if context is None else context, now=now)


def save(path, value, *, resign=False):
    value = copy.deepcopy(value)
    if resign:
        value["digest"] = plans.digest(value)
    path.write_bytes(plans.canonical(value) + b"\n")
    path.chmod(0o600)


def test_generation_and_transaction_hash_are_action_neutral(draft, cohort, artifacts):
    assert draft["evidence"] is draft["digest"] is None
    assert not list(artifacts.iterdir())
    assert draft["created"] == NOW and draft["expires"] == NOW + 1800
    assert uuid.UUID(hex=draft["plan_id"]).version == 4
    assert draft["plan_id"] == draft["apply_plan_id"]
    assert draft["plan_job_id"] == CONTEXT["job_id"] and "job_id" not in draft["context"]
    expected = {"schema": 1, "operation": "rke2-calico-mtu-canary", "source_digest": SOURCE,
                "context": {key: value for key, value in CONTEXT.items() if key != "job_id"},
                "scope": {"node": NODE, "cohort": cohort}, "plan_id": draft["plan_id"]}
    assert draft["target_binding"] == hashlib.sha256(plans.canonical(expected)).hexdigest()
    assert draft["target_binding"] != SOURCE
    path = artifacts / "plan.json"
    finished = plans.finish_plan(draft, evidence(draft), path, now=NOW + 900)
    assert finished["created"] == NOW and finished["expires"] == NOW + 1800
    assert finished["digest"] == plans.digest(finished)
    assert path.stat().st_mode & 0o7777 == 0o600 and path.stat().st_nlink == 1
    assert read_plan(path, cohort, context={**CONTEXT, "job_id": "52"}) == finished
    assert draft["digest"] is draft["evidence"] is None


def test_uuid_and_each_transaction_dimension_prevent_foreign_adoption(draft, cohort, monkeypatch):
    original_uuid = uuid.UUID(hex=draft["plan_id"])
    monkeypatch.setattr(plans.uuid, "uuid4", lambda: original_uuid)
    for key, value in (
        ("config_sha", "f" * 40), ("private_sha", "f" * 40), ("inventory", "config/other.yml"),
        ("environment", "other"), ("project", "61"), ("pipeline", "62"),
        ("image", "registry.example.invalid/tools@sha256:" + "d" * 64),
        ("job_family", "other-rke2-calico-mtu-canary"),
    ):
        other = plans.new_plan("plan", NODE, cohort, SOURCE, {**CONTEXT, key: value}, now=NOW)
        assert other["target_binding"] != draft["target_binding"], key
    for changed in (cohort[:-1], [{**item, "address": "192.0.2.111"} if item["host"] == "agent1" else item
                                for item in cohort]):
        assert plans.new_plan("plan", NODE, changed, SOURCE, CONTEXT, now=NOW)["target_binding"] != draft["target_binding"]
    assert plans.new_plan("plan", "server1", cohort, SOURCE, CONTEXT, now=NOW)["target_binding"] != draft["target_binding"]
    assert plans.new_plan("plan", NODE, cohort, "d" * 64, CONTEXT, now=NOW)["target_binding"] != draft["target_binding"]
    assert plans.new_plan("plan", NODE, cohort, SOURCE, {**CONTEXT, "job_id": "99"}, now=NOW)["target_binding"] == draft["target_binding"]
    monkeypatch.undo()
    assert plans.new_plan("plan", NODE, cohort, SOURCE, CONTEXT, now=NOW)["target_binding"] != draft["target_binding"]


def test_inputs_and_outputs_never_alias_caller_objects(cohort, artifacts):
    ctx, members = copy.deepcopy(CONTEXT), copy.deepcopy(cohort)
    draft = plans.new_plan("plan", NODE, members, SOURCE, ctx, now=NOW)
    ctx["environment"] = "changed"
    members[0]["role"] = "server"
    hashes = evidence(draft)
    plan = plans.finish_plan(draft, hashes, artifacts / "plan.json", now=NOW)
    hashes["identity_sha256"] = "9" * 64
    draft["context"]["environment"] = "changed"
    report = apply_report(plan)
    completion = plans.write_completion(artifacts / "completion.json", plan, report, "52", now=NOW)
    report["phases"]["apply"]["changed"] = False
    plan["cohort"][0]["role"] = "server"
    assert completion["plan"]["cohort"] == cohort
    assert completion["report"]["phases"]["apply"]["changed"] is True
    completion["report"]["complete"] = False
    saved = read_completion(artifacts / "completion.json", cohort)
    assert saved["report"]["complete"] is True
    assert read_plan(artifacts / "plan.json", cohort)["context"]["environment"] == "fixture"


def test_plan_time_generation_boundaries(plan, draft, cohort, artifacts):
    for instant, valid in ((NOW - 1, False), (NOW, True), (NOW + 1799, True), (NOW + 1800, False)):
        if valid:
            assert read_plan(artifacts / "plan.json", cohort, now=instant) == plan
        else:
            with pytest.raises(plans.PlanError):
                read_plan(artifacts / "plan.json", cohort, now=instant)
    for instant in (NOW - 1, NOW + 1800, True, float(NOW), "1800000000", -1):
        with pytest.raises(plans.PlanError):
            plans.finish_plan(draft, evidence(draft), artifacts / "unpublished.json", now=instant)
        assert not (artifacts / "unpublished.json").exists()
    for instant in (True, float(NOW), "1800000000", -1):
        with pytest.raises(plans.PlanError):
            plans.new_plan("plan", NODE, cohort, SOURCE, CONTEXT, now=instant)


def test_strict_schema_and_intrinsic_uuid_ttl_even_with_recomputed_digest(plan, cohort, artifacts):
    changes = [("schema", value) for value in (True, "1", 1.0, 2)] + [
        ("operation", "other"), ("kind", "apply"), ("kind", []),
        ("created", True), ("created", float(NOW)), ("created", -1),
        ("expires", False), ("expires", NOW + 1799), ("expires", NOW + 1801),
        ("plan_id", "a" * 32), ("plan_id", str(uuid.uuid4())), ("plan_id", uuid.uuid4().hex.upper()),
        ("apply_plan_id", uuid.uuid4().hex), ("plan_job_id", 51), ("plan_job_id", "051"),
        ("source_digest", "E" * 64), ("target_binding", SOURCE), ("completion_digest", "1" * 64),
        ("evidence", None), ("digest", True), ("digest", "0" * 64),
    ]
    path = artifacts / "candidate.json"
    for field, value in changes:
        candidate = {**plan, field: value}
        save(path, candidate, resign=field != "digest")
        with pytest.raises(plans.PlanError):
            read_plan(path, cohort)
    for value in (None, [], list(plan), {key: item for key, item in plan.items() if key != "node"},
                  {**plan, "helper_path": "/unapproved"}):
        save(path, value)
        with pytest.raises(plans.PlanError):
            read_plan(path, cohort)
    with pytest.raises(plans.PlanError):
        plans.finish_plan(plan, plan["evidence"], artifacts / "refinished.json", now=NOW)


def test_all_current_bindings_and_exact_json_types_are_checked(plan, cohort, artifacts):
    changes = {
        "config_sha": "d" * 40, "private_sha": "d" * 40, "inventory": "other/hosts.yml",
        "environment": "other", "lane": "operator", "project": "43", "pipeline": "44",
        "image": "registry.example.invalid/other@sha256:" + "c" * 64,
        "job_family": "different-rke2-calico-mtu-canary",
    }
    for key, value in changes.items():
        with pytest.raises(plans.PlanError):
            read_plan(artifacts / "plan.json", cohort, context={**CONTEXT, key: value})
    for ctx in ({**CONTEXT, "project": 41}, {**CONTEXT, "job_id": True}, {**CONTEXT, "bypass": True},
                {key: item for key, item in CONTEXT.items() if key != "job_id"}):
        with pytest.raises(plans.PlanError):
            read_plan(artifacts / "plan.json", cohort, context=ctx)
    for kwargs in ({"source": "d" * 64}, {"source": True}, {"node": "server1"}, {"node": True},
                   {"kind": "rollback-plan"}, {"kind": "apply"}, {"completion": {}}):
        with pytest.raises(plans.PlanError):
            read_plan(artifacts / "plan.json", cohort, **kwargs)
    assert plans.canonical({"value": True}) != plans.canonical({"value": 1})


def test_cohort_shape_sort_roles_uniqueness_and_type_identity(cohort, artifacts, plan):
    invalid = [[], tuple(cohort), list(reversed(cohort)), cohort + [cohort[-1]], cohort[:-1],
               [{**item, "extra": True} for item in cohort]]
    for field, value in (("host", True), ("node", True), ("address", 3221225985), ("address", "192.0.2.01"),
                         ("role", True), ("role", "worker"), ("address", cohort[1]["address"]),
                         ("node", cohort[1]["node"]), ("host", cohort[1]["host"])):
        members = copy.deepcopy(cohort)
        members[0][field] = value
        invalid.append(members)
    for members in invalid:
        with pytest.raises(plans.PlanError):
            read_plan(artifacts / "plan.json", members)
    for node in ("all", "server*", "server1,server2", "agent1", "absent", True, None):
        with pytest.raises(plans.PlanError):
            plans.new_plan("plan", node, cohort, SOURCE, CONTEXT, now=NOW)
    for changes in ({"role": "agent"}, {"node": "different-node"}):
        members = [{**item, **changes} if item["host"] == NODE else item for item in cohort]
        with pytest.raises(plans.PlanError):
            plans.new_plan("plan", NODE, members, SOURCE, CONTEXT, now=NOW)
    for members in (tuple(cohort), list(reversed(cohort)), cohort + [cohort[-1]]):
        with pytest.raises(plans.PlanError):
            plans.new_plan("plan", NODE, members, SOURCE, CONTEXT, now=NOW)


def test_exact_four_evidence_hashes_and_no_mutable_native_state(plan, draft, artifacts):
    assert plans.validate_evidence(plan, plan["evidence"]) is None
    for key in plans.EVIDENCE_KEYS:
        for value in (True, 1, None, "A" * 64, "a" * 63, "f" * 64):
            hashes = {**plan["evidence"], key: value}
            with pytest.raises(plans.PlanError):
                plans.validate_evidence(plan, hashes)
    for hashes in (None, [], {**plan["evidence"], "native_state": {}},
                   {key: value for key, value in plan["evidence"].items() if key != "api_binding"},
                   {**plan["evidence"], "source_sha256": SOURCE}):
        with pytest.raises(plans.PlanError):
            plans.finish_plan(draft, hashes, artifacts / "invalid.json", now=NOW)
        assert not (artifacts / "invalid.json").exists()


def test_successful_expired_apply_completion_and_fresh_rollback(plan, completion, cohort, artifacts):
    ctx = {**CONTEXT, "job_id": "53"}
    assert plans.payload.validate_report(completion["report"], "apply", NODE) is True
    assert completion["apply_job_id"] == "52" and completion["plan"] == plan
    assert completion["created"] > plan["expires"]
    assert read_completion(artifacts / "completion.json", cohort, context=ctx) == completion
    rollback = plans.new_plan("rollback-plan", NODE, cohort, SOURCE, ctx, completion, now=NOW + 2000)
    assert rollback["plan_id"] != plan["plan_id"]
    assert rollback["apply_plan_id"] == plan["plan_id"]
    assert rollback["target_binding"] == plan["target_binding"]
    assert rollback["completion_digest"] == completion["digest"]
    assert rollback["plan_job_id"] == "53" and rollback["expires"] == NOW + 3800
    finished = plans.finish_plan(rollback, evidence(rollback), artifacts / "rollback.json", now=NOW + 2100)
    assert read_plan(artifacts / "rollback.json", cohort, kind="rollback-plan", completion=completion,
                     context={**ctx, "job_id": "54"}, now=NOW + 3799) == finished
    for instant in (NOW + 1999, NOW + 3800):
        with pytest.raises(plans.PlanError):
            read_plan(artifacts / "rollback.json", cohort, kind="rollback-plan", completion=completion, now=instant)
    for invalid in (None, {}, {**completion, "digest": "0" * 64}):
        with pytest.raises(plans.PlanError):
            read_plan(artifacts / "rollback.json", cohort, kind="rollback-plan", completion=invalid, now=NOW + 2100)


def test_valid_report_failure_prefixes_never_create_completion(plan, artifacts):
    for count in range(5):
        report = apply_report(plan)
        report.update(complete=False, phase=("preflight", "apply", "acceptance", "post_check", "post_check")[count],
                      reason="native-refused", changed=count >= 2, mutation_attempted=count >= 2,
                      operator_readiness_accepted=False)
        report["phases"] = {key: value for index, (key, value) in enumerate(report["phases"].items()) if index < count}
        assert plans.payload.validate_report(report, "apply", NODE) is True
        with pytest.raises(plans.PlanError):
            plans.write_completion(artifacts / "failed.json", plan, report, "52", now=NOW + 50)
        assert not (artifacts / "failed.json").exists()


def test_completion_requires_exact_all_four_phases_and_boolean_success(plan, artifacts):
    candidates = []
    for field, value in (("complete", 1), ("changed", False), ("changed", None), ("changed", 1),
                         ("mutation_attempted", False), ("calico_ready", False),
                         ("operator_readiness_accepted", False), ("runtime_acceptance", True),
                         ("runtime_acceptance", 0), ("migration_authorized", True),
                         ("migration_authorized", 0), ("phase", "acceptance"), ("reason", "runtime-error"),
                         ("node", "server1"), ("action", "rollback"), ("evidence", None)):
        candidates.append({**apply_report(plan), field: value})
    for key in ("preflight", "apply", "replay", "post_check"):
        report = apply_report(plan)
        report["phases"].pop(key)
        candidates.append(report)
        for field, value in (("changed", 0), ("state", "mapped"), ("would_change", 0), ("runtime_acceptance", 0)):
            report = apply_report(plan)
            report["phases"][key][field] = value
            candidates.append(report)
    report = apply_report(plan)
    report["phases"]["extra"] = report["phases"]["replay"]
    candidates.extend((report, {**apply_report(plan), "extra": True}))
    report = apply_report(plan)
    report["evidence"]["identity_sha256"] = "9" * 64
    candidates.append(report)
    for report in candidates:
        with pytest.raises(plans.PlanError):
            plans.write_completion(artifacts / "invalid.json", plan, report, "52", now=NOW + 30)
        assert not (artifacts / "invalid.json").exists()


def test_completion_schema_time_digest_and_original_intrinsic_shape(completion, cohort, artifacts):
    path = artifacts / "invalid.json"
    for field, value in (("schema", True), ("schema", 2), ("kind", "rollback-completion"),
                         ("operation", "other"), ("apply_job_id", True), ("apply_job_id", 52),
                         ("apply_job_id", "052"), ("created", NOW - 1), ("created", NOW + 2001),
                         ("created", True), ("plan", None), ("report", {}), ("digest", "0" * 64)):
        save(path, {**completion, field: value}, resign=field != "digest")
        with pytest.raises(plans.PlanError):
            read_completion(path, cohort)
    for field, value in (("schema", True), ("expires", NOW + 1801), ("plan_id", "1" * 32),
                         ("target_binding", "f" * 64), ("digest", "f" * 64)):
        changed = copy.deepcopy(completion)
        changed["plan"][field] = value
        if field != "digest":
            changed["plan"]["digest"] = plans.digest(changed["plan"])
        save(path, changed, resign=True)
        with pytest.raises(plans.PlanError):
            read_completion(path, cohort)
    for value in ([], None, {**completion, "unknown": True},
                  {key: item for key, item in completion.items() if key != "apply_job_id"}):
        save(path, value)
        with pytest.raises(plans.PlanError):
            read_completion(path, cohort)


def test_completion_and_rollback_cannot_adopt_foreign_identity(completion, cohort, artifacts):
    for field, value in (("config_sha", "d" * 40), ("private_sha", "d" * 40), ("inventory", "other.yml"),
                         ("environment", "other"), ("project", "51"), ("pipeline", "99"),
                         ("image", "registry.invalid/other@sha256:" + "c" * 64),
                         ("job_family", "other-rke2-calico-mtu-canary")):
        ctx = {**CONTEXT, field: value}
        with pytest.raises(plans.PlanError):
            read_completion(artifacts / "completion.json", cohort, context=ctx)
        with pytest.raises(plans.PlanError):
            plans.new_plan("rollback-plan", NODE, cohort, SOURCE, ctx, completion, now=NOW + 2000)
    for kwargs in ({"source": "d" * 64}, {"node": "server1"}):
        with pytest.raises(plans.PlanError):
            read_completion(artifacts / "completion.json", cohort, **kwargs)
    with pytest.raises(plans.PlanError):
        read_completion(artifacts / "completion.json", cohort[:-1])
    with pytest.raises(plans.PlanError):
        plans.new_plan("rollback-plan", NODE, cohort, SOURCE, CONTEXT, completion, now=NOW + 1899)
    for invalid in (None, {}, {**completion, "report": {**completion["report"], "changed": None}}):
        with pytest.raises(plans.PlanError):
            plans.new_plan("rollback-plan", NODE, cohort, SOURCE, CONTEXT, invalid, now=NOW + 2000)


def test_rollback_plan_requires_exact_completion_not_another_success(completion, cohort, artifacts):
    draft = plans.new_plan("rollback-plan", NODE, cohort, SOURCE, CONTEXT, completion, now=NOW + 2000)
    plans.finish_plan(draft, evidence(draft), artifacts / "rollback.json", now=NOW + 2000)
    other = copy.deepcopy(completion)
    other["apply_job_id"] = "99"
    other["digest"] = plans.digest(other)
    with pytest.raises(plans.PlanError):
        read_plan(artifacts / "rollback.json", cohort, kind="rollback-plan", completion=other, now=NOW + 2100)
    # Even a re-digested rollback must retain the original transaction UUID.
    altered = plans.new_plan("plan", NODE, cohort, SOURCE, CONTEXT, now=NOW + 2000)
    draft["apply_plan_id"], draft["target_binding"] = altered["apply_plan_id"], altered["target_binding"]
    plans.finish_plan(draft, evidence(draft), artifacts / "foreign.json", now=NOW + 2000)
    with pytest.raises(plans.PlanError):
        read_plan(artifacts / "foreign.json", cohort, kind="rollback-plan", completion=completion, now=NOW + 2100)


@pytest.fixture
def checkouts(tmp_path, command_runner):
    root = tmp_path / "disposable-repositories"
    root.mkdir()
    files = {"config": root / "public/ansible.cfg", "inventory": root / "private/config/hosts.yml"}
    files["config"].parent.mkdir()
    files["inventory"].parent.mkdir(parents=True)
    files["config"].write_text("[defaults]\n")
    files["inventory"].write_text("all: {}\n")

    def git(directory, *args):
        return command_runner.run(
            ["git", "-c", "user.name=Calico Plan Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args], cwd=directory,
            environment={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}, timeout=10,
        ).assert_success().stdout.strip()

    for name, directory in (("config", root / "public"), ("private", root / "private")):
        git(directory, "init", "--template=", "--object-format=sha1", "--initial-branch=main")
        git(directory, "add", ".")
        git(directory, "commit", "-m", "Synthetic Calico plan fixture")
        files[name + "_sha"] = git(directory, "rev-parse", "HEAD")
        assert git(directory, "status", "--porcelain") == ""
    return {**files, "git": git}


def ci(checkouts, action="plan"):
    return {"CI": "true", "GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "web", "CI_COMMIT_REF_PROTECTED": "true",
            "CI_DEFAULT_BRANCH": "main", "CI_COMMIT_BRANCH": "main", "CI_COMMIT_SHA": checkouts["private_sha"],
            "CI_PROJECT_ID": "41", "CI_PIPELINE_ID": "42", "CI_JOB_ID": str(51 + plans.ACTIONS.index(action)),
            "CI_JOB_IMAGE": CONTEXT["image"], "CI_JOB_NAME": "fixture-rke2-calico-mtu-canary-" + action,
            "CI_JOB_MANUAL": "true" if action in ("apply", "rollback") else "false", "PLATFORM_CONFIG_ENV": "fixture"}


def test_real_clean_ci_context_all_fixed_jobs_and_ignored_git_env(checkouts, monkeypatch):
    monkeypatch.setenv("GIT_DIR", "/nonexistent")
    monkeypatch.setenv("GIT_WORK_TREE", "/nonexistent")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.worktree")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "/nonexistent")
    results = []
    for action in plans.ACTIONS:
        env = ci(checkouts, action)
        before = env.copy()
        result = plans.context(checkouts["config"], checkouts["inventory"], action, env)
        assert env == before
        assert result == {**CONTEXT, "config_sha": checkouts["config_sha"], "private_sha": checkouts["private_sha"],
                          "job_id": env["CI_JOB_ID"]}
        results.append({key: value for key, value in result.items() if key != "job_id"})
    assert results == [results[0]] * 4
    for key, value in ci(checkouts).items():
        monkeypatch.setenv(key, value)
    assert plans.context(checkouts["config"], checkouts["inventory"], "plan")["job_id"] == "51"


def test_ci_claim_matrix_rejects_types_missing_flags_prefix_and_unpinned_images(checkouts):
    for action in plans.ACTIONS:
        good = ci(checkouts, action)
        invalid = [(key, None) for key in good if key != "CI_JOB_MANUAL"] + [
            ("CI", True), ("CI", "false"), ("GITLAB_CI", True), ("GITLAB_CI", "false"),
            ("CI_PIPELINE_SOURCE", "push"), ("CI_PIPELINE_SOURCE", "schedule"),
            ("CI_COMMIT_REF_PROTECTED", True), ("CI_COMMIT_REF_PROTECTED", "false"),
            ("CI_DEFAULT_BRANCH", ""), ("CI_COMMIT_BRANCH", "topic"), ("CI_COMMIT_SHA", "d" * 40),
            ("CI_PROJECT_ID", 41), ("CI_PROJECT_ID", "041"), ("CI_PIPELINE_ID", True), ("CI_PIPELINE_ID", "0"),
            ("CI_JOB_ID", "-1"), ("CI_JOB_ID", "051"), ("CI_JOB_ID", 51), ("CI_JOB_ID", "1" * 21),
            ("CI_JOB_NAME", "-rke2-calico-mtu-canary-" + action),
            ("CI_JOB_NAME", "../bad-rke2-calico-mtu-canary-" + action),
            ("CI_JOB_NAME", "bad prefix-rke2-calico-mtu-canary-" + action),
            ("CI_JOB_NAME", "x" * 128 + "-rke2-calico-mtu-canary-" + action),
            ("CI_JOB_NAME", good["CI_JOB_NAME"] + "-extra"),
            ("CI_JOB_IMAGE", True), ("CI_JOB_IMAGE", "tool:latest"),
            ("CI_JOB_IMAGE", "tool@sha256:" + "C" * 64), ("CI_JOB_IMAGE", "tool@sha256:" + "c" * 63),
            ("CI_JOB_IMAGE", "tool @sha256:" + "c" * 64), ("CI_JOB_IMAGE", "tool@other@sha256:" + "c" * 64),
            ("PLATFORM_CONFIG_ENV", True), ("PLATFORM_CONFIG_ENV", "../dev"),
            ("PLATFORM_CONFIG_ENV", ""), ("PLATFORM_CONFIG_ENV", "a" * 65),
        ]
        invalid.extend(("CI_JOB_NAME", ci(checkouts, other)["CI_JOB_NAME"]) for other in plans.ACTIONS if other != action)
        if action in ("apply", "rollback"):
            invalid.extend(("CI_JOB_MANUAL", value) for value in (None, "false", True, "True", "1"))
        for key, value in invalid:
            env = {**good, key: value}
            if value is None:
                del env[key]
            with pytest.raises(plans.PlanError):
                plans.context(checkouts["config"], checkouts["inventory"], action, env)
    for action in ("operator", "recover", True, None, []):
        with pytest.raises(plans.PlanError):
            plans.context(checkouts["config"], checkouts["inventory"], action, ci(checkouts))
    with pytest.raises(plans.PlanError):
        plans.context(checkouts["config"], checkouts["inventory"], "plan", {})


@pytest.mark.parametrize("which", ["config", "inventory"])
@pytest.mark.parametrize("fault", ["modified", "staged", "untracked", "untracked-source", "symlink", "symlink-parent", "hardlink", "not-git"])
def test_repository_identity_rejects_dirty_untracked_and_aliased_sources(checkouts, artifacts, which, fault):
    path = checkouts[which]
    if fault in ("modified", "staged"):
        path.write_text(path.read_text() + "\n# changed\n")
        if fault == "staged":
            checkouts["git"](path.parent, "add", str(path))
    elif fault in ("untracked", "untracked-source"):
        other = path.with_name("untracked.yml")
        other.write_text("---\n")
        if fault == "untracked-source":
            checkouts[which] = other
    elif fault == "symlink":
        link = artifacts / "source"
        link.symlink_to(path)
        checkouts[which] = link
    elif fault == "symlink-parent":
        link = artifacts / "parent"
        link.symlink_to(path.parent, target_is_directory=True)
        checkouts[which] = link / path.name
    elif fault == "hardlink":
        os.link(path, artifacts / "alias")
    else:
        other = artifacts / "source"
        other.write_text("not a checkout\n")
        checkouts[which] = other
    with pytest.raises(plans.PlanError):
        plans.context(checkouts["config"], checkouts["inventory"], "plan", ci(checkouts))


@pytest.mark.parametrize("fault", ["replace-file", "untracked-after-check"])
def test_source_races_fail_closed(checkouts, monkeypatch, fault):
    original = plans.base.source_identity
    calls = 0

    def raced(path):
        nonlocal calls
        result = original(path)
        calls += 1
        if calls == 1:
            target = checkouts["config"]
            if fault == "replace-file":
                other = target.with_name("replacement")
                other.write_bytes(target.read_bytes())
                other.replace(target)
            else:
                target.with_name("untracked.yml").write_text("---\n")
        return result

    monkeypatch.setattr(plans.base, "source_identity", raced)
    with pytest.raises(plans.PlanError):
        plans.context(checkouts["config"], checkouts["inventory"], "plan", ci(checkouts))


@pytest.mark.parametrize("artifact", ["plan", "completion"])
def test_strict_json_duplicates_constants_truncation_and_size(plan, completion, cohort, artifacts, artifact):
    value = plan if artifact == "plan" else completion
    reader = read_plan if artifact == "plan" else read_completion
    valid = plans.canonical(value)
    inputs = [b'{"schema":1,"schema":1}', valid.replace(b'"schema":1', b'"schema":1,"schema":1', 1),
              valid.replace(b'"project":"41"', b'"project":"41","project":"41"', 1),
              valid.replace(b'"role":"agent"', b'"role":"agent","role":"server"', 1),
              valid[:-1], b"", b"\xff", b"NaN", b"Infinity", b"-Infinity", b"{} {}",
              b"[" * 1000 + b"]" * 1000, b" " * (plans.MAX_BYTES + 1)]
    path = artifacts / "malformed.json"
    for raw in inputs:
        path.write_bytes(raw)
        path.chmod(0o600)
        with pytest.raises(plans.PlanError):
            reader(path, cohort)


@pytest.mark.parametrize("artifact", ["plan", "completion"])
def test_artifact_permissions_links_nonregular_and_owner_bounds(plan, completion, cohort, artifacts, monkeypatch, artifact):
    reader = read_plan if artifact == "plan" else read_completion
    value = plan if artifact == "plan" else completion
    path = artifacts / "unsafe.json"
    for mode in (0o400, 0o640, 0o644, 0o700, 0o1600):
        save(path, value)
        path.chmod(mode)
        with pytest.raises(plans.PlanError):
            reader(path, cohort)
        path.chmod(0o600)
    path.unlink()
    for fault in ("symlink", "hardlink", "directory", "fifo"):
        if fault == "symlink":
            path.symlink_to(artifacts / "plan.json")
        elif fault == "hardlink":
            os.link(artifacts / "plan.json", path)
        elif fault == "directory":
            path.mkdir(mode=0o600)
        else:
            os.mkfifo(path, mode=0o600)
        with pytest.raises(plans.PlanError):
            reader(path, cohort)
        path.rmdir() if fault == "directory" else path.unlink()
    save(path, value)
    original = plans.os.fstat

    def wrong_owner(fd):
        info = original(fd)
        if stat.S_ISREG(info.st_mode):
            fields = list(info)
            fields[4] += 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(plans.os, "fstat", wrong_owner)
    with pytest.raises(plans.PlanError):
        reader(path, cohort)


def test_output_exclusive_private_parent_and_inside_git_boundary(draft, plan, checkouts, artifacts, monkeypatch):
    path = artifacts / "plan.json"
    before = path.read_bytes()
    with pytest.raises(plans.PlanError):
        plans.finish_plan(draft, evidence(draft), path, now=NOW)
    assert path.read_bytes() == before
    with pytest.raises(plans.PlanError):
        plans.write_completion(path, plan, apply_report(plan), "52", now=NOW)
    assert path.read_bytes() == before
    (artifacts / "alias").symlink_to(artifacts, target_is_directory=True)
    for target in (Path("relative.json"), artifacts / "alias/new.json", artifacts / "missing/new.json",
                   str(artifacts) + "/../" + artifacts.name + "/new.json"):
        with pytest.raises(plans.PlanError):
            plans.finish_plan(draft, evidence(draft), target, now=NOW)
    for mode in (0o755, 0o770, 0o1700):
        artifacts.chmod(mode)
        with pytest.raises(plans.PlanError):
            plans.finish_plan(draft, evidence(draft), artifacts / "new.json", now=NOW)
    artifacts.chmod(0o700)
    for parent in (checkouts["config"].parent, checkouts["inventory"].parent,
                   checkouts["config"].parent / ".git"):
        target = parent / "artifacts"
        target.mkdir(mode=0o700)
        with pytest.raises(plans.PlanError):
            plans.finish_plan(draft, evidence(draft), target / "new.json", now=NOW)
        assert not (target / "new.json").exists()
    uid = os.geteuid()
    monkeypatch.setattr(plans.os, "geteuid", lambda: uid + 1)
    with pytest.raises(plans.PlanError):
        plans.finish_plan(draft, evidence(draft), artifacts / "new.json", now=NOW)
    assert not (artifacts / "new.json").exists()


def test_read_rejects_symlink_ancestors_and_nonprivate_parent(plan, cohort, artifacts):
    (artifacts / "alias").symlink_to(artifacts, target_is_directory=True)
    with pytest.raises(plans.PlanError):
        read_plan(artifacts / "alias/plan.json", cohort)
    for mode in (0o755, 0o770):
        artifacts.chmod(mode)
        with pytest.raises(plans.PlanError):
            read_plan(artifacts / "plan.json", cohort)
    artifacts.chmod(0o700)


@pytest.mark.parametrize("fault", ["replace-file", "change-bytes", "replace-parent", "chmod-parent"])
def test_read_race_rechecks_held_file_and_entire_parent_chain(plan, cohort, artifacts, monkeypatch, fault):
    parent = artifacts / "private"
    parent.mkdir(mode=0o700)
    path = parent / "plan.json"
    save(path, plan)
    original = plans.base.read_plan

    def raced(name):
        result = original(name)
        if fault == "replace-file":
            replacement = parent / "replacement.json"
            save(replacement, plan)
            replacement.replace(path)
        elif fault == "change-bytes":
            path.write_bytes(path.read_bytes() + b" ")
        elif fault == "replace-parent":
            parent.rename(artifacts / "retained")
            parent.mkdir(mode=0o700)
            save(path, plan)
        else:
            parent.chmod(0o755)
        return result

    monkeypatch.setattr(plans.base, "read_plan", raced)
    with pytest.raises(plans.PlanError):
        read_plan(path, cohort)


def test_write_rechecks_parent_and_readback(draft, artifacts, monkeypatch):
    parent = artifacts / "private"
    parent.mkdir(mode=0o700)
    original = plans.base.write_plan

    def raced(path, value):
        original(path, value)
        parent.rename(artifacts / "retained")
        parent.mkdir(mode=0o700)

    monkeypatch.setattr(plans.base, "write_plan", raced)
    with pytest.raises(plans.PlanError):
        plans.finish_plan(draft, evidence(draft), parent / "plan.json", now=NOW)
    assert (artifacts / "retained/plan.json").exists()
    assert not (parent / "plan.json").exists()


@pytest.mark.parametrize("artifact", ["plan", "completion"])
def test_partial_publication_is_retained_rejected_and_never_replaced(draft, plan, cohort, artifacts, monkeypatch, artifact):
    original = plans.base.os.fdopen

    class Interrupted:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def write(self, data):
            self.stream.write(data[:len(data) // 2])
            self.stream.flush()
            raise OSError("synthetic interruption")

    def interrupted(fd, mode, *args, **kwargs):
        stream = original(fd, mode, *args, **kwargs)
        return Interrupted(stream) if mode == "wb" else stream

    monkeypatch.setattr(plans.base.os, "fdopen", interrupted)
    path = artifacts / "partial.json"
    with pytest.raises(plans.PlanError):
        if artifact == "plan":
            plans.finish_plan(draft, evidence(draft), path, now=NOW)
        else:
            plans.write_completion(path, plan, apply_report(plan), "52", now=NOW)
    monkeypatch.undo()
    assert path.exists() and 0 < path.stat().st_size < plans.MAX_BYTES
    before = path.read_bytes()
    with pytest.raises(plans.PlanError):
        (read_plan if artifact == "plan" else read_completion)(path, cohort)
    with pytest.raises(plans.PlanError):
        plans.finish_plan(draft, evidence(draft), path, now=NOW)
    assert path.read_bytes() == before


def test_generation_rejects_nonjson_and_oversized_inputs_without_writing(draft, cohort, artifacts):
    for value in (float("nan"), float("inf"), {1: "not-json"}, {"a": ()}, {"a": "x" * plans.MAX_BYTES}):
        with pytest.raises(plans.PlanError):
            plans.finish_plan(draft, value, artifacts / "invalid.json", now=NOW)
        assert not (artifacts / "invalid.json").exists()
    recursive = []
    recursive.append(recursive)
    with pytest.raises(plans.PlanError):
        plans.new_plan("plan", NODE, recursive, SOURCE, CONTEXT, now=NOW)
    for kind, completion in (("apply", None), ("rollback", None), ("plan", {}), (True, None)):
        with pytest.raises(plans.PlanError):
            plans.new_plan(kind, NODE, cohort, SOURCE, CONTEXT, completion, now=NOW)
