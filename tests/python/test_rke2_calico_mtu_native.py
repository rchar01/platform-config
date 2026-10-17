"""Shipped target, real Store/NativePolicy, synthetic native I/O only.

Run in the sanitized preloaded test container. No managed-host access, policy
changes, helper installations or diagnostic-source imports occur here.
"""

import base64
import contextlib
import copy
import ctypes
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time
import types
from unittest.mock import patch
from uuid import UUID
import zlib

import pytest

from plugins.module_utils import platform_rke2_calico_mtu_payload as payload


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/calico-mtu-canary"


def support(name):
    spec = importlib.util.spec_from_file_location("calico_mtu_test_" + name, FIXTURES / (name + ".py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fs = support("native_io")
target_io = support("target_io")
NODE = target_io.NODE
COHORT_SIZE = target_io.COHORT_SIZE


def transaction_binding():
    return hashlib.sha256(json.dumps({"context_uuid": str(UUID(int=100)), "source": payload.source_digest(ROOT)},
                                     sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def synthetic_evidence(binding):
    # Generation/input tests only; World replaces these with a real plan report
    # over its actual disposable filesystem before exercising mutator entries.
    return {"identity_sha256": "a" * 64, "source_sha256": binding,
            "api_binding": "b" * 64, "native_config_sha256": "c" * 64}


@pytest.fixture(scope="module")
def bundles():
    binding = transaction_binding()
    return {action: payload.build_payload(ROOT, NODE, action, binding,
            expected_evidence=synthetic_evidence(binding) if action in ("apply", "rollback") else None,
            cohort_size=COHORT_SIZE) for action in payload.ACTIONS}


def namespace(source):
    module = types.ModuleType("calico_mtu_target_test")
    exec(compile(source, "<shipped-calico-mtu-target>", "exec"), module.__dict__)
    return module


@pytest.fixture
def native(bundles, tmp_path, monkeypatch):
    m = namespace(bundles["apply"]["source"])
    fixture = fs.Fixture(m.canary_native, m.canary_store, tmp_path / "native")
    monkeypatch.setattr(subprocess, "Popen", target_io.forbidden)
    monkeypatch.setattr(ctypes, "CDLL", target_io.forbidden)
    yield fixture
    fixture.close()


class World:
    def __init__(self, bundle, root):
        self.m = namespace(bundle["source"])
        self.f = fs.Fixture(self.m.canary_native, self.m.canary_store, root)
        self.t = target_io.Target(self.m, self.f)
        self.actions, self.sleeps, self.hook = [], [], None
        self.healthy_after_label = True
        self.actual_execute = self.m.canary_native.execute
        self.expected_evidence = None
        rc, plan = self.entry("plan")
        assert rc == 0
        self.expected_evidence = copy.deepcopy(plan["evidence"])
        self.m.CANARY_ACTION = "apply"
        self.m.EXPECTED_EVIDENCE = copy.deepcopy(self.expected_evidence)
        self.actions.clear()
        self.t.events.clear()
        self.f.lib.av_calls.clear()
        self.f.guard_calls = 0

    def bind_action(self, action, evidence):
        """Exercise the actual production builder with the reviewed plan report."""
        bundle = payload.build_payload(ROOT, self.m.NODE, action, self.m.CANARY_SOURCE_BINDING,
                                       expected_evidence=evidence, cohort_size=self.m.COHORT_SIZE)
        self.m = namespace(bundle["source"])
        self.f.n, self.f.s = self.m.canary_native, self.m.canary_store
        assert not self.f.lib.allocated and not self.f.lib.handles and not self.f.lib.log_callback.func_log
        self.f.lib.n = self.m.canary_native
        self.f.lib.log_callback = self.m.canary_native.Callback()
        self.t.m = self.m
        self.actual_execute = self.m.canary_native.execute
        self.expected_evidence = copy.deepcopy(self.m.EXPECTED_EVIDENCE)

    def execute(self, operation, guard, binding):
        self.actions.append(operation)
        if self.hook:
            self.hook(operation, len(self.actions))
        return self.actual_execute(operation, guard, binding, store_factory=self.f.store, policy_factory=self.f.policy)

    def enforcement(self):
        self.f.guard_calls += 1
        self.t.sequence, self.t.label = self.f.lib.generation, self.f.label()
        if self.healthy_after_label and self.t.label == self.m.canary_native.NEW:
            self.t.docs = target_io.documents(True, node=self.m.NODE, count=self.m.COHORT_SIZE)
        return self.t.enforcement()

    @contextlib.contextmanager
    def installed(self):
        m, t = self.m, self.t
        with contextlib.ExitStack() as stack:
            for obj, name, value in (
                (m.native_io, "read", t.read), (m.native_io, "raw", t.raw),
                (m.native_io, "call", target_io.forbidden), (m.native_io, "service", target_io.forbidden),
                (m, "enforcement", self.enforcement), (m, "runtime_actor", t.runtime_actor),
                (m, "runtime_writer", t.runtime_writer), (m, "target_snapshot", t.target_snapshot),
                (m, "mounted_objects", t.mounted_objects), (m, "thread_snapshot", t.thread_snapshot),
                (m, "bounded_file", t.bounded_file), (m, "cni_inputs", t.cni_inputs),
                (m.canary_native, "execute", self.execute), (ctypes, "CDLL", lambda *_a, **_k: t.lib),
                (subprocess, "Popen", target_io.forbidden), (time, "sleep", self.sleeps.append),
            ):
                stack.enter_context(patch.object(obj, name, value))
            yield

    def entry(self, action=None, raw=None, argv=None):
        m = self.m
        if action is not None:
            m.CANARY_ACTION = action  # Offline seam; generation is tested separately.
            m.EXPECTED_EVIDENCE = copy.deepcopy(self.expected_evidence) if action in ("apply", "rollback") else None
        request = {"actors": self.t.request, "native_config_sha256": target_io.sha(self.t.configuration.encode())}
        output, errors = io.StringIO(), io.StringIO()
        with self.installed(), patch.object(sys, "argv", ["-c", m.NODE] if argv is None else argv), \
                patch.object(sys, "stdin", io.StringIO(json.dumps(request) if raw is None else raw)), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            rc = m.action_main()
        text = output.getvalue()
        target_io.assert_private(text)
        assert not errors.getvalue() and len(text.encode()) <= 16385
        value = json.loads(text)
        assert payload.validate_report(value, m.CANARY_ACTION, m.NODE)
        assert (rc == 0) is value["complete"]
        return rc, value

    def close(self):
        self.t.close()
        self.f.close()


@pytest.fixture
def world(bundles, tmp_path):
    w = World(bundles["apply"], tmp_path / "world")
    yield w
    w.close()


def test_complete_real_apply_plans_replay_rollback(world):
    w, f, m = world, world.f, world.m
    before = f.capture()
    rc, plan = w.entry("plan")
    assert rc == 0 and plan["changed"] is plan["mutation_attempted"] is False
    assert plan["phases"]["plan_check"]["state"] == "fresh" and f.capture() == before
    assert not f.state.exists() and not f.lock.exists()
    w.actions.clear()
    rc, report = w.entry("apply")
    assert rc == 0 and w.actions == ["check", "apply", "apply", "check"]
    assert f.native_calls == [m.canary_native.ADD] and f.saved()["state"] == "labels_applied"
    assert report["operator_readiness_accepted"] is True
    assert report["runtime_acceptance"] is report["migration_authorized"] is False
    assert report["evidence"] == plan["evidence"]
    assert report["evidence"]["identity_sha256"] == f.saved()["identity_sha256"]
    assert report["evidence"]["source_sha256"] == f.saved()["source_sha256"] == transaction_binding()
    assert report["evidence"]["source_sha256"] != payload.source_digest(ROOT)
    before = f.capture()
    assert w.entry("rollback-plan")[0] == 0
    assert f.capture() == before
    w.actions.clear()
    rc, restored = w.entry("rollback")
    assert rc == 0 and w.actions == ["rollback", "rollback", "check"]
    assert f.native_calls == [m.canary_native.ADD, m.canary_native.DELETE]
    assert f.label() == m.canary_native.OLD != m.canary_native.DEFAULT
    assert f.saved()["state"] == "rolled_back" and f.mtu.read_bytes() == b"1450\n"
    before = f.capture()
    rc, replay = w.entry("rollback")
    assert rc == 0 and replay["changed"] is False and f.capture() == before
    assert w.entry("plan")[0] == w.entry("rollback-plan")[0] == 1


def test_readiness_timeout_retains_label_without_retry(world):
    world.healthy_after_label = False
    rc, report = world.entry()
    assert rc == 1 and report["phase"] == "acceptance" and report["reason"] == "acceptance-timeout"
    assert report["changed"] is True and world.actions == ["check", "apply"]
    assert world.sleeps == [10] * 11 and world.f.saved()["state"] == "labels_applied"
    world.actions.clear()
    rc, report = world.entry()
    assert rc == 1 and report["reason"] == "not-fresh" and world.actions == ["check"]


@pytest.mark.parametrize("drift", ["actor", "file-identity"])
def test_reviewed_evidence_rejects_late_drift_before_first_native_apply(world, drift, monkeypatch):
    rc, plan = world.entry("plan")
    assert rc == 0
    world.bind_action("apply", plan["evidence"])
    if drift == "actor":
        world.t.actor["start_ticks"] += 1
    else:
        replacement = world.f.mtu.with_name("synthetic-replacement")
        world.f.put(replacement, world.f.mtu.read_bytes())
        os.setxattr(replacement, "user.calico_canary_context", world.m.canary_native.OLD.encode())
        replacement.replace(world.f.mtu)
    before = world.f.capture()
    world.actions.clear()
    world.f.lib.av_calls.clear()
    factories = []
    for name in ("policy", "store"):
        factory = getattr(world.f, name)
        def recorded(name=name, factory=factory):
            factories.append(name)
            return factory()
        monkeypatch.setattr(world.f, name, recorded)
    rc, report = world.entry("apply")
    assert rc == 1 and report["phase"] == "preflight"
    assert report["changed"] is report["mutation_attempted"] is False
    assert world.actions == ["check"] and not world.f.lib.av_calls and not factories
    assert report["evidence"] is None
    assert not world.f.native_calls and not world.f.state.exists() and not world.f.lock.exists()
    assert world.f.capture() == before


@pytest.mark.parametrize("action", ["apply", "rollback"])
@pytest.mark.parametrize("field", ["identity_sha256", "api_binding", "native_config_sha256"])
def test_mutators_require_every_reviewed_evidence_digest(world, action, field):
    if action == "rollback":
        assert world.entry("apply")[0] == 0
    rc, plan = world.entry("plan" if action == "apply" else "rollback-plan")
    assert rc == 0
    evidence = dict(plan["evidence"], **{field: "f" * 64})
    assert evidence[field] != plan["evidence"][field]
    world.bind_action(action, evidence)
    before, commits = world.f.capture(), list(world.f.native_calls)
    world.f.lib.av_calls.clear()
    rc, report = world.entry()
    assert rc == 1 and report["evidence"] is None and not world.f.lib.av_calls
    assert world.f.capture() == before and world.f.native_calls == commits
    assert report["phase"] == ("preflight" if action == "apply" else "rollback")


@pytest.mark.parametrize("action", ["apply", "rollback"])
def test_direct_entry_refuses_missing_expectations_before_target_io(world, action):
    world.m.CANARY_ACTION = action
    world.m.EXPECTED_EVIDENCE = None
    before = world.f.capture()
    rc, report = world.entry()
    assert rc == 1 and report["reason"] == "input"
    assert report["changed"] is report["mutation_attempted"] is False
    assert not world.t.events and not world.actions and world.f.capture() == before


def test_real_mutator_builds_reuse_reviewed_transaction_evidence(world):
    for action, plan_action in (("apply", "plan"), ("rollback", "rollback-plan")):
        rc, plan = world.entry(plan_action)
        assert rc == 0
        world.bind_action(action, plan["evidence"])
        assert world.m.EXPECTED_EVIDENCE == plan["evidence"]
        rc, report = world.entry()
        assert rc == 0 and report["evidence"] == plan["evidence"]
    assert world.f.native_calls == [world.m.canary_native.ADD, world.m.canary_native.DELETE]


@pytest.mark.parametrize("fault", ["before", "partial", "after", "overflow", "timeout", "invariant",
                                  "generation", "serial", "no-reload", "base-bin", "home-bin"])
def test_native_uncertainty_refuses_every_followup(native, fault):
    f = native
    f.cli_fault = fault
    with pytest.raises(f.n.Refused):
        f.execute("apply")
    assert f.saved()["state"] == "mapping_uncertain" and f.saved()["operation"] == "add"
    assert f.label() == f.n.OLD and len(f.native_calls) == 1
    f.cli_fault = None
    before = f.capture()
    for action in ("check", "apply", "rollback"):
        with pytest.raises(f.n.Refused, match="mapping-uncertain"):
            f.execute(action)
    assert f.capture() == before


@pytest.mark.parametrize("failure", ["before", "after"])
def test_mapped_state_is_not_a_plan_or_apply(world, failure):
    world.f.lib.setter_failure = failure
    rc, report = world.entry()
    assert rc == 1 and report["changed"] is None and world.f.saved()["state"] == "mapped"
    before = world.f.capture()
    for action in ("plan", "apply", "rollback-plan"):
        rc, report = world.entry(action)
        assert rc == 1 and report["mutation_attempted"] is False
    assert before == world.f.capture()
    # Native recovery semantics are retained. Controller completion admission
    # intentionally cannot authorize this partial state through a public route.
    world.f.lib.setter_failure = None
    assert world.entry("rollback")[0] == 0
    assert world.f.label() == world.m.canary_native.OLD


def test_action_uncertainty_retains_failed_phase(world):
    world.f.cli_fault = "after"
    rc, report = world.entry()
    assert rc == 1 and report["phase"] == "apply" and report["changed"] is None
    before = world.f.capture()
    for action in ("rollback-plan", "rollback"):
        rc, report = world.entry(action)
        assert rc == 1 and report["reason"] == "mapping-uncertain"
    assert before == world.f.capture()


@pytest.mark.parametrize("phase", [3, 4])
def test_replay_and_postcheck_fail_without_another_commit(world, phase):
    def fail(_operation, count):
        if count == phase:
            world.t.actor["start_ticks"] += 1
    world.hook = fail
    rc, report = world.entry()
    assert rc == 1 and report["phase"] == ("replay" if phase == 3 else "post_check")
    assert world.f.native_calls == [world.m.canary_native.ADD]
    assert world.f.saved()["state"] == "labels_applied"


@pytest.mark.parametrize("action", payload.ACTIONS)
def test_request_selectors_and_malformed_envelopes_refuse_before_io(world, action):
    request = {"actors": world.t.request, "native_config_sha256": "a" * 64}
    bad = ["", "[]", "null", '{"actors":{},"actors":{}}', "x" * 4097, '{"actors":NaN}']
    for change in ({"action": action}, {"node": NODE}, {"source_binding": "b" * 64},
                   {"expected_evidence": world.expected_evidence}, {"cohort_size": COHORT_SIZE},
                   {"candidate_cni_read": True}, {"migration_authorized": True},
                   {"native_config_sha256": True}, {"actors": {}}):
        bad.append(json.dumps(dict(request, **change)))
    before = world.f.capture()
    for raw in bad:
        rc, result = world.entry(action, raw=raw)
        assert rc == 1 and result["reason"] == "input" and result["mutation_attempted"] is False
    for argv in (["-c"], ["-c", "another.example.invalid"], ["-c", NODE, action]):
        assert world.entry(action, argv=argv)[0] == 1
    assert before == world.f.capture() and not world.t.events and not world.actions


@pytest.mark.parametrize("permission", ["cni_allowed", "operator_allowed", "writer_allowed"])
def test_fresh_guard_permissions_required_before_store(world, permission):
    setattr(world.t, permission, False)
    before = world.f.capture()
    rc, result = world.entry("plan")
    assert rc == 1 and result["changed"] is result["mutation_attempted"] is False
    assert before == world.f.capture() and not world.f.lib.av_calls


@pytest.mark.parametrize("kind", ["actor", "writer", "mount", "thread", "cni", "api"])
def test_guard_identity_rejects_input_drift(world, kind):
    m, t = world.m, world.t
    world.healthy_after_label = False
    with world.installed():
        guard = m.CanaryGuard(target_io.sha(t.configuration.encode()), t.request)
        before = m.canary_native.guard_evidence(guard, False)
        if kind == "actor":
            t.actor["start_ticks"] += 1
        elif kind == "writer":
            t.writer["writer"]["start_ticks"] += 1
        elif kind == "mount":
            t.mount_version += 1
        elif kind == "thread":
            t.threads[105] = copy.deepcopy(t.threads[103])
        elif kind == "cni":
            t.cni_version += 1
        else:
            t.docs[target_io.DAEMONSET]["spec"]["template"]["spec"]["containers"][0]["env"].append({"name": "CHANGED", "value": "synthetic"})
        with pytest.raises(m.canary_native.Refused, match="identity"):
            m.canary_native.guard_evidence(guard, False, before)


@pytest.mark.parametrize("event", ["config", "actor", "writer", "threads", "cni-inputs"])
def test_guard_rechecks_fresh_observations(world, event):
    m, t = world.m, world.t
    def drift(kind, count):
        if kind != event or count != 2:
            return
        if event == "config":
            t.configuration += "# drift\n"
        elif event == "actor":
            t.actor["start_ticks"] += 1
        elif event == "writer":
            t.writer["writer"]["start_ticks"] += 1
        elif event == "threads":
            t.threads[105] = copy.deepcopy(t.threads[103])
        else:
            t.cni_version += 1
    t.hook = drift
    with world.installed():
        guard = m.CanaryGuard(target_io.sha(t.configuration.encode()), t.request)
        with pytest.raises(ValueError):
            guard()


def test_guard_identity_excludes_only_owned_mtu_label_ctime(world):
    m, t = world.m, world.t
    with world.installed():
        guard = m.CanaryGuard(target_io.sha(t.configuration.encode()), t.request)
        before = guard()
        cni_before = m.observe_cni()[1]
        os.setxattr(world.f.mtu, "user.calico_canary_context", m.canary_native.NEW.encode())
        world.f.lib.generation += 1
        after = guard()
        cni_after = m.observe_cni()[1]
        assert before == after and cni_before["identity_sha256"] == cni_after["identity_sha256"]
        assert cni_before["sha256"] != cni_after["sha256"]
        t.ctime_delta += 1
        assert guard() == before
        world.f.mtu.chmod(0o640)
        with pytest.raises(ValueError):
            guard()


def test_generation_and_package_build_matrix_before_first_write(native):
    f = native
    before = f.capture()
    for name in f.n.PACKAGES:
        original = f.rpms[name]
        for bad in ((original[0].replace("3.10-1", "3.10-2"), original[1]),
                    (original[0].replace("0:", "1:"), original[1]),
                    (original[0].rsplit(".", 1)[0] + ".aarch64", original[1]),
                    (original[0], "foreign.src.rpm")):
            f.rpms[name] = bad
            assert f.execute("check")["reason_codes"] == ["profile-package-unsupported"]
            with pytest.raises(f.n.Refused, match="profile-package-unsupported"):
                f.execute("apply")
        f.rpms[name] = original
    assert not f.lib.av_calls and before == f.capture()
    for fields in ({"flags": 1}, {"flags": 2}, {"decided": 0}, {"allowed": 0}, {"seqno": 0}, {"seqno": 2**31}):
        f.lib.av_overrides = fields
        with pytest.raises(f.n.Refused, match="policy-generation"):
            f.execute("check")
    assert before == f.capture() and not f.state.exists() and not f.lock.exists()


def test_native_configuration_profiles_and_publication_guards(native):
    f = native
    assert f.n.configuration(fs.EL10_CONFIG, semanage=True) == "el10-3.10-packaged"
    assert f.n.configuration(b"", semanage=True) == "upstream-3.10-defaults"
    assert f.n.configuration(b"usepasswd=False\n", semanage=True) == "unsupported-config"
    for raw in (b"policy-version=34\n", b"file-mode=0600\n", b"store-root=/other\n"):
        with pytest.raises(f.n.Refused, match="source-config"):
            f.n.configuration(raw, semanage=True)
    for name, mode, reason in ((f.n.PUBLISHED, 0o600, "publication"),
                               (f.n.ACTIVE.rstrip("/"), 0o755, "directory"),
                               (f.n.ACTIVE + "seusers", 0o644, "store")):
        path = f.path(name)
        prior = stat.S_IMODE(path.stat().st_mode)
        path.chmod(mode)
        before = f.capture()
        code = "profile-" + reason + "-metadata-unsupported"
        assert code in f.execute("check")["reason_codes"]
        with pytest.raises(f.n.Refused, match=code):
            f.execute("apply")
        assert f.capture() == before
        path.chmod(prior)


@pytest.mark.parametrize("fault", ["symlink", "hardlink", "world-writable", "staging", "temporary", "missing-cache"])
def test_retained_or_unsafe_sources_are_not_repaired(native, fault):
    f = native
    path = f.path(f.n.PUBLISHED)
    if fault == "symlink":
        other = path.with_name("synthetic-original")
        path.rename(other)
        path.symlink_to(other)
    elif fault == "hardlink":
        os.link(path, path.with_name("synthetic-hardlink"))
    elif fault == "world-writable":
        path.chmod(0o666)
    elif fault == "staging":
        f.state.mkdir(mode=0o700)
        f.put(f.state / ".receipt.next", b"synthetic", 0o600)
    elif fault == "temporary":
        f.put(f.path(f.n.PUBLISHED + ".tmp"), b"synthetic", 0o600)
    else:
        f.path(f.n.LINKED_INPUTS[0]).unlink()
    before = f.capture()
    with pytest.raises((f.n.Refused, f.s.StoreError)):
        f.execute("apply")
    assert before == f.capture() and not f.native_calls


def test_real_native_replay_metadata_and_receipt_authentication(native):
    f = native
    before = f.capture()
    assert f.execute("check") == {"changed": False, "state": "fresh", "would_change": True, "runtime_acceptance": False}
    assert before == f.capture()
    assert f.execute("apply")["changed"] is True
    saved = f.saved()
    assert set(saved["metadata_sha256"]) == f.n.METADATA_KEYS
    assert saved["generation"]["kernel"] - saved["initial_generation"]["kernel"] == 1
    for key, value in (("schema", True), ("node", "other.example.invalid"), ("source_sha256", "c" * 64),
                       ("identity_sha256", "d" * 64), ("metadata_sha256", {}), ("state", "unknown")):
        f.save(dict(saved, **{key: value}))
        before = f.capture()
        with pytest.raises(f.n.Refused, match="receipt"):
            f.execute("rollback")
        assert f.capture() == before
    f.save(saved)
    before = f.capture()
    assert f.execute("apply")["changed"] is False
    assert f.capture() == before
    f.path(f.n.CONFIG).chmod(0o600)
    before = f.capture()
    with pytest.raises(f.n.Refused, match="source-metadata"):
        f.execute("rollback")
    assert before == f.capture()


def test_strict_report_rejects_forged_phases_evidence_and_booleans(world):
    for action in ("plan", "apply", "rollback-plan", "rollback"):
        rc, report = world.entry(action)
        assert rc == 0
        invalid = []
        for key, value in (("complete", 1), ("changed", 1), ("runtime_acceptance", True), ("phases", {}),
                           ("evidence", None), ("reason", "runtime-error"), ("node", "foreign")):
            invalid.append(dict(report, **{key: value}))
        for phase in report["phases"]:
            value = copy.deepcopy(report)
            value["phases"][phase]["changed"] = 0
            invalid.append(value)
        for key in report["evidence"]:
            value = copy.deepcopy(report)
            value["evidence"][key] = "not-a-digest"
            invalid.append(value)
        if action in ("plan", "rollback-plan"):
            invalid.append(dict(report, mutation_attempted=True))
        else:
            invalid.append(dict(report, mutation_attempted=False))
        assert all(not payload.validate_report(value, action, NODE) for value in invalid)


def test_nested_budgets_and_expired_parent_cannot_renew(world, monkeypatch):
    m, clock, timer, calls = world.m, [0.0], [0.0], []
    def get_timer(_):
        return max(timer[0] - clock[0], 0), 0
    def set_timer(_, seconds):
        calls.append(seconds)
        timer[0] = clock[0] + seconds if seconds else 0
    with monkeypatch.context() as patcher:
        patcher.setattr(signal, "getitimer", get_timer)
        patcher.setattr(signal, "setitimer", set_timer)
        patcher.setattr(time, "monotonic", lambda: clock[0])
        with m.action_budget(100):
            clock[0] = 10
            with m.action_budget(600):
                assert calls[-1] == 90
                clock[0] = 20
                with m.action_budget(5):
                    assert calls[-1] == 5
                    clock[0] = 22
                assert calls[-1] == 78
            assert calls[-1] == 78
        assert calls[-1] == 0
    previous = signal.getsignal(signal.SIGALRM)
    entered = []
    def expired(*_):
        raise m.ActionRefused("deadline")
    signal.signal(signal.SIGALRM, expired)
    try:
        with pytest.raises(m.ActionRefused, match="deadline"):
            with m.action_budget(0.02):
                try:
                    time.sleep(0.2)
                finally:
                    assert signal.getitimer(signal.ITIMER_REAL)[0] == 0
                    with m.action_budget(60):
                        entered.append(True)
        assert entered == [] and m._ACTION_DEADLINES == []
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.mark.parametrize("action", payload.ACTIONS)
def test_generated_payload_and_transports_bind_literal_node(bundles, action):
    bundle = bundles[action]
    assert set(bundle) == {"source", "bootstrap", "encoded", "sha256", "api", "identity"}
    assert zlib.decompress(base64.b64decode(bundle["encoded"])).decode() == bundle["source"]
    assert hashlib.sha256(bundle["source"].encode()).hexdigest() == bundle["sha256"]
    assert len(bundle["encoded"]) <= 98304
    m = namespace(bundle["source"])
    assert m.NODE == m.canary_native.NODE == m.canary_api.NODE == NODE and m.CANARY_ACTION == action
    assert m.COHORT_SIZE == m.canary_api.COHORT_SIZE == COHORT_SIZE
    assert m.EXPECTED_EVIDENCE == (synthetic_evidence(m.CANARY_SOURCE_BINDING) if action in ("apply", "rollback") else None)
    assert m.CNI_ARTIFACTS == target_io.PINS
    assert m.native_io.call.func is m.readonly.readonly_call
    for key in ("api", "identity"):
        reader = namespace(bundle[key])
        assert reader.NODE == reader.canary_api.NODE == NODE
        assert reader.COHORT_SIZE == reader.canary_api.COHORT_SIZE == COHORT_SIZE
        assert reader.native_io.call.func is reader.readonly.readonly_call
    other = payload.build_payload(ROOT, "another-server.example.invalid", action, m.CANARY_SOURCE_BINDING,
                                  expected_evidence=m.EXPECTED_EVIDENCE, cohort_size=COHORT_SIZE)
    assert other["sha256"] != bundle["sha256"]
    assert namespace(other["source"]).canary_native.NODE == "another-server.example.invalid"


def test_invalid_builder_inputs_before_source_io(monkeypatch):
    monkeypatch.setattr(payload, "_snapshot", target_io.forbidden)
    for node in ("", "all", "localhost", "node:*", "node,other", "-node", "node.", "a" * 64, True, "127.0.0.1"):
        with pytest.raises(ValueError):
            payload.build_payload(ROOT, node, "plan", "a" * 64, cohort_size=COHORT_SIZE)
    for action in ("check", "status", "recover", True, None):
        with pytest.raises(ValueError):
            payload.build_payload(ROOT, NODE, action, "a" * 64, cohort_size=COHORT_SIZE)
    for binding in ("", "A" * 64, True, {}):
        with pytest.raises(ValueError):
            payload.build_payload(ROOT, NODE, "plan", binding, cohort_size=COHORT_SIZE)


@pytest.mark.parametrize("action", payload.ACTIONS)
def test_every_build_requires_explicit_typed_cohort_before_source_io(monkeypatch, action):
    monkeypatch.setattr(payload, "_snapshot", target_io.forbidden)
    kwargs = {"expected_evidence": synthetic_evidence("a" * 64)} if action in ("apply", "rollback") else {}
    with pytest.raises(ValueError, match="cohort-size-input"):
        payload.build_payload(ROOT, NODE, action, "a" * 64, **kwargs)
    for size in (None, True, False, 0, 1, 3, -1, 4.0, "4", [], {}, 501):
        with pytest.raises(ValueError, match="cohort-size-input"):
            payload.build_payload(ROOT, NODE, action, "a" * 64, cohort_size=size, **kwargs)


@pytest.mark.parametrize("action", ["apply", "rollback"])
def test_mutator_build_requires_exact_reviewed_evidence_before_source_io(monkeypatch, action):
    monkeypatch.setattr(payload, "_snapshot", target_io.forbidden)
    binding = "a" * 64
    good = synthetic_evidence(binding)
    with pytest.raises(ValueError, match="expected-evidence-input"):
        payload.build_payload(ROOT, NODE, action, binding, cohort_size=COHORT_SIZE)
    bad = [None, {}, [], True, dict(good, source_sha256="d" * 64)]
    bad.extend(dict(good, **{key: True}) for key in ("candidate_cni_read", "enforcing", "migration_authorized"))
    bad.append(dict(good, unknown="a" * 64))
    for key in good:
        bad.append({k: v for k, v in good.items() if k != key})
        bad.extend(dict(good, **{key: value}) for value in (None, True, 1, [], "", "a" * 63, "A" * 64, "a" * 65))
    for evidence in bad:
        with pytest.raises(ValueError, match="expected-evidence-input"):
            payload.build_payload(ROOT, NODE, action, binding, expected_evidence=evidence, cohort_size=COHORT_SIZE)


@pytest.mark.parametrize("action", ["plan", "rollback-plan"])
def test_plan_builds_refuse_expected_evidence(monkeypatch, action):
    monkeypatch.setattr(payload, "_snapshot", target_io.forbidden)
    for evidence in ({}, synthetic_evidence("a" * 64), False, []):
        with pytest.raises(ValueError, match="expected-evidence-input"):
            payload.build_payload(ROOT, NODE, action, "a" * 64, expected_evidence=evidence, cohort_size=COHORT_SIZE)


def test_compiled_expectations_are_detached_and_cohort_changes_payload():
    binding = transaction_binding()
    expected = synthetic_evidence(binding)
    bundle = payload.build_payload(ROOT, NODE, "apply", binding, expected_evidence=expected, cohort_size=COHORT_SIZE)
    reordered = payload.build_payload(ROOT, NODE, "apply", binding,
                                      expected_evidence=dict(reversed(list(expected.items()))), cohort_size=COHORT_SIZE)
    assert bundle == reordered
    alternate = payload.build_payload(ROOT, NODE, "apply", binding, expected_evidence=expected, cohort_size=COHORT_SIZE + 1)
    assert bundle["sha256"] != alternate["sha256"]
    expected["api_binding"] = "d" * 64
    m = namespace(bundle["source"])
    assert m.EXPECTED_EVIDENCE == synthetic_evidence(binding)
    assert namespace(alternate["source"]).canary_api.COHORT_SIZE == COHORT_SIZE + 1


def copy_sources(root):
    for relative in payload.SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, path)
    return root


def test_source_digest_relative_deterministic_and_content_bound(tmp_path):
    root = copy_sources(tmp_path / "copy")
    expected = payload.source_digest(ROOT)
    assert payload.source_digest(root) == expected
    path = root / payload.DIRECTORY / "entry.py"
    path.write_text(path.read_text() + "\n# review changes source identity\n")
    assert payload.source_digest(root) != expected
    path = root / "roles/rke2/files/ingress_none_target.py"
    path.write_text(path.read_text() + "\n# drift\n")
    with pytest.raises(ValueError, match="frozen-source-drift"):
        payload.build_payload(root, NODE, "plan", expected, cohort_size=COHORT_SIZE)


@pytest.mark.parametrize("fault", ["symlink", "parent-symlink", "hardlink", "world-writable", "oversize", "fifo"])
def test_source_loader_rejects_unsafe_files(tmp_path, fault):
    root = copy_sources(tmp_path / "copy")
    path = root / payload.DIRECTORY / "entry.py"
    other = tmp_path / "original"
    if fault == "symlink":
        path.rename(other)
        path.symlink_to(other)
    elif fault == "parent-symlink":
        parent = path.parent
        parent.rename(other)
        parent.symlink_to(other, target_is_directory=True)
    elif fault == "hardlink":
        os.link(path, other)
    elif fault == "world-writable":
        path.chmod(0o666)
    elif fault == "fifo":
        path.unlink()
        os.mkfifo(path)
    else:
        with path.open("wb") as stream:
            stream.truncate(payload.MAX_SOURCE + 1)
    with pytest.raises(ValueError, match="unsafe-source"):
        payload.build_payload(root, NODE, "plan", "a" * 64, cohort_size=COHORT_SIZE)


@pytest.mark.parametrize("healthy", [False, True])
def test_real_api_transport_is_readonly_bound_and_strict_tls(bundles, healthy, monkeypatch, capsys):
    m = namespace(bundles["plan"]["api"])
    docs, calls = target_io.documents(healthy), []
    original = copy.deepcopy(docs)
    def raw(endpoint):
        assert "--certificate-authority=/var/lib/rancher/rke2/server/tls/server-ca.crt" in m.native_io.KUBECTL
        assert "--insecure-skip-tls-verify=false" in m.native_io.KUBECTL
        calls.append(endpoint)
        return copy.deepcopy(docs[endpoint])
    monkeypatch.setattr(m.native_io, "raw", raw)
    monkeypatch.setattr(m.native_io, "read", lambda name: b"synthetic CA")
    monkeypatch.setattr(subprocess, "Popen", target_io.forbidden)
    monkeypatch.setattr(sys, "argv", ["-c"])
    assert m.api_main() == 0
    result = json.loads(capsys.readouterr().out)
    target_io.assert_private(json.dumps(result["report"]))
    assert result["actor_request"] == target_io.ACTORS and len(calls) == 8 and docs == original
    assert result["report"]["readiness_healthy"] is healthy
    assert result["report"]["writer"]["ready_nodes"] == COHORT_SIZE


@pytest.mark.parametrize("count", [COHORT_SIZE - 1, COHORT_SIZE + 1, 0, True, str(COHORT_SIZE)])
def test_api_transport_refuses_coherent_but_wrong_cohort(bundles, count, monkeypatch, capsys):
    m = namespace(bundles["plan"]["api"])
    docs = target_io.documents(count=count)
    monkeypatch.setattr(m.native_io, "read", lambda name: b"synthetic CA")
    monkeypatch.setattr(m.native_io, "raw", lambda endpoint: copy.deepcopy(docs[endpoint]))
    monkeypatch.setattr(subprocess, "Popen", target_io.forbidden)
    monkeypatch.setattr(sys, "argv", ["-c"])
    assert m.api_main() == 1
    assert json.loads(capsys.readouterr().out) == {
        "diagnostic_complete": False, "migration_authorized": False, "reason": "mtu-api-observation-unavailable"}


@pytest.mark.parametrize("position", [1, 2])
def test_each_guard_api_observation_requires_approved_cohort(world, position):
    t, m = world.t, world.m
    def drop_member(kind, count):
        if kind == "api:" + target_io.DAEMONSET and count == position:
            status = t.docs[target_io.DAEMONSET]["status"]
            for key in ("desiredNumberScheduled", "currentNumberScheduled", "updatedNumberScheduled", "numberReady", "numberAvailable"):
                status[key] = COHORT_SIZE - 1
    t.hook = drop_member
    before = world.f.capture()
    with world.installed():
        guard = m.CanaryGuard(target_io.sha(t.configuration.encode()), t.request)
        with pytest.raises(m.native_io.Rejected, match="repair-writer-rollout-incomplete"):
            guard()
    assert world.f.capture() == before and not world.f.native_calls


@pytest.mark.parametrize("fault", ["stale", "boolean-generation", "duplicate", "mixed", "foreign-node", "pagination",
                                  "foreign-owner", "wrong-image", "count", "error-text", "overlap"])
def test_api_invalid_evidence_refuses_without_raw_output(world, fault):
    t, m = world.t, world.m
    docs = t.docs
    if fault == "stale":
        docs[target_io.TIGERA]["status"]["conditions"][0]["observedGeneration"] = 2
    elif fault == "boolean-generation":
        docs[target_io.INSTALLATION]["metadata"]["generation"] = True
    elif fault == "duplicate":
        docs[target_io.TIGERA]["status"]["conditions"].append(copy.deepcopy(docs[target_io.TIGERA]["status"]["conditions"][0]))
    elif fault == "mixed":
        docs[target_io.TIGERA] = target_io.documents(True)[target_io.TIGERA]
    elif fault == "foreign-node":
        docs[target_io.OPERATOR_PODS]["items"][0]["spec"]["nodeName"] = "other.example.invalid"
    elif fault == "pagination":
        docs[target_io.OPERATOR_PODS]["metadata"]["continue"] = "synthetic"
    elif fault == "foreign-owner":
        docs[target_io.DAEMONSET]["metadata"]["ownerReferences"][0]["uid"] = str(__import__("uuid").UUID(int=99))
    elif fault == "wrong-image":
        docs[target_io.DAEMONSET]["spec"]["template"]["spec"]["containers"][0]["image"] = "foreign"
    elif fault == "count":
        docs[target_io.DAEMONSET]["status"]["numberReady"] = 3
    elif fault == "error-text":
        docs[target_io.TIGERA]["status"]["conditions"][-1]["message"] = target_io.SENTINEL
    else:
        pod = copy.deepcopy(docs[target_io.OPERATOR_PODS]["items"][0])
        pod["metadata"].update(name="foreign-pod", uid=str(__import__("uuid").UUID(int=99)))
        docs["/api/v1/pods?fieldSelector=spec.nodeName%3D" + NODE + "&limit=500"]["items"].append(pod)
    before = world.f.capture()
    rc, report = world.entry("plan")
    assert rc == 1 and report["changed"] is False and before == world.f.capture()


def test_strict_native_identity_transport_and_controller_parser(bundles, monkeypatch, capsys):
    from plugins.module_utils import platform_rke2_ingress_none as core
    m = namespace(bundles["plan"]["identity"])
    calls = []
    def read(name, mode):
        calls.append((name, mode))
        return target_io.CONFIG.encode()
    monkeypatch.setattr(m.native_io, "read", read)
    monkeypatch.setattr(m.native_io.os.path, "lexists", lambda _: False)
    monkeypatch.setattr(sys, "argv", ["-c", "other.example.invalid"])
    assert m.identity_main() == 1 and not calls
    assert json.loads(capsys.readouterr().out) == {"error": "native-identity-unavailable"}
    monkeypatch.setattr(sys, "argv", ["-c", NODE])
    assert m.identity_main() == 0
    assert json.loads(capsys.readouterr().out) == {"config": target_io.CONFIG}
    assert calls == [(m.native_io.CONFIG, 0o600)]
    # Address is synthetic, assembled at runtime rather than environmental input.
    address = str(__import__("ipaddress").IPv4Address(0xC0000201))
    text = target_io.CONFIG + "node-ip: " + address + "\n"
    assert payload.validate_native_config(text, NODE, address, core) == text
    for bad in (text + "node-name: other\n", text + "node-name+: other\n", text + "config: other\n",
                text + "data-dir: /other\n", text + "---\n{}\n"):
        with pytest.raises(Exception):
            payload.validate_native_config(bad, NODE, address, core)


def test_cni_parser_profiles_and_artifact_pins(bundles):
    m = namespace(bundles["plan"]["source"])
    raw = ('version = 3\nroot = "/var/lib/rancher/rke2/agent/containerd"\nstate = "/run/k3s/containerd"\n'
           'imports = ["/var/lib/rancher/rke2/agent/etc/containerd/config-v3.toml.d/*.toml"]\n'
           '[grpc]\naddress = "/run/k3s/containerd/containerd.sock"\n'
           '[plugins."io.containerd.cri.v1.runtime".cni]\n').encode()
    assert m.cni_config(raw)["cni"] == m.CNI_DEFAULTS
    for suffix in (b'max_conf_num = true\n', b'bin_dirs = ["/other"]\n', b'conf_template = "other"\n'):
        with pytest.raises(m.CniUnsupported, match="cni-config-unsupported"):
            m.cni_config(raw + suffix)
    for value in (None, dict(target_io.PINS, calico_size=True), dict(target_io.PINS, containerd_sha256="A" * 64)):
        with pytest.raises(m.CniUnsupported, match="cni-artifact-inputs"):
            m.cni_artifacts(value)
    conflist = {"name": "synthetic-network", "cniVersion": "1.0.0", "plugins": [{"type": "calico", "ipam": {"type": "calico-ipam"}}]}
    assert m.cni_conflist(json.dumps(conflist).encode()) == ["calico"]
    conflist["plugins"][0]["type"] = "other"
    with pytest.raises(m.CniUnsupported):
        m.cni_conflist(json.dumps(conflist).encode())


def test_command_allowlists_refuse_before_subprocess(bundles, monkeypatch):
    m = namespace(bundles["plan"]["source"])
    monkeypatch.setattr(subprocess, "Popen", target_io.forbidden)
    bad = [["/bin/sh", "-c", "true"], ["systemctl", "restart", "rke2-server"],
           m.native_io.KUBECTL + ["delete", "pods"], ["/usr/sbin/semanage", "fcontext", "-l"]]
    for argv in bad:
        with pytest.raises(m.readonly.ReadOnlyCommandError, match="readonly-command-scope"):
            m.native_io.call(argv)
        with pytest.raises(m.canary_native.Refused, match="input"):
            m.canary_native.run_native(argv)


def test_bootstrap_rejects_trailing_or_oversized_compressed_data(bundles, monkeypatch):
    boot = bundles["plan"]["bootstrap"]
    for raw in (zlib.compress(b"pass\n") + b"trailing", zlib.compress(b"x" * (2097152 + 1))):
        monkeypatch.setattr(sys, "argv", ["-c", base64.b64encode(raw).decode(), NODE])
        with pytest.raises(SystemExit):
            exec(boot, {"__name__": "bootstrap-test"})


class RootMetadataIO:
    """Only root namespace/ownership and SELinux xattrs are synthetic."""

    def __init__(self, root, module):
        self.root, self.m = root, module
        self.opens, self.label_hook = [], None

    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def root_info(value):
        fields = {name: getattr(value, name) for name in dir(value) if name.startswith("st_")}
        fields.update(st_uid=0, st_gid=0)
        return types.SimpleNamespace(**fields)

    def location(self, path):
        if isinstance(path, (str, Path)) and str(path).startswith("/"):
            return self.root / str(path).lstrip("/")
        return path

    def open(self, path, flags, **kwargs):
        self.opens.append((str(path), flags))
        return os.open(self.location(path), flags, **kwargs)

    def stat(self, path, **kwargs):
        return self.root_info(os.stat(self.location(path), **kwargs))

    def fstat(self, fd):
        return self.root_info(os.fstat(fd))

    def getxattr(self, path, name, **kwargs):
        if name == "security.capability":
            raise OSError(errno.ENODATA, "synthetic")
        assert name == "security.selinux" and str(path).startswith("/proc/self/fd/")
        if self.label_hook:
            self.label_hook(str(path))
        return self.m.canary_native.OLD.encode() + b"\0"


@pytest.mark.parametrize("fault", [None, "file-symlink", "parent-symlink", "ancestor-replaced", "label-race"])
def test_actual_metadata_descriptor_guards(bundles, tmp_path, fault):
    m = namespace(bundles["plan"]["source"])
    root = tmp_path / "metadata"
    leaf = root / "var/lib/calico/mtu"
    leaf.parent.mkdir(parents=True)
    leaf.write_bytes(b"1450\n")
    leaf.chmod(0o644)
    api = RootMetadataIO(root, m)
    if fault == "file-symlink":
        leaf.rename(leaf.with_name("original"))
        leaf.symlink_to("original")
    if fault == "parent-symlink":
        leaf.parent.rename(leaf.parent.with_name("original"))
        leaf.parent.symlink_to("original", target_is_directory=True)
    if fault == "ancestor-replaced":
        def swap(path):
            if path.endswith("/mtu"):
                (root / "var").rename(root / "old-var")
                (root / "var/lib/calico").mkdir(parents=True)
        api.label_hook = swap
    if fault == "label-race":
        api.label_hook = lambda path: leaf.chmod(0o640) if path.endswith("/mtu") else None
    report, identities = m.target_snapshot(api)
    assert all(flags & os.O_PATH and flags & os.O_NOFOLLOW for _, flags in api.opens)
    assert not any(name == "mtu" for name, _ in api.opens)
    if fault is None:
        assert report["parent_state"] == "verified_no_symlink_traversal"
        assert report["paths"]["/var/lib/calico/mtu"]["type"] == "regular"
        assert identities["targets"]["mtu"][1] == leaf.stat().st_ino
    elif fault == "file-symlink":
        assert report["paths"]["/var/lib/calico/mtu"]["type"] == "symlink"
    elif fault == "parent-symlink":
        assert report["parent_state"] == "calico_not_verified_directory"
    elif fault == "label-race":
        assert report["paths"]["/var/lib/calico/mtu"]["state"] == "changed_during_read"
    else:
        assert report["parent_state"] == "changed_during_read"


def test_actual_cni_artifact_descriptor_reader(bundles, tmp_path, monkeypatch):
    m = namespace(bundles["plan"]["source"])
    root = tmp_path / "cni"
    binary = root / m.CNI_CALICO.lstrip("/")
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELFsynthetic-artifact")
    binary.chmod(0o755)
    io_api = RootMetadataIO(root, m)
    monkeypatch.setattr(m, "os", io_api)
    policy = types.SimpleNamespace(file_context=lambda fd: "system_u:object_r:container_runtime_exec_t:s0")
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    expected = (digest, binary.stat().st_size)
    raw, observed = m.cni_file(m.CNI_CALICO, 1024, policy, expected)
    assert raw == b"" and observed["sha256"] == digest
    for bad in (("a" * 64, expected[1]), (digest, expected[1] + 1)):
        with pytest.raises(m.CniUnsupported, match="cni-artifact-mismatch"):
            m.cni_file(m.CNI_CALICO, 1024, policy, bad)
    binary.chmod(0o644)
    with pytest.raises(m.CniUnsupported, match="cni-artifact-mismatch"):
        m.cni_file(m.CNI_CALICO, 1024, policy, expected)
    binary.chmod(0o755)
    held = binary.with_name("held")
    binary.rename(held)
    binary.symlink_to(held)
    with pytest.raises(OSError):
        m.cni_file(m.CNI_CALICO, 1024, policy, expected)


def test_cni_service_mount_and_thread_profiles(bundles):
    m = namespace(bundles["plan"]["source"])
    service = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled",
               "FragmentPath": m.CNI_UNIT, "DropInPaths": "", "User": "root", "InvocationID": "a" * 32,
               "MainPID": "100", "ExecStart": "{ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 server ; }"}
    assert m.cni_service(service) == 100
    for key, value in (("DropInPaths", "/other"), ("User", "other"), ("MainPID", "1"),
                       ("ExecStart", "{ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 server --config other ; }")):
        with pytest.raises(m.CniUnsupported):
            m.cni_service(dict(service, **{key: value}))
    mount = b"1 0 0:1 / / rw - xfs synthetic rw,seclabel\n"
    assert set(m.cni_mounts(mount, [m.CNI_CALICO, m.CNI_MTU])) == {m.CNI_CALICO, m.CNI_MTU}
    for option in (b"noexec", b"nosuid", b"context=system_u:object_r:var_lib_t:s0"):
        with pytest.raises(m.CniUnsupported):
            m.cni_mounts(mount.replace(b"rw,seclabel", b"rw,seclabel," + option), [m.CNI_CALICO])
    rows = {"Tgid": "100", "Pid": "101", "PPid": "99", "Uid": "0 0 0 0", "Gid": "0 0 0 0",
            "Groups": "0", "TracerPid": "0", "NoNewPrivs": "0", "Seccomp": "0", "Seccomp_filters": "0"}
    rows.update(dict.fromkeys(("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"), "0000000000000000"))
    encode = lambda value: "".join(key + ":\t" + item + "\n" for key, item in value.items()).encode()
    assert m.cni_status(encode(rows), 100, 101, 99)["Pid"] == ["101"]
    for key, value in (("Uid", "1 1 1 1"), ("TracerPid", "2"), ("Seccomp", "2"),
                       ("NoNewPrivs", "1"), ("CapAmb", "0000000000000001")):
        with pytest.raises(m.CniUnsupported):
            m.cni_status(encode(dict(rows, **{key: value})), 100, 101, 99)


def test_subprocess_native_stream_bound_and_failure_redaction(bundles, monkeypatch):
    m = namespace(bundles["plan"]["source"])
    native = m.canary_native
    original_popen = subprocess.Popen
    programs = ["import sys; sys.stdout.buffer.write(b'ok')",
                "import sys; sys.stderr.write('synthetic-sensitive-evidence'); sys.exit(9)",
                "import sys; sys.stdout.buffer.write(b'x' * (1048576 + 1))"]
    def child(argv, **kwargs):
        assert tuple(argv) == native.RPM
        return original_popen([sys.executable, "-c", programs.pop(0)], **kwargs)
    monkeypatch.setattr(subprocess, "Popen", child)
    assert native.run_native(native.RPM) == b"ok"
    for reason in ("native-failed", "native-overflow"):
        with pytest.raises(native.Refused, match=reason) as caught:
            native.run_native(native.RPM)
        assert caught.value.args == (reason,)


def test_readonly_subprocess_output_limit_and_reap(bundles, monkeypatch):
    m = namespace(bundles["plan"]["source"])
    original_popen = subprocess.Popen
    query = m.native_io.KUBECTL + ["get", "--raw=/synthetic"]
    programs = ["print('synthetic')", "import time; time.sleep(5)", "print('x' * 4096)"]
    def child(argv, **kwargs):
        assert argv == query
        return original_popen([sys.executable, "-c", programs.pop(0)], **kwargs)
    monkeypatch.setattr(subprocess, "Popen", child)
    assert m.native_io.call(query) == "synthetic"
    with pytest.raises(m.readonly.ReadOnlyCommandError, match="readonly-command-timeout"):
        m.native_io.call(query, timeout=0.02)
    m.native_io.MAX_OUTPUT = 128
    with pytest.raises(m.readonly.ReadOnlyCommandError, match="readonly-command-output"):
        m.native_io.call(query)
