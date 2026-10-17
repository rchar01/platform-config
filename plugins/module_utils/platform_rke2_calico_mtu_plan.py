"""Private, CI-only review artifacts for the fixed Calico MTU canary.

The caller validates the complete inventory and invokes context() for its literal
action before target I/O. context() includes transient job_id author metadata;
stored context and target_binding omit that ID and bind the common job_family.
Create a draft BEFORE observation, compile its target_binding into the payload,
and finish it only after the caller validates a successful read-only report.

Digests provide integrity, not attestation. Protected same-pipeline artifact
access and native manual-job authorization belong to CI/the caller, not a GitLab
API or a signature in this module. Cohort addresses and reports are private:
callers must use no_log. Target logical-precondition checks remain independent.
Publication reuses the exclusive OpenBao primitive; partial files are retained,
never replaced, and must pass full validation on read. Exclude concurrent edits.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import uuid

try:
    from ansible.module_utils import platform_openbao_activation_plan as base
    from ansible.module_utils import platform_rke2_calico_mtu_payload as payload
except ImportError:
    if __package__:
        from . import platform_openbao_activation_plan as base
        from . import platform_rke2_calico_mtu_payload as payload
    else:
        import platform_openbao_activation_plan as base
        import platform_rke2_calico_mtu_payload as payload

PlanError = base.PlanError
canonical = base.canonical
digest = base.digest
TTL = base.TTL
MAX_BYTES = base.MAX_BYTES
OPERATION = "rke2-calico-mtu-canary"
ACTIONS = ("plan", "apply", "rollback-plan", "rollback")
CONTEXT_KEYS = {"config_sha", "private_sha", "inventory", "environment", "lane",
                "project", "pipeline", "image", "job_family"}
PLAN_KEYS = {"schema", "operation", "kind", "plan_id", "apply_plan_id", "created", "expires",
             "node", "cohort", "source_digest", "context", "plan_job_id", "target_binding",
             "completion_digest", "evidence", "digest"}
COMPLETION_KEYS = {"schema", "operation", "kind", "plan", "report", "created", "apply_job_id", "digest"}
EVIDENCE_KEYS = {"identity_sha256", "source_sha256", "api_binding", "native_config_sha256"}
_HASH = r"[0-9a-f]{64}"
_ID = r"[1-9][0-9]{0,19}"
_PUBLIC_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
_PREFIX = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
_IMAGE = r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,1023}@sha256:[0-9a-f]{64}"


def _need(condition, reason):
    if not condition:
        raise PlanError(reason)


def _match(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _json_types(value, depth=0):
    _need(depth <= 16, "Artifact nesting exceeds bound")
    if type(value) is dict:
        _need(all(type(key) is str for key in value), "Artifact keys must be JSON strings")
        for item in value.values():
            _json_types(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _json_types(item, depth + 1)
    else:
        # These schemas have no floating point fields. In particular, never
        # silently coerce tuples, tagged objects, boolean integers or NaN.
        _need(type(value) in (str, int, bool, type(None)), "Invalid artifact JSON type")


def _snapshot(value):
    _json_types(value)
    try:
        encoded = canonical(value)
        _need(len(encoded) + 1 <= MAX_BYTES, "Artifact exceeds size bound")
        return json.loads(encoded)
    except (ValueError, TypeError, RecursionError) as error:
        raise PlanError("Invalid bounded artifact JSON") from error


def _now(value):
    value = int(time.time()) if value is None else value
    _need(type(value) is int and value >= 0, "Invalid artifact time")
    return value


def _uuid(value):
    return (_match(r"[0-9a-f]{32}", value) and uuid.UUID(hex=value).version == 4
            and uuid.UUID(hex=value).variant == uuid.RFC_4122)


def _context_shape(value):
    _need(type(value) is dict and set(value) == CONTEXT_KEYS, "Invalid CI context schema")
    _need(all(_match(r"[0-9a-f]{40}", value[key]) for key in ("config_sha", "private_sha"))
          and _match(_PUBLIC_NAME, value["environment"]) and value["lane"] == "gitlab",
          "Invalid source or environment identity")
    inventory = value["inventory"]
    _need(type(inventory) is str and 0 < len(inventory) <= 4096
          and not inventory.startswith("/") and not re.search(r"[\x00-\x1f\x7f\\]", inventory)
          and all(part not in ("", ".", "..") for part in inventory.split("/")),
          "Invalid inventory identity")
    _need(all(_match(_ID, value[key]) for key in ("project", "pipeline"))
          and _match(_IMAGE, value["image"]), "Invalid GitLab project, pipeline or image")
    family = value["job_family"]
    _need(_match(_PREFIX + "-" + OPERATION, family)
          and len(family) + len("-rollback-plan") <= 128, "Invalid fixed CI job family")


def _current_context(value):
    value = _snapshot(value)
    _need(type(value) is dict and set(value) == CONTEXT_KEYS | {"job_id"}
          and _match(_ID, value["job_id"]), "Invalid observed CI job identity")
    job_id = value.pop("job_id")
    _context_shape(value)
    return value, job_id


def _identity(info, directory=False):
    fields = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
    return fields if directory else fields + (info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def _parent(path, private=True):
    """Hold and recheck every non-symlink directory, including ancestors."""
    try:
        path = os.fspath(path)
    except TypeError as error:
        raise PlanError("Invalid artifact/source path") from error
    _need(type(path) is str and path.startswith("/") and "\x00" not in path
          and str(Path(path)) == path and all(part not in (".", "..") for part in path.split("/")),
          "Path must be absolute without aliases")
    parts = Path(path).parts
    _need(len(parts) > 1, "Path must name a file")
    descriptors, edges = [], []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        parent = os.open("/", flags)
        descriptors.append(parent)
        for name in parts[1:-1]:
            fd = os.open(name, flags, dir_fd=parent)
            descriptors.append(fd)
            edges.append((parent, name, fd, _identity(os.fstat(fd), True)))
            parent = fd

        def recheck():
            for owner, name, fd, expected in edges:
                _need(expected == _identity(os.fstat(fd), True)
                      == _identity(os.stat(name, dir_fd=owner, follow_symlinks=False), True),
                      "Artifact/source parent changed")
            info = os.fstat(parent)
            if private:
                _need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                      "Artifact parent must be current-owner mode 0700")

        recheck()
        yield path, parent, parts[-1], recheck
        recheck()
    except OSError as error:
        raise PlanError("Unsafe or unavailable artifact/source path") from error
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def _source_identity(path):
    with _parent(path, private=False) as (name, parent, leaf, recheck):
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(fd)
            _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                  and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o7002,
                  "Unsafe source metadata")
            result = base.source_identity(name)
            _need(_identity(before) == _identity(os.fstat(fd))
                  == _identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)), "Source changed during identity check")
            recheck()
            return result
        finally:
            os.close(fd)


def context(config_file, inventory, action, env=None):
    """Return normalized CI bindings plus transient numeric-string job_id.

    Environment comes only from typed PLATFORM_CONFIG_ENV. Both source checkouts
    must be clean and committed; CI_COMMIT_SHA identifies the private checkout.
    No operator lane, API lookup or caller-selected authorization bypass exists.
    """
    _need(type(action) is str and action in ACTIONS, "Unsupported fixed canary action")
    env = dict(os.environ if env is None else env)
    _need(env.get("CI") == "true" and env.get("GITLAB_CI") == "true"
          and env.get("CI_PIPELINE_SOURCE") == "web" and env.get("CI_COMMIT_REF_PROTECTED") == "true"
          and type(env.get("CI_DEFAULT_BRANCH")) is str and 0 < len(env["CI_DEFAULT_BRANCH"]) <= 255
          and env.get("CI_COMMIT_BRANCH") == env["CI_DEFAULT_BRANCH"],
          "Requires protected default-branch GitLab web pipeline")
    _need(action not in ("apply", "rollback") or env.get("CI_JOB_MANUAL") == "true",
          "Requires native manual action job")
    suffix, name = "-" + OPERATION + "-" + action, env.get("CI_JOB_NAME")
    _need(type(name) is str and name.endswith(suffix) and _match(_PREFIX, name[:-len(suffix)]),
          "Requires exact fixed canary job suffix and prefix")
    value = {"config_sha": "0" * 40, "private_sha": env.get("CI_COMMIT_SHA"),
             "inventory": "hosts.yml", "environment": env.get("PLATFORM_CONFIG_ENV"), "lane": "gitlab",
             "project": env.get("CI_PROJECT_ID"), "pipeline": env.get("CI_PIPELINE_ID"),
             "image": env.get("CI_JOB_IMAGE"), "job_family": name[:-len(action) - 1],
             "job_id": env.get("CI_JOB_ID")}
    _current_context(value)  # Reject malformed CI inputs before any repository I/O.
    config_identity = _source_identity(config_file)
    private_identity = _source_identity(inventory)
    _need(private_identity[0] == value["private_sha"], "CI private revision changed")
    value.update(config_sha=config_identity[0], inventory=private_identity[1])
    _current_context(value)
    _need(config_identity == _source_identity(config_file) and private_identity == _source_identity(inventory),
          "Source identity changed during context collection")
    return value


def _scope(node, cohort):
    _need(_match(r"[a-z0-9][a-z0-9.-]{0,252}", node)
          and node not in ("all", "localhost", "ungrouped"), "Invalid literal selected node")
    _need(type(cohort) is list and bool(cohort), "Requires complete sorted inventory cohort")
    for member in cohort:
        _need(type(member) is dict and set(member) == {"host", "node", "address", "role"},
              "Invalid cohort member schema")
        _need(_match(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}", member["host"])
              and _match(r"[a-z0-9][a-z0-9.-]{0,252}", member["node"])
              and type(member["role"]) is str and member["role"] in ("server", "agent")
              and type(member["address"]) is str, "Invalid cohort member types")
        try:
            _need(str(ipaddress.IPv4Address(member["address"])) == member["address"], "Invalid cohort address")
        except ipaddress.AddressValueError as error:
            raise PlanError("Invalid cohort address") from error
    hosts = [member["host"] for member in cohort]
    _need(hosts == sorted(hosts) and all(len({member[key] for member in cohort}) == len(cohort)
                                      for key in ("host", "node", "address")), "Duplicate or unsorted cohort")
    _need(any(member["host"] == node == member["node"] and member["role"] == "server" for member in cohort),
          "Selected node must be one canonical server member")


def _binding(plan):
    value = {"schema": 1, "operation": OPERATION, "source_digest": plan["source_digest"],
             "context": plan["context"], "scope": {"node": plan["node"], "cohort": plan["cohort"]},
             "plan_id": plan["apply_plan_id"]}
    return hashlib.sha256(canonical(value)).hexdigest()


def _evidence(value, binding):
    _need(type(value) is dict and set(value) == EVIDENCE_KEYS
          and all(_match(_HASH, item) for item in value.values())
          and value["source_sha256"] == binding, "Invalid evidence or transaction binding")


def _plan_shape(plan, draft=False):
    _need(type(plan) is dict and set(plan) == PLAN_KEYS and type(plan["schema"]) is int
          and plan["schema"] == 1 and plan["operation"] == OPERATION
          and type(plan["kind"]) is str and plan["kind"] in ("plan", "rollback-plan"), "Invalid canary plan schema")
    _need(_uuid(plan["plan_id"]) and _uuid(plan["apply_plan_id"])
          and type(plan["created"]) is int and plan["created"] >= 0 and type(plan["expires"]) is int
          and plan["expires"] - plan["created"] == TTL, "Invalid plan UUID or intrinsic TTL")
    _context_shape(plan["context"])
    _scope(plan["node"], plan["cohort"])
    _need(_match(_ID, plan["plan_job_id"]) and _match(_HASH, plan["source_digest"])
          and _match(_HASH, plan["target_binding"]) and plan["target_binding"] == _binding(plan),
          "Invalid plan author, payload source or transaction binding")
    if plan["kind"] == "plan":
        _need(plan["completion_digest"] is None and plan["apply_plan_id"] == plan["plan_id"],
              "Apply plan cannot adopt a completion")
    else:
        _need(_match(_HASH, plan["completion_digest"]) and plan["apply_plan_id"] != plan["plan_id"],
              "Rollback plan requires its original apply identity and completion")
    if draft:
        _need(plan["evidence"] is None and plan["digest"] is None, "Expected unfinished in-memory plan")
    else:
        _evidence(plan["evidence"], plan["target_binding"])
        _need(_match(_HASH, plan["digest"]) and plan["digest"] == digest(plan), "Plan digest mismatch")


def _match_current(plan, node, cohort, source_digest, current_context):
    normalized, _ = _current_context(current_context)
    _scope(node, cohort)
    _need(_match(_HASH, source_digest) and source_digest == plan["source_digest"]
          and canonical(node) == canonical(plan["node"]) and canonical(cohort) == canonical(plan["cohort"])
          and canonical(normalized) == canonical(plan["context"]), "Plan source, scope or CI context changed")


def _read(path):
    with _parent(path) as (_, parent, leaf, recheck):
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(fd)
            # The base reader enforces owner/mode/link/size and duplicate keys.
            # Its second open stays beneath our held parent, not a renamed path.
            value = _snapshot(base.read_plan(f"/proc/self/fd/{parent}/{leaf}"))
            _need(_identity(before) == _identity(os.fstat(fd))
                  == _identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)), "Artifact changed during read")
            recheck()
            return value
        except (ValueError, RecursionError) as error:
            raise PlanError("Invalid or changed artifact JSON") from error
        finally:
            os.close(fd)


def _write(path, value):
    with _parent(path) as (name, parent, _, recheck):
        base.write_plan(name, value)
        recheck()
        _need(canonical(_read(name)) == canonical(value), "Artifact changed during publication")
        os.fsync(parent)


def check_output_path(path):
    """Read-only destination admission before target I/O, repeated at publication."""
    with _parent(path) as (name, parent, leaf, recheck):
        try:
            os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise PlanError("Artifact output already exists")
        environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        result = subprocess.run(["git", "-C", str(Path(name).parent), "rev-parse", "--git-dir"],
                                env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=10, check=False)
        _need(result.returncode == 128, "Artifact output must stay outside every Git repository")
        recheck()


def new_plan(kind, node, cohort, source_digest, context, completion=None, now=None):
    """Create an unpublished draft; rollback requires a validated apply completion."""
    now = _now(now)
    _need(type(kind) is str and kind in ("plan", "rollback-plan"), "Unsupported plan kind")
    cohort = _snapshot(cohort)
    normalized, job_id = _current_context(context)
    _scope(node, cohort)
    _need(_match(_HASH, source_digest), "Invalid payload source digest")
    plan_id = uuid.uuid4().hex
    plan = {"schema": 1, "operation": OPERATION, "kind": kind, "plan_id": plan_id,
            "apply_plan_id": plan_id, "created": now, "expires": now + TTL,
            "node": node, "cohort": cohort, "source_digest": source_digest,
            "context": normalized, "plan_job_id": job_id, "completion_digest": None,
            "evidence": None, "digest": None}
    if kind == "rollback-plan":
        completion = _validated_completion(completion, node, cohort, source_digest, context, now)
        plan.update(apply_plan_id=completion["plan"]["plan_id"], completion_digest=completion["digest"])
    else:
        _need(completion is None, "Apply plan cannot adopt a completion")
    plan["target_binding"] = _binding(plan)
    if completion is not None:
        _need(plan["target_binding"] == completion["plan"]["target_binding"], "Rollback transaction changed")
    _plan_shape(plan, draft=True)
    return _snapshot(plan)


def finish_plan(plan, evidence, path, now=None):
    """Attach four hashes after successful read-only observation; never renew TTL."""
    now, plan = _now(now), _snapshot(plan)
    _plan_shape(plan, draft=True)
    _need(plan["created"] <= now < plan["expires"], "Plan expired or future-dated")
    plan["evidence"] = _snapshot(evidence)
    plan["digest"] = digest(plan)
    _plan_shape(plan)
    _write(path, plan)
    return plan


def read_and_validate_plan(path, kind, node, cohort, source_digest, context, completion=None, now=None):
    now, plan = _now(now), _read(path)
    _plan_shape(plan)
    _need(type(kind) is str and kind in ("plan", "rollback-plan") and plan["kind"] == kind,
          "Wrong fixed plan kind")
    _need(plan["created"] <= now < plan["expires"], "Plan expired or future-dated")
    _match_current(plan, node, cohort, source_digest, context)
    if kind == "rollback-plan":
        completion = _validated_completion(completion, node, cohort, source_digest, context, now)
        _need(plan["completion_digest"] == completion["digest"] and plan["created"] >= completion["created"]
              and plan["apply_plan_id"] == completion["plan"]["plan_id"]
              and plan["target_binding"] == completion["plan"]["target_binding"], "Rollback completion changed")
    else:
        _need(completion is None, "Apply plan cannot adopt a completion")
    return plan


def validate_evidence(plan, evidence):
    """Compare exact JSON types and hashes; entry authorization owns freshness."""
    plan, evidence = _snapshot(plan), _snapshot(evidence)
    _plan_shape(plan)
    _evidence(evidence, plan["target_binding"])
    _need(canonical(evidence) == canonical(plan["evidence"]), "Plan evidence changed")


def _completion_shape(value, now):
    _need(type(value) is dict and set(value) == COMPLETION_KEYS and type(value["schema"]) is int
          and value["schema"] == 1 and value["operation"] == OPERATION and value["kind"] == "apply-completion",
          "Invalid apply completion schema")
    _plan_shape(value["plan"])
    plan = value["plan"]
    _need(plan["kind"] == "plan" and type(value["created"]) is int
          and plan["created"] <= value["created"] <= now and _match(_ID, value["apply_job_id"]),
          "Invalid completion time, apply job or original plan")
    report = value["report"]
    _need(len(canonical(report)) <= 16384 and payload.validate_report(report, "apply", plan["node"]) is True,
          "Invalid apply report")
    _need(report["complete"] is True and report["changed"] is True
          and report["runtime_acceptance"] is False and report["migration_authorized"] is False
          and set(report["phases"]) == {"preflight", "apply", "replay", "post_check"},
          "Completion requires successful complete apply")
    validate_evidence(plan, report["evidence"])
    _need(_match(_HASH, value["digest"]) and value["digest"] == digest(value), "Completion digest mismatch")


def _validated_completion(value, node, cohort, source_digest, context, now):
    value = _snapshot(value)
    _completion_shape(value, now)
    _match_current(value["plan"], node, cohort, source_digest, context)
    return value


def write_completion(path, plan, report, apply_job_id, now=None):
    """Publish success only. An admitted apply may complete after plan expiry.

    The caller must already have validated the current apply context and entry
    TTL, and supplies its observed context['job_id']. No failure/unknown receipt
    can authorize rollback through this API.
    """
    now = _now(now)
    value = _snapshot({"schema": 1, "operation": OPERATION, "kind": "apply-completion", "created": now,
                       "plan": plan, "report": report, "apply_job_id": apply_job_id})
    value["digest"] = digest(value)
    _completion_shape(value, now)
    _write(path, value)
    return value


def read_and_validate_completion(path, node, cohort, source_digest, context, now=None):
    """Authenticate integrity and same-pipeline binding, not original plan age."""
    return _validated_completion(_read(path), node, cohort, source_digest, context, _now(now))
