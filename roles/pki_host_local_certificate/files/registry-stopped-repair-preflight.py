"""Read-only admission for the fixed Zot 2.1.17 stopped-image repair."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


IMAGE_DIGEST = "48b0c11c8c61a07246e047f22e02aad615816683fd8d8073b2862fb7ed0a3cc0"


class RepairError(ValueError):
    """Only fixed diagnostic strings may cross the target output boundary."""


def require(condition, message):
    if not condition:
        raise RepairError(message)


def directory(path):
    info = os.lstat(path)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not info.st_mode & 0o022, "unsafe stopped registry directory")


def ancestors(path):
    require(os.path.isabs(path) and os.path.normpath(path) == path,
            "noncanonical stopped registry path")
    for parent in reversed(Path(path).parents):
        directory(parent)


def regular(path, mode, digest=None):
    ancestors(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode
                and 0 < info.st_size <= 1048576, "unsafe stopped registry file")
        data = os.read(fd, 1048577)
        after = os.fstat(fd)
        def identity(value):
            return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
                    value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        require(len(data) == info.st_size and identity(after) == identity(info)
                and identity(os.lstat(path)) == identity(info),
                "stopped registry file changed during inspection")
        if digest is not None:
            require(hashlib.sha256(data).hexdigest() == digest,
                    "stopped registry file differs from reviewed source")
        return data
    finally:
        os.close(fd)


def observe(argv):
    result = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=60)
    require(result.returncode == 0 and not result.stderr,
            "stopped registry observation failed")
    return result.stdout


def lifecycle_argv(values, action):
    return [values["helper"], action,
            "--state-root", values["state"], "--pending-root", values["pending"],
            "--versions-root", values["versions"], "--service", values["service"],
            "--target", values["target"], "--service-adapter", "zot-v1",
            "--zot-config", values["config"], "--trust-id", values["trust_id"],
            "--common-name", values["common_name"],
            "--minimum-remaining-lifetime-seconds", str(values["minimum_lifetime"]),
            *["--dns-san=" + value for value in values["dns_sans"]],
            *["--ip-san=" + value for value in values["ip_sans"]]]


def authenticate_candidate(values, helper_bytes, request_id):
    # Journal-only target-status is an observation, not candidate authentication.
    # Load only the protected, digest-checked frozen bytes and use their read-only
    # validators under the existing shared lock. Do not call target-recover --check:
    # its retained-terminal branch may archive history before checking that flag.
    helper = {"__name__": "registry_stopped_repair_frozen_lifecycle"}
    exec(compile(helper_bytes, values["helper"], "exec"), helper)
    args = helper["build_parser"]().parse_args(lifecycle_argv(values, "target-status")[1:])
    args.request_id = request_id
    state, lock = helper["common_open"](args, shared=True)
    try:
        entries = helper["state_entries"](state)
        require(not entries.intersection({"active", "rollback", "request.journal", "trust-install.journal"}),
                "repair requires initial dormant registry custody")
        trust, _ = helper["load_trust"](state, args.trust_id, args.target)
        pending, validated = helper["authenticate_target_candidate"](state, args, trust)
        require(pending["record"]["operation"] == "issue",
                "repair requires an authenticated initial issue")
        if "activation-journal" in entries:
            journal = helper["journal_record"](
                helper["read_at"](state, "activation-journal", "activation journal")[0], args)
            require(journal["request_id"] == request_id and journal["checkpoint"] == "not-activated"
                    and journal["artifact_manifest_sha256"] == validated["artifact_sha256"],
                    "repair journal does not bind the authenticated failed candidate")
            for name in ("response_sha256", "response_signature_sha256", "certificate_sha256",
                         "certificate_spki_sha256", "chain_sha256", "fullchain_sha256"):
                require(journal["target_" + name] == validated[name],
                        "repair journal does not bind the authenticated failed candidate")
    finally:
        os.close(lock)
        state.close()


def inspect(values):
    # This is an image-source correction of one released runtime, not an upgrade.
    require(re.fullmatch(r"[a-z0-9][a-z0-9.:-]*/project-zot/zot@sha256:" + IMAGE_DIGEST,
                         values["image"]) is not None, "repair requires the reviewed Zot 2.1.17 digest")
    require(values["quadlet"] == "/etc/containers/systemd/zot.container",
            "repair requires the standard Zot Quadlet")
    helper_bytes = regular(values["helper"], 0o755, values["helper_sha256"])
    regular(values["config"], 0o644, values["config_sha256"])
    for name, path in values["trust_paths"].items():
        regular(path, 0o600, values["trust_sha256"][name])
    regular(values["ca"], int(values["ca_mode"], 8), values["ca_sha256"])
    for key in ("state", "pending", "versions", "data"):
        ancestors(values[key])
        directory(values[key])
    for path in (values["cert"], values["key"],
                 os.path.join(values["state"], "active"),
                 os.path.join(values["state"], "rollback"),
                 os.path.join(values["state"], "request.journal"),
                 os.path.join(values["state"], "trust-install.journal")):
        ancestors(path)
        require(not os.path.lexists(path), "repair requires initial dormant registry custody")
    require(not os.listdir(values["data"]), "repair requires empty registry data")
    require(values["data"] == values["mount"] or values["data"].startswith(values["mount"] + "/"),
            "repair data is outside the reviewed mount")
    ancestors(values["mount"])
    directory(values["mount"])
    require(os.path.ismount(values["mount"]), "repair requires mounted registry storage")
    unit = observe(["systemctl", "show", "--all", "zot.service",
                    "--property=LoadState,ActiveState,SubState,UnitFileState"])
    lines = unit.splitlines()
    require(len(lines) == 4 and dict(line.split("=", 1) for line in lines) == {
        "LoadState": "masked", "ActiveState": "inactive", "SubState": "dead",
        "UnitFileState": "masked"}, "repair requires masked inactive Zot")
    require(json.loads(observe(["/usr/bin/podman", "ps", "--all", "--format=json"])) == [],
            "repair requires no retained containers on the dedicated registry host")
    quadlet = regular(values["quadlet"], 0o644)
    digest = hashlib.sha256(quadlet).hexdigest()
    require(digest in (values["quadlet_sha256"], values["predecessor_sha256"]),
            "repair refuses unrelated Quadlet drift")
    status = json.loads(observe(lifecycle_argv(values, "target-status")))
    require(set(status) == {"schema", "kind", "service", "target", "request_id", "status", "required_action"}
            and status["schema"] == "2"
            and status["kind"] == "platform-config-target-local-certificate-status"
            and status["service"] == values["service"] and status["target"] == values["target"]
            and re.fullmatch(r"[0-9a-f]{32}", status["request_id"]) is not None
            and status["status"] == "not-activated" and status["required_action"] in ("recover", "none"),
            "repair requires authenticated initial terminal failure")
    # Explicitly exclude a failed renewal and any extra pending candidate.
    request_id = status["request_id"]
    require(os.listdir(values["pending"]) == [request_id]
            and os.listdir(values["versions"]) == [request_id],
            "repair requires exactly the failed initial candidate")
    pending = regular(os.path.join(values["pending"], request_id, "request"), 0o600)
    fields = dict(line.split("=", 1) for line in pending.decode("ascii").splitlines())
    require(fields["operation"] == "issue" and fields["current_cert_sha256"] == "none"
            and fields["predecessor_request_id"] == "none",
            "repair cannot admit renewal or an active predecessor")
    authenticate_candidate(values, helper_bytes, request_id)
    if status["required_action"] == "none":
        custody = json.loads(observe([
            values["helper"], "zot-custody", "--state-root", values["state"],
            "--pending-root", values["pending"], "--versions-root", values["versions"],
            "--service", values["service"], "--target", values["target"], "--operation", "issue",
            "--zot-config", values["config"], "--managed-cert", values["cert"],
            "--managed-key", values["key"], "--managed-config-sha256", values["config_sha256"],
        ]))
        require(custody["custody"] == "dormant" and custody["request_id"] == "none",
                "repair requires authenticated dormant custody")
    return {"request_id": request_id, "recover": status["required_action"] == "recover",
            "quadlet_change": digest != values["quadlet_sha256"]}


if __name__ == "__main__":
    try:
        print(json.dumps(inspect(json.loads(sys.argv[1]))))
    except RepairError as exc:
        sys.exit(f"Registry stopped repair: {exc}")
    except (ValueError, OSError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired):
        sys.exit("Registry stopped repair: prerequisite observation rejected")
