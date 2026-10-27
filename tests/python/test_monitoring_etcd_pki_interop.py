"""One opt-in native cross-repository flow; use the dedicated isolated runner."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import stat
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


OPT_IN = os.environ.get("PLATFORM_PKI_ETCD_INTEROP") == "1"
pytestmark = [
    pytest.mark.pki,
    pytest.mark.skipif(not OPT_IN, reason="use tests/integration/test-monitoring-etcd-pki-interop.sh"),
]

if OPT_IN:
    TOOLS_SOURCE = Path(os.environ["PLATFORM_TOOLS_TEST_SOURCE"])
    assert TOOLS_SOURCE.is_absolute() and TOOLS_SOURCE.is_dir() and not TOOLS_SOURCE.is_symlink()
    sys.path.insert(0, str(TOOLS_SOURCE))
    # Reuse the real signer seed, authenticated private copy and subprocess
    # supervisor. Import fixtures only; no tools test functions are collected.
    pytest_plugins = ("tests.conftest", "tests.pki.conftest")
    from tests.harness import run_process
    from tests.pki.conftest import _isolated_environment
    from tests.pki.support import BIN, assert_result, digest, write_private
    from tests.pki.test_certificate_export import EXPECTED_FILES, run as certificate_export
    from tests.pki.test_csr_signing import csr_workspace
    from tests.pki.test_etcd_profile import DAYS, INVENTORY, _csr_workspace_seed
    from tests.pki.test_offline_csr import approve


HELPER = "platform-monitoring-etcd-pki"
MODULE = "platform_pki_certificate.py"
TRANSFER_UID = 10001
REQUEST_FILES = {"tls.csr", "request", "request.sig"}


def source_manifest():
    paths = [TOOLS_SOURCE / "VERSION", TOOLS_SOURCE / "scripts/build-platform-pki-zipapp.py"]
    for root in (TOOLS_SOURCE / "src/platform_pki", TOOLS_SOURCE / "templates/pki"):
        paths.extend(path for path in root.rglob("*") if path.is_file() and "__pycache__" not in path.parts)
    return {str(path.relative_to(TOOLS_SOURCE)): digest(path) for path in sorted(paths)}


@pytest.fixture(scope="session", autouse=True)
def verified_tools(tmp_path_factory):
    # Autouse session verification precedes the session signer seed. A stale
    # committed zipapp fails before any CA state or target request is created.
    assert os.geteuid() == os.getegid() == 0, "the isolated lane needs namespace root"
    assert Path("/workspace").resolve() == Path(__file__).resolve().parents[2]
    for path in (Path("/workspace"), TOOLS_SOURCE):
        assert os.statvfs(path).f_flag & os.ST_RDONLY, f"source must be mounted read-only: {path}"
    mounts = [line.split() for line in Path("/proc/mounts").read_text().splitlines()]
    assert any(fields[1:3] == ["/tmp", "tmpfs"] for fields in mounts)
    assert {path.name for path in Path("/sys/class/net").iterdir()} == {"lo"}
    assert not {"SSH_AUTH_SOCK", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} & os.environ.keys()
    environment = _isolated_environment(tmp_path_factory.mktemp("etcd-artifact-verification"))
    manifest = source_manifest()
    artifact_sha = digest(BIN / "platform-pki")
    result = run_process([
        sys.executable, TOOLS_SOURCE / "scripts/build-platform-pki-zipapp.py",
        "--verify", "--output", BIN / "platform-pki",
    ], env=environment, timeout=30)
    assert_result(result, 0, stdout="", stderr="")
    version = run_process([BIN / "platform-pki", "--version"], env=environment, timeout=10)
    assert_result(version, 0)
    assert (TOOLS_SOURCE / "VERSION").read_text().strip() in version.stdout

    def revision(path):
        result = run_process(["git", "-c", f"safe.directory={path}", "-C", path, "rev-parse", "HEAD"], env=environment)
        assert_result(result, 0)
        changed = run_process(["git", "-c", f"safe.directory={path}", "-C", path, "diff", "--quiet", "HEAD", "--"], env=environment)
        assert changed.status in (0, 1)
        return {"head": result.stdout.strip(), "tracked_worktree_dirty": changed.status == 1}

    evidence = {
        "image": os.environ["PLATFORM_PKI_INTEROP_TEST_IMAGE"],
        "tools_source": revision(TOOLS_SOURCE), "config_source": revision(Path("/workspace")),
        "tools_version": version.stdout.strip(), "tools_artifact_sha256": artifact_sha,
        "tools_source_manifest_sha256": hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest(),
        "tools_artifact_matches_source": True,
        "target_helpers_sha256": {name: digest(Path("/workspace/roles/pki_host_local_certificate/files") / name)
                                  for name in (HELPER, MODULE)},
        "transfer_uid": TRANSFER_UID, "uid_map": Path("/proc/self/uid_map").read_text().split(),
    }
    print("INTEROP INPUTS " + json.dumps(evidence, sort_keys=True))
    yield evidence
    assert source_manifest() == manifest
    assert digest(BIN / "platform-pki") == artifact_sha


def snapshot(root):
    """Compare bytes, inode, ownership, permissions and mutation timestamps."""
    result = {}
    for path in [root, *sorted(root.rglob("*"))]:
        metadata = path.lstat()
        assert stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)
        result[str(path.relative_to(root))] = (
            metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_gid,
            metadata.st_mode, metadata.st_nlink, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns,
            digest(path) if stat.S_ISREG(metadata.st_mode) else None,
        )
    return result


def assert_tree(path, names, uid=0):
    assert {entry.name for entry in path.iterdir()} == names
    assert stat.S_IMODE(path.stat().st_mode) == 0o700 and path.stat().st_uid == uid
    if uid == 0:
        assert path.stat().st_gid == 0
    for entry in path.iterdir():
        metadata = entry.lstat()
        assert stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
        assert stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_uid == uid
        if uid == 0:
            assert metadata.st_gid == 0


def report(result):
    assert_result(result, 0)
    assert "PRIVATE KEY" not in result.stdout + result.stderr
    return json.loads(result.stdout)


def test_target_request_offline_signer_and_immutable_install(csr_workspace, repo_root, tmp_path_factory, verified_tools):
    workspace = csr_workspace
    # The tools etcd seed supplies a real 3000-day intermediate. Its default
    # 1825-day intermediate is deliberately insufficient for this policy.
    write_private(workspace.pki / "inventory/services.yml", INVENTORY.replace(
        "rollback_hold_seconds: 3600", "rollback_hold_seconds: 2592000",
    ))
    helpers = repo_root / "roles/pki_host_local_certificate/files"
    with tempfile.TemporaryDirectory(prefix="monitoring-etcd-native-", dir="/tmp") as temporary:
        root = Path(temporary)
        root.chmod(0o711)  # Only this synthetic scratch ancestor permits transfer traversal.
        target_root = root / "target"
        target_root.mkdir(mode=0o700)
        installed_helpers = target_root / "libexec"
        installed_helpers.mkdir(mode=0o700)
        for name, mode in ((HELPER, 0o755), (MODULE, 0o644)):
            destination = installed_helpers / name
            destination.write_bytes((helpers / name).read_bytes())
            destination.chmod(mode)
            assert digest(destination) == verified_tools["target_helpers_sha256"][name]
        state = target_root / "state"
        trust = state / "trust/reviewed-v1"
        trust.mkdir(mode=0o700, parents=True)
        state.chmod(0o700)
        (state / "trust").chmod(0o700)
        write_private(state / "lock", "")
        for source in (workspace.pki / "inventory/csr-trust").iterdir():
            write_private(trust / source.name, source.read_text())
        requester_key = target_root / "requester-key"
        write_private(requester_key, workspace.requester_key.read_text())
        validation_ca = target_root / "validation-ca.crt"
        validation_ca.write_bytes((workspace.pki / "authorities/intermediates/g1-i1/certs/ca-chain.crt").read_bytes())
        validation_ca.chmod(0o644)
        pending_root, versions = target_root / "tls-pending", target_root / "tls-versions"
        exchange = root / "exchange"
        for path in (exchange, exchange / "external", exchange / "external/requests", exchange / "external/responses"):
            path.mkdir(mode=0o755)
            path.chmod(0o755)
        transfer = root / "transfer"
        transfer.mkdir(mode=0o700)
        os.chown(transfer, TRANSFER_UID, TRANSFER_UID)
        environment = {**workspace.env, "PYTHONDONTWRITEBYTECODE": "1"}

        def target(command, *, check=False):
            result = workspace.runner([
                installed_helpers / HELPER, command, "--state-root", state,
                "--pending-root", pending_root, "--versions-root", versions,
                "--service", "external", "--target", "host-01", "--trust-id", "reviewed-v1",
                "--inventory-sha256", digest(workspace.pki / "inventory/services.yml"),
                "--common-name", "external.example.internal", "--dns-san", "external.example.internal",
                "--dns-san", "external", "--ip-san", "192.0.2.50", "--validity-days", str(DAYS),
                "--minimum-remaining-lifetime-seconds", "3600", "--validation-ca", validation_ca,
                "--validation-ca-sha256", digest(validation_ca), "--exchange-root", exchange,
                "--owner-uid", str(TRANSFER_UID), "--request-signing-key", requester_key,
                "--request-ttl-seconds", "3600", "--response-principal", "offline-response",
                *(["--check"] if check else []),
            ], env=environment, timeout=30)
            value = report(result)
            assert value["schema"] == 1 and type(value["changed"]) is bool
            return value

        def transfer_files(source, destination, names, *, create):
            # Real distinct-UID reads/writes, with no helper mutation or owner
            # translation. The source contains only the public protocol payloads.
            script = """
import json, os, sys
from pathlib import Path
assert os.geteuid() == os.getegid() == int(sys.argv[1]) > 0
os.umask(0o077)
source, destination = Path(sys.argv[2]), Path(sys.argv[3])
names = json.loads(sys.argv[4])
assert {p.name for p in source.iterdir()} == set(names)
if sys.argv[5] == 'create':
    destination.mkdir(mode=0o700)
for name in names:
    data = (source / name).read_bytes()
    assert b'PRIVATE KEY' not in data
    with (destination / name).open('xb') as output:
        output.write(data)
"""
            assert_result(workspace.runner([
                "setpriv", f"--reuid={TRANSFER_UID}", f"--regid={TRANSFER_UID}", "--clear-groups",
                sys.executable, "-I", "-c", script, str(TRANSFER_UID), source, destination,
                json.dumps(sorted(names)), "create" if create else "existing",
            ], env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C"}, timeout=30), 0)
            assert_tree(destination, names, TRANSFER_UID)

        before = snapshot(target_root), snapshot(exchange)
        fresh = target("request", check=True)
        assert fresh["status"] == "would-create" and not fresh["changed"]
        assert not pending_root.exists() and not versions.exists()
        assert (snapshot(target_root), snapshot(exchange)) == before
        created = target("request")
        assert created["status"] == "request-pending" and created["changed"]
        request_id = created["request_id"]
        pending = pending_root / request_id
        exported_request = exchange / "external/requests" / request_id
        response_input = exchange / "external/responses" / request_id
        assert_tree(pending, REQUEST_FILES | {"tls.key"})
        assert_tree(exported_request, REQUEST_FILES, TRANSFER_UID)
        assert_tree(response_input, set(), TRANSFER_UID)
        for name in REQUEST_FILES:
            assert (exported_request / name).read_bytes() == (pending / name).read_bytes()
        request = dict(line.split("=", 1) for line in (pending / "request").read_text().splitlines())
        assert request["profile"] == "etcd-node-p384-sha384-v1"
        assert request["operation"] == "issue"
        assert request["current_cert_sha256"] == request["predecessor_request_id"] == "none"
        key = serialization.load_pem_private_key((pending / "tls.key").read_bytes(), password=None)
        assert isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP384R1)
        key_digest = digest(pending / "tls.key")
        assert key_digest != digest(workspace.host_key)
        target_before_signing = snapshot(target_root), snapshot(exchange)
        assert target("request", check=True) == {**created, "changed": False}
        request_input = transfer / "request"
        transfer_files(exported_request, request_input, REQUEST_FILES, create=True)

        approved = workspace.namespace.parent / "target-approved"
        approval = approve(workspace, request_input, approved, request_id=request_id)
        assert report(approval)["status"] == "created"
        assert_tree(approved, REQUEST_FILES | {"approval", "approval.sig"})
        signed = workspace.runner([
            BIN / "platform-pki", "offline-csr", "sign", "external", "--operation", "issue",
            "--request-id", request_id, "--input-dir", approved,
            "--response-key", workspace.response_key, "--intermediate-pass-file", workspace.intermediate_pass,
            "--namespace", workspace.namespace, "--yes",
        ], env=workspace.env, timeout=120)
        assert report(signed)["status"] == "signed"
        for output in (approval.stderr, signed.stderr):
            assert "etcd-node-p384-sha384-v1" in output and "2192" in output
            assert "serverAuth,clientAuth" in output and "external.example.internal" in output
        assert_result(certificate_export(workspace, "publish", "external", "--request-id", request_id), 0)
        artifact = workspace.pki / f"export/certificates/v1/artifacts/external/{request_id}"
        assert_tree(artifact, EXPECTED_FILES)
        assert_result(certificate_export(
            workspace, "resolve", "external", "--request-id", request_id,
            "--manifest-sha256", digest(artifact / "artifact"),
        ), 0, stdout=f"{artifact}\n", stderr="")
        assert (artifact / "ca-chain.crt").read_bytes() == validation_ca.read_bytes()
        assert (snapshot(target_root), snapshot(exchange)) == target_before_signing

        outbound = transfer / "response"
        outbound.mkdir(mode=0o700)
        os.chown(outbound, TRANSFER_UID, TRANSFER_UID)
        for name in EXPECTED_FILES:
            destination = outbound / name
            destination.write_bytes((artifact / name).read_bytes())
            destination.chmod(0o600)
            os.chown(destination, TRANSFER_UID, TRANSFER_UID)
        transfer_files(outbound, response_input, EXPECTED_FILES, create=False)
        before = snapshot(target_root), snapshot(exchange), snapshot(workspace.pki)
        ready = target("install", check=True)
        assert ready["status"] == "response-ready" and not ready["changed"] and ready["version_path"] is None
        assert target("status") == ready
        assert (snapshot(target_root), snapshot(exchange), snapshot(workspace.pki)) == before
        pending_before, response_before = snapshot(pending), snapshot(exchange)
        installed = target("install")
        version = versions / request_id
        assert installed["status"] == "installed" and installed["changed"]
        assert installed["version_path"] == str(version)
        assert_tree(version, EXPECTED_FILES | {"tls.key", "tls.csr"})
        for name in EXPECTED_FILES:
            assert (version / name).read_bytes() == (artifact / name).read_bytes()
        assert (version / "tls.csr").read_bytes() == (pending / "tls.csr").read_bytes()
        assert digest(version / "tls.key") == key_digest
        assert snapshot(pending) == pending_before and snapshot(exchange) == response_before
        after = snapshot(target_root), snapshot(exchange), snapshot(workspace.pki)
        for command, check in (("install", False), ("install", True), ("status", False)):
            assert target(command, check=check) == {**installed, "changed": False}
            assert (snapshot(target_root), snapshot(exchange), snapshot(workspace.pki)) == after

        leaf = x509.load_pem_x509_certificate((version / "tls.crt").read_bytes())
        assert leaf.not_valid_after_utc - leaf.not_valid_before_utc == timedelta(days=2192)
        assert isinstance(leaf.public_key(), ec.EllipticCurvePublicKey)
        assert isinstance(leaf.public_key().curve, ec.SECP384R1)
        assert leaf.public_key().public_numbers() == key.public_key().public_numbers()
        assert isinstance(leaf.signature_hash_algorithm, hashes.SHA384)
        assert leaf.subject == x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "external.example.internal")])
        assert len(leaf.extensions) == 6
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        assert not eku.critical and tuple(eku.value) == (ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH)
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        assert not san.critical and tuple(san.value) == (
            x509.DNSName("external.example.internal"), x509.DNSName("external"),
            x509.IPAddress(ipaddress.ip_address("192.0.2.50")),
        )
        for purpose in ("sslserver", "sslclient"):
            assert_result(workspace.runner([
                "openssl", "verify", "-purpose", purpose, "-CAfile", validation_ca, version / "tls.crt",
            ], env=workspace.env, timeout=30), 0)
        assert {path.name for path in state.iterdir()} == {"lock", "trust"}
        assert {path.name for path in pending_root.iterdir()} == {request_id}
        assert {path.name for path in versions.iterdir()} == {request_id}
        assert not any(path.is_symlink() for path in target_root.rglob("*"))
        for directory in (exported_request, request_input, approved, artifact, outbound, response_input):
            assert all(b"PRIVATE KEY" not in path.read_bytes() for path in directory.iterdir())
        # Across target, exchange, signer, seed and subprocess scratch, only these
        # two target-local files contain this generated leaf key. Never print it.
        key_locations = {path for parent in (root, tmp_path_factory.getbasetemp())
                         for path in parent.rglob("*") if path.is_file() and digest(path) == key_digest}
        assert key_locations == {pending / "tls.key", version / "tls.key"}
        print("INTEROP RESULT " + json.dumps({
            "request_id": request_id, "status": "installed", "days": 2192,
            "eku": ["serverAuth", "clientAuth"], "transfer_uid": TRANSFER_UID,
            "target_key_files": 2, "install_check_unchanged": True,
            "real_install_replay_unchanged": True, "status_unchanged": True,
        }, sort_keys=True))
