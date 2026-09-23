from __future__ import annotations

import ast
import fcntl
import json
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from test_pki_host_local_lifecycle_helper import (
    LifecycleCase, REQUEST_ID, TARGET, digest, lifecycle_case,
    ca_usage, private_dir, private_file, record, tree_snapshot,
)


pytestmark = pytest.mark.pki
ROLE = "roles/pki_host_local_certificate"
HELPER = "platform-openbao-certificate"
MODULE = "platform_pki_certificate.py"
SERVICE = "openbao-test"


def load_module(path: Path) -> ModuleType:
    module = ModuleType("platform_pki_certificate")
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


def resign(case: LifecycleCase, *, request_changes=None, response_changes=None):
    core = load_module(case.helper.with_name(MODULE))
    request_path = case.pending / "request"
    request = core.parse_record(request_path.read_bytes(), core.REQUEST_V2_FIELDS, "request")
    request.update(request_changes or {})
    request_path.write_bytes(record(core.REQUEST_V2_FIELDS, request))
    signature = case.pending / "request.sig"
    signature.unlink()
    case.runner.run([
        "ssh-keygen", "-Y", "sign", "-f", case.signing_key,
        "-n", core.REQUEST_NAMESPACE_V2, request_path,
    ]).assert_success()
    signature.chmod(0o600)
    source = case.root / "response-source"
    response = core.parse_record((source / "response").read_bytes(), core.RESPONSE_V2_FIELDS, "response")
    response.update({key: request[key] for key in (
        "service", "target", "nonce", "operation", "inventory_sha256", "current_cert_sha256", "predecessor_request_id",
    )})
    response.update(request_sha256=digest(request_path), request_signature_sha256=digest(signature))
    response.update(response_changes or {})
    (source / "response").write_bytes(record(core.RESPONSE_V2_FIELDS, response))
    (source / "response.sig").unlink()
    case.runner.run([
        "ssh-keygen", "-Y", "sign", "-f", case.signing_key,
        "-n", core.RESPONSE_NAMESPACE_V2, source / "response",
    ]).assert_success()
    (source / "response.sig").chmod(0o600)
    artifact = core.parse_record((source / "artifact").read_bytes(), core.ARTIFACT_FIELDS, "artifact")
    artifact.update({key: response[key] for key in artifact if key in response})
    artifact.update(source_response_sha256=digest(source / "response"), source_response_signature_sha256=digest(source / "response.sig"))
    (source / "artifact").write_bytes(record(core.ARTIFACT_FIELDS, artifact))


@dataclass
class OpenBaoCase:
    legacy: LifecycleCase
    ingress: Path

    def args(self, command="status"):
        case = self.legacy
        return [
            command, "--state-root", case.state, "--pending-root", case.pending_root,
            "--versions-root", case.versions_root, "--service", SERVICE, "--target", TARGET,
            "--trust-id", "reviewed-v1", "--inventory-sha256", "b" * 64,
            "--common-name", "registry.test", "--dns-san", "registry.test", "--dns-san", TARGET,
            "--ip-san", "192.0.2.61", "--minimum-remaining-lifetime-seconds", "3600",
            "--validation-ca", case.reviewed_ca, "--validation-ca-sha256", digest(case.reviewed_ca),
        ]

    def run(self, command="status", *, setup="", args=None):
        # The existing unshare -Ur fixture maps only GID 0. Real file I/O and
        # exact production code run in that namespace with only the numeric
        # service group mapped to 0. Native CLI tests below use unmodified 1000.
        script = """
import os, sys, time
from pathlib import Path
sys.argv = sys.argv[1:]
namespace = {'__name__': 'openbao_test', '__file__': sys.argv[0]}
exec(compile(Path(sys.argv[0]).read_bytes(), sys.argv[0], 'exec'), namespace)
assert namespace['OPENBAO_GID'] == 1000
namespace['OPENBAO_GID'] = 0
core = namespace['certificate']
original_run = core.run
def signature_only(arguments, *args, **kwargs):
    assert tuple(arguments[:3]) == ('ssh-keygen', '-Y', 'verify'), arguments
    return original_run(arguments, *args, **kwargs)
core.run = signature_only
""" + setup + "\nraise SystemExit(namespace['main']())\n"
        return self.legacy.runner.run([
            sys.executable, "-c", script, self.legacy.helper, *(args or self.args(command)),
        ], timeout=15)

    def refill(self):
        if not self.ingress.exists():
            private_dir(self.ingress)
        for source in (self.legacy.root / "response-source").iterdir():
            private_file(self.ingress / source.name, source.read_bytes())

    def result(self, command="status", **kwargs):
        result = self.run(command, **kwargs)
        result.assert_success()
        assert not result.stderr
        return json.loads(result.stdout)


@pytest.fixture
def openbao_case(lifecycle_case: LifecycleCase, repo_root: Path):
    case = lifecycle_case
    installed = private_dir(case.root / "libexec")
    for name, mode in ((HELPER, 0o755), (MODULE, 0o644)):
        private_file(installed / name, (repo_root / ROLE / "files" / name).read_bytes(), mode)
    case.helper = installed / HELPER
    case.reviewed_ca.chmod(0o644)
    case.versions_root.chmod(0o750)
    resign(case, request_changes={"service": SERVICE})
    result = OpenBaoCase(case, case.versions_root / f".ingress-{REQUEST_ID}")
    result.refill()
    return result


@pytest.fixture
def cross_filesystem_case(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    shared_memory = Path("/dev/shm")
    try:
        shm_device = shared_memory.stat().st_dev
    except FileNotFoundError:
        pytest.skip("native cross-filesystem fixture requires /dev/shm")
    if shm_device == case.versions_root.stat().st_dev:
        pytest.skip("/dev/shm and the versions fixture have the same actual st_dev")
    try:
        temporary = tempfile.TemporaryDirectory(prefix="openbao-pending-", dir=shared_memory)
    except PermissionError:
        pytest.skip("native cross-filesystem fixture requires writable /dev/shm")
    with temporary as directory:
        pending_root = Path(directory) / "tls-pending"
        shutil.copytree(case.pending_root, pending_root)
        case.pending_root = pending_root
        case.pending = pending_root / REQUEST_ID
        assert case.pending_root.stat().st_dev != case.versions_root.stat().st_dev
        print(
            f"Native filesystem devices: pending={case.pending_root.stat().st_dev} "
            f"versions={case.versions_root.stat().st_dev}"
        )
        yield openbao_case


def test_cross_filesystem_install_status_and_replay(cross_filesystem_case: OpenBaoCase):
    case = cross_filesystem_case.legacy
    core = load_module(case.helper.with_name(MODULE))
    pending_before = tree_snapshot(case.pending_root)
    source_identities = {
        name: core.file_identity((case.pending / name).stat())
        for name in ("tls.key", "tls.csr")
    }
    ca_before = case.reviewed_ca.read_bytes()
    assert case.reviewed_ca.parent.stat().st_mode & 0o777 == 0o700
    assert cross_filesystem_case.result()["status"] == "response-ready"
    # Observe the actual renameat2 call, without substituting filesystem
    # identities or the publication primitive: both names use one parent fd.
    setup = """
original_rename = core.rename_noreplace
def same_parent_publication(parent, source, destination):
    assert '/' not in source and '/' not in destination
    assert source.startswith('.stage-')
    staged = os.stat(source, dir_fd=parent.fd, follow_symlinks=False)
    assert staged.st_dev == os.fstat(parent.fd).st_dev
    original_rename(parent, source, destination)
    published = os.stat(destination, dir_fd=parent.fd, follow_symlinks=False)
    assert (published.st_dev, published.st_ino) == (staged.st_dev, staged.st_ino)
core.rename_noreplace = same_parent_publication
"""
    installed = cross_filesystem_case.result("install", setup=setup)
    assert installed["status"] == "installed"
    assert installed["validation_ca_sha256"] == digest(ca_before)
    version = case.versions_root / REQUEST_ID
    assert version.stat().st_dev == case.versions_root.stat().st_dev
    assert version.stat().st_dev != case.pending.stat().st_dev
    assert (version / "ca-chain.crt").read_bytes() == ca_before
    for name in ("tls.key", "tls.csr"):
        assert (version / name).read_bytes() == (case.pending / name).read_bytes()
    version_before = tree_snapshot(version)
    assert cross_filesystem_case.result() == installed
    assert cross_filesystem_case.result("install") == installed
    cross_filesystem_case.refill()
    assert cross_filesystem_case.result()["ingress"] == "complete"
    assert cross_filesystem_case.result("install") == installed
    assert not cross_filesystem_case.ingress.exists()
    assert tree_snapshot(version) == version_before
    assert tree_snapshot(case.pending_root) == pending_before
    assert {name: core.file_identity((case.pending / name).stat()) for name in source_identities} == source_identities
    assert case.reviewed_ca.read_bytes() == ca_before


def test_cross_filesystem_publication_rechecks_pending(cross_filesystem_case: OpenBaoCase):
    case = cross_filesystem_case.legacy
    setup = """
original_write = core.write_new_at
def change_pending(directory, name, *args, **kwargs):
    original_write(directory, name, *args, **kwargs)
    if name == 'artifact':
        Path(""" + repr(str(case.pending / "request")) + """).write_bytes(b'changed after authentication\\n')
core.write_new_at = change_pending
"""
    result = cross_filesystem_case.run("install", setup=setup)
    result.assert_failure()
    assert "inputs changed during authentication" in result.stderr
    assert not (case.versions_root / REQUEST_ID).exists()
    assert list(case.versions_root.glob(".stage-*"))
    assert cross_filesystem_case.ingress.exists()


def test_openbao_module_is_independent_and_legacy_pin_is_unchanged(repo_root: Path):
    directory = repo_root / ROLE / "files"
    assert digest(directory / "platform-pki-host-local-lifecycle") == "b8b3cf8567c7c07dc56a758300f7e964549d6f1551ec0654faee84223dce1ad6"
    core = load_module(directory / MODULE)
    assert core.validate_sans("bao.test", ["bao.test"], []) == ("bao.test", ("bao.test",), ())
    namespace = {"__name__": "test", "__pki_certificate_module__": core}
    exec(compile((directory / HELPER).read_bytes(), HELPER, "exec"), namespace)
    assert namespace["certificate"] is core
    assert set(namespace["build_parser"]()._subparsers._group_actions[0].choices) == {"install", "status"}
    for path in (directory / HELPER, directory / MODULE):
        tree = ast.parse(path.read_text())
        assert not any(isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            alias.name in {"socket", "ssl", "http.client", "importlib"} for alias in node.names
        ) for node in ast.walk(tree))
        assert "platform-pki-host-local-lifecycle" not in path.read_text()


def test_install_status_and_exact_replay_are_file_only(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    before = tree_snapshot(case.root)
    ready = openbao_case.result()
    assert ready["status"] == "response-ready"
    assert ready["request_id"] == REQUEST_ID
    assert tree_snapshot(case.root) == before
    result = openbao_case.result("install")
    assert result["status"] == "installed"
    assert result["ingress"] == "absent"
    assert result["certificate_sha256"] == case.certificate_sha256
    assert result["inventory_sha256"] == "b" * 64
    assert result["validation_ca_sha256"] == digest(case.reviewed_ca)
    version = case.versions_root / REQUEST_ID
    assert result["version_path"] == str(version)
    assert set(item.name for item in version.iterdir()) == set(load_module(case.helper.with_name(MODULE)).VERSION_NAMES)
    for name in ("tls.key", "tls.csr"):
        assert (version / name).read_bytes() == (case.pending / name).read_bytes()
    assert version.stat().st_mode & 0o777 == 0o750
    assert (version / "tls.key").stat().st_mode & 0o777 == 0o640
    assert (version / "tls.crt").stat().st_mode & 0o777 == 0o644
    assert (version / "request").exists() is False
    assert not case.service_log.exists()
    assert set(p.name for p in case.state.iterdir()) == {"lock", "trust"}
    after = tree_snapshot(case.root)
    assert openbao_case.result() == result
    assert openbao_case.result("install") == result
    assert tree_snapshot(case.root) == after
    assert set(result) == {
        "schema", "status", "service", "target", "request_id", "inventory_sha256", "trust_id", "trust_sha256",
        "validation_ca_sha256", "request_expired", "ingress", "version_path", "artifact_sha256", "certificate_sha256",
        "certificate_spki_sha256", "chain_sha256", "fullchain_sha256", "not_after_epoch",
    }


def test_expiry_blocks_only_first_publication_and_replay_authenticates(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    core = load_module(case.helper.with_name(MODULE))
    expires = int(core.parse_record((case.pending / "request").read_bytes(), core.REQUEST_V2_FIELDS, "request")["expires_epoch"])
    clock = f"time.time = lambda: {expires + 1}\n"
    before = tree_snapshot(case.root)
    openbao_case.run("install", setup=clock).assert_failure()
    assert openbao_case.result(setup=clock)["status"] == "request-expired"
    assert tree_snapshot(case.root) == before
    openbao_case.result("install")
    openbao_case.refill()
    before = tree_snapshot(case.root)
    status = openbao_case.result(setup=clock)
    assert status["status"] == "installed" and status["request_expired"] is True
    assert status["ingress"] == "complete"
    assert tree_snapshot(case.root) == before
    replay = openbao_case.result("install", setup=clock)
    assert replay["status"] == "installed" and replay["ingress"] == "absent"


@pytest.mark.parametrize("binding", ["inventory", "ca-digest", "ca-bytes", "sans", "minimum", "response-signature", "request-signature", "profile", "renew", "predecessor", "response-principal"])
def test_current_bindings_reject_before_publication(openbao_case: OpenBaoCase, binding: str):
    case = openbao_case.legacy
    args = openbao_case.args("install")
    if binding == "inventory":
        args[args.index("--inventory-sha256") + 1] = "a" * 64
    elif binding == "ca-digest":
        args[args.index("--validation-ca-sha256") + 1] = "a" * 64
    elif binding == "ca-bytes":
        # The reversed real chain has a valid digest but is not the selected
        # intermediate/root contract. A self-signed alternate chain is below.
        data = case.reviewed_ca.read_bytes()
        blocks = data.split(b"-----END CERTIFICATE-----\n")
        case.reviewed_ca.write_bytes(blocks[1] + b"-----END CERTIFICATE-----\n" + blocks[0] + b"-----END CERTIFICATE-----\n")
        args[args.index("--validation-ca-sha256") + 1] = digest(case.reviewed_ca)
    elif binding == "sans":
        args[args.index("--dns-san") + 1] = "foreign.test"
    elif binding == "minimum":
        args[args.index("--minimum-remaining-lifetime-seconds") + 1] = "999999999"
    elif binding == "response-signature":
        (openbao_case.ingress / "response.sig").write_bytes(b"bad signature\n")
    elif binding == "request-signature":
        (case.pending / "request.sig").write_bytes(b"bad signature\n")
    else:
        changes = {
            "profile": {"profile": "client-p384-sha384-v1"},
            "renew": {"operation": "renew"},
            "predecessor": {"predecessor_request_id": "f" * 32},
            "response-principal": {"response_principal": "foreign"},
        }[binding]
        resign(case, request_changes=changes)
        openbao_case.refill()
    before = tree_snapshot(case.root)
    result = openbao_case.run(args=args)
    result.assert_failure()
    assert not result.stdout
    assert tree_snapshot(case.root) == before
    assert not (case.versions_root / REQUEST_ID).exists()


@pytest.mark.parametrize("defect", ["legacy", "stage", "foreign-version", "two-pending", "key-drift", "partial-version", "partial-ingress", "conflicting-ingress", "trust-drift", "inventory-drift", "ca-digest", "key-mode", "cert-symlink", "artifact-hardlink", "pending-mode", "fifo", "trust-extra"])
def test_published_drift_is_retained_on_status_and_install(openbao_case: OpenBaoCase, defect: str):
    case = openbao_case.legacy
    openbao_case.result("install")
    version = case.versions_root / REQUEST_ID
    args = openbao_case.args()
    if defect == "legacy":
        private_file(case.state / "active", b"legacy\n")
    elif defect == "stage":
        private_dir(case.versions_root / ".stage-unknown")
    elif defect == "foreign-version":
        private_dir(case.versions_root / ("f" * 32))
    elif defect == "two-pending":
        private_dir(case.pending_root / ("f" * 32))
    elif defect == "key-drift":
        (version / "tls.key").write_bytes(b"foreign key\n")
    elif defect == "partial-version":
        (version / "artifact").unlink()
    elif defect in {"partial-ingress", "conflicting-ingress"}:
        openbao_case.refill()
        if defect == "partial-ingress":
            (openbao_case.ingress / "artifact").unlink()
        else:
            (openbao_case.ingress / "artifact").write_bytes(b"conflicting\n")
    elif defect == "trust-drift":
        (case.state / "trust/reviewed-v1/responses.allowed_signers").write_bytes(b"foreign ssh-ed25519 AAAA\n")
    elif defect == "inventory-drift":
        args[args.index("--inventory-sha256") + 1] = "a" * 64
    elif defect == "ca-digest":
        args[args.index("--validation-ca-sha256") + 1] = "a" * 64
    elif defect == "key-mode":
        (version / "tls.key").chmod(0o644)
    elif defect == "cert-symlink":
        (version / "tls.crt").unlink()
        (version / "tls.crt").symlink_to(case.root / "response-source/tls.crt")
    elif defect == "artifact-hardlink":
        os.link(version / "artifact", case.root / "linked-artifact")
    elif defect == "pending-mode":
        (case.pending / "tls.key").chmod(0o640)
    elif defect == "fifo":
        (version / "tls.key").unlink()
        os.mkfifo(version / "tls.key", 0o640)
    elif defect == "trust-extra":
        private_file(case.state / "trust/reviewed-v1/foreign", b"foreign\n")
    before = tree_snapshot(case.root)
    for command in ("status", "install"):
        args[0] = command
        openbao_case.run(args=args).assert_failure()
        assert tree_snapshot(case.root) == before


@pytest.mark.parametrize("point", ["write", "before-rename", "after-rename"])
def test_atomic_publication_and_interrupted_replay(openbao_case: OpenBaoCase, point: str):
    case = openbao_case.legacy
    if point == "write":
        setup = """
original_write = core.write_new_at
def fail_write(directory, name, *args, **kwargs):
    original_write(directory, name, *args, **kwargs)
    if name == 'tls.crt':
        core.fail('injected write failure')
core.write_new_at = fail_write
"""
    else:
        setup = """
original_rename = core.rename_noreplace
def fail_rename(*args):
""" + ("    original_rename(*args)\n" if point == "after-rename" else "") + "    core.fail('injected publication failure')\ncore.rename_noreplace = fail_rename\n"
    failed = openbao_case.run("install", setup=setup)
    failed.assert_failure()
    assert "injected" in failed.stderr
    assert openbao_case.ingress.exists()
    if point == "after-rename":
        assert (case.versions_root / REQUEST_ID).is_dir()
        assert openbao_case.result()["status"] == "installed"
        assert openbao_case.result("install")["ingress"] == "absent"
    else:
        assert not (case.versions_root / REQUEST_ID).exists()
        assert list(case.versions_root.glob(".stage-*"))
        before = tree_snapshot(case.root)
        openbao_case.run("install").assert_failure()
        assert tree_snapshot(case.root) == before


@pytest.mark.parametrize("input_name", ["ca", "pending", "trust", "ingress", "expiry"])
def test_publication_rechecks_inputs_after_staging(openbao_case: OpenBaoCase, input_name: str):
    case = openbao_case.legacy
    paths = {
        "ca": case.reviewed_ca, "pending": case.pending / "request",
        "trust": case.state / "trust/reviewed-v1/policy", "ingress": openbao_case.ingress / "artifact",
    }
    if input_name == "expiry":
        change = "time.time = lambda: 9999999999"
    else:
        change = f"Path({str(paths[input_name])!r}).write_bytes(b'drift\\n')"
    setup = """
original_write = core.write_new_at
def mutate(directory, name, *args, **kwargs):
    original_write(directory, name, *args, **kwargs)
    if name == 'artifact':
        """ + change + "\ncore.write_new_at = mutate\n"
    failed = openbao_case.run("install", setup=setup)
    failed.assert_failure()
    assert not (case.versions_root / REQUEST_ID).exists()
    assert list(case.versions_root.glob(".stage-*"))


def test_partial_ingress_status_is_read_only_and_not_installable(openbao_case: OpenBaoCase):
    (openbao_case.ingress / "artifact").unlink()
    before = tree_snapshot(openbao_case.legacy.root)
    assert openbao_case.result()["status"] == "response-partial"
    openbao_case.run("install").assert_failure()
    assert tree_snapshot(openbao_case.legacy.root) == before


@pytest.mark.parametrize("expired", [False, True])
def test_current_ca_requires_valid_chain_and_exact_response_bytes(openbao_case: OpenBaoCase, expired: bool):
    case = openbao_case.legacy
    root_key = ec.generate_private_key(ec.SECP384R1())
    intermediate_key = ec.generate_private_key(ec.SECP384R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Alternate Root")])
    intermediate_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Alternate Intermediate")])
    now = datetime.now(UTC)
    before = now - timedelta(days=2)
    after = now - timedelta(days=1) if expired else now + timedelta(days=2)
    root = (
        x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
        .public_key(root_key.public_key()).serial_number(901)
        .not_valid_before(before).not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(ca_usage(), critical=True).sign(root_key, hashes.SHA384())
    )
    intermediate = (
        x509.CertificateBuilder().subject_name(intermediate_name).issuer_name(root_name)
        .public_key(intermediate_key.public_key()).serial_number(902)
        .not_valid_before(before).not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(ca_usage(), critical=True).sign(root_key, hashes.SHA384())
    )
    case.reviewed_ca.write_bytes(intermediate.public_bytes(serialization.Encoding.PEM) + root.public_bytes(serialization.Encoding.PEM))
    before_tree = tree_snapshot(case.root)
    result = openbao_case.run("install")
    result.assert_failure()
    assert ("not currently valid" if expired else "differs from exact current validation CA bytes") in result.stderr
    assert tree_snapshot(case.root) == before_tree


def test_lock_conflict_is_nonmutating(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    descriptor = os.open(case.state / "lock", os.O_RDONLY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = tree_snapshot(case.root)
        for command in ("install", "status"):
            result = openbao_case.run(command)
            result.assert_failure()
            assert "holds the state lock" in result.stderr
            assert tree_snapshot(case.root) == before
    finally:
        os.close(descriptor)


def test_no_clobber_publication_keeps_competing_version(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    setup = """
original_rename = core.rename_noreplace
def compete(parent, source, destination):
    os.mkdir(destination, 0o700, dir_fd=parent.fd)
    original_rename(parent, source, destination)
core.rename_noreplace = compete
"""
    result = openbao_case.run("install", setup=setup)
    result.assert_failure()
    assert "appeared before publication" in result.stderr
    assert list((case.versions_root / REQUEST_ID).iterdir()) == []
    assert list(case.versions_root.glob(".stage-*"))
    assert openbao_case.ingress.exists()


def test_interrupted_cleanup_never_replays_partial_ingress(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    setup = """
original_unlink = os.unlink
def interrupted(path, *args, **kwargs):
    original_unlink(path, *args, **kwargs)
    core.fail('injected cleanup interruption')
os.unlink = interrupted
"""
    result = openbao_case.run("install", setup=setup)
    result.assert_failure()
    assert "injected cleanup interruption" in result.stderr
    assert (case.versions_root / REQUEST_ID).is_dir()
    assert len(list(openbao_case.ingress.iterdir())) == 5
    before = tree_snapshot(case.root)
    for command in ("status", "install"):
        openbao_case.run(command).assert_failure()
        assert tree_snapshot(case.root) == before


def test_status_keeps_identities_from_authenticated_reads(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    openbao_case.result("install")
    setup = """
original_read_tree = namespace['read_tree']
def replace_after_read(stack, path, names, label, **kwargs):
    result = original_read_tree(stack, path, names, label, **kwargs)
    if label == 'immutable version':
        Path(path, 'tls.crt').write_bytes(b'foreign leaf\\n')
    return result
namespace['read_tree'] = replace_after_read
"""
    result = openbao_case.run(setup=setup)
    result.assert_failure()
    assert "inputs changed during authentication" in result.stderr
    assert (case.versions_root / REQUEST_ID / "tls.crt").read_bytes() == b"foreign leaf\n"


def test_cleanup_never_adopts_a_new_ingress_identity(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    openbao_case.result("install")
    openbao_case.refill()
    setup = """
original_recheck = namespace['recheck']
count = 0
def replace_after_recheck(observation, **kwargs):
    global count
    original_recheck(observation, **kwargs)
    count += 1
    if count == 2:
        Path(observation['ingress'].path, 'artifact').write_bytes(b'foreign ingress\\n')
namespace['recheck'] = replace_after_recheck
"""
    result = openbao_case.run("install", setup=setup)
    result.assert_failure()
    assert "path binding changed" in result.stderr
    assert (openbao_case.ingress / "artifact").read_bytes() == b"foreign ingress\n"
    assert len(list(openbao_case.ingress.iterdir())) == 6


def test_native_cli_only_reads_pending_without_service_inputs(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    for path in openbao_case.ingress.iterdir():
        path.unlink()
    openbao_case.ingress.rmdir()
    case.versions_root.rmdir()
    before = tree_snapshot(case.root)
    result = case.runner.run([case.helper, *openbao_case.args()])
    result.assert_success()
    assert json.loads(result.stdout)["status"] == "request-pending"
    assert tree_snapshot(case.root) == before
    for extra in (["--service-adapter", "zot-v1"], ["--service-unit", "openbao.service"], ["--endpoint", "https://bao.test"], ["--request-id", REQUEST_ID]):
        case.runner.run([case.helper, *openbao_case.args(), *extra]).assert_failure()


@pytest.mark.parametrize("defect", ["missing", "symlink", "hardlink", "executable", "private-mode", "writable", "empty", "oversized", "fifo", "directory", "writable-parent"])
def test_native_cli_rejects_unsafe_module_before_execution(openbao_case: OpenBaoCase, defect: str):
    case = openbao_case.legacy
    module = case.helper.with_name(MODULE)
    marker = case.root / "executed"
    module.write_text(f"open({str(marker)!r}, 'w').write('executed')\n")
    if defect == "missing":
        module.unlink()
    elif defect == "symlink":
        moved = module.with_suffix(".saved")
        module.rename(moved)
        module.symlink_to(moved)
    elif defect == "hardlink":
        os.link(module, module.with_suffix(".saved"))
    elif defect in {"executable", "private-mode", "writable"}:
        module.chmod({"executable": 0o755, "private-mode": 0o600, "writable": 0o664}[defect])
    elif defect == "empty":
        module.write_bytes(b"")
    elif defect == "oversized":
        module.write_bytes(b"#" * (1024 * 1024 + 1))
    elif defect == "fifo":
        module.unlink()
        os.mkfifo(module, 0o644)
    elif defect == "directory":
        module.unlink()
        module.mkdir()
    elif defect == "writable-parent":
        module.parent.chmod(0o777)
    result = case.runner.run([case.helper, "--help"], timeout=5)
    result.assert_failure()
    assert not marker.exists()


@pytest.mark.parametrize("mutation", ["bytes", "replacement"])
def test_native_cli_requires_stable_module_bytes_and_path(openbao_case: OpenBaoCase, mutation: str):
    case = openbao_case.legacy
    module = case.helper.with_name(MODULE)
    script = """
import os, runpy, sys
original = os.read
done = False
def read(fd, size):
    global done
    data = original(fd, size)
    if not done and os.fstat(fd).st_ino == int(sys.argv[3]):
        done = True
        if sys.argv[4] == 'bytes':
            with open(sys.argv[2], 'ab') as stream:
                stream.write(b'\\n# drift\\n')
        else:
            os.rename(sys.argv[2], sys.argv[2] + '.old')
            with open(sys.argv[2], 'wb') as stream:
                stream.write(b"raise RuntimeError('replacement executed')\\n")
            os.chmod(sys.argv[2], 0o644)
    return data
os.read = read
runpy.run_path(sys.argv[1], run_name='__main__')
"""
    result = case.runner.run([sys.executable, "-c", script, case.helper, module, str(module.stat().st_ino), mutation])
    result.assert_failure()
    assert "certificate module changed during read" in result.stderr or "certificate module path binding changed" in result.stderr
    assert "replacement executed" not in result.stderr


def test_native_cli_ignores_ambient_module_and_bytecode(openbao_case: OpenBaoCase):
    case = openbao_case.legacy
    ambient = private_dir(case.root / "ambient")
    private_file(ambient / MODULE, "raise RuntimeError('ambient module executed')\n", 0o644)
    cache = private_dir(case.helper.parent / "__pycache__")
    private_file(cache / "platform_pki_certificate.cpython-314.pyc", b"invalid cached code")
    before = tree_snapshot(case.helper.parent)
    result = case.runner.run([case.helper, "--help"], environment={"PYTHONPATH": str(ambient)})
    result.assert_success()
    assert "{install,status}" in result.stdout
    assert tree_snapshot(case.helper.parent) == before
