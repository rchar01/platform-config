from __future__ import annotations

import base64
import fcntl
import ipaddress
import json
import os
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from test_pki_host_local_request_helper import RequestScenario, request_scenario
from test_pki_host_local_lifecycle_helper import ca_usage, leaf_usage, private_dir, private_file, record, digest, tree_snapshot


pytestmark = pytest.mark.pki
HELPER = "platform-monitoring-etcd-pki"
MODULE = "platform_pki_certificate.py"
SERVICE = "monitoring-etcd-member"
CN = "member.test"
PROFILE = "etcd-node-p384-sha384-v1"
DAYS = 2192
FROZEN = {
    "platform-pki-host-local-request": "42e0531d88fe2f77daceed81aec3c6f91b8b6d23975117b3310de2c2d90a1070",
    "platform-pki-host-local-trust": "35f64c42b3e810cddccd0f240b3f178acbce292c264f7cb2a17f42d7212acc30",
    "platform-pki-host-local-lifecycle": "b8b3cf8567c7c07dc56a758300f7e964549d6f1551ec0654faee84223dce1ad6",
    "platform-openbao-certificate": "15fe94514042f38bc65713a53e4345861131318a58f9c2eb4d3e523c3f920471",
    MODULE: "5ebaa51e239d8e8bbbf838dc782bb9bab873577b52f369567b291c8e0742d862",
}


def parse(data):
    return dict(line.split("=", 1) for line in data.decode("ascii").splitlines())


def pem(value):
    return value.public_bytes(serialization.Encoding.PEM)


@dataclass
class EtcdCase:
    base: RequestScenario
    helper: Path
    ca: Path
    intermediate: x509.Certificate
    issuer_key: ec.EllipticCurvePrivateKey
    pending_root: Path
    versions_root: Path
    exchange: Path
    request_id: str | None = None

    @property
    def pending(self):
        assert self.request_id is not None
        return self.pending_root / self.request_id

    @property
    def response(self):
        assert self.request_id is not None
        return self.exchange / SERVICE / "responses" / self.request_id

    @property
    def exported(self):
        assert self.request_id is not None
        return self.exchange / SERVICE / "requests" / self.request_id

    def args(self, command="status", *, check=False):
        args = [command, "--state-root", self.base.state, "--pending-root", self.pending_root,
                "--versions-root", self.versions_root, "--service", SERVICE, "--target", "test-target",
                "--trust-id", "reviewed-v1", "--inventory-sha256", "a" * 64, "--common-name", CN,
                "--dns-san", CN, "--dns-san", "test-target", "--ip-san", "192.0.2.61",
                "--validity-days", str(DAYS), "--minimum-remaining-lifetime-seconds", "3600",
                "--validation-ca", self.ca, "--validation-ca-sha256", digest(self.ca),
                "--exchange-root", self.exchange, "--owner-uid", "12345",
                "--request-signing-key", self.base.signing_key, "--request-ttl-seconds", "3600",
                "--response-principal", "test-response"]
        return [str(value) for value in [*args, *(["--check"] if check else [])]]

    def run(self, command="status", *, check=False, setup="", args=None, native=False):
        args = args or self.args(command, check=check)
        if native:
            return self.base.runner.run([self.helper, *args], timeout=20)
        # The standard fixture maps only UID/GID 0 with unshare -Ur. Validate the
        # unmodified positive transfer UID first, then map that identity to the
        # sole available test UID. Production has no test/environment bypass.
        script = """
import json, os, sys, time
from pathlib import Path
sys.argv = sys.argv[1:]
namespace = {'__name__': 'etcd_test', '__file__': sys.argv[0]}
exec(compile(Path(sys.argv[0]).read_bytes(), sys.argv[0], 'exec'), namespace)
core = namespace['certificate']
original_validate = namespace['validate_arguments']
def mapped_validate(args):
    original_validate(args)
    args.owner_uid = 0
namespace['validate_arguments'] = mapped_validate
""" + setup + "\nraise SystemExit(namespace['main']())\n"
        return self.base.runner.run([sys.executable, "-c", script, self.helper, *args], timeout=25)

    def result(self, command="status", **kwargs):
        result = self.run(command, **kwargs)
        result.assert_success()
        assert not result.stderr, result.diagnostics()
        value = json.loads(result.stdout)
        assert value["schema"] == 1 and type(value["changed"]) is bool
        assert {"status", "request_id", "version_path"} <= value.keys()
        if value["request_id"]:
            self.request_id = value["request_id"]
        return value

    def sign(self, data, namespace):
        path = self.base.work / "sign-input"
        private_file(path, data)
        signature = path.with_suffix(".sig")
        if signature.exists():
            signature.unlink()
        self.base.runner.run(["ssh-keygen", "-Y", "sign", "-f", self.base.signing_key,
                              "-n", namespace, path]).assert_success()
        result = signature.read_bytes()
        signature.unlink()
        path.unlink()
        return result

    def response_files(self, defect=None):
        request = parse((self.pending / "request").read_bytes())
        csr = x509.load_pem_x509_csr((self.pending / "tls.csr").read_bytes())
        now = datetime.now(UTC).replace(microsecond=0)
        before = now - timedelta(seconds=10)
        after = before + timedelta(days=DAYS, seconds={"short": -1, "long": 1}.get(str(defect), 0))
        if defect == "future":
            before, after = before + timedelta(hours=1), after + timedelta(hours=1)
        if defect == "expired":
            before, after = before - timedelta(days=DAYS + 1), after - timedelta(days=DAYS + 1)
        usages = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
        if defect == "server-only":
            usages.pop()
        if defect == "client-only":
            usages.pop(0)
        if defect == "extra-eku":
            usages.append(ExtendedKeyUsageOID.CODE_SIGNING)
        if defect == "reversed-eku":
            usages.reverse()
        public_key = ec.generate_private_key(ec.SECP384R1()).public_key() if defect == "wrong-key" else csr.public_key()
        extensions = [
            (x509.BasicConstraints(ca=False, path_length=None), defect != "basic-noncritical"),
            (ca_usage() if defect == "ku" else leaf_usage(), True),
            (x509.ExtendedKeyUsage(usages), defect == "critical-eku"),
            (x509.SubjectAlternativeName([x509.DNSName("foreign.test")]) if defect == "sans" else
             csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value, False),
            (x509.SubjectKeyIdentifier(b"x" * 20) if defect == "ski" else x509.SubjectKeyIdentifier.from_public_key(public_key), False),
            (x509.AuthorityKeyIdentifier(b"x" * 20, None, None) if defect == "aki" else
             x509.AuthorityKeyIdentifier.from_issuer_public_key(self.issuer_key.public_key()), False),
        ]
        if defect == "unknown-extension":
            extensions.append((x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4"), b"\x05\x00"), False))
        builder = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(self.intermediate.subject)
                   .public_key(public_key).serial_number(0x1234).not_valid_before(before).not_valid_after(after))
        for value, critical in extensions:
            builder = builder.add_extension(value, critical)
        leaf = builder.sign(self.issuer_key, hashes.SHA256() if defect == "sha256" else hashes.SHA384())
        chain = self.ca.read_bytes()
        fullchain = pem(leaf) + pem(self.intermediate)
        trust = self.base.state / "trust/reviewed-v1"
        response = {
            "schema": "2", **{name: request[name] for name in ("request_id", "nonce", "operation", "service", "target")},
            "request_sha256": digest(self.pending / "request"), "approval_sha256": "b" * 64,
            "request_signature_sha256": digest(self.pending / "request.sig"), "approval_signature_sha256": "c" * 64,
            "request_trust_sha256": digest(trust / "requesters.allowed_signers"),
            "approval_trust_sha256": digest(trust / "approvers.allowed_signers"),
            **{name: request[name] for name in ("inventory_sha256", "csr_sha256", "csr_spki_sha256", "current_cert_sha256", "predecessor_request_id")},
            "certificate_sha256": digest(pem(leaf)),
            "certificate_spki_sha256": digest(public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
            "chain_sha256": digest(chain), "issuer_root": "g1", "issuer_intermediate": "g1-i1", "serial": "1234",
            "not_before_epoch": str(int(before.timestamp())), "not_after_epoch": str(int(after.timestamp())),
            "issuance_state": "issued", "response_principal": "test-response", "created_epoch": str(int(now.timestamp())),
        }
        signed_changes = {
            "inventory": {"inventory_sha256": "f" * 64}, "request-digest": {"request_sha256": "f" * 64},
            "request-signature-binding": {"request_signature_sha256": "f" * 64},
            "approval-trust": {"approval_trust_sha256": "f" * 64}, "generation": {"issuer_intermediate": "g2-i1"},
            "serial": {"serial": "001234"}, "metadata": {"not_after_epoch": str(int(after.timestamp()) + 1)},
        }
        response.update(signed_changes.get(str(defect), {}))
        data = record(tuple(response), response)
        signature = self.sign(data, "platform-pki-csr-response-v2")
        artifact = {
            "schema": "2", "kind": "certificate-export", **{name: response[name] for name in ("service", "request_id", "operation", "target")},
            "source_kind": "csr-response", "source_response_sha256": digest(data), "source_response_signature_sha256": digest(signature),
            **{name: response[name] for name in ("certificate_sha256", "certificate_spki_sha256", "chain_sha256")},
            "fullchain_sha256": digest(fullchain),
            **{name: response[name] for name in ("issuer_root", "issuer_intermediate", "serial", "not_before_epoch", "not_after_epoch", "response_principal", "created_epoch")},
        }
        return {"artifact": record(tuple(artifact), artifact), "tls.crt": pem(leaf), "ca-chain.crt": chain,
                "fullchain.crt": fullchain, "response": data, "response.sig": signature}

    def issue(self):
        for name, data in self.response_files().items():
            private_file(self.response / name, data)


@pytest.fixture
def etcd_case(request_scenario: RequestScenario, repo_root: Path):
    base = request_scenario
    installed = private_dir(base.work / "libexec")
    source = repo_root / "roles/pki_host_local_certificate/files"
    private_file(installed / HELPER, (source / HELPER).read_bytes(), 0o755)
    private_file(installed / MODULE, (source / MODULE).read_bytes(), 0o644)
    private_dir(base.state)
    private_file(base.state / "lock", b"")
    private_dir(base.state / "trust")
    shutil.copytree(base.trust, base.state / "trust/reviewed-v1")
    now = datetime.now(UTC).replace(microsecond=0)
    root_key, issuer_key = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Root")])
    issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Intermediate")])
    certificates = []
    for name, key, length, serial in ((root_name, root_key, 1, 1), (issuer_name, issuer_key, 0, 2)):
        certificates.append((x509.CertificateBuilder().subject_name(name).issuer_name(root_name)
                             .public_key(key.public_key()).serial_number(serial)
                             .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3000))
                             .add_extension(x509.BasicConstraints(True, length), True).add_extension(ca_usage(), True)
                             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                             .sign(root_key, hashes.SHA384())))
    ca = private_file(base.work / "validation-ca.crt", pem(certificates[1]) + pem(certificates[0]), 0o644)
    exchange = base.work / "exchange"
    for path in (exchange, exchange / SERVICE, exchange / SERVICE / "requests", exchange / SERVICE / "responses"):
        path.mkdir(mode=0o755)
        path.chmod(0o755)
    return EtcdCase(base, installed / HELPER, ca, certificates[1], issuer_key,
                    base.work / "tls-pending", base.work / "tls-versions", exchange)


def test_initial_request_install_status_replay_and_exact_cli(etcd_case, repo_root):
    case = etcd_case
    before = tree_snapshot(case.base.work)
    assert case.result(native=True)["status"] == "not-requested"
    fresh = case.result("request", check=True, native=True)
    assert fresh == {"schema": 1, "status": "would-create", "changed": False, "request_id": None,
                     "version_path": None, "request_expired": None, "ingress": "absent"}
    case.run("install", check=True, native=True).assert_failure()
    assert tree_snapshot(case.base.work) == before
    requested = case.result("request")
    assert requested["status"] == "request-pending" and requested["changed"]
    assert requested["version_path"] is None and len(case.request_id) == 32
    request = parse((case.pending / "request").read_bytes())
    assert request["profile"] == PROFILE and request["operation"] == "issue"
    assert request["current_cert_sha256"] == request["predecessor_request_id"] == "none"
    assert int(request["expires_epoch"]) - int(request["created_epoch"]) == 3600
    assert set(path.name for path in case.exported.iterdir()) == {"tls.csr", "request", "request.sig"}
    assert list(case.response.iterdir()) == []
    before = tree_snapshot(case.base.work)
    for options in ({"check": True}, {}):
        replay = case.result("request", **options)
        assert replay == {**requested, "changed": False}
    case.run("install", check=True).assert_failure()
    assert tree_snapshot(case.base.work) == before
    case.issue()
    before = tree_snapshot(case.base.work)
    assert case.result()["status"] == "response-ready"
    assert case.result("install", check=True)["status"] == "response-ready"
    assert tree_snapshot(case.base.work) == before
    response_before, pending_before = tree_snapshot(case.response), tree_snapshot(case.pending)
    installed = case.result("install")
    assert installed["status"] == "installed" and installed["changed"]
    version = Path(installed["version_path"])
    assert set(path.name for path in version.iterdir()) == {"tls.key", "tls.csr", "artifact", "tls.crt", "ca-chain.crt", "fullchain.crt", "response", "response.sig"}
    for directory in (case.pending_root, case.pending, case.versions_root, version):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert directory.stat().st_uid == os.geteuid() and directory.stat().st_gid == os.getegid()
    for path in version.iterdir():
        assert path.stat().st_nlink == 1 and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert (version / "tls.key").read_bytes() == (case.pending / "tls.key").read_bytes()
    assert tree_snapshot(case.response) == response_before and tree_snapshot(case.pending) == pending_before
    assert {path.name for path in case.base.state.iterdir()} == {"lock", "trust"}
    before = tree_snapshot(case.base.work)
    for command, check in (("status", False), ("install", True), ("install", False)):
        assert case.result(command, check=check) == {**installed, "changed": False}
    for check in (True, False):
        result = case.run("request", check=check).assert_failure()
        assert "already installed" in result.stderr
    assert tree_snapshot(case.base.work) == before
    for name, expected in FROZEN.items():
        assert digest(repo_root / "roles/pki_host_local_certificate/files" / name) == expected
    for extra in (("--profile", PROFILE), ("--operation", "issue"), ("--request-id", case.request_id),
                  ("--service-unit", "etcd.service"), ("--check",)):
        case.run(args=[*case.args(), *extra], native=True).assert_failure()


def test_expiry_first_publication_and_authenticated_installed_replay(etcd_case):
    case = etcd_case
    case.result("request")
    case.issue()
    expires = int(parse((case.pending / "request").read_bytes())["expires_epoch"])
    clock = f"time.time = lambda: {expires}\n"
    before = tree_snapshot(case.base.work)
    assert case.result(setup=clock)["status"] == "request-expired"
    for check in (True, False):
        case.run("install", check=check, setup=clock).assert_failure()
    assert tree_snapshot(case.base.work) == before
    case.result("install")
    before = tree_snapshot(case.base.work)
    for command in ("status", "install"):
        result = case.result(command, setup=clock)
        assert result["status"] == "installed" and result["request_expired"] and not result["changed"]
    assert tree_snapshot(case.base.work) == before
    (case.versions_root / case.request_id / "tls.key").write_bytes(b"foreign\n")
    case.run("install", setup=clock).assert_failure()


def test_request_rejects_valid_chain_without_issuer_identifier(etcd_case):
    case = etcd_case
    root_key = ec.generate_private_key(ec.SECP384R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic Root')])
    now = datetime.now(UTC)
    chain = []
    for length in (0, 1):
        key = root_key if length else case.issuer_key
        subject = root_name if length else case.intermediate.subject
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(root_name)
                .public_key(key.public_key()).serial_number(length + 1)
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3000))
                .add_extension(x509.BasicConstraints(True, length), True).add_extension(ca_usage(), True)
                .sign(root_key, hashes.SHA384()))
        chain.append(pem(cert))
    case.ca.write_bytes(b''.join(chain))
    before = tree_snapshot(case.base.work)
    for check in (True, False):
        case.run('request', check=check).assert_failure()
    assert tree_snapshot(case.base.work) == before


def test_leaf_and_signed_response_matrix_uses_actual_validator(etcd_case):
    case = etcd_case
    case.result("request")
    variants = [None, "server-only", "client-only", "extra-eku", "reversed-eku", "critical-eku", "basic-noncritical",
                "ku", "sans", "ski", "aki", "unknown-extension", "wrong-key", "sha256", "short", "long", "future", "expired",
                "inventory", "request-digest", "request-signature-binding", "approval-trust", "generation", "serial", "metadata"]
    matrix = private_dir(case.base.work / "response-matrix")
    for defect in variants:
        directory = private_dir(matrix / str(defect))
        for name, data in case.response_files(defect).items():
            private_file(directory / name, data)
    setup = """
args = namespace['build_parser']().parse_args(sys.argv[1:])
original_validate(args)
trust = {p.name: p.read_bytes() for p in Path(args.state_root, 'trust', args.trust_id).iterdir()}
pending = namespace['validate_pending'](str(next(Path(args.pending_root).iterdir())), trust, args)
for directory in Path(""" + repr(str(matrix)) + """).iterdir():
    files = {p.name: p.read_bytes() for p in directory.iterdir()}
    try:
        namespace['validate_response_files'](files, pending, trust, args, Path(args.validation_ca).read_bytes())
    except (core.LifecycleError, ValueError):
        assert directory.name != 'None', directory.name
    else:
        assert directory.name == 'None', directory.name
"""
    before = tree_snapshot(case.base.work)
    case.result(setup=setup)
    assert tree_snapshot(case.base.work) == before


def der(tag, data):
    length = len(data)
    size = length.to_bytes((length.bit_length() + 7) // 8 or 1, "big")
    return bytes((tag,)) + (bytes((length,)) if length < 128 else bytes((0x80 | len(size),)) + size) + data


def split_der(data):
    result = []
    while data:
        length, offset = data[1], 2
        if length & 128:
            count = length & 127
            length, offset = int.from_bytes(data[2:2 + count], "big"), 2 + count
        result.append((data[0], data[offset:offset + length]))
        data = data[offset + length:]
    return result


def hidden_csr(csr, key, *, microsoft):
    outer = split_der(split_der(csr.public_bytes(serialization.Encoding.DER))[0][1])
    info = split_der(outer[0][1])
    attribute = split_der(split_der(info[3][1])[0][1])
    if microsoft:
        extra = der(0x30, bytes.fromhex("060a2b06010401823702010e") + der(0x31,
                    der(0x30, der(0x30, bytes.fromhex("0603551d25040c300a06082b06010505070302")))))
        attributes = b"".join(sorted((info[3][1], extra)))
    else:
        attributes = der(0x30, der(*attribute[0]) + der(0x31, attribute[1][1] * 2))
    changed = der(0x30, b"".join(der(*field) for field in info[:3]) + der(0xA0, attributes))
    encoded = base64.b64encode(der(0x30, changed + der(*outer[1]) + der(3, b"\x00" + key.sign(changed, ec.ECDSA(hashes.SHA384())))))
    return b"-----BEGIN CERTIFICATE REQUEST-----\n" + b"\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64)) + b"\n-----END CERTIFICATE REQUEST-----\n"


def test_csr_and_argument_matrices_include_hidden_attributes(etcd_case):
    case = etcd_case
    matrix = private_dir(case.base.work / "csr-matrix")
    variants = (None, "cn", "subject", "dns", "reordered", "critical", "unknown", "challenge", "sha256", "p256", "microsoft", "multiple-set")
    for defect in variants:
        key = ec.generate_private_key(ec.SECP256R1() if defect == "p256" else ec.SECP384R1())
        subject = [x509.NameAttribute(NameOID.COMMON_NAME, "foreign.test" if defect == "cn" else CN)]
        if defect == "subject":
            subject.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, "foreign"))
        sans = [x509.DNSName("foreign.test" if defect == "dns" else CN), x509.DNSName("test-target"), x509.IPAddress(ipaddress.ip_address("192.0.2.61"))]
        if defect == "reordered":
            sans.reverse()
        builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(subject)).add_extension(x509.SubjectAlternativeName(sans), defect == "critical")
        if defect == "unknown":
            builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
        if defect == "challenge":
            builder = builder.add_attribute(ObjectIdentifier("1.2.840.113549.1.9.7"), b"password")
        csr = builder.sign(key, hashes.SHA256() if defect == "sha256" else hashes.SHA384())
        data = hidden_csr(csr, key, microsoft=defect == "microsoft") if defect in {"microsoft", "multiple-set"} else pem(csr)
        path = private_file(matrix / str(defect), data)
        if defect in {"microsoft", "multiple-set"}:
            # These are genuinely signed CSRs whose misleading text view looks
            # like the ordinary SAN-only CSR; rejection must inspect structure.
            result = case.base.runner.run(["openssl", "req", "-in", path, "-verify", "-noout", "-text"])
            result.assert_success()
            visible = result.stdout.split("Attributes:", 1)[1].split("Signature Algorithm:", 1)[0]
            assert "Subject Alternative Name" in visible and "Extended Key Usage" not in visible
    setup = """
args = namespace['build_parser']().parse_args(sys.argv[1:])
original_validate(args)
for path in Path(""" + repr(str(matrix)) + """).iterdir():
    try:
        namespace['validate_csr'](path.read_bytes(), args)
    except (core.LifecycleError, ValueError):
        assert path.name != 'None', path.name
    else:
        assert path.name == 'None', path.name
import copy
for name, value in [('owner_uid', 0), ('owner_uid', -1), ('request_ttl_seconds', 0),
                    ('request_ttl_seconds', 604801), ('validity_days', True), ('validity_days', 0),
                    ('minimum_remaining_lifetime_seconds', 0), ('service', '../foreign'),
                    ('dns_san', ['test-target']), ('dns_san', [args.common_name, args.common_name.upper()]),
                    ('ip_san', ['::1']), ('pending_root', args.state_root), ('validation_ca', args.request_signing_key)]:
    bad = copy.deepcopy(args)
    setattr(bad, name, value)
    try:
        original_validate(bad)
    except core.LifecycleError:
        pass
    else:
        raise AssertionError((name, value))
"""
    before = tree_snapshot(case.base.work)
    case.result(setup=setup)
    assert tree_snapshot(case.base.work) == before


def test_signed_pending_drift_matrix_and_signer_authentication(etcd_case):
    case = etcd_case
    # Metadata alone is insufficient: a real key belonging to another signer
    # must fail even request --check, before either root is created.
    other = case.base.work / "other-signer"
    case.base.runner.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other]).assert_success()
    args = case.args("request", check=True)
    args[args.index("--request-signing-key") + 1] = str(other)
    before = tree_snapshot(case.base.work)
    case.run(args=args).assert_failure()
    assert tree_snapshot(case.base.work) == before and not case.pending_root.exists()
    case.result("request")
    matrix = private_dir(case.base.work / "pending-matrix")
    original = parse((case.pending / "request").read_bytes())
    for name, changes in {
        "valid": {}, "server": {"profile": "server-p384-sha384-v1"}, "client": {"profile": "client-p384-sha384-v1"},
        "renew": {"operation": "renew"}, "predecessor": {"predecessor_request_id": "b" * 32},
        "inventory": {"inventory_sha256": "f" * 64}, "ttl": {"expires_epoch": str(int(original["expires_epoch"]) + 1)},
        "principal": {"response_principal": "foreign"}, "nonce": {"nonce": "malformed"},
    }.items():
        directory = private_dir(matrix / name / case.request_id)
        data = record(tuple(original), {**original, **changes})
        for filename in ("tls.key", "tls.csr"):
            private_file(directory / filename, (case.pending / filename).read_bytes())
        private_file(directory / "request", data)
        private_file(directory / "request.sig", case.sign(data, "platform-pki-csr-request-v2"))
    setup = """
args = namespace['build_parser']().parse_args(sys.argv[1:])
trust = {p.name: p.read_bytes() for p in Path(args.state_root, 'trust', args.trust_id).iterdir()}
for variant in Path(""" + repr(str(matrix)) + """).iterdir():
    try:
        namespace['validate_pending'](str(next(variant.iterdir())), trust, args)
    except (core.LifecycleError, ValueError):
        assert variant.name != 'valid', variant.name
    else:
        assert variant.name == 'valid', variant.name
"""
    before = tree_snapshot(case.base.work)
    case.result(setup=setup)
    assert tree_snapshot(case.base.work) == before


@pytest.mark.parametrize("defect", ["state", "stage", "partial-response", "response-symlink", "response-hardlink", "response-mode", "export-drift", "pending-fifo", "ca-drift", "trust-extra"])
def test_unsafe_or_retained_state_is_rejected_without_cleanup(etcd_case, defect):
    case = etcd_case
    case.result("request")
    case.issue()
    if defect == "state":
        private_file(case.base.state / "active", b"foreign\n")
    elif defect == "stage":
        private_dir(case.versions_root / ".stage-unknown")
    elif defect == "partial-response":
        (case.response / "artifact").unlink()
    elif defect == "response-symlink":
        (case.response / "tls.crt").unlink()
        (case.response / "tls.crt").symlink_to(case.ca)
    elif defect == "response-hardlink":
        os.link(case.response / "artifact", case.base.work / "linked")
    elif defect == "response-mode":
        (case.response / "artifact").chmod(0o644)
    elif defect == "export-drift":
        (case.exported / "request").write_bytes(b"foreign\n")
    elif defect == "pending-fifo":
        (case.pending / "tls.key").unlink()
        os.mkfifo(case.pending / "tls.key", 0o600)
    elif defect == "ca-drift":
        case.ca.write_bytes(case.ca.read_bytes() + b"\n")
    elif defect == "trust-extra":
        private_file(case.base.state / "trust/reviewed-v1/foreign", b"foreign\n")
    before = tree_snapshot(case.base.work)
    for command, check in (("status", False), ("install", True), ("request", False)):
        case.run(command, check=check).assert_failure()
        assert tree_snapshot(case.base.work) == before


def test_locks_and_shared_check_mode(etcd_case):
    case = etcd_case
    for path in (case.base.state / "lock", case.pending_root.parent):
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = tree_snapshot(case.base.work)
            for command, check in (("status", False), ("request", True), ("request", False)):
                result = case.run(command, check=check)
                result.assert_failure()
                assert "lock" in result.stderr
            assert tree_snapshot(case.base.work) == before
            fcntl.flock(fd, fcntl.LOCK_SH)
            assert case.result("request", check=True)["status"] == "would-create"
            case.run("request").assert_failure()
        finally:
            os.close(fd)


@pytest.mark.parametrize("mutation", ["file", "parent"])
def test_repeated_reads_cannot_replace_original_input_pins(etcd_case, mutation):
    case = etcd_case
    parent = private_dir(case.base.work / "pin-probe")
    private_file(parent / "input", b"original\n")
    setup = """
from contextlib import ExitStack
parent = Path(""" + repr(str(parent)) + """)
with ExitStack() as stack:
    guard = namespace['Guard'](stack)
    assert guard.file(str(parent / 'input')) == b'original\\n'
    if """ + repr(mutation) + """ == 'parent':
        parent.rename(parent.with_name('old-parent'))
        parent.mkdir(mode=0o700)
    else:
        (parent / 'input').rename(parent / 'old-input')
    (parent / 'input').write_bytes(b'original\\n')
    (parent / 'input').chmod(0o600)
    try:
        guard.file(str(parent / 'input'))
        guard.recheck()
    except core.LifecycleError:
        pass
    else:
        raise AssertionError('replacement input was silently repinned')
"""
    case.result(setup=setup)


@pytest.mark.parametrize("point", ["pending-write", "pending-committed", "version-write", "version-expiry", "version-input-drift", "version-no-clobber"])
def test_interrupted_publication_retains_unknown_stages_and_resumes_only_committed_request(etcd_case, point):
    case = etcd_case
    command = "request"
    if point.startswith("version"):
        case.result("request")
        case.issue()
        command = "install"
    if point == "pending-committed":
        setup = """
original = core.rename_noreplace
def interrupted(*args):
    original(*args)
    core.fail('injected interruption')
core.rename_noreplace = interrupted
"""
    elif point == "version-no-clobber":
        setup = """
original = core.rename_noreplace
def competing(parent, source, destination):
    os.mkdir(destination, 0o700, dir_fd=parent.fd)
    original(parent, source, destination)
core.rename_noreplace = competing
"""
    else:
        mutation = "core.fail('injected interruption')"
        if point == "version-expiry":
            mutation = "time.time = lambda: " + parse((case.pending / "request").read_bytes())["expires_epoch"]
        if point == "version-input-drift":
            mutation = f"Path({str(case.pending / 'request')!r}).write_bytes(b'changed\\n')"
        setup = """
original = core.write_new_at
def interrupted(directory, name, *args, **kwargs):
    original(directory, name, *args, **kwargs)
    if name == """ + repr("tls.csr" if point == "pending-write" else "artifact") + ":\n        " + mutation + "\ncore.write_new_at = interrupted\n"
    case.run(command, setup=setup).assert_failure()
    if point == "pending-committed":
        assert len(list(case.pending_root.iterdir())) == 1
        assert not list((case.exchange / SERVICE / "requests").iterdir())
        pending_before = tree_snapshot(case.pending_root)
        assert case.result("request", check=True)["status"] == "request-pending"
        assert case.result("request")["changed"]
        assert tree_snapshot(case.pending_root) == pending_before
    else:
        stage_root = case.pending_root if point == "pending-write" else case.versions_root
        assert list(stage_root.glob(".stage-*"))
        before = tree_snapshot(case.base.work)
        case.run(command).assert_failure()
        assert tree_snapshot(case.base.work) == before


def test_cross_filesystem_version_publication_and_retained_response_replay(etcd_case):
    case = etcd_case
    assert Path("/dev/shm").stat().st_dev != case.base.work.stat().st_dev, "test needs two actual filesystems"
    with tempfile.TemporaryDirectory(prefix="etcd-pki-", dir="/dev/shm") as temporary:
        case.pending_root = Path(temporary) / "tls-pending"
        case.result("request")
        case.issue()
        assert case.pending.stat().st_dev != case.versions_root.stat().st_dev
        case.result("install")
        before = tree_snapshot(case.base.work), tree_snapshot(case.pending_root)
        assert not case.result("install")["changed"]
        assert (tree_snapshot(case.base.work), tree_snapshot(case.pending_root)) == before
        (case.response / "artifact").write_bytes(b"conflict\n")
        case.run("install").assert_failure()


@pytest.mark.parametrize("defect", ["symlink", "hardlink", "mode", "bytes", "fifo", "writable-parent"])
def test_fixed_sibling_loader_rejects_unsafe_or_changed_module(etcd_case, defect):
    case = etcd_case
    module = case.helper.with_name(MODULE)
    marker = case.base.work / "executed"
    if defect == "symlink":
        saved = module.with_suffix(".saved")
        module.rename(saved)
        module.symlink_to(saved)
    elif defect == "hardlink":
        os.link(module, module.with_suffix(".saved"))
    elif defect == "mode":
        module.chmod(0o600)
    elif defect == "bytes":
        module.write_text(f"open({str(marker)!r}, 'w').write('executed')\n")
    elif defect == "fifo":
        module.unlink()
        os.mkfifo(module, 0o644)
    elif defect == "writable-parent":
        module.parent.chmod(0o777)
    result = case.base.runner.run([case.helper, "--help"], timeout=5)
    result.assert_failure()
    assert not marker.exists()
