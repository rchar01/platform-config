"""Certificate authentication primitives for the new OpenBao file-only path.

This is a transitional extraction, not a migration of the deployed Zot/Alloy
consumers. Their lifecycle executable remains independent and byte-pinned.
This module owns no service adapters, lifecycle records or command dispatch;
the OpenBao caller authenticates its fixed sibling bytes before execution.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import errno
import hashlib
import ipaddress
import os
import re
import stat
import subprocess
import time
from collections.abc import Mapping, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


REQUEST_V2_FIELDS = (
    "schema", "request_id", "nonce", "created_epoch", "expires_epoch",
    "operation", "service", "target", "requester_principal",
    "inventory_sha256", "csr_sha256", "csr_spki_sha256",
    "current_cert_sha256", "predecessor_request_id", "profile",
    "response_principal",
)
RESPONSE_V2_FIELDS = (
    "schema", "request_id", "nonce", "operation", "service", "target",
    "request_sha256", "approval_sha256", "request_signature_sha256",
    "approval_signature_sha256", "request_trust_sha256", "approval_trust_sha256",
    "inventory_sha256", "csr_sha256", "csr_spki_sha256",
    "current_cert_sha256", "predecessor_request_id", "certificate_sha256",
    "certificate_spki_sha256", "chain_sha256", "issuer_root",
    "issuer_intermediate", "serial", "not_before_epoch", "not_after_epoch",
    "issuance_state", "response_principal", "created_epoch",
)
ARTIFACT_FIELDS = (
    "schema", "kind", "service", "request_id", "operation", "target",
    "source_kind", "source_response_sha256", "source_response_signature_sha256",
    "certificate_sha256", "certificate_spki_sha256", "chain_sha256",
    "fullchain_sha256", "issuer_root", "issuer_intermediate", "serial",
    "not_before_epoch", "not_after_epoch", "response_principal", "created_epoch",
)
POLICY_V3_FIELDS = (
    "schema", "request_namespace", "approval_namespace", "response_namespace",
    "request_max_age_seconds", "sole_operator_min_delay_seconds",
    "approval_max_age_seconds", "clock_skew_seconds", "approver_principal",
    "response_principal",
)
TRUST_NAMES = (
    "policy", "requesters.allowed_signers", "approvers.allowed_signers",
    "responses.allowed_signers",
)
PENDING_NAMES = ("tls.key", "tls.csr", "request", "request.sig")
RESPONSE_NAMES = ("artifact", "tls.crt", "ca-chain.crt", "fullchain.crt", "response", "response.sig")
VERSION_NAMES = ("tls.key", "tls.csr", "tls.crt", "ca-chain.crt", "fullchain.crt", "response", "response.sig", "artifact")
CERTIFICATE_NAMES = frozenset(("tls.crt", "ca-chain.crt", "fullchain.crt"))
REQUEST_NAMESPACE_V2 = "platform-pki-csr-request-v2"
RESPONSE_NAMESPACE_V2 = "platform-pki-csr-response-v2"
PROFILE = "server-p384-sha384-v1"
CLIENT_PROFILE = "client-p384-sha384-v1"
MAX_SIZE = 1024 * 1024
HEX_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
REQUEST_ID_RE = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
IDENTITY_RE = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}\Z", re.ASCII)
SERVICE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z", re.ASCII)
PATH_RE = re.compile(r"[A-Za-z0-9_@%+=:,.-]+\Z", re.ASCII)
PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/]+={0,2}\n)+-----END CERTIFICATE-----\n")


class LifecycleError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise LifecycleError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_path(value: str, label: str) -> str:
    if (
        not value or not value.startswith("/") or value == "/"
        or os.path.normpath(value) != value
        or any(PATH_RE.fullmatch(part) is None for part in value.split("/")[1:])
    ):
        fail(f"{label} must be an absolute canonical non-root path")
    return value


def file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_gid,
        stat.S_IFMT(metadata.st_mode), stat.S_IMODE(metadata.st_mode),
        metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def dir_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_gid,
        stat.S_IFMT(metadata.st_mode), stat.S_IMODE(metadata.st_mode),
    )


def trusted_ancestor_owners() -> set[int]:
    owners = {0}
    try:
        with open("/proc/self/uid_map", encoding="ascii") as stream:
            mapping = [line.split() for line in stream if line.strip()]
        if mapping != [["0", "0", "4294967295"]]:
            with open("/proc/sys/kernel/overflowuid", encoding="ascii") as stream:
                owners.add(int(stream.read().strip()))
    except (OSError, ValueError):
        pass
    return owners


class PinnedDirectory:
    def __init__(self, path: str, descriptors: list[int], components: list[str], identities: list[tuple[int, ...]]):
        self.path = path
        self.descriptors = descriptors
        self.components = components
        self.identities = identities
        self.fd = descriptors[-1]

    @classmethod
    def open(
        cls,
        path: str,
        label: str,
        *,
        private: bool = True,
        allowed_owner_uids: set[int] | None = None,
        allowed_owner_gids: set[int] | None = None,
        allowed_final_owner_uids: set[int] | None = None,
        allowed_final_owner_gids: set[int] | None = None,
        final_owner_uid: int = 0,
        final_owner_uid_only: bool = False,
    ) -> "PinnedDirectory":
        canonical_path(path, label)
        descriptors: list[int] = []
        identities: list[tuple[int, ...]] = []
        components = path.split("/")[1:]
        try:
            descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
            descriptors.append(descriptor)
            identities.append(dir_identity(os.fstat(descriptor)))
            ancestor_owners = (
                trusted_ancestor_owners()
                if allowed_owner_uids is None else allowed_owner_uids
            )
            ancestor_groups = (
                trusted_ancestor_owners()
                if allowed_owner_gids is None else allowed_owner_gids
            )
            final_owners = (
                ancestor_owners
                if allowed_final_owner_uids is None else allowed_final_owner_uids
            )
            final_groups = (
                ancestor_groups
                if allowed_final_owner_gids is None else allowed_final_owner_gids
            )
            for index, component in enumerate(components):
                descriptor = os.open(
                    component,
                    os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=descriptors[-1],
                )
                descriptors.append(descriptor)
                metadata = os.fstat(descriptor)
                mode = stat.S_IMODE(metadata.st_mode)
                is_final = index == len(components) - 1
                component_owners = final_owners if is_final else ancestor_owners
                component_groups = final_groups if is_final else ancestor_groups
                if (
                    metadata.st_uid not in component_owners
                    or (
                        not (is_final and final_owner_uid_only)
                        and metadata.st_gid not in component_groups
                    )
                    or (mode & 0o022 and not mode & stat.S_ISVTX)
                ):
                    fail(f"{label} has an unsafe ancestor")
                identities.append(dir_identity(metadata))
            final = os.fstat(descriptors[-1])
            if private and (
                stat.S_IMODE(final.st_mode) != 0o700
                or final.st_uid != final_owner_uid
                or (not final_owner_uid_only and final.st_gid not in final_groups)
            ):
                fail(f"{label} has invalid private-directory ownership or mode")
            result = cls(path, descriptors, components, identities)
            result.recheck(label)
            return result
        except Exception:
            for descriptor in reversed(descriptors):
                os.close(descriptor)
            raise

    def recheck(self, label: str) -> None:
        for index, expected in enumerate(self.identities):
            if dir_identity(os.fstat(self.descriptors[index])) != expected:
                fail(f"{label} descriptor identity changed")
            if index:
                actual = os.stat(self.components[index - 1], dir_fd=self.descriptors[index - 1], follow_symlinks=False)
                if dir_identity(actual) != expected:
                    fail(f"{label} path binding changed")

    def close(self) -> None:
        for descriptor in reversed(self.descriptors):
            os.close(descriptor)
        self.descriptors.clear()


def scan(directory: PinnedDirectory, label: str) -> dict[str, os.stat_result]:
    try:
        return {entry.name: entry.stat(follow_symlinks=False) for entry in os.scandir(directory.fd)}
    except OSError as error:
        fail(f"cannot inspect {label}: {error.strerror}")


def read_at(
    directory: PinnedDirectory,
    name: str,
    label: str,
    *,
    mode: int = 0o600,
    maximum: int = MAX_SIZE,
    allow_empty: bool = False,
    keep_open: bool = False,
    owner_uid: int = 0,
    owner_gid: int | None = 0,
):
    try:
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NOATIME", 0),
            dir_fd=directory.fd,
        )
    except OSError as error:
        fail(f"cannot open {label}: {error.strerror}")
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode) or before.st_uid != owner_uid
            or (owner_gid is not None and before.st_gid != owner_gid)
            or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != mode
            or (before.st_size == 0 and not allow_empty) or before.st_size > maximum
        ):
            fail(f"{label} has unsafe metadata")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        identity = file_identity(before)
        if len(data) != before.st_size or file_identity(os.fstat(descriptor)) != identity:
            fail(f"{label} changed while being read")
        actual = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
        if file_identity(actual) != identity:
            fail(f"{label} path binding changed")
        if keep_open:
            return data, identity, descriptor
        os.close(descriptor)
        return data, identity
    except Exception:
        os.close(descriptor)
        raise


def require_snapshot(directory: PinnedDirectory, name: str, identity: tuple[int, ...], label: str) -> None:
    try:
        actual = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    except OSError as error:
        fail(f"cannot reinspect {label}: {error.strerror}")
    if file_identity(actual) != identity:
        fail(f"{label} path binding changed")


def read_path(path: str, label: str, *, mode: int = 0o600, maximum: int = MAX_SIZE):
    canonical_path(path, label)
    parent = PinnedDirectory.open(os.path.dirname(path), f"parent of {label}", private=False)
    try:
        data, identity = read_at(parent, os.path.basename(path), label, mode=mode, maximum=maximum)
        parent.recheck(f"parent of {label}")
        require_snapshot(parent, os.path.basename(path), identity, label)
        return data, identity
    finally:
        parent.close()


def parse_record(data: bytes, fields: Sequence[str], label: str) -> dict[str, str]:
    if not data.endswith(b"\n") or data.endswith(b"\n\n") or b"\r" in data or b"\x00" in data:
        fail(f"{label} is not canonical LF-terminated text")
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError:
        fail(f"{label} is not ASCII")
    if len(lines) != len(fields):
        fail(f"{label} has an unexpected field count")
    values: dict[str, str] = {}
    for expected, line in zip(fields, lines, strict=True):
        if "=" not in line:
            fail(f"{label} contains a malformed field")
        name, value = line.split("=", 1)
        if name != expected or not value or any(ord(character) < 0x21 or ord(character) > 0x7e for character in value):
            fail(f"{label} contains an unexpected, empty, or unsafe field")
        values[name] = value
    return values


def serialize_record(fields: Sequence[str], values: Mapping[str, str], label: str) -> bytes:
    if set(values) != set(fields):
        fail(f"cannot serialize incomplete {label}")
    result: list[str] = []
    for name in fields:
        value = values[name]
        if not value or any(ord(character) < 0x21 or ord(character) > 0x7e for character in value):
            fail(f"cannot serialize unsafe {label}")
        result.append(f"{name}={value}")
    return ("\n".join(result) + "\n").encode("ascii")


def require_digest(value: str, label: str, *, allow_none: bool = False) -> str:
    if allow_none and value == "none":
        return value
    if HEX_RE.fullmatch(value) is None:
        fail(f"{label} is not a lowercase SHA-256 digest")
    return value


def require_epoch(value: str, label: str, *, allow_none: bool = False) -> int | None:
    if allow_none and value == "none":
        return None
    if re.fullmatch(r"0|[1-9][0-9]*", value, re.ASCII) is None:
        fail(f"{label} is not a canonical decimal epoch")
    parsed = int(value)
    if parsed <= 0:
        fail(f"{label} must be positive")
    return parsed


def require_identity(value: str, label: str) -> str:
    if IDENTITY_RE.fullmatch(value) is None:
        fail(f"{label} is not canonical")
    return value


def require_service(value: str) -> str:
    if SERVICE_RE.fullmatch(value) is None:
        fail("service is not canonical")
    return value


def require_request_id(value: str) -> str:
    if REQUEST_ID_RE.fullmatch(value) is None:
        fail("request ID is not canonical")
    return value


def write_new_at(directory: PinnedDirectory, name: str, data: bytes, *, mode: int, gid: int) -> None:
    """Write one new protected file; interrupted stages remain for review."""
    descriptor = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600, dir_fd=directory.fd,
    )
    try:
        os.fchown(descriptor, 0, gid)
        os.fchmod(descriptor, mode)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                fail("cannot write certificate version file")
            view = view[written:]
        os.fsync(descriptor)
        require_snapshot(directory, name, file_identity(os.fstat(descriptor)), "new version file")
    finally:
        os.close(descriptor)
    os.fsync(directory.fd)


def rename_noreplace(parent: PinnedDirectory, source: str, destination: str) -> None:
    try:
        function = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        fail("atomic no-clobber publication is unavailable")
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    function.restype = ctypes.c_int
    if function(parent.fd, os.fsencode(source), parent.fd, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            fail("certificate version appeared before publication")
        fail(f"no-clobber publication failed: {os.strerror(error)}")


def run(arguments: Sequence[str], label: str, *, input_data: bytes | None = None, pass_fds: Sequence[int] = (), accepted: frozenset[int] = frozenset((0,))) -> subprocess.CompletedProcess[bytes]:
    try:
        result = subprocess.run(
            tuple(arguments), input=input_data, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, pass_fds=tuple(pass_fds), timeout=30,
            check=False, env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        fail(f"cannot execute {label}")
    if result.returncode not in accepted:
        fail(f"{label} failed")
    return result


def memfd(data: bytes, label: str) -> int:
    if not hasattr(os, "memfd_create"):
        fail("anonymous validation staging is unavailable")
    descriptor = os.memfd_create(label, getattr(os, "MFD_CLOEXEC", 0))
    os.fchmod(descriptor, 0o600)
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            os.close(descriptor)
            fail(f"cannot stage {label}")
        view = view[written:]
    os.lseek(descriptor, 0, os.SEEK_SET)
    return descriptor


def verify_ssh_signature(data: bytes, signature: bytes, allowed_signers: bytes, principal: str, namespace: str, label: str) -> None:
    signature_fd = memfd(signature, f"{label}-signature")
    trust_fd = memfd(allowed_signers, f"{label}-trust")
    try:
        run(
            ("ssh-keygen", "-Y", "verify", "-f", f"/proc/self/fd/{trust_fd}",
             "-I", principal, "-n", namespace, "-s", f"/proc/self/fd/{signature_fd}"),
            f"{label} signature verification", input_data=data,
            pass_fds=(signature_fd, trust_fd),
        )
    finally:
        os.close(trust_fd)
        os.close(signature_fd)


def parse_allowed_signers(data: bytes, label: str) -> dict[str, tuple[str, str]]:
    if not data.endswith(b"\n") or data.endswith(b"\n\n") or b"\r" in data:
        fail(f"{label} is not canonical")
    records: dict[str, tuple[str, str]] = {}
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError:
        fail(f"{label} is not ASCII")
    for line in lines:
        parts = line.split(" ")
        if len(parts) != 3 or IDENTITY_RE.fullmatch(parts[0]) is None or parts[1] != "ssh-ed25519" or parts[0] in records:
            fail(f"{label} contains a noncanonical signer")
        try:
            decoded = base64.b64decode(parts[2], validate=True)
        except (binascii.Error, ValueError):
            fail(f"{label} contains invalid key data")
        if base64.b64encode(decoded).decode("ascii") != parts[2]:
            fail(f"{label} contains noncanonical key data")
        records[parts[0]] = (parts[1], parts[2])
    if not records:
        fail(f"{label} is empty")
    return records


def load_trust(state: PinnedDirectory, trust_id: str, target: str) -> tuple[dict[str, bytes], dict[str, str]]:
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", trust_id, re.ASCII) is None:
        fail("trust ID is not canonical")
    trust_root = PinnedDirectory.open(os.path.join(state.path, "trust"), "trust root")
    trust = PinnedDirectory.open(os.path.join(trust_root.path, trust_id), "frozen trust")
    try:
        if set(scan(trust, "frozen trust")) != set(TRUST_NAMES):
            fail("frozen trust does not contain the exact selected file set")
        data = {name: read_at(trust, name, f"frozen trust file {name}")[0] for name in TRUST_NAMES}
        policy = parse_record(data["policy"], POLICY_V3_FIELDS, "frozen trust policy")
        expected = {
            "schema": "3",
            "request_namespace": REQUEST_NAMESPACE_V2,
            "approval_namespace": "platform-pki-csr-approval-v2",
            "response_namespace": RESPONSE_NAMESPACE_V2,
            "request_max_age_seconds": "604800", "sole_operator_min_delay_seconds": "86400",
            "approval_max_age_seconds": "86400", "clock_skew_seconds": "300",
        }
        if any(policy[name] != value for name, value in expected.items()):
            fail("frozen trust policy differs from the target-local contract")
        requesters = parse_allowed_signers(data["requesters.allowed_signers"], "requester trust")
        approvers = parse_allowed_signers(data["approvers.allowed_signers"], "approver trust")
        responses = parse_allowed_signers(data["responses.allowed_signers"], "response trust")
        if target not in requesters:
            fail("target is absent from requester trust")
        if set(approvers) != {policy["approver_principal"]} or set(responses) != {policy["response_principal"]}:
            fail("frozen approver or response trust has an unexpected principal set")
        return data, policy
    finally:
        trust.close()
        trust_root.close()


def open_exact_tree(
    path: str,
    names: Sequence[str],
    label: str,
    modes: Mapping[str, int] | None = None,
    owner_gids: Mapping[str, int] | None = None,
    *,
    directory_mode: int = 0o700,
    directory_gid: int = 0,
    allowed_ancestor_gid: int | None = None,
) -> tuple[PinnedDirectory, dict[str, bytes], dict[str, tuple[int, ...]]]:
    directory = PinnedDirectory.open(
        path, label, private=directory_mode == 0o700 and directory_gid == 0,
        allowed_owner_gids=(
            trusted_ancestor_owners() | {allowed_ancestor_gid}
            if allowed_ancestor_gid is not None else None
        ),
    )
    metadata = os.fstat(directory.fd)
    if (
        metadata.st_uid != 0 or metadata.st_gid != directory_gid
        or stat.S_IMODE(metadata.st_mode) != directory_mode
    ):
        directory.close()
        fail(f"{label} directory has unsafe metadata")
    actual = scan(directory, label)
    if set(actual) != set(names):
        directory.close()
        fail(f"{label} does not contain the exact fixed file set")
    contents: dict[str, bytes] = {}
    identities: dict[str, tuple[int, ...]] = {}
    try:
        for name in names:
            mode = modes[name] if modes is not None else 0o600
            contents[name], identities[name] = read_at(
                directory, name, f"{label} file {name}", mode=mode,
                owner_gid=owner_gids[name] if owner_gids is not None else 0,
            )
        directory.recheck(label)
        return directory, contents, identities
    except Exception:
        directory.close()
        raise


def validate_dns(value: str, label: str) -> str:
    if not value.isascii() or len(value) > 253 or value.endswith("."):
        fail(f"{label} is not a canonical DNS name")
    if any(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", item, re.ASCII) is None for item in value.split(".")):
        fail(f"{label} is not a canonical DNS name")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    fail(f"{label} must not be an IP address")


def validate_sans(common_name: str, dns_sans: Sequence[str], ip_sans: Sequence[str]):
    common = validate_dns(common_name, "common name")
    if not dns_sans or len(set(dns_sans)) != len(dns_sans) or len(set(ip_sans)) != len(ip_sans):
        fail("SAN values must be nonempty and unique")
    dns = tuple(validate_dns(value, "DNS SAN") for value in dns_sans)
    ips: list[str] = []
    for value in ip_sans:
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            fail("IP SAN is invalid")
        if not isinstance(parsed, ipaddress.IPv4Address) or str(parsed) != value:
            fail("IP SAN is not canonical IPv4")
        ips.append(value)
    return common, dns, tuple(ips)


def load_csr(data: bytes) -> x509.CertificateSigningRequest:
    if not data.endswith(b"\n") or b"\r" in data:
        fail("CSR is not canonical PEM")
    try:
        csr = x509.load_pem_x509_csr(data)
    except ValueError:
        fail("CSR is invalid")
    if csr.public_bytes(serialization.Encoding.PEM) != data or not csr.is_signature_valid:
        fail("CSR encoding or signature is invalid")
    return csr


def spki_digest(key) -> str:
    return sha256(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def validate_csr(data: bytes, common_name: str | None = None, dns_sans: Sequence[str] = (), ip_sans: Sequence[str] = ()) -> tuple[x509.CertificateSigningRequest, str]:
    csr = load_csr(data)
    key = csr.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP384R1) or not isinstance(csr.signature_hash_algorithm, hashes.SHA384):
        fail("CSR is not the exact P-384/SHA-384 profile")
    if common_name is not None:
        common, dns, ips = validate_sans(common_name, dns_sans, ip_sans)
        if csr.subject != x509.Name((x509.NameAttribute(NameOID.COMMON_NAME, common),)) or len(csr.extensions) != 1:
            fail("CSR subject or extension count is invalid")
        try:
            san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound:
            fail("CSR SAN extension is missing")
        expected = tuple(x509.DNSName(value) for value in dns) + tuple(x509.IPAddress(ipaddress.ip_address(value)) for value in ips)
        if san.critical or tuple(san.value) != expected:
            fail("CSR SANs differ from reviewed identities")
    return csr, spki_digest(key)


def private_key_spki(data: bytes) -> str:
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (TypeError, ValueError):
        fail("local private key is invalid")
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
        fail("local private key is not EC P-384")
    return spki_digest(key.public_key())


def client_subject(cn: str, ou: str, organization: str, country: str) -> x509.Name:
    for value in (cn, ou, organization):
        if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value, re.ASCII) is None:
            fail("client subject CN, OU and O must use the exact tools subject format")
    if not isinstance(country, str) or re.fullmatch(r"[A-Z]{2}", country, re.ASCII) is None:
        fail("client subject C must be two uppercase ASCII letters")
    return x509.Name(tuple(x509.NameAttribute(oid, value) for oid, value in (
        (NameOID.COUNTRY_NAME, country), (NameOID.ORGANIZATION_NAME, organization),
        (NameOID.ORGANIZATIONAL_UNIT_NAME, ou), (NameOID.COMMON_NAME, cn),
    )))


def validate_client_csr(data: bytes, subject: x509.Name | None = None):
    csr, spki = validate_csr(data)
    if len(csr.attributes) or len(csr.extensions):
        fail("client CSR must not contain attributes or extensions")
    values = list(csr.subject)
    if len(values) != 4:
        fail("client CSR subject must contain exactly C, O, OU, CN")
    canonical = client_subject(*(attribute.value for attribute in reversed(values)))
    if csr.subject != canonical or (subject is not None and csr.subject != subject):
        fail("client CSR subject differs from the exact reviewed subject")
    return csr, spki


def pem_certificates(
    data: bytes, count: int | None, label: str
) -> tuple[x509.Certificate, ...]:
    matches = tuple(PEM_CERT_RE.finditer(data))
    if (
        not matches
        or (count is not None and len(matches) != count)
        or b"".join(match.group(0) for match in matches) != data
    ):
        fail(f"{label} does not contain the exact certificate count")
    certificates: list[x509.Certificate] = []
    for match in matches:
        try:
            certificate = x509.load_pem_x509_certificate(match.group(0))
        except ValueError:
            fail(f"{label} contains an invalid certificate")
        if certificate.public_bytes(serialization.Encoding.PEM) != match.group(0):
            fail(f"{label} contains noncanonical certificate encoding")
        certificates.append(certificate)
    return tuple(certificates)


def verify_certificate_signature(certificate: x509.Certificate, issuer: x509.Certificate, label: str) -> None:
    key = issuer.public_key()
    algorithm = certificate.signature_hash_algorithm
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(certificate.signature, certificate.tbs_certificate_bytes, ec.ECDSA(algorithm))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(certificate.signature, certificate.tbs_certificate_bytes, padding.PKCS1v15(), algorithm)
        elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            key.verify(certificate.signature, certificate.tbs_certificate_bytes)
        else:
            fail(f"{label} uses an unsupported issuer key")
    except Exception as error:
        if isinstance(error, LifecycleError):
            raise
        fail(f"{label} signature verification failed")


def require_ca(certificate: x509.Certificate, path_length: int, label: str) -> None:
    try:
        basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
    except x509.ExtensionNotFound:
        fail(f"{label} CA extensions are missing")
    if (
        not basic.critical or not basic.value.ca or basic.value.path_length != path_length
        or not usage.critical or not usage.value.key_cert_sign or not usage.value.crl_sign
        or usage.value.digital_signature or usage.value.key_encipherment or usage.value.key_agreement
    ):
        fail(f"{label} CA profile is invalid")


def request_is_expired(expires: int, current: int) -> bool:
    return current >= expires


def validate_pending(
    path: str,
    trust: Mapping[str, bytes],
    *,
    now: int | None = None,
    expected_request_id: str | None = None,
    allowed_ancestor_gid: int | None = None,
    profile: str = PROFILE,
) -> dict[str, object]:
    directory, files, identities = open_exact_tree(
        path,
        PENDING_NAMES,
        "pending request",
        allowed_ancestor_gid=allowed_ancestor_gid,
    )
    try:
        request = parse_record(files["request"], REQUEST_V2_FIELDS, "pending request record")
        current = int(time.time()) if now is None else now
        path_request_id = (
            os.path.basename(path)
            if expected_request_id is None
            else expected_request_id
        )
        if request["schema"] != "2" or request["request_id"] != path_request_id:
            fail("pending request identity is invalid")
        if request["operation"] not in {"issue", "renew"}:
            fail("target-local request operation is invalid")
        require_request_id(request["request_id"])
        require_service(request["service"])
        require_identity(request["target"], "pending target")
        if request["requester_principal"] != request["target"] or request["profile"] != profile:
            fail("pending request principal or profile is invalid")
        created = require_epoch(request["created_epoch"], "pending created epoch")
        expires = require_epoch(request["expires_epoch"], "pending expiry epoch")
        assert created is not None and expires is not None
        if expires <= created or expires - created > 604800 or created > current + 300:
            fail("pending request lifetime is invalid")
        if request["csr_sha256"] != sha256(files["tls.csr"]):
            fail("pending CSR digest binding is invalid")
        _csr, csr_spki = validate_csr(files["tls.csr"])
        if profile == CLIENT_PROFILE:
            validate_client_csr(files["tls.csr"])
            if request["operation"] != "issue" or request["current_cert_sha256"] != "none" or request["predecessor_request_id"] != "none":
                fail("client staging supports initial issue only")
            require_digest(request["nonce"], "request nonce")
            require_digest(request["inventory_sha256"], "inventory digest")
        key_spki = private_key_spki(files["tls.key"])
        if request["csr_spki_sha256"] != csr_spki or key_spki != csr_spki:
            fail("pending key and CSR SPKI binding is invalid")
        verify_ssh_signature(
            files["request"], files["request.sig"], trust["requesters.allowed_signers"],
            request["requester_principal"], REQUEST_NAMESPACE_V2,
            "request",
        )
        for name, identity in identities.items():
            require_snapshot(directory, name, identity, f"pending request file {name}")
        return {
            "record": request,
            "files": files,
            "expires": expires,
            "expired": request_is_expired(expires, current),
        }
    finally:
        directory.close()


def validate_response_files(files: Mapping[str, bytes], pending: Mapping[str, object], trust: Mapping[str, bytes], args, *, now: int | None = None, profile: str = PROFILE) -> dict[str, object]:
    request = pending["record"]
    request_files = pending["files"]
    assert isinstance(request, dict) and isinstance(request_files, dict)
    if profile not in {PROFILE, CLIENT_PROFILE} or request["profile"] != profile:
        fail("response validation profile differs from the authenticated request")
    response = parse_record(files["response"], RESPONSE_V2_FIELDS, "response")
    artifact = parse_record(files["artifact"], ARTIFACT_FIELDS, "artifact")
    current = int(time.time()) if now is None else now
    if (
        response["schema"] != "2" or response["request_id"] != request["request_id"]
        or response["nonce"] != request["nonce"] or response["operation"] != request["operation"]
        or response["service"] != request["service"] or response["target"] != request["target"]
        or response["request_sha256"] != sha256(request_files["request"])
        or response["inventory_sha256"] != request["inventory_sha256"]
        or response["csr_sha256"] != request["csr_sha256"]
        or response["csr_spki_sha256"] != request["csr_spki_sha256"]
    ):
        fail("response does not bind the exact pending request")
    if (
        response["request_signature_sha256"] != sha256(request_files["request.sig"])
        or response["request_trust_sha256"] != sha256(trust["requesters.allowed_signers"])
        or response["approval_trust_sha256"] != sha256(trust["approvers.allowed_signers"])
        or HEX_RE.fullmatch(response["approval_sha256"]) is None
        or HEX_RE.fullmatch(response["approval_signature_sha256"]) is None
        or response["current_cert_sha256"] != request["current_cert_sha256"]
        or response["predecessor_request_id"] != request["predecessor_request_id"]
        or response["issuance_state"] != "issued"
    ):
        fail("issued response does not bind request signatures and frozen trust")
    principal = response["response_principal"]
    if principal != request["response_principal"]:
        fail("response principal differs from the pending request")
    verify_ssh_signature(
        files["response"], files["response.sig"], trust["responses.allowed_signers"], principal,
        RESPONSE_NAMESPACE_V2, "response",
    )
    response_sha = sha256(files["response"])
    signature_sha = sha256(files["response.sig"])
    certificate_sha = sha256(files["tls.crt"])
    chain_sha = sha256(files["ca-chain.crt"])
    fullchain_sha = sha256(files["fullchain.crt"])
    expected_artifact = {
        "schema": "2", "kind": "certificate-export", "service": request["service"],
        "request_id": request["request_id"], "operation": request["operation"],
        "target": request["target"], "source_kind": "csr-response",
        "source_response_sha256": response_sha,
        "source_response_signature_sha256": signature_sha,
        "certificate_sha256": certificate_sha,
        "certificate_spki_sha256": response["certificate_spki_sha256"],
        "chain_sha256": chain_sha, "fullchain_sha256": fullchain_sha,
        "issuer_root": response["issuer_root"],
        "issuer_intermediate": response["issuer_intermediate"], "serial": response["serial"],
        "not_before_epoch": response["not_before_epoch"], "not_after_epoch": response["not_after_epoch"],
        "response_principal": principal, "created_epoch": response["created_epoch"],
    }
    if artifact != expected_artifact or response["certificate_sha256"] != certificate_sha or response["chain_sha256"] != chain_sha:
        fail("artifact or response does not bind the exact certificate files")
    leaf = pem_certificates(files["tls.crt"], 1, "leaf certificate")[0]
    intermediate, root = pem_certificates(files["ca-chain.crt"], 2, "CA chain")
    if files["fullchain.crt"] != files["tls.crt"] + intermediate.public_bytes(serialization.Encoding.PEM):
        fail("full chain is not exact leaf plus intermediate")
    if leaf.issuer != intermediate.subject or intermediate.issuer != root.subject or root.issuer != root.subject:
        fail("certificate issuer names do not form the exact chain")
    verify_certificate_signature(leaf, intermediate, "leaf certificate")
    verify_certificate_signature(intermediate, root, "intermediate certificate")
    verify_certificate_signature(root, root, "root certificate")
    require_ca(intermediate, 0, "intermediate certificate")
    require_ca(root, 1, "root certificate")
    client = profile == CLIENT_PROFILE
    if client:
        subject = client_subject(args.subject_cn, args.subject_ou, args.subject_o, args.subject_c)
        validate_client_csr(request_files["tls.csr"], subject)
        for certificate in (intermediate, root):
            if not int(certificate.not_valid_before_utc.timestamp()) <= current < int(certificate.not_valid_after_utc.timestamp()):
                fail("client certificate CA chain is not currently valid")
    else:
        common, dns, ips = validate_sans(args.common_name, args.dns_san, args.ip_san)
        subject = x509.Name((x509.NameAttribute(NameOID.COMMON_NAME, common),))
    key = leaf.public_key()
    if (
        leaf.version is not x509.Version.v3 or not isinstance(key, ec.EllipticCurvePublicKey)
        or not isinstance(key.curve, ec.SECP384R1) or not isinstance(leaf.signature_hash_algorithm, hashes.SHA384)
        or leaf.subject != subject
    ):
        fail("leaf certificate is not the exact P-384 client profile" if client else "leaf certificate is not the exact P-384 server profile")
    try:
        basic = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage)
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        san = None if client else leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        ski = leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        issuer_ski = intermediate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except x509.ExtensionNotFound:
        fail("leaf certificate is missing a required extension")
    expected_sans = () if client else tuple(x509.DNSName(value) for value in dns) + tuple(x509.IPAddress(ipaddress.ip_address(value)) for value in ips)
    if (
        len(leaf.extensions) != (5 if client else 6) or not basic.critical or basic.value.ca or basic.value.path_length is not None
        or not usage.critical or not usage.value.digital_signature or usage.value.content_commitment
        or usage.value.key_encipherment or usage.value.data_encipherment or usage.value.key_agreement
        or usage.value.key_cert_sign or usage.value.crl_sign or eku.critical
        or tuple(eku.value) != ((ExtendedKeyUsageOID.CLIENT_AUTH,) if client else (ExtendedKeyUsageOID.SERVER_AUTH,))
        or (san is not None and (san.critical or tuple(san.value) != expected_sans)) or ski.critical or aki.critical
        or aki.value.key_identifier != issuer_ski.value.digest
    ):
        fail("leaf certificate extensions do not match the exact client profile" if client else "leaf certificate extensions do not match the exact server profile")
    if client and (
        ski.value != x509.SubjectKeyIdentifier.from_public_key(key)
        or aki.value.authority_cert_issuer is not None
        or aki.value.authority_cert_serial_number is not None
    ):
        fail("client certificate key identifiers do not match the exact profile")
    certificate_spki = spki_digest(key)
    pending_key_spki = private_key_spki(request_files["tls.key"])
    _csr, csr_spki = (
        validate_client_csr(request_files["tls.csr"], subject) if client
        else validate_csr(request_files["tls.csr"], args.common_name, args.dns_san, args.ip_san)
    )
    if certificate_spki != response["certificate_spki_sha256"] or certificate_spki != pending_key_spki or certificate_spki != csr_spki:
        fail("certificate, local key, and CSR public keys differ")
    serial = format(leaf.serial_number, "X")
    if len(serial) % 2:
        serial = "0" + serial
    not_before = int(leaf.not_valid_before_utc.timestamp())
    not_after = int(leaf.not_valid_after_utc.timestamp())
    if client and (type(args.validity_days) is not int or not 1 <= args.validity_days <= 365000 or not_after - not_before != args.validity_days * 86400):
        fail("client certificate lifetime differs from explicit validity days")
    created = require_epoch(response["created_epoch"], "response created epoch")
    response_before = require_epoch(response["not_before_epoch"], "response not-before epoch")
    response_after = require_epoch(response["not_after_epoch"], "response not-after epoch")
    if (
        serial != response["serial"] or (response_before, response_after) != (not_before, not_after)
        or not_before > current + 300 or current >= not_after
        or not_after - current < args.minimum_remaining_lifetime_seconds
        or created is None or created < not_before - 300 or created > current + 300 or created > not_after
    ):
        fail("certificate validity or signed metadata is invalid")
    return {
        "request": request, "response": response, "artifact": artifact,
        "artifact_sha256": sha256(files["artifact"]), "response_sha256": response_sha,
        "response_signature_sha256": signature_sha, "certificate_sha256": certificate_sha,
        "certificate_spki_sha256": certificate_spki, "chain_sha256": chain_sha,
        "fullchain_sha256": fullchain_sha, "intermediate_sha256": sha256(intermediate.public_bytes(serialization.Encoding.PEM)),
        "not_before_epoch": not_before, "not_after_epoch": not_after,
    }
