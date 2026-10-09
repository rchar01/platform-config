#!/usr/bin/python
"""Fixed, supplemental RKE2 CIS 1.9 inspection; never a CIS 2.0 compliance claim.

The four API-dependent policy audits are fixed skips; policies is a manual
checklist with explicit not-assessed evidence, not API qualification. No config,
credentials, services or remediation are installed or changed by assessment.
Exclude concurrent preparation, RKE2 changes and out-of-band installation edits.
"""

import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from ansible.module_utils.basic import AnsibleModule


DOCUMENTATION = r"""
---
module: platform_rke2_kube_bench
short_description: Prepare or assess with the fixed supplemental RKE2 scanner
description:
  - Pins the archive, eight extracted files, installation metadata and coverage.
  - Preparation check mode predicts absent installation without network or writes.
  - Assessment returns private raw results; callers must use no_log and diff false.
options:
  operation:
    description: Fixed read-only validation, preparation or assessment.
    type: str
    choices: [validate, prepare, assess]
    required: true
  archive_url:
    description: Exact credential-free HTTPS release or inventory mirror URL.
    type: raw
    required: true
  node:
    description: Inventory hostname for the report envelope.
    type: str
    required: true
  node_role:
    description: Role established by the full-cluster scope guard.
    type: str
    choices: [server, agent]
    required: true
  policies:
    description: Include the checklist on the first inventory server only.
    type: bool
    default: false
author:
  - platform-config
"""
EXAMPLES = r"""
- name: Validate the scanner before installation
  platform_rke2_kube_bench:
    operation: validate
    archive_url: https://mirror.example.test/kube-bench_0.16.0_linux_amd64.tar.gz
    node: server-01
    node_role: server
    policies: true
  no_log: true
"""
RETURN = r"""
validation_code:
  description: OK or a fixed public rejection code, without native diagnostics.
  returned: When validating or preparing.
  type: str
report:
  description: Private schema-1 report envelope, only for assessment.
  returned: When assessing, including execution failure.
  type: dict
"""

VERSION = "0.16.0"
BENCHMARK = "rke2-cis-1.9"
RKE2_VERSION = "v1.35.5+rke2r2"
# The pinned hardened-kubernetes build embeds the RKE2 metadata in GitVersion.
KUBELET_VERSION = "v1.35.5+rke2r2"
ARCHIVE_SHA256 = "82dbc7e598740dc9344d41f8ad0b8210d57c4c00bdb2c5f1d8a69a2b98baddcf"
ARCHIVE_SIZE = 16844101
PINS = {
    "kube-bench": "cdd178c8ca0c3f124c8d22b3d5cf24b18789d5a6670d48a5e709194e6b2003a0",
    "cfg/config.yaml": "18d59f216f679c2732e409f3c4a9e377add285df32f97f1afa115bb52d6d20c6",
    "cfg/rke2-cis-1.9/config.yaml": "a78372e70eca3d0db03158c6c59815ea4307272f4a711b94cd07f970ec22628a",
    "cfg/rke2-cis-1.9/controlplane.yaml": "2f75d4d03f8e12310d1e15d40317efda21ed57e0324fa0671ec3fdce2f4ea658",
    "cfg/rke2-cis-1.9/etcd.yaml": "839e4840e5a32936e16364faa9feec1db4448c5f719742695798415bc5bc0c73",
    "cfg/rke2-cis-1.9/master.yaml": "2041f8e4abec10beedef68372d72558016f097301700d1033ea80a2c3262a5b7",
    "cfg/rke2-cis-1.9/node.yaml": "c9e11a00ceb81337d90f380eae97a7e3ad578f0cf770a2ffe7e245350e54ae93",
    "cfg/rke2-cis-1.9/policies.yaml": "4564e5cb203d97688054ed3f31ff6d42863431b5ecadb6d64422bbd76d1a2e5c",
}
BASE = Path("/opt")
ROOT = BASE / "platform-kube-bench/0.16.0"
RKE2 = "/usr/bin/rke2"
VAR = Path("/var")
DATA = Path("/var/lib/rancher/rke2")
PROC = Path("/proc")
SERVICE_ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
SYSTEMCTL = "/usr/bin/systemctl"
PS = "/bin/ps"
OWNER = (0, 0)
SCAN_TIMEOUT = 180
DOWNLOAD_TIMEOUT = 60
OUTPUT_LIMIT = 8 * 1024 * 1024
FILE_LIMIT = 64 * 1024 * 1024
ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/dev/null",
    "KUBECONFIG": "/dev/null",
    "LANG": "C",
    "LC_ALL": "C",
}
DEPENDENCIES = ("sh", "ps", "cat", "stat", "grep", "sed", "find", "xargs", "head", "tail", "tr")
# check/controls.go and these pinned YAML files define section and result IDs.
COVERAGE = {
    "master": {"1.1": 21, "1.2": 29, "1.3": 7, "1.4": 2},
    "etcd": {"2": 7},
    "controlplane": {"3.1": 3, "3.2": 2},
    "node": {"4.1": 10, "4.2": 13, "4.3": 1},
    "policies": {"5.1": 13, "5.2": 13, "5.3": 2, "5.4": 2, "5.5": 1, "5.7": 4},
}
STATUSES = ("PASS", "FAIL", "WARN", "INFO")
POLICY_API_CHECKS = ("5.1.1", "5.1.3", "5.1.5", "5.1.6")
POLICY_SCOPE_REASON = "Cluster policy API inspection not performed."
ERROR = "Node assessment did not produce a complete validated report."
# Only our literal validation conditions may select a public reason. Never
# classify an arbitrary ValueError by its text (URLs and native errors can leak).
VALIDATION_CODES = {
    "Invalid report node name": "INVALID_INPUT",
    "Policies require a server": "INVALID_INPUT",
    "Invalid source URL": "INVALID_SOURCE",
    "Invalid source port": "INVALID_SOURCE",
    "Source did not return HTTP 200": "SOURCE_DOWNLOAD_FAILED",
    "Archive size mismatch": "ARCHIVE_INVALID",
    "Archive digest mismatch": "ARCHIVE_INVALID",
    "Archive identity mismatch": "ARCHIVE_INVALID",
    "Unsafe archive path": "ARCHIVE_INVALID",
    "Invalid pinned archive member": "ARCHIVE_INVALID",
    "Unreadable pinned archive member": "ARCHIVE_INVALID",
    "Pinned member digest mismatch": "ARCHIVE_INVALID",
    "Missing pinned archive members": "ARCHIVE_INVALID",
    "Unsafe installation metadata": "UNSAFE_METADATA",
    "Installed file too large": "INSTALLATION_DRIFT",
    "Installed file digest mismatch": "INSTALLATION_DRIFT",
    "Installation file set mismatch": "INSTALLATION_DRIFT",
    "Installed source URL drift": "INSTALLATION_DRIFT",
    "Installation appeared during preparation": "INSTALLATION_DRIFT",
    "Installation verification failed": "INSTALLATION_DRIFT",
    "Unsafe kubelet link metadata": "KUBELET_IDENTITY_INVALID",
    "Unexpected kubelet link target": "KUBELET_IDENTITY_INVALID",
    "Unexpected RKE2 data root": "KUBELET_IDENTITY_INVALID",
    "Unexpected RKE2 runtime bin target": "KUBELET_IDENTITY_INVALID",
    "Native kubelet is not executable": "KUBELET_IDENTITY_INVALID",
    "Require one running native kubelet": "KUBELET_IDENTITY_INVALID",
    "Running kubelet differs from installed binary": "KUBELET_IDENTITY_INVALID",
    "Unsupported actual kubelet version": "KUBELET_VERSION_UNSUPPORTED",
    "Native command output limit exceeded": "NATIVE_COMMAND_FAILED",
    "Native command failed": "NATIVE_COMMAND_FAILED",
    "Unexpected Pod service-account mount": "API_SOURCE_PRESENT",
    "API clients must be absent from the scanner PATH": "API_SOURCE_PRESENT",
    "Require root on Linux amd64": "UNSUPPORTED_PLATFORM",
    "Missing native read dependency": "DEPENDENCY_MISSING",
    "Unsupported actual RKE2 version": "RKE2_VERSION_UNSUPPORTED",
    "RKE2 unit is not running": "RKE2_NOT_RUNNING",
    "Unsupported RKE2 launch arguments": "RKE2_IDENTITY_INVALID",
    "Running RKE2 differs from installed binary": "RKE2_IDENTITY_INVALID",
    "Unsupported RKE2 process arguments": "RKE2_IDENTITY_INVALID",
    "Missing or unsupported Kubernetes process": "KUBERNETES_PROCESS_MISSING",
    "Unreadable benchmark dependency": "DEPENDENCY_UNREADABLE",
}


class ValidationError(ValueError):
    """A fixed literal condition from this module, not an external exception."""


class NativeTimeoutError(TimeoutError):
    """The bounded native command exceeded its deadline."""


def validation_code(error):
    if isinstance(error, ValidationError) and len(error.args) == 1 and isinstance(error.args[0], str):
        return VALIDATION_CODES.get(error.args[0], "VALIDATION_FAILED")
    if isinstance(error, FileNotFoundError):
        return "MISSING_PATH"
    if isinstance(error, PermissionError):
        return "PERMISSION_DENIED"
    if isinstance(error, (NativeTimeoutError, subprocess.SubprocessError)):
        return "NATIVE_COMMAND_FAILED"
    if isinstance(error, urllib.error.URLError):
        return "SOURCE_DOWNLOAD_FAILED"
    return "VALIDATION_FAILED"


class AuditError(ValueError):
    """Structurally complete native results with a failed audit, kept private."""

    def __init__(self, results):
        super().__init__("Native audit execution failed")
        self.results = results


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def source_url(value, redirect=False):
    require(isinstance(value, str) and 0 < len(value) <= 4096
            and value.isascii() and not re.search(r"[\s\\\x00-\x1f\x7f]", value), "Invalid source URL")
    parsed = urllib.parse.urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username
            and not parsed.password and "@" not in parsed.netloc and not parsed.fragment
            and (redirect or not parsed.query) and parsed.path.startswith("/"), "Invalid source URL")
    require(parsed.port is None or 1 <= parsed.port <= 65535, "Invalid source port")
    return value


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        source_url(newurl, redirect=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url):
    """No inherited proxy/auth handlers; bound the entire fetch, including DNS."""
    source_url(url)

    def expired(signum, frame):
        raise TimeoutError("Source download deadline exceeded")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, DOWNLOAD_TIMEOUT)
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), HTTPSRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )
        request = urllib.request.Request(url, headers={"User-Agent": "platform-config-kube-bench/0.16.0"})
        with opener.open(request, timeout=10) as response:
            require(response.status == 200, "Source did not return HTTP 200")
            data = response.read(ARCHIVE_SIZE + 1)
        require(len(data) == ARCHIVE_SIZE, "Archive size mismatch")
        require(hashlib.sha256(data).hexdigest() == ARCHIVE_SHA256, "Archive digest mismatch")
        return data
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def unpack(data):
    require(len(data) == ARCHIVE_SIZE and hashlib.sha256(data).hexdigest() == ARCHIVE_SHA256,
            "Archive identity mismatch")
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            name = member.name
            path = PurePosixPath(name)
            require(not path.is_absolute() and ".." not in path.parts and "\\" not in name,
                    "Unsafe archive path")
            if name not in PINS:
                continue
            require(name not in contents and member.isreg() and not member.issparse()
                    and 0 < member.size <= FILE_LIMIT, "Invalid pinned archive member")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValidationError("Unreadable pinned archive member")
            with stream:
                content = stream.read(FILE_LIMIT + 1)
            require(len(content) == member.size and hashlib.sha256(content).hexdigest() == PINS[name],
                    "Pinned member digest mismatch")
            contents[name] = content
    require(contents.keys() == PINS.keys(), "Missing pinned archive members")
    return contents


def protected(details, directory=False, mode=None):
    require((stat.S_ISDIR(details.st_mode) if directory else stat.S_ISREG(details.st_mode))
            and (details.st_uid, details.st_gid) == OWNER
            and not stat.S_IMODE(details.st_mode) & 0o7022
            and (directory or details.st_nlink == 1)
            and (mode is None or stat.S_IMODE(details.st_mode) == mode), "Unsafe installation metadata")


def read_pinned(path, digest=None, mode=0o644):
    protected(path.lstat(), mode=mode)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        protected(os.fstat(stream.fileno()), mode=mode)
        data = stream.read(FILE_LIMIT + 1)
    require(len(data) <= FILE_LIMIT, "Installed file too large")
    if digest is not None:
        require(hashlib.sha256(data).hexdigest() == digest, "Installed file digest mismatch")
    return data


def protected_link(path, target=None):
    details = path.lstat()
    require(stat.S_ISLNK(details.st_mode) and (details.st_uid, details.st_gid) == OWNER
            and stat.S_IMODE(details.st_mode) == 0o777 and details.st_nlink == 1,
            "Unsafe kubelet link metadata")
    value = os.readlink(path)
    require(target is None or value == str(target), "Unexpected kubelet link target")
    return value


def native_kubelet():
    """Authenticate the fixed RKE2 runtime link, never search for an executable."""
    require(VAR in DATA.parents, "Unexpected RKE2 data root")
    for directory in (DATA, *DATA.parents):
        protected(directory.lstat(), directory=True)
        if directory == VAR:
            break
    # RKE2 bootstrap.Stage links dataDir/bin to dataDir/data/<refDigest>/bin.
    value = protected_link(DATA / "bin")
    directory = Path(value)
    require(str(directory) == value and directory.name == "bin"
            and directory.parent.parent == DATA / "data"
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,159}", directory.parent.name),
            "Unexpected RKE2 runtime bin target")
    for parent in (DATA / "data", directory.parent, directory):
        protected(parent.lstat(), directory=True)
    executable = directory / "kubelet"
    protected(executable.lstat())
    require(os.access(executable, os.X_OK), "Native kubelet is not executable")
    pids = run([PS, "-C", "kubelet", "-o", "pid=", "--no-headers"]).decode().split()
    require(len(pids) == 1 and re.fullmatch(r"[1-9][0-9]*", pids[0]), "Require one running native kubelet")
    process = PROC / pids[0]
    protected(process.lstat(), directory=True)
    require(os.readlink(process / "exe") == str(executable)
            and os.path.samefile(process / "exe", executable), "Running kubelet differs from installed binary")
    require(run([str(executable), "--version"], limit=4096).strip() == ("Kubernetes " + KUBELET_VERSION).encode(),
            "Unsupported actual kubelet version")
    return executable


def installation(url):
    source_url(url)
    for parent in (BASE, ROOT.parent):
        if parent == ROOT.parent and not os.path.lexists(parent):
            continue
        protected(parent.lstat(), directory=True)
    if not os.path.lexists(ROOT):
        return False
    for directory, expected in {
        ROOT: {"kube-bench", "cfg", "source-url", "bin"},
        ROOT / "bin": {"kubelet"},
        ROOT / "cfg": {"config.yaml", BENCHMARK},
        ROOT / "cfg" / BENCHMARK: {"config.yaml", *(target + ".yaml" for target in COVERAGE)},
    }.items():
        protected(directory.lstat(), directory=True, mode=0o755)
        require({item.name for item in directory.iterdir()} == expected, "Installation file set mismatch")
    protected_link(ROOT / "bin/kubelet", DATA / "bin/kubelet")
    require(read_pinned(ROOT / "source-url", mode=0o600) == (url + "\n").encode(), "Installed source URL drift")
    for name, digest in PINS.items():
        read_pinned(ROOT / name, digest, 0o755 if name == "kube-bench" else 0o644)
    return True


def prepare(url, check=False):
    native_kubelet()
    if installation(url):
        return False
    if check:
        return True
    contents = unpack(download(url))
    # No target writes until the archive and every selected member authenticate.
    if not ROOT.parent.exists():
        ROOT.parent.mkdir(mode=0o755)
        ROOT.parent.chmod(0o755)
    protected(ROOT.parent.lstat(), directory=True)
    stage = Path(tempfile.mkdtemp(prefix=".prepare-", dir=ROOT.parent))
    try:
        for directory in (stage / "cfg", stage / "cfg" / BENCHMARK, stage / "bin"):
            directory.mkdir(mode=0o755)
            directory.chmod(0o755)
        (stage / "bin/kubelet").symlink_to(DATA / "bin/kubelet")
        for name, content in {**contents, "source-url": (url + "\n").encode()}.items():
            with (stage / name).open("xb") as stream:
                stream.write(content)
                os.fchmod(stream.fileno(), 0o755 if name == "kube-bench" else 0o600 if name == "source-url" else 0o644)
        stage.chmod(0o755)
        require(not os.path.lexists(ROOT), "Installation appeared during preparation")
        stage.rename(ROOT)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    require(installation(url), "Installation verification failed")
    return True


def scanner_environment():
    return dict(ENV, PATH=str(ROOT / "bin") + ":" + ENV["PATH"])


def run(argv, timeout=10, limit=OUTPUT_LIMIT, scanner=False):
    """Bound output and wall time, killing the entire owned process group."""
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=scanner_environment() if scanner else ENV,
                               cwd="/", start_new_session=True)
    assert process.stdout is not None and process.stderr is not None
    output = bytearray()
    size = 0
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for stream in (process.stdout, process.stderr):
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise NativeTimeoutError("Native command deadline exceeded")
                for key, _ in selector.select(min(remaining, 0.2)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    size += len(chunk)
                    require(size <= limit, "Native command output limit exceeded")
                    if key.fileobj is process.stdout:
                        output.extend(chunk)
        require(process.wait(timeout=max(0.001, deadline - time.monotonic())) == 0, "Native command failed")
        return bytes(output)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


def no_api_sources():
    # v0.16.0 probes the platform even with --benchmark: cmd/util.go can run
    # oc/kubectl version, and kubernetes_version.go reads this fixed Pod mount.
    # Keep those startup paths unavailable as well as skipping the API audits.
    require(not os.path.lexists(SERVICE_ACCOUNT), "Unexpected Pod service-account mount")
    require(all(shutil.which(name, path=scanner_environment()["PATH"]) is None for name in ("kubectl", "oc")),
            "API clients must be absent from the scanner PATH")


def prerequisites(role):
    require(os.geteuid() == OWNER[0] and platform.system() == "Linux" and platform.machine() == "x86_64",
            "Require root on Linux amd64")
    protected(Path(RKE2).lstat())
    no_api_sources()
    for name in DEPENDENCIES:
        executable = shutil.which(name, path=ENV["PATH"])
        if executable is None:
            raise ValidationError("Missing native read dependency")
        protected(Path(executable).resolve().stat())
    version = run([RKE2, "--version"]).decode("utf-8").splitlines()
    match = re.fullmatch(r"rke2 version (v\S+) \([^\r\n]+\)", version[0] if version else "")
    if match is None or match[1] != RKE2_VERSION:
        raise ValidationError("Unsupported actual RKE2 version")
    state = run([SYSTEMCTL, "show", "rke2-" + role + ".service",
                 "--property=LoadState,ActiveState,SubState,MainPID,ExecStart"]).decode("utf-8")
    fields = dict(line.split("=", 1) for line in state.splitlines())
    require(fields.get("LoadState") == "loaded" and fields.get("ActiveState") == "active"
            and fields.get("SubState") == "running" and re.fullmatch(r"[1-9][0-9]*", fields.get("MainPID", "")),
            "RKE2 unit is not running")
    # Match the narrow native launch/title contract used by ingress-none. A
    # mutable SetProcTitle string is role evidence, not launch authorization.
    starts = re.findall(r"path=([^ ;]+) ; argv\[\]=([^;]+) ;", fields.get("ExecStart", ""))
    require(starts in ([(RKE2, RKE2 + " " + role)], [(RKE2, RKE2 + " " + role + " ")]),
            "Unsupported RKE2 launch arguments")
    process = PROC / fields["MainPID"]
    require(os.readlink(process / "exe") == RKE2 and os.path.samefile(process / "exe", RKE2),
            "Running RKE2 differs from installed binary")
    with (process / "cmdline").open("rb") as stream:
        command_line = stream.read(65537)
    require(len(command_line) <= 65536 and command_line.endswith(b"\0"), "Unsupported RKE2 process arguments")
    args = command_line.rstrip(b"\0").split(b"\0")
    require(args in ([RKE2.encode(), role.encode()], [b"rke2", role.encode()],
                     [(RKE2 + " " + role).encode()], [("rke2 " + role).encode()]),
            "Unsupported RKE2 process arguments")
    native_kubelet()
    components = ["kubelet", "kube-proxy"]
    files = [DATA / "agent/etc/kubelet.conf.d/00-rke2-defaults.conf",
             DATA / "agent/kubelet.kubeconfig", DATA / "agent/client-ca.crt"]
    if role == "server":
        components += ["kube-apiserver", "kube-scheduler", "kube-controller-manager", "etcd"]
        files += [DATA / ("agent/pod-manifests/" + name + ".yaml") for name in components[2:]]
        files += [DATA / "server/db/etcd/config", DATA / "server/cred/admin.kubeconfig",
                  DATA / "server/cred/scheduler.kubeconfig", DATA / "server/cred/controller.kubeconfig"]
    for component in components:
        commands = run([PS, "-C", component, "-o", "cmd", "--no-headers"]).decode("utf-8").splitlines()
        # ps -C can also select unrelated processes sharing Linux's truncated
        # comm (e.g. Calico kube-controllers). Only exact argv[0] basenames count.
        commands = [line for line in commands if line.split() and os.path.basename(line.split()[0]) == component]
        require(commands, "Missing or unsupported Kubernetes process")
    # Check readability without reading or returning kubeconfig/credential bytes.
    for path in files:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Unreadable benchmark dependency")
    return match[1]


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def totals(value, counts, prefix):
    require(isinstance(value, dict), "Invalid totals")
    for status in STATUSES:
        number = value.get(prefix + status.lower())
        require(type(number) is int and number == counts[status], "Inconsistent result totals")


def parse_results(data, targets):
    def invalid_constant(value):
        raise ValueError("Invalid JSON constant")

    raw = json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    require(isinstance(raw, dict) and set(raw) == {"Controls", "Totals"}
            and isinstance(raw["Controls"], list), "Invalid native report")
    observed_targets = set()
    audit_error = False
    grand = dict.fromkeys(STATUSES, 0)
    for control in raw["Controls"]:
        require(isinstance(control, dict), "Invalid control")
        target = control.get("node_type")
        require(isinstance(target, str) and target in targets and target not in observed_targets
                and control.get("version") == BENCHMARK and isinstance(control.get("tests"), list),
                "Unexpected, duplicate or wrong-version target")
        observed_targets.add(target)
        observed_sections = set()
        subtotal = dict.fromkeys(STATUSES, 0)
        for section in control["tests"]:
            require(isinstance(section, dict), "Invalid section")
            section_id = section.get("section")
            require(isinstance(section_id, str) and section_id in COVERAGE[target]
                    and section_id not in observed_sections and isinstance(section.get("results"), list),
                    "Unexpected or duplicate section")
            observed_sections.add(section_id)
            expected = {section_id + "." + str(i) for i in range(1, COVERAGE[target][section_id] + 1)}
            seen = set()
            counts: dict[str, int] = dict.fromkeys(STATUSES, 0)
            for check in section["results"]:
                require(isinstance(check, dict), "Invalid check")
                number, status = check.get("test_number"), check.get("status")
                require(isinstance(number, str) and number in expected and number not in seen
                        and isinstance(status, str) and status in STATUSES, "Invalid, duplicate or unexpected finding")
                if target == "policies" and number in POLICY_API_CHECKS:
                    require(status == "INFO", "API-dependent policy checks must be not assessed (INFO)")
                reason = check.get("reason", "")
                require(isinstance(reason, str), "Invalid native audit reason type")
                if reason in ("Test marked as skip", "Test marked as a manual test"):
                    expected_type, expected_status = ("skip", "INFO") if reason == "Test marked as skip" else ("manual", "WARN")
                    require(check.get("type") == expected_type and status == expected_status,
                            "Inconsistent native manual or skip reason")
                elif reason:
                    audit_error = True
                seen.add(number)
                counts[status] += 1
            require(seen == expected, "Incomplete check coverage")
            totals(section, counts, "")
            for status in STATUSES:
                subtotal[status] += counts[status]
        require(observed_sections == COVERAGE[target].keys(), "Incomplete section coverage")
        totals(control, subtotal, "total_")
        for status in STATUSES:
            grand[status] += subtotal[status]
    require(observed_targets == set(targets), "Incomplete target coverage")
    totals(raw["Totals"], grand, "total_")
    if audit_error:
        raise AuditError(raw)
    return raw


def targets_for(role, policies):
    require(not policies or role == "server", "Policies require a server")
    return (["master", "etcd", "controlplane", "node"] if role == "server" else ["node"]) + (["policies"] if policies else [])


def envelope(node, role, policies):
    return {"schema": 1, "node": node, "role": role, "scanner_version": VERSION,
            "benchmark": BENCHMARK, "archive_sha256": ARCHIVE_SHA256,
            "not_assessed": ([{"test_number": number, "reason": POLICY_SCOPE_REASON}
                              for number in POLICY_API_CHECKS] if policies else []),
            "targets": targets_for(role, policies), "execution_status": "error", "error": ERROR}


def scanner_command(targets):
    return [str(ROOT / "kube-bench"), "run", "--config-dir=" + str(ROOT / "cfg"),
            "--config=" + str(ROOT / "cfg/config.yaml"), "--benchmark=" + BENCHMARK,
            "--targets=" + ",".join(targets),
            *(["--skip=" + ",".join(POLICY_API_CHECKS)] if "policies" in targets else []),
            "--json", "--exit-code=0"]


def assess(report, url):
    require(installation(url), "Scanner is not prepared")
    report["rke2_version"] = prerequisites(report["role"])
    require(shutil.which("kubelet", path=scanner_environment()["PATH"]) == str(ROOT / "bin/kubelet"),
            "Controlled kubelet discovery is unavailable")
    try:
        results = parse_results(run(scanner_command(report["targets"]), timeout=SCAN_TIMEOUT, scanner=True), report["targets"])
    except AuditError as error:
        # The no_log caller publishes these complete raw results only in its
        # private error envelope; no native reason is copied to the safe message.
        report["results"] = error.results
        raise
    require(installation(url), "Scanner changed during assessment")
    report.update(results=results, execution_status="complete")
    report.pop("error")


def main():
    module = AnsibleModule(
        argument_spec={
            "operation": {"type": "str", "choices": ["validate", "prepare", "assess"], "required": True},
            "archive_url": {"type": "raw", "required": True},
            "node": {"type": "str", "required": True},
            "node_role": {"type": "str", "choices": ["server", "agent"], "required": True},
            "policies": {"type": "bool", "default": False},
        }, supports_check_mode=True,
    )
    params = module.params
    report = None
    try:
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,249}", params["node"]), "Invalid report node name")
        targets_for(params["node_role"], params["policies"])
        if params["operation"] == "assess":
            report = envelope(params["node"], params["node_role"], params["policies"])
            require(not module.check_mode, "Assessment requires normal invocation")
            assess(report, params["archive_url"])
        else:
            source_url(params["archive_url"])
            prerequisites(params["node_role"])
            if params["operation"] == "prepare":
                module.exit_json(changed=prepare(params["archive_url"], check=module.check_mode), validation_code="OK")
            installation(params["archive_url"])
    except Exception as error:
        # Neither exception strings nor native stdout/stderr are safe log fields.
        if report is not None:
            module.fail_json(changed=False, msg=ERROR, report=report)
        module.fail_json(changed=False, msg="kube-bench prerequisite, source or installation validation failed",
                         validation_code=validation_code(error))
    module.exit_json(changed=False, **({"report": report} if report is not None else {"validation_code": "OK"}))


if __name__ == "__main__":
    main()
