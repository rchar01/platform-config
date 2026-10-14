from __future__ import annotations

import copy
import hashlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import select
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import threading
import time

import pytest
import yaml


ROLE = "roles/rke2_kube_bench"
MODULE = "library/platform_rke2_kube_bench.py"
URL = "https://mirror.example.test/kube-bench.tar.gz"
BENCHMARK = "rke2-cis-2.0"
CONTROL_VERSION = "cis-2.0"
BUNDLE_ID = "0.16.0-rke2-cis-2.0-security-scan-0.10.2-v1"
PRIVATE = "RAW_PRIVATE_FINDING_DO_NOT_LOG"
CREDENTIAL = "SYNTHETIC_CREDENTIAL_CONTENT_MUST_NOT_LEAVE_NODE"
CONTROLLER = "kube-controller-manager"
CALICO = "/usr/bin/kube-controllers --datastore=kubernetes"
# Independent fixture of the Rancher v0.10.2 YAML contract; no expected IDs are taken
# from the implementation being tested.
SECTIONS = {
    "master": [("1.1", 21), ("1.2", 30), ("1.3", 7), ("1.4", 2)],
    "etcd": [("2", 7)],
    "controlplane": [("3.1", 3), ("3.2", 2)],
    "node": [("4.1", 10), ("4.2", 14), ("4.3", 1)],
    "policies": [("5.1", 13), ("5.2", 12), ("5.3", 2), ("5.4", 2), ("5.5", 1), ("5.6", 4)],
}
STATUSES = ("PASS", "FAIL", "WARN", "INFO")
POLICY_API_CHECKS = ("5.1.1", "5.1.2", "5.1.3", "5.1.4", "5.1.5", "5.1.6",
                     "5.2.2", "5.2.3", "5.2.4", "5.2.5", "5.2.6")
POLICY_NOT_ASSESSED = [{"test_number": number, "reason": "Cluster policy API inspection not performed."}
                       for number in POLICY_API_CHECKS]


def load_module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def native(repo_root):
    return load_module(repo_root / ROLE / MODULE)


def native_report(targets):
    controls = []
    totals = {"total_" + value.lower(): 0 for value in STATUSES}
    for target in targets:
        control = {"node_type": target, "version": CONTROL_VERSION, "tests": [], **dict.fromkeys(totals, 0)}
        for section, count in SECTIONS[target]:
            group = {"section": section, "results": [], **{value.lower(): 0 for value in STATUSES}}
            for i in range(1, count + 1):
                number = f"{section}.{i}"
                status = "INFO" if number in POLICY_API_CHECKS else STATUSES[(i - 1) % len(STATUSES)]
                group["results"].append({"test_number": number, "status": status,
                                         "actual_value": PRIVATE, "test_desc": "Synthetic check"})
                group[status.lower()] += 1
                control["total_" + status.lower()] += 1
                totals["total_" + status.lower()] += 1
            control["tests"].append(group)
        controls.append(control)
    return {"Controls": controls, "Totals": totals}


def test_native_result_preserves_raw_findings_and_complete_coverage(native):
    for targets in (["node"], ["master", "etcd", "controlplane", "node"], list(SECTIONS)):
        report = native_report(targets)
        assert native.parse_results(json.dumps(report), targets) == report
        assert all(report["Totals"]["total_" + status.lower()] > 0 for status in STATUSES)
    assert sum(native_report(list(SECTIONS))["Totals"].values()) == 131
    assert sum(native_report(["node"])["Totals"].values()) == 25


@pytest.mark.parametrize("reason", [None, False, 1, [], {}, "failed to run: " + PRIVATE,
                                   "There are no tests", "No tests defined"])
def test_native_audit_errors_are_not_completed_findings(native, reason):
    report = native_report(["node"])
    check = report["Controls"][0]["tests"][0]["results"][1]
    assert check["status"] == "FAIL"
    check["reason"] = reason
    with pytest.raises(ValueError):
        native.parse_results(json.dumps(report), ["node"])


@pytest.mark.parametrize("reason,kind,status", [
    ("Test marked as skip", "skip", "INFO"),
    ("Test marked as a manual test", "manual", "WARN"),
])
def test_native_manual_skip_reasons_require_matching_type_and_status(native, reason, kind, status):
    report = native_report(["node"])
    control, section = report["Controls"][0], report["Controls"][0]["tests"][0]
    check = section["results"][0]
    previous = check["status"]
    check.update(reason=reason, type=kind, status=status)
    for value, prefix in ((section, ""), (control, "total_"), (report["Totals"], "total_")):
        value[prefix + previous.lower()] -= 1
        value[prefix + status.lower()] += 1
    assert native.parse_results(json.dumps(report), ["node"]) == report
    for wrong_type in (None, "", "automated", {"type": kind}):
        check["type"] = wrong_type
        with pytest.raises(ValueError, match="manual or skip reason"):
            native.parse_results(json.dumps(report), ["node"])
    check["type"] = kind
    check["status"] = "FAIL"
    with pytest.raises(ValueError, match="manual or skip reason"):
        native.parse_results(json.dumps(report), ["node"])


def test_native_audit_error_retains_only_complete_raw_results_privately(native):
    raw = native_report(["node"])
    raw["Controls"][0]["tests"][0]["results"][1]["reason"] = "failed to run: " + PRIVATE
    with pytest.raises(native.AuditError) as error:
        native.parse_results(json.dumps(raw), ["node"])
    assert error.value.results == raw
    assert PRIVATE not in str(error.value)
    raw["Totals"]["total_fail"] += 1
    with pytest.raises(ValueError) as error:
        native.parse_results(json.dumps(raw), ["node"])
    assert not isinstance(error.value, native.AuditError)


def test_preparation_includes_only_the_fixed_kubelet_discovery_link(installation):
    native, _, _ = installation
    native.prepare(URL)
    path = native.ROOT / "bin/kubelet"
    assert path.is_symlink()
    assert os.readlink(path) == str(native.DATA / "bin/kubelet")
    assert {entry.name for entry in path.parent.iterdir()} == {"kubelet"}
    assert native.scanner_environment()["PATH"].split(":")[0] == str(path.parent)
    assert shutil.which("kubelet", path=native.scanner_environment()["PATH"]) == str(path)
    assert native.native_kubelet() == (native.DATA / "bin/kubelet").resolve()


def test_kubelet_version_requires_the_pinned_downstream_build(installation):
    native, _, _ = installation
    assert native.native_kubelet().is_file()  # v1.35.5+rke2r2 from the hardened build
    (native.VAR / "kubelet-version").write_text("Kubernetes v1.35.5\n")
    with pytest.raises(ValueError, match="actual kubelet version"):
        native.native_kubelet()


@pytest.mark.parametrize("fault", ["link-target", "regular-file", "extra-client", "bin-mode"])
def test_scanner_kubelet_discovery_drift_is_not_repaired(installation, fault):
    native, _, _ = installation
    native.prepare(URL)
    path = native.ROOT / "bin/kubelet"
    if fault == "link-target":
        path.unlink()
        path.symlink_to(native.native_kubelet())  # even a resolving alias is not the fixed link
    elif fault == "regular-file":
        path.unlink()
        path.write_text("foreign")
    elif fault == "extra-client":
        (path.parent / "kubectl").write_text("foreign")
    else:
        path.parent.chmod(0o777)
    before = snapshot(native.ROOT)
    for check in (True, False):
        with pytest.raises(ValueError):
            native.prepare(URL, check=check)
    assert snapshot(native.ROOT) == before


@pytest.mark.parametrize("fault", ["relative-runtime", "foreign-runtime", "parent-mode", "binary-mode",
                                   "binary-link", "hardlink", "process", "version", "pid-set"])
def test_native_kubelet_authentication_precedes_installation(installation, fault):
    native, _, calls = installation
    executable = native.native_kubelet()
    if fault in ("relative-runtime", "foreign-runtime"):
        (native.DATA / "bin").unlink()
        (native.DATA / "bin").symlink_to("data/other/bin" if fault == "relative-runtime" else "/usr/bin")
    elif fault == "parent-mode":
        executable.parent.chmod(0o777)
    elif fault == "binary-mode":
        executable.chmod(0o777)
    elif fault == "binary-link":
        executable.unlink()
        executable.symlink_to("/bin/true")
    elif fault == "hardlink":
        os.link(executable, native.VAR / "other-link")
    elif fault == "process":
        (native.PROC / "102/exe").unlink()
        (native.PROC / "102/exe").symlink_to(native.PS)
    elif fault == "version":
        (native.VAR / "kubelet-version").write_text("Kubernetes v1.35.4\n")
    else:
        write_executable(Path(native.PS), "print('102 103')\n")
    for check in (True, False):
        with pytest.raises((ValueError, OSError)):
            native.prepare(URL, check=check)
    assert not native.ROOT.exists()
    assert calls == []


@pytest.mark.parametrize("number", POLICY_API_CHECKS)
@pytest.mark.parametrize("status", ["PASS", "FAIL", "WARN"])
def test_parser_rejects_policy_api_findings_even_when_totals_consistent(native, number, status):
    report = native_report(["policies"])
    control = report["Controls"][0]
    section = next(value for value in control["tests"] if number.startswith(value["section"] + "."))
    check = next(value for value in section["results"] if value["test_number"] == number)
    check["status"] = status
    for value, prefix in ((section, ""), (control, "total_"), (report["Totals"], "total_")):
        value[prefix + "info"] -= 1
        value[prefix + status.lower()] += 1
    with pytest.raises(ValueError, match="not assessed"):
        native.parse_results(json.dumps(report), ["policies"])


@pytest.mark.parametrize("fault", [
    "target-missing", "target-duplicate", "target-extra", "target-version", "target-type",
    "section-missing", "section-duplicate", "section-extra", "section-type",
    "check-missing", "check-duplicate", "check-extra", "check-type", "check-number",
    "status", "status-type", "totals", "boolean-totals", "section-totals", "control-totals",
    "top-level", "list", "null-tests", "null-results",
])
def test_native_result_rejects_incomplete_ambiguous_or_inconsistent_reports(native, fault):
    report = native_report(["node"])
    control = report["Controls"][0]
    section = control["tests"][0]
    check = section["results"][0]
    if fault == "target-missing":
        report["Controls"] = []
    elif fault == "target-duplicate":
        report["Controls"].append(copy.deepcopy(control))
    elif fault == "target-extra":
        control["node_type"] = "master"
    elif fault == "target-version":
        control["version"] = "cis-1.9"
    elif fault == "target-type":
        control["node_type"] = []
    elif fault == "section-missing":
        control["tests"].pop()
    elif fault == "section-duplicate":
        control["tests"].append(copy.deepcopy(section))
    elif fault == "section-extra":
        section["section"] = "4.4"
    elif fault == "section-type":
        section["section"] = 4.1
    elif fault == "check-missing":
        section["results"].pop()
    elif fault == "check-duplicate":
        section["results"].append(copy.deepcopy(check))
    elif fault == "check-extra":
        check["test_number"] = "4.1.11"
    elif fault == "check-type":
        section["results"][0] = None
    elif fault == "check-number":
        check["test_number"] = 4
    elif fault == "status":
        check["status"] = "SKIP"
    elif fault == "status-type":
        check["status"] = False
    elif fault == "totals":
        report["Totals"]["total_warn"] += 1
    elif fault == "boolean-totals":
        report["Totals"]["total_info"] = True
    elif fault == "section-totals":
        section["fail"] = -1
    elif fault == "control-totals":
        control["total_pass"] = "6"
    elif fault == "top-level":
        report["extra"] = 1
    elif fault == "list":
        report = report["Controls"]
    elif fault == "null-tests":
        control["tests"] = None
    else:
        section["results"] = None
    with pytest.raises(ValueError):
        native.parse_results(json.dumps(report), ["node"])


@pytest.mark.parametrize("raw", [b"", b"not json", b'{"Controls":[]', b"{} {}", b"[]", b"null",
                                 b'{"Controls":[],"Controls":[],"Totals":{}}',
                                 b'{"Controls":[],"Totals":{"total_info":NaN}}'])
def test_native_parser_rejects_invalid_json(native, raw):
    with pytest.raises(ValueError):
        native.parse_results(raw, ["node"])


@pytest.mark.parametrize("value", [None, False, 3, [], "", "http://example.test/a", "file:///tmp/a",
                                   "https://user:password@example.test/a", "https://@example.test/a",
                                   "https://example.test/a?token=x", "https://example.test/a#x",
                                   "https://example.test/a\n", "https://example.test/with space",
                                   "https://example.test:bad/a", "https://example.test:70000/a",
                                   "https://example.test\\@elsewhere/a"])
def test_source_rejects_unsafe_or_nonliteral_urls(native, value):
    with pytest.raises(ValueError):
        native.source_url(value)


def test_source_allows_https_mirror_and_https_only_signed_release_redirects(native):
    assert native.source_url(URL) == URL
    signed = "https://release-assets.githubusercontent.com/asset?signature=synthetic"
    assert native.source_url(signed, redirect=True) == signed
    for url in ("http://elsewhere.test/asset", "https://user:pass@elsewhere.test/asset"):
        with pytest.raises(ValueError):
            native.HTTPSRedirect().redirect_request(None, None, 302, "redirect", {}, url)


def make_archive(contents, extra=(), override=None):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, content in contents.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            if override:
                override(member)
            archive.addfile(member, io.BytesIO(content))
        for member, content in extra:
            archive.addfile(member, io.BytesIO(content))
    return stream.getvalue()


def fixture_pins(native, monkeypatch, data, contents, config_data=None):
    monkeypatch.setattr(native, "ARCHIVE_SHA256", hashlib.sha256(data).hexdigest())
    monkeypatch.setattr(native, "ARCHIVE_SIZE", len(data))
    source_pins = {name: hashlib.sha256(value).hexdigest() for name, value in contents.items()}
    monkeypatch.setattr(native, "SOURCE_PINS", source_pins)
    pins = dict(source_pins)
    if native.MASTER_CONFIG in contents:
        pins[native.MASTER_CONFIG] = hashlib.sha256(
            contents[native.MASTER_CONFIG].replace(native.PULL_IMAGES_ORIGINAL, native.PULL_IMAGES_ADAPTED)
        ).hexdigest()
    monkeypatch.setattr(native, "PINS", pins)
    if config_data is not None:
        monkeypatch.setattr(native, "CONFIG_ARCHIVE_SHA256", hashlib.sha256(config_data).hexdigest())
        monkeypatch.setattr(native, "CONFIG_ARCHIVE_SIZE", len(config_data))


def fixture_contents(native):
    contents = {name: (name + " synthetic bytes\n").encode() for name in native.SOURCE_PINS}
    contents[native.MASTER_CONFIG] += native.PULL_IMAGES_ORIGINAL
    return contents


def fixture_archives(native, contents):
    return (make_archive({"kube-bench": contents["kube-bench"]}),
            make_archive({native.CONFIG_ARCHIVE_PREFIX + name: data
                          for name, data in contents.items() if name != "kube-bench"}))


@pytest.fixture
def installation(native, tmp_path, monkeypatch):
    base = tmp_path / "opt"
    base.mkdir(mode=0o755)
    monkeypatch.setattr(native, "BASE", base)
    monkeypatch.setattr(native, "ROOT", base / "platform-kube-bench" / BUNDLE_ID)
    monkeypatch.setattr(native, "OWNER", (os.geteuid(), os.getegid()))
    make_native_kubelet(tmp_path)
    monkeypatch.setattr(native, "VAR", tmp_path)
    monkeypatch.setattr(native, "DATA", tmp_path / "data")
    monkeypatch.setattr(native, "PROC", tmp_path / "proc")
    monkeypatch.setattr(native, "PS", str(tmp_path / "bin/ps"))
    contents = fixture_contents(native)
    data, config_data = fixture_archives(native, contents)
    fixture_pins(native, monkeypatch, data, contents, config_data)
    calls = []

    def fetch(url, *, configuration=False):
        calls.append(url)
        return config_data if configuration else data

    monkeypatch.setattr(native, "download", fetch)
    installed_contents = dict(contents)
    installed_contents[native.MASTER_CONFIG] = contents[native.MASTER_CONFIG].replace(
        native.PULL_IMAGES_ORIGINAL, native.PULL_IMAGES_ADAPTED)
    return native, installed_contents, calls


def snapshot(root):
    return {str(path.relative_to(root)): (path.lstat().st_mode, path.lstat().st_mtime_ns,
                                         path.read_bytes() if path.is_file() else None)
            for path in root.rglob("*")}


def test_synthetic_prepare_check_is_offline_idempotent_and_exact(installation):
    native, contents, calls = installation
    before = snapshot(native.BASE)
    assert native.prepare(URL, check=True) is True
    assert snapshot(native.BASE) == before
    assert calls == []
    assert native.prepare(URL) is True
    assert calls == [URL, native.CONFIG_ARCHIVE_URL]
    for name, data in contents.items():
        assert (native.ROOT / name).read_bytes() == data
    before = snapshot(native.BASE)
    assert native.prepare(URL) is False
    assert native.prepare(URL, check=True) is False
    assert snapshot(native.BASE) == before
    assert calls == [URL, native.CONFIG_ARCHIVE_URL]


def test_preparation_publishes_exact_modes_under_restrictive_umask(installation):
    native, _, _ = installation
    previous = os.umask(0o077)
    try:
        assert native.prepare(URL) is True
        assert native.installation(URL) is True
        assert native.prepare(URL) is False
    finally:
        os.umask(previous)


@pytest.mark.parametrize("fault", ["bytes", "mode", "symlink", "hardlink", "extra", "missing", "directory", "source",
                                   "config-source", "config-source-bytes"])
def test_existing_installation_drift_is_never_repaired(installation, fault):
    native, _, calls = installation
    native.prepare(URL)
    path = native.ROOT / "cfg/config.yaml"
    url = URL
    config_url = native.CONFIG_ARCHIVE_URL
    if fault == "bytes":
        path.write_bytes(b"drift")
    elif fault == "mode":
        path.chmod(0o666)
    elif fault == "symlink":
        path.unlink()
        path.symlink_to(native.ROOT / "source-url")
    elif fault == "hardlink":
        os.link(path, native.BASE / "other-link")
    elif fault == "extra":
        (native.ROOT / "cfg/foreign.yaml").write_text("unknown")
    elif fault == "missing":
        path.unlink()
    elif fault == "directory":
        (native.ROOT / "cfg").chmod(0o700)
    elif fault == "source":
        url = "https://different.example.test/archive"
    elif fault == "config-source":
        config_url = "https://different.example.test/config"
    else:
        (native.ROOT / "config-source-url").write_text("foreign\n")
    before = snapshot(native.BASE)
    for check in (True, False):
        with pytest.raises(ValueError):
            native.prepare(url, config_url, check=check)
    assert snapshot(native.BASE) == before
    assert calls == [URL, native.CONFIG_ARCHIVE_URL]


def test_failed_source_authentication_makes_no_installation_writes(installation, monkeypatch):
    native, _, _ = installation
    monkeypatch.setattr(native, "download", lambda url: b"wrong source")
    before = snapshot(native.BASE)
    with pytest.raises(ValueError, match="identity"):
        native.prepare(URL)
    assert snapshot(native.BASE) == before


def test_new_bundle_is_prepared_beside_retained_cis19_without_rewriting_it(installation):
    native, _, calls = installation
    legacy = native.ROOT.parent / "0.16.0"
    legacy.mkdir(parents=True, mode=0o755)
    (legacy / "kube-bench").write_bytes(b"retained previous scanner")
    (legacy / "source-url").write_text(URL + "\n")
    before = snapshot(legacy)
    assert native.prepare(URL, check=True) is True
    assert calls == [] and snapshot(legacy) == before
    assert native.prepare(URL) is True
    assert native.prepare(URL) is False
    assert native.prepare(URL, check=True) is False
    assert snapshot(legacy) == before
    assert native.ROOT.name == BUNDLE_ID and native.ROOT != legacy


def test_bad_configuration_after_valid_binary_download_never_publishes(installation, monkeypatch):
    native, _, calls = installation
    fetch = native.download

    def damaged(url, *, configuration=False):
        data = fetch(url, configuration=configuration)
        return b"wrong configuration" if configuration else data

    monkeypatch.setattr(native, "download", damaged)
    before = snapshot(native.BASE)
    with pytest.raises(ValueError, match="identity"):
        native.prepare(URL)
    assert calls == [URL, native.CONFIG_ARCHIVE_URL]
    assert snapshot(native.BASE) == before


@pytest.mark.parametrize("fault", ["traversal", "absolute", "duplicate", "symlink", "hardlink", "missing", "digest", "prefix"])
def test_configuration_archive_authenticates_exact_members_before_adaptation(native, monkeypatch, fault):
    contents = fixture_contents(native)
    selected = native.CONFIG_ARCHIVE_PREFIX + native.MASTER_CONFIG
    archive_contents = {native.CONFIG_ARCHIVE_PREFIX + name: content
                        for name, content in contents.items() if name != "kube-bench"}
    extra = []
    member_override = None
    if fault in ("traversal", "absolute", "duplicate"):
        member = tarfile.TarInfo({"traversal": "../outside", "absolute": "/outside", "duplicate": selected}[fault])
        member.size = 1
        extra.append((member, b"x"))
    elif fault in ("symlink", "hardlink"):
        def override(member):
            if member.name == selected:
                member.type = tarfile.SYMTYPE if fault == "symlink" else tarfile.LNKTYPE
                member.linkname = "/bin/true"
        member_override = override
    elif fault == "missing":
        del archive_contents[selected]
    elif fault == "digest":
        archive_contents[selected] = b"wrong source"
    else:
        archive_contents = {name.replace(native.CONFIG_ARCHIVE_PREFIX, "foreign/package/"): content
                            for name, content in archive_contents.items()}
    data = make_archive(archive_contents, extra, member_override)
    fixture_pins(native, monkeypatch, b"binary archive", contents, data)
    with pytest.raises(ValueError):
        native.unpack(data, configuration=True)


def test_adapter_requires_exact_input_and_exact_installed_digest(native, monkeypatch):
    original = b"prefix\n" + native.PULL_IMAGES_ORIGINAL + b"suffix\n"
    adapted = b"prefix\n" + native.PULL_IMAGES_ADAPTED + b"suffix\n"
    monkeypatch.setitem(native.PINS, native.MASTER_CONFIG, hashlib.sha256(adapted).hexdigest())
    contents = {native.MASTER_CONFIG: original, "cfg/config.yaml": b"unchanged"}
    assert native.adapt_configuration(contents) == {**contents, native.MASTER_CONFIG: adapted}
    assert contents[native.MASTER_CONFIG] == original
    for invalid in (b"foreign", original + native.PULL_IMAGES_ORIGINAL):
        with pytest.raises(ValueError, match="adapter input"):
            native.adapt_configuration({native.MASTER_CONFIG: invalid})
    monkeypatch.setitem(native.PINS, native.MASTER_CONFIG, "0" * 64)
    with pytest.raises(ValueError, match="Adapted benchmark digest"):
        native.adapt_configuration(contents)


@pytest.mark.parametrize("fault", ["traversal", "absolute", "duplicate", "symlink", "missing", "digest"])
def test_unpack_only_authenticates_pinned_regular_members(native, monkeypatch, fault):
    contents = {name: name.encode() for name in native.PINS}
    extra = []
    member_override = None
    if fault in ("traversal", "absolute", "duplicate"):
        member = tarfile.TarInfo({"traversal": "../outside", "absolute": "/outside", "duplicate": "kube-bench"}[fault])
        member.size = 1
        extra.append((member, b"x"))
    if fault == "symlink":
        def override(member):
            if member.name == "kube-bench":
                member.type = tarfile.SYMTYPE
                member.linkname = "/bin/true"
        member_override = override
    archive_contents = dict(contents)
    if fault == "missing":
        archive_contents.pop("kube-bench")
    elif fault == "digest":
        archive_contents["kube-bench"] = b"wrong bytes"
    data = make_archive(archive_contents, extra, member_override)
    fixture_pins(native, monkeypatch, data, contents)
    with pytest.raises(ValueError):
        native.unpack(data)


def test_timeout_kills_descendants_and_output_is_bounded(native, tmp_path):
    pidfile = tmp_path / "child.pid"
    child = "import os,time; from pathlib import Path; Path(%r).write_text(str(os.getpid())); time.sleep(30)" % str(pidfile)
    parent = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',%r]); time.sleep(30)" % child
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        native.run([sys.executable, "-c", parent], timeout=0.5)
    assert time.monotonic() - started < 3
    pid = int(pidfile.read_text())
    for _ in range(100):
        status = Path(f"/proc/{pid}/stat")
        if not status.exists() or status.read_text().split(") ", 1)[1].startswith("Z "):
            break
        time.sleep(0.01)
    else:
        pytest.fail("scanner descendant survived timeout")
    with pytest.raises(ValueError, match="output limit"):
        native.run([sys.executable, "-c", "print('x' * 10000)"], limit=64)


def test_native_commands_have_no_inherited_credentials_or_config(native, monkeypatch):
    monkeypatch.setenv("KUBE_BENCH_SKIP", "1,2,3,4,5")
    monkeypatch.setenv("KUBECONFIG", "/private/admin.kubeconfig")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic")
    observed = json.loads(native.run([sys.executable, "-c", "import os,json; print(json.dumps(dict(os.environ)))"]))
    assert observed == native.ENV


def module_result(module, monkeypatch, operation, check=True):
    """Exercise the real module entry point, retaining its exact public payload."""
    from types import SimpleNamespace

    class Result(BaseException):
        def __init__(self, failed, payload):
            self.failed, self.payload = failed, payload

    def finish(failed, payload):
        raise Result(failed, payload)

    monkeypatch.setattr(module, "AnsibleModule", lambda **kwargs: SimpleNamespace(
        params=dict(operation=operation, node="server-01", node_role="server", policies=True, archive_url=URL,
                    config_archive_url=module.CONFIG_ARCHIVE_URL),
        check_mode=check,
        exit_json=lambda **payload: finish(False, payload),
        fail_json=lambda **payload: finish(True, payload),
    ))
    with pytest.raises(Result) as result:
        module.main()
    return result.value


def test_module_failure_codes_never_trust_generic_exception_text_or_attributes(native, monkeypatch):
    spoofed = RuntimeError(PRIVATE)
    setattr(spoofed, "validation_code", "KUBERNETES_PROCESS_MISSING")
    for error, code in (
        (ValueError("Missing or unsupported Kubernetes process"), "VALIDATION_FAILED"),
        (spoofed, "VALIDATION_FAILED"),
        (native.ValidationError(PRIVATE), "VALIDATION_FAILED"),
        (FileNotFoundError(CREDENTIAL), "MISSING_PATH"),
        (PermissionError(CREDENTIAL), "PERMISSION_DENIED"),
        (subprocess.CalledProcessError(23, [CREDENTIAL], output=PRIVATE, stderr=PRIVATE), "NATIVE_COMMAND_FAILED"),
        (subprocess.TimeoutExpired([CREDENTIAL], 1, output=PRIVATE, stderr=PRIVATE), "NATIVE_COMMAND_FAILED"),
        (native.NativeTimeoutError(PRIVATE), "NATIVE_COMMAND_FAILED"),
        (native.urllib.error.URLError(CREDENTIAL), "SOURCE_DOWNLOAD_FAILED"),
        (native.ValidationError("Missing or unsupported Kubernetes process"), "KUBERNETES_PROCESS_MISSING"),
    ):
        def reject(role):
            raise error

        monkeypatch.setattr(native, "prerequisites", reject)
        for operation in ("validate", "prepare"):
            result = module_result(native, monkeypatch, operation)
            assert result.failed
            assert result.payload == dict(
                changed=False, validation_code=code,
                msg="kube-bench prerequisite, source or installation validation failed",
            )
            assert PRIVATE not in json.dumps(result.payload)
            assert CREDENTIAL not in json.dumps(result.payload)


def test_installed_release_pins_are_not_inventory_selectors(native):
    assert native.VERSION == "0.16.0"
    assert native.ROOT == Path("/opt/platform-kube-bench") / BUNDLE_ID
    assert native.BENCHMARK == BENCHMARK and native.CONTROL_VERSION == CONTROL_VERSION
    assert native.ARCHIVE_SIZE == 16844101
    assert native.ARCHIVE_SHA256 == "82dbc7e598740dc9344d41f8ad0b8210d57c4c00bdb2c5f1d8a69a2b98baddcf"
    assert native.CONFIG_VERSION == "0.10.2"
    assert native.CONFIG_REVISION == "2463e9f9e373c385c50ad4f4a254a0d7ad5149dd"
    assert native.CONFIG_ARCHIVE_SIZE == 422217
    assert native.CONFIG_ARCHIVE_SHA256 == "4f9b4a6797d90ccb0637607f19f290a8b3aea286a4530b17919cc323c3d03c5c"
    assert native.SOURCE_PINS == {
        "kube-bench": "cdd178c8ca0c3f124c8d22b3d5cf24b18789d5a6670d48a5e709194e6b2003a0",
        "cfg/config.yaml": "ef93b842a4094957bcc8a234524f80c44ae271d7b8f89821b5410e5470d6e1c2",
        "cfg/rke2-cis-2.0/config.yaml": "a78372e70eca3d0db03158c6c59815ea4307272f4a711b94cd07f970ec22628a",
        "cfg/rke2-cis-2.0/controlplane.yaml": "88decae43ec3d125dbe0fd0f9fe0b4b981bdfa56384dea05ead250a23607e059",
        "cfg/rke2-cis-2.0/etcd.yaml": "2423a882e3a2859d37275eec4cff82e24af6378dba72698fa20e157c4b428336",
        "cfg/rke2-cis-2.0/master.yaml": "bde098f537947c38684d87e12fe4f564654a8564b5c91a03381aca0b7d6aa916",
        "cfg/rke2-cis-2.0/node.yaml": "7e3196515956e5d32e38f0c223a7419ff16e52114a37746ac5ce829b6ad60989",
        "cfg/rke2-cis-2.0/policies.yaml": "f0ea4019cd5a98696ba70d0355026d5a37acc5f74bd628e9c606ecc53e9a51a9",
    }
    assert native.PINS == {**native.SOURCE_PINS,
                           "cfg/rke2-cis-2.0/master.yaml": "efcaa6644ada83577c1d69d7683891b3a8b18f4367c489afc9f0cc4dc37d751e"}
    assert native.targets_for("server", False) == ["master", "etcd", "controlplane", "node"]
    assert native.targets_for("server", True) == ["master", "etcd", "controlplane", "node", "policies"]
    assert native.targets_for("agent", False) == ["node"]


def test_fixed_policy_skips_and_not_assessed_envelope(native):
    for role, policies in (("server", True), ("server", False), ("agent", False)):
        report = native.envelope("node-01", role, policies)
        command = native.scanner_command(report["targets"])
        assert [arg for arg in command if arg.startswith("--skip")] == (
            ["--skip=" + ",".join(POLICY_API_CHECKS)] if policies else []
        )
        assert report["not_assessed"] == (POLICY_NOT_ASSESSED if policies else [])
    assert "kubectl" not in native.DEPENDENCIES and "jq" not in native.DEPENDENCIES
    assert "/var/lib/rancher/rke2/bin" not in native.ENV["PATH"].split(":")


def test_startup_api_sources_are_rejected_without_reading_credentials(native, tmp_path, monkeypatch):
    binary = tmp_path / "bin"
    binary.mkdir()
    account = tmp_path / "serviceaccount"
    monkeypatch.setattr(native, "SERVICE_ACCOUNT", account)
    monkeypatch.setitem(native.ENV, "PATH", str(binary))
    native.no_api_sources()
    for name in ("kubectl", "oc"):
        executable = binary / name
        write_executable(executable, "raise RuntimeError('must never execute')\n")
        with pytest.raises(ValueError, match="API clients"):
            native.no_api_sources()
        executable.unlink()
    # Even a dangling mount/path is refused without opening any credential file.
    account.symlink_to(tmp_path / "absent")
    with pytest.raises(ValueError, match="service-account"):
        native.no_api_sources()


def test_controller_report_directory_validation(repo_root, tmp_path):
    guard = load_module(repo_root / ROLE / "library/platform_kube_bench_report_directory.py")
    report = tmp_path / "reports"
    report.mkdir(mode=0o700)
    guard.validate_directory(str(report))
    with pytest.raises(ValueError):
        guard.validate_directory("relative")
    with pytest.raises(ValueError):
        guard.validate_directory(str(report) + "/../reports")
    report.chmod(0o755)
    with pytest.raises(ValueError):
        guard.validate_directory(str(report))
    report.chmod(0o700)
    (report / "existing").touch()
    with pytest.raises(ValueError):
        guard.validate_directory(str(report))
    (report / "existing").unlink()
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError):
        guard.validate_directory(str(alias / "reports"))


@pytest.fixture
def https_source(isolated_test_dir, command_runner):
    root = isolated_test_dir / "https"
    root.mkdir()
    cert, key = root / "cert.pem", root / "key.pem"
    command_runner.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", key, "-out", cert,
    ]).assert_success()
    state = {"data": b"", "config_data": b"", "calls": 0, "delay": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            state["calls"] += 1
            time.sleep(state["delay"])
            try:
                self.send_response(200)
                data = state["config_data"] if self.path == "/config.tar.gz" else state["data"]
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ssl.SSLError):
                pass

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state, f"https://127.0.0.1:{server.server_port}/archive.tar.gz", cert
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.mark.parametrize("configuration", [False, True])
def test_target_https_fetch_enforces_trust_size_pin_and_deadline(native, https_source, monkeypatch, configuration):
    state, url, cert = https_source
    state["data"] = b"synthetic archive"
    fixture_pins(native, monkeypatch, state["data"], {})
    monkeypatch.setattr(native, "CONFIG_ARCHIVE_SIZE", len(state["data"]))
    monkeypatch.setattr(native, "CONFIG_ARCHIVE_SHA256", hashlib.sha256(state["data"]).hexdigest())
    with pytest.raises(OSError):
        native.download(url, configuration=configuration)
    assert state["calls"] == 0
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    assert native.download(url, configuration=configuration) == b"synthetic archive"
    state["data"] = b"different archive"
    with pytest.raises(ValueError, match="digest"):
        native.download(url, configuration=configuration)
    state["data"] = b"x" * 1000
    with pytest.raises(ValueError, match="size"):
        native.download(url, configuration=configuration)
    state["delay"] = 0.5
    monkeypatch.setattr(native, "DOWNLOAD_TIMEOUT", 0.1)
    with pytest.raises(TimeoutError):
        native.download(url, configuration=configuration)


def write_executable(path, body):
    path.write_text(f"#!{sys.executable}\n" + body)
    path.chmod(0o755)


def make_native_kubelet(host):
    """Model the native absolute RKE2 bin link and a single running executable."""
    (host / "bin").mkdir(exist_ok=True)
    runtime = host / "data/data/v1.35.5-rke2r2-0123456789ab/bin"
    runtime.mkdir(parents=True)
    (host / "data/bin").symlink_to(runtime, target_is_directory=True)
    (host / "kubelet-version").write_text("Kubernetes v1.35.5+rke2r2\n")
    write_executable(runtime / "kubelet", "import sys\nfrom pathlib import Path\n"
                     "assert sys.argv[1:] == ['--version']\n"
                     "host = Path(__file__).resolve().parents[4]\n"
                     "if (host / 'record-version').exists():\n"
                     "    with (host / 'version-called').open('a') as log: log.write(sys.argv[0] + '\\n')\n"
                     "print((host / 'kubelet-version').read_text(), end='')\n")
    process = host / "proc/102"
    process.mkdir(parents=True)
    (process / "exe").symlink_to(runtime / "kubelet")
    write_executable(host / "bin/ps", "import sys\nfrom pathlib import Path\n"
                     "host = Path(__file__).resolve().parents[1]\n"
                     "if (host / 'missing-process').exists(): sys.exit(1)\n"
                     "if 'pid=' in sys.argv: print('102'); sys.exit(0)\n"
                      "component = sys.argv[2] if sys.argv[1] in ['-C', '-fC'] else 'kube-apiserver'\n"
                      "if sys.argv[1:3] == ['-fC', 'kube-apiserver'] and (host / 'fail-apiserver-audit').exists():\n"
                      f"    print({PRIVATE!r}, file=sys.stderr); sys.exit(23)\n"
                      "if component == 'kube-controller-manager' and (host / 'controller-processes').exists():\n"
                      "    print((host / 'controller-processes').read_text(), end=''); sys.exit(0)\n"
                      "extra = (host / 'apiserver-args').read_text() if component == 'kube-apiserver' and (host / 'apiserver-args').exists() else ''\n"
                      "print(component + ' --synthetic-arguments --encryption-provider-config=' + str(host / 'encryption.json') + ' ' + extra)\n")


def relocate_native_module(source):
    for original, relocated in (
        ('BASE = Path("/opt")', 'BASE = Path(os.environ["KUBE_BENCH_FIXTURE"]) / "opt"'),
        ('RKE2 = "/usr/bin/rke2"', 'RKE2 = str(BASE.parent / "bin/rke2")'),
        ('VAR = Path("/var")', 'VAR = BASE.parent'),
        ('DATA = Path("/var/lib/rancher/rke2")', 'DATA = BASE.parent / "data"'),
        ('PROC = Path("/proc")', 'PROC = BASE.parent / "proc"'),
        ('SERVICE_ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")', 'SERVICE_ACCOUNT = BASE.parent / "serviceaccount"'),
        ('SYSTEMCTL = "/usr/bin/systemctl"', 'SYSTEMCTL = str(BASE.parent / "bin/systemctl")'),
        ('PS = "/bin/ps"', 'PS = str(BASE.parent / "bin/ps")'),
        ('OWNER = (0, 0)', 'OWNER = (os.geteuid(), os.getegid())'),
        ('"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"', '"PATH": str(BASE.parent / "bin")'),
    ):
        assert original in source
        source = source.replace(original, relocated)
    return source


@pytest.fixture
def sandbox(repo_root, isolated_test_dir, command_runner, native, https_source):
    """Real two-node plays/modules with only I/O locations and fixture byte pins relocated.

    No production prerequisites/parser/install functions are bypassed. Native
    command fixtures model running processes, and urllib uses real loopback TLS.
    """
    root = isolated_test_dir
    roles = root / "roles"
    role = roles / "rke2_kube_bench"
    shutil.copytree(repo_root / ROLE, role)
    playbooks = root / "playbooks"
    (playbooks / "tasks").mkdir(parents=True)
    shutil.copy(repo_root / "playbooks/tasks/rke2-kube-bench-scope.yml", playbooks / "tasks")
    for operation in ("prepare", "assess"):
        path = repo_root / f"playbooks/rke2-kube-bench-{operation}.yml"
        play = yaml.safe_load(path.read_text())
        play[0]["environment"] = {"KUBE_BENCH_FIXTURE": "{{ fixture_root }}", "SSL_CERT_FILE": str(https_source[2])}
        (playbooks / path.name).write_text(yaml.safe_dump(play, sort_keys=False))

    reports = {target: native_report([target])["Controls"][0] for target in SECTIONS}
    scanner = (
        f"#!{sys.executable}\nimport sys,json,os\nfrom pathlib import Path\n"
        "node = Path(__file__).resolve().parents[3]\n"
        "(node / 'scan-called').write_text('called')\n"
        "args = sys.argv[1:]\n"
        "assert args[0] == 'run' and args[-2:] == ['--json', '--exit-code=0']\n"
        "assert args[1] == '--config-dir=' + str(Path(__file__).parent / 'cfg')\n"
        "assert args[2] == '--config=' + str(Path(__file__).parent / 'cfg/config.yaml')\n"
        "assert args[3] == '--benchmark=rke2-cis-2.0'\n"
        "assert os.environ['KUBECONFIG'] == '/dev/null' and 'KUBE_BENCH_SKIP' not in os.environ\n"
        "if (node / 'bad-json').exists():\n"
        f"    print({PRIVATE!r}); sys.exit(0)\n"
        f"reports = {reports!r}\n"
        "targets = args[4].split('=', 1)[1].split(',')\n"
        f"assert args[5:-2] == (['--skip={','.join(POLICY_API_CHECKS)}'] if 'policies' in targets else [])\n"
        "controls = [reports[target] for target in targets]\n"
        "if (node / 'audit-error').exists():\n"
        f"    controls[0]['tests'][0]['results'][1]['reason'] = 'failed to run: ' + {PRIVATE!r}\n"
        "totals = {key: sum(c[key] for c in controls) for key in ['total_pass','total_fail','total_warn','total_info']}\n"
        "print(json.dumps({'Controls': controls, 'Totals': totals}))\n"
        f"print({PRIVATE!r}, file=sys.stderr)\n"
    ).encode()
    contents = fixture_contents(native)
    contents["kube-bench"] = scanner
    data, config_data = fixture_archives(native, contents)
    https_source[0]["data"] = data
    https_source[0]["config_data"] = config_data
    source = (role / MODULE).read_text()
    for name, digest in native.SOURCE_PINS.items():
        source = source.replace(digest, hashlib.sha256(contents[name]).hexdigest())
    source = source.replace(native.PINS[native.MASTER_CONFIG], hashlib.sha256(
        contents[native.MASTER_CONFIG].replace(native.PULL_IMAGES_ORIGINAL, native.PULL_IMAGES_ADAPTED)).hexdigest())
    source = source.replace(native.ARCHIVE_SHA256, hashlib.sha256(data).hexdigest())
    source = source.replace(f"ARCHIVE_SIZE = {native.ARCHIVE_SIZE}", f"ARCHIVE_SIZE = {len(data)}")
    source = source.replace(native.CONFIG_ARCHIVE_SHA256, hashlib.sha256(config_data).hexdigest())
    source = source.replace(f"CONFIG_ARCHIVE_SIZE = {native.CONFIG_ARCHIVE_SIZE}", f"CONFIG_ARCHIVE_SIZE = {len(config_data)}")
    (role / MODULE).write_text(relocate_native_module(source))
    hosts = {}
    for name, node_role in (("server-01", "server"), ("agent-01", "agent")):
        host = root / name
        (host / "opt").mkdir(parents=True, mode=0o755)
        (host / "bin").mkdir()
        (host / "version").write_text("v1.35.5+rke2r2")
        for dep in native.DEPENDENCIES:
            write_executable(host / "bin" / dep, "pass\n")
        write_executable(host / "bin/rke2", "from pathlib import Path\n"
                         "version = (Path(__file__).resolve().parents[1] / 'version').read_text()\n"
                         "print('rke2 version ' + version + ' (synthetic)')\n")
        (host / "unit").write_text(
            "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=101\n"
            f"ExecStart={{ path={host / 'bin/rke2'} ; argv[]={host / 'bin/rke2'} {node_role} ; ignore_errors=no ; }}\n"
        )
        write_executable(host / "bin/systemctl", "from pathlib import Path\n"
                         "print((Path(__file__).resolve().parents[1] / 'unit').read_text(), end='')\n")
        make_native_kubelet(host)
        proc = host / "proc/101"
        proc.mkdir(parents=True)
        (proc / "exe").symlink_to(host / "bin/rke2")
        (proc / "cmdline").write_bytes((f"{host / 'bin/rke2'} {node_role}\0").encode())
        files = ["agent/etc/kubelet.conf.d/00-rke2-defaults.conf", "agent/kubelet.kubeconfig", "agent/client-ca.crt",
                 "agent/pod-manifests/kube-apiserver.yaml", "agent/pod-manifests/kube-controller-manager.yaml",
                 "agent/pod-manifests/kube-scheduler.yaml", "agent/pod-manifests/etcd.yaml", "server/db/etcd/config",
                 "server/cred/admin.kubeconfig", "server/cred/scheduler.kubeconfig", "server/cred/controller.kubeconfig"]
        for file in files:
            path = host / "data" / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(CREDENTIAL)
        hosts[name] = {"ansible_connection": "local", "ansible_become": False,
                       "ansible_python_interpreter": sys.executable, "fixture_root": str(host),
                       "rke2_kube_bench_archive_url": https_source[1],
                       "rke2_kube_bench_config_archive_url": https_source[1].replace("/archive.tar.gz", "/config.tar.gz")}
    inventory = root / "inventory.yml"
    output = root / "reports"
    output.mkdir(mode=0o700)

    def run(operation="prepare", check=False, limit=None, report_dir=output):
        inventory.write_text(yaml.safe_dump({"all": {"children": {"rke2_cluster": {"children": {
            "rke2_servers": {"hosts": {"server-01": hosts["server-01"]}},
            "rke2_agents": {"hosts": {"agent-01": hosts["agent-01"]}},
        }}}}}))
        return command_runner.run([
            "ansible-playbook", "-i", inventory, playbooks / f"rke2-kube-bench-{operation}.yml",
            *(["--check", "--diff"] if check else []), *(["--limit", limit] if limit else []),
        ], environment={"ANSIBLE_ROLES_PATH": str(roles), "PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR": str(report_dir)}, timeout=90)

    return root, hosts, https_source[0], run


def installed(root, name):
    return root / name / "opt/platform-kube-bench" / BUNDLE_ID


def test_native_prerequisites_select_exact_controller_among_comm_colliders(sandbox, monkeypatch):
    root, hosts, source, _ = sandbox
    host = root / "server-01"
    monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(host))
    module = load_module(root / ROLE / MODULE)
    # ps -C may return both live names because Linux comm is only 15 bytes.
    for commands, valid in (
        ([CONTROLLER + " --token=" + PRIVATE, CALICO], True),
        ([CALICO, "/usr/local/bin/" + CONTROLLER + " --kubeconfig=" + CREDENTIAL], True),
        ([CALICO], False),
        ([], False),
        ([CONTROLLER + "-decoy --token=" + PRIVATE, CALICO], False),
        (["[kube-controller] <defunct>", CALICO], False),
    ):
        (host / "controller-processes").write_text("\n".join(commands) + "\n")
        if valid:
            assert module.prerequisites("server") == "v1.35.5+rke2r2"
        else:
            with pytest.raises(ValueError, match="Kubernetes process"):
                module.prerequisites("server")
    assert source["calls"] == 0
    assert not any(installed(root, name).exists() for name in hosts)


@pytest.mark.skipif(shutil.which("ps") is None, reason="native comm collision proof requires procps in the test container")
def test_native_procps_comm_collision_requires_exact_controller(sandbox, monkeypatch):
    assert os.environ.get("PLATFORM_CONFIG_CONTAINER_PROFILE") == "test"
    assert Path("/run/.containerenv").is_file(), "Native process proof requires the disposable Podman container"
    root, hosts, source, _ = sandbox
    host = root / "server-01"
    monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(host))
    module = load_module(root / ROLE / MODULE)
    ps = shutil.which("ps")
    assert ps and b"procps" in module.run([ps, "--version"])
    # Use native procps for this selector; retain synthetic observations for all
    # other RKE2 processes, paths and services in the real prerequisite function.
    fixture_ps = host / "bin/ps"
    write_executable(fixture_ps, "import os,sys\n"
                     f"if sys.argv[1:3] == ['-C', {CONTROLLER!r}]: os.execv({ps!r}, [{ps!r}, *sys.argv[1:]])\n"
                     + fixture_ps.read_text().split("\n", 1)[1])
    child = ("import ctypes,signal,sys; "
             "assert ctypes.CDLL(None).prctl(15, sys.argv[1].encode(), 0, 0, 0) == 0; "
             "print('ready', flush=True); signal.pause()")
    processes = []
    try:
        for name in (CONTROLLER, "kube-controllers"):
            process = subprocess.Popen(["/synthetic/" + name, "-c", child, name], executable=sys.executable,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
            processes.append(process)
            assert process.stdout is not None
            assert select.select([process.stdout], [], [], 5)[0], "Process did not become ready"
            assert process.stdout.readline() == b"ready\n"
            assert Path(f"/proc/{process.pid}/comm").read_text().strip() == "kube-controller"
        observed = module.run([ps, "-C", CONTROLLER, "-o", "cmd", "--no-headers"]).decode().splitlines()
        assert {line.split()[0] for line in observed} == {
            "/synthetic/kube-controller-manager", "/synthetic/kube-controllers",
        }
        assert all(process.poll() is None for process in processes)
        assert module.prerequisites("server") == "v1.35.5+rke2r2"
        processes[0].terminate()
        processes[0].wait(timeout=3)
        assert processes[1].poll() is None
        with pytest.raises(ValueError, match="Kubernetes process"):
            module.prerequisites("server")
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=3)
    assert source["calls"] == 0
    assert not any(installed(root, name).exists() for name in hosts)


@pytest.mark.parametrize("processes,valid", [
    (["/usr/local/bin/" + CONTROLLER + " --token=" + PRIVATE, CALICO], True),
    ([CALICO], False),
    ([], False),
], ids=["exact-plus-calico", "calico-only", "missing"])
def test_real_controller_process_check_preserves_all_host_barrier(sandbox, processes, valid):
    root, hosts, source, run = sandbox
    (root / "server-01/controller-processes").write_text("\n".join(processes) + "\n")
    before = {name: snapshot(root / name) for name in hosts}
    result = run(check=True)
    if valid:
        result.assert_success()
        assert result.stdout.count("changed=1") == 2, result.diagnostics()
    else:
        result.assert_failure()
        assert "Reject kube-bench validation: KUBERNETES_PROCESS_MISSING" in result.stdout
        assert "Prepare the exact supplemental kube-bench installation]" not in result.stdout
        applied = run().assert_failure()
        assert "Reject kube-bench validation: KUBERNETES_PROCESS_MISSING" in applied.stdout
        assert "Prepare the exact supplemental kube-bench installation]" not in applied.stdout
    assert PRIVATE not in result.stdout + result.stderr
    assert CREDENTIAL not in result.stdout + result.stderr
    assert source["calls"] == 0
    assert not any(installed(root, name).exists() for name in hosts)
    assert {name: snapshot(root / name) for name in hosts} == before


def test_real_module_success_codes_preserve_validate_and_prepare_check_changes(sandbox, monkeypatch):
    root, hosts, source, _ = sandbox
    monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(root / "server-01"))
    module = load_module(root / ROLE / MODULE)
    for operation, changed in (("validate", False), ("prepare", True)):
        result = module_result(module, monkeypatch, operation)
        assert not result.failed
        assert result.payload == dict(changed=changed, validation_code="OK")
    assert source["calls"] == 0
    assert not any(installed(root, name).exists() for name in hosts)


@pytest.mark.parametrize("entry", ["validate", "prepare"])
def test_real_task_entries_reject_missing_or_tampered_result_codes(sandbox, command_runner, entry):
    root, hosts, source, _ = sandbox
    # Batch hostile module results through each shipped entry and the shared
    # public-code boundary. Never derive task names from these protected values.
    payloads = {
        "missing": {},
        "null": {"validation_code": None},
        "boolean": {"validation_code": True},
        "list": {"validation_code": [PRIVATE]},
        "mapping": {"validation_code": {PRIVATE: CREDENTIAL}},
        "unsupported": {"validation_code": "UNSUPPORTED_CODE"},
        "tampered": {"validation_code": "OK\n" + PRIVATE},
    }
    (root / ROLE / MODULE).write_text(
        "from ansible.module_utils.basic import AnsibleModule\n"
        "m = AnsibleModule(argument_spec={key: {'type': 'raw'} for key in "
        "('operation', 'archive_url', 'config_archive_url', 'node', 'node_role', 'policies')}, supports_check_mode=True)\n"
        f"payloads = {payloads!r}\n"
        f"m.exit_json(changed=False, msg={PRIVATE!r}, stdout={CREDENTIAL!r}, stderr={PRIVATE!r}, "
        "**payloads[m.params['node']])\n"
    )
    inventory = root / "result-inventory.yml"
    inventory.write_text(yaml.safe_dump({"all": {"children": {"rke2_servers": {"hosts": {
        name: {"ansible_connection": "local", "ansible_python_interpreter": sys.executable}
        for name in payloads
    }}}}}))
    play = root / "result-play.yml"
    play.write_text(yaml.safe_dump([dict(
        hosts="rke2_servers", gather_facts=False, any_errors_fatal=True, strategy="linear", tasks=[
            {"name": "Inspect protected module result", "ansible.builtin.import_role": {
                "name": "rke2_kube_bench", "tasks_from": entry,
            }},
            {"name": "Must never cross a rejected validation boundary", "ansible.builtin.file": {
                "path": str(root / "unexpected-advance"), "state": "touch", "mode": "0600",
            }},
        ],
    )]))
    result = command_runner.run(["ansible-playbook", "-i", inventory, play],
                                environment={"ANSIBLE_ROLES_PATH": str(root / "roles")}, timeout=60).assert_failure()
    assert "Reject kube-bench validation: VALIDATION_FAILED" in result.stdout
    assert result.stdout.count("failed=1") == len(payloads), result.diagnostics()
    assert PRIVATE not in result.stdout + result.stderr
    assert CREDENTIAL not in result.stdout + result.stderr
    assert "UNSUPPORTED_CODE" not in result.stdout + result.stderr
    assert not (root / "unexpected-advance").exists()
    assert source["calls"] == 0
    assert not any(installed(root, name).exists() for name in hosts)


def test_real_prepare_failure_exposes_only_archive_code_and_never_installs(sandbox):
    root, hosts, source, run = sandbox
    source["data"] = (PRIVATE + CREDENTIAL).encode()
    result = run().assert_failure()
    assert "Prepare the exact supplemental kube-bench installation]" in result.stdout
    assert "Reject kube-bench validation: ARCHIVE_INVALID" in result.stdout
    assert PRIVATE not in result.stdout + result.stderr
    assert CREDENTIAL not in result.stdout + result.stderr
    assert source["calls"] == len(hosts)
    assert not any(installed(root, name).exists() for name in hosts)


def test_real_two_node_prepare_check_replay_and_assessment(sandbox):
    root, hosts, source, run = sandbox
    before = {name: snapshot(root / name) for name in hosts}
    planned = run(check=True).assert_success()
    assert planned.stdout.count("changed=1") == 2, planned.diagnostics()
    assert source["calls"] == 0
    assert {name: snapshot(root / name) for name in hosts} == before
    applied = run().assert_success()
    assert applied.stdout.count("changed=1") == 2, applied.diagnostics()
    assert source["calls"] == 4
    before = {name: snapshot(root / name) for name in hosts}
    for check in (False, True):
        replay = run(check=check).assert_success()
        assert replay.stdout.count("changed=0") == 2, replay.diagnostics()
    assert {name: snapshot(root / name) for name in hosts} == before
    assert source["calls"] == 4
    assessed = run("assess").assert_success()
    assert PRIVATE not in assessed.stdout + assessed.stderr
    assert "SYNTHETIC_CREDENTIAL_CONTENT" not in assessed.stdout + assessed.stderr
    assert source["calls"] == 4
    for name in hosts:
        path = root / "reports" / (name + ".json")
        report = json.loads(path.read_text())
        targets = list(SECTIONS) if name == "server-01" else ["node"]
        assert report["schema"] == 1
        assert report["node"] == name
        assert report["role"] == ("server" if name == "server-01" else "agent")
        assert report["scanner_version"] == "0.16.0"
        assert report["benchmark"] == BENCHMARK
        assert report["rke2_version"] == "v1.35.5+rke2r2"
        assert report["execution_status"] == "complete"
        assert report["targets"] == targets
        assert report["not_assessed"] == (POLICY_NOT_ASSESSED if name == "server-01" else [])
        assert report["results"] == native_report(targets)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    retained = snapshot(root / "reports")
    run("assess").assert_failure()  # a direct play must never reuse a nonempty directory
    assert snapshot(root / "reports") == retained


def test_real_last_node_prerequisite_failure_blocks_every_install(sandbox):
    root, hosts, source, run = sandbox
    (root / "agent-01/version").write_text("v1.34.0+rke2r1")
    result = run().assert_failure()
    assert "Reject kube-bench validation: RKE2_VERSION_UNSUPPORTED" in result.stdout
    assert "Prepare the exact supplemental kube-bench installation]" not in result.stdout
    assert not any(installed(root, name).exists() for name in hosts)
    assert source["calls"] == 0


def test_real_invalid_config_source_blocks_all_hosts_before_fetch_or_writes(sandbox):
    root, hosts, source, run = sandbox
    hosts["agent-01"]["rke2_kube_bench_config_archive_url"] = "https://user:password@example.test/" + PRIVATE
    before = {name: snapshot(root / name) for name in hosts}
    for check in (True, False):
        result = run(check=check).assert_failure()
        assert "Reject kube-bench validation: INVALID_SOURCE" in result.stdout
        assert PRIVATE not in result.stdout + result.stderr
        assert "Prepare the exact supplemental kube-bench installation]" not in result.stdout
    assert source["calls"] == 0
    assert {name: snapshot(root / name) for name in hosts} == before


def test_real_configuration_authentication_failure_preserves_absent_installations(sandbox):
    root, hosts, source, run = sandbox
    source["config_data"] = (PRIVATE + CREDENTIAL).encode()
    before = {name: snapshot(root / name) for name in hosts}
    result = run().assert_failure()
    assert "Reject kube-bench validation: ARCHIVE_INVALID" in result.stdout
    assert PRIVATE not in result.stdout + result.stderr and CREDENTIAL not in result.stdout + result.stderr
    assert source["calls"] == 2 * len(hosts)
    assert {name: snapshot(root / name) for name in hosts} == before


def test_real_installed_drift_blocks_all_host_writes_and_source_drift_is_rejected(sandbox):
    root, hosts, source, run = sandbox
    run().assert_success()
    shutil.rmtree(installed(root, "server-01"))
    (installed(root, "agent-01") / "cfg/config.yaml").write_text("drift")
    before = snapshot(root / "agent-01")
    result = run().assert_failure()
    assert "Prepare the exact supplemental kube-bench installation]" not in result.stdout
    assert not installed(root, "server-01").exists()
    assert snapshot(root / "agent-01") == before
    assert source["calls"] == 4
    hosts["server-01"]["rke2_kube_bench_archive_url"] = "https://user:pass@example.test/archive"
    run(check=True).assert_failure()
    assert source["calls"] == 4


def test_real_assessment_retains_errors_and_never_logs_native_failures(sandbox):
    root, _, source, run = sandbox
    run().assert_success()
    (root / "server-01/bad-json").touch()
    (installed(root, "agent-01") / "kube-bench").write_text("unexpected scanner")
    result = run("assess").assert_failure()
    assert PRIVATE not in result.stdout + result.stderr
    assert "SYNTHETIC_CREDENTIAL_CONTENT" not in result.stdout + result.stderr
    assert "Node assessment failed; review the private report artifacts." in result.stdout
    assert source["calls"] == 4
    assert (root / "server-01/scan-called").exists()
    assert not (root / "agent-01/scan-called").exists()
    for name in ("server-01", "agent-01"):
        path = root / "reports" / (name + ".json")
        report = json.loads(path.read_text())
        assert report["execution_status"] == "error"
        assert report["node"] == name
        assert report["not_assessed"] == (POLICY_NOT_ASSESSED if name == "server-01" else [])
        assert report["error"] == "Node assessment did not produce a complete validated report."
        assert "results" not in report
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_real_audit_execution_error_is_private_and_fails_assessment(sandbox):
    root, _, _, run = sandbox
    run().assert_success()
    (root / "agent-01/audit-error").touch()
    result = run("assess").assert_failure()
    assert PRIVATE not in result.stdout + result.stderr
    path = root / "reports/agent-01.json"
    report = json.loads(path.read_text())
    assert report["execution_status"] == "error"
    assert report["error"] == "Node assessment did not produce a complete validated report."
    assert sum(report["results"]["Totals"].values()) == 25
    assert PRIVATE in report["results"]["Controls"][0]["tests"][0]["results"][1]["reason"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads((root / "reports/server-01.json").read_text())["execution_status"] == "complete"


def test_real_missing_module_report_publishes_error_and_preserves_other_node_results(sandbox):
    root, hosts, _, run = sandbox
    run().assert_success()
    hosts["server-01"]["ansible_python_interpreter"] = str(root / "absent-python")
    result = run("assess").assert_failure()
    assert PRIVATE not in result.stdout + result.stderr
    server = json.loads((root / "reports/server-01.json").read_text())
    agent = json.loads((root / "reports/agent-01.json").read_text())
    assert agent["execution_status"] == "complete"
    assert agent["results"] == native_report(["node"])
    assert agent["not_assessed"] == []
    assert server["execution_status"] == "error"
    assert server["node"] == "server-01"
    assert server["role"] == "server"
    assert server["not_assessed"] == POLICY_NOT_ASSESSED
    assert server["error"] == "Node assessment did not produce a complete validated report."
    assert "Node assessment failed; review the private report artifacts." in result.stdout


def test_real_scope_check_mode_and_controller_guards_precede_scanning(sandbox):
    root, hosts, source, run = sandbox
    run(limit="server-01").assert_failure()
    run("assess", check=True).assert_failure()
    (root / "reports").chmod(0o755)
    run("assess").assert_failure()
    assert not list((root / "reports").iterdir())
    assert not any((root / name / "scan-called").exists() for name in hosts)
    assert not any(installed(root, name).exists() for name in hosts)
    assert source["calls"] == 0


def test_native_prerequisites_reject_missing_tools_processes_files_and_runtime_identity(sandbox, monkeypatch):
    root, _, source, _ = sandbox
    host = root / "server-01"
    monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(host))
    module = load_module(root / "roles/rke2_kube_bench" / MODULE)
    assert module.prerequisites("server") == "v1.35.5+rke2r2"

    # Batch faults through the real validator without repeating full playbooks.
    mutations = {
        "version": b"v1.35.4+rke2r1",
        "proc/101/cmdline": b"rke2 server\0--unexpected\0",
        "bin/systemctl": (f"#!{sys.executable}\nprint('LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nMainPID=0')\n").encode(),
    }
    for name, content in mutations.items():
        path = host / name
        previous = path.read_bytes()
        path.write_bytes(content)
        try:
            with pytest.raises(ValueError):
                module.prerequisites("server")
        finally:
            path.write_bytes(previous)

    missing_process = host / "missing-process"
    missing_process.touch()
    with pytest.raises(ValueError, match="command failed"):
        module.prerequisites("server")
    missing_process.unlink()

    executable = host / "proc/101/exe"
    executable.unlink()
    executable.symlink_to(host / "bin/ps")
    with pytest.raises(ValueError, match="differs"):
        module.prerequisites("server")
    executable.unlink()
    executable.symlink_to(host / "bin/rke2")

    for name in ("bin/cat", "bin/tr", "data/agent/kubelet.kubeconfig", "data/server/db/etcd/config"):
        path = host / name
        saved = path.with_name(path.name + ".saved")
        path.rename(saved)
        try:
            with pytest.raises((ValueError, OSError)):
                module.prerequisites("server")
        finally:
            saved.rename(path)

    path = host / "data/server/cred/admin.kubeconfig"
    path.unlink()
    os.mkfifo(path)
    with pytest.raises(ValueError, match="dependency"):
        module.prerequisites("server")
    assert source["calls"] == 0


def test_native_original_argv_and_rewritten_titles_require_fixed_launch(sandbox, monkeypatch):
    root, _, source, _ = sandbox
    for name, role in (("server-01", "server"), ("agent-01", "agent")):
        host = root / name
        monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(host))
        module = load_module(root / "roles/rke2_kube_bench" / MODULE)
        command_line = host / "proc/101/cmdline"
        for executable in (module.RKE2.encode(), b"rke2"):
            for args in ([executable, role.encode()], [executable + b" " + role.encode()]):
                command_line.write_bytes(b"\0".join(args) + b"\0")
                assert module.prerequisites(role) == "v1.35.5+rke2r2"
                for bad in (args + [b"--unexpected"], [args[0] + b" --unexpected", *args[1:]]):
                    command_line.write_bytes(b"\0".join(bad) + b"\0")
                    with pytest.raises(ValueError, match="process arguments"):
                        module.prerequisites(role)
        command_line.write_bytes((module.RKE2 + " " + role).encode() + b"\0")
        unit = host / "unit"
        original = unit.read_text()
        for bad in (
            original.replace(f"{role} ;", f"{role} --unexpected ;"),
            original.replace(f"path={module.RKE2}", "path=/unexpected/rke2"),
            original.rstrip("\n") + " " + original.split("ExecStart=", 1)[1],
            original.replace("ExecStart=", "Unknown="),
        ):
            unit.write_text(bad)
            try:
                with pytest.raises(ValueError, match="launch arguments"):
                    module.prerequisites(role)
            finally:
                unit.write_text(original)
    assert source["calls"] == 0


def test_native_prerequisite_platform_and_installed_metadata_guards(native, monkeypatch):
    from types import SimpleNamespace

    for mode, uid, gid, links in (
        (0o100644, 1, 0, 1), (0o100644, 0, 1, 1), (0o100666, 0, 0, 1),
        (0o104755, 0, 0, 1), (0o120777, 0, 0, 1), (0o100644, 0, 0, 2),
    ):
        details = SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid, st_nlink=links)
        with pytest.raises(ValueError, match="metadata"):
            native.protected(details)
    monkeypatch.setattr(native, "OWNER", (os.geteuid(), os.getegid()))
    monkeypatch.setattr(native.platform, "machine", lambda: "aarch64")
    with pytest.raises(ValueError, match="Linux amd64"):
        native.prerequisites("agent")


@pytest.mark.skipif(os.environ.get("PLATFORM_CONFIG_KUBE_BENCH_NATIVE_PROOF") != "1",
                    reason="opt-in release download/native proof in the sanitized test container")
def test_pinned_native_release_policies_and_yaml_contract(native, repo_root, sandbox, command_runner, monkeypatch):
    """Opt-in: pinned releases plus exact adapter in a private mount/network namespace.

    Run via scripts/in-container with the test profile, an in-container timeout,
    and env PLATFORM_CONFIG_KUBE_BENCH_NATIVE_PROOF=1 before python -m pytest.
    Runtime observations are synthetic; the scanner, config, installation,
    protected kubelet discovery, assessment and result parser are production code.
    """
    assert os.environ.get("PLATFORM_CONFIG_CONTAINER_PROFILE") == "test"
    assert Path("/run/.containerenv").is_file(), "Native release proof requires the disposable Podman container"
    assert not Path("/var/lib/rancher/rke2").exists(), "Native proof must not have an RKE2 installation"
    root, hosts, _, _ = sandbox
    module_path = root / "roles/rke2_kube_bench" / MODULE
    module_path.write_text(relocate_native_module((repo_root / ROLE / MODULE).read_text()))
    source = yaml.safe_load((repo_root / ROLE / "defaults/main.yml").read_text())["rke2_kube_bench_archive_url"]
    for name in hosts:
        host = root / name
        monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(host))
        helper = load_module(module_path)
        ps = host / "bin/ps"
        ps.write_text(ps.read_text().replace("host = Path(__file__).resolve().parents[1]",
                                            f"host = Path({str(host)!r})"))
        for tool in helper.DEPENDENCIES:
            if tool != "ps":
                real = shutil.which(tool, path=native.ENV["PATH"])
                assert real is not None, tool
                shutil.copyfile(real, host / "bin" / tool)
                (host / "bin" / tool).chmod(0o755)
        for tool in ("find", "stat", "grep"):
            shutil.copyfile(host / "bin" / tool, host / ("real-" + tool))
            (host / ("real-" + tool)).chmod(0o755)
        write_executable(host / "bin/find", "import os,sys\nfrom pathlib import Path\n"
                         f"host = Path({str(host)!r})\n"
                         "if sys.argv[1:2] == ['/']:\n"
                         "    (host / 'find-fallback-called').touch(); sys.exit(93)\n"
                         "os.execv(str(host / 'real-find'), sys.argv)\n")
        write_executable(host / "bin/stat", "import os,sys\nfrom pathlib import Path\n"
                         f"host = Path({str(host)!r})\n"
                         "if (host / 'fail-stat').exists():\n"
                         f"    print({PRIVATE!r}, file=sys.stderr); sys.exit(23)\n"
                          "os.execv(str(host / 'real-stat'), sys.argv)\n")
        write_executable(host / "bin/grep", "import os,sys\nfrom pathlib import Path\n"
                         f"host = Path({str(host)!r})\n"
                         "if (host / 'fail-pull-grep').exists() and sys.argv[1:] == ['-o', '--', '--enable-admission-plugins=AlwaysPullImages']:\n"
                         f"    print({PRIVATE!r}, file=sys.stderr); sys.exit(2)\n"
                         "os.execv(str(host / 'real-grep'), sys.argv)\n")
        # A second, untrusted name on the normal tool PATH must never be chosen.
        write_executable(host / "bin/kubelet", "from pathlib import Path\n"
                         f"Path({str(host / 'decoy-called')!r}).touch()\nraise SystemExit(94)\n")
        (host / "record-version").touch()
        (host / "data/agent/etc/kubelet.conf.d/00-rke2-defaults.conf").write_text("{}\n")
        (host / "data/server/db/etcd/config").write_text("{}\n")
        tls = host / "data/server/tls"
        tls.mkdir()
        (tls / "fixture.crt").write_text("synthetic public certificate metadata fixture")
        (tls / "fixture.key").write_text("synthetic private key metadata fixture")
        (host / "encryption.json").write_text('{"resources":[{"providers":[{"aescbc":{}}]}]}')
        lib = host / "lib"
        (lib / "rancher").mkdir(parents=True)
        (lib / "rancher/rke2").symlink_to(host / "data", target_is_directory=True)
        (lib / "cni/networks").mkdir(parents=True)
        (lib / "cni/networks/fixture").write_text("synthetic network metadata fixture")
        assert helper.prepare(source, check=True) is True
        assert helper.prepare(source) is True  # real HTTPS download; original archive/member pins
        assert helper.prepare(source) is False
        assert helper.installation(source) is True
    monkeypatch.setenv("KUBE_BENCH_FIXTURE", str(root / "server-01"))
    native = load_module(module_path)

    # Independently compare every source section/check ID, rather than deriving
    # expected IDs from the production COVERAGE map.
    counts = {}
    api_audits = set()
    enabled_audits = []
    for target, sections in SECTIONS.items():
        document = yaml.safe_load((native.ROOT / "cfg" / BENCHMARK / (target + ".yaml")).read_text())
        assert document["version"] == CONTROL_VERSION and document["type"] == target
        observed = {str(group["id"]): [str(check["id"]) for check in group["checks"]]
                    for group in document["groups"]}
        assert observed == {section: [f"{section}.{i}" for i in range(1, count + 1)] for section, count in sections}
        assert {section: len(checks) for section, checks in observed.items()} == native.COVERAGE[target]
        counts[target] = sum(len(checks) for checks in observed.values())
        for group in document["groups"]:
            for check in group["checks"]:
                number = str(check["id"])
                audits = "\n".join(str(check.get(key, "")) for key in ("audit", "audit_config", "audit_env"))
                if re.search(r"\b(?:kubectl|jq|oc|curl|wget)\b", audits):
                    api_audits.add(number)
                if group.get("type") == "skip" or check.get("type") in ("skip", "manual"):
                    continue
                assert check.get("tests", {}).get("test_items"), "Unexpected test-less automated control"
                if number not in POLICY_API_CHECKS:
                    enabled_audits.append(audits)
    assert counts == {"master": 60, "etcd": 7, "controlplane": 5, "node": 25, "policies": 34}
    assert api_audits == set(POLICY_API_CHECKS)
    assert not re.search(r"\b(?:kubectl|jq|oc|curl|wget)\b", "\n".join(enabled_audits))
    # Review of these pinned audit bodies requires only these shell/read tools.
    assert set(native.DEPENDENCIES) == {"sh", "ps", "cat", "stat", "grep", "sed", "find", "xargs", "head", "tail", "tr"}

    before = {name: snapshot(installed(root, name)) for name in hosts}
    help_text = native.run([str(native.ROOT / "kube-bench"), "run", "--help"]).decode()
    for flag in ("--config-dir", "--config", "--benchmark", "--targets", "--skip", "--json", "--exit-code"):
        assert flag in help_text
    # Bind synthetic node paths and tools only in a fresh user/mount/network
    # namespace. The installed configuration remains byte-for-byte pinned.
    script = root / "native-proof.py"
    script.write_text(
        "import hashlib,importlib.util,json,os,shutil,subprocess,sys\nfrom pathlib import Path\n"
        "host, role, mode, source, output = sys.argv[1:]\nhost = Path(host)\n"
        "assert os.geteuid() == 0\n"
        "assert not Path('/var/run/secrets/kubernetes.io/serviceaccount').exists()\n"
        "subprocess.run(['/usr/bin/mount', '--bind', str(host / 'lib'), '/var/lib'], check=True)\n"
        "subprocess.run(['/usr/bin/mount', '--bind', str(host / 'bin'), '/usr/bin'], check=True)\n"
        "os.environ['KUBE_BENCH_FIXTURE'] = str(host)\n"
        f"spec = importlib.util.spec_from_file_location('native', {str(module_path)!r})\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "report = m.envelope(host.name, role, role == 'server')\n"
        "if mode == 'policies': report['targets'] = ['policies']\n"
        "for marker in ('fail-apiserver-audit', 'fail-pull-grep', 'apiserver-args'):\n"
        "    (host / marker).unlink(missing_ok=True)\n"
        "if mode == 'pull-images-present':\n"
        "    (host / 'apiserver-args').write_text('--enable-admission-plugins=NodeRestriction --enable-admission-plugins=AlwaysPullImages')\n"
        "if mode == 'pull-images-ps-error': (host / 'fail-apiserver-audit').touch()\n"
        "if mode == 'pull-images-grep-error': (host / 'fail-pull-grep').touch()\n"
        "if mode == 'audit-error': (host / 'fail-stat').touch()\n"
        "errors = ('audit-error', 'upstream-absent', 'pull-images-ps-error', 'pull-images-grep-error')\n"
        "try:\n"
        "    if mode == 'upstream-absent':\n"
        "        cfg = host / 'upstream-cfg'; shutil.copytree(m.ROOT / 'cfg', cfg)\n"
        "        master = cfg / m.BENCHMARK / 'master.yaml'\n"
        "        original = master.read_bytes().replace(m.PULL_IMAGES_ADAPTED, m.PULL_IMAGES_ORIGINAL)\n"
        "        assert hashlib.sha256(original).hexdigest() == m.SOURCE_PINS[m.MASTER_CONFIG]\n"
        "        master.write_bytes(original)\n"
        "        args = m.scanner_command(['master'])\n"
        "        args[2:4] = ['--config-dir=' + str(cfg), '--config=' + str(cfg / 'config.yaml')]\n"
        "        m.parse_results(m.run(args, scanner=True).decode(), ['master'])\n"
        "    else: m.assess(report, source)\n"
        "except m.AuditError as error:\n"
        "    report['results'] = error.results\n"
        "    if mode not in errors:\n"
        "        ids = [c['test_number'] for t in report['results']['Controls'] for s in t['tests'] for c in s['results']\n"
        "               if c.get('reason') not in (None, '', 'Test marked as skip', 'Test marked as a manual test')]\n"
        "        raise AssertionError('Unexpected audit error IDs: ' + repr(ids)) from None\n"
        "else:\n"
        "    assert mode not in errors, 'Native audit error incorrectly reported as complete'\n"
        "Path(output).write_text(json.dumps(report)); Path(output).chmod(0o600)\n"
    )
    reports = {}
    for name, role, mode in (("server-01", "server", "policies"), ("server-01", "server", "all"),
                             ("server-01", "server", "upstream-absent"),
                             ("server-01", "server", "pull-images-present"),
                             ("server-01", "server", "pull-images-ps-error"),
                             ("server-01", "server", "pull-images-grep-error"),
                             ("agent-01", "agent", "agent-all"),
                             ("agent-01", "agent", "audit-error")):
        path = root / ("native-" + mode + ".json")
        result = command_runner.run([
            "unshare", "-Urnm", "--propagation=private", sys.executable, script,
            root / name, role, mode, source, path,
        ], timeout=200).assert_success()
        assert PRIVATE not in result.stdout + result.stderr
        reports[mode] = json.loads(path.read_text())
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    results = reports["policies"]["results"]
    assert results["Totals"] == {"total_pass": 0, "total_fail": 0, "total_warn": 23, "total_info": 11}
    findings = {check["test_number"]: check for section in results["Controls"][0]["tests"] for check in section["results"]}
    assert len(findings) == 34
    for number in POLICY_API_CHECKS:
        assert findings[number]["status"] == "INFO"
        assert findings[number]["type"] == "skip"
        assert findings[number]["reason"] == "Test marked as skip"
        assert findings[number]["actual_value"] == ""
    assert reports["all"]["execution_status"] == "complete"
    assert sum(reports["all"]["results"]["Totals"].values()) == 131
    assert reports["agent-all"]["execution_status"] == "complete"
    assert sum(reports["agent-all"]["results"]["Totals"].values()) == 25
    for mode, expected in (("all", "WARN"), ("pull-images-present", "PASS"), ("upstream-absent", None),
                           ("pull-images-ps-error", None), ("pull-images-grep-error", None)):
        check = next(check for target in reports[mode]["results"]["Controls"] for section in target["tests"]
                     for check in section["results"] if check["test_number"] == "1.2.11")
        if expected:
            assert check["status"] == expected and not check.get("reason")
            assert reports[mode]["execution_status"] == "complete"
        else:
            assert reports[mode]["execution_status"] == "error"
            assert check["reason"].startswith("failed to run:")
    assert reports["audit-error"]["execution_status"] == "error"
    assert reports["audit-error"]["error"] == native.ERROR
    assert sum(reports["audit-error"]["results"]["Totals"].values()) == 25
    assert PRIVATE in json.dumps(reports["audit-error"]["results"])
    with pytest.raises(native.AuditError):
        native.parse_results(json.dumps(reports["audit-error"]["results"]), ["node"])
    for name in hosts:
        host = root / name
        assert str(installed(root, name) / "bin/kubelet") in (host / "version-called").read_text().splitlines()
        assert not (host / "find-fallback-called").exists()
        assert not (host / "decoy-called").exists()
        assert snapshot(installed(root, name)) == before[name]
    assert not Path("/var/lib/rancher/rke2").exists()  # mounts were namespace-local
