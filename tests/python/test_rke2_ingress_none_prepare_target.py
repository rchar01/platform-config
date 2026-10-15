"""Fixed preparation writer: real protected files, only service/API I/O doubled."""

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import signal
import stat
import sys
import textwrap
from contextlib import redirect_stdout
from types import SimpleNamespace

import pytest


def _load_target(repo):
    shared = runpy.run_path(str(repo / "roles/rke2/files/ingress_none_target.py"),
                           run_name="inert_ingress_target")
    # runpy returns a copy; the frozen functions retain their actual globals.
    namespace = shared["read"].__globals__
    source = repo / "roles/rke2/files/ingress_none_prepare_target.py"
    exec(compile(source.read_bytes(), str(source), "exec"), namespace)
    return namespace


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _file_snapshot(path):
    info = path.stat()
    return (path.read_bytes(), info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns,
            {name: os.getxattr(path, name) for name in os.listxattr(path)})


def _native_case(repo, root):
    root.mkdir(mode=0o700)
    namespace = _load_target(repo)
    native_os = SimpleNamespace(**vars(os))
    # Treat the temporary root as virtual /. Bypass only ancestor metadata above
    # it (pytest lives under /tmp); every check at/below it is native, root-owned I/O.
    native_os.lstat = lambda path: os.lstat(root if root.is_relative_to(Path(path)) else path)
    namespace["os"] = native_os
    for key in ("CONFIG", "RECORD", "MANIFESTS"):
        namespace[key] = str(root / namespace[key].lstrip("/"))
    config, record, manifests = (Path(namespace[key]) for key in ("CONFIG", "RECORD", "MANIFESTS"))
    config.parent.mkdir(parents=True)
    config.write_bytes(b'ingress-controller: "traefik"\n')
    config.chmod(0o600)
    manifests.mkdir(parents=True)
    request = {"action": "prepare-sources", "configuration_sha256": _sha(config.read_bytes()),
               "invocation": "same-server-invocation", "manifests": {}, "changes": []}
    case = SimpleNamespace(repo=repo, root=root, ns=namespace, config=config, record=record,
                           manifests=manifests, request=request, live={}, paths={}, original={}, events=[],
                           raw_hook=None, service_hook=None, service={
                               "LoadState": "loaded", "ActiveState": "active", "SubState": "running",
                               "UnitFileState": "enabled", "MainPID": "100", "InvocationID": request["invocation"],
                           })
    for name in ("kube-vip.yaml", "rke2-gitlab-apps.yaml", "rke2-gitlab-platform.yaml"):
        release = name[:-5]
        text = ("apiVersion: helm.cattle.io/v1\nkind: HelmChart\nmetadata:\n"
                f"  name: {release}\n  namespace: kube-system\nspec:\n"
                "  chart: example\n  valuesContent: |-\n    note: café\n")
        path = manifests / name
        path.write_bytes(text.encode("utf-8"))
        path.chmod(0o644)
        os.setxattr(path, "user.preparation-test", b"exact-attribute-" + release.encode())
        case.paths[name], case.original[name] = path, path.read_bytes()
        checksum = _sha(path.read_bytes())
        request["manifests"][name] = checksum
        spec = {"valuesContent": "note: café", "chart": "example", "createNamespace": False}
        chart = {"name": release, "uid": "chart-" + release,
                 "spec_sha256": _sha(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode())}
        addon = {"name": release, "uid": "addon-" + release, "checksum": checksum}
        request["changes"].append({
            "name": name, "before": checksum, "chart": chart, "addon": addon,
            "content": text.replace("metadata:\n", "metadata:\n  annotations:\n"
                                    '    rke2.cattle.io/inject-cluster-config: "false"\n'),
        })
        for expected, group, plural, kind, live_spec in (
            (chart, "helm.cattle.io/v1", "helmcharts", "HelmChart", spec),
            (addon, "k3s.cattle.io/v1", "addons", "Addon", {"source": str(path), "checksum": checksum}),
        ):
            endpoint = "/apis/" + group + "/namespaces/kube-system/" + plural + "/" + release
            case.live[endpoint] = {"apiVersion": group, "kind": kind,
                                   "metadata": {"name": release, "namespace": "kube-system", "uid": expected["uid"]},
                                   "spec": live_spec}
    extra = manifests / "unrelated/namespace.yaml"
    extra.parent.mkdir()
    extra.write_bytes(b"apiVersion: v1\r\nkind: Namespace\r\nmetadata:\r\n  name: example\r\n")
    extra.chmod(0o644)
    request["manifests"]["unrelated/namespace.yaml"] = _sha(extra.read_bytes())

    def raw(path):
        case.events.append(("get", path))
        assert path in case.live, "only fixed namespaced GETs are permitted"
        if case.raw_hook:
            case.raw_hook(path)
        return copy.deepcopy(case.live[path])

    def service(role):
        case.events.append(("service", role))
        assert role == "server"
        if case.service_hook:
            case.service_hook()
        return copy.deepcopy(case.service)

    namespace.update(raw=raw, service=service)
    case.snapshot = lambda: {str(path.relative_to(manifests)): _file_snapshot(path)
                             for path in manifests.rglob("*") if not path.is_dir()}
    return case


@pytest.fixture
def native_case(repo_root, isolated_test_dir, namespace_root_runner):
    def run(body):
        program = ("import runpy, sys\n"
                   "namespace = runpy.run_path(sys.argv[1])\n"
                   "namespace['c'] = namespace['_native_case'](namespace['Path'](sys.argv[2]), "
                   "namespace['Path'](sys.argv[3]))\n"
                   "exec(" + repr(textwrap.dedent(body)) + ", namespace)\n")
        return namespace_root_runner.run([
            sys.executable, "-c", program, Path(__file__).resolve(), repo_root, isolated_test_dir / "target",
        ], timeout=30).assert_success()
    return run


def test_atomic_replacement_preserves_metadata_and_exact_noop(native_case):
    native_case(r'''
        before, config = c.snapshot(), _file_snapshot(c.config)
        def all_original(_path):
            assert c.snapshot() == before  # Even temporary creation must follow ALL GETs.
        c.raw_hook = all_original
        identical = copy.deepcopy(c.request)
        for change in identical["changes"]:
            change["content"] = c.original[change["name"]].decode("utf-8")
        assert c.ns["prepare_sources"](identical) == {"changed": False, "files": 0}
        assert c.snapshot() == before
        c.events.clear()
        first = c.paths["kube-vip.yaml"]
        with first.open("rb") as original_descriptor:
            assert c.ns["prepare_sources"](c.request) == {"changed": True, "files": 3}
            assert original_descriptor.read() == c.original[first.name]
            assert os.fstat(original_descriptor.fileno()).st_nlink == 0
        assert [path for action, path in c.events if action == "get"] == list(c.live)
        after = c.snapshot()
        for change in c.request["changes"]:
            name = change["name"]
            assert after[name][0] == change["content"].encode("utf-8")
            assert after[name][2] != before[name][2]
            assert stat.S_IMODE(after[name][3]) == 0o644
            assert after[name][4:7] == (0, 0, 1)
            assert after[name][-1] == before[name][-1]
        assert after["unrelated/namespace.yaml"] == before["unrelated/namespace.yaml"]
        assert _file_snapshot(c.config) == config and not c.record.parent.exists()
        assert set(after) == set(before)

        # Empty changes still authenticate the refreshed complete snapshot.
        noop = dict(c.request, changes=[], manifests={name: _sha(value[0]) for name, value in after.items()})
        c.events.clear()
        c.ns["sys"] = SimpleNamespace(stdin=SimpleNamespace(buffer=io.BytesIO(json.dumps(noop).encode())))
        output = io.StringIO()
        previous = signal.getsignal(signal.SIGALRM)
        with redirect_stdout(output):
            c.ns["preparation_main"]()
        assert json.loads(output.getvalue()) == {"changed": False, "files": 0}
        assert signal.getsignal(signal.SIGALRM) == previous
        assert c.snapshot() == after and _file_snapshot(c.config) == config
        assert c.events == [("service", "server")] and not c.record.parent.exists()
    ''')


def test_late_candidate_and_complete_snapshot_refusals_precede_all_writes(native_case):
    native_case(r'''
        repo, base = c.repo, c.root.parent
        cases = ("late-mode", "late-bytes", "snapshot-omission", "unselected-drift",
                 "chart-uid", "chart-spec", "chart-deleting", "addon-uid", "addon-source",
                 "addon-checksum", "addon-deleting")
        for index, failure in enumerate(cases):
            c = _native_case(repo, base / ("refusal-" + str(index)))
            late = c.paths["rke2-gitlab-platform.yaml"]
            chart = c.live["/apis/helm.cattle.io/v1/namespaces/kube-system/helmcharts/rke2-gitlab-platform"]
            addon = c.live["/apis/k3s.cattle.io/v1/namespaces/kube-system/addons/rke2-gitlab-platform"]
            if failure == "late-mode":
                late.chmod(0o600)
            elif failure == "late-bytes":
                late.write_bytes(b"# retained unknown source\n")
            elif failure == "snapshot-omission":
                c.request["manifests"].pop("unrelated/namespace.yaml")
            elif failure == "unselected-drift":
                (c.manifests / "unrelated/namespace.yaml").write_bytes(b"# drift\n")
            elif failure == "chart-uid":
                chart["metadata"]["uid"] = "replacement"
            elif failure == "chart-spec":
                chart["spec"]["createNamespace"] = True
            elif failure == "chart-deleting":
                chart["metadata"]["deletionTimestamp"] = "2026-10-15T00:00:00Z"
            elif failure == "addon-uid":
                addon["metadata"]["uid"] = "replacement"
            elif failure == "addon-source":
                addon["spec"]["source"] = str(c.root / "other.yaml")
            elif failure == "addon-checksum":
                addon["spec"]["checksum"] = "f" * 64
            else:
                addon["metadata"]["deletionTimestamp"] = "2026-10-15T00:00:00Z"
            before, config = c.snapshot(), _file_snapshot(c.config)
            with pytest.raises(c.ns["Rejected"]):
                c.ns["prepare_sources"](c.request)
            assert c.snapshot() == before, failure
            assert _file_snapshot(c.config) == config and not c.record.parent.exists()
    ''')


def test_journal_configuration_and_service_guards_also_cover_empty_changes(native_case):
    native_case(r'''
        repo, base = c.repo, c.root.parent
        for empty in (False, True):
            for failure in ("journal", "config", "inactive", "disabled", "invocation"):
                c = _native_case(repo, base / (str(empty) + "-" + failure))
                if empty:
                    c.request["changes"] = []
                if failure == "journal":
                    c.record.parent.mkdir(parents=True, mode=0o700)
                    c.record.write_bytes(b"{}\n")
                    c.record.chmod(0o600)
                elif failure == "config":
                    c.config.write_bytes(b'ingress-controller: "none"\n')
                else:
                    field, value = {"inactive": ("ActiveState", "inactive"),
                                    "disabled": ("UnitFileState", "disabled"),
                                    "invocation": ("InvocationID", "restarted")}[failure]
                    c.service[field] = value
                before, config = c.snapshot(), _file_snapshot(c.config)
                with pytest.raises(c.ns["Rejected"], match="preparation-(journal-present|config-drift|service-drift)"):
                    c.ns["prepare_sources"](c.request)
                assert c.snapshot() == before and _file_snapshot(c.config) == config
                assert not any(action == "get" for action, _ in c.events)
                if failure == "journal":
                    assert c.record.read_bytes() == b"{}\n"
                else:
                    assert not c.record.exists()
    ''')


def test_immediate_publication_rechecks_retain_unknown_source_and_prior_writes(native_case):
    native_case(r'''
        repo, base = c.repo, c.root.parent
        for failure in ("bytes", "identity", "journal", "config", "invocation"):
            c = _native_case(repo, base / ("publication-" + failure))
            before = c.snapshot()
            first, second = c.request["changes"][:2]
            victim = c.paths[second["name"]]
            injected = []
            def interrupt():
                if (injected or not list(c.manifests.glob(".ingress-none-prepare-*"))
                        or c.paths[first["name"]].read_bytes() != first["content"].encode()):
                    return
                if failure == "bytes":
                    victim.write_bytes(b"# unknown concurrent edit\n")
                elif failure == "identity":
                    replacement = c.root / "replacement"
                    replacement.write_bytes(victim.read_bytes())
                    replacement.chmod(0o644)
                    for name, value in before[second["name"]][-1].items():
                        os.setxattr(replacement, name, value)
                    os.replace(replacement, victim)  # Same bytes/mode/xattrs, different inode.
                elif failure == "journal":
                    c.record.parent.mkdir(parents=True, mode=0o700)
                    c.record.write_bytes(b"{}\n")
                    c.record.chmod(0o600)
                elif failure == "config":
                    c.config.write_bytes(b"# changed configuration\n")
                else:
                    c.service["InvocationID"] = "restarted"
                injected.append((_file_snapshot(victim), _file_snapshot(c.config)))
            c.service_hook = interrupt
            with pytest.raises(c.ns["Rejected"], match="preparation-(source-drift|journal-present|config-drift|service-drift)"):
                c.ns["prepare_sources"](c.request)
            assert injected
            assert c.paths[first["name"]].read_bytes() == first["content"].encode()
            assert _file_snapshot(victim) == injected[0][0]
            assert _file_snapshot(c.config) == injected[0][1]
            assert c.snapshot()["rke2-gitlab-platform.yaml"] == before["rke2-gitlab-platform.yaml"]
            assert set(c.snapshot()) == set(before)  # Only the owned temporary was cleaned up.
            if failure == "journal":
                assert c.record.read_bytes() == b"{}\n"
            else:
                assert not c.record.exists()
    ''')


def test_request_schema_is_closed_and_bounded_before_io(repo_root):
    namespace = _load_target(repo_root)
    request = {"action": "prepare-sources", "configuration_sha256": "c" * 64, "invocation": "same-process",
               "manifests": {"kube-vip.yaml": "a" * 64}, "changes": [{
                   "name": "kube-vip.yaml", "before": "a" * 64, "content": "kind: HelmChart\n",
                   "chart": {"name": "kube-vip", "uid": "chart-uid", "spec_sha256": "b" * 64},
                   "addon": {"name": "kube-vip", "uid": "addon-uid", "checksum": "a" * 64},
               }]}

    def unexpected(*_args):
        pytest.fail("invalid input reached native I/O")
    namespace.update(raw=unexpected, service=unexpected)
    mutations = (
        lambda value: value.update(action="stage"),
        lambda value: value.update(path="/other"),
        lambda value: value.update(configuration_sha256="C" * 64),
        lambda value: value.update(invocation=""),
        lambda value: value.update(invocation=True),
        lambda value: value.update(changes={}),
        lambda value: value["manifests"].update({"../foreign.yaml": "a" * 64}),
        lambda value: value["changes"].append(copy.deepcopy(value["changes"][0])),
        lambda value: value["changes"][0].update(name="foreign.yaml"),
        lambda value: value["changes"][0].update(before="f" * 64),
        lambda value: value["changes"][0]["chart"].update(namespace="other"),
        lambda value: value["changes"][0]["chart"].update(name="rke2-gitlab-apps"),
        lambda value: value["changes"][0]["addon"].update(uid="unsafe/uid"),
        lambda value: value["changes"][0]["addon"].update(checksum="f" * 64),
        lambda value: value["changes"][0].update(content=""),
        lambda value: value["changes"][0].update(content="\ud800"),
        lambda value: value["changes"][0].update(content="invalid\0source"),
        lambda value: value["changes"][0].update(content="x" * (namespace["MAX_FILE"] + 1)),
        lambda value: value["changes"][0].update(content="é" * (namespace["MAX_FILE"] // 2 + 1)),
    )
    for mutate in mutations:
        invalid = copy.deepcopy(request)
        mutate(invalid)
        with pytest.raises(namespace["Rejected"], match="^invalid-preparation-input$"):
            namespace["prepare_sources"](invalid)


def test_main_bounds_input_deadline_and_sanitizes_all_errors(repo_root, capsys):
    namespace = _load_target(repo_root)
    namespace["MAX_OUTPUT"] = 1024
    for failure, reason in (
        ("oversize", "invalid-preparation-input"), ("duplicate", "invalid-preparation-input"),
        ("malformed", "preparation-failed"), ("native", "preparation-failed"),
        ("untrusted-reason", "preparation-failed"), ("deadline", "target-deadline"),
    ):
        previous, alarms = (lambda *_args: None), []
        handlers = {signal.SIGALRM: previous}

        def handler(number, replacement):
            old = handlers[number]
            handlers[number] = replacement
            return old

        def read_input(bound):
            assert bound == 1025
            if failure == "oversize":
                return b" " * bound
            if failure == "duplicate":
                return b'{"manifests":{"kube-vip.yaml":"a","kube-vip.yaml":"b"}}'
            if failure == "malformed":
                return b'{"private-source":'
            if failure == "deadline":
                handlers[signal.SIGALRM](None, None)
            if failure == "untrusted-reason":
                raise namespace["Rejected"]("private-source-content")
            raise OSError("private-source-content")

        namespace["signal"] = SimpleNamespace(SIGALRM=signal.SIGALRM, signal=handler, alarm=alarms.append)
        namespace["sys"] = SimpleNamespace(stdin=SimpleNamespace(buffer=SimpleNamespace(read=read_input)))
        with pytest.raises(SystemExit) as stopped:
            namespace["preparation_main"]()
        assert stopped.value.code == 1
        captured = capsys.readouterr()
        assert json.loads(captured.out) == {"error": reason}
        assert len(captured.out) < 128 and captured.err == ""
        assert alarms == [240, 0] and handlers[signal.SIGALRM] is previous
