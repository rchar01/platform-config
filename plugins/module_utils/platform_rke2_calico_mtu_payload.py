"""Package the fixed Calico MTU canary without installing helpers on targets.

build_payload(repo_root, node, action, source_binding, expected_evidence=None,
cohort_size=None) returns source, bootstrap, encoded, sha256 (generated source
hash), api and identity transport sources. Every build requires an explicit
integer cohort_size from 4 through the existing 500-node observation bound.
Mutator builds require the exact four-field reviewed plan evidence; plans require
expected_evidence=None. Both inputs are compiled literals, never request fields.
source_digest(repo_root) hashes the fixed relative file set, including this
builder and the three frozen ingress helpers. The controller owns inventory,
approval and completion authorization; source_binding is its action-neutral
transaction digest, including reviewed source and context UUID, retained unchanged
for replay and rollback. It is distinct from the package's source_digest.

Loading source with __name__ other than '__main__' performs no target I/O and
exposes action_main, CanaryGuard, canary_native, canary_store and canary_api.
validate_report is the exact target contract. All report/evidence and identity
outputs require protected no_log transport; identity output includes raw config.
"""

import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import zlib


DIRECTORY = "roles/rke2/files/calico_mtu_canary/"
HELPERS = ("store", "native", "metadata", "cni", "api", "guard", "entry", "readonly", "loader", "transports", "bootstrap")
BUILDER = "plugins/module_utils/platform_rke2_calico_mtu_payload.py"
FROZEN = {
    "roles/rke2/files/ingress_none_target.py": "9409bc5d0348293b62a27edb3705fa6f3868e4fc4558aa8422af366861013bc9",
    "plugins/module_utils/platform_rke2_ingress_none.py": "d2e6ffe30de1b53d1b9280eccc6b9846af074c5022bb5f8290979026e2c80ccd",
    "plugins/action/platform_rke2_ingress_none.py": "ba31ca12241741788816faf6e8437852c420348f748ea455378fe566b4f7632d",
}
SOURCE_FILES = tuple(sorted((BUILDER, *FROZEN, *(DIRECTORY + name + ".py" for name in HELPERS))))
ACTIONS = ("plan", "apply", "rollback-plan", "rollback")
EVIDENCE_FIELDS = frozenset(("identity_sha256", "source_sha256", "api_binding", "native_config_sha256"))
MAX_SOURCE = 8 * 1024 * 1024
MAX_PROGRAM = 2 * 1024 * 1024


def _need(value, reason):
    if not value:
        raise ValueError(reason)


def _node(node):
    _need(type(node) is str and node not in ("all", "localhost") and 0 < len(node) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", part) for part in node.split(".")), "node-input")
    try:
        ipaddress.ip_address(node)
    except ValueError:
        return node
    raise ValueError("node-input")


def _identity(info, directory=False):
    result = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
    return result if directory else result + (info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _source_bytes(root, relative):
    """Descriptor-relative, no symlinks, bounded reads with named/held rechecks."""
    path = Path(root).absolute()
    _need(".." not in path.parts and relative in SOURCE_FILES, "source-input")
    fds, edges = [], []
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        parent = os.open("/", flags | os.O_DIRECTORY)
        fds.append(parent)
        # No aliasing through symlink ancestors, even above the repository root.
        root_parts = path.parts[1:]
        components = (*root_parts, *relative.split("/")[:-1])
        for index, name in enumerate(components):
            fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)
            fds.append(fd)
            info = os.fstat(fd)
            if index >= len(root_parts) - 1:
                _need(info.st_uid in (0, os.getuid()) and not info.st_mode & 0o002, "unsafe-source-parent")
            edges.append((parent, name, fd, _identity(info, True)))
            parent = fd
        name = relative.rsplit("/", 1)[-1]
        fd = os.open(name, flags, dir_fd=parent)
        fds.append(fd)
        before = os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid in (0, os.getuid())
              and not before.st_mode & 0o7002 and 0 < before.st_size <= MAX_SOURCE, "unsafe-source")
        raw = bytearray()
        while len(raw) <= MAX_SOURCE:
            chunk = os.read(fd, min(65536, MAX_SOURCE + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        _need(len(raw) == before.st_size and len(raw) <= MAX_SOURCE
              and _identity(before) == _identity(os.fstat(fd)) == _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)),
              "source-read-drift")
        for parent, name, fd, expected in edges:
            _need(_identity(os.fstat(fd), True) == expected
                  == _identity(os.stat(name, dir_fd=parent, follow_symlinks=False), True), "source-read-drift")
        return bytes(raw)
    except OSError:
        raise ValueError("unsafe-source") from None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def _snapshot(repo_root):
    sources = {path: _source_bytes(repo_root, path) for path in SOURCE_FILES}
    for path, expected in FROZEN.items():
        _need(hashlib.sha256(sources[path]).hexdigest() == expected, "frozen-source-drift")
    for path, raw in sources.items():
        compile(raw, path, "exec")
    # Earlier files must not change while later dependencies are read/compiled.
    _need(all(_source_bytes(repo_root, path) == raw for path, raw in sources.items()), "source-read-drift")
    return sources


def _digest(sources):
    manifest = {path: hashlib.sha256(raw).hexdigest() for path, raw in sources.items()}
    return hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def source_digest(repo_root):
    return _digest(_snapshot(repo_root))


def build_payload(repo_root, node, action, source_binding, expected_evidence=None, cohort_size=None):
    """Require controller-reviewed literals before reading any source files."""
    _node(node)
    _need(type(action) is str and action in ACTIONS, "action-input")
    _need(type(source_binding) is str and re.fullmatch(r"[0-9a-f]{64}", source_binding), "source-binding-input")
    _need(type(cohort_size) is int and 4 <= cohort_size <= 500, "cohort-size-input")
    if action in ("apply", "rollback"):
        _need(type(expected_evidence) is dict and set(expected_evidence) == EVIDENCE_FIELDS
              and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) for value in expected_evidence.values())
              and expected_evidence["source_sha256"] == source_binding, "expected-evidence-input")
        expected_evidence = {key: expected_evidence[key] for key in sorted(EVIDENCE_FIELDS)}
    else:
        _need(expected_evidence is None, "expected-evidence-input")
    sources = _snapshot(repo_root)
    helpers = {name: sources[DIRECTORY + name + ".py"].decode("utf-8") for name in HELPERS}
    modules = {name: helpers[name] for name in HELPERS if name not in ("loader", "transports", "bootstrap")}
    modules["reader"] = sources["roles/rke2/files/ingress_none_target.py"].decode("utf-8")

    def program(selected, tail):
        header = (f"NODE = {node!r}\nCANARY_ACTION = {action!r}\nCANARY_SOURCE_BINDING = {source_binding!r}\n"
                  f"EXPECTED_EVIDENCE = {expected_evidence!r}\nCOHORT_SIZE = {cohort_size!r}\n"
                  f"_SOURCES = {selected!r}\n")
        result = header + helpers["loader"] + "\n" + tail
        _need(len(result.encode("utf-8")) <= MAX_PROGRAM, "payload-bound")
        compile(result, "<calico-mtu-payload>", "exec")
        return result

    source = program(modules, "_load_target(globals())\nif __name__ == '__main__':\n    raise SystemExit(action_main())\n")
    reader_modules = {name: modules[name] for name in ("reader", "readonly", "api")}
    api = program(reader_modules, helpers["transports"] + "\nif __name__ == '__main__':\n    raise SystemExit(api_main())\n")
    identity = program(reader_modules, helpers["transports"] + "\nif __name__ == '__main__':\n    raise SystemExit(identity_main())\n")
    _need(max(len(api.encode()), len(identity.encode())) <= 131071, "reader-argument-bound")
    encoded = base64.b64encode(zlib.compress(source.encode("utf-8"))).decode("ascii")
    _need(len(encoded) <= 98304, "encoded-bound")
    return {"source": source, "bootstrap": helpers["bootstrap"], "encoded": encoded,
            "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(), "api": api, "identity": identity}


def validate_report(value, action, node):
    """Load only the controlled report contract; no target I/O or dependencies."""
    try:
        _node(node)
        root = Path(__file__).absolute().parents[2]
        raw = _source_bytes(root, DIRECTORY + "entry.py")
        namespace = {"__name__": "calico_mtu_report_contract"}
        exec(compile(raw, DIRECTORY + "entry.py", "exec"), namespace)
        return namespace["validate_report"](value, action, node)
    except (ValueError, TypeError, KeyError):
        return False


def validate_native_config(text, node, address, core):
    """Controller-only strict YAML identity check with the frozen core parser.

    Pass platform_rke2_ingress_none as core. Return exact bytes-as-text for the
    before/after comparison and request native_config_sha256, never log it.
    """
    _node(node)
    _need(type(text) is str and len(text.encode("utf-8")) <= 4 * 1024 * 1024, "native-config-bound")
    documents = core.documents(text)
    _need(len(documents) == 1 and isinstance(documents[0], dict), "native-config-shape")
    document = documents[0]
    _need(all(type(key) is str and not key.endswith("+") for key in document)
          and "config" not in document and document.get("data-dir", "/var/lib/rancher/rke2") == "/var/lib/rancher/rke2",
          "native-config-shape")
    _need(document.get("node-name") == node and document.get("node-ip") == address, "native-config-identity")
    return text
