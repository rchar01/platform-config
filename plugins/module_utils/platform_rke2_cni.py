"""Read-only native RKE2 CNI configuration inspection.

The target probe uses only the standard library. YAML is parsed on the Ansible
controller; raw configuration must never be returned by the action plugin.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys


ROOT = Path("/")
MAX_FILE = 1024 * 1024
ENV_FILES = (
    "/etc/default/rke2-server", "/etc/sysconfig/rke2-server",
    "/usr/lib/systemd/system/rke2-server.env", "/usr/local/lib/systemd/system/rke2-server.env",
)
SELECTOR = re.compile(r"(?:multus,)?(?:calico|cilium|canal|flannel)|none")


class Invalid(ValueError):
    """Only constant, non-sensitive reason codes cross the action boundary."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def selector(value):
    require(isinstance(value, str) and SELECTOR.fullmatch(value) is not None, "invalid-cni-selector")
    return value


def protected(path, *, directory=False):
    metadata = None
    parents = [parent for parent in reversed(path.parents) if ROOT in parent.parents]
    for current in [*parents, path]:
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            return None
        is_directory = current != path or directory
        kind = stat.S_ISDIR if is_directory else stat.S_ISREG
        require(kind(metadata.st_mode) and metadata.st_uid == 0 and not metadata.st_mode & 0o022
                and (is_directory or metadata.st_nlink == 1), "unsafe-cni-observation-path")
    return metadata


def identity(metadata):
    # Exclude atime, which a read may update.
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
            metadata.st_gid, metadata.st_nlink, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns)


def read(path):
    before = protected(path)
    require(before is not None and before.st_size <= MAX_FILE, "missing-or-oversized-cni-input")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        current = os.fstat(stream.fileno())
        require(identity(current) == identity(before), "cni-input-changed")
        content = stream.read(MAX_FILE + 1)
        require(len(content) == current.st_size and identity(os.fstat(stream.fileno())) == identity(current),
                "cni-input-changed")
    return content.decode("utf-8")


def reject_environment_override(content):
    # Do not interpret systemd continuation/quoting rules as shell syntax.
    require(not re.search(r"\\\r?\n", content), "unsupported-cni-environment-file")
    for line in content.splitlines():
        if not line.lstrip().startswith(("#", ";")):
            require(not re.search(r"\bRKE2_(?:CNI|CONFIG_FILE|DATA_DIR)\b", line), "cni-environment-override")


def config_fragments(directory):
    if protected(directory, directory=True) is None:
        return []
    # Match RKE2's dotDFiles without letting a glob suppress scan errors.
    sources = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.name.lower().endswith((".yaml", ".yml")) or entry.is_dir(follow_symlinks=False):
                continue
            require(len(sources) < 64, "too-many-cni-config-fragments")
            sources.append(directory / entry.name)
    return sorted(sources, key=os.fsencode)


def inspect_local():
    config = ROOT / "etc/rancher/rke2/config.yaml"
    present = [
        protected(config) is not None,
        protected(ROOT / "etc/rancher/rke2/rke2.yaml") is not None,
        protected(ROOT / "usr/bin/rke2") is not None,
        protected(ROOT / "var/lib/rancher/rke2/server", directory=True) is not None,
    ]
    retained = any([
        protected(ROOT / "etc/rancher/rke2", directory=True) is not None,
        protected(ROOT / "var/lib/rancher/rke2", directory=True) is not None,
        protected(ROOT / "usr/local/bin/rke2") is not None,
        protected(ROOT / "opt/rke2", directory=True) is not None,
    ])
    sources = config_fragments(config.with_name("config.yaml.d"))

    unit = subprocess.run(
        ["systemctl", "show", "rke2-server.service", "--property=LoadState", "--property=ExecStart",
         "--property=Environment", "--property=EnvironmentFiles", "--property=PassEnvironment",
         "--property=NeedDaemonReload"],
        capture_output=True, text=True, timeout=30,
    )
    properties = dict(line.split("=", 1) for line in unit.stdout.splitlines() if "=" in line)
    require(unit.returncode in (0, 4) and set(properties) == {
        "LoadState", "ExecStart", "Environment", "EnvironmentFiles", "PassEnvironment", "NeedDaemonReload",
    }, "cni-service-observation-unavailable")
    require(properties["NeedDaemonReload"] == "no", "cni-service-reload-pending")
    reject_environment_override(properties["Environment"])
    reject_environment_override(properties["PassEnvironment"])
    env_files = properties["EnvironmentFiles"]
    entries = re.findall(r"(\S+) \(ignore_errors=(?:yes|no)\)", env_files)
    require(not re.sub(r"\S+ \(ignore_errors=(?:yes|no)\)", "", env_files).strip(),
            "unsupported-cni-environment-file")
    for entry in entries:
        names = shlex.split(entry)
        require(len(names) == 1 and names[0] in ENV_FILES, "unsupported-cni-environment-file")
    # Also inspect fixed RPM environment sources on fresh nodes, before install.
    for name in ENV_FILES:
        path = ROOT / name.lstrip("/")
        if protected(path) is not None:
            reject_environment_override(read(path))

    if not any(present) and not retained and properties["LoadState"] == "not-found":
        require(not properties["ExecStart"] and not sources, "partial-rke2-state")
        return {"fresh": True, "configs": []}
    require(all(present) and properties["LoadState"] == "loaded", "partial-rke2-state")
    command = properties["ExecStart"]
    require(command.count("argv[]=") == 1
            and re.search(r"path=/usr/bin/rke2\s*;", command)
            and re.search(r"argv\[\]=/usr/bin/rke2 server\s*;", command), "unsupported-cni-service-command")
    return {"fresh": False, "configs": [read(source) for source in [config, *sources]]}


def validate(observation, desired):
    """Parse protected observations on the controller; return only CNI/state."""
    import yaml  # Ansible dependency, deliberately not required on managed hosts.

    selector(desired)
    require(isinstance(observation, dict) and set(observation) == {"fresh", "configs"}
            and type(observation["fresh"]) is bool and isinstance(observation["configs"], list),
            "invalid-cni-observation")
    configs = observation["configs"]
    if observation["fresh"]:
        require(not configs, "invalid-fresh-cni-observation")
        return {"fresh": True, "cni": None}
    require(1 <= len(configs) <= 65, "missing-cni-configuration")

    class StrictLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
            require(all(isinstance(key, str) for key in keys) and len(keys) == len(set(keys)),
                    "ambiguous-cni-yaml")
            return super().construct_mapping(node, deep=deep)

    installed = None
    for index, content in enumerate(configs):
        require(isinstance(content, str) and len(content.encode("utf-8")) <= MAX_FILE, "invalid-cni-input")
        try:
            require(not any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(content)),
                    "ambiguous-cni-yaml")
            document = yaml.load(content, Loader=StrictLoader)
        except (yaml.YAMLError, RecursionError):
            raise Invalid("invalid-cni-yaml") from None
        require(isinstance(document, dict), "invalid-cni-yaml")
        require(not {"cni+", "data-dir+", "config", "config+"}.intersection(document),
                "unsupported-cni-config-override")
        require(document.get("data-dir", "/var/lib/rancher/rke2") == "/var/lib/rancher/rke2",
                "unsupported-cni-data-directory")
        if index == 0:
            # Missing installed evidence is not the role's desired Calico default.
            require("cni" in document, "missing-installed-cni-selector")
            installed = selector(document["cni"])
        elif "cni" in document:
            require(selector(document["cni"]) == installed, "conflicting-cni-fragment")
    require(installed == desired, "cni-change-requires-migration")
    return {"fresh": False, "cni": installed}


if __name__ == "__main__":
    try:
        print(json.dumps(inspect_local()))
    except Invalid as error:
        sys.exit(str(error))
    except (OSError, ValueError, subprocess.SubprocessError):
        # Never expose subprocess output or token-bearing input in diagnostics.
        sys.exit("cni-observation-unavailable")
