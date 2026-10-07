"""Read-only observations for ordinary RKE2 ingress=none and migration smoke.

Run from Ansible without installing a helper. YAML is decoded by Ansible on the
controller; this target-side probe needs only the Python standard library.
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
RECORD = "/var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json"
MAX_FILE = 4 * 1024 * 1024


def protected(path: Path, *, directory: bool = False):
    """Reject unsafe parents, links and writable/foreign files before reading."""
    metadata = None
    parents = [parent for parent in reversed(path.parents) if ROOT in parent.parents]
    for current in [*parents, path]:
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            return None
        is_directory = current != path or directory
        kind = stat.S_ISDIR if is_directory else stat.S_ISREG
        if (not kind(metadata.st_mode) or metadata.st_uid != 0
                or metadata.st_mode & 0o022
                or (not is_directory and metadata.st_nlink != 1)):
            raise ValueError(f"unsafe ingress observation path: {current}")
    return metadata


def identity(metadata):
    # Reads may update atime; that is not a content or ownership race.
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
            metadata.st_gid, metadata.st_nlink, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns)


def read(path: Path) -> str:
    before = protected(path)
    if before is None:
        raise ValueError(f"missing ingress observation: {path}")
    if before.st_size > MAX_FILE:
        raise ValueError(f"oversized ingress observation: {path}")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        current = os.fstat(stream.fileno())
        if identity(current) != identity(before):
            raise ValueError("ingress observation changed during inspection")
        content = stream.read(MAX_FILE + 1)
        if len(content) != current.st_size or identity(os.fstat(stream.fileno())) != identity(current):
            raise ValueError("ingress observation changed during inspection")
    return content.decode("utf-8")


def reject_environment_override(content: str) -> None:
    for line in content.splitlines():
        if not line.lstrip().startswith(("#", ";")) and re.search(
            r"\bRKE2_(?:CONFIG_FILE|INGRESS_CONTROLLER|DATA_DIR)\b", line
        ):
            raise ValueError("RKE2 environment overrides prevent ingress selector qualification")


def inspect_local(host: str) -> dict:
    config = ROOT / "etc/rancher/rke2/config.yaml"
    kubeconfig = ROOT / "etc/rancher/rke2/rke2.yaml"
    binary = ROOT / "usr/bin/rke2"
    server = ROOT / "var/lib/rancher/rke2/server"
    manifests = server / "manifests"
    for name in ("rke2-traefik.yaml", "rke2-traefik-crd.yaml", "rke2-traefik-config.yaml", "kong-ingress.yaml"):
        path = manifests / name
        if protected(path) is not None:
            raise ValueError(f"retained ingress manifest requires separate migration: {name}")

    record_path = ROOT / RECORD.lstrip("/")
    if protected(ROOT / "var/lib/platform-config/migrations/rke2-traefik-to-none.json") is not None:
        raise ValueError("unrecognized ingress migration progress path")
    record_stat = protected(record_path)
    if record_stat is not None:
        if stat.S_IMODE(record_stat.st_mode) != 0o600:
            raise ValueError("migration progress must have mode 0600")
        record = json.loads(read(record_path))
        # Historical hashes do not authorize ordinary convergence or pin future
        # configuration changes. Recognize the completed record shape, then
        # independently inspect current configuration and live resource absence.
        fields = {"schema", "migration", "helpers", "cohort", "host", "predecessor",
                  "successor", "source", "stage", "invocation", "baseline", "manifests"}
        if (not isinstance(record, dict) or set(record) != fields
                or type(record["schema"]) is not int or record["schema"] != 1
                or record["migration"] != "2026-10-rke2-traefik-to-none"
                or record["host"] != host or record["stage"] != "complete"
                or not isinstance(record["cohort"], list) or not record["cohort"]
                or not isinstance(record["invocation"], str) or not record["invocation"]
                or any(not isinstance(record[key], dict) for key in ("helpers", "baseline", "manifests"))
                or any(not isinstance(record[key], str) or not re.fullmatch(r"[0-9a-f]{64}", record[key])
                       for key in ("predecessor", "successor"))
                or (record["source"] is not None and (not isinstance(record["source"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", record["source"])))):
            raise ValueError("incomplete ingress migration requires its separate recovery route")

    present = [protected(config) is not None, protected(kubeconfig) is not None,
               protected(binary) is not None, protected(server, directory=True) is not None]
    fragments = ROOT / "etc/rancher/rke2/config.yaml.d"
    sources = []
    if protected(fragments, directory=True) is not None:
        sources = sorted(fragments.glob("*.yaml"))
    if not any(present):
        if sources or record_stat is not None:
            raise ValueError("partial RKE2 state is not a fresh ingress=none installation")
        return {"fresh": True, "configs": []}
    if not all(present):
        raise ValueError("partial RKE2 state is not a fresh or completed ingress=none installation")

    # The role writes the standard configuration, not a custom systemd command
    # or environment. Reject alternative effective selectors before a restart.
    result = subprocess.run(
        ["systemctl", "show", "rke2-server.service", "--property=LoadState",
         "--property=ExecStart", "--property=Environment", "--property=EnvironmentFiles"],
        check=True, capture_output=True, text=True, timeout=30,
    )
    properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    command = properties.get("ExecStart", "")
    if (set(properties) != {"LoadState", "ExecStart", "Environment", "EnvironmentFiles"}
            or properties.get("LoadState") != "loaded" or command.count("argv[]=") != 1
            or not re.search(r"path=/usr/bin/rke2\s*;", command)
            or not re.search(r"argv\[\]=/usr/bin/rke2 server\s*;", command)):
        raise ValueError("cannot qualify the effective RKE2 server command")
    reject_environment_override(properties.get("Environment", ""))
    env_files = properties.get("EnvironmentFiles", "")
    entries = re.findall(r"(\S+) \(ignore_errors=(?:yes|no)\)", env_files)
    if re.sub(r"\S+ \(ignore_errors=(?:yes|no)\)", "", env_files).strip():
        raise ValueError("cannot qualify RKE2 environment files")
    for entry in entries:
        names = shlex.split(entry)
        if len(names) != 1 or names[0] not in {
            "/etc/default/rke2-server", "/etc/sysconfig/rke2-server",
            "/usr/lib/systemd/system/rke2-server.env", "/usr/local/lib/systemd/system/rke2-server.env",
        }:
            raise ValueError("cannot qualify RKE2 environment file path")
        path = ROOT / names[0].lstrip("/")
        if protected(path) is not None:
            reject_environment_override(read(path))
    return {"fresh": False, "configs": [read(source) for source in [config, *sources]]}


def assert_absent(documents: list, settings: dict) -> None:
    """Reject platform controllers and any default class; Gateway CRDs are inert."""
    if not isinstance(documents, list) or len(documents) != 3:
        raise ValueError("incomplete ingress API observations")
    release = settings["release"]
    chart_names = {"rke2-traefik", "rke2-traefik-crd", "rke2-traefik-config",
                   "rke2-ingress-nginx", "kong", "kong-ingress", release, settings["addon"]}
    workload_names = {"rke2-traefik", "traefik", "rke2-ingress-nginx-controller",
                      "kong-controller", "kong-gateway", "kong-gateway-proxy",
                      "helm-install-rke2-traefik", "helm-delete-rke2-traefik", "helm-rke2-traefik",
                      settings["controller"], settings["gateway"], settings["proxy"]}
    instances = {"rke2-traefik", "traefik", "kong", release, release + "-gateway", release + "-controller"}
    blockers = []
    for index, document in enumerate(documents):
        if (not isinstance(document, dict) or not isinstance(document.get("items"), list)
                or document.get("metadata", {}).get("continue")):
            raise ValueError("malformed ingress API list")
        for resource in document["items"]:
            if (not isinstance(resource, dict) or not isinstance(resource.get("metadata"), dict)
                    or not isinstance(resource["metadata"].get("name"), str)):
                raise ValueError("malformed ingress API resource")
            metadata = resource["metadata"]
            name = metadata["name"]
            labels = metadata.get("labels") or {}
            if index == 0:
                retained = name in chart_names
            elif index == 1:
                retained = (any(name == known or name.startswith(known + "-") for known in workload_names)
                            or labels.get("app.kubernetes.io/instance") in instances
                            or labels.get("helmcharts.helm.cattle.io/chart") in chart_names
                            or labels.get("app.kubernetes.io/name") in {"traefik", "kong", "ingress-kong", "kong-ingress-controller"})
            else:
                retained = (name in {"traefik", "kong", settings["class"]}
                            or resource.get("spec", {}).get("controller") in {
                                "traefik.io/ingress-controller", "ingress-controllers.konghq.com/kong"}
                            or str((metadata.get("annotations") or {}).get(
                                "ingressclass.kubernetes.io/is-default-class", "false")).lower() == "true")
            if retained:
                blockers.append(f"{resource.get('kind', 'resource')}/{name}")
    if blockers:
        raise ValueError("retained platform ingress resources: " + ", ".join(sorted(set(blockers))))


def main() -> None:
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "inspect":
            print(json.dumps(inspect_local(sys.argv[2])))
        elif sys.argv[1:] == ["absence"]:
            inputs = json.load(sys.stdin)
            assert_absent(inputs["documents"], inputs["settings"])
            print("Platform ingress controllers and default IngressClass are absent")
        else:
            raise ValueError("unsupported ingress observation")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
