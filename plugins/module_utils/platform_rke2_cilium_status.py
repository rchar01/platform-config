"""Read the pinned node's service, standard config sources, CNI directory and local API."""

import http.client
import os
import re
import ssl
import stat
import subprocess


SERVICE_STATES = {
    "LoadState": ("loaded", "not-found", "masked", "error", "bad-setting", "merged", "stub"),
    "ActiveState": ("active", "inactive", "failed", "activating", "deactivating", "reloading",
                    "refreshing", "maintenance"),
    "SubState": ("running", "dead", "failed", "exited", "condition", "start-pre", "start",
                 "start-post", "reload", "stop", "stop-watchdog", "stop-sigterm", "stop-sigkill",
                 "stop-post", "final-sigterm", "final-sigkill", "auto-restart", "auto-restart-queued"),
    "UnitFileState": ("enabled", "enabled-runtime", "disabled", "masked", "masked-runtime",
                      "static", "indirect", "generated", "transient", "linked", "linked-runtime",
                      "alias", "bad"),
}
CNI_NAMES = ("05-cilium.conf", "05-cilium.conflist", "10-calico.conflist")


def systemd(role):
    fields = (*SERVICE_STATES, "FragmentPath", "DropInPaths", "ExecStart", "Environment",
              "EnvironmentFiles", "PassEnvironment", "NeedDaemonReload")
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "rke2-" + role + ".service", "--all", "--property=" + ",".join(fields)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=10,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )
    if result.returncode not in (0, 4) or len(result.stdout) > 65536:
        return {}
    properties = {}
    for line in result.stdout.decode().splitlines():
        name, value = line.split("=", 1)
        # systemctl may print a separate EnvironmentFiles line for each source.
        if name == "EnvironmentFiles" and name in properties:
            value = properties[name] + " " + value
        properties[name] = value
    return properties


def directory_entries(cni, path):
    if cni.protected(path, directory=True) is None:
        return None
    names = []
    with os.scandir(path) as entries:
        for entry in entries:
            cni.require(len(names) < 128, "oversized-directory")
            names.append(entry.name)
    return sorted(names, key=os.fsencode)


def config_sources(cni, role, unit):
    # A perfectly readable default file says nothing about an overridden service.
    name = "rke2-" + role
    if (unit.get("FragmentPath") != f"/usr/lib/systemd/system/{name}.service"
            or unit.get("DropInPaths") != "" or unit.get("NeedDaemonReload") != "no"
            or unit.get("ExecStart", "").count("argv[]=") != 1
            or not re.search(r"path=/usr/bin/rke2 ; argv\[\]=/usr/bin/rke2 " + role + r"\s*;", unit["ExecStart"])):
        return None
    for field in ("Environment", "PassEnvironment"):
        cni.reject_environment_override(unit[field])
    permitted = {template.replace("rke2-server", name) for template in cni.ENV_FILES}
    fields = unit["EnvironmentFiles"].split()
    if len(fields) % 2:
        return None
    for source, optional in zip(fields[::2], fields[1::2]):
        if source not in permitted or optional not in ("(ignore_errors=yes)", "(ignore_errors=no)"):
            return None
        path = cni.ROOT / source.lstrip("/")
        if optional == "(ignore_errors=yes)" and cni.protected(path) is None:
            continue
        cni.reject_environment_override(cni.read(path))
    config = cni.ROOT / "etc/rancher/rke2/config.yaml"
    fragments = config.with_name("config.yaml.d")
    sources = [config]
    for name in directory_entries(cni, fragments) or ():
        source = fragments / name
        # RKE2 skips directories; a symlink is still subject to the protected file read.
        if name.lower().endswith((".yaml", ".yml")) and not stat.S_ISDIR(source.lstat().st_mode):
            sources.append(source)
    documents = []
    size = 0
    for source in sources:
        text = cni.read(source)
        size += len(text.encode("utf-8"))
        cni.require(size <= cni.MAX_FILE, "oversized-configuration")
        documents.append(text)
    return documents


def cni_files(cni):
    directory = cni.ROOT / "etc/cni/net.d"
    names = directory_entries(cni, directory)
    if names is None:
        return "absent"
    known, other = [], 0
    for name in names:
        if name.endswith((".conf", ".conflist", ".json")):
            cni.require(cni.protected(directory / name) is not None, "missing-cni-entry")
            if name in CNI_NAMES:
                known.append(name)
            else:
                other += 1
    return {"known": known, "other": other}


def local_api(cni):
    tls = cni.ROOT / "var/lib/rancher/rke2/server/tls"
    ca, certificate, key = (tls / name for name in ("server-ca.crt", "client-admin.crt", "client-admin.key"))
    if not all(cni.protected(path) for path in (ca, certificate, key)):
        return "unknown"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=ca)
    context.load_cert_chain(certificate, key, password="")
    connection = http.client.HTTPSConnection("127.0.0.1", 6443, context=context, timeout=5)
    try:
        connection.request("GET", "/readyz")
        response = connection.getresponse()
        if response.status == 200 and response.read(4) in (b"ok", b"ok\n"):
            return "ready"
        return "not-ready" if response.status in (500, 503) else "unknown"
    except ConnectionRefusedError:
        return "connection-refused"
    finally:
        connection.close()


def observe(cni, role):
    cni.require(role in ("server", "agent"), "invalid-role")
    errors = (OSError, ValueError, KeyError, subprocess.SubprocessError, http.client.HTTPException)
    try:
        unit = systemd(role)
    except errors:
        unit = {}
    result = {"service": {k: unit[k] if unit.get(k) in allowed else "unknown"
                          for k, allowed in SERVICE_STATES.items()},
              "configs": None, "cni_files": "unknown", "local_api": "not-applicable"}
    for key, read in (("configs", lambda: config_sources(cni, role, unit)), ("cni_files", lambda: cni_files(cni))):
        try:
            result[key] = read()
        except errors:
            pass  # Keep the independent observations from this node.
    if role == "server":
        try:
            result["local_api"] = local_api(cni)
        except errors:
            result["local_api"] = "unknown"
    return result
