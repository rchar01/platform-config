"""Read-only initial-stage guard, sent through Ansible; never installed on target.

Only public candidate bytes and path bindings arrive on stdin. Credentials and
private keys are read locally, never returned. No repair or lifecycle commands.
Concurrent out-of-band filesystem, container and service mutations are excluded
procedurally for the entire three-host staging invocation.
"""

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


IMAGE = "codeberg.org/rch/postgres-patroni@sha256:d8146b724297381532a7f0b6dcaefd114de4350785e4ac493237ab3202c061d8"
ROOT = Path("/etc/monitoring/postgres")
CONFIG = ROOT / "patroni.yml"
CREDENTIALS = ROOT / "credentials.env"
QUADLET = Path("/etc/containers/systemd/monitoring-postgres.container")
DATA = Path("/srv/monitoring/postgresql/data")
WAL = Path("/srv/monitoring/postgresql/wal")
SERVICE = "monitoring-postgres.service"
PURPOSES = ("server", "peer", "etcd")
# Same controlled client DN grammar as pki_host_local_certificate's
# validate_client_stage.yml and grafana_alloy/filter_plugins/initial_activation.py.
CLIENT_SUBJECT = r"CN=[A-Za-z0-9._-]{1,64},OU=[A-Za-z0-9._-]{1,64},O=[A-Za-z0-9._-]{1,64},C=[A-Z]{2}"


class Rejected(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def safe_path(value):
    require(isinstance(value, str) and re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", value), "pki-path")
    require(not set(Path(value).parts) & {".", "..", "current", "latest"}, "pki-path")
    require(str(Path(value)) == value, "pki-path")


def client_subject(value):
    require(isinstance(value, str) and re.fullmatch(CLIENT_SUBJECT, value), "client-subject")
    return value


def dns_name(value, reason):
    require(isinstance(value, str) and len(value) <= 253
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", value)
            and all(len(label) <= 63 for label in value.split('.')), reason)


def validate_contract(local, cohort):
    require(isinstance(cohort, list) and len(cohort) == 3 and local in cohort, "cohort")
    for item in cohort:
        require(item["enabled"] is True, "ownership")
        require(isinstance(item["scope"], str) and re.fullmatch(r"[a-z][a-z0-9-]{0,62}", item["scope"]), "scope")
        require(type(item["port"]) is int and 1024 <= item["port"] <= 65535
                and item["port"] not in (2379, 2380, 5432), "port")
        require(type(item["rest_port"]) is int and 1024 <= item["rest_port"] <= 65535
                and item["rest_port"] not in (2379, 2380, 5432, item["port"]), "rest-port")
        dns_name(item["service_dns"], "service-dns")
        members = item["members"]
        require(isinstance(members, list) and len(members) == 3, "members")
        for member in members:
            require(isinstance(member, dict) and set(member) == {"name", "address", "dns"}, "member-fields")
            require(isinstance(member["name"], str) and re.fullmatch(r"[a-z][a-z0-9-]{0,62}", member["name"]), "member-name")
            require(isinstance(member["address"], str), "member-address")
            address = ipaddress.IPv4Address(member["address"])
            require(str(address) == member["address"], "member-address")
            require(not (address.is_unspecified or address.is_multicast or address.is_loopback
                         or address.is_link_local or address.is_reserved), "member-address")
            dns_name(member["dns"], "member-dns")
        for field in ("name", "address", "dns"):
            require(len({m[field] for m in members}) == 3, "duplicate-member")
        require(item["node"] in members, "local-member")
        require(item["service_dns"] not in {m["dns"] for m in members}, "service-dns")
        cidrs = item["client_cidrs"]
        require(isinstance(cidrs, list) and len(cidrs) > 0, "client-cidrs")
        require(len(set(cidrs)) == len(cidrs), "client-cidrs")
        for value in cidrs:
            require(isinstance(value, str) and '/' in value, "client-cidr")
            network = ipaddress.IPv4Network(value, strict=True)
            require(str(network) == value and network.prefixlen > 0
                    and not (network.is_multicast or network.is_unspecified or network.is_reserved), "client-cidr")
        pki = item["pki"]
        require(isinstance(pki, dict) and set(pki) == set(PURPOSES), "pki-purposes")
        for purpose, binding in pki.items():
            fields = {"ca_file", "ca_sha256", "cert_file", "key_file"}
            if purpose != "server":
                fields.add("subject_dn")
            require(isinstance(binding, dict) and set(binding) == fields, "pki-fields")
            if purpose != "server":
                client_subject(binding["subject_dn"])
            require(isinstance(binding["ca_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", binding["ca_sha256"]), "ca-pin")
            for field in ("ca_file", "cert_file", "key_file"):
                safe_path(binding[field])
                require(not Path(binding[field]).is_relative_to(ROOT)
                        and not Path(binding[field]).is_relative_to(DATA.parent), "pki-path")
            require(len({binding[f] for f in ("ca_file", "cert_file", "key_file")}) == 3, "pki-path")
        for field in ("members", "scope", "port", "rest_port", "service_dns", "client_cidrs"):
            require(item[field] == local[field], "incoherent-cohort")
        require([pki[p]["ca_sha256"] for p in PURPOSES]
                == [local["pki"][p]["ca_sha256"] for p in PURPOSES], "incoherent-trust")
    require(sorted((i["node"]["name"] for i in cohort))
            == sorted(m["name"] for m in local["members"]), "cohort-node-bindings")
    client_owners = {}
    for item in cohort:
        for purpose in ("peer", "etcd"):
            subject = item["pki"][purpose]["subject_dn"]
            owner = item["node"]["name"]
            require(client_owners.setdefault(subject, owner) == owner, "duplicate-client-identity")


def ancestors(path):
    for parent in reversed(Path(path).parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022, "unsafe-ancestor")


def directory(path, uid, gid, mode):
    ancestors(path)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            == (uid, gid, mode), "unsafe-directory")
    return info


def protected_file(path, permissions):
    path = Path(path)
    ancestors(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) in permissions
            and 0 < info.st_size <= 131072, "unsafe-file")
    # Ancestors must be root-owned and not group/other writable; no concurrent
    # root mutation is supported. O_NOFOLLOW also protects the final component.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino), "file-changed")
        content = stream.read(131073)
    require(len(content) == info.st_size, "file-changed")
    return content


def command(argv, data=None):
    result = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=15, check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    require(result.returncode == 0, "native-inspection")
    return result.stdout


def local_address(local):
    interfaces = json.loads(command(["ip", "-j", "-4", "address", "show"]))
    require(isinstance(interfaces, list), "address-observation")
    assigned = set()
    for interface in interfaces:
        require(isinstance(interface, dict) and isinstance(interface.get("addr_info"), list), "address-observation")
        for address in interface["addr_info"]:
            require(isinstance(address, dict) and address.get("family") == "inet"
                    and isinstance(address.get("local"), str), "address-observation")
            assigned.add(str(ipaddress.IPv4Address(address["local"])))
    require(local["node"]["address"] in assigned, "nonlocal-address")


def credentials():
    content = protected_file(CREDENTIALS, {(0, 0, 0o600)})
    require(b'\r' not in content and content.endswith(b'\n'), "credentials-format")
    values = {}
    for line in content.decode("ascii").splitlines():
        key, separator, value = line.partition('=')
        require(separator and key not in values, "credentials-format")
        # Literal env-file values only: no quoting, interpolation, whitespace,
        # comments or multiline semantics. Never return the values to Ansible.
        require(re.fullmatch(r"[A-Za-z0-9_+./=@%-]{16,256}", value)
                and not any(marker in value.lower() for marker in
                            ("password", "changeme", "placeholder", "example", "replace", "secret")), "credentials-value")
        values[key] = value
    require(set(values) == {"PATRONI_SUPERUSER_PASSWORD", "PATRONI_REPLICATION_PASSWORD",
                            "PATRONI_REWIND_PASSWORD"}, "credentials-keys")
    require(len(set(values.values())) == 3, "credentials-distinct")


def tls(local):
    for purpose, binding in local["pki"].items():
        ca = protected_file(binding["ca_file"], {(0, 0, 0o644), (0, 26, 0o640)})
        require(hashlib.sha256(ca).hexdigest() == binding["ca_sha256"], "ca-pin")
        protected_file(binding["cert_file"], {(0, 0, 0o644), (0, 26, 0o640)})
        key = protected_file(binding["key_file"], {(0, 26, 0o640)})
        # Reject encrypted PKCS#8 and traditional PEM headers before OpenSSL;
        # -passin pass: alone would also accept empty-password encryption.
        require(re.fullmatch(
            rb"-----BEGIN (PRIVATE KEY|EC PRIVATE KEY|RSA PRIVATE KEY)-----\r?\n"
            rb"(?:[A-Za-z0-9+/=]+\r?\n)+-----END \1-----\r?\n?", key), "unencrypted-key")
        cert = binding["cert_file"]
        extensions = command(["/usr/bin/openssl", "x509", "-in", cert, "-noout", "-text"]).decode("ascii")
        require("CA:FALSE" in extensions and "CA:TRUE" not in extensions, "leaf-ca")
        eku = "TLS Web Server Authentication" if purpose == "server" else "TLS Web Client Authentication"
        require(eku in extensions, "leaf-purpose")
        hostnames = [None]
        if purpose == "server":
            san = command(["/usr/bin/openssl", "x509", "-in", cert, "-noout", "-ext", "subjectAltName"]).decode("ascii")
            # HAProxy passes database TLS through: clients see this same leaf
            # under the shared service name, while peers use the direct node name.
            hostnames = [local["node"]["dns"], local["service_dns"]]
            require(set(hostnames) <= set(re.findall(r"DNS:([^,\s]+)", san)), "leaf-san")
        else:
            subject = command(["/usr/bin/openssl", "x509", "-in", cert, "-noout", "-subject", "-nameopt", "RFC2253"])
            require(subject == ("subject=" + client_subject(binding["subject_dn"]) + "\n").encode("ascii"), "client-subject")
        command(["/usr/bin/openssl", "x509", "-in", cert, "-noout", "-checkend", "86400"])
        for hostname in hostnames:
            hostname_args = ["-verify_hostname", hostname] if hostname is not None else []
            command(["/usr/bin/openssl", "verify", "-x509_strict", "-purpose",
                     "sslserver" if purpose == "server" else "sslclient", *hostname_args,
                     "-CAfile", binding["ca_file"], "-untrusted", cert, cert])
        leaf_public = command(["/usr/bin/openssl", "x509", "-in", cert, "-pubkey", "-noout"])
        key_public = command(["/usr/bin/openssl", "pkey", "-in", binding["key_file"], "-pubout"], data=b"")
        require(leaf_public == key_public, "key-match")


def storage():
    devices = []
    for path in (DATA, WAL):
        info = directory(path, 26, 26, 0o700)
        require(not list(path.iterdir()), "retained-data")
        mounts = json.loads(command(["/usr/bin/findmnt", "--json", "--mountpoint", str(path),
                                     "--output", "TARGET,SOURCE,OPTIONS"]))["filesystems"]
        require(len(mounts) == 1 and mounts[0]["target"] == str(path)
                and {"rw", "nosuid", "nodev"} <= set(mounts[0]["options"].split(',')), "mount")
        devices.append(info.st_dev)
    require(len(set(devices)) == 2, "independent-mounts")


def artifacts(config, quadlet):
    # Apply the same bound before publication that protected_file uses on replay.
    for candidate in (config, quadlet):
        require(isinstance(candidate, str) and 0 < len(candidate.encode()) <= 131072, "candidate-size")
    directory(ROOT, 0, 26, 0o750)
    ancestors(QUADLET)
    require({p.name for p in ROOT.iterdir()} <= {"credentials.env", "patroni.yml"}, "foreign-config")
    for path, expected, permissions in ((CONFIG, config, {(0, 26, 0o640)}),
                                        (QUADLET, quadlet, {(0, 0, 0o644)})):
        exists = os.path.lexists(path)
        if exists:
            require(protected_file(path, permissions) == expected.encode(), "foreign-artifact")
    for base in ("/etc/containers/systemd", "/run/containers/systemd", "/usr/share/containers/systemd"):
        root = Path(base)
        if root.exists():
            for path in root.rglob('*'):
                require(not (path.name == QUADLET.name and path != QUADLET), "foreign-quadlet")
                require(path.name not in ("container.d", "monitoring-.container.d", "monitoring-postgres.container.d"), "quadlet-dropin")
    for base in ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"):
        root = Path(base)
        if root.exists():
            for path in root.rglob('*'):
                require(path.name not in (SERVICE, SERVICE + '.d', 'monitoring-.service.d', 'service.d'), "foreign-unit")


def runtime():
    state = command(["/usr/bin/systemctl", "show", SERVICE, "--no-pager",
                     "--property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath,SourcePath,DropInPaths"])
    values = dict(line.split('=', 1) for line in state.decode().splitlines())
    require(set(values) == {"LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "SourcePath", "DropInPaths"}, "unit-observation")
    require(values["ActiveState"] == "inactive" and values["SubState"] == "dead"
            and not values["DropInPaths"], "unit-state")
    # This role never reloads systemd or creates a service container. Accept
    # source-file replay only; a generated/loaded unit belongs to a later lane.
    require(values["LoadState"] == "not-found"
            and not any(values[k] for k in ("UnitFileState", "FragmentPath", "SourcePath")), "unit-absent")
    image, = json.loads(command(["/usr/bin/podman", "image", "inspect", IMAGE]))
    require(IMAGE in image["RepoDigests"] and image["Os"] == "linux" and image["Architecture"] == "amd64"
            and image["Config"]["User"] == "26:26"
            and image["Config"]["Entrypoint"] == ["/opt/patroni/bin/patroni"]
            and image["Config"]["Cmd"] == ["/etc/patroni/patroni.yml"], "image-identity")
    containers = json.loads(command(["/usr/bin/podman", "ps", "--all", "--format", "json"]))
    for container in containers:
        observed, = json.loads(command(["/usr/bin/podman", "container", "inspect", container["Id"]]))
        require(observed["Name"].lstrip('/') != "monitoring-postgres"
                and observed["Image"] != image["Id"], "retained-container")
        for mount in observed.get("Mounts", []):
            source = Path(mount["Source"])
            require(not any(source.is_relative_to(p) or p.is_relative_to(source)
                            for p in (DATA.parent, ROOT)), "foreign-container-mount")
    for path in Path('/proc').glob('[0-9]*/comm'):
        try:
            name = path.read_text().strip()
        except FileNotFoundError:
            continue
        require(name not in ("postgres", "postmaster", "patroni"), "retained-process")


def preflight(payload):
    validate_contract(payload["local"], payload["cohort"])
    require(os.geteuid() == 0, "target-root")
    require(os.uname().machine == 'x86_64', "target-architecture")
    release = Path('/etc/os-release').read_text()
    require(re.search(r'^ID="?rocky"?$', release, re.M)
            and re.search(r'^VERSION_ID="?10(?:\.[0-9]+)?"?$', release, re.M), "target-os")
    local_address(payload["local"])
    artifacts(payload["config"], payload["quadlet"])
    runtime()
    storage()
    credentials()
    tls(payload["local"])


if __name__ == '__main__':
    try:
        preflight(json.load(sys.stdin))
    except Exception:
        # No exception text: subprocesses and parsers may include sensitive data.
        print('rejected')
        sys.exit(1)
    print('ready')
