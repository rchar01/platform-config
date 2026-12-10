"""Shipped status launcher/play/action/callback, six synthetic SSH destinations and loopback TLS."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import ssl
import sys
import threading

import pytest
import yaml

from plugins.action.platform_rke2_cilium_status import disk_selector
from test_rke2_calico_mtu_operations import HOSTS, cohort
from test_rke2_cilium_preflight_operation import CI, STUB, ci_transport
from test_rke2_deployment_runner_operations import run_launcher


ROUTE = "rke2-cilium-migration-status"
SECRET = "private-status-sentinel"


@pytest.mark.parametrize("fragment", [
    pytest.param("---\n---\ncni: cilium\n", id="leading-empty"),
    pytest.param("null\n---\ncni: cilium\n", id="leading-null"),
    pytest.param("cni: cilium\n---\n", id="trailing-empty"),
    pytest.param("cni: calico\n---\ncni: cilium\n", id="two-mappings"),
    pytest.param("source: &choice cilium\ncni: *choice\n", id="alias"),
    pytest.param("cni: [\n", id="malformed"),
])
def test_ambiguous_drop_in_is_incomplete(fragment):
    assert disk_selector(["cni: calico\n", fragment], "server") == ("unknown", False)


def test_status_play_requires_gitlab_check_mode(repo_root, isolated_test_dir, command_runner):
    inventory = isolated_test_dir / "hosts.yml"
    inventory.write_text("rke2_cluster:\n  hosts:\n    observer:\n      ansible_connection: local\n")
    play = repo_root / "playbooks/rke2-cilium-migration-status.yml"
    for mode, environment in ((["--check"], {}), ([], CI)):
        result = command_runner.run(["ansible-playbook", "-i", inventory, play, "--limit", "rke2_cluster", *mode],
                                    environment=environment)
        result.assert_failure()
        assert "Select rke2-cilium-migration-status through the GitLab component." in result.stdout
        assert "Admit the full cohort and inspect local native state" not in result.stdout


def test_zero_exit_and_recaps_without_status_assertions_fail(repo_root, isolated_test_dir, command_runner):
    inventory = cohort()
    transport = ci_transport(command_runner.environment["HOME"], inventory["_meta"]["hostvars"])
    # This predecessor double emits successful recaps but no status assertion events.
    result, calls = run_launcher(repo_root, isolated_test_dir, command_runner, ROUTE, fake=STUB, values=transport,
                                 environment=CI | {"INVENTORY": json.dumps(inventory), "TRANSPORT": json.dumps(transport),
                                                   "FAULT": "", "FAULT_PHASE": ""})
    assert [call[0] for call in calls] == ["ansible-inventory", "ansible-playbook"]
    assert result.returncode == 2 and "Overall: FAIL" in result.stdout


@pytest.mark.parametrize("case", ["observed", "partial", "mixed-intent"])
def test_shipped_status(repo_root, isolated_test_dir, namespace_root_runner, case):
    root = isolated_test_dir
    runner = namespace_root_runner
    cert, key = root / "ca.crt", root / "ca.key"
    issue = ["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-days", "1", "-addext", "subjectAltName=IP:127.0.0.1"]
    runner.run([*issue, "-subj", "/CN=status-test", "-keyout", key, "-out", cert]).assert_success()
    if case == "partial":
        runner.run([*issue, "-subj", "/CN=other-ca", "-keyout", root / "other.key", "-out", root / "other.crt"]).assert_success()
    requests = []

    class Ready(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(503 if case == "partial" else 200)
            self.end_headers()
            self.wfile.write(SECRET.encode() if case == "partial" else b"ok\n")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Ready)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.load_verify_locations(cafile=cert)
    tls.verify_mode = ssl.CERT_REQUIRED
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Relocate only the Rocky interpreter, node filesystem, systemctl and API port.
        for path, replacements in {
            "action/platform_rke2_cilium_status.py": [('"/usr/bin/python3"', repr(sys.executable))],
            "module_utils/platform_rke2_cni.py": [('ROOT = Path("/")', 'ROOT = Path(os.environ.get("STATUS_TARGET", "/"))')],
            "module_utils/platform_rke2_cilium_status.py": [
                ('"/usr/bin/systemctl"', 'os.environ["STATUS_TARGET"] + "/systemctl"'),
                ('"127.0.0.1", 6443', f'"127.0.0.1", {server.server_port}'),
            ],
        }.items():
            dest = root / "plugins" / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            source = (repo_root / "plugins" / path).read_text()
            for old, new in replacements:
                assert source.count(old) == 1
                source = source.replace(old, new)
            dest.write_text(source)
        core = Path("plugins/module_utils/platform_rke2_ingress_none.py")
        (root / core).symlink_to(repo_root / core)
        variables = cohort()["_meta"]["hostvars"]
        for host in HOSTS:
            target = root / host
            role = "server" if host in HOSTS[:3] else "agent"
            config = target / "etc/rancher/rke2/config.yaml"
            config.parent.mkdir(parents=True)
            selector = ""
            if role == "server" or (case == "partial" and host == "agent1"):
                selector = "cni: calico\n"
            config.write_text(f"token: {SECRET}\n" + selector)
            if role == "server":
                fragments = config.with_name("config.yaml.d")
                fragments.mkdir()
                if host == "server2":
                    (fragments / "90-cni.yml").write_text("cni: calico\n")
                if host == "server3":
                    (fragments / "90-cni.YaML").write_text("---\ncni: cilium\n")
                    (fragments / "99-cni.yaml.bak").write_text("cni: none\n")
                    (fragments / "95-directory.YML").mkdir()
                    if case == "partial":
                        (fragments / "99-link.yml").symlink_to("95-directory.YML")
                (fragments / "10-cni.yaml").write_text("cni: canal\n")
            if case == "partial" and host == "agent3":
                config.write_text("cni: calico\ncni: cilium\n")
            cni_dir = target / "etc/cni/net.d"
            cni_dir.mkdir(parents=True)
            for name in ("10-calico.conflist", "05-cilium.conflist", SECRET + ".conf"):
                (cni_dir / name).write_text(SECRET)
            stopped = host == "agent2"
            unit = f"rke2-{role}.service"
            env_files = f"EnvironmentFiles=/etc/sysconfig/rke2-{role} (ignore_errors=yes)"
            if case == "partial" and host == "agent1":
                env_files = f"EnvironmentFiles=/{SECRET} (ignore_errors=no)\n" + env_files
            systemctl = target / "systemctl"
            systemctl.write_text(f'''#!/bin/sh
test "$1:$2:$3" = "show:{unit}:--all" || exit 1
cat <<'EOF'
LoadState=loaded
ActiveState={"inactive" if stopped else "active"}
SubState={"dead" if stopped else "running"}
UnitFileState={"disabled" if stopped else "enabled"}
FragmentPath=/usr/lib/systemd/system/{unit}
DropInPaths=
NeedDaemonReload=no
Environment={SECRET}
{env_files}
PassEnvironment=
ExecStart={{ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 {role} ; }}
EOF
''')
            systemctl.chmod(0o700)
            if role == "server":
                tls_dir = target / "var/lib/rancher/rke2/server/tls"
                tls_dir.mkdir(parents=True)
                ca = root / "other.crt" if case == "partial" and host == "server3" else cert
                for src, name in ((ca, "server-ca.crt"), (cert, "client-admin.crt"), (key, "client-admin.key")):
                    shutil.copy(src, tls_dir / name)
        if case == "mixed-intent":
            variables["agent3"]["rke2_cni"] = "cilium"
        common = {"ansible_python_interpreter": sys.executable, "ansible_become": False,
                  "platform_ingress_controller": "none", "rke2_version": "v1.35.5+rke2r2"}
        if case == "observed":
            common["rke2_cni"] = "cilium"  # Actual selectors may disagree with intent.
        inv = root / "hosts.yml"
        inv.write_text(yaml.safe_dump({"all": {"vars": common, "children": {"rke2_cluster": {"children": {
            "rke2_servers": {"hosts": {h: variables[h] for h in HOSTS[:3]}},
            "rke2_agents": {"hosts": {h: variables[h] for h in HOSTS[3:]}},
        }}}}}))
        home = Path(runner.command_runner.environment["HOME"])
        transport = ci_transport(home, variables)
        controller = root / "controller.json"
        controller.write_text(json.dumps(transport))
        controller.chmod(0o600)
        ssh = home / ".ssh/job-ssh"
        ssh.parent.mkdir(mode=0o700)
        keys = transport["platform_ci_ssh_private_key_files"]
        endpoints = {(v["ansible_host"], str(v["ansible_port"])): (h, keys[h]) for h, v in variables.items()}
        ssh.write_text(f'''#!/usr/bin/env python3
import os, subprocess, sys
from pathlib import Path
options = subprocess.check_output(["ssh", "-G", *sys.argv[1:]], text=True).splitlines()
fields = dict(line.split(" ", 1) for line in options)
host, key = {endpoints!r}[(fields["hostname"], fields["port"])]
assert [line for line in options if line.startswith("identityfile ")] == ["identityfile " + key]
target = Path({str(root)!r}) / host
(target / "contacted").touch()
if {case!r} == "partial" and host == "server1":
    print({SECRET!r}, file=sys.stderr)
    sys.exit(255)
os.environ["STATUS_TARGET"] = str(target)
os.execl("/bin/sh", "sh", "-c", sys.argv[-1])
''')
        ssh.chmod(0o700)
        result = runner.run([repo_root / "scripts/platform-config-operation", ROUTE,
                             "--inventory", inv, "--controller-vars", controller], timeout=60, environment=CI | {
            "ANSIBLE_SSH_PIPELINING": "true", "ANSIBLE_FORKS": "2",
            "ANSIBLE_ACTION_PLUGINS": str(root / "plugins/action"),
            "ANSIBLE_MODULE_UTILS": f"{root}/plugins/module_utils:{repo_root}/plugins/module_utils",
        })
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert SECRET not in result.stdout + result.stderr
    assert "connectivity" not in result.stdout
    if case == "mixed-intent":
        result.assert_failure()
        assert not requests and not list(root.glob("*/contacted"))
        return
    if case == "observed":
        result.assert_success()
    else:
        result.assert_failure()
    assert ("Overall: PASS" if case == "observed" else "Overall: FAIL") in result.stdout
    assert {p.parent.name for p in root.glob("*/contacted")} == set(HOSTS)
    assert requests == ["/readyz"] * (3 if case == "observed" else 1)
    section = result.stdout.split("TASK [Report only the bounded observations for this node]")[1].split("TASK [")[0]
    parts = re.split(r"ok: \[([a-z0-9]+)\] =>", section)[1:]
    rows = {host: yaml.safe_load(body)["msg"] for host, body in zip(parts[::2], parts[1::2], strict=True)}
    assert rows.keys() == set(HOSTS)
    assert all(row["migration_authorized"] is False and row["migration_accepted"] is False for row in rows.values())
    assert rows["server2"]["disk_selector"] == "calico"
    assert rows["agent2"]["service"] == {"LoadState": "loaded", "ActiveState": "inactive",
                                         "SubState": "dead", "UnitFileState": "disabled"}
    assert rows["agent2"]["disk_selector"] == "absent" and rows["agent2"]["local_api"] == "not-applicable"
    assert rows["server3"]["cni_files"] == {"known": ["05-cilium.conflist", "10-calico.conflist"], "other": 1}
    if case == "partial":
        assert rows["server1"]["ssh"] == "unreachable" and rows["server1"]["local_api"] == "unknown"
        assert rows["server2"]["local_api"] == "not-ready" and rows["agent3"]["ssh"] == "reachable"
        assert rows["server3"]["local_api"] == "unknown"
        assert rows["server3"]["disk_selector"] == "unknown"
        assert rows["agent1"]["disk_selector"] == "unknown" and rows["agent1"]["service"]["ActiveState"] == "active"
        assert rows["agent3"]["disk_selector"] == "unknown"
        assert {host for host, row in rows.items() if row["observations_complete"]} == {"server2", "agent2"}
    else:
        assert all(row["observations_complete"] and row["ssh"] == "reachable"
                   and row["desired_selector"] == "cilium" for row in rows.values())
        assert rows["server1"]["disk_selector"] == "canal"
        assert rows["server3"]["disk_selector"] == "cilium"
        assert all(rows[h]["local_api"] == "ready" for h in HOSTS[:3])
