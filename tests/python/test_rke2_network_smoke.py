"""Fixed manual launcher, real Ansible selection/recap, synthetic SSH and Kubernetes."""
import http.client
import importlib.util
import json
from pathlib import Path
import shutil
import sys
from unittest.mock import Mock

import pytest
import yaml

from test_rke2_cilium_preflight_operation import ci_transport


ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "roles/rke2/files"
ROUTE = "rke2-network-smoke"
CI = {"CI": "true", "GITLAB_CI": "true", "CI_JOB_MANUAL": "true"}


@pytest.fixture
def smoke():
    spec = importlib.util.spec_from_file_location("smoke", FILES / "network_smoke.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("case", ["ok", "exec-error", "blanket-drop", "foreign-policy", "replaced-pod"])
def test_shipped_route(isolated_test_dir, command_runner, case):
    root = isolated_test_dir
    # Keep the actual launcher/play/probes; map Rocky's Python to this image's
    # interpreter and its kubectl path to the synthetic API boundary.
    for name in ("scripts", "plugins", "ansible.cfg"):
        (root / name).symlink_to(ROOT / name)
    # The launcher locates the playbook beside its own scripts directory.
    files = root / "roles/rke2/files"
    files.mkdir(parents=True)
    (root / "playbooks").mkdir()
    play = Path("playbooks") / (ROUTE + ".yml")
    (root / play).write_text((ROOT / play).read_text().replace("/usr/bin/python3", sys.executable))
    (files / "network_smoke.yml").symlink_to(FILES / "network_smoke.yml")
    kubectl = root / "kubectl"
    shutil.copyfile(ROOT / "tests/python/fixtures/network_smoke_kubectl.py", kubectl)
    kubectl.chmod(0o700)
    driver = (FILES / "network_smoke.py").read_text().replace('"/var/lib/rancher/rke2/bin/kubectl"', repr(str(kubectl)))
    if case == "blanket-drop":
        # Let the real convergence loop expire without a 45s delay.
        driver = driver.replace('wait_for("policy enforcement", matrix)', 'wait_for("policy enforcement", matrix, 0)')
    (files / "network_smoke.py").write_text(driver)
    (root / "case").write_text(case)

    inv = root / "inventory.yml"
    bootstrap = {"ansible_host": "192.0.2.13", "ansible_port": 2223}
    inv.write_text(yaml.safe_dump({"all": {"vars": {"ansible_become": False, "ansible_python_interpreter": sys.executable},
        "children": {"rke2_cluster": {"children": {
            "rke2_servers": {"hosts": {"server-z": bootstrap, "server-a": {}}},
            "rke2_agents": {"hosts": {"agent-z": {"rke2_node_name": "worker-1"}, "agent-b": {"rke2_node_name": "worker-2"}}},
        }}}}}, sort_keys=False))
    home = Path(command_runner.environment["HOME"])
    ssh = home / ".ssh"
    ssh.mkdir(mode=0o700, exist_ok=True)
    facade = ssh / "job-ssh"
    facade.write_text(f'''#!/usr/bin/env python3
import os, subprocess, sys
opts = subprocess.check_output(["ssh", "-G", *sys.argv[1:]], text=True).splitlines()
assert "hostname 192.0.2.13" in opts and "port 2223" in opts
assert [v for v in opts if v.startswith("identityfile ")] == ["identityfile {ssh}/identity-0"]
os.execl("/bin/sh", "sh", "-c", sys.argv[-1])
''')
    facade.chmod(0o700)
    transport = root / "controller.json"
    transport.write_text(json.dumps(ci_transport(home, {"server-z": bootstrap})))
    transport.chmod(0o600)
    command = [root / "scripts/platform-config-operation", ROUTE, "--inventory", inv, "--controller-vars", transport]
    env = CI | {"ANSIBLE_SSH_PIPELINING": "true"}
    result = command_runner.run(command, environment=env, timeout=60)
    assert (root / "state.json").exists(), result.diagnostics()
    state = json.loads((root / "state.json").read_text())
    if case in {"foreign-policy", "replaced-pod"}:
        result.assert_failure()
        retained = "networkpolicy/foreign" if case == "foreign-policy" else "replacement"
        assert {"namespace/platform-network-smoke", retained} <= state.keys()
        assert "for ownership review" in result.stdout
        return
    assert state == {}
    if case != "ok":
        result.assert_failure()
        assert "Overall: FAIL" in result.stdout and "PASS excluded-endpoint" not in result.stdout
        assert ("PASS selector" in result.stdout) == (case == "blanket-drop")
        assert "removed platform-network-smoke" in result.stdout
    else:
        result.assert_success()
        assert "Overall: PASS" in result.stdout and "PASS traffic and cleanup" in result.stdout
        assert "server-z server network-smoke PASS 1 0 0 PASS" in " ".join(result.stdout.split())
        observations = (root / "observations").read_text().splitlines()
        for client in ("same", "cross"):
            for ip in ("10.51.7.23", "10.43.0.42"):
                assert observations.count(f"baseline {client} http {ip}") == 3
                assert observations.count(f"selector {client} http {ip}") >= 2
            assert observations.count(f"excluded-endpoint {client} http 10.51.7.23") >= 2
        assert observations.count("excluded-endpoint cross http 10.51.7.24") >= 2
        command_runner.run(command, environment=env | {"CI_JOB_MANUAL": "false"}).assert_failure()


def test_refuses_foreign_namespace_and_uncertain_deletion(monkeypatch, smoke):
    call = Mock(side_effect=smoke.SmokeError("already exists"))
    monkeypatch.setattr(smoke, "kubectl", call)
    with pytest.raises(smoke.SmokeError, match="already exists"):
        smoke.run({}, ["worker-a", "worker-b"])
    assert [c.args[0] for c in call.call_args_list] == ["create"]
    read_foreign = Mock(return_value='{"metadata":{"uid":"replaced","resourceVersion":"9"}}')
    with pytest.raises(smoke.SmokeError, match="identity changed"):
        smoke.delete_owned(read_foreign, "namespace/platform-network-smoke", smoke.NAMESPACE_URI, "original")
    assert [c.args[0] for c in read_foreign.call_args_list] == ["get"]
    read_failed = Mock(side_effect=['{"metadata":{"uid":"owned","resourceVersion":"9"}}', "", smoke.SmokeError("API down")])
    with pytest.raises(smoke.SmokeError, match="API down"):
        smoke.delete_owned(read_failed, "namespace/platform-network-smoke", smoke.NAMESPACE_URI, "owned")
    assert [c.args[0] for c in read_failed.call_args_list] == ["get", "delete", "get"]


def test_only_timeout_before_http_is_a_denial(smoke, monkeypatch, capsys):
    conn = Mock()
    monkeypatch.setattr(http.client, "HTTPConnection", lambda *_args, **_kwargs: conn)
    monkeypatch.setattr(sys, "argv", ["probe", "http", "192.0.2.1", "fixture-uid"])
    conn.connect.side_effect = TimeoutError
    exec(smoke.PROBE, {})
    assert capsys.readouterr().out == "connect-timeout\n"
    conn.connect.side_effect = ConnectionRefusedError
    exec(smoke.PROBE, {})
    assert capsys.readouterr().out == "refused\n"
    conn.connect.side_effect = None
    conn.getresponse.side_effect = TimeoutError
    with pytest.raises(TimeoutError):
        exec(smoke.PROBE, {})
    assert capsys.readouterr().out == ""
