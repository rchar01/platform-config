"""Worker-only transport, evidence gates and the shipped Ansible play."""
from functools import partial
import json
from pathlib import Path
import sys

import pytest
import yaml

from plugins.action.platform_rke2_worker_tools_result import STAGES, decode
from test_rke2_cilium_preflight_operation import STUB, ci_transport
from test_rke2_deployment_runner_operations import CI_ENV, run_launcher


NAME = "rke2-worker-diagnostic-tools"
PHASES = ["connectivity", "worker-tools-check", "worker-tools-apply",
          "worker-tools-idempotence", "worker-tools-post-check"]
DESIRED = "rke2_worker_diagnostic_packages"
USE_VAULT = "rke2_worker_diagnostic_use_rocky_vault"
VALIDATOR = Path("roles/rocky_repository_policy/files/platform-rocky-repository-policy")
POLICY = {"baseos": {"baseurl": ["https://example.test/"], "gpgkey": ["file:///etc/test-key"],
                     "metalink": None, "mirrorlist": None, "gpgcheck": True, "repo_gpgcheck": False}}
ROCKY = {
    name.lower(): {
        "mirrorlist": f"https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo={name}-10.2",
        "baseurl": [], "metalink": None, "gpgcheck": True, "repo_gpgcheck": False,
        "gpgkey": ["file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-10"],
    } for name in ("BaseOS", "AppStream", "extras")
}
VAULT_SOURCES = {
    name.lower(): [None, [f"https://dl.rockylinux.org/vault/rocky/10.2/{name}/x86_64/os/"]]
    for name in ("BaseOS", "AppStream", "extras")
}
WORKERS = {"agent-b": {"ansible_host": "192.0.2.3", "ansible_port": 2222},
           "agent-a": {"ansible_host": "192.0.2.2"}}
WORKER_STUB = STUB.replace('sorted(data["_meta"]["hostvars"])', 'sorted(data["rke2_agents"]["hosts"])').replace(
    'phase in ("cilium-migration-preflight", "calico-policy-check")', 'phase.startswith("worker-tools-")'
).replace("cilium-observed", "worker-tools-verified")


def inventory():
    return {
        "rke2_cluster": {"children": ["rke2_servers", "rke2_agents"]},
        "rke2_servers": {"hosts": ["server-a"]},
        "rke2_agents": {"hosts": list(WORKERS)},
        "rocky": {"children": ["rke2_cluster"]},
        "_meta": {"hostvars": {
            "server-a": {"ansible_host": "192.0.2.1"},
            **{name: values | {DESIRED: {"tcpdump": "present"}} for name, values in WORKERS.items()},
        }},
    }


def test_fixed_routes_and_failure_gates(repo_root, isolated_test_dir, command_runner):
    transport = ci_transport(command_runner.environment["HOME"], WORKERS)
    cases = [("plan", "", ""), ("apply", "", ""), ("plan", PHASES[1], "changed")]
    cases += [("apply", phase, "no-recap") for phase in PHASES]
    cases += [("apply", phase, "changed") for phase in (PHASES[0], *PHASES[3:])]
    cases += [("apply", PHASES[2], fault) for fault in (
        "ignored", "rescued", "ok", "failures", "unreachable", "no-assessment", "duplicate", "extra", "exit")]
    for i, (action, phase, issue) in enumerate(cases):
        root = isolated_test_dir / str(i)
        root.mkdir()
        env = CI_ENV | {"CI_JOB_MANUAL": str(action == "apply").lower(), "INVENTORY": json.dumps(inventory()),
                        "TRANSPORT": json.dumps(transport), "FAULT_PHASE": phase, "FAULT": issue}
        result, calls = run_launcher(repo_root, root, command_runner, NAME + "-" + action,
                                     environment=env, values=transport, fake=WORKER_STUB)
        if action == "plan" or not issue:
            result.assert_success()
            assert "Overall: PASS" in result.stdout
        else:
            result.assert_failure()
            assert "Overall: FAIL" in result.stdout
        count = PHASES.index(phase) + 2 if issue else (3 if action == "plan" else 6)
        assert len(calls) == count, (phase, issue, calls)
        assert calls[1][3:6] == ["rke2_agents", "-m", "ansible.builtin.ping"]
        for index, call in enumerate(calls[2:]):
            assert call[3:-2] == [str(repo_root / "playbooks" / (NAME + ".yml")), "--limit", "rke2_agents",
                                  *(["--check", "--diff"] if index in (0, 3) else [])]
        assert all(call[-2:] == calls[0][-2:] for call in calls)
        assert not Path(calls[0][-1][1:]).exists()


def test_ci_and_inventory_admission(repo_root, isolated_test_dir, command_runner):
    home = command_runner.environment["HOME"]
    transport = ci_transport(home, WORKERS)
    cases = [({key: "false"}, transport, (), inventory(), 0) for key in CI_ENV]
    cases += [({}, transport, (option, "server-a"), inventory(), 0)
              for option in ("--node", "--limit", "--plan", "--completion")]
    cases += [({}, values, (), inventory(), 0) for values in (
        {}, transport | {DESIRED: {}}, transport | {USE_VAULT: True},
        transport | {"ansible_ssh_args": "-o StrictHostKeyChecking=no"})]
    for group, hosts in (("rke2_servers", []), ("rke2_agents", []), ("rke2_cluster", ["agent-b"]),
                         ("rke2_servers", ["server-a", "agent-a"]), ("rocky", ["agent-b"])):
        cases.append(({}, transport, (), inventory() | {group: {"hosts": hosts}}, 1))
    for field, value in ((DESIRED, {"tcpdump": "absent"}), ("rke2_node_role", "server"),
                         ("ansible_ssh_host", "server-a"), ("ansible_connection", "local"),
                         ("ansible_host", "192.0.2.1"), ("ansible_host", "192.0.2.01"),
                          ("ansible_host", "0xc0000201"), ("ansible_host", "::ffff:192.0.2.1"),
                          ("ansible_host", "2001:db8::1%0")):
        data = inventory()
        data["_meta"]["hostvars"]["agent-a"][field] = value
        changed = {host: data["_meta"]["hostvars"][host] for host in WORKERS}
        cases.append(({}, ci_transport(home, changed), (), data, 1))
    for values in (None, [], {"tcpdump": True}, {"tcpdump": "latest"}, {"*": "absent"}, {"kernel": "present"}):
        data = inventory()
        for host in WORKERS:
            data["_meta"]["hostvars"][host][DESIRED] = values
        cases.append(({}, transport, (), data, 1))
    for first, second, release in ((True, False, "10.2"), (True, True, "10"), ("false", "false", "10.2"),
                                   (0, 0, "10.2"), (None, None, "10.2")):
        data = inventory()
        for host, value in zip(WORKERS, (first, second)):
            data["_meta"]["hostvars"][host].update({USE_VAULT: value, "rocky_repository_policy_releasever": release})
        cases.append(({}, transport, (), data, 1))
    for hosts in ({"agent-b": WORKERS["agent-b"]}, WORKERS | {"server-a": {}},
                  WORKERS | {"agent-b": {"ansible_host": "192.0.2.3"}}):
        cases.append(({}, ci_transport(home, hosts), (), inventory(), 1))
    for i, (env, values, args, data, count) in enumerate(cases):
        root = isolated_test_dir / str(i)
        root.mkdir()
        result, calls = run_launcher(repo_root, root, command_runner, NAME + "-apply", values=values,
            args=args, fake=WORKER_STUB, environment=CI_ENV | env | {
                "TRANSPORT": json.dumps(values), "INVENTORY": json.dumps(data)})
        result.assert_failure()
        assert len(calls) == count, (i, calls)


@pytest.fixture
def worker_program(repo_root):
    fake = (repo_root / "tests/python/fixtures/worker_diagnostic_dnf.py").read_text()
    source = (repo_root / "roles/rke2/files/worker_diagnostic_tools.py").read_text()
    return fake + "\n" + source.replace("/var/lib/platform-config/rke2-worker-diagnostic-tools", "state")


def test_helper_response_validation():
    desired = {"tcpdump": "present"}
    packages = {"tcpdump": "tcpdump-14:4.99.4-10.el10.x86_64", "libpcap": "libpcap-14:1.10.4-7.el10.x86_64"}
    plan = dict(desired=desired, install=["tcpdump"], remove=[], preserved=[], changed=True, packages=packages)
    command = dict(rc=0, stdout=json.dumps(plan, sort_keys=True), stderr="")
    assert decode(command, desired) == (plan, None)
    for stage in STAGES:
        assert decode(dict(command, rc=1, stdout=stage), desired) == (None, stage)
    for fault in (None, {}, {"rc": True}, {"rc": 2, "stdout": "metadata"}, {"rc": 1},
                  {"rc": 1, "stdout": "repository-metadata\nSENSITIVE"}, {"stderr": "SENSITIVE"},
                  {"failed": True}, {"unreachable": True}, {"skipped": True}):
        raw = command | fault if fault else fault
        assert decode(raw, desired) == (None, "execution")
    invalid = ["", "invalid", "[]", "x" * 65537, '{"changed": true, ' + command["stdout"][1:]]
    for change in ({"changed": 1}, {"changed": False}, {"desired": {}}, {"unexpected": "SENSITIVE"},
                   {"remove": ["tcpdump"]}, {"install": ["tcpdump", "tcpdump"]}, {"preserved": ["tcpdump"]},
                   {"install": ["wget"]}, {"packages": {}}, {"packages": {"tcpdump": "other-1:0-2.x86_64"}},
                   {"packages": packages | {"extra": "extra-1:0-2.x86_64\nSENSITIVE"}},
                   {"packages": packages | {f"p{i}": f"p{i}-0:1-1.noarch" for i in range(63)}}):
        invalid.append(json.dumps(plan | change, sort_keys=True))
    for output in invalid:
        assert decode(dict(command, stdout=output), desired) == (None, "invalid-result")


@pytest.fixture
def worker_play(repo_root, isolated_test_dir, worker_program, namespace_root_runner):
    root = isolated_test_dir
    for name in ("scripts", "plugins", "ansible.cfg"):
        (root / name).symlink_to(repo_root / name)
    playbook = Path("playbooks") / (NAME + ".yml")
    (root / "playbooks").mkdir()
    (root / playbook).write_text((repo_root / playbook).read_text().replace("/usr/bin/python3", sys.executable))
    files = root / "roles/rke2/files"
    files.mkdir(parents=True)
    (files / "worker_diagnostic_tools.py").write_text(worker_program)
    (root / "roles/rocky_repository_policy").symlink_to(repo_root / "roles/rocky_repository_policy")
    home = Path(namespace_root_runner.environment()["HOME"])
    ssh = home / ".ssh"
    ssh.mkdir(mode=0o700, exist_ok=True)
    facade = ssh / "job-ssh"
    facade.write_text(f'''#!/usr/bin/env python3
import os, subprocess, sys
opts = subprocess.check_output(["ssh", "-G", *sys.argv[1:]], text=True).splitlines()
for i, (host, data) in enumerate(sorted({WORKERS!r}.items())):
    if "hostname " + data["ansible_host"] in opts:
        assert "port " + str(data.get("ansible_port", 22)) in opts
        assert [v for v in opts if v.startswith("identityfile ")] == [f"identityfile {ssh}/identity-{{i}}"]
        os.environ["SYNTHETIC_WORKER"] = "{root}/" + host
        os.execl("/bin/sh", "sh", "-c", sys.argv[-1])
raise AssertionError("non-worker access")
''')
    facade.chmod(0o700)
    transport = root / "controller.json"
    transport.write_text(json.dumps(ci_transport(home, WORKERS)))
    transport.chmod(0o600)
    for host in WORKERS:
        (root / host).mkdir()
        (root / host / "rpms.json").write_text(json.dumps(
            {"rke2-agent": 1} | ({"tcpdump": 5} if host == "agent-b" else {})))

    def run(action, tools, *, policy=POLICY, **worker_vars):
        for host in WORKERS:
            (root / host / "repos.json").write_text(json.dumps(policy))
        inv = root / "inventory.yml"
        inv.write_text(yaml.safe_dump({"all": {"vars": {"ansible_become": False,
            "ansible_python_interpreter": sys.executable, "rocky_repository_policy_enabled": True,
            "rocky_repository_policy": policy, "rocky_repository_policy_releasever": "10.2"},
            "children": {"rocky": {"children": {"rke2_cluster": {"children": {
                "rke2_servers": {"hosts": {"server-a": {"ansible_host": "192.0.2.1"}}},
                "rke2_agents": {"hosts": WORKERS, "vars": {DESIRED: tools, **worker_vars}},
            }}}}}}}))
        return namespace_root_runner.run([root / "scripts/platform-config-operation", NAME + "-" + action,
            "--inventory", inv, "--controller-vars", transport],
            environment=CI_ENV | {"ANSIBLE_SSH_PIPELINING": "true", "ANSIBLE_ROLES_PATH": str(root / "roles")},
            timeout=120)

    return run, root / "agent-a", root / "agent-b"


def test_real_plays_reject_preview_and_apply_errors(worker_play):
    run, first, second = worker_play
    selected = {"tcpdump": "present"}
    for action, fault, stage in (
        ("plan", "metadata", "repository-metadata"),
        ("plan", "malformed", "invalid-result"),
        ("plan", "bad-output", "execution"),
        ("apply", "bad-signature", "signature"),
        ("apply", "malformed-apply", "invalid-result"),
    ):
        (first / "fault").write_text(fault)
        refused = run(action, selected).assert_failure()
        output = refused.stdout + refused.stderr
        assert "from_json" not in output and "SENSITIVE_REPO_URL" not in output
        assert f"[stage={stage}]" in output, output
        assert "Overall: FAIL" in output and "rescued=1" not in output
        if fault == "metadata":
            # A failed private snapshot must never trigger a public retry.
            assert json.loads((first / "metadata").read_text()) == {"baseos": [None, ["https://example.test/"]]}
        if action == "apply":
            summary = " ".join(refused.stdout.split())
            assert "agent-a agent worker-tools-apply FAIL 0 1 0 FAIL" in summary
            for phase in PHASES[3:]:
                assert f"agent-a agent {phase} FAIL - - - FAIL" in summary
        assert not (first / "state").exists() and not (second / "state").exists()
        assert json.loads((first / "rpms.json").read_text()) == {"rke2-agent": 1}
        assert json.loads((second / "rpms.json").read_text()) == {"rke2-agent": 1, "tcpdump": 5}


def test_apply_rechecks_every_preview_before_any_transaction(worker_play):
    run, first, second = worker_play
    (first / "fault").write_text("second-preview")
    result = run("apply", {"traceroute": "present"}).assert_failure()
    assert (first / "previewed").exists()
    assert "[stage=repository-metadata]" in result.stdout
    assert "SENSITIVE_REPO_URL" not in result.stdout + result.stderr
    for worker in (first, second):
        assert "apply" not in (worker / "calls").read_text().splitlines()
        assert not (worker / "state").exists()
        assert "traceroute" not in json.loads((worker / "rpms.json").read_text())


@pytest.mark.parametrize("vault", [False, True], ids=["snapshot", "vault"])
def test_real_plays_install_and_selective_removal(worker_play, vault):
    run, first, second = worker_play
    if vault:
        run = partial(run, policy=ROCKY, **{USE_VAULT: True})
    selected = {"tcpdump": "present"}
    # Even a worker with nothing to install must pass the pre-plugin source check.
    (second / "fault").write_text("static-source")
    refused = run("apply", selected).assert_failure()
    assert "[stage=policy]" in refused.stdout
    assert "unreviewed.example.test" not in refused.stdout + refused.stderr
    assert "apply" not in (first / "calls").read_text().splitlines()
    (second / "fault").unlink()
    preview = run("plan", selected).assert_success()
    assert ("Rocky 10.2 Vault" in preview.stdout) is vault
    assert "agent-a agent worker-tools-check PASS 1 0 0 PASS" in " ".join(preview.stdout.split())
    assert not (first / "state").exists() and not (second / "state").exists()
    applied = run("apply", selected).assert_success()
    for private in ("server-a", "https://example.test/", "/etc/test-key", "dl.rockylinux.org", "mirrors.rockylinux.org"):
        assert private not in applied.stdout + applied.stderr
    summary = " ".join(applied.stdout.split())
    assert "agent-a agent worker-tools-apply PASS 1 0 0 PASS" in summary
    assert "agent-b agent worker-tools-apply PASS 0 0 0 PASS" in summary
    assert (first / "state/tcpdump").stat().st_mode & 0o777 == 0o600
    assert not (second / "state").exists()
    assert json.loads((first / "rpms.json").read_text()) == {"rke2-agent": 1, "tcpdump": 123, "libpcap": 123}
    for phase in PHASES[3:]:
        for host in WORKERS:
            assert f"{host} agent {phase} PASS 0 0 0 PASS" in summary
    run("apply", {}).assert_success()
    assert (first / "state/tcpdump").exists()
    metadata = first / "metadata"
    expected = VAULT_SOURCES if vault else {"baseos": [None, ["https://example.test/"]]}
    installation = metadata.read_text().splitlines()
    assert installation and all(json.loads(line) == expected for line in installation)
    # Exercise explicit false on removal as well as omission on snapshot installation.
    run("apply", {"tcpdump": "absent"}, **{USE_VAULT: vault}).assert_success()
    removal = metadata.read_text().splitlines()[len(installation):]
    assert removal and all(json.loads(line) == expected for line in removal)
    assert not list((first / "state").iterdir())
    assert json.loads((first / "rpms.json").read_text()) == {"rke2-agent": 1, "libpcap": 123}
    assert json.loads((second / "rpms.json").read_text()) == {"rke2-agent": 1, "tcpdump": 5}
    # Both real replays recheck installed identities, including preinstalled copies.
    for worker in (first, second):
        assert (worker / "calls").read_text().splitlines().count("apply") == 4
    for marker in ("plugins", "metadata"):
        assert (first / marker).exists() and not (second / marker).exists()


def test_vault_source_guards(repo_root, isolated_test_dir, worker_program, namespace_root_runner):
    source = (repo_root / VALIDATOR).read_text()
    program = worker_program.replace("json.load(sys.stdin)", 'json.loads(os.environ["REQUEST"])')
    snapshot = ROCKY | {"baseos": ROCKY["baseos"] | {"mirrorlist": None, "baseurl": ["https://snapshot.test/"]}}
    mixed_url = ROCKY | {"baseos": ROCKY["baseos"] | {"baseurl": ["https://snapshot.test/"]}}
    mixed_metalink = ROCKY | {"baseos": ROCKY["baseos"] | {"metalink": "https://snapshot.test/metalink"}}
    wrong_key = ROCKY | {"extras": ROCKY["extras"] | {"gpgkey": ["file:///etc/another-key"]}}
    for index, (enabled, policy, fault, stage) in enumerate((
        ("true", ROCKY, "", "input"),
        (True, snapshot, "", "policy"),
        (True, mixed_url, "", "policy"),
        (True, mixed_metalink, "", "policy"),
        (True, wrong_key, "", "policy"),
        (True, ROCKY | {"other": POLICY["baseos"]}, "", "policy"),
        (True, ROCKY, "architecture", "policy"),
        (True, ROCKY, "static-releasever", "policy"),
        (True, ROCKY, "source", "sources"),
        (True, ROCKY, "tls", "sources"),
        (True, ROCKY, "headers", "sources"),
        (True, ROCKY, "preloaded", "sources"),
        (True, ROCKY, "metadata-source-drift", "post-metadata-sources"),
        (True, ROCKY, "metadata", "repository-metadata"),
        (False, ROCKY, "metadata", "repository-metadata"),
    )):
        work = isolated_test_dir / str(index)
        work.mkdir()
        (work / "rpms.json").write_text('{"rke2-agent": 1}')
        (work / "repos.json").write_text(json.dumps(policy))
        (work / "fault").write_text(fault)
        request = {"desired": {"tcpdump": "present"}, "baseline": [], "use_rocky_vault": enabled,
                   "policy": policy, "policy_source": source, "releasever": "10.2"}
        result = namespace_root_runner.run([sys.executable, "-I", "-c", program, "plan"],
            environment={"SYNTHETIC_WORKER": str(work), "REQUEST": json.dumps(request)})
        assert result.returncode == 1 and result.stdout == stage + "\n" and not result.stderr
        if fault.startswith("metadata"):
            expected = VAULT_SOURCES if enabled else {name: [r["mirrorlist"], []] for name, r in ROCKY.items()}
            assert json.loads((work / "metadata").read_text()) == expected
        else:
            assert not (work / "metadata").exists()


def test_transaction_refusals(repo_root, isolated_test_dir, worker_program, namespace_root_runner):
    source = (repo_root / VALIDATOR).read_text()

    def invoke(mode, desired, expected=None, baseline=None):
        request = {"desired": desired, "baseline": baseline or [], "expected": expected,
                   "policy": POLICY, "policy_source": source, "releasever": "10.2"}
        result = namespace_root_runner.run(
            [sys.executable, "-I", "-c", worker_program, mode],
            environment={"SYNTHETIC_WORKER": str(work), "REQUEST": json.dumps(request)})
        assert "SENSITIVE_REPO_URL" not in result.stdout + result.stderr
        if result.returncode:
            assert result.returncode == 1 and not result.stderr
            assert result.stdout in {stage + "\n" for stage in STAGES}
        return result

    worker_program = worker_program.replace("json.load(sys.stdin)", 'json.loads(os.environ["REQUEST"])')
    before_transaction = ("static-source", "static-releasever", "repo-cache", "repo-cache-drift", "cascade",
                          "upgrade", "bad-signature", "checksum", "drift", "source", "tls", "releasever",
                          "unavailable", "wrong-repo", "validator")
    uncertain = ("history", "no-change", "extra-item", "missing-item", "wrong-action", "wrong-id")
    for fault in (*before_transaction, *uncertain, "unsafe", "baseline",
                  "reinstall", "multi", "server", "no-agent", "missing", "foreign", "symlink", "hardlink"):
        work = isolated_test_dir / fault
        work.mkdir()
        state = work / "state"
        database = work / "rpms.json"
        desired = {"tcpdump": "present", "traceroute": "present"}
        database.write_text('{"rke2-agent": 1}')
        (work / "repos.json").write_text(json.dumps(POLICY))
        if fault in ("server", "no-agent", "baseline"):
            if fault == "server":
                database.write_text('{"rke2-agent": 1, "rke2-server": 2}')
            if fault == "no-agent":
                database.write_text("{}")
            invoke("plan", desired, baseline=["tcpdump-1.0"] if fault == "baseline" else []).assert_failure()
            continue
        plan = json.loads(invoke("plan", desired).assert_success().stdout)
        (work / "fault").write_text(fault)
        if fault in before_transaction + uncertain:
            if fault in ("repo-cache", "repo-cache-drift"):
                invoke("plan", desired).assert_failure()
            if fault == "drift":
                plan["packages"].pop("libpcap")
            if fault == "validator":
                source += "\n"
            invoke("apply", desired, plan).assert_failure()
            if fault == "validator":
                source = (repo_root / VALIDATOR).read_text()
            if fault in uncertain:
                assert (state / "pending").exists()
                invoke("plan", desired).assert_failure()
            else:
                assert not state.exists()
                assert not (work / "unexpected-metadata").exists()
                assert json.loads(database.read_text()) == {"rke2-agent": 1}
            continue
        invoke("apply", desired, plan).assert_success()
        marker = state / "tcpdump"
        if fault == "multi":
            desired = {"tcpdump": "absent"}
            plan = json.loads(invoke("plan", desired).assert_success().stdout)
            (work / "fault").write_text("cascade")
            invoke("apply", desired, plan).assert_failure()
            (work / "fault").write_text("")
            invoke("apply", desired, plan).assert_success()
            assert not marker.exists() and (state / "traceroute").exists()
            continue
        if fault == "unsafe":
            marker.chmod(0o644)
        if fault == "reinstall":
            database.write_text(database.read_text().replace("123", "124"))
        if fault == "missing":
            database.write_text('{"rke2-agent": 1}')
        if fault == "foreign":
            (state / "other").touch()
        if fault == "symlink":
            marker.rename(work / "saved")
            marker.symlink_to(work / "saved")
        if fault == "hardlink":
            (work / "saved").hardlink_to(marker)
        before = database.read_bytes()
        invoke("plan", {"tcpdump": "absent"}).assert_failure()
        assert database.read_bytes() == before and marker.exists()
