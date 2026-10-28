from __future__ import annotations

import shutil

import yaml
import pytest


@pytest.mark.parametrize("case", ["registry", "default", "unknown", "multiple", "rke2", "missing-rocky", "missing-container"])
def test_registry_mounted_verification_fixed_scope(repo_root, isolated_test_dir, command_runner, case):
    root = isolated_test_dir
    mount = root / "mount"
    mount.mkdir()
    groups = {group: {"hosts": {"registry-a": {}}}
              for group in ("registry", "rocky", "container_hosts", "storage_volume_hosts")}
    if case == "multiple":
        groups["registry"]["hosts"]["registry-b"] = {}
    elif case == "rke2":
        groups["rke2_cluster"] = {"hosts": {"registry-a": {}}}
    elif case == "missing-rocky":
        del groups["rocky"]
    elif case == "missing-container":
        del groups["container_hosts"]
    inventory = root / "hosts.yml"
    inventory.write_text(yaml.safe_dump({"all": {
        "vars": {"ansible_connection": "local", "ansible_become": False,
                 "storage_volumes": [{"vg_name": "absent", "lv_name": "absent", "mountpoint": str(mount)}]},
        "children": groups,
    }}))
    argv = ["ansible-playbook", "-i", inventory,
            repo_root / "playbooks/maintenance/storage-volumes-verify.yml", "--limit", "registry-a"]
    if case != "default":
        argv += ["--extra-vars", f"storage_verify_scope={'unknown' if case == 'unknown' else 'registry'}"]
    result = command_runner.run(argv)
    result.assert_failure()
    if case == "registry":
        # The accepted registry scope reaches the real read-only mount probe.
        assert "must be actively mounted after apply" in result.stdout, result.diagnostics()
    else:
        assert "TASK [Read storage defaults" not in result.stdout, result.diagnostics()
    assert "changed=0" in result.stdout
    assert list(mount.iterdir()) == []


@pytest.fixture
def clients(repo_root, isolated_test_dir, namespace_root_runner):
    """Real client play and common includes, with relocated target files.

    Tool/CA roles are write sentinels. Positive NSS uses the relocated hosts file;
    the negative resolution case retains the native system resolver.
    """
    root = isolated_test_dir
    play = yaml.safe_load((repo_root / "playbooks/registry-clients.yml").read_text())
    roles = root / "roles"
    common = roles / "common"
    shutil.copytree(repo_root / "roles/common", common)
    tasks = common / "tasks/host_aliases.yml"
    tasks.write_text(tasks.read_text().replace("path: /etc/hosts", 'path: "{{ fixture_etc }}/hosts"'))
    module = common / "library/platform_host_aliases_guard.py"
    module.write_text(module.read_text().replace('ETC = "/etc"', 'ETC = os.environ["ALIAS_TEST_ETC"]')
                      .replace('HOSTS = "/etc/hosts"', 'HOSTS = ETC + "/hosts"')
                      .replace("results = socket.getaddrinfo(name, None, socket.AF_UNSPEC, socket.SOCK_STREAM)",
                               """if os.environ['ALIAS_TEST_NATIVE_NSS'] == 'true':
            results = socket.getaddrinfo(name, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        else:
            with open(HOSTS) as stream:
                results = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (fields[0], 0))
                           for line in stream if len(fields := line.split()) > 1
                           and name in fields[1:]]
        with open(ETC + '/resolved', 'a') as stream:
            stream.write(name + '\\n')"""))
    hosts = {}
    for name in ("client-a", "client-b"):
        etc = root / name
        etc.mkdir(mode=0o755)
        (etc / "hosts").write_text("127.0.0.1 unrelated\n")
        (etc / "hosts").chmod(0o644)
        (etc / "template").write_text("# cloud-init template\n")
        (etc / "template").chmod(0o644)
        hosts[name] = {"fixture_etc": str(etc), "platform_host_aliases": [
            {"address": "192.0.2.61", "names": ["registry.example.test", "registry-01"]}],
            "platform_host_aliases_cloud_init_template": str(etc / "template")}
    for name, before, after in (("registry_client_tools", "", "tools"), ("registry_ca_trust", "tools", "trust")):
        tasks = roles / name / "tasks"
        tasks.mkdir(parents=True)
        (tasks / "main.yml").write_text(yaml.safe_dump([
            {"ansible.builtin.assert": {"that": [f"observed | default('') == '{before}'",
                                                 "inventory_hostname in ['client-a', 'client-b']"]}},
            {"ansible.builtin.set_fact": {"observed": after}},
            {"ansible.builtin.copy": {"dest": "{{ fixture_etc }}/" + after,
                                       "content": after, "mode": "0600"}},
        ]))
    play[0]["environment"] = {"ALIAS_TEST_ETC": "{{ fixture_etc | default('') }}",
                               "ALIAS_TEST_NATIVE_NSS": "{{ fixture_native_nss | default('false') }}"}
    path = root / "clients.yml"
    path.write_text(yaml.safe_dump(play))
    inventory = root / "hosts.yml"

    def run(check=False, limit=None, overlap=False):
        inventory.write_text(yaml.safe_dump({"all": {
            "vars": {"ansible_connection": "local", "ansible_become": False},
            "children": {"registry": {"hosts": {"client-b" if overlap else "registry-a": {}}},
                         "registry_clients": {"hosts": hosts}},
        }}))
        return namespace_root_runner.run([
            "ansible-playbook", "-i", inventory, path,
            *(["--check", "--diff"] if check else []), *(["--limit", limit] if limit else []),
        ], environment={"ANSIBLE_ROLES_PATH": str(roles)}, timeout=90)

    return root, hosts, run


def target_snapshot(root):
    return {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
            for path in root.glob("client-*/*") if path.is_file()}


def test_clients_real_alias_check_apply_replay_then_tools_and_trust(clients):
    root, hosts, run = clients
    before = target_snapshot(root)
    planned = run(check=True).assert_success()
    assert planned.stdout.count("changed=4") == 2, planned.diagnostics()
    assert target_snapshot(root) == before
    assert not list(root.glob("client-*/resolved"))
    applied = run().assert_success()
    assert "registry-a" not in applied.stdout
    assert applied.stdout.count("changed=4") == 2, applied.diagnostics()
    for name in hosts:
        for file in ("hosts", "template"):
            assert b"192.0.2.61 registry.example.test registry-01\n" in (root / name / file).read_bytes()
        assert (root / name / "resolved").read_text().splitlines() == ["registry.example.test", "registry-01"]
        assert (root / name / "tools").read_text() == "tools"
        assert (root / name / "trust").read_text() == "trust"
    replay = run().assert_success()
    assert replay.stdout.count("changed=0") == 2, replay.diagnostics()
    before = target_snapshot(root)
    post = run(check=True).assert_success()
    assert post.stdout.count("changed=0") == 2, post.diagnostics()
    assert target_snapshot(root) == before


@pytest.mark.parametrize("fault,error", [
    ("aliases", "Invalid alias IP address"),
    ("hosts", "Existing unmanaged hosts entry conflicts with a desired alias"),
    ("cloud-file", "The configured cloud-init hosts template is not a safe root-owned file"),
    ("cloud-directory", "The configured cloud-init hosts template directory is not trusted"),
    ("cloud-symlink", "Require a safe cloud-init hosts template"),
    ("cloud-selector", "platform_host_aliases_cloud_init_template is string"),
])
def test_clients_last_host_admission_failure_prevents_all_writes(clients, fault, error):
    root, hosts, run = clients
    if fault == "aliases":
        hosts["client-b"]["platform_host_aliases"] = [{"address": "bad", "names": ["registry-01"]}]
    elif fault == "hosts":
        (root / "client-b/hosts").write_text("192.0.2.99 registry-01\n")
    elif fault == "cloud-file":
        (root / "client-b/template").chmod(0o666)
    elif fault == "cloud-directory":
        directory = root / "unsafe-cloud"
        directory.mkdir()
        directory.chmod(0o777)
        hosts["client-b"]["platform_host_aliases_cloud_init_template"] = str(directory / "template")
    elif fault == "cloud-symlink":
        (root / "client-b/template").unlink()
        (root / "client-b/template").symlink_to(root / "client-a/template")
    else:
        hosts["client-b"]["platform_host_aliases_cloud_init_template"] = False
    before = target_snapshot(root)
    for check in (True, False):
        result = run(check=check).assert_failure()
        assert "fatal: [client-b]: FAILED!" in result.stdout, result.diagnostics()
        assert error in result.stdout, result.diagnostics()
        assert "TASK [common : Manage platform host aliases" not in result.stdout
        assert "TASK [registry_client_tools" not in result.stdout
        assert "TASK [registry_ca_trust" not in result.stdout
        assert target_snapshot(root) == before


@pytest.mark.parametrize("selection", ["partial", "overlap", "empty"])
def test_clients_direct_scope_rejected_before_alias_admission(clients, selection):
    root, hosts, run = clients
    if selection == "empty":
        hosts.clear()
    before = target_snapshot(root)
    result = run(limit="client-a" if selection == "partial" else None,
                 overlap=selection == "overlap").assert_failure()
    assert "requires all registry_clients and no registry host" in result.stdout, result.diagnostics()
    assert "TASK [common" not in result.stdout
    assert target_snapshot(root) == before


def test_clients_default_empty_aliases_remove_only_managed_blocks(clients):
    root, hosts, run = clients
    for name, values in hosts.items():
        del values["platform_host_aliases"]
        for file in ("hosts", "template"):
            with (root / name / file).open("a") as stream:
                stream.write("# BEGIN ANSIBLE MANAGED PLATFORM HOST ALIASES\n"
                             "192.0.2.99 old-registry\n# END ANSIBLE MANAGED PLATFORM HOST ALIASES\n")
    before = target_snapshot(root)
    run(check=True).assert_success()
    assert target_snapshot(root) == before
    run().assert_success()
    for name in hosts:
        assert (root / name / "hosts").read_text() == "127.0.0.1 unrelated\n"
        assert (root / name / "template").read_text() == "# cloud-init template\n"
    assert not list(root.glob("client-*/resolved"))
    assert run().assert_success().stdout.count("changed=0") == 2


def test_clients_cloud_opt_out_and_missing_template_preserve_existing_contract(clients):
    root, hosts, run = clients
    hosts["client-a"]["platform_host_aliases_cloud_init_template"] = ""
    (root / "client-b/template").unlink()
    run().assert_success()
    assert (root / "client-a/template").read_text() == "# cloud-init template\n"
    assert not (root / "client-b/template").exists()
    assert run(check=True).assert_success().stdout.count("changed=0") == 2


def test_clients_native_nss_failure_after_apply_before_tools_or_trust(clients):
    root, hosts, run = clients
    for values in hosts.values():
        values["platform_host_aliases"] = [{"address": "192.0.2.61", "names": ["localhost"]}]
        values["fixture_native_nss"] = "true"
    before = target_snapshot(root)
    run(check=True).assert_success()
    assert target_snapshot(root) == before
    result = run().assert_failure()
    assert "NSS resolution does not match" in result.stdout
    assert not list(root.glob("client-*/tools"))
    assert not list(root.glob("client-*/trust"))
    assert all(b"192.0.2.61 localhost\n" in (root / name / "hosts").read_bytes() for name in hosts)
