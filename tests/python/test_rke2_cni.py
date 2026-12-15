"""CNI transition refusal through the real task-only and ordinary RKE2 paths."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys

import pytest
import yaml

from test_rke2_ingress import CONFIG, assert_no_mutation, scenario  # noqa: F401


SECRET = "synthetic-token-must-not-appear"


@pytest.fixture
def cni(repo_root):
    path = repo_root / "plugins/module_utils/platform_rke2_cni.py"
    spec = importlib.util.spec_from_file_location("cni_validation", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("check", [False, True])
def test_cni_switch_on_unselected_server_fails_before_dependencies(scenario, check):
    run, write, installed, root, _ = scenario
    for host, cni in (("server1", "cilium"), ("server2", "calico")):
        installed(host)
        write(host, CONFIG, f"ingress-controller: none\ncni: {cni}\n")
    result = run(play="rke2.yml", limit="agent", check=check,
                 variables={"rke2_cni": "cilium"}).assert_failure()
    assert "cni-change-requires-migration" in result.stdout, result.diagnostics()
    assert_no_mutation(root)


@pytest.mark.parametrize("check,suffix", [(False, "yml"), (True, "YaML")])
def test_conflicting_fragment_on_unselected_server_blocks_dependencies(scenario, check, suffix):
    run, write, installed, root, _ = scenario
    installed("server1")
    installed("server2")
    write("server2", CONFIG + ".d/20-cni." + suffix, f"token: {SECRET}\ncni: cilium\n")
    # Even a later matching selector must not mask the conflict.
    write("server2", CONFIG + ".d/90-cni.yaml", "cni: calico\n")
    result = run(play="rke2.yml", limit="agent", check=check, verbose=True).assert_failure()
    assert "conflicting-cni-fragment" in result.stdout, result.diagnostics()
    assert SECRET not in result.stdout + result.stderr
    assert_no_mutation(root)


@pytest.mark.parametrize("check", [False, True])
def test_matching_inspection_is_readonly_and_sanitized(scenario, check):
    run, write, installed, root, targets = scenario
    for host in ("server1", "server2"):
        installed(host)
        write(host, CONFIG, f"cni: calico\ntoken: {SECRET}\n")
        write(host, CONFIG + ".d/20-node.yaml", "cni: calico\nnode-label: [example=true]\n")
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns)
              for target in targets.values() for path in target.rglob("*") if path.is_file()}
    result = run(play="cni", check=check, verbose=True).assert_success()
    assert SECRET not in result.stdout + result.stderr
    assert "cni: calico" in result.stdout and "allowed: true" in result.stdout
    assert not re.search(r'(?m)^\s*(?:"configs"|configs):', result.stdout)
    assert "changed=0" in result.stdout
    assert all((path.read_bytes(), path.stat().st_mtime_ns) == value for path, value in before.items())
    assert_no_mutation(root)


@pytest.mark.parametrize("check", [False, True])
def test_fresh_nodes_and_matching_serial_join_preserve_inventory(scenario, check):
    run, write, installed, root, targets = scenario
    run(play="cni", check=check).assert_success()
    assert all(not list(target.iterdir()) for target in targets.values())
    installed("server1")
    write("server1", CONFIG, "cni: cilium\n")
    result = run(play="cni", check=check, variables={"rke2_cni": "cilium"}).assert_success()
    assert "changed=0" in result.stdout
    assert not list(targets["server2"].iterdir())
    assert_no_mutation(root)


def test_parser_rejects_ambiguous_or_conflicting_installed_configuration(cni):
    good = {"fresh": False, "configs": ["cni: calico\n", "node-ip: 192.0.2.1\ncni: calico\n"]}
    assert cni.validate(good, "calico") == {"fresh": False, "cni": "calico"}
    for selection in ("calico", "cilium", "canal", "flannel", "none", "multus,cilium", "multus,calico"):
        assert cni.validate({"fresh": False, "configs": [f"cni: {selection}\n"]}, selection)["cni"] == selection
    cases = [
        (["token: secret\n"], "missing-installed-cni-selector"),
        (["cni: calico\ncni: cilium\n"], "ambiguous-cni-yaml"),
        (["cni: &selection calico\nother: *selection\n"], "ambiguous-cni-yaml"),
        (["<<: {cni: calico}\n"], "invalid-cni-yaml"),
        (["cni: calico\n---\ncni: cilium\n"], "invalid-cni-yaml"),
        (["[]"], "invalid-cni-yaml"),
        ([""], "invalid-cni-yaml"),
        (["cni: [calico]\n"], "invalid-cni-selector"),
        (["cni: calico\n", "cni: cilium\n"], "conflicting-cni-fragment"),
        (["cni: calico\n", "cni+: cilium\n"], "unsupported-cni-config-override"),
        (["cni: calico\n", "data-dir+: /alternate\n"], "unsupported-cni-config-override"),
        (["cni: calico\nconfig: /alternate\n"], "unsupported-cni-config-override"),
        (["cni: calico\ndata-dir: /alternate\n"], "unsupported-cni-data-directory"),
        (["cni: cilium\n"], "cni-change-requires-migration"),
        ([f"token: {SECRET}\ncni: [\n"], "invalid-cni-yaml"),
    ]
    for configs, reason in cases:
        with pytest.raises(cni.Invalid, match="^" + reason + "$") as error:
            cni.validate({"fresh": False, "configs": configs}, "calico")
        assert SECRET not in str(error.value)
    for selection in (None, False, 1, [], {}, "", "multus", "calico,cilium", "calico\n"):
        with pytest.raises(cni.Invalid, match="invalid-cni-selector"):
            cni.validate(good, selection)


@pytest.mark.parametrize("content,reason", [
    (f"token: {SECRET}\ncni: [\n", "invalid-cni-yaml"),
    (f"token: {SECRET}\ncni: calico\ncni: cilium\n", "ambiguous-cni-yaml"),
])
def test_parser_failure_cannot_disclose_tokens_in_verbose_check(scenario, content, reason):
    run, write, installed, root, _ = scenario
    for host in ("server1", "server2"):
        installed(host)
    write("server2", CONFIG, content)
    result = run(play="cni", check=True, verbose=True).assert_failure()
    assert reason in result.stdout, result.diagnostics()
    assert SECRET not in result.stdout + result.stderr
    assert_no_mutation(root)


@pytest.fixture
def probe(scenario, command_runner):
    _, _, installed, root, targets = scenario
    installed("server1")
    (root / "state.json").write_text("{}")
    helper = root / "plugins/module_utils/platform_rke2_cni.py"

    def run(*python_args):
        return command_runner.run([sys.executable, "-S", *python_args, helper], environment={
            "FIXTURE_ROOT": str(targets["server1"]), "FIXTURE_STATE": str(root / "state.json"),
            "PATH": str(root / "bin") + ":" + os.environ["PATH"],
        })

    return run


def test_native_fragment_discovery_preserves_filename_byte_order(scenario, probe):
    _, write, _, _, targets = scenario
    config = targets["server1"] / CONFIG
    # The undecodable byte sorts before UTF-8 é on disk, but after it as a Python surrogate.
    names = (".yml", "Z.YAML", "a.YmL", "b.yaml", os.fsdecode(b"\x80.yml"), "é.yaml")
    contents = [f"node-name: node-{i}\n" for i in range(len(names))]
    for name, content in zip(reversed(names), reversed(contents)):
        write("server1", CONFIG + ".d/" + name, content)
    write("server1", CONFIG + ".d/99-cni.yaml.bak", "cni: none\n")
    (config.parent / "config.yaml.d/subdir.YML").mkdir()
    assert json.loads(probe().assert_success().stdout)["configs"] == [config.read_text(), *contents]


def test_native_fragment_protections_and_combined_limit(scenario, probe):
    _, write, _, _, _ = scenario
    for index in range(64):
        suffix = "yaml" if index % 2 else "YmL"
        write("server1", CONFIG + f".d/{index}.{suffix}", "cni: calico\n")
    assert len(json.loads(probe().assert_success().stdout)["configs"]) == 65
    extra = write("server1", CONFIG + ".d/extra.YML", "cni: calico\n")
    assert probe().assert_failure().stderr.strip() == "too-many-cni-config-fragments"
    extra.unlink()
    link = extra.with_name("0.YmL")
    link.unlink()
    link.symlink_to(link.parent)
    assert probe().assert_failure().stderr.strip() == "unsafe-cni-observation-path"


def test_failed_fragment_scan_is_not_an_empty_directory(scenario, probe):
    _, write, _, _, _ = scenario
    write("server1", CONFIG + ".d/override.yaml", "cni: cilium\n")
    # Deny the scan even when the test process can override file permissions.
    result = probe("-c", f"""import runpy, sys
def deny_scan(event, args):
    if event in ("os.scandir", "os.listdir") and str(args[0]).rstrip("/").endswith("/config.yaml.d"):
        raise PermissionError("{SECRET}")
sys.addaudithook(deny_scan)
runpy.run_path(sys.argv[1], run_name="__main__")
""").assert_failure()
    assert not result.stdout and result.stderr.strip() == "cni-observation-unavailable"


def test_native_probe_rejects_partial_unsafe_and_overridden_state(scenario, probe):
    _, write, installed, root, targets = scenario
    assert json.loads(probe().assert_success().stdout)["fresh"] is False
    unit = ("LoadState=loaded\nExecStart={ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 server ; }\n"
            "Environment=\nEnvironmentFiles=/etc/sysconfig/rke2-server (ignore_errors=yes)")
    for state, reason in [
        ({"unit": unit + "\nUnexpected=" + SECRET}, "cni-service-observation-unavailable"),
        ({"unit": unit.replace("rke2 server ;", "rke2 server --cni=cilium ;")}, "unsupported-cni-service-command"),
        ({"unit": unit.replace("Environment=", "Environment=RKE2_CNI=" + SECRET)}, "cni-environment-override"),
        ({"unit": unit.replace("/etc/sysconfig/rke2-server", "/unknown")}, "unsupported-cni-environment-file"),
        ({"pass_environment": "RKE2_CONFIG_FILE"}, "cni-environment-override"),
        ({"pass_environment": "PATH RKE2_CNI"}, "cni-environment-override"),
        ({"reload": "yes"}, "cni-service-reload-pending"),
    ]:
        (root / "state.json").write_text(json.dumps(state))
        result = probe().assert_failure()
        assert result.stderr.strip() == reason, result.diagnostics()
        assert SECRET not in result.stdout + result.stderr
    (root / "state.json").write_text("{}")
    for variable in ("RKE2_CNI", "RKE2_CONFIG_FILE", "RKE2_DATA_DIR"):
        path = write("server1", "etc/sysconfig/rke2-server", f'{variable}="{SECRET}"\n')
        result = probe().assert_failure()
        assert result.stderr.strip() == "cni-environment-override"
        assert SECRET not in result.stdout + result.stderr
        path.unlink()
    path = write("server1", "etc/sysconfig/rke2-server", "RKE2_\\\nCNI=cilium\n")
    assert probe().assert_failure().stderr.strip() == "unsupported-cni-environment-file"
    path.unlink()
    kubeconfig = targets["server1"] / "etc/rancher/rke2/rke2.yaml"
    kubeconfig.unlink()
    assert probe().assert_failure().stderr.strip() == "partial-rke2-state"
    installed("server1")
    config = targets["server1"] / CONFIG
    original = config.read_text()
    for kind in ("writable", "symlink", "hardlink", "oversized"):
        config.unlink()
        if kind == "symlink":
            config.symlink_to(targets["server1"] / "missing")
        else:
            write("server1", CONFIG, "x" * (1024 * 1024 + 1) if kind == "oversized" else original,
                  mode=0o666 if kind == "writable" else 0o600)
            if kind == "hardlink":
                os.link(config, targets["server1"] / "linked")
        expected = "missing-or-oversized-cni-input" if kind == "oversized" else "unsafe-cni-observation-path"
        assert probe().assert_failure().stderr.strip() == expected
    config.parent.chmod(0o777)
    assert probe().assert_failure().stderr.strip() == "unsafe-cni-observation-path"


def test_real_inventory_validation_rejects_conflicts_before_target_io(repo_root, isolated_test_dir, command_runner):
    selector_task = "Require one canonical desired CNI across the inventory cohort"
    paths_task = "Require native RKE2 paths and inventory-owned CNI selection"
    cases = [({"rke2_cni": value}, {}, selector_task)
             for value in (None, False, 1, [], {}, "", "calico\n", "calico,cilium")]
    cases += [({}, {"rke2_cni": "cilium"}, selector_task),
              ({}, {"rke2_server_group": "other"}, selector_task)]
    cases += [(values, {}, paths_task) for values in (
        {"rke2_config_path": "/other"}, {"rke2_service_name": "other.service"}, {"rke2_extra_config": []},
        {"rke2_extra_config": {"cni": "cilium"}}, {"rke2_extra_config": {"cni+": "cilium"}},
        {"rke2_extra_config": {"cni ": "cilium"}}, {"rke2_extra_config": {'"cni"': "cilium"}},
        {"rke2_extra_config": {"cni\n": "cilium"}}, {"rke2_extra_config": {False: "cilium"}},
        {"rke2_extra_config": {"data-dir": "/other"}},
    )]
    inventory, plays = {"all": {"children": {}}}, []
    for index, (values, peer, failure) in enumerate(cases):
        server, other = f"server{index}", f"peer{index}"
        cluster, servers, agents = f"cluster{index}", f"servers{index}", f"agents{index}"
        inventory["all"]["children"][cluster] = {"vars": {
            "ansible_connection": "local", "rke2_cluster_group": cluster,
            "rke2_server_group": servers, "rke2_agent_group": agents, **values,
        }, "children": {servers: {"hosts": {server: {}, other: peer}}, agents: {"hosts": {}}}}
        plays.append({"hosts": server, "gather_facts": False, "tasks": [{
            "block": [
                {"ansible.builtin.import_tasks": str(repo_root / "roles/rke2/tasks/cni_preflight.yml")},
                {"ansible.builtin.fail": {"msg": "invalid inventory passed"}},
            ], "rescue": [{"ansible.builtin.assert": {"that": [
                "ansible_failed_task.name == " + repr(failure),
                "ansible_failed_task.action == 'ansible.builtin.assert'",
            ]}}],
        }]})
    inventory_file, playbook = isolated_test_dir / "inventory.yml", isolated_test_dir / "validate.yml"
    inventory_file.write_text(yaml.safe_dump(inventory))
    # Resolve defaults like a task-only role caller, independently of this fixture's playbook directory.
    for play in plays:
        play["vars"] = {"role_path": str(repo_root / "roles/rke2")}
    playbook.write_text(yaml.safe_dump(plays, sort_keys=False))
    result = command_runner.run(["ansible-playbook", "-i", inventory_file, playbook, "--check"], timeout=90).assert_success()
    assert "Inspect protected native CNI configuration" not in result.stdout
