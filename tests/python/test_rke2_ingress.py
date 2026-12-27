"""Real ingress task chains, with relocated target files and audited native I/O.

The ordinary playbook uses mutation sentinels for base roles. All ingress,
CoreDNS and CNI guards and both complete smoke playbooks are the shipped sources.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
import sys

import pytest
import yaml


HOSTS = ("server1", "server2", "agent")
RECORD = "var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json"
CONFIG = "etc/rancher/rke2/config.yaml"
MANIFESTS = "var/lib/rancher/rke2/server/manifests"
WORKLOADS = "daemonsets,deployments,statefulsets,replicasets,pods,jobs,cronjobs,services,serviceaccounts,roles,rolebindings,clusterroles,clusterrolebindings"
SELECTOR_FAILURE = "Validate the typed platform ingress selection on every inventory member"
COHORT_FAILURE = "Validate the full disjoint RKE2 cohort for ingress absence"
PEER_FAILURE = "Require coherent none intent and standard configuration on every cluster member"


def completed_record(host):
    return {
        "schema": 1, "migration": "2026-10-rke2-traefik-to-none", "host": host,
        "helpers": {}, "cohort": [{"host": host}], "predecessor": "a" * 64, "successor": "b" * 64,
        "source": None, "stage": "complete", "invocation": "synthetic-invocation",
        "baseline": {}, "manifests": {},
    }


@pytest.fixture
def ingress_module(repo_root):
    path = repo_root / "plugins/module_utils/platform_rke2_ingress.py"
    spec = importlib.util.spec_from_file_location("ingress", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def scenario(repo_root, isolated_test_dir, command_runner, request):
    root = isolated_test_dir
    servers, agents = getattr(request, "param", (HOSTS[:2], HOSTS[2:]))
    role = root / "roles/rke2"
    for directory in ("tasks", "defaults", "templates", "meta"):
        shutil.copytree(repo_root / "roles/rke2" / directory, role / directory)
    plugins = root / "plugins/module_utils"
    plugins.mkdir(parents=True)
    for name in ("platform_rke2_ingress.py", "platform_rke2_cni.py"):
        helper = (repo_root / "plugins/module_utils" / name).read_text()
        helper = helper.replace('ROOT = Path("/")', 'ROOT = Path(os.environ.get("FIXTURE_ROOT", "/"))')
        helper = helper.replace("metadata.st_uid != 0", "metadata.st_uid != os.geteuid()")
        helper = helper.replace("metadata.st_uid == 0", "metadata.st_uid == os.geteuid()")
        (plugins / name).write_text(helper)
    actions = root / "plugins/action"
    actions.mkdir()
    (actions / "platform_rke2_cni.py").write_text(
        (repo_root / "plugins/action/platform_rke2_cni.py").read_text().replace("/usr/bin/python3", sys.executable)
    )
    # Only relocate the host filesystem and owner in tests, not its checks.
    inspect = role / "tasks/ingress_inspect.yml"
    tasks = yaml.safe_load(inspect.read_text())
    tasks[0]["ansible.builtin.command"]["argv"][0] = sys.executable
    tasks[0]["environment"] = {"FIXTURE_ROOT": "{{ hostvars[rke2_ingress_source_host].test_root }}"}
    inspect.write_text(yaml.safe_dump(tasks, sort_keys=False))
    absence = role / "tasks/ingress_absence.yml"
    absence.write_text(absence.read_text().replace("/usr/bin/python3", sys.executable))
    validate = role / "tasks/ingress_validate.yml"
    text = validate.read_text().replace(
        "== '/etc/rancher/rke2/rke2.yaml'",
        "== hostvars[item].test_root ~ '/etc/rancher/rke2/rke2.yaml'",
    )
    validate.write_text(text)
    inspect = role / "tasks/cni_inspect.yml"
    tasks = yaml.safe_load(inspect.read_text())
    tasks[0]["environment"] = {"FIXTURE_ROOT": "{{ hostvars[rke2_cni_source_host].test_root }}"}
    inspect.write_text(yaml.safe_dump(tasks, sort_keys=False))
    validate = role / "tasks/cni_preflight.yml"
    validate.write_text(validate.read_text().replace(
        "== '/etc/rancher/rke2/rke2.yaml'",
        "== hostvars[item].test_root ~ '/etc/rancher/rke2/rke2.yaml'",
    ))
    inspect = role / "tasks/coredns_inspect.yml"
    tasks = yaml.safe_load(inspect.read_text().replace("item.stat.uid == 0", f"item.stat.uid == {os.getuid()}"))
    prefix = "{{ hostvars[rke2_coredns_source_host].test_root }}"
    tasks[0]["loop"] = [prefix + path for path in tasks[0]["loop"]]
    for task in tasks:
        if "ansible.builtin.slurp" in task:
            task["ansible.builtin.slurp"]["src"] = prefix + task["ansible.builtin.slurp"]["src"]
    inspect.write_text(yaml.safe_dump(tasks, sort_keys=False))

    original_main = yaml.safe_load((role / "tasks/main.yml").read_text())
    (role / "tasks/ordinary_main.yml").write_text(yaml.safe_dump(original_main, sort_keys=False))
    # Keep the real ordering of all preflight imports; stop before host mutation.
    (role / "tasks/main.yml").write_text(yaml.safe_dump([
        *(task for task in original_main if task.get("ansible.builtin.import_tasks") in {
            "coredns_preflight.yml", "ingress_preflight.yml", "cni_preflight.yml", "cilium_profile.yml",
        }),
        {"name": "BASE MUTATION SENTINEL", "ansible.builtin.debug": {"msg": "base reached"}},
    ], sort_keys=False))
    for dependency in ("rocky_repository_policy", "registry_ca_trust", "firewalld"):
        tasks_dir = root / "roles" / dependency / "tasks"
        tasks_dir.mkdir(parents=True)
        (tasks_dir / "main.yml").write_text(yaml.safe_dump([{
            "name": "DEPENDENCY MUTATION SENTINEL " + dependency,
            "ansible.builtin.debug": {"msg": "dependency reached"},
        }]))
    callbacks = root / "callbacks"
    callbacks.mkdir()
    (callbacks / "ingress_audit.py").write_text('''import json, os
from ansible.plugins.callback import CallbackBase
class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "ingress_audit"
    CALLBACK_NEEDS_ENABLED = True
    def v2_runner_on_ok(self, result):
        with open(os.environ["FIXTURE_EVENTS"], "a") as stream:
            stream.write(json.dumps({"name": result._task.get_name(), "action": result._task.action,
                                     "changed": result._result.get("changed", False)}) + "\\n")
''')
    bin_dir = root / "bin"
    bin_dir.mkdir()
    systemctl = bin_dir / "systemctl"
    systemctl.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
state = json.load(open(os.environ["FIXTURE_STATE"]))
if sys.argv[1:2] == ["is-active"]:
    print("active")
elif sys.argv[1:3] == ["show", "rke2-server.service"]:
    default = "LoadState=loaded\\nExecStart={ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 server ; ignore_errors=no ; }\\nEnvironment=\\nEnvironmentFiles=/etc/sysconfig/rke2-server (ignore_errors=yes)"
    if not (Path(os.environ["FIXTURE_ROOT"]) / "usr/bin/rke2").exists():
        default = "LoadState=not-found\\nExecStart=\\nEnvironment=\\nEnvironmentFiles="
    print(state.get("unit", default))
    if "--property=NeedDaemonReload" in sys.argv:
        print("NeedDaemonReload=" + state.get("reload", "no"))
    if "--property=PassEnvironment" in sys.argv:
        print("PassEnvironment=" + state.get("pass_environment", ""))
else:
    sys.exit("unexpected systemctl command: " + repr(sys.argv))
''')
    systemctl.chmod(0o700)
    kubectl = bin_dir / "kubectl"
    kubectl.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
args = sys.argv[1:]
with open(os.environ["FIXTURE_CALLS"], "a") as stream:
    stream.write(json.dumps(args) + "\\n")
state = json.load(open(os.environ["FIXTURE_STATE"]))
assert args[:1] == ["--kubeconfig"], args
args = [a for a in args[2:] if not a.startswith(("--request-timeout=", "--cache-dir=", "--server="))]
if args[:2] == ["-n", "kube-system"]:
    args = args[2:]
lists = ["helmcharts.helm.cattle.io,helmchartconfigs.helm.cattle.io,addons.k3s.cattle.io",
         "daemonsets,deployments,statefulsets,replicasets,pods,jobs,cronjobs,services,serviceaccounts,roles,rolebindings,clusterroles,clusterrolebindings",
         "ingressclasses.networking.k8s.io"]
if args[:1] == ["get"] and args[1] in lists:
    assert args[2:] == ["--all-namespaces", "-o=json"], args
    index = lists.index(args[1])
    print(json.dumps(state.get("documents", [{"items": []}] * 3)[index]))
    sys.exit(state.get("api_rc", 0))
if args == ["get", "helmchartconfig/rke2-coredns", "--ignore-not-found", "-o=json"]:
    sys.exit(0)
if args == ["get", "--raw=/readyz"]:
    print("ok")
elif args == ["wait", "--for=condition=Ready", "nodes", "--all", "--timeout=600s"]:
    pass
elif args == ["get", "nodes", "--no-headers"]:
    print("server1 Ready\\nserver2 Ready\\nagent Ready")
elif args == ["get", "helmchart", "rke2-ingress-nginx", "--ignore-not-found", "-o=name"]:
    pass
else:
    sys.exit("unexpected kubectl command: " + repr(args))
''')
    kubectl.chmod(0o700)
    playbooks = root / "playbooks"
    playbooks.mkdir()
    for name in ("rke2.yml", "rke2-smoke.yml", "rke2-core-health.yml", "kong-ingress-smoke.yml"):
        text = (repo_root / "playbooks" / name).read_text().replace(
            "/var/lib/rancher/rke2/bin/kubectl", str(kubectl),
        )
        plays = yaml.safe_load(text)
        for play in plays:
            if "hosts" in play:
                play.update(become=False, gather_facts=False)
                play["environment"] = {
                    "FIXTURE_ROOT": "{{ test_root }}", "FIXTURE_STATE": str(root / "state.json"),
                    "FIXTURE_CALLS": str(root / "calls"), "PATH": str(bin_dir) + ":" + os.environ["PATH"],
                }
        (playbooks / name).write_text(yaml.safe_dump(plays, sort_keys=False))
    targets = {host: root / host for host in servers + agents}
    for target in targets.values():
        target.mkdir()

    def write(host, path, content, mode=0o600):
        destination = targets[host] / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content)
        destination.chmod(mode)
        return destination

    def installed(host, selector="none"):
        write(host, CONFIG, yaml.safe_dump({"ingress-controller": selector, "cni": "calico"}))
        write(host, "etc/rancher/rke2/rke2.yaml", "synthetic kubeconfig\n")
        write(host, "usr/bin/rke2", "synthetic package\n", 0o755)
        (targets[host] / MANIFESTS).mkdir(parents=True, exist_ok=True)

    def run(*, play="preflight", check=False, limit=None, state=None, variables=None, peer=None, omit_selector=False, subset=False,
            verbose=False):
        supplied = {
            "ansible_connection": "local", "ansible_python_interpreter": sys.executable,
            "platform_ingress_controller": "none", "rke2_kubectl": str(kubectl),
            "rke2_kubeconfig": "{{ test_root }}/etc/rancher/rke2/rke2.yaml",
        }
        supplied.update(variables or {})
        if omit_selector:
            supplied.pop("platform_ingress_controller")
        inventory = {"all": {"vars": supplied, "children": {"rke2_cluster": {"children": {
            "rke2_servers": {"hosts": {host: {"test_root": str(targets[host]), **(peer or {}).get(host, {})}
                                       for host in servers}},
            "rke2_agents": {"hosts": {host: {"test_root": str(targets[host]), **(peer or {}).get(host, {})}
                                      for host in agents}},
        }}}}}
        if subset:
            supplied.update(rke2_cluster_group="subset_cluster", rke2_server_group="subset_servers", rke2_agent_group="subset_agents")
            inventory["all"]["children"]["subset_cluster"] = {"children": {
                "subset_servers": {"hosts": {"server1": {}}}, "subset_agents": {"hosts": {}},
            }}
        inventory_file = root / "inventory.yml"
        inventory_file.write_text(yaml.safe_dump(inventory, sort_keys=False))
        (root / "state.json").write_text(json.dumps(state or {}))
        for log in (root / "calls", root / "events"):
            log.write_text("")
        if play in ("preflight", "role", "absence", "cni"):
            source = {"preflight": "ingress_preflight.yml", "role": "ordinary_main.yml",
                      "absence": "ingress_absence.yml", "cni": "cni_preflight.yml"}[play]
            plays = [{"hosts": "server1", "gather_facts": False, "environment": {
                "FIXTURE_STATE": str(root / "state.json"), "FIXTURE_CALLS": str(root / "calls"),
                "PATH": str(bin_dir) + ":" + os.environ["PATH"],
            }, "tasks": [{"ansible.builtin.import_tasks": "../roles/rke2/tasks/" + source}]}]
            if omit_selector:
                plays[0]["tasks"].append({"ansible.builtin.assert": {"that": [
                    "platform_ingress_controller is not defined", "rke2_ingress_selection == 'traefik'",
                ]}})
            if play == "cni":
                plays[0]["tasks"].append({"ansible.builtin.debug": {"var": "rke2_cni_inspection"}})
                if "rke2_cni" not in supplied:
                    plays[0]["tasks"].append({"ansible.builtin.assert": {"that": [
                        "rke2_cni is not defined", "rke2_cni_selection == 'calico'",
                    ]}})
            if play == "absence":
                # A migration caller may supply an include/play variable rather
                # than a host fact; exercise that exact task-only interface.
                plays[0]["vars"] = {"rke2_ingress_api_host": "server2"}
            playbook = playbooks / "test.yml"
            playbook.write_text(yaml.safe_dump(plays))
        else:
            playbook = playbooks / play
        return command_runner.run([
            "ansible-playbook", "-i", inventory_file, playbook,
            *(["--check"] if check else []), *(["--limit", limit] if limit else []),
            *(["-vvv", "--diff"] if verbose else []),
        ], cwd=root, environment={
            "ANSIBLE_ROLES_PATH": str(root / "roles"), "FIXTURE_EVENTS": str(root / "events"),
            "ANSIBLE_ACTION_PLUGINS": str(root / "plugins/action") + ":" + str(repo_root / "plugins/action"),
            "ANSIBLE_MODULE_UTILS": str(plugins) + ":" + str(repo_root / "plugins/module_utils"),
            "ANSIBLE_CALLBACK_PLUGINS": str(callbacks), "ANSIBLE_CALLBACKS_ENABLED": "ingress_audit",
        }, timeout=90)

    return run, write, installed, root, targets


def assert_no_mutation(root):
    events = [json.loads(line) for line in (root / "events").read_text().splitlines()]
    assert all("MUTATION SENTINEL" not in event["name"] and not event["changed"] for event in events)
    assert not any(event["action"] in {"ansible.builtin.include_role", "ansible.builtin.import_role"} for event in events)


@pytest.mark.parametrize("check", [False, True])
def test_fresh_none_skips_api_and_installs_neither_controller(scenario, check):
    run, _, _, root, targets = scenario
    result = run(check=check).assert_success()
    assert "changed=0" in result.stdout
    assert not (root / "calls").read_text()
    assert all(not list(target.iterdir()) for target in targets.values())
    assert_no_mutation(root)


def test_task_only_default_and_existing_alternatives_do_not_run_none_probe(scenario):
    run, write, _, root, _ = scenario
    # This would fail the none inspector, proving the established modes do not
    # acquire the stricter none-only transition contract.
    write("server2", RECORD, '{"stage":"prepared"}')
    run(omit_selector=True).assert_success()
    run(variables={"platform_ingress_controller": "kong"}).assert_success()
    assert not (root / "calls").read_text()
    assert_no_mutation(root)


def test_none_accepts_native_rpm_environment_file_location(scenario):
    run, write, installed, root, _ = scenario
    for host in HOSTS[:2]:
        installed(host)
        write(host, "etc/sysconfig/rke2-server", "HOME=/root\nRKE2_SELINUX=true\n", 0o644)
    unit = ("LoadState=loaded\nExecStart={ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 server ; ignore_errors=no ; }\n"
            "Environment=\nEnvironmentFiles=/etc/default/rke2-server (ignore_errors=yes) "
            "/etc/sysconfig/rke2-server (ignore_errors=yes) /usr/lib/systemd/system/rke2-server.env (ignore_errors=yes)")
    run(state={"unit": unit}, check=True).assert_success()
    assert_no_mutation(root)


def test_fresh_all_server_barrier_completes_before_base_sentinels(scenario):
    run, _, _, root, _ = scenario
    run(play="rke2.yml", check=True).assert_success()
    events = [json.loads(line) for line in (root / "events").read_text().splitlines()]
    first_mutation = next(index for index, item in enumerate(events) if "MUTATION SENTINEL" in item["name"])
    inspections = [event for event in events[:first_mutation]
                   if event["name"] == "Require safe fresh or completed local ingress state"]
    assert len(inspections) == 2
    assert not (root / "calls").read_text()


def test_real_role_preflight_accepts_installed_bootstrap_and_fresh_serial_peer(scenario, repo_root):
    run, _, installed, root, targets = scenario
    installed("server1")
    role = root / "roles/rke2"
    # Run the shipped main entry with its actual defaults, handlers and meta
    # dependencies. Only the first post-guard I/O boundary is intercepted.
    text = (repo_root / "roles/rke2/tasks/main.yml").read_text()
    (role / "tasks/main.yml").write_text(text.replace("ansible.builtin.stat:", "ansible.legacy.stat:"))
    shutil.copytree(repo_root / "roles/rke2/handlers", role / "handlers")
    for dependency in ("rocky_repository_policy", "registry_ca_trust"):
        shutil.copytree(repo_root / "roles" / dependency, root / "roles" / dependency, dirs_exist_ok=True)
    actions = role / "action_plugins"
    actions.mkdir()
    (actions / "stat.py").write_text('''import json
from pathlib import Path
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        assert self._task.args == {"path": task_vars["rke2_token_src"]}, self._task.args
        assert self._task.get_name().endswith("Check RKE2 token source on control node")
        with Path(task_vars["fixture_role_boundaries"]).open("a") as stream:
            stream.write(json.dumps({"host": task_vars["inventory_hostname"],
                "role_path": task_vars["role_path"],
                "node_role": self._templar.template(task_vars["rke2_node_role"]),
                "observations": task_vars["rke2_ingress_observations"],
                "api_host": task_vars["rke2_ingress_api_host"]}) + "\\n")
        return {"failed": True, "changed": False, "msg": "fixture-post-ingress-io-boundary"}
''')
    production = yaml.safe_load((root / "playbooks/rke2.yml").read_text())
    serial = next(play for play in production if play["name"] == "Configure RKE2 server nodes")
    assert serial["serial"] == "{{ '100%' if ansible_check_mode else 1 }}"
    assert serial["roles"] == ["firewalld", "rke2"]
    serial.pop("roles")
    serial["tasks"] = [
        {"ansible.builtin.set_fact": {"fixture_role_boundary_reached": False}},
        {"block": [{"ansible.builtin.include_role": {"name": "rke2"}}], "rescue": [
            {"ansible.builtin.assert": {"that": [
                "ansible_failed_task.name == 'Check RKE2 token source on control node'",
                "ansible_failed_result.msg == 'fixture-post-ingress-io-boundary'",
                "rke2_ingress_api_host == 'server1'",
                "rke2_ingress_observations == [{'host': 'server1', 'fresh': false}, {'host': 'server2', 'fresh': true}]",
            ]}},
            {"ansible.builtin.set_fact": {"fixture_role_boundary_reached": True}},
        ]},
        {"ansible.builtin.assert": {"that": ["fixture_role_boundary_reached"]}},
    ]
    (root / "playbooks/serial-role.yml").write_text(yaml.safe_dump([serial], sort_keys=False))
    before = {path: path.read_bytes() for path in targets["server1"].rglob("*") if path.is_file()}
    boundary_log = root / "role-boundaries"
    result = run(play="serial-role.yml", variables={
        "fixture_role_boundaries": str(boundary_log), "rke2_token_src": str(root / "unused-token"),
        "ansible_ssh_private_key_file": "/synthetic/key", "ansible_distribution_major_version": "10",
        "ansible_architecture": "x86_64", "rke2_version": "v1.35.5+rke2r2",
        "rke2_rpm_el_major": "10", "rke2_rpm_package_release": "1.el10",
        "rke2_rpm_selinux_package_nevra": "rke2-selinux-0.21-1.el10.noarch",
        "rke2_rpm_common_repository_url": "https://rpm.example.test/common",
        "rke2_rpm_version_repository_url": "https://rpm.example.test/version",
        "rke2_rpm_gpg_key_url": "https://rpm.example.test/key",
        "rke2_rpm_gpg_key_sha256": "a" * 64, "rke2_rpm_gpg_key_fingerprint": "A" * 40,
    }).assert_success()
    assert "changed=0" in result.stdout
    boundaries = [json.loads(line) for line in boundary_log.read_text().splitlines()]
    assert [entry["host"] for entry in boundaries] == ["server1", "server2"]
    assert all(entry["role_path"] == str(role) and entry["node_role"] == "server" for entry in boundaries)
    assert all(entry["observations"] == [{"host": "server1", "fresh": False}, {"host": "server2", "fresh": True}]
               and entry["api_host"] == "server1" for entry in boundaries)
    calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
    assert sum("ingressclasses.networking.k8s.io" in args for args in calls) == 2
    assert all(args[1] == str(targets["server1"] / "etc/rancher/rke2/rke2.yaml") for args in calls)
    assert all(path.read_bytes() == content for path, content in before.items())
    assert not list(targets["server2"].iterdir())
    events = [json.loads(line) for line in (root / "events").read_text().splitlines()]
    assert all(not entry["changed"] and "MUTATION SENTINEL" not in entry["name"] for entry in events)


def test_custom_group_names_cannot_hide_a_canonical_inventory_server(scenario):
    run, _, _, root, _ = scenario
    result = run(play="rke2.yml", limit="server1", subset=True).assert_failure()
    assert COHORT_FAILURE in result.stdout
    assert "nonempty server cohort" in result.stdout
    assert_no_mutation(root)


def test_api_only_migration_postcondition_accepts_task_variables(scenario):
    run, _, _, root, _ = scenario
    run(play="absence", check=True).assert_success()
    assert "ingressclasses.networking.k8s.io" in (root / "calls").read_text()
    assert_no_mutation(root)


@pytest.mark.parametrize("play", ["rke2.yml", "role"])
@pytest.mark.parametrize("check", [False, True])
def test_unselected_server_transition_fails_before_base_mutation(scenario, play, check):
    run, _, installed, root, _ = scenario
    installed("server1")
    installed("server2", "traefik")
    result = run(play=play, check=check, limit="server1").assert_failure()
    assert "Every installed server must already have effective ingress-controller none" in result.stdout, result.diagnostics()
    assert_no_mutation(root)


@pytest.mark.parametrize("retained", ["partial", "source", "progress", "config-dropin", "environment"])
def test_retained_state_on_peer_blocks_the_real_playbook(scenario, retained):
    run, write, installed, root, _ = scenario
    installed("server1")
    if retained == "partial":
        write("server2", CONFIG, "ingress-controller: none\n")
    else:
        installed("server2")
        if retained == "source":
            write("server2", MANIFESTS + "/rke2-traefik-config.yaml", "retained\n", 0o644)
        elif retained == "progress":
            write("server2", RECORD, '{"stage":"restarted"}\n')
        elif retained == "config-dropin":
            write("server2", CONFIG + ".d/99-override.yaml", "ingress-controller: traefik\n")
        else:
            write("server2", "etc/sysconfig/rke2-server", 'RKE2_INGRESS_CONTROLLER="traefik"\n')
    result = run(play="rke2.yml", check=True, limit="agent").assert_failure()
    assert "ordinary ingress none" in result.stdout or "effective ingress-controller none" in result.stdout
    assert_no_mutation(root)


@pytest.mark.parametrize("check", [False, True])
def test_completed_record_requires_real_none_and_absent_resources(scenario, check):
    run, write, installed, root, _ = scenario
    for host in HOSTS[:2]:
        installed(host)
        write(host, RECORD, json.dumps(completed_record(host)))
    result = run(check=check).assert_success()
    assert "changed=0" in result.stdout
    calls = (root / "calls").read_text()
    assert "helmcharts.helm.cattle.io" in calls and "ingressclasses.networking.k8s.io" in calls
    assert_no_mutation(root)
    documents = [{"items": [resource("HelmChart", "rke2-traefik-crd")]}, {"items": []}, {"items": []}]
    failed = run(check=check, state={"documents": documents}).assert_failure()
    assert "retained platform ingress resources" in failed.stdout
    assert_no_mutation(root)
    if check:
        installed("server2", "traefik")
        failed = run(check=True).assert_failure()
        assert "effective ingress-controller none" in failed.stdout
        assert_no_mutation(root)


@pytest.mark.parametrize("play", ["rke2-smoke.yml", "kong-ingress-smoke.yml"])
@pytest.mark.parametrize("check", [False, True])
def test_complete_none_smoke_paths_are_active_and_readonly(scenario, play, check):
    run, _, installed, root, _ = scenario
    for host in HOSTS[:2]:
        installed(host)
    result = run(play=play, check=check).assert_success()
    assert "changed=0" in result.stdout
    assert_no_mutation(root)
    calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
    for kinds in ("helmcharts.helm.cattle.io,helmchartconfigs.helm.cattle.io,addons.k3s.cattle.io",
                  WORKLOADS, "ingressclasses.networking.k8s.io"):
        selected = [args for args in calls if kinds in args]
        assert len(selected) == 1
        assert all("--cache-dir=/dev/null" in args and "--server=https://127.0.0.1:6443" in args for args in selected)
    assert all("rollout" not in args for args in calls)


@pytest.mark.parametrize("play", ["rke2-smoke.yml", "kong-ingress-smoke.yml"])
def test_none_smoke_rejects_retained_kong_and_default_class(scenario, play):
    run, _, installed, root, _ = scenario
    for host in HOSTS[:2]:
        installed(host)
    documents = [{"items": []}, {"items": [resource("Deployment", "custom-gateway")]},
                 {"items": [resource("IngressClass", "unexpected-default", annotations={
                     "ingressclass.kubernetes.io/is-default-class": "true",
                 })]}]
    result = run(play=play, variables={"kong_ingress_release_name": "custom"},
                 state={"documents": documents}).assert_failure()
    assert "Deployment/custom-gateway" in result.stdout
    assert "IngressClass/unexpected-default" in result.stdout
    assert_no_mutation(root)


def test_none_smoke_rejects_fresh_hosts_and_failed_api(scenario):
    run, _, installed, root, _ = scenario
    result = run(play="kong-ingress-smoke.yml").assert_failure()
    assert "requires installed servers" in result.stdout
    assert not (root / "calls").read_text()
    for host in HOSTS[:2]:
        installed(host)
    result = run(state={"api_rc": 1}).assert_failure()
    assert "Prove platform controllers" not in result.stdout
    assert_no_mutation(root)


def test_unselected_bootstrap_kong_identity_is_checked(scenario):
    run, _, installed, root, _ = scenario
    for host in HOSTS[:2]:
        installed(host)
    docs = [{"items": [resource("HelmChart", "private-release")]}, {"items": []}, {"items": []}]
    result = run(play="rke2.yml", limit="agent", peer={"server1": {"kong_ingress_release_name": "private-release"}},
                 state={"documents": docs}).assert_failure()
    assert "HelmChart/private-release" in result.stdout
    assert_no_mutation(root)


def test_native_file_probe_rejects_unsafe_and_partial_records_without_repair(scenario, command_runner):
    _, write, installed, root, targets = scenario
    installed("server1")
    # Real binaries are much larger than bounded configuration/record reads.
    write("server1", "usr/bin/rke2", "x" * (5 * 1024 * 1024), 0o755)
    (root / "state.json").write_text("{}")
    path = targets["server1"] / RECORD
    helper = root / "plugins/module_utils/platform_rke2_ingress.py"

    def probe():
        return command_runner.run([sys.executable, helper, "inspect", "server1"], environment={
            "FIXTURE_ROOT": str(targets["server1"]), "FIXTURE_STATE": str(root / "state.json"),
            "PATH": str(root / "bin") + ":" + os.environ["PATH"],
        })

    probe().assert_success()
    record = completed_record("server1")
    for content in ("{bad", "[]", '{"stage":"complete"}', json.dumps(record | {"stage": "restarting"}),
                    json.dumps(record | {"host": "server2"}), json.dumps(record | {"schema": True})):
        write("server1", RECORD, content)
        probe().assert_failure()
        assert path.read_text() == content
    write("server1", RECORD, json.dumps(record))
    probe().assert_success()
    unit = ("LoadState=loaded\nExecStart={ path=/usr/bin/rke2 ; argv[]=/usr/bin/rke2 server ; }\n"
            "Environment=\nEnvironmentFiles=/etc/sysconfig/rke2-server (ignore_errors=yes)")
    for invalid in (
        "LoadState=loaded", unit.replace("path=/usr/bin/rke2", "path=/usr/bin/other"),
        unit.replace("rke2 server ;", "rke2 server --ingress-controller=traefik ;"),
        unit.replace("Environment=", "Environment=RKE2_INGRESS_CONTROLLER=traefik"),
        unit.replace("/etc/sysconfig/rke2-server", "/etc/sysconfig/rke2-*"),
    ):
        (root / "state.json").write_text(json.dumps({"unit": invalid}))
        probe().assert_failure()
    (root / "state.json").write_text("{}")
    for kind in ("writable", "symlink", "hardlink", "parent-link"):
        path.unlink()
        if kind == "parent-link":
            parent = path.parent
            parent.rmdir()
            parent.symlink_to(targets["server1"], target_is_directory=True)
        elif kind == "symlink":
            path.symlink_to(targets["server1"] / "missing")
        else:
            write("server1", RECORD, json.dumps(record), 0o666 if kind == "writable" else 0o600)
            if kind == "hardlink":
                os.link(path, targets["server1"] / "linked")
        result = probe().assert_failure()
        assert "unsafe ingress observation" in result.stderr


def test_real_validator_batches_typed_selector_and_cohort_cases(repo_root, isolated_test_dir, command_runner):
    cases = [(value, {}, None, SELECTOR_FAILURE) for value in [None, False, True, 1, [], {}, "", "None", "disabled"]]
    cases += [(mode, {}, None, None) for mode in ("traefik", "kong", "none")]
    cases += [("none", peer, None, PEER_FAILURE) for peer in (
        {"platform_ingress_controller": "traefik"}, {"rke2_node_role": "server"},
        {"rke2_server_group": "other"}, {"rke2_extra_config": {"ingress-controller": "traefik"}},
        {"rke2_config_path": "/other"},
    )]
    cases += [("none", {}, "missing", COHORT_FAILURE), ("none", {}, "overlap", COHORT_FAILURE)]
    inventory, plays = {"all": {"children": {}}}, []
    for index, (selector, peer, bad_cohort, expected) in enumerate(cases):
        server, agent = f"s{index}", f"a{index}"
        cluster, servers, agents = f"cluster{index}", f"servers{index}", f"agents{index}"
        hosts = {agent: peer, **({server: {}} if bad_cohort == "overlap" else {})}
        inventory["all"]["children"][cluster] = {"vars": {
            "ansible_connection": "local", "platform_ingress_controller": selector,
            "rke2_cluster_group": cluster if bad_cohort != "missing" else "missing",
            "rke2_server_group": servers, "rke2_agent_group": agents,
        }, "children": {servers: {"hosts": {server: {}}}, agents: {"hosts": hosts}}}
        plays.append({"hosts": server, "gather_facts": False,
                      "vars": {"role_path": str(repo_root / "roles/rke2"), "expected": expected}, "tasks": [
            {"ansible.builtin.set_fact": {"accepted": False}},
            {"block": [
                {"ansible.builtin.import_tasks": str(repo_root / "roles/rke2/tasks/ingress_validate.yml")},
                {"ansible.builtin.set_fact": {"accepted": True}},
            ], "rescue": [{"ansible.builtin.assert": {"that": [
                "ansible_failed_task.name == expected", "ansible_failed_task.action == 'ansible.builtin.assert'",
            ]}}]},
            {"ansible.builtin.assert": {"that": [f"accepted == {expected is None}"]}},
        ]})
    inventory_file = isolated_test_dir / "inventory.yml"
    inventory_file.write_text(yaml.safe_dump(inventory))
    playbook = isolated_test_dir / "validate.yml"
    playbook.write_text(yaml.safe_dump(plays, sort_keys=False))
    command_runner.run(["ansible-playbook", "-i", inventory_file, playbook, "--check"], timeout=90).assert_success()


def resource(kind, name, **metadata):
    return {"apiVersion": "v1", "kind": kind, "metadata": {"name": name, **metadata}}


EXTERNAL_KONG = {
    "class": "kong", "controller": "ingress-controllers.konghq.com/kong",
    "prerequisites_release": "gateway-prerequisites", "prerequisites_namespace": "platform-space",
    "release": "gateway-app", "namespace": "application-space",
}


def external_kong_documents(workloads=True):
    def owned(kind, name, release, namespace):
        doc = resource(kind, name, uid=name + "-uid", labels={
            "app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": release,
            "app.kubernetes.io/name": "kong",
        }, annotations={"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace})
        if kind != "IngressClass":
            doc["metadata"]["namespace"] = namespace
        return doc

    ingress_class = owned("IngressClass", "kong", EXTERNAL_KONG["prerequisites_release"],
                          EXTERNAL_KONG["prerequisites_namespace"])
    ingress_class["spec"] = {"controller": EXTERNAL_KONG["controller"]}
    objects = []
    if workloads:
        deployment = owned("Deployment", "gateway", EXTERNAL_KONG["release"], EXTERNAL_KONG["namespace"])
        deployment["apiVersion"] = "apps/v1"
        objects.append(deployment)
        for kind, name, parent in (("ReplicaSet", "gateway-rs", deployment),
                                   ("Pod", "gateway-pod", None)):
            parent = parent or objects[-1]
            child = resource(kind, name, namespace=EXTERNAL_KONG["namespace"], uid=name + "-uid",
                             labels={"app.kubernetes.io/name": "kong"}, ownerReferences=[{
                                 "apiVersion": parent["apiVersion"], "kind": parent["kind"],
                                 "name": parent["metadata"]["name"], "uid": parent["metadata"]["uid"],
                                 "controller": True,
                             }])
            child["apiVersion"] = "apps/v1" if kind == "ReplicaSet" else "v1"
            objects.append(child)
    return [{"items": []}, {"items": objects}, {"items": [ingress_class]}]


@pytest.mark.parametrize("workloads", [False, True])
def test_declared_external_kong_admits_prerequisites_and_owned_descendants(ingress_module, workloads):
    settings = dict(release="kong", addon="kong-ingress", **{"class": "kong"},
                    controller="kong-controller", gateway="kong-gateway", proxy="kong-gateway-proxy")
    documents = external_kong_documents(workloads)
    with pytest.raises(ValueError, match="retained platform ingress resources"):
        ingress_module.assert_absent(documents, settings)
    ingress_module.assert_absent(documents, settings | {"external_kong": EXTERNAL_KONG})


@pytest.mark.parametrize("change", [
    "class-owner", "default-class", "controller", "namespace", "release", "managed-by",
    "pod-parent-uid", "pod-parent-missing", "native-label", "native-addon-label", "native-child-label", "native-chart", "traefik",
])
def test_external_kong_never_admits_wrong_or_native_ownership(ingress_module, change):
    documents = external_kong_documents()
    class_metadata = documents[2]["items"][0]["metadata"]
    deployment = documents[1]["items"][0]
    pod = documents[1]["items"][-1]
    if change == "class-owner":
        class_metadata["annotations"]["meta.helm.sh/release-name"] = "foreign"
    elif change == "default-class":
        class_metadata["annotations"]["ingressclass.kubernetes.io/is-default-class"] = "true"
    elif change == "controller":
        documents[2]["items"][0]["spec"]["controller"] = "foreign.example/controller"
    elif change == "namespace":
        deployment["metadata"]["namespace"] = "foreign-space"
    elif change == "release":
        deployment["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
    elif change == "managed-by":
        deployment["metadata"]["labels"]["app.kubernetes.io/managed-by"] = "foreign"
    elif change == "pod-parent-uid":
        pod["metadata"]["ownerReferences"][0]["uid"] = "foreign-uid"
    elif change == "pod-parent-missing":
        documents[1]["items"].pop(1)
    elif change == "native-label":
        deployment["metadata"]["labels"]["helmcharts.helm.cattle.io/chart"] = "kong"
    elif change == "native-addon-label":
        deployment["metadata"]["labels"]["objectset.rio.cattle.io/id"] = "native-owner"
    elif change == "native-child-label":
        pod["metadata"]["labels"]["objectset.rio.cattle.io/id"] = "native-owner"
    elif change == "native-chart":
        documents[0]["items"].append(resource("HelmChart", "kong"))
    elif change == "traefik":
        deployment["metadata"]["name"] = "rke2-traefik"
    settings = dict(release="kong", addon="kong-ingress", **{"class": "kong"},
                    controller="kong-controller", gateway="kong-gateway", proxy="kong-gateway-proxy",
                    external_kong=EXTERNAL_KONG)
    with pytest.raises(ValueError, match="retained platform ingress resources"):
        ingress_module.assert_absent(documents, settings)


@pytest.mark.parametrize("declaration", [None, [], True, {"release": "gateway"},
    EXTERNAL_KONG | {"controller": "foreign.example/controller"},
    EXTERNAL_KONG | {"namespace": "*"}, EXTERNAL_KONG | {"extra": "ignored"},
])
def test_external_kong_rejects_malformed_declarations(ingress_module, declaration):
    settings = dict(release="kong", addon="kong-ingress", **{"class": "kong"},
                    controller="kong-controller", gateway="kong-gateway", proxy="kong-gateway-proxy",
                    external_kong=declaration)
    with pytest.raises(ValueError, match="external Kong declaration"):
        ingress_module.assert_absent([{"items": []}] * 3, settings)


@pytest.mark.parametrize("play", ["rke2-smoke.yml", "kong-ingress-smoke.yml"])
@pytest.mark.parametrize("check", [False, True])
def test_ordinary_smoke_admits_only_declared_external_kong(scenario, play, check):
    run, _, installed, root, _ = scenario
    for host in HOSTS[:2]:
        installed(host)
    result = run(play=play, check=check, variables={"rke2_external_kong": EXTERNAL_KONG},
                 state={"documents": external_kong_documents()}).assert_success()
    assert "changed=0" in result.stdout
    assert_no_mutation(root)


def test_shared_absence_stays_strict_even_with_external_inventory_and_facts(scenario):
    run, _, _, root, _ = scenario
    result = run(play="absence", check=True, variables={
        "rke2_external_kong": EXTERNAL_KONG, "rke2_ingress_external_kong": EXTERNAL_KONG,
    }, state={"documents": external_kong_documents()}).assert_failure()
    assert "retained platform ingress resources" in result.stdout
    assert_no_mutation(root)


def test_ordinary_plan_admits_external_kong_through_pre_role_and_role_guards(scenario):
    run, _, installed, root, targets = scenario
    for host in HOSTS[:2]:
        installed(host)
    before = {path: path.read_bytes() for target in targets.values() for path in target.rglob('*') if path.is_file()}
    result = run(play="rke2.yml", check=True, variables={"rke2_external_kong": EXTERNAL_KONG},
                 state={"documents": external_kong_documents()}).assert_success()
    assert "BASE MUTATION SENTINEL" in result.stdout
    assert all(path.read_bytes() == content for path, content in before.items())
    calls = [json.loads(line) for line in (root / 'calls').read_text().splitlines()]
    assert len([args for args in calls if 'ingressclasses.networking.k8s.io' in args]) >= 2
    assert not any(action in args for args in calls for action in ('apply', 'delete', 'patch'))


def test_external_kong_cohort_disagreement_blocks_before_base_roles(scenario):
    run, _, _, root, _ = scenario
    result = run(play="rke2.yml", check=True, variables={"rke2_external_kong": EXTERNAL_KONG},
                 peer={"agent": {"rke2_external_kong": EXTERNAL_KONG | {"namespace": "foreign"}}}).assert_failure()
    assert "External Kong ownership must agree" in result.stdout
    assert not (root / "calls").read_text()
    assert_no_mutation(root)


@pytest.mark.parametrize("declaration", [None, {"release": "gateway"}, EXTERNAL_KONG | {"release": "*"}])
def test_external_kong_fresh_validation_precedes_any_base_mutation(scenario, declaration):
    run, _, _, root, _ = scenario
    run(play="rke2.yml", check=True, variables={"rke2_external_kong": declaration}).assert_failure()
    assert not (root / "calls").read_text()
    assert_no_mutation(root)


def test_native_absence_boundary_matrix(ingress_module):
    settings = dict(release="kong", addon="kong-ingress", **{"class": "kong"},
                    controller="kong-controller", gateway="kong-gateway", proxy="kong-gateway-proxy")
    empty = [{"items": []} for _ in range(3)]
    ordinary = copy.deepcopy(empty)
    ordinary[0]["items"] = [resource("HelmChart", "rke2-coredns"),
                            resource("CustomResourceDefinition", "gateways.gateway.networking.k8s.io")]
    ordinary[1]["items"] = [resource("Deployment", "rke2-coredns-rke2-coredns")]
    ordinary[2]["items"] = [resource("IngressClass", "external", annotations={
        "ingressclass.kubernetes.io/is-default-class": "false",
    })]
    ingress_module.assert_absent(ordinary, settings)
    blockers = [
        (0, kind, name) for kind in ("HelmChart", "HelmChartConfig", "Addon")
        for name in ("rke2-traefik", "rke2-traefik-crd", "rke2-traefik-config", "kong", "kong-ingress")
    ] + [
        (1, kind, name) for kind in ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Pod", "Job", "Service", "ServiceAccount", "ClusterRole")
        for name in ("rke2-traefik", "rke2-traefik-abc", "kong-controller", "kong-gateway-proxy")
    ] + [(2, "IngressClass", name) for name in ("traefik", "kong")]
    for index, kind, name in blockers:
        documents = copy.deepcopy(empty)
        documents[index]["items"].append(resource(kind, name))
        with pytest.raises(ValueError, match="retained platform ingress resources"):
            ingress_module.assert_absent(documents, settings)
    for index, entry in [
        (1, resource("Deployment", "renamed", labels={"app.kubernetes.io/name": "kong"})),
        (1, resource("Job", "renamed", labels={"helmcharts.helm.cattle.io/chart": "rke2-traefik-crd"})),
        (2, resource("IngressClass", "renamed") | {"spec": {"controller": "traefik.io/ingress-controller"}}),
        (2, resource("IngressClass", "renamed") | {"spec": {"controller": "ingress-controllers.konghq.com/kong"}}),
    ]:
        documents = copy.deepcopy(empty)
        documents[index]["items"].append(entry)
        with pytest.raises(ValueError, match="retained platform ingress resources"):
            ingress_module.assert_absent(documents, settings)
    for documents in ([], [{}, {}, {}], [{"items": None}] * 3, [{"items": [None]}] * 3):
        with pytest.raises(ValueError, match="ingress API"):
            ingress_module.assert_absent(documents, settings)


def test_render_choices_defaults_and_kong_none_without_install_inputs(repo_root, isolated_test_dir, command_runner):
    defaults = yaml.safe_load((repo_root / "roles/rke2/defaults/main.yml").read_text())
    plays = []
    for selector in (None, "traefik", "kong", "none"):
        variables = defaults | {"rke2_node_name": "server", "rke2_node_ip": "192.0.2.10",
                                "rke2_node_role": "server", "rke2_bootstrap_host": "server"}
        if selector is not None:
            variables["platform_ingress_controller"] = selector
        template = str(repo_root / "roles/rke2/templates/config.yaml.j2")
        tasks: list[dict] = [{"ansible.builtin.assert": {"that": [
            "(lookup('ansible.builtin.template', " + json.dumps(template) + ") | from_yaml)['ingress-controller'] == "
            + repr("traefik" if selector in (None, "traefik") else "none"),
        ]}}]
        if selector in (None, "traefik"):
            hcc = str(repo_root / "roles/rke2/templates/rke2-traefik-helmchartconfig.yaml.j2")
            tasks.extend([
                {"ansible.builtin.set_fact": {"values": "{{ (lookup('ansible.builtin.template', " + json.dumps(hcc)
                  + ") | from_yaml).spec.valuesContent | from_yaml }}"}},
                {"ansible.builtin.assert": {"that": ["values.ingressClass.isDefaultClass is sameas true",
                    "values.ports.web.nodePort == 30080", "values.ports.websecure.nodePort == 30443"]}},
            ])
        if selector == "none":
            tasks.append({"ansible.builtin.include_role": {"name": "kong_ingress"}})
        plays.append({"hosts": "server", "gather_facts": False, "vars": variables, "tasks": tasks})
    inventory = isolated_test_dir / "inventory.yml"
    inventory.write_text(yaml.safe_dump({"all": {"hosts": {"server": {"ansible_connection": "local"}}}}))
    playbook = isolated_test_dir / "render.yml"
    playbook.write_text(yaml.safe_dump(plays, sort_keys=False))
    result = command_runner.run(["ansible-playbook", "-i", inventory, playbook, "--check"], timeout=45).assert_success()
    assert "changed=0" in result.stdout
    # Publication remains scoped to the existing selections, with no cleanup on none.
    tasks = yaml.safe_load((repo_root / "roles/rke2/tasks/main.yml").read_text())
    for name, selection in (("Configure bundled Traefik NodePorts on the bootstrap server", "traefik"),
                            ("Remove bundled Traefik configuration when Kong is selected", "kong")):
        task = next(item for item in tasks if item["name"] == name)
        assert f"platform_ingress_controller == '{selection}'" in task["when"]
