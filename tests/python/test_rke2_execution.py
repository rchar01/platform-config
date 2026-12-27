"""Real fixed-playbook scheduling and execution admission on local synthetic nodes.

The execution validator and readiness predicates/delegation are production bytes.
Host roles are representative file convergence plus notification, and only native
readiness I/O is doubled. This does not qualify packages, reboots, firewalls, live
Kubernetes availability, or the safety of updating two real workers together.
"""

from __future__ import annotations

import copy
import json
import shutil
import sys

import pytest
import yaml


SERVERS = [f"server-{index}" for index in range(1, 4)]
WORKERS = [f"worker-{index}" for index in range(1, 7)]
NODES = SERVERS + WORKERS
BOUNDED = "Require a bounded integer RKE2 worker batch size"
COHERENT = "Require identical RKE2 worker batching across the inventory cohort"
RUNNING = "Require running worker intent for paired RKE2 apply batches"
READINESS = [
    "Wait for the local RKE2 service after convergence",
    "Wait for RKE2 supervisor on server nodes",
    "Wait for the local RKE2 server API after convergence",
    "Wait for the converged RKE2 node to become Ready",
]


def _write_yaml(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(value, sort_keys=False))


def _inventory(variables=None, overrides=None, *, groups=None, prefix=""):
    cluster, servers, agents = groups or ("rke2_cluster", "rke2_servers", "rke2_agents")
    variables = {
        "ansible_connection": "local", "ansible_become": False,
        "ansible_python_interpreter": sys.executable,
        **(variables or {}),
    }
    if groups:
        variables.update(rke2_cluster_group=cluster, rke2_server_group=servers, rke2_agent_group=agents)
    overrides = overrides or {}
    return {cluster: {"vars": variables, "children": {
        servers: {"hosts": {prefix + host: overrides.get(host, {}) for host in SERVERS}},
        agents: {"hosts": {prefix + host: overrides.get(host, {}) for host in WORKERS}},
    }}}


def test_execution_validator_matrix_uses_real_inventory_and_defaults(
    repo_root, isolated_test_dir, command_runner,
):
    """One Ansible process checks types, precedence and unselected inventory peers."""
    cases = [
        ({}, {}, None, 1, False),
        ({"rke2_worker_batch_size": 1}, {}, None, 1, False),
        ({"rke2_worker_batch_size": 2}, {}, None, 2, False),
    ]
    cases += [({"rke2_worker_batch_size": value}, {}, BOUNDED, None, False)
              for value in (True, False, "1", "0", "2", "50%", [], None, -1, 0, 3, 1.0)]
    cases += [
        ({"rke2_worker_batch_size": 1}, {host: {"rke2_worker_batch_size": value}}, COHERENT, None, False)
        for host, value in (("worker-6", 2), ("server-3", 2), ("worker-6", True), ("worker-6", "1"))
    ]
    cases += [
        ({"rke2_worker_batch_size": 2}, {"worker-6": peer}, RUNNING, None, False)
        for peer in ({"rke2_service_enabled": False}, {"rke2_service_enabled": "true"},
                     {"rke2_service_enabled": 1}, {"rke2_service_state": "stopped"})
    ]
    # Group selectors use inventory precedence, independently for every peer.
    cases += [({}, {"worker-6": {"rke2_agent_group": "foreign"}}, COHERENT, None, False)]
    inventory = {"all": {"children": {}}}
    plays = []
    for index, (variables, overrides, failure, expected, check) in enumerate(cases):
        prefix = f"case{index}-"
        inventory["all"]["children"].update(_inventory(
            variables, overrides, prefix=prefix,
            groups=(f"cluster{index}", f"servers{index}", f"agents{index}"),
        ))
        plays.append({
            "name": f"Execution validator case {index}", "hosts": prefix + SERVERS[0],
            "gather_facts": False, "check_mode": check,
            "vars": {"expected_failure": failure},
            "tasks": [
                {"ansible.builtin.set_fact": {"accepted": False}},
                {"block": [
                    {"ansible.builtin.include_tasks": str(repo_root / "roles/rke2/tasks/execution_preflight.yml")},
                    {"ansible.builtin.set_fact": {"accepted": True}},
                ], "rescue": [{"ansible.builtin.assert": {"that": [
                    "ansible_failed_task.action == 'ansible.builtin.assert'",
                    "ansible_failed_task.name == expected_failure",
                ]}}]},
                {"ansible.builtin.assert": {"that": [f"accepted == {failure is None}"]}},
                *([{"ansible.builtin.assert": {"that": [
                    f"rke2_execution_worker_batch_size == {expected}",
                    "rke2_execution_worker_batch_size | type_debug == 'int'",
                    "rke2_execution_defaults.rke2_worker_batch_size == 1",
                    # include_vars must never promote public defaults over inventory.
                    f"rke2_worker_batch_size == {variables['rke2_worker_batch_size']}"
                    if "rke2_worker_batch_size" in variables else "rke2_worker_batch_size is undefined",
                ]}}] if failure is None else []),
            ],
        })
    for index, topology in enumerate(("overlap", "unclassified", "no-servers", "outside-cluster")):
        cluster, servers, agents = f"badcluster{index}", f"badservers{index}", f"badagents{index}"
        prefix = f"bad{index}-"
        members = _inventory(groups=(cluster, servers, agents), prefix=prefix)
        selected = prefix + WORKERS[0]
        if topology == "overlap":
            members[cluster]["children"][agents]["hosts"][prefix + SERVERS[0]] = {}
        elif topology == "unclassified":
            members[cluster]["hosts"] = {prefix + "unclassified": {}}
        elif topology == "no-servers":
            members[cluster]["children"][servers]["hosts"] = {}
        else:
            selected = prefix + "outsider"
            inventory["all"].setdefault("hosts", {})[selected] = {
                "ansible_connection": "local", "rke2_cluster_group": cluster,
                "rke2_server_group": servers, "rke2_agent_group": agents,
            }
        inventory["all"]["children"].update(members)
        plays.append({
            "name": f"Reject incomplete topology: {topology}", "hosts": selected,
            "gather_facts": False, "vars": {}, "tasks": [
                {"ansible.builtin.set_fact": {"accepted": False}},
                {"block": [
                    {"ansible.builtin.include_tasks": str(repo_root / "roles/rke2/tasks/execution_preflight.yml")},
                    {"ansible.builtin.set_fact": {"accepted": True}},
                ], "rescue": [{"ansible.builtin.assert": {"that": [
                    "ansible_failed_task.action == 'ansible.builtin.assert'",
                ]}}]},
                {"ansible.builtin.assert": {"that": ["not accepted"]}},
            ],
        })
    inventory_path, playbook = isolated_test_dir / "inventory.yml", isolated_test_dir / "validate.yml"
    _write_yaml(inventory_path, inventory)
    # Preserve defaults lookup from the real task-only entry point.
    for play in plays:
        play["vars"]["role_path"] = str(repo_root / "roles/rke2")
    _write_yaml(playbook, plays)
    result = command_runner.run(["ansible-playbook", "-i", inventory_path, playbook], timeout=120).assert_success()
    assert "changed=0" in result.stdout


@pytest.fixture
def execution_scenario(repo_root, isolated_test_dir, command_runner):
    root = isolated_test_dir
    role = root / "roles/rke2"
    shutil.copytree(repo_root / "roles/rke2/defaults", role / "defaults")
    (role / "tasks").mkdir()
    shutil.copyfile(repo_root / "roles/rke2/tasks/execution_preflight.yml", role / "tasks/execution_preflight.yml")
    # Keep the entire fixed playbook, including its four plays, host patterns,
    # scheduling expressions, fatal flags and guard order. Only local transport
    # policy/fact gathering changes; target operations are synthetic below.
    plays = yaml.safe_load((repo_root / "playbooks/rke2.yml").read_text())
    for play in plays:
        play.update(become=False, gather_facts=False)
    playbook = root / "playbooks/rke2.yml"
    _write_yaml(playbook, plays)
    for name in ("coredns_preflight", "ingress_preflight", "cni_preflight", "coredns_smoke", "cilium_profile"):
        _write_yaml(role / f"tasks/{name}.yml", [{
            "name": f"Record synthetic {name}", "execution_io": {"event": name},
        }])
    _write_yaml(root / "roles/firewalld/tasks/main.yml", [{
        "name": "Representative firewall prerequisite", "execution_io": {"event": "firewall"},
    }])
    production = yaml.safe_load((repo_root / "roles/rke2/tasks/main.yml").read_text())
    readiness = []
    for name in READINESS:
        task = copy.deepcopy(next(item for item in production if item["name"] == name))
        # Replace only native I/O; retain register, until, conditions, delegation,
        # changed_when and check_mode exactly. Retries are bounded for failures.
        action = "ansible.builtin.command" if "ansible.builtin.command" in task else "ansible.builtin.wait_for"
        task["execution_io"] = {"native": action, **task.pop(action)}
        if "retries" in task:
            task.update(retries=1, delay=0)
        readiness.append(task)
    _write_yaml(role / "tasks/main.yml", [
        {"name": "Enter representative node convergence", "execution_io": {"event": "enter"}},
        {"name": "Stage representative node configuration", "ansible.builtin.copy": {
            "content": "synthetic RKE2 configuration\n", "dest": str(root / "config-{{ inventory_hostname }}"),
            "mode": "0600",
        }, "notify": "Restart RKE2"},
        copy.deepcopy(next(item for item in production if item["name"] == "Apply pending RKE2 restart before readiness checks")),
        *readiness,
        {"name": "Leave representative node convergence", "execution_io": {"event": "leave"}},
    ])
    _write_yaml(role / "handlers/main.yml", [{
        "name": "Restart RKE2", "execution_io": {"event": "restart"}, "when": "not ansible_check_mode",
    }])
    plugins = root / "action_plugins"
    plugins.mkdir()
    (plugins / "execution_io.py").write_text('''import fcntl
import json
import time
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        args = self._task.args
        host = task_vars['inventory_hostname']
        event = args.get('event')
        if event is None:
            argv = args.get('argv', [])
            if args['native'] == 'ansible.builtin.wait_for':
                event = 'supervisor'
                assert args['port'] == 9345
            elif argv[0] == 'systemctl':
                assert argv[1] == 'is-active'
                assert argv[2] == ('rke2-server.service' if host.startswith('server-') else 'rke2-agent.service')
                event = 'service'
            elif '--raw=/readyz' in argv:
                event = 'api'
            else:
                assert argv[3:5] == ['get', 'node'], argv
                assert argv[6] == '-o=jsonpath={.status.conditions[?(@.type=="Ready")].status}'
                host = argv[5]
                event = 'ready'
            assert not self._task.check_mode
        if event == 'ready':
            # Make one member slower: the next pair must wait for *both* Ready
            # observations, rather than advancing when its faster peer returns.
            time.sleep(0.2 if host.endswith(('1', '3', '5')) else 0.01)
        record = {'host': host, 'event': event, 'time': time.monotonic()}
        with open(task_vars['test_events'], 'a') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            stream.write(json.dumps(record) + '\\n')
        if event == 'enter':
            # A real overlap window, independent of callback stdout interleaving.
            time.sleep(0.3)
            with open(task_vars['test_events'], 'a') as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                stream.write(json.dumps({'host': host, 'event': 'entered', 'time': time.monotonic()}) + '\\n')
        failure = task_vars.get('test_failure', '') == host + ':' + event
        result.update(changed=event == 'restart', rc=0,
                      stdout={'service': 'active', 'api': 'ok', 'ready': 'True'}.get(event, ''))
        if failure:
            # Exit zero but unhealthy output exercises production until predicates.
            result['stdout'] = 'unhealthy'
        return result
''')
    events = root / "events.jsonl"
    summary_dir = root / "summary"
    summary_dir.mkdir(mode=0o700)
    summary = summary_dir / "events.jsonl"
    inventory = root / "inventory.yml"

    def run(*, batch=None, check=False, failure="", overrides=None, limit=None, forks=9):
        variables = {"test_events": str(events), "test_failure": failure,
                     "ansible_ssh_private_key_file": "/synthetic/unused-local-key"}
        if batch is not None:
            variables["rke2_worker_batch_size"] = batch
        _write_yaml(inventory, {"all": {"children": _inventory(variables, overrides)}})
        events.write_text("")
        summary.write_text("")
        summary.chmod(0o600)
        result = command_runner.run([
            "ansible-playbook", "-i", inventory, playbook,
            *(["--check", "--diff"] if check else []),
            *(["--limit", limit] if limit else []),
        ], cwd=root, environment={
            "ANSIBLE_ROLES_PATH": str(root / "roles"),
            "ANSIBLE_ACTION_PLUGINS": str(plugins), "ANSIBLE_FORKS": str(forks),
            "ANSIBLE_CALLBACK_PLUGINS": str(repo_root / "plugins/callback"),
            "ANSIBLE_CALLBACKS_ENABLED": "platform_config_operation_summary",
            "PLATFORM_CONFIG_OPERATION_SUMMARY_PATH": str(summary),
            "PLATFORM_CONFIG_OPERATION_PHASE": "rke2-post-check" if check else "rke2-apply",
            "PLATFORM_CONFIG_OPERATION_PROGRESS": "true",
        }, timeout=120)
        observations = [json.loads(line) for line in events.read_text().splitlines()]
        records = [json.loads(line) for line in summary.read_text().splitlines()]
        return result, observations, records

    return run, root


def _intervals(events, hosts):
    return {host: (
        next(e["time"] for e in events if e["host"] == host and e["event"] == "enter"),
        next(e["time"] for e in events if e["host"] == host and e["event"] == "leave"),
    ) for host in hosts}


def _maximum_overlap(intervals):
    active = maximum = 0
    for _, delta in sorted([(start, 1) for start, _ in intervals.values()] +
                           [(end, -1) for _, end in intervals.values()]):
        active += delta
        maximum = max(maximum, active)
    assert active == 0
    return maximum


def _assert_summary(result, records, *, check, worker_batches, expected_changes=None):
    recaps = [r for r in records if r["kind"] == "recap"]
    assert {r["host"] for r in recaps} == set(NODES)
    assert len(recaps) == len(NODES)
    assert all(r["schema"] == 1 for r in records)
    assert not any(r["kind"] == "error" for r in records)
    for record in recaps:
        assert all(record["counters"][key] == 0 for key in ("failures", "unreachable", "rescued", "ignored"))
        if expected_changes is not None:
            assert record["counters"]["changed"] == expected_changes
    timings = [r for r in records if r["kind"] == "play-timing"]
    for group, batches in (("servers", 1 if check else 3), ("workers", worker_batches)):
        assert sum(r["group"] == group for r in timings) == batches
        for index in range(1, batches + 1):
            phase = "rke2-post-check" if check else "rke2-apply"
            assert result.stdout.count(f"START {phase} | {group} batch {index}\n") == 1
            assert result.stdout.count(f"END   {phase} | {group} batch {index} - ") == 1
    assert all(r["elapsed_seconds"] >= 0 for r in timings)


@pytest.mark.parametrize("batch,width", [(None, 1), (2, 2)], ids=["default-serial", "paired-workers"])
def test_apply_batches_wait_for_all_ready_and_post_check_is_zero_change(execution_scenario, batch, width):
    run, root = execution_scenario
    result, events, records = run(batch=batch)
    result.assert_success()
    servers, workers = _intervals(events, SERVERS), _intervals(events, WORKERS)
    assert _maximum_overlap(servers) == 1
    assert _maximum_overlap(workers) == width
    assert max(end for _, end in servers.values()) < min(start for start, _ in workers.values())
    for hosts in (SERVERS, WORKERS):
        batch_width = 1 if hosts == SERVERS else width
        for offset in range(0, len(hosts), batch_width):
            current, later = hosts[offset:offset + batch_width], hosts[offset + batch_width:]
            ready = [e["time"] for e in events if e["event"] == "ready" and e["host"] in current]
            assert len(ready) == len(current)
            if later:
                assert max(ready) < min(e["time"] for e in events if e["event"] == "enter" and e["host"] in later)
    for host in NODES:
        own = [e["event"] for e in events if e["host"] == host]
        assert own.index("restart") < own.index("service") < own.index("ready") < own.index("leave")
        assert (root / f"config-{host}").read_text() == "synthetic RKE2 configuration\n"
    dns = next(e["time"] for e in events if e["event"] == "coredns_smoke")
    assert dns > max(end for _, end in workers.values())
    before_roles, after_workers = [e["time"] for e in events if e["event"] == "cilium_profile"]
    assert before_roles < min(e["time"] for e in events if e["event"] == "firewall")
    assert after_workers > dns
    _assert_summary(result, records, check=False, worker_batches=6 // width)
    before = {host: (root / f"config-{host}").stat().st_mtime_ns for host in NODES}
    result, events, records = run(batch=batch, check=True)
    result.assert_success()
    assert not any(e["event"] in {"restart", "service", "api", "supervisor", "ready"} for e in events)
    assert before == {host: (root / f"config-{host}").stat().st_mtime_ns for host in NODES}
    assert _maximum_overlap(_intervals(events, SERVERS)) == 3
    assert _maximum_overlap(_intervals(events, WORKERS)) == 6
    _assert_summary(result, records, check=True, worker_batches=1, expected_changes=0)


def test_fresh_check_overlaps_without_configuration_or_restart(execution_scenario):
    run, root = execution_scenario
    result, events, records = run(batch=2, check=True, overrides={"worker-6": {
        "rke2_service_enabled": False, "rke2_service_state": "stopped",
    }})
    result.assert_success()
    assert not list(root.glob("config-*"))
    assert not any(e["event"] in {"restart", "service", "api", "supervisor", "ready"} for e in events)
    assert _maximum_overlap(_intervals(events, SERVERS)) == 3
    assert _maximum_overlap(_intervals(events, WORKERS)) == 6
    _assert_summary(result, records, check=True, worker_batches=1, expected_changes=1)


@pytest.mark.parametrize("failure", ["server-1:service", "server-1:api", "worker-2:service", "worker-2:ready"])
def test_readiness_failure_stops_next_batch_and_final_dns(execution_scenario, failure):
    run, root = execution_scenario
    result, events, records = run(batch=2, failure=failure)
    result.assert_failure()
    failed_host, failed_event = failure.split(":")
    assert any(e["host"] == failed_host and e["event"] == failed_event for e in events)
    forbidden = SERVERS[1:] + WORKERS if failed_host in SERVERS else WORKERS[2:]
    assert not any(e["host"] in forbidden and e["event"] in {"enter", "restart", "ready"} for e in events)
    assert not any(e["event"] == "coredns_smoke" for e in events)
    assert (root / f"config-{failed_host}").exists()  # Failure does not roll back staging.
    assert all(not (root / f"config-{host}").exists() for host in forbidden)
    assert {r["host"] for r in records if r["kind"] == "recap"} == set(NODES)
    assert any(r["kind"] == "recap" and r["host"] == failed_host and r["counters"]["failures"] == 1 for r in records)


@pytest.mark.parametrize("case", ["invalid-selected", "disagreeing-unselected", "stopped-unselected"])
def test_fixed_execution_guard_fails_before_any_other_guard_or_role(execution_scenario, case):
    run, root = execution_scenario
    batch, overrides, expected = {
        "invalid-selected": ("2", {}, BOUNDED),
        "disagreeing-unselected": (2, {"worker-6": {"rke2_worker_batch_size": 1}}, COHERENT),
        "stopped-unselected": (2, {"worker-6": {"rke2_service_state": "stopped"}}, RUNNING),
    }[case]
    result, events, _ = run(batch=batch, overrides=overrides, limit="server-1")
    result.assert_failure()
    assert expected in result.stdout
    assert events == []
    assert not list(root.glob("config-*"))


@pytest.mark.parametrize("limit", ["server-1", "worker-3,worker-4,worker-5"])
def test_valid_partial_limit_uses_an_admitted_selected_host(execution_scenario, limit):
    run, root = execution_scenario
    result, events, _ = run(batch=2, limit=limit)
    result.assert_success()
    selected = set(limit.split(","))
    assert {e["host"] for e in events if e["event"] == "enter"} == selected
    assert {path.name.removeprefix("config-") for path in root.glob("config-*")} == selected
    if len(selected) > 1:
        assert _maximum_overlap(_intervals(events, sorted(selected))) == 2
        assert result.stdout.count("START rke2-apply | workers batch ") == 2


def test_check_task_concurrency_is_bounded_by_forks(execution_scenario):
    run, root = execution_scenario
    result, events, records = run(check=True, forks=2)
    result.assert_success()
    assert not list(root.glob("config-*"))
    for hosts in (SERVERS, WORKERS):
        intervals = {host: (
            next(e["time"] for e in events if e["host"] == host and e["event"] == "enter"),
            next(e["time"] for e in events if e["host"] == host and e["event"] == "entered"),
        ) for host in hosts}
        assert _maximum_overlap(intervals) == 2
    _assert_summary(result, records, check=True, worker_batches=1, expected_changes=1)
