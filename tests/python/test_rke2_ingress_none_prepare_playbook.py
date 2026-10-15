"""Shipped preparation plays, real validators/writer and source-watcher I/O.

Reuse the migration's protected temporary filesystem and native-I/O double.
Only that double models reconciliation and VIP responses; no RKE2, Helm, TLS
endpoint or service is exercised. Installer evidence comes from the independent
native fixtures, never from the production preparation validator.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import stat
from types import SimpleNamespace

import pytest
import yaml

import test_rke2_ingress_none as frozen
from test_rke2_ingress_none import scenario  # noqa: F401 -- imported pytest fixture
from test_rke2_ingress_none_prepare_validation import (
    BOOTSTRAP,
    FULL_ARGS,
    RELEASES,
    managed_evidence,  # noqa: F401 -- imported pytest fixture
    proof,
)


HOSTS, SERVERS = frozen.HOSTS, frozen.SERVERS
MANIFESTS = "var/lib/rancher/rke2/server/manifests"
VIP = "192.0.2.100"
NOOP_MESSAGE = "Current release revision 2 does not match expected revision 1\n"


# Inserted into scenario's generated command module, after its native call()
# double. The complete probe (frozen target PLUS appended definitions) is already
# relocated before exec; _preparation_entry stays false in its inert namespace.
PREPARATION_IO = r'''
import hashlib

def trace(event, **fields):
    with (ROOT / 'prepare-io.jsonl').open('a') as stream:
        stream.write(json.dumps(dict(event=event, host=host, **fields)) + '\n')

def live_object(kind, name):
    return next(value for value in state['cluster']['objects']
                if value['kind'] == kind and value['metadata']['name'] == name
                and value['metadata'].get('namespace') == 'kube-system')

def reconcile_sources():
    # Native source watching, triggered by actual published bootstrap bytes on
    # the next API observation. Neither requests' candidates nor restarts drive
    # this model; missing writes cannot produce successful reconciliation.
    directory = ROOT / 'targets' / BOOTSTRAP_LITERAL / MANIFESTS_LITERAL
    for release, previous in list(state['watcher_seen'].items()):
        data = (directory / (release + '.yaml')).read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        if checksum == previous:
            continue
        if state.get('watcher_mode') == 'stalled':
            trace('watcher-stalled', release=release)
            continue
        source = yaml.safe_load(data)
        assert (source['apiVersion'], source['kind'], source['metadata']['name'],
                source['metadata']['namespace']) == (
                    'helm.cattle.io/v1', 'HelmChart', release, 'kube-system')
        chart = live_object('HelmChart', release)
        chart['spec'] = dict(driver='secret', failurePolicy='reinstall', **copy.deepcopy(source['spec']))
        live_object('Addon', release)['spec']['checksum'] = checksum

        # Reuse independently spelled native env/hash/projection/status evidence,
        # but derive arguments from the real file replayed by the source watcher.
        job, pod = copy.deepcopy(state['watcher_installers'][release])
        args = ['install', '--namespace', source['spec']['targetNamespace'],
                '--version', source['spec']['version']]
        flags = SET_FLAGS_LITERAL
        for key, value in sorted(source['spec'].get('set', {}).items()):
            args.extend([flags[key], key + '=' + value])
        job['spec']['template']['spec']['containers'][0]['args'] = args
        pod['spec']['containers'][0]['args'] = copy.deepcopy(args)
        if state.get('watcher_mode') == 'noop' and release == 'rke2-gitlab-apps':
            pod['status']['containerStatuses'][0]['state']['terminated']['message'] = NOOP_MESSAGE_LITERAL
        replaced = {(value['kind'], value['metadata']['name']) for value in (job, pod)}
        state['cluster']['objects'] = [value for value in state['cluster']['objects']
            if (value['kind'], value['metadata']['name']) not in replaced
            or value['metadata'].get('namespace') != 'kube-system']
        state['cluster']['objects'].extend([job, pod])
        chart['status'] = {'jobName': job['metadata']['name']}
        state['watcher_seen'][release] = checksum
        trace('source-watcher', release=release, checksum=checksum)
        persist()

migration_call = call
def call(argv, data=None, timeout=30, optional=False):
    trace('native', argv=argv)
    if argv[-2:] == ['get', '--raw=/readyz'] and '--server=https://' + VIP_LITERAL + ':6443' in argv:
        # No TLS bypass or synthetic readiness shortcut in the action/helper.
        # This is the sole VIP I/O double; the test asserts its complete TLS argv.
        return 'ok'
    for kind, group, plural in (('HelmChart', 'helm.cattle.io/v1', 'helmcharts'),
                                ('Addon', 'k3s.cattle.io/v1', 'addons')):
        for release in state['watcher_seen']:
            uri = '/apis/' + group + '/namespaces/kube-system/' + plural + '/' + release
            if argv[-2:] == ['get', '--raw=' + uri]:
                value = copy.deepcopy(live_object(kind, release))
                if kind == 'Addon':
                    # Lists retain canonical API evidence for the controller.
                    # Singular target GETs see the same virtual / as MANIFESTS.
                    value['spec']['source'] = str(target) + value['spec']['source']
                return json.dumps(value)
    return migration_call(argv, data=data, timeout=timeout, optional=optional)
'''


def _replace_once(text, old, new):
    assert text.count(old) == 1, f"scenario native-I/O integration point changed: {old!r}"
    return text.replace(old, new, 1)


def _object(snapshot, kind, name):
    return next(value for value in snapshot["objects"]
                if value["kind"] == kind and value["metadata"]["name"] == name)


def _snapshot(root):
    """Include directory creation, inodes, protected metadata and write times."""
    result = {}
    target = root / "targets"
    for path in (target, *target.rglob("*")):
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)
        result[str(path.relative_to(target))] = {
            "content": path.read_bytes() if stat.S_ISREG(info.st_mode) else None,
            "identity": (info.st_dev, info.st_ino),
            "metadata": (info.st_mode, info.st_uid, info.st_gid, info.st_nlink),
            "times": (info.st_mtime_ns, info.st_ctime_ns),
            "xattrs": {name: os.getxattr(path, name) for name in os.listxattr(path)},
        }
    return result


@pytest.fixture
def preparation_scenario(scenario, managed_evidence, namespace_root_runner):
    migration_run, root, state_path = scenario
    for relative in (
        "plugins/action/platform_rke2_ingress_none_prepare.py",
        "plugins/module_utils/platform_rke2_ingress_none_prepare.py",
        "roles/rke2/files/ingress_none_prepare_target.py",
        # Undo scenario's shortened migration-only polling: these tests never
        # migrate, and all three frozen helpers can remain byte-identical.
        "plugins/action/platform_rke2_ingress_none.py",
    ):
        shutil.copyfile(frozen.ROOT / relative, root / relative)
    for name in ("plan", "apply", "common"):
        relative = f"playbooks/rke2-ingress-none-prepare-{name}.yml"
        text = (frozen.ROOT / relative).read_text().replace("become: true", "become: false")
        if name == "common":
            text = _replace_once(text, "  tasks:\n",
                                 "  environment:\n    INGRESS_TEST_HOST: '{{ inventory_hostname }}'\n  tasks:\n")
            text = _replace_once(text, "range(36)", "range(2)")
        (root / relative).write_text(text)
    relative = "roles/rke2/tasks/ingress_none_prepare_verify.yml"
    (root / relative).write_text(_replace_once((frozen.ROOT / relative).read_text(), "seconds: 5", "seconds: 0"))
    for relative in (
        "plugins/action/platform_rke2_ingress_none.py",
        "plugins/module_utils/platform_rke2_ingress_none.py",
        "roles/rke2/files/ingress_none_target.py",
        "plugins/action/platform_rke2_ingress_none_startup.py",
    ):
        assert (root / relative).read_bytes() == (frozen.ROOT / relative).read_bytes()

    variables, _, observations = copy.deepcopy(managed_evidence)
    inventory = root / "inventory.yml"
    data = yaml.safe_load(inventory.read_text())
    groups = data["all"]["children"]["rke2_cluster"]["children"]
    for host in HOSTS:
        group = "rke2_servers" if host in SERVERS else "rke2_agents"
        if host in SERVERS:
            variables[host].update(rke2_kube_vip_api_vip=VIP, rke2_tls_sans=[VIP])
            # Preserve the full predecessor template, including join/token paths.
            observations[host]["config"] += f'tls-san:\n  - "{VIP}"\n'
        groups[group]["hosts"][host] = variables[host]
        target = root / "targets" / host
        (target / "etc/rancher/rke2/config.yaml").write_text(observations[host]["config"])
        for name, text in observations[host].get("manifests", {}).items():
            path = target / MANIFESTS / name
            path.write_text(text)
            path.chmod(0o644)
    inventory.write_text(yaml.safe_dump(data))

    initial_cluster = copy.deepcopy(observations[BOOTSTRAP]["cluster"])
    installers = {}
    for release in RELEASES:
        # The helper spells native arguments/hash preimages independently. Only
        # its API fixtures are reused; no planner/projection code makes success.
        snapshot = copy.deepcopy(initial_cluster)
        proof(snapshot, release, full=True)
        job = _object(snapshot, "Job", "helm-install-" + release)
        pod = _object(snapshot, "Pod", "helm-install-" + release + "-sample")
        pod["metadata"]["uid"] += "-after"
        installers[release] = [job, pod]
        path = root / "targets" / BOOTSTRAP / MANIFESTS / (release + ".yaml")
        os.setxattr(path, "user.preparation-test", ("preserved-" + release).encode())
    state = {
        "hosts": {host: {key: value for key, value in obs.items() if key != "cluster"}
                  for host, obs in observations.items()},
        "cluster": initial_cluster, "events": [], "watcher_installers": installers,
        "watcher_seen": {release: hashlib.sha256(
            (root / "targets" / BOOTSTRAP / MANIFESTS / (release + ".yaml")).read_bytes()).hexdigest()
                         for release in RELEASES},
    }
    state_path.write_text(json.dumps(state))

    module_path = root / "library/command.py"
    module = module_path.read_text()
    extra_io = (PREPARATION_IO.replace("BOOTSTRAP_LITERAL", repr(BOOTSTRAP))
                .replace("MANIFESTS_LITERAL", repr(MANIFESTS)).replace("VIP_LITERAL", repr(VIP))
                .replace("NOOP_MESSAGE_LITERAL", repr(NOOP_MESSAGE))
                .replace("SET_FLAGS_LITERAL", repr({
                    value.split("=", 1)[0]: flag for flag, value in zip(FULL_ARGS[::2], FULL_ARGS[1::2])
                })))
    module = _replace_once(module, "def opened(path, *args, **kwargs):", extra_io + "\ndef opened(path, *args, **kwargs):")
    module = _replace_once(module, "    if request['action'] == 'inspect':",
                           "    trace('request', action=request['action'])\n    if request['action'] == 'inspect':")
    module = _replace_once(module, "        output = namespace['cluster'](request['node'])",
                           "        reconcile_sources()\n        output = namespace['cluster'](request['node'])\n"
                           "    elif request['action'] in ('check-sources', 'prepare-sources'):\n"
                           "        output = namespace['prepare_sources'](request)\n"
                           "    elif request['action'] == 'verify-vip':\n"
                           "        output = namespace['preparation_vip'](request)")
    module = _replace_once(module, "    module.exit_json(changed=False, rc=0, stdout=json.dumps(output))",
                           "    trace('result', action=request['action'], result={key: output[key]\n"
                           "          for key in ('changed', 'files', 'ready') if key in output})\n"
                           "    module.exit_json(changed=False, rc=0, stdout=json.dumps(output))")
    module_path.write_text(module)

    trace_path = root / "prepare-io.jsonl"
    assert "CI_JOB_MANUAL" not in namespace_root_runner.command_runner.environment

    def run(mode="plan", *, check=False, manual=True, require_ready=False):
        trace_path.write_text("")
        environment = {
            "ANSIBLE_ACTION_PLUGINS": str(root / "plugins/action"),
            "ANSIBLE_MODULE_UTILS": str(root / "plugins/module_utils"),
            "ANSIBLE_LIBRARY": str(root / "library"), "ANSIBLE_ROLES_PATH": str(root / "roles"),
            "CI": "true", "GITLAB_CI": "true",
        }
        if manual:
            environment["CI_JOB_MANUAL"] = "true"
        result = namespace_root_runner.run([
            "ansible-playbook", "-i", inventory, root / f"playbooks/rke2-ingress-none-prepare-{mode}.yml",
            "--limit", "rke2_cluster", "--forks", "1", *(["--check"] if check else []),
            *(["--extra-vars", "rke2_ingress_none_prepare_require_ready=true"] if require_ready else []),
        ], environment=environment, timeout=180)
        if result.returncode and (root / "io-errors").exists():
            print((root / "io-errors").read_text())
        return result

    def migration_plan():
        trace_path.write_text("")
        return migration_run("plan", check=True)

    return SimpleNamespace(root=root, state_path=state_path, initial=copy.deepcopy(state),
                           run=run, migration_plan=migration_plan,
                           trace=lambda: [json.loads(line) for line in trace_path.read_text().splitlines()])


def _success(result, changes=None):
    result.assert_success()
    recap = result.stdout.split("PLAY RECAP", 1)[1]
    rows = dict(re.findall(r"(?m)^(\S+)\s+:\s+(.*)$", recap))
    assert set(rows) == set(HOSTS), result.diagnostics()
    for host, row in rows.items():
        counts = {key: int(value) for key, value in re.findall(r"(\w+)=(\d+)", row)}
        assert counts["changed"] == (changes or {}).get(host, 0), result.diagnostics()
        assert all(counts[key] == 0 for key in ("failed", "unreachable", "ignored", "rescued")), result.diagnostics()
    output = result.stdout + result.stderr
    for private in ("configuration_sha256", "spec_sha256", "chart_specs", "valuesContent",
                    "synthetic managed source", "uid-chart-", "Upgrading helm chart"):
        assert private not in output


def _no_lifecycle(case):
    state = json.loads(case.state_path.read_text())
    assert state["hosts"] == case.initial["hosts"]  # Includes every invocation/service field.
    assert state["events"] == []
    assert not any(frozen.journal(case.root, host).parent.exists() for host in HOSTS)
    for event in case.trace():
        if event["event"] == "request":
            assert event["action"] in {"inspect", "cluster", "check-sources", "prepare-sources", "verify-vip"}
        if event["event"] == "native":
            argv = event["argv"]
            if argv[0] == "systemctl":
                assert argv[1] == "show"
            assert not set(argv) & {"delete", "apply", "patch", "replace", "create", "restart", "start", "stop"}


def _vip(case, passes):
    calls = [event for event in case.trace() if event["event"] == "native"
             and f"--server=https://{VIP}:6443" in event["argv"]]
    assert [event["host"] for event in calls] == SERVERS * passes
    for event in calls:
        assert event["argv"] == [
            str(case.root / "targets" / event["host"] / "var/lib/rancher/rke2/bin/kubectl"),
            "--kubeconfig=/etc/rancher/rke2/rke2.yaml", "--request-timeout=20s", "--cache-dir=/dev/null",
            f"--server=https://{VIP}:6443", "get", "--raw=/readyz",
        ]


def _published_sources(case, before):
    after = _snapshot(case.root)
    selected = {f"{BOOTSTRAP}/{MANIFESTS}/{release}.yaml" for release in RELEASES}
    assert set(after) == set(before)  # No new journal directories or retained temporaries.
    for name in set(before) - selected - {f"{BOOTSTRAP}/{MANIFESTS}"}:
        assert after[name] == before[name], name  # Includes every full host config.
    for name in selected:
        old, new = before[name], after[name]
        source, prepared = yaml.safe_load(old["content"]), yaml.safe_load(new["content"])
        assert prepared["spec"].pop("set") == frozen.NATIVE_GLOBALS
        assert source["spec"].pop("set") == {"global.systemDefaultIngressClass": "traefik"}
        assert prepared == source  # All source fields, including explicit false, preserved.
        assert new["identity"] != old["identity"]
        # Ownership here is viewed outside unshare; the real target requires 0:0.
        assert new["metadata"] == old["metadata"] == (stat.S_IFREG | 0o644, os.geteuid(), os.getegid(), 1)
        assert new["xattrs"] == old["xattrs"] and new["xattrs"]
    return after


def _reconciled(case, *, noop=False):
    state = json.loads(case.state_path.read_text())
    cluster, before = state["cluster"], case.initial["cluster"]
    changed = set()
    for release in RELEASES:
        chart, old = (_object(snapshot, "HelmChart", release) for snapshot in (cluster, before))
        assert chart["metadata"] == old["metadata"]
        expected = copy.deepcopy(old["spec"])
        expected["set"] = copy.deepcopy(frozen.NATIVE_GLOBALS)
        if release != "kube-vip":
            expected["createNamespace"] = False
        assert chart["spec"] == expected
        addon = _object(cluster, "Addon", release)
        original_addon = _object(before, "Addon", release)
        content = (case.root / "targets" / BOOTSTRAP / MANIFESTS / (release + ".yaml")).read_bytes()
        assert addon == dict(original_addon, spec=dict(original_addon["spec"], checksum=hashlib.sha256(content).hexdigest()))
        job = _object(cluster, "Job", "helm-install-" + release)
        pod = _object(cluster, "Pod", "helm-install-" + release + "-sample")
        for value in (job, pod):
            assert value["metadata"]["uid"] != _object(before, value["kind"], value["metadata"]["name"])["metadata"]["uid"]
        assert job["metadata"]["ownerReferences"][0]["uid"] == chart["metadata"]["uid"]
        assert pod["metadata"]["ownerReferences"][0]["uid"] == job["metadata"]["uid"]
        args = ["install", "--namespace", chart["spec"]["targetNamespace"], "--version", chart["spec"]["version"], *FULL_ARGS]
        assert job["spec"]["template"]["spec"]["containers"][0]["args"] == args
        assert pod["spec"]["containers"][0]["args"] == args
        assert job["status"] == {"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]}
        assert pod["status"]["phase"] == "Succeeded"
        assert pod["status"]["containerStatuses"][0]["state"]["terminated"] == {
            "exitCode": 0, "message": NOOP_MESSAGE if noop and release == "rke2-gitlab-apps" else "Upgrading helm chart\n",
        }
        changed.update((value["kind"], value["metadata"]["name"]) for value in (chart, addon, job, pod))
    assert len(cluster["objects"]) == len(before["objects"])

    def remaining(snapshot):
        return [value for value in snapshot["objects"]
                if (value["kind"], value["metadata"]["name"]) not in changed]

    assert remaining(cluster) == remaining(before)
    assert {key: value for key, value in cluster.items() if key != "objects"} == {
        key: value for key, value in before.items() if key != "objects"
    }


def test_plan_apply_replay_and_existing_migration_plan(preparation_scenario):
    case = preparation_scenario
    before = _snapshot(case.root)
    case.run(check=True, manual=False, require_ready=True).assert_failure()
    assert _snapshot(case.root) == before
    assert not any(event.get("action") == "prepare-sources" for event in case.trace())
    for check in (False, True):
        result = case.run(check=check, manual=False)
        _success(result)
        assert "ready: false" in result.stdout and "proposed_changes:" in result.stdout
        assert all("HelmChart/kube-system/" + release in result.stdout for release in RELEASES)
        assert _snapshot(case.root) == before
        assert json.loads(case.state_path.read_text()) == case.initial
        assert not any(event.get("action") == "prepare-sources" for event in case.trace())
        checks = {event["host"]: event["result"] for event in case.trace()
                  if event["event"] == "result" and event["action"] == "check-sources"}
        assert checks == {host: {"changed": False, "files": 0} for host in SERVERS}
        endpoints = [f"--raw=/apis/{group}/namespaces/kube-system/{plural}/{release}"
                     for release in RELEASES for group, plural in (
                         ("helm.cattle.io/v1", "helmcharts"), ("k3s.cattle.io/v1", "addons"))]
        gets = [(event["host"], event["argv"][-1]) for event in case.trace()
                if event["event"] == "native" and event["argv"][-1] in endpoints]
        assert gets == [(BOOTSTRAP, endpoint) for endpoint in endpoints]
        _vip(case, 1)
        _no_lifecycle(case)

    _success(case.run("apply"), {BOOTSTRAP: 1})
    after = _published_sources(case, before)
    _reconciled(case)
    assert [event["release"] for event in case.trace() if event["event"] == "source-watcher"] == list(RELEASES)
    results = {event["host"]: event["result"] for event in case.trace()
               if event["event"] == "result" and event["action"] == "prepare-sources"}
    assert results == {host: {"changed": host == BOOTSTRAP, "files": 3 if host == BOOTSTRAP else 0} for host in SERVERS}
    requests = [(event["action"], event["host"]) for event in case.trace() if event["event"] == "request"]
    barrier = [(action, host) for action in ("check-sources", "verify-vip") for host in SERVERS]
    assert all(requests.index(entry) < requests.index(("prepare-sources", BOOTSTRAP)) for entry in barrier)
    _vip(case, 2)
    _no_lifecycle(case)

    state = case.state_path.read_bytes()
    replay = case.run("apply")  # A real second apply, not --check.
    _success(replay)
    assert "ready: true" in replay.stdout and "proposed_changes: []" in replay.stdout
    assert _snapshot(case.root) == after and case.state_path.read_bytes() == state
    results = [event["result"] for event in case.trace()
               if event["event"] == "result" and event["action"] == "prepare-sources"]
    assert results == [{"changed": False, "files": 0}] * len(SERVERS)
    assert not any(event["event"] == "source-watcher" for event in case.trace())
    _vip(case, 2)
    _no_lifecycle(case)

    _success(case.run(check=True, manual=False, require_ready=True))
    assert _snapshot(case.root) == after and case.state_path.read_bytes() == state

    result = case.migration_plan()
    _success(result)
    assert "status: ready" in result.stdout
    assert "Reject unqualified HelmChart startup changes before a fresh migration" in result.stdout
    assert _snapshot(case.root) == after and case.state_path.read_bytes() == state
    _no_lifecycle(case)


@pytest.mark.parametrize("blocker", ["last-server", "missing-manual"])
def test_prewrite_barrier(preparation_scenario, blocker):
    case = preparation_scenario
    if blocker == "last-server":
        inventory = case.root / "inventory.yml"
        data = yaml.safe_load(inventory.read_text())
        hostvars = data["all"]["children"]["rke2_cluster"]["children"]["rke2_servers"]["hosts"]
        hostvars[SERVERS[-1]]["rke2_extra_config"] = {"cluster-domain": "other.example.test"}
        inventory.write_text(yaml.safe_dump(data))
        path = case.root / "targets" / SERVERS[-1] / "etc/rancher/rke2/config.yaml"
        # Frozen preflight still matches the full rendered config; preparation's
        # all-server startup qualification must reject the last peer's domain.
        path.write_text(path.read_text() + 'cluster-domain: "other.example.test"\n')
    before, state = _snapshot(case.root), case.state_path.read_bytes()
    result = case.run("apply", manual=blocker != "missing-manual").assert_failure()
    assert "Admit only exact missing globals in fixed managed sources" in result.stdout
    assert "Publish only authenticated candidate sources" not in result.stdout
    assert _snapshot(case.root) == before and case.state_path.read_bytes() == state
    requests = [event for event in case.trace() if event["event"] == "request"]
    assert {event["host"] for event in requests if event["action"] == "inspect"} == set(HOSTS)
    assert {event["host"] for event in requests if event["action"] == "cluster"} == set(SERVERS)
    assert not any(event["action"] in ("check-sources", "prepare-sources", "verify-vip") for event in requests)
    _no_lifecycle(case)


@pytest.mark.parametrize("failure,reason", [
    pytest.param("stalled", "preserved-resource-drift", id="watcher-stalled"),
    pytest.param("noop", "preparation-job-no-apply-proof", id="installer-noop"),
])
def test_bounded_reconciliation_failure_retains_sources(preparation_scenario, failure, reason):
    case = preparation_scenario
    frozen.update_state(case.state_path, watcher_mode=failure)
    before = _snapshot(case.root)
    result = case.run("apply").assert_failure()
    assert "Require actual source replay and successful native Helm completion" in result.stdout
    assert "Preparation did not qualify" in result.stdout and "retain the sources" in result.stdout
    assert reason in result.stdout
    _published_sources(case, before)
    requests = [event for event in case.trace() if event["event"] == "request"]
    for host in HOSTS:
        # Initial preflight plus exactly two fresh bounded reconciliation checks.
        assert sum(event["action"] == "inspect" and event["host"] == host for event in requests) == 3
        if host in SERVERS:
            assert sum(event["action"] == "cluster" and event["host"] == host for event in requests) == 3
            assert sum(event["action"] == "prepare-sources" and event["host"] == host for event in requests) == 1
    if failure == "stalled":
        assert json.loads(case.state_path.read_text())["cluster"] == case.initial["cluster"]
        assert not any(event["event"] == "source-watcher" for event in case.trace())
        assert any(event["event"] == "watcher-stalled" for event in case.trace())
    else:
        _reconciled(case, noop=True)  # Exit zero / Complete cannot stand in for real apply proof.
    _vip(case, 1)  # The failed bounded assertion prevents the final VIP pass.
    _no_lifecycle(case)
