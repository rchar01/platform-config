from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from test_pki_host_local_lifecycle_helper import (
    REQUEST_ID, SERVICE, TARGET, lifecycle_case,  # noqa: F401
    prepare_and_install_target_response, private_file, result_json,
    target_activate_args, target_candidate_args, tree_snapshot,
)
from test_pki_host_local_request_helper import RequestScenario


PKI = "pki_host_local_certificate_"
IMAGE = "mirror.example.invalid/project-zot/zot@sha256:48b0c11c8c61a07246e047f22e02aad615816683fd8d8073b2862fb7ed0a3cc0"
OLD_IMAGE = "ghcr.io/project-zot/zot:v2.1.17"
NAMES = ["approvers.allowed_signers", "policy", "requesters.allowed_signers", "responses.allowed_signers"]

# Native filesystem operations remain native after canonical target path relocation.
# Only inherited sandbox ancestors, mount observations, systemd and Podman are
# doubled. Every lifecycle command executes the unchanged signed-state helper.
TARGET_WRAPPER = r'''
import json, os, pathlib, stat, subprocess, sys
root = pathlib.Path(sys.argv[1])
settings = json.loads((root / 'settings.json').read_text())
scenario = json.loads((root / 'scenario.json').read_text())
native_run = subprocess.run
def log(argv):
    with (root / 'calls').open('a') as stream:
        stream.write(json.dumps(argv) + '\n')
def relocate(path):
    if isinstance(path, (str, pathlib.Path)):
        path = str(path)
        for prefix, replacement in settings['paths'].items():
            if path == prefix or path.startswith(prefix + '/'):
                return replacement + path[len(prefix):]
    return path
def run(argv, **kw):
    argv = list(argv)
    log(argv)
    command = argv[3:] if argv[0] == '/usr/bin/timeout' else argv
    if command[0] == 'systemctl':
        assert command == ['systemctl', 'show', '--all', 'zot.service', '--property=LoadState,ActiveState,SubState,UnitFileState'], command
        unit = scenario.get('unit', ['masked', 'inactive', 'dead', 'masked'])
        output = ''.join(k + '=' + v + '\n' for k, v in zip(
            ['LoadState', 'ActiveState', 'SubState', 'UnitFileState'], unit))
        return subprocess.CompletedProcess(argv, scenario.get('systemctl_rc', 0), output, scenario.get('systemctl_stderr', ''))
    if command[0] == '/usr/bin/podman':
        operation = command[1:3]
        if command[1] == 'ps':
            assert command == ['/usr/bin/podman', 'ps', '--all', '--format=json']
            return subprocess.CompletedProcess(argv, scenario.get('podman_rc', 0), json.dumps(scenario.get('containers', [])), '')
        if operation == ['image', 'exists']:
            return subprocess.CompletedProcess(argv, 0 if (root / 'image-ready').exists() else 1, '', '')
        if command[1] == 'pull':
            assert command[2:5] == ['--tls-verify=true', '--platform', 'linux/' + settings['architecture']]
            if scenario.get('pull_failure'):
                return subprocess.CompletedProcess(argv, 125, '', 'fixture pull failed')
            (root / 'image-ready').touch()
            return subprocess.CompletedProcess(argv, 0, 'pulled', '')
        assert operation == ['image', 'inspect'], command
        output = [dict(Id='a' * 64, Os='linux', Architecture=settings['architecture'],
                       RepoTags=[], RepoDigests=[command[-1]])]
        if scenario.get('image_drift'):
            output[0]['RepoDigests'] = []
        return subprocess.CompletedProcess(argv, 0, json.dumps(output), '')
    if command[0] == '/usr/local/libexec/platform-pki-host-local-lifecycle':
        command = [settings['helper'], *command[1:]]
        if scenario.get('recovery_failure') and command[1] == 'target-recover':
            return subprocess.CompletedProcess(argv, 1, '', 'fixture recovery failed')
        if command[1] == 'zot-custody':
            # This frozen entry reads the canonical config directly rather than
            # through its other entries' existing test path hook. Relocate only
            # that read; all custody/authentication logic remains native.
            code = """import importlib.machinery, importlib.util, os, sys
loader = importlib.machinery.SourceFileLoader('native_lifecycle', sys.argv[1])
spec = importlib.util.spec_from_loader(loader.name, loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
read_path = module.read_path
module.read_path = lambda path, *a, **kw: read_path(os.environ['PLATFORM_PKI_LIFECYCLE_TEST_ZOT_CONFIG'] if path == '/etc/zot/config.json' else path, *a, **kw)
sys.argv = sys.argv[1:]
sys.exit(module.main())
"""
            command = [sys.executable, '-c', code, *command]
        result = native_run(command, **kw)
        if result.returncode:
            sys.stderr.write(result.stderr)
        return result
    assert command[0] in ['/usr/bin/uname', '/usr/bin/python3', 'ssh-keygen', 'openssl'], command
    if command[0] == '/usr/bin/python3':
        command = [sys.executable, *command[1:]]
    return native_run(command, **kw)
argv = sys.argv[2:]
if argv[0] == '/usr/bin/timeout':
    argv = argv[3:]
if argv[:3] == ['/usr/bin/python3', '-I', '-c']:
    argv = ['python3', *argv[2:]]
if argv[:2] != ['python3', '-c']:
    result = run(argv, capture_output=True, text=True, input=sys.stdin.read())
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    sys.exit(result.returncode)
code, arguments = argv[2], argv[3:]
native_lstat, native_open, native_listdir = os.lstat, os.open, os.listdir
ancestors = set(root.parents)
def lstat(path, *a, **kw):
    if str(path) in {'/usr', '/usr/local', '/usr/local/libexec', '/etc', '/etc/containers'}:
        return native_lstat(root)
    info = native_lstat(relocate(path), *a, **kw)
    if pathlib.Path(path) in ancestors:
        fields = list(info)
        fields[0], fields[4], fields[5] = stat.S_IFDIR | 0o755, 0, 0
        return os.stat_result(fields)
    return info
os.lstat = lstat
os.open = lambda path, *a, **kw: native_open(relocate(path), *a, **kw)
os.listdir = lambda path: native_listdir(relocate(path))
native_ismount = os.path.ismount
os.path.ismount = lambda path: (not scenario.get('unmounted', False)) if path == settings['mount'] else native_ismount(path)
subprocess.run = run
sys.argv = ['-c', *arguments]
exec(compile(code, '<shipped-stopped-repair-probe>', 'exec'), {'__name__': '__main__'})
'''


@pytest.fixture
def stopped_repair(repo_root, isolated_test_dir, namespace_root_runner, lifecycle_case):
    root, case = isolated_test_dir, lifecycle_case
    project = root / "project"
    plays = project / "playbooks"
    plays.mkdir(parents=True)
    for name in ("registry-stopped-repair.yml", "registry-operation-preflight.yml"):
        shutil.copy(repo_root / "playbooks" / name, plays / name)
    for role in ("pki_host_local_certificate", "zot_registry", "storage_volume"):
        shutil.copytree(repo_root / "roles" / role, project / "roles" / role,
                        ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(repo_root / "playbooks/maintenance", plays / "maintenance")
    (project / "plugins").symlink_to(repo_root / "plugins", target_is_directory=True)
    sources = root / "sources"
    sources.mkdir(mode=0o700)
    trust = case.state / "trust/reviewed-v1"
    for name in NAMES:
        shutil.copy(trust / name, sources / name)
    shutil.copy(case.reviewed_ca, sources / "ca.crt")
    helper = private_file(root / "installed-helper", case.helper.read_bytes(), 0o755)
    tls = case.root / "zot/tls"
    tls.mkdir(mode=0o700)
    mount = case.root / "volume"
    mount.mkdir()
    data = mount / "data"
    data.mkdir()
    quadlet_dir = case.root / "quadlet"
    quadlet_dir.mkdir()
    quadlet = quadlet_dir / "zot.container"
    ca = private_file(case.root / "zot/validation-ca.crt", case.reviewed_ca.read_bytes(), 0o644)
    values = {
        PKI + "transport": "filesystem", PKI + "operation": "issue",
        PKI + "service": SERVICE, PKI + "target": TARGET,
        PKI + "requester_principal": TARGET, PKI + "response_principal": "test-response",
        PKI + "state_root": str(case.state), PKI + "pending_root": str(case.pending_root),
        PKI + "versions_root": str(case.versions_root), PKI + "trust_id": "reviewed-v1",
        PKI + "trust_paths": {name: str(trust / name) for name in NAMES},
        PKI + "trust_sources": {name: str(sources / name) for name in NAMES},
        PKI + "trust_sha256": {name: hashlib.sha256((trust / name).read_bytes()).hexdigest() for name in NAMES},
        PKI + "common_name": "registry.test", PKI + "dns_sans": ["registry.test", TARGET],
        PKI + "ip_sans": ["192.0.2.61"], PKI + "minimum_remaining_lifetime_seconds": 3600,
        PKI + "reviewed_ca_source": str(sources / "ca.crt"),
        PKI + "reviewed_ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
        PKI + "reviewed_ca_target_path": "/etc/zot/validation-ca.crt", PKI + "reviewed_ca_mode": "0644",
        "zot_registry_tls_host_local_state_root": str(case.state),
        "zot_registry_tls_host_local_pending_root": str(case.pending_root),
        "zot_registry_tls_host_local_versions_root": str(case.versions_root),
        "zot_registry_tls_host_local_service": SERVICE,
        "zot_registry_tls_host_local_target": TARGET,
        "zot_registry_image": IMAGE, "zot_registry_data_dir": str(data),
        "storage_volumes": [{"mountpoint": str(mount), "vg_name": "registry", "lv_name": "data"}],
    }
    defaults = {}
    for role in ("zot_registry", "pki_host_local_certificate"):
        defaults.update(yaml.safe_load((repo_root / "roles" / role / "defaults/main.yml").read_text()))
    render = root / "render.yml"
    render.write_text(yaml.safe_dump([{
        "hosts": "localhost", "gather_facts": False, "connection": "local",
        "vars": {**defaults, **values, "zot_registry_image": OLD_IMAGE,
                 "zot_registry_tls_effective_cert_path": "{{ zot_registry_tls_cert_path }}",
                 "zot_registry_tls_effective_key_path": "{{ zot_registry_tls_key_path }}"},
        "tasks": [{"ansible.builtin.template": {
            "src": str(repo_root / "roles/zot_registry/templates" / template),
            "dest": str(destination), "mode": "0644"}}
            for template, destination in (("config.json.j2", case.zot_config), ("zot.container.j2", quadlet))],
    }]))
    namespace_root_runner.run(["ansible-playbook", "-i", "localhost,", render]).assert_success()
    prepare_and_install_target_response(case)
    result_json(case.run(target_activate_args(case)))
    private_file(case.local_observation, case.local_observation.read_text().replace(case.certificate_sha256, "f" * 64))
    # Interrupt immediately before terminal publication, after the native rollback
    # wrote its not-activated journal. No receipt/history exists to make status
    # authenticate the candidate for us: this is the critical journal-only case.
    interrupt = '''import importlib.machinery, importlib.util, os, sys
loader = importlib.machinery.SourceFileLoader('native_lifecycle', sys.argv[1])
spec = importlib.util.spec_from_loader(loader.name, loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
write_new_at = module.write_new_at
def interrupted_write(parent, name, *a, **kw):
    if name == 'target-terminal':
        os._exit(91)
    return write_new_at(parent, name, *a, **kw)
module.write_new_at = interrupted_write
sys.argv = sys.argv[1:]
sys.exit(module.main())
'''
    failed = case.run([
        "python3", "-c", interrupt,
        *case.common("target-activate-complete", config=True), *target_candidate_args(case),
        "--endpoint", "https://registry.test/v2/", "--reviewed-ca", case.reviewed_ca,
    ])
    failed.assert_failure()
    assert failed.returncode == 91, failed.diagnostics()
    assert (case.state / "activation-journal").exists()
    assert not (case.state / "target-terminal").exists()
    status = result_json(case.run([*case.common("target-status", config=True), *target_candidate_args(case)]))
    assert (status["status"], status["required_action"]) == ("not-activated", "recover")
    # The failed startup has been stopped/remasked by its owning orchestration.
    private_file(case.systemctl, '#!/bin/sh\ncase "$1" in\nis-active) echo inactive; exit 3;;\nis-enabled) echo masked; exit 1;;\n*) exit 99;;\nesac\n', 0o755)
    settings = {
        "helper": str(helper), "mount": str(mount),
        "architecture": {"x86_64": "amd64", "aarch64": "arm64", "ppc64le": "ppc64le", "s390x": "s390x"}[os.uname().machine],
        "paths": {"/etc/zot": str(case.root / "zot"),
                  "/etc/containers/systemd": str(quadlet_dir),
                  "/usr/local/libexec/platform-pki-host-local-lifecycle": str(helper)},
    }
    (root / "settings.json").write_text(json.dumps(settings))
    (root / "scenario.json").write_text("{}")
    wrapper = root / "target.py"
    wrapper.write_text(TARGET_WRAPPER)
    podman = private_file(root / "podman", "#!/bin/sh\nexit 99\n", 0o755)
    plugins = root / "action_plugins"
    plugins.mkdir()
    (plugins / "repair_systemd.py").write_text('''
import json
from pathlib import Path
from ansible.plugins.action import ActionBase
class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        assert self._task.args == {'daemon_reload': True}
        assert not self._task.check_mode
        root = Path(task_vars['fixture_root'])
        with (root / 'calls').open('a') as log:
            log.write(json.dumps(['daemon-reload']) + '\\n')
        return dict(changed=True, failed=json.loads((root / 'scenario.json').read_text()).get('reload_failure', False))
''')
    # Exercise the shipped storage verifier with structured mount/device observations.
    (plugins / "repair_storage.py").write_text('''
import json
from ansible.plugins.action import ActionBase
class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        args = self._task.args
        if 'path' in args:
            return dict(changed=False, stat=dict(exists=True, isdir=True, islnk=False, isblk=True))
        argv = args['argv']
        if argv[0] == 'lsblk':
            return dict(changed=False, rc=0, stdout='253:1')
        assert argv[0] == 'findmnt', argv
        rows = [dict(options='rw,nosuid,nodev,relatime')] if argv[-1] == 'OPTIONS' else [
            dict(target=argv[argv.index('--mountpoint') + 1], source='/dev/mapper/registry-data',
                 fstype='xfs', fsroot='/', **{'maj:min': '253:1'})]
        return dict(changed=False, rc=0, stdout=json.dumps(dict(filesystems=rows)))
''')
    for path in (plays / "maintenance/tasks/storage-volumes-verify-mount.yml",
                 project / "roles/storage_volume/tasks/verify_mountpoint.yml"):
        tasks = yaml.safe_load(path.read_text())
        for task in tasks:
            for module in ("ansible.builtin.command", "ansible.builtin.stat"):
                if module in task:
                    task["repair_storage"] = task.pop(module)
        path.write_text(yaml.safe_dump(tasks, sort_keys=False))

    def walk(tasks):
        for task in tasks:
            yield task
            for key in ("block", "rescue", "always"):
                yield from walk(task.get(key, []))

    for path in [*(project / "roles/pki_host_local_certificate/tasks").glob("registry_stopped_repair*.yml"),
                 project / "roles/zot_registry/tasks/image.yml"]:
        tasks = yaml.safe_load(path.read_text())
        for task in walk(tasks):
            if "ansible.builtin.stat" in task:
                assert task["ansible.builtin.stat"]["path"] == "/usr/bin/podman"
                task["ansible.builtin.stat"]["path"] = str(podman)
            if "ansible.builtin.command" in task and task.get("delegate_to") != "localhost":
                command = task["ansible.builtin.command"]
                original = command["argv"]
                prefix = ["python3", str(wrapper), str(root)]
                command["argv"] = prefix + original if isinstance(original, list) else "{{ " + repr(prefix) + " + (" + original.strip()[2:-2] + ") }}"
            if "ansible.builtin.systemd_service" in task:
                task["repair_systemd"] = task.pop("ansible.builtin.systemd_service")
            if "ansible.builtin.template" in task:
                task["ansible.builtin.template"]["dest"] = str(quadlet)
        path.write_text(yaml.safe_dump(tasks, sort_keys=False))

    def calls():
        return [json.loads(line) for line in (root / "calls").read_text().splitlines()] if (root / "calls").exists() else []

    def snapshot():
        return tree_snapshot(case.state), tree_snapshot(case.root / "zot"), tree_snapshot(quadlet_dir), tree_snapshot(mount)

    def run(*, check=False, scenario=None, overrides=None, limit=TARGET):
        (root / "scenario.json").write_text(json.dumps(scenario or {}))
        inventory = root / "inventory.yml"
        inventory.write_text(yaml.safe_dump({"all": {
            "vars": {"ansible_connection": "local", "ansible_become": False, "fixture_root": str(root)},
            "children": {"registry": {"hosts": {TARGET: {**values, **(overrides or {})}}},
                         **{group: {"hosts": {TARGET: {}}} for group in ("rocky", "container_hosts", "storage_volume_hosts")}},
        }}))
        return namespace_root_runner.run([
            "ansible-playbook", "-i", inventory, plays / "registry-stopped-repair.yml", "--limit", limit,
            *(["--check", "--diff"] if check else []),
        ], timeout=120, environment={**case.environment(), "ANSIBLE_ACTION_PLUGINS": str(plugins) + os.pathsep + str(repo_root / "plugins/action")})

    inputs = {
        "image": IMAGE, "state": str(case.state), "pending": str(case.pending_root),
        "versions": str(case.versions_root), "service": SERVICE, "target": TARGET,
        "trust_id": "reviewed-v1", "trust_paths": values[PKI + "trust_paths"],
        "trust_sha256": values[PKI + "trust_sha256"], "common_name": "registry.test",
        "dns_sans": ["registry.test", TARGET], "ip_sans": ["192.0.2.61"], "minimum_lifetime": 3600,
        "helper": "/usr/local/libexec/platform-pki-host-local-lifecycle",
        "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
        "config": "/etc/zot/config.json", "config_sha256": hashlib.sha256(case.zot_config.read_bytes()).hexdigest(),
        "cert": "/etc/zot/tls/tls.crt", "key": "/etc/zot/tls/tls.key",
        "quadlet": "/etc/containers/systemd/zot.container",
        "quadlet_sha256": hashlib.sha256(quadlet.read_text().replace(OLD_IMAGE, IMAGE).encode()).hexdigest(),
        "predecessor_sha256": hashlib.sha256(quadlet.read_bytes()).hexdigest(),
        "data": str(data), "mount": str(mount), "ca": "/etc/zot/validation-ca.crt",
        "ca_mode": "0644", "ca_sha256": values[PKI + "reviewed_ca_sha256"],
    }

    def probe(*, scenario=None, overrides=None):
        (root / "scenario.json").write_text(json.dumps(scenario or {}))
        code = (repo_root / "roles/pki_host_local_certificate/files/registry-stopped-repair-preflight.py").read_text()
        return namespace_root_runner.run([
            "python3", wrapper, root, "python3", "-c", code, json.dumps({**inputs, **(overrides or {})}),
        ], environment=case.environment())

    return SimpleNamespace(run=run, probe=probe, calls=calls, snapshot=snapshot, case=case, root=root,
                           values=values, quadlet=quadlet, helper=helper, sources=sources,
                           trust=trust, data=data, ca=ca, wrapper=wrapper)


def mutation_calls(calls):
    return [call for call in calls if 'target-recover' in call or 'pull' in call or call == ['daemon-reload']]


def test_stopped_repair_check_apply_and_real_zero_change_replay(stopped_repair):
    repair = stopped_repair
    before = repair.snapshot()
    original = repair.quadlet.read_text()
    retained_pending = tree_snapshot(repair.case.pending_root)
    retained_versions = tree_snapshot(repair.case.versions_root)
    config = repair.case.zot_config.read_bytes()
    checked = repair.run(check=True)
    checked.assert_success()
    assert "Predict terminal failure publication in check mode" in checked.stdout
    assert "changed=3" in checked.stdout
    assert repair.snapshot() == before
    assert mutation_calls(repair.calls()) == []
    assert not (repair.root / "image-ready").exists()

    applied = repair.run()
    applied.assert_success()
    assert repair.quadlet.read_text() == original.replace("Image=" + OLD_IMAGE, "Image=" + IMAGE)
    assert "changed=3" in applied.stdout
    assert len([call for call in repair.calls() if 'target-recover' in call]) == 1
    mutations = mutation_calls(repair.calls())
    assert len(mutations) == 3
    assert 'pull' in mutations[0] and 'target-recover' in mutations[1]
    assert mutations[2] == ['daemon-reload']
    case = repair.case
    status = result_json(case.run([*case.common("target-status", config=True), *target_candidate_args(case)]))
    assert (status["status"], status["required_action"]) == ("not-activated", "none")
    assert not (case.state / "active").exists()
    assert not (case.state / "activation-journal").exists()
    assert (case.versions_root / REQUEST_ID / "tls.crt").exists()
    assert tree_snapshot(case.pending_root) == retained_pending
    assert tree_snapshot(case.versions_root) == retained_versions
    assert case.zot_config.read_bytes() == config
    after = repair.snapshot()
    replay = repair.run()
    replay.assert_success()
    assert "changed=0" in replay.stdout
    assert repair.snapshot() == after
    assert len([call for call in repair.calls() if 'target-recover' in call]) == 1
    assert len([call for call in repair.calls() if 'pull' in call]) == 1
    assert len([call for call in repair.calls() if call == ['daemon-reload']]) == 2
    mutations = mutation_calls(repair.calls())
    post_check = repair.run(check=True)
    post_check.assert_success()
    assert "changed=0" in post_check.stdout
    assert repair.snapshot() == after
    assert mutation_calls(repair.calls()) == mutations


@pytest.mark.parametrize("scenario", [
    {"pull_failure": True}, {"image_drift": True}, {"recovery_failure": True},
])
def test_stopped_repair_failed_image_or_recovery_never_publishes(stopped_repair, scenario):
    repair = stopped_repair
    before = repair.snapshot()
    repair.run(scenario=scenario).assert_failure()
    assert repair.snapshot() == before
    assert ['daemon-reload'] not in repair.calls()
    recoveries = [call for call in repair.calls() if 'target-recover' in call]
    assert len(recoveries) == int(bool(scenario.get('recovery_failure')))


@pytest.mark.parametrize("case", [
    "active", "pending-extra", "version-extra", "request-signature", "certificate", "response", "response-signature",
    "config", "quadlet", "trust", "ca", "helper", "source-digest", "source-mode",
    "symlink", "hardlink", "file-mode", "unsafe-parent", "data", "unmounted",
    "container", "loaded", "running", "failed", "systemctl-error", "podman-error",
])
def test_stopped_repair_rejects_unsafe_or_unauthenticated_before_image(stopped_repair, case):
    repair = stopped_repair
    scenario = {}
    if case == "active":
        private_file(repair.case.state / "active", "unexpected retained owner\n")
    elif case in {"pending-extra", "version-extra"}:
        parent = repair.case.pending_root if case == "pending-extra" else repair.case.versions_root
        (parent / ("e" * 32)).mkdir(mode=0o700)
    elif case == "request-signature":
        private_file(repair.case.pending / "request.sig", "invalid signature\n")
    elif case == "certificate":
        private_file(repair.case.versions_root / REQUEST_ID / "tls.crt", "invalid certificate\n")
    elif case in {"response", "response-signature"}:
        private_file(repair.case.versions_root / REQUEST_ID / ("response" if case == "response" else "response.sig"), "invalid signed response\n")
    elif case in {"config", "quadlet", "trust", "ca", "helper", "source-digest"}:
        path = {"config": repair.case.zot_config, "quadlet": repair.quadlet,
                "trust": repair.trust / "policy", "ca": repair.ca, "helper": repair.helper,
                "source-digest": repair.sources / "policy"}[case]
        path.write_bytes(path.read_bytes() + b"drift\n")
    elif case == "source-mode":
        (repair.sources / "policy").chmod(0o644)
    elif case == "symlink":
        repair.quadlet.rename(repair.quadlet.with_suffix(".real"))
        repair.quadlet.symlink_to(repair.quadlet.with_suffix(".real"))
    elif case == "hardlink":
        os.link(repair.quadlet, repair.quadlet.with_suffix(".hardlink"))
    elif case == "file-mode":
        repair.quadlet.chmod(0o666)
    elif case == "unsafe-parent":
        repair.quadlet.parent.chmod(0o777)
    elif case == "data":
        (repair.data / "blob").touch()
    elif case == "unmounted":
        scenario["unmounted"] = True
    elif case == "container":
        scenario["containers"] = [{"Names": ["unrelated-retained-container"]}]
    elif case in {"loaded", "running", "failed"}:
        scenario["unit"] = {"loaded": ["loaded", "inactive", "dead", "disabled"],
                            "running": ["loaded", "active", "running", "enabled"],
                            "failed": ["masked", "failed", "failed", "masked"]}[case]
    else:
        scenario["systemctl_rc" if case == "systemctl-error" else "podman_rc"] = 1
    if case in {"request-signature", "response", "response-signature", "certificate"}:
        # The frozen journal-only status reader still reports this as recoverable.
        # Rejection therefore must come from the new real candidate authenticator.
        lifecycle = repair.case
        status = result_json(lifecycle.run([
            *lifecycle.common("target-status", config=True), *target_candidate_args(lifecycle),
        ]))
        assert (status["status"], status["required_action"]) == ("not-activated", "recover")
    before = repair.snapshot()
    orchestration_cases = {
        "source-digest", "source-mode", "config", "request-signature",
        "response", "response-signature", "certificate",
    }
    result = repair.run(scenario=scenario) if case in orchestration_cases else repair.probe(scenario=scenario)
    result.assert_failure()
    assert repair.snapshot() == before
    assert mutation_calls(repair.calls()) == []
    assert not any('image' in call for call in repair.calls())


def test_stopped_repair_native_input_matrix_is_read_only(stopped_repair):
    repair = stopped_repair
    before = repair.snapshot()
    for overrides in (
        {"image": OLD_IMAGE}, {"image": IMAGE[:-1] + "1"},
        {"quadlet": "/etc/containers/systemd/other.container"},
        {"mount": str(repair.root / "unrelated")},
        {"data": str(repair.data) + "/../data"},
    ):
        repair.probe(overrides=overrides).assert_failure()
        assert repair.snapshot() == before
    repair.probe().assert_success()


def test_stopped_repair_allows_fresh_signed_issue_preserving_failed_certificate(stopped_repair, repo_root):
    repair, case = stopped_repair, stopped_repair.case
    repair.run().assert_success()
    old_pending = tree_snapshot(case.pending)
    old_version = tree_snapshot(case.versions_root / REQUEST_ID)
    history = (case.state / "target-terminal-history" / REQUEST_ID).read_bytes()
    request = RequestScenario(
        runner=case.runner, helper=repo_root / "roles/pki_host_local_certificate/files/platform-pki-host-local-request",
        work=repair.root, trust=repair.trust, state=case.state, pending=case.pending_root,
        signing_key=case.signing_key, current_cert=case.reviewed_ca, current_digest="none",
        trust_digests=repair.values[PKI + "trust_sha256"],
    )
    argv = ["registry.test" if value == "registry.test.example" else value for value in request.helper_argv()]
    issued = result_json(case.run(argv))
    assert issued["request_id"] != REQUEST_ID
    fresh = case.pending_root / issued["request_id"]
    fields = dict(line.split("=", 1) for line in (fresh / "request").read_text().splitlines())
    assert fields["operation"] == "issue"
    assert fields["predecessor_request_id"] == fields["current_cert_sha256"] == "none"
    status = result_json(case.run([*case.common("target-status", config=True), *target_candidate_args(case)]))
    assert (status["request_id"], status["status"]) == (issued["request_id"], "request-pending")
    assert tree_snapshot(case.pending) == old_pending
    assert tree_snapshot(case.versions_root / REQUEST_ID) == old_version
    assert (case.state / "target-terminal-history" / REQUEST_ID).read_bytes() == history
    after_request = repair.snapshot()
    repair.probe().assert_failure()
    assert repair.snapshot() == after_request


def test_stopped_repair_reload_failure_retains_exact_successor_for_replay(stopped_repair):
    repair = stopped_repair
    repair.run(scenario={"reload_failure": True}).assert_failure()
    assert "Image=" + IMAGE in repair.quadlet.read_text()
    assert not (repair.case.state / "activation-journal").exists()
    before = repair.snapshot()
    repair.run().assert_success()
    assert repair.snapshot() == before
    assert len([call for call in repair.calls() if 'target-recover' in call]) == 1


def test_stopped_repair_requires_literal_host_before_native_probe(stopped_repair):
    repair = stopped_repair
    repair.run(limit="registry").assert_failure()
    assert repair.calls() == []
