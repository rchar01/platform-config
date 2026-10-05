from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest
import yaml


ROLE = "roles/openbao_haproxy"
PLAY = "playbooks/openbao-haproxy-local-prepare.yml"
HOSTS = [f"bao-{i}" for i in range(1, 4)]
LOOPBACK = 'rule family="ipv4" source address="127.0.0.1/32" port port="8200" protocol="tcp" accept'

# Only target I/O is replaced in disposable copies. The play, source validators,
# templates, active custody, nested activation/CA/firewall guards and barriers are
# shipped code. No real service, target file or firewall is touched by this fixture.
ACTION = r'''
import base64
import hashlib
import json
from pathlib import Path
from ansible.plugins.action import ActionBase

def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        v, a = task_vars, self._task.args
        kind = self._task.action.removeprefix('fixture_')
        host = v['inventory_hostname']
        path = Path(v['fixture_root']) / (host + '.json')
        with (Path(v['fixture_root']) / 'events').open('a') as log:
            log.write(json.dumps(dict(host=host, kind=kind, args=a,
                                     check=self._task.check_mode, task=self._task.name)) + '\n')
        if kind == 'seed':
            path.write_text(json.dumps(a))
            return dict(changed=False)
        if kind == 'setup':
            return dict(changed=False, ansible_facts={'ansible_architecture': 'x86_64',
                        'ansible_python': {'executable': v['ansible_python_interpreter']}})
        state = json.loads(path.read_text())
        files = state['files']
        if kind == 'stat':
            p = a['path']
            directory = p in ('/etc/haproxy', '/etc/openbao/tls-versions',
                              '/etc/openbao/tls-versions/' + 'a' * 32)
            link = p == '/run/systemd/generator/multi-user.target.wants/openbao.service'
            mode = '0755' if p == '/etc/haproxy' else '0750' if directory else (
                '0600' if p.endswith('openbao-bootstrap.json') else '0640' if p.endswith(
                    ('haproxy.cfg', 'listener.hcl', 'tls.key')) else '0644')
            gid = 1000 if p.endswith(('listener.hcl', 'tls.key')) or directory and p != '/etc/haproxy' else 0
            result = dict(exists=True, isreg=not directory and not link, isdir=directory,
                          islnk=link, uid=0, gid=gid, pw_name='root', gr_name='root', mode=mode,
                          nlink=2 if directory else 1, size=len(files.get(p, '')), checksum=sha(files.get(p, '')))
            if link:
                result['lnk_source'] = '/run/systemd/generator/openbao.service'
            return dict(changed=False, stat=result)
        if kind == 'slurp':
            return dict(changed=False, content=base64.b64encode(files[a.get('path', a.get('src'))].encode()).decode())
        if kind == 'service_facts':
            return dict(changed=False, ansible_facts={'services': {'openbao.service': {'state': 'running'}}})
        if kind in ('template', 'copy', 'firewalld'):
            if kind == 'template':
                assert a['validate'] == '/usr/sbin/haproxy -c -f %s'
                value = v['_openbao_haproxy_local_current_config']
                changed = files[a['dest']] != value
                files[a['dest']] = value
            elif kind == 'copy':
                assert a['dest'] == '/var/lib/platform-config/openbao-haproxy-firewalld.yml'
                changed = files[a['dest']] != a['content']
                files[a['dest']] = a['content']
            else:
                assert a == dict(rich_rule=v['_openbao_haproxy_local_added_rule'], permanent=True,
                                 immediate=False, offline=True, state='enabled')
                changed = a['rich_rule'] not in state['rules']
                if changed:
                    state['rules'].append(a['rich_rule'])
            if not self._task.check_mode:
                path.write_text(json.dumps(state))
            return dict(changed=changed)
        assert kind == 'command', kind
        assert self._task.check_mode is False, self._task.name
        argv = a['argv']
        rc, stdout = 0, ''
        if len(argv) > 2 and 'Stopped HAProxy preparation refused:' in argv[2]:
            if state.get('target_failure'):
                return dict(failed=True, rc=1, stdout='', msg='retained edge state')
            values = json.loads(argv[3])
            stdout = json.dumps({name: sha(files[p]) for name, p, mode in values['files']})
        elif argv[0] == '/usr/bin/podman':
            stdout = json.dumps([{'State': {'Running': True}, 'ImageName': self._templar.template(v['openbao_image'])}])
        elif argv[0] == 'rpm':
            stdout = state.get('package', v['openbao_haproxy_package_nevra'])
        elif argv[0] == '/usr/sbin/haproxy':
            assert argv == ['/usr/sbin/haproxy', '-c', '-f', '/etc/haproxy/haproxy.cfg']
        elif argv[-1] == 'import firewall':
            pass
        elif argv[:2] == ['systemctl', 'is-active']:
            rc, stdout = 3, 'inactive'
        elif argv[:2] == ['systemctl', 'is-enabled']:
            rc, stdout = 1, 'disabled'
        elif argv == ['firewall-offline-cmd', '--check-config']:
            stdout = 'success'
        else:
            assert argv[0] == 'firewall-offline-cmd' and argv[1].startswith('--query-rich-rule='), argv
            found = argv[1].removeprefix('--query-rich-rule=') in state['rules']
            rc, stdout = (0, 'yes') if found else (1, 'no')
        return dict(changed=False, rc=rc, stdout=stdout, failed=rc != 0)
'''


@pytest.fixture
def preparation(repo_root, tmp_path, command_runner):
    root = tmp_path / "fixture"
    root.mkdir()
    for name in ("openbao", "openbao_haproxy"):
        shutil.copytree(repo_root / "roles" / name, root / "roles" / name)
    plugins = root / "action_plugins"
    plugins.mkdir()
    kinds = ("seed", "stat", "slurp", "command", "service_facts", "copy", "template", "firewalld", "setup")
    for kind in kinds:
        (plugins / f"fixture_{kind}.py").write_text(ACTION)
    # Exercise the real controller descriptor action; replace only its remote stat.
    (plugins / "fixture_reviewed_ca.py").write_text(
        "import importlib.util, sys\n"
        f"sys.path.insert(0, {str(plugins)!r})\n"
        f"spec = importlib.util.spec_from_file_location('reviewed_ca', {str(repo_root / 'plugins/action/platform_pki_reviewed_ca.py')!r})\n"
        "module = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(module)\n"
        "from fixture_stat import ActionModule as Target\n"
        "class ActionModule(module.ActionModule):\n"
        "    def _execute_module(self, module_name, module_args, task_vars, **kwargs):\n"
        "        assert module_name == 'ansible.legacy.stat'\n"
        "        self._task.action = 'fixture_stat'\n"
        "        self._task.args = module_args\n"
        "        return Target.run(self, task_vars=task_vars)\n"
    )
    for path in (root / "roles").glob("*/tasks/*.yml"):
        text = path.read_text()
        for kind in kinds[1:]:
            text = text.replace(f"ansible.builtin.{kind}:", f"fixture_{kind}:")
        text = text.replace("ansible.posix.firewalld:", "fixture_firewalld:")
        text = text.replace("platform_pki_reviewed_ca:", "fixture_reviewed_ca:")
        path.write_text(text)

    ca = tmp_path / "pki/export/ansible/ca/root-ca.crt"
    ca.parent.mkdir(parents=True)
    ca.write_text("Synthetic public CA\n")
    ca.chmod(0o600)
    ca_sha = hashlib.sha256(ca.read_bytes()).hexdigest()
    variables = {
        "ansible_connection": "local", "ansible_python_interpreter": sys.executable,
        "ansible_facts": {"architecture": "x86_64", "python": {"executable": sys.executable}},
        "fixture_root": str(root), "openbao_enabled": True, "openbao_service_enabled": True,
        "openbao_service_state": "started", "openbao_edge_vip_only": True, "openbao_active_status_via_ssh": True,
        "openbao_haproxy_enabled": True, "keepalived_vip_enabled": True,
        "openbao_haproxy_package_nevra": "haproxy-0:3.0.5-6.el10_2.1.x86_64",
        "openbao_haproxy_selinux_manage": False,
        "openbao_haproxy_client_allowed_sources": ["198.51.100.0/24", "127.0.0.1/32"],
        "firewalld_service_enabled": False, "firewalld_service_state": "stopped",
        "openbao_service_dns": "bao.example.invalid", "openbao_service_vip": "192.0.2.10",
        "openbao_tls_ca_src": str(ca), "openbao_tls_ca_sha256": ca_sha,
        "openbao_cluster_members": [dict(name=h, node_id=h, address=f"192.0.2.{i}",
                                         dns=f"{h}.example.invalid") for i, h in enumerate(HOSTS, 1)],
        "pki_host_local_certificate_state_root": "/var/lib/platform-config/pki/openbao",
        "pki_host_local_certificate_pending_root": "/var/lib/platform-config/pki/openbao/pending",
        "pki_host_local_certificate_versions_root": "/etc/openbao/tls-versions",
        "pki_host_local_certificate_service": "openbao-{{ inventory_hostname }}",
        "pki_host_local_certificate_target": "{{ inventory_hostname }}",
        "pki_host_local_certificate_service_adapter": "openbao-pristine-v1",
        "pki_host_local_certificate_service_unit": "openbao.service",
        "pki_host_local_certificate_service_config_path": "/etc/openbao/listener.hcl",
        "pki_host_local_certificate_reviewed_ca_target_path": "/etc/platform-config/openbao-validation-ca.crt",
        "pki_host_local_certificate_openbao_node_dns": "{{ openbao_node_dns }}",
        "pki_host_local_certificate_openbao_node_address": "{{ openbao_node_address }}",
    }
    inventory = root / "inventory.yml"
    inventory.write_text(yaml.safe_dump({"all": {"vars": variables, "children": {"openbao": {"hosts": {
        h: dict(openbao_node_name=h, openbao_node_address=f"192.0.2.{i}", openbao_node_dns=f"{h}.example.invalid")
        for i, h in enumerate(HOSTS, 1)
    }}, "rocky": {"hosts": dict.fromkeys(HOSTS, {})}}}}))
    command_runner.environment.update(
        ANSIBLE_ROLES_PATH=str(root / "roles"), ANSIBLE_ACTION_PLUGINS=str(plugins),
        PLATFORM_INFRASTRUCTURE_CONFIG_DIR=str(tmp_path / "config"),
    )
    # Seed actual source renders without executing any preparation guard or write.
    seed = root / "seed.yml"
    base = root / "roles/openbao/templates"
    haproxy = root / "roles/openbao_haproxy"
    def render(path):
        return "{{ lookup('ansible.builtin.template', '" + str(path) + "') }}"
    files = {
        "/etc/openbao/openbao.hcl": render(base / "openbao.hcl.j2"),
        "/etc/containers/systemd/openbao.container": render(base / "openbao.container.j2"),
        "/etc/openbao/audit.hcl": render(base / "audit.hcl.j2"),
        "/etc/openbao/listener.hcl": "{{ lookup('ansible.builtin.template', '" + str(base / "listener.hcl.j2")
        + "') | replace('/openbao/config/tls/tls.crt', '/openbao/config/tls-versions/" + "a" * 32
        + "/fullchain.crt') | replace('/openbao/config/tls/tls.key', '/openbao/config/tls-versions/" + "a" * 32 + "/tls.key') }}",
        "/etc/openbao/tls/ca.crt": ca.read_text(), "/etc/haproxy/openbao-ca.crt": ca.read_text(),
        str(ca): ca.read_text(),
        "/etc/openbao/tls-versions/" + "a" * 32 + "/fullchain.crt": "synthetic certificate",
        "/etc/openbao/tls-versions/" + "a" * 32 + "/tls.key": "synthetic key",
    }
    # Loading defaults in the fixture never alters the production include chain.
    defaults = yaml.safe_load((root / "roles/openbao/defaults/main.yml").read_text())
    seed_defaults = {k: v for k, v in defaults.items() if k not in (
        "openbao_node_name", "openbao_node_address", "openbao_node_dns")}
    hap_defaults = yaml.safe_load((haproxy / "defaults/main.yml").read_text())
    (haproxy / "tasks/fixture_seed.yml").write_text(yaml.safe_dump([
        {"ansible.builtin.include_tasks": "firewall_rules.yml"},
        {"ansible.builtin.set_fact": {"fixture_files": {**files,
            "/etc/haproxy/haproxy.cfg": render(haproxy / "templates/haproxy.cfg.j2"),
            "/var/lib/platform-config/openbao-haproxy-firewalld.yml":
            "{{ {'rich_rules': openbao_haproxy_current_firewalld_rules | sort} | to_nice_yaml }}"}}},
        {"fixture_seed": {"files": "{{ fixture_files }}", "rules": "{{ openbao_haproxy_current_firewalld_rules }}"}},
    ]))
    seed.write_text(yaml.safe_dump([{
        "hosts": "openbao", "gather_facts": False,
        "vars": {**seed_defaults, **hap_defaults, **variables,
                 "openbao_haproxy_client_allowed_sources": ["198.51.100.0/24"]},
        "tasks": [{"ansible.builtin.include_role": {"name": "openbao_haproxy", "tasks_from": "fixture_seed.yml"}}],
    }]))
    command_runner.run(["ansible-playbook", "-i", str(inventory), str(seed)], timeout=45).assert_success()
    original = {}
    for host in HOSTS:
        path = root / f"{host}.json"
        state = json.loads(path.read_text())
        files = state["files"]
        def sha(path):
            return hashlib.sha256(files[path].encode()).hexdigest()
        marker = dict(schema=1, state="active", inventory_hosts=HOSTS, inventory_host=host, node_id=host,
                      cluster_id="synthetic-cluster", cluster_signature="b" * 64,
                      image_digest=defaults["openbao_image_digest"],
                      audit_config_checksum=sha("/etc/openbao/audit.hcl"),
                      quadlet_checksum=sha("/etc/containers/systemd/openbao.container"),
                      ca_checksum=ca_sha,
                      certificate_checksum=sha("/etc/openbao/tls-versions/" + "a" * 32 + "/fullchain.crt"),
                      key_checksum=sha("/etc/openbao/tls-versions/" + "a" * 32 + "/tls.key"))
        marker["config_checksum"] = hashlib.sha256(json.dumps({
            "base_config_sha256": sha("/etc/openbao/openbao.hcl"),
            "listener_sha256": sha("/etc/openbao/listener.hcl"),
        }).encode()).hexdigest()
        files["/var/lib/platform-config/openbao-bootstrap.json"] = json.dumps(marker)
        path.write_text(json.dumps(state))
        original[host] = state
    play = yaml.safe_load((repo_root / PLAY).read_text())
    play[0]["become"] = False
    # Supply synthetic target facts; all other production tasks remain present.
    play[0]["tasks"] = [{"fixture_setup": {}}
                        if "ansible.builtin.setup" in t else t for t in play[0]["tasks"]]
    entry = root / "prepare.yml"
    entry.write_text(yaml.safe_dump(play))
    (root / "events").write_text("")
    return SimpleNamespace(root=root, inventory=inventory, entry=entry, original=original,
                           runner=command_runner, variables=variables, play=play, ca=ca)


def run(preparation, *args):
    return preparation.runner.run([
        "ansible-playbook", "-i", str(preparation.inventory), str(preparation.entry),
        "--limit", ",".join(HOSTS), *args,
    ], timeout=90)


def events(preparation):
    return [json.loads(line) for line in (preparation.root / "events").read_text().splitlines()]


def test_local_prepare_check_apply_replay_and_postcheck(preparation):
    p = preparation
    before = {h: (p.root / f"{h}.json").read_bytes() for h in HOSTS}
    result = run(p, "--check").assert_success()
    assert result.stdout.count("changed=3") == 3, result.diagnostics()
    assert before == {h: (p.root / f"{h}.json").read_bytes() for h in HOSTS}
    run(p).assert_success()
    after = {h: (p.root / f"{h}.json").read_bytes() for h in HOSTS}
    for host in HOSTS:
        state = json.loads(after[host])
        assert sorted(state["rules"]) == sorted(p.original[host]["rules"] + [LOOPBACK])
        config = state["files"]["/etc/haproxy/haproxy.cfg"]
        assert config.replace("198.51.100.0/24 127.0.0.1/32", "198.51.100.0/24") == (
            p.original[host]["files"]["/etc/haproxy/haproxy.cfg"])
        changes = [e["kind"] for e in events(p) if e["host"] == host and not e["check"]
                   and e["kind"] in ("template", "firewalld", "copy")]
        assert changes == ["template", "firewalld", "copy"]
    for args in ((), ("--check",)):
        result = run(p, *args).assert_success()
        assert result.stdout.count("changed=0") == 3, result.diagnostics()
        assert after == {h: (p.root / f"{h}.json").read_bytes() for h in HOSTS}
    assert any(e["task"] == "Validate staged OpenBao HAProxy configuration" for e in events(p))
    assert any(e["task"] == "Inspect active OpenBao container state" for e in events(p))


def test_local_prepare_batches_invalid_intent_through_real_validators(preparation):
    p = preparation
    source = yaml.safe_load((p.root / ROLE / "tasks/local_prepare_source.yml").read_text())
    # One Ansible process for the input matrix, with actual source/role assertions.
    cases = [{"openbao_edge_vip_only": v} for v in (False, "true", 1)] + [
        {"firewalld_service_enabled": "false"}, {"firewalld_service_enabled": True},
        {"firewalld_service_state": "started"}, {"openbao_haproxy_activation_ready": True},
        {"openbao_keepalived_activation_ready": "false"}, {"openbao_keepalived_activation_ready": True},
        {"keepalived_vip_service_enabled": True}, {"openbao_haproxy_service_enabled": True},
        {"openbao_haproxy_firewalld_manage": False},
        {"openbao_active_status_via_ssh": False}, {"openbao_haproxy_client_port": 8300},
        {"openbao_haproxy_firewalld_manifest_path": "/var/lib/platform-config/other.yml"},
        {"openbao_haproxy_client_allowed_sources": ["198.51.100.0/24"]},
        {"openbao_haproxy_client_allowed_sources": ["127.0.0.1/32"]},
        {"openbao_haproxy_client_allowed_sources": ["198.51.100.0/24", "127.0.0.1/32", "127.0.0.1/32"]},
        {"openbao_haproxy_client_allowed_sources": ["999.1.1.1/32", "127.0.0.1/32"]},
        {"openbao_haproxy_config_path": "/etc/haproxy/other.cfg"},
    ]
    tasks = []
    for case in cases:
        tasks.append({"block": source[:2] + [{"ansible.builtin.fail": {"msg": "INVALID ACCEPTED"}}],
                      "vars": case,
                      "rescue": [{"ansible.builtin.assert": {"that": "ansible_failed_result.msg != 'INVALID ACCEPTED'"}}]})
    (p.root / ROLE / "tasks/fixture_inputs.yml").write_text(yaml.safe_dump(tasks))
    play = copy.deepcopy(p.play)
    play[0]["tasks"] = [{"ansible.builtin.include_role": {
        "name": "openbao_haproxy", "tasks_from": "fixture_inputs.yml"}}]
    p.entry.write_text(yaml.safe_dump(play))
    run(p).assert_success()
    assert not events(p)


def test_local_prepare_all_host_barrier_rejects_partial_and_foreign_state(preparation):
    p = preparation
    for damage in ("mixed", "partial-config", "partial-rule", "source-drift", "foreign-manifest", "edge-state", "package"):
        for host, state in p.original.items():
            (p.root / f"{host}.json").write_text(json.dumps(state))
        state = copy.deepcopy(p.original[HOSTS[-1]])
        files = state["files"]
        if damage in ("mixed", "partial-config"):
            files["/etc/haproxy/haproxy.cfg"] = files["/etc/haproxy/haproxy.cfg"].replace(
                "src 198.51.100.0/24", "src 198.51.100.0/24 127.0.0.1/32")
            if damage == "mixed":
                state["rules"].append(LOOPBACK)
                # Match Ansible's to_nice_yaml indentation and wrapping.
                files["/var/lib/platform-config/openbao-haproxy-firewalld.yml"] = yaml.safe_dump(
                    {"rich_rules": sorted(state["rules"])}, indent=4, width=80, allow_unicode=True)
        elif damage == "partial-rule":
            state["rules"].append(LOOPBACK)
        elif damage == "source-drift":
            files["/etc/openbao/openbao.hcl"] += "# foreign source\n"
            marker = json.loads(files["/var/lib/platform-config/openbao-bootstrap.json"])
            marker["config_checksum"] = hashlib.sha256(json.dumps({
                "base_config_sha256": hashlib.sha256(files["/etc/openbao/openbao.hcl"].encode()).hexdigest(),
                "listener_sha256": hashlib.sha256(files["/etc/openbao/listener.hcl"].encode()).hexdigest(),
            }).encode()).hexdigest()
            files["/var/lib/platform-config/openbao-bootstrap.json"] = json.dumps(marker)
        elif damage == "foreign-manifest":
            files["/var/lib/platform-config/openbao-haproxy-firewalld.yml"] += "foreign: true\n"
        elif damage == "edge-state":
            state["target_failure"] = True
        else:
            state["package"] = "unexpected-package"
        (p.root / f"{HOSTS[-1]}.json").write_text(json.dumps(state))
        (p.root / "events").write_text("")
        result = run(p).assert_failure()
        assert not any(e["kind"] in ("copy", "template", "firewalld") for e in events(p)), result.diagnostics()
        if damage == "mixed":
            assert "Require complete homogeneous three-host preparation evidence" in result.stdout, result.diagnostics()
        if damage == "source-drift":
            assert "Active OpenBao source or marker-bound CA differs" in result.stdout, result.diagnostics()
    for host, state in p.original.items():
        (p.root / f"{host}.json").write_text(json.dumps(state))
    (p.root / "events").write_text("")
    run(p, "--limit", HOSTS[0]).assert_failure()
    assert not events(p)  # Scope rejection precedes even target facts.
    p.ca.write_text("Conflicting controller CA\n")
    result = run(p).assert_failure()
    assert "digest mismatch" in result.stdout, result.diagnostics()
    assert not any(e["kind"] in ("copy", "template", "firewalld") for e in events(p))


def test_local_prepare_native_guard_rejects_retained_and_unsafe_state(repo_root, tmp_path, monkeypatch, capsys):
    task = yaml.safe_load((repo_root / ROLE / "tasks/local_prepare_target.yml").read_text())[0]
    code = compile(task["ansible.builtin.command"]["argv"][2], "local_prepare_target.yml", "exec")
    config = tmp_path / "config"
    config.write_bytes(b"synthetic configuration\n")
    config.chmod(0o640)
    ca = tmp_path / "ca"
    ca.write_bytes(b"synthetic public CA\n")
    ca.chmod(0o644)
    values = dict(vip="192.0.2.10", node="192.0.2.1", stats="127.0.0.1", ports=[8200, 8404],
                  files=[["config", str(config), 0o640], ["ca", str(ca), 0o644], ["source_ca", str(ca), 0o644]],
                  ca_sha256=hashlib.sha256(ca.read_bytes()).hexdigest())
    original_lstat, original_fstat = Path.lstat, os.fstat
    case = "ready"

    def metadata(info, *, directory=False):
        fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
        fields.update(st_uid=0, st_gid=0)
        if directory:
            fields["st_mode"] = stat.S_IFDIR | 0o755
        return SimpleNamespace(**fields)

    def lstat(path):
        if str(path) == "/var/lib/platform-config/openbao-edge-guard":
            return metadata(original_lstat(tmp_path), directory=True)
        if str(path).startswith("/var/lib/platform-config"):
            return metadata(original_lstat(tmp_path), directory=True)
        info = metadata(original_lstat(path), directory=path not in (config, ca))
        if path == config:
            changes = {"symlink": {"st_mode": stat.S_IFLNK | 0o640}, "hardlink": {"st_nlink": 2},
                       "writable": {"st_mode": stat.S_IFREG | 0o660}, "owner": {"st_uid": 1000},
                       "oversize": {"st_size": 1048577}}
            info.__dict__.update(changes.get(case, {}))
        if path == config.parent and case == "unsafe-parent":
            info.st_mode = stat.S_IFDIR | 0o777
        return info

    def command(argv, **kwargs):
        assert kwargs == dict(text=True, capture_output=True, timeout=10, check=True)
        if argv[0] == "systemctl":
            data = dict(LoadState="loaded", ActiveState="inactive", SubState="dead", UnitFileState="disabled", MainPID="0", ControlPID="0")
            if case == "active":
                data["ActiveState"] = "active"
            if case == "enabled":
                data["UnitFileState"] = "enabled"
            return SimpleNamespace(stdout="\n".join(f"{k}={v}" for k, v in data.items()), stderr="")
        if argv[0] == "ip":
            ips = ["192.0.2.1", "127.0.0.1"] + (["192.0.2.10"] if case == "vip" else [])
            return SimpleNamespace(stdout=json.dumps([{"addr_info": [{"local": ip} for ip in ips]}]), stderr="")
        assert argv == ["ss", "-H", "-ltn"]
        return SimpleNamespace(stdout="LISTEN 0 10 [::]:8200 [::]:*" if case == "listener" else "", stderr="")

    original_iterdir, original_read = Path.iterdir, Path.read_text
    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(os, "fstat", lambda fd: metadata(original_fstat(fd)))
    monkeypatch.setattr(Path, "iterdir", lambda path: iter([Path("/proc/999999")]) if str(path) == "/proc" else original_iterdir(path))
    monkeypatch.setattr(Path, "read_text", lambda path, *a, **k: (
        "haproxy" if case == "process" else "python") if str(path) == "/proc/999999/comm" else original_read(path, *a, **k))
    monkeypatch.setattr(os, "readlink", lambda path: "/usr/bin/python3")
    monkeypatch.setattr(os.path, "lexists", lambda path: str(path).endswith("openbao-edge-guard") or case == "guard")
    monkeypatch.setattr(subprocess, "run", command)
    monkeypatch.setattr(sys, "argv", ["probe", json.dumps(values)])
    for case in ("ready", "active", "enabled", "vip", "listener", "process", "guard",
                 "symlink", "hardlink", "writable", "owner", "oversize", "unsafe-parent", "ca-pin"):
        monkeypatch.setattr(sys, "argv", ["probe", json.dumps(
            {**values, "ca_sha256": "0" * 64} if case == "ca-pin" else values)])
        if case == "ready":
            exec(code, {})
            assert json.loads(capsys.readouterr().out)["ca"] == values["ca_sha256"]
        else:
            with pytest.raises(SystemExit, match="Stopped HAProxy preparation refused"):
                exec(code, {})
