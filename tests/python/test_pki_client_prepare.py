"""Real filesystem preparation and native request preflight, without issuance.

Inherited container-root metadata and transfer-user switching are adapted to the
single-UID test namespace. This does not qualify actual target ancestors or SFTP.
"""
from __future__ import annotations

import shutil

import pytest
import yaml

from test_pki_client_stage_role import PREFIX, client_vars
from test_pki_host_local_trust_helper import tree_snapshot, trust_case


@pytest.fixture
def preparation(trust_case):
    c = trust_case
    role = c.work / "roles/pki_host_local_certificate"
    for directory in ("tasks", "files", "defaults"):
        shutil.copytree(c.repo_root / "roles/pki_host_local_certificate" / directory, role / directory)
    ancestors = c.work / "ancestors"
    ancestors.mkdir(mode=0o755)
    (ancestors / "root").mkdir(mode=0o755)
    (ancestors / "tmp").mkdir(mode=0o755)
    # The single-UID namespace sees the container's inherited / and sticky /tmp
    # as overflow-owned. Map only those observations to protected fixture dirs.
    roots = {'/': str(ancestors / 'root'), '/tmp': str(ancestors / 'tmp')}
    path = role / "tasks/filesystem_preflight.yml"
    tasks = yaml.safe_load(path.read_text())
    tasks[0]["ansible.builtin.stat"]["path"] = "{{ fixture_ancestors.get(item, item) }}"
    path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    # Exercise production validation but use root for the transfer access probe:
    # unshare -Ur maps only UID 0 and prohibits setgroups. No other I/O is mocked.
    path = role / "tasks/client_prepare_preflight.yml"
    tasks = yaml.safe_load(path.read_text())
    probe = next(task for task in tasks if task["name"] == "Inspect client preparation state without mutation")
    probe["vars"]["pki_client_preparation_inputs"]["owner_uid"] = 0
    probe["ansible.builtin.command"]["argv"][3] = (
        "import os; os.initgroups = lambda *_: None\n"
        "from pathlib import Path\n"
        "_lstat = Path.lstat\n"
        f"_roots = {roots!r}\n"
        "Path.lstat = lambda path: _lstat(Path(_roots.get(str(path), str(path))))\n"
        + probe["ansible.builtin.command"]["argv"][3]
    )
    path.write_text(yaml.safe_dump(tasks, sort_keys=False))
    target = c.work / "target"
    target.mkdir(mode=0o755)
    variables = client_vars(c.repo_root, target)
    variables["fixture_ancestors"] = roots
    variables.update({PREFIX + name: value for name, value in {
        "target": "test-target", "requester_principal": "test-target", "response_principal": "test-response",
        "request_signing_key_path": str(c.key), "trust_id": "reviewed-v1",
        "trust_sources": {name: str(c.source / name) for name in c.digests},
        "trust_paths": {name: str(target / "state/trust/reviewed-v1" / name) for name in c.digests},
        "trust_sha256": c.digests,
        **{name + "_helper_path": str(target / "libexec" / ("platform-pki-host-local-" + name))
           for name in ("lifecycle", "request", "trust")},
    }.items()})
    # Omit optional role defaults and supply real inputs through inventory (not
    # extra vars), so the task-only route must preserve inventory precedence.
    defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
    variables = {key: value for key, value in variables.items()
                 if key not in defaults or value != defaults[key]}
    inventory = c.work / "inventory.yml"
    inventory.write_text(yaml.safe_dump({"all": {"hosts": {"test-target": {
        **variables, "ansible_connection": "local",
    }}}}))
    plays = c.work / "playbooks"
    plays.mkdir()
    shutil.copy(c.repo_root / "playbooks/pki-client-prepare.yml", plays)

    def run(check=False):
        return c.runner.run([
            "ansible-playbook", "-i", inventory, plays / "pki-client-prepare.yml",
            "--limit", "test-target",
            *( ["--check"] if check else []),
        ], environment={"ANSIBLE_ROLES_PATH": str(c.work / "roles")}, timeout=90)

    return c, target, run


def test_prepare_check_apply_replay_and_request_boundary(preparation):
    c, target, run = preparation
    before = tree_snapshot(target)
    checked = run(check=True).assert_success()
    assert "changed=0" in checked.stdout and tree_snapshot(target) == before
    run().assert_success()
    assert {path.name for path in (target / "state").iterdir()} == {"lock", "trust"}
    for name in ("lifecycle", "request", "trust"):
        installed = target / "libexec" / ("platform-pki-host-local-" + name)
        assert installed.read_bytes() == (c.repo_root / "roles/pki_host_local_certificate/files" / installed.name).read_bytes()
        assert installed.stat().st_mode & 0o777 == 0o755
    for name in ("requests", "responses"):
        assert not list((target / "exchange/telemetry-client" / name).iterdir())
    exact = tree_snapshot(target)
    for check in (False, True):
        result = run(check=check).assert_success()
        assert "changed=0" in result.stdout and tree_snapshot(target) == exact
    assert not (target / "pending").exists() and not (target / "versions").exists()


def test_prepare_rejects_drift_retained_state_and_bad_signer_without_repair(preparation):
    c, target, run = preparation
    # Source digest mismatch must fail before helpers, trust or directories exist.
    source = c.source / "policy"
    original = source.read_bytes()
    source.write_bytes(original + b"\n")
    before = tree_snapshot(target)
    run().assert_failure()
    assert tree_snapshot(target) == before
    source.write_bytes(original)
    run().assert_success()
    helper = target / "libexec/platform-pki-host-local-request"
    original_helper = helper.read_bytes()
    helper.write_bytes(original_helper + b"\n")
    before = tree_snapshot(target)
    run().assert_failure()
    assert tree_snapshot(target) == before
    helper.write_bytes(original_helper)
    for path in (target / "pending", target / "versions", target / "state/request.journal",
                 target / "exchange/telemetry-client/responses/foreign"):
        path.mkdir(mode=0o700)
        before = tree_snapshot(target)
        run().assert_failure()
        assert tree_snapshot(target) == before
        path.rmdir()
    # Same public-key metadata, different key material: the real request --check
    # must catch the mismatch without generating a pending key or CSR.
    c.runner.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(c.work / "wrong-key")]).assert_success()
    c.key.write_bytes((c.work / "wrong-key").read_bytes())
    before = tree_snapshot(target)
    run().assert_failure()
    assert tree_snapshot(target) == before
