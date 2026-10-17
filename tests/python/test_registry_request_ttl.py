from __future__ import annotations

import json
import shutil
import subprocess

import pytest
import yaml

from test_pki_host_local_request_helper import request_scenario  # noqa: F401


@pytest.fixture
def registry_request_play(repo_root, isolated_test_dir, request_scenario):
    root = isolated_test_dir
    scenario = request_scenario
    role = root / "roles/pki_host_local_certificate"
    shutil.copytree(repo_root / "roles/pki_host_local_certificate", role)
    native = yaml.safe_load((role / "tasks/filesystem_request.yml").read_text())
    tasks = [{"ansible.builtin.import_tasks": "validate_target_local.yml"},
             {"ansible.builtin.import_tasks": "filesystem_request_arguments.yml"}] + [
        task for task in native if task["name"] in (
            "Create or authenticate the filesystem schema-2 request",
            "Validate filesystem request result",
        )
    ]
    (role / "tasks/request_publish.yml").write_text(yaml.safe_dump(tasks))
    (role / "meta/main.yml").write_text("---\ndependencies: []\n")
    play = root / "request.yml"
    shutil.copy(repo_root / "playbooks/registry-pki-request.yml", play)

    trust = scenario.state / "trust/reviewed-v1"
    trust.parent.mkdir(parents=True)
    scenario.state.chmod(0o700)
    trust.parent.chmod(0o700)
    shutil.copytree(scenario.trust, trust)
    (scenario.state / "lock").touch(mode=0o600)
    values = {
        "ansible_connection": "local",
        "ansible_become": False,
        "pki_host_local_certificate_service": "registry-test",
        "pki_host_local_certificate_target": "test-target",
        "pki_host_local_certificate_operation": "issue",
        "pki_host_local_certificate_inventory_sha256": "a" * 64,
        "pki_host_local_certificate_current_cert_sha256": "none",
        "pki_host_local_certificate_requester_principal": "test-target",
        "pki_host_local_certificate_response_principal": "test-response",
        "pki_host_local_certificate_common_name": "registry.test.example",
        "pki_host_local_certificate_dns_sans": ["registry.test.example", "test-target"],
        "pki_host_local_certificate_transport": "filesystem",
        "pki_host_local_certificate_trust_id": "reviewed-v1",
        "pki_host_local_certificate_trust_paths": {
            name: str(trust / name) for name in scenario.trust_digests
        },
        "pki_host_local_certificate_trust_sources": {
            name: str(scenario.trust / name) for name in scenario.trust_digests
        },
        "pki_host_local_certificate_trust_sha256": scenario.trust_digests,
        "pki_host_local_certificate_request_helper_path": str(scenario.helper),
        "pki_host_local_certificate_request_signing_key_path": str(scenario.signing_key),
        "pki_host_local_certificate_state_root": str(scenario.state),
        "pki_host_local_certificate_pending_root": str(scenario.pending),
        "pki_host_local_certificate_versions_root": str(scenario.work / "versions"),
        "pki_host_local_certificate_filesystem_exchange_root": str(scenario.work / "exchange"),
        "pki_host_local_certificate_filesystem_owner_uid": 1234,
        "pki_host_local_certificate_reviewed_ca_source": str(scenario.trust / "policy"),
        "pki_host_local_certificate_reviewed_ca_sha256": scenario.trust_digests["policy"],
        "pki_host_local_certificate_reviewed_ca_target_path": str(scenario.work / "ca.crt"),
        "pki_host_local_certificate_reviewed_ca_mode": "0644",
        "pki_host_local_certificate_endpoint": "https://registry.test.example/v2/",
        "pki_host_local_certificate_minimum_remaining_lifetime_seconds": 1,
    }
    inventory = root / "inventory.yml"

    def run(ttl=None, *, now=None):
        inventory_values = dict(values)
        if now is not None:
            inventory_values["pki_host_local_certificate_request_helper_path"] = str(
                scenario.helper_at_epoch(now)
            )
        if ttl is not None:
            inventory_values["registry_pki_request_ttl_seconds"] = ttl
        inventory.write_text(yaml.safe_dump({"all": {"children": {"registry": {
            "vars": inventory_values, "hosts": {"test-target": {}},
        }}}}))
        return scenario.runner.run(
            ["ansible-playbook", "-i", inventory, play, "--limit", "test-target"],
            environment={"ANSIBLE_ROLES_PATH": str(root / "roles")}, timeout=45,
        )

    return run, scenario


@pytest.mark.parametrize("ttl", [None, 1, 7200, 604800])
def test_registry_request_uses_inventory_ttl_in_signed_request(registry_request_play, ttl):
    run, scenario = registry_request_play
    # This checks the signed TTL binding, not whether signing beats a wall-clock
    # second boundary. Keep ordinary/default TTL cases on the real clock.
    now = 1_800_000_000 if ttl == 1 else None
    run(ttl, now=now).assert_success()
    requests = list(scenario.pending.glob("*/request"))
    assert len(requests) == 1
    request = requests[0]
    fields = dict(line.split("=", 1) for line in request.read_text().splitlines())
    if now is not None:
        assert int(fields["created_epoch"]) == now
    assert int(fields["expires_epoch"]) - int(fields["created_epoch"]) == (3600 if ttl is None else ttl)
    result = subprocess.run(
        scenario.runner.argv([
            "ssh-keygen", "-Y", "verify", "-f", scenario.trust / "requesters.allowed_signers",
            "-I", "test-target", "-n", "platform-pki-csr-request-v2", "-s", request.parent / "request.sig",
        ]),
        cwd=scenario.runner.command_runner.cwd,
        env=scenario.runner.environment(),
        input=request.read_bytes(), capture_output=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")


@pytest.mark.parametrize("ttl", ["7200", True, 0, 604801])
def test_invalid_registry_request_ttl_is_rejected_before_request(registry_request_play, ttl):
    run, scenario = registry_request_play
    run(ttl).assert_failure()
    assert not scenario.pending.exists()


def test_registry_operator_make_keeps_typed_ttl(repo_root, isolated_test_dir, command_runner):
    root = isolated_test_dir
    environment = root / "environment"
    environment.write_text(":\n")
    inventory = root / "inventory"
    inventory.write_text("[registry]\nregistry-test\n")
    capture = root / "capture"
    capture.write_text("#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n")
    capture.chmod(0o755)
    result = command_runner.run([
        "make", "registry-pki-request-publish", "ENV=dev", "LIMIT=registry-test",
        "REQUEST_TTL_SECONDS=7200", f"ENV_FILE={environment}", f"INVENTORY={inventory}",
        "IN_CONTAINER=env", f"ANSIBLE_PLAYBOOK={capture}",
    ]).assert_success()
    line = next(line for line in result.stdout.splitlines() if line.startswith('["-i"'))
    args = json.loads(line)
    assert json.loads(args[args.index("-e") + 1]) == {"registry_pki_request_ttl_seconds": 7200}
