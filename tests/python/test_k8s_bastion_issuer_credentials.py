from __future__ import annotations

import base64
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest


@pytest.fixture
def issuer_credential(tmp_path, repo_root, namespace_root_runner):
    helper = repo_root / "roles/k8s_bastion_access/files/bastion-refresh-issuer-credential"
    directory = tmp_path / "lease"
    directory.mkdir(mode=0o700)
    output = directory / "issuer.kubeconfig"
    prior = b'{"prior": "fixture-old-credential"}\n'
    output.write_bytes(prior)
    output.chmod(0o600)
    admin = tmp_path / "admin.kubeconfig"
    admin.write_text("fixture-admin-credential-must-not-be-published")
    admin.chmod(0o600)
    ca = tmp_path / "api-ca.pem"
    ca.write_text("fixture-public-api-ca\n")
    response = tmp_path / "response.json"
    kubectl = tmp_path / "kubectl"
    expected = [
        f"--kubeconfig={admin}", "--context=fixture-admin",
        "--server=https://api.example.invalid:6443", f"--certificate-authority={ca}",
        "--insecure-skip-tls-verify=false", "--request-timeout=10s",
        "create", "token", "bastion-bootstrap-client", "-n", "bastion-system",
        "--duration=1h", "-o", "json",
    ]
    kubectl.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\nfrom pathlib import Path\n"
        f"assert sys.argv[1:] == {expected!r}\n"
        "print('fixture-sensitive-kubectl-diagnostic', file=sys.stderr)\n"
        f"print(Path({str(response)!r}).read_text())\n"
        "sys.exit(int(os.environ.get('FIXTURE_TOKEN_EXIT', '0')))\n"
    )
    kubectl.chmod(0o755)

    def run(body, exit_code=0):
        response.write_text(body if isinstance(body, str) else json.dumps(body))
        return namespace_root_runner.run(
            ["python3", helper, "--admin-kubeconfig", admin, "--context", "fixture-admin",
             "--server", "https://api.example.invalid:6443", "--api-ca", ca,
             "--output", output],
            environment={
                "PATH": f"{tmp_path}:{namespace_root_runner.command_runner.environment['PATH']}",
                "FIXTURE_TOKEN_EXIT": str(exit_code),
            },
        )

    return output, prior, ca, run


def test_issuer_credential_publishes_only_minimal_config_atomically(issuer_credential):
    output, prior, ca, run = issuer_credential
    expiration = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    with output.open("rb") as old_reader:
        result = run({"status": {"token": "fixture-new-token", "expirationTimestamp": expiration}}).assert_success()
        assert result.stdout == result.stderr == ""
        assert old_reader.read() == prior
        assert os.fstat(old_reader.fileno()).st_ino != output.stat().st_ino
    assert json.loads(output.read_text()) == {
        "apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": "bastion-issuer", "cluster": {
            "server": "https://api.example.invalid:6443",
            "certificate-authority-data": base64.b64encode(ca.read_bytes()).decode("ascii"),
        }}],
        "users": [{"name": "bastion-bootstrap-client", "user": {"token": "fixture-new-token"}}],
        "contexts": [{"name": "bastion-issuer", "context": {
            "cluster": "bastion-issuer", "user": "bastion-bootstrap-client",
        }}],
        "current-context": "bastion-issuer",
    }
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert (output.stat().st_uid, output.stat().st_gid) == (os.geteuid(), os.getegid())
    assert stat.S_IMODE(output.parent.stat().st_mode) == 0o700
    assert list(output.parent.iterdir()) == [output]


def test_issuer_credential_failure_preserves_prior_and_redacts_errors(issuer_credential):
    output, prior, _, run = issuer_credential
    before = output.stat()
    soon = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    for body, exit_code in [
        ("fixture-sensitive-response", 1),
        ("fixture-sensitive-invalid-json", 0),
        ({"status": {"token": "fixture-sensitive-token", "expirationTimestamp": soon}}, 0),
        ({"status": {"token": "", "expirationTimestamp": future}}, 0),
    ]:
        result = run(body, exit_code).assert_failure()
        assert result.stdout == ""
        assert result.stderr == "Issuer credential refresh failed.\n"
        assert output.read_bytes() == prior
        after = output.stat()
        assert (after.st_ino, after.st_mtime_ns, after.st_ctime_ns, after.st_mode) == (
            before.st_ino, before.st_mtime_ns, before.st_ctime_ns, before.st_mode,
        )
        assert list(output.parent.iterdir()) == [output]

    # A root-owned symlink must not redirect publication into another file.
    target = output.with_name("untouched")
    output.rename(target)
    output.symlink_to(target)
    run({"status": {"token": "fixture-new-token", "expirationTimestamp": future}}).assert_failure()
    assert output.is_symlink()
    assert target.read_bytes() == prior
