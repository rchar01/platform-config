from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("script", "environment", "cli"),
    [
        ("run-dev.sh", "dev", ["--inventory"]),
        ("run-homelab.sh", "homelab", ["-i"]),
        ("ansible-ping.sh", "dev", []),
    ],
)
def test_inventory_precedence(
    command_runner, tmp_path: Path, script: str, environment: str, cli: list[str]
) -> None:
    """Use the shipped env template and capture argv without contacting hosts."""
    for binary in ("ansible", "ansible-playbook"):
        stub = tmp_path / binary
        stub.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$PLATFORM_CONFIG_ENVIRONMENT" '
            '"$PLATFORM_CONFIG_INVENTORY" "$@"\n'
        )
        stub.chmod(0o755)
    default = tmp_path / "inventories" / environment / "hosts.yml"
    default.parent.mkdir(parents=True)
    override = tmp_path / "override inventory"
    explicit = tmp_path / "explicit inventory"
    for path in (default, override, explicit):
        path.touch()
    env = {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "PLATFORM_PRIVATE_CONFIG_ROOT": str(tmp_path),
        "PLATFORM_CONFIG_ENV_FILE": f"examples/private-config/{environment}.ansible.env.example",
    }

    def selected(*args: str) -> Path:
        result = command_runner.run(
            ["bash", f"scripts/{script}", *args], environment=env
        ).assert_success()
        lines = result.stdout.splitlines()
        assert lines[0] == environment
        assert lines[2:4] == ["-i", lines[1]]
        return Path(lines[1])

    assert selected() == default
    env["PLATFORM_CONFIG_INVENTORY"] = str(override)
    assert selected() == override
    assert selected(*cli, str(explicit)) == explicit

    # A previous `source` in the operator shell may have exported both fields.
    other = "dev" if environment == "homelab" else "homelab"
    env["PLATFORM_CONFIG_ENVIRONMENT"] = other
    conflict = command_runner.run(["bash", f"scripts/{script}"], environment=env).assert_failure()
    assert "environment" in conflict.stderr
    assert not conflict.stdout
    assert selected(*cli, str(explicit)) == explicit

    env["PLATFORM_CONFIG_ENVIRONMENT"] = environment
    assert selected() == override
    if script.startswith("run-"):
        wrong_file = f"examples/private-config/{other}.ansible.env.example"
        mismatch = command_runner.run(
            ["bash", f"scripts/{script}", *cli, str(explicit)],
            environment={**env, "PLATFORM_CONFIG_ENV_FILE": wrong_file},
        ).assert_failure()
        assert "environment" in mismatch.stderr
        assert not mismatch.stdout

    override.unlink()
    failed = command_runner.run(["bash", f"scripts/{script}"], environment=env).assert_failure()
    assert "Inventory not found" in failed.stderr
    assert not failed.stdout
