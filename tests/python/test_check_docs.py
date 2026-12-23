from __future__ import annotations

import sys
from pathlib import Path

import pytest


@pytest.fixture
def checkout(command_runner, tmp_path: Path, repo_root: Path):
    """Run the real checker on an isolated public checkout, including new files."""
    command_runner.run(["git", "init", "-q"], cwd=tmp_path).assert_success()
    files = {
        "Makefile": "help:\n\t@true\ncheck:\n\t@true\napply:\n\t@true\n",
        "AGENTS.md": "# Guidance\n",
        "README.md": "[Home](docs/README.md#local-checks)\nNever run `make apply` as a test.\n",
        "docs/README.md": (
            "## Local Checks\n[Roles](roles.md) [Operations](operations/README.md)\n"
            "[Same heading](#local-checks-1) [Old link](#legacy)\n"
            '<a id="legacy"></a>\n## Local Checks\n'
            "```bash\nmake help\ntouch example-must-never-run\n```\n"
        ),
        "docs/operations/README.md": "| `one-plan` | `one` | CI, one host |\n",
        "docs/roles.md": "| [`demo`](../roles/demo/README.md) | Demo |\n",
        "roles/demo/README.md": "[Tasks](tasks/)\n",
        "roles/demo/tasks/admit.yml": "---\n",
        "playbooks/base-os.yml": "---\n",
        "playbooks/site.yml": "---\n",
        "scripts/platform-config-operation": (
            'case "$operation" in\n  one-plan | one) ;;\n  *) fail "unsupported" ;;\nesac\n'
        ),
        "inventories/demo/hosts.yml.example": "---\n",
    }

    def run(**changes: str):
        for name, text in (files | changes).items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return command_runner.run(
            [sys.executable, repo_root / "scripts/check-docs"], cwd=tmp_path
        )

    return run


def test_examples_are_parsed_without_execution(checkout, tmp_path: Path) -> None:
    checkout().assert_success()
    assert not (tmp_path / "example-must-never-run").exists()


def test_make_assignments_can_precede_targets(checkout) -> None:
    checkout(**{
        "README.md": "```bash\nmake ENV=dev check PLAYBOOK='playbooks/base-os.yml' LIMIT=demo\n```"
    }).assert_success()


@pytest.mark.parametrize(
    ("name", "text", "reason"),
    [
        ("README.md", "[Typo](docs/README.md#missing)", "missing anchor"),
        ("README.md", "[Outside](../other/README.md)", "missing local link"),
        ("README.md", "`scripts/typo`", "unknown repository path"),
        ("README.md", "`make test-integration`", "unknown Make target"),
        ("README.md", "```bash\nmake help LIMIT=<one-host>\n```", "shell syntax"),
        ("README.md", "```sh\n./scripts/in-container pytest test.py\n```", "test profile"),
        ("README.md", "```bash\nmake apply ENV=dev\n```", "full-site"),
        ("README.md", "```bash\nmake ENV=dev apply\n```", "full-site"),
        ("README.md", "```bash\nmake help apply\n```", "full-site"),
        ("README.md", "```bash\nmake help typo\n```", "unknown Make target"),
        ("README.md", "```bash\nmake apply # PLAYBOOK=playbooks/base-os.yml\n```", "full-site"),
        ("README.md", "```bash\nmake check PLAYBOOK=playbooks/base-os.yml PLAYBOOK=playbooks/site.yml\n```", "full-site"),
        ("README.md", "```bash\nmake check PLAYBOOK=playbooks/site.yml\n```", "full-site"),
        ("README.md", "```yaml\nvalidate_certs: false\n```", "TLS verification"),
        ("docs/unused.md", "# Orphan", "unreachable"),
        pytest.param("AGENTS.md", "x" * (12 * 1024 + 1), "AGENTS.md exceeds", id="agent-size"),
        ("inventories/demo/hosts.yml", "---", "must end in .example"),
        ("docs/roles.md", "Demo", "missing role: demo"),
        ("docs/operations/README.md", "| `one-plan` | — | CI |", "missing operation: one"),
        ("docs/operations/README.md", "| `one` | `one` | CI |", "duplicate operation: one"),
        ("scripts/platform-config-operation", "", "cannot read operation allowlist"),
    ],
)
def test_rejects_drift(checkout, name: str, text: str, reason: str) -> None:
    result = checkout(**{name: text}).assert_failure()
    assert reason in result.stderr


def test_secret_diagnostics_do_not_repeat_values(checkout) -> None:
    result = checkout(**{
        "inventories/demo/hosts.yml.example": "password: fixture-never-print\n",
        "README.md": "```bash\nif fixture-never-print\n```",
    }).assert_failure()
    assert "credential" in result.stderr
    assert "shell syntax" in result.stderr
    assert "fixture-never-print" not in result.stdout + result.stderr
