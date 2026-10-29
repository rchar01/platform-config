"""Native get_url regression using the shared synthetic loopback TLS fixture."""

import sys

import yaml

from test_rke2_bootstrap_sources import KEY, PIN, endpoint  # noqa: F401


def test_helm_download_tls_override_preserves_checksum(
    repo_root, isolated_test_dir, namespace_root_runner, endpoint,
):
    role = repo_root / "roles/registry_client_tools"
    defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
    task = next(task for task in yaml.safe_load((role / "tasks/main.yml").read_text())
                if task["name"] == "Download pinned Helm archive")
    playbook = isolated_test_dir / "download.yml"
    destination = isolated_test_dir / f"helm-{defaults['registry_client_tools_helm_version']}.tar.gz"

    def run(overrides=None, check=False):
        playbook.write_text(yaml.safe_dump([{
            "hosts": "localhost", "gather_facts": False,
            "vars": {
                **defaults, "ansible_python_interpreter": sys.executable,
                "registry_client_tools_cache_dir": str(isolated_test_dir),
                "registry_client_tools_helm_install_needed": True,
                "registry_client_tools_helm_url": endpoint["origin"] + "/key",
                "registry_client_tools_helm_checksum": "sha256:" + PIN,
                **(overrides or {}),
            },
            "tasks": [task],
        }]))
        return namespace_root_runner.run([
            "ansible-playbook", "-i", "localhost,", "-c", "local", playbook,
            *(["--check"] if check else []),
        ], timeout=30)

    result = run().assert_failure()
    assert "CERTIFICATE_VERIFY_FAILED" in result.stdout, result.diagnostics()
    assert not destination.exists()
    exception = {"registry_client_tools_helm_validate_certs": False}
    run(exception, check=True).assert_success()
    assert not endpoint["requests"]
    result = run({**exception, "registry_client_tools_helm_checksum": "sha256:" + "0" * 64}).assert_failure()
    assert "checksum" in result.stdout.lower(), result.diagnostics()
    assert not destination.exists()
    run(exception).assert_success()
    assert destination.read_bytes() == KEY
    assert "changed=0" in run(exception).assert_success().stdout
    assert endpoint["requests"] == ["/key", "/key"]
