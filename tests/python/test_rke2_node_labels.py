"""Exercise the shipped label smoke tasks with real Ansible and a read-only API double."""

import json
import sys

import pytest
import yaml


@pytest.mark.parametrize(
    "labels,declared,check,passes",
    [
        ({"stack": "app", "unrelated": "retained"}, ["stack=app"], False, True),
        ({"stack": "app"}, ["stack=app"], True, True),
        ({}, ["stack=app"], False, False),
        ({"stack": "other"}, ["stack=app"], False, False),
        ({}, [], False, True),
    ],
    ids=["extra-labels", "check-mode", "missing", "wrong-value", "undeclared"],
)
def test_node_labels(repo_root, isolated_test_dir, command_runner, labels, declared, check, passes):
    root = isolated_test_dir
    calls = root / "calls.jsonl"
    kubectl = root / "kubectl"
    kubectl.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "assert sys.argv[1:] == ['--kubeconfig', 'unused', 'get', 'node', 'worker-node', '-o=json']\n"
        f"with Path({str(calls)!r}).open('a') as stream:\n"
        "    stream.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        f"print({json.dumps({'metadata': {'name': 'worker-node', 'labels': labels}})!r})\n"
    )
    kubectl.chmod(0o700)
    smoke = yaml.safe_load((repo_root / "playbooks/rke2-smoke.yml").read_text())[1]
    task = next(t for t in smoke["tasks"] if t["name"] == "Verify declared scheduling labels on each node")
    task["ansible.builtin.include_tasks"] = str(repo_root / "playbooks/tasks/rke2-node-labels.yml")
    smoke["tasks"] = [task]
    smoke["become"] = False
    smoke["vars"].update(rke2_smoke_kubectl=str(kubectl), rke2_smoke_kubeconfig="unused")
    playbook = root / "smoke.yml"
    playbook.write_text(yaml.safe_dump([smoke]))
    inventory = root / "inventory.yml"
    inventory.write_text(yaml.safe_dump({"all": {
        "vars": {"ansible_connection": "local", "ansible_python_interpreter": sys.executable},
        "children": {
            "rke2_cluster": {"children": {
                "rke2_servers": {"hosts": {"server-1": {}}},
                "rke2_agents": {"hosts": {"worker-1": {
                    "rke2_node_name": "worker-node",
                    "rke2_extra_config": {"node-label": declared},
                }}},
            }},
        },
    }}))
    result = command_runner.run(
        ["ansible-playbook", "-i", inventory, playbook, *(["--check"] if check else [])],
        timeout=30,
    )
    if passes:
        result.assert_success()
        assert "changed=0" in result.stdout
    else:
        result.assert_failure()
        assert "requires stack=app; observed value:" in result.stdout
        assert labels.get("stack", "<missing>") in result.stdout
    assert (len(calls.read_text().splitlines()) if calls.exists() else 0) == bool(declared)
