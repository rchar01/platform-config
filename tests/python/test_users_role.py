"""Real account/key modules; run via tests/integration/test-users-role.sh only."""

from __future__ import annotations

import json
import os
import pwd
import stat
from pathlib import Path

import pytest
import yaml


pytestmark = pytest.mark.skipif(
    os.environ.get("PLATFORM_USERS_ROLE_TEST") != "1",
    reason="requires the disposable offline users-role container",
)


def snapshot(paths):
    result = {}
    for root in paths:
        for path in [root, *sorted(root.rglob("*"))]:
            if not path.exists():
                result[str(path)] = None
                continue
            info = path.lstat()
            result[str(path)] = (
                info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                info.st_mtime_ns, info.st_ctime_ns,
                path.read_bytes() if path.is_file() else None,
            )
    return result


def task_result(report, name):
    return next(
        task["hosts"]["localhost"]
        for play in report["plays"] for task in play["tasks"]
        if task["task"]["name"] == f"users : {name}"
    )


def test_fresh_check_apply_and_managed_key_removal(repo_root, tmp_path, command_runner):
    assert os.geteuid() == os.getegid() == 0
    assert Path("/run/.containerenv").is_file()
    assert os.statvfs(repo_root).f_flag & os.ST_RDONLY
    assert {path.name for path in Path("/sys/class/net").iterdir()} == {"lo"}

    existing, fresh, missing = "users-test-existing", "users-test-fresh", "users-test-missing"
    for name in (existing, fresh, missing):
        with pytest.raises(KeyError):
            pwd.getpwnam(name)

    # Exercise native default-home selection and a different existing NSS home.
    homes = tmp_path / "default-homes"
    homes.mkdir()
    custom_home = tmp_path / "custom-home"
    command_runner.run(["useradd", "-D", "-b", homes]).assert_success()
    command_runner.run(["useradd", "-m", "-d", custom_home, "-s", "/bin/bash", existing]).assert_success()
    keys = []
    for index in range(2):
        key = tmp_path / f"key-{index}"
        command_runner.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key]).assert_success()
        keys.append(key.with_suffix(".pub").read_text().strip())
    managed_key, unmanaged_key = keys
    ssh = custom_home / ".ssh"
    ssh.mkdir(mode=0o700)
    authorized = ssh / "authorized_keys"
    authorized.write_text(f"{managed_key}\n{unmanaged_key}\n")
    authorized.chmod(0o600)
    account = pwd.getpwnam(existing)
    for path in (ssh, authorized):
        os.chown(path, account.pw_uid, account.pw_gid)

    state = tmp_path / "managed-state"
    state.mkdir(mode=0o755)
    manifest = state / "platform-admin-users.yml"
    manifest.write_text("sudoUsers: []\nauthorizedKeyRecords: []\n")
    manifest.chmod(0o644)
    playbook = tmp_path / "users.yml"
    playbook.write_text(yaml.safe_dump([{
        "name": "Exercise shipped users role", "hosts": "localhost", "gather_facts": False,
        "vars": {"ansible_python_interpreter": "{{ ansible_playbook_python }}",
                 "platform_admin_managed_state_dir": str(state)},
        "roles": ["users"],
    }]))
    desired = [
        {"name": existing, "authorized_keys": [managed_key], "authorized_keys_exclusive": False},
        {"name": fresh, "authorized_keys": [managed_key]},
    ]

    def run(users, *, check=False, failure=False):
        command = ["ansible-playbook", "-i", "localhost,", "-c", "local", playbook,
                   "-e", json.dumps({"platform_admin_users": users})]
        if check:
            command.append("--check")
        result = command_runner.run(
            command, environment={"ANSIBLE_STDOUT_CALLBACK": "ansible.posix.json"}, timeout=40,
        )
        if failure:
            result.assert_failure()
        else:
            result.assert_success()
        return json.loads(result.stdout)

    watched = [custom_home, homes, state, Path("/etc/sudoers.d"),
               *[Path("/etc") / name for name in ("passwd", "shadow", "group", "gshadow", "default/useradd")]]
    before = snapshot(watched)
    report = run(desired, check=True)
    assert snapshot(watched) == before
    with pytest.raises(KeyError):
        pwd.getpwnam(fresh)
    assert task_result(report, "Predict platform admin authorized keys for new users")["changed"]
    assert not task_result(report, "Install platform admin authorized keys")["changed"]

    run(desired)
    new_account = pwd.getpwnam(fresh)
    assert new_account.pw_dir == str(homes / fresh)
    assert pwd.getpwnam(existing).pw_dir == str(custom_home)
    new_ssh = homes / fresh / ".ssh"
    new_authorized = new_ssh / "authorized_keys"
    assert new_authorized.read_text() == managed_key + "\n"
    assert authorized.read_text() == f"{managed_key}\n{unmanaged_key}\n"
    for path, mode in ((new_ssh, 0o700), (new_authorized, 0o600)):
        info = path.stat()
        assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (
            new_account.pw_uid, new_account.pw_gid, mode,
        )
    assert manifest.stat().st_uid == 0
    assert run(desired)["stats"]["localhost"]["changed"] == 0

    # A changed existing user still runs native key validation in check mode.
    before = snapshot(watched)
    invalid = [{**desired[0], "shell": "/bin/sh", "authorized_keys": ["invalid-key"]}, desired[1]]
    report = run(invalid, check=True, failure=True)
    assert task_result(report, "Install platform admin authorized keys")["failed"]
    assert "invalid key" in json.dumps(report).lower()
    assert snapshot(watched) == before

    # Prune only owned keys; include a stale record for an already absent user.
    records = yaml.safe_load(manifest.read_text())
    records["authorizedKeyRecords"].append(json.dumps({"user": missing, "key": managed_key}))
    manifest.write_text(yaml.safe_dump(records))
    removed = [{"name": existing, "authorized_keys": []},
               {"name": fresh, "state": "absent"}, {"name": missing, "state": "absent"}]
    before = snapshot(watched)
    report = run(removed, check=True)
    assert task_result(report, "Remove stale managed platform admin authorized keys")["changed"]
    assert snapshot(watched) == before
    run(removed)
    assert authorized.read_text() == unmanaged_key + "\n"
    with pytest.raises(KeyError):
        pwd.getpwnam(fresh)
    assert new_authorized.read_text() == managed_key + "\n"  # user.remove stays false
    assert yaml.safe_load(manifest.read_text()) == {"sudoUsers": [], "authorizedKeyRecords": []}
    before = snapshot(watched)
    assert run(removed, check=True)["stats"]["localhost"]["changed"] == 0
    assert snapshot(watched) == before
