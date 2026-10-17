"""Ansible legacy command double; all other plugins/tasks remain shipped bytes."""

import json
import os
from pathlib import Path
import sys

from ansible.module_utils.basic import AnsibleModule

sys.path.insert(0, os.environ["CALICO_ACTION_FIXTURES"])
from action_io import Commands  # noqa: E402


def main():
    # Record entry before validating args: an unexpected command must not look
    # like a successful pre-I/O refusal just because the double itself failed.
    with open(os.environ["CALICO_ACTION_EVENTS"], "a") as stream:
        stream.write(json.dumps({"type": "command", "host": os.environ["CALICO_ACTION_HOST"]}) + "\n")
    module = AnsibleModule(argument_spec={
        "argv": {"type": "list", "elements": "str"}, "stdin": {"type": "str"},
        "stdin_add_newline": {"type": "bool"}, "expand_argument_vars": {"type": "bool"},
        "_raw_params": {"type": "str"}, "_uses_shell": {"type": "bool", "default": False},
    }, supports_check_mode=True)
    assert not module.check_mode and module.no_log
    assert not module.params["_raw_params"] and not module.params["_uses_shell"]
    path = Path(os.environ["CALICO_ACTION_STATE"])
    commands = Commands(os.environ["CALICO_ACTION_SOURCE"], json.loads(path.read_text()))
    if commands.state.get("fault") == "admission-probe":
        # This negative test must never reach command dispatch on ANY member.
        # Record entry above, then stop without accepting/executing its program.
        module.exit_json(changed=False, rc=1, failed=True, stdout="{}", stderr="")
    args = {key: value for key, value in module.params.items() if key not in ("_raw_params", "_uses_shell") and value is not None}
    raw = commands.execute(args, os.environ["CALICO_ACTION_HOST"])
    path.write_text(json.dumps(commands.state))
    with open(os.environ["CALICO_ACTION_EVENTS"], "a") as stream:
        for event in commands.events:
            stream.write(json.dumps(event) + "\n")
    module.exit_json(**raw)


if __name__ == "__main__":
    main()
