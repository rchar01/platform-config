"""Observe task ordering and already-public summaries; never record raw results."""

import json
import os

from ansible.plugins.callback import CallbackBase


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "action_audit"
    CALLBACK_NEEDS_ENABLED = True

    def record(self, result, failed=False):
        task = result._task
        event = {"type": "task", "host": result._host.name, "action": task.action,
                 "name": task.get_name(), "role": str(task._role) if task._role else None,
                 "failed": failed, "changed": result._result.get("changed", False)}
        if task.action == "ansible.builtin.debug":
            event["summary"] = result._result.get("msg")
        with open(os.environ["CALICO_ACTION_EVENTS"], "a") as stream:
            stream.write(json.dumps(event) + "\n")

    def v2_runner_on_ok(self, result):
        self.record(result)

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self.record(result, True)
