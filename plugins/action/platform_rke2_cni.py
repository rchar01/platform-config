"""Inspect the native CNI configuration without publishing secret-bearing input."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase

try:
    from ansible.module_utils import platform_rke2_cni as validation
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "module_utils"))
    import platform_rke2_cni as validation


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result.update(changed=False, allowed=False)
        try:
            validation.require(set(self._task.args) == {"desired"}, "invalid-cni-guard-input")
            desired = validation.selector(self._task.args["desired"])
            old_check = self._task.check_mode
            self._task.check_mode = False
            try:
                raw = self._execute_module(module_name="ansible.legacy.command", module_args={
                    "argv": ["/usr/bin/python3", "-c", Path(validation.__file__).read_text()],
                    "expand_argument_vars": False,
                }, task_vars=task_vars)
            finally:
                self._task.check_mode = old_check
            # Probe stderr is not trusted as a diagnostic: connection and Python
            # failures may include sensitive data. Only success reaches parsing.
            validation.require(not raw.get("failed") and raw.get("rc") == 0, "cni-target-inspection-failed")
            observation = validation.validate(json.loads(raw.get("stdout", "")), desired)
            result.update(allowed=True, **observation)
        except validation.Invalid as error:
            result["reason"] = str(error)
        except (AnsibleError, OSError, ValueError, TypeError, KeyError, RecursionError):
            result["reason"] = "cni-observation-unavailable"
        return result
