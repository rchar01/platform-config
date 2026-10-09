#!/usr/bin/python
"""Validate the existing controller output directory without creating anything."""

import os
from pathlib import Path
import stat

from ansible.module_utils.basic import AnsibleModule


DOCUMENTATION = r"""
---
module: platform_kube_bench_report_directory
short_description: Validate an empty private kube-bench controller directory
description:
  - Requires an absolute canonical existing owner-only directory without symlinks.
options:
  directory:
    description: Existing controller report directory.
    type: str
    required: true
author:
  - platform-config
"""
EXAMPLES = r"""
- name: Validate the report destination
  platform_kube_bench_report_directory:
    directory: /private/reports
  delegate_to: localhost
  become: false
"""
RETURN = r""""""


def validate_directory(value, empty=True):
    path = Path(value)
    if (not path.is_absolute() or str(path) != value or ".." in path.parts
            or any(not stat.S_ISDIR(os.lstat(parent).st_mode) for parent in (*path.parents, path))):
        raise ValueError("Unsafe report directory")
    details = path.lstat()
    if (details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) != 0o700
            or (empty and any(path.iterdir()))):
        raise ValueError("Report directory must be existing, current-owner, mode 0700 and empty")


def main():
    module = AnsibleModule(
        argument_spec={"directory": {"type": "str", "required": True}},
        supports_check_mode=True,
    )
    try:
        validate_directory(module.params["directory"])
    except (OSError, ValueError):
        module.fail_json(msg="Require a safe absolute existing owner-only empty report directory", changed=False)
    module.exit_json(changed=False)


if __name__ == "__main__":
    main()
