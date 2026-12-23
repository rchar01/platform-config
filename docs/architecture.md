# How a Change Reaches a Host

`platform-config` starts after VM provisioning. Ansible runs on a controller,
usually a workstation container or a CI job. The controller reads the selected
inventory and runs plays against managed hosts. Tasks can also run locally
or delegate work to another member. Check the actual execution host before
reasoning about file paths, SSH identities, name resolution or CA trust.

## Entry Points

| Starting point | Execution path | What to inspect |
| --- | --- | --- |
| Local verification | [Makefile](../Makefile) → [container wrapper](../scripts/in-container) → tests or lint | Test profile, read-only source, per-run scratch, synthetic fixtures. |
| Operator | Make → operational container → selected environment file and explicit inventory → playbook | [Path selection](private-workflow.md#environment-files), host pattern, limit, check mode and prerequisites. |
| Reviewed CI job | External CI component → [fixed launcher](../scripts/platform-config-operation) → ordered commands → [summary](../scripts/platform-config-operation-summary) | [Operation contract](operations/README.md), controller inputs, inventory checks, per-host evidence and final gates. |
| Service-specific maintenance | Dedicated Make target or approved job → [maintenance playbook](../playbooks/maintenance/README.md) | Service state, approval, locks, recovery records and handoff. |

The [development toolchain](testing.md#version-pinning-strategy) and
[operational CI image](rke2-operations.md#operational-image) have different
version contracts. A local syntax pass cannot certify the CI image.

## Trace a Play

1. Find the target in `make help`, then read its recipe. For a fixed operation
   find the same name in launcher admission and dispatch. Determine what must
   pass **before** the next command runs.
2. Read the playbook's host selection, strategy, batches, `become` and
   `pre_tasks`. Compare against the [inventory](inventories.md). A limit can
   narrow a selection but cannot satisfy an all-member requirement by itself.
3. Use the [role catalog](roles.md). A whole role may run meta dependencies
   before its tasks. A task file included directly can deliberately avoid
   them. Trace the actual include and how it resolves defaults and overrides.
4. Inspect handlers, templates, role-local modules and helpers. The
   [controller configuration](../ansible.cfg) names [action plugins](../plugins/action/)
   and [module utilities](../plugins/module_utils/). The [callback directory](../plugins/callback/)
   contains reporting code. Keep protected payloads out of summaries.
5. Follow the tests from validation through final assertions. Distinguish a
   synthetic target, native tool test, disposable integration and live gate.

For example, [base OS](../playbooks/base-os.yml) applies `common` before
`packages` on `rocky` hosts. [Alias preparation](rke2-host-aliases.md) uses
selected common tasks with a cluster-wide guard. Changing a shared task
requires checking both callers.

## Ownership

Keep the [repository boundaries](../README.md#repository-family) explicit.
The [private workflow](private-workflow.md) owns inventory selection. Role
defaults define effective defaults when inventory omits a setting. Service
guides own run order and recovery. [Development](development.md) covers
contribution and verification. Use the [glossary](glossary.md) for terms.
