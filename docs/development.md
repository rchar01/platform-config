# Development

Follow [Getting Started](getting-started.md) for workstation setup and a
first test without infrastructure access. Use [Architecture](architecture.md)
to trace a command and the [role catalog](roles.md) to find its owner.

## Make a Change

1. Reproduce the behavior with a public fixture. Identify the supported
   lifecycle and what callers may change. Check both direct playbooks and
   fixed operations; their admission rules can differ.
2. Read the relevant [maintenance rules](../AGENTS.md#task-specific-instructions),
   service guide, playbook, role defaults, dependencies, task includes and
   tests. Resolve conflicting prose against the executable path before editing.
3. Add a focused regression case for the normal path and one that must stop
   before a write. Exercise real parsers, templates and callers where feasible.
4. Implement the smallest change that preserves existing safety boundaries.
   Keep private configuration and operational approvals out of the public tree.
5. Run [focused tests](development/focused-tests.md), then `make check-docs`
   and `make verify`. Review `git diff --check` and the staged diff. Report
   failures, skips, fixture substitutions and remaining live checks explicitly.

### Where to Edit

| Change | Update together |
| --- | --- |
| Role | Public defaults, validation, tasks and handlers, dependencies, tests, role guide and [catalog](roles.md). Document any task-only entry that skips dependencies. |
| Playbook | Host pattern, limit validation, check behavior, all-host barriers, invocation docs and a test using the real include chain. Keep maintenance and migrations separate. |
| Fixed operation | Launcher admission and phases, summary evidence, tests for invalid scope and incomplete phases, [operation catalog](operations/README.md) and service procedure. Coordinate external CI changes separately. |
| Controller tooling | Container build, requirements, test profile and effective versions. Rebuild with `make deps` after input changes. |
| Documentation | Update the guide that owns the procedure. Keep entry points and old links usable. Change README for scope, navigation or setup; change AGENTS for shared rules or routing. |

## Verification

Use the [testing guide](testing.md) for supported commands and
[test design](development/test-design.md) for fixtures. Work from the repository
root. `make shell` opens the operational profile and can expose controller
inputs. Use the sanitized `test` profile for local code and documentation checks.
Do not install project Python packages on the workstation.

`make check-docs` runs [the offline checker](../scripts/check-docs) on a Git
checkout, including new non-ignored files. Check the staged file list too:
local links can resolve to untracked files. Use relative inline links,
unique `#` headings and exact command names. Use `bash` or `sh` for commands,
`text` for syntax templates and outputs. A syntax check never runs an example.

The checker follows links from the documentation index, compares role and
operation tables with tasks and launcher admission, checks literal Make
targets and repository paths, and flags common unsafe examples. Put route
names in backticks in the first two table columns and link each role name
to its guide or tasks. Keep root agent instructions within 12 KiB by linking
the relevant implementation rules. The checker uses repository conventions;
it cannot validate external URLs, arbitrary Markdown, runtime behavior or
all secret formats. Review those separately.

### Writing an Operator Guide

State purpose and supported lifecycle first. For each action name the execution
environment, inventory scope, effect and prerequisite approvals. Give the
expected result, stop conditions, recovery link and limitations. Keep one
canonical procedure and link to it from summaries. Cross-repository references
should identify the owning repository and path without requiring a sibling checkout.

## Controller Mounts

Operational and interactive dev-container commands mount this repository writable at `/workspace`. If
`../platform-private` exists next to the repository, it is mounted read-only at
`/platform-private` so the default relative private paths still work from
`/workspace`. If `~/.config/platform-infrastructure` exists, it is mounted
read-only under the container home so env files that derive outside-Git secret
paths from `$HOME` continue to work.

The wrapper can also expose SSH files and the agent in the operational
profile. [Private workflow](private-workflow.md) explains path and inventory
selection. [Integration drivers](development/integration-tests.md) run on
the workstation with their own prerequisites.

## Managed Host Requirements

Confirm the supported OS and minor version for the selected operation, SSH
with a verified host key, an approved automation identity, Python 3, sudo
and systemd. See [host bootstrap](ansible-host-bootstrap.md). Some routes
also require preinstalled CA trust, mounted storage, packages or images.
Do not use a check run to provision missing prerequisites.

For bastion access, verify outbound HTTPS or approved mirrors and writable
installation paths (`/usr/local/bin`, `/usr/local/sbin`, `/usr/local/lib/bastion`,
`/etc/bastion`, `/etc/systemd/system`). The [access playbook](../playbooks/k8s-bastion-access.yml)
includes `bastion_host`, `podman_host` and `k8s_bastion_access`. Follow the
[bastion guide](k8s-bastion.md) for host and access policy requirements.
