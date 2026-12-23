# Troubleshooting

First identify the failing phase, selected inventory and last verified result.
Preserve private logs and records in approved storage. Share only sanitized
diagnostics. Stop before retrying anything that might already have written state.

## Local Checkout

| Symptom | Check | Safe next step |
| --- | --- | --- |
| Wrong tool versions or missing collection | `make check-dev-toolchain` and the [pinned inputs](testing.md#version-pinning-strategy) | Run `make deps` after changing inputs. The wrapper reuses existing images. |
| Missing bastion runtime | `git submodule status -- vendor/platform-k8s-bastion` | Follow [vendor setup](../vendor/README.md); inspect local changes before updating. |
| Tests cannot write scratch space or execute fixtures | `make check-test-container-profile` and `make check-container-wrapper` | Check available space, mount permissions and user namespace support. Keep the test profile isolated. |
| A focused test collects unrelated files | Inspect the command after `python -m pytest` | Use an [exact path](testing.md#running-tests), omit trailing `.` and put the timeout inside the wrapper. |
| Bad link, command or missing catalog entry | `make check-docs` | Check spelling, destination heading and case. Include new pages in the [index](README.md) and in the reviewed change. |

## Environment Selection and Connectivity

1. **Inventory or env file missing:** start a clean shell. Inspect Make's
   `ENV`, `ENV_FILE` and `INVENTORY` separately from the [script overrides](private-workflow.md#helper-scripts).
   Verify paths on the host and in the controller. The isolated test profile
   deliberately omits private mounts.
2. **Unexpected hosts:** stop. Review [inventory validation](private-workflow.md#validation),
   group membership, literal limits and delegated hosts. A matching group name
   does not establish the correct environment.
3. **SSH host key changed:** authenticate the new fingerprint through a
   trusted console first. Follow [host key changes](operator-runbook.md#host-key-changes).
   Keep host-key checking enabled.
4. **SSH works but sudo fails:** check the [detached non-TTY requirement](ansible-host-bootstrap.md#non-tty-sudo-and-existing-prepared-hosts).
   Review the exact OS and policy before any approved preparation.
5. **DNS or TLS failure:** identify the actual client: workstation, container,
   managed node, Helm job or workload. Check name, SAN, chain and trust
   [in that context](security/README.md). Never skip verification.

## Interrupted Operations

An SSH timeout leaves remote state uncertain. Compare covered hosts and
phase evidence with the [catalog](operations/README.md). A successful recap
alone may omit a required assertion. A nonzero change count can be expected
in a plan but normally fails an idempotence check.

- For partial storage initialization, stop writes and verify actual disk and
  mount identity against [storage requirements](storage-check.md).
- For an OpenBao interruption, distinguish [edge guards](services/openbao/edge.md#openbao-edge-guard-recovery)
  from [failover recovery](openbao-failover.md). Keep all retained evidence.
- For RKE2 ingress, use [status and forward recovery](rke2-ingress-none.md).
  Never retry pristine bootstrap on partially installed nodes.
- For [monitoring](services/monitoring/README.md), identify the PKI source
  and last completed phase. Do not switch procedures to bypass a guard.
