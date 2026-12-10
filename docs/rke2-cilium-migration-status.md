# RKE2 Cilium Migration Status

Select `rke2-cilium-migration-status` in a protected default-branch GitLab web
pipeline to see what each node can actually observe during an outage or CNI
transition. It takes no migration plan, receipt or earlier job artifact. It is
independent of the [Calico predecessor preflight](rke2-cilium-migration.md) and
the [workload traffic test](rke2-operations.md#workload-network-smoke).

The fixed launcher admits the full SSH destination/port key map and runs
`playbooks/rke2-cilium-migration-status.yml --limit rke2_cluster --check`.
It requires exactly three servers and three agents, the existing
`v1.35.5+rke2r2` native-path, IPv4, ingress-`none` inventory and one desired
`rke2_cni` (`calico`, the default, or `cilium`). The literal full cohort is
checked before target access. There is no initial ping. Each node's probe has a
45-second task timeout, so a stalled SSH session does not block the other rows.

Read **Report only the bounded observations for this node** in the protected
job log. Each row describes a point in time:

| Field | Meaning |
| --- | --- |
| `ssh` | `reachable` when the target command responds, `unreachable` on SSH connection failure, otherwise `unknown`. The job does not observe power state. A powered-on node with a failed SSH path also reports `unreachable`. |
| `service` | Actual systemd load, active, substate and unit-file state of the node's `rke2-server.service` or `rke2-agent.service`. |
| `desired_selector` / `disk_selector` | Inventory intent and the independently read local selector. A recognized selector is reported even when it differs from intent. `absent` means the sources were read and contained no selector; this is expected on agents and incomplete on servers. Unreadable, ambiguous or unsupported sources give `unknown`. |
| `cni_files` | Active config candidates (`.conf`, `.conflist`, `.json`) under `/etc/cni/net.d`. Reports recognized Calico/Cilium filenames and a count of other candidates, without opening them. `absent` is a missing directory, `known: []` with `other: 0` is an observed empty set, and `unknown` is a failed scan. |
| `local_api` | Each server directly requests `https://127.0.0.1:6443/readyz` with its local RKE2 server CA and admin client certificate/key. Only a verified HTTP 200 with `ok` is `ready`. HTTP 500/503 is `not-ready`; a refused connection is reported separately. TLS, credential and other failures are `unknown`. Agents report `not-applicable`. |
| `observations_complete` | Whether this node supplied the required evidence, independently of other nodes or the unit's health. |

Status reads the protected `config.yaml`, then `.yaml` and `.yml` files in
`config.yaml.d` in [RKE2's filename order](https://github.com/k3s-io/k3s/blob/7632c79a8a3913d18bb73d030ad707b04c026388/pkg/configfilearg/parser.go#L227-L241).
Suffix matching is case-insensitive. Directories are skipped; matching symlinks
are rejected. Each file must be a single YAML document containing a mapping.
An extra document, even an empty one before or after the mapping, makes
`disk_selector` `unknown` and the observation incomplete. The node's service,
CNI-file and API results are still reported.

`Overall: PASS` means the six observations completed with zero changes. It may
include a stopped unit, mixed on-disk selectors or a non-ready local API.
Unreachable hosts, unreadable required evidence and missing successful final
assertions fail the job; the log retains the observations from reachable peers.
Selectors and filenames describe local configuration only. Status does not
compare the [pinned Cilium HelmChartConfig](rke2-cilium-migration.md#pinned-cilium-configuration)
with the live object, inspect Cilium workloads, or test the running dataplane.
Both `migration_accepted` and `migration_authorized` are always false.

Offline verification (synthetic SSH/systemd, isolated loopback TLS):

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 180s python -m pytest -n 0 -xq --durations=5 tests/python/test_rke2_cilium_status.py
```
