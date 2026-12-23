# Fixed RKE2 and OpenBao Operations

`platform-config` provides a fixed launcher for reviewed RKE2 bootstrap and
convergence plus OpenBao status, restart, and convergence jobs. The launcher is
not a generic Ansible wrapper: it accepts one operation, one absolute inventory
path, and one absolute controller-variable file. Its fixed OpenBao edge plan and
activation routes additionally require an absolute `--plan` path.

## Fixed Operations

`scripts/platform-config-operation` exposes only these routes:

| Operation | Commands |
| --- | --- |
| `rke2-host-aliases-plan` | Coherent full-cluster inventory, ping, and aliases-only all-node guarded check with diff; predicted changes are valid plan output. |
| `rke2-host-aliases-apply` | The same fresh plan, only common alias tasks, zero-change post-check, and read-only actual NSS resolution verification on every node. |
| `rke2-ingress-none-plan` | CI-only full-cluster read-only inspection of the pinned existing Traefik installation and its consumers. |
| `rke2-ingress-none-apply` | Manual CI migration: repeat all-host preflight, journal and stage `none`, restart servers serially, verify native teardown, clean exact customization, and require a zero-change completion check. |
| `rke2-ingress-none-status` | CI-only read-only observation; successful observation can report incomplete migration. |
| `rke2-ingress-none-recover` | Manual CI forward recovery from authenticated retained stages, followed by a zero-change completion check. |
| `rke2-bootstrap-plan` | Inventory validation, `ansible.builtin.ping` for `rke2_cluster`, pristine-node and node-side source preflight, then fixed base RKE2 check mode with diff. |
| `rke2-converge-plan` | Inventory validation, cluster ping, core-health and token-equivalence preflights, then fixed base RKE2, kube-vip, legacy Runner and optional deployment-runners check mode with diff. |
| `rke2-bootstrap` | Inventory validation, cluster ping, pristine-node/source preflight, serial native-RPM installation, kube-vip and both Runner role entry points, followed by all four smoke and post-check phases. |
| `rke2-deploy` | Inventory resolution, core-health/token-equivalence preflights, serial RKE2 convergence, kube-vip and both Runner role entry points, followed by all four smoke and post-check phases. |
| `rke2-deployment-runners-plan` | CI-only transport snapshot, coherent full-cluster inventory and connectivity, then only the Apps/Platform deployment Runner playbook in check mode with diff. |
| `rke2-deployment-runners-apply` | Manual CI: repeat the runner plan, apply only the deployment Runner role, run its smoke, then require a zero-change check-mode post-check. |
| `rke2-deployment-runners-smoke` | Validate/snapshot transport-only controller JSON, resolve coherent full-cluster inventory, ping all cluster hosts, then run only the deployment-runner smoke against all servers. No apply or arbitrary selector. |
| `rke2-network-smoke` | Manual GitLab job: validate the cluster inventory, ping its first server, then run [disposable workload and policy checks](#workload-network-smoke) from its local API. |
| `rke2-worker-diagnostic-tools-plan` | Validate the cluster and worker-only SSH maps, ping all workers and preview [diagnostic package changes](#worker-diagnostic-tools). |
| `rke2-worker-diagnostic-tools-apply` | Manual GitLab job: repeat the plan, apply on workers, repeat the real apply with zero changes, then require a zero-change check. |
| `openbao-status` | Inventory validation, `ansible.builtin.ping` for `openbao`, then the strict read-only OpenBao status playbook. |
| `openbao-restart-plan` | Inventory validation, exact OpenBao cluster ping, strict status, then the active OpenBao playbook in check mode with diff. Predicted changes fail the plan. |
| `openbao-converge-plan` | Inventory validation, exact OpenBao cluster ping, strict status, then the active OpenBao playbook in check mode with diff. Reviewed same-version configuration changes are valid plan output. |
| `openbao-restart` | The OpenBao preflight, one rolling convergence with fixed restart confirmation and forced restart, strict final status, then an unchanged active check with diff. |
| `openbao-deploy` | The OpenBao preflight, one rolling convergence with fixed restart confirmation and no forced restart, strict final status, then an unchanged active check with diff. |
| `openbao-haproxy-plan` | Exact three-host read-only HAProxy activation preflight, then exclusive publication of a source-bound plan; no target guard acquisition or service mutation. |
| `openbao-haproxy-activate` | Validate the reviewed plan, authorize in its operator or CI lane, acquire all edge guards and consume the plan, repeat final preflight, activate HAProxy, qualify every node-local path, and roll back HAProxy on failure. |
| `openbao-keepalived-plan` | Exact three-host read-only Keepalived activation preflight, then exclusive publication of a source-bound plan; no target guard acquisition or service mutation. |
| `openbao-keepalived-activate` | Validate and authorize the plan, acquire all edge guards and consume the plan, repeat final preflight, start backup-priority members before the preferred member, qualify VIP state, and roll back only Keepalived on failure. |
| `openbao-smoke` | Strict direct-node and all-three-HAProxy smoke for the pre-VIP phase. |
| `openbao-vip-smoke` | After successful activation and the reviewed active desired-state handoff: the existing smoke plus active desired and actual Keepalived state, repeated exact single-owner VIP checks, strict forced-VIP service-hostname TLS and ordinary service-name resolution (DNS or static host mapping), and cluster identity agreement. |

The launcher does not accept limits, tags, playbook paths, modules, extra vars,
or arbitrary Ansible arguments. CI generates the controller-variable file for
strict per-host SSH identities and clears password-based SSH and become values
without disabling inventory-authorized passwordless privilege escalation.

RKE2 smoke verifies each node's inventory-declared `rke2_extra_config.node-label`
entries against live Kubernetes Node labels, allowing unrelated labels. Missing
or incorrect values fail the read-only check; nodes without declared labels are
skipped. RKE2's `node-label` setting applies at registration: label existing Node
objects separately with `kubectl`; smoke does not repair them or restart services.

Each mutating RKE2 bootstrap/convergence route performs exactly one live base
apply and one live apply for each enabled add-on. After all smoke suites pass, it runs the base, kube-vip,
and both GitLab Runner playbooks with `--check --diff`. Every applicable post-check
host must report `changed=0`, `failed=0`, and `unreachable=0`; otherwise the
structured summary and operation fail. This is predictive post-apply
verification, not a second live apply. A disabled GitLab Runner role skips its
management without uninstalling an existing release. The deployment-runner list
likewise defaults empty and performs no credential reads or Kubernetes inspection
while empty; omitting entries is not permission revocation or release removal.

The separate [aliases-only preparation routes](rke2-host-aliases.md) require
transport-only controller JSON and full-cluster guards independently of storage
or RKE2 installation. Bootstrap source preflight never repairs missing aliases;
prepare them through the separately approved aliases route before bootstrap.

The separate [ingress-none routes](rke2-ingress-none.md) use the same transport
snapshot boundary, complete per-host evidence, and an artifact-free plan/manual
action. Fresh `none` uses ordinary bootstrap; existing Traefik removal requires
the explicit migration. Ordinary convergence refuses an unfinished transition.

Every fixed launcher operation ends with a deterministic plain-text summary on
both success and failure. It lists only inventory hostnames selected for that
operation, their operation-neutral `server`, `agent`, or `openbao` role,
per-phase `PASS`, `FAIL`, or `N/A` status, recap counts, and the overall result.
An RKE2 host receives role `N/A` only when selected inventory membership cannot
establish exactly one of `server` or `agent`; that unresolved role makes the
summary and otherwise successful operation fail closed.
Ordinary plan and apply phases may report changes. The `rke2-post-check`,
`kube-vip-post-check`, `rke2-gitlab-runner-post-check` and
`rke2-deployment-runners-post-check` phases fail when they predict a change.
All add-ons remain server-orchestrated and render `N/A` for
agents.
The `openbao-restart-check` and `openbao-post-check` phases likewise require
`changed=0`; the `openbao-converge-check` phase permits reviewed changes. Every
OpenBao phase applies to exactly three OpenBao hosts, so none renders `N/A`.
Changed, observed-failed, and unreachable task names are grouped with affected
VM names. The GitLab Runner appears only as execution context; delegated
localhost, unrelated inventory groups, and the untargeted bastion are excluded.

An opt-in aggregate callback records only the phase, inventory hostname, safe
task name, outcome category, recap counters and fixed-label RKE2 play timings.
It never records task results,
arguments, values, diffs, addresses, exceptions, or delegated-host data. Raw
inventory output is reduced to host and role records in an invocation-private
directory and deleted immediately. The callback event file is mode `0600`, the
directory is mode `0700`, and the
launcher removes temporary summary state after success, failure, or a handled
signal. The separate restricted edge plan artifact is not summary scratch and
must remain available for its matching activation job. Matching ASCII start and
end delimiters separate the summary from surrounding CI output. Failure before inventory resolution still prints
`Overall: FAIL` without fabricating a VM row.

By default, the launcher writes that terminal summary to standard output. A
trusted wrapper may instead pre-create a regular file and set the internal
`PLATFORM_CONFIG_OPERATION_SUMMARY_OUTPUT` environment variable to its absolute
path. The file must not be a symlink, and its immediate parent must be a
non-symlink directory with no group or other permissions. The launcher then
writes the same single terminal summary to that file instead of standard output;
this internal handoff is not an operator argument.

### RKE2 Progress and Timings

The four ordinary RKE2 bootstrap/convergence routes print `START` and `END`
messages for each command phase. Base RKE2 plays also report each server
and worker batch, including parallel check-mode plays and opted-in worker pairs.
`END` means the interval ended; the command exit code and the
existing complete-host evidence checks determine success.

The terminal summary includes a phase timing table with `PASS`, `FAIL`,
`INCOMPLETE` (started without a completion record), or `NOT RUN`. Server and
worker times are subsets of their base phase, not additional time. Timings are
controller-observed wall time, including SSH and Ansible overhead. The measured
completed-phase total excludes CI setup, gaps between commands and interrupted
phases; it is not the GitLab job duration. Timing observations do not replace
recap evidence or relax zero-change post-checks.

The `platform-ci` RKE2 component suppresses routine successful/skipped output
with `ANSIBLE_DISPLAY_OK_HOSTS=false` and `ANSIBLE_DISPLAY_SKIPPED_HOSTS=false`.
Changed results, reviewable diffs, warnings and failures retain the normal
callback behavior. It uses the protected summary handoff to print and publish
one restricted `summary.txt` containing timings and per-host results. No raw
result payloads or console logs enter that report. See the component's
[report contract](../../platform-ci/docs/rke2-operations.md#progress-and-reports).

### Transport and Authorization Batching

Compatible `platform-ci` components can reuse job-local SSH connections without
increasing host apply concurrency. The component owns the key-bound control
sockets and verified shutdown before credential cleanup; the config launcher
continues to run each phase and require complete evidence before advancement.
Pipelining is already enabled in `ansible.cfg` and is separate from SSH reuse.
See the component's [SSH reuse contract](../../platform-ci/docs/rke2-operations.md#job-local-ssh-reuse).

Deployment Runner smoke also batches the full effective-authorization matrix
into one target-side invocation. It retains sequential native `kubectl auth can-i`
calls and every positive/negative assertion, reducing repeated Ansible transport
rather than API coverage. See [authorization verification](../roles/rke2_gitlab_deployment_runners/README.md#batched-authorization-verification).

Qualify these optimizations first on DEV using reviewed immutable config and CI
pins in a fresh pipeline. Keep existing node batching and compare no-change
phase timings, complete per-host results, smoke and zero-change post-checks with
the baseline. Confirm successful transport cleanup, including a protected failure
case in the synthetic fixture before the live run. Offline loopback SSH and
synthetic authorization tests do not establish real Runner/node SSH behavior,
managed-node reboot handling, live API acceptance or a performance improvement.
Promote each change only after the DEV evidence is reviewed; no source pin is
selected automatically by the launcher.

### Execution Batches

`playbooks/rke2.yml` preserves its task-only all-host admission before base-role
dependencies, then completes the server play before the worker play and final
CoreDNS verification. Both base plays use the linear strategy and fatal errors.
In check mode (plan and post-check), each base play selects all its hosts in one
batch; Ansible's existing fork limit bounds actual concurrency. This does not
parallelize command phases, add-on convergence or smoke checks.

Normal control-plane apply stays serial. Worker apply defaults to serial and may
opt into pairs through a cohort-equal private inventory declaration:

```yaml
# Declare for the complete RKE2 cluster, not only the workers.
rke2_worker_batch_size: 2
```

Only native integers `1` and `2` are accepted. Type, range and complete-inventory
agreement, including unselected peers, are validated before dependencies or host
changes. Paired apply also requires boolean enabled and `started` service intent
on every worker, so no member can bypass the existing readiness gates. Every
enabled/started node must pass local service and Node Ready checks; servers also
pass supervisor and API readiness. With the linear strategy all batch members
must finish before another batch starts. Any failure stops advancement; it does
not roll back changes already made on peers.

The same scheduling applies to bootstrap and ordinary convergence because both
use this shared playbook, as do direct and `site.yml` invocations. Existing
bootstrap source/pristine preflight is unchanged. Earlier `site.yml` plays remain
outside this barrier, and role-only invocation does not acquire playbook batching.

Worker pairs may concurrently change repository/trust/firewall state, install
packages and reboot or restart workers. There is no automatic cordon/drain or
PDB-aware eviction. Review workload replicas, placement and capacity for two
unavailable workers before opting in; Node Ready does not establish workload
recovery. Keep `1` until paired apply is qualified for the selected environment.
Check mode skips RKE2 service mutation and predicts ordinary configuration writes,
but retains existing temporary helper staging/cleanup for repository-policy
validation. Do not describe the complete check-mode path as filesystem-read-only.

Compare a fresh no-change DEV plan/apply/post-check against the serial baseline,
including complete per-host recaps, batch timing, all smoke results and zero-change
post-checks. Offline scheduling fixtures cover host overlap and failure barriers,
not real SSH/API load, package behavior, reboots or workload availability. Live
speedup and paired-worker availability require separate DEV and target qualification.

Focused offline execution checks use the shipped playbook/validator and synthetic
host operations with production readiness predicates:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 180s \
  python -m pytest -n 0 -x --durations=10 tests/python/test_rke2_execution.py
```

For attended qualification before CI adoption, follow the complete manual
fresh-install sequence in the [operator runbook](operator-runbook.md). It uses
the same preflight, base, enabled add-on, and smoke playbooks with explicit
inventory group limits and requires second-apply idempotency.
That attended procedure remains the stronger manual release-qualification path;
fixed GitLab deployments use the non-mutating post-smoke checks described above.

Review the [RKE2 artifact and egress matrix](rke2-egress.md) before installation.
It records the exact qualified package, chart, and release-bundle inputs, where
each fetch originates, and which dynamic upstream services require internal
mirroring for a finite firewall policy.

## Worker Diagnostic Tools

Use the isolated `rke2-worker-diagnostic-tools` GitLab operation to temporarily
install `tcpdump` or `traceroute` on **all** RKE2 workers. The playbook manages
packages and ownership records. It never runs the tools, grants operators
capture access, calls the Kubernetes API or restarts RKE2. Normal RPM scriptlets
still run. Ordinary bootstrap, convergence and `site.yml` ignore this input.

1. In private `group_vars/rke2_agents.yml`, request the tools you need:

   ```yaml
   rke2_worker_diagnostic_packages:
     tcpdump: present
   ```

2. Select the operation on the reviewed private revision. Check every worker's
   `install`, `remove`, `preserved` and `packages` entries in the plan log.
   `packages` includes the versions of newly required dependencies. Review
   the complete set before approving the manual apply.
3. When diagnostics finish, change `tcpdump` to `absent` on a new reviewed
   revision. Run the same plan and manual apply again. Check the per-worker
   results, including any `preserved` entries. There is no expiry timer.

| Inventory intent | Result on each worker |
| --- | --- |
| Omitted tool or empty map (default) | Leave it alone, including any ownership record. |
| `present` | Install if missing. Preserve existing installations without upgrading them or taking ownership. |
| `absent` | Remove only an installation still matching this operation's receipt. Preserve an unowned copy even if it is installed. |

Use one identical map across the workers. The operation rejects other package
names or states, overlap with `platform_base_packages`, ambiguous baseline
specifications, and workers without the `rke2-agent` RPM or with `rke2-server`
installed. It requires disjoint nonempty server and agent groups whose union
matches `rke2_cluster`, Rocky membership for all agents, and exact worker-only
SSH identity maps. Both connectivity and play execution target `rke2_agents`.

### Diagnostic Package Sources

By default the job uses each worker's configured repositories, including
reviewed internal HTTPS snapshots. Leave `rke2_worker_diagnostic_use_rocky_vault`
unset or `false` for that behavior. A repository failure stops the job without
switching sources.

For workers pinned to the retired Rocky 10.2 x86_64 public mirrorlists, a
reviewed exception can select the [Rocky Linux Vault](https://docs.rockylinux.org/10/teams/rel_eng/repo/#vault)
in private `group_vars/rke2_agents.yml`:

```yaml
rke2_worker_diagnostic_use_rocky_vault: true
```

Use the same boolean on every worker. The helper first verifies that DNF's
effective `releasever` is `10.2` and checks the standard BaseOS, AppStream and
extras mirrorlists and local Rocky 10 signing-key configuration. A snapshot,
extra enabled repository or different release fails this check.

When a package change is needed, the helper rechecks those sources after
plugin configuration, then sets the three HTTPS base URLs under
`https://dl.rockylinux.org/vault/rocky/10.2/` in memory before loading metadata.
It checks the selected sources again before and after the load. The workers
need direct access to the archive. DNF files, `releasever` and ordinary package
operations stay unchanged.

Archived RPMs receive no new security fixes. Keep the exception through the
reviewed removal, which also needs metadata. Remove the setting after cleanup
or when the workers have a working, reviewed repository policy.

### HTTP Mirrors for Development

HTTPS is the default and is recommended for production. An isolated development
environment can use an existing internal HTTP mirror for worker diagnostics.
HTTP exposes requests and allows metadata substitution or replay, including
selection of older signed RPMs. Restrict network access to the approved workers
and paths, verify mirror contents and RPM trust independently, and keep all
other TLS checks enabled.

Enable the [Rocky repository policy](../roles/rocky_repository_policy/README.md)
with `rocky_repository_policy_allow_http: true` only for the intended scope.
Worker diagnostics also require an independent, identical approval on every
worker. Keep Vault off. For example, in private `group_vars/rke2_agents.yml`:

```yaml
rke2_worker_diagnostic_http_mirror:
  environment: dev
  non_production: true
  releasever: "10.2"
  workers:
    worker-a: "192.0.2.21:22"
    worker-b: "192.0.2.22:22"
  baseurls:
    os: http://10.0.0.10/snapshots/10.2/base/
    apps: http://10.0.0.10/content/apps/
```

Replace the example with reviewed literals. `environment` must match both
`platform_environment` and the CI inventory environment. The boolean
`non_production: true` is mandatory. Names containing `prod` or `production`
as a hyphen-separated word are rejected. The name alone never authorizes HTTP.
Match `releasever` to the configured Rocky 10 release. In `workers`, map every
agent's inventory name to its literal `ansible_host:ansible_port`, using the
inventory name and port 22 for omitted fields. In `baseurls`, list every
enabled repository ID and its sole configured base URL. Keep these approvals
independent of the values they check so drift requires review.

The HTTP option supports Rocky 10 x86_64 with one private IPv4 mirror on port
80. Use distinct directory URLs ending in `/`, without credentials, queries
or path traversal. Require `gpgcheck: true`, the local `RPM-GPG-KEY-Rocky-10`
and an existing `repo_gpgcheck: false` policy. Do not disable metadata
signatures to use this option. Mixed origins, mirrorlists, metalinks, proxies,
custom headers, delta RPMs, alternate package origins and redirects are rejected.
Remove `rke2_worker_diagnostic_http_mirror` to withdraw approval. For HTTPS,
also disable `rocky_repository_policy_allow_http` and review the new sources.

For changes, direct HTTP GETs populate a fresh private DNF cache. The helper
checks the repository index, relative paths, sizes and SHA-256/SHA-512 checksums
and uses DNF's `fill_sack_from_repos_in_cache` to resolve the transaction without
following redirects. The index is limited to 1 MiB and 64 entries, with up to
512 MiB of metadata per repository, 2 GiB across all indexes and metadata,
and 256 MiB per file. All metadata and RPM downloads in one worker helper
invocation share a ten-minute deadline with a 30-second socket timeout.
Allow temporary space under `/var/tmp`.

Apply verifies signatures against the system RPM trust database. Review all
trusted keys: the configured key path alone does not pin the signer. Each RPM's
signed name, epoch, version, release and architecture must match the preview.
Before writing a pending record, the helper repeats the solve using only the
installed system and verified local RPMs. A dependency added solely by unsigned
metadata fails this check. No repository files or release selections change.

### Package and Recovery Checks

Workers need Rocky 10, Python bindings for DNF 4 and RPM, native DNF history,
plugins, and a reviewed [repository policy](../roles/rocky_repository_policy/README.md)
with HTTPS origins (except for the approved HTTP mirror above), local GPG key references
and package signature checks.
Provision trusted keys in advance. Each worker runs the shared repository
validator in memory, even when its packages already match. Only workers with
changes load fresh metadata and resolve dependencies. They recheck sources
after plugin configuration and again after loading metadata. During a preview,
DNF resolves dependencies using private cache, log and persistence directories.
Check mode writes no RPMs or receipts. A successful plan leaves package
downloads, signatures and scriptlets untested.

If a preview or transaction fails, look for `[stage=…]` in the job log.
The controller checks the command status before decoding a plan. It reports
only fixed failure stages and keeps native diagnostics and repository data
private. Keep debug tracing off.

| Stage | What to check |
| --- | --- |
| `input`, `rpm-state`, `receipts` | Inventory selection, worker RPM identities and protected ownership records. |
| `policy`, `configuration`, `plugins`, `sources`, `post-metadata-sources` | Reviewed validator, DNF options, plugin configuration and effective sources before and after metadata loading. |
| `repository-metadata` | Check the release lifecycle, mirror availability, DNS and TLS from the worker network. Verify `repodata/repomd.xml` and its referenced files. HTTP mirror checks reject redirects, unsafe locations, oversized downloads, timeouts and checksum mismatches. |
| `metadata`, `resolve`, `projection` | Other metadata loading failures, dependency resolution, transaction scope and agreement with the preview. |
| `download`, `signature`, `pre-transaction` | Payload access, checksums, trusted signing keys and the final policy and state checks. |
| `transaction`, `verification`, `cleanup` | Review native history, installed identities and retained state before considering another run. |
| `execution`, `invalid-result` | Missing or unrecognized command evidence, or invalid success output. Review the pinned helper and controller together. |

Review source changes separately. The operation never substitutes a different
release or archive when a repository is unavailable. Removal also loads fresh
metadata when a receipt authorizes a transaction.

Apply repeats the check and previews every worker. One worker may load metadata
while another is still checking its sources. No transaction starts until every
preview passes. Each worker then rechecks its RPM identities and receipts.
Only workers with changes resolve dependencies again. The resulting package
plan must match that worker's preview exactly.
The earlier GitLab plan is advisory: repository contents may change between jobs.
DNF runs with weak dependency installation and automatic dependency removal
disabled. The helper rejects replacements, unrelated erasures and unreviewed
sources. It checks downloaded payloads and signatures, completed DNF history
items and fresh RPM database identities. Newly installed dependencies remain
after cleanup. Each play phase needs a successful final assertion on every
worker. The second real apply and final check must both report zero changes.

Keep package managers, backups/restores and other lifecycle operations idle
during these jobs. Workers can complete independently; there is no cluster
rollback. The root-only directory
`/var/lib/platform-config/rke2-worker-diagnostic-tools` holds one `0600`
receipt per managed tool. It records the installed RPM version, architecture,
installation transaction and time, and database instance. Unexpected files,
unsafe metadata, mismatched identities or a retained `pending` marker stop
further package management. After a failure, first rule out an active writer,
then compare each host's protected records, DNF history and current RPM
identities. Preserve the evidence for reviewed recovery. Never assume a
failed job made no changes or delete a marker simply to retry.

## Workload Network Smoke

Select `rke2-network-smoke` in a protected GitLab web pipeline. This manual
job uses the first inventory server’s local RKE2 API and the first two
inventory agents’ `rke2_node_name` values (default: inventory hostname).
Both workers must be schedulable Linux/amd64 nodes able to run the pinned
Docker Official Python image. Reserve the `platform-network-smoke` namespace
for this job. Exclude concurrent cluster changes.

The [fixture](../roles/rke2/files/network_smoke.yml) contains one HTTP
Deployment, one ClusterIP Service and two unprivileged clients without API
tokens. The protected job log records actual node placement and newly
allocated Pod addresses. Every successful HTTP probe checks the UID of the
Pod expected to answer, including the second listener used for egress testing.

| Phase | Required result |
| --- | --- |
| Baseline | Both clients resolve the fixture Service to its ClusterIP. The same-node and cross-node clients reach the same responder by Pod IP and ClusterIP. |
| Selector ingress | The cross-node client still reaches both addresses. The same-node client times out opening a new TCP connection to each. |
| Excluded `ipBlock` | With ingress restored, isolate cross-node client egress. Allow the same-node client by selector and the responder’s `/31` **except its observed `/32`** on TCP 8080. The isolated client must reach the same-node client’s HTTP listener but cannot reach the responder on that same worker. The witness must still reach the responder. |
| Restoration and cleanup | Removing each policy restores both clients’ direct and Service paths. The original Pod UIDs, addresses and placement must remain stable. Delete the newly created namespace and verify absence. |

Only a **connect timeout to a literal IP** counts as denied. Refusal, an exec
error, bad DNS, a wrong HTTP body or an unhealthy witness cannot pass. The
`ipBlock` result is a negative observation: CNIs can exclude managed Pod
identities from CIDR rules altogether. It does not prove a positive CIDR
allow or equivalence of existing application policies.

The job uses create-only resources and UID/resource-version preconditions on
deletion. A pre-existing namespace stops the run. Failed probes still attempt
owned cleanup; observed foreign policies or replaced identities stop cascading
deletion. Cancellation, loss of the API, or an unconfirmed create/delete can
also leave a namespace for review. Keep the failed job link rather than
retrying to clean it up. Run the same pinned fixture on the predecessor, after
recovery, and on the successor. Each pass covers those two workers and the
recorded paths; migration, recovery and external traffic require separate evidence.

## CNI Convergence Guard

`rke2_cni` remains `calico` by default. Set the same canonical RKE2 selector
string across the cluster: `calico`, `cilium`, `canal`, `flannel`, or `none`,
optionally `multus,` followed by one of the four primary plugins. Admission of
a selector does not qualify that plugin's installation or networking profile.
Do not set `cni` or `cni+` through `rke2_extra_config`. Extra-config keys must be
canonical lowercase native option names, without quotes or whitespace.

Before RKE2 base roles or their dependencies, `playbooks/rke2.yml` checks every
inventory server, even when a limit selects only an agent or one server. This
task-only guard runs in both normal and check mode and resolves defaults without
overwriting inventory. An installed server must already have the desired `cni`
in its native configuration. A missing selector is not interpreted as the
Ansible Calico default. Matching installed servers and fresh serial-join peers
are permitted; partial installations require review.

Inspection requires the standard native RPM binary, configuration, kubeconfig,
and data paths. It checks protected, bounded files, the fixed systemd launch
command and its environment sources (including `PassEnvironment`).

The guard reads `config.yaml` first, then up to 64 `.yaml` or `.yml` fragments
in `config.yaml.d` in [RKE2's filename order](https://github.com/k3s-io/k3s/blob/7632c79a8a3913d18bb73d030ad707b04c026388/pkg/configfilearg/parser.go#L227-L241).
Suffix matching is case-insensitive. The guard skips directories and rejects
matching symlinks, failed scans and any conflicting `cni` value, even if a
later fragment restores the original selector.

Duplicate YAML keys, aliases, append/path overrides, CNI/config/data-directory
environment overrides, unsafe metadata and pending systemd reloads also fail
before RKE2 mutation. Raw configuration remains
inside the protected inspection action; only sanitized state and reason codes
are exposed. No helper is installed and no configuration or service is changed.

`cni-change-requires-migration` means ordinary convergence would change the
installed selector. Do not bypass it by editing target configuration or deleting
state. A separately qualified migration is required; this guard does not
implement Calico-to-Cilium migration. Configuration agreement is not observation
of the running dataplane, connectivity, or policy enforcement. Exclude concurrent
out-of-band configuration and lifecycle changes during inspection and convergence.

The separate [Calico-to-Cilium preparation preflight](rke2-cilium-migration.md)
adds full-cohort native health, artifact, addressing/IPAM and policy observations.
Its successful `observed` result is not migration authorization.

The role repeats the guard before its own tasks, but role-only callers have
already run meta dependencies. The strong pre-role barrier belongs to
`rke2.yml`; it does not protect earlier, unrelated plays in `site.yml`.

Focused offline verification uses the real guard and fixed-playbook ordering
with relocated files and synthetic native observations:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 300s python -m pytest -n 0 -x --durations=5 \
  tests/python/test_rke2_cni.py
```

## API Audit Logging

Set the strict boolean `rke2_audit_enabled: true` in private inventory to select
the role's fixed Metadata-only audit policy on RKE2 **servers**. The public
default is `false`; agents receive no audit policy or audit configuration. This
uses ordinary RKE2 convergence, including its existing serial restart and
readiness checks.

The role installs `audit-policy.yaml` under `rke2_config_dir` (normally
`/etc/rancher/rke2`) as root-owned `0600` **before** rendering the native
`audit-policy-file` setting. It manages the selected policy's contents and
permissions, so review any existing policy before enabling this option. Linked,
non-regular or foreign-owned policy/log files and linked/non-directory/foreign-owned
log directories fail before audit writes. The standard
`/var/lib/rancher/rke2/server/logs` directory is root-owned `0700`, with the
installed SELinux policy's default context. Policy changes notify the same
`Restart RKE2` handler as configuration changes.

The policy records all requests at `Metadata` level and omits the duplicate
`RequestReceived` stage. This includes sensitive-resource access, workload changes,
exec/port-forward/proxy operations and credential requests, without recording
request or response bodies. Audit metadata remains private operational evidence.
Setting the option back to `false` omits this role's native selection and retains
the policy and log files; independently configured native auditing is not managed
by this option.

RKE2 `v1.35.5+rke2r2` supplies the default log path
`/var/lib/rancher/rke2/server/logs/audit.log` and rotation arguments
`audit-log-maxage=30`, `audit-log-maxbackup=10`, and `audit-log-maxsize=100` when
`audit-policy-file` is selected. Managed auditing requires the standard data
directory. Conflicting `audit-*` entries in `rke2_extra_config`, or audit flags
inside its `kube-apiserver-arg`/`kube-apiserver-arg+` lists, are rejected. Other API
server arguments remain available as lists of strings.

For an existing cluster:

1. Review the complete `rke2-converge-plan`, including the base and add-on diffs.
   The existing deployment workflow converges those components as well as auditing.
2. Review available space on the filesystem backing the log directory. Ten
   100 MiB backups plus the active log can occupy approximately 1.07 GiB before
   overhead. `maxage=30` is not a guarantee of 30 days of retained history: the
   backup-count limit can remove younger logs. Size retention against observed
   request volume and other filesystem consumers.
3. Apply through the reviewed serial workflow. After each server restart, verify
   local API readiness and cluster/etcd health. Stop on failure before advancing.
   If convergence is interrupted after file publication but before the handler,
   file idempotence alone does not prove the running API server adopted the policy;
   inspect effective state and review the necessary restart before continuing.
4. Confirm the effective audit arguments and generate an authenticated read
   against each server's local API. Verify a matching `Metadata` event in that
   server's protected log, including the response status and absence of request
   and response bodies. Check native file permissions, SELinux access and log
   growth. Do not publish raw audit events in CI output or Git.
5. Require an unchanged post-check and rerun the existing
   [kube-bench assessment](rke2-kube-bench.md). These changes target controls
   `1.2.16`–`1.2.19` and `3.2.1`; policy coverage (`3.2.2`) still requires review.

The fixed policy is important: RKE2 creates a `level: None` policy if its selected
policy file is missing. Flag checks alone therefore do not establish that events
are recorded. This option selects audit logging; it does not select `profile: cis`.

Focused offline checks exercise actual Ansible file tasks and the shared config
template, with only filesystem paths and the service action isolated:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 180s python -m pytest -n 0 -x --durations=5 tests/python/test_rke2_audit.py
```

These checks cover selection, validation, protected staging, restart notification,
check mode and idempotence. Native policy acceptance, event delivery and SELinux
behaviour require the approved live verification above.

## Static DNS for Pods

VM `/etc/hosts` entries do not become pod DNS records. For environments using
reviewed static service addresses, select `rke2_coredns_static_hosts` in private
cluster inventory (public default `[]`):

```yaml
rke2_coredns_static_hosts:
  - address: 192.0.2.20
    names:
      - charts.example.test
  - address: 192.0.2.21
    names:
      - git.example.test
```

Each entry has exactly `address` and `names`: a canonical IPv4 literal and a
nonempty list of lowercase fully qualified names. Combine aliases at the same
address; duplicate names, conflicting entries, and Kubernetes, reverse or
localhost namespace overrides are rejected. Select the same list and cluster
domain on every cluster member. Keep node aliases for host/containerd access.

For an external OpenBao service, declare its reviewed service hostname and address
in private cluster inventory when using static DNS. This provides Pod name
resolution only; the secret-integration controller still needs separately
configured CA trust, network access and OpenBao authentication.

This optional configuration is qualified for **RKE2 `v1.35.5+rke2r2` and its
bundled `rke2-coredns` chart `1.45.212`**, using standard data paths and active
services. Other versions require review of the packaged chart contract. The
chart is embedded in RKE2; installing this customization does not fetch it from
the external repository whose DNS may be unavailable.

`playbooks/rke2.yml` performs a read-only ownership/path preflight before the
base roles or their dependencies. The bootstrap server alone writes
`/var/lib/rancher/rke2/server/manifests/rke2-coredns-config.yaml`, a labelled
`HelmChartConfig` named `rke2-coredns` in `kube-system`. Competing fixed sources
on other servers, unsafe paths and foreign live customization block management.
Do not run concurrent out-of-band CoreDNS or Helm configuration changes; the
ownership label is a coordination convention, not an authorization mechanism.

The complete qualified server list preserves Kubernetes service discovery and
the packaged health, metrics and caching settings. One `hosts`
plugin adds the static records. It uses `/dev/null` as its file input, so it
does not import unrelated entries from the CoreDNS pod's own `/etc/hosts`.
Known IPv4 names return A records and empty successful AAAA answers.

`rke2_coredns_forward_enabled` defaults to `true`, retaining
`forward . /etc/resolv.conf`. This requires nameservers in each CoreDNS Pod's
resolver file. For a cluster with no upstream DNS, declare the same strict
boolean on every cluster member:

```yaml
rke2_coredns_forward_enabled: false
```

This omits forwarding, even with an empty static-host list. Kubernetes records
and configured static names still resolve. Unlisted names outside Kubernetes
return `SERVFAIL` and can log `no next plugin found`; no upstream is queried.
It uses the same ownership guards, desired-spec hash and rollout verification.
Manage this through inventory and the HelmChartConfig, rather than editing the
Helm-generated ConfigMap.

Publication happens after bootstrap API readiness. Verification waits until
**all servers and agents have completed base convergence**, avoiding a first-node
deadlock on CoreDNS replica placement. Before external add-on orchestration, it
checks the live HelmChartConfig values, effective Corefile, desired ConfigMap and
pod-spec annotations, and deployment rollout. Final RKE2 smoke repeats these
read-only checks without invoking mutating role dependencies. The fixed launcher
retains its existing phases and approvals. Direct role-only calls stage the
configuration but do not provide this whole-playbook ordering guarantee.

Check mode validates and previews changes without starting rollout or resolution
checks. An unmanaged empty default preserves foreign customization. Once owned,
changing the list removes obsolete entries; setting it to `[]` publishes the
qualified baseline without `hosts`, retaining the selected forwarding mode.
It retains the owned HelmChartConfig:
deleting a server manifest alone would not delete the live resource.

These gates verify configuration and rollout, not workload DNS or HTTPS. During
connected acceptance, test normal application lookups from Helm, manager and
job/helper pod contexts, including their actual search suffixes and timeout
behaviour. Also verify an ordinary Kubernetes Service lookup. With no reachable
upstream, unlisted external names remain unresolved; non-cluster search suffixes
can still cause delays. A trailing-dot diagnostic lookup alone is insufficient.

For private HTTPS chart repositories, the independent optional
`rke2_kube_vip_chart_repo_ca_src` / `rke2_kube_vip_chart_repo_ca_sha256` and
`rke2_gitlab_runner_chart_repo_ca_src` / `rke2_gitlab_runner_chart_repo_ca_sha256`
pairs embed reviewed, byte-pinned CA bundles into each `HelmChart.spec.repoCA`.
This configures the Helm install job's trust, separately from Runner
`certsSecretName`, controller Git trust and node/containerd trust. Both the index
and its advertised archive URL must resolve and pass strict TLS. See the
[kube-vip](../roles/rke2_kube_vip/README.md) and
[Runner](../roles/rke2_gitlab_runner/README.md) role contracts.

Fast offline iteration uses separate bounded batches. Keep the timeout inside
the container and select explicit files or node IDs; appending `.` would collect
the entire repository. Validation matrices execute the real Ansible assertions
in batches rather than launching a playbook for every input variant.

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout --signal=TERM --kill-after=2s 85s python -m pytest -n 0 -x -q --durations=5 \
  tests/python/test_rke2_coredns.py \
  -k 'invalid_structure or invalid_address or invalid_name or duplicates_and_conflicts or serial_bootstrap_checks or custom_domain or reordering'
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout --signal=TERM --kill-after=2s 85s python -m pytest -n 0 -x -q --durations=5 \
  tests/python/test_rke2_helm_repo_ca.py
```

Select affected lifecycle/ownership/transport tests by node ID separately. For
example, the complete-base-before-DNS boundary and failed-agent barrier are:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout --signal=TERM --kill-after=2s 85s python -m pytest -n 0 -x -q --durations=5 \
  tests/python/test_rke2_coredns.py::test_real_fixed_playbook_completes_all_base_nodes_before_dns_gate \
  tests/python/test_rke2_coredns.py::test_failed_base_agent_prevents_final_coredns_verification
```

These selections are iteration checks, not a replacement for the authoritative
serial suite. A timeout is incomplete verification: inspect the active case
before broadening or repeating the run.

For an initialized cluster, use a fresh `rke2-converge-plan`, review its changes,
then separately approve `rke2-deploy`; retain the core-health/token gates. Real
Helm installation, strict endpoint TLS and a successful Runner job remain
connected acceptance requirements.

The bootstrap plan fails before check mode unless every selected node is
pristine. On fresh nodes, check mode validates the RKE2, registry, and Traefik
templates without creating target directories and reports the exact package and
managed configuration scope as changed. Child-file diffs become available after
their parent directories exist; the bootstrap job still requires a reviewed
plan.

### Bootstrap Source Preflight

Both bootstrap routes run `playbooks/rke2-bootstrap-preflight.yml` across the
complete `rke2_cluster` before the base playbook can change firewalld, kernel
packages, trust, signing keys, or RKE2 installation. Existing inventory and
pristine-node gates remain mandatory. A failure on any node stops the route.
The source probes also execute when this preflight is invoked with `--check`.

After validating inventory source types and credential-free HTTPS URLs, each
managed node uses `ansible.builtin.uri` and its own Ansible Python TLS trust to:

- GET `rke2_rpm_gpg_key_url`, require HTTP 200, and compare the response in memory
  with the mandatory lowercase `rke2_rpm_gpg_key_sha256`. No key file is saved or
  imported. The apply role still enforces its checksum, GPG fingerprint and
  package signatures. Repository metadata-signature verification defaults on
  and follows the [inventory-selected policy](#rpm-repository-trust).
- GET each unique explicit `rke2_registry_mirrors` API endpoint once per host.
  Bare origins receive `/v2/`; existing path endpoints ending in `/v2` or `/v2/`
  retain that API path without doubling it. The response must identify
  `Docker-Distribution-Api-Version: registry/2.0` and return either HTTP 200
  with an empty or empty-object body, or HTTP 401 with an HTTPS Bearer realm.
  HTML 200, Basic 401, other status codes, and redirects fail.

Probe URLs lowercase only the authority (DNS hostname and optional port) before
deduplication and CA lookup; repository path case remains significant. Selected
per-registry configs require canonical lowercase `rke2_registry_configs` authority
keys and matching lowercase endpoint authorities. Noncanonical or case-ambiguous
custom config names fail before HTTP; use lowercase names in both mappings.
Without custom configs for an authority, mixed-case DNS endpoints can normalize
and deduplicate normally using the node's Python/system trust.

Requests use strict certificate verification, no redirects, no retries, no
netrc credentials, and a 30-second socket timeout. Trust must already exist:
the key uses the node's Python/system CA store; each registry uses its selected
`rke2_registry_configs[authority].tls.ca_file` if configured, otherwise the
node's Python/system CA store. An explicit `ca_file` must already be readable
on that node. `rke2_registry_ca_src` is a controller source for later apply,
not evidence of node trust; preflight never copies or installs a CA. Prepare
required trust separately before retrying; see [Prepare Node HTTPS Trust](#prepare-node-https-trust).
TLS bypass settings are rejected.

With no explicit mirrors, registry probes are skipped and the key probe remains
mandatory. A successful registry API GET establishes only node-side endpoint
reachability, TLS, and API identity. It does not qualify token exchange, image
availability or pulls, full RPM downloads/dependency resolution, or Helm jobs.

RKE2 bootstrap accepts only recreated nodes without existing RKE2 packages,
configuration, state, or binaries. It is a one-time installation path and does
not uninstall or migrate an existing cluster. Recreate a node before retrying a
bootstrap that failed after package installation; the guard intentionally does
not resume a partially installed node. The convergence plan and deployment
require core cluster health without requiring the desired Traefik or kube-vip
state, so those managed resources can be repaired. RKE2 convergence runs servers
before agents with fatal errors and the [mode-aware batch policy](#execution-batches),
then reconciles kube-vip and the optional GitLab Runner before verifying all enabled layers.
Each enabled, started node must recover its local service and Kubernetes Node
`Ready` condition before the next apply batch can start. Server nodes must also
recover the supervisor port and local API
`/readyz` response. RKE2-specific firewall policy is reconciled before the API
and Node readiness gates. This deployment path is for an existing healthy
cluster; use `rke2-bootstrap` for explicitly recreated clean nodes.
Delegated Kubernetes readiness checks connect to the bootstrap server with that
host's inventory-selected SSH key rather than the current serial node's key.

The convergence preflight reads the controller and installed cluster-token files
under `no_log` and fails before check mode or mutation unless their semantic
values match. The controller token must be a nonempty single line with no CR or
LF. An installed token may have one final LF, which is ignored only for the
comparison; CR and embedded LF remain invalid. Normal convergence never rotates
cluster credentials. The role writes the equivalent target token with exactly
one final LF so repeated convergence does not report byte-level drift.

When both desired registry mappings are empty, the same preflight refuses to
remove registry configuration while `registry.dev/` remains in standard
Kubernetes Pod, ReplicationController, Deployment, ReplicaSet, StatefulSet,
DaemonSet, Job, or CronJob container, init-container, or ephemeral-container
images. It also scans the complete static-manifest tree on every RKE2 server.
Inspection results remain under `no_log`; failures report only a fixed reason,
not workload payloads, image values, manifest paths, or manifest contents.
Custom workload resources are outside this fixed built-in workload query and
require a separately reviewed discovery and access policy before relying on
them during registry retirement.

The launcher translates `HUP`, `INT`, and `TERM` into `TERM` for its active
Ansible child, waits for that child, and returns the conventional launcher
status of 129, 130, or 143. Cancellation stops later fixed commands, but it
cannot roll back changes already completed by Ansible or a managed host.

## Prepare Node HTTPS Trust

Before the first bootstrap plan, qualify name resolution, the endpoint's served
certificate chain and the actual managed-node Python trust store. These are
separate prerequisites. A certificate-issuer error alone does not distinguish a
missing client CA from a missing intermediate on the server.

| Trust Context | Responsibility |
| --- | --- |
| CI controller | Trust used to fetch configuration sources; a controller CA File variable does not install trust on managed nodes |
| Managed-node OS/Python | Preinstalled approved CA trust for the RPM-key request and registry probes without an explicit `ca_file` |
| Selected registry `tls.ca_file` | An already installed node-local CA file for that registry probe; it does not configure RPM-key trust |
| HTTPS endpoint | Serve its leaf certificate and required intermediates; clients normally hold the root trust anchor |
| Kubernetes jobs/pods | Separate name-resolution and trust configuration; successful host HTTPS does not qualify these consumers |

Use a separately approved baseline/trust preparation procedure:

1. Obtain the CA chain from the authoritative PKI source and verify reviewed
   SHA-256 certificate fingerprints. A certificate fingerprint hashes DER
   certificate bytes; it is not the SHA-256 of a PEM file. Keep the file-byte pin
   required by `registry_ca_trust_sha256` distinct from that fingerprint.
2. Prefer an endpoint that serves its complete intermediate chain. If the server
   cannot be changed, an environment may explicitly approve client-side trust
   for the exact issuing intermediate alongside the root. Installing that
   intermediate as an anchor grants it system-wide trust, not just issuer-cache
   status. Do not install a downloaded server leaf as a client trust anchor.
3. On Rocky Linux, install the approved root in
   `/etc/pki/ca-trust/source/anchors/` as a root-owned `0644` certificate and run
   `update-ca-trust extract`. If client-side intermediate trust is approved,
   verify its fingerprint and relationship to the root and install it as a
   separate `0644` CA file before refreshing trust. Do not overwrite generated CA
   bundles manually or skip the strict bootstrap source checks.
   The scope of trusted issuers is an environment policy decision, not a public
   default to copy across environments.
4. Verify strict hostname-aware TLS on every selected node, then start a fresh
   bootstrap plan. Require the node-side Python key request, SHA-256 assertion
   and selected registry API probes to pass before reviewing the base RKE2 plan.

The existing `roles/registry_ca_trust` role installs a reviewed, file-digest-pinned
OS trust anchor and refreshes system trust. Its RKE2 dependency runs after the
fixed bootstrap source preflight, so future role convergence cannot prepare that
preflight. There is currently no dedicated CA-only preparation playbook or fixed
operation route. `playbooks/base-os.yml` does not install CA trust, and the registry
playbook also converges other roles. Do not use either as an assumed CA-only fix.
For a target-local baseline action, use the standalone
[`rocky-ca-trust-prepare` helper](rocky-ca-trust.md): offline certificate inputs,
read-only check and explicitly confirmed apply, followed by separate endpoint
verification. It is not a CI operation and is not invoked by bootstrap preflight.

Keep site-specific certificate names, fingerprints, downloads, target lists and
approved installation commands in the private environment runbook. Keep this
preparation separate from host-alias application and bootstrap; neither installs
a controller CA during source qualification or bypasses TLS verification.

## Prepare The RKE2 Cluster Token

Generate one cluster token **before the first bootstrap** on a trusted machine;
this workflow requires a supplied token rather than generating one during apply:

```bash
openssl rand -hex 32
```

Store the 64 hexadecimal characters, **without the command's trailing newline**,
in an owner-only file outside Git referenced by `rke2_token_src`. For GitLab CI,
provide the value through the protected **File** variable
`PLATFORM_CI_RKE2_CLUSTER_TOKEN`, scoped to the reviewed deployment environment
with variable expansion disabled.

Keep the same token for all servers and agents and subsequent convergence runs.
Retain a protected backup with the cluster recovery material; do not regenerate
it per pipeline or commit it to Git. This is separate from the GitLab Runner
authentication token (`glrt-...`).

## OpenBao Edge Lanes

`platform-tools` owns the `platform-openbao-edge` facade. Its `haproxy-plan`,
`haproxy-activate`, `keepalived-plan`, `keepalived-activate`, `smoke`, and
`vip-smoke` subcommands map only to the six corresponding `openbao-*` routes
above. All take `--source`, `--inventory`, and `--controller-vars`; the first
four require `--plan`, which smoke commands reject. The launcher itself runs
from the selected source checkout and does not take `--source`. CI can invoke
it directly without adding the facade to its image. Neither boundary accepts
arbitrary playbooks, limits, approval overrides, or generic command passthrough.

These six routes and `openbao-status` require transport-only **JSON** for
`--controller-vars`, using the [storage transport schema](storage-check.md#storage-apply).
They validate and snapshot it before inventory execution; YAML and operation or
approval overrides in that file are rejected. Keep policy and readiness in
reviewed private inventory. Destination-key maps must cover exactly the three
OpenBao hosts plus the optional inventory-selected
[SSH probe worker](../roles/openbao_haproxy/README.md#ssh-worker-probes), each bound
to its own SSH destination and port. The worker is not an activation target.

The action plugin and shared module utility own schema `1` plans with a fixed
1800-second TTL. Plans bind clean committed configuration and private inventory
Git identities, inventory path, environment, exact hosts and evidence, and lane.
GitLab plans additionally bind the digest-pinned image, project, pipeline, and
matching plan-job identity. CI requires a protected default-branch web pipeline
and a matching same-pipeline manual activation job; it does not use a TTY or
continue in a terminal. Operator activation requires exact TTY approval of the
displayed host/operation/plan-digest string. Existing Make activation targets
remain direct interactive entry points using an in-memory plan.

Read-only plan mode allows readiness false and is not Ansible check mode.
Activation requires the corresponding private readiness gate to be exactly
boolean true on every host. Review and commit that declaration before planning
an approved activation; changing it after planning invalidates the private SHA.
Retain the pre-activation disabled/stopped desired state for the selected service.
Source, lane, evidence drift, or expiry requires a new plan, not an edited plan.

Operator output must be a new absolute filename outside every Git repository
in an existing current-owner `0700` non-symlink directory. Core publishes it as
`0600` without overwrite. CI uses only the fixed restricted plan artifact from
its matching plan job. Do not publish plan evidence in public logs or reports.
Keep plan review, manual job start, activation, qualification, failure rollback,
and reporting within CI for that lane; there is no terminal completion step.

The target-root guard at `/var/lib/platform-config/openbao-edge-guard` records
`active/owner.json` and permanent `consumed/<plan_id>` entries. It is acquired on
all hosts and consumes the plan before final preflight. It coordinates only
supported HAProxy/Keepalived activation, not root, out-of-band changes, or rolling
operations. Prohibit concurrent other lifecycle operations. Partial acquisition,
interruption, unknown rollback, or unverified release retains affected records
for reviewed recovery; no automatic unlock or consumed-record deletion is
permitted. Success or independently verified per-host rollback releases only
owned active guards. Every retry needs a fresh plan after recovery. See
[Guard Recovery](operator-runbook.md#openbao-edge-guard-recovery).

The operation report must show qualification and rollback outcomes and the
lifecycle keys required for the private source handoff:

| Successful Activation | Reviewed Private Desired-State Commit |
| --- | --- |
| HAProxy | `openbao_haproxy_service_enabled: true`, `openbao_haproxy_service_state: started`, `openbao_haproxy_activation_ready: false` |
| Keepalived | `keepalived_vip_service_enabled: true`, `keepalived_vip_service_state: started`, `openbao_keepalived_activation_ready: false` |

Neither lane automatically mutates or pushes those values. Activation qualifies
runtime state against its immutable pre-activation source; subsequent smoke or
the next edge plan consumes the reviewed private handoff commit. In CI, use the
corresponding fixed smoke job with that revision, not a terminal continuation.
Firewalld readiness and enablement remain a separately approved prerequisite.
These routes do not establish live qualification or authorize normal traffic.
See [OpenBao Edge Plans](operator-runbook.md#openbao-edge-plans) and
[VIP Acceptance](operator-runbook.md#openbao-vip-acceptance).

## Operational Image

This repository does not build or publish an operational job image. Private CI
bindings select a maintained image by immutable registry digest, and the public
components verify its complete reference, architecture, and required toolchain
before fetching `platform-config`.

The qualified dev binding pulls this upstream image directly from GHCR:

```text
ghcr.io/ansible/community-ansible-dev-tools:v26.8.0@sha256:70f705fee2386deb320598ea011812292598111cca85f0107ee9479062628e79
```

The fixed paths require Ansible Core `2.21.x`; RKE2 additionally requires
`ansible.posix` `2.2.2`, while OpenBao status requires no external collection.
Jobs must not install packages or collections at runtime. A mutable tag or local
image name is not an operational identity.

## RPM Repository Trust

The RKE2 role installs native RPMs directly and does not download or execute the
upstream installer script. Private inventory must select an exact
`rke2_version`, native RPM release, SELinux package NEVRA, EL major,
architecture, two HTTPS repository URLs, and an HTTPS signing-key URL with its
reviewed SHA-256 and OpenPGP fingerprint. Full repository URLs are configurable
so an environment can select approved corporate mirrors without changing the
role.

The role downloads the signing key with the configured checksum, verifies its
fingerprint during import, and configures common and version repositories with
package GPG checks enabled. Repository metadata GPG checks default to enabled.
Both repositories remain
disabled by default and are enabled only for the exact RKE2 package transaction.
The installed node-package NEVRA, SELinux-package NEVRA, and RKE2 binary version
are verified before the service is managed. The role permits upgrades but does
not perform downgrades; selecting a lower package identity fails closed.

`rke2_rpm_repo_gpgcheck` accepts only a boolean and defaults to `true`. An explicit
private-inventory `false` changes only `repo_gpgcheck` on both RKE2 repositories
for an approved mirror-metadata exception. It trusts the HTTPS mirror's index
without a repository GPG signature; RPM package signatures and signing-key pins
remain required. It does not select OS repository policy, disable TLS, or skip
the all-node bootstrap source preflight. The shared RPM-source validator rejects
invalid types before bootstrap mutation, including in check mode. Restore `true`
when a correctly signed or byte-preserving metadata source becomes available.
The plan previews repository configuration, not an actual DNF transaction;
neither policy setting establishes package availability or dependency closure.

Rancher publishes Enterprise Linux packages under `centos/<major>` paths. Rocky
10.0, 10.1, and 10.2 therefore use native `centos/10` RKE2 repositories; the
Rocky minor release remains an independent OS-repository policy. Repository
metadata and runtime container images remain downstream release-trust
boundaries. Immutable snapshots or internally qualified mirrors are required
where signed but mutable upstream repository content is insufficient.

## Deployment Runner Acceptance Foundation

The additive [deployment-runner role](../roles/rke2_gitlab_deployment_runners/README.md)
installs exactly two profiles when explicitly configured. Both have projected job
credentials, but their initial authority is limited to fixed acceptance resources:
an apps ConfigMap or a platform-created disposable Namespace and reserved CRD.
Kubernetes RBAC cannot restrict CREATE to specific names; the platform project is
therefore trusted for those resource-type creation grants. General application
manifests, Helm permissions and arbitrary cluster administration are not enabled.

External Ansible owns runner namespaces, manager/job accounts, RBAC, NetworkPolicies,
native admission, CA/token Secrets and static HelmCharts. GitLab project/Runner
availability remains separately reviewed: initially paused or acceptance-only,
with unique protected tags and no unrelated operational credentials in canary
projects. Additive migration leaves the legacy Runner installed until a separate
drain/retirement decision.

Fixed phases are `rke2-deployment-runners-plan`, `-apply`, `-smoke` and
`-post-check`, placed immediately after the corresponding legacy Runner phases.
The summary requires complete successful per-server evidence and stops later
commands after missing/failed/ignored/rescued new-phase results. The last phase
is predictive `--check --diff`, not a second real apply.

For runner configuration/RBAC changes without base RKE2 convergence, the CI-only
`rke2-deployment-runners-plan` and `rke2-deployment-runners-apply` routes reuse
these playbooks. Both require `CI=true` and `GITLAB_CI=true`; apply additionally
requires `CI_JOB_MANUAL=true`. Apply repeats the check, converges both profiles,
runs smoke and requires a zero-change post-check. Complete phase evidence gates
every subsequent command. These routes do not invoke base OS/RKE2, kube-vip or
legacy Runner convergence; manager Pods can still roll. Inventory owns desired
configuration, and the existing role's empty-list behavior remains unchanged.

The standalone smoke route can be called from an approved external controller:

```bash
./scripts/platform-config-operation rke2-deployment-runners-smoke \
  --inventory /absolute/private/inventories/dev/hosts.yml \
  --controller-vars /absolute/private/controller-vars.json
```

The controller JSON has the existing transport-only schema and is snapshotted
before inventory execution; a supplied SSH-key map must cover the full cluster.
Smoke reads no Runner token files and does not invoke role convergence. It checks
native admission using non-persisting server dry runs, exact resources/policy,
Helm completion and rollout, a bounded stable-manager sample, and positive and
negative effective RBAC probes. These are cluster-side checks, not proof of a
GitLab job. Real CI canaries use their actual projected identity and independently
verify checkout, artifact exchange, mutation, denial and owned cleanup.

For external CI, see [RKE2 component custody](../../platform-ci/docs/rke2-operations.md).
Its two optional protected File variables must be supplied as a distinct pair:
`PLATFORM_CI_RKE2_APPS_RUNNER_TOKEN` and
`PLATFORM_CI_RKE2_PLATFORM_RUNNER_TOKEN`. They stage into fixed ephemeral
`rke2/<environment>/gitlab-apps-runner-token` and `gitlab-platform-runner-token`
paths under `PLATFORM_INFRASTRUCTURE_CONFIG_DIR`; tokens never enter controller
JSON or static Helm values. The existing legacy token path is unchanged.
The component does not enable the role or select private CA/image/egress values.
The `rke2-deployment-runners` CI selection supplies only SSH/CA material and the
paired deployment Runner tokens; no cluster token, legacy Runner token or registry
validation CA is needed. Standalone smoke remains a config CLI route, not a UI job.

## Smoke Boundaries

`playbooks/rke2-smoke.yml` checks services, Kubernetes node readiness, expected
node count, ingress selection, and worker NodePorts. Its HTTPS NodePort request
uses a node IP with certificate validation disabled and proves only that the
transport endpoint returns the expected response. It is not authenticated TLS
identity evidence and must not be used as evidence for the strict GitLab,
registry, OpenBao, or Kubernetes API trust paths.

`playbooks/rke2-gitlab-runner-smoke.yml` verifies the live manager image,
namespace policy, namespaced non-wildcard RBAC, separate ServiceAccounts,
rendered job constraints, Secret key names, and manager placement on an
inventory-declared agent. It does not inspect Secret values, prove GitLab-side
project or group scope and protection settings, or execute a canary job. Select
GitLab-side availability, tags, protection, and untagged-job policy according to
the consuming projects' trust policy; those settings are operator guidance
outside this implementation's acceptance checks.

Operational jobs must use an immutable `platform-config` commit, an immutable
component commit, a digest-pinned image, a protected private inventory revision,
strict authenticated known hosts, and outside-Git secret files. A reviewed plan
does not authorize deployment after any source, image, inventory, or credential
rotation; cancel the pending pipeline and run a new plan.
