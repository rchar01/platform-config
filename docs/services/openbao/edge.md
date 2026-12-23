# OpenBao Edge Activation and VIP Acceptance

Start with [completed bootstrap](bootstrap.md#complete-bootstrap) and strict
[active status](../../operator-runbook.md#active-openbao-maintenance) on all
three nodes. Plan and approve each service separately. Stop after any uncertain
result and follow [guard recovery](#openbao-edge-guard-recovery).

1. Select the probe path and [prepare HAProxy](#prepare-and-activate-haproxy).
2. Use [one approval method](#openbao-edge-plans) for HAProxy. Commit the
   active desired state, then run [pre-VIP smoke](#pre-vip-smoke).
3. Check [VIP prerequisites](#openbao-vip-acceptance), then plan and approve
   Keepalived. [Commit the handoff](#required-desired-state-handoff-before-vip-smoke)
   before VIP smoke. Review [release limits](#standalone-dev-endpoint-release).

## Prepare and Activate HAProxy

Choose the probe path before preparing a plan. Run Make on the controller.

| Private selection | Source checks and HTTPS clients |
| --- | --- |
| Default controller probes | The target-observed SSH peer must be in the HAProxy client allowlist. Verify the controller or CI job's actual HTTPS egress separately. |
| `openbao_active_status_via_ssh: true` | [Worker probes](../../../roles/openbao_haproxy/README.md#ssh-worker-probes) require `openbao_edge_management_allowed_sources` for SSH peers and the worker's own `rke2_node_ip` in the HAProxy client allowlist. The worker performs the external HTTPS checks. |
| SSH with `openbao_edge_vip_only: true` | Complete [stopped loopback preparation](../../../roles/openbao_haproxy/README.md#stopped-haproxy-local-preparation) first. Each node checks its local frontend. The worker checks the external VIP after activation. |

Preflight reads `SSH_CONNECTION` without become and binds stable per-host
source and destination observations into the plan. Use direct SSH and stable
egress through activation. A stopped firewalld does not disable HAProxy's own
source ACL. If policy needs correction on an active OpenBao cluster, review
the stopped HAProxy configuration and managed firewall evidence separately
and prepare a fresh plan after correction. Do not rerun pristine staging.

Before enabling the client edge, review the firewall lifecycle and policy using
[Firewalld Readiness And Enablement](../../firewalld.md#haproxy-and-keepalived-lifecycle).
Explicit `firewalld_service_enabled: false` with `firewalld_service_state: stopped`
requires actual inactive/boot-disabled firewalld and offline validation of
permanent configuration and rules. Explicit `true` with `started` requires actual
active/boot-enabled firewalld and correct runtime and permanent rules. Enabled
roles with managed firewall policy reject mixed pairs, string booleans, and
missing declarations. Keep `*_firewalld_manage: true`; do not use the legacy
`firewalld_enabled` shorthand or bypass rule management.

Disabled mode skips only daemon-running and runtime-rule-enforcement checks.
With firewalld off there is no host-firewall enforcement from firewalld, and its
configured allowlists are not operative. This is not equivalent security or
production qualification. Preserve management access and all required OpenBao
backend, cluster, and peer VRRP flows in the reviewed policy; all other activation
gates remain mandatory. Match the selected mode to reviewed private commits and
plan evidence. Enabling enforcement, when chosen, requires a separate approved
transition, not an automatic edge action or a universal activation prerequisite.
Do not rerun ordinary OpenBao staging to change the firewall on an active cluster.

With the reviewed firewall lifecycle/policy validated and Keepalived still
stopped, set
`openbao_haproxy_activation_ready: true` on all three hosts in reviewed, committed
private inventory for the separately approved client-edge activation. Use the
[planned edge workflow](#openbao-edge-plans) below, or the retained direct
interactive entry point:

```bash
make activate-openbao-haproxy ENV=dev LIMIT=openbao
```

The approval binds the active OpenBao identity to each node's staged HAProxy
package, configuration, backend CA, firewall lifecycle, and managed firewalld
policy/manifest evidence, together with the source-bound plan digest. A failed
activation or routing check stops and disables every reachable HAProxy service.
Unreachable or unverified hosts retain
their edge guards and require [reviewed recovery](#openbao-edge-guard-recovery),
not a blind retry. A consumed plan cannot be reused even after verified rollback.

After success, review and commit `openbao_haproxy_service_enabled: true`,
`openbao_haproxy_service_state: started`, and
`openbao_haproxy_activation_ready: false` in private desired state. Neither the
operator command nor CI mutates or pushes that source. Keep Keepalived disabled
until the separate [OpenBao VIP acceptance](#openbao-vip-acceptance) prerequisites and
per-activation approval are satisfied. Monitoring observers do not block
standalone dev acceptance; production monitoring remains required.

## Pre-VIP Smoke

After HAProxy activation and before VIP activation, check direct-node status and
all three node-local HAProxy paths with:

```bash
make smoke-openbao ENV=dev LIMIT=openbao
```

For a network that allows only the VIP, explicitly select
[`openbao_edge_vip_only`](../../../roles/openbao_haproxy/README.md#vip-only-client-networks)
and complete its stopped-HAProxy loopback ACL preparation first. In that mode,
HAProxy activation and shared smoke qualify all three local frontends; external
access remains unqualified until Keepalived's worker-to-VIP checks succeed.
Keep the two activation pipelines and their rollback boundaries separate.

This pre-VIP smoke deliberately does not check Keepalived or VIP ownership. After
VIP activation, use `smoke-openbao-vip`, which imports these existing checks and
adds the VIP contract described below.

## OpenBao Edge Plans

The `platform-tools` command `platform-openbao-edge` is the human and CI facade
for the fixed core launcher. It does not add orchestration, inject approval, or
accept arbitrary Ansible arguments. Every subcommand takes absolute `--source`
(the reviewed `platform-config` checkout), `--inventory`, and `--controller-vars`
paths. Keep controller vars owner-private and secrets outside Git.

| Subcommand | Plan File |
| --- | --- |
| `haproxy-plan` | Required `--plan` output path |
| `haproxy-activate` | Required `--plan` input path |
| `keepalived-plan` | Required `--plan` output path |
| `keepalived-activate` | Required `--plan` input path |
| `smoke` | No `--plan`; direct-node and all-three-HAProxy pre-VIP checks |
| `vip-smoke` | No `--plan`; active desired-state and VIP checks |

The six edge routes and `openbao-status` require transport-only **JSON** for
`--controller-vars`, using the [storage transport schema](../../storage-check.md#storage-apply).
They validate and snapshot it before inventory execution; YAML and operation or
approval overrides in that file are rejected. Keep policy and readiness in
reviewed private inventory. Destination-key maps must cover exactly the three
OpenBao hosts plus the optional inventory-selected
[SSH probe worker](../../../roles/openbao_haproxy/README.md#ssh-worker-probes), each bound
to its own SSH destination and port. The worker is not an activation target.

Plan mode performs live read-only preflight, not Ansible `--check`; it does not
acquire target guards or start services. It accepts a boolean readiness gate of
false for inspection. **That is not an activation-ready plan source.** Activation
requires the corresponding `openbao_haproxy_activation_ready` or
`openbao_keepalived_activation_ready` to be exactly boolean true on every host.
For an approved activation, arm that declaration through a reviewed private commit
**before** generating the plan, leaving the service being activated desired
disabled/stopped. Changing readiness after planning changes the private Git SHA
and invalidates the plan. A read-only plan made with readiness false must be
replaced after the approved readiness commit, not reused or edited.

Both source and private inventory checkouts must be clean and committed, and the
inventory must be tracked. The shared action/plugin contract uses schema `1`, a
unique plan ID, a SHA-256 digest, and a fixed 1800-second (30-minute) lifetime. It
binds the operation, exact three hosts, live evidence, source commit, private
inventory commit and relative path, environment, and execution lane. The GitLab
lane additionally binds the digest-pinned image, project, pipeline, and matching
plan-job identity. An operator plan is not a CI artifact or vice versa. Expiry,
source or evidence drift, or a lane mismatch requires a fresh plan.

The firewall mode and policy must match the reviewed private commit and observed
plan evidence in both lanes. Neither route edits or pushes source/private
inventory or changes the firewall service lifecycle to satisfy a preflight.
A firewall mode or policy change requires separate review and a fresh plan, not
an override or reuse of earlier evidence.

HAProxy activation never reruns ordinary staging. It verifies the staged SELinux
listener labels and firewall policy, then enables and starts the existing
service using built-in Ansible modules. With SELinux management enabled, native
`getenforce` and read-only target `seobject` queries verify both exact TCP port
records in enforcing or permissive mode. Missing or incorrect labels fail before
approval or startup; activation does not repair them. Mode and type/MLS changes
invalidate preflight evidence. Staging keeps its normal collection requirements;
do not install collections during an operation or disable SELinux to bypass a
failed gate.

The HAProxy backend CA must be a dedicated root-owned `0644` copy under
`/etc/haproxy`, not a direct reference into OpenBao's private `:Z` mount.
Staging copies the same reviewed public CA with destination-default SELinux
labels; it never relabels the OpenBao source tree. Preflight verifies equal CA
checksums, exact staged configuration, and SELinux policy permissions for the
prospective HAProxy domain to traverse the CA path and read the file. These
observations must match again immediately before startup. Existing installations
using the shared path need a separately approved, HAProxy-only repair while
stopped; do not run pristine OpenBao staging against an initialized cluster.

After a failed start, supported HAProxy rollback stops and disables the service,
resets only its failed-state latch, and still requires exact `inactive` and
`disabled` observations. Any failed, unreachable, or incomplete step retains the
affected guard for reviewed recovery. Every unverified host must appear in the
report; neither a zero PID nor a shortened failure list authorizes release.

Operator plan files must remain **outside every Git repository**, including
private and planning repositories. Choose a new absolute filename in an already
existing, current-owner directory with exact mode `0700` and no symlink path
components. Core creates the file exclusively with mode `0600`; it never
overwrites a prior plan. Plans contain operational evidence and are not public
documentation. The CI exception is the fixed restricted artifact path supplied
by the reviewed job, not an operator-selected artifact location.

For example, after prerequisite approval and the private readiness commit, use
explicit sanitized paths in the prepared outside-Git directory:

```bash
platform-openbao-edge haproxy-plan \
  --source /absolute/path/platform-config \
  --inventory /absolute/private/config/inventories/dev/hosts.yml \
  --controller-vars /absolute/secrets/dev-controller-vars.json \
  --plan /absolute/outside-git/openbao-edge/haproxy-activation.json
```

Review the plan, then within its lifetime run:

```bash
platform-openbao-edge haproxy-activate \
  --source /absolute/path/platform-config \
  --inventory /absolute/private/config/inventories/dev/hosts.yml \
  --controller-vars /absolute/secrets/dev-controller-vars.json \
  --plan /absolute/outside-git/openbao-edge/haproxy-activation.json
```

Interactive activation requires a real TTY and the exact displayed
`activate-openbao-<operation>|<sorted-hosts>|<plan-digest>` approval, not a generic
yes. For Keepalived use `keepalived-plan` and `keepalived-activate` with a separate
new plan after its prerequisites and readiness commit. The existing
`make activate-openbao-haproxy ENV=dev LIMIT=openbao` and
`make activate-openbao-keepalived ENV=dev LIMIT=openbao` remain direct interactive
entry points: they prepare an in-memory plan and require the same exact approval
and target guard. They do not require a new Make workflow.

In CI, use the reviewed protected default-branch web pipeline with immutable
source and image identities. Review the fixed restricted plan artifact and
manually start the matching activation job in the **same pipeline** before
expiry. CI uses no TTY or terminal continuation; planning, manual job start,
activation, qualification, failure rollback when applicable, and reporting all
stay in that lane. A manual job does not bypass readiness, plan validation, final
preflight, or the target guard. CI may use the facade or the same fixed internal
`openbao-*` launcher routes with `--plan`; see
[Fixed Operations](../../operations/README.md#openbao). Do not transfer a failed
CI activation to a terminal retry.

The operation report must distinguish qualification from verified or unknown
rollback and present the lifecycle keys for the reviewed private desired-state
handoff. Successful activation does not automatically edit, commit, or push
inventory. Review and commit the service's enabled/started contract and reset
its readiness gate to false before subsequent smoke or the next edge plan.
For CI, consume that reviewed revision in the corresponding fixed smoke job;
do not switch to a terminal to finish qualification. The immutable activation
source remains the pre-activation disabled/stopped declaration; activation's
own qualification runs before this source handoff. The reviewed firewall
lifecycle/policy prerequisite remains mandatory. Enabling firewall enforcement,
if chosen, needs separate approval and is not part of either edge route.

## OpenBao Edge Guard Recovery

`roles/openbao/files/platform-openbao-edge-guard` runs as target root through the
fixed orchestration. Its state root is
`/var/lib/platform-config/openbao-edge-guard`, with no path override. The root,
`active/`, and `consumed/` directories are root-owned mode `0700`; records and the
`mutex` file are root-owned mode `0600`. The mutex serializes short filesystem
updates; `active/` provides persistent exclusion. `active/owner.json`
records the operation, plan ID, and invocation nonce. `consumed/<plan_id>` uses
the plan UUID's 32-character lowercase hex form and permanently records the same
ownership tuple.

Activation acquires guards on all three hosts in sorted order and consumes the
plan **before final preflight**, not merely before service startup. A final
preflight rejection can therefore leave a consumed plan and retained guards
without having started a service. Guard ownership survives process exit and
reboot. There is no stale timeout, same-owner reacquisition, automatic unlock,
or consumed-record deletion.

This coordinates only the supported HAProxy and Keepalived activation routes.
It does not exclude root, out-of-band commands, ordinary role convergence, or
rolling maintenance. **Do not run any other lifecycle operation concurrently**,
including firewall, PKI, restart, convergence, or recovery operations. The guard
is not a general cluster lock or a substitute for that operational exclusion.

After successful cluster qualification, the owning invocation releases its
guards. After failure, a host's guard is released only after its independently
verified service-specific rollback. Other hosts' unknown or unreachable state
remains unverified and their records remain retained; one released host is not
proof of cluster recovery. Partial acquisition, interruption, final-preflight
failure, or an unverified release requires separately reviewed operator recovery.

Recovery must establish that no original operation is still running, restore
access to every member, inspect retained ownership and consumed records, and
reconcile actual service state against the failed operation. Verify HAProxy
inactive/disabled for HAProxy rollback; for Keepalived rollback also verify VIP
absence on **all** local interfaces without manual address deletion. Preserve
the incident evidence outside this public repository. Release retained active
ownership only through the separately approved recovery procedure after its
state and ownership checks; there is no generic unlock command. Never delete
`consumed/` records or reuse the plan. Even success or verified rollback leaves
the plan consumed; any retry requires a fresh plan and fresh authorization after
recovery is complete.

## OpenBao VIP Acceptance

Standalone dev OpenBao acceptance has no monitoring-stack or observer
dependency. Production monitoring is still required. Keep client traffic limited
to acceptance checks until named administrator access, local audit rotation,
and recovery gates pass and normal onboarding is separately authorized. Merged
orchestration, offline tests, and a successful smoke run alone do not establish
full live qualification or authorize normal traffic. The narrower
[standalone dev endpoint release](#standalone-dev-endpoint-release) has its own
closeout criteria and does not depend on backup/restore implementation.

DNS infrastructure is optional, but the service hostname in `openbao_service_dns`
and its certificate DNS SAN identity are required. Configure resolution on the
selected probe host using
[OpenBao Without DNS](../../private-workflow.md#openbao-without-dns). A lookup alone
does not qualify routing, TLS, health, or VIP ownership. Use pre-VIP smoke before
activation; VIP smoke requires successful activation and the reviewed active
desired-state handoff below.

Before each Keepalived activation:

1. Require accepted active OpenBao lifecycle markers and strict three-voter
   status, active/enabled HAProxy on all three nodes, and passing pre-VIP smoke.
2. Review the real network and configured interface, source addresses, routes,
   peer-only VRRP protocol `112` policy, and bidirectional peer reachability.
   Confirm hypervisor/switch anti-spoofing permits the VIP and complete
   duplicate-address detection (DAD) on the target network. Local VIP absence
   alone is not proof that another machine does not own the address.
3. Require the exact staged Keepalived package, configuration, tracking script,
   reviewed firewall lifecycle/policy, and inactive/disabled Keepalived service
   state on every member. Validate the selected firewalld mode against actual
   state and permanent rules, plus runtime rules when enabled/started; disabled
   firewalld does not enforce the configured peer allowlist. Resolve
   any unknown or partial state through separately reviewed recovery first.
4. Set `openbao_keepalived_activation_ready: true` only in private inventory for
   this activation on every host, and commit the reviewed declaration before
   generating its activation plan. Keep the pre-activation desired service state
   `keepalived_vip_service_enabled: false` and
   `keepalived_vip_service_state: stopped`. The readiness gate is not a substitute
   for fresh exact TTY approval or the matching same-pipeline manual CI job.

Use `keepalived-plan` and `keepalived-activate` as described in
[OpenBao Edge Plans](#openbao-edge-plans), or run the direct interactive entry
point with an explicit limit selecting exactly all three OpenBao hosts and no
unrelated hosts:

```bash
make activate-openbao-keepalived ENV=dev LIMIT=openbao
```

The playbook binds approval to the selected hosts, VIP, active cluster identity,
and source-bound evidence digest, then acquires the target guards, consumes the
plan, repeats the read-only gates, and rejects drift before startup.
Backup-priority members start before the preferred member.
Any activation or postqualification failure triggers Keepalived-only rollback
on all reachable members, not just the failed node; OpenBao and HAProxy remain
untouched. Recovery requires observed inactive/disabled Keepalived and VIP
absence on every local interface. Unknown or unreachable hosts must be reported
as unverified, never as successfully rolled back. Recover access and verify
those hosts and retained guards through the separately reviewed
[recovery procedure](#openbao-edge-guard-recovery) before preparing a fresh plan;
do not delete VIP addresses or consumed records manually or rerun ordinary staging.

### Required Desired-State Handoff Before VIP Smoke

After successful activation, review and commit the active contract in private
desired state and close the one-activation gate. Neither lane edits or pushes
private source automatically:

```yaml
keepalived_vip_service_enabled: true
keepalived_vip_service_state: started
openbao_keepalived_activation_ready: false
```

These are desired-state declarations. The readiness flag is one-time activation
authorization, not a runtime health indicator; resetting it does not stop the
service. The enabled/started values tell subsequent maintenance to preserve the
active lifecycle. Detecting actual state does not automatically rewrite inventory.

For GitLab, **push this handoff and create a new pipeline on the new private
revision**, selecting `openbao-vip-smoke`. Retrying a job from the earlier
pipeline keeps its old revision. The error `VIP smoke requires active desired
Keepalived state on every host` indicates an invalid active desired contract.
Check the existing role opt-in (`keepalived_vip_enabled: true`) and enabled/started
values in the selected inventory revision; a missing handoff or stale revision
can cause this error. Do not rerun activation or weaken the smoke assertion to
resolve a declaration error.

Then run the separate read-only VIP smoke in the same operational lane, using
the reviewed active desired-state revision. For direct interactive operations:

```bash
make smoke-openbao-vip ENV=dev LIMIT=openbao
```

`playbooks/openbao-vip-smoke.yml` imports `playbooks/openbao-smoke.yml` before
validating the active desired Keepalived contract, actual active/enabled state
on all three hosts, and repeated exact single-owner observations on the
configured interface. It checks strict CA and service-hostname TLS identity both
with the connection forced to the VIP and through ordinary service-name
resolution (DNS or static host mapping). The name must resolve only to the configured
VIP from the controller, CI job or selected SSH worker. Both paths require cluster identity
agreement with direct-node and active-marker evidence. Zero
owners, multiple owners, wrong-interface ownership, unknown hosts, TLS failure,
or cluster mismatch must fail rather than count as successful acceptance.

This is not an activation or repair command. Do not rerun
`playbooks/openbao.yml` on this active cluster, even as an idempotency check.
Use separately approved active maintenance and VIP smoke. Keep live network,
failover, audit rotation, named-administrator, and recovery evidence in the
private operational record; the focused offline checks in
[Development](../../development/focused-tests.md#openbao) do not replace live qualification for those
separately scoped operations.

## Standalone Dev Endpoint Release

The minimal standalone dev release covers the active three-node OpenBao service,
HAProxy routing, and the Keepalived VIP with strict TLS and service-name resolution
through DNS or static mappings. A passing VIP smoke establishes the active desired
and observed lifecycle, repeated single-owner observations, and matching healthy
cluster identity through both client paths. It does not inject a failure or prove
administrator access.

After successful activation, the required desired-state handoff, and VIP smoke,
close this release with one separately approved, reversible HAProxy-owner
stop/failover/restore check and a basic named-administrator access handoff. Identify
the current VIP owner rather than assuming the preferred node owns it. The bounded
check must observe a different single owner and strict TLS HTTP 200, restore
HAProxy, and pass final VIP smoke. It does not stop OpenBao, remove quorum, or
inject storage faults. Record sanitized results and limitations in the release
record; keep credentials and raw operational evidence outside public Git.

Use the fixed Ansible-driven [HAProxy Failover and Recovery](../../openbao-failover.md)
plan/test/recover routes for this exercise. They bind approval to the observed
owner, prevent a repeated stop after interruption, and expose a separate
recovery-only CI job. Failover requires controller HTTPS access and rejects SSH
worker probes. Stop if that prerequisite is unavailable. Live execution still
needs its own approval and evidence.

Backup automation, NAS integration, isolated restore, the wider fault campaign,
and monitoring are independent follow-up work, not gates for this endpoint release.
Its closeout does not declare disaster-recovery or production readiness, or
authorize ordinary onboarding under the broader requirements above.

RKE2 and standalone OpenBao are qualified independently. Passing their respective
checks does not configure OpenBao Kubernetes authentication, an External Secrets
or CSI integration, or prove that a workload can retrieve a secret. Such consumer
integration needs its own scope and evidence; it is not an additional blocker for
the standalone endpoint release.
