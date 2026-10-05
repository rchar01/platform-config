# openbao_haproxy

Stages the dedicated host-native HAProxy policy for the three-node OpenBao HA
design. The role and service are disabled and stopped by default. The guarded
`playbooks/openbao.yml` staging path invokes the role only when the complete
three-node ownership contract is explicitly ready and every service remains
disabled and stopped.

The role owns:

- an exact HAProxy `3.0` package identity supplied by accepted inventory;
- raw TCP passthrough from wildcard host port `8200` to canonical node port
  `18200` without terminating client TLS, with the approved client CIDRs enforced
  by HAProxy and, when its daemon is enabled and active, firewalld;
- independent HTTPS checks that accept only `/v1/sys/health` status `200` and
  require CA trust, node-specific SNI, and node-specific certificate identity;
- a source-restricted built-in Prometheus endpoint exposing only `/metrics`;
- atomic native candidate validation before replacing `haproxy.cfg`;
- disabled/stopped service lifecycle controls; and
- reconciled source-scoped client and metrics firewalld rules.

When SELinux management is enabled on SELinux-enabled hosts, staging labels the
declared client, metrics, and backend TCP ports with
`openbao_haproxy_selinux_port_type` (default `http_port_t`). HAProxy needs
`name_bind` for its listeners and `name_connect` for OpenBao's backend port;
not binding the backend does not remove its SELinux port-type requirement.
Use these scoped labels, not broad `haproxy_connect_any` access. The target policy
must also permit OpenBao's existing container domain to bind the backend port.
The role does not automatically remove old port labels because SELinux port
mappings are global policy and it cannot safely infer exclusive ownership.
Review an obsolete mapping separately before removing it.

HAProxy does not read its backend CA from OpenBao's container-mounted tree.
Staging copies the installed public CA from `openbao_haproxy_backend_ca_src`
(by default `openbao_tls_ca_path`, or `/etc/openbao/tls/ca.crt`) to
`openbao_haproxy_backend_ca_path` (default `/etc/haproxy/openbao-ca.crt`). The
destination must be a separate file in `/etc/haproxy`, owned by root with mode
`0644`. Staging validates the certificate before replacement and applies the
destination's default SELinux context, never the source's private Podman label
or MCS categories. The source and OpenBao's `:Z` mount remain untouched.
Check mode defers the copy and candidate validation when directory changes have
not yet reached the target.

Do not use `standbyok=true`. Status `429` standbys, `501` uninitialized nodes,
and `503` sealed nodes must remain ineligible for client routing. The `check-ssl`
server option applies TLS only to HAProxy's health checks. The server lines do
not use `ssl`, so normal client TLS remains end-to-end between the client and
OpenBao.

Provide the same canonical member list consumed by the `openbao` role, the
installed OpenBao CA path, shared service DNS name, and private source CIDRs.
For example:

```yaml
openbao_haproxy_enabled: true
openbao_haproxy_package_nevra: haproxy-0:3.0.5-6.el10_2.1.x86_64
openbao_haproxy_client_allowed_sources:
  - 192.0.2.0/24
openbao_haproxy_stats_bind_address: 192.0.2.63
openbao_haproxy_stats_allowed_sources:
  - 192.0.2.128/25
openbao_haproxy_service_enabled: false
openbao_haproxy_service_state: stopped
openbao_haproxy_firewalld_manage: true
firewalld_service_enabled: false
firewalld_service_state: stopped
```

Real package transactions, addresses, DNS names, and CIDRs belong in private
inventory. Keep HAProxy stopped until direct OpenBao TLS and health behavior are
qualified. Keep Keepalived disabled until HAProxy listeners, backend selection,
network, and firewall gates pass and its separate activation is approved.
Standalone development OpenBao acceptance does not depend on observers;
production monitoring remains required. This role never initializes or unseals
OpenBao and never activates a VIP.

The guarded activation play checks and records each node's exact installed
package, validated configuration checksum, backend CA checksum, and managed
firewalld manifest checksum before approval, then requires unchanged evidence
immediately before enabling the service. Each preflight also checks that the
target Ansible Python can import firewalld bindings and records fresh dependency
readiness without installing packages or running firewall convergence. A role-local
read-only guard verifies the manifest is a root-owned, root-group, mode `0644`
regular non-symlink file containing exactly the current sorted rules, and queries
the actual firewall policy. It also runs after policy convergence, immediately
before both started and stopped service management, and before reload. Registered
results must be reachable, including the offline configuration check and every
expected rule query; later successful queries cannot hide missing or unreachable
evidence. The `firewalld` activation observation binds declared
lifecycle, actual systemctl states, manifest checksum, rules, and query results;
changed mode or evidence invalidates approval. Unmanaged observations are reset.
Rollback is confirmed per host only after systemd reports HAProxy both inactive and
disabled; failed or unreachable checks remain explicitly unverified.
After a successful stop/disable, rollback resets only HAProxy's failed-state
latch, then checks the exact inactive/disabled state and command results.
A failed, unreachable, or incomplete reset never authorizes guard release.
Failure reports include every affected member, not only the last loop item.

By default, the activation caller reads each target's `SSH_CONNECTION` without become
and requires that IPv4 peer to belong to `openbao_haproxy_client_allowed_sources`.
Missing observations and local transports fail before planning or guard
acquisition. Stable peer/destination observations are bound into the plan and
rechecked before enablement; ephemeral source ports are excluded. Plan and
activation jobs need stable egress. This is an early check for direct SSH, not
proof of HTTPS source identity through ProxyJump or different routes. Confirm
the actual job's target-facing HTTPS source when defining private client policy.
HAProxy enforces its source ACL even with firewalld stopped.

## SSH Worker Probes

For the fixed active status, edge activation and smoke routes, private inventory
may set `openbao_active_status_via_ssh: true` on all three OpenBao hosts. Direct
status then uses the guarded `openbao_status/tasks/active.yml` SSH entry. Edge
activation and smoke additionally require these identical private declarations:

- `openbao_edge_probe_host` (default empty): one literal inventory worker in both
  `rke2_agents` and `rke2_cluster`, outside `rke2_servers` and `openbao`.
- `openbao_edge_probe_ca_path` (default empty): an existing worker-local CA file,
  root-owned, single-link, regular and nonsymlink, at most 1 MiB, with mode
  `0400`, `0440`, `0444`, `0600`, `0640` or `0644`, readable by the SSH account.
  Its bytes must match `openbao_tls_ca_sha256` and the current controller CA.
- `openbao_edge_management_allowed_sources` (default `[]`): reviewed IPv4 CIDRs
  permitting the target-observed SSH peer on the worker and OpenBao hosts.
  In this mode the management policy replaces the caller's client-ACL check;
  the worker's actual local `rke2_node_ip` must independently belong to the
  unchanged HAProxy client ACL.

The worker needs native SSH, Python 3, `ip`, `getent` and HTTPS-capable `curl`.
Read-only prerequisites precede approval and are repeated in final preflight;
stable worker identity, source, CA metadata/pin, tools and topology are bound into
the existing plan comparison. No CA, tool or trust installation is performed.
Exclude concurrent changes to these reviewed inputs. By default, endpoint HTTPS qualification
occurs after startup: directed frontends, forced VIP and ordinary service-name
resolution use the same worker, CA and `--interface` source, with strict TLS,
no proxies or redirects, HTTP 200, exact local/remote IPs and typed active health
matching the marked cluster. Failure retains the existing all-host rollback.
Normal status alone needs no worker. Rolling restart/convergence and active-check
still require controller HTTPS: this opt-in affects a launcher's separate normal
status phases, but does not migrate those maintenance playbooks. Shared smoke
rejects this opt-in in failover mode. These are host-origin probes, not Kubernetes
API or Pod checks; future workload acceptance remains separate.

### VIP-Only Client Networks

Where clients may reach only the VIP, set the strict boolean
`openbao_edge_vip_only: true` on all three OpenBao hosts, together with
`openbao_active_status_via_ssh: true`. The public default is `false` and retains
external per-node frontend checks. This is a fixed activation/smoke contract,
not an arbitrary probe-origin selector; failover and rolling maintenance are
not migrated by it.

| Phase | Required qualification |
| --- | --- |
| HAProxy plan | Existing active-cluster/staged-artifact guards, worker prerequisites, and protected local caller/CA/tool observations on all three hosts |
| HAProxy activation | Each actual HAProxy unit owns port 8200; a non-root native SSH caller on each VM reaches its own `127.0.0.1:8200` frontend with strict TLS and typed active-cluster health |
| Pre-VIP smoke | Existing direct OpenBao/Raft/audit checks plus all three local HAProxy paths; external VIP reachability is not yet qualified |
| Keepalived plan/activation | Fresh local HAProxy health before approval; existing backup-first start, repeated unique VIP ownership, and external worker strict-TLS health through both forced VIP and normal service-name resolution |
| VIP smoke | The complete shared local-cluster/frontend checks followed by external worker VIP/DNS qualification |

Local curl uses the unchanged service DNS identity and exact protected
`/etc/haproxy/openbao-ca.crt`, bound source and destination `127.0.0.1`, and
fixed port 8200. No loopback SAN, TLS bypass or additional listener is required.
The client ACL must include exactly the reviewed literal `127.0.0.1/32` for
preparation. This permits local processes, not only the probe. It does not grant
external clients access to individual VM addresses. Keep the external worker's
client source and the management SSH policy separate.

Both activation plans bind the VIP-only contract and all three local caller,
CA, source, destination and tool observations. The listener-owner inspection is
read-only root work; TLS requests run as the existing non-root SSH user. It
does not replace the daemon SELinux and prospective CA-access guards. Local
HAProxy failure still rolls back HAProxy on all hosts. VIP failure rolls back
Keepalived and withdraws the VIP while leaving the previously qualified HAProxy
phase running. Neither phase automatically commits private desired state.

#### Stopped HAProxy Local Preparation

For an already active OpenBao cluster with stopped edge services, the CI-only
`openbao-haproxy-local-prepare-plan` and `openbao-haproxy-local-prepare` routes
perform exactly one reviewed transition: the existing client ACL without the
literal `127.0.0.1/32` to the current ACL containing it. The latter route is the
apply; there is no `-apply` alias or free-form repair input.

Declare VIP-only mode, SSH active status, port 8200 and the loopback ACL entry;
keep both activation readiness flags false and both edge services desired
disabled/stopped for this preparation pipeline. The complete disjoint three-host
Rocky cohort must have matching active OpenBao custody, protected exact CA bytes,
no active edge guard, no retained HAProxy/Keepalived process/listener and no VIP.
Firewalld must be explicitly and actually disabled/stopped with managed exact
permanent policy. No service or firewall lifecycle change is performed.

Read-only source/target guards and a linear all-host barrier accept only all-three
exact predecessors or all-three completed successors. They reject mixed cohorts,
partial configuration/manifest/rule state, foreign bytes and unsafe paths without
repair. Apply writes only the natively validated HAProxy configuration, the one
offline loopback client rich rule, and the existing-format firewall manifest last.
It then reauthenticates the result. The launcher requires a fresh check, normal
apply, a real zero-change second apply and a zero-change post-check, each with
complete three-host evidence.

Use the `platform-ci` `openbao-haproxy-local-prepare` selector with separate
tokenless GitLab environment scope, the SSH bundle/known hosts and the two existing
CA File inputs. It reuses the operations component and shared mutation lock.
Exclude concurrent lifecycle, preparation and out-of-band path changes. A partial
write or interruption remains failed and requires reviewed recovery; it is not
automatically rolled back or repaired. Packages, certificates, keys, global trust,
SELinux policy and services are not changed by this route.

After preparation succeeds, commit HAProxy readiness true **before starting**
the fresh HAProxy activation pipeline. Plan and manual activation use that same
revision. Record the successful HAProxy handoff before the separately authorized
Keepalived pipeline. VIP-only support does not itself qualify an owner-failover
exercise, Kubernetes Pod access or broader endpoint-release acceptance.

### Worker CA Preparation

The separate CI-only `openbao-probe-ca-plan` / `openbao-probe-ca-apply` routes
prepare the application CA before edge planning. Set
`openbao_edge_probe_ca_path: /etc/platform-config/openbao-validation-ca.crt`
on the complete OpenBao cohort. The launcher derives one literal worker from
`openbao_edge_probe_host`, validates the cohort and transport before connecting,
and reports only that worker as the operation target. No node/path CLI overrides
are accepted.

The `platform-ci` `openbao-probe-ca` selector reuses `openbao-operations`: an
automatic plan followed by a blocking manual apply under the shared writer lock.
Use a separate GitLab environment with SSH bundle/known hosts,
`PLATFORM_CI_CONFIG_SOURCE_CA` and `PLATFORM_CI_OPENBAO_VALIDATION_CA` Files;
do not deliver a status token to that environment. Source trust remains separate
from service trust. The existing protected controller CA path and inventory
`openbao_tls_ca_sha256` authenticate exact bytes through `platform_pki_reviewed_ca`.

Preparation permits only an absent destination or exact root-owned `0644`
single-link regular file, and an absent or exact root-owned `0755` parent.
Unsafe paths, metadata or different retained bytes fail without repair.
Source authentication and the worker's management SSH-source guard precede
directory/file creation. Apply repeats the fresh check, installs only the public
chain and verifies it through the existing read-only worker probe; a final
check must report zero changes with complete worker evidence. A fresh plan can
predict installation but cannot validate the absent worker CA. Installed replay
and post-check run the full worker CA/tool/interface/source verifier.

No CA key, status token, system trust refresh, package installation, service
action or endpoint request is involved. A failed final prerequisite check may
leave the installed public CA; exact replay is supported, conflicting state is
not repaired. Exclude concurrent preparation, edge operations and out-of-band
edits to these paths. Later activation/smoke independently qualify strict endpoint
TLS; preparation alone is not endpoint or Kubernetes Pod acceptance.

Native worker prerequisite failures expose only a fixed reason category:
`input`, `source-policy`, `ssh-context`, `management-source`, `tools`,
`curl-execution`, `curl-timeout`, `curl-capability`, `interface`, or `ca-integrity`.
Tool discovery uses only `/usr/bin:/usr/sbin:/bin:/sbin`, independently of the
non-interactive SSH `PATH`, and invokes resolved absolute paths. `tools` means
a required executable was not found; curl invocation and HTTPS/SSL capability
checks have their own categories. Unexpected command failures report `execution`.
The curl version check permits at most 60 seconds; a timeout reports
`curl-timeout`. The native interface query retains its five-second bound.
The command result and successful observations remain protected by `no_log`;
raw remote output is never included in the public failure message. These reasons
identify a failed check, not a diagnosis or authorization to bypass it.

## Staged Artifact and Activation Checks

Activation selects `activation_enable.yml`, not ordinary role convergence. It
does not install packages, render configuration, change SELinux policy, or
reconcile firewall rules after approval. This path uses only built-in Ansible
modules; staging still requires the collections in `requirements.yml`.
When SELinux management is enabled, preflight and the service boundary query
`getenforce` and, in enforcing or permissive mode, read exact TCP port records
through the target's existing `seobject` handle and native `semanage` queries,
preserving first-match ordering for duplicate exact records. All three declared
ports (client, metrics, and backend) must already have the configured type;
a covering range is not an exact staged record.
Missing tools, bindings, or labels fail closed without policy changes. Disabled
SELinux needs no port-policy query. Mode and type/MLS observations are bound into
the activation plan, and unmanaged observations are reset rather than reused.
The final SELinux observation must exactly match the approved preflight before
firewall verification or service startup, including mode and MLS values.

The dedicated CA guard verifies source/copy checksum identity, protected file
metadata, and exact agreement between the staged configuration and the role
template. On SELinux-enabled hosts it computes the prospective HAProxy domain
from PID 1 and the executable context, then queries policy permissions for CA
directory traversal and file open/read/getattr. It checks policy allow bits even
in permissive mode; these queries do not change policy or start a process in the
service domain. Full contexts and CA/configuration checksums are plan evidence
and must still match at the service boundary. This is not a substitute for live
service qualification.

Activation qualifies each client path with at most ten strict TLS health
requests, separated by one-second retry delays and bounded by the existing
per-request timeout. Only curl success with HTTP 200 qualifies; exhaustion reports
the curl exit code, HTTP status, and attempt limit, then rolls back every host.
Rollback inspects the post-stop state and resets only an observed failed latch.
An inactive unit needs no reset, even if systemd has unloaded it. Both paths still
require exact inactive/disabled state before releasing the owned guard; unknown
states and failed inspections or resets retain it.

Existing active OpenBao installations that reference the shared CA path need a
separately reviewed, HAProxy-only CA/configuration repair while HAProxy remains
stopped. Do not rerun pristine OpenBao staging, relabel `/etc/openbao`, disable
SELinux, or perform this repair implicitly during activation. A repaired
configuration requires a fresh plan after any necessary guard recovery.

During Ansible `--check` convergence only, the main-path guard is deferred when
firewall dependencies are unavailable or rule/manifest writes are predicted.
Those changes have not reached the target yet. Unchanged managed policy is still
validated in check mode, and normal apply always runs the guard. Service
management retains normal Ansible check-mode behavior. This deferral does not
apply to activation planning or preflight.

The activation playbook accepts `service_facts` state `stopped` or `inactive`
for disabled edge services: systemd units absent from `list-units` can report
the raw `inactive` state. Failed, unknown, or missing facts still fail closed.
Managed policy requires explicit `firewalld_service_enabled` (an actual boolean)
and `firewalld_service_state`, either `false`/`stopped` or `true`/`started`.
Missing values, strings, mixed pairs, and other states fail closed. The legacy
`firewalld_enabled` variable does not select this mode. Keep
`openbao_haproxy_firewalld_manage: true` in either mode:

- Disabled mode requires actual `systemctl is-active` output `inactive` with
  rc 3 and `is-enabled` output `disabled` with rc 1. The guard runs
  `firewall-offline-cmd --check-config` and queries every expected permanent rich
  rule offline, with no `firewall-cmd` invocation.
- Active mode requires actual `active`/`enabled`, both with rc 0, and queries
  every expected rich rule in both permanent and runtime policy using
  `firewall-cmd`.

Disabled firewalld provides no host-firewall enforcement from firewalld; its
configured allowlists are not operative. It is not equivalent security or
production qualification. Rules remain managed, all other activation gates still
apply, and this role never starts firewalld or changes its lifecycle to pass a
gate. Enabling enforcement requires separate approval.

The activation playbook shares the schema-1 plan/action contract with Keepalived:
TTL 1800 seconds, clean committed source/private inventory identity, and exact
environment, hosts, evidence, and lane binding, plus CI
image/project/pipeline/plan-job identity. `platform-tools` owns the
`platform-openbao-edge haproxy-plan` and `haproxy-activate` facade commands; both
require `--source`, `--inventory`, `--controller-vars`, and `--plan`. The existing
Make activation target remains direct interactive. Operator activation requires
exact TTY approval; CI uses the matching same-pipeline protected manual job with
no terminal continuation.

Read-only plan mode allows readiness false. Activation requires
`openbao_haproxy_activation_ready: true` as an exact boolean on every host;
commit the reviewed declaration before planning the approved activation. A
later readiness change invalidates the private SHA. Leave HAProxy and Keepalived
desired disabled/stopped for HAProxy activation. Operator plans stay outside
every Git repository in new `0600` files under an existing current-owner `0700`
non-symlink directory, with no overwrite; CI uses only its fixed restricted
artifact.

The owning playbook acquires target-root guards at
`/var/lib/platform-config/openbao-edge-guard` on every host and consumes the plan
before final preflight. `active/owner.json` and permanent `consumed/<plan_id>`
records coordinate only supported HAProxy/Keepalived activation, not root,
out-of-band changes, or rolling maintenance. Prohibit concurrent other lifecycle
work. Partial acquisition, interruption, unknown rollback, or unverified release
retains affected records for reviewed recovery. Success or per-host verified
rollback releases only owned active guards. There is no automatic unlock or
consumed-record deletion; retries require fresh plans after recovery. See
[Guard Recovery](../../docs/operator-runbook.md#openbao-edge-guard-recovery).

After success, review and commit `openbao_haproxy_service_enabled: true`,
`openbao_haproxy_service_state: started`, and
`openbao_haproxy_activation_ready: false` in private desired state. Neither lane
automatically mutates or pushes those values. CI qualification, rollback, and
reporting remain in CI, with lifecycle handoff keys in reports. Firewall
policy and its explicit lifecycle remain separate reviewed prerequisites. Do not rerun pristine
OpenBao staging on an active cluster; use pre-VIP smoke before the separately
approved Keepalived plan and activation.

`openbao_haproxy_enabled: false` means the role does not own HAProxy state; it
does not stop a potentially unrelated HAProxy service. Deactivate this role by
first converging `openbao_haproxy_service_enabled: false` and
`openbao_haproxy_service_state: stopped`. Keep firewalld and SELinux management
enabled through that convergence rather than abandoning previously managed
policy.
