# Monitoring etcd

Disabled-by-default convergence contract for the dedicated three-member etcd
cluster used only by Patroni.

The isolated [read-only CI inspection](../../docs/monitoring-etcd-host-preparation.md#read-only-ci-inspection)
observes fresh-host prerequisites with readiness still false. It runs no role
dependencies, Podman or DNF; completion does not authorize preparation or establish
current package availability.

The separate [native source observer](../../docs/monitoring-etcd-host-preparation.md#native-source-observation)
reads DNF configuration before plugins or metadata when private repository policy
is unresolved. It retains false readiness and never chooses policy or authorizes
preparation; post-plugin source and package qualification remain separate.
Rejected configuration scans report fixed check codes and hashed input identities
for diagnosis; metadata rejections include bounded type, numeric ownership and
octal permissions from the rejecting snapshot. Unsafe files are rejected before
content hashing. Generic plugin sections/options are fingerprinted rather than
restricted to a shared schema; only the generic enabled setting is interpreted,
with native defaults. The observer checks the packaged `copr.d` directory's
metadata without entering it. Protected-file, strict parsing and versionlock
checks remain; installed plugins are never loaded by this observer.

The normal [Rocky base OS configuration](../common/README.md#dnf-variable-permissions)
sets the existing infrastructure variable file's permissions before package
convergence. Source inspection reports unsafe metadata without repairing it.

The separate [initial host preparation](../../docs/monitoring-etcd-host-preparation.md)
entry prepares tooling, Podman and the pinned image before PKI or source staging.
It admits the full cohort before Podman's dependencies, including its OverlayFS
support service and possible daemon reload. Firewalld stays disabled; later
runtime preparation's active-firewall requirement remains a separate blocker.
The separate CI plan/action pair qualifies package sources before invoking this
entry. The qualifier validates Rocky's two stock YUM directory aliases before
loading plugins and checking the reviewed policy. The plan permits false
readiness and does not run role dependencies. The action requires private
readiness, a real zero-change second apply and a zero-change post-check.
For [Podman 6.1.4](../../docs/monitoring-etcd-host-preparation.md#podman-6-single-image-store)
the action clears Rocky's additional image store before runtime use and binds
the inspected etcd image ID to the dedicated XFS store.
See [preparation CI](../../docs/monitoring-etcd-host-preparation.md#approved-host-preparation).

The separate [initial target-local PKI workflow](../../docs/monitoring-etcd-pki.md)
uses fixed preparation/request/install/status playbooks, one literal member of
the declared three-host cohort at a time. Its task-only `pki_boundary.yml` rejects
retained data, configuration and service owners before certificate operations,
including check mode. Installed versions remain root-only.

`playbooks/monitoring-etcd-stopped-stage.yml` provides the separate
[target-local source-file handoff](../../docs/monitoring-etcd-stopped-stage.md).
It requires all three hosts in one linear batch, authenticates their installed
PKI and common CA before any write, and reuses the bundle contract and templates.
It publishes the bundle/current link and non-installable Quadlet only, with a real
zero-change second apply and read-only post-check. Exact replay rejects drift and
retains partial state. Packages, image pulls, data ownership, security policy,
systemd actions and disposable runtime validation remain separate prerequisites
or later gates. The ordinary controller-source convergence described below keeps
its existing mutation sequence.

The separate [isolated validation](../../docs/monitoring-etcd-validation.md)
entry, `playbooks/monitoring-etcd-validate.yml`, requires exact stopped artifacts
and all-host read-only admission. It tests client/peer TLS with temporary local
PKI copies and a derived singleton in a network-isolated container, verifies
owned cleanup and rechecks unchanged real state. Check mode observes prerequisites
only; successful normal execution is evidence for that invocation, not a durable
bootstrap authorization or three-member/runtime-policy qualification.
The opt-in [image-backed proof](../../docs/monitoring-etcd-validation.md#opt-in-image-backed-proof)
exercises these disposable runtime paths with synthetic certificates, including
malformed configuration and runtime-cap recovery. Full target orchestration and
host-service SELinux qualification remain separate.

The fixed [runtime-preparation entry](../../docs/monitoring-etcd-runtime-preparation.md),
`playbooks/monitoring-etcd-runtime-prepare.yml`, reuses data ownership and security
tasks after coherent all-host admission. It requires preinstalled pinned tooling,
active/enabled firewalld and enforcing SELinux. Check mode is read-only; normal
execution requires real zero-change replay and a stopped-state post-check.
Generated units remain absent; target-local bootstrap is a separate handoff.

This slice locks the official etcd `3.6.14` image by immutable index digest,
requires an explicit UID/GID `10001` runtime override because the upstream image
declares root, and renders a host-network Quadlet with a read-only root,
no-new-privileges, and no Linux capabilities. The etcd configuration requires
mutual TLS for both client and peer traffic, exactly three canonical members,
one exact local identity, and direct node DNS advertisements.

`monitoring_etcd_converge` explicitly enables inactive foundation staging while
`monitoring_etcd_service_enabled` must remain `false` and
`monitoring_etcd_service_state` must remain `stopped`. Convergence requires the
pre-existing `/srv/monitoring/etcd` mount, verifies the exact image, publishes
configuration and PKI as a content-addressed bundle, installs a disabled
Quadlet, and owns source-scoped firewall and persistent SELinux policy.
After successful staging, obsolete unreferenced bundles are removed so retired
private keys do not accumulate on the host.

The role does not initialize, erase, restore, compact, defragment, replace, or
start an etcd member. Cluster bootstrap and every destructive or active
operation remain separate cluster-wide maintenance gates.

`playbooks/monitoring-etcd.yml` is the focused staging lane. It requires all
three monitoring hosts, validates every inactive contract and controller PKI
input before quiescing, then applies `firewalld`, `podman_host`, and this role in
order. `monitoring_etcd_orchestration_ready` authorizes only stopped foundation
staging; it does not authorize bootstrap or activation.

`playbooks/maintenance/monitoring-etcd-bootstrap-preflight.yml` is read-only. It
requires all three staged hosts, pristine dedicated XFS mounts, absent bootstrap
markers, exact rendered files and image identity, inactive generated services,
and one consistent cross-host cluster contract. Its readiness gate does not
authorize starting or initializing etcd.

`playbooks/maintenance/monitoring-etcd-bootstrap.yml` is the separate initial
bootstrap boundary. It requires the read-only preflight before and immediately
after an exact interactive approval bound to the three hosts and cluster
signature. It starts all three disabled members, requires two stable direct-node
mTLS observations with exactly three voters and one leader, stops every member,
and only then atomically publishes root-only completion markers. It never enables
the service. A failed start, health check, or stop preserves all data and
publishes no completion marker; do not erase or retry ambiguous state without a
separate recovery decision.

`playbooks/maintenance/monitoring-etcd-activate.yml` is the only persistent
activation boundary. It requires three exact marker-bound bundles, exact TTY
approval, immediate revalidation, stable mTLS health before and after rendering
the existing Quadlet with `[Install]`, and cluster-wide rollback to the inactive
Quadlet on any failed transition. It never changes bootstrap markers or data.
The play requires an explicit inventory limit selecting exactly the three
monitoring hosts. It is a one-shot inactive-to-active transition; after success,
use status instead of rerunning activation. Reconcile any unreachable or partial
transition through a separately reviewed recovery procedure before retrying.

Use `playbooks/maintenance/monitoring-etcd-status.yml` for strict read-only active
status. It verifies all markers, bundles, generated boot enablement, services,
exact running container image and bundle mounts, and two stable direct-endpoint
observations without requiring the activation gate. It also requires an explicit
limit selecting exactly the three monitoring hosts.

Real member addresses, DNS names, the cluster token, and TLS source paths belong
in private inventory or an outside-Git secret store. Normal convergence must
never reset an existing data directory or silently form a replacement cluster.
