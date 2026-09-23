# openbao

Stages one node of the approved three-node OpenBao Integrated Storage design.
The role is disabled by default, and the service remains disabled and stopped
by default after configuration is enabled.

The role owns:

- the immutable OpenBao `2.6.1` `linux/amd64` image reference;
- canonical three-node identity and retry-join validation;
- host-network backend and cluster listeners;
- outside-Git public CA installation and authenticated host-local leaf custody;
- manual Shamir sealing by omission of any Auto Unseal stanza;
- non-root Quadlet execution with swap disabled at the service boundary;
- native `operator validate-config` candidate validation inside the pinned
  image before atomic configuration replacement; and
- reconciled backend and cluster firewalld rules.

The selected standard image is pinned to the GHCR `linux/amd64` platform
manifest `sha256:15e90b578c970ae57b596ed51295380cd54f93860fe36758f05b455d71aae0e0`.
Inspection of that exact artifact reports OpenBao `2.6.1`, architecture `amd64`,
runtime user `openbao`, UID `100`, and GID `1000`. Those numeric IDs are an
artifact-specific contract, not a promise made by the mutable Alpine image
source.

See the [OpenBao Artifact and Egress Matrix](../../docs/openbao-egress.md) for
package sources, registry remapping, external fetch boundaries, and
qualification steps.

The fixed [CI preparation and inactive staging routes](../../docs/openbao-preparation.md)
prepare the complete three-node scope with an installed lifecycle helper before
staging. Stage inventory selects the fixed controller public CA input and pins
its bytes with `openbao_tls_ca_sha256`; when defined, this digest is enforced by
the descriptor-pinned CA install action as well as preparation preflight.

The thirteen [CI initial deployment routes](../../docs/openbao-initial-deployment.md)
include ten per-node filesystem PKI routes and the existing whole-cluster bootstrap
playbooks. Fresh installs use prepare → request → offline signing/transfer →
file-only install → isolated test → bootstrap. Preparation pins the new certificate
CLI/module independently, installs the reviewed service CA and reuses the trust
installer. It admits only safely absent or exact package/helper/trust state;
partial state or drift requires reviewed recovery. Prepare/install each require
a real zero-change second action and post-check. The initial request wrapper
repeats preflight before existing request creation.

Installation publishes authenticated immutable files without selecting a listener
or starting a service. The separate test uses one capped, loopback-only container
with private tmpfs Raft and target-local key copies; it requires strict TLS/leaf
identity, uninitialized health and verified owned cleanup before listener selection
and root-only readiness publication. It never starts or unmasks the real unit.
Exact receipt replay is zero-change without rerunning the proof; test post-check
is readiness-only. Bootstrap retains full-scope pristine gates, double preflight
and rollback; completion requires a real zero-change check before persistence.
Combined activation remains for existing consumers. These paths do not qualify
live activation, renewal, helper updates or active-state migration.

## Required Inputs

Set `openbao_enabled: true` only after the public CA source and all four service
mounts exist. Provide exactly three canonical members:

```yaml
openbao_cluster_members:
  - name: openbao-01
    node_id: bao-1
    address: 192.0.2.63
    dns: bao-1.internal.invalid
  - name: openbao-02
    node_id: bao-2
    address: 192.0.2.64
    dns: bao-2.internal.invalid
  - name: openbao-03
    node_id: bao-3
    address: 192.0.2.65
    dns: bao-3.internal.invalid
```

Each host's `openbao_node_name`, `openbao_node_address`, and
`openbao_node_dns` must exactly match its canonical mapping. The role verifies
that the local address exists before rendering a host-network listener.

By default these paths must already be separate mounts:

- `/var/lib/openbao`
- `/var/log/openbao/audit-1`
- `/var/log/openbao/audit-2`
- `/var/lib/openbao-backup-staging`

The role never creates, formats, or mounts service storage. It sets ownership
only on the existing mount roots and does not recursively rewrite persisted
data.

The stable `/etc/openbao/openbao.hcl` base configuration, declarative
`/etc/openbao/audit.hcl`, and adapter-owned `/etc/openbao/listener.hcl` are
mounted together at `/openbao/config`. Before a host-local PKI request exists,
the role may stage only the exact dormant listener on pristine storage while
the service is stopped and disabled. Its `/openbao/config/tls/tls.crt` and
`tls.key` selections must remain absent; the role never creates placeholders or
transfers leaf material from the controller.

If `/var/lib/platform-config/openbao-pki-readiness.json` is present, custody
authenticates the new installed certificate, current CA and exact test receipt
through `certificate_test_custody.yml`. Malformed/stale receipts fail without
fallback. This local readiness record is distinct from the signed certificate
chain and PKI active state. Its helper/module and task-source pins are immutable;
future source updates require a separately designed and qualified handoff.

With no new receipt, existing-consumer custody is unchanged. Once lifecycle state
exists, that path invokes the fixed
`openbao-pristine-v1` `openbao-custody` adapter and accepts only its strict
authenticated schema-2 result. Authenticated versions remain under
`/etc/openbao/tls-versions/<request-id>/`, visible through the existing config
directory mount at `/openbao/config/tls-versions/<request-id>/`. Normal
convergence validates but does not replace the adapter-owned active listener.

## Disposable Image Proof

The opt-in `make test-openbao-image` requires preloaded images and uses synthetic
TLS material, private tmpfs Raft storage and a loopback endpoint. It tests native
configuration, TLS success/rejection, clean stop and a separate runtime-cap
failure, without invoking `openbao.service`. See [Development](../../docs/development.md).
Pre-initialization startup writes Raft files; this fixture does not establish that
starting/stopping the real unit preserves pristine data. It does not implement a
new certificate-installation or service-activation route, or change existing PKI
helper/receipt contracts.

## Activation Boundary

Normal convergence does not initialize or unseal OpenBao, handle custody
material, create credentials, restore data, configure HAProxy, or activate a
VIP. Leave:

```yaml
openbao_service_enabled: false
openbao_service_state: stopped
```

until the owning HA plan's storage, PKI, direct-backend, and pre-initialization
runtime gates pass. Keepalived remains independently disabled until HAProxy,
network, observer, and canary acceptance passes.

When explicitly started, the role verifies the node-specific backend endpoint
with the installed CA and DNS identity. It accepts active, standby, sealed, or
uninitialized health status only as process-readiness evidence; it does not call
those states cluster acceptance. Post-initialization health, voter membership,
manual unseal, and rolling restart gates remain separate workflows.

Use `playbooks/maintenance/openbao-bootstrap-start.yml` only once against exact
pristine staged storage. It requires the private bootstrap readiness gate, an
explicit full-cluster limit, canonical member DNS resolution, immediate evidence
revalidation, and three uninitialized sealed TLS processes. It leaves the
services running without boot enablement and writes root-only non-secret markers
for the manual custody checkpoint.

Two approved custodians then initialize exactly one node with five Shamir shares
and threshold three, store shares and the initial root token outside Ansible,
unseal all voters, verify both declarative file audit devices, create the
least-privilege status identity, and retain the initial root token in approved
custody until named administrator authentication is configured and verified.
Neither bootstrap playbook accepts shares or the root token.

For a pending cluster created before `audit.hcl` was staged, use the guarded
`playbooks/maintenance/openbao-audit-migrate.yml` path. Normal convergence
refuses this transition because declarative audit paths cannot adopt devices
previously enabled through the API. The attended migration requires an approved
root session to prove that no API-created devices exist; the root token remains
outside Ansible.

`playbooks/maintenance/openbao-bootstrap-complete.yml` verifies the unchanged
pending markers, two audit devices, one active and two standbys, exact stable
three-voter Raft state, and then renders generated boot enablement. Unknown or
partially initialized state is preserved for reviewed recovery rather than reset.

Post-initialization changes that may restart OpenBao belong in the explicit
`playbooks/maintenance/openbao-rolling-restart.yml` workflow. The role reports
`openbao_restart_required` only when restart-notifying content changed while the
service is enabled and requested started. Before any mutation, the maintenance
playbook requires exact active markers on all three voters, the unchanged image
reference and digest, the controller CA matching each marker-bound host CA, and
no pending rolling transaction on any voter. It then owns standby-first serial
ordering and creates a root-only host-local snapshot of the marker-bound managed
artifacts at the immutable
`/var/lib/platform-config/openbao-rolling-transaction` path before each voter
converges.

Role lifecycle preflight defaults to `inactive-custody`, which preserves the
installed custody helper's rejection of active/generated services.
`active-maintenance` is a privileged caller-selected mode reserved for the fixed
active-check and rolling playbooks. It always reruns strict active preflight for
the marker, selected listener, TLS directories, and leaf metadata without invoking
the inactive custody helper. It is not a general PKI or custody mode and cannot
change listener selection, CA, certificate, private key, or lifecycle
active/rollback records. Ordinary `playbooks/openbao.yml` explicitly rejects it.

Set `openbao_rolling_force_restart: true` only through the reviewed fixed rolling
route when an unchanged voter must restart. A convergence-triggered restart takes
precedence, so the force flag never restarts that voter twice. Ansible emits only
the voter identity and external-custodian instruction, then polls the direct TLS
health endpoint with bounded defaults until the voter is initialized and
unsealed; Shamir shares and root tokens remain outside Ansible. Strict cluster
status, deterministic active-marker refresh, and active lifecycle preflight must
all succeed for a voter before that voter's transaction snapshot is removed. A
failure before that lifecycle revalidation retains the current voter's snapshot
and stops before the next voter. Once a voter is independently recovered and
exact, its snapshot is removed; a later voter or final-operation failure does not
recreate prior snapshots. This intentionally avoids retaining root-only copies of
TLS key material after verified per-voter completion. No failure triggers
automatic rollback or stale transaction cleanup. Mocked tests cover orchestration
and exactly-once intent; real systemd restart semantics remain a live
qualification requirement.

Use `playbooks/maintenance/openbao-active-check.yml` with `--check` and an
explicit limit selecting exactly all three OpenBao hosts to check active role
convergence. This separate path requires the same marker, image, CA, and strict
cluster status gates and never enters rolling maintenance.
