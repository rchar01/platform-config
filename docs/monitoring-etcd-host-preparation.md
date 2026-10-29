# Initial Monitoring etcd Host Preparation

`playbooks/monitoring-etcd-host-prepare.yml` prepares runtime prerequisites before
[initial target-local PKI](monitoring-etcd-pki.md) or stopped etcd staging. It
requires the complete three-member `monitoring` cohort in one linear batch, with
an explicit limit. All-host admission precedes the Podman role and its dependencies.

## Boundary

Use this entry only on fresh, dedicated monitoring hosts with empty mounted etcd
data and absent PKI/staging/service state. Retained owners, conflicting runtime
versions and unsafe destinations require review. Exclude concurrent package,
PKI, lifecycle, storage and out-of-band changes throughout the invocation.

The entry reuses the full `podman_host` role, including registry-remap handling,
inventory-selected repository-policy validation, versionlocking and storage checks. The
installed Podman must be absent or match the private exact **5.8.2** NEVRA before convergence.
It installs required tooling and preloads the fixed etcd image, checking its
index digest, platform and metadata without executing an etcd container.

**Supporting-service effects:** the Podman dependency creates, enables and starts
the OverlayFS exception service and may reload systemd. The Podman socket remains
stopped/disabled. This work must precede every etcd Quadlet: a later daemon reload
could generate a staged service and violate the stopped-stage contract.

Etcd data ownership remains root-owned `0755`. This entry does not install PKI
helpers/trust, create a CSR, stage etcd configuration, generate an etcd unit or
start/bootstrap etcd. Initial PKI and source staging retain their own gates.

Admission invokes no Podman commands. It checks native container inventories and
a bounded in-memory copy of the pinned SQLite schema for absent container, pod
and volume owners. Unknown schemas, legacy databases and retained journals/WAL
are rejected without cleanup. This narrow image-only-store contract is not a
general Podman maintenance or database-recovery path.

After admission, ordinary file tasks create only the admitted root-owned `0755`
parents for PKI/staging, including `/etc/monitoring`, `/etc/platform-config`,
`/usr/local/libexec` and the selected PKI roots' parents. Existing parents must
already match; the PKI state/pending/version roots themselves stay absent.

## Firewall Policy

This entry preserves configured, inactive/boot-disabled firewalld. It does not
invoke the firewall role, modify rules or enable enforcement. Permanent rules
while the daemon is disabled do not provide firewalld enforcement.
The existing disabled service must be present before admission; this route is not
a firewall installation or lifecycle transition.

The later [runtime-preparation route](monitoring-etcd-runtime-preparation.md)
still requires active/enabled firewalld. Completing initial host preparation with
a disabled firewall does not satisfy that later prerequisite.

## Private Inputs and Qualification

Declare the exact cohort and local names, IPv4 addresses and DNS identities;
the empty etcd mount source; an exact Podman NEVRA; and the dedicated Podman XFS
mount/graphroot contract. Declare the three disjoint PKI state/pending/version
root paths so retained state can be rejected before preparation. Keep service,
bootstrap and activation intent inactive. The explicit entry currently requires
`monitoring_etcd_enabled: true`, `monitoring_etcd_contract_ready: true` and
`monitoring_etcd_converge: false`; a private draft retaining false readiness must
be reviewed before selecting this entry.
Storage provisioning is separate: preparation does not create or initialize mounts.

Admission itself needs preinstalled Python 3.11 or newer (`tomllib` and SQLite
deserialization support), RPM/systemd
observation tools, `ip`, `findmnt` and `xfs_info`. Missing admission tools block
the route before installation; they must be supplied by the reviewed host baseline.
The later package task does not bootstrap its own admission dependencies.

Qualify effective package repositories and availability of the pin before apply.
Enable the matching existing repository policy only after that source review;
an installed Rocky release alone does not establish repository policy. Native
container-storage geometry, XFS `ftype=1`, effective graphroot, registry access
and package transaction behavior need target evidence. Preserve strict TLS.

Issuer, signer inventory, trust snapshots, requester/transfer identities and
the 2192-day certificate lifetime are separate
[PKI prerequisites](monitoring-etcd-pki.md#private-inputs). Do not invent these
inputs or treat a successful image preload as certificate readiness.

## Execution

### Read-Only CI Inspection

Before readiness is selected, the isolated `platform-ci` component
`monitoring-etcd-host-inspect` calls the same-named fixed launcher route:

```text
scripts/platform-config-operation monitoring-etcd-host-inspect --inventory PATH --controller-vars PATH
```

This is a CI-only interface. Its fixed playbook is
`playbooks/monitoring-etcd-host-inspect.yml`; no node, plan, alternate playbook,
extra variables or apply selector is accepted. The launcher validates and snapshots
transport-only JSON before inventory execution, validates the complete coherent
three-host monitoring cohort and key coverage, then requires successful inventory,
connectivity and inspection evidence. Each target phase must cover every host
with zero changes and no failed, unreachable, ignored or rescued tasks.

The task-only inspection accepts false preparation-readiness flags. It does not
invoke role dependencies, Podman or DNF, refresh caches, install packages, pull
images or change services. Native observation uses existing SSH/sudo/Python access;
ordinary Ansible transport may use temporary files. Exclude concurrent package,
storage, PKI and lifecycle mutations while collecting evidence.

Missing prerequisites are observations, not permission to install them. Unsafe or
retained state and failed observations stop inspection. Static repository evidence
does **not** establish effective DNF configuration, current availability of the
pinned RPM, dependency resolution or successful package transactions.
`host_preparation_authorized` remains `false`; an overall successful phase summary
means the inspection completed, not that host preparation is ready or approved.

The schema-1 observation contains fixed tool/package statuses, bounded repository
IDs and content hashes, declared/file releasever, and PKI declaration presence.
It never reads requester keys or controller trust sources. `custody: observed`
means the existing static initial admission ran with `prepared: false`;
missing admission tools produce `custody: not_assessed` and explicit blockers.
Process-owner, protected-path and engine-configuration guards always run; each
available tool still checks its own observations when another prerequisite is
missing. Protected retained artifacts are still rejected. Image-name presence is
only an offline store observation, not native image identity or registry access proof.
PKI qualification, effective DNF settings, fresh metadata, pinned-RPM availability
and solver success remain explicitly `not_assessed`.

Consumers bind the isolated component to a protected manual GitLab job with
reviewed immutable component/config revisions and a digest-pinned image. Its
protected `PLATFORM_CI_SSH_KEY_BUNDLE`, `PLATFORM_CI_SSH_KNOWN_HOSTS` and
`PLATFORM_CI_ROOT_CA` Files belong to the CI component contract; ROOT CA supplies
source-fetch trust only. The generic `PLATFORM_CONFIG_OPERATION_SUMMARY_OUTPUT`
handoff contains sanitized phase evidence; bounded native observations appear only in protected job
logs. The component retains only
`.monitoring-etcd-host-inspect-reports/$CI_JOB_ID/summary.txt` as a seven-day
Developer-access artifact. Source publication, private binding
and host preparation remain separately reviewed steps.

### Approved Host Preparation

After reviewing effective private inventory and separately approving host work:

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-host-prepare.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-host-prepare.yml LIMIT=monitoring
# Separate real replay: require changed=0 for every member.
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-host-prepare.yml LIMIT=monitoring
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-host-prepare.yml LIMIT=monitoring
```

`dev` is an example environment. Check mode invokes no Podman commands: its image
result is only a protected image-name metadata prediction, not identity validation.
Normal apply and the real replay perform native storage/owner and image checks.
When repository-policy validation is enabled, it stages
temporary target helpers even in check mode, so check is not literally
filesystem-read-only.
Require a real zero-change replay and prerequisite post-check before proceeding.
Failed or interrupted preparation requires review; it is not rollback evidence.

## Focused Verification

Shipped inspection task chain and native collector:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 600s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_etcd_host_inspect.py \
  tests/python/test_monitoring_etcd_host_inspect_native.py
```

Launcher scope, transport snapshot and phase-evidence checks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 180s \
  python -m pytest -n 0 -x --durations=5 \
  tests/python/test_monitoring_etcd_host_inspect_operations.py \
  tests/python/test_operation_summary.py
```

Initial preparation checks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 600s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_etcd_host_prepare.py \
  tests/python/test_monitoring_etcd_host_prepare_native.py
```

Offline tests establish admission/order and failure behavior with native command
doubles. They do not establish RPM scriptlet effects, native Podman/storage
readiness, production SELinux access, image transfer or real cluster health.
SQLite fixtures model reviewed upstream Podman 5.8.2/storage 1.62.0 sources;
distribution-produced stores and native replay still require qualification.
