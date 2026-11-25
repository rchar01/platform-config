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
installed Podman must be absent or match the exact inventory pin before convergence:
the existing 5.8.2 contract, or `podman-7:6.1.4-1.el10_3.x86_64`.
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

### Podman 6 Single Image Store

The 6.1.4 preparation entry expects the stock engine and storage files from
Rocky's `containers-common-6:6.1-2.el10_3.noarch`. Its rootful vendor drop-in
adds `/usr/lib/containers/storage` as an image source. On a fresh host,
preparation creates `/etc/containers/storage.rootful.conf.d/99-platform-single-store.conf`
with `[storage.options]` and `additionalimagestores = []` before the Podman
role runs. This is Podman configuration; it does not change DNF sources.

Admission checks vendor, admin and root-user configuration paths before any
write. Known vendor files may be absent before installation; present files
must match the reviewed bytes. Foreign overrides and conflicting files are
refused. After RPM installation the complete vendor set and exact admin file
must be present before the first Podman command. An already-installed runtime
must already satisfy this policy; preparation does not switch stores on it.

Normal apply requires local rootful OverlayFS on the dedicated XFS mount with
no submounts. `podman info` must report the expected run root, the vendor's
`overlay.mountopt: nodev,metacopy=on` as its only graph option, and an image
count matching the primary store. That store may be empty or contain just the
pinned etcd image. After preload, the inspected repository digest must match and
the native image ID must equal the sole record in `overlay-images/images.json`.
The real second apply repeats these checks. Check mode never invokes Podman.
A successful package plan alone does not verify the Rocky runtime or image store.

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

### Base OS DNF Variable Permissions

Ordinary Rocky [common convergence](../roles/common/README.md#dnf-variable-permissions)
maintains `root:root`/`0644` for an existing `/etc/dnf/vars/infra` before packages
in `base-os.yml`. This is desired baseline configuration, not a separate repair
CI route. Existing development-host corrections are separately approved manual
operations; the source observer stays read-only and must be rerun afterward.
Permissions do not establish effective repository policy or package readiness.

### Native Source Observation

Use the separate `monitoring-etcd-host-source-inspect` CI component when static
inspection cannot establish which repository policy matches the hosts. Its fixed
launcher route calls `playbooks/monitoring-etcd-host-source-inspect.yml` over the
same complete coherent monitoring cohort. It requires original `CI=true`,
`GITLAB_CI=true` and `CI_JOB_MANUAL=true`, transport-only controller JSON and
complete zero-change inventory/connectivity/source-inspection phase evidence.
The manual job follows consumer acceptance and uses no writer lock.

This task-only entry reuses pristine static admission, requiring observed custody
and every admission tool before native source reads on any host. False readiness
and absent repository policy are admissible. It observes **DNF 4.20.0 configuration
before plugin execution**: releasever and its provenance, enabled repositories,
expanded source URLs, local signing-key references and relevant configuration
settings. Unsafe files, ambiguous overrides and credential-bearing source fields
fail closed without printing raw configuration or native diagnostics.

No plugins are loaded or executed, no metadata is fetched and no package sack,
solver, RPM transaction, image or service action is invoked. Temporary protected
DNF paths isolate incidental filesystem effects; this is not the original
inspector's no-DNF contract or a claim of literal filesystem-read-only execution.
Normal and check mode observe the same inputs. Exclude concurrent source/package,
PKI, lifecycle and out-of-band changes.

The native worker has a 60-second cap and a 128 KiB output bound. It uses only its
owned `/var/tmp/monitoring-etcd-source-inspect.*` workspace, reaps its child before
cleanup and retains no installed helper. Both its parent and a controller-local
validation invocation check the complete result before disclosure. Source URLs
use a narrow HTTPS grammar with only `arch`/`repo` mirror query keys. Filters and
plugin configuration/code are represented by bounded presence/settings and hashes;
installed plugin modules are never imported. Generic plugin configuration is
strictly parsed and fingerprinted without a per-plugin section/option allowlist.
Extra sections such as Copr's `[fedora]` and options such as debuginfo's
`autoupdate` are observed as hashed data, not interpreted or followed. Only
`[main].enabled` is interpreted; omission of that option or section uses the native
`true` fallback. Empty/comment-only generic plugin configs use the same fallback.
`configured_enabled` is a configuration observation, not proof of plugin execution.
Defaults, ambiguous INI syntax and invalid enabled booleans still fail.
Versionlock retains its exact `[main]` schema, allowed options, fixed locklist path
and boolean checks because its fixed lock state is reported separately. Protected
metadata, bounded reads and before/after hash agreement apply to the files read.
Release provenance includes RPM-detected
releasever and ordered configured releasever-variable paths/values.

Failed observations disclose a fixed stage, never raw errors or configuration.
Before native source reads, stages distinguish `environment`, `dnf` (import/version),
`configuration-files`, `plugin-layout` (directory entries), `plugin-config`
(protected reads, parsing and sections), `plugin-options` (keys and values), and
`native-configuration` (DNF configuration initialization/admission). Older observer
revisions report these collectively as `configuration`. These stages identify a
rejected check group, not permission to remove files or relax policy. In
`/etc/dnf/plugins`, the scanner admits the packaged `copr.d` only as a real
root-owned directory without group or other write access. Its presence must
match across both scans. The observer does not enter it: those settings are
used by Copr, which is not loaded. Other unexpected entries still fail.
If an older observer rejects the packaged directory or generic INI options,
update the observer rather than changing the host configuration.

Individual file/directory scan rejections additionally report a bounded `diagnostic` object:
`check` is a fixed rejection code, `scan` is `initial` or `final`, `path_sha256`
identifies the rejected path without printing it, and `file_sha256` identifies
the safely read file bytes. The content digest is `null` for failures before a
safe complete read, including unsafe metadata and directory-entry rejection;
the observer never opens an unsafe file just to hash it. Parent-path failures
identify that parent. Both output validators reject unknown codes, extra fields
and malformed digests; older stage-only failures remain accepted.
Aggregate count limits retain stage-only failures rather than identify an
unrelated file.

`path-metadata` failures also include `metadata` from the rejecting `lstat`
snapshot: numeric `uid`/`gid`, four-digit octal permission `mode` (including
special bits), and `type` (`regular`, `directory`, `symlink`, `fifo`, `socket`,
`character`, `block`, or `other`). This identifies ownership/write-bit failures
and symlink status without another path lookup, opening the file or reading a
link target. Both validators bound these fields and allow them only for a
metadata rejection with a null content digest; older diagnostics remain accepted.
The required ownership is UID/GID zero with no group/other write bits.

For example, `ini-sections` with a file digest identifies an empty/comment-only
INI input rejected by the current scanner. Compare the digest with the static
inspection's repository-file hashes; a reason code alone does not establish the
filename. `initial` and `final` distinguish admission from the post-native rescan.
Content hashes use original bytes while parsing retains universal-newline
handling. These diagnostics do not admit previously rejected inputs or authorize
preparation.

The observer and package qualifier admit the two stock Rocky aliases:
`/etc/yum/vars -> ../dnf/vars` and `/etc/yum/protected.d -> ../dnf/protected.d`.
For a link, they require protected parents, root ownership, one link, that exact
relative spelling and a real protected destination directory. The scan reads
the canonical tree; DNF still uses its configured directory order and globs.
Real directories and absent optional entries are also supported. Older qualifier
revisions reject these links; update the preparation pin rather than the hosts.

Review every host's bounded observations in protected job logs before choosing
private policy. A Rocky OS release does not establish effective DNF releasever;
absence of `/etc/dnf/vars/releasever` does not establish its fallback value.
Observation never selects policy, rewrites repository files or authorizes
preparation. Plugin-adjusted sources, fresh metadata, package availability and
solver behavior remain unassessed. The later qualifier still requires reviewed
cohort-equal policy and validates sources after loading installed plugins.

Source observation uses the same three protected SSH/source-CA Files as inspection;
no issuer or service credentials are inputs. Its CI artifact is phase-only at
`.monitoring-etcd-host-source-inspect-reports/$CI_JOB_ID/summary.txt`, retained
seven days with Developer access. Bind only reviewed published immutable sources;
private environment setup and live target qualification remain separate steps.

### Package-Source Qualification

`playbooks/monitoring-etcd-host-qualify.yml` requires full static custody and
every observation tool before proceeding. The 5.8.2 branch uses the standalone
inspector's `custody: observed`; 6.1.4 uses the same read-only admission as its
preparation action, including the single-store guard. The standalone prerequisite
and native source-inspection routes retain their original 5.8.2 contract.
The full cohort must declare the same enabled, nonempty
`rocky_repository_policy` and exact `rocky_repository_policy_releasever`, with
`rocky_repository_policy_allow_http: false`. It validates existing effective
sources; it never selects a policy, overrides releasever or repairs repository
files. Missing policy remains a review prerequisite, even when the OS release is
known. Repository signing-key metadata must be protected; key-content provenance
remains the source owner's responsibility.

The native helper targets **DNF 4.20.0**, Python 3.11+ and the admitted exact
x86_64 Podman pin. It reuses the source-pinned repository-policy
decoder/validator. An all-host native configuration barrier precedes every
metadata fetch. Require exact repository agreement, strict TLS, package signature
checking, fail-closed availability and standard protected DNF/plugin/lock paths.
Unknown overrides and disabled or missing installed versionlock plugins fail.
An HTTPS mirrorlist URL does not guarantee HTTPS package or metadata downloads.
Establish HTTPS-only transport for the baseline sources before selecting a plan
that fetches metadata.

Each invocation creates only its own root-only
`/var/tmp/monitoring-etcd-qualify.*` workspace. Cache, persist/log paths and proposed
versionlock policy are temporary; metadata starts from an empty private cache.
Existing plugins, excludes, unrelated locks and installonly settings remain
effective. The proposed Podman lock uses the same replacement predicate as the
ordinary role. Absent-provider planning rejects retained active lock policy,
resolves the provider separately, then resolves exact Podman plus the fixed
tooling and declared kernel-support package goals with weak dependencies enabled.
Projection must retain every goal and the exact Podman pin, without downgrades,
unpaired erasures or removal of installed kernel packages.

The helper bounds each native worker to 300 seconds, kills/reaps its owned worker
before workspace removal and fails on cleanup errors. Hard controller/target loss
can leave temporary metadata; later calls do not discover or remove old workspaces.
No package payload download, RPM transaction, image command, trust installation
or service action is performed. This is **transaction-free qualification with
temporary filesystem and network effects**, not the static inspection's no-DNF
contract. Exclude concurrent package/source/lifecycle changes.

Protected output exposes only validated schema/status/stage, bounded predicted
package counts, metadata completion and plugin status. Missing-provider success
reports `versionlock_plugin: provisional_missing_provider`; installed-plugin
success reports `installed`. `host_preparation_authorized` always remains false.
Failures expose only allowlisted stages, never raw DNF diagnostics or repository
URLs. Normal and check-mode qualification execute the same observer.

### Approved Host Preparation

The separate CI component `monitoring-etcd-host-prepare` uses two fixed routes:

| Route | Fixed sequence |
| --- | --- |
| `monitoring-etcd-host-prepare-plan` | Inventory admission, connectivity, transaction-free package qualification. |
| `monitoring-etcd-host-prepare` | Inventory admission, connectivity, fresh qualification, existing preparation check, apply, real zero-change second apply, zero-change post-check. |

Both routes accept only `--inventory` and transport-only `--controller-vars`.
They require `CI=true` and `GITLAB_CI=true`; the action also requires
`CI_JOB_MANUAL=true`. The CI component owns the protected manual action and shared
writer lock. Every phase requires complete successful evidence for the same three
hosts; missing results, ignored/rescued tasks and nonzero commands stop advancement.
Qualification, connectivity, second apply and post-check must report zero changes.
The preparation check may predict changes; the first apply may make them.

The plan calls `playbooks/monitoring-etcd-host-qualify.yml`; it is a package-source
and solver qualification, **not a dry run of the whole preparation role**. It
permits false preparation readiness. The action requires explicit true
`monitoring_etcd_enabled` and `monitoring_etcd_contract_ready` before connectivity;
convergence, orchestration, service, bootstrap and activation remain false, with
both service and firewalld intent stopped/disabled. Private readiness changes need
their own review. A plan from a prior private revision does not authorize action
on changed inventory: run a new pipeline after the reviewed handoff.

This separates a fresh-host prediction gap: when the versionlock provider is
missing, the ordinary role's check mode cannot mark the subsequent exact Podman
goal. Qualification must resolve that goal explicitly; a successful role check
alone cannot establish its availability. PKI inputs remain separate prerequisites.

When the provider is absent, qualification cannot execute a plugin that has not
been installed. Its provider/bootstrap observation is provisional; the normal
role still installs the provider, publishes the exact lock and resolves with the
installed plugin. A successful solver preview does not prove RPM payload
signatures, scriptlets, the role's sequential transactions or image access.
Interrupted or failed preparation retains its state for review; the second apply
is an idempotence check after success, not an automatic retry or rollback.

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

Fixed preparation launcher/evidence checks (including the separate qualification
phase and failure stops before replay or post-check):

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 240s \
  python -m pytest -n 0 -x --durations=5 \
  tests/python/test_monitoring_etcd_host_prepare_operations.py \
  tests/python/test_monitoring_etcd_host_inspect_operations.py \
  tests/python/test_operation_summary.py
```

Native solver-boundary and shipped task-chain checks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 300s \
  python -m pytest -n 0 -x --durations=5 \
  tests/python/test_monitoring_etcd_host_qualify.py \
  tests/python/test_monitoring_etcd_host_qualify_native.py
```

Separate native source-observation and launcher checks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 300s \
  python -m pytest -n 0 -x --durations=5 \
  tests/python/test_monitoring_etcd_host_source_inspect.py \
  tests/python/test_monitoring_etcd_host_source_inspect_native.py \
  tests/python/test_monitoring_etcd_host_source_inspect_operations.py
```

Offline tests establish admission/order and failure behavior with native command
doubles. They do not establish RPM scriptlet effects, native Podman/storage
readiness, production SELinux access, image transfer or real cluster health.
SQLite fixtures model reviewed upstream Podman 5.8.2/storage 1.62.0 sources;
distribution-produced stores and native replay still require qualification.
