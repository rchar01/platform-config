# OpenBao CI Initial Deployment

After [host preparation and inactive staging](openbao-preparation.md), thirteen fixed
CI-only `scripts/platform-config-operation` routes wrap the existing OpenBao PKI
and bootstrap playbooks. They require `CI=true`. Private CI owns protected manual
approval, source/private revision and image bindings, and input provisioning.

The fresh-install sequence is **prepare → request → offline approval/signing and
transfer → install → test → bootstrap**. Repeat the per-node PKI steps for each
canonical host before full-cluster bootstrap. The combined activation pair remains
available for existing consumers; it is not the new fresh-install sequence. These
routes do not migrate an existing dev deployment or an active cluster.

## Route And Phase Contract

Every route accepts exactly `--inventory PATH --controller-vars PATH`. The ten
PKI routes additionally **require** `--node HOST`, naming one literal canonical
OpenBao host. Bootstrap routes select all three hosts and reject `--node`.
There are no TTL, plan-file, request-ID, response-path, package-coordinate,
adapter, arbitrary-playbook, check-mode or extra-argument flags.

All routes begin with:

```text
inventory → connectivity → openbao-initial-preflight
```

| Route | Remaining phases | Playbook |
| --- | --- | --- |
| `openbao-pki-prepare-plan` | None; read-only absent/exact preparation observation | No action playbook |
| `openbao-pki-prepare` | `openbao-pki-prepare → openbao-pki-prepare-idempotence → openbao-pki-prepare-post-check` | `playbooks/openbao-pki-prepare.yml` twice normally, then the full initial preflight with `openbao_initial_action=pki-request` |
| `openbao-pki-request-plan` | None; read-only readiness only | No action playbook |
| `openbao-pki-request` | `openbao-pki-request` | `playbooks/openbao-initial-pki-request.yml`, repeating initial preflight before importing `openbao-pki-request.yml` |
| `openbao-pki-install-plan` | None; read-only installation readiness | No action playbook |
| `openbao-pki-install` | `openbao-pki-install → openbao-pki-install-idempotence → openbao-pki-install-post-check` | `playbooks/openbao-pki-install.yml` twice normally, then initial preflight requiring installed files and absent ingress |
| `openbao-pki-test-plan` | None; read-only proof readiness or exact receipt observation | No action playbook |
| `openbao-pki-test` | `openbao-pki-test → openbao-pki-test-post-check` | `playbooks/openbao-pki-test.yml` once, then initial preflight requiring the exact readiness receipt |
| `openbao-pki-activate-plan` | None; existing-consumer activation readiness only | No action playbook |
| `openbao-pki-activate` | `openbao-pki-activate` | Existing combined `playbooks/openbao-pki-activate.yml` |
| `openbao-bootstrap-start` | `openbao-bootstrap-start` | `playbooks/maintenance/openbao-bootstrap-start.yml` |
| `openbao-bootstrap-complete-plan` | `openbao-bootstrap-complete-check` | `playbooks/maintenance/openbao-bootstrap-complete.yml --check --diff` |
| `openbao-bootstrap-complete` | `openbao-bootstrap-complete-check → openbao-bootstrap-complete` | The same completion playbook, first `--check --diff`, then normal execution |

The preflight runs normally but is read-only and must report **zero changes**.
Preparation and installation each require a second **normal** action with zero
changes, then a zero-change post-check. Test has no second action phase: its
zero-change post-check reauthenticates readiness without rerunning the proof.
PKI action playbooks reject check mode. Bootstrap start has no nominal check or
plan route: its existing playbook performs pristine preflight, immediate second
preflight, start, and pending-marker publication, retaining its rollback paths.
Completion check performs real pending-state and strict cluster qualification
without persistence and must report **zero changes** before normal completion.

Every command requires complete successful evidence from its predecessor. Each
target phase needs exactly one recap per selected host, a positive successful
task count, and no failed, unreachable, ignored or rescued tasks. Missing,
duplicate or foreign evidence fails even when Ansible exits zero. PKI evidence
covers the selected node; bootstrap evidence covers all three. Failures and
interruptions remain failures, including after restoration.

## Inventory And Controller Inputs

Transport-only controller JSON is validated and copied to an owner-private
snapshot **before inventory execution**. It uses the existing transport schema;
operational intent, TTL, CA/trust pins and token paths cannot be supplied there.
When the per-host SSH key map is present, coverage is required for the selected
PKI host or all three bootstrap hosts.

Initial CI also supplies `platform_ci_ssh_private_key_files_by_target`, keyed by
SSH destination and string port, with the exact delegated-safe expression in the
[transport schema](storage-check.md#controller-variables). Each delegated member
uses its own identity rather than the original play host's key. The two maps must
contain the same key paths;
normalized duplicate destination/port pairs and partial/mixed forms are rejected.
After inventory resolution, each selected destination/port must map to that host's
own key path before connectivity is attempted.
Publish matching config and CI revisions before selecting them privately. Legacy
hostname-only controller JSON remains accepted for existing callers.

Inventory resolution checks the entire three-host canonical
`openbao_cluster_members` cohort, including for a one-node PKI operation. All
hosts must be Rocky and disjoint from the same service groups excluded during
preparation, including `openbao_storage`. The reviewed storage-only membership
handoff remains required; `storage_volume_hosts` membership remains allowed.
Canonical mappings must agree on all three hosts. Runtime identity validation
retains the existing OpenBao role contract. Explicit orchestration/enabled
intent and disabled/stopped OpenBao desired state remain required throughout
initial deployment; bootstrap readiness declarations remain inventory-owned.

Let `CONFIG` denote `$PLATFORM_INFRASTRUCTURE_CONFIG_DIR`:

| Routes | Fixed controller files | Inventory binding |
| --- | --- | --- |
| All thirteen | `CONFIG/openbao/validation-ca.pem` | `openbao_tls_ca_src` and lowercase `openbao_tls_ca_sha256` |
| PKI only | `CONFIG/pki-source/pki/csr-trust/policy`, `requesters.allowed_signers`, `approvers.allowed_signers`, `responses.allowed_signers` | Exact four-key `pki_host_local_certificate_trust_sources` and `pki_host_local_certificate_trust_sha256` maps; each basename is under the same fixed directory |
| Completion only | `CONFIG/openbao/<platform_environment>/status.token` | `openbao_status_token_src`; the existing status role reads the least-privilege token under `no_log` |

PKI also binds `pki_host_local_certificate_reviewed_ca_source` and its SHA-256 to
the same service-validation CA. Public controller sources are regular,
single-link, mode-`0600` files. The CA uses the existing descriptor-pinned source
validator. Trust digests are checked on both controller and target. Source-fetch
Git CA trust remains a separate input. PKI and bootstrap start never read a
status token.

## Initial PKI And Custody

Private PKI inventory must select `transport: filesystem`, `operation: issue`,
and `service_adapter: openbao-pristine-v1` through the existing
`pki_host_local_certificate_*` variables. Preflight reuses target-local input,
trust, filesystem exchange, response and OpenBao custody tasks without role
convergence or dependency execution. It requires the exact installed lifecycle
helper and inactive, masked `openbao.service`. Request planning also requires the
exact new certificate package, target CA and dormant custody. The initial request
wrapper repeats this admission before calling the existing request playbook.
Existing-consumer activation planning uses authenticated response status so
completed replay and interrupted recovery remain admitted by the existing helper
contract.

Preprovision the signing identity and exchange access separately. Use the fixed
preparation pair below to install reviewed helpers and target trust before the
first request plan. Preflight creates no trust, state, request, key or transport
access. The filesystem exchange exports only signed public requests and imports
signed public responses through preprovisioned
access. Offline approval, signing and transfer remain a separate handoff; CI
does not carry PKI payloads or leaf/signer private keys. Successful request
publication may report only its authenticated 32-hex request ID.

### Initial PKI Preparation

`openbao-pki-prepare-plan` is observational normal execution, not `trust.yml` in
check mode on a fresh host. For the existing three helpers and trust, it admits only:

- **Safely absent:** the exact protected lifecycle helper is already staged;
  both request/trust helpers and the PKI state root are absent.
- **Exact existing:** all three helpers match shipped bytes and protected
  metadata, and the state root contains only the canonical lock and one complete
  reviewed trust tree. The existing installer authenticates that exact tree.

An independent package barrier admits the new CLI/module only when **both are
absent or both are exact**. Partial installation, unsafe metadata and byte drift
fail before any copy. Preparation installs the independently pinned sources as
`root:root`:

| Shipped file under `roles/pki_host_local_certificate/files/` | Fixed target | Target mode | Source modes |
| --- | --- | --- | --- |
| `platform-openbao-certificate` | `/usr/local/libexec/platform-openbao-certificate` | `0755` | `0700` or `0755` |
| `platform_pki_certificate.py` | `/usr/local/libexec/platform_pki_certificate.py` | `0644` | `0600` or `0644` |

The CA destination is the OpenBao-owned `/etc/openbao/tls/ca.crt`, `root:root`
mode `0644`. An existing file must already match the exact reviewed bytes and
metadata; preparation may install an absent CA but cannot replace foreign or
drifted content. This uses the service CA, not the combined activation route's
separate validation-CA copy.

Both paths require the exact dormant listener, pristine Raft data, absent leaf,
pending, version, readiness receipt and bootstrap state, and actual
inactive/masked OpenBao custody.
The plan checks fixed controller source bindings and exact reviewed hashes,
then validates policy/signers and their principal bindings using the shipped trust
helper's pure native functions on descriptor-pinned controller bytes. This runs
before helper copies or target state/ingress creation, including on fresh targets.
All five shipped sources must be non-symlink, single-link regular files,
owned by the controller-owned checkout's UID/GID, nonempty and at most 1 MiB.
The three existing helpers and new CLI accept source modes `0700` or `0755`;
the module accepts `0600` or `0644`. Git checkout under CI's `umask 077` produces
the private source modes; target modes remain exact.
Source ancestors must satisfy the shared protected-directory contract;
group/other-writable non-sticky directories are rejected. Helper metadata is
checked before reading, hashing or loading code. Public trust reads reuse the
existing protected mode-`0600`, bounded, descriptor-pinned source validator.
The target checks cover signing-key metadata and runtime prerequisites, filesystem safety with no retained
service exchange payloads, and existence and local traversal access of the
preprovisioned transfer UID. This is local readiness only; real SSH/SFTP transfer
authorization remains separate qualification.

The manual `openbao-pki-prepare` action repeats all source/target guards before
any copy, installs the pinned CLI/module and reviewed CA, and includes
`pki_host_local_certificate/tasks/trust.yml` with its
own source path context, without role dependencies. A second **normal** preparation
must report zero changes, followed by the existing full request preflight, also with
zero changes. Preparation creates no CSR, leaf key, request/response, account,
SSH authorization or service action. Safely absent exchange parents remain
absent; the existing request route creates them when needed.

Partial helper installation, ingress, journals, foreign trust, drift and other
retained state fail closed before helper copies. An interrupted preparation can
therefore require reviewed recovery before a fresh plan/action. The underlying
trust helper's authenticated recovery semantics are unchanged; this fixed route
does not automatically enter recovery, clean partial state or repair drift.
The existing installer independently revalidates trust at installation. Source
content readiness alone is not certificate issuance or transfer qualification.

The existing lifecycle, request and trust helper bytes and protocols are unchanged.
The new normal Python module intentionally duplicates certificate-authentication
core extracted from the existing lifecycle monolith. It is a transitional
extraction, not a completed global shared-core refactor or a migration of existing
consumers. There is no generator or runtime loading of the old monolith by the
new CLI; it loads its protected fixed sibling module. Existing file-only response
transport commands still belong to the existing lifecycle helper.

An optional inventory integer `openbao_pki_request_ttl_seconds` selects request
lifetime from `1` through `604800` seconds. The default stays `3600`; an explicit
`7200` is honored without a CLI or controller-JSON override. Strings and booleans
are rejected. The existing operator Make TTL argument is forwarded as a typed
JSON integer to preserve its interface.

### Existing Combined Activation

For existing consumers, activation retains temporary unmasking and unconditional
independent stop/remask attempts. Success still requires helper `status=complete`,
`required_action=none`, and an inactive masked unit. Recovery alone is not
activation success. Retained ambiguous state is preserved for reviewed recovery.

### File-Only Certificate Installation

`openbao-pki-install-plan` observes the installed package, current CA, signed
request/response state and dormant service boundary. It does not import a response
or install files. The action repeats these guards, uses the existing fixed
filesystem transport to import a response when required, then invokes the new
CLI's `install` command. No operator-selected request ID or response path is accepted.

The CLI authenticates current inventory bindings, frozen trust, signed request
and response, CSR/key/leaf identity, validity and exact current CA-chain bytes.
An expired request cannot make its first installation. An already installed exact
version can replay after request expiry only after full reauthentication, including
current CA validity and the configured remaining leaf lifetime. Complete matching
ingress can be removed after that authentication; partial/conflicting published
state and unknown retained stages fail closed for reviewed recovery.

Installation atomically publishes the exact eight-file immutable version beneath
`/etc/openbao/tls-versions/<request-id>/`. It leaves the dormant listener selected,
the real unit inactive/masked and Raft pristine. It creates no readiness receipt,
active/rollback lifecycle record or separate installed-state registry. The CLI's
`status` is read-only and derives installation status from authenticated files.
The launcher requires a real zero-change second installation and a zero-change
post-check requiring `installed` with absent ingress. Installation is an initial
step before listener selection, not an updater for already tested or active hosts.

### Isolated Certificate Test And Readiness

`openbao-pki-test-plan` reauthenticates installed files, helper/module and proof
sources, listener/optional receipt, preloaded image, and pristine inactive/masked
service state without starting a process. Retained real or test containers,
native `bao` processes, temporary workspace, bootstrap state or nonempty real Raft
storage fail closed. It permits an exact dormant listener or an exact selected
listener without a receipt; an unknown listener or malformed/stale receipt fails.

The action runs the proof only when no authenticated complete receipt exists.
Ansible owns one target-local disposable container with the exact preloaded
OpenBao image, `--pull=never`, `--image-volume=ignore`, `--systemd=false`,
`--restart=no`, `--timeout=180`, UID `100`:GID `1000`, a read-only root, dropped
capabilities and no-new-privileges. It publishes only an ephemeral loopback port.
Raft lives on private container tmpfs; there are no retry joins or real data mounts.
Protected certificate/key copies remain target-local under
`/var/lib/platform-config/openbao-pki-test`; no private key reaches the controller.
The real `openbao.service` is never started or unmasked by install/test.

The native proof requires strict CA/hostname TLS, the exact served peer leaf and
HTTP `501` with typed uninitialized/sealed/standby health for OpenBao `2.6.1`.
Success requires explicit clean exit, owned-CID removal and verified workspace
cleanup, followed by reauthentication of inputs and real-service/storage
postconditions. The runtime cap is a failure bound, not proof success. Cleanup
authority comes only from this invocation's successful create; unknown or failed
cleanup evidence is retained, never adopted or automatically removed on retry.

After proof and cleanup succeed, Ansible atomically selects the exact immutable
paths in `/etc/openbao/listener.hcl`, rechecks them, then atomically publishes
`/var/lib/platform-config/openbao-pki-readiness.json` last as `root:root`, mode
`0600`. These are separate writes: an exact selected listener without a receipt
must rerun the proof. An exact completed receipt reauthenticates with zero changes
and does not rerun the container test. The launcher's final phase requires that
receipt and remains readiness-only.

The receipt binds certificate/trust/CA, inventory, image, listener and proof
configuration digests, plus immutable helper/module and task/probe/template source
pins. It is local test-readiness evidence, not a signed CA certificate chain,
PKI active record or evidence of an active service. Custody selects the new path
by receipt **presence** and authenticates it without malformed-receipt fallback.
When it is absent, the existing consumer custody path is unchanged.

Those exact source pins intentionally make later helper/task changes stale.
Future helper updates, renewal and active-state migration need separate design
and qualification; this is not an ordinary helper-update route.

## Bootstrap And Ceremony Exclusion

New receipt custody supplies the existing consumer schema only after authenticating
the installed certificate and readiness bindings. Bootstrap still requires the
complete canonical three-host scope, pristine real Raft, inactive/masked staging
and its existing double preflight before starting real services. The test receipt
does not waive any bootstrap gate.

Bootstrap start leaves direct processes running without boot enablement and
publishes the existing pending manual-custody markers. Approved custodians perform
initialization and unseal outside CI and Ansible, retain shares and the initial
root token outside these routes, and establish the least-privilege status
identity. Completion uses the existing pending-marker, CA, audit, health and
stable three-voter checks before persistence and active-marker publication.

When the external Runner has SSH access but no direct OpenBao API network route,
the private strict boolean `openbao_bootstrap_status_via_ssh: true` selects the
fixed [SSH-local completion status](../roles/openbao_status/README.md#ssh-local-bootstrap-completion)
entry. Default `false` retains controller status. Both completion checkpoints
still require health/Raft/audit evidence; the limited status token is transiently
delivered only to the active node after healthy three-node observations. No
listener/PKI helper change, tunnel or TLS bypass is involved. Retain receipt-bound
helper/test bytes when selecting a newer config revision for this orchestration
change. Later edge/status consumers retain their controller-network prerequisites
and need separate qualification from an allowed client context.

Use the existing private CI writer lock and procedurally exclude concurrent
custodian ceremonies, other lifecycle jobs and out-of-band host/trust changes
for the entire operation. Existing helper protocols and writer exclusion remain
unchanged; the new CLI uses the existing state lock. Native private CI approval,
revision/input bindings and phase wiring still require review and qualification.
No route initializes, unseals, handles root tokens or shares, or edits private desired
state. After completion, make the reviewed active desired-state handoff through
the existing procedure before later operational work.

## Offline Verification

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 600s python -m pytest -n 0 -q -x --durations=10 \
  tests/python/test_openbao_initial_operations.py \
  tests/python/test_openbao_initial_preflight.py \
  tests/python/test_openbao_request_ttl.py \
  tests/python/test_openbao_pki_ci_entry_points.py

PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 600s python -m pytest -n 0 -q -x --durations=10 \
  tests/python/test_pki_certificate_module.py \
  tests/python/test_openbao_certificate_probe.py \
  tests/python/test_openbao_certificate_test.py
```

The focused suites cover the real preflight/includes, helper copies, native trust
installation/replay, file-only certificate authentication and installation, receipt
replay/failure handling and isolated-test orchestration. They use sandboxed paths
and synthetic ownership, UID access and service/runtime observations; the probe
suite uses a native synthetic TLS endpoint. TTL checks use native request creation.
Separate existing bootstrap and helper suites cover rollback and lifecycle
semantics. These selections can overlap other scoped runs and are not additive
qualification totals. The separate [disposable image proof](../roles/openbao/README.md#disposable-image-proof)
uses synthetic keys and does not qualify this target workflow by itself.
Target Podman **5.4**, actual SELinux access, real transfer-UID/SSH authorization,
live GitLab/private CI bindings and live service activation remain unqualified by
these offline checks. HAProxy activation's caller-source guard and its separate
qualification blocker are unchanged.
