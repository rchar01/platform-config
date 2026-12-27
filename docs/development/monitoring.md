# Monitoring Changes

Start with [the two etcd paths](../services/monitoring/README.md). Preserve
separate playbooks, lifecycle owners and trust sources. Exclude concurrent
PKI, service, storage and policy changes. Do not enroll these routes in
`site.yml` or combined monitoring. Offline coverage cannot authorize rollout.

## etcd Host Inspection and Preparation

Read [host preparation](../monitoring-etcd-host-preparation.md) before modifying
any of the following. Validate the coherent three-host cohort and snapshot
transport-only inputs before inventory. Require complete phase evidence.

- [Static inspection](../monitoring-etcd-host-preparation.md#read-only-ci-inspection)
  remains byte-unchanged. No Podman, DNF, cache refresh, image, package or
  service actions. Missing prerequisites are observations. Still run independent
  process, path and config guards and available native checks. Fail on unsafe
  state or failed observation. Bind immutable published pins privately.
- [Source inspection](../monitoring-etcd-host-preparation.md#native-source-observation)
  is a separate manual, zero-change GitLab observation of DNF 4.20.0 before
  plugins. Require static custody and protected temporary paths. Do not load
  metadata, plugins, sack or solver. Both inspectors allow false readiness.
  Missing source policy cannot select or authorize preparation. Keep the
  mandatory-policy qualifier separate.
- Preserve releasever provenance and credential-free field validation before
  disclosure. Validate diagnostics at both ends: fixed stages/codes, path and
  content hashes, rejecting lstat type/UID/GID/mode only. Reject unsafe paths
  before hashing content. Keep environment, DNF, file and plugin checks distinct
  from native configuration. Generic plugin configs require bounded, protected,
  strict parsing and hash binding. Allow extra sections/options and absent
  `main`; reject defaults, ambiguity and invalid `main.enabled`. Omission uses
  native true. Check optional `copr.d` as a protected directory on both scans,
  bind presence without descent and retain versionlock schema/path and rescan
  equality checks.

### Package and Image Admission

- `monitoring-etcd-host-prepare.yml` is initial-only full-cohort preparation before
  PKI/staging. Admit all hosts before the full Podman role/dependencies; reject
  a different installed Podman and retained etcd/PKI owners, require mounted empty
  data and dedicated container storage. Supporting OverlayFS service start/reload
  is permitted only before etcd artifacts exist. Reuse image preload/inspection
  without running etcd; preserve root data ownership and disabled firewalld.
  Admission/check never invoke Podman; inspect the 5.8.2 or exact Rocky
  `7:6.1.4-1.el10_3` empty-owner SQLite/storage layout offline. For 6.1.4,
  admit only the reviewed rootful configuration and fixed single-store drop-in,
  recheck after RPM installation before Podman, and bind the native image ID to
  the record on the dedicated mount. Refuse unknown state without cleanup. Check's
  image-name observation is prediction only; normal replay validates the image.
  Keep later runtime-preparation's active-firewall guard unchanged. No ordinary
  etcd convergence, PKI installation or service bootstrap; native qualification
  remains separate. See `docs/monitoring-etcd-host-preparation.md`.

- CI `monitoring-etcd-host-prepare-plan/prepare` reuse the monitoring cohort and
  transport admission. Plan qualifies package sources with false readiness
  admissible; action requires explicit preparation-only readiness before ping,
  fresh qualification/check, existing apply, real zero-change replay and post-check.
  Preserve full phase evidence, disabled firewalld and separate PKI/service gates.
  Never infer exact Podman solver success from a fresh ordinary role check when
  its versionlock provider is absent. Source qualification must validate reviewed
  effective repository policy; publication and private live handoff are separate.
  Qualification is task-only DNF 4.20.0 with all-host native admission before
  fresh private metadata, source-pinned policy validation, preserved plugins/locks
  and exact projected goals. Its configuration scan may traverse only the two
  exact stock YUM vars/protected.d aliases via their protected DNF destinations;
  validate the links and parents without changing native search order or globs.
  Missing-provider results remain provisional; never
  claim RPM payload/signature/scriptlet or sequential-transaction qualification.
  Bound/reap owned workers, clean only owned temporary workspaces and expose only
  validated stages/counts. Keep the original no-DNF inspection byte-unchanged.

## etcd Certificates and Stopped State

Keep the following task-only, with linear all-host admission for group actions.
Carry authenticated target-local inputs forward. Reject unknown, mixed, partial
or drifted state and scan errors without repair. Preserve controller-source
staging independently.

- [Initial PKI](../monitoring-etcd-pki.md): one literal member before consumption,
  empty mounted data, absent owners. Require pinned helpers, trust, CA and
  preprovisioned identities. Reject incomplete trust before copies. Check issuer
  SKI and chain lifetime before requests. Keep the five OpenBao receipt-bound
  files byte-identical. Use the separate helper with frozen trust and certificate
  primitives. Authenticate the signed three/six-file exchange before root-only
  immutable publication. Retain transfer payloads and unknown stages. Reject
  request after install. Require real zero-change second prepare/install and
  read-only status/check. No selectors, installed registry, renewal or GitLab.
- [Stopped staging](../monitoring-etcd-stopped-stage.md): preserve PKI helpers
  and single-host guards. Require cohort-equal reviewed/installed CA bytes,
  fixed target-derived paths, exact preloaded image, empty mount and absent
  service owners. Publish exact single-link bundle files, existing pointer and
  non-installable Quadlet only. Preserve template bytes and order. Require
  real replay and read-only post-check. No dependencies, pulls, ownership,
  policy, systemd or native validation.
- [Isolated validation](../monitoring-etcd-validation.md): check prerequisites
  only in check mode. Bind source and destination through temporary copies,
  probes and cleanup. Preserve TLS and identity bytes. Only derive namespace
  listeners, singleton membership and isolated token. Use preloaded image,
  network none, pinned namespace descriptor, private tmpfs and runtime cap.
  Require both positive and negative client/peer TLS, exact leaf, owned CID
  stop/removal, clean exit and unchanged stopped state. Retain uncertain cleanup.
- [Runtime preparation](../monitoring-etcd-runtime-preparation.md): reauthenticate
  staged bytes and prerequisites before writes. Require installed pinned tools
  and image, enforcing SELinux and active/enabled firewalld. Reuse ownership
  and scoped policies, preserve unrelated rules, prove zero-change replay and
  read-only post-check. Inspection locks do not span Ansible writes. Neither
  validation nor preparation may generate units, reload systemd or bootstrap.

## Database and Edge

- [PostgreSQL](../../roles/monitoring_postgres/README.md): disabled initial
  source-only staging. Require all three hosts before either write, actual
  local IPv4, independent empty mounts, exact preloaded image, dedicated etcd
  identities and protected local credentials. Preserve distinct cohort-wide
  private ports, direct and shared DNS validation, controlled client DNs
  without server SANs, strict quorum and TLS. Reject retained runtime, loaded
  or generated units and drift. No dependencies, handlers, Install section,
  selectors or lifecycle records. Resolve native quorum and peer-hostname
  blockers before activation.
- [HAProxy](../../roles/monitoring_haproxy/README.md): validate exact seven-file
  set, PKI digests, final-path template bytes, root ownership, groups, modes
  and single-link regular files before native validation or pointer selection,
  including existing bundles in check mode. Reject drift without repair;
  preserve publication rollback.

## Alloy and Client PKI

Follow [initial install](../alloy-initial-install.md) and [certificate policy](../pki-exchange-setup.md#monitoring-pki-direction).
Keep 2192-day leaves, rotation around year five and at least 30 days of trusted,
valid, unrevoked predecessor overlap after replacement as policy. Initial
staging implements no rotation. Preserve signer defaults and signed inventory.

- One literal host per fixed action. No variable-selected actions. Client
  preparation is initial, task-only, filesystem-only and read-only on check.
  Resolve absent defaults separately. Require crypto, protected requester
  key, reviewed trust and existing non-root transfer identity. Refuse drift
  or retained lifecycle state before copies. Reuse helpers, trust and exchange
  parents; verify native `request --check` without CSR. Require real replay
  and post-check before issuance. Never reprepare after issuance.
- [Client staging](../../roles/pki_host_local_certificate/README.md) keeps
  `client-stage-v1`, `client-p384-sha384-v1`, predecessor-free issue only,
  existing server adapters and target keys. Stage protected versions only.
  Reauthenticate exact publication and complete ingress before cleanup.
  Retain unknown stages. No current/active/terminal state or service changes.
- [Loki TLS](../../roles/grafana_alloy/README.md#loki-tls-inputs): optional
  paired CA/name and cert/key, typed URLs and protected direct files in check
  and apply. Keep redirects off and Mimir paths separate. Reject symlinks.
- [Initial start](../../roles/grafana_alloy/README.md#guarded-initial-start):
  reject retained owners and active/enabled/unknown units before staging.
  Separate prepare and start. Authenticate the signer snapshot, signed request
  and normalized pre-CSR boundary with pinned tools. Use immutable direct paths;
  journal before starting the prepared inactive/disabled unit. Require signed
  hold plus a day of leaf and chain validity. Recover only to verified inactive
  and disabled. Retain uncertain evidence. Protect ordinary tasks and handlers
  before repository policy or host mutation, including during takeover.
- [Renewal preflight](../../roles/grafana_alloy/README.md#read-only-renewal-preflight)
  is optional after completion only. Require one configured writer, completed
  initial receipt and active/enabled unit. Hold process and all writer locks.
  Reauthenticate both writers, inputs, metadata, native config and readiness.
  Keep status and boundary paths dependency-free. No migration, helper install,
  service change or renewal. Validity does not prove revocation or ingestion.
