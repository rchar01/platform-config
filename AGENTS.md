# AGENTS.md

## Repository Boundary

- `platform-config` is public Ansible code: roles, playbooks, examples, docs, and helper scripts only.
- Real inventories, host/group vars, access policies, CA files, and non-secret environment config belong in `../platform-private/config/`; kubeconfigs, tokens, private keys, and other secrets belong outside Git.
- Do not commit working plans, test plans, incident notes, or environment-specific operational notes here. Store them under `../platform-plans/config/plans/`; publish only sanitized summaries or durable public docs.
- Do not create Proxmox, OpenTofu, VM-template, or VM-lifecycle code here; those belong to other platform repos.
- Public inventories under `inventories/` are `.example` files only; real `hosts.yml`, `group_vars/*.yml`, and `host_vars/*.yml` are intentionally ignored.
- Human and CI PKI package commands belong in `platform-tools`. GitLab exchange
  uses only `platform-pki gitlab-package`; an inventory-selected target-local
  filesystem exchange may expose only the signed request and response payloads
  through pre-provisioned access. Keep Ansible orchestration, target-local
  facades or fixed exchange directories, protected spools, reviewed trust
  installation, and host-local lifecycle actions here. Do not add
  direct/controller-local transport, SSH access provisioning, or
  operator-supplied package coordinates.

- `rocky-ansible-host-prepare` owns the fixed `rocky`-only `!requiretty` exception
  and detached non-TTY sudo check. Only approved `apply` may atomically upgrade
  its exact previous root-owned `0440` one-line policy; `check` remains read-only.
  Reject custom/unsafe policy and retain account/key checks. Its lock coordinates
  helper applies only; prohibit concurrent out-of-band sudoers edits. See
  [Host Bootstrap](docs/ansible-host-bootstrap.md#non-tty-sudo-and-existing-prepared-hosts).

- `rocky-ca-trust-prepare` is a separate target-local Rocky 10 helper for reviewed
  offline root/optional intermediate CA anchors. Keep check read-only, require
  exact host-bound apply confirmation, verify DER fingerprints and CA chains,
  reject unsafe/conflicting files, and refresh trust on every approved apply.
  Its `/run/platform-ca-trust-prepare.lock` coordinates only its own applies;
  prohibit concurrent other trust-store mutations. Selected-anchor/TLS-bundle
  readiness is not endpoint qualification. Keep site pins private and bootstrap
  source preflight unchanged. See [Rocky CA Trust](docs/rocky-ca-trust.md).

## Registry Deployment Boundary

- Fixed `registry-*` operations prepare exactly one fresh registry, with separate
  client scope. Snapshot transport-only JSON before inventory and gate every
  command on complete phase evidence. Host/storage/stage reject active or retained
  lifecycle/data state. Storage reuses the role with a real second zero-change
  apply and mounted verification; stage requires mounted storage covering the Zot
  data tree and effective `initialize: false`. Stage/client/smoke require exact
  reviewed CA inputs; smoke requires one canonical strict-TLS origin, rejects
  redirects and unsafe upload locations before credentials, and isolates temporary
  Podman/Helm authentication state. Preserve the RKE2 storage routes.
- Registry CI uses filesystem initial issuance only. Keep request/activation plans
  read-only, defaults separate from inventory, target-local leaf keys, and the
  offline signing/transfer handoff. Reject issue on active state before request
  creation. Completed activation replay and interrupted recovery retain existing
  helper semantics; recovery does not imply success. Request TTL is an
  inventory-effective integer from 1 through 604800 seconds, default 3600, and is
  bound into the signed expiry. Smoke writes artifacts and requires a manual
  action; post-check is zero-change. See
  [Registry Operations](docs/registry-operations.md).
- Registry htpasswd copying must suppress logs and diffs in check and apply mode.
  CI's optional fixed htpasswd/smoke-password Files do not select authentication;
  private inventory owns policy and exact-byte password lookups. Keep active
  configuration-drift refusal and temporary client-authentication cleanup.

- Registry staging prepares and inspects the rootful image with strict TLS;
  request/activation readiness only inspects an already-present image. The fixed
  `registry-stopped-repair-plan/registry-stopped-repair` pair admits only an
  authenticated initial `not-activated` candidate, exact stopped config/helper/
  trust/CA, empty mounted data and no retained containers. Correct only the exact
  Zot 2.1.17 public-tag template to its reviewed digest at an explicit registry.
  Reuse existing recovery, preserve all signed/history/version evidence and frozen
  helper bytes, reload while masked, and require real zero-change replay/post-check.
  Journal-only status is not candidate authentication: use the protected exact
  helper's read-only validators under its shared lock before image preparation.
  No activation, same-request retry, generic repair or state deletion. A fresh
  request/signing cycle follows; exclude concurrent lifecycle/out-of-band work.
  See [Stopped Repair](docs/registry-operations.md#stopped-image-source-repair).
- `registry-clients.yml` admits the complete nonempty client group, disjoint from
  registry hosts, under linear fatal-error execution before any alias/tool/CA write.
  Reuse only common's alias preflight/apply/verify task entries, including shared
  cloud-init metadata admission; retain inventory precedence and empty-list managed
  block removal. RKE2 alias routes still require nonempty aliases. Check predicts
  without NSS; apply verifies node NSS before tools/trust. Preserve active-registry
  enrollment and existing smoke/post-check gates; node resolution does not qualify
  Runner containers or registry TLS. See [Client Enrollment](docs/registry-operations.md#client-enrollment).

## Monitoring Boundary

- Ordinary Rocky base OS convergence uses common's `dnf_variables.yml` to keep
  an existing `/etc/dnf/vars/infra` root-owned with mode `0644`, before package
  convergence. Require protected parents and a root-owned single-link regular
  file; preserve content and absence. Check predicts without writes. Existing
  DEV metadata corrections are manual operations, not new migration CI routes;
  source inspection remains read-only. See `roles/common/README.md`.

- `monitoring-etcd-host-inspect` is an isolated CI-only read-only prerequisite
  route over the complete coherent three-host monitoring cohort. Snapshot
  transport-only inputs before inventory and require complete zero-change phase
  evidence. Keep readiness false admissible, task-only execution and no
  Podman/DNF/cache refresh, package, image or service actions. Missing prerequisites
  are observations, never a bypass for independent process/path/configuration
  guards or available native tools; unsafe state and failed observations fail
  closed. Static repository evidence is not current RPM availability or solver qualification;
  inspection never authorizes preparation. Private binding needs reviewed
  published immutable component/config pins. See
  `docs/monitoring-etcd-host-preparation.md#read-only-ci-inspection`.

- `monitoring-etcd-host-source-inspect` is a separate manual GitLab-only route
  with complete cohort/transport/zero-change evidence and static custody admission.
  Observe DNF 4.20.0 configuration before plugins in protected temporary paths;
  no metadata, sack/solver, plugin execution, package, image or service actions.
  False readiness and absent source policy are admissible. Bound and validate
  releasever provenance and credential-free source fields before disclosure;
  failures expose only allowlisted stages and bounded scan diagnostics (fixed
  check codes, path/content hashes and rejecting-lstat type/UID/GID/mode, never
  raw configuration values or link targets). Unsafe inputs must fail
  before content hashing; validate the complete diagnostic at both transport ends.
  Preserve diagnostic separation of environment/DNF, file and plugin-layout/
  config/options guards from native configuration without exposing raw inputs.
  Generic plugin configs are protected, bounded, strictly parsed and hash-bound
  observations, not a shared plugin schema: allow extra sections/options and an
  absent main section, reject defaults/ambiguous syntax and invalid main enabled
  booleans, and use enabled's native true fallback. Under `/etc/dnf/plugins`,
  check the optional `copr.d` as a protected directory on both scans and bind
  its presence without descending into it. Keep versionlock's fixed
  schema/path checks, rescan equality and all metadata/disclosure guards.
  Never infer policy from OS release, select it automatically or authorize
  preparation. Keep the original no-DNF
  inspector and mandatory-policy qualifier unchanged. See
  `docs/monitoring-etcd-host-preparation.md#native-source-observation`.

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

- Initial etcd PKI uses fixed `monitoring-etcd-pki-prepare/request/install/status`
  playbooks, one literal host from the coherent three-member monitoring cohort.
  Keep task-only pre-consumption guards, empty mounted data, absent service owners,
  source-pinned helpers/trust/CA and preprovisioned requester/transfer identities.
  Preparation is read-only in check mode and rejects incomplete retained trust
  preparation before copies. Require CA issuer SKI and lifetime compatibility
  before request creation; artifact scan errors must fail closed. Reuse the frozen
  trust helper and `platform_pki_certificate.py` primitives through the separate
  initial-only `platform-monitoring-etcd-pki`; keep all five OpenBao receipt-bound
  helper/module bytes unchanged. Use the same signed three/six-file exchange,
  authenticate before root-only immutable publication, retain transfer payloads
  and unknown stages, and reject request-after-install. Prepare/install require
  real zero-change second actions; status/check remain read-only. No selectors,
  installed registry, service consumption/start, target renewal or GitLab adapter.
  Exclude concurrent PKI/lifecycle/out-of-band mutations. Offline interop is not
  live transfer or service qualification; see `docs/monitoring-etcd-pki.md`.

- `monitoring-etcd-stopped-stage.yml` is a separate full-cohort source-only handoff.
  Keep task-only linear all-host admission before writes, unchanged Step 3 helpers
  and literal single-host guards, authenticated installed status and cohort-equal
  reviewed/installed CA bytes. Derive fixed CA/fullchain/key paths on the target;
  preserve existing template bytes and ordered bundle contracts. Require the exact
  preloaded image, empty mount, absent service owners and complete fresh or exact
  stopped artifacts. Reject scan errors, drift and partial/mixed state without
  repair or cleanup. Publish exact single-link bundle files, the existing service
  pointer and a non-installable Quadlet only; require a real zero-change second
  apply and read-only post-check. No base roles, pulls, data ownership, security
  policy, systemd actions or native etcd validator. Keep controller-source staging
  unchanged. File staging does not qualify runtime/TLS/bootstrap or rotation;
  exclude concurrent lifecycle/out-of-band mutations. See
  `docs/monitoring-etcd-stopped-stage.md`.

- `monitoring-etcd-validate.yml` is a separate full-cohort task-only isolated
  proof after exact stopped staging. Reuse authenticated source/bundle admission
  and hold PKI/destination bindings through target-only temporary copies, test and
  cleanup. Check mode is prerequisite-only. Preserve TLS/identity bytes; derive
  only wildcard namespace listeners, singleton membership and an isolated token
  because fresh three-member client serving requires quorum. Use the pinned
  preloaded image, network none, descriptor-bound namespace, private tmpfs data,
  explicit runtime cap and strict client/peer positive and negative TLS probes.
  Require exact leaf identity, owned CID stop/removal, clean exit and unchanged
  stopped-state post-check. Retain uncertain cleanup; no receipts, selectors,
  systemd, policy/data preparation or real bootstrap. Synthetic TLS/command tests
  are not pinned-image/target-runtime qualification. See
  `docs/monitoring-etcd-validation.md`.

- `monitoring-etcd-runtime-prepare.yml` is task-only full-cohort stopped data/security
  preparation. Authenticate installed PKI/staged bytes and all-host prerequisites
  before writes; require preinstalled pinned tooling/image, active/enabled firewalld
  and enforcing SELinux. Reuse data ownership and scoped SELinux/firewall tasks;
  reject partial/mixed/foreign state, preserve unrelated policy, and require real
  zero-change replay plus read-only post-check. No packages, pulls, PKI/bundle
  changes, daemon reload, unit generation or service actions. Inspection locks
  do not span Ansible mutations; exclude concurrent lifecycle/security/out-of-band
  work. Native host qualification and target-local bootstrap remain separate. See
  `docs/monitoring-etcd-runtime-preparation.md`.

- `monitoring_postgres` is initial source-file staging only, disabled by default.
  Require exact full three-host monitoring selection and a linear all-host
  read-only barrier before either config or Quadlet write. Use dedicated etcd
  identities, actual local IPv4, exact preloaded runtime, empty independent
  mounts, target-local protected PKI/credentials and exact source replay. Reject
  loaded/generated/foreign units, retained processes/containers/data and drift;
  never repair, initialize, pull, reload systemd or start a service. Keep no
  handlers, dependencies, Install section, selectors or lifecycle records.
  Require explicit cohort-equal private database/REST ports, distinct from each
  other, etcd and the public HAProxy `5432` frontend. Server leaves must cover both
  direct node DNS and the cohort-equal shared `monitoring_postgres_dns`; verify
  both hostnames. Client leaves bind controlled DNs without server SANs. Preserve strict
  quorum and TLS settings; native blocker detection is not validation success.
  Resolve the pinned Patroni quorum-validator and daemon peer-hostname limitations
  before any activation path. See `roles/monitoring_postgres/README.md`.

- Monitoring certificate policy selects 2192-day leaves, routine rotation around
  year five and at least 30 days of valid, trusted, unrevoked predecessor hold
  after successful replacement. Require sufficient issuer-chain validity; retain
  existing signer defaults and signed inventory enforcement. Initial staging does
  not implement rotation. See `docs/pki-exchange-setup.md#monitoring-pki-direction`.

- Fresh Alloy installation uses the fixed boundary/client-prepare/client-request/client-stage,
  stopped-stage, initial-prepare/start/status/recover playbooks, one literal host
  at a time. Keep offline signing separate and client issuance predecessor-free.
  `initial_stage` rejects active/enabled/unknown units and retained process owners
  before ordinary convergence; prepare and start remain separate invocations.
  Reuse existing roles, defaults and validators; no variable-selected actions or
  automatic inclusion in `site.yml`/combined monitoring. Renewal preflight is not
  a fresh-install prerequisite. See `docs/alloy-initial-install.md`.

- `pki-client-prepare.yml` is filesystem-only, initial-only and task-only: resolve
  absent defaults without overwriting inventory; require preinstalled Python crypto,
  protected requester key, reviewed trust and existing non-root transfer identity.
  Check is read-only, including fresh state. Reuse existing helper/trust installation
  and fixed exchange parents, then native `request --check` without CSR creation.
  Shared helpers admit absent/exact bytes; reject drift, partial/foreign trust,
  retained request/version/exchange state before installation. Require real
  zero-change preparation replay and post-check before requests; never rerun
  preparation after issuance. Keep request/staging protocols and dependencies
  unchanged, and exclude concurrent PKI/out-of-band changes. Metadata readiness
  is not SSH/SFTP qualification or live monitoring exchange.

- Client PKI request/staging reuses `pki_host_local_certificate` with the fixed
  issue-only `client-stage-v1` adapter and `client-p384-sha384-v1` profile. Preserve
  existing server adapters, signed exchange schema and target-local keys. Stage
  exact protected versions only; never create active/current/terminal state,
  change service configuration or invoke service actions. Unknown retained stages
  fail closed without cleanup; exact published-version/complete-ingress recovery
  must reauthenticate before cleanup and success. Keep native signing interop
  separate from production transfer, live GitLab and activation qualification.

- Monitoring HAProxy content-addressed bundles must match the exact seven-file
  set, PKI SHA-256 inputs and final-path template bytes, root ownership, exact
  groups/modes and single-link regular files before native validation or pointer
  selection. Existing-bundle check mode enforces the same integrity contract.
  Reject drift without repair or pointer changes; retain publication rollback
  behavior. Exclude concurrent out-of-band bundle edits. Full monitoring and CI
  qualification remain separate; see `roles/monitoring_haproxy/README.md`.

- Host-native Alloy Loki TLS settings are optional empty defaults, with paired
  CA/server-name and certificate/key references. Validate typed URL/path inputs
  and protected direct files before lifecycle changes, also in check mode.
  Keep strict TLS and redirects disabled; do not share Mimir client paths. Reject
  symlinks until an authenticated PKI selector handoff is implemented. Metadata
  readiness and synthetic sender tests do not establish certificate lifecycle,
  real Loki/HAProxy acceptance or dev CI qualification. See `roles/grafana_alloy/README.md`.

- Alloy initial start is a separate fixed, initial-only process receipt: exact
  protected signer snapshot, signed request bindings and normalized pre-CSR config
  boundary; direct immutable version paths, no selectors or PKI active records.
  Reuse the pinned tools parser and lifecycle validation. Start only the prepared
  inactive/disabled RPM unit, journal before enable/start, and require signed hold
  plus one day remaining on the leaf and authenticated client chain. Recover only
  to verified disabled/inactive; retain failed
  or uncertain evidence. Exclude ordinary convergence during takeover and all
  out-of-band mutations; after process-owner protection exists, ordinary tasks
  and handlers must fail closed before repository policy or host mutation.
  Initial replay/readiness does not establish renewal, revocation, ingestion or
  post-completion rollback. Task-only boundary/status paths must not invoke role
  dependencies. See `roles/grafana_alloy/README.md#guarded-initial-start`.

- Alloy `renewal_preflight` is read-only, including check mode: one literal host,
  one configured writer, exact installed initial inputs and a completed initial
  receipt with actual active/enabled state. Hold the process and all writer locks;
  reauthenticate both writers, source/record metadata, native config and readiness.
  Report strict predecessor/validity observations without renewing, migrating
  receipts, installing helpers or changing service state. Observed validity is not
  CRL/ingestion evidence or renewal authorization; retain original initial and
  issue-only staging semantics. See `roles/grafana_alloy/README.md#read-only-renewal-preflight`.

## Kubernetes Bastion Boundary

- Rocky 10.2 security desired state is loaded only by `k8s-bastion-fresh.yml` and
  `k8s-bastion-security-maintenance.yml`, into a separate namespace. Require one
  literal dedicated bastion, exact preprepared 10.2 sources, native RPM ordering,
  required/installed-only package selection and persisted matching Podman pins.
  Keep Podman package/lock reuse task-only, without meta dependencies, and its
  security caller downgrade prohibition; ordinary caller semantics remain intact.
  Resolve with the proposed lock before writes, preserving unrelated locks and
  rejecting downgrades/erasures. Bootstrap the shared provider then replan before
  the single Podman-plus-baseline batch; security callers disable weak dependencies.
  Both applies manage ordinary kernel policy, retain fallbacks and select/verify
  a matching fixed normal core/modules boot default. Report selected and running
  kernels separately on every run; maintenance intent includes boot selection.
  No OS migration, reboot, cluster/CLI convergence or receipts. Native 10.2 hooks
  remain separately qualified. See `docs/k8s-bastion-security-baseline.md`.

- `platform-config` owns installing and configuring bastion hosts with Ansible.
- `platform-k8s-bastion` owns runtime commands, libraries, operator tools, and runtime metadata.
- `docs/k8s-bastion.md` is the canonical operator workflow. The existing
  `users`/`ssh` roles provision accounts and keys before bastion access convergence;
  policy grants alone do not create accounts or grant SSH access. Fresh-account
  check mode predicts key installation without guessing a home; existing-account
  checks and real apply retain native key validation and NSS home selection.
- Default bastion runtime source is `vendor/platform-k8s-bastion/runtime`; add `platform-k8s-bastion` as a git submodule when this repo is a git checkout.
- Do not copy runtime scripts from `platform-k8s-bastion` into Ansible roles; install them from the submodule via `k8s_bastion_runtime_src`.
- Real bastion access policies and CA files are private files referenced by vars such as `k8s_bastion_policy_src` and `k8s_bastion_ca_src`; real admin kubeconfigs referenced by `k8s_bastion_admin_kubeconfig_src` belong under `~/.config/platform-infrastructure/config/` or another outside-Git secret store.
- Admit bastion policy before host/user writes. Namespace view/edit roles are
  explicit; require namespace-safe runtime capability and minimal CSR create/get
  maintenance grants without approval/signing/issuer authority.
- Binding pruning requires explicit ownership, UID/RV guards, and observed removal,
  not DELETE acknowledgement. Keep strict source admission, exact membership,
  legacy-overlap refusal, and selected-admin scope guards; never delete unmarked
  historical grants based only on naming. See `docs/k8s-bastion-rbac.md`.
- Native convergence is implemented behind false-by-default switches: issuer plus
  paired controller convergence/cutover; staging remains unsupported. Keep the
  native signer, approver-only profile, stopped legacy CSR owners, reviewed chart
  and image pins, and exact ownership/RBAC guards. Helm renders; Ansible applies
  server-side differences without a Helm release, adoption or cluster-resource pruning.
- Automatic login requires `shared-admin-exclusion-v1`, managed users, systemd
  and initial bootstrap disabled. Set the selected shared-admin group explicitly,
  or empty when shared copying is disabled for personal admins. Preserve daemon
  restart on policy/Python/unit changes and zero-change replay.
- Separate API/client CA inputs require `client-ca-v1` and policy
  `cluster.clientCaFile` matching the installed client CA path. Only omission
  selects the API CA for client verification.
- Automatic bootstrap with issuer convergence uses the host-owned TokenRequest
  helper (one-hour tokens), 15-minute timer and exact `bastion-bootstrap-client`
  Role (`services/proxy` get/create for `bastion-token-issuer:http` only). Keep
  atomic root-only `/run/bastion-issuer/issuer.kubeconfig` publication, soft daemon
  startup ordering, failed-refresh preservation and genuine zero-change Ansible
  replay. Select a compatible `issuer-credential-v1` runtime; never copy admin
  auth into the lease. Admin credential expiry requires operator replacement
  through the existing Ansible source. See `docs/k8s-bastion.md#issuer-proxy-credential`.

## GitLab Runner Pull Policy

- `gitlab_runner_docker_pull_policy` accepts exactly the strings `always` and
  `if-not-present`; preserve the `always` default and registered-config drift
  failure. The temporary override is for dedicated trusted runners with exact
  digest images preloaded into the rootful Podman store; missing images still
  pull. Existing runners use a reviewed in-place policy edit preserving the token,
  without force registration when the full contract matches. No automatic
  migration or re-registration; self-bootstrap remains `always`-only. See
  [Temporary Offline Preload](roles/gitlab_runner/README.md#temporary-offline-preload).

- `gitlab_runner_docker_extra_hosts` is inventory-owned and compared as an exact
  ordered list. Existing Runners may use the documented paused/drained in-place
  alias-only edit with a root-only backup, preserved token/registration and full
  remaining-contract agreement. Keep force registration false and automatic drift
  failure; qualify newly created job containers and strict TLS separately. See
  [Static Host Updates](roles/gitlab_runner/README.md#update-existing-static-host-mappings).

## RKE2 Runner Boundary

- Keep Kyverno controller installation separate from ordinary RKE2 convergence
  and policy deployment. Before editing its role or launcher, read and preserve
  the [controller and CI contracts](roles/rke2_kyverno/README.md).

- RKE2 smoke reads each inventory node's declared `rke2_extra_config.node-label`
  entries and requires matching live labels, allowing unrelated labels. Keep this
  check read-only and active in check mode; do not repair labels or restart nodes.

- `rke2-network-smoke` is a separate manual GitLab writer. Validate the cohort,
  run only on the canonical bootstrap server, and create a fresh dedicated
  namespace. Require healthy controls, actual two-worker placement, fresh Pod
  addresses, UID-bound deletion and verified absence. A connect timeout on a
  literal address is the only admissible denial. Keep the Calico preflight
  read-only. See [Workload Network Smoke](docs/rke2-operations.md#workload-network-smoke).

- `rke2-worker-diagnostic-tools-plan/apply` are isolated GitLab routes for all
  Rocky agents. Require worker-only SSH maps, coherent inventory intent, exact
  reviewed sources before and after plugin configuration and sack loading, and
  all-worker previews before any transaction. Only `tcpdump` and `traceroute`
  are selectable. Preserve preexisting tools, baseline packages and dependencies.
  Remove only exact receipt-bound installations; retain pending or drifted state
  for review. Require per-worker final assertions, real zero-change replay and
  post-check. Check protected command status before decoding results; allowlist
  failure stages and validate the bounded package plan before disclosure or use.
  Default to configured sources, including internal snapshots. Only a cohort-equal
  boolean `rke2_worker_diagnostic_use_rocky_vault: true` selects the fixed 10.2
  x86_64 archive in memory after validating the stock Rocky mirrorlists and
  before metadata loading. Keep releasever, repo files and trust settings intact.
  Never substitute repositories on failure. No service actions or ordinary
  convergence inclusion. See
  [Worker Diagnostic Tools](docs/rke2-operations.md#worker-diagnostic-tools).

- Shared `rke2.yml` checks run server then worker plays with within-play host
  parallelism bounded by Ansible forks; keep linear strategy and fatal errors.
  Apply keeps control-plane nodes serial and workers at inventory-owned
  `rke2_worker_batch_size`, strict integer `1` (default) or `2`, cohort-equal and
  admitted task-only before dependencies. Pairs require enabled/started worker
  intent and all-member readiness before advancement. Shared bootstrap/direct/site
  invocations inherit scheduling; earlier site plays remain outside the barrier.
  No drain/PDB orchestration or rollback; Node Ready is not workload recovery.
  Check mode retains repository-policy temporary helper staging, not literal
  filesystem-read-only behavior. Keep add-on ordering and summary gates; offline
  overlap tests do not qualify live speedup or paired-worker availability. See
  [Execution Batches](docs/rke2-operations.md#execution-batches).

- Ordinary RKE2 bootstrap/convergence reporting reuses the protected summary
  callback and handoff. Keep timings observational, fixed server/worker labels,
  incomplete/not-run reporting and all existing recap/zero-change gates. CI owns
  compact stdout and restricted report publication; never persist raw task
  results, diffs or credentials in summaries. See [Progress and Timings](docs/rke2-operations.md#rke2-progress-and-timings).

- Deployment Runner smoke batches the complete authorization matrix in one
  target-side invocation but keeps native `kubectl auth can-i` probes sequential,
  with exact identities/groups, namespace/subresource, API timeout and existing
  rc/stdout acceptance. Validate all probes before I/O, bound/reap each child,
  reject incomplete execution and suppress native output in errors. No installed
  helper, persistent results, reduced coverage or concurrency/batch-size change.
  SSH reuse/custody belongs to `platform-ci`; keep phase evidence and zero-change
  gates. See [Authorization Verification](roles/rke2_gitlab_deployment_runners/README.md#batched-authorization-verification).

- Ordinary RKE2 convergence has a task-only, read-only all-server CNI guard,
  active in check mode and before base-role dependencies in `rke2.yml`.
  Preserve the Calico default, namespaced defaults and inventory precedence.
  Require coherent desired selectors and protected standard native configuration;
  reject installed selector changes, partial state, ambiguous YAML/fragments and
  service/path overrides. Keep raw token-bearing inputs inside the protected
  action and expose only sanitized observations. Role-only guards run after meta
  dependencies; earlier `site.yml` plays are outside this barrier. Configuration
  agreement is not live dataplane or migration qualification. Exclude concurrent
  out-of-band changes; do not add a migration bypass or alter ingress journals.
  See [CNI Guard](docs/rke2-operations.md#cni-convergence-guard).

- [Installed Cilium](docs/rke2-cilium-migration.md#installed-profile-guard):
  plain `cilium` requires the canonical role file, protected bootstrap handoff
  and fresh six-member agreement before and after base convergence and in smoke.
  Keep ordinary checks read-only. Requalify the embedded chart, native render,
  images and active settings together when changing the supported release.

- `rke2-cilium-migration-preflight.yml` is task-only and read-only in normal/check
  mode, over the complete literal RKE2 cohort. Keep the Calico predecessor,
  native none ingress, pinned Rocky/RKE2/Calico profile, all-node evidence and
  all-server API/quorum agreement. Reuse existing CNI/ingress guards and protected
  native readers without changing the three journal-bound ingress helpers.
  Authenticate embedded Calico chart bytes and observed ownership; never treat
  failed/missing/paginated APIs as empty or equate Calico IPAM with node PodCIDRs.
  Calico install Jobs require one exact HelmChart UID-bound owner reference with
  native boolean `controller: false` and `blockOwnerDeletion: false`; reject
  missing, extra or malformed references without changing workload-owner checks.
  On the pinned BGP-disabled, VXLAN-Always profile, admit one cluster-scoped
  BGP `default` only with the exact two-field spec, matching served v1 CRD
  defaults and no BGP peers or filters. All other present configurations,
  including empty/omitted specs, retain their blocker. Preserve actual counts,
  separate review blockers and cohort agreement; never disclose raw names,
  unknown keys or values.
  Keep raw configuration/policy/workload inputs protected and report only bounded
  summaries/reason codes. Inspect the pinned Calico `/etc/cni/net.d` layout without
  fallback discovery; allowlist collector failure stages/reasons at both transport
  ends, including module-load failures. Historical complete ingress records are observations,
  not replay authorization against new configuration. `observed` is not readiness
  to migrate; `migration_authorized` remains false. Keep teardown, sandbox,
  outage/recovery, Helm-release freshness and live Cilium qualification separate.
  No installs, mutations, lifecycle records, selectors or automatic role inclusion.
  Its fixed GitLab launcher snapshots transport-only JSON before inventory,
  validates the full SSH destination/port key map, then gates connectivity and
  the literal cluster check-mode play on per-host zero-change evidence. Require
  a successful final assessment assertion from every host, not just a recap.
  See [Cilium Preparation](docs/rke2-cilium-migration.md).

- `rke2-calico-policy-check` is a separate GitLab read-only observation. Use
  the reviewed Runner and bastion templates, chart/values-bound private specs,
  the full cohort and four typed GETs on the canonical server. Preserve exact
  policy identities/specs, ordered issuer candidates, Pod/Node/IPAM agreement
  and fail-closed unknowns. Expose only counts/classes and require the final
  assertion on every host. See [Calico Policy Check](docs/rke2-cilium-migration.md#calico-policy-check).

- `rke2-cilium-migration-status` is a separate read-only observation of exactly
  three pinned servers and three agents with coherent Calico or Cilium intent.
  Preserve strict SSH custody, no up-front ping, independent per-node service,
  selector/CNI-file and direct strict-TLS local server API reads. Report partial
  evidence before the all-host zero-change/final assertion gate. SSH failure
  leaves power state unknown; selectors and filenames do not verify the pinned
  HelmChartConfig or live Cilium. No artifact input, raw diagnostics or migration
  acceptance/authorization. See [Migration Status](docs/rke2-cilium-migration-status.md).

- The four CI-only `rke2-calico-mtu-canary-plan/apply/rollback-plan/rollback`
  routes admit the complete coherent Calico cohort and exactly one canonical
  server. Require cohort-equal selection/artifact paths, task-only linear guards,
  selected-server-only target I/O, transport snapshots before inventory, strict
  API TLS and complete phase evidence. Bind clean source/private/image/project/
  pipeline identity, 1800-second plans and the original transaction UUID; recheck
  sources, payload, artifacts and expiry after final reads before mutation, and
  compiled evidence in the first native guard. Keep the exact regular-file MTU
  mapping/type change, native generation/metadata gates, protected receipts,
  bounded reconciliation and real zero-change replay/post-check. Rollback requires
  successful same-pipeline apply completion; every failed/uncertain apply needs
  separate quiescence/recovery review. No retry, automatic cleanup, receipt
  adoption, selector change or ordinary inclusion. Preserve frozen ingress bytes.
  Native store/reload effects are broader than one mapping; recreation, real CNI
  access and live GitLab remain unqualified. See [MTU Canary](docs/rke2-calico-mtu-canary.md).

- `rke2_audit_enabled` is a strict false-by-default boolean for server-only
  Metadata auditing. Stage the fixed root-owned `0600` policy before selecting
  it, protect the native log directory and reuse ordinary serial convergence.
  Reject conflicting audit overrides and unsafe destinations. Keep native rotation
  defaults, check-mode non-mutation and restart notification on policy changes.
  File replay/flag checks do not prove event delivery or retention; verify each
  server after rollout. See [API Audit Logging](docs/rke2-operations.md#api-audit-logging).

- Kube-bench uses separate fixed `rke2-kube-bench-prepare-plan/prepare/assess`
  routes over the complete disjoint RKE2 cohort. Keep target-native pinned
  binary/configuration, all-host pre-write checks, read-only preparation check,
  real zero-change second prepare and post-check. Assessment never prepares or
  repairs; require private fresh per-node reports and complete phase/control
  coverage. Findings are report-only; execution/coverage errors fail. Pair pinned
  kube-bench 0.16.0 with Rancher security-scan 0.10.2 `rke2-cis-2.0`; authenticate
  both archives and upstream/installed bytes. Keep the exact `1.2.11` no-match
  adapter, genuine command-error rejection and separate immutable bundle beside
  retained CIS 1.9 state. Require native `cis-2.0` results and exact 131-control
  coverage. Explicitly skip all eleven API audits (`5.1.1`–`5.1.6`, `5.2.2`–`5.2.6`)
  as not assessed; do not acquire API credentials or add a Kubernetes workload.
  Record benchmark provenance and preserve effective-kubelet/CNI/manual review
  limitations, including seccomp-default truth. Exclude concurrent lifecycle/out-of-band changes. See
  [Kube-Bench](docs/rke2-kube-bench.md).

- `platform_ingress_controller` accepts exactly `traefik`, `kong`, `none`, with
  the existing Traefik default. None has task-only all-server pre-role guards and
  active absence smoke; ordinary convergence never removes retained ingress.
  Four CI-only `rke2-ingress-none-plan/apply/status/recover` routes use full
  coherent scope, transport JSON snapshots, complete phase evidence and native
  manual actions. Keep artifact-free plans and fresh action preflight, protected
  fixed migration journals, exact v1.35.5+rke2r2 chart ownership and empty consumer
  scope, all-server staging before serial restarts, actual quorum and independent
  uninstall verification. Admit exact native rewritten process titles only with
  fixed systemd launch arguments and matching running/installed executable identity.
  Embedded charts require canonical bounded base64 and exact released-runtime
  archive digests; never infer archive identity from its chart version alone.
  Reconstruct omitted native list-item GVK only from an endpoint-matched typed
  envelope; reject conflicting identities and incomplete pagination.
  HCC comparison admits only the pinned `failurePolicy: reinstall` API default;
  retain complete remaining-spec validation and bind the original live object.
  Stored-manifest comparison excludes top-level status and only the known omitted
  DaemonSet zero defaults; never broadly ignore spec drift or change baseline hashes.
  Controller detection excludes only the exact global-ingress-default argument
  of native Helm installers; preserve object hashes and controller parent-UID checks.
  Fresh plan/apply adds a read-only startup guard before journals: exact pinned
  IPv4-default globals/config or canonical per-chart opt-out, strict source/live
  agreement, direct single-chart documents and export-stable metadata. Reject
  unknowns without normalization or repair. Keep the three journal-bound helpers
  byte-identical; retained recovery/status/replay preserve original semantics.
  Preserve Gateway definitions according to the stored
  Helm manifest; no generic uninstall/finalizer stripping or automatic rollback.
  Recovery is forward-only; partial journal establishment requires review. Status
  success is observation, not completion. Keep source/helper bindings and real
  zero-change completion checks; private CI and live qualification are separate.
  See [Ingress None](docs/rke2-ingress-none.md).

- `rke2-ingress-none-prepare-plan/apply` are separate fresh-only CI routes over
  the full cohort, with an all-host read-only barrier and absent migration journals.
  Add only missing nonempty native globals in bootstrap-owned `kube-vip.yaml`
  and declared `rke2-gitlab-{apps,platform}.yaml`; reject conflicts, custom paths,
  unknown affected charts and source/live drift. Preserve ingress, application
  values, UIDs, workload specs, file metadata and the three frozen helpers. Keep
  check read-only, fixed-source guarded publication, native Addon/checksum and
  current Job/Pod execution evidence (including actual Klipper apply, not its
  successful revision-mismatch no-op), strict API VIP TLS, full-cohort health,
  a real zero-change second apply and a zero-change post-check. No source/API
  repair, restarts, new target journals, automatic rollback or migration chaining.
  Require the exact RKE2-generated `NO_PROXY` for the pinned network defaults;
  reject other proxy inputs and keep Job/Pod environments equal.
  Retain partial writes for review; use the shared CI writer lock and exclude
  concurrent lifecycle/out-of-band work. Offline proof is not live qualification.
  See [Chart Preparation](docs/rke2-ingress-none.md#separate-chart-preparation).

- `rke2_gitlab_deployment_runners` is a separate, empty-by-default acceptance-only
  pair (`apps`/`platform`); preserve the legacy token-free Runner unchanged.
  External Ansible owns all four executor namespaces, SAs, RBAC, NetworkPolicies
  and native job Pod admission. Require full disjoint server/agent scope,
  all-server source guards and exact live ownership before either profile writes.
  Job tokens are projected; namespace/SA overrides and arbitrary images/services
  remain forbidden. Native `Fail`/`Deny` admission closes Runner internal-image
  exemptions and is qualified by policy-specific server dry runs before publish.
  Manager authority effectively includes its own job identity; never infer
  containment from direct manager RBAC alone. Apps has only the fixed ConfigMap
  exercise; platform has namespace/CRD CREATE and exact-name remaining canary
  rights. CREATE is not name-bound. Empty declarations do not revoke or uninstall.
  Runner-only CI plan/manual-apply routes reuse the role and smoke without base
  RKE2/kube-vip/legacy Runner convergence. Snapshot transport-only inputs, retain
  complete phase evidence and require a fresh check, smoke and zero-change post-check.
  Keep check-mode and standalone smoke non-persisting, with role defaults resolved
  in a separate namespace. Use the fixed `rke2-deployment-runners-smoke` route and
  complete per-server phase evidence; post-check must report zero changes. See
  [Deployment Runners](roles/rke2_gitlab_deployment_runners/README.md).

- Private Apps policy permits named Secret reads in `default`; the explicit
  `apps_default_secret_create` opt-in additionally accepts only a separate
  Secret CREATE rule. Keep the default false, reject mutation/listing there,
  and document that CREATE cannot be restricted to particular Secret names.

- Deployment Runner live HelmChart smoke normalizes only helm-controller `0.17.1`
  defaults (`driver: secret`, `failurePolicy: reinstall`, omitted boolean
  `createNamespace: false`). Keep strict types, complete remaining-spec comparison,
  the separate repository-CA digest check and unchanged static-source comparison.

- `rke2_gitlab_deployment_runner_pull_policy` accepts exactly `always` and
  `if-not-present`, default `always`. Render both executor policy and its
  singleton allowlist; manager Pods remain `Always`. Manual preload requires
  exact digest-reference CRI lookup in RKE2 containerd on every eligible worker,
  plus helper availability. Missing images still pull. Keep CI `expected-image`
  aligned with private `job_image`; switching to Zot uses its verified destination
  digest and restores `always`. No automatic import, push or CI policy override.

- `rke2_gitlab_deployment_runner_dns_ndots` is optional: empty string by default,
  otherwise a strict integer `0`–`15`. Render a string-valued job-Pod DNS option
  for both profiles, including helpers; preserve default omission, ClusterFirst,
  manager DNS, image pins and NetworkPolicies. Reject invalid values before I/O;
  smoke must retain exact configuration drift checks. Lookup order is not proof
  of DNS connectivity or helper checkout; qualify fresh jobs after rollout.

- `rke2_gitlab_deployment_runner_apps_additional_job_images` and
  `rke2_gitlab_deployment_runner_platform_additional_job_images` default to `[]`.
  Permit exact additional build-image digests only on the selected profile; keep
  the shared default image. Validate list types, per-profile unique references
  and exclusion of the default before I/O. Explicit overlap between profiles is
  valid. Keep Runner allowlists, native admission, retained-Pod inspection and
  smoke aligned; probe own-profile acceptance, unselected-profile rejection,
  shared-image acceptance and unlisted-image rejection. Preserve helper/init/service
  restrictions and job permissions. Image availability and job execution need
  separate qualification.

- Standalone kube-vip and Runner smoke must resolve optional role defaults in
  a separate namespace, with explicit inventory values taking precedence.
  Do not invoke role convergence or load defaults over inventory to obtain them.
  Test the complete standalone smoke paths with role-default inputs omitted.

- `rke2_coredns_static_hosts` is an optional private IPv4/FQDN list, public default
  empty. `rke2_coredns_forward_enabled` is a strict cohort-equal boolean, default
  true; false omits upstream forwarding and requests management even without
  static records. Preserve the qualified RKE2 `v1.35.5+rke2r2` / CoreDNS chart
  `1.45.212` server/plugin contract and Rancher's cluster-domain prepend. Guard ownership
  and fixed source paths on all servers before base-role mutation; only the
  bootstrap server publishes. Empty unmanaged configuration preserves foreign
  customization; owned empty configuration resets values without deleting the
  resource. Wait for desired HCC/Corefile/pod specification and rollout after all
  base nodes, before add-ons. Smoke is task-only and must not invoke role
  dependencies. Node aliases, pod DNS and Helm-job CA trust remain separate;
  qualify real application lookups and strict TLS. See
  [Static DNS for Pods](docs/rke2-operations.md#static-dns-for-pods).
- Optional `rke2_kube_vip_chart_repo_ca_*` and
  `rke2_gitlab_runner_chart_repo_ca_*` source/SHA pairs supply exact reviewed bytes
  via HelmChart `spec.repoCA`. Preserve paired validation, bounded regular-file
  reads, the decoded-content digest check, empty defaults and strict TLS. Do not
  infer these trust selections from Runner `certsSecretName` or node trust.

- `rke2_rpm_repo_gpgcheck` is a strict boolean, default `true`. An explicit private
  inventory exception changes only metadata-signature checking on the common and
  version RKE2 RPM repositories. Keep package `gpgcheck: true`, HTTPS, key
  checksum/fingerprint and exact package checks. Validate types in the shared
  source validator before bootstrap mutation; never skip source preflight or
  infer an exception from a proxy URL. See [RPM Repository Trust](docs/rke2-operations.md#rpm-repository-trust).

- `rke2-host-aliases-plan/apply` select the complete coherent RKE2 cluster, with
  exactly one server/agent role per host, independently of storage or installed
  RKE2. Validate and snapshot transport-only controller JSON before inventory.
  Keep `common/tasks/host_aliases.yml` shared with ordinary common convergence;
  the fixed preparation play uses only that entry point after read-only all-host
  guards under linear execution. Reject invalid aliases, unsafe `/etc/hosts`,
  malformed markers, and conflicting unmanaged entries before any alias write.
  Preserve the existing cloud-init selector and guards. Plan permits predicted
  changes; apply requires fresh check, alias-only apply, zero-change post-check,
  and read-only node NSS verification of every alias. Resolution runs only after
  apply, never in check mode. Require complete successful per-host phase evidence;
  no selectors, path flags, retries, rollback, or bootstrap alias repair. Private
  CI owns native manual approval and revision bindings. See
  [RKE2 Host Aliases](docs/rke2-host-aliases.md).

- Both bootstrap routes must run the shared all-node pristine/source preflight
  before host mutation. Keep RPM key HTTPS 200 plus mandatory in-memory SHA-256
  validation and unique explicit registry v2 probes node-side, strict-TLS,
  read-only, and active in check mode. Require preinstalled node trust; never
  install a controller CA during preflight. Registry API success is not image
  pull, token-exchange, RPM dependency, or Helm qualification. See
  [Bootstrap Source Preflight](docs/rke2-operations.md#bootstrap-source-preflight).

- `storage-check` is check-only and accepts one literal RKE2 storage host through
  `--node`; it never accepts arbitrary playbooks or apply flags. Predicted
  changes are plan output, not a failure. CI may repeat this route sequentially
  across its reviewed scope and must retain failure status for any failed node.
- `openbao-storage-check`/`openbao-storage-apply` are separate initial-preparation routes.
  Require exactly three `openbao_storage` hosts, all storage-managed and disjoint
  from Rocky/runtime/OpenBao-service/RKE2 groups, before selecting one literal
  `--node`. Validate and snapshot transport-only controller JSON before inventory;
  gate every phase on complete evidence. Apply requires mounted intent throughout
  the three-host scope before ping, then reuses the existing fresh check, apply,
  real zero-change second apply and read-only mounted verification sequence.
  The launcher selects the fixed OpenBao verification scope explicitly; the shared
  verifier keeps its RKE2 default and rejects an invalid full preparation cohort.
  Cover the shipped verifier and its real includes in regression tests, not only
  a substituted successful playbook.
  No all/list targets, retries, rollback or service enrollment. Preserve RKE2-only
  storage routes and inventory-owned layouts; see `docs/storage-check.md`.
- `storage-apply` uses the same exact-node scope and fixed storage role: inventory,
  ping, fresh `--check --diff`, apply, second real apply, and read-only mounted-state
  verification. Gate each next command on complete successful evidence; the second
  apply must report zero changes and no failed/unreachable/ignored/rescued tasks.
  No lists/all, arbitrary arguments, automatic retries, or initialization override.
  Apply alone accepts only the documented transport-only controller JSON schema;
  validate and snapshot it before inventory execution. Reject effective non-mounted
  inventory volume states before ping. Keep the schema aligned with the generated
  `platform-ci/templates/storage-apply.yml` map and transport fields.
  Private CI owns per-node check/manual-apply pairs and native UI confirmation;
  this is not API-proof approval. Interruptions are not rollback. Keep layouts and
  excluded service paths in reviewed private inventory, not public launcher logic.
  See [Storage Apply](docs/storage-check.md#storage-apply).

- In-cluster Runner Helm repository overrides belong in private inventory via
  `rke2_gitlab_runner_chart_repo`. Preserve the public upstream default, indexed
  chart/version convention, and reviewed image pins. Keep rendering and smoke
  aligned; a repository override does not establish Helm-job CA trust.
- Keep `rke2_gitlab_runner_clone_url` optional and empty by default. A private
  HTTPS clone origin affects Runner checkout only, not the operational source
  fetch or TLS verification; preserve those independent access checks.

## OpenBao Activation Boundary

- `test-openbao-image` is an opt-in disposable proof, not an activation route.
  Require exact preloaded images, synthetic keys, loopback-only publication and
  private container tmpfs Raft storage. Bound container/runtime calls and clean up
  only owned CIDs; retain failed cleanup evidence. Keep normal exit success separate
  from hard-cap nonzero exit, without assuming a portable timeout code. No real
  service/data mutation or implicit pull/build. It does not qualify target Podman,
  actual SSH loss, production SELinux access or helper/custody migration.

- Thirteen CI-only initial deployment routes include ten per-node PKI routes:
  `openbao-pki-prepare-plan`,
  `openbao-pki-prepare`, `openbao-pki-request-plan`,
  `openbao-pki-request`, `openbao-pki-install-plan`, `openbao-pki-install`,
  `openbao-pki-test-plan`, `openbao-pki-test`, `openbao-pki-activate-plan`,
  `openbao-pki-activate`, plus
  full-cohort `openbao-bootstrap-start`, `openbao-bootstrap-complete-plan`,
  `openbao-bootstrap-complete`. Validate/snapshot transport JSON before inventory,
  guard the whole canonical disjoint Rocky cohort (including storage-only exclusion),
  and require complete selected-host evidence at every phase. PKI is filesystem
  ISSUE-only. Fresh flow is prepare/request/offline signing-transfer/install/test/bootstrap;
  retain combined activation for existing consumers, with no dev migration.
  The initial request wrapper repeats source/target preflight before the existing
  request play. Use task-only PKI validators, exact packages, preprovisioned trust
  and stopped/masked custody; preserve existing activation replay/recovery and
  stop/remask semantics. Start uses the existing double-preflight/rollback play
  with no check/plan; completion uses its real zero-change check then normal apply.
  Bind fixed service CA, four public trust sources (PKI only), and environment status
  token (completion only), separate from source Git CA. Preserve the 3600 request TTL
  default and typed integer inventory override, without CLI/JSON TTL selectors.
  Keep offline signing/transfer and attended initialization/unseal outside CI;
  reuse the private writer lock plus procedural ceremony/lifecycle exclusion.
  Preserve existing helper protocols, writer exclusion and activation SSH-source
  guards; native private CI bindings still require review. See
  [Initial Deployment](docs/openbao-initial-deployment.md).

- Initial PKI preparation admits only exact staged lifecycle plus absent
  request/trust helpers and state root, or exact all-helper/installed-trust state.
  Repeat all source/target checks in the action before helper copies; reuse
  task-only validators, filesystem preflight and dormant custody. Fresh plan is
  gated by descriptor-pinned native policy/signer source validation before any
  helper copy; all shipped helpers need protected bounded source metadata before
  checksum or code loading. Keep the three old helper bytes unchanged. Also install
  independently pinned `/usr/local/libexec/platform-openbao-certificate` (`0755`)
  and sibling `platform_pki_certificate.py` (`0644`), plus the reviewed service CA.
  The new package must be both absent or both exact; reject partial/source/target
  drift before copies. Existing `/etc/openbao/tls/ca.crt` must already be exact.
  Executable source modes admit `0700`/`0755`, module sources `0600`/`0644`.
  The module intentionally duplicates extracted old certificate core during
  transition; no generator/runtime loading of the old monolith or claim of a
  completed global shared-core refactor.
  Planning is observational and never calls `trust.yml`; exact trust authentication and
  installation use its owning role context without dependencies. Require normal
  prepare, a real zero-change second prepare, then full request preflight.
  Reject partial/retained/drifted state before copies: reviewed recovery is
  separate, preserving underlying trust-helper semantics. Require inactive/masked
  staging, pristine Raft, absent leaf/pending/version/bootstrap state and local
  transfer UID/traversal readiness; actual SSH transfer remains separately
  qualified. No account/access provisioning, exchange-parent creation, CSR,
  leaf or service action; do not weaken request gates.

- File-only install requires current inventory and exact current CA-chain bytes,
  rejects request expiry before first publication, and reauthenticates installed
  replay. Status is read-only with no installed-state registry. Require normal
  install, a real zero-change second install, then an installed/absent-ingress
  zero-change post-check; keep listener dormant, service masked and Raft pristine.
  Test has a read-only plan, one action and readiness-only zero-change post-check.
  Ansible owns the preloaded-image loopback/tmpfs proof with `--image-volume=ignore`,
  `--systemd=false`, `--restart=no`, `--timeout=180`, UID `100`:GID `1000` and
  target-local key copies; never start/unmask the real unit or copy keys to the
  controller. Require strict peer-leaf TLS, native typed health `501`, clean exit
  and verified owned-CID/workspace cleanup before atomic listener selection and
  root-owned `0600` readiness publication last. Retain unknown/failed cleanup.
  Exact receipt replay is zero-change without retesting; exact selected listener
  without receipt reruns proof; unknown listener or malformed/stale receipt fails.
  Custody chooses the new path by receipt presence with no malformed fallback;
  absent-receipt existing consumers stay unchanged. Bootstrap retains pristine
  full-scope gates. Test readiness is distinct from certificate chain and active
  state. Immutable helper/task-source pins bind the receipt: future helper updates,
  renewal and active migration are not qualified or ordinary update routes.
  Target Podman 5.4, actual SELinux, transfer UID/SSH, live GitLab and service
  activation remain separate qualification.

- `openbao_bootstrap_status_via_ssh` is a strict, false-by-default completion-only
  opt-in. The fixed status entry requires all three approved pending signatures,
  canonical SSH hosts and reauthenticated installed CAs; use strict node-local
  TLS and the unchanged health/Raft/audit validators before and after persistence.
  Read the controller token only after all health passes, deliver it transiently
  only to the active node with native SSH/sudo pipelining, reject remote-file
  retention and clear non-cacheable sensitive facts on exit. No target token file,
  helper, tunnel or receipt-bound PKI change. Preserve ordinary controller status
  and legacy recovery semantics; edge and Kubernetes-client qualification remain
  separate. See `roles/openbao_status/README.md#ssh-local-bootstrap-completion`.

- Initial OpenBao CI SSH keys follow the destination address/port, not the original
  play host. Accept only the exact paired target-map expression and validated
  hostname/target maps in transport JSON; preserve legacy hostname-only callers.
  Test delegated identity through the SSH plugin with real extra-var precedence.

- Active OpenBao status has a separate false-by-default `openbao_active_status_via_ssh`
  entry, requiring all three validated active observations and matching CA/cluster
  identity before token access. Preserve the completion-only pending guard and
  ordinary controller entry. Edge activation/smoke delegates token-free strict TLS
  to one private `openbao_edge_probe_host` RKE2 worker outside the activation limit;
  its pre-existing protected CA must match the current controller/inventory pin.
  Bind worker identity, local source, CA metadata and tools into plan evidence and
  repeat read-only prerequisites before mutation. Keep management SSH CIDRs separate
  from the API client ACL; never install probe prerequisites during planning.
  The seven status/edge/smoke routes snapshot transport-only JSON before inventory
  and validate exact three-host plus optional-worker destination/key maps. Rolling
  maintenance remains controller-dependent; failover rejects this SSH probe mode.
  No Pod-path or live activation qualification follows from offline tests. See
  `roles/openbao_status/README.md` and `roles/openbao_haproxy/README.md`.

- `openbao_edge_vip_only` is a strict false-by-default, cohort-equal opt-in
  requiring SSH active status. Qualify each HAProxy locally on fixed loopback
  port 8200 with service-hostname TLS, pinned public CA, non-root native SSH and
  verified unit/listener ownership. Bind local observations into both edge plans;
  preserve all-host HAProxy rollback and Keepalived-only rollback. Keepalived and
  VIP smoke still require external worker VIP/DNS checks. Shared pre-VIP smoke
  means local frontend readiness in this mode, not external endpoint acceptance.
  Failover/rolling migration remains separate.
- `openbao-haproxy-local-prepare-plan` / `openbao-haproxy-local-prepare` are
  tokenless CI-only stopped-artifact preparation. Require active OpenBao custody,
  a complete disjoint Rocky cohort, stopped/disabled edge and firewalld state,
  false readiness, absent VIP/active guards and exact protected predecessor or
  completed-successor artifacts across all hosts. Add only literal loopback
  client ACL/rule, validate the configuration natively and publish the existing
  manifest last. All-host guards precede writes; require a real zero-change second
  apply and post-check. Retain partial/mixed/foreign state for reviewed recovery;
  no generic repair, PKI/service/SELinux changes or automatic rollback. Exclude
  concurrent lifecycle and out-of-band mutations. See
  `roles/openbao_haproxy/README.md#stopped-haproxy-local-preparation`.

- `openbao-probe-ca-plan/apply` are separate CI-only worker preparation routes.
  Derive one literal disjoint RKE2 worker from the complete OpenBao declarations;
  snapshot transport JSON before inventory and gate every worker-only phase on
  complete evidence. Reuse `platform_pki_reviewed_ca` for the fixed root-owned
  `0644` `/etc/platform-config/openbao-validation-ca.crt` and protected controller
  source/SHA; reject unsafe or conflicting existing state before writes. Apply
  requires fresh check, install, shared read-only worker verification and a
  zero-change post-check. No status token, global trust update, packages or service
  actions. Keep edge planning/activation/smoke read-only with respect to probe
  preparation; exclude concurrent operations and out-of-band path changes. See
  `roles/openbao_haproxy/README.md#worker-ca-preparation`.

- The four CI-only `openbao-host-plan/apply` and `openbao-stage-plan/apply`
  routes select the exact canonical three-host Rocky cohort, disjoint from
  `openbao_storage` and other service groups; `container_hosts` membership is not
  required. The reviewed private group handoff removes storage-only membership
  while retaining approved layouts and allowed `storage_volume_hosts` membership. Snapshot
  transport-only JSON before inventory and gate every phase on complete
  per-host evidence. Require explicit inactive inventory intent, orchestration
  readiness, existing mounts, pristine data and no retained lifecycle/edge state.
  Host preparation reuses bootstrap/base OS with root LVM disabled and no common
  directory mutations, then Podman and the narrow check-safe helper preparation
  entry point. Preserve ordinary PKI check-mode helper requirements. Stage reuses
  `openbao.yml`, requires the exact installed helper, and binds the fixed
  `$PLATFORM_INFRASTRUCTURE_CONFIG_DIR/openbao/validation-ca.pem` public input to
  private `openbao_tls_ca_src`/`openbao_tls_ca_sha256`. Keep Git source trust
  separate. No storage convergence, tokens, requests, initialization or activation;
  post-checks require zero changes. See [OpenBao Preparation](docs/openbao-preparation.md).

- `openbao-haproxy-failover-plan`/`openbao-haproxy-failover` require an exact
  owner-bound private plan; `openbao-haproxy-failover-recover` discovers retained
  target records without an artifact. Require complete three-host baseline and
  final smoke, active desired services, protected manual CI or exact TTY approval,
  and fresh 1800-second authorization before one HAProxy-only stop. Preserve boot
  enablement. The shared edge mutex/active namespace excludes activation; permanent
  consumption and durable stop intent prevent repeat faults. Recovery may ignore
  expiration/pipeline only, preserving source/private/project/image/lane identity.
  Failed proof remains failed after restoration; reports separate test, recovery,
  smoke and nullable proof/transaction timing. Retain unknown/partial records;
  never automatically unlock or delete consumption. CI allows two hours for
  test/recovery with the failover-only bounded timing envelope. Other lifecycle
  work must be excluded procedurally. See [OpenBao Failover](docs/openbao-failover.md).
  Initial plan rejection exposes only allowlisted reason codes and reports
  not-run/not-required outcomes before any claim or stop; keep plan evidence private.

- DNS infrastructure is optional; preserve `openbao_service_dns` and required
  certificate DNS SAN identity. Use existing private controller
  `container.hostaliases` (or `PLATFORM_CONFIG_CONTAINER_HOST_ALIASES_FILE`
  exported before wrapper launch), `gitlab_runner_docker_extra_hosts` for Docker
  jobs/helpers/services, and separate managed-host `platform_host_aliases`.
  Keep public alias defaults empty; no new flags or lookup/TLS bypasses.
  See [OpenBao Without DNS](docs/private-workflow.md#openbao-without-dns).
- Standalone dev OpenBao acceptance has no monitoring-stack or observer
  dependency; production monitoring remains required. Allow acceptance traffic
  only until named administrator access, local audit rotation, and recovery gates
  pass and normal onboarding is separately authorized. Do not equate offline
  tests or merged orchestration with live qualification.
- Distinguish the scoped standalone dev endpoint release from broader operational
  onboarding. Its closeout requires successful activation, active-state handoff,
  VIP smoke, one separately approved HAProxy-owner stop/failover/restore check,
  and basic named-administrator handoff. Backup/restore, NAS, the wider fault
  campaign, and monitoring are separate work, not endpoint-release gates. Closing
  that scope does not waive ordinary-onboarding rules or claim production/DR
  readiness. Independent RKE2 and OpenBao qualification does not establish
  Kubernetes authentication or workload secret-consumption integration.
- `playbooks/openbao.yml` is pristine inactive staging only and is forbidden for
  active or initialized clusters. Do not use ordinary staging after activation.
- HAProxy activation must select its built-in-only `activation_enable.yml`, not
  ordinary role convergence. Verify staged SELinux client, metrics, and backend
  port labels and firewall policy without changing them; bind SELinux observations
  into plan evidence.
- Stage HAProxy's public CA copy under `/etc/haproxy`, separate from OpenBao's
  private `:Z` tree. Bind CA identity, exact configuration, and prospective
  service-domain access into preflight; never repair CA paths during activation.
  Rollback may reset only HAProxy's observed failed latch after successful
  stop/disable; skip reset for verified inactive state. It must still prove exact
  inactive/disabled state before releasing its guard. Path qualification allows
  ten strict TLS health attempts with one-second retry delays, requires HTTP 200,
  and rolls back all hosts after exhausted qualification.
- HAProxy caller preflight reads target `SSH_CONNECTION` without become, rejects
  missing or excluded IPv4 peers, and binds stable per-host peer/destination
  observations into the plan. Recheck before enablement. This requires direct
  SSH and stable controller egress; an SSH peer is not proof of HTTPS routing
  through arbitrary proxies. Keep strict post-start client-path qualification.
- `platform-tools` owns the `platform-openbao-edge` human/CI facade; keep its six
  fixed routes in `scripts/platform-config-operation`, not a generic wrapper.
  Both HAProxy and Keepalived use the shared schema-1 plan/action contract with
  TTL 1800 seconds, clean committed source/private inventory identity, exact
  environment/hosts/evidence/lane binding, and CI image/project/pipeline/plan-job
  identity. The four facade plan/activation commands require `--plan`; existing
  Make activation targets remain direct interactive entry points.
- Plan mode is read-only and may inspect readiness false. Activation requires
  exactly boolean true on all hosts: commit the reviewed readiness declaration
  before planning an approved activation. Changing readiness after planning
  invalidates the private inventory SHA. Operator approval is exact and TTY-bound;
  CI is a matching same-pipeline protected manual job with no TTY continuation.
- Operator activation plans stay outside every Git repository, not in the working
  plan repo. Publish only a new `0600` file in an existing current-owner `0700`
  non-symlink directory; never overwrite. CI uses only its fixed restricted
  artifact. Do not expose plan evidence in public docs or reports.
- The target-root guard at `/var/lib/platform-config/openbao-edge-guard` uses
  `active/owner.json` and permanent `consumed/<plan_id>` records. Acquire across
  all hosts and consume before final preflight. It coordinates only supported
  HAProxy/Keepalived activation, not root, out-of-band, or rolling operations;
  prohibit concurrent other lifecycle work. Partial acquisition, interruption,
  unknown rollback, or unverified release retains affected records for reviewed
  operator recovery. No automatic unlock or consumed-record deletion. Success or
  per-host verified rollback releases owned guards, never plan consumption;
  retries require fresh plans after recovery.
- Keep CI planning, manual start, qualification, rollback, and reporting in CI.
  Reports must show lifecycle handoff keys, but neither lane may automatically
  mutate or push private desired state. Require reviewed private commits and a
  reviewed firewall lifecycle/policy prerequisite matching plan evidence. Neither
  edge route automatically changes the firewall service lifecycle; enabling
  enforcement, when chosen, requires separate approval, not universal enablement.
- For enabled HAProxy/Keepalived roles with managed firewall policy, require an
  explicit `firewalld_service_enabled` boolean and `firewalld_service_state` pair:
  `false`/`stopped` requires actual inactive/boot-disabled firewalld and offline
  permanent configuration/rule validation; `true`/`started` requires actual
  active/boot-enabled firewalld and correct runtime and permanent rules. Reject
  mixed pairs, string booleans, and missing lifecycle declarations. Keep
  `*_firewalld_manage: true`; do not use legacy `firewalld_enabled`, new flags, or
  a generic framework to select this mode. Disabled mode skips only daemon-running
  and runtime-rule-enforcement checks, not policy or other activation gates.
  Firewalld off provides no host-firewall enforcement from firewalld; its configured
  allowlists are not operative. Do not claim equivalent security or production
  qualification, or automatically edit source/private inventory or change the
  firewall service to satisfy a gate.
- Keep `smoke-openbao` direct-node plus all-three-HAProxy only for the pre-VIP
  phase. `smoke-openbao-vip` imports that smoke and adds active desired Keepalived
  validation, actual active/enabled state on all three hosts, repeated exact
  single-owner checks on the configured interface, strict forced-VIP service-hostname
  TLS and ordinary service-name resolution (DNS or static host mapping), and
  cluster identity agreement. Run VIP smoke only after successful activation and
  the reviewed active desired-state handoff; a lookup alone proves no TLS success.
- `activate-openbao-keepalived` requires an explicit full-cluster limit, private
  `openbao_keepalived_activation_ready: true`, and fresh exact approval for each
  activation in its operator or CI lane after network, peer VRRP, anti-spoofing,
  and duplicate-address detection prerequisites. Start backup-priority members before the preferred
  member. Roll back only Keepalived on all reachable hosts; require VIP absence
  on all local interfaces and report unknown/unreachable hosts as unverified.
- After successful activation, record `keepalived_vip_service_enabled: true` and
  `keepalived_vip_service_state: started` in private desired state and reset
  `openbao_keepalived_activation_ready: false`; then use VIP smoke, not staging.
  For CI, commit and push this handoff and create a fresh smoke pipeline on that
  revision. Do not retry a smoke job bound to the pre-activation declaration or
  weaken the desired-state assertion. Readiness is one-time authorization, not
  service health; desired state and runtime observations remain distinct.
- Keepalived's default tracking script lives under `/usr/libexec/keepalived` for
  the target policy's `keepalived_unconfined_script_exec_t` label. Stage policy
  `_default` contexts only on the script and its directory with built-in modules.
  The read-only native SELinux guard precedes UID-only readiness and binds mode,
  full contexts, prospective `keepalived_t` to `keepalived_unconfined_script_t`
  transition, and dependency decisions into existing plan evidence. Require
  source execute, process transition, and target entrypoint for both domain
  transitions; all five dependencies must retain the exact script domain and
  allow execute plus execute_no_trans, including in permissive mode.
  Custom paths must pass actual-label validation; preflight/start never repair
  labels. Neither native policy queries nor `runuser` prove actual daemon-script
  execution; verify that separately after reviewed stopped-artifact repair.

## Setup And Checks

- Use the Podman dev container for Ansible and lint tooling; do not install project Python packages on the host. Build it with `make deps` or run commands through `./scripts/in-container`.
- Main syntax checks use a private inventory: `make syntax ENV=dev` and `make syntax ENV=dev PLAYBOOK=playbooks/k8s-bastion-access.yml`.
- Bastion smoke checks after apply: `make smoke-k8s-bastion ENV=dev LIMIT=k8s-bastion-01`.
- Lint checks: `make lint` and `make yamllint`.
- Default tests: `make test` runs the authoritative serial pytest suite.
- Focused iterations use exact pytest files/node IDs with `-x` and durations;
  never append `.` to a selected-file command. Run any bounded `timeout` inside
  `scripts/in-container` so expiry terminates the container command. Batch input
  matrices through the real validator; keep full lifecycle/transport checks for
  their specific boundaries rather than repeating them for every input variant.
- Focused offline OpenBao VIP checks use `PLATFORM_CONFIG_CONTAINER_PROFILE=test
  ./scripts/in-container python -m pytest -n 0` with
  `tests/python/test_openbao_keepalived_activation.py`,
  `tests/python/test_openbao_vip_smoke.py`, and
  `tests/python/test_keepalived_vip_render.py`. They do not qualify live networking
  or authorize activation.
- Supplemental parallel tests: `make test-parallel`; override worker count with
  `TEST_WORKERS=<count>`.
- Supplemental fast verification: `make verify-parallel`; use serial
  `make verify` as the authoritative merge oracle.
- Helper scripts source `../platform-private/config/<env>.ansible.env` when present; use `PLATFORM_CONFIG_INVENTORY=...`, `PLATFORM_CONFIG_ENV_FILE=...`, or `-i/--inventory` overrides for focused runs.

## How To Investigate

- Read `README.md`, `ansible.cfg`, `requirements.yml`, `requirements-dev.txt`, `docs/development.md`, and relevant role docs before editing.
- For bastion work, read `docs/k8s-bastion.md`, `roles/k8s_bastion_access/defaults/main.yml`, and `vendor/README.md` before touching tasks.
- Prefer executable sources of truth over prose: role defaults, task files, scripts, and `ansible.cfg` override docs if they conflict.
- If architecture is still unclear, inspect the relevant playbook and role task chain rather than random leaf files.

## Agent Workflow Expectations

- Read relevant code before editing.
- Prefer simple, focused changes and avoid overengineering.
- Keep `README.md`, `AGENTS.md`, and skill docs current when repository behavior changes.
- If your runtime provides specialized tools or subagents for codebase exploration, use them when repository structure, ownership boundaries, or relevant files are unclear.
- If your runtime provides specialized tools or subagents for verification, use them for non-trivial test runs, runtime-backed checks, or command-heavy validation.
- If your runtime provides specialized tools or subagents for review, use them after substantial edits to catch regressions, missing updates, or doc/code drift.
- If your runtime provides specialized tools or subagents for research, use them when behavior depends on external tooling or upstream docs.
- Prefer local repository docs, scripts, and configuration first; use web research when local sources are insufficient or freshness matters.
- Summarize any specialist-tool or subagent findings you rely on.
- Do not revert unrelated worktree changes.
