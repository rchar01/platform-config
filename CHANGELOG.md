# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added `rke2-cilium-migration-qualify` for passive checks of six Calico
  nodes, Cilium bootstrap dependencies, tunnel ownership and workload
  disruption risks. It cannot authorize or perform migration.
- Added an isolated GitLab plan and manual apply for temporary `tcpdump` and
  `traceroute` installations on RKE2 workers. Cleanup preserves preinstalled
  tools and dependencies. Failed previews and transactions report a fixed
  stage while keeping native diagnostics private.
- Added `rke2-cilium-migration-status` to observe each of three servers and three
  agents independently, including during partial SSH or local API outages.
- Added CI-only deployment Runner plan/manual-apply routes reusing the existing
  role, authorization smoke and zero-change post-check, without base RKE2,
  kube-vip or legacy Runner convergence.
- Added fixed CI-only Calico MTU canary plan/apply and successful-apply-only
  rollback routes, with selected-server scope, source-bound private artifacts,
  native SELinux transaction guards and zero-change replay/post-check. Offline
  tests cover target logic and the GitLab/controller handoff; live qualification
  and Cilium migration remain separate.
- Added optional digest-pinned apps and platform Runner build images, with
  independent executor/admission allowlists, retained-Pod checks and smoke probes.
  Preserve the shared default job image; additional lists default to empty.

### Breaking Changes

- `rke2-calico-policy-check` and `rke2-cilium-migration-qualify` now require
  four Deployment Runner policies and six verified Calico tunnel owners.
  `tunnel_owners` replaces the issuer-specific fields. Establish a fresh
  [ownership baseline](docs/rke2-cilium-migration.md#passive-qualification)
  before comparing qualification digests.
- Replaced the registry PKI command surface with the fixed
  `registry-pki-request-publish` and `registry-pki-response-activate` routes;
  activation remains free of operator-supplied coordinates.
- Removed direct and controller-local exchange, SSH exchange access,
  runner-validation, evidence/outcome, candidate/finalization, and
  operator-supplied package-coordinate interfaces.
- Rejected schema-1 lifecycle state and require schema-2 request/response records
  with exact schema-3 trust.

### Security

- Added a disabled-by-default RKE2 GitLab Runner with external Secret custody,
  namespace-scoped non-wildcard RBAC, an API-token-free job ServiceAccount,
  digest-pinned images, and control-plane scheduling exclusion.
- Require a literal one-host Ansible limit before forced GitLab Runner
  registration can read its token or change managed state.
- Added a required SHA-256 binding and descriptor-pinned controller source for
  the root-installed target-local `platform-pki` transport client.
- Added descriptor-pinned, SHA-256-bound installation of the reviewed Zot
  validation CA before actionable local certificate activation.
- Kept GitLab token bytes target-local and outside Ansible variables, facts,
  output, arguments, and environment variables.
- Exposed only the authenticated 32-hex request ID after protected request
  publication; token, package, digest, project, and path data remain redacted.
- Added exact-owner, exact-file, no-follow filesystem response import while
  keeping the leaf key and lifecycle state outside the exchange tree.

### Changed

- Accept GitLab 18.11 routable Runner authentication tokens containing period
  separators.
- Render the GitLab hostname as the CA Secret data key instead of preserving a
  literal Jinja expression.
- Read the Runner pod list from the Kubernetes JSON `items` key without
  resolving the Python dictionary method during smoke assertions.
- Added fixed RKE2 GitLab Runner plan, apply, smoke, and zero-drift post-check
  phases after kube-vip.
- Added fail-closed post-smoke RKE2 and kube-vip check-mode phases to both fixed
  mutating routes, requiring every applicable host to predict zero changes.
- Retired the repository-built operational image and its Ansible Core 2.20 pin
  after RKE2 and OpenBao qualified a maintained digest-pinned GHCR runtime.
- Moved request publication and exact response download behind a fixed
  target-local GitLab facade with protected spools and local activation recovery.
- Returned the request ID needed by the separately authorized offline GitLab
  package stages while keeping activation free of operator-supplied coordinates.
- Added an inventory-selected, issue-only filesystem transport for targets that
  cannot reach GitLab; GitLab remains the default.

## [3.1.0] - 2026-08-21

### Added

- Added derived dormant Zot TLS custody for predecessor-free
  `pki_host_local_certificate_operation: issue`, allowing a fresh registry host
  to stage canonical TLS configuration without controller certificate or key
  sources, managed destination material, or a temporary listener.
- Added first-issuance activation and recovery semantics that unmask and start
  Zot only after publishing an authenticated immutable certificate version and
  restore masked dormant state as `not-activated` after handled failure.

### Changed

- Extended lifecycle status, activation, trust bootstrap, and Zot custody
  convergence to carry the existing certificate operation while preserving
  managed migration and authenticated host-local behavior.
- Extended the pinned lifecycle-helper upgrade boundary to accept exact v2 and
  v3 predecessors before requiring the current helper.

### Fixed

- Rejected partial managed TLS source pairs, renewal without an authenticated
  active version, issue activation over an existing active version, orphan
  rollback state, stale dormant TLS material, and ambiguous lifecycle state.

## [3.0.2] - 2026-08-21

### Added

- Added a canonical same-workstation PKI operator map covering authoritative
  signer state, exchange history, exact-service offline workspaces, stable trust
  key domains, backup/retention boundaries, and one-station security tradeoffs.
- Added fail-closed operator-key backup/loss/rotation and canonical-path isolated
  restore procedures, plus a node-specific registry service naming contract
  beginning with `registry-dev-01` while retaining historical `registry-dev`,
  `registry-dev-g2`, and `registry-dev-g3` services.

### Changed

- Retired `pki-transfer` and `pki-outcome-ingress` from current same-workstation
  documentation while preserving explicit controller-local compatibility paths
  and historical retention requirements.

### Fixed

- Corrected `platform-pki --namespace` examples to pass the namespace root and
  corrected evidence ownership: the runner emits an unsigned observation, then
  the target signs deployment and validation-result records.

## [3.0.1] - 2026-08-20

### Fixed

- Fixed registry convergence from v2.0.0 through v2.0.2 by allowing only the
  exact pinned v2 lifecycle helper as an upgrade predecessor, replacing it with
  the shipped v3 helper, and revalidating its checksum before custody selection.
  Unknown helper drift, unsafe metadata, source drift, absent initialized-state
  helpers, and check mode remain fail closed.

## [3.0.0] - 2026-08-20

### Breaking Changes

- Removed the `pki_host_local_exchange_access_state` and
  `zot_registry_tls_custody` inventory interfaces. Exchange access is now
  operation-bound, and Zot derives effective custody from authenticated target
  lifecycle state.
- Removed interactive, unattended, and controller-local activation variants.
  `registry-pki-activate` is now the single automatic direct activation route.

### Added

- Added four narrow direct-exchange targets that claim an atomic target-side
  lease, enable restricted SSH access, run one fixed transfer, and revoke access
  on completion or handled failure.
- Added a read-only lifecycle custody selector that distinguishes exact managed
  bootstrap or recovery state from authenticated immutable host-local state.

### Changed

- Made normal registry convergence enforce absent exchange access before service
  roles and fail closed on unresolved lifecycle journals, malformed state,
  helper drift, and Zot configuration mismatch.

## [2.0.2] - 2026-08-20

### Fixed

- Fixed activation-mode propagation through recursive Make and shell boundaries
  by loading native YAML booleans from route-specific extra-vars files. The
  unattended host-local registry PKI target no longer falls back to its
  interactive playbook defaults.

## [2.0.1] - 2026-08-20

### Fixed

- Fixed controller-local host-local PKI source inspection, direct intake,
  response authentication, and evidence-status actions when inventory enables
  connection-level privilege escalation for managed hosts. Controller tasks now
  explicitly disable both become controls without changing target or runner
  privilege behavior.

## [2.0.0] - 2026-08-20

### Breaking Changes

- Replaced the legacy standalone OpenBao variables and automatic startup with a
  disabled-by-default staged HA interface. Review the new staging, status,
  observer, HAProxy, and rolling-maintenance workflow before migrating an
  existing deployment. Initialization, unsealing, and runtime activation remain
  separate operator-controlled work.
- Replaced `kong_ingress_enabled` with `platform_ingress_controller`. Bundled
  Traefik is now the default ingress controller; selecting Kong or changing an
  existing cluster's controller requires a planned ingress migration.

### Added

- Added staged OpenBao HA, Keepalived VIP, HAProxy, observer, read-only status,
  and guarded rolling-maintenance workflows while keeping initialization,
  unsealing, and runtime activation outside automation.
- Added monitoring HAProxy contracts and staging, locked external health probes,
  immutable artifact identities, runtime qualification fixtures, and a staged
  mTLS etcd lifecycle with preflight, bootstrap, status, and activation gates.
- Added a fail-closed GitLab Generic Package request publisher for host-local
  PKI public artifacts, with canonical request, receipt, manifest, CSR,
  signature, trust, status, pagination, partial-resume, and digest validation.
- Added operator-only host-local Zot PKI playbooks and Make targets for trust,
  request collection, status, response authentication, interactive activation,
  explicit recovery, evidence export, and decision preflight.
- Added fixed target lifecycle and separate-runner validation helpers plus
  protected controller actions for exact request, response, and evidence
  exchange.
- Added direct restricted-SSH PKI exchange, fixed access revocation, explicit CI
  gates, terminal outcome verification, and no-clobber request and evidence
  materialization.
- Added Podman and Docker GitLab Runner executor support, safe first-runner
  bootstrap preflight, and documented manual repository transfer.
- Added isolated storage-volume acceptance and reuse workflows, Rocky
  10.1-to-10.2 alignment, exact Podman RPM pinning, guarded RKE2 kernel
  prerequisite reboot, Kubernetes bastion user-bootstrap controls, and a
  focused bastion Podman playbook.
- Added staging validation for bootstrap-token-issuer v0.3.1 and fail-closed
  translated API egress policy checks.

### Changed

- Added explicit `managed` and `host-local` Zot TLS custody. Host-local custody
  resolves authenticated immutable `fullchain.crt` and `tls.key` paths on the
  target and refuses configuration drift outside the lifecycle transaction.
- Migrated the default repository test suite to pytest, added a sanitized pinned
  test container, and added supplemental parallel verification targets.
- Pinned monitoring, container-runtime, and release artifact identities and made
  volume-group reuse and OverlayFS qualification auditable and fail closed.

### Fixed

- Fixed bootstrap-token-issuer release retrieval, cleanup, rollback identities,
  policy selection, timestamp validation, and bootstrap group checks.
- Fixed storage acceptance privilege, utility, package, reboot-stability,
  SELinux-label, and verification-scope handling.
- Fixed GitLab Runner rollback, runtime kernel-package installation, EFI capacity
  validation, host-alias persistence, and PKI exchange endpoint preparation.
- Removed checkout-layout assumptions from configuration and runner workflows.

### Security

- Kept PKI leaf keys and GitLab token bytes outside package payloads, command
  arguments, URLs, output, and the public repository; conflicting or ambiguous
  package coordinates fail without deletion or repair.
- Rejected trailing or additional data in CSR and SSH-signature armor and
  metadata drift in pinned package, trust, configuration, and credential sources
  during publication.
- Kept host-local leaf keys on the target while binding request, artifact,
  deployment, trust, validation-boundary, runner, and evidence coordinates to
  exact authenticated records.
- Added interactive activation, journaled fail-closed recovery, strict TLS and
  read-only OCI validation from one distinct runner, and fixed public-file
  allowlists for request and evidence transfer.
- Added fixed-account restricted PKI exchange access with root-controlled
  dispatch, exact ownership markers, post-revocation absence checks, and no
  interactive Ansible behavior in unattended CI paths.

## [1.1.0] - 2026-07-25

### Added

- Added a Podman development container and helper scripts for isolated Ansible
  and lint tooling.
- Added authenticated Zot registry smoke coverage for container image push,
  pull, and execution plus Helm OCI chart push and pull workflows.
- Added a task-oriented documentation index for setup, configuration, security,
  services, operations, and development references.
- Added a public firewalld readiness and enablement guide covering rule
  ownership, offline staging, canary activation, validation, rollout, rollback,
  and known readiness gaps.
- Added an all-Rocky firewalld smoke check for package availability, Python
  binding imports, disabled boot state, inactive runtime state, and permanent
  configuration validity.
- Added a focused firewalld baseline playbook for targeted convergence without
  applying unrelated base OS roles.

### Changed

- Moved Make-based Ansible and lint commands from a host virtual environment to
  the Podman development container; `make deps` now builds the container image.
- Changed the firewalld baseline to install its Python bindings explicitly and
  remain disabled at boot and stopped at runtime by default.
- Made focused service playbooks establish firewalld tooling before managing
  permanent firewall configuration, with offline and active-runtime support.
- Pinned kube-vip application `v1.2.1` independently from chart `0.9.9`,
  explicitly preserved the upstream `15/10/2`-second leader-election policy,
  and added deployed image and policy assertions to smoke checks.
- Aligned the public `dev` and `homelab` inventory examples with their current
  role topologies using fictional hosts, supported role inputs, and outside-Git
  placeholders.
- Documented required monitoring password source-file permissions and
  simplified root documentation links around the task-oriented index.

### Fixed

- Fixed containerized Ansible runs to use isolated writable home and runtime
  directories while preserving read-only SSH and private configuration mounts.
- Fixed kube-vip smoke checks that could accept an already-complete DaemonSet
  rollout before RKE2 Helm Controller had reconciled the desired image and
  lease policy.
- Fixed recurring kube-vip manifest drift by preserving RKE2-managed `spec.set`
  values when all Ansible-owned fields already match, while retaining repair
  behavior for invalid content and file metadata.

### Security

- Added a Zot registry exposure guard requiring authentication, managed source
  restrictions, or an explicit isolated-development override before broad
  anonymous access.
- Hardened the public Zot registry example with htpasswd authentication,
  source-scoped firewalld access, and an access-control policy example.

## [1.0.0] - 2026-07-09

### Added

- Initial public Ansible configuration repository for already-provisioned
  platform hosts.
- Public roles and playbooks for base OS setup, SSH, users, packages,
  firewalld, storage volumes, Podman hosts, GitLab CE, GitLab Runner, OpenBao,
  monitoring, RKE2, kube-vip, Kong ingress, workload load balancing, Zot
  registry, and Kubernetes bastion access.
- Safe example inventories and private environment file examples for named
  environments such as `dev` and `homelab`.
- Makefile workflow for dependency setup, inventory inspection, syntax checks,
  check-mode runs, apply runs, linting, repository tests, and service smoke
  playbooks.
- Kubernetes bastion runtime submodule pinned under
  `vendor/platform-k8s-bastion`.
- Public documentation for development, inventories, roles, private workflow,
  operator runs, registry operations, rebuild flow, maintenance playbooks, and
  platform workflow.
- MIT license file.

### Changed

- Positioned the project as production-oriented public Ansible code with
  private, site-specific configuration supplied from outside this repository.
- Clarified that personal or environment-specific values are private inputs,
  while this repository contains reusable public code, examples, and durable
  documentation.

### Security

- Documented boundaries for public examples, private inventories, non-secret
  site configuration, outside-Git secrets, and operational plans.
- Added ignore rules for private inventories, env files, access policies,
  kubeconfigs, certificate/key material, vault files, and private working
  plans.
