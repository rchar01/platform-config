# Documentation

Use this index to find setup, configuration, security, service, and operational
documentation for `platform-config`. Start with the operator runbook for an
environment rollout or the development guide for repository work.

This is a public repository. Documentation contains reusable procedures and
safe examples only. Real inventories and non-secret environment configuration
belong in `../platform-private/config/`; credentials, private keys, kubeconfigs,
and other secrets belong outside Git.

## Start Here

- [Operator Runbook](operator-runbook.md): End-to-end prerequisites, environment
  bring-up order, service application, smoke tests, and day-2 operations.
- [Ansible Host Bootstrap](ansible-host-bootstrap.md): Sanitized commands for
  per-VM keys, target-local preparation, host trust, and GitLab SSH bundles.
- [Platform Workflow](workflow.md): Repository responsibilities, managed-host SSH
  handoff, and the boundary between desired state, migrations, maintenance, and
  rebuilds.
- [Private Workflow](private-workflow.md): Connect public Ansible code to private
  inventories, environment files, access policies, and outside-Git secrets.

## Configuration And Boundaries

- [Inventories](inventories.md): Public inventory examples, private inventory
  layout, host groups, and host or group variables.
- [Storage Volume Acceptance Fixture](storage-volume-test.md): Isolated Phase 2
  preflight, initialization, check-mode, convergence, and reboot acceptance.
- [Roles](roles.md): Summary of the Ansible roles and the configuration each role
  owns.
- [Private Configuration](private-config.md): Short reference for deciding what
  belongs in the public repository, private configuration, or outside-Git storage.
- [Secrets](secrets.md): Short reference for tokens, passwords, private keys,
  kubeconfigs, and outside-Git storage.

## Security And Networking

- [Firewalld Readiness And Enablement](firewalld.md): Inactive baseline, rule
  ownership, offline staging, canary activation, validation, rollout, and rollback.
- [Rocky CA Trust Preparation](rocky-ca-trust.md): Reviewed offline root/optional
  intermediate anchors, read-only check, and host-bound approved apply.
- [Target-Local PKI Layout](pki-local-layout.md): Target-owned lifecycle,
  trust, token, package, and outside-Git custody boundaries.

## Services

- [Initial Monitoring etcd Host Preparation](monitoring-etcd-host-preparation.md):
  Read-only CI prerequisite inspection, native source observation, package
  qualification and an approved full-cohort CI preparation pair for pre-PKI
  tooling, Podman and image preparation with disabled firewalld.
- [Initial Monitoring etcd PKI](monitoring-etcd-pki.md): Fixed single-host helper
  preparation, target-local request, offline exchange and authenticated file-only
  install/status.
- [Monitoring etcd Stopped Staging](monitoring-etcd-stopped-stage.md): Full-cohort
  authenticated target-local certificate handoff to configuration/Quadlet source
  files, exact replay and a separate runtime-validation boundary.
- [Isolated Monitoring etcd Validation](monitoring-etcd-validation.md): All-host
  prerequisite checks and disposable local client/peer TLS proof before bootstrap.
- [Stopped Monitoring etcd Runtime Preparation](monitoring-etcd-runtime-preparation.md):
  Empty-data ownership and scoped security policy, with real zero-change replay
  while generated units and service activity remain absent.
- [Fresh Alloy Installation](alloy-initial-install.md): Fixed single-host initial
  client issuance, stopped installation and guarded first-start sequence.
- [Monitoring PostgreSQL Staging](../roles/monitoring_postgres/README.md): Initial
  three-host config/Quadlet publication with target-local inputs and no service
  start; includes native qualification blockers.
- [Registry](registry.md): Zot registry access, host-local certificate lifecycle,
  authentication, OCI smoke tests, client tools, Kubernetes pulls, and
  image-signing considerations.
- [GitLab Runner Self-Bootstrap](gitlab-runner-self-bootstrap.md): Configure the
  first managed runner from itself with the repository container, self-SSH,
  private inventory, storage gates, and focused convergence.
- [GitLab Runner Offline Preload](../roles/gitlab_runner/README.md#temporary-offline-preload):
  Temporary dedicated trusted-runner `if-not-present` policy; the default and
  self-bootstrap remain `always`.
- [Host-Local Registry PKI Workflow](registry-host-local-pki-workflow.md): Exact
  two-route target-local request publication and response activation workflow.
- [PKI Exchange Setup](pki-exchange-setup.md): Prepare the target-local token,
  reviewed public inputs, and GitLab or filesystem transport; records the
  [monitoring PKI direction](pki-exchange-setup.md#monitoring-pki-direction)
  with implemented issue-only client staging and guarded Alloy initial start;
  certificate rotation and overlap enforcement remain pending.
- [Manual GitLab Runner Deployment](gitlab-runner-manual-deployment.md):
  Reproduce the Podman Quadlet runner service without Ansible, including TLS,
  registration, verification, migration, and Kubernetes-tooling boundaries.
- [RKE2 GitLab Runner Role](../roles/rke2_gitlab_runner/README.md): Install an
  optional, namespace-scoped Kubernetes executor through the RKE2 Helm
  Controller without putting Runner credentials in the static manifest.
- [RKE2 Deployment Runners](../roles/rke2_gitlab_deployment_runners/README.md):
  Optional apps/platform acceptance pair with separate identities/namespaces,
  externally owned RBAC, NetworkPolicies, native Pod admission and standalone smoke.
- [RKE2 Kyverno Controller](../roles/rke2_kyverno/README.md): Installation,
  configuration, lifecycle and smoke.
- [GitLab PKI Package Exchange](pki-gitlab-package.md): Integration guidance for
  schema-2 request/response payloads, target-local token custody, and the live
  GitLab rollout gate.
- [Kubernetes Bastion](k8s-bastion.md): Canonical operator guide for installation,
  Linux/SSH and Kubernetes access, onboarding, rights changes, offboarding and recovery.
- [Bastion RBAC](k8s-bastion-rbac.md): Group profiles, ownership and binding pruning.
- [Bootstrap Token Issuer Staging](bootstrap-token-issuer-staging.md): Separate
  pinned release-validation and rollback procedure.

## Operations

- [Registry Operations](registry-operations.md): Fresh host/storage/Zot setup,
  target-directory certificate handoff and fixed GitLab plan/manual jobs.
- [RKE2 Operations](rke2-operations.md): Fixed CI launcher, attended bootstrap
  link, serial readiness gates, operational image, native RPM repository trust,
  and smoke limitations.
- [RKE2 Artifact and Egress Matrix](rke2-egress.md): Exact qualified package,
  image, and chart sources; dynamic fetch boundaries; and mirror requirements.
- [RKE2 Host Aliases](rke2-host-aliases.md): Whole-cluster aliases-only preparation,
  all-node guards, zero-change post-check, and node NSS verification.
- [Worker Diagnostic Tools](rke2-operations.md#worker-diagnostic-tools): Install
  and remove temporary worker RPMs through a separate GitLab operation.
- [Calico-to-Cilium Preflight](rke2-cilium-migration.md): Read-only GitLab
  inspection of the complete Calico predecessor before migration design.
- [RKE2 Cilium Migration Status](rke2-cilium-migration-status.md): Independent
  six-node SSH, systemd, on-disk CNI and server-local API observations.
- [RKE2 Calico MTU Canary](rke2-calico-mtu-canary.md): Single-server SELinux
  plan/manual repair, protected CI evidence and successful-apply-only rollback.
- [RKE2 Kube-Bench](rke2-kube-bench.md): Pinned node-native preparation and manual
  report-only cluster assessment, private artifacts and explicit coverage limits.
- [RKE2 Without Platform Ingress](rke2-ingress-none.md): Fresh `none` installation
  and fixed existing-Traefik removal, status and forward recovery.
- [RKE2 Storage Check and Apply](storage-check.md): Single-node storage plans,
  separately approved apply, second-apply idempotence, and mounted-state checks.
- [OpenBao Storage Preparation](storage-check.md#openbao-storage-preparation):
  Separate check-only initial three-host scope, one literal host per invocation.
- [OpenBao CI Preparation](openbao-preparation.md): Whole-cluster host/runtime/helper
  preparation and inactive staging, fixed public CA input, and complete phase evidence.
- [OpenBao CI Initial Deployment](openbao-initial-deployment.md): Per-node PKI
  preparation/issuance, file-only install and isolated test/readiness, then
  whole-cluster bootstrap with fixed inputs and a separate ceremony handoff.
- [OpenBao Edge and VIP Acceptance](operator-runbook.md#openbao-edge-plans):
  Source-bound activation plans, approvals, guard recovery, active desired-state
  handoff, and the standalone dev endpoint release boundary.
- [OpenBao HAProxy Failover and Recovery](openbao-failover.md): Approved single-owner
  fault, restoration, strict smoke, and explicit retained-record recovery.
- [OpenBao Artifact and Egress Matrix](openbao-egress.md): Exact OpenBao image,
  package and PKI acquisition, Podman remapping, runtime boundaries, and
  lifecycle-aware qualification.
- [Rebuild](rebuild.md): Host rebuild categories, repository responsibilities,
  service recovery, and Kubernetes node considerations.
- [Rocky Linux Minor Alignment](rocky-minor-alignment.md): Isolated historical
  10.0/10.1-to-10.2 migrations with explicit eligibility and an external controller.
- [Migrations](../migrations/README.md): One-time transitions for existing hosts
  that do not belong in normal desired-state convergence.
- [Maintenance Playbooks](../playbooks/maintenance/README.md): Explicit operator
  actions that should not run during routine convergence.

## Development

- [Development](development.md): Podman development container, repository checks,
  Ansible tooling, and managed-host requirements.
- [Testing Guide](testing.md): Reusable Python and Bash test design, execution,
  development-container isolation, and version-pinning strategy.
- [Project README](../README.md): Project scope, requirements, quick start, common
  commands, related repositories, and license.
