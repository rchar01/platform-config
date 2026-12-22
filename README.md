<div align="center">
  <img src="assets/brand/platform-config-forge-avatar-transparent-512.png" width="256" alt="platform-config logo">
</div>

<h1 align="center">platform-config</h1>

<p align="center">
  Public Ansible configuration for platform hosts, services, and safe example inventories.
</p>

---

`platform-config` configures already-provisioned hosts with Ansible. It contains
public playbooks, roles, helper scripts, examples, and documentation for operating
systems and platform services, including RKE2, OpenBao, registries, GitLab
Runners, and Kubernetes bastion hosts.

Start with the [documentation index](docs/README.md) or the
[operator runbook](docs/operator-runbook.md) for environment bring-up and service
lifecycle procedures.

## Scope

This repository owns host and service configuration. VM templates and OpenTofu
provisioning live in separate repositories; shared human and CI operator commands
belong in `platform-tools`. Bastion runtime commands come from the
`platform-k8s-bastion` submodule rather than copies in Ansible roles.
The [Kubernetes Bastion operator guide](docs/k8s-bastion.md) is the canonical
workflow for native issuer/approver deployment, Linux/SSH user provisioning,
Kubernetes rights, offboarding and credential recovery.
The separate [Rocky 10.2 bastion security baseline](docs/k8s-bastion-security-baseline.md)
provides fresh-host package and normal boot-default preparation, plus explicit
existing-host maintenance against preprepared sources and coherent private Podman pins.

Only safe examples belong here. Keep real inventories, host/group variables,
access policies, CA files, and non-secret environment configuration in
`../platform-private/config/`. Keep kubeconfigs, tokens, passwords, and private
keys outside Git. Working plans and environment-specific operational notes belong
in `../platform-plans/config/plans/`.

## Requirements

- Podman, Git, and Make on the controller workstation.
- Ansible and lint tooling supplied by `Containerfile.dev`,
  `requirements-dev.txt`, and `requirements.yml`; project Python packages stay
  inside the container.
- The `vendor/platform-k8s-bastion` submodule for default bastion runtime input.
- For real runs: private inventory, authenticated SSH host keys, SSH access,
  secret files, and the [managed-host prerequisites](docs/development.md#managed-host-requirements).
- For PKI exchange: `platform-tools` v4.0.0 or newer and the exact target-installed
  `platform-pki` SHA-256 pinned in private inventory.

## Quick Start

Initialize the runtime submodule and build the tooling container:

```bash
git submodule update --init --recursive
make deps
make help
```

Run local checks through the container-backed Make targets:

```bash
make yamllint
make lint
make test
```

Use `make shell` for an interactive toolbox. For an existing private environment,
the Make targets source its environment file **inside the container**:

```bash
make syntax ENV=dev
```

This requires `../platform-private/config/dev.ansible.env` and the matching
private inventory; `dev` is an example environment name. Follow the
[private workflow](docs/private-workflow.md) and
[operator runbook](docs/operator-runbook.md) before selecting a service check or
apply. Generic targets accept `ENV`, `PLAYBOOK`, `LIMIT`, and `EXTRA_ARGS`; guarded
operational routes have narrower contracts. Direct helper scripts that invoke
Ansible must also run through `./scripts/in-container` or inside `make shell`.

## Verification

| Command | Purpose |
| --- | --- |
| `make help` | List targets and supported variables. |
| `make syntax ENV=dev` | Syntax-check the selected playbook with private inventory. |
| `make lint` / `make yamllint` | Container-backed Ansible and YAML lint checks. |
| `make test` | Complete authoritative **serial** pytest suite. |
| `make verify` | Authoritative serial merge check: toolchain, container boundary, wrapper, lint, YAML, and tests. |
| `make test-parallel` / `make verify-parallel` | Supplemental faster feedback; `TEST_WORKERS` defaults to 2. |

Local lint/default tests use a sanitized container profile without private
configuration, secrets, SSH agents, or container-engine sockets. Parallel checks
do not replace serial `make verify`; offline checks do not establish live service
qualification. See [Development](docs/development.md) and [Testing](docs/testing.md)
for focused suites and opt-in integration checks.
The [OpenBao image proof](roles/openbao/README.md#disposable-image-proof) requires
preloaded images and tests disposable TLS, shutdown and timeout behaviour only.

## Operational Entry Points

Use the linked procedures for approvals, exact scope, and recovery. Managed-host
preparation, including the `rocky`-only non-TTY sudo exception, is covered by
[Ansible Host Bootstrap](docs/ansible-host-bootstrap.md).

### RKE2

- **Kyverno controller:** the standalone [Kyverno role](roles/rke2_kyverno/README.md)
  provides installation and smoke through Make or GitLab.
- **Scheduling labels:** RKE2 smoke checks inventory-declared `rke2_extra_config.node-label`
  entries against live Node labels, allowing unrelated labels and reporting missing
  or incorrect values without changing nodes.
- **CNI convergence guard:** [read-only all-server inspection](docs/rke2-operations.md#cni-convergence-guard)
  rejects installed CNI changes before RKE2 base roles, including in check mode.
  The default remains Calico; a CNI migration requires a separate qualified workflow.
  The [Calico-to-Cilium GitLab preflight](docs/rke2-cilium-migration.md)
  checks every predecessor node, including native Helm Job ownership on the
  servers. On the pinned profile, its [BGP check](docs/rke2-cilium-migration.md#review-a-bgp-configuration-blocker)
  accepts a single `default` matching the packaged spec and served schema
  defaults only when there are no BGP peers or filters. A pass records the
  Calico baseline; it does not authorize migration. The separate
  [Calico policy check](docs/rke2-cilium-migration.md#calico-policy-check) compares
  seven live NetworkPolicies with Git and classifies three issuer source addresses.
  [Migration status](docs/rke2-cilium-migration-status.md) reports all six nodes
  under Calico or Cilium intent, including stopped services and unavailable APIs.
- **Workload traffic:** the manual [RKE2 network smoke](docs/rke2-operations.md#workload-network-smoke)
  tests DNS, Pod and Service traffic, and policy allow/deny using a disposable fixture.
- **Worker diagnostics:** [temporary diagnostic packages](docs/rke2-operations.md#worker-diagnostic-tools)
  install `tcpdump` or `traceroute` on workers and remove only tools installed by this operation.
  [Package sources](docs/rke2-operations.md#diagnostic-package-sources) default to the worker's
  reviewed repositories. The Rocky 10.2 Vault requires explicit inventory selection.
  Use the [failure stages](docs/rke2-operations.md#package-and-recovery-checks) to diagnose a blocked plan or apply.
- **Calico MTU canary:** fixed [plan/manual apply and success-only rollback](docs/rke2-calico-mtu-canary.md)
  qualify an exact-file SELinux repair on one selected server. GitLab owns the
  same-pipeline artifact handoff; failed or uncertain apply requires separate
  recovery review. Offline coverage does not establish live repair or CNI readiness.
- **Security assessment:** fixed [kube-bench preparation and assessment](docs/rke2-kube-bench.md)
  routes run the pinned scanner on every node and collect private report-only
  findings using Rancher's pinned RKE2 CIS 2.0 configuration. Incomplete execution
  fails; API exclusions and manual/effective-configuration review remain explicit.
- **API audit logging:** optional [Metadata-only auditing](docs/rke2-operations.md#api-audit-logging)
  stages a protected policy before server configuration, using RKE2's native log
  rotation and the existing serial convergence workflow. Private inventory selects
  it with `rke2_audit_enabled: true`; verify actual events and retention capacity.
- **Ingress selection:** `platform_ingress_controller: none` installs neither
  bundled Traefik nor platform Kong. Existing bundled Traefik uses the fixed
  [plan/manual removal and explicit recovery routes](docs/rke2-ingress-none.md),
  with all-server guards, serial restarts and verified resource absence.
  Fresh migrations reject unqualified HelmChart startup changes before journal
  creation or configuration writes. Separate [chart preparation](docs/rke2-ingress-none.md#separate-chart-preparation)
  reports missing native globals and offers a guarded manual update for kube-vip
  and the declared deployment Runners before migration.
- **Bootstrap:** both plan and apply require the shared all-node pristine/source
  preflight before host mutation: strict node-side HTTPS, RPM signing-key hash,
  and explicit registry API probes. Required node trust must already be installed.
  API success does not qualify image pulls, token exchange, RPM dependencies, or
  Helm jobs. Follow [source preflight](docs/rke2-operations.md#bootstrap-source-preflight)
  and the separately approved [Rocky CA trust procedure](docs/rocky-ca-trust.md).
- **Host aliases:** prepare the complete cluster separately through the fixed
  [aliases-only plan/apply routes](docs/rke2-host-aliases.md), with all-node guards,
  a zero-change post-check, and node NSS verification. Bootstrap does not repair
  aliases. [Pod DNS and Helm repository trust](docs/rke2-operations.md#static-dns-for-pods)
  are separate private-inventory selections. Clusters without upstream DNS select
  `rke2_coredns_forward_enabled: false` for Kubernetes and static records only.
- **Convergence:** use the fixed [RKE2 operations](docs/rke2-operations.md) with
  core-health gates, serial control-plane apply, enabled add-on smoke, and zero-change
  post-checks. [Progress and phase timings](docs/rke2-operations.md#rke2-progress-and-timings)
  accompany the existing per-host summary.
  [Execution batches](docs/rke2-operations.md#execution-batches) parallelize check-mode
  hosts and permit inventory-selected worker pairs; worker apply defaults to one.
  [Transport and authorization batching](docs/rke2-operations.md#transport-and-authorization-batching)
  reduce repeated SSH/Ansible overhead while preserving native authorization checks.
  [RPM metadata-signature checking](docs/rke2-operations.md#rpm-repository-trust)
  defaults on; any explicit private boolean exception retains package signatures,
  key pins, and HTTPS.
- **Storage:** [storage-check/apply](docs/storage-check.md) select one literal
  RKE2 storage host. Apply requires a fresh check, the storage role, a second real
  apply with zero changes, and read-only mounted-state verification. Private CI
  owns per-node confirmation; interruption is not rollback.

Initial OpenBao storage preparation has separate fixed
[`openbao-storage-check`](docs/storage-check.md#openbao-storage-preparation)
and `openbao-storage-apply` routes: exactly three storage-only hosts, one selected
per invocation. Separately approved apply reuses the guarded storage sequence,
including real second-apply idempotence and mounted-state verification.

Optional [deployment Runners](roles/rke2_gitlab_deployment_runners/README.md)
add isolated `apps` and `platform` acceptance profiles, externally owned RBAC,
NetworkPolicies and native Pod admission. [Runner-only CI routes](docs/rke2-operations.md#deployment-runner-acceptance-foundation)
apply their configuration without base RKE2 convergence. Their empty default preserves the
existing Runner. Real job/API acceptance is separate from read-only Ansible smoke;
the initial permissions cover fixed canaries, not general application deployment.
For a temporary registry-free job image, use the documented
[manual preload and Zot handoff](roles/rke2_gitlab_deployment_runners/README.md#temporary-manual-image-preload)
with the private `if-not-present` exception; the public pull-policy default stays `always`.
An optional [job-Pod DNS lookup order](roles/rke2_gitlab_deployment_runners/README.md#optional-job-pod-dns-lookup-order)
setting lets private inventory select `ndots` without changing cluster DNS or network policy.
Optional [additional apps job images](roles/rke2_gitlab_deployment_runners/README.md#additional-apps-job-images)
and [platform job images](roles/rke2_gitlab_deployment_runners/README.md#additional-platform-job-images)
extend their respective build-image allowlists with exact digest references.

See the [legacy in-cluster Runner](roles/rke2_gitlab_runner/README.md) for private
Helm repository and checkout-origin overrides, and the docs index for
[host Runner offline preload](docs/README.md#services).

### OpenBao

- **CI preparation and inactive staging:** the four fixed
  [OpenBao preparation routes](docs/openbao-preparation.md) select the complete
  canonical three-host Rocky cluster. Host preparation combines bootstrap/base
  OS, Podman and the lifecycle helper without storage convergence; staging uses
  the pinned public validation CA and existing pristine playbook. All applies
  require fresh checks and zero-change post-checks, with complete phase evidence.
- **CI initial deployment:** thirteen fixed [PKI preparation, issuance and bootstrap routes](docs/openbao-initial-deployment.md)
  include ten per-node PKI routes. Fresh installs use prepare → request → offline
  signing/transfer → file-only install → isolated test → whole-cluster bootstrap.
  Prepare/install require real zero-change second actions; test publishes exact
  readiness after owned cleanup, with a readiness-only post-check. The real unit
  stays inactive/masked until bootstrap. Combined activation remains for existing
  consumers. Fixed CA/trust/status inputs and complete phase evidence bind each
  operation; attended initialization/unseal stays separate. This does not qualify
  renewal, helper updates, active migration or live service activation.
  An explicitly approved [SSH-local completion check](roles/openbao_status/README.md#ssh-local-bootstrap-completion)
  supports controllers without direct backend HTTPS access, retaining strict
  cluster checks and transient leader-only status-token delivery. CI SSH keys
  follow the delegated destination and port; publish matching config/CI pins.

**Never run ordinary `playbooks/openbao.yml` staging against an active or
initialized cluster**, including as an idempotency check. Use the fixed active
maintenance and acceptance procedures.

- [Edge plans](docs/operator-runbook.md#openbao-edge-plans) bind the complete
  three-host cluster, clean committed source/private inventory, live evidence,
  and execution lane for 1800 seconds. Commit readiness as exactly `true` before
  planning. HAProxy and Keepalived activation each require separate exact TTY
  approval or a matching same-pipeline protected manual CI job. Activation
  verifies staged configuration, CA, SELinux, and firewall state without repair.
  Operator plans stay outside Git in owner-only storage; CI uses restricted artifacts.
- An optional [active SSH status entry](roles/openbao_status/README.md#ssh-local-active-status)
  supports SSH-only controllers. Edge activation and smoke use a
  [fixed RKE2 worker probe](roles/openbao_haproxy/README.md#ssh-worker-probes)
  for token-free frontend/VIP HTTPS, with pre-existing pinned CA trust and separate
  management-source policy. These host-network checks do not qualify Pod access.
- **Worker CA preparation:** fixed CI `openbao-probe-ca-plan/apply` routes
  [install and verify the public chain](roles/openbao_haproxy/README.md#worker-ca-preparation)
  on that worker before edge planning, using the existing reviewed-CA action and
  a zero-change post-check. No manual certificate copying is required.
- **VIP-only client networks:** the explicit
  [`openbao_edge_vip_only` mode](roles/openbao_haproxy/README.md#vip-only-client-networks)
  checks each HAProxy locally, then qualifies external access through Keepalived's
  VIP. A separate stopped-only preparation pipeline adds the reviewed loopback ACL;
  activation plans never repair configuration.
- Preserve the reviewed [firewall lifecycle and policy](docs/firewalld.md#haproxy-and-keepalived-lifecycle).
  Disabled firewalld still requires permanent-rule validation but provides no
  host-firewall enforcement; it is not equivalent security. Enabling enforcement
  requires separate approval.
- Follow [VIP acceptance](docs/operator-runbook.md#openbao-vip-acceptance) for
  network, peer VRRP, anti-spoofing, and duplicate-address prerequisites.
  `smoke-openbao` is direct-node/all-three-HAProxy **pre-VIP** smoke.
  `smoke-openbao-vip` requires successful activation and a reviewed
  [active desired-state handoff](docs/operator-runbook.md#required-desired-state-handoff-before-vip-smoke),
  then verifies service state, exact single ownership, strict TLS, resolution, and
  cluster identity. CI needs a new pipeline on the pushed handoff revision.
  [DNS infrastructure is optional](docs/private-workflow.md#openbao-without-dns);
  service-hostname certificate identity remains required.
  Direct-node CI checks also need canonical node mappings in the job container;
  existing Docker Runners use the reviewed
  [static-host update](roles/gitlab_runner/README.md#update-existing-static-host-mappings).
- Exclude concurrent lifecycle work. Plans are consumed before final preflight;
  retained guards require [reviewed recovery](docs/operator-runbook.md#openbao-edge-guard-recovery),
  never consumed-record deletion or plan reuse. Activation rollback is limited to
  the selected edge service; unknown or unreachable hosts remain unverified.
  The separately approved
  [HAProxy failover/restore check](docs/openbao-failover.md) has an explicit
  retained-record recovery route; a failed proof remains failed after restoration.

Standalone dev acceptance has no monitoring-stack dependency; production
monitoring remains required. Keep traffic acceptance-only until administrator,
audit-rotation, and recovery gates pass and normal onboarding is separately
authorized. The [standalone endpoint release](docs/operator-runbook.md#standalone-dev-endpoint-release)
closes with activation, handoff, VIP smoke, a separately approved HAProxy-owner
failover/restore check, and named-administrator handoff. It does not establish
production/DR readiness or RKE2 workload secret integration.

### Registry

The fixed [registry operations](docs/registry-operations.md) cover fresh host,
storage, dormant Zot, client trust, directory-based PKI and acceptance through
plan/manual GitLab jobs. Private keys remain on the registry host; offline
approval/signing separates request export from certificate activation. Full
registry smoke writes test artifacts. The filesystem lane is initial-issue only.
Staging prepares the selected rootful image before PKI. A separate
[stopped image-source repair](docs/registry-operations.md#stopped-image-source-repair)
handles the exact failed initial Zot 2.1.17 case before a new request/signing cycle.
Authenticated staging and smoke can use protected CI htpasswd/password Files;
inventory owns the policy, and htpasswd copying suppresses logs and diffs.
Client enrollment supports an active registry: the complete private client group
passes shared host-alias/cloud-init guards before alias, tool or CA writes, with
post-apply NSS verification and a zero-change client post-check. See
[Client Enrollment](docs/registry-operations.md#client-enrollment) for empty-alias
removal semantics and the separate Runner-container and TLS acceptance gates.

### Monitoring

The [initial etcd host preparation](docs/monitoring-etcd-host-preparation.md)
has a separate [read-only CI inspection](docs/monitoring-etcd-host-preparation.md#read-only-ci-inspection)
for the complete cohort before readiness selection. Successful observation does
not authorize preparation or qualify current package availability. The preparation entry
prepares tooling, Podman and the pinned image before PKI/staging, preserving
disabled firewalld. Later runtime preparation still requires active firewalld.

The separate [native source observation](docs/monitoring-etcd-host-preparation.md#native-source-observation)
reports DNF configuration before plugins or metadata, so private repository
policy can be reviewed without guessing from the OS release.
Metadata rejections report file type, numeric ownership and permissions alongside
the hashed path identity to guide diagnosis.
The observer fingerprints plugin-specific settings without imposing a shared
plugin schema or loading installed plugins.
Normal [Rocky base OS configuration](roles/common/README.md#dnf-variable-permissions)
maintains the existing infrastructure variable file's permissions before packages.
The [preparation CI pair](docs/monitoring-etcd-host-preparation.md#approved-host-preparation)
qualifies package sources before the existing preparation check/apply, real
zero-change replay and post-check. Private readiness and live action remain
separate approvals.
For [Podman 6.1.4](docs/monitoring-etcd-host-preparation.md#podman-6-single-image-store)
apply verifies the etcd image in the dedicated XFS store.

The initial [etcd certificate workflow](docs/monitoring-etcd-pki.md) provides
fixed single-host preparation, target-local request, authenticated file-only
installation and read-only status. It reuses the offline exchange, verifies real
preparation/install replay, and keeps service consumption and activation separate.
The separate [stopped etcd handoff](docs/monitoring-etcd-stopped-stage.md)
authenticates all three installed identities and their common CA before publishing
the existing bundle and non-installable Quadlet, with exact zero-change replay.
The separate [isolated etcd validation](docs/monitoring-etcd-validation.md) route
checks prerequisites and tests client/peer TLS using temporary target-local copies
and disposable singleton data. Runtime/security preparation and real-cluster
bootstrap remain separate.
An opt-in [local image proof](docs/monitoring-etcd-validation.md#opt-in-image-backed-proof)
exercises the pinned image's TLS, cleanup and runtime-cap paths with synthetic PKI.
The separate [stopped runtime preparation](docs/monitoring-etcd-runtime-preparation.md)
route prepares empty-data ownership and SELinux/firewall policy using preinstalled
tooling, with real zero-change replay and no systemd or bootstrap actions.

The replacement monitoring stack remains gated. The focused
[monitoring HAProxy role](roles/monitoring_haproxy/README.md) verifies bundle
contents and metadata against reviewed inputs before reuse, including in check
mode; drift is rejected rather than repaired. This does not establish full-stack
deployment or dev GitLab qualification.
The [PostgreSQL/Patroni staging role](roles/monitoring_postgres/README.md) validates
all three targets before publishing only a stopped configuration and Quadlet.
It requires an explicit private backend port distinct from HAProxy's public
`5432`, and server certificates covering both direct node and shared service names.
Bootstrap and activation remain unavailable; the pinned runtime's quorum-validator
and peer REST hostname-verification limitations must be resolved first.
The host-native [Alloy role](roles/grafana_alloy/README.md#loki-tls-inputs) supports
separate Loki mTLS file references with early input/file checks. The shared
[PKI role](roles/pki_host_local_certificate/README.md#initial-client-request-and-staging)
supports issue-only client requests and authenticated immutable staging. Alloy's
[guarded initial start](roles/grafana_alloy/README.md#guarded-initial-start) consumes
those direct paths with signed inventory binding and failed-start recovery.
The [fresh Alloy installation workflow](docs/alloy-initial-install.md) includes
fixed playbooks for boundary review, separate filesystem client-PKI preparation
with native read-only request readiness, initial issue/staging, stopped
installation, process preparation and first start.
Its [read-only renewal preflight](roles/grafana_alloy/README.md#read-only-renewal-preflight)
authenticates the first predecessor and all configured writers, reporting validity under
the existing locks before a future renewal handoff.
Renewal, overlap enforcement and full monitoring delivery qualification remain pending.
The [monitoring certificate policy](docs/pki-exchange-setup.md#monitoring-pki-direction)
selects 2192-day leaves and routine rotation around year five; issuer validity
and the complete rotation workflow still require qualification.

## Repository Family

| Repository | Purpose |
| --- | --- |
| [`platform-template-builder`](https://codeberg.org/rch/platform-template-builder) | Builds reusable Proxmox VM templates. |
| [`platform-infra`](https://codeberg.org/rch/platform-infra) | Provisions infrastructure with OpenTofu. |
| [`platform-config`](https://codeberg.org/rch/platform-config) | Configures hosts and services with Ansible. |
| [`platform-k8s-bastion`](https://codeberg.org/rch/platform-k8s-bastion) | Owns bastion runtime commands and operator tools. |
| [`platform-tools`](https://codeberg.org/rch/platform-tools) | Provides shared human and CI tools, including PKI exchange. |
| `platform-ci` | Composes public diagnostics, acceptance, and guarded CI operations. |
| `platform-private` | Holds real environment bindings and non-secret configuration. |
| `platform-plans` | Holds working plans and environment-specific operational notes. |
| [`platform-docs`](https://codeberg.org/rch/platform-docs) | Documents architecture and operations across repositories. |

## Documentation

The [documentation index](docs/README.md) covers setup, service guides, PKI,
storage, RKE2, OpenBao, migrations, and development. Start with the
[operator runbook](docs/operator-runbook.md) for a rollout or the
[development guide](docs/development.md) for repository work.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
