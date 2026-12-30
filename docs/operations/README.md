# Fixed Operation Catalog

Use this reference to select a procedure, then read the linked guide **before
running it**. Each name is an operation accepted by
[`scripts/platform-config-operation`](../../scripts/platform-config-operation).
For controller Make targets use `make help` and the [operator runbook](../operator-runbook.md).
For local development use [Getting Started](../getting-started.md).

**Reading the tables:** the first column checks, predicts or observes. The
second column changes state and requires separate authorization. A dash means
there is no paired route. Both columns may contact hosts and write temporary
files or restricted reports. Plans may publish evidence. A plan with false
readiness never authorizes an action. Follow each guide's approval, expiry,
scope and replay rules. `CI` identifies the intended job environment; callers
must enforce review even when the launcher cannot verify approval.

All routes take an absolute inventory and controller-variable file visible
to the execution environment. Additional inputs such as `--node`, `--plan`
or a completion artifact are route-specific. Never substitute arbitrary
playbooks, limits or extra arguments. Stop on failure or incomplete evidence,
retain protected records and follow the owning recovery procedure. An
interruption does not undo earlier writes.

[Storage](#storage) · [Registry](#registry) · [RKE2](#rke2) · [OpenBao](#openbao) · [Monitoring](#monitoring)

## Storage

| Check | Action | Where, scope and effect |
| --- | --- | --- |
| `storage-check` | `storage-apply` | CI, one literal [RKE2 storage node](../storage-check.md). Check predicts; apply can initialize disks, repeats the real apply and verifies mounts. |
| `openbao-storage-check` | `openbao-storage-apply` | CI, one literal member after [three-host storage-only admission](../storage-check.md#openbao-storage-preparation). Same replay and mount gates. |

## Registry

Use [registry operations](../registry-operations.md#gitlab-deployment-sequence)
for GitLab job order. Stage one fresh registry. Keep the offline signer and
transfer separate. Client enrollment also supports an existing registry.

| Plan | Action | Scope and effect |
| --- | --- | --- |
| `registry-host-plan` | `registry-host-apply` | Registry: bootstrap and base OS. |
| `registry-storage-plan` | `registry-storage-apply` | Registry: disk preparation, second apply and mounted verification. |
| `registry-stage-plan` | `registry-stage-apply` | Registry: runtime, image, trust and dormant Zot. |
| `registry-clients-plan` | `registry-clients-apply` | All [clients](../registry-operations.md#client-enrollment): aliases, tools and trust. |
| `registry-pki-request-plan` | `registry-pki-request` | Registry: create a target-local key and export a signed request. |
| `registry-pki-activate-plan` | `registry-pki-activate` | Registry: import the signed response and activate. |
| `registry-smoke-plan` | `registry-smoke` | Registry and clients: **writes retained artifacts**, then checks for drift. |

## RKE2

Use the reviewed GitLab jobs with coherent inventory unless the procedure
specifies a standalone command. [Ordinary operations](../rke2-operations.md#fixed-operations)
apply servers before workers, then kube-vip and both Runner entries.
Smoke and zero-change post-checks follow. [Attended bootstrap](../services/rke2/bootstrap.md)
has a separate second-apply procedure.

| Plan or observation | Action | Scope and effect |
| --- | --- | --- |
| `rke2-host-aliases-plan` | `rke2-host-aliases-apply` | All nodes: [aliases and NSS verification](../rke2-host-aliases.md). |
| `rke2-bootstrap-plan` | `rke2-bootstrap` | Pristine cluster: [source checks](../rke2-operations.md#bootstrap-source-preflight) and base preview; action installs cluster and add-ons. Reboots possible. |
| `rke2-converge-plan` | `rke2-deploy` | Existing cluster: core health and token checks, then base and add-ons. |
| `rke2-deployment-runners-plan` | `rke2-deployment-runners-apply` | Full inventory, server plays: [deployment Runners only](../../roles/rke2_gitlab_deployment_runners/README.md). |
| `rke2-deployment-runners-smoke` | — | [Standalone CLI](../rke2-operations.md#deployment-runner-acceptance-foundation), full cluster ping, server plays: verify configured profiles and authorization. |
| `rke2-kyverno-plan` | `rke2-kyverno-apply` | All servers, first server writes the [Kyverno controller](../../roles/rke2_kyverno/README.md#gitlab-installation). |
| `rke2-worker-diagnostic-tools-plan` | `rke2-worker-diagnostic-tools-apply` | All Rocky agents: [install or remove approved diagnostic tools](../services/rke2/worker-diagnostic-tools.md). |
| `rke2-kube-bench-prepare-plan` | `rke2-kube-bench-prepare` | All nodes: install [pinned assessment tooling](../rke2-kube-bench.md). |
| `rke2-kube-bench-assess` | — | All prepared nodes: write private reports; findings alone do not fail the job. |
| — | `rke2-network-smoke` | Canonical server: [create and remove temporary workloads](../rke2-operations.md#workload-network-smoke) on two workers. |

### Network Changes

Use the entire declared cluster for admission. Read-only CNI observations
cannot authorize migration or prove completion.

| Plan or observation | Action | Scope and effect |
| --- | --- | --- |
| `rke2-ingress-none-prepare-plan` | `rke2-ingress-none-prepare-apply` | Bootstrap-owned [chart sources](../rke2-ingress-none.md#separate-chart-preparation): add missing globals before migration. |
| `rke2-ingress-none-plan` | `rke2-ingress-none-apply` | All servers: [journaled Traefik removal](../rke2-ingress-none.md), serial restarts and teardown verification. |
| `rke2-ingress-none-status` | `rke2-ingress-none-recover` | Inspect retained ingress records; separately authorized forward recovery only. |
| `rke2-cilium-migration-preflight` | — | Full [Calico predecessor](../rke2-cilium-migration.md) and server quorum inspection. |
| `rke2-calico-policy-check` | — | Three servers and three agents: inventory and ping, then [four Runner policies and six tunnel owners](../rke2-cilium-migration.md#calico-policy-check) through the first server. |
| `rke2-cilium-migration-status` | — | [Three servers and three agents](../rke2-cilium-migration-status.md): independent observations, possibly partial. |
| `rke2-cilium-migration-qualify` | — | [Passive Cilium prerequisites](../rke2-cilium-migration.md#passive-qualification) on all six Calico nodes, including admission dependencies and tunnel ownership. |
| `rke2-calico-mtu-canary-plan` | `rke2-calico-mtu-canary-apply` | One selected server: [MTU file SELinux policy](../rke2-calico-mtu-canary.md) and protected transaction evidence. |
| `rke2-calico-mtu-canary-rollback-plan` | `rke2-calico-mtu-canary-rollback` | Same server and pipeline, only after completed successful apply. |

## OpenBao

### Initial Deployment

Use [storage preparation](#storage), then the reviewed private group handoff.
These CI routes admit exactly three canonical members. PKI actions select one
literal `--node` per invocation. Follow [initial deployment](../openbao-initial-deployment.md)
through all three nodes; signing, transfer and [attended initialization and
unseal](../services/openbao/bootstrap.md) stay outside CI.

| Plan | Action | Scope and effect |
| --- | --- | --- |
| `openbao-host-plan` | `openbao-host-apply` | Cluster: [host, runtime and helper preparation](../openbao-preparation.md). |
| `openbao-stage-plan` | `openbao-stage-apply` | Cluster: pristine inactive staging only. |
| `openbao-pki-prepare-plan` | `openbao-pki-prepare` | One member: helpers, trust and CA. |
| `openbao-pki-request-plan` | `openbao-pki-request` | One member: create a signed request before offline signing. |
| `openbao-pki-install-plan` | `openbao-pki-install` | One member: authenticate and publish files, keeping the listener dormant. |
| `openbao-pki-test-plan` | `openbao-pki-test` | One member: disposable validation, listener selection and readiness publication. |
| `openbao-pki-activate-plan` | `openbao-pki-activate` | One member: existing combined activation consumers only. |
| — | `openbao-bootstrap-start` | Cluster: start sealed services after repeated preflight. No plan. |
| `openbao-bootstrap-complete-plan` | `openbao-bootstrap-complete` | Cluster: verify ceremony, audit and quorum; persist completion and boot enablement. |

### Active Service and Edge

Use all three active members except where noted. [Edge activation](../services/openbao/edge.md)
and [failover](../openbao-failover.md) each support their own attended or
protected CI flow. Keep approvals and evidence within the chosen flow.

| Plan or observation | Action | Where and effect |
| --- | --- | --- |
| `openbao-status` | — | Controller or CI: [strict active status](../../roles/openbao_status/README.md), optionally via approved SSH-local probes. |
| `openbao-restart-plan` | `openbao-restart` | CI, [rolling maintenance](../operator-runbook.md#active-openbao-maintenance): reject predicted changes, force restart one member at a time. |
| `openbao-converge-plan` | `openbao-deploy` | CI, rolling maintenance: allow reviewed same-version drift, no forced restart. Both rolling actions require final status and zero-change post-check. |
| `openbao-probe-ca-plan` | `openbao-probe-ca-apply` | CI: install [probe CA](../../roles/openbao_haproxy/README.md#worker-ca-preparation) on one disjoint worker only. |
| `openbao-haproxy-local-prepare-plan` | `openbao-haproxy-local-prepare` | CI: [stopped loopback ACL preparation](../../roles/openbao_haproxy/README.md#stopped-haproxy-local-preparation). |
| `openbao-haproxy-plan` | `openbao-haproxy-activate` | Publish a bound plan; activate and qualify all HAProxy listeners. |
| `openbao-smoke` | — | Controller or CI: direct service and all HAProxy paths before VIP activation. |
| `openbao-keepalived-plan` | `openbao-keepalived-activate` | Publish a new plan; activate backups first, verify VIP ownership. |
| `openbao-vip-smoke` | — | Controller or CI: verify ownership, TLS and resolution after [private handoff](../services/openbao/edge.md#required-desired-state-handoff-before-vip-smoke). |
| `openbao-haproxy-failover-plan` | `openbao-haproxy-failover` | One approved stop on the VIP owner, restoration and cluster smoke. |
| — | `openbao-haproxy-failover-recover` | Recover from retained records without a plan artifact; verify restoration. |
| `openbao-kubernetes-configure-plan` | `openbao-kubernetes-configure` | GitLab: [Kubernetes authentication](../../roles/openbao_kubernetes_auth/README.md), with delegation to one of three RKE2 servers. |

## Monitoring

All four routes require all three monitoring hosts. See [host preparation](../monitoring-etcd-host-preparation.md)
and [later lifecycle boundaries](../services/monitoring/README.md).

| Plan or observation | Action | Where and effect |
| --- | --- | --- |
| `monitoring-etcd-host-inspect` | — | CI: static prerequisites, no DNF or Podman invocation. |
| `monitoring-etcd-host-source-inspect` | — | Manual GitLab job: native source observation before plugins or metadata. |
| `monitoring-etcd-host-prepare-plan` | `monitoring-etcd-host-prepare` | GitLab: temporary metadata and package qualification; approved action prepares tooling, runtime and image, leaving etcd stopped. |
