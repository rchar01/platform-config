# Documentation

## Start Here

| I want to… | Read first | Then |
| --- | --- | --- |
| Run a local check without credentials | [Getting started](getting-started.md) | [Testing](testing.md) |
| Understand a checkout | [Architecture](architecture.md) | [Role catalog](roles.md) · [Glossary](glossary.md) |
| Change a playbook, role or script | [Contributor workflow](development.md) | [Task-specific rules](../AGENTS.md#task-specific-instructions) |
| Connect to an existing environment | [Private workflow](private-workflow.md) | [Inventory](inventories.md) · [Host bootstrap](ansible-host-bootstrap.md) |
| Plan a deployment | [Operator runbook](operator-runbook.md) | [Fixed operation catalog](operations/README.md) |
| Diagnose a failed check | [Troubleshooting](troubleshooting.md) | [Rebuild and recovery](rebuild.md) |

**Dev full-site runs are blocked.** Check [scope and lifecycle](operator-runbook.md#full-site-runs)
before running a playbook. A passing local test cannot authorize a live action.

## Configuration and Boundaries

- [Platform workflow](workflow.md): repository responsibilities and SSH handoff.
- [Private configuration](private-config.md) · [Secrets](secrets.md) · [Environment templates](../examples/private-config/README.md).
- [Storage check and apply](storage-check.md): one RKE2 host or one member of
  the [three-host OpenBao storage group](storage-check.md#openbao-storage-preparation).
- [Disposable storage acceptance](storage-volume-test.md): initialization,
  convergence and reboot on an isolated fixture only.

## Security and Networking

Start with [Security and trust](security/README.md) to choose between system
trust, controller exports and target-owned certificate exchange.
See [firewalld](firewalld.md), [Rocky CA trust](rocky-ca-trust.md) and
[PKI setup](pki-exchange-setup.md) for individual prerequisites.

## Services

### GitLab and Registry

- [GitLab CE](operator-runbook.md#homelab-bring-up) · [Host Runners](operator-runbook.md#gitlab-runners)
  · [First Runner self-bootstrap](gitlab-runner-self-bootstrap.md) · [Manual deployment](gitlab-runner-manual-deployment.md).
- [Registry deployment](registry-operations.md) · [Zot usage and smoke artifacts](registry.md)
  · [Operator certificate workflow](registry-host-local-pki-workflow.md).

### Kubernetes and Bastion

- [RKE2 operations](rke2-operations.md) · [Attended bootstrap](services/rke2/bootstrap.md)
  · [Artifact and egress matrix](rke2-egress.md) · [Host aliases](rke2-host-aliases.md).
- [Worker diagnostic tools](services/rke2/worker-diagnostic-tools.md) · [Kube-bench](rke2-kube-bench.md)
  · [Kyverno](../roles/rke2_kyverno/README.md) · [Cluster Runners](roles.md#rke2).
- [Removing ingress](rke2-ingress-none.md) · [Calico MTU canary](rke2-calico-mtu-canary.md)
  · [Cilium preflight](rke2-cilium-migration.md) · [Migration status](rke2-cilium-migration-status.md).
- [Bastion operator guide](k8s-bastion.md) · [Rocky 10.2 baseline](k8s-bastion-security-baseline.md)
  · [RBAC and pruning](k8s-bastion-rbac.md) · [Issuer staging](bootstrap-token-issuer-staging.md).

### OpenBao

- [Lifecycle and commands](operations/README.md#openbao) · [Artifact and egress matrix](openbao-egress.md)
  · [Host preparation and staging](openbao-preparation.md).
- [Initial deployment](openbao-initial-deployment.md) · [Attended ceremony](services/openbao/bootstrap.md)
  · [Active status and maintenance](operator-runbook.md#active-openbao-maintenance).
- [Edge activation and VIP](services/openbao/edge.md) · [Failover and recovery](openbao-failover.md)
  · [Kubernetes authentication](../roles/openbao_kubernetes_auth/README.md).

### Monitoring

Start with [component status and procedure selection](services/monitoring/README.md).
The controller-source and target-local etcd workflows have different prerequisites.

- [Host inspection and preparation](monitoring-etcd-host-preparation.md) · [Initial PKI](monitoring-etcd-pki.md)
  · [Stopped staging](monitoring-etcd-stopped-stage.md) · [Isolated validation](monitoring-etcd-validation.md)
  · [Runtime preparation](monitoring-etcd-runtime-preparation.md).
- [PostgreSQL staging](../roles/monitoring_postgres/README.md) · [Alloy initial install](alloy-initial-install.md)
  · [OpenBao observers](services/monitoring/README.md#openbao-observers).

## Operations

Use the [catalog](operations/README.md) for launcher scope and effects, the
[maintenance index](../playbooks/maintenance/README.md) for explicit lifecycle
actions and [migrations](../migrations/README.md) for one-time changes, including
[Rocky minor alignment](rocky-minor-alignment.md).

## Development

- [Contributing](development.md) · [Testing](testing.md) · [Writing tests](development/test-design.md)
  · [Focused checks](development/focused-tests.md) · [Opt-in integrations](development/integration-tests.md).
- Implementation rules: [hosts, registry, Runners and bastion](development/host-and-registry.md)
  · [RKE2](development/rke2.md) · [OpenBao](development/openbao.md) · [Monitoring](development/monitoring.md).
- [Project overview](../README.md) · [Agent instructions](../AGENTS.md) · [Bastion submodule](../vendor/README.md).
