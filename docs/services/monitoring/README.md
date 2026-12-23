# Monitoring Status and Run Order

**Combined deployment and smoke are blocked.** Individual components have
separate entry points. Check the source of the certificates before selecting
an etcd procedure. Both paths require the complete three-member inventory;
some PKI actions select one literal member within it.

## Target-Local etcd Keys

1. [Inspect prerequisites, review sources and prepare hosts](../../monitoring-etcd-host-preparation.md)
   before PKI. Inspection can succeed with readiness false. Preparation requires
   approval and leaves firewalld disabled.
2. [Prepare, request, sign offline and install](../../monitoring-etcd-pki.md)
   for each member. Verify authenticated status before consuming the files.
3. [Publish stopped sources](../../monitoring-etcd-stopped-stage.md) on all
   three. Verify a real zero-change replay and stopped-state post-check.
4. [Isolated validation](../../monitoring-etcd-validation.md) uses temporary
   singleton instances. [Runtime preparation](../../monitoring-etcd-runtime-preparation.md)
   is separate and requires an approved transition to active firewalld and
   enforcing SELinux. Neither step starts the production service.

**Stop here.** Target-local bootstrap needs a separate handoff. Never supply
dummy controller keys or use the following procedure to continue this path.

## Controller-Source etcd

**Never use staging to check an active cluster.** The
[staging playbook](../../../playbooks/monitoring-etcd.yml) stops and disables
etcd on all three members. For an active cluster use the read-only status
command below. For a fresh cluster, review the [role inputs](../../../roles/monitoring_etcd/README.md)
and [inventory gates](../../inventories.md#monitoring) before proceeding.
Run Make from the controller. Each write and readiness change needs separate
authorization.

### Stage the Inactive Foundation

Confirm the mounted storage, controller PKI, managed firewall and SELinux
requirements. Set `monitoring_etcd_orchestration_ready: true` only for this
inactive contract. Inspect check-mode output before approving the apply.

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd.yml LIMIT=monitoring
```

### Verify the Staged Members

Confirm all three members are stopped and disabled. Set the exact
`monitoring_etcd_data_mount_source` and authorize read-only inspection with
`monitoring_etcd_bootstrap_preflight_ready: true`. Require pristine XFS data
mounts, matching bundles and a consistent cluster signature.

```bash
make apply ENV=dev PLAYBOOK=playbooks/maintenance/monitoring-etcd-bootstrap-preflight.yml LIMIT=monitoring
```

### Bootstrap Once

Only after reviewing the preflight, set `monitoring_etcd_bootstrap_ready: true`
with the preflight gate still enabled.

```bash
make apply ENV=dev PLAYBOOK=playbooks/maintenance/monitoring-etcd-bootstrap.yml LIMIT=monitoring
```

The bootstrap command requires a real TTY and an exact approval containing all
three selected hosts and the observed cluster-signature digest. It reruns the
read-only preflight immediately after approval, starts all three members only for
initial formation, requires two stable mTLS health observations, and stops all
members before publishing completion markers. It does not enable etcd or
authorize Patroni. Do not retry after partial state; preserve the data and
diagnose it through a separately reviewed recovery procedure.

### Activate and Verify

After reviewing all three completion markers, set
`monitoring_etcd_activation_ready: true` and persist the initialized cluster:

```bash
make activate-monitoring-etcd ENV=dev LIMIT=monitoring
```

Verify successful activation, or check an already active cluster, with:

```bash
make status-monitoring-etcd ENV=dev LIMIT=monitoring
```

Activation requires another exact TTY approval. Any failed start, persistent
Quadlet transition, or final health gate restores the inactive Quadlet on every
reachable member. A successful activation is live and boot-enabled, but does not
authorize Patroni until the separate PostgreSQL implementation and acceptance
gates exist. Both commands require an explicit limit that selects exactly the
three monitoring hosts and no other inventory hosts. Activation is a one-shot
inactive-to-active transition: after success use status rather than rerunning
activation. If a host was unreachable or the transition left partial state,
reconcile that state through a separately reviewed recovery procedure before any
retry.

## Other Components

| Work | Current boundary |
| --- | --- |
| [PostgreSQL and Patroni](../../../roles/monitoring_postgres/README.md) | Stopped source files only. Native quorum and hostname checks still block activation. |
| [HAProxy](../../../roles/monitoring_haproxy/README.md) and [Keepalived](../../../roles/keepalived_vip/README.md) | Component-level checks do not qualify live ingress or failover. |
| [Alloy](../../alloy-initial-install.md) | Separate single-host initial start. Preflight does not renew a certificate. |
| [Garage, Loki, Mimir and Grafana tests](../../development/integration-tests.md#monitoring-storage-and-databases) | Disposable qualification only. |
| [OpenBao observers](#openbao-observers) | Require real monitoring endpoints. Separate from standalone dev OpenBao acceptance. |

Keep `monitoring_targets` empty until authenticated Loki and Mimir ingress,
source policy and a test collector are qualified. The retired combined stack
has no supported deployment path.

## OpenBao Observers

The external monitoring probes and the one native Alloy process on each OpenBao
host have a separate fresh-start workflow. It is not an OpenBao service
activation path and never initializes, unseals, joins, restores, promotes, or
changes either VIP. Recreate pre-start development VMs rather than adding legacy
state migration logic.

Keep `openbao_observers_activate: false` for the first convergence. Set
`openbao_observers_orchestration_ready: true`, `platform_external_probe_enabled:
true`, and `grafana_alloy_enabled: true` only after all three hosts have their
outside-Git CA, client identities, Garage credentials, exact PostgreSQL 18
client, authenticated monitoring VIP endpoints, and Mimir remote-write path.
The playbook requires all three canonical OpenBao hosts and derives every Alloy
service and configured probe timer state from the one activation selector.

```bash
make syntax-openbao-observers ENV=dev
make check ENV=dev PLAYBOOK=playbooks/openbao-observers.yml
make deploy-openbao-observers ENV=dev
# Run a second staged apply to confirm idempotency.
make deploy-openbao-observers ENV=dev
```

After staged configuration review, set `openbao_observers_activate: true` in
private inventory and run:

```bash
make deploy-openbao-observers ENV=dev
make smoke-openbao-observers ENV=dev
# Confirm active desired-state idempotency.
make deploy-openbao-observers ENV=dev
```

Observer smoke requires Alloy readiness, the exact RPM identity, native complete
configuration validation, successful blackbox results, active configured timers,
fresh evidence for any genuinely node-local VIP ownership collector, one
read-only PostgreSQL primary result, and one successful unambiguous Garage
PUT/GET/digest/DELETE canary on every observer. The public OpenBao-host example
does not claim node-local ownership of the monitoring VIP because that VIP is
owned by monitoring nodes. Observer smoke does not replace strict OpenBao status
or OpenBao HA smoke and is not a standalone dev acceptance prerequisite. Use
`smoke-openbao` before VIP activation and `smoke-openbao-vip` after it.
