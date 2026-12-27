# RKE2 Configuration

See the [repository workflow](../../README.md) for inventory and deployment.

For temporary `tcpdump` or `traceroute` installations, use the separate
[worker diagnostic tools operation](../../docs/rke2-operations.md#worker-diagnostic-tools).
Only that operation reads `rke2_worker_diagnostic_packages` and the optional,
mutually exclusive source settings
[`rke2_worker_diagnostic_use_rocky_vault`](../../docs/rke2-operations.md#diagnostic-package-sources)
(default `false`) and
[`rke2_worker_diagnostic_http_mirror`](../../docs/rke2-operations.md#http-mirrors-for-development)
(default empty). HTTP requires explicit non-production approval. Use HTTPS
in production.

## Execution Batches

The shared `playbooks/rke2.yml` runs check-mode server and worker plays one after
the other, with hosts within each play running concurrently up to Ansible's fork
limit. Normal control-plane apply is always one node at a time. Worker apply uses
the inventory-owned `rke2_worker_batch_size`, a strict integer `1` (default) or `2`.
Declare the same value for the complete cluster, including control-plane nodes;
strings, booleans, percentages, lists and other integers fail before dependencies.
Defaults resolve separately from inventory. Check mode does not use the apply
batch size, but still validates its type and cohort agreement.

Selecting `2` requires enabled/started worker intent on every inventory worker.
All members of a pair must pass the existing local service and Kubernetes Node
Ready gates before the next pair can proceed. Failure stops advancement, without
rolling back work already performed on the pair. Parallelism includes the base
role dependencies, firewall/trust changes, package operations and possible worker
reboots/restarts. There is no automatic cordon, drain or PDB-aware eviction;
review workload placement, replicas and spare capacity before selecting pairs.
Node readiness is not application recovery or a workload-availability guarantee.

These settings apply to the shared playbook's bootstrap, convergence, direct and
`site.yml` invocations. Earlier `site.yml` plays remain outside its admission
barrier. Check mode preserves existing behavior: it predicts configuration writes
and skips RKE2 service actions, but repository-policy validation still stages and
cleans up a protected temporary helper. It is not a filesystem-read-only run.
Add-on phases remain ordered after base convergence; existing smoke and zero-change
post-check requirements remain. See [RKE2 Operations](../../docs/rke2-operations.md#execution-batches)
for qualification and reporting limits.

## CNI Selection

Calico remains the default. The [CNI guard](../../docs/rke2-operations.md#cni-convergence-guard)
blocks installed selector changes. Plain `cilium` additionally requires the
[owned installed profile](../../docs/rke2-cilium-migration.md#installed-profile-guard)
on all six members. Ordinary convergence cannot install it or admit a fresh join.

## Externally Managed Kong

`platform_ingress_controller: none` keeps bundled Traefik and platform-managed
Kong disabled. Optional `rke2_external_kong: {}` is empty by default. An explicit
cohort-equal declaration admits an independently managed Kong installation during
ordinary convergence and its smoke checks:

```yaml
platform_ingress_controller: none
rke2_external_kong:
  class: kong
  controller: ingress-controllers.konghq.com/kong
  prerequisites_release: gateway-prerequisites
  prerequisites_namespace: platform-system
  release: gateway
  namespace: applications
```

All six fields are required. Names are literal DNS labels: release names are at
most 53 characters; namespaces and class at most 63. The two release owners must
be distinct. The class must be non-default, match the exact controller/spec and
belong to the prerequisite Helm release. Controller resources must belong to the
application Helm release; Pods and ReplicaSets require an observed controller
owner chain with matching UIDs. Helm release annotations, instance/managed-by
labels and namespaces must agree. Names or labels alone do not authorize admission.

Retained Traefik, native AddOn/HelmChart ownership and undeclared Kong still block
convergence. The declaration does not install, adopt, delete or qualify readiness
of external resources. Removing it requires external resources to be absent again.

The shared API-only absence entry is strict unless an ordinary caller explicitly
admits the declaration. Migration/recovery helpers and Cilium preflight retain
strict ingress-absence semantics; the declaration is not a migration exception.
