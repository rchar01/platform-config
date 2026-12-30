# RKE2 Changes

Read [RKE2 operations](../rke2-operations.md) and the affected
[role](../roles.md#rke2). Apply these rules to shared scripts, callbacks,
inventory plugins, validators and playbooks as well as role tasks. Keep
optional workflows outside ordinary convergence. Exclude concurrent changes.

## Cluster Convergence

- Both [bootstrap routes](../rke2-operations.md#bootstrap-source-preflight)
  require pristine state and strict node-side source checks before writes,
  even in check mode. Preserve key HTTP 200 and in-memory SHA-256, unique
  registry v2 probes and preinstalled trust. Never infer pull or solver
  success. The private boolean [RPM exception](../rke2-operations.md#rpm-repository-trust)
  changes only metadata signatures for common and version repositories.
  Keep HTTPS, key checksum/fingerprint, package signatures and exact RPMs.
- [Execution batches](../rke2-operations.md#execution-batches): task-only
  cohort admission before dependencies; linear fatal server then worker plays.
  Check all hosts per play with bounded forks. Apply servers serially, workers
  in strict inventory-equal integer batches of one (default) or two. Pairs
  require enabled/started intent and all-member readiness. Preserve add-on
  order, zero-change gates and [observational timings](../rke2-operations.md#rke2-progress-and-timings)
  including incomplete and skipped phases. No raw results or credentials.
  Earlier site plays remain outside admission. Node Ready does not prove
  workload recovery. Check can stage temporary repository helpers.
- [Aliases](../rke2-host-aliases.md): snapshot transport before inventory;
  require full disjoint roles and nonempty aliases. Reuse common's entries
  only after all-node path, marker, conflict and cloud-init guards. Preserve
  prediction, fresh check, apply, zero-change post-check and node NSS proof.
  No retries, rollback, path selectors or repair during bootstrap.
- [CoreDNS](../rke2-operations.md#static-dns-for-pods): preserve chart and
  plugin pins, cluster-domain prepend, empty static defaults and strict
  cohort-wide forwarding boolean. False requests management even with no
  hosts. Guard all servers before dependencies; bootstrap server alone writes.
  Preserve unmanaged customizations; reset owned empty values without deletion.
  Confirm HCC, Corefile, Pod spec and rollout after base and before add-ons.
- [Audit](../rke2-operations.md#api-audit-logging): strict opt-in server Metadata
  policy, protected log directory and root `0600` policy before selection.
  Preserve rotation defaults, override rejection, check behavior and restart
  notification. Verify events on each server separately. Smoke reads declared
  `node-label` entries even in check mode; allow extras but never repair labels.

## Network and Ingress

- [CNI guard](../rke2-operations.md#cni-convergence-guard): keep Calico default,
  namespaced defaults and inventory precedence. Check all servers before base
  dependencies in the playbook. Role-only checks follow meta dependencies.
  Reject installed selector changes, partial or ambiguous YAML/fragments and
  path/service overrides. Protect token-bearing inputs. Never add a bypass.
- [Installed Cilium](../rke2-cilium-migration.md#installed-profile-guard):
  plain `cilium` requires the canonical role file, protected bootstrap handoff
  and fresh six-member agreement before and after base convergence and in smoke.
  Keep ordinary checks read-only. Requalify the embedded chart, native render,
  images and active settings together when changing the supported release.
- [Cilium preflight](../rke2-cilium-migration.md) and [policy checks](../rke2-cilium-migration.md#calico-policy-check)
  stay read-only. Keep pinned Calico and native none ingress, complete node
  evidence, server API/quorum agreement and authenticated chart ownership.
  Failed, missing or paginated reads cannot prove absence. Preserve exact
  HelmChart UID and both native false flags for install Job ownership without
  changing workload checks. On the pinned profile (BGP disabled, VXLAN always),
  the only admissible [BGP configuration](../rke2-cilium-migration.md#review-a-bgp-configuration-blocker)
  is one cluster-scoped `default` with the exact two-field spec, matching
  served v1 CRD defaults and no BGP peers or filters. Empty or omitted specs
  still block. Preserve actual counts, independent blockers, fixed path
  layouts, bounded labels and allowlisted failures at both ends.
  Keep four typed policy reads, exactly four Deployment Runner specs and six
  verified tunnel owners in numeric address order. Never equate Calico IPAM
  with PodCIDRs. Require per-host final assertions.
- [Status](../rke2-cilium-migration-status.md) collects independent service,
  selector, file and local strict-TLS evidence across three servers and three
  agents without up-front ping. Report partial evidence before final gates.
  Unknown SSH state says nothing about power. Never authorize migration.
- [Qualification](../rke2-cilium-migration.md#passive-qualification) requires
  the six-node Calico inventory, strict local API reads, agreement on all three
  servers and zero changes. Inspect servers directly: delegated task labels can
  disclose SSH addresses. Preserve the canonical image pins, Node identities
  and exact allocation owners. Keep active tests and recovery separate.
- [MTU canary](../rke2-calico-mtu-canary.md): only one selected server does
  target I/O. Preserve complete cohort, identical paths, clean source/private/
  image/project/pipeline identity, 1800-second plans and original UUID.
  Recheck after final reads and in native guard. Restrict changes to exact
  regular-file mapping/type, guard generation and metadata, retain receipts
  and require bounded reconciliation, real replay and post-check. Roll back
  only completed same-pipeline applies. No retries, cleanup or adoption.
- [Ingress](../rke2-ingress-none.md): preserve `traefik` default, `kong` and
  `none`. Guard all servers before roles and actively check absence. Keep all
  three journal-bound helpers byte-identical. Preserve pinned executable,
  process, chart bytes, strict typed pagination, defaults and ownership
  checks. Validate startup globals, native opt-outs and source/live agreement
  before journals. Require empty consumer scope, all-host staging, serial
  restarts, actual quorum and independent teardown checks. Preserve Gateway
  definitions. Recovery is forward-only. No generic uninstall or stripping.
- [Chart preparation](../rke2-ingress-none.md#separate-chart-preparation)
  requires absent journals, fresh admission and exact bootstrap-owned sources.
  Add only missing nonempty globals. Preserve unrelated bytes and metadata.
  Verify Addon/checksum, current Job and Pod with identical generated proxy
  environment, actual Klipper apply, strict VIP TLS, full health, real replay
  and post-check. Retain partial writes; no chaining, repairs or rollback.
- [Network smoke](../rke2-operations.md#workload-network-smoke) is a manual
  writer. Keep Calico preflight read-only. Use canonical server, fresh
  namespace, two actual workers, fresh addresses and healthy controls. Only
  connect timeout on a literal address proves denial. Delete by UID and
  verify absence.

## Add-ons and Assessment

- Before touching Kyverno or its launcher read the
  [controller and CI contracts](../../roles/rke2_kyverno/README.md).
  Keep installation separate from convergence and policy deployment.
- [Worker tools](../services/rke2/worker-diagnostic-tools.md): only tcpdump
  and traceroute. Validate worker-only SSH maps, effective sources before
  and after plugins and sack loading, status before decoding, bounded plans
  and allowlisted diagnostics. Preview all workers before any transaction.
  Preserve existing packages; remove only receipt-bound installations. Keep
  pending evidence, real replay, final assertions and zero-change post-check.
  Never substitute sources. Retain explicit Vault versus configured source
  selection, private non-production HTTP approval, signed RPM and dependency
  checks, fresh cache, bounded direct reads and shared deadline. No services.
- [Kube-bench](../rke2-kube-bench.md): keep fixed release and bundle identities,
  both archive and installed-byte checks, exact no-match adapter, genuine
  command-error rejection, immutable parallel bundle and retained 1.9 state.
  Require full admission before preparation, real replay and post-check.
  Assessment never prepares. Require fresh private reports, native `cis-2.0`,
  all 131 controls and explicit eleven API skips. Findings are report-only;
  coverage or execution errors fail. No API credentials or workloads.
- [kube-vip](../../roles/rke2_kube_vip/README.md) and
  [legacy Runner](../../roles/rke2_gitlab_runner/README.md): standalone smoke
  loads optional defaults separately without dependencies. Test omitted defaults.
  Retain paired bounded regular-file chart CA source/SHA, decoded `repoCA`
  digest and strict TLS. Private repository overrides keep indexed versions
  and image pins. HTTPS clone origin affects checkout only.
- [Deployment Runners](../../roles/rke2_gitlab_deployment_runners/README.md):
  preserve empty defaults, separate identities, projected job tokens, external
  ownership of all namespaces, RBAC, policies and Fail/Deny admission. Require
  complete disjoint scope, all-server source and ownership checks before either
  profile writes. Preserve dry-run probes, retained-Pod inspection, smoke,
  standalone routing and exact check-mode comparisons. No automatic revocation
  on omission. Manager authority includes its job identity.
- Preserve profile-specific digest allowlists, shared image acceptance,
  cross-profile rejection unless explicitly shared and helper/init/service
  restrictions. Keep manager `Always`, executor singleton pull policy, optional
  strict integer `ndots` and Apps-only exact egress and Secret-create opt-ins.
  CREATE cannot be name-bound. Normalize only pinned Helm defaults; compare
  remaining spec, source and CA digest. Keep [authorization probes](../../roles/rke2_gitlab_deployment_runners/README.md#batched-authorization-verification)
  sequential in one invocation: validate before I/O, bound and reap every
  child, preserve identity, arguments, timeout and rc/stdout semantics, fail
  on missing probes and suppress native output.
