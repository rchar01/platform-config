# OpenBao Changes

Identify the lifecycle first. Follow the linked guide for the exact pins,
inputs, approvals and recovery steps. Keep the supported fixed operations
and their evidence requirements separate. Exclude concurrent lifecycle,
security and out-of-band changes.

## Initial Deployment

- [Storage](../storage-check.md#openbao-storage-preparation) precedes service
  enrollment. [Host and staging](../openbao-preparation.md) use the complete
  disjoint Rocky cohort after private group handoff. No `container_hosts`
  requirement. Preserve mounted layouts, inactive intent, pristine data,
  orchestration readiness and absent edge/lifecycle guards. Host preparation
  disables root growth and common directory writes, then prepares Podman and
  helpers. Staging requires exact installed helpers and the fixed service CA
  binding. No storage, token, issuance, initialization or activation here.
  **Never run ordinary staging on initialized or active nodes.**
- [Initial CI](../openbao-initial-deployment.md): snapshot transport before
  inventory. Validate all three members and exact evidence per selected host.
  Keep destination address/port SSH maps, exact paired expression and legacy
  hostname-only support. Test actual delegated SSH precedence. Keep Git,
  service CA, four PKI trust inputs and completion-only status token separate.
  One literal member per filesystem ISSUE step. Preserve typed inventory TTL
  and signed expiry, request revalidation, separate signing/transfer, stopped
  masked custody and pristine Raft. No action selectors, migration, access
  provisioning, exchange creation or signing in Ansible.
- [PKI preparation](../openbao-initial-deployment.md#initial-pki-preparation):
  require descriptor-pinned native policy and signer verification before
  copies. Bound and protect all helper sources before hashing or loading.
  Preserve the three old helper bytes and independent pins for the new
  executable and certificate module. No runtime loading or generation from
  the old monolith. Reject partial trust, helper pairs, CA drift or retained
  lifecycle state before copies. Validate transfer UID and traversal. Keep
  planning observational and trust installation in its owning role context
  without dependencies. Require real replay and full request preflight.
- [Install and test](../openbao-initial-deployment.md#file-only-certificate-installation):
  authenticate current inventory, exact CA chain and expiry before publication.
  Reauthenticate replay and require a second real install and zero-change
  absent-ingress post-check. Keep the actual listener dormant until isolated
  proof succeeds. Use the exact preloaded loopback/tmpfs invocation, target
  key copies, strict peer leaf, typed health 501, clean exit and verified
  owned-CID/workspace cleanup. Never unmask the real unit for this proof.
  Retain uncertain cleanup. Select listener atomically and publish protected
  readiness last. Preserve receipt-bound task and helper bytes. Exact receipt
  skips retest; exact selection without a receipt repeats proof. Malformed
  receipts never fall back. Keep legacy combined activation replay, recovery
  and stop/remask behavior separate.
- [Bootstrap](../services/openbao/bootstrap.md): all three nodes; retain
  double-preflight and rollback for start, with no plan or check. Keep ceremony
  and unseal outside CI. Completion requires an actual zero-change check then
  normal apply. The [disposable image test](../../roles/openbao/README.md#disposable-image-proof)
  uses exact preloads, synthetic keys, private tmpfs and loopback. Keep bounded
  calls, owned cleanup and retained failed evidence. Distinguish clean exit
  from hard-cap nonzero exit without assuming one portable timeout code.

## Status and Probe Transport

- [Completion and active status](../../roles/openbao_status/README.md) have
  distinct false-by-default SSH options. Preserve all three pending signatures
  for completion and active markers for status. Authenticate installed CAs,
  node identity, strict local health and cluster agreement before token access.
  Deliver the limited controller token only to the active member, transiently
  over native SSH/sudo pipelining. Reject file retention, clear sensitive
  facts and preserve Raft/audit validation and legacy recovery. Rolling still
  needs controller access. Failover rejects SSH probe mode.
- [Worker probes](../../roles/openbao_haproxy/README.md#ssh-worker-probes):
  one private RKE2 worker outside activation scope. Preserve exact destination
  and key maps for three hosts plus optional worker. Bind worker identity,
  source address, native tools and protected pinned CA to both plans. Repeat
  checks before mutation. Keep management SSH sources separate from API ACLs.
  The worker-only [CA preparation](../../roles/openbao_haproxy/README.md#worker-ca-preparation)
  uses the fixed reviewed file and read-only verification, without tokens,
  global trust or services. Plans and smoke never install prerequisites.
- [VIP-only networks](../../roles/openbao_haproxy/README.md#vip-only-client-networks)
  require explicit cohort agreement and active SSH status. Keep non-root
  native SSH, loopback 8200, strict service-name TLS and unit/listener checks.
  External worker VIP and DNS checks remain mandatory. [Stopped preparation](../../roles/openbao_haproxy/README.md#stopped-haproxy-local-preparation)
  admits only uniform protected predecessor or successor state across all
  hosts. Add only the loopback rule, validate natively and publish manifest
  last. Require real replay and post-check. Never repair partial state.

## Edge and Recovery

- The [edge guide](../services/openbao/edge.md) owns the six fixed facade
  routes, plan schema, custody, readiness commit, approval, rollback and
  private handoff. Preserve source, evidence, project, pipeline, image and lane
  bindings, exact TTY versus manual CI approval, target-root guards and
  permanent consumption before final preflight. Never unlock uncertain
  records, edit inventory automatically or transfer activation between lanes.
- [HAProxy](../../roles/openbao_haproxy/README.md) activation selects only
  `activation_enable.yml` with built-ins. Bind observed SSH peer without
  become, dedicated public CA under `/etc/haproxy` outside private `:Z`,
  prospective domain access, SELinux port labels and firewall policy.
  Preserve ten strict path attempts with one-second delays and HTTP 200.
  Reset only its own failed latch after verified stop/disable. Require exact
  inactive and disabled rollback before release.
- [Firewalld](../firewalld.md#haproxy-and-keepalived-lifecycle): preserve
  managed policy and explicit paired boolean/service state, observed runtime
  and boot state, permanent rules and runtime rules when enabled. Disabled
  firewalld provides no enforcement. Never change its lifecycle in activation.
- [Keepalived](../../roles/keepalived_vip/README.md): keep default path and
  scoped labels, full-context SELinux checks before UID-only readiness, both
  domain transitions and all five dependencies' execute and execute_no_trans
  even in permissive mode. Require separate real daemon-context qualification.
  Preserve backup-first start, full-cluster approval, Keepalived-only rollback
  and verified VIP absence. Never conflate pre-VIP smoke with post-handoff
  VIP acceptance. Retain DNS SANs even with [static aliases](../private-workflow.md#openbao-without-dns).
- [HAProxy failover](../openbao-failover.md): preserve shared mutex, owner and
  plan binding, 1800-second authorization, durable stop intent and one stop
  without disabling boot. Recovery discovers retained records and relaxes
  only expiry/pipeline. Preserve two-hour CI envelope and separate test,
  recovery, smoke and timing results. Restored service cannot turn failed proof
  into success. Report only fixed reasons on early rejection.
- Keep [standalone release](../services/openbao/edge.md#standalone-dev-endpoint-release),
  production monitoring, wider onboarding, recovery qualification and
  [Kubernetes authentication](../../roles/openbao_kubernetes_auth/README.md)
  distinct. Host-level readiness cannot establish workload secret access.
