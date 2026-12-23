# Host, Storage and Registry Changes

Use the relevant section when editing a role **or its caller**. Follow the
linked owner for prerequisites, sequence, defaults and acceptance.

## Host Preparation

- [Bootstrap](../ansible-host-bootstrap.md#non-tty-sudo-and-existing-prepared-hosts):
  keep the single `rocky` non-TTY exception and detached sudo check. Only
  approved apply may atomically upgrade the exact prior root-owned `0440`
  one-line policy. Preserve account/key checks; reject custom or unsafe state.
  The helper lock excludes only other applies. Exclude concurrent sudoers edits.
- [Rocky CA trust](../rocky-ca-trust.md): separate helper, exact host-bound
  approval, protected parents and anchors, verified DER fingerprints and
  chain. Refresh trust on **every** approved apply. Its lock covers only its
  own applies. Exclude other trust mutations. Both helpers' checks stay
  read-only. Keep site pins private and endpoint qualification separate.
- [Common](../../roles/common/README.md): `dnf_variables.yml` precedes package
  convergence. Preserve content and absence of `/etc/dnf/vars/infra`; require
  protected parents, root ownership and a single-link regular file. Only
  converge metadata to root ownership and `0644`; check predicts. Existing dev
  corrections are manual. Source inspectors must never correct metadata.

## Storage

Read [storage operations](../storage-check.md) and the [role](../../roles/storage_volume/README.md).
Keep literal `--node` selection, inventory-owned layouts and mounted intent
before apply connectivity. Plans allow predictions. Apply requires complete
evidence at each phase, a fresh check, a second **real** apply with zero changes
and read-only mounted-state verification. Never add list targets, retry,
rollback, initialization overrides or playbook selectors.

Preserve the RKE2 verifier default. OpenBao selects its scope explicitly:
admit all three disjoint storage-only hosts before selecting one. Exercise
the shipped verifier and real includes. Keep the transport snapshot before
inventory for both OpenBao routes and RKE2 apply. CI owns per-node review;
the launcher alone cannot prove approval.

## Registry

Read [registry operations](../registry-operations.md) and [Zot](../../roles/zot_registry/README.md).
Preserve fresh single-host admission, transport snapshots before inventory
and complete per-phase evidence. Reject active or retained data/lifecycle
state in host, storage and staging. Keep storage replay and mount verification.
Staging requires `initialize: false` and a mount covering the data tree. Stage
prepares and inspects the rootful image over strict TLS. Request and activation
can inspect only a present image. Initial CI issuance uses filesystem exchange;
keep keys on target, bind the typed inventory TTL into signed expiry, reject
active issuance before request creation and preserve replay/recovery semantics.
Never retry terminal requests or clean retained evidence.

- [Client enrollment](../registry-operations.md#client-enrollment): admit all
  disjoint clients under linear fatal execution before alias, tool or CA
  writes. Reuse common's alias entries including cloud-init guards. Preserve
  inventory precedence, empty-list block removal, prediction without NSS and
  apply-time NSS checks before tools/trust. RKE2 still requires aliases.
  Enrollment may follow activation. Node resolution proves neither Runner
  container resolution nor TLS.
- Keep authentication inventory-owned. Protect exact-byte password lookups,
  suppress htpasswd logs and diffs in both modes and reject active drift.
  CI File inputs cannot select auth. Bind reviewed CAs in stage, clients and
  smoke. Reject redirects and unsafe upload locations before credentials;
  isolate and clean temporary Podman/Helm auth. Smoke writes artifacts,
  requires manual authorization and ends with a zero-change post-check.

## Host Runners

Read [registration and preload](../../roles/gitlab_runner/README.md#temporary-offline-preload)
and [static mappings](../../roles/gitlab_runner/README.md#update-existing-static-host-mappings).
Keep `always` as default and mandatory for self-bootstrap. Only the exact
`if-not-present` override is supported on dedicated trusted hosts with reviewed
rootful digest preloads. Missing images still pull. Compare extra hosts in order.
Do not automate policy changes, alias edits or re-registration. Preserve the
paused/drained procedure, root-only backup, original token, force-registration
off and full remaining-contract checks. Qualify new job containers separately.

## Kubernetes Bastion

Read [the operator guide](../k8s-bastion.md), [defaults](../../roles/k8s_bastion_access/defaults/main.yml)
and [vendored runtime](../../vendor/README.md) before task edits.

- [Security baseline](../k8s-bastion-security-baseline.md): only fresh and
  maintenance load the separate namespace. Keep literal host selection,
  preprepared 10.2 sources, native RPM ordering, required/installed-only
  selection, matching persisted Podman pins and task-only lock reuse. Resolve
  proposed locks before writes. Preserve unrelated locks; prohibit erasures,
  weak dependencies and downgrades for these callers only. Bootstrap the
  provider then replan the single batch. Retain kernel fallbacks, set and
  verify matching fixed normal core/modules boot defaults and report running
  and selected kernels separately. No reboot, OS migration, cluster work or
  receipts.
- [Account and RBAC changes](../k8s-bastion-rbac.md): admit policy before host
  writes. Users and SSH precede access. Preserve prediction for new accounts
  without guessing home directories and NSS/native key checks on existing
  accounts and apply. Require explicit namespace profiles and compatible runtime.
  Keep CSR maintenance grants minimal; exclude approval, issuer and signing
  authority. Prune only explicit ownership with UID/resource-version guards
  and verified absence. Keep membership, legacy overlap and admin-scope checks.
- [Native convergence](../k8s-bastion.md#native-cluster-convergence): opt in
  explicitly, pair controller cutover, stop legacy CSR owners, preserve native
  signing and approver-only scope. Keep reviewed pins and exact ownership/RBAC.
  Helm renders; Ansible applies server-side differences without release creation,
  adoption or cluster-resource pruning. Keep issuer staging separate.
- [Login and issuer credentials](../k8s-bastion.md#issuer-proxy-credential):
  retain capability gates `shared-admin-exclusion-v1`, `client-ca-v1` and
  `issuer-credential-v1` for the corresponding features. Require managed users,
  systemd and disabled initial bootstrap for automatic login. Declare the
  shared-admin group explicitly, empty when personal admins disable copying.
  Only omission of `cluster.clientCaFile` selects API CA verification. Keep
  the one-hour host TokenRequest, 15-minute refresh, exact service proxy grants,
  soft ordering, atomic root-only publication and old lease on refresh failure.
  Never put admin auth in the lease. Expiry requires operator replacement.
  Preserve daemon restart triggers and zero-change replay.
