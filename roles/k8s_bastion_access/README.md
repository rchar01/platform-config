# k8s_bastion_access

Technical reference for the role that installs the `platform-k8s-bastion`
runtime and manages its host/cluster integration. For installation, account/SSH
provisioning, permission changes, offboarding and recovery, use the single
[Kubernetes Bastion operator guide](../../docs/k8s-bastion.md).

## Role Boundary

The supported `k8s-bastion-access.yml` playbook runs `bastion_host`, `podman_host`,
then this role. `podman_host` owns Podman packages and the shared kernel
prerequisite. This role owns the remaining packages, external CLIs, runtime files,
`/etc/bastion`, login profile, systemd integration, policy memberships, optional
cluster services and policy-group RBAC.

Linux account/key/sudo provisioning belongs to `users` through
`playbooks/bootstrap.yml`; this role's group helper skips missing accounts.
VM provisioning and Kubernetes-node conversion are outside its scope.

The source of truth for variables is [defaults/main.yml](defaults/main.yml).
Runtime installation consumes the manifest under `k8s_bastion_runtime_src`, by
default `vendor/platform-k8s-bastion/runtime`, and checks the selected expected
version. Stale managed runtime/tool paths are pruned through their manifests when
pruning is enabled. A version string alone does not prove manifest compatibility.

## External Tools

`k8s_bastion_external_tools` entries select `type: raw` or `type: archive`:

- Both require `name`, `filename`, `url` and a matching `sha256:<64 hex>` checksum
  when `k8s_bastion_external_tools_require_checksums` is true (the default).
- Raw entries use `install_as`; archives use `binaries: [{src, dest}]`.
- `k8s_bastion_download_environment` supplies proxy environment variables.
- Update artifact version/architecture and checksum together. Mirror URLs are
  supported; there is no separate local-artifact installation mode.

## Bootstrap Modes

| Variable | Contract |
| --- | --- |
| `k8s_bastion_initial_user_bootstrap_mode` | `disabled` by default; `online` obtains initial credentials, `offline` writes non-working scaffolding without issuer/API calls. |
| `k8s_bastion_force_bootstrap_user_kubeconfigs` | False by default: initial bootstrap selects existing non-admin policy users lacking both `~/.kube/config` and `~/.kube/bootstrap`. True bypasses that file-presence check. |
| `k8s_bastion_enable_automatic_user_bootstrap` | False by default; enables login recovery and the daemon with compatible runtime, managed policy groups, systemd and initial mode `disabled`. |
| `k8s_bastion_bootstrap_admin_kubeconfigs` | Independently defaults to true; distributes the supplied shared admin kubeconfig to selected policy admins. Disable explicitly for personal credentials. |
| `k8s_bastion_admin_group` | Selected shared-admin group; always excluded from initial bootstrap, even if shared copying is disabled. Personal admins use automatic login. |

Automatic bootstrap accepts Ansible boolean-compatible values and normalizes
them with `bool`. Cluster convergence switches require native booleans. Required
capabilities are checked from the runtime manifest:

- `namespace-policy-v1` for namespace grants and safe host/admin-copy consumers;
- `shared-admin-exclusion-v1` for automatic login;
- `client-ca-v1` when separate client CA trust is selected;
- `issuer-credential-v1` for automatic login with native issuer convergence.

The root daemon's `BASTION_SHARED_ADMIN_GROUP` is the selected group when shared
copying is enabled, or explicitly empty for personal-admin mode. The runtime's
[credential lifecycle](https://codeberg.org/rch/platform-k8s-bastion/src/branch/main/docs/credential-lifecycle.md)
defines issuance, cached-token ownership, publication and compatibility behavior.

Legacy variables are rejected rather than silently reinterpreted:

| Legacy selection | Replacement |
| --- | --- |
| `k8s_bastion_bootstrap_user_kubeconfigs: false` | Initial mode `disabled`. |
| `k8s_bastion_bootstrap_user_kubeconfigs: true`, `k8s_bastion_offline_bootstrap: false` | Initial mode `online`. |
| `k8s_bastion_bootstrap_user_kubeconfigs: true`, `k8s_bastion_offline_bootstrap: true` | Initial mode `offline`. |
| `k8s_bastion_enable_bootstrapd` | `k8s_bastion_enable_automatic_user_bootstrap`, subject to the capability/mode requirements above. |

## Policy Admission and Host Reconciliation

The role admits supplied policy before its protected host/user stages, including
when user/RBAC reconciliation is disabled. This does not guard earlier roles or
the separate account-provisioning playbook. Namespace policy requires a compatible
runtime; preflight rejects unsafe rollback over installed scoped or unassessable
policy. Shared admin copying requires the selected declared group to be global.
See [RBAC admission](../../docs/k8s-bastion-rbac.md#admission-and-runtime-compatibility).

Host membership reconciliation includes current and previously managed groups.
It removes stale supplementary memberships before updating the managed-group
manifest. Shared-admin cleanup is limited to matching managed bytes under
`/home/*` while copying and reconciliation remain enabled. It is not certificate
revocation or account deletion; the operator guide owns the
[offboarding procedure](../../docs/k8s-bastion.md#offboard-a-user).

After access convergence, changes to policy, Python modules or systemd units
restart the enabled daemon. An unchanged apply leaves it running. Its writable
systemd paths remain `/run/bastion-bootstrapd`, `/home`, and
`/var/lib/bastion/bootstrap-tokens`, with `ProtectSystem=strict`.

The bootstrap daemon, certificate-renewal and cluster-status services set
`UMask=0077` and `LimitCORE=0`, matching issuer-credential refresh. These establish
private default file creation and zero soft/hard core-size limits. The status
probe deliberately publishes `/run/bastion-cluster-status.json` as `0644` by
chmod before atomic replacement; its login-banner readers need public access.
Explicit credential/socket modes continue to be owned by the runtime. See the
[service rollout limits](../../docs/k8s-bastion.md#service-execution-policy).

## Native Cluster Services

The [operator guide](../../docs/k8s-bastion.md#protected-inputs) lists required
inputs and the [example](../../inventories/dev/group_vars/k8s_bastion_user_access.yml.example)
shows values structure. Native convergence requires systemd enabled, old CSR
timers disabled, and `kubernetes.io/kube-apiserver-client` as signer. Controller
convergence and cutover must be paired with issuer convergence; controller staging
is unsupported. Issuer-only convergence requires initial and automatic bootstrap
disabled.

Source admission requires absolute regular non-symlink policy, values, renderer
and chart files, an executable renderer, and exact archive SHA-256 pins. The
installed admin context must address policy `cluster.server` with strict TLS.
The issuer selects `image.repository` plus `image.tag: VERSION@sha256:DIGEST`
(no `image.digest`); the controller selects `image.repository` plus `image.digest`.
Both require NetworkPolicies and reviewed network inputs. Keep chart default
resource names, ServiceAccounts, RBAC, Service, ConfigMap and PodDisruptionBudget
enabled, including issuer Service port `http`.

Issuer values must resolve `networkPolicy.allowedIngressNamespaces` to the empty
list (omission uses the chart default). Explicit null, strings and nonempty lists
are rejected. Both `apiServerProxyCIDRs` (ingress sources) and `apiServerCIDRs`
(egress destinations) require explicit nonempty lists of canonical IP networks,
without IPv4 or IPv6 `/0`. These lists serve different directions and need not
match. Values files are direct Helm inputs, not overlays merged by this role.

Native convergence labels only the owned `bastion-system` Namespace with
`pod-security.kubernetes.io/{enforce,audit,warn}: restricted` and all three
corresponding `*-version: latest` labels, for issuer-only and paired convergence.
`latest` selects the target API server's policy revision (v1.35 on Kubernetes
1.35), avoiding a newer-minor pin on other native consumers. Review admission
again on Kubernetes upgrades. Both charts' default Pod/container security contexts
meet Restricted requirements; private overrides must retain that compatibility.
The namespace labels do not enter workload input hashes or force a rollout.

The role stops both legacy CSR timers and their oneshots before publication.
Installed Helm renders local charts. Bounded, explicit-context kubectl commands
inspect ownership, compare server-defaulted live state and apply only differences.
Ansible supplies the CSR policy ConfigMap revision hash; workload input hashes
also trigger rollout when values change. Cluster publication precedes initial
user bootstrap and the separate policy-group RBAC helper.

Ownership labels are:

```yaml
app.kubernetes.io/managed-by: platform-config
platform-config.io/bastion-cluster-owner: k8s-bastion-access
```

Unmarked objects, Helm-owned collisions, terminating objects, owner references,
and retained signer/cleanup Deployments cause refusal. This path performs no
foreign-resource adoption, cluster-service pruning or automatic rollback. Failures
leave legacy CSR owners off. [Binding pruning](../../docs/k8s-bastion-rbac.md#binding-ownership-and-reconciliation)
has its own stricter ownership/removal contract.

RBAC boundaries remain separate:

- Issuer Secret verbs are exactly `create/delete` (legacy) or
  `create/get/delete` (guarded revocation), selected by the reviewed chart pin and
  matching issuer image, not by a version-string heuristic or new role switch.
  The latter grants named reads of **any Secret in `kube-system`**, not just
  managed tokens. No other rule fields, extra rules, wildcard verbs or additional
  verbs such as `list/watch/update` are admitted. The fixed issuer ServiceAccount,
  RoleBinding subject/reference and digest image checks remain mandatory.
- Approver ownership lookup has its own Secret `get`; it does not widen issuer RBAC.
- `system:bootstrappers:platform-users` gets CSR `create/get` through
  `bastion-bootstrap-csr-client`.
- `bastion-system/bastion-bootstrap-client` has no automatic token mount and only
  `get/create` on `services/proxy` for `bastion-token-issuer:http` through its Role
  and RoleBinding. No permanent ServiceAccount-token Secret is created.
- Human policy-group bindings are covered by [Bastion RBAC](../../docs/k8s-bastion-rbac.md).

API requests have 30-second bounds; render/diff/apply commands have 60-second
bounds and rollout waits 300 seconds. Temporary chart/values copies are private
and removed on exit; their content is suppressed in Ansible output/diffs.
Check mode renders and reads live state, allocating temporary rendering files;
it does not install missing host prerequisites. An absent namespace allows only
creation prediction, not server-side diff. An unchanged apply issues no cluster
writes. Local artifact pins alone are not release provenance or staging acceptance.

### Issuer RBAC Compatibility and Rollout

Legacy charts, including the existing `0.4.0` candidate with `create/delete`, remain
accepted. Select `create/get/delete` only with a reviewed issuer image implementing
managed-token GET validation followed by UID/resourceVersion-guarded deletion.
Admission of that Role does not attest the image's revocation behavior; review and
qualify the exact chart/image pair rather than inferring it from a shared version.

For upgrade, establish and verify the matching GET authority before switching to
the guarded issuer image; removing GET requires retiring that image first. The
current convergence sends one desired resource List to server-side apply, then
waits for rollout. It has no separate RBAC-first phase or authorization-propagation
barrier, and chart resource ordering is not such a guarantee. Plan a separately
reviewed RBAC-first transition; do not treat the combined apply as an atomic or
ordered migration. A missing/late GET grant can make guarded revocation fail
closed. This role does not add a staged migration route.

### Native Proxy Trust Boundary

The exact `get/create` Service proxy grants confer privileged issuer access,
not per-user authorization. The managed host daemon authenticates local callers
and owns user-policy authorization; proxy permission does not bind a request to
that user. Writers in the issuer namespace and node administrators are trusted
within this design. NetworkPolicies are additive and have node-traffic exceptions:
empty namespace ingress and narrow CIDRs prevent misconfiguration, but do not
prove backend authentication or isolation from other reachable clients.

## Issuer Proxy Credential

Automatic bootstrap plus issuer convergence selects the host-owned
`bastion-refresh-issuer-credential` helper and systemd service/timer without another
flag. The helper uses the installed deployment admin credential, explicit context,
policy server and API CA to request one-hour ServiceAccount tokens. It uses a
10-second API timeout, 20-second process bound and 30-second service bound, and
requires more than 20 minutes remaining before publication.

Publication atomically replaces `/run/bastion-issuer/issuer.kubeconfig` (`0600`)
in a root-owned `0700` directory. The file contains only the ServiceAccount token,
policy server and embedded API CA; admin authentication and client-signing trust
are not copied. Failed requests or validation retain the previous credential.

The timer starts after cluster and host access are ready, before daemon management.
It runs one minute after boot and every 15 minutes, with up to 30 seconds jitter
and one-second accuracy. `RuntimeDirectoryPreserve=yes` retains the credential
between oneshots; `/run` is recreated at boot. The daemon has soft `Wants`/`After`
dependencies on the refresh oneshot, allowing socket startup during API failure.

The daemon receives `BASTION_ISSUER_KUBECONFIG` for every issue/revoke call,
including cleanup, with no admin fallback. Same-path replacement is consumed by
subsequent helpers. Unchanged Ansible runs neither force TokenRequests nor restart
the daemon. Disabling either switch stops installed refresh units; tokens expire
normally. Deployment-admin expiry still needs the
[operator recovery procedure](../../docs/k8s-bastion.md#issuer-proxy-credential).

## Focused Podman Maintenance

`playbooks/k8s-bastion-podman.yml` manages the shared kernel prerequisite, exact
Podman package/versionlock, system Quadlet directory and configured socket state.
It requires one literal inventory hostname and does not converge bastion access.
For a reviewed package-maintenance window, substitute the fictional selection:

```bash
make check ENV=example PLAYBOOK=playbooks/k8s-bastion-podman.yml LIMIT=bastion-example
make apply ENV=example PLAYBOOK=playbooks/k8s-bastion-podman.yml LIMIT=bastion-example
```
