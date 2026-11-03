# Kubernetes Bastion

This is the operator guide for installing the bastion, adding users, changing
rights, offboarding, and recovering access. It covers the native RKE2 signer with
personal user credentials. All example hosts, users, groups and paths are
fictional; replace them in private configuration.

## Repository Responsibilities

| Repository | Owns |
| --- | --- |
| [`platform-config`](../README.md) | Ansible host setup, Linux accounts/SSH keys, bastion installation, cluster resources and smoke checks. |
| [`platform-k8s-bastion`](https://codeberg.org/rch/platform-k8s-bastion) | Installed commands, login/renewal libraries and runtime manifest. |
| [`platform-tools`](https://codeberg.org/rch/platform-tools) | `platform-bastion-policy` validation and CSR-policy rendering. |
| `platform-private` | Real inventory, public SSH keys, access policy, public CA files and chart values. |
| [`bootstrap-token-issuer`](https://codeberg.org/rch/bootstrap-token-issuer) | Short-lived bootstrap-token API, chart and release artifacts. |
| [`bootstrap-cert-controller`](https://codeberg.org/rch/bootstrap-cert-controller) | CSR approver, chart and release artifacts. |

Admin kubeconfigs, SSH private keys, tokens and generated user credentials stay
outside Git. Keep environment-specific execution notes and results private.

## Before You Start

### Managed Host Requirements

- An existing Rocky bastion in inventory group `k8s_bastion`, with systemd,
  Python, authenticated SSH and working sudo for the automation account. Initial
  transport preparation is covered by [Ansible Host Bootstrap](ansible-host-bootstrap.md).
- An existing RKE2 cluster and the application namespaces named in policy.
- The controller tooling from [Development](development.md), private environment
  file `config/<environment>.ansible.env`, and the matching inventory.
- Reviewed runtime, charts, digest-pinned images and CLI downloads. Select a
  `kubectl` version/checksum appropriate for the cluster. Images must be available
  to its nodes; Ansible does not build or publish them.

VM provisioning belongs to the upstream infrastructure workflow. A rebuilt
bastion still needs its Linux accounts and SSH keys before user enrollment.
Use the environment's normal base OS preparation, as for its other VMs. VM
hardening, package updates and kernel maintenance are separate work, not
bastion-to-Kubernetes access prerequisites. Ordinary access convergence does not
select package maintenance.

### Protected Inputs

Set these in private inventory. Paths must resolve **inside the Ansible
controller container**, not merely on the workstation; see [Private Workflow](private-workflow.md).

| Input | Selection |
| --- | --- |
| Runtime | `k8s_bastion_runtime_src` and matching `k8s_bastion_runtime_expected_version`; the default source is `vendor/platform-k8s-bastion/runtime`. See [vendor setup](../vendor/README.md). |
| Complete policy | Absolute `k8s_bastion_policy_src`; Ansible installs it at `/etc/bastion/access-policy.yaml` and renders the CSR projection from the same source. |
| Deployment credential | Absolute, outside-Git `k8s_bastion_admin_kubeconfig_src`; installed root-owned, mode `0600`, at `/etc/bastion/admin.kubeconfig`. Select its exact `k8s_bastion_cluster_context`. |
| API/client trust | `k8s_bastion_ca_src` and, for separate RKE2 client trust, `k8s_bastion_client_ca_src`. Policy `cluster.caFile`/`clientCaFile` must match installed paths, normally `/etc/bastion/ca.crt` and `/etc/bastion/client-ca.crt`. |
| Renderer | Absolute executable `k8s_bastion_policy_renderer_path`, with Python/PyYAML available on the controller. |
| Charts | Absolute `k8s_bastion_issuer_chart_src` and `k8s_bastion_controller_chart_src`, each with its `_chart_sha256` pin: 64 lowercase hex characters. |
| Values | Absolute `k8s_bastion_issuer_values_src` and `k8s_bastion_controller_values_src`; reviewed non-secret YAML in private configuration. |
| API networking | `k8s_bastion_cluster_api_endpoints`: actual post-DNAT `{cidr, port}` destinations, matching controller values. |

Only omission of policy `cluster.clientCaFile` permits fallback to API CA trust.
Select a runtime whose manifest supports `namespace-policy-v1`,
`shared-admin-exclusion-v1`, `client-ca-v1` and `issuer-credential-v1` for this
profile. Runtime `1.2.1` includes these capabilities and bootstrap security fixes;
pin the reviewed commit or artifact as well as its version. Older development
captures can report `1.1.3` despite differing from the old release; use exact
artifact identity for rollback.

Use the [sanitized native input example](../inventories/dev/group_vars/k8s_bastion_user_access.yml.example)
for chart-values structure. Overlay merging, if used, happens before Ansible;
separate manual CSR ConfigMap publication is unnecessary in this workflow.

### External Tool Mirrors

Configure `k8s_bastion_external_tools` and `k8s_bastion_download_environment` for
artifact mirrors/proxies, retaining matching SHA-256 checksums. See the
[role reference](../roles/k8s_bastion_access/README.md#external-tools).

## Native Cluster Convergence

The policy selects `csr.signerName: kubernetes.io/kube-apiserver-client`.
RKE2 signs approved requests; the controller runs **approver only**, with signer
and cleanup explicitly disabled. Kubernetes owns CSR garbage collection.

Ansible manages:

- `bastion-system`, issuer Deployment/Service and approver Deployment, with their
  ServiceAccounts, RBAC and NetworkPolicies;
- `bastion-system/bastion-csr-policy`, projected from the complete host policy;
- bootstrap Group CSR `create/get` access and the scoped
  `bastion-bootstrap-client` ServiceAccount used for issuer-proxy calls;
- the policy groups' Kubernetes bindings, described in [Bastion RBAC](k8s-bastion-rbac.md).

Helm renders the reviewed charts; Ansible applies owned differences without a
Helm release. The role stops the old host CSR timers and oneshots before cluster
publication. It installs no new signing CA or signing Secret.

Issuer RBAC accepts either the exact legacy Secret `create/delete` profile or the
guarded-revocation `create/get/delete` profile. Select a reviewed matching chart
and image; GET can read any Secret in `kube-system`. Follow the
[RBAC compatibility and rollout limits](../roles/k8s_bastion_access/README.md#issuer-rbac-compatibility-and-rollout):
GET authority must be effective before the guarded image is selected, and the
ordinary combined apply provides no RBAC-first authorization barrier.

The owned `bastion-system` namespace has explicit Restricted Pod Security
`enforce`, `audit` and `warn` labels, each with version `latest`. This follows the
target API server's supported policy revision, including v1.35 on RKE2 1.35,
rather than pinning all native consumers to that minor. Before rollout, confirm
the namespace-wide scope and review the actual rendered issuer/approver Pods,
including private security-context overrides and any other namespace consumers.
Repeat that review on Kubernetes upgrades. Labels alone neither evict existing
Pods nor restart Deployments. API-server exemptions and actual acceptance/denial
still need separate admission verification; an offline render is not that proof.

<a id="integration-approval-model"></a>
<a id="rbac-separation"></a>

Ownership collisions require reviewed migration. Cluster-service convergence
does not adopt foreign resources or automatically roll back/prune workloads;
turning it off does not uninstall them. Keep one writer per cluster. See the
[native service contract](../roles/k8s_bastion_access/README.md#native-cluster-services)
for exact RBAC, ownership and failure behavior.
Review the [native proxy trust boundary](../roles/k8s_bastion_access/README.md#native-proxy-trust-boundary)
before enabling issuer access; input admission is not backend authentication.
The [issuer authentication recommendation](k8s-bastion-issuer-authentication.md)
compares a private authenticated HTTPS gateway with aggregation and the current
design. It is a proposal, not a prerequisite or an implemented transport change.

### User Bootstrap Modes

For this personal-credential workflow, explicitly select:

```yaml
k8s_bastion_configure_users: true
k8s_bastion_reconcile_policy_access: true
k8s_bastion_manage_cluster_rbac: true
k8s_bastion_initial_user_bootstrap_mode: disabled
k8s_bastion_enable_automatic_user_bootstrap: true
k8s_bastion_bootstrap_admin_kubeconfigs: false
k8s_bastion_admin_group: k8s-example-admin
k8s_bastion_enable_systemd: true
k8s_bastion_enable_csr_timers: false
k8s_bastion_enable_cert_renew_timer: true
k8s_bastion_enable_cluster_status_timer: true
k8s_bastion_enable_issuer_convergence: true
k8s_bastion_enable_controller_staging: false
k8s_bastion_enable_controller_convergence: true
k8s_bastion_enable_controller_cutover: true
```

Automatic login and cluster convergence default to disabled. Shared admin copying
has a separate default, so explicitly disable it for personal admins too. The
[role's bootstrap-mode reference](../roles/k8s_bastion_access/README.md#bootstrap-modes)
covers legacy variables and initial online/offline bootstrap.

## Add a User

### Linux Account and SSH Key

Add the account to private, bastion-scoped inventory, for example
`config/inventories/example/group_vars/k8s_bastion.yml`. Despite its name,
`platform_admin_users` supports developers without sudo:

```yaml
platform_admin_users:
  - name: engineer-example
    state: present
    shell: /bin/bash
    create_home: true
    groups: [ssh-login-example]
    append_groups: true
    sudo: false
    authorized_keys:
      - "{{ lookup('ansible.builtin.file', inventory_dir + '/../../files/k8s-bastion/example/ssh/engineer-example.pub') }}"
```

Use the **existing group required by the host's effective SSH policy** in place
of `ssh-login-example`; omit `groups` if no such membership is needed. The users
role does not create supplementary groups. `daemon.allowedLoginGroup` controls
the bootstrap socket, not SSH admission. Do not put a host SSH-admission group in
Kubernetes `ensureGroups` merely to allow login.

When supplying host groups, `append_groups: true` preserves the groups managed by
bastion policy. The default is `false`, which replaces supplementary memberships
when `groups` is supplied. Append mode also preserves old host memberships; their
removal needs explicit host-account reconciliation.

`sudo: false` removes this role's per-user sudoers file, not other sudo rules or
privileged group grants. Kubernetes administrators do not automatically need host
sudo. Host administrators may explicitly select `sudo: true` and
`passwordless_sudo`; the role does not set account passwords. This unrestricted
host sudo can read the root deployment credential, so it exceeds a namespace-only
Kubernetes grant.

Use a normal UID of at least 1000, a home under `/home/` and a login shell for
automatic bootstrap. Keep the human's private SSH key off the bastion. Nonempty
authorized-key lists are exclusive by default; see [offboarding](#offboard-a-user)
for empty-list and omission semantics.

### Policy Access Profiles

Separately add the same Linux name to the complete access policy. This fragment
illustrates three profiles; it is not a complete policy:

```yaml
groups:
  k8s-example-admin:
    namespaces: [all]
  k8s-example-view:
    namespaces: [app-example]
    role: view
  k8s-example-edit:
    namespaces: [app-example]
    role: edit
users:
  engineer-example:
    ensureGroups: [k8s-example-view]
```

Rights add across groups. Stock `view` excludes Secrets, exec and workload writes;
`edit` includes them. Application namespaces must exist. Use the policy's CSR
group prefix for Kubernetes identity groups, and keep host-only groups outside
that prefix. The role adds the separate daemon admission group automatically.

The policy does **not** create Linux accounts or install SSH keys: missing users
are skipped. See the [policy schema](https://codeberg.org/rch/platform-tools/src/branch/main/docs/bastion-policy.md#source-policy-schema)
and [RBAC limits](k8s-bastion-rbac.md#explicit-profiles) rather than maintaining a
second copy of either contract here.

<a id="install-lifecycle"></a>

## Apply Workflow

Run from `platform-config`. Replace `example` and `bastion-example` with the
reviewed environment and exact inventory host. The Make targets use the tooling
container and source `platform-private/config/<environment>.ansible.env` there.

First validate the complete policy using the reviewed `platform-bastion-policy`
installation. Then converge accounts/SSH before bastion access:

```bash
platform-bastion-policy validate \
  --input ../platform-private/config/files/k8s-bastion/example/access-policy.yaml

make check ENV=example PLAYBOOK=playbooks/bootstrap.yml LIMIT=bastion-example
make apply ENV=example PLAYBOOK=playbooks/bootstrap.yml LIMIT=bastion-example

make check ENV=example PLAYBOOK=playbooks/k8s-bastion-access.yml LIMIT=bastion-example
make apply ENV=example PLAYBOOK=playbooks/k8s-bastion-access.yml LIMIT=bastion-example
```

`bootstrap.yml` manages Linux users, keys, sudo and SSH configuration.
`k8s-bastion-access.yml` installs the host/runtime, converges native services,
reconciles policy memberships/RBAC, then starts login recovery. The latter does
not run the former. Policy admission inside the access role does not guard an
earlier, separate account apply.

`make check` uses `--check --diff`; inspect output privately. For a new account
without a resolvable home yet, bootstrap check mode predicts authorized-key
installation. Real apply creates the account and validates/installs its keys;
existing accounts retain normal key checks. Stale managed-key account lookups
also run read-only in check mode.

Check mode does not provision missing tools or credentials, and command-driven
membership tasks have limited prediction. On a fresh host, cluster probes need
installed host tools and the admin kubeconfig. A failed check is not evidence
that these prerequisites were installed.

### Smoke Tests

```bash
make smoke-k8s-bastion ENV=example LIMIT=bastion-example
```

Smoke checks installed host/runtime and cluster readiness. It does not replace
the user's real SSH login, effective sudo check, or positive/negative API access
checks with that user's own credential.

### Idempotency

Repeat the same apply after convergence and require zero unexplained changes,
then check again. Timer-owned credential refresh is independent of Ansible.
Repeated group changes can indicate conflicting inventory `groups` and policy
ownership. Do not force initial bootstrap on routine runs.

### Service Execution Policy

The bootstrap daemon, renewal, status and issuer-refresh units use `UMask=0077`
and `LimitCORE=0`. An access apply reloads changed units and restarts the enabled
bootstrap daemon after access convergence. Renewal/status oneshots use the new
settings on their next invocation; a running oneshot retains its existing limits.
An unchanged apply does not restart the daemon. The status cache remains public
`0644` JSON: the runtime explicitly sets its mode before atomic publication, so
the private service umask does not hide it from ordinary login-banner readers.

These settings reduce accidental file/core exposure, not root authority. The
daemon still shares UID 0 and can read the deployment admin credential; a scoped
issuer lease is not isolation from that credential. `/proc/<pid>/root` and other
same-UID access paths also require a separate containment design. Core-size limits
do not replace host coredump-handler/metadata policy or prevent a privileged
process from changing its limits. Verify effective service settings after rollout.

### Cockpit Listener

To disable Cockpit on an explicitly selected bastion, set this YAML boolean in
its private host vars:

```yaml
bastion_host_disable_cockpit: true
```

The default `false` leaves Cockpit unmanaged. The ordinary access check/apply
runs `bastion_host` before Podman and Kubernetes access convergence. After its
repository-policy dependency, the role validates the selector, disables/stops
`cockpit.socket`, then stops `cockpit.service` and disables its boot enablement
when applicable. A static service remains static, with its activation socket
disabled. Both units must already be installed; packages are retained and no
mask is installed. Returning the selector to `false` does not re-enable Cockpit.
Check mode predicts the service changes; repeat apply and check should report
zero Cockpit changes after convergence. Verify the socket is disabled/inactive
and the service inactive after the approved apply.

## First Interactive Login

Start a fresh interactive SSH login as the new user, using their key and an
authenticated host key. The Bash login profile requests a bootstrap credential
only for missing, expired or broken personal credentials, submits a CSR and
installs the signed credential in `~/.kube/config`.

As that user:

```bash
bastion-version
bastion-kubeconfig-expiry
kubectl --context example-cluster auth can-i get pods -n app-example
kubectl --context example-cluster auth can-i create deployments -n app-example
```

`bastion-kubeconfig-expiry` prints the exact expiry date. Its generic 30-day warning
is expected for one-hour certificates; the login banner reports the managed
credential's actual renewal state.

Use policy `cluster.name` as the context; for the view example expect `yes`, then
`no`. Noninteractive `ssh host command` does not exercise the login hook. The
renewal timer handles eligible certificates; `bastion-renew-cert` is a user
command for the renewal window, not a force-refresh or expired-cert recovery
command. A one-hour certificate/15-minute renewal threshold is the documented
example profile; see [certificate timing](https://codeberg.org/rch/platform-k8s-bastion/src/branch/main/docs/credential-lifecycle.md#certificate-lifetime-and-renewal).

## Change Permissions

1. Change `users.<name>.ensureGroups` for one user, or a group's `role`/`namespaces`
   for every member. Validate policy, then repeat the access check/apply.
2. For SSH keys or host sudo, change `platform_admin_users` and repeat the
   bootstrap check/apply. Keep these changes separate from Kubernetes roles.
3. Start a fresh login and verify intended allowed **and denied** API operations.

Policy/group changes do not rewrite an issued certificate. It retains its old
groups until replacement/expiry; deleting a user from policy does not remove a
shared group binding. A group-wide RBAC change affects existing certificates too,
once binding removal and authorization propagation complete. Other bindings can
still grant access.

Existing processes retain supplementary groups. Fresh SSH sessions pick up host
changes, but login keeps a still-valid certificate; `bastion-renew-cert` skips one
outside its renewal window. Existing clients/connections may also cache credentials.
Do not claim an immediate per-user revocation or promotion from policy convergence
alone. See [credential lifecycle](https://codeberg.org/rch/platform-k8s-bastion/src/branch/main/docs/credential-lifecycle.md)
and [binding reconciliation](k8s-bastion-rbac.md#binding-ownership-and-reconciliation).

## Offboard a User

1. Remove the user from the source policy; validate and run the access check/apply.
   This removes managed supplementary memberships and prevents new policy-backed
   issuance. Leave shared group definitions that other users still need.
2. While the account exists, remove its managed SSH keys and sudo eligibility:
   retain its inventory entry with `authorized_keys: []` and `sudo: false`, then
    run the bootstrap check/apply. Review other SSH/sudo mechanisms and
    [terminate active host sessions](#terminate-active-host-sessions).
3. As a host administrator, remove local Kubernetes files **before deleting the
   Linux account**:

   ```bash
   sudo bastion-disable-user --user engineer-example --dry-run
   sudo bastion-disable-user --user engineer-example
   ```

   The installed policy must already omit the user. The helper removes
   prefix-matching supplementary groups and the whole `~/.kube/config` and
   `~/.kube/bootstrap`, including unrelated kubeconfig entries. It skips the
   primary group. It does not terminate sessions, revoke issued certificates,
   remove legacy sidecars/exported copies, or revoke outstanding bootstrap tokens.
   For an independently identified outstanding token, the separate root command
   is `bastion-bootstrap-token-revoke --token-id <owned-token-id>`.
4. To delete the Linux account, retain an explicit inventory entry and run the
   bootstrap check/apply:

   ```yaml
   platform_admin_users:
     - name: engineer-example
       state: absent
       sudo: false
   ```

   Preserve the other list entries. This requests account deletion, not a home
   purge or forced process termination. Handle retained home data separately;
   do not reuse a removed identity/home without reviewing retained credentials.

**Omission is not account deletion.** Removing an inventory entry prunes only
previously recorded managed keys/sudo when the default pruning switches remain
enabled. An empty key list also removes only previously recorded keys; untracked
keys need separate review. Policy removal alone leaves the Linux account, SSH
keys and personal kubeconfig intact. Managed group pruning covers supplementary,
not primary, membership.

Old certificate copies remain usable until expiry wherever their groups still
have RBAC. Deleting a CSR does not revoke its certificate. Previously distributed
shared-admin credentials require separate retirement/rotation: automated cleanup
only recognizes byte-identical managed copies under `/home/*` while shared-copy
reconciliation is enabled. Switching to personal mode does not retire them.

### Terminate Active Host Sessions

After policy and SSH admission are removed, use an **independent administrator
session**, while the target account still exists. Inspect the exact account's
sessions and processes before terminating them:

```bash
id engineer-example
sudo loginctl user-status engineer-example
sudo pgrep -a -u engineer-example
sudo loginctl terminate-user engineer-example
sudo pgrep -a -u engineer-example
```

The final `pgrep` should return no processes (exit status 1). Investigate any
remaining processes or termination failure before deleting the account; do not
treat missing login-manager state as proof that no processes exist. Verify that
the user's SSH and local exec/port-forward clients have closed and a new SSH
login is rejected. On the tested systemd host, this terminated all target-user
processes without stopping other users or SSH itself.

This does not revoke a copied credential, remove shared RBAC grants, or terminate
work already detached inside Pods. A valid copied credential can reconnect while
its groups remain authorized; a one-hour certificate is not a one-hour session
limit. For a compromised account, separately review affected workloads, copied
credentials and API reachability. Removing a shared binding affects every member;
policy removal alone is not an immediate per-user Kubernetes deny.

## Recovery and Troubleshooting

### Issuer Proxy Credential

Automatic login with native issuer convergence uses a root-only, one-hour
ServiceAccount credential at `/run/bastion-issuer/issuer.kubeconfig`, refreshed
every 15 minutes. The deployment admin kubeconfig is still required to obtain
those tokens; it is **operator-managed**, not renewed by this timer.

If it expires or is revoked, obtain a valid replacement through the cluster's
administrative recovery process, replace the outside-Git file selected by
`k8s_bastion_admin_kubeconfig_src`, and rerun the access apply. After that copy,
either wait for the refresh timer or run on the bastion:

```bash
sudo systemctl start bastion-refresh-issuer-credential.service
```

Same-path credential replacement needs no daemon restart. Failed refresh retains
the previous credential, which still expires normally. See the
[issuer credential contract](../roles/k8s_bastion_access/README.md#issuer-proxy-credential)
for startup and failure semantics.

| Symptom | Next check/action |
| --- | --- |
| SSH denied | Verify the Linux account, installed public key, host SSH admission group and effective sshd policy. A policy grant alone cannot fix SSH. |
| No enrollment after login | Use a fresh interactive Bash SSH login; check the policy user, daemon-group membership, UID/home/shell eligibility and `bastion-bootstrapd.service`. |
| Missing, expired or broken user credential | Restore policy/service readiness, then log in again. Renewal refuses these states; login recovery is the supported path. |
| CSR pending / enrollment timeout | Check issuer/approver readiness, current CSR policy, API connectivity and separate client CA trust. Keep raw logs and credentials private. |
| Old permissions after a change | Check certificate expiry/groups, current process groups and other bindings. Re-login does not force a valid certificate to change. |
| Client fails or watch ends after rotation/expiry | Verify a fresh `kubectl` authorization check using the current personal kubeconfig; restart K9s and any ended watch. See [client behavior and stream limits](https://codeberg.org/rch/platform-k8s-bastion/src/branch/main/docs/credential-lifecycle.md#client-rotation-and-expiry). |
| Long-running Helm operation | Before a long wait, check remaining validity with `bastion-kubeconfig-expiry`. After failure, verify fresh `kubectl` authorization, `helm status` and actual workload state before retry/recovery. Restarting the client does not automatically repair a pending release. See the [tested Helm limitation](https://codeberg.org/rch/platform-k8s-bastion/src/branch/main/docs/credential-lifecycle.md#client-rotation-and-expiry). |
| Ownership conflict during apply | Review the existing owner and migration; do not remove ownership guards or enable the old CSR approver alongside the native profile. |
| API outage or reboot recovery | Restore API/issuer availability. The refresh timer retries; the daemon can start while issuance fails closed. Retry interactive login after recovery/backoff. |

For a rebuilt host, restore the reviewed private inputs and valid outside-Git
deployment credential, then follow the account and access apply sequence above.
Re-enroll users through fresh login instead of publishing personal credentials
in inventory.

## Bootstrap Token Issuer Staging Validation

The separate [release-staging reference](bootstrap-token-issuer-staging.md)
retains the pinned release inputs, preflight, rollback rehearsal and acceptance
commands. It is not part of routine installation or user management.
