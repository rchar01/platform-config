# k8s_bastion_access

Installs Kubernetes bastion runtime scripts from `platform-k8s-bastion` and configures the bastion host.

The default source layout is the `platform-config` vendor submodule:

- `vendor/platform-k8s-bastion/runtime`

This role owns the host configuration previously handled by bootstrap scripts: external tool downloads, runtime command installation, `/etc/bastion` files, login profile, systemd services, timers, policy-driven user bootstrap orchestration, and optional cluster RBAC binding for policy groups.

The supported `k8s-bastion-access.yml` playbook applies `podman_host` before this
role. `podman_host` owns Podman packages and the shared container-runtime kernel
prerequisite; this role owns the remaining bastion OS packages and runtime
configuration.

Use `playbooks/k8s-bastion-podman.yml` for a focused Podman package pin or
versionlock maintenance window when the broader bastion access contract is not
being converged. The focused playbook does not manage bastion policy, RBAC,
kubeconfigs, runtime commands, or timers. It does reconcile the
`container_runtime_kernel` dependency, exact Podman package and versionlock,
system Quadlet directory, and configured Podman socket state on the selected
`k8s_bastion` host. The playbook requires `LIMIT` to equal one exact inventory
hostname and fails before convergence when the limit is absent, a pattern, or
selects multiple hosts:

```bash
make check ENV=dev PLAYBOOK=playbooks/k8s-bastion-podman.yml LIMIT=dev-bastion-01
make apply ENV=dev PLAYBOOK=playbooks/k8s-bastion-podman.yml LIMIT=dev-bastion-01
```

The role targets a clean Rocky host. It does not provision VMs, manage Proxmox/OpenTofu resources, or clean up existing Kubernetes node state.

Final non-secret policies and public CA files belong in `platform-private`.
Kubeconfigs, tokens, and private keys belong outside Git.

Policy rendering is out of scope for this role. Set `k8s_bastion_policy_src` to the complete access policy file that should be installed on the host.

With `k8s_bastion_manage_cluster_rbac: true`, policy groups with exactly
`namespaces: [all]` retain the configured global `k8s_bastion_cluster_admin_role`.
Named namespace groups require explicit `role: view` or `role: edit`; no scoped
role is inferred. The role creates exact Group RoleBindings in existing namespaces
and grants only CSR `create`/`get` for certificate maintenance. It never grants
CSR approval/signing or issuer-proxy access through that maintenance role.

Policy source is strictly admitted on the controller before host/user changes.
Duplicate explicit YAML keys, invalid profiles, normalization collisions, and
selected shared-admin/scoped-group conflicts fail before protected writes.
Namespace policy requires runtime manifest capability `namespace-policy-v1`;
preflight also prevents rollback over installed namespace policy to an unsafe
runtime. Pins and the automatic-bootstrap dependency gate remain separate.

Only explicitly owned bindings are pruned, with UID/resourceVersion guards and
bounded confirmation of actual removal. Ambiguous unmarked historical grants
are preserved or refused for reviewed migration. See
[Bastion RBAC](../../docs/k8s-bastion-rbac.md) for ownership, minimum permissions,
legacy migration, and the capabilities of the builtin profiles.

Normal user bootstrap is disabled by default. Select exactly one initial mode
with `k8s_bastion_initial_user_bootstrap_mode`: `disabled`, `online`, or
`offline`. `online` obtains one short-lived initial credential per eligible
non-admin user; `offline` writes synthetic scaffolding without issuer/API calls.
Policy admins are excluded because `k8s_bastion_bootstrap_admin_kubeconfigs`
installs their separately supplied admin kubeconfig.

`k8s_bastion_enable_automatic_user_bootstrap` separately controls login recovery
and the bootstrap daemon. It accepts booleans and Ansible boolean-compatible
values, is normalized with `bool`, and defaults to `false`. Phase 1 rejects every
truthy value because the pinned runtime does not exclude policy admins from
login recovery. Keep it false until a released `platform-k8s-bastion` runtime
adds that enforcement and this role's dependency gate is deliberately updated.

For restricted networks, use `k8s_bastion_external_tools` and `k8s_bastion_download_environment` to point downloads at an internal artifact mirror or proxy.
