# Bastion RBAC

`k8s_bastion_access` consumes one complete authoritative access policy per
cluster. Real policy and inventory remain private; credentials stay outside Git.
`platform-tools` validates/renders policy, this role applies authorization, and
the certificate controller separately decides whether to issue an identity.

## Explicit Profiles

| Group scope | Host-policy role | Applied permission |
| --- | --- | --- |
| Exactly `[all]` | Omitted or `cluster-admin` | Existing configured global `k8s_bastion_cluster_admin_role` |
| Named namespaces | Required `view` | Builtin ClusterRole `view`, bound separately in each namespace |
| Named namespaces | Required `edit` | Builtin ClusterRole `edit`, bound separately in each namespace |

Group metadata permits only `namespaces` and `role`. Namespaces are a nonempty,
unique list of lowercase DNS labels, 1–63 characters; `all` is reserved and must
be its sole entry. Linux group names retain the runtime's 32-character pattern.
Underscore/hyphen name-normalization collisions are refused.

`view` provides namespace reads and Pod logs, excluding Secrets, exec, and
workload writes in the stock builtin role. `edit` includes Secrets, exec, and
workload changes. Workload/service-account privileges and admission policy also
determine namespace containment: editors can use service accounts in their
namespace. Use appropriately isolated application namespaces and inspect effective
roles when cluster aggregation extends the builtins. Users' rights are additive
across all their groups and bindings.

Namespaces must already exist and not be terminating. This role does not create
them. Current policy has no namespace default and no global `view`/`edit` profile.

## Certificate Maintenance

Scoped groups also receive a generated ClusterRoleBinding to
`bastion-user-csr-client`. Its exact rules allow only `create` and `get` on
`certificates.k8s.io/certificatesigningrequests`, enabling submission and polling
after the initial bootstrap certificate. These permissions are cluster-scoped;
RBAC cannot dynamically limit GET to the caller's own request. CSRs contain public
requests/certificates and metadata, not their client private keys.

The maintenance role grants no list/watch/patch/delete, approval/status writes,
signer approval/signing, Secrets, or issuer proxy access. Current-policy and
requester checks remain the issuance boundary. Best-effort client CSR deletion
can fail under this minimal role; native GC or the selected cleanup owner removes
delivered work. Default global admins already have lifecycle permissions through
their configured global role.

The shared role is owned, fixed-purpose, and non-aggregated. Unknown ownership
causes refusal. Owned rule drift is repaired with UID/resourceVersion tests and
the returned minimal role is verified before any new binding references it.
Removing the last scoped group prunes its bindings while leaving the unbound
shared role available for future use.

## Admission and Runtime Compatibility

Raw policy is captured once per admission entry and parsed on the controller
using `ansible_playbook_python`. Duplicate explicit mapping keys are rejected
before mapping construction/merge flattening, including nested merge sources.
Ordinary aliases, merge precedence, and explicit merge overrides are retained.
Native YAML type checks precede JSON encoding. The managed helper uses only the
standard library; its PyYAML dependency is controller-only.

Read-only preflight runs before protected host/user changes. A declared selected
shared-admin group must remain globally admin; `view`/`edit` cannot select the
legacy privileged-config copier. Exact membership is used throughout group/admin
reconciliation. Disabling RBAC management or automatic login bootstrap alone does
not disable shared admin copying. Previously distributed admin credentials still
require separate retirement.

Full host convergence requires manifest capability `namespace-policy-v1` for
scoped policy. A legacy target is also refused over an installed scoped or
unassessable policy, including the empty-source workflow. Compatible targets can
repair old configuration. Namespace capability alone does not enable automatic
login: its additional runtime/managed-user checks are described in
[User Bootstrap Modes](k8s-bastion.md#user-bootstrap-modes). General
embedded-credential downgrade compatibility remains separate rollback work.

## Binding Ownership and Reconciliation

Managed bindings use these ownership fields:

```yaml
labels:
  app.kubernetes.io/managed-by: platform-config
  platform-config.io/rbac-owner: k8s-bastion-access
annotations:
  platform-config.io/policy-group: k8s-reader
  platform-config.io/policy-role: view
```

Names are `bastion-<normalized-group>-cluster-admin` globally and
`bastion-<normalized-group>-<view|edit>` within each namespace. CSR maintenance
uses global suffix `csr-client`. The shared role has purpose `csr-client` and no
group annotation.

Desired subjects are exactly one Group with the expected API group/name. Both
binding collections are read even for explicit `groups: {}`, so removed namespaces
and groups do not hide owned stale grants. Missing/malformed `groups` never means
revoke-all. All candidate/namespace/role admission completes before mutation.

Only an exact historical desired-global singleton binding with compatible legacy
metadata can be adopted. Unowned namespace/generated-CSR collisions, external
metadata/managers, roleRef mismatch, unknown finalizers, and ambiguous ownership
are refused. Unmarked historical objects are preserved and reported; known
unmarked family grants overlapping a current scoped group prevent convergence
instead of masking an old global or edit grant. Resolve ownership before migration.
External non-family grants remain outside this helper's authority.

Updates use UID/resourceVersion-tested JSON Patch. Deletes use both server-side
preconditions and orphan propagation to preserve dependents. Pruning succeeds
only after bounded GET verification observes absence; an acknowledged DELETE can
still retain permissions while GC is unavailable. Exact pending owned deletions
resume read-only verification, never another DELETE or finalizer removal. A
replacement UID, changed identity, unknown state, read error, or timeout fails.

Changes are not transactional across objects. New profile bindings are created
before obsolete bindings are retired; old rights can remain until actual removal
and authorization-cache propagation. Check mode reads and reports drift without
mutations. Global roleRef changes need a reviewed migration; namespace profile
changes use distinct names and guarded retirement.

The administrative client needs binding get/list/create/patch/delete across the
cluster and all namespaces, Namespace GET, and get/create/patch for the fixed
shared ClusterRole. That is deployment authority, separate from runtime issuer
automation. Runtime qualification on disposable API/GC does not establish
real-user authentication, RKE2 deployment, or the complete bastion lifecycle.
