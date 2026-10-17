# RKE2 Calico MTU Canary

The four fixed CI routes qualify an exact-file SELinux repair on **one selected
RKE2 server** hosting the Calico operator and Felix writer. A read-only plan
precedes manual apply; a successful apply permits a new read-only rollback plan
and separately approved manual rollback. These routes do not switch CNI or enroll
other nodes in a repair rollout.

`platform-config` owns native admission, mutation, target receipts, protected
plans/completion and phase evidence. The separate `platform-ci` component
`templates/rke2-calico-mtu-canary.yml` owns the GitLab jobs, source fetch, credential
custody and same-pipeline artifact transfer. Private consumers must use reviewed
published component/config/image pins before operational execution.

## Profile and Scope

The supported target profile is Rocky 10/x86_64, RKE2 `v1.35.5+rke2r2`, Calico
`v3.32.0`, retained kube-proxy and native ingress `none`. Native policy/package
profiles and containerd/Calico executable byte pins are fixed in
`roles/rke2/files/calico_mtu_canary/`. Unsupported packages, configurations,
processes, mounts, labels or retained state fail without repair or fallback.

Supply one literal canonical server inventory hostname with `--node`. The full
`rke2_cluster` must be the disjoint union of three servers and nonempty agents,
with coherent CNI/network declarations. Every host must agree on the selected
server and artifact paths. Linear, task-only controller guards run on the complete
cohort before any remote access; only the selected server receives target commands.
No base roles, fact gathering or other-node ping is included. Inventory admission
is not an observation of every node's runtime state.

The selected server must have the expected operator/Felix identities, mounts and
protected native configuration. Every API observation requires Calico's converged
node count to match the declared cohort. Kubernetes API calls use the native
server CA and explicit strict TLS. Raw configuration, API bodies, actor requests
and source-bound evidence remain protected by `no_log`.

## Fixed CI Interface

All four commands require `CI=true`, `GITLAB_CI=true`, a protected default-branch
web pipeline, exact fixed job identity, digest-pinned job image and clean committed
config/private sources. `PLATFORM_CONFIG_ENV` identifies the inventory environment.
Apply and rollback additionally require `CI_JOB_MANUAL=true`. These are native CI
gates, not independent GitLab API approval attestation.

The component invokes `scripts/platform-config-operation` with these signatures:

```text
rke2-calico-mtu-canary-plan --inventory ABS --controller-vars ABS --node HOST --plan ABS
rke2-calico-mtu-canary-apply --inventory ABS --controller-vars ABS --node HOST --plan ABS --completion ABS
rke2-calico-mtu-canary-rollback-plan --inventory ABS --controller-vars ABS --node HOST --plan ABS --completion ABS
rke2-calico-mtu-canary-rollback --inventory ABS --controller-vars ABS --node HOST --plan ABS --completion ABS
```

| Route suffix | Plan path | Completion path | Target behavior |
| --- | --- | --- | --- |
| `plan` | New output | Forbidden | Read-only fresh-state observation. |
| `apply` | Existing input | New output | Fresh observation, exact apply, bounded acceptance, real zero-change replay and read-only post-check. |
| `rollback-plan` | New output | Existing successful apply input | Authenticate completion before read-only installed-state observation. |
| `rollback` | Existing rollback-plan input | Existing successful apply input | Fresh observation, exact restoration, zero-change replay and read-only post-check. |

No arbitrary playbook, action variable, MTU value, label, helper path, retry or
extra-argument selector is accepted. Plans use the fixed playbook in check mode;
mutating playbooks reject check mode before transport. Every play retains the
literal `rke2_cluster` limit. The CLI validates and snapshots transport-only JSON
before inventory execution, including complete hostname/destination-port key maps.
The CI component stages only the selected server's key after full bundle coverage
and endpoint validation.

Each route requires complete successful per-host inventory and play evidence.
Missing or duplicate hosts/recaps, unreachable, ignored or rescued tasks and
unexpected changes fail the operation. Plan phases must report zero target
changes; mutation changes are permitted only on the selected server. A native
outcome with unknown change status is reported conservatively and remains failed.

## Plans, Completion and Mutation Admission

Plans have a fixed 1800-second freshness window. Their digests bind the public
config SHA, private SHA and inventory-relative path, environment, image, project,
pipeline, job family, selected node, full cohort, payload source digest and four
protected evidence hashes. Artifact retention does not extend authorization.

Artifacts require an existing current-owner `0700` directory outside every Git
checkout and exclusive single-link `0600` regular files. Existing output files,
symlinks, unsafe parents, partial writes, malformed schemas and source drift fail
without replacement. The component stages downloaded artifacts outside its
checkout before checking complete source cleanliness, and publishes only fixed
success artifacts after the config launcher succeeds.

The target receipt's transaction binding combines the source digest, normalized
CI context, scope and original apply-plan UUID. Apply and rollback keep the same
binding; rollback has a new review-plan UUID and TTL. Job IDs identify authors but
do not break the matching plan/action job-family binding. These digests provide
integrity within protected CI custody, not signatures or independent attestation.

Immediately before mutating bootstrap dispatch, after the final API/config reads,
the action rechecks context/source, the complete generated payload, evidence,
plan/completion inputs, output admission and expiry. The target's first guard must
also match the compiled reviewed evidence before native policy or receipt work.
An action admitted while its plan is valid may finish after expiry; TTL is not
renewed during execution.

Completion is emitted only after the complete target apply, acceptance, replay,
post-check and controller API/config/source checks. CI publishes it only after
the whole launcher evidence check succeeds. Rollback planning and rollback require
this successful **same-pipeline** completion, matching current sources, image,
private revision, cohort and transaction. Completion alone is not permission to
play the manual rollback job.

## Exact Change and Acceptance

The supported predecessor is a root-owned, single-link regular
`/var/lib/calico/mtu`, mode `0644`, under the protected root-owned `0755`
`/var/lib/calico` directory. Both begin with
`system_u:object_r:container_var_lib_t:s0`; an existing exact owned successor is
admitted only under its retained transaction rules.

Apply adds one **regular-file-only** fcontext rule for `/var/lib/calico/mtu` and
performs a descriptor-bound type-only relabel to `container_file_t`. It preserves
file contents, owner, mode, user, role and MLS fields, and the parent label. It
does not recursively relabel a tree, disable SELinux or install a broad policy
module. Native semanage commits also modify store/publication/cache generations
and reload policy; this is not a one-line-only filesystem change.

Acceptance performs at most twelve fresh observations with ten-second intervals
and a 180-second total budget. It requires healthy current-generation
Installation/TigeraStatus, stable protected actors/inputs and expected prospective
operator, Felix and host-CNI permissions. Unexpected, inconsistent or stale status
fails. Then a real second apply and read-only post-check must report zero changes.
The wrapper does not retry an unsuccessful mutation.

The report keeps `runtime_acceptance: false` and `migration_authorized: false`.
Operator reconciliation evidence does not establish actual host-CNI execution,
workload traffic or lifecycle durability. An fcontext record alone does not label
a newly created inode; file recreation requires separate qualification before any
cohort rollout.

## Failure and Rollback

The target retains the root-owned `0600` lock at
`/run/platform-calico-mtu-canary.lock` and protected `0700`
`/var/lib/platform-config/calico-mtu-canary` directory, with `0600` receipt and
temporary receipt files. No persistent helper installation is performed. Native
commit intent is recorded as `mapping_uncertain` before semanage entry. Unknown,
partial, drifted or unacknowledged commits refuse automatic adoption or cleanup.

**Failed, missing or uncertain apply completion is outside the rollback job
chain**, including an observed acceptance timeout. Retain its evidence for a
separately approved quiescence/recovery review. Do not delete receipts, forge
completion, retry jobs to discover state, or invoke the native adapter as a bypass.
A released local lock or reaped controller does not prove remote quiescence.

Authorized successful-apply rollback restores the saved actual file context and
removes only the owned exact rule. It retains terminal transaction records and
requires zero-change rollback replay/post-check. It does not restore every native
policy-store byte, nor turn a failed repair into successful acceptance. Reboot,
policy reload, actor replacement or other observed drift can block rollback.

Both CI mutations use the consumer's canonical configuration-writer resource
group. It coordinates one GitLab project only. Exclude concurrent policy, package,
runtime, NSS/home-source and out-of-band changes throughout the procedure; complete
other reads before mutation. Plans are not a global read/write lock.

## Bounds and Verification

Target limits are 600 seconds per native adapter call, 60 per guard, 2160 overall
for apply and 1500 for rollback. Nested absolute deadlines cannot be reopened by
an expired timer. Native CLI/query calls retain 60/30-second bounds and bounded
failure reaping. These are execution ceilings, not proof of remote termination
after SSH loss. The CI component provides 45-minute plan and two-hour mutation
job bounds, subject to Runner configuration.

Target requests/reports are limited to 4096/16384 bytes; generated source has
2 MiB decoded and 98304-byte encoded limits. Controller plans/completion are
bounded, schema-checked and protected. All three journal-bound ingress helpers
remain byte-identical and are authenticated during payload assembly.

Focused offline checks use the sanitized, preloaded development container:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 1200s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_calico_mtu_native.py \
  tests/python/test_rke2_calico_mtu_plan.py \
  tests/python/test_rke2_calico_mtu_action.py \
  tests/python/test_rke2_calico_mtu_operations.py
```

Native tests use real transaction/Store code with synthetic native I/O. Controller
tests run all four shipped playbooks against disposable committed repositories,
doubling command I/O. The opt-in `platform-ci/tests/test-rke2-calico-mtu-canary-owner.py`
test joins rendered component shell to the actual launcher/action/custody path;
its procedure is in `platform-ci/docs/testing.md`. These tests do not qualify real
SSH/sudo, target SELinux mutation, Kubernetes readiness or GitLab permissions/DAG
behavior. Those require separately approved live verification.

After a qualified repair and any separately approved cohort work, rerun the full
[Calico predecessor preflight](rke2-cilium-migration.md). Cilium migration and its
outage/recovery approval remain separate.
