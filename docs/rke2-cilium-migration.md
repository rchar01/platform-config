# Calico-to-Cilium Migration Preparation

`playbooks/rke2-cilium-migration-preflight.yml` is a **read-only predecessor
inspection**, initially for the dev qualification effort. It does not install
Cilium, remove Calico, change desired state, restart services, or authorize a
migration. The ordinary [CNI convergence guard](rke2-operations.md#cni-convergence-guard)
continues to reject an installed selector change.

## Run the Preflight

Run the dev inspection through the **`rke2-cilium-migration-preflight` GitLab
selection**, once the private consumer has bound reviewed, published component
and config commits and a digest-pinned operations image. In the protected
default-branch web pipeline, confirm the dev inventory, leave `rke2_cni: calico`
(or its public default) and `platform_ingress_controller: none`, and run Runner
observation before the preflight. The job needs strict SSH access and source
trust; it reads the Kubernetes API through the installed credentials on each
server. It does not need a Runner-side kubeconfig or cluster token.

The fixed launcher takes only the inventory and transport JSON. It snapshots
the validated JSON before resolving inventory, verifies the complete cluster and
the SSH key for every `ansible_host`/`ansible_port` pair, including delegated
server reads, then pings the cohort. Only a complete, unchanged connectivity phase advances
to the shipped playbook with `--limit rke2_cluster --check`. The playbook
validates the predecessor profile before collecting native evidence. There is
no per-host limit, arbitrary playbook, extra argument or ordinary convergence
step in this job.

Keep the protected job link, revision pins, bounded assessment and per-host
summary. Success requires `status: observed`, `observations_complete: true`,
`migration_authorized: false`, the final assertion on **every** selected host,
and zero changes, failures, unreachable, ignored or rescued tasks. On a blocker,
use the reported reason for the next review; a green Runner check, ping or
partial recap is insufficient.

An observed SELinux MTU-read blocker has a separate
[single-server Calico MTU canary](rke2-calico-mtu-canary.md) with fixed GitLab
plan/manual-action integration. Its successful-apply-only rollback does not
authorize CNI migration or replace this full-cohort predecessor assessment.

The GitLab route always uses check mode. The underlying playbook performs
the same read-only observations in either Ansible mode.
No role dependencies run. Python's standard library and the installed RKE2 tools
are used on targets; YAML validation remains on the controller. Native calls
are time/output bounded and use the local API with the installed kubeconfig.
Collection rejects incomplete pagination rather than treating a partial list as
the complete cluster. The supported bound is 500 items per resource list and
32 MiB of total native evidence per node. It leaves no helper, journal or report
file on the nodes. Exclude concurrent lifecycle work and out-of-band changes.

## Calico Policy Check

Select `rke2-calico-policy-check` in a separately bound protected web pipeline.
It uses the same inventory, connectivity and zero-change gates as the preflight.
After cohort admission, only the canonical bootstrap server reads the API:
four bounded, strict-TLS GETs for Kubernetes NetworkPolicies, Nodes, Pods and
Calico IPAMBlocks. It uses no service credentials on the Runner.

The controller renders the four Deployment Runner policies from their existing
template and effective inventory. The bastion template supplies the API-endpoint
policy and applies its ordinary namespace and empty-ingress normalization to the
two chart policies. The private checkout supplies those two reviewed chart
specs in `calico-policy-charts.json` beside `hosts.yml`, bound to the inventory
archive SHA-256 and exact native values bytes. Regenerate and review them from
the corresponding pinned archives when either input changes. The CI job needs
neither Helm nor the archives.

`policies` reports **matched, changed, missing and unexpected** counts by
namespace/name and complete `networking.k8s.io/v1` spec. Mapping key order
doesn't affect comparison; list order and scalar types do. Unreadable policy
evidence reports `null`. `issuer_sources` lists three classes in the order of
the Pod-range `/32`s in the issuer's `networkPolicy.apiServerProxyCIDRs`.
The other three entries must match the three control-plane addresses.

| Class | Required evidence on the IPv4 VXLAN-Always predecessor |
| --- | --- |
| `pod` | One current non-host-network Pod with that address and matching IPAM slot namespace, Pod name and node. |
| `tunnel` | Node `projectcalico.org/IPv4VXLANTunnelAddr` and matching allocated slot with VXLAN type, node and handle. |
| `neither` | No Pod or tunnel claim and an unallocated slot or no containing block in the complete list. |
| `unknown` | Evidence is incomplete, stale, malformed or conflicting, including failed or paginated reads. |

Drift or an unknown fails the check. A transport failure appears in the phase
summary; native inventory and SSH diagnostics are suppressed. Raw policies,
names of unexpected objects and addresses are never part of the assessment.
The lists are separate API reads: this is a point-in-time ownership check, not
packet-source attribution, proof of issuer isolation, positive API proxy access
or migration authorization.
The [Calico 3.32 Node conversion](https://github.com/projectcalico/calico/blob/v3.32.0/libcalico-go/lib/backend/k8s/resources/node.go)
and [IPAM allocation model](https://github.com/projectcalico/calico/blob/v3.32.0/libcalico-go/lib/backend/model/block.go)
define the fields used here.

## Passive Qualification

Select **`rke2-cilium-migration-qualify`** in a protected default-branch web
pipeline after separate approval and binding of published component and config
commits. Use a dedicated GitLab environment with the SSH bundle, known hosts
and source CA. Run Runner observation first. Exclude concurrent writers. Keep
Calico selected and use the same reviewed private inputs as the
[policy check](#calico-policy-check). The job needs no prior job artifacts.

The [fixed play](../playbooks/rke2-cilium-migration-qualify.yml) requires
`--check`, the literal cluster limit, three servers and three agents. It checks
the current inventory and tests only the proposed selector change in memory
against the [installed profile](#installed-profile-guard). Each server reads
its own local API with certificate verification. Lists are limited to 500 items
each and combined evidence to 32 MiB per node. Missing or partial lists,
unreadable prerequisites and disagreement across the three API views stop the
job. The complete [predecessor preflight](#run-the-preflight), including its
quorum and CRD checks, remains a separate requirement.

Read **Report bounded node observations and bootstrap dependency counts** in
the protected job log. The first inventory server also reports cluster results:

| Section | Interpretation |
| --- | --- |
| `host` | Running kernel configuration for BPF, networking and VXLAN; cgroup v2, bpffs and chart mount state; enforcing SELinux and current Calico MTU file label. The chart can mount bpffs and its own cgroup tree. A non-`container_file_t` or absent MTU file needs [Calico recovery review](rke2-calico-mtu-canary.md). |
| `host` networking | IPv4 forwarding, one active node interface and five local route lookups with the expected device and source. `min_mtu_bytes` is the minimum interface or route MTU; below 1500 triggers review (1450 after IPv4 VXLAN overhead). Zero means incomplete routes. Review firewalld and nftables base-chain policies and conflicts on UDP 8472 and TCP 9879, 9234 and 9963. |
| `host` image cache | All nodes check local CRI repository digests for the three [canonical profile](#pinned-cilium-configuration) images. The bootstrap Job selects `docker.io/rancher/klipper-helm:v0.10.0-build20260513` by tag. One CRI record must bind that tag to the Linux/amd64 manifest `sha256:25e559f85ec31a9414dfb95ad6d22229ab3f9dd1cb5049be4d4b62f2ac6efa6d`. An index digest alone needs review. No pull is attempted. |
| `network` | Installed Calico chart sources and controllers, IPv4 ranges, distinct Node `/24`s, Calico `/26` blocks, ready kube-proxy Pods, kube-vip configuration and rollout, DNS and API Service addresses. Retained ingress resources block qualification. |
| `ownership` | Seven exact NetworkPolicy specs, six unique Node tunnels, Pod owners, allocation slots, free lists, block affinities and handle counts. No allocation is inferred from a Kubernetes PodCIDR. |
| `scheduling` | Require six uncordoned Linux nodes and two distinct operator hostname domains after hard taints and chart tolerations. Both existing bootstrap Jobs must select at least one common control-plane node and tolerate its hard taints. Check host networking and Klipper tag on both Jobs. These checks cannot predict scheduler capacity or future Job specs. |
| `admission` | Kyverno admission rollout, Service and EndpointSlice ports, ready Pod ownership through the ReplicaSet and Deployment, and policy validation rules for creating and updating Policies and ClusterPolicies. Review fail-closed webhook rules and denying admission policy bindings that may affect bootstrap or retirement. |
| `workloads` | Host- and Pod-network Pods, readiness, controller ownership, active Job Pods, `emptyDir` and other storage use, StatefulSets, claims, volumes, attachments, disruption budgets and current headroom. Resolve a retained traffic-test namespace separately. |

`issuer_tunnel_owners` lists **one-based positions in the six inventory names
sorted lexically**, in the order of the three Pod-range issuer `/32`s. Keep the
private revision and protected job link together. `tunnel_ownership_sha256`
binds the cluster and issuer UIDs, cohort, all six tunnel assignments and
ordered issuer addresses. Reassigning two tunnels changes the evidence even
when the policy check still reports three `tunnel` entries. The digest cannot
restore an address. A future writer must independently retain and verify
pre-retirement ownership before any destructive action.

Qualification expects each `IPAMHandle.spec.block` key to be the canonical
block CIDR and each count to match the allocated slots for that handle.
The packaged CRD specifies integer counts but leaves the key format open.
An unfamiliar representation leaves ownership unknown.

Treat `unknown` as missing evidence and `blockers` as reasons to stop. A
failed read can identify the stage (`host-image-cache`) or resource kind
(`server-api-ipamhandle`). A failed host read still allows server API
observations. The MTU, file label and all-node cache thresholds are conservative
review gates for this rehearsal. Resolve findings separately; a missing cached
digest alone says nothing about registry availability. Require
`status: observed`, `observations_complete: true`, `migration_authorized: false`
and all 18 inventory, connectivity and qualification rows passing with zero
changes. The job never writes a recovery record, deploys a workload, runs an
admission dry-run, sends test traffic, changes a label or repairs a host.

For a blocked run, read the node summaries before the final assertion:

- **`unknown: host-routes`**: `route_failure` locates the failed step.
  `forwarding-read` means the collector could not read or validate the
  two-byte `ip_forward` setting. A valid `0` reports `ipv4-forwarding-disabled`.
  Check `address-command` or `address-json` for interface discovery,
  and `address-records`, `interface-state` or
  `interface-mtu` for the returned fields. `peer-command`, `peer-json`,
  `peer-result`, `peer-metrics` and `peer-mtu` refer to one route lookup.
  `route_peer` counts from 1 through 5 in sorted inventory order with the
  reporting host removed. JSON checks reject duplicate keys. A completed
  lookup with the wrong source or device produces `incomplete-peer-routes`.
- **`unknown: admission`**: `admission_failure` identifies the first incomplete
  check: bootstrap namespace labels, Kyverno rollout or Service, EndpointSlice,
  Pod, controller or port checks, webhook list, client, rules or matching,
  or a policy binding. Kubernetes permits a configuration to omit `webhooks`
  or supply `[]`; either contributes zero hooks. An explicit `null`, a non-list
  value or more than 500 hooks stops the check at `webhook-list`. Each hook
  still needs nonempty rules. Missing or inactive Kyverno policy validation
  blocks qualification with `kyverno-validation-webhook`. The job makes no
  admission request.
- **`bootstrap-admission-review`**: check `fail_closed_candidates` and
  `denying_policy_candidates` separately. The latter counts native Kubernetes
  validating admission policy bindings. The job does not list Kyverno policies.
  `admission.webhook_review` shows up to eight candidate hooks, starting with
  `Fail` hooks targeting `kyverno/kyverno-svc`, then other `Fail` hooks, then
  `Ignore` hooks. All candidates count. To identify a hook privately, compare
  `name_sha256` with the SHA-256 of UTF-8 `kind/configuration-name/webhook-name`
  without a trailing newline. Use the reported configuration `kind` verbatim.

  `namespace_selector_matches` shows which namespace labels match. For each
  candidate, `request_matches` lists the matching operations for
  [selected requests](../plugins/module_utils/platform_rke2_cilium_qualification.py)
  by namespace, API version and resource. For example, `CREATE` under
  `tigera-operator/batch/v1/jobs` or `tigera-operator/v1/pods` warrants review
  of the Calico uninstall hook. Check `kube-system` for the Helm Jobs, Cilium
  agent and operator. The `cluster` prefix covers cluster-scoped resources
  independent of namespace labels. For Namespace objects, the prefix names
  the Namespace itself: `cilium-secrets` for creation or `tigera-operator`
  for deletion. The namespace selector applies to those labels.

  The report checks direct rule matches, including wildcards. Review equivalent
  API versions when `match_policy` is `Equivalent`. True `object_selector` or
  `match_conditions` flags require separate evaluation of labels or CEL.
  For `protect-generation-labels.kyverno.svc`, see the
  [Kyverno generation label check](#kyverno-generation-label-check).
  Empty `request_matches` cannot clear the broader gate. A matching `Fail` hook
  may prevent bootstrap if its only endpoint depends on ordinary Pod networking,
  even when a policy would permit the request.
- **`workload-disruption`**: check `pdbs_without_headroom` alongside the Pod
  counts. `workloads.pdb_review` shows up to eight budgets, zero allowance
  first, then positive allowance, in namespace/name order within each group.
  Every zero allowance blocks qualification. Compare
  `name_sha256` privately with the SHA-256 of UTF-8 `namespace/name` without
  a trailing newline. Compare the configured `min_available` or `max_unavailable`
  (integer or percentage) and `unhealthy_pod_eviction_policy` with the current
  `disruptions_allowed`, healthy and expected counts, and `DisruptionAllowed`
  reason (`InsufficientPods`, `SyncFailed`, `SufficientPods` or `unknown`).
  `deployment_candidates` lists same-namespace template label matches for the
  issuer, Typha, Calico controllers, CoreDNS, Kyverno admission and Tigera
  operator.

  `selected_pods` counts all Pods whose current labels match the budget in
  its namespace, including host-network Pods. In `policy/v1`, an omitted or
  null selector matches none and `{}` matches all. `selected_pod_owners`
  groups those Pods by the same Deployment aliases after verifying both
  controller references and UIDs from Pod to ReplicaSet to Deployment.
  `unattributed` includes other workloads and unverified ownership. For
  example, `selected_pods: 1` with `selected_pod_owners: {issuer: 1}` confirms
  that the budget selected one issuer Pod at observation time. A `null`
  diagnostic means the field is absent or unavailable. A positive allowance
  can fall to zero after one eviction. Keep each budget in force and verify
  headroom before any disruption.

Webhook matching conservatively considers resource groups, operations, scope
and namespace selectors in `kube-system`, `tigera-operator`, `calico-system`
and the proposed `cilium-secrets` namespace. The pinned chart creates that
namespace and installs RBAC there. A pre-existing namespace blocks the check.
For these candidates the report also checks `kyverno` and `bastion-system`.
An empty or omitted namespace selector matches without a label lookup. A
selector that needs unavailable labels returns `null`. These additional
comparisons do not expand the gate. A Ready endpoint today cannot demonstrate
availability during Pod network loss. Passive checks also leave effective path MTU, firewall
rules and UDP delivery, SELinux access under the real workload identities,
image pulls, hook DNS and Service routing, issuer isolation, traffic recovery
and independent rollback untested. Keep the [traffic suite](rke2-operations.md#workload-network-smoke)
and [independent status](rke2-cilium-migration-status.md) separate.

### Kyverno Generation Label Check

Read `admission.kyverno_generation_protection` even if `webhook_review` reached
its eight-entry limit. Kyverno `v1.19.2` [registers this webhook](https://github.com/kyverno/kyverno/blob/e63308f1e16c05cd009ac4864be6ec25c66b49be/pkg/controllers/webhook/generation_protection.go#L11-L37)
independently of workload policies. Its rule covers CREATE and UPDATE across
resources and subresources. The API server calls it only when the object has
the `generate.kyverno.io/policy-name` label, including an empty value. For
UPDATE, [either the old or the new object can match](https://github.com/k3s-io/kubernetes/blob/e062a219b4ebf46380fd00920a3fb2ce4df59a82/staging/src/k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/object/matcher.go#L50-L61).

`registration: matched` means `kyverno-resource-validating-webhook-cfg`
contains exactly one `protect-generation-labels.kyverno.svc` entry with the
pinned selector, rules, Service route and admission settings. The check requires
a nonempty CA bundle; it cannot establish TLS trust or reachability. Review the
registration for `absent`, `ambiguous`, `selector-mismatch` or `mismatch`.
Only a match produces counts:

- `objects` covers every object in the [existing API lists](../roles/rke2/files/cilium_qualify.py)
  across all namespaces and cluster scope. `pod_templates` separately covers
  Deployments, DaemonSets, ReplicaSets, StatefulSets, Jobs and CronJobs.
  Each reports `total`, `matches`, `matches_by_kind` and `unknown`. A template
  match describes labels a controller could put on a Pod. Unreadable labels
  or missing templates count as `unknown` and prevent a conclusion of absence.
- `uncollected_updates` lists reviewed UPDATE targets without direct collection:
  CRDs, CiliumNodes, Leases, ConfigMaps and Secrets. No additional reads occur.

Zero matches cannot establish the labels on future requests, including changes
made during admission. The diagnostic never clears `bootstrap-admission-review`.

## What Is Observed

The initial profile is deliberately narrow: Rocky 10, x86_64, native RPM
RKE2 `v1.35.5+rke2r2`, IPv4, Calico `v3.32.0`, VXLAN, Calico IPAM with strict
affinity, and kube-proxy retained. It requires healthy active/enabled native
services, the exact inventory node identities, and coherent network declarations.

The preflight checks:

- **Every node:** native configuration and version, service/process identity,
  platform/kernel observations, and the protected Calico CNI conflist at
  `/etc/cni/net.d/10-calico.conflist`. This fixed profile does not discover or
  fall back to alternative CNI directories.
- **Every server:** local API readiness, exact Ready node cohort and version,
  embedded-etcd member identity, local endpoint status, and common quorum/leader.
  The two etcd observations execute the installed `etcdctl` in the existing
  static Pod; they do not create a workload or change etcd data.
- **Ingress:** the existing task-only guard verifies current platform ingress
  absence and rejects unfinished or malformed ingress migration records.
  Records must be absent on all servers or observed complete on all servers.
  Historical completion is recognized independently of current absence; this is
  not a replay of old ingress hashes against later configuration. Existing
  ingress helpers and journals are unchanged.
- **Calico artifacts:** exact embedded chart archives, fixed local source/live
  HelmChart specification agreement, native AddOn ownership, owned completed
  installation Jobs with the pinned native owner-reference contract below, and
  the pinned 32-CRD API identity/ownership set. A missing or failed API is not an
  empty resource list.
- **Calico health:** current-generation Installation status, TigeraStatus,
  operator/Node/Typha/kube-controller rollout and expected image references.
- **Addressing:** configured Pod/Service/DNS ranges, ServiceCIDR API agreement,
  node PodCIDRs, actual pools and IPAM blocks, Service addresses and active Pod
  addresses. Calico block allocation is **not assumed to match node PodCIDRs**;
  the report counts blocks outside their owner's Kubernetes PodCIDR for review.
- **Review blockers:** competing fixed CNI artifacts, HelmChartConfig
  customization, and Calico-specific policy, BGP, host-endpoint, network-set,
  reservation, staged-policy and optional operator-feature resources. The
  [BGP defaults rule](#review-a-bgp-configuration-blocker) admits one specific
  configuration on the pinned network profile.

Kubernetes NetworkPolicies are counted separately, including policies with
`ipBlock` peers. Their existence is not automatically a blocker, and successful
inspection does not establish Cilium's equivalent allow/deny behavior. Native
Tier/Felix configuration and allocation details still require migration design
review. Raw configurations, policy bodies, workload environment and chart
payloads stay inside protected processing; only bounded summaries and static
reason codes are reported. Treat report output as private operational evidence.

## Artifact Provenance

The Calico chart-content SHA-256 pins were extracted from the released
`docker.io/rancher/rke2-runtime:v1.35.5-rke2r2` Linux/amd64 manifest
`sha256:0dd44dd0469146ae7ba81893ee9791425dcb56d53713fb03c54e1df2bda9d1e1`
and its digest-verified layer
`sha256:4d61235bd89a11b7026f391505bed68463c76cbe534688eaa756aca14decd87b`.

| Embedded chart | Version | Decoded archive SHA-256 |
| --- | --- | --- |
| `rke2-calico` | `v3.32.003` | `6ca1befae58b0c72284099a1f6cb554e32dc06c4563513308e5b864cea00139b` |
| `rke2-calico-crd` | `v3.32.003` | `6ae47951f97230e4b01e263e80b22bfb63b7f402f8aea571b510f3207d0fdfd0` |

Both releases use Helm namespace `kube-system`; the operator Deployment lives
in `tigera-operator`. The workload owner is `Installation/default`, while the
operator and CRDs have their respective Helm release ownership. The packaged
operator is `v1.42.0`. The CRD chart serves legacy `crd.projectcalico.org/v1`,
`operator.tigera.io/v1`, and `policy.networking.k8s.io/v1alpha2`, including
`ClusterNetworkPolicy`. It does not contain `projectcalico.org/v3` CRDs.

The [pinned RKE2 dependency graph](https://github.com/rancher/rke2/blob/v1.35.5%2Brke2r2/go.mod#L76-L85)
selects Helm-controller `v0.17.1` and Wrangler `v3.4.0`. Its
[K3s Helm-controller registration](https://github.com/k3s-io/k3s/blob/7632c79a8a39/pkg/server/server.go#L241-L252)
uses `WithSetOwnerReference(false, false)`, and
[Wrangler emits both boolean pointers](https://github.com/rancher/wrangler/blob/v3.4.0/pkg/apply/desiredset_process.go#L120-L128).
Each Calico installation Job must therefore have exactly one six-field owner
reference: `apiVersion: helm.cattle.io/v1`, `kind: HelmChart`, its exact chart
`name` and live chart `uid`, and explicitly boolean `controller: false` and
`blockOwnerDeletion: false`. Missing, extra, conflicting or malformed references
fail closed, including omitted flags, strings and numeric zero. These flags are
specific to Helm installation Jobs; operator-owned Calico workloads retain their
separate controller-reference checks. Owner UID binding and completed Job status
remain separate checks, and neither establishes Helm release freshness.

The operator's pinned
[`DefaultCNIDirectories`](https://github.com/tigera/operator/blob/d52eb950de28b06f90623544ee09f322d931651b/pkg/render/node.go#L1890-L1907)
uses `/etc/cni/net.d` for RKE2, and its
[installer environment](https://github.com/tigera/operator/blob/d52eb950de28b06f90623544ee09f322d931651b/pkg/render/node.go#L1304-L1314)
selects `10-calico.conflist`. The chart's
[values](https://github.com/rancher/rke2-charts/blob/bc30727a56141bd1bdc16607655136129382635a/charts/rke2-calico/rke2-calico/v3.32.003/values.yaml)
and [Installation template](https://github.com/rancher/rke2-charts/blob/bc30727a56141bd1bdc16607655136129382635a/charts/rke2-calico/rke2-calico/v3.32.003/templates/crs/custom-resources.yaml)
do not override that directory. Source defaults establish the profile expectation;
the preflight must still observe each node's protected file.

The [RKE2 build](https://github.com/rancher/rke2/blob/v1.35.5%2Brke2r2/charts/build-chart.sh)
modifies chart metadata before embedding. Public chart-repository archive
digests are therefore not substitutes for these native pins. A different runtime
requires a new review even when version labels match. These are predecessor
identity pins, not a recommendation to deploy an unreviewed software version.
Version/advisory review and immutable Cilium image selection remain prerequisites
for a later migration implementation.

## Interpret the Result

- **`status: blocked`:** a required observation failed, evidence disagreed, or a
  reported customization needs review. The playbook fails; it does not repair
  anything. `observations_complete` distinguishes completed inspection with
  review blockers from missing/unqualified evidence.
- **`status: observed`:** the bounded predecessor observations succeeded without
  those blockers. Every host must finish with zero changes.
- **`migration_authorized: false`:** always. Neither state is permission to
  change CNI or proof that an in-place conversion will succeed.

Collector failures report `node-observation-<stage>-<reason>`, using fixed
allowlists on both sides of the transport. For example,
`node-observation-cni-missing-cni-directory` identifies the missing expected
directory. Unexpected exceptions use `inspection-failed` within the known stage;
module loading is covered by `source-load`. Missing, malformed, oversized or
unrecognized failure envelopes remain `node-observation-unavailable`. Native
stderr and arbitrary exception text never become report diagnostics.

The report keeps explicit remaining review items for Calico teardown ordering,
old sandbox retirement, outage/backup/recovery arrangements, actual NetworkPolicy
traffic tests, kernel/MTU/image qualification, and Helm release/job freshness.
An owned completed Helm Job alone does not prove that its installed release
matches every current value. This preflight deliberately does not read Helm
release Secrets or assert full stored-release equivalence.

RKE2 documents changing the primary CNI on a running cluster as unsupported and
untested. The intended in-place, planned-outage conversion therefore still needs
a separately implemented and rehearsed transition and recovery procedure.

### Pinned Cilium Configuration

The [role HelmChartConfig](../roles/rke2/files/rke2-cilium-config.yaml) is
the single reviewed source for `v1.35.5+rke2r2`, Linux/amd64. No playbook installs it.
It targets `kube-system/rke2-cilium`, chart `1.19.303`, Cilium `1.19.3`. It
retains kube-proxy and uses the existing IPv4 Node PodCIDRs with Kubernetes
IPAM and VXLAN on UDP 8472. The chart writes `05-cilium.conflist` when ready;
it cannot retire Calico sandboxes. The three workload images are pinned by
digest. RKE2 supplies the network globals; this profile assumes an empty system
default registry. `failurePolicy: abort` prevents Klipper from uninstalling and
reinstalling a failed Cilium release. A future transition must verify the live
HelmChartConfig before the first chart install and keep the API VIP, DNS,
Service CIDR and ingress `none` intact.

This is a **single-cluster** policy profile. For `1.19.3` it sets
`clustermesh.policyDefaultLocalCluster: false` to avoid the affected
Kubernetes NetworkPolicy translation in [GHSA-fm8w-2m5w-9j7r](https://github.com/cilium/cilium/security/advisories/GHSA-fm8w-2m5w-9j7r).
The [policy watcher](https://github.com/cilium/cilium/blob/v1.19.3/pkg/policy/k8s/watcher.go#L170-L175)
passes an [unqualified cluster selector](https://github.com/cilium/cilium/blob/v1.19.3/pkg/clustermesh/types/option.go)
in this mode. Require no ClusterMesh peers or configuration, including the
agent's optional `cilium-clustermesh` Secret.
[`policyCIDRMatchMode: [nodes]`](https://github.com/cilium/cilium/blob/v1.19.3/Documentation/security/policy/layer3.rst#L453-L470)
lets CIDR rules match nodes across **all** policies. Neither option identifies the process making
a connection. Keep the existing [issuer trust boundary](../roles/k8s_bastion_access/README.md#native-proxy-trust-boundary);
do not carry Calico tunnel `/32`s into successor policy. Qualify narrowly
reviewed API-server sources, authorized proxy health, blocked direct Pod
access and API egress on the Cilium datapath before ending the write freeze.

[The offline render test](../tests/python/test_rke2_cilium_profile.py) takes
`PLATFORM_CONFIG_TEST_HELM` (the Klipper image's Helm `v3.20.2`) and
`PLATFORM_CONFIG_TEST_RKE2_CILIUM_CHART` (the decoded **embedded** chart
archive). It checks both digests before rendering, compares the complete set of
18 parsed objects with the verifier's pin and checks each regular and init
container. Omitting the profile leaves all three images without digest pins,
`policy-default-local-cluster: "true"` and an empty `policy-cidr-match-mode`.
Review the source, chart, rendered objects and runtime checks together before
an RKE2 upgrade. The render does not establish issuer reachability.

Run inside an isolated test container with both reviewed artifacts mounted
read-only at `/proof`. The standard wrapper does not mount these files:

```bash
PLATFORM_CONFIG_TEST_HELM=/proof/helm \
PLATFORM_CONFIG_TEST_RKE2_CILIUM_CHART=/proof/cilium.tgz \
  python -m pytest -n 0 -x --durations=10 tests/python/test_rke2_cilium_profile.py
```

### Installed Profile Guard

Ordinary RKE2 only admits plain `rke2_cni: cilium` on the existing six-member
Rocky 10/x86_64 cohort. The [task-only check](../roles/rke2/tasks/cilium_profile.yml)
runs after the selector check, before firewalld and base dependencies in
`rke2.yml`, then again at role entry and after the last worker and handlers.
The last check runs even for an agent-only limit. Standalone `rke2-smoke.yml`
and the existing base post-check repeat it. Direct role callers have already
run meta dependencies. Both check and apply use fresh reads of every member.

The [verifier](../plugins/module_utils/platform_rke2_cilium_profile.py) and
[native reader](../roles/rke2/files/cilium_profile.py) require:

- The exact installed release and inventory settings, native systemd startup
  without overrides or drop-ins, SELinux enforcing, `cilium` on servers and
  no selector on agents. This profile permits only `node-label` and `node-taint`
  in `rke2_extra_config`, no disabled components, ingress `none`, the API VIP
  in the TLS SANs and HTTPS join endpoints on port 9345. Require kube-proxy
  on each node, Pod CIDR `10.42.0.0/16` with distinct `/24`s, Service CIDR
  `10.43.0.0/16` and cluster DNS `10.43.0.10`.
- One `rke2-cilium-config.yaml` under `/var/lib/rancher/rke2/server/manifests`
  on the first inventory server. All three watched trees are scanned recursively,
  including `.skip` files, alternate names and extra documents. Each server also
  needs its packaged `rke2-cilium.yaml`. Both Addons must match their source
  and checksum. The live HelmChartConfig must match the complete literal spec,
  including `failurePolicy: abort`.
- A bootstrap-only `/var/lib/platform-config/rke2/cilium-profile.json`.
  The customization and record must be single regular root:root files, mode
  `0600`, with protected parents and policy-matching SELinux labels. The
  record has exactly `schema` (integer `1`), `bootstrap` (inventory host),
  `cluster_uid` (`kube-system` Namespace UID), `source_sha256`, `addon_uid`
  and `helmchartconfig_uid` for the customization. A changed UID blocks
  adoption even when the spec matches.
- Agreement through the three verified local APIs on ownership, the embedded
  chart archive, injected globals, Helm-controller management, latest deployed Helm revision, release
  values and manifest, `cilium-config`, current rollouts and Pods. Each running
  Cilium container ID and image digest must agree with local containerd.
- Only the `05-cilium.conflist` portmap chain. Each agent's `/v1/config` and
  `/v1/healthz` responses must come from the containerd-reported PID via
  `/run/cilium/cilium.sock`. Check runtime arguments, policy enforcement and
  the [resolved configuration](https://github.com/cilium/cilium/blob/v1.19.3/pkg/option/resolver/resolver.go)
  under `/proc/<pid>/root/tmp/cilium/config-map`. Reject ClusterMesh inputs
  and peers, CiliumNodeConfig objects, and node label or annotation overrides.

The [offline guard tests](../tests/python/test_rke2_cilium_guard.py) use
synthetic observations. The containerd image references, socket access,
configuration projection and API defaults still require guest qualification.
The profile proves neither packet delivery nor issuer isolation.

Keep the writer freeze in force. Only a separately reviewed migration writer
may publish the customization and record, retain independent attempt evidence,
and prove the Addon and HelmChartConfig existed before chart creation. The
installed check cannot establish that ordering or qualify a fresh installer
Job. It never writes, repairs, adopts or restarts anything. Missing evidence,
an incomplete list or any disagreement stops further phases. Preserve earlier
effects and review the failed stage; never create a record manually. Keep raw
API, Helm, configuration and runtime data out of reports.

After an approved handoff, review **zero predicted changes** on a fresh
`rke2-converge-plan` even when the job succeeds. Deployment and live traffic,
issuer and recovery checks require separate approval. The Calico preflight and
[independent status observation](rke2-cilium-migration-status.md) stay separate.

### Review a BGP Configuration Blocker

Read `addressing.bgp_configuration` in **Report sanitized observations and
remaining migration review**, immediately before the final assertion. The
report is available after all nodes were observed and the servers agreed.
On the pinned profile (computed BGP `Disabled`, pool VXLAN `Always`), one
cluster-scoped `default` passes the BGP check only if `packaged_defaults.exact_match`
is `true` and both the `BGPPeer` and `BGPFilter` lists are empty. Any other
present configuration retains `calico-bgpconfiguration-requires-review`,
including an empty or omitted spec. An absent configuration remains acceptable.

| `shape` | What the servers observed |
| --- | --- |
| `absent` | The complete list was empty. |
| `default-empty-spec` | One cluster-scoped object named `default` with an explicit `spec: {}`. |
| `default-spec-omitted` | One `default`, but the API omitted `spec`. |
| `default-with-settings` | One `default` with at least one spec field, even if its value is false, null or an empty list. |
| `non-default-name` | One object with another name, including node-specific names. |
| `multiple` | More than one object. |

For `default-with-settings`, `review_fields` lists only fixed, recognized
field names present (for example `programClusterRoutes` or `serviceClusterIPs`).
`other_fields_present: true` means at least one key is outside that list.
Neither values nor unrecognized keys are disclosed.

For this shape, read `packaged_defaults.exact_match`. It is `true` only
when the **entire** spec contains just `logSeverityScreen: Info` and
`serviceLoadBalancerAggregation: Enabled`, and the served v1 CRD has the
same two top-level string defaults as the [packaged schema](https://github.com/rancher/rke2-charts/blob/bc30727a56141bd1bdc16607655136129382635a/charts/rke2-calico-crd/rke2-calico-crd/v3.32.003/templates/calico/crd.projectcalico.org_bgpconfigurations.yaml#L70-L138).
Both the spec and CRD are compared across servers. Other shapes do not
report a match.

On a mismatch, `packaged_defaults.differences` contains only fixed labels:

- `logSeverityScreen` or `serviceLoadBalancerAggregation`: the field is
  missing or its value differs in type, case or content.
- `extra-spec-fields`: at least one other spec key exists, even if its value
  is false, empty or null.
- `served-schema-defaults`: the served schema's object types or top-level
  defaults differ. Nested defaults are not top-level defaults.

Missing or malformed schema evidence cannot produce a match. The comparison
describes the returned spec and served schema; a peer, filter or independent
review blocker still prevents `status: observed`. The report retains the
actual resource counts even when the defaults are accepted.
[Calico v3.32.0 node startup](https://github.com/projectcalico/calico/blob/v3.32.0/node/pkg/lifecycle/startup/startup.go#L1364-L1391)
can create the empty `default`, and the API can supply the defaults. The
comparison does not establish who created the object or whether any routes
are advertised.

## Offline Verification

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 600s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_cilium_preflight_operation.py \
  tests/python/test_rke2_cilium_preflight.py \
  tests/python/test_rke2_cilium_preflight_target.py \
  tests/python/test_rke2_cilium_qualify.py \
  tests/python/test_rke2_cilium_qualify_host.py
```

These tests exercise the shipped playbook, existing guards, all-host barriers,
real validators and native typed-list/file readers with synthetic I/O. They also
check check-mode behavior, unchanged target files, original ingress helper pins,
and token/policy suppression under verbose diff output. Generated-probe tests
execute the complete wrapper with relocated native I/O, including the operator's
CNI layout, module-load failures and sanitized rejection envelopes. They do not establish
live dev acceptance, Cilium connectivity, migration reversibility, or a deployment-specific
rollout qualification.
The Job ownership matrix covers both Calico charts, strict native boolean flags,
foreign UID/name/GVK, incomplete or additional references, and the shipped
playbook's sanitized rejection of a foreign Job on the final server.
The qualification tests also cover the six possible issuer tunnel-owner
permutations, the local GET allowlist, host evidence types, admission and
storage blockers, conflicting server observations and suppression of addresses
and private ingress inventory values.
