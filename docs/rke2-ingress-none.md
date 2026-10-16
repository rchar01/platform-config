# RKE2 Without Platform Ingress

Set the same private inventory value throughout `rke2_cluster`:

```yaml
platform_ingress_controller: none
```

The three supported selections are `traefik` (the unchanged default), `kong`,
and `none`. With `none`, every server renders native `ingress-controller: none`,
and neither the bundled Traefik customization nor platform Kong is installed.
CoreDNS, the CNI, Kubernetes Services, API kube-vip and GitLab Runners remain
independent of ingress. Outbound telemetry does not require a controller.

## Fresh Installation and Ordinary Convergence

Fresh `none` uses the existing `rke2-bootstrap-plan` and `rke2-bootstrap`
operations and their source/pristine-node checks. No controller-specific pins
are required. Ordinary convergence and both ingress smoke paths actively inspect
absence; they do not treat a skipped controller branch as validation.

The task-only all-server guard in `playbooks/rke2.yml` runs before firewalld and
role dependencies, including in check mode and when the caller limits the play
to fewer nodes. It rejects a mixed selector, existing non-`none` configuration,
partial installation, retained controller resources or unfinished migration.
It admits fresh servers alongside already-installed `none` servers during serial
bootstrap. Direct role callers have a second guard before RKE2 main-task writes;
role meta dependencies still precede that guard.

Existing bundled Traefik must use the explicit migration below. Selecting `none`
is not permission for ordinary convergence to uninstall an existing controller.
After completed migration, ordinary convergence can maintain `none` and smoke it.
Retained Gateway API CRD definitions are compatible with migrated `none`.

## Supported Existing Installation

The initial migration admits only:

- RKE2 **`v1.35.5+rke2r2`** on every node, with **3, 5, 7 or 9** healthy embedded
  etcd/API servers and optional agents. Server and agent membership is disjoint
  and covers the complete cluster. Node names and IPv4 addresses are unique.
- The native RPM services, standard `/etc/rancher/rke2/config.yaml` and
  `/var/lib/rancher/rke2/server/manifests` paths, enabled/started desired services,
  and effective configuration matching the ordinary rendered template exactly
  except for the approved ingress change. Custom units, competing configuration
  fragments and unqualified environment overrides fail closed. The packaged
  `HOME=/root` and `RKE2_SELINUX=true` sysconfig defaults are admitted only when
  consistent with the rendered configuration. The native rewritten process title
  (`/usr/bin/rke2 server` or `/usr/bin/rke2 agent`) is admitted exactly; effective
  systemd launch arguments remain fixed and the running `/proc/<MainPID>/exe`
  must match the installed `/usr/bin/rke2` executable.
- Bundled controller chart **`39.0.703`** and CRD chart **`39.0.702`**, authenticated
  through the installed Helm releases, live resources and native AddOn ownership.
  Native embedded `chartContent` must have canonical bounded base64 and match the
  exact packaged archive digest below. The fixed Kubernetes-API chart URL form
  remains accepted; combined URL/content sources and foreign archives are rejected.
  The existing HCC must match the managed template, including its current
  NodePorts and default-class setting, with its source only on the bootstrap server.
  Only helm-controller `0.17.1`'s exact `failurePolicy: reinstall` API default is
  normalized for that comparison; its complete live spec remains bound in the
  migration record.
  Stored Helm manifest comparison excludes server-owned top-level status and
  recognizes only omitted DaemonSet `minReadySeconds: 0` and pod-template
  `hostNetwork: false`; other desired fields, types and live-object bindings
  remain strict.
- No classless/default or Traefik Ingress consumers, other ingress controllers,
  shared Traefik/Hub consumers, or instances of the inspected Traefik/Hub/Gateway
  API definitions. The initial route deliberately rejects these dependencies
  rather than migrating application routes.
  Controller detection excludes only the exact native Helm installer argument
  pair `--set-string global.systemDefaultIngressClass=traefik`, in regular `helm`
  containers of `kube-system` `helm-install-*` Jobs/Pods. This shared default is
  also injected into unrelated add-on installers; their names, images, labels
  and other arguments remain inspected. Object hashes and actual controller
  parent-UID ownership checks are unchanged.

Join endpoints use the ordinary role's defaults: an explicit `rke2_server_url`
takes precedence, otherwise `rke2_bootstrap_host_address` selects the address,
falling back to the bootstrap host's `ansible_host` or inventory name. The
installed configuration must already agree; migration changes only ingress.

Native `none` removes the Traefik **CRD chart as well as its controller**.
The route verifies Gateway definitions have `helm.sh/resource-policy: keep` in
the **stored Helm manifest**, not only in the current live annotation. It binds
their identities and verifies preservation. Empty Traefik/Hub definitions owned
by the bundled chart are removed by native uninstall. A successful uninstall
Job alone is insufficient: the bundled uninstall script can mask Helm failures.
Native teardown still needs schedulable Helm jobs and an available Helm-job image;
read-only preflight does not prove that a subsequent image pull will succeed.

The embedded archive pins come from the released
`docker.io/rancher/rke2-runtime:v1.35.5-rke2r2` Linux/amd64 manifest
`sha256:0dd44dd0469146ae7ba81893ee9791425dcb56d53713fb03c54e1df2bda9d1e1`
and its digest-verified layer
`sha256:4d61235bd89a11b7026f391505bed68463c76cbe534688eaa756aca14decd87b`:

| Embedded chart | Decoded archive SHA-256 |
| --- | --- |
| `rke2-traefik` | `cebb885f8beaeabc9a1184952ec09869deaa87f29cf7bcdf1db4253f8ba18848` |
| `rke2-traefik-crd` | `c71665ad8d4d3cf667136b316aac8db742ab5d1fdc88e053183062a7e83c6a99` |

RKE2's pinned [`build-chart.sh`](https://github.com/rancher/rke2/blob/a779b949d9a7987fc51e7c71c146db4160d0e3bf/charts/build-chart.sh)
changes `Chart.yaml` before embedding the archive. Public chart-repository TGZ
digests therefore do not identify these packaged bytes. Other builds or runtime
artifacts with different embedded bytes require separate review, even if their
chart version strings match.

Review external workload load-balancer backends and any certificate automation
before planning. External traffic dependencies cannot all be discovered from
Kubernetes objects. Retire their use of the Traefik NodePorts separately. The
API VIP is distinct from the workload ingress frontend.

## Restart-Time Changes to Unrelated HelmCharts

RKE2 `v1.35.5+rke2r2` injects cluster-global `spec.set` values into local
HelmChart sources during server startup, including custom charts added after the
previous startup. The source watcher then reconciles those files. This can also
make an existing `createNamespace: false` source field explicit in a live object
that previously omitted it.

The original migration authenticated current hashes without detecting those
pending rewrites. A ready plan stopped after the first restart with
`preserved-resource-drift`. That run required separately reviewed restoration of
the affected Runner source/live definitions to their original journal hashes,
followed by the unchanged forward-recovery route.

Fresh plan and apply now run an additional **read-only, all-server startup guard
before any journal or configuration write**. It uses the existing observations:

- Unrelated local HelmCharts must be direct, single-document sources. List-shaped
  manifests and multi-document chart files are outside this admission contract.
- Every source field must agree with the live object after the existing narrow
  normalization. In particular, explicit source `createNamespace: false` requires
  an actual live boolean false. Additional API-defaulted live fields remain bound
  by the original complete preservation hashes.
- Injection-enabled `.yaml`/`.yml` charts must already contain the exact string
  globals for the pinned native IPv4 defaults: cluster CIDR `10.42.0.0/16`, service
  CIDR `10.43.0.0/16`, DNS `10.43.0.10`, domain `cluster.local`, data directory
  `/var/lib/rancher/rke2`, Prime false and empty default registry. The IPv6 CIDR
  and two registry globals may be absent or empty strings. Merely having all
  global keys is insufficient; conflicting values and wrong types are rejected.
- When any preserved chart is injection-enabled, every server must use the
  ordinary rendered configuration fields plus, optionally, those exact scalar
  defaults and boolean `prime: false` / `disable-agent: false`. Each `node-ip`
  must match its canonical inventory IPv4. Additional or appended configuration
  keys, non-default networks, domains and registries are rejected rather than
  reproducing native flag/default resolution.
- The canonical annotation `rke2.cattle.io/inject-cluster-config: "false"` opts a
  chart out of injection comparison; source/live comparison still applies. Only
  absent, `"true"` and `"false"` annotation values are admitted. Native injection
  does not scan `.json` sources; those still require source/live agreement.
- Injectable sources must not contain ownership or kubectl-prefixed metadata
  that native export removes but the existing preservation hashes retain.
  The intended ingress-global change remains the sole ignored chart-value delta.

Failures report a bounded reason and host/chart or source identity, without chart
contents. Resolve rejected inputs through separately reviewed preparation; the
guard does not rewrite sources, add opt-outs, restart nodes, or rebase hashes.
Its fixed input contract follows the pinned
[RKE2 injector](https://github.com/rancher/rke2/blob/a779b949d9a7987fc51e7c71c146db4160d0e3bf/pkg/bootstrap/bootstrap.go)
and [K3s defaults](https://github.com/k3s-io/k3s/blob/7632c79a8a39/pkg/cli/server/server.go).

Status remains observational. Retained recovery and completed replay use their
original bindings; the three journal-bound helpers are byte-identical. If an
operation is interrupted, retain its journals and pins and review recovery
independently. This guard qualifies a bounded injection/source-replay case, not
all possible native package or controller changes at restart.

## Separate Chart Preparation

`rke2-ingress-none-prepare-plan` and `rke2-ingress-none-prepare-apply` prepare
known retained chart sources before a fresh migration takes its preservation
baseline. They reuse the existing complete-cohort observations, predecessor
validation and unchanged startup guard. They require the installed Traefik
predecessor, healthy nodes/quorum and **no migration journal on any host**.

The fixed writable scope is the bootstrap server's `kube-vip.yaml` and the
inventory-declared `rke2-gitlab-apps.yaml` / `rke2-gitlab-platform.yaml` under the
standard manifest directory. Chart identity, repository/version, reviewed
repository-CA digest, Addon ownership/checksum and source/live agreement must
match. All remaining charts must already satisfy the startup guard. Custom
paths, duplicate sources, other affected charts and conflicting globals fail.

The preparation report is read-only in both normal and check mode. It reports
only host/chart names, keys to add and whether source replay will make an
existing Runner `createNamespace: false` explicit live. `ready: false` with
proposals means preparation is needed, not that writes occurred. Raw source,
native configuration and object evidence remain protected.

Apply is a separate manual CI action:

1. Repeat all read-only admission on the full cohort, including strict native
   API VIP TLS using the existing kubeconfig when kube-vip is enabled.
2. Add only missing **nonempty** native globals, with exact string values.
   Existing empty fields remain exact; absent empty globals remain absent.
   Preserve `global.systemDefaultIngressClass`, chart/application values and all
   other source fields. Wrong values/types are refusals, not normalization.
3. Reauthenticate protected files, config, service invocation and chart/Addon
   bindings. Publish only fixed candidate sources, atomically per file, preserving
   root ownership, `0644` mode and xattrs/SELinux. No packages, helper installation,
   API patch, RKE2 restart or migration journal is part of preparation.
4. Poll bounded read-only observations for exact prepared sources, native Addon
   checksums and live chart specs, healthy unchanged workloads and full-cohort
   health. Native Helm execution must bind current arguments, values hash/mounts,
   chart/Job UIDs and the successful installer Pod. A successful Klipper revision
   mismatch no-op does not count as reconciliation. Recheck strict API VIP TLS.
5. Require a real second apply with zero changes, then a read-only zero-change
   post-check with no outstanding proposal. Run a fresh migration plan separately.

This is a closed profile for the repository's kube-vip and deployment-Runner
charts, the pinned default Klipper image and no inherited installer proxy inputs,
extra values sources, HelmChartConfig or custom Job. Declared injection opt-outs
are outside preparation even when the ordinary startup guard admits them.
Preparation does not adopt arbitrary HelmCharts or repair a complete source whose
live object differs.

With the pinned network defaults and no inherited bypass entries, RKE2/K3s
supplies `NO_PROXY=.svc,.cluster.local,10.42.0.0/16,10.43.0.0/16` to the embedded
Helm controller even without an operator proxy. Preparation requires that exact
native value in both the Job and Pod, derived from the fixed domain/Pod/Service
CIDR defaults. Missing, duplicated or referenced entries, added bypass prefixes,
other proxy variables and Job/Pod environment drift remain refusals. See the
pinned [K3s producer](https://github.com/k3s-io/k3s/blob/7632c79a8a39/pkg/server/server.go#L513-L527)
and [helm-controller forwarding](https://github.com/k3s-io/helm-controller/blob/v0.17.1/pkg/controllers/chart/chart.go#L1060-L1084).

**Native reconciliation can run Helm jobs and roll workloads.** Exclude other
lifecycle/out-of-band operations and use the shared CI writer lock. Publication
is atomic per file, not across charts: a failure can leave prepared sources
behind. Retain those files and job evidence for review; no automatic rollback,
retry or cleanup follows. Migration recovery is for retained migration journals,
not a preparation failure. Reobserve actual state before a new approved attempt.

Preparation readiness is not migration authorization or live runtime
qualification. Publish supporting config and CI revisions, review private
selector/pin wiring, and run the read-only report before approving environment
writes. Existing migration-only pins do not supply these new routes.

## Fixed CI Operations

| Operation | Behavior |
| --- | --- |
| `rke2-ingress-none-prepare-plan` | Complete inventory/transport validation, ping and zero-change chart preparation report. |
| `rke2-ingress-none-prepare-apply` | Fresh report, guarded source preparation/native reconciliation, real zero-change second apply and read-only zero-change post-check. |
| `rke2-ingress-none-plan` | Complete inventory/transport validation, ping, read-only native preflight. A ready plan performs no target writes. |
| `rke2-ingress-none-apply` | Fresh all-host preflight, journal/config staging, serial server restarts, independent native teardown verification, exact customization cleanup, final checks and a separate zero-change completion check. |
| `rke2-ingress-none-status` | Read-only observation, including known incomplete migration states. |
| `rke2-ingress-none-recover` | Authenticate retained journals and explicitly continue toward `none`, followed by the same independent completion check. |

Each route accepts only the existing absolute inventory and owner-private,
transport-only controller JSON paths:

```text
scripts/platform-config-operation rke2-ingress-none-plan --inventory <absolute-inventory> --controller-vars <absolute-json>
scripts/platform-config-operation rke2-ingress-none-prepare-plan --inventory <absolute-inventory> --controller-vars <absolute-json>
scripts/platform-config-operation rke2-ingress-none-prepare-apply --inventory <absolute-inventory> --controller-vars <absolute-json>
scripts/platform-config-operation rke2-ingress-none-apply --inventory <absolute-inventory> --controller-vars <absolute-json>
scripts/platform-config-operation rke2-ingress-none-status --inventory <absolute-inventory> --controller-vars <absolute-json>
scripts/platform-config-operation rke2-ingress-none-recover --inventory <absolute-inventory> --controller-vars <absolute-json>
```

The launcher requires `CI=true` and `GITLAB_CI=true`; prepare-apply/apply/recover additionally
require the native `CI_JOB_MANUAL=true` context. These environment checks are
execution-lane guards, not an authorization mechanism independent of GitLab.
There are no node, limit, plan-artifact, action-selector or arbitrary playbook
arguments. The launcher validates and snapshots transport JSON before inventory
execution and requires complete successful evidence for every selected host at
each phase. Missing, ignored, rescued or failed evidence blocks the next phase.
Plan/status/post-check phases require zero changes.

The public `platform-ci/templates/rke2-ingress-none.yml` component supplies separate
preparation and migration plan/manual-apply pairs, plus independent
status/manual-recover selections. It uses the existing SSH bundle, known-hosts and source-fetch CA Files.
It supplies no cluster or Runner token. Paired hostname and destination/port key
maps ensure delegated SSH follows the actual target.

This lane uses the existing **artifact-free** plan/manual-action pattern. It does
not claim approval of a signed or persisted snapshot of plan observations. The
manual job uses the same pinned source/private revision and repeats preflight
before changing anything. Private composition supplies root include isolation,
reviewed published pins, the operations Runner and the existing shared writer
lock. Native UI confirmation is not API-proof approval. Finish all read jobs
before mutation and exclude concurrent lifecycle/out-of-band changes.

## Mutation and Recovery

The fixed apply entry is `migrations/2026-10-rke2-traefik-to-none.yml`.
It imports task-only migration code rather than ordinary role convergence:

1. Inspect every host and bind the cluster, node/etcd membership, exact config,
   owned chart resources and preserved application resources.
2. Establish protected journals on **all servers**, then stage the exact
   ingress-only config replacement on all servers before the first restart.
3. Restart one server at a time. Record intent first; wait for refreshed service,
   local API, all-node Ready and actual etcd quorum observations before advancing.
   Agents participate only in read-only checks.
4. After every server has adopted `none`, require actual chart/release/workload
   disappearance. Native RKE2 and Helm own packaged uninstall.
5. Remove only the exact managed HCC source and authenticated HCC/AddOn objects,
   using UID-preconditioned deletion and waiting for native orphan finalization.
6. Verify health, preserved resources and absence across the cohort, publish
   completion last, then run `playbooks/rke2-ingress-none-verify.yml` read-only.

The first server restart may initiate cluster-wide ingress removal. This is not
a rolling availability guarantee for Traefik. Unrelated HelmCharts may receive
RKE2's normal `global.systemDefaultIngressClass` injection; only that field is
normalized during preservation comparison.

Each server retains its root-owned `0600`, bounded schema-1 record at:

```text
/var/lib/platform-config/migrations/2026-10-rke2-traefik-to-none.json
```

Stages are `prepared`, `staged`, `restarting`, `restarted` and `complete`.
Records bind the cohort, predecessor/successor hashes, helper bytes and protected
resource evidence. Keep the same source/helper version and inventory during
recovery. They coordinate only this recorded procedure; the CI writer lock and
procedural exclusion remain necessary.

Use status after interruption. A successful status job means observation
succeeded; **`complete: false` is not migration success**, even when the job is
green. Failed observations are not converted into absence. Recovery may restore
one recorded stopped/restarting server while authenticating a surviving quorum.
It resumes forward, never automatically reinstalls Traefik or strips finalizers.
Unknown leftovers or a partial all-server journal establishment require reviewed
manual recovery; retain the evidence rather than deleting or inventing records.
Completed replay reauthenticates live state and performs no writes or restarts.

Prefer an external operations Runner with independent SSH access and recovery
availability. An in-cluster Runner can lose its control path during maintenance.
Private wiring is a separate step; nothing in these public routes edits or pushes
private inventory or deploys the change automatically.

## Verification Boundary

Focused offline tests run in the sanitized container:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_ingress.py \
  tests/python/test_rke2_ingress_none.py \
  tests/python/test_rke2_ingress_none_operations.py
```

For iterations, select the affected node IDs instead of repeating the whole
group. The tests exercise production validators, task chains, target journal
and file operations, fixed launcher/summary and negative/recovery paths with
synthetic native I/O. They do not establish live Rocky SELinux, RKE2/Helm
reconciliation, actual SSH loss, GitLab permissions or private pipeline wiring.
Qualify the matching multi-server runtime before the approved live transition,
then verify a fresh Runner job and actual telemetry delivery separately.

Focused preparation coverage uses the existing relocated native-I/O fixture:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 300s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_ingress_none_prepare_playbook.py \
  tests/python/test_rke2_ingress_none_prepare_validation.py \
  tests/python/test_rke2_ingress_none_prepare_target.py
```

This exercises the shipped read-only plan, writer, reconciliation polling and real
zero-change replay with modeled native I/O. It does not establish actual Helm
rollout, native SELinux, VIP TLS acceptance or private GitLab qualification.
