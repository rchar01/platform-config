# RKE2 Kyverno Controller

Installs Kyverno as a standalone RKE2-managed Helm release. The dependency-free
role writes `kyverno.yaml` on the first inventory `rke2_servers` host, then waits
for installation and controller readiness. The HelmChart lives in `kube-system`;
the release and workloads use the dedicated `kyverno` namespace.

## Sources and Requirements

- [Upstream Helm repository](https://kyverno.github.io/kyverno/): chart `kyverno`
  **3.9.2**, application **1.19.2**. The role supports the 3.9.x / 1.19.x family;
  update chart and image pins together after reviewing upstream changes.
- [Kyverno support](https://kyverno.io/docs/installation/releases/): Kubernetes
  **1.33–1.35**. Installation checks the running API version. The dev inventory's
  RKE2 `v1.35.5+rke2r2` is within that range.
- An existing active RKE2 server, its native kubectl/admin kubeconfig, and a
  protected RKE2 manifest directory. The play selection must include the first
  inventory server, which is the sole writer and probe host.
- Helm installer Pods need DNS and trusted HTTPS access to the chart repository.
  Nodes need access to `reg.kyverno.io/kyverno/*` and
  `ghcr.io/kyverno/readiness-checker`, directly or through existing containerd
  mirrors. Chart-repository trust and node image-registry trust are separate.
  Repository overrides must be trusted by the installer's existing CA bundle.
- API servers must be able to reach Kyverno's in-cluster webhook service.
  Kyverno manages its webhook certificates; external cert-manager/OpenBao setup
  is not required.

Fresh installation requires an absent `kyverno` namespace and HelmChart. An
existing installation must have this role's protected source and matching live
chart. Foreign sources, symlinks and a separate `kyverno` HelmChartConfig are
rejected before publication. This entry point does not adopt another installation.

## Dev Installation

Add to the private dev RKE2 group variables:

```yaml
rke2_kyverno_enabled: true
rke2_kyverno_chart_version: "3.9.2"
rke2_kyverno_admission_replicas: 1
```

Review the check, then install:

```bash
make check ENV=dev PLAYBOOK=playbooks/kyverno.yml LIMIT=rke2_servers
make apply ENV=dev PLAYBOOK=playbooks/kyverno.yml LIMIT=rke2_servers
```

Repeat the real apply to confirm `changed=0`, then run a zero-change check and
the standalone read-only smoke:

```bash
make apply ENV=dev PLAYBOOK=playbooks/kyverno.yml LIMIT=rke2_servers
make check ENV=dev PLAYBOOK=playbooks/kyverno.yml LIMIT=rke2_servers
make apply ENV=dev PLAYBOOK=playbooks/smoke-kyverno.yml LIMIT=rke2_servers
```

Normal installation automatically runs the same smoke tasks after publication.
Installation check mode only inspects prerequisites/ownership and predicts the
source write; it neither creates the namespace nor waits for a fresh installation.
Standalone smoke also works in check mode and never publishes a manifest.

## GitLab Installation

The isolated `platform-ci` component `rke2-kyverno` calls fixed CI-only routes
`rke2-kyverno-plan` and `rke2-kyverno-apply`. Both select the complete nonempty
`rke2_servers` group with explicit boolean enablement. Transport-only controller
JSON is snapshotted before inventory resolution; workers are not SSH targets.
The original inventory order still determines the sole bootstrap writer.

Plan runs connectivity and installation check/diff. Manual apply repeats that
check, runs the existing installation/readiness play, a real zero-change second
apply, a zero-change post-check and standalone smoke. Every phase requires
complete successful server evidence before the next begins. CI owns scoped SSH
Files, strict source fetch, the shared writer lock and restricted summaries.

For initial dev qualification, use GitLab first, then run the Make check/smoke
above at the same config/private revisions. An optional Make apply should also
report zero changes. Run these sequentially; GitLab's writer lock does not cover
workstation Make. The CI routes do not join ordinary RKE2 convergence.

## Configuration and Lifecycle

| Variable | Default | Purpose |
| --- | --- | --- |
| `rke2_kyverno_enabled` | `false` | Strict boolean opt-in. |
| `rke2_kyverno_chart_repo` | `https://kyverno.github.io/kyverno/` | HTTPS indexed chart repository. |
| `rke2_kyverno_chart_version` | `3.9.2` | Exact stable chart version. |
| `rke2_kyverno_admission_replicas` | `1` | Positive integer; other controllers use one replica each. |
| `rke2_kyverno_image_tags` | Reviewed 1.19.2 tag/digest map | All controller, init, migration, cleanup and test image pins. |
| `rke2_kyverno_wait_seconds` | `600` | Bounded readiness waits; Helm's own timeout is ten minutes. |

Dev defaults are single-replica, not an HA deployment. Resource settings,
scheduling and webhook namespace exclusions retain the pinned chart defaults.
The release is separate from `site.yml`, ordinary RKE2 convergence and policy
deployment. Existing Runner admission policies remain independently owned.

RKE2 cluster-global injection is explicitly disabled for this chart so native
source rewriting does not cause repeated Ansible changes. Helm uses
`failurePolicy: abort` to retain failed installations for diagnosis rather than
automatically uninstalling/reinstalling CRDs. Inspect the `helm-install-kyverno`
Job and Kyverno Pods after a failure; do not treat a failed apply as rollback.
Exclude simultaneous Helm/manual edits or RKE2 migrations during installation.

Setting enablement to false skips the role; it does not uninstall Kyverno.
Uninstallation, minor-version migration and workload policies require separate
review. Removing a watched source file alone does not uninstall its release.

## Verification

Smoke checks the exact HelmChart, absence of overriding HelmChartConfig, a
successful chart-owned install Job bound to the selected version/repository and
values, four image-pinned ready Deployments, all 22 established CRDs, the policy
validation webhook's service/CA configuration, and ready admission endpoints.
These are controller readiness checks, not proof of an API-server AdmissionReview
round trip or policy enforcement. Qualify those with the subsequent dev policy
deployment before enabling enforcement.

Focused offline tests use local files and synthetic Kubernetes responses:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 360s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_kyverno.py tests/python/test_rke2_kyverno_operations.py
```
