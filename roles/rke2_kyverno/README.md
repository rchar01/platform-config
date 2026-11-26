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
  **1.33–1.35**. The role checks the running API version before installation.
- An existing active RKE2 server, its native kubectl/admin kubeconfig, and a
  protected RKE2 manifest directory. The play selection must include the first
  inventory server, which is the sole writer and probe host.
- Helm installer Pods need DNS and trusted HTTPS access to the chart repository.
  Nodes need access to `reg.kyverno.io/kyverno/*` and
  `ghcr.io/kyverno/readiness-checker`, directly or through existing containerd
  mirrors. Chart-repository trust and node image-registry trust are separate.
  Private chart repositories can use the reviewed CA inputs below.
- API servers must be able to reach Kyverno's in-cluster webhook service.
  Kyverno manages its webhook certificates; external cert-manager/OpenBao setup
  is not required.

Keep TLS verification enabled for chart downloads and Kubernetes API access.

For a new installation, the `kyverno` namespace and HelmChart must be absent.
For an existing installation, the protected manifest must belong to this role and
match the live HelmChart. The role rejects unrecognized manifests, symlinks and
a separate `kyverno` HelmChartConfig before writing. It does not adopt other
installations.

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

Run apply again to check idempotence, then run check mode and standalone smoke.
All three commands must report `changed=0`:

```bash
make apply ENV=dev PLAYBOOK=playbooks/kyverno.yml LIMIT=rke2_servers
make check ENV=dev PLAYBOOK=playbooks/kyverno.yml LIMIT=rke2_servers
make apply ENV=dev PLAYBOOK=playbooks/smoke-kyverno.yml LIMIT=rke2_servers
```

Apply runs smoke checks after writing the manifest. Check mode inspects
prerequisites and ownership and reports planned file changes; it does not create
the namespace or wait for a new installation. Standalone smoke uses the read-only
role tasks, respects inventory overrides and also works in check mode.

## GitLab Installation

The `platform-ci` component `rke2-kyverno` runs two CI-only commands:
`rke2-kyverno-plan` and `rke2-kyverno-apply`. Both operate on every host in
`rke2_servers` and require `rke2_kyverno_enabled: true` on each. The group must be
nonempty and consistent with `rke2_cluster` and `rke2_agents`.

The launcher accepts transport-only controller JSON and copies it before reading
inventory. It connects only to servers; the first server in inventory order writes
the manifest and runs Kubernetes checks.

Plan checks connectivity and runs Ansible check/diff. Apply repeats the check,
installs the controller and waits for readiness, then runs a second apply,
post-check and standalone smoke. These last three steps must report zero changes.
Every server must pass each phase before the next starts. For component setup,
File variables, approvals and reports, see `platform-ci/docs/rke2-kyverno.md` at
the selected component revision.

## Configuration and Lifecycle

| Variable | Default | Purpose |
| --- | --- | --- |
| `rke2_kyverno_enabled` | `false` | Strict boolean opt-in. |
| `rke2_kyverno_chart_repo` | `https://kyverno.github.io/kyverno/` | HTTPS indexed chart repository. |
| `rke2_kyverno_chart_version` | `3.9.2` | Exact stable chart version. |
| `rke2_kyverno_chart_repo_ca_src` | Empty | Controller-local public CA file, embedded as `spec.repoCA`. |
| `rke2_kyverno_chart_repo_ca_sha256` | Empty | Paired SHA-256 of the exact CA file bytes. |
| `rke2_kyverno_image_registry` | Empty | Optional registry host[:port] for the six `kyverno/*` images normally on `reg.kyverno.io`. |
| `rke2_kyverno_admission_replicas` | `1` | Positive integer; other controllers use one replica each. |
| `rke2_kyverno_reports_read_ephemeralcontainers` | `false` | Set to `true` for policies matching `pods/ephemeralcontainers`. Grants the reports controller `get`, `list`, and `watch` on that subresource across all namespaces. |
| `rke2_kyverno_image_tags` | Pinned 1.19.2 tag/digest map | All controller, init, migration, cleanup and test image pins. |
| `rke2_kyverno_wait_seconds` | `600` | Readiness timeout per check; Helm's own timeout is ten minutes. |

The CA source must be a canonical absolute path, a nonempty regular non-symlink
file of at most 1 MiB, and match its checksum. Check, apply and smoke validate it
before target commands and preserve its exact bytes, including final newlines.
The install Job's readiness hash includes the CA. The CI component stages
`PLATFORM_CI_ROOT_CA` at
`{{ lookup('ansible.builtin.env', 'PLATFORM_INFRASTRUCTURE_CONFIG_DIR') | dirname }}/root-ca.crt`;
inventory can select that path and pin when the same CA serves Git and Helm.

The registry override uses the chart's `global.image.registry`; image paths and
digest pins remain unchanged. The chart explicitly keeps cleanup/test
`kyverno/readiness-checker` on `ghcr.io`, which can use a node mirror independently.
Verify the proxy serves all pinned image digests and that nodes trust its TLS.

Dev defaults are single-replica, not an HA deployment. Resource settings,
scheduling and webhook namespace exclusions retain the pinned chart defaults.
The release is separate from `site.yml`, ordinary RKE2 convergence and policy
deployment. Existing Runner admission policies remain independently owned.

RKE2 cluster-global injection is explicitly disabled for this chart so native
source rewriting does not cause repeated Ansible changes. Helm uses
`failurePolicy: abort` to retain failed installations for diagnosis rather than
automatically uninstalling/reinstalling CRDs. Inspect the `helm-install-kyverno`
Job and Kyverno Pods after a failure; do not treat a failed apply as rollback.
Do not run Helm commands, edit the manifest or migrate RKE2 while installation
is running.

Setting enablement to false skips the role; it does not uninstall Kyverno.
Uninstallation, minor-version migration and workload policies require separate
review. Removing a watched source file alone does not uninstall its release.

## Verification

Smoke checks the exact HelmChart, absence of overriding HelmChartConfig, a
successful chart-owned install Job bound to the selected version/repository and
values, the latest Helm release marked `deployed`, four image-pinned Deployments
with complete rollouts, all 22 established CRDs, the policy validation webhook's
service/CA configuration, and ready admission endpoints.
Smoke verifies controller readiness. It does not test API-server AdmissionReview
requests or policy enforcement; test those separately when deploying policies.

After enabling the ephemeral-container grant and reconciling the controller,
verify all three verbs on the target cluster from an account allowed to
impersonate the reports controller. Each command should print `yes`:

```bash
for verb in get list watch; do
  kubectl auth can-i "$verb" pods --subresource=ephemeralcontainers --all-namespaces \
    --as=system:serviceaccount:kyverno:kyverno-reports-controller
done
```

Focused offline tests use local files and synthetic Kubernetes responses:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 360s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_kyverno.py tests/python/test_rke2_kyverno_operations.py
```
