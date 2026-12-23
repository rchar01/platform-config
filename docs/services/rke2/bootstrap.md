# Attended RKE2 Bootstrap

Use these workstation steps only for a reviewed pristine cluster. Keep the
entire group selected for preflight, base and base smoke. Review the
[artifact matrix](../../rke2-egress.md), [fixed routes](../../operations/README.md#rke2)
and [execution batches](../../rke2-operations.md#execution-batches) first.
A live apply can reboot hosts. Stop at each failed or incomplete phase.

## Prepare the Nodes

Prepare the [shared cluster token](../../rke2-operations.md#prepare-the-rke2-cluster-token)
outside Git before bootstrap:

```text
~/.config/platform-infrastructure/config/rke2/<environment>/cluster-token
```

**`ENV=dev` selects real private inputs.** Verify the hosts, addresses, trust
files and repository URLs. Pin `rke2_version`, the native RPM releases and
signing-key identity. Keep these values in private configuration. Do not use
`site.yml` or `scripts/run-dev.sh` while the monitoring phase remains blocked.
The direct base-playbook commands in this section are only for pristine
bootstrap and its immediate second-apply qualification. Existing-cluster
convergence must use the fixed operation so core health, token identity, and
registry-removal guards run before check mode or mutation.

Choose `platform_ingress_controller` consistently **before** bootstrap:

| Selection | What the base playbook installs |
| --- | --- |
| `traefik` (default) | Bundled Traefik with fixed worker NodePorts (defaults `30080` and `30443`). |
| `kong` | RKE2 renders `ingress-controller: none`. Install [platform Kong](#optional-kong-and-workload-load-balancing) separately after kube-vip. |
| `none` | Neither platform controller. Review [ingress absence requirements](../../rke2-ingress-none.md). Any `rke2_external_kong` declaration requires `none` and matching ownership across the cluster. |

This procedure assumes the cluster owns an API VIP. Set
`rke2_kube_vip_enabled: true`, include the VIP in `rke2_tls_sans`, configure
the server interface and review [chart and image pins](../../../roles/rke2_kube_vip/README.md).
The role defaults to disabled, but the smoke playbook requires a live VIP.

### Prepare Source Trust

Validate inventory, SSH access, syntax, and pristine state before check mode.
The bootstrap preflight is read-only even though it uses the generic `apply`
target. It must report `changed=0` and rejects existing RKE2 packages,
configuration, binaries, service units, or state.

**Before preflight**, install reviewed HTTPS trust on every node, including
any explicitly selected registry CA file. The [source checks](../../rke2-operations.md#bootstrap-source-preflight)
verify the RPM key and explicit registry API endpoints using node-side trust.
They cannot use the controller CA that a later role may install. See
[node trust preparation](../../rke2-operations.md#prepare-node-https-trust).

An optional private `docker.io` mirror may use a reviewed public CA tracked in
the private repository at
`config/files/registry/<environment>/ca-bundle.crt`. Private inventory sets
`registry_ca_trust_source` to that controller-side file, pins
`registry_ca_trust_sha256`, and selects the system anchor destination. After
source preflight, the optional [registry CA role](../../../roles/registry_ca_trust/README.md)
maintains that anchor and refreshes system trust when needed. Leave both
values empty when another managed baseline guarantees active system trust
for the mirror on every current and replacement node, or when no mirror is
configured. The CA role then skips trust management. Bootstrap still probes
configured sources.

When the optional CA file is configured, the operator workstation reads it from
the private checkout and CI reads the same tracked file from its
immutable private checkout; do not duplicate it in a GitLab File variable.
System trust is node-wide, so review the complete bundle before enabling it.
Configure Docker Hub and GHCR mirrors through `rke2_registry_mirrors`, use their
Docker API `/v2` endpoints, and set
`rke2_disable_default_registry_endpoint: true` to prevent direct public-registry
fallback. The GHCR mirror covers the kube-vip image, not its Helm index or chart
archive.

## Check and Install the Base Cluster

```bash
make inventory ENV=dev
make ping ENV=dev LIMIT=rke2_cluster
make syntax ENV=dev PLAYBOOK=playbooks/rke2-bootstrap-preflight.yml
make syntax ENV=dev PLAYBOOK=playbooks/rke2.yml
make syntax ENV=dev PLAYBOOK=playbooks/rke2-kube-vip.yml
make apply ENV=dev PLAYBOOK=playbooks/rke2-bootstrap-preflight.yml LIMIT=rke2_cluster
make check ENV=dev PLAYBOOK=playbooks/rke2.yml LIMIT=rke2_cluster
```

Review check-mode output before installation. It must select the expected native
Enterprise Linux major, architecture, exact node and SELinux package identities,
disabled Rancher repositories, [repository policy](../../rke2-operations.md#rpm-repository-trust) and package GPG checks, and approved
kernel transition. When configured, it must also show the reviewed system trust
anchor, Docker Hub mirror, and disabled public fallback. Stop on an unexpected
repository, release, package, trust identity, mirror, enabled OS repository, or
host. Never bypass those checks.

Install the base cluster, run its smoke suite, and apply again. The first apply
may reboot nodes in the selected batches to activate verified kernel modules. The playbook
configures servers before agents, stops on failed local service or API readiness,
and verifies each Node through the bootstrap server before advancing.

```bash
make apply ENV=dev PLAYBOOK=playbooks/rke2.yml LIMIT=rke2_cluster
make smoke-rke2 ENV=dev LIMIT=rke2_cluster
make apply ENV=dev PLAYBOOK=playbooks/rke2.yml LIMIT=rke2_cluster
```

The second base apply must report `changed=0` on every node. The smoke suite must
confirm every service is active and the exact expected node count is Ready. For
the default Traefik path, it also verifies controller health and fixed worker
NodePorts. Kong uses its separate apply and smoke sequence later in this runbook.
Delegated readiness checks intentionally use the bootstrap host's
inventory-selected SSH identity; each private inventory or CI controller must
provide a resolvable per-host key for that server.

If initially deploying without Zot, add it only through separately reviewed
guarded convergence after Zot is reachable and TLS-qualified. Explicit
mirrors require the preinstalled trust described above.

On Enterprise Linux 10, the role installs `kernel-modules-extra` for
`br_netfilter`; `overlay` is provided by `kernel-modules-core`. After its
guarded kernel transition, RKE2 consumes the shared container-runtime OverlayFS
policy and continues to own `br_netfilter` plus the Kubernetes networking
sysctls. Set `rke2_reboot_for_kernel_modules: true` only where the role may
perform a controlled reboot when the installed module package targets a
newer kernel. On clean nodes, the role verifies the exact boot target and module
availability after reboot before installing or starting RKE2. An installed node
must be active, API-healthy where applicable, and Kubernetes `Ready` before
reboot; it must return `Ready` before the batch advances.

Kernel transitions use `/var/lib/rke2-kernel-reboot-target` to record the exact expected kernel and `/var/lib/rke2-kernel-reboot-readiness` to retain pending cluster-readiness validation for an existing node. An interruption after the target marker is written but before reboot fails closed on the next run; boot the recorded target, verify both required modules, and rerun the role. Clean nodes need only complete that kernel verification. For existing nodes, a retained readiness marker automatically resumes the service, API, and Kubernetes `Ready` gates without issuing another reboot. Remove the target marker manually only after the recorded kernel and modules are verified, and remove the readiness marker only after the installed node is healthy and `Ready`.

## Install and Verify the API VIP

After base acceptance, `playbooks/rke2-kube-vip.yml` writes an RKE2
`HelmChart` manifest on the bootstrap server. Keep kube-vip API-only. Review
each server's route to the VIP and the leader-election settings (defaults:
15-second lease, 10-second renewal deadline and 2-second retry period).

```bash
make check ENV=dev PLAYBOOK=playbooks/rke2-kube-vip.yml LIMIT=rke2_servers
make apply ENV=dev PLAYBOOK=playbooks/rke2-kube-vip.yml LIMIT=rke2_servers
make smoke-rke2-kube-vip ENV=dev LIMIT='rke2_servers,bastion'
make apply ENV=dev PLAYBOOK=playbooks/rke2-kube-vip.yml LIMIT=rke2_servers
make smoke-rke2-kube-vip ENV=dev LIMIT='rke2_servers,bastion'
```

The second kube-vip apply must report `changed=0`. Confirm the pinned image
and leader-election policy, desired and ready DaemonSet counts matching the
server count, and API reachability through the VIP from both the bootstrap
server and the selected bastions. Check that the bastion play actually ran.
Read [smoke boundaries](../../rke2-operations.md#smoke-boundaries) before
interpreting these responses. They do not authenticate the VIP certificate.

## Optional Kong and Workload Load Balancing

The [platform Kong role](../../../roles/kong_ingress/README.md) installs a
pinned HelmChart for classic Kubernetes `Ingress` only. It exposes the same
fixed proxy NodePorts as Traefik. Stop if another controller owns the ports.

For Traefik or `none`, skip Kong installation and check the expected absence
of platform-managed Kong:

```bash
make smoke-kong-ingress ENV=dev
```

Only when Kong is selected and its private pins are configured, review
the [fixed convergence plan](../../rke2-operations.md#fixed-operations) and
separately authorize its matching `rke2-deploy` operation before continuing.
Require `changed=0` on the second Kong apply.

```bash
make smoke-rke2 ENV=dev
make check ENV=dev PLAYBOOK=playbooks/kong-ingress.yml
make apply ENV=dev PLAYBOOK=playbooks/kong-ingress.yml
make apply ENV=dev PLAYBOOK=playbooks/kong-ingress.yml
make smoke-kong-ingress ENV=dev
```

Only after verifying the selected controller's worker NodePorts, configure
the optional [external HAProxy load balancer](../../../roles/haproxy_workload_lb/README.md)
on a VM outside RKE2. Skip this step when there is no workload ingress.
Review the configured probe URLs and expected responses. For HTTPS require
trusted client CAs and `haproxy_workload_lb_smoke_probe_validate_certs: true`.

```bash
make check ENV=dev PLAYBOOK=playbooks/workload-lb.yml
make apply ENV=dev PLAYBOOK=playbooks/workload-lb.yml
# Run a second apply to confirm idempotency.
make apply ENV=dev PLAYBOOK=playbooks/workload-lb.yml
make smoke-workload-lb ENV=dev
```

For [bastion access](../../k8s-bastion.md), keep the admin kubeconfig in
the protected outside-Git secret store:

```text
~/.config/platform-infrastructure/config/k8s-bastion/dev/admin.kubeconfig
```

## Existing Clusters

Review `rke2-converge-plan` before authorizing `rke2-deploy`. Both check core
health, token agreement and registry-removal safety. The plan checks base
RKE2, kube-vip, the legacy Runner and deployment Runners. Deployment applies
them in order, runs all four smoke phases and checks them again with zero
predicted changes required. See [fixed operations](../../rke2-operations.md#fixed-operations)
for the optional Runner settings and the difference from attended verification.

Changing the ingress selector requires a separate migration. The
[Traefik-to-`none` procedure](../../rke2-ingress-none.md) requires an unused
controller and does not migrate application routes. Ordinary convergence
rejects removal or unfinished migration. Deleting a manifest alone does not
uninstall resources previously applied from it.

Do not rerun pristine preflight after package installation. If a base apply
fails, establish whether a controller transport or observation error explains
the failure. After a controller-only fix, require a complete passing base
smoke test before normal convergence. Stop if package, service, datastore or
configuration state is uncertain. Repeating bootstrap requires separately
approved recreation of the affected nodes. A kube-vip-only failure does not
require rebuilding an otherwise qualified base cluster.
