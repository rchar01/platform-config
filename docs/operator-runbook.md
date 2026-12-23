# Operator Runbook

This runbook describes the local operator flow for using `platform-config` with the sibling private configuration repository and the VM lifecycle owned by `platform-infra`.

**Choose one phase at a time.** Use a reviewed private environment on an
authorized controller. Commands below are examples; inspect their scope first.
Stop after an unexpected host, change or error. Do not retry an interrupted
lifecycle operation without reviewing its retained evidence.

| Goal | Start here |
| --- | --- |
| Try the repository locally | [Getting started](getting-started.md) |
| Prepare access and inputs | [Private workflow](private-workflow.md) · [Host bootstrap](ansible-host-bootstrap.md) · [TLS](#tls-material) |
| Configure systems | [Homelab](#homelab-bring-up) · [Dev](#dev-bring-up) · [Fixed operations](operations/README.md) |
| Operate existing systems | [Day-2 operations](#day-2-operations) · [Recovery](rebuild.md) · [Troubleshooting](troubleshooting.md) |

**Do not run the dev site.** Earlier plays can change hosts before the
OpenBao or monitoring guards stop [full site runs](#full-site-runs).

## Repository Order

Run the platform in this order:

1. `platform-template-builder` builds Proxmox templates.
2. `platform-infra` creates or updates VMs and injects cloud-init SSH public keys.
3. `platform-config` configures the already-running VMs with Ansible.
4. `platform-k8s-bastion` supplies the bastion runtime installed by `platform-config`.

`platform-config` does not create VMs, generate cloud-init SSH keys, inject public keys, manage OpenTofu state, or store secrets.

Public examples in this document use RFC 5737 documentation IPs such as `192.0.2.0/24` and example hostnames such as `gitlab.example.test`. Replace them with real values from `../platform-private/config/` or your outside-Git secret store before running commands.

## Current Coverage vs Future Phases

This table describes available procedures. Deployment, acceptance and
onboarding require separate evidence and authorization. Monitoring is required
for production; standalone dev OpenBao acceptance is independent of observers.

| Area | Environment | Status | Runbook Coverage |
|---|---|---|---|
| Proxmox template prerequisite | shared | implemented in `platform-template-builder` | [Template prerequisites](#template-prerequisite) |
| VM provisioning | homelab, dev | implemented in `platform-infra` | [SSH handoff](#ssh-key-handoff) |
| Base OS | homelab, dev | implemented | full bring-up commands |
| Persistent storage | homelab, dev | implemented | full bring-up commands |
| Podman host foundation | homelab, dev | implemented | focused procedures |
| GitLab CE | homelab | implemented | full bring-up, smoke, and root password handling |
| Zot registry | dev | implemented | focused procedures |
| OpenBao HA | dev | guarded standalone acceptance workflows; live qualification separate | pristine staging, bootstrap, direct status, HAProxy and Keepalived activation, pre-VIP/VIP smoke; observers independent |
| GitLab runners | dev | implemented | focused procedures |
| Monitoring HA | dev | combined rollout blocked | [etcd staging, bootstrap, activation and status; component limits](services/monitoring/README.md) |
| RKE2 and bundled Traefik | dev | implemented | focused procedures for the base cluster and default ingress controller |
| kube-vip API HA | dev | implemented | RKE2 HelmChart-based API VIP commands and smoke checks |
| Kong ingress controller | dev | optional | alternative RKE2 HelmChart-based classic Ingress controller with fixed NodePorts |
| External workload load balancer | dev | implemented | native HAProxy VM commands and smoke checks through the selected ingress controller's NodePorts |
| Kubernetes bastion live integration | dev | implemented | cluster access workflow and smoke checks |

## Template Prerequisite

Use the approved template and infrastructure repositories for VM creation.
Confirm the operating-system minor version required by the selected service
and bootstrap helper. A template suitable for one phase may fail another
phase's version gate. Smoke-test the template with an isolated address and
review the template VM ID before provisioning. See [repository ownership](../README.md#repository-family).

## Local Setup

Run from the `platform-config` repository root:

```bash
make deps
make help
```

`make deps` builds the Podman development container with Ansible, lint tooling, and Ansible Galaxy collections from the repository requirements files.

## Version Pinning And Updates

Pin versions of directly installed software. Change a pin deliberately, check
the expected package and image identities, then use the service's own smoke
and replay gates. Some operations require a second real apply; others allow
only a predictive post-check.

Examples of pinned software include container image tags, downloaded external tools with checksums, Node Exporter release versions, the vendored bastion runtime version, and the RKE2 version. RKE2 specifically fails preflight unless its version, native RPM release, SELinux package, repository URLs, and signing-key identity are explicitly selected.

OS package installation is different: roles expose package lists as variables, and private inventory may use exact package specs where appropriate, but reproducible RPM versions are only reliable when the enabled repositories are pinned, snapshotted, or protected with versionlock. Do not treat a bare package name from a moving OS repo as a reproducible version pin.

For ordinary changes, review the focused check, approve the apply and
verify the service before repeating any write. Follow the owning procedure:
active OpenBao requires [rolling maintenance](#active-openbao-maintenance).
For RKE2, review `rke2-converge-plan` before authorizing `rke2-deploy`;
see [all four smoke and post-check phases](rke2-operations.md#fixed-operations).

## Private Environment Files

Use the [private environment and inventory instructions](private-workflow.md).
Start a fresh shell per environment. Make sources the selected file inside
the container. Do not set credentials in it.

## SSH Key Handoff

Cloud-init SSH keys are created during the `platform-infra` workflow, not by `platform-config`.

When protected GitLab inventory jobs need the same per-VM credentials, package
the existing private keys and authenticated host public keys with
[`platform-ssh-ci-bundle`](https://codeberg.org/rch/platform-tools/src/branch/main/docs/ssh-ci-bundle.md).
Upload its `key-bundle.json` and `known_hosts` outputs as the protected,
environment-scoped `PLATFORM_CI_SSH_KEY_BUNDLE` and
`PLATFORM_CI_SSH_KNOWN_HOSTS` File variables with expansion disabled. The
`ansible-inventory-ping` component, documented at
`platform-ci/docs/ansible-inventory-ping.md` in the component repository,
resolves the selected inventory scope and stages each host's matching key. The
bundle generator does not create keys, authenticate host keys, contact GitLab,
or upload variables.

See [Platform Workflow](workflow.md#managed-host-ssh-handoff) for the complete
repository and custody sequence, and [Ansible Host Bootstrap](ansible-host-bootstrap.md)
for sanitized key-generation, target preparation, and bundle command examples.

## Outside-Git Secret Store

Durable configuration secrets belong outside Git under the local platform
namespace. Short-lived PKI passphrase files are the exception and should come
from temporary secret-manager mounts:

```text
~/.config/platform-infrastructure/
```

Example controller paths for GitLab, RKE2 and bastion access:

```text
~/.config/platform-infrastructure/pki/export/ansible/ca/root-ca.crt
~/.config/platform-infrastructure/pki/export/ansible/services/gitlab-example/fullchain.crt
~/.config/platform-infrastructure/pki/export/ansible/services/gitlab-example/tls.key
~/.config/platform-infrastructure/config/rke2/dev/cluster-token
~/.config/platform-infrastructure/config/k8s-bastion/dev/admin.kubeconfig
```

OpenBao leaf keys stay on their respective nodes. Zot supports either
[controller exports](security/controller-pki.md) or [target-local custody](registry-host-local-pki-workflow.md).
Never mix those paths.

Runner tokens, GitLab root passwords, OpenBao root or unseal material, kubeconfigs, private keys, and service passwords must not be committed.

## TLS Material

Select the certificate owner before creating keys. See [security and trust](security/README.md)
for CA preparation, target-owned exchange and controller-managed exports.

## PKI Operations

For controller-owned certificates only, follow [issuance, renewal, key
rotation and backups](security/controller-pki.md). Keep issuer keys outside Git.

### Host-Local Zot Certificate Workflow

Follow [request, offline signing and activation](registry-host-local-pki-workflow.md)
or the [fresh CI workflow](registry-operations.md). Keep the key on the registry.

### Host-Local OpenBao Certificate Workflow

For fresh filesystem CI issuance use [initial deployment](openbao-initial-deployment.md).
The following operator path describes **GitLab package exchange** only.

OpenBao reuses the same target-local registry request/response role and the
separately authorized `platform-pki gitlab-package` boundary. There is no
OpenBao-specific `platform-tools` command. Private inventory must replace every
default-deny trust, project-record, CA, transport-client, digest, and response
principal input before either route can run.
The reviewed two-certificate validation bundle is installed at the fixed
`/etc/platform-config/openbao-validation-ca.crt` path. It must not replace the
OpenBao role-owned runtime CA at `/etc/openbao/tls/ca.crt`.

Run each node separately with its literal canonical inventory hostname (syntax templates):

```text
make openbao-pki-request-publish ENV=dev LIMIT=<one-openbao-host> [REQUEST_TTL_SECONDS=1..604800]
make openbao-pki-response-activate ENV=dev LIMIT=<the-same-openbao-host>
```

Between these routes, perform the separately authorized request, approval,
signing, and response publication stages using `platform-pki gitlab-package`.
Carry the authenticated request ID through those offline stages only. The
activation route accepts no request ID, digest, package version, response
directory, adapter, endpoint, or arbitrary extra Ansible arguments; it derives
coordinates from authenticated target state.

The selected OpenBao Quadlet must enter activation inactive and masked. The
activation playbook temporarily unmasks it only around the fixed
`response_activate` role route. Its `always` path stops OpenBao, restores the
mask, and requires the final unit to be inactive and masked. It does not enable
OpenBao and does not initialize or bootstrap the cluster.

These commands use a one-node PKI limit. In contrast, `playbooks/openbao.yml`,
`start-openbao-bootstrap`, and `complete-openbao-bootstrap` require an explicit
full-cluster OpenBao limit. None of the host-local PKI entry points is imported
by `site.yml`.

## Make Targets

Use `make help` to list entry points. Specify `ENV` and `PLAYBOOK` explicitly
for generic checks and applies. `LIMIT` must match the service contract. Guarded
operations restrict arguments and approval methods; use the [catalog](operations/README.md).
The default `smoke-firewalld` baseline expects inactive, disabled firewalld.
Follow [firewall readiness](firewalld.md) before enabling enforcement.

## Container Runtime Kernel Policy

Podman and RKE2 require OverlayFS. By default, the public
`container_runtime_kernel` role enables the explicit
`platform-container-runtime-overlayfs-exception.service`, which loads the
module with `modprobe --ignore-install overlay` without changing third-party
files under `/etc/modprobe.d`. This is an intentional, auditable exception for
container-runtime hosts whose baseline replaces normal module loading with an
`install overlay ...` command.

Private inventory can disable the managed exception where normal host policy
already permits OverlayFS:

```yaml
container_runtime_overlayfs_policy_exception_enabled: false
```

The role proves normal policy can load OverlayFS before removing an existing
managed exception unit. An install override or blacklist fails closed and
preserves the working unit. The role never unloads OverlayFS and never changes
the Podman storage driver.

After applying a container-runtime playbook, verify the selected policy state
through the relevant smoke target. Enabled mode must show the managed unit as
enabled and active; disabled mode must show it absent. Both modes require
`/sys/module/overlay`.

## Homelab Bring-Up

Homelab owns shared homelab services such as GitLab CE. Dev may depend on them, but dev does not configure them.

Confirm provisioning and SSH handoff before running the following checks.
Each apply is a separate write. Verify storage identity, initialization
approval and the expected zero-change replay before advancing.

Configure homelab from `platform-config`:

```bash
make inventory ENV=homelab
make ping ENV=homelab
make check ENV=homelab PLAYBOOK=playbooks/base-os.yml
make apply ENV=homelab PLAYBOOK=playbooks/base-os.yml
make apply ENV=homelab PLAYBOOK=playbooks/base-os.yml
make smoke-firewalld ENV=homelab
make check ENV=homelab PLAYBOOK=playbooks/storage-volumes.yml
make apply ENV=homelab PLAYBOOK=playbooks/storage-volumes.yml
make apply ENV=homelab PLAYBOOK=playbooks/storage-volumes.yml
make check ENV=homelab PLAYBOOK=playbooks/container-runtime.yml
make apply ENV=homelab PLAYBOOK=playbooks/container-runtime.yml
make apply ENV=homelab PLAYBOOK=playbooks/container-runtime.yml
make smoke-container ENV=homelab
make check ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make apply ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make apply ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make smoke-gitlab
```

GitLab CE is available at the URL configured in private inventory. In public examples this is shown as:

```text
https://gitlab.example.test
```

### GitLab First Login

Use the built-in GitLab administrator account for the first login:

```text
Username: root
URL: https://gitlab.example.test
```

Install the authenticated CA on the client and verify the service hostname. Stop on a browser trust warning.

Use an approved, unrecorded terminal. The following command displays the
generated GitLab `root` password. Store it outside Git.

```bash
ssh -i ~/.ssh/platform-infra-homelab-gitlab-example-cloud-init_ed25519 rocky@gitlab.example.test \
  'sudo grep "Password:" /var/lib/gitlab/config/initial_root_password'
```

After first login, change the `root` password immediately, create named admin users, and store long-lived credentials outside Git. The generated password file is temporary and may be removed by GitLab after the first day and restart/reconfigure cycle.

## Dev Bring-Up

Start with [inventory and syntax checks](private-workflow.md#validation).
Verify SSH access for the intended hosts, then select **one** procedure. Do
not apply generic base, storage or runtime plays across a mixed inventory.
Service-specific host preparation may require pristine state or different
firewall, package and storage policies.

| Task | Procedure and stop conditions |
| --- | --- |
| Prepare hosts | [Host bootstrap](ansible-host-bootstrap.md), [storage](storage-check.md) and [container prerequisites](#container-runtime-kernel-policy). Review disk identities before writes. |
| Set up Zot | [Registry operations](registry-operations.md). Review retained state and CA trust; smoke can publish artifacts. |
| Deploy Runners | [Host Runners](#gitlab-runners) require a trusted GitLab endpoint. |
| Prepare OpenBao | [CI host and stage](openbao-preparation.md) or [attended staging](#pristine-openbao-staging), then [PKI and bootstrap](openbao-initial-deployment.md). |
| Prepare monitoring | [Status and paths](services/monitoring/README.md). Controller and target-local etcd workflows have different endpoints. |
| Install RKE2 | [Attended bootstrap](services/rke2/bootstrap.md) or [fixed CI operations](operations/README.md#rke2). |
| Enroll a bastion | [Bastion integration](#dev-kubernetes-bastion-integration) after cluster access is ready. |

### Pristine OpenBao Staging

The OpenBao playbook can stage its pristine inactive three-node foundation, but
only after inventory, strict SSH trust, generic baseline, approved storage initialization, PKI, package,
network, and source-policy inputs pass their gates. Set
`openbao_orchestration_ready: true` only with all three component roles enabled
and all OpenBao, HAProxy, and Keepalived services disabled and stopped. Then use:

```bash
make check ENV=dev PLAYBOOK=playbooks/openbao.yml LIMIT=openbao
make apply ENV=dev PLAYBOOK=playbooks/openbao.yml LIMIT=openbao
# Confirm idempotency only while the cluster remains pristine and inactive.
make apply ENV=dev PLAYBOOK=playbooks/openbao.yml LIMIT=openbao
```

This stages configuration and permanent offline firewall policy; it does not
initialize or unseal OpenBao, start a service, run observers, or assign the VIP.
On apply, all-host component input and pristine lifecycle validation completes
before service mutation and role convergence. The playbook leaves the staged
OpenBao unit stopped and masked. Ordinary staging is forbidden for any active or
initialized cluster, including after HAProxy or Keepalived activation. Never use
it to reconcile active desired state or recover a partial activation. Do not use
`site.yml` while monitoring remains blocked.

### GitLab Runners

Install the reviewed GitLab CA on every Runner host first. From the controller,
verify reachability from the selected hosts. Replace the example hostname with
the approved certificate name. Stop on a redirect, certificate error or
unexpected status.

```bash
./scripts/in-container sh -c '. ../platform-private/config/dev.ansible.env && ansible -i "$PLATFORM_CONFIG_INVENTORY" gitlab_runners -m uri -a "url=https://gitlab.example.test/users/sign_in validate_certs=true follow_redirects=none status_code=200"'
```

Runner authentication tokens are created in GitLab and stored outside Git. Do not put runner tokens in public examples, plain private vars, shell history, or logs.

When the first managed runner must configure itself before another Ansible
control node is available, follow
[GitLab Runner Self-Bootstrap](gitlab-runner-self-bootstrap.md). That workflow
keeps the full host baseline under Ansible while the runner host temporarily
acts as both controller and managed node.

For a controlled host that cannot use the normal Ansible workflow, follow
[Manual GitLab Runner Deployment](gitlab-runner-manual-deployment.md). The
manual procedure reproduces only the runner service, not the complete managed
host baseline.

Create GitLab group runners before running the runner playbook. Use pre-created runner authentication tokens from the GitLab UI; these usually start with `glrt-`. Recommended group runner tags are:

| Runner | Tags |
|---|---|
| registry runner | `dev`, `linux-amd64`, `registry` |
| Kubernetes runner | `dev`, `linux-amd64`, `k8s`, `docker` |

Store the token files outside Git and restrict them to the local owner:

```bash
mkdir -p ~/.config/platform-infrastructure/config/gitlab-runners/dev
chmod 700 ~/.config/platform-infrastructure/config/gitlab-runners/dev
chmod 600 ~/.config/platform-infrastructure/config/gitlab-runners/dev/*.token
```

Expected token paths:

```text
~/.config/platform-infrastructure/config/gitlab-runners/dev/registry-runner-example.token
~/.config/platform-infrastructure/config/gitlab-runners/dev/k8s-runner-example.token
```

Configure dev GitLab runners:

```bash
make check ENV=dev PLAYBOOK=playbooks/gitlab-runners.yml
make apply ENV=dev PLAYBOOK=playbooks/gitlab-runners.yml
# Run a second apply to confirm idempotency.
make apply ENV=dev PLAYBOOK=playbooks/gitlab-runners.yml
make smoke-runners ENV=dev
```

The default runner remains a shell executor inside the persistent manager
container and has no runtime socket. An opted-in Docker executor mounts the
rootful Podman API socket into the manager only and creates disposable build,
helper, and service containers per job. It requires a digest-pinned fallback
image, `FF_NETWORK_PER_BUILD`, and `privileged = false`. Never put the socket or
a static SSH key in Docker job volumes; use protected GitLab file variables for
deployment SSH credentials. Container-image build capability remains a separate
explicit design and is not enabled by this executor mode.

## Dev Kubernetes Bastion Integration

Apply bastion integration after the RKE2 cluster and its access inputs exist.
Follow the [Kubernetes Bastion operator guide](k8s-bastion.md) for protected
inputs, Linux account/SSH provisioning, native approver-only deployment,
check/apply/smoke commands, user onboarding, rights changes, offboarding and
recovery. That guide is the canonical procedure; select the actual environment
and exact bastion host from private inventory.

## Day-2 Operations

### Credentials

Manage application credentials in the application or an approved secret store, not in public Ansible vars.

For [GitLab first login](#gitlab-first-login) use an approved private
terminal. See [OpenBao status credential custody and rotation](services/openbao/bootstrap.md#create-and-rotate-the-status-token).

Create and rotate Runner tokens in GitLab, store them outside Git and revoke
them when exposed or no longer needed.

Grafana credentials for the replacement platform remain outside Git and are not
consumed until the HA role and named-account bootstrap workflow exist.

#### Initialize and Unseal

Follow the [attended ceremony](services/openbao/bootstrap.md#initialize-and-unseal)
only after authorized bootstrap start. That guide also covers audit migration,
token issuance and completion.

### Active OpenBao Maintenance

Run the read-only direct-node and Raft gate with:

```bash
make status-openbao ENV=dev LIMIT=openbao
```

The gate requires exact active lifecycle markers, strict TLS, one active node,
two standbys, exactly three expected voters, one matching leader, stable repeated
Raft observations, and both audit devices. It does not initialize, unseal,
restart, or reconfigure OpenBao.

Review [SSH-local status](../roles/openbao_status/README.md#ssh-local-active-status)
if selected. Rolling maintenance still needs controller access. Review the
[active lifecycle and transaction rules](../roles/openbao/README.md#activation-boundary)
and exclude concurrent writers. For CI select the corresponding
[restart or convergence plan](operations/README.md#active-service-and-edge).

After the cluster has been initialized and live qualification explicitly allows
a configuration change that may restart voters, use the maintenance-only path:

```bash
make roll-openbao ENV=dev LIMIT=openbao
```

The command requires the complete three-host group and an initially strict
healthy cluster. It snapshots the current active node, queues both standbys
first, and processes one host at a time. If leadership changes relative to that
plan, the run aborts before converging the affected host. After an actual restart,
two approved custodians must manually unseal that node outside Ansible while
the controller polls its direct TLS health endpoint for a bounded time. All
three voters must recover before the next change. On failure, preserve any
remaining transaction snapshots for review. Do not run this workflow before
cluster initialization or use it to initialize, join, unseal, restore, or reset
OpenBao.

### OpenBao Edge Plans

Follow [HAProxy and Keepalived approval, activation and pre-VIP smoke](services/openbao/edge.md).

### OpenBao Edge Guard Recovery

Stop other writers and preserve all evidence. Review [guard recovery](services/openbao/edge.md#openbao-edge-guard-recovery)
before any further action.

### OpenBao VIP Acceptance

Check [Keepalived and VIP prerequisites](services/openbao/edge.md#openbao-vip-acceptance).

#### Required Desired-State Handoff Before VIP Smoke

[Commit the handoff and run smoke on the new revision](services/openbao/edge.md#required-desired-state-handoff-before-vip-smoke).

### Standalone Dev Endpoint Release

Review [release gates and exclusions](services/openbao/edge.md#standalone-dev-endpoint-release),
including separately approved [failover](openbao-failover.md).

### Backups

Backup automation is not implemented in `platform-config` yet. Until a dedicated backup role or repository exists, treat these paths as critical data sources:

| Service | Host | Data Path |
|---|---|---|
| GitLab CE | `gitlab.example.test` | `/var/lib/gitlab` |
| Zot registry | `registry.example.test` | `/var/lib/zot` |
| OpenBao HA | `openbao-example-01..03` | Bounded Raft, two audit, and staging filesystems; backup automation pending |
| Monitoring HA | `monitoring-example-01..03` | Bounded per-service filesystems; backup automation pending |
| RKE2 | `rke2-server-example-01..03.example.test`, `rke2-agent-example-01..03.example.test` | `/var/lib/rancher/rke2` |

Do not assume service data can be recreated from Ansible alone. For stateful services, validate backups before destructive rebuilds.

### Rebuild And Recovery

Follow the [rebuild procedure](rebuild.md) and the service's restore order.
Do not encode one-time recovery in ordinary convergence.

### Certificate Rotation

Identify the [certificate owner](#tls-material) first. Use only a rotation
procedure supported for the current lifecycle. Initial issuance alone does
not qualify renewal.

### Host Key Changes

If a VM is rebuilt and SSH host keys change, remove only the affected local
known-hosts entry after authenticating the replacement fingerprint through a
trusted console or equivalent path:

```bash
ssh-keygen -R 192.0.2.51
```

Enroll the independently authenticated key using an approved SSH trust workflow.
Do not trust unauthenticated `ssh-keyscan` output by itself or disable host key
checking globally.

## Full Site Runs

Use phase playbooks for first bring-up and for risky changes. Dev `site.yml` is
currently blocked by the monitoring transition and imports pristine-only OpenBao
staging. It is not an active OpenBao convergence path, even after monitoring
becomes available. Use the separate active maintenance entry points instead.

Even for homelab, inspect [the full import list](../playbooks/site.yml) and
all selected groups before considering a site run. Prefer focused phases.
Do not replay one-time actions to test idempotence.

## Verification Before Commit

Use [local verification](testing.md) for code. Private checks, live smoke and
deployment require separate authorization. A passing offline suite provides
no evidence of live service availability.
