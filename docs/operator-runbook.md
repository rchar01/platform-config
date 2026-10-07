# Operator Runbook

This runbook describes the local operator flow for using `platform-config` with the sibling private configuration repository and the VM lifecycle owned by `platform-infra`.

## Repository Order

Run the platform in this order:

1. `platform-template-builder` builds Proxmox templates.
2. `platform-infra` creates or updates VMs and injects cloud-init SSH public keys.
3. `platform-config` configures the already-running VMs with Ansible.
4. `platform-k8s-bastion` supplies the bastion runtime installed by `platform-config`.

`platform-config` does not create VMs, generate cloud-init SSH keys, inject public keys, manage OpenTofu state, or store secrets.

Public examples in this document use RFC 5737 documentation IPs such as `192.0.2.0/24` and example hostnames such as `gitlab.example.test`. Replace them with real values from `../platform-private/config/` or your outside-Git secret store before running commands.

## Current Coverage vs Future Phases

This runbook is complete for the currently implemented homelab and unaffected dev
services. OpenBao has separate pristine staging, guarded bootstrap and edge
activation, strict read-only status, and pre-VIP/VIP smoke entry points.
Standalone dev acceptance has no monitoring-stack or observer dependency;
production monitoring remains required. OpenBao-hosted monitoring observers
have a separate guarded stage/activate/smoke workflow, but their real endpoints
remain unavailable until monitoring is deployed. None of these workflows or
offline checks establishes live qualification or authorizes normal onboarding.
Monitoring etcd now has separate inactive staging, read-only preflight, and
confirmation-gated initial
bootstrap workflows, but none run merely by merging this repository. The
remaining monitoring services and active HA handoff are still blocked. Do not
use `site.yml` to bypass the phased handoff.

| Area | Environment | Status | Runbook Coverage |
|---|---|---|---|
| Proxmox template prerequisite | shared | implemented in `platform-template-builder` | prerequisite commands and handoff notes |
| VM provisioning | homelab, dev | implemented in `platform-infra` | key handoff and plan/apply flow |
| Base OS | homelab, dev | implemented | full bring-up commands |
| Persistent storage | homelab, dev | implemented | full bring-up commands |
| Podman host foundation | homelab, dev | implemented | full bring-up and smoke commands |
| GitLab CE | homelab | implemented | full bring-up, smoke, and root password handling |
| Zot registry | dev | implemented | full bring-up and smoke commands |
| OpenBao HA | dev | guarded standalone acceptance workflows; live qualification separate | pristine staging, bootstrap, direct status, HAProxy and Keepalived activation, pre-VIP/VIP smoke; observers independent |
| GitLab runners | dev | implemented | full bring-up and smoke commands |
| Monitoring HA | dev | etcd staging and bootstrap implemented; replacement otherwise blocked | guarded stopped etcd formation only; Patroni, Garage, Loki, Mimir, Grafana, active ingress, and collectors remain unavailable |
| RKE2 and bundled Traefik | dev | implemented | full bring-up and smoke commands for the base cluster and default ingress controller |
| kube-vip API HA | dev | implemented | RKE2 HelmChart-based API VIP commands and smoke checks |
| Kong ingress controller | dev | optional | alternative RKE2 HelmChart-based classic Ingress controller with fixed NodePorts |
| External workload load balancer | dev | implemented | native HAProxy VM commands and smoke checks through the selected ingress controller's NodePorts |
| Kubernetes bastion live integration | dev | implemented | cluster access workflow and smoke checks |

## Template Prerequisite

Build and smoke-test the Proxmox template before running `platform-infra`. The current private environments use the Rocky 10.1 template from `platform-template-builder`.

For full template-builder setup, see `../platform-template-builder/README.md` and `../platform-template-builder/docs/proxmox-requirements.md`.

Install `platform-tools` once per its README before running these commands. The platform runbooks assume installed helper commands such as `platform-ssh-init` and `platform-pki` are available on `PATH`, typically under `~/.local/bin`.

From `platform-template-builder`:

```bash
command -v platform-ssh-init
make init-ssh TEMPLATE=rocky-10.1 CONFIG_ROOT=../platform-private/template-builder
make init-ssh TEMPLATE=rocky-10.1 CONFIG_ROOT=../platform-private/template-builder SSH_TEST=1
make check-tools TEMPLATE=rocky-10.1 CONFIG_ROOT=../platform-private/template-builder
make validate TEMPLATE=rocky-10.1 CONFIG_ROOT=../platform-private/template-builder
make build TEMPLATE=rocky-10.1 CONFIG_ROOT=../platform-private/template-builder
```

Smoke-test the template with a temporary IP that is not part of the homelab or dev workload ranges:

```bash
make smoke-test TEMPLATE=rocky-10.1 CONFIG_ROOT=../platform-private/template-builder \
  SMOKE_TEST_IPV4=<temporary-ip/cidr> \
  SMOKE_TEST_GATEWAY=<gateway-ip> \
  SMOKE_TEST_DNS=<dns-ip> \
  SMOKE_TEST_SSH_KEY=~/.ssh/<cloud-init-test-key>
```

Confirm the private `platform-infra` tfvars point at the validated template VM ID before applying infrastructure:

```hcl
template_vm_id = <validated-template-vm-id>
```

Replace the placeholder with the current local validated value. Check `../platform-private/infra/<env>.tfvars` and the Proxmox template before changing it.

## Local Setup

Run from the `platform-config` repository root:

```bash
make deps
make help
```

`make deps` builds the Podman development container with Ansible, lint tooling, and Ansible Galaxy collections from the repository requirements files.

## Version Pinning And Updates

Application and platform software installed directly by `platform-config` must be version-pinned and configurable. Normal convergence should reproduce the declared version and stay idempotent; updates should happen only after changing the version variable intentionally, applying the relevant playbook, running the smoke playbook, and running a second apply with `changed=0` expected.

Examples of pinned software include container image tags, downloaded external tools with checksums, Node Exporter release versions, the vendored bastion runtime version, and the RKE2 version. RKE2 specifically fails preflight unless its version, native RPM release, SELinux package, repository URLs, and signing-key identity are explicitly selected.

OS package installation is different: roles expose package lists as variables, and private inventory may use exact package specs where appropriate, but reproducible RPM versions are only reliable when the enabled repositories are pinned, snapshotted, or protected with versionlock. Do not treat a bare package name from a moving OS repo as a reproducible version pin.

Controlled update flow:

This generic pattern does not apply to active OpenBao. Its ordinary
`playbooks/openbao.yml` is pristine inactive staging only; use separately approved
active maintenance and the phase-appropriate smoke path instead.

```bash
make check ENV=dev PLAYBOOK=playbooks/<service>.yml
make apply ENV=dev PLAYBOOK=playbooks/<service>.yml
make smoke-<service> ENV=dev
make apply ENV=dev PLAYBOOK=playbooks/<service>.yml
```

For RKE2, update `rke2_version` in the private environment, run and review the
fixed `rke2-converge-plan` operation, then separately authorize its matching
`rke2-deploy` operation. The fixed deployment preserves server-before-agent
serial order, runs the complete smoke path, then runs base RKE2 and kube-vip in
check mode. The operation fails unless both post-smoke checks predict zero
changes on every applicable host. This does not replace the second live apply
used for attended release qualification.

## Private Environment Files

The normal private files are:

```text
../platform-private/config/homelab.ansible.env
../platform-private/config/dev.ansible.env
```

Each file exports only path and environment selection values:

```bash
export PLATFORM_PRIVATE_CONFIG_ROOT="${PLATFORM_PRIVATE_CONFIG_ROOT:-../platform-private/config}"
export PLATFORM_INFRASTRUCTURE_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/platform-infrastructure/config"
export PLATFORM_CONFIG_ENVIRONMENT="homelab"
export PLATFORM_CONFIG_INVENTORY="$PLATFORM_PRIVATE_CONFIG_ROOT/inventories/homelab/hosts.yml"
```

Run these commands from the `platform-config` repository root. Set
`PLATFORM_PRIVATE_CONFIG_ROOT` to an absolute config-directory path before
sourcing a file when the private repository is not its sibling.

Use a new shell or source the matching file when switching environments:

```bash
source ../platform-private/config/homelab.ansible.env
source ../platform-private/config/dev.ansible.env
```

The Makefile sources the selected `ENV_FILE` automatically for Ansible commands. Native Ansible commands still need the env file sourced manually.

## SSH Key Handoff

Cloud-init SSH keys are created during the `platform-infra` workflow, not by `platform-config`.

From `platform-infra`:

```bash
make init-ssh ENV=homelab PRIVATE=1
make init-ssh ENV=dev PRIVATE=1
```

That target calls `platform-tools` through `platform-ssh-init` and creates one local keypair per VM:

```text
~/.ssh/platform-infra-<env>-<vm-key>-cloud-init_ed25519
~/.ssh/platform-infra-<env>-<vm-key>-cloud-init_ed25519.pub
```

For example:

```text
~/.ssh/platform-infra-homelab-gitlab-example-cloud-init_ed25519
~/.ssh/platform-infra-dev-registry-example-cloud-init_ed25519
```

`platform-infra` reads the `.pub` file and injects it into the VM through cloud-init. Its `ansible_inventory_map` output includes the private key path for handoff to `platform-config`:

```bash
cd ../platform-infra/environments/homelab
source ../../../platform-private/infra/homelab.tofu.env
~/.local/bin/tofu output ansible_inventory_map
```

`platform-config` consumes that value through inventory:

```yaml
ansible_ssh_private_key_file: ~/.ssh/platform-infra-homelab-gitlab-example-cloud-init_ed25519
```

Do not commit private SSH keys or generated public keys to any repository.

For an existing VM whose intended automation account was not created through
cloud-init, generate a separate per-VM automation key with `platform-ssh-init`.
Install only its public key through an approved target-local provisioning or
console workflow; never copy the private key to the VM. Before Ansible runs,
require the intended account, strict public-key SSH, Python 3, and passwordless
non-interactive sudo. Authenticate the VM's SSH host public key independently;
`ssh-keyscan` output alone is not trusted enrollment.

For the fixed Rocky Linux 10.0 `rocky`/`access_ssh` access boundary, use
`scripts/rocky-ansible-host-prepare`. Transfer the helper and one per-VM `.pub`
file through the authenticated target-local channel, stage both below `/root`,
and run `apply` followed by `check`. Both operations require the literal VM
hostname, the actual controller source address and resolved hostname, the VM
destination address and SSH port, and an absolute root-controlled public-key
path. `apply` additionally requires `--confirm <hostname>:rocky`.

Use `check` before preparation as well as afterward. It collects independent
prerequisite failures instead of stopping at the first one, reports an absent
`rocky` account as `NEEDS PREPARATION`, and marks dependent checks `SKIPPED`.
Missing tools are counted once; checks requiring them are skipped.
Account checks stop at the first account conflict; unrelated prerequisite
checks still run. The final summary counts failed and skipped check groups,
and any failure or skip returns nonzero with `Result: NOT READY`. Invalid
arguments and non-root execution still stop immediately. `apply`, including
its final verification, remains fail-fast and does not bypass prerequisites.

`check` and the successful final verification in `apply` print one normalized,
copy-ready SSH host-key line bound to `--server-address` and `--server-port`, as
well as its SHA-256 fingerprint. The same VM host public key remains available
for manual authenticated-console inspection at
`/etc/ssh/ssh_host_ed25519_key.pub`.

The helper is access-only: it does not generate keys, install packages, create
`access_ssh`, start or configure `sshd`, edit repositories, contact GitLab, or
run Ansible. It may normalize modes and SELinux labels only after account and
managed-file content checks pass; conflicting identity, key, sudo, or SSH policy
stops the workflow. See the private environment runbook for reviewed values and
the full command sequence.

When protected GitLab inventory jobs need the same per-VM credentials, package
the existing private keys and authenticated host public keys with
[`platform-ssh-ci-bundle`](https://codeberg.org/rch/platform-tools/src/branch/main/docs/ssh-ci-bundle.md).
Upload its `key-bundle.json` and `known_hosts` outputs as the protected,
environment-scoped `PLATFORM_CI_SSH_KEY_BUNDLE` and
`PLATFORM_CI_SSH_KNOWN_HOSTS` File variables with expansion disabled. The
`ansible-inventory-ping` component, documented at
`docs/ansible-inventory-ping.md` in the separate `platform-ci` repository,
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

Current expected paths include:

```text
~/.config/platform-infrastructure/pki/export/ansible/ca/root-ca.crt
~/.config/platform-infrastructure/pki/export/ansible/services/gitlab-example/fullchain.crt
~/.config/platform-infrastructure/pki/export/ansible/services/gitlab-example/tls.key
~/.config/platform-infrastructure/pki/export/ansible/services/registry-example/fullchain.crt
~/.config/platform-infrastructure/pki/export/ansible/services/registry-example/tls.key
~/.config/platform-infrastructure/pki/export/ansible/services/openbao-example-01/fullchain.crt
~/.config/platform-infrastructure/pki/export/ansible/services/openbao-example-01/tls.key
~/.config/platform-infrastructure/config/rke2/dev/cluster-token
~/.config/platform-infrastructure/config/k8s-bastion/dev/admin.kubeconfig
```

Runner tokens, GitLab root passwords, OpenBao root or unseal material, kubeconfigs, private keys, and service passwords must not be committed.

## TLS Material

The current first-iteration environments use `platform-tools` PKI service certificates with DNS/IP SANs because internal DNS is not available yet. Use `platform-tools` 1.2.0 or newer so encrypted CA keys can be used non-interactively through restricted passphrase files.

The PKI source of truth lives under:

```text
~/.config/platform-infrastructure/pki/
```

The exported Ansible input files live under:

```text
~/.config/platform-infrastructure/pki/export/ansible/
```

Use exported `fullchain.crt` files for services and `ca/root-ca.crt` for clients that need to trust those services. Do not point Ansible at `services/<name>/certs/tls.crt` unless the service explicitly handles an intermediate chain another way.

Current service names:

| Service | Certificate Consumer | Client Trust Consumers |
|---|---|---|
| `gitlab-example` | Example GitLab CE | Example GitLab runners |
| `registry-example` | Example Zot registry | Example RKE2/containerd |
| `openbao-example-01..03` | Future OpenBao HA nodes | Shared service DNS and each node's internal DNS; issuance remains blocked pending HA PKI review |

Provide CA passphrases through short-lived secret-manager files outside the PKI
tree. The following paths are examples; each file must be readable by the
invoking user, mode `0600` or stricter, and contain a first line of at least 16
characters with non-whitespace content:

```text
/run/secrets/platform-pki-root-pass
/run/secrets/platform-pki-intermediate-pass
```

Do not store passphrase files beside the encrypted CA keys. Keeping both in the
same PKI tree causes backups to contain the key and its passphrase together.

For installations created from an older version of this runbook, migrate in
stages. First provision the replacement secret-manager files without removing
the existing files. Confirm that each replacement unlocks its CA key:

```bash
openssl pkey \
  -in ~/.config/platform-infrastructure/pki/root-ca/private/root-ca.key \
  -passin file:/run/secrets/platform-pki-root-pass \
  -noout -check
openssl pkey \
  -in ~/.config/platform-infrastructure/pki/intermediate-ca/private/intermediate-ca.key \
  -passin file:/run/secrets/platform-pki-intermediate-pass \
  -noout -check
```

Only after both checks pass, move the old passphrase files to an owner-only
quarantine outside `pki/`, preserving their original CA-relative locations:

```bash
(
  set -euo pipefail
  umask 077

  legacy_root="$HOME/.config/platform-infrastructure/legacy"
  root_source="$HOME/.config/platform-infrastructure/pki/root-ca/private/root-ca.pass"
  intermediate_source="$HOME/.config/platform-infrastructure/pki/intermediate-ca/private/intermediate-ca.pass"

  [[ -f $root_source && ! -L $root_source ]]
  [[ -f $intermediate_source && ! -L $intermediate_source ]]
  root_identity=$(stat -c '%d:%i' "$root_source")
  intermediate_identity=$(stat -c '%d:%i' "$intermediate_source")
  [[ ! -L $legacy_root ]]
  install -d -m 700 "$legacy_root"
  legacy_dir=$(mktemp -d "$legacy_root/pki-passphrases-$(date +%Y%m%d)-XXXXXX")
  printf 'Migration quarantine: %s\n' "$legacy_dir"
  trap 'status=$?; if (( status != 0 )); then printf "Migration failed; inspect and reconcile %s before retrying.\n" "$legacy_dir" >&2; fi' EXIT
  install -d -m 700 "$legacy_dir/root-ca/private" \
    "$legacy_dir/intermediate-ca/private"

  root_copy="$legacy_dir/root-ca/private/root-ca.pass"
  intermediate_copy="$legacy_dir/intermediate-ca/private/intermediate-ca.pass"
  install -m 600 "$root_source" "$root_copy"
  install -m 600 "$intermediate_source" "$intermediate_copy"
  cmp --silent "$root_source" "$root_copy"
  cmp --silent "$intermediate_source" "$intermediate_copy"
  [[ $(stat -c '%d:%i' "$root_source") == "$root_identity" ]]
  [[ $(stat -c '%d:%i' "$intermediate_source") == "$intermediate_identity" ]]
  rm -- "$root_source" "$intermediate_source"
  trap - EXIT
  printf 'Quarantined passphrases under %s\n' "$legacy_dir"
)
```

Keep the quarantine until CA operations have succeeded with the replacement
secret source and recovery has been proven. Encrypted backups created before
migration may contain both keys and passphrases; retain them as sensitive
recovery material or remove them according to the reviewed backup-retention
policy. Never retain a plain backup containing both.

After replacement-secret CA operations and recovery validation succeed,
explicitly retire the quarantine through the approved secret-disposal process;
do not leave plaintext passphrase copies there indefinitely. Review encrypted
backups and other copies containing the quarantined files under the same
retention decision before declaring the migration complete.

Initial PKI setup:

```bash
platform-pki init
platform-pki root-create \
  --name "Example Platform Root CA" \
  --org "Example Platform" \
  --country "XX" \
  --root-pass-file /run/secrets/platform-pki-root-pass
platform-pki intermediate-create \
  --name "Example Platform Intermediate CA" \
  --org "Example Platform" \
  --country "XX" \
  --root-pass-file /run/secrets/platform-pki-root-pass \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
```

Define and review services in the canonical private source at
`../platform-private/pki/services.yml`:

```yaml
services:
  gitlab-example:
    common_name: gitlab.example.test
    dns:
      - gitlab.example.test
    ips:
      - 192.0.2.51
    days: 397

  registry-example:
    common_name: registry.example.test
    dns:
      - registry.example.test
    ips:
      - 192.0.2.61
    days: 397

```

Install the reviewed snapshot into the protected runtime namespace before
issuing or renewing certificates:

```bash
platform-pki inventory-install \
  --private-repo /absolute/path/to/platform-private
```

Issue and export service certificates:

```bash
platform-pki service-issue gitlab-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-issue registry-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify gitlab-example
platform-pki service-verify registry-example
platform-pki export-ansible --force
```

After issuing or renewing, deploy the exported files with the matching playbooks:

```bash
make apply ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make apply ENV=dev PLAYBOOK=playbooks/gitlab-runners.yml
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
```

Run the matching smoke checks:

```bash
make smoke-gitlab
make smoke-runners ENV=dev
make smoke-registry ENV=dev
```

## PKI Operations

List service certificate expiry:

```bash
platform-pki list-expiry --warn-days 90 --critical-days 30
```

Print one service certificate:

```bash
platform-pki print-cert registry-example
```

Renew a service certificate while reusing the existing service private key:

```bash
platform-pki service-renew registry-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify registry-example
platform-pki export-ansible --force
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
make smoke-registry ENV=dev
```

Rotate a service private key and certificate when the key may be exposed or a rotation is intentionally scheduled:

```bash
platform-pki service-renew registry-example \
  --rotate-key \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify registry-example
platform-pki export-ansible --force
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
make smoke-registry ENV=dev
```

Use the same pattern for GitLab, but include runner trust deployment:

```bash
platform-pki service-renew gitlab-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify gitlab-example
platform-pki export-ansible --force
make apply ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make apply ENV=dev PLAYBOOK=playbooks/gitlab-runners.yml
make smoke-gitlab
make smoke-runners ENV=dev
```

Do not issue or renew replacement OpenBao certificates from this generic flow.
The HA PKI gate requires three node-specific certificates, a shared service DNS
SAN, per-node internal DNS SANs, and reviewed trust distribution before any
service apply.

Back up the PKI state after initial CA creation, after issuing certificates, and after every renewal or key rotation:

```bash
platform-pki backup --age-recipient "$AGE_RECIPIENT"
```

Plain backups are allowed only with an explicit override and still contain secrets:

```bash
platform-pki backup --allow-plain-backup
```

If service IPs or hostnames change, update and review
`../platform-private/pki/services.yml`, install the new snapshot with
`platform-pki inventory-install`, renew the affected certificate, export again,
apply the matching service role, and run the matching smoke check. Root or
intermediate CA rotation is a separate trust-rollover operation and should not
be treated as a normal service certificate renewal.

### Host-Local Zot Certificate Workflow

This operator-only workflow keeps the leaf private key and GitLab package
transport on one registry target. Complete [PKI Exchange Setup](pki-exchange-setup.md)
and the exact-version GitLab rollout gate before use. Private inventory must
select one host, `issue` or `renew`, the schema-3 four-file trust snapshot,
reviewed CA and validation inputs, and one private GitLab Generic Package
project. The target token must already satisfy the protected metadata contract.

The complete public operator sequence is:

```bash
make registry-pki-request-publish ENV=dev LIMIT=<one-host> [REQUEST_TTL_SECONDS=1..604800]
make registry-pki-response-activate ENV=dev LIMIT=<one-host>
```

Square brackets denote the optional TTL assignment and are not literal shell
syntax. The default is 3600 seconds. Between the two routes, separately
authorize and perform offline approval/signing and response publication.

Successful request publication reports only the authenticated 32-hex
`request_id` outside the protected task. Carry that exact ID through the offline
request, approval, signing, and response-publication stages. Do not pass it to
the activation Ansible route, which derives coordinates from authenticated
target state.

The target sends request and response package bytes directly to and from GitLab;
Ansible never carries them. The activation route derives coordinates from
authenticated target state, recovers an interrupted journal before transport
when needed, authenticates the response before mutation, validates Zot locally,
and rolls back on failure. Require final `status=complete` and
`required_action=none`.

The request and response package records use schema 2. Target trust uses schema
3 and exactly `approvers.allowed_signers`, `policy`,
`requesters.allowed_signers`, and `responses.allowed_signers`. Old workflow state
is rejected and requires a separately authorized reset or target recreation.

Run `make smoke-registry ENV=dev` separately after activation when required. It
does not participate in rollback.

### Host-Local OpenBao Certificate Workflow

OpenBao reuses the same target-local registry request/response role and the
separately authorized `platform-pki gitlab-package` boundary. There is no
OpenBao-specific `platform-tools` command. Private inventory must replace every
default-deny trust, project-record, CA, transport-client, digest, and response
principal input before either route can run.
The reviewed two-certificate validation bundle is installed at the fixed
`/etc/platform-config/openbao-validation-ca.crt` path. It must not replace the
OpenBao role-owned runtime CA at `/etc/openbao/tls/ca.crt`.

Run each node separately with its literal canonical inventory hostname:

```bash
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

Common commands:

```bash
make inventory ENV=homelab
make inventory ENV=dev
make ping ENV=homelab
make ping ENV=dev
make syntax ENV=homelab
make syntax ENV=dev
make check ENV=dev PLAYBOOK=playbooks/registry.yml
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
```

Useful variables:

```text
ENV        Environment name: homelab or dev
PLAYBOOK   Playbook to run, default playbooks/site.yml
LIMIT      Optional Ansible --limit value
EXTRA_ARGS Extra flags passed to Ansible
```

Examples:

```bash
make check ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make apply ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make smoke-gitlab
make smoke-container ENV=dev
make smoke-registry ENV=dev
```

The `smoke-firewalld` target verifies the disabled and inactive baseline. See
[Firewalld Readiness And Enablement](firewalld.md) before defining a live
policy or enabling enforcement on a canary host.

Use the Make `LIMIT` variable with an example host such as `gitlab-example` when a
run should target only one host.

Native equivalents remain supported:

```bash
./scripts/in-container sh -c '. ../platform-private/config/dev.ansible.env && ansible-playbook -i "$PLATFORM_CONFIG_INVENTORY" playbooks/site.yml --check --diff'
```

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

Prerequisites from `platform-infra`:

```bash
cd ../platform-infra
make deps
make env ENV=homelab PRIVATE=1
make init-ssh ENV=homelab PRIVATE=1
make validate ENV=homelab
cd environments/homelab
source ../../../platform-private/infra/homelab.tofu.env
~/.local/bin/tofu plan
~/.local/bin/tofu apply
```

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

If the first iteration uses a self-signed certificate, trust the certificate from your outside-Git store or accept the browser warning only after confirming the certificate fingerprint matches your generated certificate.

Retrieve the generated GitLab `root` password only from the host and store it outside Git:

```bash
ssh -i ~/.ssh/platform-infra-homelab-gitlab-example-cloud-init_ed25519 rocky@gitlab.example.test \
  'sudo grep "Password:" /var/lib/gitlab/config/initial_root_password'
```

After first login, change the `root` password immediately, create named admin users, and store long-lived credentials outside Git. The generated password file is temporary and may be removed by GitLab after the first day and restart/reconfigure cycle.

## Dev Bring-Up

Dev owns dev services and runners. It only requires homelab GitLab CE to be reachable.

Prerequisites from `platform-infra`:

```bash
cd ../platform-infra
make deps
make env ENV=dev PRIVATE=1
make init-ssh ENV=dev PRIVATE=1
make validate ENV=dev
cd environments/dev
source ../../../platform-private/infra/dev.tofu.env
~/.local/bin/tofu plan
~/.local/bin/tofu apply
```

Configure dev from `platform-config`:

```bash
make inventory ENV=dev
make ping ENV=dev
make check ENV=dev PLAYBOOK=playbooks/base-os.yml
make apply ENV=dev PLAYBOOK=playbooks/base-os.yml
make apply ENV=dev PLAYBOOK=playbooks/base-os.yml
make smoke-firewalld ENV=dev
make check ENV=dev PLAYBOOK=playbooks/storage-volumes.yml
make apply ENV=dev PLAYBOOK=playbooks/storage-volumes.yml
make apply ENV=dev PLAYBOOK=playbooks/storage-volumes.yml
make check ENV=dev PLAYBOOK=playbooks/container-runtime.yml
make apply ENV=dev PLAYBOOK=playbooks/container-runtime.yml
make apply ENV=dev PLAYBOOK=playbooks/container-runtime.yml
make smoke-container ENV=dev
make check ENV=dev PLAYBOOK=playbooks/registry.yml
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
make smoke-registry ENV=dev
```

The combined monitoring phase playbook intentionally fails at this point. The
focused monitoring etcd lane can stage all three members while disabled and
stopped after private inventory supplies the exact topology, PKI, XFS source,
firewall, and SELinux contract. Staging, preflight, and bootstrap are separate
operator decisions:

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/maintenance/monitoring-etcd-bootstrap-preflight.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/maintenance/monitoring-etcd-bootstrap.yml LIMIT=monitoring
```

The bootstrap command requires a real TTY and an exact approval containing all
three selected hosts and the observed cluster-signature digest. It reruns the
read-only preflight immediately after approval, starts all three members only for
initial formation, requires two stable mTLS health observations, and stops all
members before publishing completion markers. It does not enable etcd or
authorize Patroni. Do not retry after partial state; preserve the data and
diagnose it through a separately reviewed recovery procedure.

After reviewing all three completion markers, set
`monitoring_etcd_activation_ready: true` and persist the initialized cluster:

```bash
make activate-monitoring-etcd ENV=dev LIMIT=monitoring
make status-monitoring-etcd ENV=dev LIMIT=monitoring
```

Activation requires another exact TTY approval. Any failed start, persistent
Quadlet transition, or final health gate restores the inactive Quadlet on every
reachable member. A successful activation is live and boot-enabled, but does not
authorize Patroni until the separate PostgreSQL implementation and acceptance
gates exist. Both commands require an explicit limit that selects exactly the
three monitoring hosts and no other inventory hosts. Activation is a one-shot
inactive-to-active transition: after success use status rather than rerunning
activation. If a host was unreachable or the transition left partial state,
reconcile that state through a separately reviewed recovery procedure before any
retry.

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

The external monitoring probes and the one native Alloy process on each OpenBao
host have a separate fresh-start workflow. It is not an OpenBao service
activation path and never initializes, unseals, joins, restores, promotes, or
changes either VIP. Recreate pre-start development VMs rather than adding legacy
state migration logic.

Keep `openbao_observers_activate: false` for the first convergence. Set
`openbao_observers_orchestration_ready: true`, `platform_external_probe_enabled:
true`, and `grafana_alloy_enabled: true` only after all three hosts have their
outside-Git CA, client identities, Garage credentials, exact PostgreSQL 18
client, authenticated monitoring VIP endpoints, and Mimir remote-write path.
The playbook requires all three canonical OpenBao hosts and derives every Alloy
service and configured probe timer state from the one activation selector.

```bash
make syntax-openbao-observers ENV=dev
make check ENV=dev PLAYBOOK=playbooks/openbao-observers.yml
make deploy-openbao-observers ENV=dev
# Run a second staged apply to confirm idempotency.
make deploy-openbao-observers ENV=dev
```

After staged configuration review, set `openbao_observers_activate: true` in
private inventory and run:

```bash
make deploy-openbao-observers ENV=dev
make smoke-openbao-observers ENV=dev
# Confirm active desired-state idempotency.
make deploy-openbao-observers ENV=dev
```

Observer smoke requires Alloy readiness, the exact RPM identity, native complete
configuration validation, successful blackbox results, active configured timers,
fresh evidence for any genuinely node-local VIP ownership collector, one
read-only PostgreSQL primary result, and one successful unambiguous Garage
PUT/GET/digest/DELETE canary on every observer. The public OpenBao-host example
does not claim node-local ownership of the monitoring VIP because that VIP is
owned by monitoring nodes. Observer smoke does not replace strict OpenBao status
or OpenBao HA smoke and is not a standalone dev acceptance prerequisite. Use
`smoke-openbao` before VIP activation and `smoke-openbao-vip` after it.

Before configuring dev GitLab runners, confirm homelab GitLab is reachable from the runner hosts:

```bash
./scripts/in-container sh -c '. ../platform-private/config/dev.ansible.env && ansible -i "$PLATFORM_CONFIG_INVENTORY" gitlab_runners -m uri -a "url=https://gitlab.example.test/users/sign_in validate_certs=false status_code=200"'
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

The retired single-host Prometheus/Loki/Grafana stack is no longer deployable.
Keep `monitoring_targets` empty until authenticated Loki and Mimir ingress,
source policy, and a test collector pass the replacement plan's Phase 7 gate.

RKE2 uses a shared cluster token stored outside Git:

```text
~/.config/platform-infrastructure/config/rke2/<environment>/cluster-token
```

Configure a recreated Kubernetes cluster with focused playbooks. The commands
below use `dev` as a safe example environment; private inventory selects the
real hosts, addresses, repository URLs, VIP, interface, trust files, and exact
package releases. Do not copy those values into this public runbook. Do not use
`site.yml` or `scripts/run-dev.sh` while the monitoring phase remains blocked.
The direct base-playbook commands in this section are only for pristine
bootstrap and its immediate second-apply qualification. Existing-cluster
convergence must use the fixed operation so core health, token identity, and
registry-removal guards run before check mode or mutation.

Validate inventory, SSH access, syntax, and pristine state before check mode.
The bootstrap preflight is read-only even though it uses the generic `apply`
target. It must report `changed=0` and rejects existing RKE2 packages,
configuration, binaries, service units, or state.

An optional private `docker.io` mirror may use a reviewed public CA tracked in
the private repository at
`config/files/registry/<environment>/ca-bundle.crt`. Private inventory sets
`registry_ca_trust_source` to that controller-side file, pins
`registry_ca_trust_sha256`, and selects the system anchor destination. Do not
copy the CA to nodes manually: the optional RKE2 dependency installs it and runs
`update-ca-trust extract` before RKE2 starts. Both values remain empty when
another managed baseline guarantees active system trust for the mirror on every
current and replacement node, or when no mirror is configured. In no-op mode
Ansible does not inspect or verify the preinstalled trust state.

When the optional CA file is configured, the operator workstation reads it from
the private checkout and a future CI job reads the same tracked file from its
immutable private checkout; do not duplicate it in a GitLab File variable.
System trust is node-wide, so review the complete bundle before enabling it.
Configure Docker Hub and GHCR mirrors through `rke2_registry_mirrors`, use their
Docker API `/v2` endpoints, and set
`rke2_disable_default_registry_endpoint: true` to prevent direct public-registry
fallback. The GHCR mirror covers the kube-vip image, not its Helm index or chart
archive.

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
disabled Rancher repositories, repository and package GPG checks, and approved
kernel transition. When configured, it must also show the reviewed system trust
anchor, Docker Hub mirror, and disabled public fallback. Stop on an unexpected
repository, release, package, trust identity, mirror, enabled OS repository, or
host. Never bypass those checks.

Install the base cluster, run its smoke suite, and apply again. The first apply
may reboot nodes serially to activate verified kernel modules. The playbook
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

Initial RKE2 desired state does not configure the dev Zot registry, its CA, or
`registries.yaml`; add that integration later only through a separately
reviewed guarded convergence after Zot is reachable and TLS-qualified. On
Enterprise Linux 10, the role installs `kernel-modules-extra` for
`br_netfilter`; `overlay` is provided by `kernel-modules-core`. After its
guarded kernel transition, RKE2 consumes the shared container-runtime OverlayFS
policy and continues to own `br_netfilter` plus the Kubernetes networking
sysctls. Set `rke2_reboot_for_kernel_modules: true` only where the role may
perform a controlled serial reboot when the installed module package targets a
newer kernel. On clean nodes, the role verifies the exact boot target and module
availability after reboot before installing or starting RKE2. An installed node
must be active, API-healthy where applicable, and Kubernetes `Ready` before
reboot; it must return `Ready` before the serial play advances.

Kernel transitions use `/var/lib/rke2-kernel-reboot-target` to record the exact expected kernel and `/var/lib/rke2-kernel-reboot-readiness` to retain pending cluster-readiness validation for an existing node. An interruption after the target marker is written but before reboot fails closed on the next run; boot the recorded target, verify both required modules, and rerun the role. Clean nodes need only complete that kernel verification. For existing nodes, a retained readiness marker automatically resumes the service, API, and Kubernetes `Ready` gates without issuing another reboot. Remove the target marker manually only after the recorded kernel and modules are verified, and remove the readiness marker only after the installed node is healthy and `Ready`.

Set `platform_ingress_controller: traefik` for the default bundled RKE2 controller or `platform_ingress_controller: kong` for the optional Kong alternative. RKE2 releases before 1.36 require the explicit `ingress-controller: traefik` setting; the role renders it rather than relying on release-dependent defaults. Bundled Traefik uses a managed `HelmChartConfig` to expose fixed worker NodePorts `30080` and `30443` without also binding host ports `80` and `443`.

Set `platform_ingress_controller: none` consistently across the cluster for a
fresh installation without either platform controller. Existing bundled Traefik
uses the dedicated [ingress-none migration](rke2-ingress-none.md): read-only plan,
manual CI action, serial server restarts, resource-absence checks and explicit
forward recovery. Ordinary convergence rejects removal or unfinished migration.

RKE2 must be pinned with `rke2_version`, native RPM release inputs, repository URLs, and signing-key identity in the private environment. The role rejects unpinned installs and leaves its Rancher repositories disabled outside exact RKE2 package transactions.

kube-vip API HA is installed after the base RKE2 cluster through an RKE2 `HelmChart` manifest written by `playbooks/rke2-kube-vip.yml`. Keep it API-only for this phase; workload service load balancing and ingress remain separate later work.

```bash
make check ENV=dev PLAYBOOK=playbooks/rke2-kube-vip.yml LIMIT=rke2_servers
make apply ENV=dev PLAYBOOK=playbooks/rke2-kube-vip.yml LIMIT=rke2_servers
make smoke-rke2-kube-vip ENV=dev LIMIT='rke2_servers,bastion'
make apply ENV=dev PLAYBOOK=playbooks/rke2-kube-vip.yml LIMIT=rke2_servers
make smoke-rke2-kube-vip ENV=dev LIMIT='rke2_servers,bastion'
```

The second kube-vip apply must report `changed=0`. Smoke must confirm the pinned
image and leader-election policy, one ready DaemonSet pod per server, and API
reachability through the VIP from both the bootstrap server and bastion group.

For guarded CI convergence of an existing cluster, the automatic plan first
requires core service, API, and Node health, proves token equivalence, and
blocks registry removal while a standard workload image or any server static
manifest references `registry.dev/`. It then checks base RKE2 and kube-vip
changes. The blocking deployment repeats these preflights, converges base RKE2
serially, converges kube-vip, and runs both complete smoke suites. Missing or
drifted Traefik or kube-vip state is therefore repaired rather than required by
the initial health gate. After smoke passes, the same job checks base RKE2 and
kube-vip again with `--check --diff` and fails if either predicts a change. It
does not perform a second live apply.

Do not rerun the pristine preflight after packages have been installed. If a
base apply fails, first establish whether the failure is target state or only a
controller transport/readiness observation. A complete passing base smoke test
permits normal convergence after a controller-only fix. Recreate the affected
nodes before repeating bootstrap when package, service, datastore, or target
configuration state is uncertain. A kube-vip-only failure does not require
rebuilding an otherwise qualified base cluster.

The private environment must set the API VIP, the server interface that reaches that VIP, and pinned kube-vip chart and application image versions. The role explicitly configures the upstream `15/10/2`-second lease duration, renewal deadline, and retry period to tolerate transient API or etcd latency. It verifies the VIP is already in `rke2_tls_sans`, validates the leader-election timing relationships, and confirms that each RKE2 server routes the VIP through the configured interface.

Kong is an explicit alternative selected with `platform_ingress_controller: kong`. The RKE2 role then configures `ingress-controller: none`, and the separate Kong phase installs a pinned HelmChart after kube-vip. This mode supports classic Kubernetes `Ingress` only; Gateway API CRDs and `Gateway`/`HTTPRoute` resources are deferred. Kong exposes the same fixed proxy NodePorts so the external load-balancer contract does not change. With the default Traefik selection, do not apply the Kong installation phase; run its smoke playbook only to verify Kong resources are absent.

Apply and smoke-test the RKE2 selector change before running the Kong playbook. The Kong role fails closed if packaged Traefik resources still exist.

Do not change the selector on an existing cluster as an ordinary convergence operation. Use the dedicated migration for supported Traefik-to-`none` removal. For controller replacement, first migrate application `Ingress` resources to the destination class, explicitly uninstall the previous controller, confirm `30080` and `30443` are free, and then apply the destination controller. Deleting only an RKE2 manifest file does not uninstall resources previously applied from it.

```bash
make smoke-kong-ingress ENV=dev
```

Only when Kong is selected and its private pins are configured, run and review
the fixed `rke2-converge-plan`, then separately authorize its matching
`rke2-deploy` operation before continuing:

```bash
make smoke-rke2 ENV=dev
make check ENV=dev PLAYBOOK=playbooks/kong-ingress.yml
make apply ENV=dev PLAYBOOK=playbooks/kong-ingress.yml
make apply ENV=dev PLAYBOOK=playbooks/kong-ingress.yml
make smoke-kong-ingress ENV=dev
```

The dev external workload load balancer uses native HAProxy on a VM outside RKE2. It forwards to the selected ingress controller's worker NodePorts so dev mirrors the production F5-to-worker-node pattern.

```bash
make check ENV=dev PLAYBOOK=playbooks/workload-lb.yml
make apply ENV=dev PLAYBOOK=playbooks/workload-lb.yml
# Run a second apply to confirm idempotency.
make apply ENV=dev PLAYBOOK=playbooks/workload-lb.yml
make smoke-workload-lb ENV=dev
```

After the cluster exists, copy or extract the admin kubeconfig to the outside-Git secret store:

```text
~/.config/platform-infrastructure/config/k8s-bastion/dev/admin.kubeconfig
```

## Dev Kubernetes Bastion Integration

Apply bastion integration after the RKE2 cluster and its access inputs exist.

Required inputs:

```text
~/.config/platform-infrastructure/config/k8s-bastion/dev/admin.kubeconfig
../platform-private/config/files/k8s-bastion/dev/ca.crt
../platform-private/config/files/k8s-bastion/dev/access-policy.yaml
```

Expected commands:

```bash
make check ENV=dev PLAYBOOK=playbooks/k8s-bastion-access.yml
make apply ENV=dev PLAYBOOK=playbooks/k8s-bastion-access.yml
make apply ENV=dev PLAYBOOK=playbooks/k8s-bastion-smoke.yml
```

Use the Make `LIMIT` variable with the target host's private inventory name
when the run should target only that bastion host.

See [Kubernetes Bastion](k8s-bastion.md) for the role-specific workflow and safety notes.

## Day-2 Operations

### Credentials

Manage application credentials in the application or an approved secret store, not in public Ansible vars.

GitLab CE:

```bash
ssh -i ~/.ssh/platform-infra-homelab-gitlab-example-cloud-init_ed25519 rocky@gitlab.example.test \
  'sudo grep "Password:" /var/lib/gitlab/config/initial_root_password'
```

After the first login, change the `root` password and create named admin users. Store long-lived credentials outside Git. The generated initial password file is temporary.

OpenBao:

The replacement three-node service uses a manual custody boundary. First stage
all three nodes with the stopped service contract and verify idempotency. Then
set `openbao_bootstrap_ready: true` privately and run:

```bash
make start-openbao-bootstrap ENV=dev LIMIT=openbao
```

The command is non-interactive. Its private readiness gate, explicit
full-cluster limit, canonical member resolution, and immediate evidence
revalidation must all pass before it leaves three uninitialized sealed processes
running without boot enablement. It never handles Shamir shares or the initial
root token. Two approved custodians must then:

1. Initialize exactly one approved node with five shares and threshold three.
2. Store all five shares and the initial root token in approved outside-Git custody.
3. Unseal all three nodes with three distinct approved shares.
4. Verify the declared `file-audit-1` device writes `/openbao/audit-1/audit.log`.
5. Verify the declared `file-audit-2` device writes `/openbao/audit-2/audit.log`.
6. Create the status policy and manually rotated token below, then store the
   token in the owner-private file referenced by `openbao_status_token_src`.
7. Keep the initial root token in approved custody until named administrator
   authentication is configured and verified; the status token is not an
   administrator identity.

Do not put shares or the root token in command-line arguments, shell history,
Ansible variables, task output, or repository files. Use an approved interactive
OpenBao CLI session and custody procedure.

#### Initialize and Unseal

Run initialization exactly once, on the approved first node, from a terminal
that is not recorded. Replace the placeholders with that node's certificate DNS
name and configured backend port:

```bash
sudo podman exec -it openbao bao operator init \
  -address=https://<first-node-dns>:<backend-port> \
  -ca-cert=/openbao/config/tls/ca.crt \
  -key-shares=5 \
  -key-threshold=3
```

The command prints five Shamir unseal shares and one initial root token. Before
closing the terminal or continuing:

- place all five shares and the initial root token directly into approved
  outside-Git custody;
- keep the material off the OpenBao nodes and separate from Raft backups;
- avoid a plaintext file containing all five shares; and
- distribute access so one person cannot retrieve three shares when dual
  control is required.

If fewer than three shares were retained, stop. Do not initialize another node
or place data in the cluster; use the separately authorized reset procedure.

After initialization, run the following command three times on each cluster
node. Enter one distinct share at each hidden prompt, using any three of the
same five shares for every node:

```bash
sudo podman exec -it openbao bao operator unseal \
  -address=https://<node-dns>:<backend-port> \
  -ca-cert=/openbao/config/tls/ca.crt
```

Do not append a share to the command. Command arguments can be exposed through
shell history, process listings, auditing, or session logs. Verify each node
after its third share:

```bash
sudo podman exec openbao bao status \
  -address=https://<node-dns>:<backend-port> \
  -ca-cert=/openbao/config/tls/ca.crt
```

Each node must report `Initialized` as `true`, `Sealed` as `false`, storage type
`raft`, and HA enabled. Back up OpenBao data separately with reviewed Raft
snapshot procedures; unseal shares are necessary recovery material but are not
a data backup.

The role declares both required file audit devices in `audit.hcl`; do not enable
them through the API. After initialization and unseal, verify the replicated
configuration from an approved root session:

```bash
bao audit list -detailed
```

Both paths must be present as replicated file devices with the exact file paths
listed above. An already-running process needs a `SIGHUP` after the managed
audit configuration is installed; a new process loads it at startup.
If either path was previously created through the API, stop: OpenBao cannot
adopt it as declarative configuration. Use a reviewed migration before installing
or reloading `audit.hcl`.

For a pending cluster created before the declarative audit configuration was
installed, first use an approved root session to run `bao audit list -detailed`.
Proceed only when it confirms that no API-created audit devices exist. Set
`openbao_audit_migration_ready: true` in private inventory. This gate both
authorizes the migration and attests to the conflict-free root-session check.
Run the read-only preflight first:

```bash
make migrate-openbao-audit ENV=dev LIMIT=openbao EXTRA_ARGS=--check
```

If it succeeds, apply the already-authorized migration without another prompt:

```bash
make migrate-openbao-audit ENV=dev LIMIT=openbao
```

The playbook validates and installs `audit.hcl` on all three nodes, sends
`SIGHUP` to each existing container without restarting it, verifies both audit
files, exact per-node reload journal evidence, and initialized unsealed health,
and adds the audit checksum to each pending marker. Rerun
`bao audit list -detailed` from the approved root session and require exactly
`file-audit-1/` and `file-audit-2/` with the declared file paths. Then set
`openbao_audit_migration_ready: false`. The root token and Shamir shares never
enter Ansible.

After an initialized three-node cluster and a dedicated least-privilege status
identity exist, store its token in an owner-private file outside Git and set
`openbao_status_token_src` to that absolute controller path in private inventory.
The token policy needs only:

```hcl
path "sys/storage/raft/configuration" {
  capabilities = ["read"]
}

path "sys/audit" {
  capabilities = ["read", "sudo"]
}
```

From the approved non-recorded root session, write the policy from standard
input and request a non-renewable orphan service token with a 90-day hard
lifetime:

```bash
bao policy write platform-config-status - <<'EOF'
path "sys/storage/raft/configuration" {
  capabilities = ["read"]
}

path "sys/audit" {
  capabilities = ["read", "sudo"]
}
EOF

bao token create \
  -display-name=platform-config-status-dev \
  -policy=platform-config-status \
  -no-default-policy \
  -type=service \
  -orphan \
  -renewable=false \
  -ttl=2160h \
  -explicit-max-ttl=2160h \
  -format=json
```

The JSON response contains the token and its accessor; never paste it into chat,
shell history, CI output, or a repository file. OpenBao can cap the requested
TTL at the effective token-auth or system maximum. Require the response's
`auth.lease_duration` to equal `7776000` seconds before recording a 90-day
rotation date. If it is lower, use the observed lifetime or review the auth
mount configuration separately; do not tune a global TTL merely to satisfy this
runbook.

On the Ansible controller, enter the returned `auth.client_token` at a hidden
prompt and write it directly into the outside-Git store:

```bash
install -d -m 0700 \
  "$HOME/.config/platform-infrastructure/config/openbao/dev"
umask 077
read -rsp 'OpenBao status token: ' openbao_status_token
printf '\n'
printf '%s' "$openbao_status_token" > \
  "$HOME/.config/platform-infrastructure/config/openbao/dev/status.token"
unset openbao_status_token
chmod 0600 \
  "$HOME/.config/platform-infrastructure/config/openbao/dev/status.token"
```

Keep the accessor and expiration time in approved operational custody without
the bearer token. Private inventory references, but never contains, the token:

```yaml
openbao_status_token_src: >-
  {{ lookup('ansible.builtin.env', 'PLATFORM_INFRASTRUCTURE_CONFIG_DIR') }}/openbao/dev/status.token
```

Set a rotation reminder before the observed expiration. For rotation, issue a
new orphan token, replace the protected file, run `make status-openbao`, and
only then revoke the old token by accessor from an administrator session. If the
old token has already expired, OpenBao remains available; create a replacement
with the retained root or named administrator identity. The expired status
token cannot create its own replacement.

Set `openbao_bootstrap_complete_ready: true` only after the ceremony and status
token setup. If the controller is restricted to SSH management, explicitly select
`openbao_bootstrap_status_via_ssh: true` on all three hosts and approve transient
use of the limited token on the elected active node. See the
[fixed SSH-local completion path](../roles/openbao_status/README.md#ssh-local-bootstrap-completion)
for its native SSH/pipelining, CA and complete-pending-signature requirements.
Default `false` preserves controller-side status and its existing recovery
semantics. This option does not migrate subsequent edge or rolling checks.
Run the read-only qualification first:

```bash
make complete-openbao-bootstrap ENV=dev LIMIT=openbao EXTRA_ARGS=--check
```

If it succeeds, apply the already-authorized completion without another prompt:

```bash
make complete-openbao-bootstrap ENV=dev LIMIT=openbao
```

The readiness gate authorizes normal mode and attests to the completed 5-of-3
custody ceremony and status-token setup. Completion immediately revalidates all
pending evidence, requires two exact audit devices and stable three-voter
status, and only then enables OpenBao at boot. An interrupted publication can
recover missing markers only while at least one surviving signed marker anchors
the original guarded start. After success, set the normal private service
contract to `openbao_service_enabled: true` and
`openbao_service_state: started`, and close both bootstrap readiness gates.

Before enabling the client edge, review the firewall lifecycle and policy using
[Firewalld Readiness And Enablement](firewalld.md#haproxy-and-keepalived-lifecycle).
Explicit `firewalld_service_enabled: false` with `firewalld_service_state: stopped`
requires actual inactive/boot-disabled firewalld and offline validation of
permanent configuration and rules. Explicit `true` with `started` requires actual
active/boot-enabled firewalld and correct runtime and permanent rules. Enabled
roles with managed firewall policy reject mixed pairs, string booleans, and
missing declarations. Keep `*_firewalld_manage: true`; do not use the legacy
`firewalld_enabled` shorthand or bypass rule management.

Disabled mode skips only daemon-running and runtime-rule-enforcement checks.
With firewalld off there is no host-firewall enforcement from firewalld, and its
configured allowlists are not operative. This is not equivalent security or
production qualification. Preserve management access and all required OpenBao
backend, cluster, and peer VRRP flows in the reviewed policy; all other activation
gates remain mandatory. Match the selected mode to reviewed private commits and
plan evidence. Enabling enforcement, when chosen, requires a separate approved
transition, not an automatic edge action or a universal activation prerequisite.
Do not rerun ordinary OpenBao staging to change the firewall on an active cluster.

With the reviewed firewall lifecycle/policy validated and Keepalived still
stopped, set
`openbao_haproxy_activation_ready: true` on all three hosts in reviewed, committed
private inventory for the separately approved client-edge activation. Use the
[planned edge workflow](#openbao-edge-plans) below, or the retained direct
interactive entry point:

```bash
make activate-openbao-haproxy ENV=dev LIMIT=openbao
```

The approval binds the active OpenBao identity to each node's staged HAProxy
package, configuration, backend CA, firewall lifecycle, and managed firewalld
policy/manifest evidence, together with the source-bound plan digest. A failed
activation or routing check stops and disables every reachable HAProxy service.
Unreachable or unverified hosts retain
their edge guards and require [reviewed recovery](#openbao-edge-guard-recovery),
not a blind retry. A consumed plan cannot be reused even after verified rollback.

The caller's target-observed SSH peer must be in the HAProxy client allowlist.
Preflight reads `SSH_CONNECTION` without become and binds stable per-host
source/destination observations into the plan, with another check before start.
Use direct SSH and stable egress between plan and activation. An SSH peer does
not establish the HTTPS source through a jump host or a different network path;
verify the actual CI job's target-facing source when reviewing private policy.
A stopped firewalld does not disable HAProxy's own source ACL. If that policy
needs correction on an active OpenBao cluster, repair only the stopped HAProxy
configuration and matching managed firewall evidence under separate review, then
prepare a fresh plan. Do not rerun pristine OpenBao staging.

After success, review and commit `openbao_haproxy_service_enabled: true`,
`openbao_haproxy_service_state: started`, and
`openbao_haproxy_activation_ready: false` in private desired state. Neither the
operator command nor CI mutates or pushes that source. Keep Keepalived disabled
until the separate [OpenBao VIP acceptance](#openbao-vip-acceptance) prerequisites and
per-activation approval are satisfied. Monitoring observers do not block
standalone dev acceptance; production monitoring remains required.

Run the read-only direct-node and Raft gate with:

```bash
make status-openbao ENV=dev LIMIT=openbao
```

The gate requires exact active lifecycle markers, strict TLS, one active node,
two standbys, exactly three expected voters, one matching leader, stable repeated
Raft observations, and both audit devices. It does not initialize, unseal,
restart, or reconfigure OpenBao.

After HAProxy activation and before VIP activation, check direct-node status and
all three node-local HAProxy paths with:

```bash
make smoke-openbao ENV=dev LIMIT=openbao
```

For a network that allows only the VIP, explicitly select
[`openbao_edge_vip_only`](../roles/openbao_haproxy/README.md#vip-only-client-networks)
and complete its stopped-HAProxy loopback ACL preparation first. In that mode,
HAProxy activation and shared smoke qualify all three local frontends; external
access remains unqualified until Keepalived's worker-to-VIP checks succeed.
Keep the two activation pipelines and their rollback boundaries separate.

This pre-VIP smoke deliberately does not check Keepalived or VIP ownership. After
VIP activation, use `smoke-openbao-vip`, which imports these existing checks and
adds the VIP contract described below.

After the cluster has been initialized and live qualification explicitly allows
a configuration change that may restart voters, use the maintenance-only path:

```bash
make roll-openbao ENV=dev LIMIT=openbao
```

The command requires the complete three-host group and an initially strict
healthy cluster. It snapshots the current active node, queues both standbys
first, and processes one host at a time. If leadership changes relative to that
plan, the run aborts before converging the affected host. After an actual restart
it stops for two approved custodians to manually unseal that node, then
independently requires all three healthy voters before continuing. Pressing
Enter never substitutes for the status gate. Do not run this workflow before
cluster initialization or use it to initialize, join, unseal, restore, or reset
OpenBao.

Runner tokens:

```text
Create in GitLab, store outside Git, and rotate from GitLab when exposed or no longer needed.
```

Grafana credentials for the replacement platform remain outside Git and are not
consumed until the HA role and named-account bootstrap workflow exist.

### OpenBao Edge Plans

The `platform-tools` command `platform-openbao-edge` is the human and CI facade
for the fixed core launcher. It does not add orchestration, inject approval, or
accept arbitrary Ansible arguments. Every subcommand takes absolute `--source`
(the reviewed `platform-config` checkout), `--inventory`, and `--controller-vars`
paths. Keep controller vars owner-private and secrets outside Git.

| Subcommand | Plan File |
| --- | --- |
| `haproxy-plan` | Required `--plan` output path |
| `haproxy-activate` | Required `--plan` input path |
| `keepalived-plan` | Required `--plan` output path |
| `keepalived-activate` | Required `--plan` input path |
| `smoke` | No `--plan`; direct-node and all-three-HAProxy pre-VIP checks |
| `vip-smoke` | No `--plan`; active desired-state and VIP checks |

Plan mode performs live read-only preflight, not Ansible `--check`; it does not
acquire target guards or start services. It accepts a boolean readiness gate of
false for inspection. **That is not an activation-ready plan source.** Activation
requires the corresponding `openbao_haproxy_activation_ready` or
`openbao_keepalived_activation_ready` to be exactly boolean true on every host.
For an approved activation, arm that declaration through a reviewed private commit
**before** generating the plan, leaving the service being activated desired
disabled/stopped. Changing readiness after planning changes the private Git SHA
and invalidates the plan. A read-only plan made with readiness false must be
replaced after the approved readiness commit, not reused or edited.

Both source and private inventory checkouts must be clean and committed, and the
inventory must be tracked. The shared action/plugin contract uses schema `1`, a
unique plan ID, a SHA-256 digest, and a fixed 1800-second (30-minute) lifetime. It
binds the operation, exact three hosts, live evidence, source commit, private
inventory commit and relative path, environment, and execution lane. The GitLab
lane additionally binds the digest-pinned image, project, pipeline, and matching
plan-job identity. An operator plan is not a CI artifact or vice versa. Expiry,
source or evidence drift, or a lane mismatch requires a fresh plan.

The firewall mode and policy must match the reviewed private commit and observed
plan evidence in both lanes. Neither route edits or pushes source/private
inventory or changes the firewall service lifecycle to satisfy a preflight.
A firewall mode or policy change requires separate review and a fresh plan, not
an override or reuse of earlier evidence.

HAProxy activation never reruns ordinary staging. It verifies the staged SELinux
listener labels and firewall policy, then enables and starts the existing
service using built-in Ansible modules. With SELinux management enabled, native
`getenforce` and read-only target `seobject` queries verify both exact TCP port
records in enforcing or permissive mode. Missing or incorrect labels fail before
approval or startup; activation does not repair them. Mode and type/MLS changes
invalidate preflight evidence. Staging keeps its normal collection requirements;
do not install collections during an operation or disable SELinux to bypass a
failed gate.

The HAProxy backend CA must be a dedicated root-owned `0644` copy under
`/etc/haproxy`, not a direct reference into OpenBao's private `:Z` mount.
Staging copies the same reviewed public CA with destination-default SELinux
labels; it never relabels the OpenBao source tree. Preflight verifies equal CA
checksums, exact staged configuration, and SELinux policy permissions for the
prospective HAProxy domain to traverse the CA path and read the file. These
observations must match again immediately before startup. Existing installations
using the shared path need a separately approved, HAProxy-only repair while
stopped; do not run pristine OpenBao staging against an initialized cluster.

After a failed start, supported HAProxy rollback stops and disables the service,
resets only its failed-state latch, and still requires exact `inactive` and
`disabled` observations. Any failed, unreachable, or incomplete step retains the
affected guard for reviewed recovery. Every unverified host must appear in the
report; neither a zero PID nor a shortened failure list authorizes release.

Operator plan files must remain **outside every Git repository**, including
private and planning repositories. Choose a new absolute filename in an already
existing, current-owner directory with exact mode `0700` and no symlink path
components. Core creates the file exclusively with mode `0600`; it never
overwrites a prior plan. Plans contain operational evidence and are not public
documentation. The CI exception is the fixed restricted artifact path supplied
by the reviewed job, not an operator-selected artifact location.

For example, after prerequisite approval and the private readiness commit, use
explicit sanitized paths in the prepared outside-Git directory:

```bash
platform-openbao-edge haproxy-plan \
  --source /absolute/path/platform-config \
  --inventory /absolute/private/config/dev/hosts.yml \
  --controller-vars /absolute/secrets/dev-controller-vars.yml \
  --plan /absolute/outside-git/openbao-edge/haproxy-activation.json
```

Review the plan, then within its lifetime run:

```bash
platform-openbao-edge haproxy-activate \
  --source /absolute/path/platform-config \
  --inventory /absolute/private/config/dev/hosts.yml \
  --controller-vars /absolute/secrets/dev-controller-vars.yml \
  --plan /absolute/outside-git/openbao-edge/haproxy-activation.json
```

Interactive activation requires a real TTY and the exact displayed
`activate-openbao-<operation>|<sorted-hosts>|<plan-digest>` approval, not a generic
yes. For Keepalived use `keepalived-plan` and `keepalived-activate` with a separate
new plan after its prerequisites and readiness commit. The existing
`make activate-openbao-haproxy ENV=dev LIMIT=openbao` and
`make activate-openbao-keepalived ENV=dev LIMIT=openbao` remain direct interactive
entry points: they prepare an in-memory plan and require the same exact approval
and target guard. They do not require a new Make workflow.

In CI, use the reviewed protected default-branch web pipeline with immutable
source and image identities. Review the fixed restricted plan artifact and
manually start the matching activation job in the **same pipeline** before
expiry. CI uses no TTY or terminal continuation; planning, manual job start,
activation, qualification, failure rollback when applicable, and reporting all
stay in that lane. A manual job does not bypass readiness, plan validation, final
preflight, or the target guard. CI may use the facade or the same fixed internal
`openbao-*` launcher routes with `--plan`; see
[Fixed Operations](rke2-operations.md#openbao-edge-lanes). Do not transfer a failed
CI activation to a terminal retry.

The operation report must distinguish qualification from verified or unknown
rollback and present the lifecycle keys for the reviewed private desired-state
handoff. Successful activation does not automatically edit, commit, or push
inventory. Review and commit the service's enabled/started contract and reset
its readiness gate to false before subsequent smoke or the next edge plan.
For CI, consume that reviewed revision in the corresponding fixed smoke job;
do not switch to a terminal to finish qualification. The immutable activation
source remains the pre-activation disabled/stopped declaration; activation's
own qualification runs before this source handoff. The reviewed firewall
lifecycle/policy prerequisite remains mandatory. Enabling firewall enforcement,
if chosen, needs separate approval and is not part of either edge route.

### OpenBao Edge Guard Recovery

`roles/openbao/files/platform-openbao-edge-guard` runs as target root through the
fixed orchestration. Its state root is
`/var/lib/platform-config/openbao-edge-guard`, with no path override. The root,
`active/`, and `consumed/` directories are root-owned mode `0700`; records and the
`mutex` file are root-owned mode `0600`. The mutex serializes short filesystem
updates; `active/` provides persistent exclusion. `active/owner.json`
records the operation, plan ID, and invocation nonce. `consumed/<plan_id>` uses
the plan UUID's 32-character lowercase hex form and permanently records the same
ownership tuple.

Activation acquires guards on all three hosts in sorted order and consumes the
plan **before final preflight**, not merely before service startup. A final
preflight rejection can therefore leave a consumed plan and retained guards
without having started a service. Guard ownership survives process exit and
reboot. There is no stale timeout, same-owner reacquisition, automatic unlock,
or consumed-record deletion.

This coordinates only the supported HAProxy and Keepalived activation routes.
It does not exclude root, out-of-band commands, ordinary role convergence, or
rolling maintenance. **Do not run any other lifecycle operation concurrently**,
including firewall, PKI, restart, convergence, or recovery operations. The guard
is not a general cluster lock or a substitute for that operational exclusion.

After successful cluster qualification, the owning invocation releases its
guards. After failure, a host's guard is released only after its independently
verified service-specific rollback. Other hosts' unknown or unreachable state
remains unverified and their records remain retained; one released host is not
proof of cluster recovery. Partial acquisition, interruption, final-preflight
failure, or an unverified release requires separately reviewed operator recovery.

Recovery must establish that no original operation is still running, restore
access to every member, inspect retained ownership and consumed records, and
reconcile actual service state against the failed operation. Verify HAProxy
inactive/disabled for HAProxy rollback; for Keepalived rollback also verify VIP
absence on **all** local interfaces without manual address deletion. Preserve
the incident evidence outside this public repository. Release retained active
ownership only through the separately approved recovery procedure after its
state and ownership checks; there is no generic unlock command. Never delete
`consumed/` records or reuse the plan. Even success or verified rollback leaves
the plan consumed; any retry requires a fresh plan and fresh authorization after
recovery is complete.

### OpenBao VIP Acceptance

Standalone dev OpenBao acceptance has no monitoring-stack or observer
dependency. Production monitoring is still required. Keep client traffic limited
to acceptance checks until named administrator access, local audit rotation,
and recovery gates pass and normal onboarding is separately authorized. Merged
orchestration, offline tests, and a successful smoke run alone do not establish
full live qualification or authorize normal traffic. The narrower
[standalone dev endpoint release](#standalone-dev-endpoint-release) has its own
closeout criteria and does not depend on backup/restore implementation.

DNS infrastructure is optional, but the service hostname in `openbao_service_dns`
and its certificate DNS SAN identity are required. Configure resolution in the
actual controller or CI job environment using
[OpenBao Without DNS](private-workflow.md#openbao-without-dns). A lookup alone
does not qualify routing, TLS, health, or VIP ownership. Use pre-VIP smoke before
activation; VIP smoke requires successful activation and the reviewed active
desired-state handoff below.

Before each Keepalived activation:

1. Require accepted active OpenBao lifecycle markers and strict three-voter
   status, active/enabled HAProxy on all three nodes, and passing pre-VIP smoke.
2. Review the real network and configured interface, source addresses, routes,
   peer-only VRRP protocol `112` policy, and bidirectional peer reachability.
   Confirm hypervisor/switch anti-spoofing permits the VIP and complete
   duplicate-address detection (DAD) on the target network. Local VIP absence
   alone is not proof that another machine does not own the address.
3. Require the exact staged Keepalived package, configuration, tracking script,
   reviewed firewall lifecycle/policy, and inactive/disabled Keepalived service
   state on every member. Validate the selected firewalld mode against actual
   state and permanent rules, plus runtime rules when enabled/started; disabled
   firewalld does not enforce the configured peer allowlist. Resolve
   any unknown or partial state through separately reviewed recovery first.
4. Set `openbao_keepalived_activation_ready: true` only in private inventory for
   this activation on every host, and commit the reviewed declaration before
   generating its activation plan. Keep the pre-activation desired service state
   `keepalived_vip_service_enabled: false` and
   `keepalived_vip_service_state: stopped`. The readiness gate is not a substitute
   for fresh exact TTY approval or the matching same-pipeline manual CI job.

Use `keepalived-plan` and `keepalived-activate` as described in
[OpenBao Edge Plans](#openbao-edge-plans), or run the direct interactive entry
point with an explicit limit selecting exactly all three OpenBao hosts and no
unrelated hosts:

```bash
make activate-openbao-keepalived ENV=dev LIMIT=openbao
```

The playbook binds approval to the selected hosts, VIP, active cluster identity,
and source-bound evidence digest, then acquires the target guards, consumes the
plan, repeats the read-only gates, and rejects drift before startup.
Backup-priority members start before the preferred member.
Any activation or postqualification failure triggers Keepalived-only rollback
on all reachable members, not just the failed node; OpenBao and HAProxy remain
untouched. Recovery requires observed inactive/disabled Keepalived and VIP
absence on every local interface. Unknown or unreachable hosts must be reported
as unverified, never as successfully rolled back. Recover access and verify
those hosts and retained guards through the separately reviewed
[recovery procedure](#openbao-edge-guard-recovery) before preparing a fresh plan;
do not delete VIP addresses or consumed records manually or rerun ordinary staging.

#### Required Desired-State Handoff Before VIP Smoke

After successful activation, review and commit the active contract in private
desired state and close the one-activation gate. Neither lane edits or pushes
private source automatically:

```yaml
keepalived_vip_service_enabled: true
keepalived_vip_service_state: started
openbao_keepalived_activation_ready: false
```

These are desired-state declarations. The readiness flag is one-time activation
authorization, not a runtime health indicator; resetting it does not stop the
service. The enabled/started values tell subsequent maintenance to preserve the
active lifecycle. Detecting actual state does not automatically rewrite inventory.

For GitLab, **push this handoff and create a new pipeline on the new private
revision**, selecting `openbao-vip-smoke`. Retrying a job from the earlier
pipeline keeps its old revision. The error `VIP smoke requires active desired
Keepalived state on every host` indicates an invalid active desired contract.
Check the existing role opt-in (`keepalived_vip_enabled: true`) and enabled/started
values in the selected inventory revision; a missing handoff or stale revision
can cause this error. Do not rerun activation or weaken the smoke assertion to
resolve a declaration error.

Then run the separate read-only VIP smoke in the same operational lane, using
the reviewed active desired-state revision. For direct interactive operations:

```bash
make smoke-openbao-vip ENV=dev LIMIT=openbao
```

`playbooks/openbao-vip-smoke.yml` imports `playbooks/openbao-smoke.yml` before
validating the active desired Keepalived contract, actual active/enabled state
on all three hosts, and repeated exact single-owner observations on the
configured interface. It checks strict CA and service-hostname TLS identity both
with the connection forced to the VIP and through ordinary service-name
resolution (DNS or static host mapping). The name must resolve only to the configured
VIP from the controller or CI job environment. Both paths require cluster identity
agreement with direct-node and active-marker evidence. Zero
owners, multiple owners, wrong-interface ownership, unknown hosts, TLS failure,
or cluster mismatch must fail rather than count as successful acceptance.

This is not an activation or repair command. Do not rerun
`playbooks/openbao.yml` on this active cluster, even as an idempotency check.
Use separately approved active maintenance and VIP smoke. Keep live network,
failover, audit rotation, named-administrator, and recovery evidence in the
private operational record; the focused offline checks in
[Development](development.md) do not replace live qualification for those
separately scoped operations.

### Standalone Dev Endpoint Release

The minimal standalone dev release covers the active three-node OpenBao service,
HAProxy routing, and the Keepalived VIP with strict TLS and service-name resolution
through DNS or static mappings. A passing VIP smoke establishes the active desired
and observed lifecycle, repeated single-owner observations, and matching healthy
cluster identity through both client paths. It does not inject a failure or prove
administrator access.

After successful activation, the required desired-state handoff, and VIP smoke,
close this release with one separately approved, reversible HAProxy-owner
stop/failover/restore check and a basic named-administrator access handoff. Identify
the current VIP owner rather than assuming the preferred node owns it. The bounded
check must observe a different single owner and strict TLS HTTP 200, restore
HAProxy, and pass final VIP smoke. It does not stop OpenBao, remove quorum, or
inject storage faults. Record sanitized results and limitations in the release
record; keep credentials and raw operational evidence outside public Git.

Use the fixed Ansible-driven [HAProxy Failover and Recovery](openbao-failover.md)
plan/test/recover routes for this exercise. They bind approval to the observed
owner, prevent a repeated stop after interruption, and expose a separate
recovery-only CI job. Live execution still needs its own approval and evidence.

Backup automation, NAS integration, isolated restore, the wider fault campaign,
and monitoring are independent follow-up work, not gates for this endpoint release.
Its closeout does not declare disaster-recovery or production readiness, or
authorize ordinary onboarding under the broader requirements above.

RKE2 and standalone OpenBao are qualified independently. Passing their respective
checks does not configure OpenBao Kubernetes authentication, an External Secrets
or CSI integration, or prove that a workload can retrieve a secret. Such consumer
integration needs its own scope and evidence; it is not an additional blocker for
the standalone endpoint release.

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

Use [Rebuild](rebuild.md) for generic host rebuild rules. Short version:

1. Recreate the VM with `platform-infra`.
2. Confirm Ansible inventory and SSH key paths match the new VM.
3. Apply base OS, storage, and service playbooks in order.
4. Restore or reattach stateful data according to the service runbook.
5. Run the relevant smoke playbook.

Do not encode one-time restore or migration logic in `site.yml`. Use maintenance playbooks or service runbooks for restore validation.

### Certificate Rotation

For the current self-signed certificates:

1. Generate a replacement certificate/key pair outside Git.
2. Confirm SANs include the IPs and hostnames used by clients.
3. Apply the owning service playbook.
4. Run the service smoke playbook.
5. Update any clients that pin the old certificate.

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

```bash
make check ENV=homelab
make apply ENV=homelab
```

Run the same apply command a second time to confirm idempotency. The expected steady-state result is `changed=0` unless a service legitimately refreshes runtime state.

## Verification Before Commit

Run from `platform-config`:

```bash
make syntax ENV=homelab
make syntax ENV=dev
make verify
./scripts/in-container yamllint ../platform-private/config/inventories/homelab ../platform-private/config/inventories/dev ../platform-private/config/plans
git diff --check
```

For implemented service changes, also run the matching smoke playbook against
the environment that owns the service. OpenBao-hosted observer smoke is
available separately and is not a standalone dev acceptance dependency. Use
`smoke-openbao` for direct-node and all-three-HAProxy checks before VIP activation,
then `smoke-openbao-vip` for the active VIP contract. Monitoring HA smoke remains
intentionally blocked. These live checks require separate operator authorization;
offline verification does not authorize activation or normal onboarding.
